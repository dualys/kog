//! Merge of change logs, the append-only layer of KOG3.
//!
//! The state of a log is the set of its entries, identified by the BLAKE3 hash of their
//! encoding. Merging takes the union of two sets and sorts it by `(epoch_id, author_hlc, hash)`.
//! The union is commutative, associative and idempotent, and the sort key is total, so replicas
//! converge to the same log whatever the order of synchronization.
//!
//! An entry's `crdt_merge_rule` decides how it is read:
//! - `RULE_UNION`: the entry is kept and decides nothing by itself.
//! - `RULE_LWW`: last-writer-wins per `target_node_idx`. The winner has the greatest
//!   `(author_hlc, hash)` among the LWW entries for that node.
//! - `RULE_DIALECTIC` and other values are profile-defined and are rejected here.

use crate::records::ChangeRecord;
use std::collections::BTreeMap;
use std::fmt;

/// Kept as-is, with no effect on other entries.
pub const RULE_UNION: u8 = 0;
/// Last-writer-wins per target node.
pub const RULE_LWW: u8 = 1;
/// Profile-defined dialectical validation. Not implemented here.
pub const RULE_DIALECTIC: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeError {
    UnsupportedRule(u8),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedRule(rule) => {
                write!(f, "merge rule {rule} is not supported by the core merge")
            }
        }
    }
}

impl std::error::Error for MergeError {}

/// BLAKE3 hash of an entry's 64-byte encoding. It identifies the entry in the union.
pub fn entry_hash(change: &ChangeRecord) -> [u8; 32] {
    *blake3::hash(&change.encode()).as_bytes()
}

/// Union of two change logs, deduplicated by entry hash and sorted by
/// `(epoch_id, author_hlc, hash)`. The result does not depend on argument order.
pub fn merge(a: &[ChangeRecord], b: &[ChangeRecord]) -> Result<Vec<ChangeRecord>, MergeError> {
    let mut set: BTreeMap<[u8; 32], ChangeRecord> = BTreeMap::new();
    for change in a.iter().chain(b) {
        check_rule(change)?;
        set.entry(entry_hash(change)).or_insert(*change);
    }
    let mut keyed: Vec<_> = set
        .into_iter()
        .map(|(hash, change)| ((change.epoch_id, change.author_hlc, hash), change))
        .collect();
    keyed.sort_by_key(|(key, _)| *key);
    Ok(keyed.into_iter().map(|(_, change)| change).collect())
}

/// The value of `target_node_idx` under last-writer-wins, or `None` if no LWW entry targets it.
pub fn lww_winner(log: &[ChangeRecord], target_node_idx: u32) -> Option<ChangeRecord> {
    log.iter()
        .filter(|c| c.crdt_merge_rule == RULE_LWW && c.target_node_idx == target_node_idx)
        .map(|c| ((c.author_hlc, entry_hash(c)), *c))
        .max_by_key(|(key, _)| *key)
        .map(|(_, change)| change)
}

fn check_rule(change: &ChangeRecord) -> Result<(), MergeError> {
    match change.crdt_merge_rule {
        RULE_UNION | RULE_LWW => Ok(()),
        rule => Err(MergeError::UnsupportedRule(rule)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{Container, ContainerBuilder, MediaKind, codec};

    fn change(epoch: u64, hlc: u64, target: u32, rule: u8, tag: u8) -> ChangeRecord {
        ChangeRecord {
            epoch_id: epoch,
            prev_layer_hash: [tag; 32],
            author_hlc: hlc,
            delta_recipe_idx: tag as u32,
            target_node_idx: target,
            payload_len: 0,
            op_type: 1,
            crdt_merge_rule: rule,
        }
    }

    fn log_a() -> Vec<ChangeRecord> {
        vec![
            change(1, 10, 0, RULE_LWW, 1),
            change(2, 30, 0, RULE_LWW, 2),
            change(2, 5, 3, RULE_UNION, 3),
        ]
    }

    fn log_b() -> Vec<ChangeRecord> {
        vec![
            change(1, 10, 0, RULE_LWW, 1), // shared with log_a
            change(3, 20, 0, RULE_LWW, 4),
        ]
    }

    fn log_c() -> Vec<ChangeRecord> {
        vec![
            change(2, 31, 0, RULE_LWW, 5),
            change(4, 1, 7, RULE_UNION, 6),
        ]
    }

    #[test]
    fn merge_is_commutative_idempotent_and_associative() {
        let (a, b, c) = (log_a(), log_b(), log_c());
        assert_eq!(merge(&a, &b).unwrap(), merge(&b, &a).unwrap());
        let ab = merge(&a, &b).unwrap();
        assert_eq!(merge(&ab, &b).unwrap(), ab);
        assert_eq!(
            merge(&merge(&a, &b).unwrap(), &c).unwrap(),
            merge(&a, &merge(&b, &c).unwrap()).unwrap()
        );
    }

    #[test]
    fn merge_deduplicates_shared_entries() {
        let merged = merge(&log_a(), &log_b()).unwrap();
        assert_eq!(merged.len(), 4);
        assert!(
            merged
                .windows(2)
                .all(|w| (w[0].epoch_id, w[0].author_hlc) <= (w[1].epoch_id, w[1].author_hlc))
        );
    }

    #[test]
    fn lww_picks_greatest_hlc_regardless_of_order() {
        let merged = merge(&log_a(), &log_b()).unwrap();
        let mut reversed = merged.clone();
        reversed.reverse();
        assert_eq!(lww_winner(&merged, 0).unwrap().author_hlc, 30);
        assert_eq!(lww_winner(&reversed, 0), lww_winner(&merged, 0));
        assert_eq!(lww_winner(&merged, 9), None);
    }

    #[test]
    fn lww_ignores_union_entries() {
        let log = vec![change(1, 99, 3, RULE_UNION, 1)];
        assert_eq!(lww_winner(&log, 3), None);
    }

    #[test]
    fn lww_breaks_ties_by_hash() {
        let x = change(1, 7, 0, RULE_LWW, 1);
        let y = change(1, 7, 0, RULE_LWW, 2);
        let expected = if entry_hash(&x) > entry_hash(&y) {
            x
        } else {
            y
        };
        assert_eq!(lww_winner(&[x, y], 0), Some(expected));
        assert_eq!(lww_winner(&[y, x], 0), Some(expected));
    }

    #[test]
    fn rejects_rules_that_are_not_implemented() {
        let bad = vec![change(1, 1, 0, RULE_DIALECTIC, 1)];
        assert_eq!(
            merge(&bad, &[]).unwrap_err(),
            MergeError::UnsupportedRule(RULE_DIALECTIC)
        );
    }

    #[test]
    fn change_logs_merge_after_a_container_roundtrip() {
        let build = |entries: &[ChangeRecord]| {
            let mut b = ContainerBuilder::new();
            b.add("note.txt", MediaKind::Text, codec::UTF8, "x");
            for e in entries {
                b.add_change(*e);
            }
            b.build().unwrap()
        };
        let bytes_a = build(&log_a());
        let bytes_b = build(&log_b());
        let read = |bytes: &[u8]| -> Vec<ChangeRecord> {
            Container::parse(bytes)
                .unwrap()
                .changes()
                .map(|c| c.to_record())
                .collect()
        };
        let merged = merge(&read(&bytes_a), &read(&bytes_b)).unwrap();
        assert_eq!(merged, merge(&log_a(), &log_b()).unwrap());
    }
}
