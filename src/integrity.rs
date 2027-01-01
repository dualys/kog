//! BLAKE3 integrity tree for payloads.
//!
//! A payload of `len` bytes is split into groups of `2^log2` bytes. The tree over the groups
//! uses BLAKE3's own split rule (`hazmat::left_subtree_len`), so the root is exactly
//! `blake3::hash(payload)` and any BLAKE3 implementation can check it.
//!
//! Interior nodes form an *outboard*, stored in pre-order. Each node is 64 bytes: the chaining
//! values of its left and right children. A payload with `n` groups has `n - 1` nodes.
//! `verify_group` checks one group with the `O(log n)` nodes on its path.

use blake3::hazmat::{self, ChainingValue, HasherExt, Mode};

/// Smallest group size: one BLAKE3 chunk (1 KiB).
pub const MIN_LOG2: u8 = 10;
/// Largest group size (16 MiB).
pub const MAX_LOG2: u8 = 24;
/// Bytes per outboard node: left and right chaining values.
pub const NODE_LEN: usize = 64;

/// Number of outboard nodes for a payload of `len` bytes.
pub fn node_count(len: usize, log2: u8) -> usize {
    let group = 1usize << log2;
    if len <= group {
        0
    } else {
        len.div_ceil(group) - 1
    }
}

/// Root hash and outboard of a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub root: [u8; 32],
    pub outboard: Vec<u8>,
}

/// Builds the root and outboard of `data` with groups of `2^log2` bytes.
pub fn build(data: &[u8], log2: u8) -> Tree {
    let group = 1usize << log2;
    if data.len() <= group {
        return Tree {
            root: *blake3::hash(data).as_bytes(),
            outboard: Vec::new(),
        };
    }
    let mut outboard = vec![0u8; NODE_LEN];
    let left = hazmat::left_subtree_len(data.len() as u64) as usize;
    let l = subtree_cv(&data[..left], 0, group, &mut outboard);
    let r = subtree_cv(&data[left..], left, group, &mut outboard);
    write_node(&mut outboard, 0, &l, &r);
    Tree {
        root: *hazmat::merge_subtrees_root(&l, &r, Mode::Hash).as_bytes(),
        outboard,
    }
}

/// Checks a whole payload by rebuilding its tree and comparing the root and outboard.
pub fn verify(data: &[u8], outboard: &[u8], root: &[u8; 32], log2: u8) -> bool {
    let tree = build(data, log2);
    tree.root == *root && tree.outboard.as_slice() == outboard
}

/// Checks group `index` of a payload of `len` bytes. `group` holds the group's bytes, which
/// are the only payload bytes needed. The outboard is checked for its size and the nodes on
/// the group's path are checked against the root.
pub fn verify_group(
    root: &[u8; 32],
    len: usize,
    log2: u8,
    outboard: &[u8],
    index: usize,
    group: &[u8],
) -> bool {
    let size = 1usize << log2;
    if outboard.len() != node_count(len, log2) * NODE_LEN {
        return false;
    }
    if len <= size {
        return index == 0 && group.len() == len && blake3::hash(group).as_bytes() == root;
    }
    let target = match index.checked_mul(size) {
        Some(t) if t < len => t,
        _ => return false,
    };
    if group.len() != (len - target).min(size) {
        return false;
    }

    let mut start = 0usize;
    let mut span = len;
    let mut node = 0usize;
    let mut expected: ChainingValue = *root;
    let mut is_root = true;
    loop {
        if span <= size {
            return start == target && leaf_cv(group, start) == expected;
        }
        let left = hazmat::left_subtree_len(span as u64) as usize;
        let Some(bytes) = outboard.get(node * NODE_LEN..(node + 1) * NODE_LEN) else {
            return false;
        };
        let l: ChainingValue = bytes[..32].try_into().unwrap();
        let r: ChainingValue = bytes[32..].try_into().unwrap();
        let computed = if is_root {
            *hazmat::merge_subtrees_root(&l, &r, Mode::Hash).as_bytes()
        } else {
            hazmat::merge_subtrees_non_root(&l, &r, Mode::Hash)
        };
        if computed != expected {
            return false;
        }
        if target < start + left {
            expected = l;
            span = left;
            node += 1;
        } else {
            expected = r;
            start += left;
            span -= left;
            node += left / size;
        }
        is_root = false;
    }
}

/// Chaining value of a subtree that is not the root. Appends the interior nodes below it to
/// `out` in pre-order; the node for this subtree (if any) is written by the caller.
fn subtree_cv(bytes: &[u8], offset: usize, group: usize, out: &mut Vec<u8>) -> ChainingValue {
    if bytes.len() <= group {
        return leaf_cv(bytes, offset);
    }
    let slot = out.len();
    out.resize(slot + NODE_LEN, 0);
    let left = hazmat::left_subtree_len(bytes.len() as u64) as usize;
    let l = subtree_cv(&bytes[..left], offset, group, out);
    let r = subtree_cv(&bytes[left..], offset + left, group, out);
    write_node(out, slot, &l, &r);
    hazmat::merge_subtrees_non_root(&l, &r, Mode::Hash)
}

fn write_node(out: &mut [u8], slot: usize, l: &ChainingValue, r: &ChainingValue) {
    out[slot..slot + 32].copy_from_slice(l);
    out[slot + 32..slot + NODE_LEN].copy_from_slice(r);
}

/// Chaining value of a group that starts at byte `offset`. The offset is a multiple of the
/// group size, so the group is a valid BLAKE3 subtree at that position.
fn leaf_cv(bytes: &[u8], offset: usize) -> ChainingValue {
    let mut hasher = blake3::Hasher::new();
    if offset != 0 {
        hasher.set_input_offset(offset as u64);
    }
    hasher.update(bytes);
    hasher.finalize_non_root()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn root_matches_blake3_for_many_lengths() {
        for log2 in [10u8, 12] {
            let g = 1usize << log2;
            for len in [
                0,
                1,
                1023,
                1024,
                1025,
                g - 1,
                g,
                g + 1,
                2 * g,
                3 * g + 5,
                5 * g + 1023,
                9 * g + 17,
            ] {
                let data = pseudo_random(len, len as u64 + 7);
                let tree = build(&data, log2);
                assert_eq!(
                    tree.root,
                    *blake3::hash(&data).as_bytes(),
                    "len {len} log2 {log2}"
                );
                assert_eq!(
                    tree.outboard.len(),
                    node_count(len, log2) * NODE_LEN,
                    "len {len}"
                );
            }
        }
    }

    #[test]
    fn every_group_verifies_and_tampering_is_detected() {
        let log2 = 10u8;
        let g = 1usize << log2;
        let data = pseudo_random(5 * g + 333, 42);
        let tree = build(&data, log2);
        let groups = data.len().div_ceil(g);
        for i in 0..groups {
            let chunk = &data[i * g..((i + 1) * g).min(data.len())];
            assert!(
                verify_group(&tree.root, data.len(), log2, &tree.outboard, i, chunk),
                "group {i}"
            );

            let mut bad = chunk.to_vec();
            bad[0] ^= 1;
            assert!(
                !verify_group(&tree.root, data.len(), log2, &tree.outboard, i, &bad),
                "tampered group {i}"
            );
        }

        let mut bad_outboard = tree.outboard.clone();
        bad_outboard[40] ^= 1;
        assert!(!verify(&data, &bad_outboard, &tree.root, log2));
        assert!(!verify_group(
            &tree.root,
            data.len(),
            log2,
            &bad_outboard,
            0,
            &data[..g]
        ));
        assert!(verify(&data, &tree.outboard, &tree.root, log2));
    }

    #[test]
    fn group_index_out_of_range_is_rejected() {
        let log2 = 10u8;
        let data = pseudo_random(3000, 9);
        let tree = build(&data, log2);
        assert!(!verify_group(
            &tree.root,
            data.len(),
            log2,
            &tree.outboard,
            3,
            &[]
        ));
    }
}
