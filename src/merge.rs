//! Merge of two KOG3 files that share a base.
//!
//! Two files can be merged when they have the same media sections and the same record tables,
//! and differ only in their change logs. This is the case for two edits of one file: each copy
//! appends its own change entries. The output keeps the shared base and the union of both change
//! logs, ordered by `crdt::merge`. Node and vector tables are not merged yet, so files with
//! different tables are refused.

use crate::container::{Container, ContainerBuilder, ContainerError};
use crate::crdt::{self, MergeError};
use crate::records::ChangeRecord;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeFileError {
    Container(ContainerError),
    Merge(MergeError),
    /// The files differ outside their change logs. The value names the part that differs.
    BaseMismatch(&'static str),
}

impl From<ContainerError> for MergeFileError {
    fn from(err: ContainerError) -> Self {
        Self::Container(err)
    }
}

impl From<MergeError> for MergeFileError {
    fn from(err: MergeError) -> Self {
        Self::Merge(err)
    }
}

impl fmt::Display for MergeFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Container(err) => write!(f, "{err}"),
            Self::Merge(err) => write!(f, "{err}"),
            Self::BaseMismatch(part) => {
                write!(f, "files differ in {part}; only change logs can be merged")
            }
        }
    }
}

impl std::error::Error for MergeFileError {}

/// Result of merging two files: the new file, and how many change entries it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    pub bytes: Vec<u8>,
    pub changes: usize,
}

/// Merges the change logs of two files that share a base. The output does not depend on the
/// order of the arguments.
pub fn merge_files(a: &[u8], b: &[u8]) -> Result<Merged, MergeFileError> {
    let a = Container::parse(a)?;
    let b = Container::parse(b)?;

    if a.group_log2() != b.group_log2() {
        return Err(MergeFileError::BaseMismatch("integrity group size"));
    }
    if a.erasure() != b.erasure() {
        return Err(MergeFileError::BaseMismatch("erasure setting"));
    }
    if a.encrypted() != b.encrypted() {
        return Err(MergeFileError::BaseMismatch("encryption"));
    }
    let same_sections = a.sections().len() == b.sections().len()
        && a.sections().iter().zip(b.sections()).all(|(x, y)| {
            x.name == y.name
                && x.kind == y.kind
                && x.codec == y.codec
                && x.data == y.data
                && x.seal == y.seal
                && x.is_compressed() == y.is_compressed()
        });
    if !same_sections {
        return Err(MergeFileError::BaseMismatch("media sections"));
    }
    if !a
        .nodes()
        .map(|n| n.to_record())
        .eq(b.nodes().map(|n| n.to_record()))
    {
        return Err(MergeFileError::BaseMismatch("nodes"));
    }
    if !a
        .vectors()
        .map(|v| v.to_record())
        .eq(b.vectors().map(|v| v.to_record()))
    {
        return Err(MergeFileError::BaseMismatch("vectors"));
    }
    if !a
        .edges()
        .map(|e| e.to_record())
        .eq(b.edges().map(|e| e.to_record()))
    {
        return Err(MergeFileError::BaseMismatch("edges"));
    }
    if !a
        .form_slots()
        .map(|f| f.to_record())
        .eq(b.form_slots().map(|f| f.to_record()))
    {
        return Err(MergeFileError::BaseMismatch("form slots"));
    }

    let log_a: Vec<ChangeRecord> = a.changes().map(|c| c.to_record()).collect();
    let log_b: Vec<ChangeRecord> = b.changes().map(|c| c.to_record()).collect();
    let merged = crdt::merge(&log_a, &log_b)?;

    let mut builder = ContainerBuilder::new();
    builder
        .set_group_log2(a.group_log2())
        .set_erasure(a.erasure())
        .set_encrypted(a.encrypted());
    for s in a.sections() {
        let seal = s.is_encrypted().then(|| s.seal.to_vec());
        builder.add_stored(
            s.name,
            s.kind,
            s.codec,
            s.data.to_vec(),
            seal,
            s.is_compressed(),
        );
    }
    for n in a.nodes() {
        builder.add_node(n.to_record());
    }
    for v in a.vectors() {
        builder.add_vector(v.to_record());
    }
    for e in a.edges() {
        builder.add_edge(e.to_record());
    }
    for f in a.form_slots() {
        builder.add_form_slot(f.to_record());
    }
    for change in &merged {
        builder.add_change(*change);
    }
    let bytes = builder.build()?;
    Ok(Merged {
        bytes,
        changes: merged.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{MediaKind, codec};
    use crate::records::{NodeRecord, VectorRecord};

    fn base(extra_node: bool) -> Vec<u8> {
        let mut b = ContainerBuilder::new();
        b.add("note.txt", MediaKind::Text, codec::UTF8, "shared base");
        let v = b.add_vector(VectorRecord::default());
        b.add_node(NodeRecord {
            node_id: 1,
            vector_idx: v,
            ..Default::default()
        });
        if extra_node {
            b.add_node(NodeRecord {
                node_id: 2,
                vector_idx: v,
                ..Default::default()
            });
        }
        b.build().unwrap()
    }

    fn with_change(bytes: &[u8], hlc: u64, tag: u8) -> Vec<u8> {
        let c = Container::parse(bytes).unwrap();
        let mut b = ContainerBuilder::new();
        b.set_group_log2(c.group_log2());
        for s in c.sections() {
            b.add(s.name, s.kind, s.codec, s.data.to_vec());
        }
        for n in c.nodes() {
            b.add_node(n.to_record());
        }
        for v in c.vectors() {
            b.add_vector(v.to_record());
        }
        for ch in c.changes() {
            b.add_change(ch.to_record());
        }
        b.add_change(ChangeRecord {
            epoch_id: 1,
            prev_layer_hash: [tag; 32],
            author_hlc: hlc,
            target_node_idx: 0,
            crdt_merge_rule: crdt::RULE_LWW,
            ..Default::default()
        });
        b.build().unwrap()
    }

    #[test]
    fn merged_files_are_byte_identical_in_either_order() {
        let root = base(false);
        let a = with_change(&root, 10, 1);
        let b = with_change(&root, 20, 2);
        let ab = merge_files(&a, &b).unwrap();
        let ba = merge_files(&b, &a).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.changes, 2);
        assert_eq!(merge_files(&ab.bytes, &a).unwrap(), ab);
        Container::parse(&ab.bytes).unwrap();
    }

    #[test]
    fn refuses_files_with_different_node_tables() {
        let a = with_change(&base(false), 10, 1);
        let b = with_change(&base(true), 20, 2);
        assert_eq!(
            merge_files(&a, &b).unwrap_err(),
            MergeFileError::BaseMismatch("nodes")
        );
    }

    #[test]
    fn refuses_files_with_different_sections() {
        let mut other = ContainerBuilder::new();
        other.add("note.txt", MediaKind::Text, codec::UTF8, "another base");
        let a = with_change(&base(false), 10, 1);
        let b = other.build().unwrap();
        assert_eq!(
            merge_files(&a, &b).unwrap_err(),
            MergeFileError::BaseMismatch("media sections")
        );
    }
}
