//! Repair of payloads damaged within Reed-Solomon tolerance.
//!
//! A damaged payload is repaired by trying erasure patterns of one or two shards. For each
//! pattern, the shards are reconstructed, and the result is accepted only if its BLAKE3 hash
//! equals the stored root. Corruption confined to at most two of a payload's eight shards is
//! therefore repaired. Any other damage is reported, and no file is written.

use crate::container::{Container, ContainerBuilder, ContainerError, Section};
use crate::erasure::{self, DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairError {
    Container(ContainerError),
    /// Names of the sections that could not be recovered.
    Unrecoverable(Vec<String>),
}

impl From<ContainerError> for RepairError {
    fn from(err: ContainerError) -> Self {
        Self::Container(err)
    }
}

impl fmt::Display for RepairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Container(err) => write!(f, "{err}"),
            Self::Unrecoverable(names) => {
                write!(f, "cannot recover: {}", names.join(", "))
            }
        }
    }
}

impl std::error::Error for RepairError {}

/// What `repair` found in the file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepairReport {
    /// Names of the payloads that were damaged and are now repaired.
    pub repaired: Vec<String>,
    /// Number of payloads that already matched their root.
    pub intact: usize,
}

/// Returns a new container in which every damaged payload is repaired, with a report.
/// Parity, outboards and records are regenerated from the recovered payloads. If any payload
/// cannot be recovered, nothing is returned.
pub fn repair(buf: &[u8]) -> Result<(Vec<u8>, RepairReport), RepairError> {
    let container = Container::open(buf)?;
    let mut builder = ContainerBuilder::new();
    builder
        .set_group_log2(container.group_log2())
        .set_erasure(container.erasure());

    let mut report = RepairReport::default();
    let mut unrecoverable = Vec::new();
    for section in container.sections() {
        let data = if section.is_intact() {
            report.intact += 1;
            section.data.to_vec()
        } else if let Some(data) = recover(section) {
            report.repaired.push(section.name.to_string());
            data
        } else {
            unrecoverable.push(section.name.to_string());
            section.data.to_vec()
        };
        builder.add(section.name, section.kind, section.codec, data);
    }
    if !unrecoverable.is_empty() {
        return Err(RepairError::Unrecoverable(unrecoverable));
    }

    for node in container.nodes() {
        builder.add_node(node.to_record());
    }
    for vector in container.vectors() {
        builder.add_vector(vector.to_record());
    }
    for edge in container.edges() {
        builder.add_edge(edge.to_record());
    }
    for change in container.changes() {
        builder.add_change(change.to_record());
    }
    for slot in container.form_slots() {
        builder.add_form_slot(slot.to_record());
    }
    Ok((builder.build()?, report))
}

/// Recovers the payload of a damaged section, or returns `None` if no erasure pattern of one or
/// two shards yields data whose BLAKE3 hash matches the root.
fn recover(section: &Section<'_>) -> Option<Vec<u8>> {
    let len = section.data.len();
    let shard = erasure::shard_len(len);
    if section.parity.len() != PARITY_SHARDS * shard {
        return None;
    }

    let mut shards: Vec<Option<Vec<u8>>> = (0..DATA_SHARDS)
        .map(|j| {
            let mut s = vec![0u8; shard];
            let start = (j * shard).min(len);
            let end = ((j + 1) * shard).min(len);
            s[..end - start].copy_from_slice(&section.data[start..end]);
            Some(s)
        })
        .collect();
    shards.extend(
        (0..PARITY_SHARDS).map(|p| Some(section.parity[p * shard..(p + 1) * shard].to_vec())),
    );

    let single = (0..TOTAL_SHARDS).map(|a| vec![a]);
    let pairs = (0..TOTAL_SHARDS).flat_map(|a| ((a + 1)..TOTAL_SHARDS).map(move |b| vec![a, b]));
    for erased in single.chain(pairs) {
        let mut trial = shards.clone();
        for &i in &erased {
            trial[i] = None;
        }
        if erasure::reconstruct(&mut trial).is_err() {
            continue;
        }
        let mut data = Vec::with_capacity(DATA_SHARDS * shard);
        for shard_bytes in trial.iter().take(DATA_SHARDS) {
            data.extend_from_slice(shard_bytes.as_deref()?);
        }
        data.truncate(len);
        if blake3::hash(&data).as_bytes() == &section.root {
            return Some(data);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{MediaKind, codec};

    fn sample(erasure: bool) -> (Vec<u8>, Vec<u8>) {
        let data: Vec<u8> = (0..2000).map(|i| (i * 13 % 251) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_erasure(erasure)
            .add("blob.bin", MediaKind::Data, codec::RAW, data.clone());
        (b.build().unwrap(), data)
    }

    fn payload_offset(bytes: &[u8]) -> usize {
        // Directory entry 0 is the payload; its offset field starts at 64 + 8.
        crate::records::rd_u64(bytes, 64 + 8) as usize
    }

    #[test]
    fn leaves_an_intact_file_unchanged_in_content() {
        let (bytes, data) = sample(true);
        let (out, report) = repair(&bytes).unwrap();
        assert_eq!(report.intact, 1);
        assert!(report.repaired.is_empty());
        assert_eq!(
            Container::parse(&out)
                .unwrap()
                .get("blob.bin")
                .unwrap()
                .data,
            data.as_slice()
        );
    }

    #[test]
    fn repairs_damage_confined_to_two_shards() {
        let (bytes, data) = sample(true);
        let shard = erasure::shard_len(data.len());
        let mut bad = bytes.clone();
        let at = payload_offset(&bytes);
        bad[at + 3] ^= 0x55; // shard 0
        bad[at + 2 * shard + 10] ^= 0x01; // shard 2
        assert!(Container::parse(&bad).is_err());

        let (out, report) = repair(&bad).unwrap();
        assert_eq!(report.repaired, vec!["blob.bin".to_string()]);
        let c = Container::parse(&out).unwrap();
        assert_eq!(c.get("blob.bin").unwrap().data, data.as_slice());
    }

    #[test]
    fn refuses_to_write_when_damage_exceeds_parity() {
        let (bytes, data) = sample(true);
        let shard = erasure::shard_len(data.len());
        let mut bad = bytes.clone();
        let at = payload_offset(&bytes);
        for s in [0usize, 2, 4] {
            bad[at + s * shard + 1] ^= 0x7F;
        }
        assert_eq!(
            repair(&bad).unwrap_err(),
            RepairError::Unrecoverable(vec!["blob.bin".to_string()])
        );
    }

    #[test]
    fn cannot_repair_without_parity() {
        let (bytes, _) = sample(false);
        let at = payload_offset(&bytes);
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert_eq!(
            repair(&bad).unwrap_err(),
            RepairError::Unrecoverable(vec!["blob.bin".to_string()])
        );
    }
}
