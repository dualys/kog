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
        .set_erasure(container.erasure())
        .set_encrypted(container.encrypted());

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
        // Encrypted payloads are repaired as stored ciphertext, so the seals are kept as they are
        // and no key is needed.
        if container.encrypted() {
            builder.add_sealed(
                section.name,
                section.kind,
                section.codec,
                data,
                section.seal.to_vec(),
            );
        } else {
            builder.add(section.name, section.kind, section.codec, data);
        }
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

/// Recovers the payload of a damaged section, or returns `None` if no erasure pattern yields data
/// whose BLAKE3 hash matches the root.
///
/// Shards are multiples of the integrity group size, so a group that fails its check lies in a
/// known shard. Those shards are tried first. If that does not verify, every pattern of one or
/// two erased shards is tried. That also covers damage to the outboard or to parity.
fn recover(section: &Section<'_>) -> Option<Vec<u8>> {
    let len = section.data.len();
    let shard = erasure::shard_len(len, section.group_size());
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

    let suspects = damaged_shards(section, shard);
    if (1..=PARITY_SHARDS).contains(&suspects.len())
        && let Some(data) = try_erasure(&shards, &suspects, len, &section.root)
    {
        return Some(data);
    }

    let single = (0..TOTAL_SHARDS).map(|a| vec![a]);
    let pairs = (0..TOTAL_SHARDS).flat_map(|a| ((a + 1)..TOTAL_SHARDS).map(move |b| vec![a, b]));
    single
        .chain(pairs)
        .find_map(|erased| try_erasure(&shards, &erased, len, &section.root))
}

/// Data shards that contain a group failing its integrity check.
fn damaged_shards(section: &Section<'_>, shard: usize) -> Vec<usize> {
    let group = section.group_size();
    let mut out = Vec::new();
    for (index, bytes) in section.data.chunks(group).enumerate() {
        if !section.verify_group(index, bytes) {
            let j = index * group / shard;
            if !out.contains(&j) {
                out.push(j);
            }
        }
    }
    out
}

/// Reconstructs the erased shards and returns the payload if it matches `root`.
fn try_erasure(
    shards: &[Option<Vec<u8>>],
    erased: &[usize],
    len: usize,
    root: &[u8; 32],
) -> Option<Vec<u8>> {
    let mut trial = shards.to_vec();
    for &i in erased {
        trial[i] = None;
    }
    erasure::reconstruct(&mut trial).ok()?;
    let mut data = Vec::with_capacity(len);
    for shard_bytes in trial.iter().take(DATA_SHARDS) {
        data.extend_from_slice(shard_bytes.as_deref()?);
    }
    data.truncate(len);
    (blake3::hash(&data).as_bytes() == root).then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{MediaKind, codec};

    fn sample(erasure: bool) -> (Vec<u8>, Vec<u8>) {
        // 1 KiB groups and 12 KiB of data: each of the six data shards holds two groups.
        let data: Vec<u8> = (0..12288).map(|i| (i * 13 % 251) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_group_log2(10).set_erasure(erasure).add(
            "blob.bin",
            MediaKind::Data,
            codec::RAW,
            data.clone(),
        );
        (b.build().unwrap(), data)
    }

    fn shard_of(data: &[u8]) -> usize {
        erasure::shard_len(data.len(), 1024)
    }

    fn section_offset(bytes: &[u8], entry: usize) -> usize {
        // Directory entries are 32 bytes each, starting at byte 64. The offset field is at +8.
        crate::records::rd_u64(bytes, 64 + entry * 32 + 8) as usize
    }

    fn payload_offset(bytes: &[u8]) -> usize {
        section_offset(bytes, 0)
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
        let shard = shard_of(&data);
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
    fn damage_to_one_group_is_repaired_from_its_shard() {
        let (bytes, data) = sample(true);
        let mut bad = bytes.clone();
        // Each shard holds two 1 KiB groups, so group 5 lies in shard 2 (bytes 4096..6144).
        bad[payload_offset(&bytes) + 5 * 1024 + 7] ^= 0xFF;
        let open = Container::open(&bad).unwrap();
        assert_eq!(
            damaged_shards(open.get("blob.bin").unwrap(), shard_of(&data)),
            vec![2]
        );
        let (out, report) = repair(&bad).unwrap();
        assert_eq!(report.repaired, vec!["blob.bin".to_string()]);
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
    fn regenerates_damaged_parity_while_keeping_data() {
        let (bytes, data) = sample(true);
        let mut bad = bytes.clone();
        bad[section_offset(&bytes, 2) + 5] ^= 0x40; // parity of payload 0
        let (out, report) = repair(&bad).unwrap();
        assert_eq!(report.intact, 1);
        assert!(report.repaired.is_empty());
        let c = Container::parse(&out).unwrap();
        assert_eq!(c.get("blob.bin").unwrap().data, data.as_slice());
    }

    #[test]
    fn rebuilds_a_damaged_outboard() {
        let (bytes, data) = sample(true);
        let mut bad = bytes.clone();
        bad[section_offset(&bytes, 1) + 9] ^= 0x01; // outboard of payload 0
        let (out, report) = repair(&bad).unwrap();
        assert_eq!(report.repaired, vec!["blob.bin".to_string()]);
        let c = Container::parse(&out).unwrap();
        assert_eq!(c.get("blob.bin").unwrap().data, data.as_slice());
    }

    #[test]
    fn refuses_to_write_when_damage_exceeds_parity() {
        let (bytes, data) = sample(true);
        let shard = shard_of(&data);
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

    #[test]
    fn repairs_an_encrypted_payload_without_the_key() {
        let key = [3u8; 32];
        let plain: Vec<u8> = (0..12288).map(|i| (i * 13 % 251) as u8).collect();
        let mut b = ContainerBuilder::new();
        b.set_group_log2(10).set_erasure(true).set_key(key).add(
            "blob.bin",
            MediaKind::Data,
            codec::RAW,
            plain.clone(),
        );
        let bytes = b.build().unwrap();

        let mut bad = bytes.clone();
        bad[payload_offset(&bytes) + 5 * 1024 + 7] ^= 0xFF;
        let (out, report) = repair(&bad).unwrap();
        assert_eq!(report.repaired, vec!["blob.bin".to_string()]);
        let c = Container::parse(&out).unwrap();
        assert!(c.encrypted());
        assert_eq!(c.get("blob.bin").unwrap().plaintext(&key).unwrap(), plain);
    }
}
