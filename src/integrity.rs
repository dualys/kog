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

    #[test]
    fn matches_official_blake3_test_vectors() {
        // Input is the repeating byte sequence 0..=250. Hashes are the first 32 output bytes of
        // the official `hash` mode (BLAKE3-team/BLAKE3, test_vectors/test_vectors.json).
        const VECTORS: &[(usize, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                2,
                "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63",
            ),
            (
                3,
                "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
            ),
            (
                4,
                "f30f5ab28fe047904037f77b6da4fea1e27241c5d132638d8bedce9d40494f32",
            ),
            (
                5,
                "b40b44dfd97e7a84a996a91af8b85188c66c126940ba7aad2e7ae6b385402aa2",
            ),
            (
                6,
                "06c4e8ffb6872fad96f9aaca5eee1553eb62aed0ad7198cef42e87f6a616c844",
            ),
            (
                7,
                "3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe",
            ),
            (
                8,
                "2351207d04fc16ade43ccab08600939c7c1fa70a5c0aaca76063d04c3228eaeb",
            ),
            (
                63,
                "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            ),
            (
                127,
                "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d",
            ),
            (
                128,
                "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
            ),
            (
                129,
                "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12",
            ),
            (
                1023,
                "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
            ),
            (
                3073,
                "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
            ),
            (
                4096,
                "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
            ),
            (
                4097,
                "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995",
            ),
            (
                5120,
                "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833",
            ),
            (
                5121,
                "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff",
            ),
            (
                6144,
                "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205",
            ),
            (
                6145,
                "f1323a8631446cc50536a9f705ee5cb619424d46887f3c376c695b70e0f0507f",
            ),
            (
                7168,
                "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a",
            ),
            (
                7169,
                "a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817",
            ),
            (
                8192,
                "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
            ),
            (
                8193,
                "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
            ),
            (
                16384,
                "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4",
            ),
            (
                31744,
                "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47",
            ),
            (
                102400,
                "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
            ),
        ];
        for (len, hex) in VECTORS {
            let data: Vec<u8> = (0..*len).map(|i| (i % 251) as u8).collect();
            let expected: Vec<u8> = (0..32)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            assert_eq!(
                blake3::hash(&data).as_bytes()[..],
                expected[..],
                "crate, len {len}"
            );
            for log2 in [10u8, 14] {
                let tree = build(&data, log2);
                assert_eq!(tree.root[..], expected[..], "tree, len {len}, log2 {log2}");
            }
        }
    }
}
