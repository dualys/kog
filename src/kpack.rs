//! KPACK recipes: a byte string rebuilt from a deterministic chain of opcodes.
//!
//! A recipe is a `u64` logical length, then opcodes until the end of the recipe. Integers are
//! little-endian. Decoding checks every bound, and the output must end at exactly the logical
//! length. The layout is defined here, since the design note names the opcodes without encodings.
//!
//! | Opcode | Name | Operands | Output |
//! |---|---|---|---|
//! | `0x00` | LIT | `len u32`, `len` bytes | the literal bytes |
//! | `0x01` | RLE | `len u32`, `byte u8` | `len` copies of `byte` |
//! | `0x02` | DICT | `offset u32`, `len u32` | `dict[offset..offset+len]` |
//! | `0x03` | DELTA | `distance u32`, `len u32` | `len` bytes copied from `distance` bytes back in the output, overlap allowed |
//! | `0x04` | SEED | `key [u8; 32]`, `len u32`, `count u32`, `count × (pos u32, value u8)` | `len` bytes of BLAKE3 XOF keystream under `key`, with the given bytes replaced |
//! | `0x05` | XOR | `offset u32`, `len u32`, `len` mask bytes | `dict[offset..offset+len]` XOR the mask |
//!
//! `0x06` (RS) is reserved and rejected. Parity is stored by the container in `SECTION_PARITY`,
//! not inside recipes. SEED uses BLAKE3 rather than ChaCha20, because BLAKE3 is already a
//! dependency. Both choices are decisions recorded in docs/KOG3.md.
//!
//! The encoder emits LIT, RLE and DELTA. It uses no dictionary, so DICT and XOR only appear in
//! recipes built by hand, with a dictionary supplied to `decode`.

use std::fmt;

const OP_LIT: u8 = 0x00;
const OP_RLE: u8 = 0x01;
const OP_DICT: u8 = 0x02;
const OP_DELTA: u8 = 0x03;
const OP_SEED: u8 = 0x04;
const OP_XOR: u8 = 0x05;
const OP_RS: u8 = 0x06;

/// Shortest run worth an RLE opcode. Shorter runs cost more than they save.
const MIN_RUN: usize = 16;
/// Shortest match worth a DELTA opcode.
const MIN_MATCH: usize = 8;
/// Largest output a recipe may declare. A recipe is small, but each opcode can expand to a lot,
/// so the declared length is capped before anything is allocated.
pub const MAX_OUTPUT: usize = 1 << 30;
/// Largest output reserved up front. Larger outputs grow as they are decoded.
const MAX_PREALLOC: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KpackError {
    Truncated,
    UnknownOpcode(u8),
    /// An opcode the format reserves but does not decode (RS).
    Reserved(u8),
    /// The declared logical length exceeds `MAX_OUTPUT`.
    TooLarge,
    /// Output would pass the logical length declared in the header.
    Overflow,
    /// A DELTA distance is zero or points before the start of the output.
    BadDistance,
    /// A DICT or XOR range lies outside the dictionary.
    DictRange,
    /// A SEED correction lies outside its run.
    BadCorrection,
    /// The output ended at a length other than the declared one.
    LengthMismatch,
}

impl fmt::Display for KpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "recipe is truncated"),
            Self::UnknownOpcode(op) => write!(f, "unknown recipe opcode {op:#04x}"),
            Self::Reserved(op) => write!(f, "recipe opcode {op:#04x} is reserved"),
            Self::TooLarge => write!(
                f,
                "recipe declares an output larger than {MAX_OUTPUT} bytes"
            ),
            Self::Overflow => write!(f, "recipe output exceeds its logical length"),
            Self::BadDistance => write!(f, "recipe DELTA distance is out of range"),
            Self::DictRange => write!(f, "recipe dictionary range is out of bounds"),
            Self::BadCorrection => write!(f, "recipe SEED correction is out of range"),
            Self::LengthMismatch => write!(f, "recipe output does not match its logical length"),
        }
    }
}

impl std::error::Error for KpackError {}

/// Encodes `data` as a recipe with LIT, RLE and DELTA opcodes.
/// Bits of the match table. The table has a fixed size, so encoder memory does not grow with the
/// input.
const TABLE_BITS: u32 = 18;
const EMPTY_SLOT: u32 = u32::MAX;

fn table_slot(key: [u8; 4]) -> usize {
    (u32::from_le_bytes(key).wrapping_mul(0x9E37_79B1) >> (32 - TABLE_BITS)) as usize
}

/// Encodes `data` as a recipe with LIT, RLE and DELTA opcodes. `data` must hold at most
/// `MAX_OUTPUT` bytes, so every length fits in a `u32`. The container checks this before calling.
pub fn encode(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= MAX_OUTPUT);
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut literal_start = 0usize;
    let mut last_seen = vec![EMPTY_SLOT; 1 << TABLE_BITS];
    let mut i = 0usize;
    while i < data.len() {
        let run = run_length(data, i);
        if run >= MIN_RUN {
            flush_literal(&mut out, &data[literal_start..i]);
            out.push(OP_RLE);
            out.extend_from_slice(&(run as u32).to_le_bytes());
            out.push(data[i]);
            i += run;
            literal_start = i;
            continue;
        }
        if i + 4 <= data.len() {
            let key: [u8; 4] = data[i..i + 4].try_into().expect("four bytes");
            let slot = table_slot(key);
            let candidate = last_seen[slot];
            if candidate != EMPTY_SLOT {
                let candidate = candidate as usize;
                let len = common_prefix(&data[candidate..], &data[i..]);
                if len >= MIN_MATCH {
                    flush_literal(&mut out, &data[literal_start..i]);
                    out.push(OP_DELTA);
                    out.extend_from_slice(&((i - candidate) as u32).to_le_bytes());
                    out.extend_from_slice(&(len as u32).to_le_bytes());
                    for j in i..i + len {
                        if j + 4 <= data.len() {
                            let key: [u8; 4] = data[j..j + 4].try_into().expect("four bytes");
                            last_seen[table_slot(key)] = j as u32;
                        }
                    }
                    i += len;
                    literal_start = i;
                    continue;
                }
            }
            last_seen[slot] = i as u32;
        }
        i += 1;
    }
    flush_literal(&mut out, &data[literal_start..]);
    out
}

/// Rebuilds the bytes of a recipe. `dict` is the reference dictionary for DICT and XOR.
pub fn decode(recipe: &[u8], dict: &[u8]) -> Result<Vec<u8>, KpackError> {
    let header = recipe.get(..8).ok_or(KpackError::Truncated)?;
    let logical = u64::from_le_bytes(header.try_into().expect("eight bytes"));
    let logical = usize::try_from(logical).map_err(|_| KpackError::TooLarge)?;
    if logical > MAX_OUTPUT {
        return Err(KpackError::TooLarge);
    }

    let mut out = Vec::with_capacity(logical.min(MAX_PREALLOC));
    let mut pos = 8usize;
    while pos < recipe.len() {
        let op = recipe[pos];
        pos += 1;
        match op {
            OP_LIT => {
                let len = take_u32(recipe, &mut pos)? as usize;
                let bytes = take(recipe, &mut pos, len)?;
                room(&out, len, logical)?;
                out.extend_from_slice(bytes);
            }
            OP_RLE => {
                let len = take_u32(recipe, &mut pos)? as usize;
                let byte = take(recipe, &mut pos, 1)?[0];
                room(&out, len, logical)?;
                out.resize(out.len() + len, byte);
            }
            OP_DICT => {
                let offset = take_u32(recipe, &mut pos)? as usize;
                let len = take_u32(recipe, &mut pos)? as usize;
                let bytes = dict_range(dict, offset, len)?;
                room(&out, len, logical)?;
                out.extend_from_slice(bytes);
            }
            OP_DELTA => {
                let distance = take_u32(recipe, &mut pos)? as usize;
                let len = take_u32(recipe, &mut pos)? as usize;
                if distance == 0 || distance > out.len() {
                    return Err(KpackError::BadDistance);
                }
                room(&out, len, logical)?;
                for _ in 0..len {
                    let byte = out[out.len() - distance];
                    out.push(byte);
                }
            }
            OP_SEED => {
                let key: [u8; 32] = take(recipe, &mut pos, 32)?.try_into().expect("32 bytes");
                let len = take_u32(recipe, &mut pos)? as usize;
                let count = take_u32(recipe, &mut pos)? as usize;
                room(&out, len, logical)?;
                let mut run = vec![0u8; len];
                blake3::Hasher::new_keyed(&key)
                    .finalize_xof()
                    .fill(&mut run);
                for _ in 0..count {
                    let at = take_u32(recipe, &mut pos)? as usize;
                    let value = take(recipe, &mut pos, 1)?[0];
                    *run.get_mut(at).ok_or(KpackError::BadCorrection)? = value;
                }
                out.extend_from_slice(&run);
            }
            OP_XOR => {
                let offset = take_u32(recipe, &mut pos)? as usize;
                let len = take_u32(recipe, &mut pos)? as usize;
                let mask = take(recipe, &mut pos, len)?;
                let bytes = dict_range(dict, offset, len)?;
                room(&out, len, logical)?;
                out.extend(bytes.iter().zip(mask).map(|(d, m)| d ^ m));
            }
            OP_RS => return Err(KpackError::Reserved(OP_RS)),
            other => return Err(KpackError::UnknownOpcode(other)),
        }
    }
    if out.len() != logical {
        return Err(KpackError::LengthMismatch);
    }
    Ok(out)
}

fn flush_literal(out: &mut Vec<u8>, literal: &[u8]) {
    if literal.is_empty() {
        return;
    }
    out.push(OP_LIT);
    out.extend_from_slice(&(literal.len() as u32).to_le_bytes());
    out.extend_from_slice(literal);
}

fn run_length(data: &[u8], start: usize) -> usize {
    let byte = data[start];
    data[start..].iter().take_while(|&&b| b == byte).count()
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn room(out: &[u8], len: usize, logical: usize) -> Result<(), KpackError> {
    if out.len().checked_add(len).is_none_or(|end| end > logical) {
        return Err(KpackError::Overflow);
    }
    Ok(())
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], KpackError> {
    let end = pos.checked_add(len).ok_or(KpackError::Truncated)?;
    let slice = bytes.get(*pos..end).ok_or(KpackError::Truncated)?;
    *pos = end;
    Ok(slice)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, KpackError> {
    let raw = take(bytes, pos, 4)?;
    Ok(u32::from_le_bytes(raw.try_into().expect("four bytes")))
}

fn dict_range(dict: &[u8], offset: usize, len: usize) -> Result<&[u8], KpackError> {
    let end = offset.checked_add(len).ok_or(KpackError::DictRange)?;
    dict.get(offset..end).ok_or(KpackError::DictRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(n: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog. "
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn roundtrip_for_several_kinds_of_input() {
        let mut runs = vec![0u8; 5000];
        runs.extend(b"abc");
        for data in [
            Vec::new(),
            b"x".to_vec(),
            text(10_000),
            runs,
            noise(3000, 9),
        ] {
            let recipe = encode(&data);
            assert_eq!(decode(&recipe, &[]).unwrap(), data, "len {}", data.len());
        }
    }

    #[test]
    fn repetitive_text_compresses() {
        let data = text(20_000);
        assert!(encode(&data).len() < data.len() / 10);
    }

    #[test]
    fn seed_op_matches_the_keystream_with_corrections() {
        let key = [5u8; 32];
        let mut expected = vec![0u8; 64];
        blake3::Hasher::new_keyed(&key)
            .finalize_xof()
            .fill(&mut expected);
        expected[3] = 0xEE;

        let mut recipe = 64u64.to_le_bytes().to_vec();
        recipe.push(OP_SEED);
        recipe.extend_from_slice(&key);
        recipe.extend_from_slice(&64u32.to_le_bytes());
        recipe.extend_from_slice(&1u32.to_le_bytes());
        recipe.extend_from_slice(&3u32.to_le_bytes());
        recipe.push(0xEE);
        assert_eq!(decode(&recipe, &[]).unwrap(), expected);
    }

    #[test]
    fn dict_and_xor_ops_read_the_dictionary() {
        let dict = b"0123456789";
        let mut recipe = 4u64.to_le_bytes().to_vec();
        recipe.push(OP_DICT);
        recipe.extend_from_slice(&2u32.to_le_bytes());
        recipe.extend_from_slice(&2u32.to_le_bytes());
        recipe.push(OP_XOR);
        recipe.extend_from_slice(&0u32.to_le_bytes());
        recipe.extend_from_slice(&2u32.to_le_bytes());
        recipe.extend_from_slice(&[1, 1]);
        // dict[2..4] = "23", then dict[0..2] = "01" XOR 0x01 per byte = "10".
        assert_eq!(decode(&recipe, dict).unwrap(), b"2310");
        assert_eq!(decode(&recipe, b"01"), Err(KpackError::DictRange));
    }

    #[test]
    fn rejects_malformed_recipes() {
        let good = encode(&text(200));
        assert_eq!(decode(&good[..4], &[]), Err(KpackError::Truncated));
        assert_eq!(
            decode(&good[..good.len() - 1], &[]),
            Err(KpackError::Truncated)
        );

        let mut unknown = 1u64.to_le_bytes().to_vec();
        unknown.push(0x7F);
        assert_eq!(decode(&unknown, &[]), Err(KpackError::UnknownOpcode(0x7F)));

        let mut reserved = 1u64.to_le_bytes().to_vec();
        reserved.push(OP_RS);
        assert_eq!(decode(&reserved, &[]), Err(KpackError::Reserved(OP_RS)));

        let mut zero_distance = 4u64.to_le_bytes().to_vec();
        zero_distance.push(OP_DELTA);
        zero_distance.extend_from_slice(&0u32.to_le_bytes());
        zero_distance.extend_from_slice(&4u32.to_le_bytes());
        assert_eq!(decode(&zero_distance, &[]), Err(KpackError::BadDistance));

        let mut too_long = 2u64.to_le_bytes().to_vec();
        too_long.push(OP_RLE);
        too_long.extend_from_slice(&5u32.to_le_bytes());
        too_long.push(1);
        assert_eq!(decode(&too_long, &[]), Err(KpackError::Overflow));

        let mut short = 9u64.to_le_bytes().to_vec();
        short.push(OP_RLE);
        short.extend_from_slice(&5u32.to_le_bytes());
        short.push(1);
        assert_eq!(decode(&short, &[]), Err(KpackError::LengthMismatch));
    }

    #[test]
    fn rejects_a_declared_length_beyond_the_cap() {
        // The fuzzer found a 14-byte recipe declaring 2.2e17 bytes, then an RLE opcode.
        let mut huge = (MAX_OUTPUT as u64 + 1).to_le_bytes().to_vec();
        huge.push(OP_RLE);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        huge.push(0);
        assert_eq!(decode(&huge, &[]), Err(KpackError::TooLarge));
    }

    #[test]
    fn every_truncation_of_a_recipe_is_rejected_without_panic() {
        let recipe = encode(&[vec![1u8; 300], text(400)].concat());
        for len in 0..recipe.len() {
            assert!(decode(&recipe[..len], &[]).is_err(), "prefix {len}");
        }
    }
}
