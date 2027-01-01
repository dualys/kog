//! Reed-Solomon erasure code, 6 data shards and 2 parity shards over GF(2^8).
//!
//! A payload is split into 6 data shards of equal length (the last one is zero-padded), and 2
//! parity shards are computed from them. Any 2 of the 8 shards can be lost and recovered. The code
//! is systematic: data shards are stored unchanged, so a healthy read needs no parity.
//!
//! The code repairs lost shards. It does not authenticate data: whoever controls shards can forge
//! them. Integrity is the job of the BLAKE3 tree in `integrity`.

/// Data shards per stripe.
pub const DATA_SHARDS: usize = 6;
/// Parity shards per stripe.
pub const PARITY_SHARDS: usize = 2;
/// Total shards per stripe.
pub const TOTAL_SHARDS: usize = DATA_SHARDS + PARITY_SHARDS;

/// Field polynomial x^8 + x^4 + x^3 + x^2 + 1, with generator 2.
const POLY: u16 = 0x11D;

const fn exp_log_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    let mut i = 255;
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = exp_log_tables();

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let (exp, log) = &TABLES;
    exp[log[a as usize] as usize + log[b as usize] as usize]
}

/// Inverse of a non-zero element.
fn inv(a: u8) -> u8 {
    let (exp, log) = &TABLES;
    exp[255 - log[a as usize] as usize]
}

fn pow(x: u8, e: usize) -> u8 {
    (0..e).fold(1, |acc, _| mul(acc, x))
}

/// Inverse of a square matrix over GF(2^8), or `None` if it is singular.
fn invert(mut m: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = m.len();
    let mut id: Vec<Vec<u8>> = (0..n)
        .map(|i| (0..n).map(|j| u8::from(i == j)).collect())
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| m[r][col] != 0)?;
        m.swap(col, pivot);
        id.swap(col, pivot);
        let scale = inv(m[col][col]);
        for v in m[col].iter_mut().chain(id[col].iter_mut()) {
            *v = mul(*v, scale);
        }
        let (prow, irow) = (m[col].clone(), id[col].clone());
        for r in (0..n).filter(|&r| r != col) {
            let factor = m[r][col];
            if factor != 0 {
                for j in 0..n {
                    m[r][j] ^= mul(factor, prow[j]);
                    id[r][j] ^= mul(factor, irow[j]);
                }
            }
        }
    }
    Some(id)
}

/// Systematic generator matrix: row `i` gives shard `i` as a combination of the data shards.
/// The top `DATA_SHARDS` rows are the identity. Any `DATA_SHARDS` rows are invertible.
fn generator() -> Vec<Vec<u8>> {
    let vandermonde: Vec<Vec<u8>> = (0..TOTAL_SHARDS)
        .map(|r| (0..DATA_SHARDS).map(|c| pow(r as u8, c)).collect())
        .collect();
    let top: Vec<Vec<u8>> = vandermonde[..DATA_SHARDS].to_vec();
    let inv_top = invert(top).expect("Vandermonde rows with distinct points are invertible");
    vandermonde
        .iter()
        .map(|row| {
            (0..DATA_SHARDS)
                .map(|j| (0..DATA_SHARDS).fold(0, |acc, t| acc ^ mul(row[t], inv_top[t][j])))
                .collect()
        })
        .collect()
}

/// Length of each shard for a payload of `len` bytes, when every shard is a multiple of `align`
/// bytes. Each integrity group then lies inside a single shard. `align` must be at least 1.
pub fn shard_len(len: usize, align: usize) -> usize {
    let stripe = DATA_SHARDS * align;
    align * len.div_ceil(stripe)
}

fn split(data: &[u8], len: usize) -> Vec<Vec<u8>> {
    (0..DATA_SHARDS)
        .map(|j| {
            let mut shard = vec![0u8; len];
            let start = (j * len).min(data.len());
            let end = ((j + 1) * len).min(data.len());
            shard[..end - start].copy_from_slice(&data[start..end]);
            shard
        })
        .collect()
}

/// Parity shards of `data`: `PARITY_SHARDS` shards of `shard_len(data.len(), align)` bytes each,
/// concatenated.
pub fn encode(data: &[u8], align: usize) -> Vec<u8> {
    let len = shard_len(data.len(), align);
    let shards = split(data, len);
    let g = generator();
    let mut parity = vec![0u8; PARITY_SHARDS * len];
    for p in 0..PARITY_SHARDS {
        let out = &mut parity[p * len..(p + 1) * len];
        let row = &g[DATA_SHARDS + p];
        for (j, shard) in shards.iter().enumerate() {
            for (o, &s) in out.iter_mut().zip(shard) {
                *o ^= mul(row[j], s);
            }
        }
    }
    parity
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureError {
    /// The slice does not hold `TOTAL_SHARDS` entries.
    ShardCount(usize),
    /// Present shards do not all have the same length.
    ShardLength,
    /// Fewer than `DATA_SHARDS` shards are present.
    TooFewShards { present: usize },
}

impl std::fmt::Display for ErasureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShardCount(n) => write!(f, "expected {TOTAL_SHARDS} shards, got {n}"),
            Self::ShardLength => write!(f, "shards have different lengths"),
            Self::TooFewShards { present } => write!(
                f,
                "{present} shards present, at least {DATA_SHARDS} are needed"
            ),
        }
    }
}

impl std::error::Error for ErasureError {}

/// Fills the missing entries of `shards`. Entries 0 to 5 are data shards, 6 and 7 are parity.
/// Works when at most `PARITY_SHARDS` entries are `None`.
pub fn reconstruct(shards: &mut [Option<Vec<u8>>]) -> Result<(), ErasureError> {
    if shards.len() != TOTAL_SHARDS {
        return Err(ErasureError::ShardCount(shards.len()));
    }
    let present: Vec<usize> = (0..TOTAL_SHARDS).filter(|&i| shards[i].is_some()).collect();
    if present.len() == TOTAL_SHARDS {
        return Ok(());
    }
    if present.len() < DATA_SHARDS {
        return Err(ErasureError::TooFewShards {
            present: present.len(),
        });
    }
    let len = shards[present[0]].as_ref().map_or(0, Vec::len);
    if present
        .iter()
        .any(|&i| shards[i].as_ref().map_or(0, Vec::len) != len)
    {
        return Err(ErasureError::ShardLength);
    }

    let g = generator();
    let chosen = &present[..DATA_SHARDS];
    let sub: Vec<Vec<u8>> = chosen.iter().map(|&i| g[i].clone()).collect();
    let inv_sub = invert(sub).expect("any DATA_SHARDS rows of the generator are invertible");

    let mut data = vec![vec![0u8; len]; DATA_SHARDS];
    for (j, out) in data.iter_mut().enumerate() {
        for (t, &i) in chosen.iter().enumerate() {
            let c = inv_sub[j][t];
            if let Some(src) = &shards[i] {
                for (o, &s) in out.iter_mut().zip(src) {
                    *o ^= mul(c, s);
                }
            }
        }
    }
    for (j, shard) in data.iter().enumerate() {
        if shards[j].is_none() {
            shards[j] = Some(shard.clone());
        }
    }
    for p in 0..PARITY_SHARDS {
        let idx = DATA_SHARDS + p;
        if shards[idx].is_none() {
            let mut out = vec![0u8; len];
            for (j, shard) in data.iter().enumerate() {
                for (o, &s) in out.iter_mut().zip(shard) {
                    *o ^= mul(g[idx][j], s);
                }
            }
            shards[idx] = Some(out);
        }
    }
    Ok(())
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

    fn all_shards(data: &[u8], align: usize) -> Vec<Vec<u8>> {
        let len = shard_len(data.len(), align);
        let mut shards = split(data, len);
        let parity = encode(data, align);
        shards.push(parity[..len].to_vec());
        shards.push(parity[len..].to_vec());
        shards
    }

    #[test]
    fn field_inverse_and_generator_are_consistent() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
        let g = generator();
        for (i, row) in g.iter().take(DATA_SHARDS).enumerate() {
            let expected: Vec<u8> = (0..DATA_SHARDS).map(|j| u8::from(i == j)).collect();
            assert_eq!(row, &expected);
        }
    }

    #[test]
    fn recovers_any_one_or_two_lost_shards() {
        for align in [1usize, 16] {
            for len in [0usize, 1, 5, 6, 7, 100, 1000] {
                let data = pseudo_random(len, len as u64 + 3);
                let original = all_shards(&data, align);
                for a in 0..TOTAL_SHARDS {
                    for b in a..TOTAL_SHARDS {
                        let mut shards: Vec<Option<Vec<u8>>> =
                            original.iter().cloned().map(Some).collect();
                        shards[a] = None;
                        shards[b] = None;
                        reconstruct(&mut shards).unwrap();
                        for (i, shard) in shards.iter().enumerate() {
                            assert_eq!(
                                shard.as_deref(),
                                Some(original[i].as_slice()),
                                "len {len} align {align} lost {a},{b}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn shards_are_multiples_of_the_alignment() {
        assert_eq!(shard_len(0, 16), 0);
        assert_eq!(shard_len(1, 16), 16);
        assert_eq!(shard_len(96, 16), 16);
        assert_eq!(shard_len(97, 16), 32);
        assert_eq!(shard_len(1000, 1), 167);
    }

    #[test]
    fn three_lost_shards_cannot_be_recovered() {
        let original = all_shards(&pseudo_random(300, 1), 1);
        let mut shards: Vec<Option<Vec<u8>>> = original.into_iter().map(Some).collect();
        shards[0] = None;
        shards[3] = None;
        shards[7] = None;
        assert_eq!(
            reconstruct(&mut shards),
            Err(ErasureError::TooFewShards { present: 5 })
        );
    }

    #[test]
    fn rejects_bad_shard_count_and_lengths() {
        let mut short: Vec<Option<Vec<u8>>> = vec![Some(vec![0]); 3];
        assert_eq!(reconstruct(&mut short), Err(ErasureError::ShardCount(3)));

        let mut uneven: Vec<Option<Vec<u8>>> = vec![Some(vec![0; 4]); TOTAL_SHARDS];
        uneven[0] = None;
        uneven[1] = Some(vec![0; 2]);
        assert_eq!(reconstruct(&mut uneven), Err(ErasureError::ShardLength));
    }
}
