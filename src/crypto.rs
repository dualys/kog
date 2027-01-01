//! Authenticated encryption of payloads, group by group, with XChaCha20-Poly1305.
//!
//! Each integrity group is sealed separately, with a fresh random 192-bit nonce. The seal of a
//! group is its nonce followed by its 16-byte tag. The associated data binds a group to its index
//! and to the number of groups in the payload. Groups therefore cannot be reordered, and a tail
//! cannot be dropped, without failing authentication. The key is 32 bytes supplied by the caller.

use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// Bytes stored per group: nonce, then tag.
pub const SEAL_LEN: usize = NONCE_LEN + TAG_LEN;

/// Number of groups of `group` bytes in a payload of `len` bytes.
pub fn group_count(len: usize, group: usize) -> usize {
    len.div_ceil(group)
}

fn cipher(key: &Key) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("key is KEY_LEN bytes")
}

fn associated_data(index: usize, count: usize) -> [u8; 16] {
    let mut ad = [0u8; 16];
    ad[..8].copy_from_slice(&(index as u64).to_le_bytes());
    ad[8..].copy_from_slice(&(count as u64).to_le_bytes());
    ad
}

/// Encrypts `plaintext` in groups of `group` bytes. Returns the ciphertext, which has the same
/// length, and one seal per group.
pub fn seal(key: &Key, plaintext: &[u8], group: usize) -> (Vec<u8>, Vec<u8>) {
    let cipher = cipher(key);
    let count = group_count(plaintext.len(), group);
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut seals = Vec::with_capacity(count * SEAL_LEN);
    for (index, chunk) in plaintext.chunks(group).enumerate() {
        let nonce = XNonce::generate();
        let ad = associated_data(index, count);
        // Encryption only fails for inputs far larger than any group, so this cannot fail.
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: chunk,
                    aad: &ad,
                },
            )
            .expect("group size is far below the AEAD limit");
        let (body, tag) = sealed.split_at(chunk.len());
        ciphertext.extend_from_slice(body);
        seals.extend_from_slice(&nonce);
        seals.extend_from_slice(tag);
    }
    (ciphertext, seals)
}

/// Decrypts and authenticates `ciphertext`. `seals` must hold one seal per group. On failure,
/// returns the index of the first group that did not authenticate.
pub fn open(key: &Key, ciphertext: &[u8], seals: &[u8], group: usize) -> Result<Vec<u8>, usize> {
    let cipher = cipher(key);
    let count = group_count(ciphertext.len(), group);
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (index, (chunk, seal)) in ciphertext
        .chunks(group)
        .zip(seals.as_chunks::<SEAL_LEN>().0.iter())
        .enumerate()
    {
        let (nonce, tag) = seal.split_at(NONCE_LEN);
        let mut msg = Vec::with_capacity(chunk.len() + TAG_LEN);
        msg.extend_from_slice(chunk);
        msg.extend_from_slice(tag);
        let ad = associated_data(index, count);
        let clear = cipher
            .decrypt(
                &XNonce::try_from(nonce).expect("nonce is NONCE_LEN bytes"),
                Payload {
                    msg: &msg,
                    aad: &ad,
                },
            )
            .map_err(|_| index)?;
        plaintext.extend_from_slice(&clear);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = [7u8; KEY_LEN];

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 253) as u8).collect()
    }

    #[test]
    fn roundtrip_over_several_group_counts() {
        for len in [0usize, 1, 1023, 1024, 1025, 5000] {
            let plain = sample(len);
            let (ct, seals) = seal(&KEY, &plain, 1024);
            assert_eq!(ct.len(), plain.len());
            assert_eq!(seals.len(), group_count(len, 1024) * SEAL_LEN);
            assert_eq!(open(&KEY, &ct, &seals, 1024).unwrap(), plain, "len {len}");
        }
    }

    #[test]
    fn seals_use_fresh_nonces() {
        let plain = sample(2048);
        let (_, a) = seal(&KEY, &plain, 1024);
        let (_, b) = seal(&KEY, &plain, 1024);
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_fails_on_the_first_group() {
        let (ct, seals) = seal(&KEY, &sample(3000), 1024);
        assert_eq!(open(&[9u8; KEY_LEN], &ct, &seals, 1024), Err(0));
    }

    #[test]
    fn reordered_groups_fail_authentication() {
        let (mut ct, mut seals) = seal(&KEY, &sample(2048), 1024);
        let (first, second) = ct.split_at_mut(1024);
        first.swap_with_slice(second);
        let (s0, s1) = seals.split_at_mut(SEAL_LEN);
        s0.swap_with_slice(&mut s1[..SEAL_LEN]);
        assert!(open(&KEY, &ct, &seals, 1024).is_err());
    }

    #[test]
    fn dropping_the_last_group_fails_authentication() {
        let (ct, seals) = seal(&KEY, &sample(3000), 1024);
        let short_ct = &ct[..2048];
        let short_seals = &seals[..2 * SEAL_LEN];
        assert!(open(&KEY, short_ct, short_seals, 1024).is_err());
    }
}
