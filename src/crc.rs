//! CRC-32C (Castagnoli) checksum.

/// Computes the CRC-32C (Castagnoli) checksum of `data`.
///
/// Bitwise implementation with no lookup table, usable in `const` contexts.
#[inline]
pub const fn crc32c_compute(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}
