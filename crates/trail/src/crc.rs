//! Checksums used by the trail.
//!
//! - [`crc32c()`] (Castagnoli) protects trail format v3. The `crc32c` crate
//!   uses the CPU's CRC instructions (SSE 4.2 on x86-64, the CRC extension
//!   on ARMv8) and falls back to software elsewhere.

/// CRC-32C (Castagnoli) of `data`: the checksum of trail format v3.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    ::crc32c::crc32c(data)
}

/// Continues a CRC-32C: `crc32c_append(crc32c(a), b) == crc32c(a ++ b)`.
/// Lets a frame be checked in chunks without holding it all in memory.
#[inline]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    ::crc32c::crc32c_append(crc, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_standard_vectors() {
        // Check values from the CRC catalogue (CRC-32/ISCSI) and RFC 3720 B.4.
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        assert_eq!(
            crc32c_append(crc32c(b"1234"), b"56789"),
            crc32c(b"123456789")
        );
    }
}
