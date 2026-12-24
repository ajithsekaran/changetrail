//! Checksums used by the trail.
//!
//! - [`crc32c()`] (Castagnoli) protects trail format v3. The `crc32c` crate
//!   uses the CPU's CRC instructions (SSE 4.2 on x86-64, the CRC extension
//!   on ARMv8) and falls back to software elsewhere.
//! - [`crc32()`] (IEEE 802.3) protects the old CDC2 records. It stays only
//!   until v3 replaces CDC2, because changing it would silently make
//!   existing CDC2 files unreadable.

/// Precomputed 256-word table for standard IEEE 802.3 CRC32 polynomial (0xEDB88320).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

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

/// Computes the standard IEEE 802.3 CRC32 checksum over the provided byte slice.
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_standard_vectors() {
        assert_eq!(crc32(b""), 0x00000000);
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
        assert_eq!(crc32(b"CDC1 Hello World"), 0x751C2A81);
    }

    #[test]
    fn crc32c_standard_vectors() {
        // Check values from the CRC catalogue (CRC-32/ISCSI) and RFC 3720 B.4.
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        // A different polynomial from CRC-32 (IEEE), so the two never agree by design.
        assert_ne!(crc32c(b"123456789"), crc32(b"123456789"));
        assert_eq!(
            crc32c_append(crc32c(b"1234"), b"56789"),
            crc32c(b"123456789")
        );
    }
}
