//! Segment files and their 64-byte header (trail format v3, spec §4 and §4.1).
//!
//! Every v3 segment starts with this header. It says which format the file
//! is in (so records need no magic bytes of their own), which trail it
//! belongs to, and where it sits in that trail.

use std::fmt;

use crate::crc::crc32c;
use crate::error::{Result, TrailError};

/// First 8 bytes of every v3 segment file.
pub const SEGMENT_MAGIC: [u8; 8] = *b"CHGTRAIL";

/// The trail format version this build reads and writes.
pub const FORMAT_VERSION: u16 = 3;

/// Size of the segment header, and therefore the offset of the first record.
pub const SEGMENT_HEADER_LEN: usize = 64;

const SEGMENT_FILE_PREFIX: &str = "seg_";
const SEGMENT_FILE_EXT: &str = ".ctrl";

/// Identifies one trail. Generated randomly when a trail is created and
/// copied into every segment, the watermark file and every consumer cursor,
/// so files from different trails can never be mixed up.
///
/// It is a random (version 4) UUID, displayed in the usual
/// `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx` form.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrailId([u8; 16]);

impl TrailId {
    /// A new random id.
    pub fn random() -> Self {
        let mut bytes: [u8; 16] = rand::random();
        bytes[6] = (bytes[6] & 0x0F) | 0x40; // version 4: random
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // RFC 4122 variant
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for TrailId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for TrailId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrailId({self})")
    }
}

/// The fields of a segment header (spec §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    pub trail_id: TrailId,
    pub segment_id: u64,
    /// LSN of the first record in the segment.
    pub first_lsn: u64,
    /// Unix milliseconds when the segment was created.
    pub created_at_ms: u64,
}

impl SegmentHeader {
    /// The 64 header bytes, laid out exactly as in spec §4.1.
    pub fn encode(&self) -> [u8; SEGMENT_HEADER_LEN] {
        let mut b = [0u8; SEGMENT_HEADER_LEN];
        b[0..8].copy_from_slice(&SEGMENT_MAGIC);
        b[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[10..12].copy_from_slice(&(SEGMENT_HEADER_LEN as u16).to_le_bytes());
        // 12..16 flags = 0
        b[16..32].copy_from_slice(self.trail_id.as_bytes());
        b[32..40].copy_from_slice(&self.segment_id.to_le_bytes());
        b[40..48].copy_from_slice(&self.first_lsn.to_le_bytes());
        b[48..56].copy_from_slice(&self.created_at_ms.to_le_bytes());
        // 56..60 reserved = 0
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// Parses and validates a header from the first bytes of a segment.
    ///
    /// The checks run in a deliberate order:
    /// 1. magic, so a file that isn't a v3 segment at all says so;
    /// 2. version and header length *before* the CRC, because a future
    ///    version may lay out (and checksum) its header differently. A
    ///    damaged version field therefore reports `Incompatible`, which is
    ///    the safe direction: incompatible data is never truncated;
    /// 3. the CRC;
    /// 4. flags and reserved bytes, which a newer writer may have set.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SEGMENT_HEADER_LEN {
            return Err(TrailError::Corrupt(format!(
                "segment header is truncated: {} of {SEGMENT_HEADER_LEN} bytes",
                bytes.len()
            )));
        }
        let b = &bytes[..SEGMENT_HEADER_LEN];
        if b[0..8] != SEGMENT_MAGIC {
            return Err(TrailError::Corrupt(format!(
                "not a changetrail segment: magic {:02X?}, expected \"CHGTRAIL\"",
                &b[0..8]
            )));
        }
        let version = u16::from_le_bytes([b[8], b[9]]);
        if version != FORMAT_VERSION {
            return Err(TrailError::Incompatible(format!(
                "segment is trail format v{version}; this build reads v{FORMAT_VERSION}"
            )));
        }
        let header_len = u16::from_le_bytes([b[10], b[11]]);
        if usize::from(header_len) != SEGMENT_HEADER_LEN {
            return Err(TrailError::Incompatible(format!(
                "segment header length is {header_len}; v{FORMAT_VERSION} uses {SEGMENT_HEADER_LEN}"
            )));
        }
        let stored_crc = u32::from_le_bytes(b[60..64].try_into().expect("4 bytes"));
        let actual_crc = crc32c(&b[..60]);
        if stored_crc != actual_crc {
            return Err(TrailError::Corrupt(format!(
                "segment header CRC32C mismatch: stored 0x{stored_crc:08X}, computed 0x{actual_crc:08X}"
            )));
        }
        if b[12..16] != [0; 4] || b[56..60] != [0; 4] {
            return Err(TrailError::Incompatible(
                "segment header has flags or reserved bytes set that this build doesn't know"
                    .into(),
            ));
        }
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"));
        Ok(Self {
            trail_id: TrailId::from_bytes(b[16..32].try_into().expect("16 bytes")),
            segment_id: u64_at(32),
            first_lsn: u64_at(40),
            created_at_ms: u64_at(48),
        })
    }
}

/// File name of a v3 segment: `seg_0000000001.ctrl`.
///
/// Ten digits keep names sorting in numeric order up to 9,999,999,999
/// segments; beyond that the name simply gets longer.
pub fn segment_file_name(segment_id: u64) -> String {
    format!("{SEGMENT_FILE_PREFIX}{segment_id:010}{SEGMENT_FILE_EXT}")
}

/// The segment id in a v3 segment file name, or `None` if `name` isn't one.
///
/// Strict on purpose: `u64::from_str` alone would also accept `"+5"`, so a
/// stray `seg_+5.ctrl` would be treated as segment 5.
pub fn parse_segment_file_name(name: &str) -> Option<u64> {
    let digits = name
        .strip_prefix(SEGMENT_FILE_PREFIX)?
        .strip_suffix(SEGMENT_FILE_EXT)?;
    if digits.len() < 10 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SegmentHeader {
        SegmentHeader {
            trail_id: TrailId::from_bytes([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF,
            ]),
            segment_id: 7,
            first_lsn: 0x0102_0304_0506_0708,
            created_at_ms: 1_766_534_400_000,
        }
    }

    #[test]
    fn layout_matches_the_spec() {
        let b = sample().encode();
        assert_eq!(&b[0..8], b"CHGTRAIL");
        assert_eq!(&b[8..10], &[3, 0], "version");
        assert_eq!(&b[10..12], &[64, 0], "header length");
        assert_eq!(&b[12..16], &[0; 4], "flags");
        assert_eq!(&b[16..32], sample().trail_id.as_bytes());
        assert_eq!(&b[32..40], &[7, 0, 0, 0, 0, 0, 0, 0], "segment id");
        assert_eq!(
            &b[40..48],
            &[8, 7, 6, 5, 4, 3, 2, 1],
            "first LSN, little-endian"
        );
        assert_eq!(&b[48..56], &1_766_534_400_000u64.to_le_bytes());
        assert_eq!(&b[56..60], &[0; 4], "reserved");
        assert_eq!(&b[60..64], &crc32c(&b[..60]).to_le_bytes());
    }

    #[test]
    fn round_trips() {
        assert_eq!(SegmentHeader::decode(&sample().encode()).unwrap(), sample());
    }

    #[test]
    fn decode_ignores_bytes_after_the_header() {
        let mut bytes = sample().encode().to_vec();
        bytes.extend_from_slice(b"first record...");
        assert_eq!(SegmentHeader::decode(&bytes).unwrap(), sample());
    }

    #[test]
    fn truncated_header_is_corrupt() {
        let b = sample().encode();
        let err = SegmentHeader::decode(&b[..63]).unwrap_err();
        assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    }

    #[test]
    fn wrong_magic_is_corrupt() {
        // e.g. a CDC2 record at the start of an old trail_000001.dat
        let mut b = sample().encode();
        b[0..4].copy_from_slice(b"CDC2");
        let err = SegmentHeader::decode(&b).unwrap_err();
        assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
        assert!(
            err.to_string().contains("not a changetrail segment"),
            "{err}"
        );
    }

    #[test]
    fn other_version_is_incompatible_even_though_crc_now_mismatches() {
        let mut b = sample().encode();
        b[8] = 4;
        let err = SegmentHeader::decode(&b).unwrap_err();
        assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
        assert!(err.to_string().contains("v4"), "{err}");
    }

    #[test]
    fn any_flipped_bit_after_the_version_is_detected() {
        let good = sample().encode();
        for byte in 12..SEGMENT_HEADER_LEN {
            for bit in 0..8 {
                let mut b = good;
                b[byte] ^= 1 << bit;
                assert!(
                    SegmentHeader::decode(&b).is_err(),
                    "flip at byte {byte} bit {bit} went unnoticed"
                );
            }
        }
    }

    #[test]
    fn unknown_flags_with_valid_crc_are_incompatible() {
        let mut b = sample().encode();
        b[12] = 1;
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        let err = SegmentHeader::decode(&b).unwrap_err();
        assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
    }

    #[test]
    fn trail_id_is_a_random_v4_uuid() {
        let a = TrailId::random();
        let b = TrailId::random();
        assert_ne!(a, b);
        let text = a.to_string();
        assert_eq!(text.len(), 36);
        let groups: Vec<&str> = text.split('-').collect();
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(groups[2].starts_with('4'), "{text}");
        assert!(
            matches!(groups[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
            "{text}"
        );
    }

    #[test]
    fn trail_id_display_is_hyphenated_lowercase_hex() {
        assert_eq!(
            sample().trail_id.to_string(),
            "00112233-4455-4677-8899-aabbccddeeff"
        );
    }

    #[test]
    fn segment_file_names() {
        assert_eq!(segment_file_name(1), "seg_0000000001.ctrl");
        assert_eq!(segment_file_name(12_345_678_901), "seg_12345678901.ctrl");
        for id in [0, 1, 42, 9_999_999_999, 12_345_678_901, u64::MAX] {
            assert_eq!(parse_segment_file_name(&segment_file_name(id)), Some(id));
        }
        for bad in [
            "seg_1.ctrl",
            "seg_+000000005.ctrl",
            "seg_000000000a.ctrl",
            "seg_0000000001.dat",
            "trail_000001.dat",
            "seg_99999999999999999999.ctrl", // over u64::MAX
        ] {
            assert_eq!(parse_segment_file_name(bad), None, "{bad}");
        }
    }
}
