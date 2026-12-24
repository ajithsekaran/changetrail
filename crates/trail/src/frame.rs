//! The v3 record frame (spec §4.2): the envelope around every record body.
//!
//! ```text
//! offset 0   4  body length N
//!        4   1  record type
//!        5   1  flags (bit 0: END_OF_UNIT; other bits 0)
//!        6   2  reserved (0)
//!        8   8  LSN
//!       16   N  body
//!     16+N   4  CRC32C of bytes 0 .. 16+N
//! ```
//!
//! The frame knows nothing about what a body means; record types are
//! interpreted one layer up. Its job is to say, for a run of bytes, whether
//! it holds a complete frame whose checksum matches, an incomplete one, or
//! something broken, and whether a frame closes an atomic unit.

use crate::crc::crc32c;
use crate::error::{Result, TrailError};

/// Bytes before the body.
pub const FRAME_HEADER_LEN: usize = 16;
/// Bytes after the body (the CRC32C).
pub const FRAME_CRC_LEN: usize = 4;
/// Total framing cost per record.
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + FRAME_CRC_LEN;

/// Largest body a frame may carry: 1 GiB (MySQL's largest possible row
/// event) plus 1 MiB for the record fields around it (design D2).
pub const MAX_BODY_LEN: usize = (1 << 30) + (1 << 20);

/// Flag: this frame is the last one of an atomic unit (a transaction, a
/// `Position` record, a segment preamble...). The writer appends whole
/// units only, and recovery cuts the trail back to the end of the last
/// frame carrying this flag (design D3).
pub const FLAG_END_OF_UNIT: u8 = 0x01;

/// Every flag this build understands.
const KNOWN_FLAGS: u8 = FLAG_END_OF_UNIT;

/// The fixed 16 bytes at the start of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub body_len: usize,
    pub record_type: u8,
    pub flags: u8,
    reserved: [u8; 2],
    pub lsn: u64,
}

impl FrameHeader {
    /// Reads the header fields. Fails only on a length no valid frame can
    /// have; flags are checked separately by [`check_known`](Self::check_known)
    /// once the CRC has passed.
    pub fn parse(b: &[u8; FRAME_HEADER_LEN]) -> Result<Self> {
        let body_len = u32::from_le_bytes(b[0..4].try_into().expect("4 bytes")) as usize;
        if body_len > MAX_BODY_LEN {
            return Err(TrailError::Corrupt(format!(
                "frame length {body_len} exceeds the {MAX_BODY_LEN}-byte maximum"
            )));
        }
        Ok(Self {
            body_len,
            record_type: b[4],
            flags: b[5],
            reserved: [b[6], b[7]],
            lsn: u64::from_le_bytes(b[8..16].try_into().expect("8 bytes")),
        })
    }

    /// Size of the whole frame on disk.
    pub fn frame_len(&self) -> usize {
        FRAME_OVERHEAD + self.body_len
    }

    pub fn ends_unit(&self) -> bool {
        self.flags & FLAG_END_OF_UNIT != 0
    }

    /// After the CRC has matched: rejects flag or reserved bits this build
    /// doesn't know. The bytes are intact, so that means "written by a newer
    /// version" (`Incompatible`), not damage.
    pub fn check_known(&self) -> Result<()> {
        if self.flags & !KNOWN_FLAGS != 0 || self.reserved != [0, 0] {
            return Err(TrailError::Incompatible(format!(
                "frame at LSN {} has flags 0x{:02X} / reserved {:02X?} set that this build doesn't know",
                self.lsn, self.flags, self.reserved
            )));
        }
        Ok(())
    }
}

/// A complete, checksum-verified frame, borrowing its body from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub record_type: u8,
    pub flags: u8,
    pub lsn: u64,
    pub body: &'a [u8],
}

impl Frame<'_> {
    pub fn ends_unit(&self) -> bool {
        self.flags & FLAG_END_OF_UNIT != 0
    }
}

/// Result of looking for a frame at the start of a buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A whole frame; it occupies the first `len` bytes of the buffer.
    Complete { frame: Frame<'a>, len: usize },
    /// The buffer ends before the frame does. `needed` is the total frame
    /// size if the length field has been read, or the header size if not.
    ///
    /// Whether that is "wait for more" or "corrupt" depends on the caller:
    /// at the live end of the trail it's normal; inside the durable
    /// watermark (design D5) it means damage.
    Incomplete { needed: usize },
}

/// Marks where a frame begins in an output buffer while its body is being
/// encoded straight into the same buffer.
///
/// Encoding the body in place avoids copying it (it can be a 1 GiB blob),
/// and the LSN is written only by [`finish`](Self::finish), after the body
/// is known to be valid, so a rejected record never uses up an LSN
/// (defect B8).
#[must_use = "a started frame must be finished or abandoned"]
#[derive(Debug)]
pub struct FrameStart {
    start: usize,
}

impl FrameStart {
    /// Reserves space for a frame header at the end of `out`. Encode the
    /// body by appending to `out`, then call [`finish`](Self::finish).
    pub fn begin(out: &mut Vec<u8>) -> Self {
        let start = out.len();
        out.resize(start + FRAME_HEADER_LEN, 0);
        Self { start }
    }

    /// Fills in the header and appends the CRC. If the body is too large,
    /// `out` is restored to how it was before [`begin`](Self::begin) and an
    /// error is returned.
    pub fn finish(self, out: &mut Vec<u8>, record_type: u8, flags: u8, lsn: u64) -> Result<()> {
        self.finish_with_limit(out, record_type, flags, lsn, MAX_BODY_LEN)
    }

    /// Drops a started frame, e.g. because encoding its body failed.
    pub fn abandon(self, out: &mut Vec<u8>) {
        out.truncate(self.start);
    }

    fn finish_with_limit(
        self,
        out: &mut Vec<u8>,
        record_type: u8,
        flags: u8,
        lsn: u64,
        max_body: usize,
    ) -> Result<()> {
        debug_assert_eq!(flags & !KNOWN_FLAGS, 0, "unknown frame flags");
        let s = self.start;
        let body_len = out
            .len()
            .checked_sub(s + FRAME_HEADER_LEN)
            .expect("output buffer shrank below a started frame");
        if body_len > max_body {
            out.truncate(s);
            return Err(TrailError::Storage(format!(
                "record body of {body_len} bytes exceeds the {max_body}-byte limit"
            )));
        }
        // MAX_BODY_LEN < 4 GiB, so this always fits.
        let len = u32::try_from(body_len).expect("body length fits in u32");
        out[s..s + 4].copy_from_slice(&len.to_le_bytes());
        out[s + 4] = record_type;
        out[s + 5] = flags;
        out[s + 6..s + 8].copy_from_slice(&[0, 0]); // reserved
        out[s + 8..s + 16].copy_from_slice(&lsn.to_le_bytes());
        let crc = crc32c(&out[s..]);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(())
    }
}

/// Encodes a frame around an already-encoded body.
pub fn encode(out: &mut Vec<u8>, record_type: u8, flags: u8, lsn: u64, body: &[u8]) -> Result<()> {
    let frame = FrameStart::begin(out);
    out.extend_from_slice(body);
    frame.finish(out, record_type, flags, lsn)
}

/// Looks for one frame at the start of `buf`. Never allocates.
///
/// - `Ok(Complete)`: a whole frame with a matching checksum;
/// - `Ok(Incomplete)`: `buf` ends before the frame does;
/// - `Err(Corrupt)`: a length no valid frame can have, or a checksum
///   mismatch;
/// - `Err(Incompatible)`: checksum fine, but flag or reserved bits set that
///   this build doesn't know (written by a newer version).
pub fn decode(buf: &[u8]) -> Result<Decoded<'_>> {
    let Some(head_bytes) = buf.first_chunk::<FRAME_HEADER_LEN>() else {
        return Ok(Decoded::Incomplete {
            needed: FRAME_HEADER_LEN,
        });
    };
    let header = FrameHeader::parse(head_bytes)?;
    let total = header.frame_len();
    if buf.len() < total {
        return Ok(Decoded::Incomplete { needed: total });
    }
    let crc_at = FRAME_HEADER_LEN + header.body_len;
    let stored = u32::from_le_bytes(buf[crc_at..total].try_into().expect("4 bytes"));
    let actual = crc32c(&buf[..crc_at]);
    if stored != actual {
        return Err(TrailError::Corrupt(format!(
            "frame CRC32C mismatch: stored 0x{stored:08X}, computed 0x{actual:08X}"
        )));
    }
    header.check_known()?;
    Ok(Decoded::Complete {
        frame: Frame {
            record_type: header.record_type,
            flags: header.flags,
            lsn: header.lsn,
            body: &buf[FRAME_HEADER_LEN..crc_at],
        },
        len: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(record_type: u8, lsn: u64, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(&mut out, record_type, 0, lsn, body).unwrap();
        out
    }

    #[test]
    fn layout_matches_the_spec() {
        let bytes = framed(0x05, 0x0102_0304_0506_0708, b"abc");
        #[rustfmt::skip]
        assert_eq!(&bytes[..19], &[
            3, 0, 0, 0,                       // body length
            0x05,                             // record type
            0,                                // flags
            0, 0,                             // reserved
            8, 7, 6, 5, 4, 3, 2, 1,           // LSN, little-endian
            b'a', b'b', b'c',                 // body
        ]);
        assert_eq!(&bytes[19..], &crc32c(&bytes[..19]).to_le_bytes());
        assert_eq!(bytes.len(), FRAME_OVERHEAD + 3);
    }

    #[test]
    fn round_trips_including_an_empty_body() {
        for body in [&b""[..], b"x", &[0xAB; 1000]] {
            let bytes = framed(0x04, 99, body);
            let expected = Decoded::Complete {
                frame: Frame {
                    record_type: 0x04,
                    flags: 0,
                    lsn: 99,
                    body,
                },
                len: bytes.len(),
            };
            assert_eq!(decode(&bytes).unwrap(), expected);
        }
    }

    #[test]
    fn frames_back_to_back_decode_one_at_a_time() {
        let mut buf = framed(1, 1, b"first");
        buf.extend(framed(2, 2, b"second"));
        let Decoded::Complete { frame, len } = decode(&buf).unwrap() else {
            panic!("expected a frame");
        };
        assert_eq!((frame.lsn, frame.body), (1, &b"first"[..]));
        let Decoded::Complete { frame, .. } = decode(&buf[len..]).unwrap() else {
            panic!("expected a frame");
        };
        assert_eq!((frame.lsn, frame.body), (2, &b"second"[..]));
    }

    #[test]
    fn every_prefix_is_incomplete_with_the_right_size() {
        let bytes = framed(1, 1, b"hello");
        for cut in 0..bytes.len() {
            let expected = if cut < FRAME_HEADER_LEN {
                FRAME_HEADER_LEN
            } else {
                bytes.len()
            };
            assert_eq!(
                decode(&bytes[..cut]).unwrap(),
                Decoded::Incomplete { needed: expected },
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn no_single_flipped_bit_yields_a_frame() {
        let good = framed(0x03, 12345, b"some body bytes");
        for byte in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[byte] ^= 1 << bit;
                // A flipped length bit may make the frame look longer
                // (Incomplete) or impossible (Corrupt); anything else must
                // fail the CRC. It must never decode as a frame.
                assert!(
                    !matches!(decode(&b), Ok(Decoded::Complete { .. })),
                    "flip at byte {byte} bit {bit} went unnoticed"
                );
            }
        }
    }

    #[test]
    fn impossible_length_is_corrupt_without_waiting_for_more() {
        let mut b = framed(1, 1, b"");
        b[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = decode(&b).unwrap_err();
        assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    }

    #[test]
    fn unknown_flags_with_valid_crc_are_incompatible() {
        let mut b = framed(1, 1, b"x");
        b[5] = 0x02; // 0x01 is END_OF_UNIT; 0x02 is not defined
        let crc_at = b.len() - FRAME_CRC_LEN;
        let crc = crc32c(&b[..crc_at]);
        b[crc_at..].copy_from_slice(&crc.to_le_bytes());
        let err = decode(&b).unwrap_err();
        assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
    }

    #[test]
    fn body_encoded_in_place_matches_encode() {
        let mut out = b"previous frame".to_vec();
        let frame = FrameStart::begin(&mut out);
        out.extend_from_slice(b"body");
        frame.finish(&mut out, 7, 0, 8).unwrap();
        assert_eq!(&out[..14], b"previous frame");
        assert_eq!(&out[14..], framed(7, 8, b"body"));
    }

    #[test]
    fn oversized_body_is_rejected_and_the_buffer_restored() {
        // Uses a small limit; the real one (1 GiB) works the same way.
        let mut out = b"earlier".to_vec();
        let frame = FrameStart::begin(&mut out);
        out.extend_from_slice(&[0; 11]);
        let err = frame.finish_with_limit(&mut out, 1, 0, 1, 10).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        assert_eq!(out, b"earlier");
    }

    #[test]
    fn abandon_restores_the_buffer() {
        let mut out = b"earlier".to_vec();
        let frame = FrameStart::begin(&mut out);
        out.extend_from_slice(b"half-encoded");
        frame.abandon(&mut out);
        assert_eq!(out, b"earlier");
    }

    #[test]
    fn end_of_unit_flag_round_trips() {
        let mut out = Vec::new();
        encode(&mut out, 0x05, FLAG_END_OF_UNIT, 3, b"commit").unwrap();
        assert_eq!(out[5], 0x01);
        let Decoded::Complete { frame, .. } = decode(&out).unwrap() else {
            panic!("expected a frame");
        };
        assert!(frame.ends_unit());
        let header = FrameHeader::parse(out.first_chunk().unwrap()).unwrap();
        assert!(header.ends_unit());
        assert!(
            !FrameHeader::parse(framed(1, 1, b"").first_chunk().unwrap())
                .unwrap()
                .ends_unit()
        );
    }
}
