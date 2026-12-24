//! Binary encoding primitives for trail format v3.
//!
//! This module turns integers, strings, byte strings and [`RowValue`]s into
//! bytes and back, exactly as specified in `docs/design/trail-format-v3.md`
//! §4 (conventions) and §4.4 (value encoding). The spec is the authority: the
//! bytes on disk follow the document, not the shape of the Rust types, so a
//! refactor of `RowValue` can never silently change the file format. The
//! byte-exact tests at the bottom of this file enforce that.
//!
//! Conventions:
//! - fixed-width integers are little-endian;
//! - `varint` is unsigned LEB128 (7 bits per byte, low bits first, high bit
//!   set on every byte except the last), always in its shortest form;
//! - `str` / `bytes` are a `varint` length followed by that many bytes
//!   (`str` must be valid UTF-8).
//!
//! The [`Decoder`] is strict: it rejects truncated input, overlong varints,
//! invalid UTF-8, unknown value tags and out-of-range flag bytes, and it
//! never allocates more than the input could possibly hold, so a damaged
//! length can't make it reserve gigabytes.

use changetrail_core::{Date, DateTime, RowValue, Time, Timestamp};

use crate::error::TrailError;

/// One-byte tags that start every encoded [`RowValue`] (spec §4.4).
///
/// These numbers are part of the on-disk format: never renumber or reuse
/// one; add new tags at the end.
pub mod tag {
    pub const NULL: u8 = 0;
    pub const INT: u8 = 1;
    pub const UINT: u8 = 2;
    pub const FLOAT: u8 = 3;
    pub const DOUBLE: u8 = 4;
    pub const DECIMAL: u8 = 5;
    pub const TEXT: u8 = 6;
    pub const BYTES: u8 = 7;
    pub const DATE: u8 = 8;
    pub const TIME: u8 = 9;
    pub const DATETIME: u8 = 10;
    pub const TIMESTAMP: u8 = 11;
    pub const YEAR: u8 = 12;
    pub const ENUM: u8 = 13;
    pub const SET: u8 = 14;
    pub const BIT: u8 = 15;
    pub const JSON: u8 = 16;
}

/// The longest possible `varint`: ceil(64 / 7) = 10 bytes.
pub const MAX_VARINT_LEN: usize = 10;

/// Input that doesn't follow the encoding spec.
///
/// Record bodies are decoded only after their CRC has been verified, so
/// these bytes are exactly what was written: a decode failure means "written
/// by a different format version or a buggy writer", not disk corruption.
/// That is why it converts to [`TrailError::Incompatible`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("at byte {offset}: {reason}")]
pub struct DecodeError {
    /// Offset within the decoded buffer where the bad item starts.
    pub offset: usize,
    pub reason: String,
}

impl From<DecodeError> for TrailError {
    fn from(e: DecodeError) -> Self {
        TrailError::Incompatible(format!("record body does not follow the trail format: {e}"))
    }
}

pub type DecodeResult<T> = std::result::Result<T, DecodeError>;

// ───────────────────────────── encoding ─────────────────────────────

/// Appends encoded items to a byte buffer.
///
/// It borrows the buffer rather than owning it, so a writer can reuse one
/// allocation for every record it encodes.
pub struct Encoder<'a> {
    buf: &'a mut Vec<u8>,
}

impl<'a> Encoder<'a> {
    pub fn new(buf: &'a mut Vec<u8>) -> Self {
        Self { buf }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Stores the exact IEEE-754 bits, so every value (including `-0.0`
    /// and each distinct NaN) comes back bit-for-bit.
    pub fn f32(&mut self, v: f32) {
        self.u32(v.to_bits());
    }

    pub fn f64(&mut self, v: f64) {
        self.u64(v.to_bits());
    }

    /// Appends bytes exactly as given, with no length prefix (for bodies
    /// that were encoded earlier).
    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Unsigned LEB128, shortest form.
    pub fn varint(&mut self, mut v: u64) {
        loop {
            let low = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(low);
                return;
            }
            self.buf.push(low | 0x80);
        }
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.varint(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    /// Encodes one column value: a tag byte, then its payload (spec §4.4).
    pub fn value(&mut self, v: &RowValue) {
        match v {
            RowValue::Null => self.u8(tag::NULL),
            RowValue::Int(i) => {
                self.u8(tag::INT);
                self.i64(*i);
            }
            RowValue::UInt(u) => {
                self.u8(tag::UINT);
                self.u64(*u);
            }
            RowValue::Float(f) => {
                self.u8(tag::FLOAT);
                self.f32(*f);
            }
            RowValue::Double(d) => {
                self.u8(tag::DOUBLE);
                self.f64(*d);
            }
            RowValue::Decimal(s) => {
                self.u8(tag::DECIMAL);
                self.str(s);
            }
            RowValue::Text(s) => {
                self.u8(tag::TEXT);
                self.str(s);
            }
            RowValue::Bytes(b) => {
                self.u8(tag::BYTES);
                self.bytes(b);
            }
            RowValue::Date(d) => {
                self.u8(tag::DATE);
                self.date(d);
            }
            RowValue::Time(t) => {
                self.u8(tag::TIME);
                self.u8(u8::from(t.negative));
                self.u32(t.hours);
                self.u8(t.minutes);
                self.u8(t.seconds);
                self.u32(t.micros);
            }
            RowValue::DateTime(dt) => {
                self.u8(tag::DATETIME);
                self.date(&dt.date);
                self.u8(dt.hour);
                self.u8(dt.minute);
                self.u8(dt.second);
                self.u32(dt.micros);
            }
            RowValue::Timestamp(ts) => {
                self.u8(tag::TIMESTAMP);
                self.i64(ts.secs);
                self.u32(ts.micros);
            }
            RowValue::Year(y) => {
                self.u8(tag::YEAR);
                self.u16(*y);
            }
            RowValue::Enum(s) => {
                self.u8(tag::ENUM);
                self.str(s);
            }
            RowValue::Set(labels) => {
                self.u8(tag::SET);
                self.varint(labels.len() as u64);
                for label in labels {
                    self.str(label);
                }
            }
            RowValue::Bit(b) => {
                self.u8(tag::BIT);
                self.u64(*b);
            }
            RowValue::Json(s) => {
                self.u8(tag::JSON);
                self.str(s);
            }
        }
    }

    fn date(&mut self, d: &Date) {
        self.u16(d.year);
        self.u8(d.month);
        self.u8(d.day);
    }
}

// ───────────────────────────── decoding ─────────────────────────────

/// Reads encoded items from the front of a byte slice.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Fails unless every byte has been consumed. A record body with bytes
    /// left over was not written by this format version.
    pub fn finish(&self) -> DecodeResult<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(self.error_at(
                self.pos,
                format!("{} unexpected trailing bytes", self.remaining()),
            ))
        }
    }

    fn error_at(&self, offset: usize, reason: impl Into<String>) -> DecodeError {
        DecodeError {
            offset,
            reason: reason.into(),
        }
    }

    /// Takes the next `n` bytes, or fails without consuming anything.
    fn take(&mut self, n: usize, what: &str) -> DecodeResult<&'a [u8]> {
        if n > self.remaining() {
            return Err(self.error_at(
                self.pos,
                format!(
                    "{what} needs {n} bytes but only {} remain",
                    self.remaining()
                ),
            ));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self, what: &str) -> DecodeResult<[u8; N]> {
        let slice = self.take(N, what)?;
        // `take` returned exactly N bytes, so this conversion can't fail.
        Ok(slice.try_into().expect("take returned N bytes"))
    }

    pub fn u8(&mut self) -> DecodeResult<u8> {
        Ok(self.array::<1>("u8")?[0])
    }

    pub fn u16(&mut self) -> DecodeResult<u16> {
        Ok(u16::from_le_bytes(self.array("u16")?))
    }

    pub fn u32(&mut self) -> DecodeResult<u32> {
        Ok(u32::from_le_bytes(self.array("u32")?))
    }

    pub fn u64(&mut self) -> DecodeResult<u64> {
        Ok(u64::from_le_bytes(self.array("u64")?))
    }

    pub fn i64(&mut self) -> DecodeResult<i64> {
        Ok(i64::from_le_bytes(self.array("i64")?))
    }

    pub fn f32(&mut self) -> DecodeResult<f32> {
        Ok(f32::from_bits(self.u32()?))
    }

    pub fn f64(&mut self) -> DecodeResult<f64> {
        Ok(f64::from_bits(self.u64()?))
    }

    /// A byte that must be 0 or 1.
    pub fn bool(&mut self) -> DecodeResult<bool> {
        let start = self.pos;
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(self.error_at(start, format!("flag byte must be 0 or 1, got {other}"))),
        }
    }

    /// Unsigned LEB128. Rejects values over 64 bits and non-shortest forms
    /// (e.g. `0x80 0x00` for zero), so every number has exactly one valid
    /// encoding and the byte-exact tests stay meaningful.
    pub fn varint(&mut self) -> DecodeResult<u64> {
        let start = self.pos;
        let mut value: u64 = 0;
        for i in 0..MAX_VARINT_LEN {
            let byte = self
                .u8()
                .map_err(|_| self.error_at(start, "truncated varint"))?;
            let low = u64::from(byte & 0x7F);
            // The 10th byte holds only bit 63; anything more overflows u64.
            if i == MAX_VARINT_LEN - 1 && byte > 1 {
                return Err(self.error_at(start, "varint exceeds 64 bits"));
            }
            value |= low << (7 * i);
            if byte & 0x80 == 0 {
                // A final 0x00 after other bytes adds nothing: not shortest form.
                if byte == 0 && i > 0 {
                    return Err(self.error_at(start, "varint is not in shortest form"));
                }
                return Ok(value);
            }
        }
        // Unreachable: the 10th byte either ends the varint or fails the
        // overflow check above. Kept as an error rather than a panic.
        Err(self.error_at(start, "varint longer than 10 bytes"))
    }

    /// A varint length that must fit in what's left of the buffer. Checking
    /// before allocating is what makes a damaged length harmless.
    fn length(&mut self, what: &str) -> DecodeResult<usize> {
        let start = self.pos;
        let len = self.varint()?;
        match usize::try_from(len) {
            Ok(len) if len <= self.remaining() => Ok(len),
            _ => Err(self.error_at(
                start,
                format!(
                    "{what} length {len} exceeds the {} bytes that remain",
                    self.remaining()
                ),
            )),
        }
    }

    pub fn bytes(&mut self) -> DecodeResult<&'a [u8]> {
        let len = self.length("bytes")?;
        self.take(len, "bytes")
    }

    pub fn str(&mut self) -> DecodeResult<&'a str> {
        let start = self.pos;
        let len = self.length("str")?;
        let raw = self.take(len, "str")?;
        std::str::from_utf8(raw)
            .map_err(|e| self.error_at(start, format!("str is not valid UTF-8: {e}")))
    }

    fn string(&mut self) -> DecodeResult<String> {
        self.str().map(str::to_owned)
    }

    fn date(&mut self) -> DecodeResult<Date> {
        Ok(Date {
            year: self.u16()?,
            month: self.u8()?,
            day: self.u8()?,
        })
    }

    /// Decodes one column value (spec §4.4).
    pub fn value(&mut self) -> DecodeResult<RowValue> {
        let start = self.pos;
        let value = match self.u8()? {
            tag::NULL => RowValue::Null,
            tag::INT => RowValue::Int(self.i64()?),
            tag::UINT => RowValue::UInt(self.u64()?),
            tag::FLOAT => RowValue::Float(self.f32()?),
            tag::DOUBLE => RowValue::Double(self.f64()?),
            tag::DECIMAL => RowValue::Decimal(self.string()?),
            tag::TEXT => RowValue::Text(self.string()?),
            tag::BYTES => RowValue::Bytes(self.bytes()?.to_vec()),
            tag::DATE => RowValue::Date(self.date()?),
            tag::TIME => RowValue::Time(Time {
                negative: self.bool()?,
                hours: self.u32()?,
                minutes: self.u8()?,
                seconds: self.u8()?,
                micros: self.u32()?,
            }),
            tag::DATETIME => RowValue::DateTime(DateTime {
                date: self.date()?,
                hour: self.u8()?,
                minute: self.u8()?,
                second: self.u8()?,
                micros: self.u32()?,
            }),
            tag::TIMESTAMP => RowValue::Timestamp(Timestamp {
                secs: self.i64()?,
                micros: self.u32()?,
            }),
            tag::YEAR => RowValue::Year(self.u16()?),
            tag::ENUM => RowValue::Enum(self.string()?),
            tag::SET => {
                let count = self.varint()?;
                // Each label takes at least one byte (its length), so a count
                // larger than the remaining bytes is impossible. Capping the
                // pre-allocation by it keeps a damaged count harmless.
                let cap = usize::try_from(count)
                    .unwrap_or(usize::MAX)
                    .min(self.remaining());
                let mut labels = Vec::with_capacity(cap);
                for _ in 0..count {
                    labels.push(self.string()?);
                }
                RowValue::Set(labels)
            }
            tag::BIT => RowValue::Bit(self.u64()?),
            tag::JSON => RowValue::Json(self.string()?),
            unknown => {
                return Err(self.error_at(start, format!("unknown value tag {unknown}")));
            }
        };
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(v: &RowValue) -> Vec<u8> {
        let mut buf = Vec::new();
        Encoder::new(&mut buf).value(v);
        buf
    }

    fn decode_all(bytes: &[u8]) -> DecodeResult<RowValue> {
        let mut d = Decoder::new(bytes);
        let v = d.value()?;
        d.finish()?;
        Ok(v)
    }

    fn varint_bytes(v: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        Encoder::new(&mut buf).varint(v);
        buf
    }

    // ── byte-exact ("golden") encodings: these freeze the spec ──────────

    #[test]
    fn varint_golden() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (1, &[0x01]),
            (127, &[0x7F]),
            (128, &[0x80, 0x01]),
            (300, &[0xAC, 0x02]),
            (16_384, &[0x80, 0x80, 0x01]),
            (
                u64::MAX,
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
            ),
        ];
        for &(value, bytes) in cases {
            assert_eq!(varint_bytes(value), bytes, "encoding {value}");
            let mut d = Decoder::new(bytes);
            assert_eq!(d.varint().unwrap(), value, "decoding {bytes:02X?}");
            d.finish().unwrap();
        }
    }

    #[test]
    fn value_golden() {
        let date = Date {
            year: 2024,
            month: 2,
            day: 29,
        };
        #[rustfmt::skip]
        let cases: Vec<(RowValue, Vec<u8>)> = vec![
            (RowValue::Null, vec![0]),
            (RowValue::Int(-2), vec![1, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            (RowValue::UInt(300), vec![2, 0x2C, 0x01, 0, 0, 0, 0, 0, 0]),
            // 1.5f32 = 0x3FC00000
            (RowValue::Float(1.5), vec![3, 0x00, 0x00, 0xC0, 0x3F]),
            // -2.0f64 = 0xC000000000000000
            (RowValue::Double(-2.0), vec![4, 0, 0, 0, 0, 0, 0, 0, 0xC0]),
            (RowValue::Decimal("-1.50".into()), vec![5, 5, b'-', b'1', b'.', b'5', b'0']),
            // "é" is two bytes in UTF-8 (C3 A9), so the length is 6, not 5.
            (RowValue::Text("héllo".into()), vec![6, 6, b'h', 0xC3, 0xA9, b'l', b'l', b'o']),
            // Raw bytes, not hex: 3 bytes stay 3 bytes.
            (RowValue::Bytes(vec![0xDE, 0xAD, 0x00]), vec![7, 3, 0xDE, 0xAD, 0x00]),
            // 2024 = 0x07E8
            (RowValue::Date(date), vec![8, 0xE8, 0x07, 2, 29]),
            // -838:59:59.000001 (MySQL's minimum TIME); 838 = 0x0346
            (
                RowValue::Time(Time { negative: true, hours: 838, minutes: 59, seconds: 59, micros: 1 }),
                vec![9, 1, 0x46, 0x03, 0, 0, 59, 59, 1, 0, 0, 0],
            ),
            (
                RowValue::DateTime(DateTime { date, hour: 13, minute: 45, second: 6, micros: 123 }),
                vec![10, 0xE8, 0x07, 2, 29, 13, 45, 6, 123, 0, 0, 0],
            ),
            // 1_700_000_000 = 0x6553F100
            (
                RowValue::Timestamp(Timestamp { secs: 1_700_000_000, micros: 5 }),
                vec![11, 0x00, 0xF1, 0x53, 0x65, 0, 0, 0, 0, 5, 0, 0, 0],
            ),
            // 2155 = 0x086B
            (RowValue::Year(2155), vec![12, 0x6B, 0x08]),
            (RowValue::Enum("b".into()), vec![13, 1, b'b']),
            (RowValue::Set(vec!["a".into(), "c".into()]), vec![14, 2, 1, b'a', 1, b'c']),
            (RowValue::Bit(5), vec![15, 5, 0, 0, 0, 0, 0, 0, 0]),
            (RowValue::Json("{}".into()), vec![16, 2, b'{', b'}']),
        ];
        for (value, bytes) in &cases {
            assert_eq!(&encode(value), bytes, "encoding {value:?}");
            assert_eq!(&decode_all(bytes).unwrap(), value, "decoding {bytes:02X?}");
        }
        // Every tag is covered exactly once.
        let mut tags: Vec<u8> = cases.iter().map(|(_, b)| b[0]).collect();
        tags.dedup();
        assert_eq!(tags, (tag::NULL..=tag::JSON).collect::<Vec<_>>());
    }

    #[test]
    fn large_bytes_value_costs_only_its_length_prefix() {
        // The CDC2 problem (P1): a binary value took 2x its size as hex.
        let blob = vec![0xAB; 40 * 1024 * 1024];
        let encoded = encode(&RowValue::Bytes(blob.clone()));
        // tag + 4-byte varint (40 MiB < 2^28) + the bytes themselves
        assert_eq!(encoded.len(), 1 + 4 + blob.len());
        assert_eq!(decode_all(&encoded).unwrap(), RowValue::Bytes(blob));
    }

    // ── strict decoding: malformed input is rejected, never misread ─────

    fn varint_err(bytes: &[u8]) -> String {
        Decoder::new(bytes).varint().unwrap_err().reason
    }

    #[test]
    fn varint_rejects_non_shortest_forms() {
        assert!(varint_err(&[0x80, 0x00]).contains("shortest"));
        assert!(varint_err(&[0xFF, 0x80, 0x00]).contains("shortest"));
    }

    #[test]
    fn varint_rejects_overflow_and_truncation() {
        let mut too_big = vec![0xFF; 9];
        too_big.push(0x02); // would set bit 64
        assert!(varint_err(&too_big).contains("64 bits"));
        assert!(varint_err(&[0xFF; 11]).contains("64 bits"));
        assert!(varint_err(&[0x80]).contains("truncated"));
        assert!(varint_err(&[]).contains("truncated"));
    }

    #[test]
    fn length_beyond_input_is_rejected_before_allocating() {
        // Claims a 2^62-byte string with 1 byte of input behind it.
        let mut bytes = vec![tag::TEXT];
        bytes.extend(varint_bytes(1 << 62));
        bytes.push(b'x');
        let err = decode_all(&bytes).unwrap_err();
        assert_eq!(err.offset, 1);
        assert!(err.reason.contains("exceeds"), "{err}");
    }

    #[test]
    fn huge_set_count_fails_without_huge_allocation() {
        let mut bytes = vec![tag::SET];
        bytes.extend(varint_bytes(u64::MAX));
        // Would try to reserve u64::MAX Strings without the cap.
        assert!(decode_all(&bytes).is_err());
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let err = decode_all(&[tag::TEXT, 2, 0xC3, 0x28]).unwrap_err();
        assert!(err.reason.contains("UTF-8"), "{err}");
    }

    #[test]
    fn unknown_tag_is_rejected() {
        let err = decode_all(&[17]).unwrap_err();
        assert_eq!(err.offset, 0);
        assert!(err.reason.contains("unknown value tag 17"), "{err}");
    }

    #[test]
    fn time_sign_flag_must_be_0_or_1() {
        let err = decode_all(&[tag::TIME, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap_err();
        assert_eq!(err.offset, 1);
        assert!(err.reason.contains("0 or 1"), "{err}");
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let full = encode(&RowValue::Int(7));
        for cut in 0..full.len() {
            assert!(decode_all(&full[..cut]).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn trailing_bytes_are_rejected_by_finish() {
        let mut bytes = encode(&RowValue::Null);
        bytes.push(0);
        let err = decode_all(&bytes).unwrap_err();
        assert!(err.reason.contains("trailing"), "{err}");
    }

    #[test]
    fn decode_error_maps_to_incompatible() {
        let err: TrailError = decode_all(&[99]).unwrap_err().into();
        assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
    }

    // ── property tests: random inputs ───────────────────────────────────

    mod props {
        use super::*;
        use proptest::collection::vec;
        use proptest::prelude::*;

        fn date() -> impl Strategy<Value = Date> {
            (any::<u16>(), any::<u8>(), any::<u8>()).prop_map(|(year, month, day)| Date {
                year,
                month,
                day,
            })
        }

        /// Any `RowValue`, including values MySQL itself can't produce
        /// (month 200, NaN floats): the codec must carry whatever it is given.
        fn row_value() -> impl Strategy<Value = RowValue> {
            prop_oneof![
                Just(RowValue::Null),
                any::<i64>().prop_map(RowValue::Int),
                any::<u64>().prop_map(RowValue::UInt),
                any::<u32>().prop_map(|b| RowValue::Float(f32::from_bits(b))),
                any::<u64>().prop_map(|b| RowValue::Double(f64::from_bits(b))),
                any::<String>().prop_map(RowValue::Decimal),
                any::<String>().prop_map(RowValue::Text),
                vec(any::<u8>(), 0..300).prop_map(RowValue::Bytes),
                date().prop_map(RowValue::Date),
                (
                    any::<bool>(),
                    any::<u32>(),
                    any::<u8>(),
                    any::<u8>(),
                    any::<u32>()
                )
                    .prop_map(|(negative, hours, minutes, seconds, micros)| {
                        RowValue::Time(Time {
                            negative,
                            hours,
                            minutes,
                            seconds,
                            micros,
                        })
                    }),
                (date(), any::<u8>(), any::<u8>(), any::<u8>(), any::<u32>()).prop_map(
                    |(date, hour, minute, second, micros)| RowValue::DateTime(DateTime {
                        date,
                        hour,
                        minute,
                        second,
                        micros,
                    })
                ),
                (any::<i64>(), any::<u32>())
                    .prop_map(|(secs, micros)| RowValue::Timestamp(Timestamp { secs, micros })),
                any::<u16>().prop_map(RowValue::Year),
                any::<String>().prop_map(RowValue::Enum),
                vec(any::<String>(), 0..8).prop_map(RowValue::Set),
                any::<u64>().prop_map(RowValue::Bit),
                any::<String>().prop_map(RowValue::Json),
            ]
        }

        proptest! {
            #[test]
            fn varint_round_trips_in_shortest_form(v in any::<u64>()) {
                let bytes = varint_bytes(v);
                // Shortest form: one byte per started group of 7 bits.
                let bits = 64 - v.leading_zeros() as usize;
                prop_assert_eq!(bytes.len(), bits.div_ceil(7).max(1));
                let mut d = Decoder::new(&bytes);
                prop_assert_eq!(d.varint().unwrap(), v);
                prop_assert_eq!(d.remaining(), 0);
            }

            #[test]
            fn value_round_trips(v in row_value()) {
                let bytes = encode(&v);
                let back = decode_all(&bytes).unwrap();
                // Compare re-encoded bytes rather than values: NaN != NaN, but
                // its bits must survive exactly.
                prop_assert_eq!(encode(&back), bytes);
            }

            #[test]
            fn values_back_to_back_decode_in_order(vs in vec(row_value(), 0..20)) {
                let mut bytes = Vec::new();
                let mut enc = Encoder::new(&mut bytes);
                for v in &vs {
                    enc.value(v);
                }
                let mut d = Decoder::new(&bytes);
                for v in &vs {
                    prop_assert_eq!(encode(&d.value().unwrap()), encode(v));
                }
                prop_assert!(d.finish().is_ok());
            }

            #[test]
            fn random_bytes_never_panic(bytes in vec(any::<u8>(), 0..64)) {
                // Garbage must produce Ok or Err, never a panic or a huge allocation.
                let mut d = Decoder::new(&bytes);
                while d.remaining() > 0 && d.value().is_ok() {}
            }
        }
    }
}
