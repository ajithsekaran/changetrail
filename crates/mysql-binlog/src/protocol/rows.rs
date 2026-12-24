//! ROWS events (WRITE_ROWS 0x1E, UPDATE_ROWS 0x1F, DELETE_ROWS 0x20, all v2)
//! and the per-cell value decoder.
//!
//! # Wire layout (event body, after the 19-byte header, without the CRC32 tail)
//!
//! ```text
//! table_id            6 bytes LE   → which TABLE_MAP to decode with
//! flags               2 bytes LE
//! extra_data_len      2 bytes LE   (includes these 2 bytes)
//! extra_data          extra_data_len - 2 bytes
//! column_count        packed integer
//! columns_present     (N+7)/8 bytes            bit i = column i is in the image
//! columns_present_2   (N+7)/8 bytes            UPDATE only: after-image columns
//! rows…               repeated until the end:
//!                       null_bitmap (P+7)/8 bytes, P = columns present
//!                       one value per present, non-NULL column
//!                       (UPDATE: before image, then after image)
//! ```
//!
//! With `binlog_row_image=MINIMAL` or `NOBLOB` an image holds only some
//! columns, so each decoded value is returned with its **column index**. The
//! old decoder returned values by position, so with a partial image the
//! names were shifted onto the wrong values.

use changetrail_core::{Date, DateTime, RowValue, Time, Timestamp};

use crate::errors::{MySqlError, Result};
use crate::protocol::charset::{self, Encoding};
use crate::protocol::constants::*;
use crate::protocol::json::decode_json;
use crate::protocol::reader::ByteReader;
use crate::protocol::table_map::{bit_lsb, TableColumn, TableMapEvent};

/// One row image: `(column index, value)` for each column present in it.
pub type RowImage = Vec<(usize, RowValue)>;

/// The fixed part of a ROWS event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowsEventHeader {
    pub table_id: u64,
    pub flags: u16,
    pub column_count: u64,
}

impl RowsEventHeader {
    /// Parses the header of a ROWS event packet
    /// (`[0x00 status][19-byte event header][body][4-byte CRC32]`).
    /// Returns the header and the packet offset where the column bitmaps start.
    pub fn parse(packet: &[u8]) -> Result<(Self, usize)> {
        let body = event_body(packet, "ROWS event")?;
        let mut r = ByteReader::new(body);
        let table_id = r.uint_le(6, "ROWS table_id")?;
        let flags = r.u16_le("ROWS flags")?;
        let extra_len = r.u16_le("ROWS extra data length")? as usize;
        r.skip(extra_len.saturating_sub(2), "ROWS extra data")?;
        let column_count = r.lenenc_int("ROWS column count")?;
        Ok((
            RowsEventHeader {
                table_id,
                flags,
                column_count,
            },
            20 + r.position(),
        ))
    }
}

/// `packet` without the status byte + 19-byte header and the CRC32 tail.
fn event_body<'a>(packet: &'a [u8], what: &str) -> Result<&'a [u8]> {
    if packet.len() < 20 + 4 {
        return Err(MySqlError::ProtocolViolation(format!(
            "{what} packet too short"
        )));
    }
    Ok(&packet[20..packet.len() - 4])
}

/// A decoded ROWS event.
#[derive(Debug, Clone)]
pub struct RowsEvent {
    pub header: RowsEventHeader,
    /// WRITE_ROWS: inserted rows. DELETE_ROWS: deleted rows (before images).
    pub rows: Vec<RowImage>,
    /// UPDATE_ROWS: `(before, after)` pairs.
    pub update_rows: Vec<(RowImage, RowImage)>,
}

impl RowsEvent {
    /// Decodes the rows of a ROWS event packet with the matching TABLE_MAP.
    /// `pos` is the offset returned by [`RowsEventHeader::parse`].
    pub fn parse(
        packet: &[u8],
        event_type: u8,
        header: RowsEventHeader,
        pos: usize,
        table: &TableMapEvent,
    ) -> Result<Self> {
        let n = table.columns.len();
        if header.column_count != n as u64 {
            return Err(MySqlError::ProtocolViolation(format!(
                "ROWS event for `{}`.`{}` has {} columns, its TABLE_MAP has {n}",
                table.schema, table.table, header.column_count
            )));
        }

        let body_end = packet.len().saturating_sub(4);
        let data = packet.get(pos..body_end).ok_or_else(|| {
            MySqlError::ProtocolViolation("ROWS event shorter than its header".into())
        })?;
        let mut r = ByteReader::new(data);

        let is_update = event_type == UPDATE_ROWS_EVENT_V2;
        let present = r.bytes(n.div_ceil(8), "ROWS columns-present bitmap")?;
        let present_after = if is_update {
            r.bytes(n.div_ceil(8), "ROWS after-image bitmap")?
        } else {
            present
        };

        let mut rows = Vec::new();
        let mut update_rows = Vec::new();
        while !r.is_empty() {
            let before = r.position();
            if is_update {
                let b = parse_image(&mut r, present, table)?;
                let a = parse_image(&mut r, present_after, table)?;
                update_rows.push((b, a));
            } else {
                rows.push(parse_image(&mut r, present, table)?);
            }
            // An image with no columns would consume nothing and loop forever.
            if r.position() == before {
                return Err(MySqlError::ProtocolViolation(
                    "ROWS event row image consumed no bytes".into(),
                ));
            }
        }

        Ok(RowsEvent {
            header,
            rows,
            update_rows,
        })
    }
}

fn parse_image(r: &mut ByteReader<'_>, present: &[u8], table: &TableMapEvent) -> Result<RowImage> {
    let present_idx: Vec<usize> = (0..table.columns.len())
        .filter(|&i| bit_lsb(present, i))
        .collect();
    let nulls = r.bytes(present_idx.len().div_ceil(8), "row NULL bitmap")?;

    let mut image = Vec::with_capacity(present_idx.len());
    for (k, &i) in present_idx.iter().enumerate() {
        let value = if bit_lsb(nulls, k) {
            RowValue::Null
        } else {
            let col = &table.columns[i];
            read_cell(r, col).map_err(|e| {
                MySqlError::ProtocolViolation(format!(
                    "column `{}`.`{}`.`{}` (type 0x{:02X}): {e}",
                    table.schema, table.table, col.name, col.real_type
                ))
            })?
        };
        image.push((i, value));
    }
    Ok(image)
}

/// Decodes one non-NULL value of column `col`.
pub fn read_cell(r: &mut ByteReader<'_>, col: &TableColumn) -> Result<RowValue> {
    let meta = col.meta;
    Ok(match col.real_type {
        MYSQL_TYPE_TINY => int(r, 1, col.unsigned)?,
        MYSQL_TYPE_SHORT => int(r, 2, col.unsigned)?,
        MYSQL_TYPE_INT24 => int(r, 3, col.unsigned)?,
        MYSQL_TYPE_LONG => int(r, 4, col.unsigned)?,
        MYSQL_TYPE_LONGLONG => int(r, 8, col.unsigned)?,
        MYSQL_TYPE_FLOAT => RowValue::Float(f32::from_bits(r.u32_le("FLOAT")?)),
        MYSQL_TYPE_DOUBLE => RowValue::Double(f64::from_bits(r.u64_le("DOUBLE")?)),
        MYSQL_TYPE_NEWDECIMAL => {
            let (precision, scale) = ((meta >> 8) as usize, (meta & 0xFF) as usize);
            RowValue::Decimal(decode_decimal(r, precision, scale)?)
        }

        MYSQL_TYPE_YEAR => {
            // 0 is MySQL's zero year '0000', not 1900.
            let y = r.u8("YEAR")? as u16;
            RowValue::Year(if y == 0 { 0 } else { 1900 + y })
        }
        MYSQL_TYPE_DATE => RowValue::Date(date_from_packed(r.uint_le(3, "DATE")?)),
        MYSQL_TYPE_TIME2 => RowValue::Time(time2(r, fsp(meta)?)?),
        MYSQL_TYPE_DATETIME2 => RowValue::DateTime(datetime2(r, fsp(meta)?)?),
        MYSQL_TYPE_TIMESTAMP2 => {
            let fsp = fsp(meta)?;
            let secs = r.uint_be(4, "TIMESTAMP2")? as i64;
            RowValue::Timestamp(Timestamp {
                secs,
                micros: frac_micros(r, fsp)?,
            })
        }
        // Pre-5.6 temporal formats. MySQL 8.0 does not create them, but a
        // table carried over by an in-place upgrade can still use them.
        MYSQL_TYPE_TIMESTAMP => RowValue::Timestamp(Timestamp {
            secs: r.u32_le("TIMESTAMP")? as i64,
            micros: 0,
        }),
        MYSQL_TYPE_DATETIME => RowValue::DateTime(datetime_v1(r.u64_le("DATETIME")?)),
        MYSQL_TYPE_TIME => RowValue::Time(time_v1(r)?),

        MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
            let prefix = if meta > 255 { 2 } else { 1 };
            let len = r.uint_le(prefix, "VARCHAR length")? as usize;
            text_or_bytes(r.bytes(len, "VARCHAR data")?, col.collation)?
        }
        MYSQL_TYPE_STRING => {
            let max_len = string_max_len(meta);
            let prefix = if max_len > 255 { 2 } else { 1 };
            let len = r.uint_le(prefix, "CHAR length")? as usize;
            let data = r.bytes(len, "CHAR data")?;
            if col.collation == Some(charset::BINARY_COLLATION) && len < max_len {
                // BINARY(n) always holds exactly n bytes, padded with 0x00,
                // but the binlog strips the padding. Restore it, or
                // 'ab\0\0' would arrive as 'ab'. (CHAR needs no such step:
                // MySQL itself drops CHAR's trailing spaces when reading.)
                let mut padded = data.to_vec();
                padded.resize(max_len, 0);
                RowValue::Bytes(padded)
            } else {
                text_or_bytes(data, col.collation)?
            }
        }
        MYSQL_TYPE_ENUM => {
            let index = r.uint_le(enum_set_pack_len(meta, 2)?, "ENUM index")? as usize;
            RowValue::Enum(enum_label(col, index)?)
        }
        MYSQL_TYPE_SET => {
            let bits = r.uint_le(enum_set_pack_len(meta, 8)?, "SET bitmap")?;
            RowValue::Set(set_members(col, bits)?)
        }
        MYSQL_TYPE_BIT => {
            // meta: low byte = bits % 8, high byte = whole bytes
            let nbits = (meta >> 8) as usize * 8 + (meta & 0xFF) as usize;
            if nbits == 0 || nbits > 64 {
                return Err(MySqlError::ProtocolViolation(format!(
                    "BIT width {nbits} out of range"
                )));
            }
            RowValue::Bit(r.uint_be(nbits.div_ceil(8), "BIT")?)
        }

        MYSQL_TYPE_BLOB | MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB => {
            // TEXT columns are BLOBs with a character set.
            text_or_bytes(blob(r, meta)?, col.collation)?
        }
        MYSQL_TYPE_GEOMETRY => RowValue::Bytes(blob(r, meta)?.to_vec()),
        MYSQL_TYPE_JSON => RowValue::Json(decode_json(blob(r, meta)?)?),

        other => {
            return Err(MySqlError::ProtocolViolation(format!(
                "unsupported column type 0x{other:02X}"
            )))
        }
    })
}

fn int(r: &mut ByteReader<'_>, n: usize, unsigned: bool) -> Result<RowValue> {
    let raw = r.uint_le(n, "integer")?;
    Ok(if unsigned {
        RowValue::UInt(raw)
    } else {
        // Sign-extend from n*8 bits: shift the sign bit to bit 63, then
        // arithmetic-shift back.
        let shift = 64 - 8 * n as u32;
        RowValue::Int(((raw << shift) as i64) >> shift)
    })
}

/// Length-prefixed BLOB/TEXT/JSON/GEOMETRY payload; `meta` = prefix size (1–4).
fn blob<'a>(r: &mut ByteReader<'a>, meta: u16) -> Result<&'a [u8]> {
    if !(1..=4).contains(&meta) {
        return Err(MySqlError::ProtocolViolation(format!(
            "BLOB length-prefix size {meta} out of range"
        )));
    }
    let len = r.uint_le(meta as usize, "BLOB length")? as usize;
    r.bytes(len, "BLOB data")
}

/// CHAR's max byte length is split across both metadata bytes: the low 8 bits
/// in byte 1, and bits 8–9 stored *inverted* in bits 4–5 of byte 0.
pub(crate) fn string_max_len(meta: u16) -> usize {
    let b0 = (meta >> 8) as usize;
    let b1 = (meta & 0xFF) as usize;
    (((b0 & 0x30) ^ 0x30) << 4) | b1
}

fn enum_set_pack_len(meta: u16, max: usize) -> Result<usize> {
    let n = (meta & 0xFF) as usize;
    if n == 0 || n > max {
        return Err(MySqlError::ProtocolViolation(format!(
            "ENUM/SET pack length {n} out of range"
        )));
    }
    Ok(n)
}

fn text_or_bytes(bytes: &[u8], collation: Option<u32>) -> Result<RowValue> {
    let encoding = collation
        .map(charset::encoding_of)
        .unwrap_or(Encoding::Other);
    match charset::decode_text(bytes, encoding) {
        Some(Ok(s)) => Ok(RowValue::Text(s)),
        Some(Err(e)) => Err(MySqlError::ProtocolViolation(e)),
        None => Ok(RowValue::Bytes(bytes.to_vec())),
    }
}

/// ENUM index 0 is the "invalid value" MySQL stores for `''` in non-strict mode.
fn enum_label(col: &TableColumn, index: usize) -> Result<String> {
    if index == 0 {
        return Ok(String::new());
    }
    col.labels.get(index - 1).cloned().ok_or_else(|| {
        MySqlError::ProtocolViolation(format!(
            "ENUM index {index} but only {} labels are known",
            col.labels.len()
        ))
    })
}

fn set_members(col: &TableColumn, bits: u64) -> Result<Vec<String>> {
    if col.labels.len() < 64 && bits >> col.labels.len() != 0 {
        return Err(MySqlError::ProtocolViolation(format!(
            "SET bitmap 0x{bits:X} has members beyond the {} known labels",
            col.labels.len()
        )));
    }
    Ok(col
        .labels
        .iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, l)| l.clone())
        .collect())
}

// ── temporal types ────────────────────────────────────────────────────────

pub(crate) fn fsp(meta: u16) -> Result<usize> {
    if meta > 6 {
        return Err(MySqlError::ProtocolViolation(format!(
            "fractional-second precision {meta} out of range"
        )));
    }
    Ok(meta as usize)
}

/// Fractional seconds of DATETIME2/TIMESTAMP2: 0–3 big-endian bytes holding
/// the fraction in units of 1/100 (fsp 1–2), 1/10 000 (fsp 3–4) or
/// 1/1 000 000 (fsp 5–6) of a second.
fn frac_micros(r: &mut ByteReader<'_>, fsp: usize) -> Result<u32> {
    Ok(match fsp {
        0 => 0,
        1 | 2 => r.uint_be(1, "fractional seconds")? as u32 * 10_000,
        3 | 4 => r.uint_be(2, "fractional seconds")? as u32 * 100,
        _ => r.uint_be(3, "fractional seconds")? as u32,
    })
}

/// DATE (and the date part of other packed forms): `year:15 | month:4 | day:5`.
fn date_from_packed(v: u64) -> Date {
    Date {
        year: (v >> 9) as u16,
        month: ((v >> 5) & 0xF) as u8,
        day: (v & 0x1F) as u8,
    }
}

/// DATETIME2: 5 big-endian bytes, offset by 2^39 so the value sorts as unsigned:
/// `sign:1 | year*13+month:17 | day:5 | hour:5 | minute:6 | second:6`, then the fraction.
fn datetime2(r: &mut ByteReader<'_>, fsp: usize) -> Result<DateTime> {
    const OFFSET: i64 = 0x80_0000_0000;
    let packed = r.uint_be(5, "DATETIME2")? as i64 - OFFSET;
    if packed < 0 {
        return Err(MySqlError::ProtocolViolation(
            "negative DATETIME2 value".into(),
        ));
    }
    let packed = packed as u64;
    let ymd = packed >> 17;
    let hms = packed & 0x1FFFF;
    let ym = ymd >> 5;
    Ok(DateTime {
        date: Date {
            year: (ym / 13) as u16,
            month: (ym % 13) as u8,
            day: (ymd & 0x1F) as u8,
        },
        hour: (hms >> 12) as u8,
        minute: ((hms >> 6) & 0x3F) as u8,
        second: (hms & 0x3F) as u8,
        micros: frac_micros(r, fsp)?,
    })
}

/// TIME2 (MySQL `my_time_packed_from_binary`). The value is a signed "packed
/// time" `(hour<<12 | minute<<6 | second) << 24 | microseconds`, stored
/// offset so that it sorts as unsigned bytes.
///
/// For fsp 1–4 the integer and fractional parts are stored separately, and a
/// negative time with a fraction stores the fraction as a *borrow* from the
/// integer part (e.g. `-00:00:01.5` is int = -2, frac = +0.5). We undo that
/// exactly as MySQL does. The old decoder ignored both the offset and the
/// borrow, which turned `-12:34:56.789` into `1011:29:07.5764`.
fn time2(r: &mut ByteReader<'_>, fsp: usize) -> Result<Time> {
    const INT_OFFSET: i64 = 0x80_0000;
    const OFFSET_48: i64 = 0x8000_0000_0000;
    let packed: i64 = match fsp {
        0 => (r.uint_be(3, "TIME2")? as i64 - INT_OFFSET) << 24,
        1..=4 => {
            let (frac_bytes, unit, wrap) = if fsp <= 2 {
                (1, 10_000, 0x100)
            } else {
                (2, 100, 0x1_0000)
            };
            let mut int_part = r.uint_be(3, "TIME2")? as i64 - INT_OFFSET;
            let mut frac = r.uint_be(frac_bytes, "TIME2 fraction")? as i64;
            if int_part < 0 && frac != 0 {
                int_part += 1;
                frac -= wrap;
            }
            (int_part << 24) + frac * unit
        }
        _ => r.uint_be(6, "TIME2")? as i64 - OFFSET_48,
    };

    let magnitude = packed.unsigned_abs();
    let hms = magnitude >> 24;
    Ok(Time {
        negative: packed < 0,
        hours: ((hms >> 12) & 0x3FF) as u32,
        minutes: ((hms >> 6) & 0x3F) as u8,
        seconds: (hms & 0x3F) as u8,
        micros: (magnitude & 0xFF_FFFF) as u32,
    })
}

/// Old DATETIME: the decimal number YYYYMMDDhhmmss as a u64.
fn datetime_v1(v: u64) -> DateTime {
    let (date, time) = (v / 1_000_000, v % 1_000_000);
    DateTime {
        date: Date {
            year: (date / 10_000) as u16,
            month: (date / 100 % 100) as u8,
            day: (date % 100) as u8,
        },
        hour: (time / 10_000) as u8,
        minute: (time / 100 % 100) as u8,
        second: (time % 100) as u8,
        micros: 0,
    }
}

/// Old TIME: the signed decimal number ±HHMMSS in 3 little-endian bytes.
fn time_v1(r: &mut ByteReader<'_>) -> Result<Time> {
    let raw = r.uint_le(3, "TIME")?;
    let v = ((raw << 40) as i64) >> 40; // sign-extend 24 bits
    let m = v.unsigned_abs();
    Ok(Time {
        negative: v < 0,
        hours: (m / 10_000) as u32,
        minutes: (m / 100 % 100) as u8,
        seconds: (m % 100) as u8,
        micros: 0,
    })
}

// ── DECIMAL ──────────────────────────────────────────────────────────────

const DIG_PER_DEC: usize = 9;
const DIG_TO_BYTES: [usize; 10] = [0, 1, 1, 2, 2, 3, 3, 4, 4, 4];

/// Decodes MySQL's binary DECIMAL (also used inside binary JSON).
///
/// Digits are packed in groups of 9 (4 bytes each, big-endian); a leading or
/// trailing partial group uses 1–4 bytes. The sign is the inverted top bit
/// of the first byte, and for negative numbers every byte is inverted.
pub fn decode_decimal(r: &mut ByteReader<'_>, precision: usize, scale: usize) -> Result<String> {
    if precision == 0 || precision > 65 || scale > 30 || scale > precision {
        return Err(MySqlError::ProtocolViolation(format!(
            "invalid DECIMAL({precision},{scale})"
        )));
    }
    let int_digits = precision - scale;
    let (int_full, int_rem) = (int_digits / DIG_PER_DEC, int_digits % DIG_PER_DEC);
    let (frac_full, frac_rem) = (scale / DIG_PER_DEC, scale % DIG_PER_DEC);
    let size = int_full * 4 + DIG_TO_BYTES[int_rem] + frac_full * 4 + DIG_TO_BYTES[frac_rem];

    let mut buf = r.bytes(size, "DECIMAL")?.to_vec();
    let negative = buf[0] & 0x80 == 0;
    buf[0] ^= 0x80;
    if negative {
        buf.iter_mut().for_each(|b| *b = !*b);
    }

    let mut g = ByteReader::new(&buf);
    let mut group = |digits: usize| g.uint_be(DIG_TO_BYTES[digits], "DECIMAL group");

    let mut int_str = String::new();
    if int_rem > 0 {
        int_str.push_str(&group(int_rem)?.to_string());
    }
    for _ in 0..int_full {
        int_str.push_str(&format!("{:09}", group(DIG_PER_DEC)?));
    }
    let int_str = int_str.trim_start_matches('0');
    let int_str = if int_str.is_empty() { "0" } else { int_str };

    let mut frac_str = String::new();
    for _ in 0..frac_full {
        frac_str.push_str(&format!("{:09}", group(DIG_PER_DEC)?));
    }
    if frac_rem > 0 {
        frac_str.push_str(&format!("{:0w$}", group(frac_rem)?, w = frac_rem));
    }

    let is_zero = int_str == "0" && frac_str.bytes().all(|b| b == b'0');
    let mut out = String::with_capacity(precision + 2);
    if negative && !is_zero {
        out.push('-');
    }
    out.push_str(int_str);
    if scale > 0 {
        out.push('.');
        out.push_str(&frac_str);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(real_type: u8, meta: u16) -> TableColumn {
        TableColumn {
            name: "c".into(),
            binlog_type: real_type,
            real_type,
            meta,
            nullable: true,
            unsigned: false,
            collation: Some(255),
            labels: Vec::new(),
            geometry_type: None,
            visible: true,
        }
    }

    fn decode(c: &TableColumn, bytes: &[u8]) -> RowValue {
        let mut r = ByteReader::new(bytes);
        let v = read_cell(&mut r, c).unwrap();
        assert!(r.is_empty(), "{} bytes left over", r.remaining());
        v
    }

    #[test]
    fn integers_respect_signedness() {
        let mut c = col(MYSQL_TYPE_TINY, 0);
        assert_eq!(decode(&c, &[200]), RowValue::Int(-56));
        c.unsigned = true;
        assert_eq!(decode(&c, &[200]), RowValue::UInt(200));

        let mut c = col(MYSQL_TYPE_INT24, 0);
        assert_eq!(decode(&c, &[0xFF, 0xFF, 0xFF]), RowValue::Int(-1));
        c.unsigned = true;
        assert_eq!(decode(&c, &[0x00, 0x24, 0xF4]), RowValue::UInt(16_000_000));

        let mut c = col(MYSQL_TYPE_LONGLONG, 0);
        c.unsigned = true;
        assert_eq!(decode(&c, &[0xFF; 8]), RowValue::UInt(u64::MAX));
    }

    #[test]
    fn decimal_positive_negative_and_zero() {
        let mut r = ByteReader::new(&[0x80, 0x00, 0x00, 0x81, 0x63]);
        assert_eq!(decode_decimal(&mut r, 10, 2).unwrap(), "129.99");
        let mut r = ByteReader::new(&[0x7F, 0xFF, 0xFF, 0x7E, 0x9C]);
        assert_eq!(decode_decimal(&mut r, 10, 2).unwrap(), "-129.99");
        let mut r = ByteReader::new(&[0x80, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(decode_decimal(&mut r, 10, 2).unwrap(), "0.00");
        // Leading zeros of the fraction are kept: DECIMAL(5,3) 1.005
        let mut r = ByteReader::new(&[0x81, 0x00, 0x05]);
        assert_eq!(decode_decimal(&mut r, 5, 3).unwrap(), "1.005");
    }

    #[test]
    fn timestamp2_keeps_microseconds() {
        // 1714979289 = 0x6638_81D9, .123456 = 0x01_E240 (fsp 6)
        let c = col(MYSQL_TYPE_TIMESTAMP2, 6);
        assert_eq!(
            decode(&c, &[0x66, 0x38, 0x81, 0xD9, 0x01, 0xE2, 0x40]),
            RowValue::Timestamp(Timestamp {
                secs: 1_714_979_289,
                micros: 123_456
            })
        );
    }

    #[test]
    fn datetime2_with_fraction() {
        // 2026-10-27 14:30:15.456 (fsp 3): fraction stored as 4560 (1/10 000 s)
        let c = col(MYSQL_TYPE_DATETIME2, 3);
        let v = decode(&c, &[0x99, 0xBB, 0x36, 0xE7, 0x8F, 0x11, 0xD0]);
        assert_eq!(v.to_string(), "2026-10-27 14:30:15.456000");
    }

    /// Encodes a TIME2 value the way MySQL's `my_time_packed_to_binary` does,
    /// so the decoder is tested against the real encoding rules.
    fn encode_time2(negative: bool, h: i64, m: i64, s: i64, micros: i64, fsp: usize) -> Vec<u8> {
        let mut packed = (((h << 12) | (m << 6) | s) << 24) + micros;
        if negative {
            packed = -packed;
        }
        let be = |v: i64, n: usize| v.to_be_bytes()[8 - n..].to_vec();
        match fsp {
            0 => be((packed >> 24) + 0x80_0000, 3),
            1..=4 => {
                let (unit, nbytes) = if fsp <= 2 { (10_000, 1) } else { (100, 2) };
                // C semantics: `>>` floors (that is the borrow), `%` truncates
                // toward zero, and the negative fraction is stored wrapped.
                let int_part = packed >> 24;
                let mut frac = (packed % (1 << 24)) / unit;
                if frac < 0 {
                    frac += if nbytes == 1 { 0x100 } else { 0x1_0000 };
                }
                let mut out = be(int_part + 0x80_0000, 3);
                out.extend(be(frac, nbytes));
                out
            }
            _ => be(packed + 0x8000_0000_0000, 6),
        }
    }

    #[test]
    fn time2_positive_negative_every_fsp() {
        let cases = [
            (false, 12, 34, 56, 0, 0, "12:34:56"),
            (true, 12, 34, 56, 0, 0, "-12:34:56"),
            (true, 12, 34, 56, 780_000, 2, "-12:34:56.780000"),
            (true, 12, 34, 56, 789_000, 3, "-12:34:56.789000"),
            (false, 838, 59, 59, 0, 0, "838:59:59"),
            (true, 0, 0, 1, 500_000, 1, "-00:00:01.500000"),
            (true, 0, 0, 0, 1, 6, "-00:00:00.000001"),
            (false, 1, 2, 3, 456_789, 6, "01:02:03.456789"),
        ];
        for (neg, h, m, s, us, fsp, want) in cases {
            let c = col(MYSQL_TYPE_TIME2, fsp as u16);
            let bytes = encode_time2(neg, h, m, s, us, fsp);
            assert_eq!(decode(&c, &bytes).to_string(), want, "fsp {fsp}");
        }
    }

    #[test]
    fn year_zero_is_not_1900() {
        let c = col(MYSQL_TYPE_YEAR, 0);
        assert_eq!(decode(&c, &[0]), RowValue::Year(0));
        assert_eq!(decode(&c, &[124]), RowValue::Year(2024));
    }

    #[test]
    fn enum_and_set_use_labels() {
        let mut e = col(MYSQL_TYPE_ENUM, ((MYSQL_TYPE_ENUM as u16) << 8) | 1);
        e.labels = vec!["small".into(), "medium".into(), "large".into()];
        assert_eq!(decode(&e, &[3]), RowValue::Enum("large".into()));
        assert_eq!(decode(&e, &[0]), RowValue::Enum("".into()));
        assert!(read_cell(&mut ByteReader::new(&[4]), &e).is_err());

        let mut s = col(MYSQL_TYPE_SET, ((MYSQL_TYPE_SET as u16) << 8) | 1);
        s.labels = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        assert_eq!(
            decode(&s, &[0b1010]),
            RowValue::Set(vec!["b".into(), "d".into()])
        );
    }

    #[test]
    fn bit_width_and_big_endian() {
        // BIT(10): meta low byte = 10 % 8 = 2, high byte = 10 / 8 = 1 → 2 bytes
        let c = col(MYSQL_TYPE_BIT, (1 << 8) | 2);
        assert_eq!(
            decode(&c, &[0b10, 0b1010_1010]),
            RowValue::Bit(0b10_1010_1010)
        );
    }

    #[test]
    fn strings_follow_the_column_charset() {
        let mut c = col(MYSQL_TYPE_VARCHAR, 80);
        assert_eq!(decode(&c, &[2, 0xC3, 0xA9]), RowValue::Text("é".into()));
        c.collation = Some(8); // latin1
        assert_eq!(decode(&c, &[1, 0xE9]), RowValue::Text("é".into()));
        c.collation = Some(63); // VARBINARY
        assert_eq!(
            decode(&c, &[2, 0xC3, 0x00]),
            RowValue::Bytes(vec![0xC3, 0x00])
        );

        // TEXT is a BLOB with a charset; BLOB is binary.
        let mut t = col(MYSQL_TYPE_BLOB, 2);
        assert_eq!(decode(&t, &[2, 0, b'h', b'i']), RowValue::Text("hi".into()));
        t.collation = Some(63);
        assert_eq!(
            decode(&t, &[2, 0, b'h', b'i']),
            RowValue::Bytes(b"hi".to_vec())
        );
    }

    #[test]
    fn binary_n_is_padded_back_to_its_length() {
        // BINARY(4) holding 0x61620000: the binlog carries only 'ab'.
        let mut c = col(MYSQL_TYPE_STRING, (0xFE << 8) | 4);
        c.collation = Some(63);
        assert_eq!(
            decode(&c, &[2, b'a', b'b']),
            RowValue::Bytes(vec![b'a', b'b', 0, 0])
        );
    }

    #[test]
    fn char_long_length_prefix() {
        // CHAR(200) utf8mb4 = 800 bytes max: b0 = 0xFE ^ ((800 >> 4) & 0x30) = 0xCE
        let c = col(MYSQL_TYPE_STRING, (0xCE << 8) | 0x20);
        let mut bytes = vec![0x04, 0x01]; // 260, two-byte prefix
        bytes.extend(std::iter::repeat_n(b'a', 260));
        assert_eq!(decode(&c, &bytes), RowValue::Text("a".repeat(260)));
    }

    fn table(columns: Vec<TableColumn>) -> TableMapEvent {
        TableMapEvent {
            table_id: 1,
            schema: "db".into(),
            table: "t".into(),
            columns,
            primary_key: vec![0],
        }
    }

    fn packet(event_type: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[5] = event_type;
        p.extend_from_slice(body);
        p.extend_from_slice(&[0; 4]); // CRC32
        p
    }

    #[test]
    fn partial_row_image_keeps_column_indexes() {
        // (id INT, a INT, tail VARCHAR) with MINIMAL image: before = {id}, after = {tail}
        let mut tail = col(MYSQL_TYPE_VARCHAR, 20);
        tail.name = "tail".into();
        let t = table(vec![col(MYSQL_TYPE_LONG, 0), col(MYSQL_TYPE_LONG, 0), tail]);

        let mut body = vec![1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 3]; // table_id, flags, extra, 3 cols
        body.push(0b001); // before: id
        body.push(0b100); // after: tail
        body.extend_from_slice(&[0, 7, 0, 0, 0]); // before: no NULLs, id = 7
        body.extend_from_slice(&[0, 1, b'd']); // after: no NULLs, tail = 'd'
        let p = packet(UPDATE_ROWS_EVENT_V2, &body);

        let (h, pos) = RowsEventHeader::parse(&p).unwrap();
        let ev = RowsEvent::parse(&p, UPDATE_ROWS_EVENT_V2, h, pos, &t).unwrap();
        let (before, after) = &ev.update_rows[0];
        assert_eq!(before, &vec![(0, RowValue::Int(7))]);
        assert_eq!(after, &vec![(2, RowValue::Text("d".into()))]);
    }

    #[test]
    fn column_count_mismatch_is_rejected() {
        let t = table(vec![col(MYSQL_TYPE_LONG, 0)]);
        let p = packet(
            WRITE_ROWS_EVENT_V2,
            &[1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2, 0b11],
        );
        let (h, pos) = RowsEventHeader::parse(&p).unwrap();
        assert!(RowsEvent::parse(&p, WRITE_ROWS_EVENT_V2, h, pos, &t).is_err());
    }
}
