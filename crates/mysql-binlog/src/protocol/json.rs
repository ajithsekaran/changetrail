//! Decoder for MySQL's binary JSON format (the `JSON` column type).
//!
//! MySQL never stores JSON as text. In the binlog a JSON value is a tree of
//! typed nodes (see MySQL's `sql-common/json_binary.cc`). We convert it to
//! canonical JSON *text*:
//!
//! ```text
//! value        := type:u8  payload
//! object/array := count  size  [key-entry…]  value-entry…  [keys…]  [values…]
//!                 count/size and offsets are 2 bytes ("small") or 4 bytes ("large")
//! key-entry    := key_offset  key_length:u16
//! value-entry  := type:u8  (inlined scalar | offset)
//! string       := varlen length  utf8 bytes
//! opaque       := mysql_type:u8  varlen length  bytes  (DECIMAL, DATE, TIME, …)
//! ```
//!
//! Every offset is relative to the start of the enclosing object/array, which
//! is why containers are decoded from their own sub-slice.
//!
//! Output matches what `SELECT json_col` prints in MySQL (keys are already
//! stored in MySQL's canonical order), except whitespace: we write none.

use crate::errors::{MySqlError, Result};
use crate::protocol::constants::*;
use crate::protocol::reader::ByteReader;
use crate::protocol::rows::decode_decimal;

const SMALL_OBJECT: u8 = 0x00;
const LARGE_OBJECT: u8 = 0x01;
const SMALL_ARRAY: u8 = 0x02;
const LARGE_ARRAY: u8 = 0x03;
const LITERAL: u8 = 0x04;
const INT16: u8 = 0x05;
const UINT16: u8 = 0x06;
const INT32: u8 = 0x07;
const UINT32: u8 = 0x08;
const INT64: u8 = 0x09;
const UINT64: u8 = 0x0A;
const DOUBLE: u8 = 0x0B;
const STRING: u8 = 0x0C;
const OPAQUE: u8 = 0x0F;

const LITERAL_NULL: u8 = 0x00;
const LITERAL_TRUE: u8 = 0x01;
const LITERAL_FALSE: u8 = 0x02;

/// Nesting limit. MySQL itself caps JSON depth at 100; anything deeper is
/// malformed input, and recursing on it unchecked could overflow the stack.
const MAX_DEPTH: usize = 150;

/// Decodes one binary JSON column value into JSON text.
pub fn decode_json(data: &[u8]) -> Result<String> {
    // A zero-length value is how MySQL writes the JSON `null` literal that
    // results from e.g. an implicit default.
    if data.is_empty() {
        return Ok("null".to_string());
    }
    let mut out = String::with_capacity(data.len() * 2);
    let mut r = ByteReader::new(data);
    let t = r.u8("JSON value type")?;
    write_value(t, r.rest(), &mut out, 0)?;
    Ok(out)
}

fn err(msg: impl Into<String>) -> MySqlError {
    MySqlError::ProtocolViolation(format!("binary JSON: {}", msg.into()))
}

/// Writes the value of type `t` whose payload starts at `data[0]`.
fn write_value(t: u8, data: &[u8], out: &mut String, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(err("document nested too deeply"));
    }
    let mut r = ByteReader::new(data);
    match t {
        SMALL_OBJECT => write_container(data, false, true, out, depth),
        LARGE_OBJECT => write_container(data, true, true, out, depth),
        SMALL_ARRAY => write_container(data, false, false, out, depth),
        LARGE_ARRAY => write_container(data, true, false, out, depth),
        LITERAL => write_literal(r.u8("JSON literal")?, out),
        INT16 => push(out, r.uint_le(2, "JSON int16")? as u16 as i16),
        UINT16 => push(out, r.uint_le(2, "JSON uint16")? as u16),
        INT32 => push(out, r.uint_le(4, "JSON int32")? as u32 as i32),
        UINT32 => push(out, r.uint_le(4, "JSON uint32")? as u32),
        INT64 => push(out, r.u64_le("JSON int64")? as i64),
        UINT64 => push(out, r.u64_le("JSON uint64")?),
        DOUBLE => write_double(f64::from_bits(r.u64_le("JSON double")?), out),
        STRING => {
            let len = varlen(&mut r)?;
            let s = std::str::from_utf8(r.bytes(len, "JSON string")?)
                .map_err(|e| err(format!("string is not UTF-8: {e}")))?;
            write_string(s, out);
            Ok(())
        }
        OPAQUE => {
            let mysql_type = r.u8("JSON opaque type")?;
            let len = varlen(&mut r)?;
            write_opaque(mysql_type, r.bytes(len, "JSON opaque value")?, out)
        }
        other => Err(err(format!("unknown value type 0x{other:02X}"))),
    }
}

fn push(out: &mut String, n: impl std::fmt::Display) -> Result<()> {
    use std::fmt::Write;
    write!(out, "{n}").expect("writing to a String cannot fail");
    Ok(())
}

fn write_literal(lit: u8, out: &mut String) -> Result<()> {
    out.push_str(match lit {
        LITERAL_NULL => "null",
        LITERAL_TRUE => "true",
        LITERAL_FALSE => "false",
        other => return Err(err(format!("unknown literal 0x{other:02X}"))),
    });
    Ok(())
}

/// `{:?}` on f64 is the shortest text that parses back to the same bits and
/// is always valid JSON (`1.0`, `1e300`, `-2.5e-7`). JSON has no NaN/∞ and
/// MySQL cannot store them in a JSON document.
fn write_double(d: f64, out: &mut String) -> Result<()> {
    if !d.is_finite() {
        return Err(err("non-finite double"));
    }
    push(out, format_args!("{d:?}"))
}

/// Writes a JSON string literal with the escapes RFC 8259 requires.
pub(crate) fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = push(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// String lengths: 7 bits per byte, low bits first, high bit = "more bytes".
/// MySQL uses at most 5 bytes (lengths < 2^32).
fn varlen(r: &mut ByteReader<'_>) -> Result<usize> {
    let mut len: u64 = 0;
    for i in 0..5 {
        let b = r.u8("JSON variable-length size")?;
        len |= ((b & 0x7F) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return usize::try_from(len).map_err(|_| err("length too large"));
        }
    }
    Err(err("variable-length size longer than 5 bytes"))
}

fn write_container(
    data: &[u8],
    large: bool,
    is_object: bool,
    out: &mut String,
    depth: usize,
) -> Result<()> {
    let w = if large { 4 } else { 2 }; // width of count, size and offsets
    let mut r = ByteReader::new(data);
    let count = r.uint_le(w, "JSON element count")? as usize;
    let size = r.uint_le(w, "JSON container size")? as usize;
    if size > data.len() {
        return Err(err(format!(
            "container claims {size} bytes, only {} present",
            data.len()
        )));
    }
    // From here on, offsets are only valid inside this container.
    let data = &data[..size];

    // Cheap sanity check before allocating: every element needs at least a
    // value entry (and a key entry for objects).
    let per_elem = if is_object { w + 2 } else { 0 } + 1 + w;
    if count.saturating_mul(per_elem) > size {
        return Err(err(format!("{count} elements cannot fit in {size} bytes")));
    }

    let header = 2 * w;
    let key_entries = if is_object { header } else { 0 };
    let value_entries = key_entries + if is_object { count * (w + 2) } else { header };

    out.push(if is_object { '{' } else { '[' });
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        if is_object {
            let mut k = ByteReader::new(&data[key_entries + i * (w + 2)..]);
            let key_off = k.uint_le(w, "JSON key offset")? as usize;
            let key_len = k.u16_le("JSON key length")? as usize;
            let key = data
                .get(key_off..key_off + key_len)
                .ok_or_else(|| err("key outside its object"))?;
            let key = std::str::from_utf8(key).map_err(|e| err(format!("key not UTF-8: {e}")))?;
            write_string(key, out);
            out.push(':');
        }

        let mut e = ByteReader::new(&data[value_entries + i * (1 + w)..]);
        let t = e.u8("JSON value entry type")?;
        if is_inlined(t, large) {
            // The value sits in the entry itself, in the `w` bytes after the type.
            write_value(t, e.bytes(w, "JSON inlined value")?, out, depth + 1)?;
        } else {
            let off = e.uint_le(w, "JSON value offset")? as usize;
            let payload = data
                .get(off..)
                .ok_or_else(|| err("value outside its container"))?;
            write_value(t, payload, out, depth + 1)?;
        }
    }
    out.push(if is_object { '}' } else { ']' });
    Ok(())
}

/// Scalars small enough to fit in an entry's offset field are stored there.
fn is_inlined(t: u8, large: bool) -> bool {
    match t {
        LITERAL | INT16 | UINT16 => true,
        INT32 | UINT32 => large,
        _ => false,
    }
}

/// Opaque values carry a MySQL type code. Temporals are 8-byte "packed"
/// integers, decimals use the binlog DECIMAL encoding. MySQL prints them as
/// JSON strings (temporals) or numbers (decimals); we do the same.
fn write_opaque(mysql_type: u8, data: &[u8], out: &mut String) -> Result<()> {
    match mysql_type {
        MYSQL_TYPE_NEWDECIMAL => {
            let mut r = ByteReader::new(data);
            let precision = r.u8("JSON decimal precision")? as usize;
            let scale = r.u8("JSON decimal scale")? as usize;
            let s = decode_decimal(&mut r, precision, scale)?;
            out.push_str(&s);
            Ok(())
        }
        MYSQL_TYPE_DATE | MYSQL_TYPE_TIME | MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => {
            let packed = ByteReader::new(data).u64_le("JSON packed temporal")? as i64;
            write_string(&packed_temporal(mysql_type, packed), out);
            Ok(())
        }
        // Anything else (e.g. a BLOB cast to JSON) MySQL renders as
        // "base64:type<N>:<data>"; keep the same form so nothing is lost.
        other => {
            write_string(&format!("base64:type{other}:{}", base64(data)), out);
            Ok(())
        }
    }
}

/// MySQL's in-memory "packed" temporal integer → text, as MySQL prints it
/// inside JSON (DATETIME/TIMESTAMP/TIME always with 6 fractional digits).
///
/// Layout (magnitude; the sign of the whole number is the sign of a TIME):
/// `frac:24 | second:6 | minute:6 | hour:10 (TIME) or 5 | day:5 | year*13+month:17`
fn packed_temporal(mysql_type: u8, packed: i64) -> String {
    let negative = packed < 0;
    let v = packed.unsigned_abs();
    let micros = v % (1 << 24);
    let int_part = v >> 24;
    if mysql_type == MYSQL_TYPE_TIME {
        let hour = (int_part >> 12) % (1 << 10);
        let minute = (int_part >> 6) % (1 << 6);
        let second = int_part % (1 << 6);
        let sign = if negative { "-" } else { "" };
        return format!("{sign}{hour:02}:{minute:02}:{second:02}.{micros:06}");
    }
    let ymd = int_part >> 17;
    let hms = int_part % (1 << 17);
    let ym = ymd >> 5;
    let (year, month, day) = (ym / 13, ym % 13, ymd % (1 << 5));
    if mysql_type == MYSQL_TYPE_DATE {
        return format!("{year:04}-{month:02}-{day:02}");
    }
    let (hour, minute, second) = (hms >> 12, (hms >> 6) % (1 << 6), hms % (1 << 6));
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06}")
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalars() {
        assert_eq!(decode_json(&[]).unwrap(), "null");
        assert_eq!(decode_json(&[LITERAL, LITERAL_TRUE]).unwrap(), "true");
        assert_eq!(decode_json(&[INT16, 0xFE, 0xFF]).unwrap(), "-2");
        assert_eq!(
            decode_json(&[UINT64, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap(),
            "18446744073709551615"
        );
        let mut d = vec![DOUBLE];
        d.extend_from_slice(&1.5f64.to_le_bytes());
        assert_eq!(decode_json(&d).unwrap(), "1.5");
        assert_eq!(
            decode_json(&[STRING, 4, b'a', b'"', b'\n', b'b']).unwrap(),
            r#""a\"\nb""#
        );
    }

    /// `{"a": 1, "bc": [true, "x"]}` laid out by hand in the small format.
    #[test]
    fn nested_object_and_array() {
        // Inner array [true, "x"]: count=2, size, 2 value entries (3 bytes each), then "x".
        // header 4 + entries 6 = offset 10 for the string.
        let inner: Vec<u8> = vec![
            2,
            0,
            13,
            0, // count, size = 13
            LITERAL,
            LITERAL_TRUE,
            0, // inlined true
            STRING,
            10,
            0, // string at offset 10
            1,
            b'x', // "x"
            0,    // padding to make size meaningful
        ];
        // Outer object: count=2, size, key entries (4 bytes each) at 4,
        // value entries (3 bytes each) at 12, keys at 18 ("a"), 19 ("bc"),
        // inner array at 21.
        let mut outer: Vec<u8> = vec![
            2,
            0,
            0,
            0, // count, size (patched below)
            18,
            0,
            1,
            0, // key "a" at 18, len 1
            19,
            0,
            2,
            0, // key "bc" at 19, len 2
            INT16,
            1,
            0, // inlined 1
            SMALL_ARRAY,
            21,
            0, // array at 21
            b'a',
            b'b',
            b'c',
        ];
        outer.extend_from_slice(&inner);
        let size = outer.len() as u16;
        outer[2..4].copy_from_slice(&size.to_le_bytes());

        let mut doc = vec![SMALL_OBJECT];
        doc.extend_from_slice(&outer);
        assert_eq!(decode_json(&doc).unwrap(), r#"{"a":1,"bc":[true,"x"]}"#);
    }

    #[test]
    fn opaque_decimal_and_datetime() {
        // DECIMAL(4,2) 12.34 → int part 2 digits (1 byte), frac 2 digits (1 byte).
        // [OPAQUE][mysql type][payload length = 4][precision][scale][digits…]
        let dec = vec![OPAQUE, MYSQL_TYPE_NEWDECIMAL, 4, 4, 2, 0x80 | 12, 34];
        assert_eq!(decode_json(&dec).unwrap(), "12.34");

        // DATETIME 2024-05-06 07:08:09.5 as a packed integer
        let ymd: i64 = ((2024 * 13 + 5) << 5) | 6;
        let hms: i64 = (7 << 12) | (8 << 6) | 9;
        let packed = (((ymd << 17) | hms) << 24) + 500_000;
        let mut dt = vec![OPAQUE, MYSQL_TYPE_DATETIME, 8];
        dt.extend_from_slice(&packed.to_le_bytes());
        assert_eq!(decode_json(&dt).unwrap(), r#""2024-05-06 07:08:09.500000""#);
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        // Container claiming a huge element count.
        assert!(decode_json(&[SMALL_OBJECT, 0xFF, 0xFF, 4, 0]).is_err());
        // Value offset past the container.
        assert!(decode_json(&[SMALL_ARRAY, 1, 0, 7, 0, STRING, 0xFF, 0]).is_err());
        // Every truncation of a valid document.
        let doc = [STRING, 3, b'a', b'b', b'c'];
        for n in 1..doc.len() {
            assert!(decode_json(&doc[..n]).is_err(), "len {n}");
        }
    }

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
