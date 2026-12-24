//! The canonical, source-neutral column value model.
//!
//! # Design rules
//!
//! 1. **Lossless.** Every value a source can produce is represented exactly:
//!    full 64-bit unsigned integers, exact decimals, microsecond temporals,
//!    text kept separate from binary data, and MySQL "zero" dates (`0000-00-00`),
//!    which most date libraries (e.g. `chrono`) refuse to represent.
//! 2. **Source-neutral.** Variants describe *what a value is* (an unsigned
//!    integer, a date), never *how a particular source put it on the wire*
//!    (MySQL's `TINY`/`INT24`/`LONGLONG`). Column width, precision, scale and
//!    fractional-second precision belong to the column schema, not to each value.
//! 3. **Self-describing when serialized.** Every value carries its type, so
//!    reading it back reproduces the exact variant: in the trail as a tag byte
//!    (`changetrail-storage`'s codec), and in JSON (`changetrail trail dump`)
//!    as `{"t":"uint","v":200}`. The first trail format wrote plain JSON values
//!    (`200`) and lost the type on reload; see
//!    `docs/learning/01-rowvalue-and-type-fidelity.md`.

use serde::{Deserialize, Serialize};
use std::fmt;

/// One column's value in a captured row image.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "lowercase")]
pub enum RowValue {
    /// SQL `NULL`.
    Null,
    /// Any signed integer (TINYINT … BIGINT).
    Int(i64),
    /// Any unsigned integer (TINYINT UNSIGNED … BIGINT UNSIGNED).
    UInt(u64),
    /// Single-precision float (MySQL `FLOAT`).
    Float(f32),
    /// Double-precision float (MySQL `DOUBLE`).
    Double(f64),
    /// Exact decimal as canonical text, e.g. `"-129.99"`.
    ///
    /// Text rather than `f64` so no digit is ever rounded away.
    Decimal(String),
    /// Character data, decoded to UTF-8 from the column's character set.
    Text(String),
    /// Binary data (`BINARY`, `VARBINARY`, `BLOB`, `GEOMETRY` WKB, and character
    /// data in a charset we cannot yet decode losslessly). Raw in the trail; hex
    /// in JSON.
    Bytes(#[serde(with = "hex_bytes")] Vec<u8>),
    /// Calendar date. May be a MySQL zero date (`0000-00-00`).
    Date(Date),
    /// Time of day *or* an elapsed duration (MySQL `TIME` spans ±838:59:59).
    Time(Time),
    /// Date and time with no time zone (MySQL `DATETIME`).
    DateTime(DateTime),
    /// A UTC instant (MySQL `TIMESTAMP`).
    Timestamp(Timestamp),
    /// MySQL `YEAR`: `0` (the zero year) or 1901–2155.
    Year(u16),
    /// The label of an `ENUM` value. MySQL's "invalid value" index 0 is `""`.
    Enum(String),
    /// The labels that are set in a `SET` value, in definition order.
    Set(Vec<String>),
    /// A `BIT(n)` value, right-aligned (`b'101'` is `5`).
    Bit(u64),
    /// A JSON document as canonical JSON text.
    ///
    /// Text rather than a parsed tree so that exact decimals inside the
    /// document (`{"price": 19.990}`) are not rounded through `f64`.
    Json(String),
}

/// A calendar date. Fields may be zero (MySQL zero / partial-zero dates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

/// A signed duration / time of day with microsecond precision.
///
/// Stored as sign + magnitude so `-00:00:01` (where every field is zero
/// except the sign's meaning) is representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Time {
    pub negative: bool,
    pub hours: u32,
    pub minutes: u8,
    pub seconds: u8,
    pub micros: u32,
}

/// A date and time without time zone, with microsecond precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DateTime {
    pub date: Date,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub micros: u32,
}

/// A UTC instant as seconds + microseconds since the Unix epoch.
///
/// MySQL stores its zero timestamp (`0000-00-00 00:00:00`) as `secs = 0`;
/// a real `TIMESTAMP` can never be exactly the epoch (its minimum is
/// `1970-01-01 00:00:01` UTC), so the two cannot be confused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp {
    pub secs: i64,
    pub micros: u32,
}

/// Writes `.ffffff` when there is a fractional part, nothing otherwise.
fn write_micros(f: &mut fmt::Formatter<'_>, micros: u32) -> fmt::Result {
    if micros > 0 {
        write!(f, ".{micros:06}")
    } else {
        Ok(())
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.negative { "-" } else { "" };
        write!(
            f,
            "{sign}{:02}:{:02}:{:02}",
            self.hours, self.minutes, self.seconds
        )?;
        write_micros(f, self.micros)
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {:02}:{:02}:{:02}",
            self.date, self.hour, self.minute, self.second
        )?;
        write_micros(f, self.micros)
    }
}

impl Timestamp {
    /// Converts to the UTC calendar date and time it denotes.
    pub fn to_utc(&self) -> DateTime {
        let days = self.secs.div_euclid(86_400);
        let secs_of_day = self.secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        DateTime {
            date: Date {
                year: year as u16,
                month: month as u8,
                day: day as u8,
            },
            hour: (secs_of_day / 3600) as u8,
            minute: (secs_of_day % 3600 / 60) as u8,
            second: (secs_of_day % 60) as u8,
            micros: self.micros,
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.secs == 0 && self.micros == 0 {
            // MySQL's zero timestamp, not the epoch (see the type docs).
            return f.write_str("0000-00-00 00:00:00 UTC");
        }
        write!(f, "{} UTC", self.to_utc())
    }
}

/// Days since 1970-01-01 → proleptic Gregorian (year, month, day).
///
/// Howard Hinnant's `civil_from_days` algorithm: exact for every `i64` day
/// count we can meet, with no floating point and no lookup tables.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // day of era [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March-based month
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl fmt::Display for RowValue {
    /// Human-readable form for logs. Binary data shows only its length so
    /// raw bytes never end up in log files.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowValue::Null => f.write_str("NULL"),
            RowValue::Int(v) => write!(f, "{v}"),
            RowValue::UInt(v) => write!(f, "{v}"),
            // `{:?}` is the shortest exact form and uses an exponent when
            // needed (`-2.5e-300`); `{}` would print 300 digits.
            RowValue::Float(v) => write!(f, "{v:?}"),
            RowValue::Double(v) => write!(f, "{v:?}"),
            RowValue::Decimal(v) => f.write_str(v),
            RowValue::Text(s) => write!(f, "'{s}'"),
            RowValue::Bytes(b) => write!(f, "BYTES({} bytes)", b.len()),
            RowValue::Date(d) => write!(f, "{d}"),
            RowValue::Time(t) => write!(f, "{t}"),
            RowValue::DateTime(dt) => write!(f, "{dt}"),
            RowValue::Timestamp(ts) => write!(f, "{ts}"),
            RowValue::Year(y) => write!(f, "{y:04}"),
            RowValue::Enum(s) => write!(f, "'{s}'"),
            RowValue::Set(items) => write!(f, "'{}'", items.join(",")),
            RowValue::Bit(v) => write!(f, "b'{v:b}'"),
            RowValue::Json(s) => f.write_str(s),
        }
    }
}

/// Serializes `Vec<u8>` as a lowercase hex string (compact and JSON-safe).
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        hex::decode(s.as_ref()).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_values() -> Vec<RowValue> {
        vec![
            RowValue::Null,
            RowValue::Int(-56),
            RowValue::Int(i64::MIN),
            RowValue::UInt(200),
            RowValue::UInt(u64::MAX),
            RowValue::Float(1.25),
            RowValue::Double(-2.5e-300),
            RowValue::Decimal("-129.990".into()),
            RowValue::Text("héllo 🌍".into()),
            RowValue::Bytes(vec![0xde, 0xad, 0x00, 0xff]),
            RowValue::Date(Date {
                year: 0,
                month: 0,
                day: 0,
            }),
            RowValue::Time(Time {
                negative: true,
                hours: 838,
                minutes: 59,
                seconds: 59,
                micros: 0,
            }),
            RowValue::DateTime(DateTime {
                date: Date {
                    year: 2024,
                    month: 5,
                    day: 6,
                },
                hour: 7,
                minute: 8,
                second: 9,
                micros: 654_321,
            }),
            RowValue::Timestamp(Timestamp {
                secs: 1_714_979_289,
                micros: 123_456,
            }),
            RowValue::Year(0),
            RowValue::Enum("large".into()),
            RowValue::Set(vec!["b".into(), "d".into()]),
            RowValue::Bit(0b10_1010_1010),
            RowValue::Json(r#"{"k":[1,2.50,null]}"#.into()),
        ]
    }

    /// The core guarantee: serialize → deserialize gives back the *same
    /// variant and value*. The old encoding failed this (Long → LongLong,
    /// Decimal → String, Blob → String).
    #[test]
    fn every_variant_round_trips_exactly() {
        for value in sample_values() {
            let json = serde_json::to_string(&value).unwrap();
            let back: RowValue = serde_json::from_str(&json).unwrap();
            assert_eq!(back, value, "round trip changed the value; json = {json}");
        }
    }

    #[test]
    fn serialized_form_is_tagged() {
        assert_eq!(
            serde_json::to_string(&RowValue::UInt(200)).unwrap(),
            r#"{"t":"uint","v":200}"#
        );
        assert_eq!(
            serde_json::to_string(&RowValue::Bytes(vec![0xde, 0xad])).unwrap(),
            r#"{"t":"bytes","v":"dead"}"#
        );
        assert_eq!(
            serde_json::to_string(&RowValue::Null).unwrap(),
            r#"{"t":"null"}"#
        );
    }

    #[test]
    fn u64_max_survives_json() {
        let json = serde_json::to_string(&RowValue::UInt(u64::MAX)).unwrap();
        assert!(json.contains("18446744073709551615"));
    }

    #[test]
    fn display_formats() {
        let t = Time {
            negative: true,
            hours: 12,
            minutes: 34,
            seconds: 56,
            micros: 789_000,
        };
        assert_eq!(t.to_string(), "-12:34:56.789000");
        assert_eq!(RowValue::Year(0).to_string(), "0000");
        assert_eq!(RowValue::Bit(5).to_string(), "b'101'");
        assert_eq!(
            RowValue::Set(vec!["b".into(), "d".into()]).to_string(),
            "'b,d'"
        );
    }

    #[test]
    fn timestamp_to_utc() {
        // 2024-05-06 07:08:09.123456 UTC
        let ts = Timestamp {
            secs: 1_714_979_289,
            micros: 123_456,
        };
        assert_eq!(ts.to_string(), "2024-05-06 07:08:09.123456 UTC");
        // Leap day and the far end of MySQL's TIMESTAMP range.
        assert_eq!(
            Timestamp {
                secs: 951_782_400,
                micros: 0
            }
            .to_string(),
            "2000-02-29 00:00:00 UTC"
        );
        assert_eq!(
            Timestamp {
                secs: 2_147_483_647,
                micros: 0
            }
            .to_string(),
            "2038-01-19 03:14:07 UTC"
        );
        assert_eq!(
            Timestamp { secs: 0, micros: 0 }.to_string(),
            "0000-00-00 00:00:00 UTC"
        );
    }
}
