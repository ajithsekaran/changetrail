//! Source-neutral table schemas.
//!
//! A target (ClickHouse first) needs to know each column's type to create
//! its tables and interpret values, but must never depend on MySQL's type
//! codes. [`ColumnType`] describes a column in neutral terms; the source
//! crate (`mysql-binlog`) maps its own types onto it.
//!
//! # Rule: the type describes the values
//!
//! A column's type says which [`RowValue`](crate::RowValue) variant its
//! non-NULL values use:
//!
//! | `ColumnType` | values |
//! |---|---|
//! | `Int { unsigned: false, .. }` / `Int { unsigned: true, .. }` | `Int` / `UInt` |
//! | `Float`, `Double`, `Decimal` | `Float`, `Double`, `Decimal` |
//! | `Text` | `Text` |
//! | `Bytes`, `Geometry` | `Bytes` |
//! | `Date`, `Time`, `DateTime`, `Timestamp`, `Year` | the variant of the same name |
//! | `Enum`, `Set`, `Bit`, `Json` | the variant of the same name |
//!
//! So character data in a charset that can't be decoded losslessly has the
//! type `Bytes`, because that is what its values are.

use serde::{Deserialize, Serialize};

use crate::RowValue;

/// What kind of data a column holds, independent of the source database.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ColumnType {
    /// Integer stored in `bytes` bytes (1, 2, 3, 4 or 8).
    Int { bytes: u8, unsigned: bool },
    /// Single-precision float.
    Float,
    /// Double-precision float.
    Double,
    /// Exact decimal with `precision` digits, `scale` of them after the point.
    Decimal { precision: u8, scale: u8 },
    /// Character data, decoded to UTF-8. `max_bytes` is the column's
    /// maximum length in the source's encoding (MySQL limits bytes, not
    /// characters).
    Text { max_bytes: u64 },
    /// Binary data. `fixed`: every value is exactly `max_bytes` long
    /// (MySQL `BINARY(n)`).
    Bytes { max_bytes: u64, fixed: bool },
    /// Calendar date.
    Date,
    /// Time of day or duration, with `fsp` fractional-second digits (0–6).
    Time { fsp: u8 },
    /// Date and time without time zone.
    DateTime { fsp: u8 },
    /// UTC instant.
    Timestamp { fsp: u8 },
    /// Year (MySQL `YEAR`).
    Year,
    /// One of `labels`.
    Enum { labels: Vec<String> },
    /// Any subset of `labels`.
    Set { labels: Vec<String> },
    /// Bit field of `bits` bits (1–64).
    Bit { bits: u8 },
    /// JSON document.
    Json,
    /// Spatial value as well-known binary (WKB), with MySQL's 4-byte SRID
    /// prefix.
    Geometry,
}

impl ColumnType {
    /// Whether `value` is a valid value for a column of this type, per the
    /// table in the module docs. `Null` is accepted here; whether the
    /// column may be NULL is [`ColumnSchema::nullable`].
    pub fn accepts(&self, value: &RowValue) -> bool {
        use ColumnType as C;
        use RowValue as V;
        matches!(
            (self, value),
            (_, V::Null)
                | (
                    C::Int {
                        unsigned: false,
                        ..
                    },
                    V::Int(_)
                )
                | (C::Int { unsigned: true, .. }, V::UInt(_))
                | (C::Float, V::Float(_))
                | (C::Double, V::Double(_))
                | (C::Decimal { .. }, V::Decimal(_))
                | (C::Text { .. }, V::Text(_))
                | (C::Bytes { .. } | C::Geometry, V::Bytes(_))
                | (C::Date, V::Date(_))
                | (C::Time { .. }, V::Time(_))
                | (C::DateTime { .. }, V::DateTime(_))
                | (C::Timestamp { .. }, V::Timestamp(_))
                | (C::Year, V::Year(_))
                | (C::Enum { .. }, V::Enum(_))
                | (C::Set { .. }, V::Set(_))
                | (C::Bit { .. }, V::Bit(_))
                | (C::Json, V::Json(_))
        )
    }
}

/// The source's own description of a column type, kept for diagnostics and
/// for tools that understand that source. Targets should use
/// [`ColumnType`]; these numbers mean something only to the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SourceType {
    /// Source type code (for MySQL: the `MYSQL_TYPE_*` value).
    pub code: u8,
    /// Source type metadata (for MySQL: the TABLE_MAP metadata word).
    pub meta: u16,
    /// Collation id for character data; 0 when the column has none.
    pub collation: u32,
}

/// One column of a table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub name: String,
    pub column_type: ColumnType,
    pub nullable: bool,
    /// `false` for a column hidden from `SELECT *` (MySQL `INVISIBLE`).
    /// Its values are still captured.
    pub visible: bool,
    pub source_type: SourceType,
}

/// A table's structure at one point in time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TableSchema {
    /// Database (MySQL schema) name.
    pub schema: String,
    pub table: String,
    /// Columns in table order; row images list values in this order.
    pub columns: Vec<ColumnSchema>,
    /// Primary-key column indexes, in key order; empty if there is none.
    pub primary_key: Vec<usize>,
}
