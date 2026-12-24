//! Maps a TABLE_MAP's column metadata onto the source-neutral
//! [`ColumnType`] / [`TableSchema`] of `changetrail-core`.
//!
//! The mapping must agree with [`read_cell`](super::rows::read_cell): a
//! column's type has to describe exactly the `RowValue` variant its values
//! decode to (see the rule in `changetrail_core::schema`). That is why the
//! two live side by side and share helpers, and why the tests decode a
//! sample value for every type and check `ColumnType::accepts` on it.

use changetrail_core::{ColumnSchema, ColumnType, SourceType, TableSchema};

use crate::errors::{MySqlError, Result};
use crate::protocol::charset::{self, Encoding};
use crate::protocol::constants::*;
use crate::protocol::rows::{fsp, string_max_len};
use crate::protocol::table_map::{TableColumn, TableMapEvent};

/// The neutral schema of a mapped table. Needs the TABLE_MAP's optional
/// metadata (`binlog_row_metadata=FULL`) for names, signedness, charsets
/// and labels; call `require_full_metadata` first.
pub fn table_schema(table: &TableMapEvent) -> Result<TableSchema> {
    let columns = table
        .columns
        .iter()
        .map(|col| {
            Ok(ColumnSchema {
                name: col.name.clone(),
                column_type: column_type(col).map_err(|e| {
                    MySqlError::ProtocolViolation(format!(
                        "{}.{} column '{}': {e}",
                        table.schema, table.table, col.name
                    ))
                })?,
                nullable: col.nullable,
                visible: col.visible,
                source_type: SourceType {
                    code: col.real_type,
                    meta: col.meta,
                    collation: col.collation.unwrap_or(0),
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(TableSchema {
        schema: table.schema.clone(),
        table: table.table.clone(),
        columns,
        primary_key: table.primary_key.clone(),
    })
}

/// The neutral type of one column. Mirrors `read_cell` arm for arm.
pub fn column_type(col: &TableColumn) -> Result<ColumnType> {
    let meta = col.meta;
    let int = |bytes| ColumnType::Int {
        bytes,
        unsigned: col.unsigned,
    };
    Ok(match col.real_type {
        MYSQL_TYPE_TINY => int(1),
        MYSQL_TYPE_SHORT => int(2),
        MYSQL_TYPE_INT24 => int(3),
        MYSQL_TYPE_LONG => int(4),
        MYSQL_TYPE_LONGLONG => int(8),
        MYSQL_TYPE_FLOAT => ColumnType::Float,
        MYSQL_TYPE_DOUBLE => ColumnType::Double,
        MYSQL_TYPE_NEWDECIMAL => ColumnType::Decimal {
            precision: (meta >> 8) as u8,
            scale: (meta & 0xFF) as u8,
        },
        MYSQL_TYPE_YEAR => ColumnType::Year,
        MYSQL_TYPE_DATE => ColumnType::Date,
        MYSQL_TYPE_TIME2 => ColumnType::Time {
            fsp: fsp(meta)? as u8,
        },
        MYSQL_TYPE_DATETIME2 => ColumnType::DateTime {
            fsp: fsp(meta)? as u8,
        },
        MYSQL_TYPE_TIMESTAMP2 => ColumnType::Timestamp {
            fsp: fsp(meta)? as u8,
        },
        // Pre-5.6 temporal formats have no fractional seconds.
        MYSQL_TYPE_TIMESTAMP => ColumnType::Timestamp { fsp: 0 },
        MYSQL_TYPE_DATETIME => ColumnType::DateTime { fsp: 0 },
        MYSQL_TYPE_TIME => ColumnType::Time { fsp: 0 },

        MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
            character(col.collation, u64::from(meta), false)
        }
        MYSQL_TYPE_STRING => {
            let max = string_max_len(meta) as u64;
            // BINARY(n): read_cell pads values back to n bytes.
            character(
                col.collation,
                max,
                col.collation == Some(charset::BINARY_COLLATION),
            )
        }
        MYSQL_TYPE_ENUM => ColumnType::Enum {
            labels: col.labels.clone(),
        },
        MYSQL_TYPE_SET => ColumnType::Set {
            labels: col.labels.clone(),
        },
        MYSQL_TYPE_BIT => {
            let bits = (meta >> 8) * 8 + (meta & 0xFF);
            if !(1..=64).contains(&bits) {
                return Err(MySqlError::ProtocolViolation(format!(
                    "BIT width {bits} out of range"
                )));
            }
            ColumnType::Bit { bits: bits as u8 }
        }
        MYSQL_TYPE_BLOB | MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB => {
            // meta = size of the length prefix (1–4 bytes): TINYBLOB/TINYTEXT
            // hold up to 2^8 - 1 bytes … LONGBLOB/LONGTEXT up to 2^32 - 1.
            if !(1..=4).contains(&meta) {
                return Err(MySqlError::ProtocolViolation(format!(
                    "BLOB length-prefix size {meta} out of range"
                )));
            }
            character(col.collation, (1u64 << (8 * meta)) - 1, false)
        }
        MYSQL_TYPE_GEOMETRY => ColumnType::Geometry,
        MYSQL_TYPE_JSON => ColumnType::Json,
        other => {
            return Err(MySqlError::ProtocolViolation(format!(
                "unsupported column type 0x{other:02X}"
            )))
        }
    })
}

/// Text when the charset can be decoded losslessly, otherwise bytes, the
/// same decision `read_cell` makes for each value.
fn character(collation: Option<u32>, max_bytes: u64, fixed: bool) -> ColumnType {
    match collation.map_or(Encoding::Other, charset::encoding_of) {
        Encoding::Utf8 | Encoding::Latin1 => ColumnType::Text { max_bytes },
        Encoding::Binary | Encoding::Other => ColumnType::Bytes { max_bytes, fixed },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::reader::ByteReader;
    use crate::protocol::rows::read_cell;
    use changetrail_core::RowValue;

    fn col(real_type: u8, meta: u16) -> TableColumn {
        TableColumn {
            name: "c".into(),
            binlog_type: real_type,
            real_type,
            meta,
            nullable: true,
            unsigned: false,
            collation: None,
            labels: Vec::new(),
            geometry_type: None,
            visible: true,
        }
    }

    fn with_collation(mut c: TableColumn, collation: u32) -> TableColumn {
        c.collation = Some(collation);
        c
    }

    fn unsigned(mut c: TableColumn) -> TableColumn {
        c.unsigned = true;
        c
    }

    fn labelled(mut c: TableColumn) -> TableColumn {
        c.labels = vec!["a".into(), "b".into()];
        c
    }

    const UTF8MB4: u32 = 255;
    const LATIN1: u32 = 8;
    const BINARY: u32 = 63;
    const SJIS: u32 = 13; // a charset we don't decode

    /// (column, sample row bytes, expected type) for every supported type.
    #[rustfmt::skip]
    fn cases() -> Vec<(TableColumn, Vec<u8>, ColumnType)> {
        use ColumnType as T;
        vec![
            (col(MYSQL_TYPE_TINY, 0), vec![0xFF], T::Int { bytes: 1, unsigned: false }),
            (unsigned(col(MYSQL_TYPE_TINY, 0)), vec![0xFF], T::Int { bytes: 1, unsigned: true }),
            (col(MYSQL_TYPE_SHORT, 0), vec![1, 0], T::Int { bytes: 2, unsigned: false }),
            (col(MYSQL_TYPE_INT24, 0), vec![1, 0, 0], T::Int { bytes: 3, unsigned: false }),
            (col(MYSQL_TYPE_LONG, 0), vec![1, 0, 0, 0], T::Int { bytes: 4, unsigned: false }),
            (unsigned(col(MYSQL_TYPE_LONGLONG, 0)), vec![1; 8], T::Int { bytes: 8, unsigned: true }),
            (col(MYSQL_TYPE_FLOAT, 4), vec![0; 4], T::Float),
            (col(MYSQL_TYPE_DOUBLE, 8), vec![0; 8], T::Double),
            // DECIMAL(5,2): 3 integer digits (2 bytes) + 2 fraction digits (1 byte)
            (col(MYSQL_TYPE_NEWDECIMAL, 0x0502), vec![0x80, 0x01, 0x02], T::Decimal { precision: 5, scale: 2 }),
            (col(MYSQL_TYPE_YEAR, 0), vec![124], T::Year),
            (col(MYSQL_TYPE_DATE, 0), vec![0x21, 0x9A, 0x0F], T::Date),
            (col(MYSQL_TYPE_TIME2, 3), vec![0x80, 0x10, 0x00, 0x00, 0x00], T::Time { fsp: 3 }),
            (col(MYSQL_TYPE_DATETIME2, 6), vec![0x99, 0xB2, 0x5A, 0x10, 0x00, 0, 0, 1], T::DateTime { fsp: 6 }),
            (col(MYSQL_TYPE_TIMESTAMP2, 0), vec![0x65, 0x53, 0xF1, 0x00], T::Timestamp { fsp: 0 }),
            (col(MYSQL_TYPE_TIMESTAMP, 0), vec![0; 4], T::Timestamp { fsp: 0 }),
            (col(MYSQL_TYPE_DATETIME, 0), vec![0; 8], T::DateTime { fsp: 0 }),
            (col(MYSQL_TYPE_TIME, 0), vec![0; 3], T::Time { fsp: 0 }),
            // VARCHAR(10) utf8mb4: up to 40 bytes, 1-byte length prefix
            (with_collation(col(MYSQL_TYPE_VARCHAR, 40), UTF8MB4), vec![2, b'h', b'i'], T::Text { max_bytes: 40 }),
            (with_collation(col(MYSQL_TYPE_VARCHAR, 300), LATIN1), vec![1, 0, 0xE9], T::Text { max_bytes: 300 }),
            (with_collation(col(MYSQL_TYPE_VARCHAR, 16), BINARY), vec![1, 0xFF], T::Bytes { max_bytes: 16, fixed: false }),
            (with_collation(col(MYSQL_TYPE_VARCHAR, 20), SJIS), vec![1, 0x82], T::Bytes { max_bytes: 20, fixed: false }),
            // CHAR(4) utf8mb4 = 16 bytes; BINARY(4)
            (with_collation(col(MYSQL_TYPE_STRING, 0xFE10), UTF8MB4), vec![1, b'x'], T::Text { max_bytes: 16 }),
            (with_collation(col(MYSQL_TYPE_STRING, 0xFE04), BINARY), vec![1, 0xAB], T::Bytes { max_bytes: 4, fixed: true }),
            (labelled(col(MYSQL_TYPE_ENUM, 0xF701)), vec![2], T::Enum { labels: vec!["a".into(), "b".into()] }),
            (labelled(col(MYSQL_TYPE_SET, 0xF801)), vec![3], T::Set { labels: vec!["a".into(), "b".into()] }),
            // BIT(10): 1 whole byte + 2 bits
            (col(MYSQL_TYPE_BIT, 0x0102), vec![0x03, 0xFF], T::Bit { bits: 10 }),
            (with_collation(col(MYSQL_TYPE_BLOB, 2), UTF8MB4), vec![1, 0, b'z'], T::Text { max_bytes: 65_535 }),
            (with_collation(col(MYSQL_TYPE_BLOB, 4), BINARY), vec![0, 0, 0, 0], T::Bytes { max_bytes: u32::MAX as u64, fixed: false }),
            (with_collation(col(MYSQL_TYPE_BLOB, 1), BINARY), vec![0], T::Bytes { max_bytes: 255, fixed: false }),
            (col(MYSQL_TYPE_GEOMETRY, 4), vec![0, 0, 0, 0], T::Geometry),
            (col(MYSQL_TYPE_JSON, 4), vec![0, 0, 0, 0], T::Json),
        ]
    }

    #[test]
    fn every_type_maps_and_agrees_with_the_decoded_values() {
        for (column, bytes, expected) in cases() {
            let mapped = column_type(&column).unwrap();
            assert_eq!(mapped, expected, "type 0x{:02X}", column.real_type);
            let mut r = ByteReader::new(&bytes);
            let value = read_cell(&mut r, &column)
                .unwrap_or_else(|e| panic!("type 0x{:02X}: {e}", column.real_type));
            assert!(
                r.is_empty(),
                "type 0x{:02X}: bytes left over",
                column.real_type
            );
            assert!(
                mapped.accepts(&value) && value != RowValue::Null,
                "type 0x{:02X}: {mapped:?} doesn't describe {value:?}",
                column.real_type
            );
        }
    }

    #[test]
    fn invalid_metadata_is_an_error() {
        assert!(column_type(&col(MYSQL_TYPE_BIT, 0)).is_err());
        assert!(column_type(&col(MYSQL_TYPE_BLOB, 5)).is_err());
        assert!(column_type(&col(MYSQL_TYPE_TIME2, 7)).is_err());
        assert!(column_type(&col(0xF0, 0)).is_err());
    }

    #[test]
    fn table_schema_keeps_order_names_flags_and_source_type() {
        let mut id = unsigned(col(MYSQL_TYPE_LONG, 0));
        id.name = "id".into();
        id.nullable = false;
        let mut note = with_collation(col(MYSQL_TYPE_VARCHAR, 40), UTF8MB4);
        note.name = "note".into();
        note.visible = false;
        let table = TableMapEvent {
            table_id: 7,
            schema: "shop".into(),
            table: "orders".into(),
            columns: vec![id, note],
            primary_key: vec![0],
        };
        let schema = table_schema(&table).unwrap();
        assert_eq!(
            (schema.schema.as_str(), schema.table.as_str()),
            ("shop", "orders")
        );
        assert_eq!(schema.primary_key, [0]);
        let c0 = &schema.columns[0];
        assert_eq!(
            (c0.name.as_str(), c0.nullable, c0.visible),
            ("id", false, true)
        );
        assert_eq!(
            c0.source_type,
            SourceType {
                code: MYSQL_TYPE_LONG,
                meta: 0,
                collation: 0
            }
        );
        let c1 = &schema.columns[1];
        assert_eq!(
            (c1.name.as_str(), c1.nullable, c1.visible),
            ("note", true, false)
        );
        assert_eq!(c1.source_type.collation, UTF8MB4);
    }

    #[test]
    fn errors_name_the_column() {
        let mut bad = col(0xF0, 0);
        bad.name = "weird".into();
        let table = TableMapEvent {
            table_id: 1,
            schema: "db".into(),
            table: "t".into(),
            columns: vec![bad],
            primary_key: vec![],
        };
        let err = table_schema(&table).unwrap_err().to_string();
        assert!(err.contains("db.t column 'weird'"), "{err}");
    }
}
