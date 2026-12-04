//! TABLE_MAP_EVENT (0x13): the schema a following ROWS event is decoded with.
//!
//! # Why the optional metadata matters
//!
//! A TABLE_MAP always carries one *binlog type code* and a small type-specific
//! *metadata word* per column. That is enough to find where each value starts
//! and ends, but not what the bytes mean:
//!
//! | Needed to decode correctly       | Where it lives                         |
//! |----------------------------------|----------------------------------------|
//! | signed vs. UNSIGNED integer      | optional metadata `SIGNEDNESS`         |
//! | column names                     | optional metadata `COLUMN_NAME`        |
//! | text vs. binary, which charset   | optional metadata `*_CHARSET`          |
//! | ENUM / SET labels                | optional metadata `ENUM_STR_VALUE` / `SET_STR_VALUE` |
//! | primary key                      | optional metadata `SIMPLE_PRIMARY_KEY` / `PRIMARY_KEY_WITH_PREFIX` |
//!
//! MySQL (8.0.1+) writes the full optional metadata only when the server runs
//! with `binlog_row_metadata=FULL`. The capture command checks that at
//! startup, and [`TableMapEvent::require_full_metadata`] checks it again for
//! each table, because events written before the setting was changed can
//! still be in the binlog.
//!
//! The previous implementation read the column names from
//! INFORMATION_SCHEMA instead. That had three problems: it could race with
//! DDL (the names were the table's *current* ones, not the ones at the event),
//! its cache lost the names on every second TABLE_MAP, and it never learned
//! signedness or charsets at all.
//!
//! # Wire layout (event body, after the 19-byte header, without the CRC32 tail)
//!
//! ```text
//! table_id          6 bytes LE
//! flags             2 bytes LE
//! schema            1-byte length + bytes + 0x00
//! table             1-byte length + bytes + 0x00
//! column_count      packed integer (N)
//! column_types      N bytes
//! metadata          packed length (M) + M bytes, type-specific per column
//! null_bitmap       (N+7)/8 bytes, bit i set = column i is nullable
//! optional_metadata until the end: repeated TLV
//!                   [type: 1 byte][length: packed integer][value: length bytes]
//! ```

use crate::errors::{MySqlError, Result};
use crate::protocol::charset;
use crate::protocol::constants::*;
use crate::protocol::reader::ByteReader;

/// Optional-metadata TLV field types (MySQL `Table_map_log_event::Optional_metadata_field_type`).
mod field {
    pub const SIGNEDNESS: u8 = 1;
    pub const DEFAULT_CHARSET: u8 = 2;
    pub const COLUMN_CHARSET: u8 = 3;
    pub const COLUMN_NAME: u8 = 4;
    pub const SET_STR_VALUE: u8 = 5;
    pub const ENUM_STR_VALUE: u8 = 6;
    pub const GEOMETRY_TYPE: u8 = 7;
    pub const SIMPLE_PRIMARY_KEY: u8 = 8;
    pub const PRIMARY_KEY_WITH_PREFIX: u8 = 9;
    pub const ENUM_AND_SET_DEFAULT_CHARSET: u8 = 10;
    pub const ENUM_AND_SET_COLUMN_CHARSET: u8 = 11;
    pub const COLUMN_VISIBILITY: u8 = 12;
}

/// Everything known about one column of a mapped table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableColumn {
    /// Column name (empty only if the server did not send `COLUMN_NAME`).
    pub name: String,
    /// Type code as written in the TABLE_MAP column-type array.
    pub binlog_type: u8,
    /// The actual type. Differs from `binlog_type` only for ENUM and SET,
    /// which the binlog disguises as `MYSQL_TYPE_STRING`.
    pub real_type: u8,
    /// Type-specific metadata word (length, precision/scale, fsp, …).
    pub meta: u16,
    pub nullable: bool,
    /// Only meaningful for numeric columns.
    pub unsigned: bool,
    /// Collation ID, for character, ENUM and SET columns.
    pub collation: Option<u32>,
    /// ENUM labels or SET members, in definition order.
    pub labels: Vec<String>,
    /// GEOMETRY subtype (0 = GEOMETRY, 1 = POINT, …), for spatial columns.
    pub geometry_type: Option<u64>,
    /// `false` for an INVISIBLE column (MySQL 8.0.23+).
    pub visible: bool,
}

/// A parsed TABLE_MAP_EVENT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableMapEvent {
    /// Server-assigned table id, referenced by the ROWS events that follow.
    pub table_id: u64,
    pub schema: String,
    pub table: String,
    pub columns: Vec<TableColumn>,
    /// Primary-key column indexes, in key order (empty if there is no PK).
    pub primary_key: Vec<usize>,
}

impl TableMapEvent {
    /// Parses a TABLE_MAP_EVENT packet: `[0x00 status][19-byte header][body][4-byte CRC32]`.
    pub fn parse(packet: &[u8]) -> Result<Self> {
        if packet.len() < 20 + 4 {
            return Err(MySqlError::ProtocolViolation(
                "TABLE_MAP_EVENT packet too short".into(),
            ));
        }
        Self::parse_body(&packet[20..packet.len() - 4])
    }

    /// Parses the event body (no header, no CRC32 tail).
    pub fn parse_body(body: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(body);

        let table_id = r.uint_le(6, "TABLE_MAP table_id")?;
        r.skip(2, "TABLE_MAP flags")?;

        let schema = read_name(&mut r, "TABLE_MAP schema name")?;
        let table = read_name(&mut r, "TABLE_MAP table name")?;

        let column_count = r.lenenc_len("TABLE_MAP column count")?;
        let types = r.bytes(column_count, "TABLE_MAP column types")?;

        let metadata = r.lenenc_bytes("TABLE_MAP column metadata")?;
        let metas = parse_column_metadata(types, metadata)?;

        let null_bitmap = r.bytes(column_count.div_ceil(8), "TABLE_MAP null bitmap")?;

        let mut columns: Vec<TableColumn> = types
            .iter()
            .zip(metas)
            .enumerate()
            .map(|(i, (&binlog_type, meta))| TableColumn {
                name: String::new(),
                binlog_type,
                real_type: real_type(binlog_type, meta),
                meta,
                nullable: bit_lsb(null_bitmap, i),
                unsigned: false,
                collation: None,
                labels: Vec::new(),
                geometry_type: None,
                visible: true,
            })
            .collect();

        let mut primary_key = Vec::new();
        parse_optional_metadata(r.rest(), &mut columns, &mut primary_key)?;

        Ok(TableMapEvent {
            table_id,
            schema,
            table,
            columns,
            primary_key,
        })
    }

    /// Fails unless the event carried the metadata needed to decode rows
    /// correctly, i.e. the server had `binlog_row_metadata=FULL` when it
    /// wrote this event.
    pub fn require_full_metadata(&self) -> Result<()> {
        if self.columns.iter().any(|c| c.name.is_empty()) {
            return Err(MySqlError::ProtocolViolation(format!(
                "TABLE_MAP for `{}`.`{}` has no column names: the event was written \
                 with binlog_row_metadata=MINIMAL. Without FULL metadata, UNSIGNED \
                 columns, character sets and ENUM/SET values cannot be decoded \
                 correctly. Set binlog_row_metadata=FULL on the source and resume from \
                 a position after the change.",
                self.schema, self.table
            )));
        }
        Ok(())
    }
}

/// `[len: u8][bytes][0x00]`
fn read_name(r: &mut ByteReader<'_>, what: &str) -> Result<String> {
    let len = r.u8(what)? as usize;
    let bytes = r.bytes(len, what)?;
    r.skip(1, what)?; // NUL terminator
    utf8(bytes, what)
}

fn utf8(bytes: &[u8], what: &str) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|e| MySqlError::ProtocolViolation(format!("{what} is not valid UTF-8: {e}")))
}

/// Bitmaps in TABLE_MAP / ROWS events: bit `i` is `byte[i/8] & (1 << (i%8))`.
pub(crate) fn bit_lsb(bitmap: &[u8], i: usize) -> bool {
    bitmap.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
}

/// Bitmaps in optional metadata are the other way round: most significant bit first.
fn bit_msb(bitmap: &[u8], i: usize) -> bool {
    bitmap
        .get(i / 8)
        .is_some_and(|b| b & (0x80 >> (i % 8)) != 0)
}

/// For `MYSQL_TYPE_STRING`, the high metadata byte holds the real type
/// (CHAR, ENUM or SET). For long CHAR columns two of its bits are borrowed
/// for the length, which is why we OR `0x30` back in (see `string_max_len`).
fn real_type(binlog_type: u8, meta: u16) -> u8 {
    if binlog_type == MYSQL_TYPE_STRING {
        let rt = ((meta >> 8) as u8) | 0x30;
        if rt == MYSQL_TYPE_ENUM || rt == MYSQL_TYPE_SET {
            return rt;
        }
    }
    binlog_type
}

/// Splits the metadata block into one word per column.
///
/// The block is *packed*: each type uses 0, 1 or 2 bytes, so getting one
/// size wrong shifts every column after it. The total must come out exactly
/// to the block length, which we check.
fn parse_column_metadata(types: &[u8], block: &[u8]) -> Result<Vec<u16>> {
    let mut r = ByteReader::new(block);
    let mut out = Vec::with_capacity(types.len());
    for &t in types {
        let meta = match t {
            // 2 bytes LE: max length in bytes / BIT (bits%8, bytes)
            MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_BIT => {
                r.u16_le("VARCHAR/BIT metadata")?
            }
            // 2 bytes, precision then scale
            MYSQL_TYPE_NEWDECIMAL => {
                let precision = r.u8("DECIMAL precision")? as u16;
                let scale = r.u8("DECIMAL scale")? as u16;
                (precision << 8) | scale
            }
            // 2 bytes, real type then length (big-endian order on the wire)
            MYSQL_TYPE_STRING | MYSQL_TYPE_ENUM | MYSQL_TYPE_SET => {
                let b0 = r.u8("STRING metadata")? as u16;
                let b1 = r.u8("STRING metadata")? as u16;
                (b0 << 8) | b1
            }
            // 1 byte: length-prefix size / float size / fractional-second precision
            MYSQL_TYPE_BLOB
            | MYSQL_TYPE_TINY_BLOB
            | MYSQL_TYPE_MEDIUM_BLOB
            | MYSQL_TYPE_LONG_BLOB
            | MYSQL_TYPE_JSON
            | MYSQL_TYPE_GEOMETRY
            | MYSQL_TYPE_FLOAT
            | MYSQL_TYPE_DOUBLE
            | MYSQL_TYPE_TIME2
            | MYSQL_TYPE_DATETIME2
            | MYSQL_TYPE_TIMESTAMP2 => r.u8("column metadata")? as u16,
            _ => 0,
        };
        out.push(meta);
    }
    if !r.is_empty() {
        return Err(MySqlError::ProtocolViolation(format!(
            "TABLE_MAP column metadata has {} unexplained trailing bytes \
             (a column type's metadata size is unknown to this decoder)",
            r.remaining()
        )));
    }
    Ok(out)
}

/// Columns covered by `SIGNEDNESS`.
fn is_numeric(real_type: u8) -> bool {
    matches!(
        real_type,
        MYSQL_TYPE_TINY
            | MYSQL_TYPE_SHORT
            | MYSQL_TYPE_INT24
            | MYSQL_TYPE_LONG
            | MYSQL_TYPE_LONGLONG
            | MYSQL_TYPE_NEWDECIMAL
            | MYSQL_TYPE_FLOAT
            | MYSQL_TYPE_DOUBLE
    )
}

/// Columns covered by `DEFAULT_CHARSET` / `COLUMN_CHARSET`: CHAR, VARCHAR and
/// the BLOB/TEXT family (BLOB/BINARY/VARBINARY appear with collation 63).
///
/// JSON and GEOMETRY are *not* counted, even though both are BLOB-like.
/// Verified against MySQL 8.0.46: for a table `(id, j JSON, g GEOMETRY,
/// l1 latin1, u1/u2/u3 utf8mb4, vb, bn, bl binary, l2 latin1)` the server
/// wrote exactly 8 collations. ENUM/SET have their own charset fields.
fn is_character(real_type: u8) -> bool {
    matches!(
        real_type,
        MYSQL_TYPE_STRING
            | MYSQL_TYPE_VAR_STRING
            | MYSQL_TYPE_VARCHAR
            | MYSQL_TYPE_BLOB
            | MYSQL_TYPE_TINY_BLOB
            | MYSQL_TYPE_MEDIUM_BLOB
            | MYSQL_TYPE_LONG_BLOB
    )
}

fn is_enum_or_set(real_type: u8) -> bool {
    real_type == MYSQL_TYPE_ENUM || real_type == MYSQL_TYPE_SET
}

/// Indexes of the columns matching `pred`, in column order.
fn indexes(columns: &[TableColumn], pred: impl Fn(u8) -> bool) -> Vec<usize> {
    columns
        .iter()
        .enumerate()
        .filter(|(_, c)| pred(c.real_type))
        .map(|(i, _)| i)
        .collect()
}

fn parse_optional_metadata(
    block: &[u8],
    columns: &mut [TableColumn],
    primary_key: &mut Vec<usize>,
) -> Result<()> {
    // ENUM/SET labels can arrive before the field that names their charset,
    // so they are kept as raw bytes and decoded after the whole block is read.
    let mut raw_labels: Vec<(usize, Vec<&[u8]>)> = Vec::new();

    let mut r = ByteReader::new(block);
    while !r.is_empty() {
        let kind = r.u8("optional metadata type")?;
        let value = r.lenenc_bytes("optional metadata field")?;
        let mut v = ByteReader::new(value);

        match kind {
            field::SIGNEDNESS => {
                for (n, i) in indexes(columns, is_numeric).into_iter().enumerate() {
                    columns[i].unsigned = bit_msb(value, n);
                }
            }
            field::DEFAULT_CHARSET | field::COLUMN_CHARSET => {
                let targets = indexes(columns, is_character);
                assign_collations(kind == field::DEFAULT_CHARSET, &mut v, &targets, columns)?;
            }
            field::ENUM_AND_SET_DEFAULT_CHARSET | field::ENUM_AND_SET_COLUMN_CHARSET => {
                let targets = indexes(columns, is_enum_or_set);
                assign_collations(
                    kind == field::ENUM_AND_SET_DEFAULT_CHARSET,
                    &mut v,
                    &targets,
                    columns,
                )?;
            }
            field::COLUMN_NAME => {
                for col in columns.iter_mut() {
                    col.name = utf8(v.lenenc_bytes("column name")?, "column name")?;
                }
            }
            field::SET_STR_VALUE | field::ENUM_STR_VALUE => {
                let want = if kind == field::SET_STR_VALUE {
                    MYSQL_TYPE_SET
                } else {
                    MYSQL_TYPE_ENUM
                };
                for i in indexes(columns, |t| t == want) {
                    let count = v.lenenc_len("ENUM/SET label count")?;
                    let labels = (0..count)
                        .map(|_| v.lenenc_bytes("ENUM/SET label"))
                        .collect::<Result<Vec<_>>>()?;
                    raw_labels.push((i, labels));
                }
            }
            field::GEOMETRY_TYPE => {
                for i in indexes(columns, |t| t == MYSQL_TYPE_GEOMETRY) {
                    columns[i].geometry_type = Some(v.lenenc_int("geometry type")?);
                }
            }
            field::SIMPLE_PRIMARY_KEY => {
                while !v.is_empty() {
                    primary_key.push(column_index(&mut v, columns.len(), "primary key")?);
                }
            }
            field::PRIMARY_KEY_WITH_PREFIX => {
                while !v.is_empty() {
                    primary_key.push(column_index(&mut v, columns.len(), "primary key")?);
                    v.lenenc_int("primary key prefix length")?;
                }
            }
            field::COLUMN_VISIBILITY => {
                for (i, col) in columns.iter_mut().enumerate() {
                    col.visible = bit_msb(value, i);
                }
            }
            // Newer servers may add fields; skipping unknown ones is the
            // forward-compatible behaviour the TLV format was designed for.
            _ => {}
        }
    }

    for (i, labels) in raw_labels {
        columns[i].labels = labels
            .into_iter()
            .map(|raw| decode_label(raw, &columns[i]))
            .collect::<Result<_>>()?;
    }
    Ok(())
}

fn column_index(v: &mut ByteReader<'_>, count: usize, what: &str) -> Result<usize> {
    let i = v.lenenc_int(what)? as usize;
    if i >= count {
        return Err(MySqlError::ProtocolViolation(format!(
            "{what} column index {i} out of range ({count} columns)"
        )));
    }
    Ok(i)
}

/// `DEFAULT_CHARSET`: a default collation, then `(index, collation)` pairs for
/// the columns that differ. `index` counts only the targeted columns.
/// `COLUMN_CHARSET`: one collation per targeted column.
fn assign_collations(
    is_default_form: bool,
    v: &mut ByteReader<'_>,
    targets: &[usize],
    columns: &mut [TableColumn],
) -> Result<()> {
    if is_default_form {
        let default = v.lenenc_int("default collation")? as u32;
        for &i in targets {
            columns[i].collation = Some(default);
        }
        while !v.is_empty() {
            let n = v.lenenc_int("charset column index")? as usize;
            let collation = v.lenenc_int("column collation")? as u32;
            let &i = targets.get(n).ok_or_else(|| {
                MySqlError::ProtocolViolation(format!(
                    "charset exception for character column #{n}, but the table has only {}",
                    targets.len()
                ))
            })?;
            columns[i].collation = Some(collation);
        }
    } else {
        for &i in targets {
            columns[i].collation = Some(v.lenenc_int("column collation")? as u32);
        }
        if !v.is_empty() {
            return Err(MySqlError::ProtocolViolation(format!(
                "COLUMN_CHARSET lists more collations than the {} character columns",
                targets.len()
            )));
        }
    }
    Ok(())
}

fn decode_label(raw: &[u8], col: &TableColumn) -> Result<String> {
    let enc = col
        .collation
        .map(charset::encoding_of)
        .unwrap_or(charset::Encoding::Utf8);
    match charset::decode_text(raw, enc) {
        Some(Ok(s)) => Ok(s),
        Some(Err(e)) => Err(MySqlError::ProtocolViolation(format!(
            "ENUM/SET label of column `{}`: {e}",
            col.name
        ))),
        // binary/unsupported charset: accept the label only if it is valid
        // UTF-8 anyway (labels are almost always plain ASCII).
        None => String::from_utf8(raw.to_vec()).map_err(|_| {
            MySqlError::ProtocolViolation(format!(
                "ENUM/SET column `{}` uses collation {:?}, whose labels cannot be decoded yet",
                col.name, col.collation
            ))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a TABLE_MAP body for the given columns.
    fn body(types: &[u8], metadata: &[u8], nullable: &[u8], optional: &[u8]) -> Vec<u8> {
        let mut b = vec![42, 0, 0, 0, 0, 0, 1, 0]; // table_id = 42, flags
        b.extend_from_slice(&[2, b'd', b'b', 0]);
        b.extend_from_slice(&[1, b't', 0]);
        b.push(types.len() as u8);
        b.extend_from_slice(types);
        b.push(metadata.len() as u8);
        b.extend_from_slice(metadata);
        b.extend_from_slice(nullable);
        b.extend_from_slice(optional);
        b
    }

    fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
        let mut v = vec![kind, value.len() as u8];
        v.extend_from_slice(value);
        v
    }

    #[test]
    fn parses_names_signedness_enum_labels_and_pk() {
        // id INT UNSIGNED, size ENUM('s','m') utf8mb4, note VARCHAR(10) latin1
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_STRING, MYSQL_TYPE_VARCHAR];
        let metadata = [MYSQL_TYPE_ENUM, 1, 10, 0];
        let mut opt = Vec::new();
        opt.extend(tlv(field::SIGNEDNESS, &[0x80]));
        opt.extend(tlv(field::DEFAULT_CHARSET, &[8]));
        opt.extend(tlv(
            field::COLUMN_NAME,
            &[
                2, b'i', b'd', 4, b's', b'i', b'z', b'e', 4, b'n', b'o', b't', b'e',
            ],
        ));
        opt.extend(tlv(field::ENUM_STR_VALUE, &[2, 1, b's', 1, b'm']));
        // 255 (utf8mb4_0900_ai_ci) is a 3-byte packed integer on the wire.
        opt.extend(tlv(
            field::ENUM_AND_SET_DEFAULT_CHARSET,
            &[0xFC, 0xFF, 0x00],
        ));
        opt.extend(tlv(field::SIMPLE_PRIMARY_KEY, &[0]));

        let tm = TableMapEvent::parse_body(&body(&types, &metadata, &[0b110], &opt)).unwrap();

        assert_eq!(tm.table_id, 42);
        assert_eq!((tm.schema.as_str(), tm.table.as_str()), ("db", "t"));
        let names: Vec<_> = tm.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["id", "size", "note"]);
        assert!(tm.columns[0].unsigned);
        assert!(!tm.columns[0].nullable && tm.columns[1].nullable);
        assert_eq!(tm.columns[1].real_type, MYSQL_TYPE_ENUM);
        assert_eq!(tm.columns[1].labels, ["s", "m"]);
        assert_eq!(tm.columns[1].collation, Some(255));
        assert_eq!(tm.columns[2].collation, Some(8));
        assert_eq!(tm.primary_key, [0]);
        tm.require_full_metadata().unwrap();
    }

    #[test]
    fn default_charset_exceptions_index_character_columns_only() {
        // a INT, b VARCHAR utf8mb4, c VARCHAR latin1 → exception index 1 (c), not 2.
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_VARCHAR, MYSQL_TYPE_VARCHAR];
        let metadata = [10, 0, 10, 0];
        let opt = tlv(field::DEFAULT_CHARSET, &[0xFC, 0xFF, 0x00, 1, 8]);
        let tm = TableMapEvent::parse_body(&body(&types, &metadata, &[0], &opt)).unwrap();
        assert_eq!(tm.columns[0].collation, None);
        assert_eq!(tm.columns[1].collation, Some(255));
        assert_eq!(tm.columns[2].collation, Some(8));
    }

    #[test]
    fn signedness_bitmap_is_msb_first_over_numeric_columns() {
        // TINY (signed), VARCHAR (not numeric), LONGLONG (unsigned)
        let types = [MYSQL_TYPE_TINY, MYSQL_TYPE_VARCHAR, MYSQL_TYPE_LONGLONG];
        let metadata = [10, 0];
        let opt = tlv(field::SIGNEDNESS, &[0b0100_0000]);
        let tm = TableMapEvent::parse_body(&body(&types, &metadata, &[0], &opt)).unwrap();
        assert!(!tm.columns[0].unsigned);
        assert!(tm.columns[2].unsigned);
    }

    #[test]
    fn minimal_metadata_is_rejected_with_a_clear_message() {
        let tm = TableMapEvent::parse_body(&body(&[MYSQL_TYPE_LONG], &[], &[0], &[])).unwrap();
        let err = tm.require_full_metadata().unwrap_err().to_string();
        assert!(err.contains("binlog_row_metadata=FULL"), "{err}");
    }

    #[test]
    fn metadata_size_mismatch_is_detected() {
        // One LONG (0 metadata bytes) but a 1-byte metadata block.
        assert!(TableMapEvent::parse_body(&body(&[MYSQL_TYPE_LONG], &[7], &[0], &[])).is_err());
    }

    #[test]
    fn truncated_event_is_an_error_not_a_panic() {
        let full = body(&[MYSQL_TYPE_LONG], &[], &[0], &[]);
        for len in 0..full.len() {
            assert!(
                TableMapEvent::parse_body(&full[..len]).is_err(),
                "len {len}"
            );
        }
    }

    /// The exact TABLE_MAP optional metadata MySQL 8.0.46 wrote for
    /// `cs (id INT, j JSON, g GEOMETRY, l1 VARCHAR latin1, u1 VARCHAR utf8mb4,
    /// u2 TEXT utf8mb4, u3 CHAR utf8mb4, vb VARBINARY, bn BINARY, bl BLOB,
    /// l2 TEXT latin1, e2 ENUM latin1)`, captured from the binlog.
    /// It pins down which columns the charset list counts.
    #[test]
    fn real_server_charset_metadata() {
        let types = [
            0x03, 0xf5, 0xff, 0x0f, 0x0f, 0xfc, 0xfe, 0x0f, 0xfe, 0xfc, 0xfc, 0xfe,
        ];
        let metadata = hex("04041400500002fe140a00fe040202f701");
        let mut opt = Vec::new();
        opt.extend(tlv(field::SIGNEDNESS, &hex("00")));
        opt.extend(tlv(
            field::COLUMN_CHARSET,
            &hex("08fcff00fcff00fcff003f3f3f08"),
        ));
        opt.extend(tlv(field::GEOMETRY_TYPE, &hex("00")));
        opt.extend(tlv(
            field::COLUMN_NAME,
            &hex("026964016a0167026c3102753102753202753302766202626e02626c026c32026532"),
        ));
        opt.extend(tlv(field::ENUM_AND_SET_DEFAULT_CHARSET, &hex("08")));
        opt.extend(tlv(field::ENUM_STR_VALUE, &hex("02017801ff")));
        opt.extend(tlv(field::SIMPLE_PRIMARY_KEY, &hex("00")));
        opt.extend(tlv(field::COLUMN_VISIBILITY, &hex("fff0")));

        let tm = TableMapEvent::parse_body(&body(&types, &metadata, &[0xfe, 0x0f], &opt)).unwrap();
        let by_name = |n: &str| tm.columns.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by_name("j").collation, None);
        assert_eq!(by_name("g").collation, None);
        assert_eq!(by_name("g").geometry_type, Some(0));
        assert_eq!(by_name("l1").collation, Some(8));
        assert_eq!(by_name("u3").collation, Some(255));
        assert_eq!(by_name("bl").collation, Some(63));
        assert_eq!(by_name("l2").collation, Some(8));
        assert_eq!(by_name("e2").real_type, MYSQL_TYPE_ENUM);
        assert_eq!(by_name("e2").labels, ["x", "ÿ"]); // latin1 0xFF
        assert!(tm.columns.iter().all(|c| c.visible));
        assert_eq!(tm.primary_key, [0]);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
