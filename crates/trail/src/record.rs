//! Record bodies of trail format v3 (spec §4.3): what each record means.
//!
//! The writer and reader move opaque `(record type, body)` pairs; this
//! module gives them meaning. [`RecordBody`] is the typed form, with
//! [`encode`](RecordBody::encode) and [`decode`](RecordBody::decode) laid
//! out exactly as the spec says. Like the value codec, the bytes follow the
//! spec, not the Rust types, and byte-exact tests pin them down.
//!
//! Decoding is strict: unknown record types, operation codes or flags,
//! stray bits in a bitmap, out-of-range key columns and leftover bytes are
//! all errors. Bodies are decoded only after their frame's CRC matched, so
//! these errors mean "written by another format version or a buggy
//! writer" and surface as [`TrailError::Incompatible`].

use changetrail_core::{ColumnSchema, ColumnType, RowValue, SourceType, TableSchema};

use crate::codec::{DecodeResult, Decoder, Encoder};
use crate::error::{Result, TrailError};
use crate::reader::Record;
use crate::writer::{UnitBuilder, UnitInfo};

/// Record type codes (spec §4.3). Part of the format: never renumber.
pub mod record_type {
    pub const SOURCE_INFO: u8 = 0x01;
    pub const TABLE_SCHEMA: u8 = 0x02;
    pub const BEGIN: u8 = 0x03;
    pub const CHANGE: u8 = 0x04;
    pub const COMMIT: u8 = 0x05;
    pub const POSITION: u8 = 0x06;
    pub const DDL: u8 = 0x07;
    // 0x20–0x2F are reserved for snapshot records.
}

/// A position in the source's change log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePos {
    pub binlog_file: String,
    pub binlog_pos: u64,
    /// The source's executed GTID set at this position, once GTID support
    /// exists; `None` until then.
    pub gtid_set: Option<String>,
}

/// One MySQL GTID: the originating server's UUID and its transaction number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gtid {
    pub server_uuid: [u8; 16],
    pub gno: u64,
}

/// A row image: one entry per table column, in column order. `None` means
/// the column isn't in this image (MySQL `binlog_row_image=MINIMAL` or
/// `NOBLOB`); `Some(RowValue::Null)` is an SQL NULL.
pub type Image = Vec<Option<RowValue>>;

/// What happened to one row. Each operation carries exactly the images it
/// has, so an insert without an after-image can't be built.
#[derive(Debug, Clone, PartialEq)]
pub enum RowChange {
    Insert { after: Image },
    Update { before: Image, after: Image },
    Delete { before: Image },
}

/// The typed body of a trail record.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordBody {
    /// First record of a trail: which server it captures, and from where.
    SourceInfo {
        server_uuid: String,
        server_version: String,
        start: SourcePos,
    },
    /// A table's schema, referred to by `table_ref` from `Change` records.
    /// A new `table_ref` is used whenever a table's schema changes.
    TableSchema { table_ref: u32, schema: TableSchema },
    /// Start of a source transaction.
    Begin {
        xid: u64,
        gtid: Option<Gtid>,
        /// Source commit time, microseconds since the Unix epoch.
        commit_ts_us: u64,
        /// Number of `Change` records in the transaction.
        change_count: u32,
        start: SourcePos,
    },
    /// One row change.
    Change { table_ref: u32, change: RowChange },
    /// End of a source transaction. `next` is where capture resumes.
    Commit {
        xid: u64,
        gtid: Option<Gtid>,
        next: SourcePos,
    },
    /// Progress without a transaction (idle source, filtered tables).
    Position { next: SourcePos, ts_us: u64 },
    /// A DDL statement, recorded for information.
    Ddl {
        schema: String,
        query: String,
        next: SourcePos,
    },
}

const OP_INSERT: u8 = 1;
const OP_UPDATE: u8 = 2;
const OP_DELETE: u8 = 3;

const COLUMN_NULLABLE: u8 = 0x01;
const COLUMN_INVISIBLE: u8 = 0x02;

mod type_tag {
    pub const INT: u8 = 1;
    pub const FLOAT: u8 = 2;
    pub const DOUBLE: u8 = 3;
    pub const DECIMAL: u8 = 4;
    pub const TEXT: u8 = 5;
    pub const BYTES: u8 = 6;
    pub const DATE: u8 = 7;
    pub const TIME: u8 = 8;
    pub const DATETIME: u8 = 9;
    pub const TIMESTAMP: u8 = 10;
    pub const YEAR: u8 = 11;
    pub const ENUM: u8 = 12;
    pub const SET: u8 = 13;
    pub const BIT: u8 = 14;
    pub const JSON: u8 = 15;
    pub const GEOMETRY: u8 = 16;
}

impl RecordBody {
    /// The record type code this body is stored under.
    pub fn record_type(&self) -> u8 {
        use record_type::*;
        match self {
            RecordBody::SourceInfo { .. } => SOURCE_INFO,
            RecordBody::TableSchema { .. } => TABLE_SCHEMA,
            RecordBody::Begin { .. } => BEGIN,
            RecordBody::Change { .. } => CHANGE,
            RecordBody::Commit { .. } => COMMIT,
            RecordBody::Position { .. } => POSITION,
            RecordBody::Ddl { .. } => DDL,
        }
    }

    /// Appends the body's bytes (not the frame) to `e`.
    pub fn encode(&self, e: &mut Encoder<'_>) {
        match self {
            RecordBody::SourceInfo {
                server_uuid,
                server_version,
                start,
            } => {
                e.str(server_uuid);
                e.str(server_version);
                put_pos(e, start);
            }
            RecordBody::TableSchema { table_ref, schema } => {
                e.u32(*table_ref);
                put_table_schema(e, schema);
            }
            RecordBody::Begin {
                xid,
                gtid,
                commit_ts_us,
                change_count,
                start,
            } => {
                e.u64(*xid);
                put_gtid(e, gtid);
                e.u64(*commit_ts_us);
                e.u32(*change_count);
                put_pos(e, start);
            }
            RecordBody::Change { table_ref, change } => encode_change(e, *table_ref, change),
            RecordBody::Commit { xid, gtid, next } => {
                e.u64(*xid);
                put_gtid(e, gtid);
                put_pos(e, next);
            }
            RecordBody::Position { next, ts_us } => {
                put_pos(e, next);
                e.u64(*ts_us);
            }
            RecordBody::Ddl {
                schema,
                query,
                next,
            } => {
                e.str(schema);
                e.str(query);
                put_pos(e, next);
            }
        }
    }

    /// The body's bytes on their own.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode(&mut Encoder::new(&mut buf));
        buf
    }

    /// Decodes a body stored under `record_type`.
    pub fn decode(record_type: u8, body: &[u8]) -> Result<Self> {
        use record_type::*;
        let mut d = Decoder::new(body);
        let decoded = match record_type {
            SOURCE_INFO => RecordBody::SourceInfo {
                server_uuid: d.str()?.to_owned(),
                server_version: d.str()?.to_owned(),
                start: get_pos(&mut d)?,
            },
            TABLE_SCHEMA => RecordBody::TableSchema {
                table_ref: d.u32()?,
                schema: get_table_schema(&mut d)?,
            },
            BEGIN => RecordBody::Begin {
                xid: d.u64()?,
                gtid: get_gtid(&mut d)?,
                commit_ts_us: d.u64()?,
                change_count: d.u32()?,
                start: get_pos(&mut d)?,
            },
            CHANGE => {
                let op_at = d.position();
                let op = d.u8()?;
                let table_ref = d.u32()?;
                let change = match op {
                    OP_INSERT => RowChange::Insert {
                        after: get_image(&mut d)?,
                    },
                    OP_UPDATE => RowChange::Update {
                        before: get_image(&mut d)?,
                        after: get_image(&mut d)?,
                    },
                    OP_DELETE => RowChange::Delete {
                        before: get_image(&mut d)?,
                    },
                    other => {
                        return Err(d
                            .error_at(op_at, format!("unknown operation {other}"))
                            .into())
                    }
                };
                RecordBody::Change { table_ref, change }
            }
            COMMIT => RecordBody::Commit {
                xid: d.u64()?,
                gtid: get_gtid(&mut d)?,
                next: get_pos(&mut d)?,
            },
            POSITION => RecordBody::Position {
                next: get_pos(&mut d)?,
                ts_us: d.u64()?,
            },
            DDL => RecordBody::Ddl {
                schema: d.str()?.to_owned(),
                query: d.str()?.to_owned(),
                next: get_pos(&mut d)?,
            },
            other => {
                return Err(TrailError::Incompatible(format!(
                    "unknown record type 0x{other:02X} (written by a newer version?)"
                )))
            }
        };
        d.finish()?;
        Ok(decoded)
    }
}

/// Encodes a `Change` body from borrowed parts, so a caller holding a
/// [`RowChange`] (possibly with large values) needn't clone it into a
/// [`RecordBody`]. Same bytes as `RecordBody::Change`.
pub fn encode_change(e: &mut Encoder<'_>, table_ref: u32, change: &RowChange) {
    match change {
        RowChange::Insert { after } => {
            e.u8(OP_INSERT);
            e.u32(table_ref);
            put_image(e, after);
        }
        RowChange::Update { before, after } => {
            e.u8(OP_UPDATE);
            e.u32(table_ref);
            put_image(e, before);
            put_image(e, after);
        }
        RowChange::Delete { before } => {
            e.u8(OP_DELETE);
            e.u32(table_ref);
            put_image(e, before);
        }
    }
}

impl Record {
    /// Decodes this record's body.
    pub fn decode(&self) -> Result<RecordBody> {
        RecordBody::decode(self.record_type, &self.body).map_err(|e| match e {
            TrailError::Incompatible(m) => {
                TrailError::Incompatible(format!("record at LSN {}: {m}", self.lsn))
            }
            other => other,
        })
    }
}

impl UnitBuilder<'_> {
    /// Adds a typed record to the unit; returns its LSN.
    pub fn add_record(&mut self, body: &RecordBody) -> Result<u64> {
        self.record(body.record_type(), |e| body.encode(e))
    }

    /// Adds a typed record that closes the unit, and writes the unit.
    pub fn commit_record(self, body: &RecordBody) -> Result<UnitInfo> {
        self.commit(body.record_type(), |e| body.encode(e))
    }
}

// ── encoding helpers ──────────────────────────────────────────────────

fn put_opt_str(e: &mut Encoder<'_>, s: &Option<String>) {
    match s {
        None => e.u8(0),
        Some(s) => {
            e.u8(1);
            e.str(s);
        }
    }
}

fn put_pos(e: &mut Encoder<'_>, pos: &SourcePos) {
    e.str(&pos.binlog_file);
    e.u64(pos.binlog_pos);
    put_opt_str(e, &pos.gtid_set);
}

fn put_gtid(e: &mut Encoder<'_>, gtid: &Option<Gtid>) {
    match gtid {
        None => e.u8(0),
        Some(g) => {
            e.u8(1);
            e.raw(&g.server_uuid);
            e.u64(g.gno);
        }
    }
}

/// `column_count: varint, present bitmap (bit i of byte i/8 = column i),
/// then each present value in column order.`
fn put_image(e: &mut Encoder<'_>, image: &Image) {
    e.varint(image.len() as u64);
    let mut bitmap = vec![0u8; image.len().div_ceil(8)];
    for (i, v) in image.iter().enumerate() {
        if v.is_some() {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }
    e.raw(&bitmap);
    for v in image.iter().flatten() {
        e.value(v);
    }
}

fn put_labels(e: &mut Encoder<'_>, labels: &[String]) {
    e.varint(labels.len() as u64);
    for l in labels {
        e.str(l);
    }
}

fn put_column_type(e: &mut Encoder<'_>, t: &ColumnType) {
    use type_tag::*;
    match t {
        ColumnType::Int { bytes, unsigned } => {
            e.u8(INT);
            e.u8(*bytes);
            e.u8(u8::from(*unsigned));
        }
        ColumnType::Float => e.u8(FLOAT),
        ColumnType::Double => e.u8(DOUBLE),
        ColumnType::Decimal { precision, scale } => {
            e.u8(DECIMAL);
            e.u8(*precision);
            e.u8(*scale);
        }
        ColumnType::Text { max_bytes } => {
            e.u8(TEXT);
            e.varint(*max_bytes);
        }
        ColumnType::Bytes { max_bytes, fixed } => {
            e.u8(BYTES);
            e.varint(*max_bytes);
            e.u8(u8::from(*fixed));
        }
        ColumnType::Date => e.u8(DATE),
        ColumnType::Time { fsp } => {
            e.u8(TIME);
            e.u8(*fsp);
        }
        ColumnType::DateTime { fsp } => {
            e.u8(DATETIME);
            e.u8(*fsp);
        }
        ColumnType::Timestamp { fsp } => {
            e.u8(TIMESTAMP);
            e.u8(*fsp);
        }
        ColumnType::Year => e.u8(YEAR),
        ColumnType::Enum { labels } => {
            e.u8(ENUM);
            put_labels(e, labels);
        }
        ColumnType::Set { labels } => {
            e.u8(SET);
            put_labels(e, labels);
        }
        ColumnType::Bit { bits } => {
            e.u8(BIT);
            e.u8(*bits);
        }
        ColumnType::Json => e.u8(JSON),
        ColumnType::Geometry => e.u8(GEOMETRY),
    }
}

fn put_table_schema(e: &mut Encoder<'_>, s: &TableSchema) {
    e.str(&s.schema);
    e.str(&s.table);
    e.varint(s.columns.len() as u64);
    for c in &s.columns {
        e.str(&c.name);
        let mut flags = 0;
        if c.nullable {
            flags |= COLUMN_NULLABLE;
        }
        if !c.visible {
            flags |= COLUMN_INVISIBLE;
        }
        e.u8(flags);
        put_column_type(e, &c.column_type);
        e.u8(c.source_type.code);
        e.u16(c.source_type.meta);
        e.varint(u64::from(c.source_type.collation));
    }
    e.varint(s.primary_key.len() as u64);
    for &i in &s.primary_key {
        e.varint(i as u64);
    }
}

// ── decoding helpers ──────────────────────────────────────────────────

fn get_opt_str(d: &mut Decoder<'_>) -> DecodeResult<Option<String>> {
    Ok(if d.bool()? {
        Some(d.str()?.to_owned())
    } else {
        None
    })
}

fn get_pos(d: &mut Decoder<'_>) -> DecodeResult<SourcePos> {
    Ok(SourcePos {
        binlog_file: d.str()?.to_owned(),
        binlog_pos: d.u64()?,
        gtid_set: get_opt_str(d)?,
    })
}

fn get_gtid(d: &mut Decoder<'_>) -> DecodeResult<Option<Gtid>> {
    if !d.bool()? {
        return Ok(None);
    }
    Ok(Some(Gtid {
        server_uuid: d.raw(16)?.try_into().expect("16 bytes"),
        gno: d.u64()?,
    }))
}

/// A count that must fit in what's left of the body, given that each item
/// takes at least `bits_per_item` bits. Checked before allocating.
fn get_count(d: &mut Decoder<'_>, bits_per_item: u64, what: &str) -> DecodeResult<usize> {
    let at = d.position();
    let n = d.varint()?;
    if n > d.remaining() as u64 * 8 / bits_per_item {
        return Err(d.error_at(
            at,
            format!(
                "{what} count {n} can't fit in the remaining {} bytes",
                d.remaining()
            ),
        ));
    }
    Ok(n as usize)
}

fn get_image(d: &mut Decoder<'_>) -> DecodeResult<Image> {
    // Each column takes at least one bitmap bit.
    let count = get_count(d, 1, "column")?;
    let bitmap = d.raw(count.div_ceil(8))?;
    if count % 8 != 0 && bitmap[count / 8] >> (count % 8) != 0 {
        return Err(d.error("image bitmap has bits set beyond the last column"));
    }
    let mut image = Vec::with_capacity(count);
    for i in 0..count {
        image.push(if bitmap[i / 8] & (1 << (i % 8)) != 0 {
            Some(d.value()?)
        } else {
            None
        });
    }
    Ok(image)
}

fn get_labels(d: &mut Decoder<'_>) -> DecodeResult<Vec<String>> {
    let count = get_count(d, 8, "label")?;
    (0..count).map(|_| d.str().map(str::to_owned)).collect()
}

fn get_column_type(d: &mut Decoder<'_>) -> DecodeResult<ColumnType> {
    use type_tag::*;
    let at = d.position();
    Ok(match d.u8()? {
        INT => ColumnType::Int {
            bytes: d.u8()?,
            unsigned: d.bool()?,
        },
        FLOAT => ColumnType::Float,
        DOUBLE => ColumnType::Double,
        DECIMAL => ColumnType::Decimal {
            precision: d.u8()?,
            scale: d.u8()?,
        },
        TEXT => ColumnType::Text {
            max_bytes: d.varint()?,
        },
        BYTES => ColumnType::Bytes {
            max_bytes: d.varint()?,
            fixed: d.bool()?,
        },
        DATE => ColumnType::Date,
        TIME => ColumnType::Time { fsp: d.u8()? },
        DATETIME => ColumnType::DateTime { fsp: d.u8()? },
        TIMESTAMP => ColumnType::Timestamp { fsp: d.u8()? },
        YEAR => ColumnType::Year,
        ENUM => ColumnType::Enum {
            labels: get_labels(d)?,
        },
        SET => ColumnType::Set {
            labels: get_labels(d)?,
        },
        BIT => ColumnType::Bit { bits: d.u8()? },
        JSON => ColumnType::Json,
        GEOMETRY => ColumnType::Geometry,
        other => return Err(d.error_at(at, format!("unknown column type tag {other}"))),
    })
}

fn get_table_schema(d: &mut Decoder<'_>) -> DecodeResult<TableSchema> {
    let schema = d.str()?.to_owned();
    let table = d.str()?.to_owned();
    // A column takes at least name length + flags + type + source = 5 bytes.
    let count = get_count(d, 40, "column")?;
    let mut columns = Vec::with_capacity(count);
    for _ in 0..count {
        let name = d.str()?.to_owned();
        let flags_at = d.position();
        let flags = d.u8()?;
        if flags & !(COLUMN_NULLABLE | COLUMN_INVISIBLE) != 0 {
            return Err(d.error_at(flags_at, format!("unknown column flags 0x{flags:02X}")));
        }
        let column_type = get_column_type(d)?;
        let code = d.u8()?;
        let meta = d.u16()?;
        let collation_at = d.position();
        let collation = u32::try_from(d.varint()?)
            .map_err(|_| d.error_at(collation_at, "collation id exceeds 32 bits"))?;
        columns.push(ColumnSchema {
            name,
            column_type,
            nullable: flags & COLUMN_NULLABLE != 0,
            visible: flags & COLUMN_INVISIBLE == 0,
            source_type: SourceType {
                code,
                meta,
                collation,
            },
        });
    }
    let pk_count = get_count(d, 8, "primary-key column")?;
    let mut primary_key = Vec::with_capacity(pk_count);
    for _ in 0..pk_count {
        let at = d.position();
        let index = d.varint()?;
        if index >= count as u64 {
            return Err(d.error_at(
                at,
                format!("primary-key column {index} doesn't exist ({count} columns)"),
            ));
        }
        primary_key.push(index as usize);
    }
    Ok(TableSchema {
        schema,
        table,
        columns,
        primary_key,
    })
}

#[cfg(test)]
mod tests;
