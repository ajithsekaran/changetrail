//! Checks a whole trail without changing it (`changetrail trail verify`).
//!
//! Three layers are checked, each building on the one before:
//!
//! 1. **Storage:** segment files are numbered without gaps; every header is
//!    valid and belongs to the same trail; LSNs run on without gaps across
//!    segments; every frame's CRC matches; complete segments end on a unit
//!    boundary; `HEAD` points at a unit boundary with the right LSN.
//! 2. **Records:** every body decodes.
//! 3. **Meaning:** `Begin`/`Commit` pairs match (XID, announced change
//!    count), changes sit inside transactions and refer to a known
//!    `table_ref`, images have one entry per column, and every value fits
//!    its column's type and nullability; each later segment opens with a
//!    preamble when the trail has a `SourceInfo`.
//!
//! Consumer cursors are checked too, the same way a reader checks its own.
//!
//! Bytes after `HEAD` are not problems: readers can't see them yet. They
//! are reported as *unpublished*, and the part after the last complete
//! unit (a unit being written, or crash leftovers) as the *torn tail*,
//! which recovery would cut off. Verification never
//! takes the writer's lock, so it is safe while capture runs.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use changetrail_core::{RowValue, TableSchema};

use crate::crc::{crc32c, crc32c_append};
use crate::error::{Result, TrailError};
use crate::frame::{FrameHeader, FRAME_CRC_LEN, FRAME_HEADER_LEN};
use crate::head::{read_head, HeadState};
use crate::reader::{TrailReader, CONSUMERS_DIR};
use crate::record::{Image, RecordBody, RowChange};
use crate::segment::{TrailId, SEGMENT_HEADER_LEN};
use crate::writer::{list_segments, read_segment_header, segment_path};

const HEADER_LEN: u64 = SEGMENT_HEADER_LEN as u64;
const MAX_PROBLEMS: usize = 100;

/// One thing wrong with the trail. `segment` 0 means the trail as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub segment: u64,
    pub offset: u64,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.segment == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(
                f,
                "segment {} offset {}: {}",
                self.segment, self.offset, self.message
            )
        }
    }
}

/// What [`verify`] found.
#[derive(Debug, Default)]
pub struct VerifyReport {
    pub trail_id: Option<TrailId>,
    pub head: Option<HeadState>,
    pub segments: u64,
    pub bytes: u64,
    pub units: u64,
    pub records: u64,
    pub transactions: u64,
    pub changes: u64,
    /// First and last LSN of the valid frames.
    pub lsn_range: Option<(u64, u64)>,
    /// Bytes after `HEAD`: not visible to readers yet. This includes a
    /// complete unit whose `HEAD` update was lost (the writer republishes
    /// it on restart) as well as the torn tail below.
    pub unpublished_bytes: u64,
    /// Bytes after the last complete unit (a unit being written, or crash
    /// leftovers): what recovery would cut off.
    pub torn_tail_bytes: u64,
    /// Consumers whose cursor is valid, with the LSN they have applied.
    pub consumers: Vec<(String, u64)>,
    pub problems: Vec<Problem>,
    /// Problems beyond the first 100, counted but not listed.
    pub problems_omitted: u64,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Verifies the trail in `dir`. Returns `Err` only when there is nothing to
/// verify (no trail) or the directory can't be listed; everything wrong
/// *in* the trail is a [`Problem`] in the report.
pub fn verify(dir: &Path) -> Result<VerifyReport> {
    let ids = list_segments(dir)?;
    let head = read_head(dir)?;
    if ids.is_empty() && head.is_none() {
        return Err(TrailError::Storage(format!(
            "no trail in {}: no segment files and no HEAD",
            dir.display()
        )));
    }
    let mut v = Verifier {
        dir: dir.to_path_buf(),
        report: VerifyReport {
            head,
            ..VerifyReport::default()
        },
        catalog: HashMap::new(),
        tx: None,
        expected_lsn: None,
        trail_has_source: false,
    };
    v.run(&ids);
    v.check_consumers();
    Ok(v.report)
}

struct OpenTx {
    xid: u64,
    announced: u32,
    seen: u32,
}

struct Verifier {
    dir: PathBuf,
    report: VerifyReport,
    catalog: HashMap<u32, TableSchema>,
    tx: Option<OpenTx>,
    expected_lsn: Option<u64>,
    trail_has_source: bool,
}

/// Where the durable data of a segment ends.
#[derive(Clone, Copy)]
enum Durable {
    /// The whole file (an older segment, or no HEAD to say otherwise).
    Whole,
    /// Up to this offset; after it, the unpublished tail.
    To(u64),
}

impl Verifier {
    fn problem(&mut self, segment: u64, offset: u64, message: impl Into<String>) {
        if self.report.problems.len() < MAX_PROBLEMS {
            self.report.problems.push(Problem {
                segment,
                offset,
                message: message.into(),
            });
        } else {
            self.report.problems_omitted += 1;
        }
    }

    fn run(&mut self, ids: &[u64]) {
        let head = self.report.head;
        match (head, ids.is_empty()) {
            (None, _) => self.problem(0, 0, "HEAD is missing, or both of its slots are damaged"),
            (Some(h), true) => self.problem(
                0,
                0,
                format!(
                    "HEAD describes segment {}, but there are no segment files",
                    h.segment_id
                ),
            ),
            (Some(h), false) if !ids.contains(&h.segment_id) => self.problem(
                0,
                0,
                format!(
                    "HEAD points to segment {}, which doesn't exist",
                    h.segment_id
                ),
            ),
            _ => {}
        }
        for pair in ids.windows(2) {
            if pair[1] != pair[0] + 1 {
                self.problem(
                    0,
                    0,
                    format!("segments {}..{} are missing", pair[0] + 1, pair[1] - 1),
                );
            }
        }
        for (i, &id) in ids.iter().enumerate() {
            if i > 0 && id != ids[i - 1] + 1 {
                self.expected_lsn = None; // can't check across a gap
            }
            let durable = match head {
                Some(h) if h.segment_id == id => Durable::To(h.end_offset),
                Some(h) if h.segment_id < id => Durable::To(HEADER_LEN),
                _ => Durable::Whole,
            };
            self.segment(id, i == 0, durable);
        }
        if let (Some(h), Some(trail_id)) = (head, self.report.trail_id) {
            if h.trail_id != trail_id {
                self.problem(
                    0,
                    0,
                    format!(
                        "HEAD belongs to trail {}, the segments to {trail_id}",
                        h.trail_id
                    ),
                );
            }
        }
    }

    fn segment(&mut self, id: u64, first: bool, durable: Durable) {
        let path = segment_path(&self.dir, id);
        let header = match read_segment_header(&path) {
            Ok(h) => h,
            Err(e) => {
                self.problem(id, 0, format!("unreadable segment header: {e}"));
                self.expected_lsn = None;
                return;
            }
        };
        self.report.segments += 1;
        match self.report.trail_id {
            None => self.report.trail_id = Some(header.trail_id),
            Some(t) if t != header.trail_id => self.problem(
                id,
                0,
                format!(
                    "belongs to another trail ({}, expected {t})",
                    header.trail_id
                ),
            ),
            _ => {}
        }
        if header.segment_id != id {
            self.problem(id, 0, format!("header says segment {}", header.segment_id));
        }
        if let Some(expected) = self.expected_lsn {
            if header.first_lsn != expected {
                self.problem(
                    id,
                    0,
                    format!("starts at LSN {}, expected {expected}", header.first_lsn),
                );
            }
        }
        self.expected_lsn = Some(header.first_lsn);

        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => return self.problem(id, 0, format!("cannot open: {e}")),
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(e) => return self.problem(id, 0, format!("cannot stat: {e}")),
        };
        self.report.bytes += file_len;
        if let Err(e) = file.seek(SeekFrom::Start(HEADER_LEN)) {
            return self.problem(id, 0, format!("cannot read: {e}"));
        }

        let mut offset = HEADER_LEN;
        let mut unit_end = HEADER_LEN;
        let mut lsn_at_unit_end = header.first_lsn - 1;
        let mut first_record_of_segment = true;
        let mut stopped: Option<(u64, String)> = None;
        // Whether HEAD (if it points into this segment) lands on a boundary.
        let mut head_checked = !matches!(durable, Durable::To(e) if e > HEADER_LEN);
        if let Durable::To(HEADER_LEN) = durable {
            if self.report.head.is_some_and(|h| h.segment_id == id)
                && self
                    .report
                    .head
                    .is_some_and(|h| h.last_lsn != header.first_lsn - 1)
            {
                self.problem(id, HEADER_LEN, "HEAD's LSN doesn't match the segment start");
            }
        }

        while offset < file_len {
            let frame = match read_one(&mut file, offset, file_len) {
                Ok(f) => f,
                Err(Stop::Tail(why)) => {
                    stopped = Some((offset, why));
                    break;
                }
                Err(Stop::Fatal(why)) => {
                    self.problem(id, offset, why);
                    stopped = Some((offset, String::new()));
                    break;
                }
            };
            let lsn = frame.header.lsn;
            self.report.records += 1;
            self.report.lsn_range = Some(match self.report.lsn_range {
                None => (lsn, lsn),
                Some((a, _)) => (a, lsn),
            });
            if let Some(expected) = self.expected_lsn {
                if lsn != expected {
                    self.problem(id, offset, format!("LSN {lsn}, expected {expected}"));
                }
            }
            self.expected_lsn = Some(lsn + 1);

            match RecordBody::decode(frame.header.record_type, &frame.body) {
                Ok(body) => {
                    if first_record_of_segment
                        && !first
                        && self.trail_has_source
                        && !matches!(body, RecordBody::SourceInfo { .. })
                    {
                        self.problem(
                            id,
                            offset,
                            "segment doesn't start with a SourceInfo preamble",
                        );
                    }
                    if first && first_record_of_segment {
                        self.trail_has_source = matches!(body, RecordBody::SourceInfo { .. });
                    }
                    self.meaning(id, offset, lsn, body);
                }
                Err(e) => self.problem(id, offset, format!("LSN {lsn}: {e}")),
            }
            first_record_of_segment = false;

            offset += frame.header.frame_len() as u64;
            if frame.header.ends_unit() {
                if let Some(tx) = self.tx.take() {
                    self.problem(
                        id,
                        offset,
                        format!("unit ends inside transaction xid {}", tx.xid),
                    );
                }
                self.report.units += 1;
                unit_end = offset;
                lsn_at_unit_end = lsn;
                if let Durable::To(e) = durable {
                    if e == unit_end {
                        head_checked = true;
                        if let Some(h) = self.report.head {
                            if h.last_lsn != lsn {
                                self.problem(
                                    id,
                                    offset,
                                    format!(
                                        "HEAD says last LSN {}, the unit here ends at {lsn}",
                                        h.last_lsn
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Whatever follows the last complete unit. `stopped` holds where
        // reading stopped and why (empty if already reported as a problem).
        let leftover = file_len.saturating_sub(unit_end);
        let durable_end = match durable {
            Durable::To(e) => e,
            Durable::Whole => file_len,
        };
        if unit_end >= durable_end {
            // Beyond HEAD: a unit in progress, or crash leftovers.
            if let Durable::To(e) = durable {
                self.report.unpublished_bytes += file_len.saturating_sub(e);
            }
            self.report.torn_tail_bytes += leftover;
            self.tx = None; // an unfinished transaction there doesn't count
        } else {
            match stopped {
                // The real cause: damage inside the durable region.
                Some((o, why)) if !why.is_empty() => {
                    self.problem(id, o, format!("{why} (inside the durable region)"))
                }
                Some(_) => {} // already reported
                None if matches!(durable, Durable::To(_)) => self.problem(
                    id,
                    unit_end,
                    format!(
                        "HEAD says {durable_end} bytes are durable, but complete units end at \
                         {unit_end} (LSN {lsn_at_unit_end})"
                    ),
                ),
                None => self.problem(id, unit_end, "segment ends inside a unit"),
            }
        }
        if !head_checked {
            if let Durable::To(e) = durable {
                if unit_end >= e {
                    self.problem(id, e, "HEAD doesn't point at the end of a unit");
                }
            }
        }
    }

    fn meaning(&mut self, seg: u64, offset: u64, lsn: u64, body: RecordBody) {
        match body {
            RecordBody::SourceInfo { .. } => {}
            RecordBody::TableSchema { table_ref, schema } => {
                if let Some(known) = self.catalog.get(&table_ref) {
                    if *known != schema {
                        self.problem(
                            seg,
                            offset,
                            format!("table_ref {table_ref} redefined with a different schema"),
                        );
                    }
                }
                self.catalog.insert(table_ref, schema);
            }
            RecordBody::Begin {
                xid, change_count, ..
            } => {
                if let Some(open) = &self.tx {
                    let msg = format!("Begin (xid {xid}) inside open transaction xid {}", open.xid);
                    self.problem(seg, offset, msg);
                }
                self.tx = Some(OpenTx {
                    xid,
                    announced: change_count,
                    seen: 0,
                });
            }
            RecordBody::Change { table_ref, change } => {
                self.report.changes += 1;
                match &mut self.tx {
                    Some(tx) => tx.seen += 1,
                    None => self.problem(
                        seg,
                        offset,
                        format!("LSN {lsn}: change outside a transaction"),
                    ),
                }
                let Some(schema) = self.catalog.get(&table_ref) else {
                    return self.problem(
                        seg,
                        offset,
                        format!("LSN {lsn}: unknown table_ref {table_ref}"),
                    );
                };
                let images: Vec<&Image> = match &change {
                    RowChange::Insert { after } => vec![after],
                    RowChange::Update { before, after } => vec![before, after],
                    RowChange::Delete { before } => vec![before],
                };
                if let Some(why) = images.iter().find_map(|image| image_problem(schema, image)) {
                    let msg = format!("LSN {lsn} ({}.{}): {why}", schema.schema, schema.table);
                    self.problem(seg, offset, msg);
                }
            }
            RecordBody::Commit { xid, .. } => match self.tx.take() {
                None => self.problem(seg, offset, format!("Commit (xid {xid}) without Begin")),
                Some(tx) => {
                    self.report.transactions += 1;
                    if tx.xid != xid {
                        self.problem(
                            seg,
                            offset,
                            format!("Commit xid {xid} closes Begin xid {}", tx.xid),
                        );
                    }
                    if tx.seen != tx.announced {
                        self.problem(
                            seg,
                            offset,
                            format!(
                                "Begin announced {} changes, the transaction has {}",
                                tx.announced, tx.seen
                            ),
                        );
                    }
                }
            },
            RecordBody::Position { .. } | RecordBody::Ddl { .. } => {
                if self.tx.is_some() {
                    self.problem(
                        seg,
                        offset,
                        format!("LSN {lsn}: Position/Ddl inside a transaction"),
                    );
                }
            }
        }
    }

    fn check_consumers(&mut self) {
        let dir = self.dir.join(CONSUMERS_DIR);
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        let mut ids: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_suffix(".cursor").map(str::to_owned)
            })
            .collect();
        ids.sort();
        for id in ids {
            match TrailReader::open(&self.dir, &id) {
                Ok(r) => self.report.consumers.push((id, r.cursor().last_lsn)),
                Err(e) => self.problem(0, 0, format!("consumer '{id}': {e}")),
            }
        }
    }
}

/// Why an image doesn't fit its table, if it doesn't.
fn image_problem(schema: &TableSchema, image: &Image) -> Option<String> {
    if image.len() != schema.columns.len() {
        return Some(format!(
            "image has {} columns, the schema {}",
            image.len(),
            schema.columns.len()
        ));
    }
    schema
        .columns
        .iter()
        .zip(image)
        .find_map(|(col, value)| match value {
            Some(RowValue::Null) if !col.nullable => {
                Some(format!("NULL in NOT NULL column `{}`", col.name))
            }
            Some(v) if !col.column_type.accepts(v) => Some(format!(
                "column `{}` of type {:?} holds {}",
                col.name,
                col.column_type,
                variant_name(v)
            )),
            _ => None,
        })
}

fn variant_name(v: &RowValue) -> &'static str {
    match v {
        RowValue::Null => "NULL",
        RowValue::Int(_) => "Int",
        RowValue::UInt(_) => "UInt",
        RowValue::Float(_) => "Float",
        RowValue::Double(_) => "Double",
        RowValue::Decimal(_) => "Decimal",
        RowValue::Text(_) => "Text",
        RowValue::Bytes(_) => "Bytes",
        RowValue::Date(_) => "Date",
        RowValue::Time(_) => "Time",
        RowValue::DateTime(_) => "DateTime",
        RowValue::Timestamp(_) => "Timestamp",
        RowValue::Year(_) => "Year",
        RowValue::Enum(_) => "Enum",
        RowValue::Set(_) => "Set",
        RowValue::Bit(_) => "Bit",
        RowValue::Json(_) => "Json",
    }
}

struct Frame {
    header: FrameHeader,
    body: Vec<u8>,
}

enum Stop {
    /// The file ends, or turns to garbage, here: fine beyond HEAD.
    Tail(String),
    /// Intact but unreadable by this build: always a problem.
    Fatal(String),
}

/// Reads the frame at `offset` (where `file` is positioned).
fn read_one(file: &mut File, offset: u64, file_len: u64) -> std::result::Result<Frame, Stop> {
    let io = |e: std::io::Error| Stop::Fatal(format!("read error: {e}"));
    if file_len - offset < FRAME_HEADER_LEN as u64 {
        return Err(Stop::Tail("incomplete frame header".into()));
    }
    let mut head = [0u8; FRAME_HEADER_LEN];
    file.read_exact(&mut head).map_err(io)?;
    let header = FrameHeader::parse(&head).map_err(|e| Stop::Tail(e.to_string()))?;
    if offset + header.frame_len() as u64 > file_len {
        return Err(Stop::Tail(format!(
            "frame of {} bytes runs past the end of the file",
            header.frame_len()
        )));
    }
    let mut body = vec![0u8; header.body_len];
    let mut crc = [0u8; FRAME_CRC_LEN];
    file.read_exact(&mut body).map_err(io)?;
    file.read_exact(&mut crc).map_err(io)?;
    let stored = u32::from_le_bytes(crc);
    let actual = crc32c_append(crc32c(&head), &body);
    if stored != actual {
        return Err(Stop::Tail(format!(
            "frame CRC32C mismatch (stored 0x{stored:08X}, computed 0x{actual:08X})"
        )));
    }
    header
        .check_known()
        .map_err(|e| Stop::Fatal(e.to_string()))?;
    Ok(Frame { header, body })
}

#[cfg(test)]
mod tests;
