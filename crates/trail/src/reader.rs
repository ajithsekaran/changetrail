//! The trail format v3 reader: whole units, never beyond `HEAD`, and
//! cursors that can only point at the end of a unit.
//!
//! ```no_run
//! # use changetrail_storage::TrailReader;
//! # fn apply(_: &changetrail_storage::Unit) {}
//! # fn main() -> changetrail_storage::Result<()> {
//! let mut reader = TrailReader::open("data/trail", "clickhouse")?;
//! while let Some(unit) = reader.next_unit()? {
//!     apply(&unit);          // make the target durable first...
//!     reader.commit(&unit)?; // ...then move the cursor past the unit
//! }
//! # Ok(()) }
//! ```
//!
//! # Guarantees
//!
//! - **Only durable data.** The reader never reads past the watermark in
//!   `HEAD` (design D5), so it never sees a unit that a crash could still
//!   remove. Inside the watermark, an incomplete or damaged frame is an
//!   error, never a reason to wait.
//! - **Whole units.** [`next_unit`](TrailReader::next_unit) returns a
//!   complete unit (a transaction, a `Position` record, a segment preamble)
//!   or nothing. [`commit`](TrailReader::commit) takes a unit, so a cursor
//!   can't point into the middle of a transaction (defect B4).
//! - **Cursors fit their trail.** A cursor records the trail id and the LSN
//!   of the frame that ends at its offset; both are checked when the reader
//!   opens, so a cursor from a recreated trail or a hand-edited file is an
//!   error rather than a silent jump.
//!
//! Units are held in memory. Very large transactions will be streamed from
//! disk once capture can spill them (a later step); the API stays the same.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::crc::{crc32c, crc32c_append};
use crate::error::{Result, TrailError};
use crate::frame::{FrameHeader, FRAME_CRC_LEN, FRAME_HEADER_LEN};
use crate::fsutil::write_atomic;
use crate::head::{read_head, HeadState};
use crate::scan::{FrameScanner, ScanStep};
use crate::segment::{SegmentHeader, TrailId, FORMAT_VERSION, SEGMENT_HEADER_LEN};
use crate::writer::{list_segments, read_segment_header, segment_path};

const HEADER_LEN: u64 = SEGMENT_HEADER_LEN as u64;

/// Directory (inside the trail directory) holding consumer cursors.
pub const CONSUMERS_DIR: &str = "consumers";
const CURSOR_EXT: &str = "cursor";
const CURSOR_MAGIC: [u8; 4] = *b"CTCR";
const CURSOR_LEN: usize = 64;
const MAX_CONSUMER_ID_LEN: usize = 64;

/// One record of a unit, as stored: its type, LSN and encoded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub record_type: u8,
    pub lsn: u64,
    pub body: Vec<u8>,
}

/// A complete unit read from the trail. Only the reader creates these, so a
/// unit's position is always a real unit boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    segment_id: u64,
    offset: u64,
    end_offset: u64,
    records: Vec<Record>,
}

impl Unit {
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn into_records(self) -> Vec<Record> {
        self.records
    }

    pub fn first_lsn(&self) -> u64 {
        self.records[0].lsn
    }

    pub fn last_lsn(&self) -> u64 {
        self.records[self.records.len() - 1].lsn
    }

    pub fn segment_id(&self) -> u64 {
        self.segment_id
    }

    /// Offset of the unit's first frame in its segment.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Offset just past the unit's last frame.
    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }
}

/// A consumer's committed position: just past a unit (or at the start of
/// the trail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub trail_id: TrailId,
    pub segment_id: u64,
    pub offset: u64,
    /// LSN of the frame that ends at `offset`; one less than the segment's
    /// first LSN when `offset` is just past the segment header.
    pub last_lsn: u64,
}

impl Cursor {
    /// 64 bytes: magic `"CTCR"`, version (u16), reserved (u16), trail id,
    /// segment id, offset, last LSN (u64 each), 12 reserved bytes, CRC32C
    /// of bytes 0–59.
    fn encode(&self) -> [u8; CURSOR_LEN] {
        let mut b = [0u8; CURSOR_LEN];
        b[0..4].copy_from_slice(&CURSOR_MAGIC);
        b[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[8..24].copy_from_slice(self.trail_id.as_bytes());
        b[24..32].copy_from_slice(&self.segment_id.to_le_bytes());
        b[32..40].copy_from_slice(&self.offset.to_le_bytes());
        b[40..48].copy_from_slice(&self.last_lsn.to_le_bytes());
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let b: &[u8; CURSOR_LEN] = b.try_into().map_err(|_| {
            TrailError::Corrupt(format!(
                "cursor file has {} bytes, expected {CURSOR_LEN}",
                b.len()
            ))
        })?;
        if b[0..4] != CURSOR_MAGIC {
            return Err(TrailError::Corrupt("not a changetrail cursor file".into()));
        }
        let version = u16::from_le_bytes([b[4], b[5]]);
        if version != FORMAT_VERSION {
            return Err(TrailError::Incompatible(format!(
                "cursor is format v{version}; this build reads v{FORMAT_VERSION}"
            )));
        }
        let stored = u32::from_le_bytes(b[60..64].try_into().expect("4 bytes"));
        if stored != crc32c(&b[..60]) {
            return Err(TrailError::Corrupt("cursor file CRC32C mismatch".into()));
        }
        if b[6..8] != [0, 0] || b[48..60] != [0; 12] {
            return Err(TrailError::Incompatible(
                "cursor has reserved bytes set that this build doesn't know".into(),
            ));
        }
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"));
        Ok(Self {
            trail_id: TrailId::from_bytes(b[8..24].try_into().expect("16 bytes")),
            segment_id: u64_at(24),
            offset: u64_at(32),
            last_lsn: u64_at(40),
        })
    }

    /// Path of a consumer's cursor file.
    pub fn path(trail_dir: &Path, consumer_id: &str) -> PathBuf {
        trail_dir
            .join(CONSUMERS_DIR)
            .join(format!("{consumer_id}.{CURSOR_EXT}"))
    }
}

/// Reads a trail for one consumer.
pub struct TrailReader {
    dir: PathBuf,
    consumer_id: String,
    trail_id: TrailId,
    /// Last committed position (what's on disk).
    committed: Cursor,
    /// Where reading continues: the end of the last unit returned.
    pos: Cursor,
    /// Open segment `pos.segment_id`.
    file: File,
    /// Last `HEAD` state read; refreshed when the reader reaches it.
    head: HeadState,
    /// Opened with [`TrailReader::open_from_start`]: no cursor file, and
    /// `commit` is refused.
    read_only: bool,
}

impl TrailReader {
    /// Opens the trail in `dir` for `consumer_id`, resuming from its saved
    /// cursor or, for a new consumer, from the start of the oldest segment.
    ///
    /// `consumer_id` names the cursor file, so it is limited to ASCII
    /// letters, digits, `_` and `-` (at most 64): a name like `../x` could
    /// otherwise write outside the trail directory.
    pub fn open(dir: impl Into<PathBuf>, consumer_id: &str) -> Result<Self> {
        let dir = dir.into();
        validate_consumer_id(consumer_id)?;
        let head = require_head(&dir)?;
        let cursor = match load_cursor(&dir, consumer_id)? {
            Some(c) => c,
            None => start_of_trail(&dir)?,
        };
        if cursor.trail_id != head.trail_id {
            return Err(TrailError::Incompatible(format!(
                "consumer '{consumer_id}' has a cursor for trail {}, but {} holds trail {} \
                 (was the trail recreated?). Remove {} to start this consumer from the \
                 beginning of the new trail",
                cursor.trail_id,
                dir.display(),
                head.trail_id,
                Cursor::path(&dir, consumer_id).display()
            )));
        }

        let (file, header) = open_segment(&dir, cursor.segment_id, head.trail_id)?;
        verify_cursor(&dir, consumer_id, &cursor, &header)?;
        Ok(Self {
            dir,
            consumer_id: consumer_id.to_string(),
            trail_id: head.trail_id,
            committed: cursor,
            pos: cursor,
            file,
            head,
            read_only: false,
        })
    }

    /// Opens the trail in `dir` at its oldest segment without any cursor:
    /// for tools that inspect a trail (`changetrail trail dump`). Nothing is
    /// written, so it never disturbs a consumer; [`commit`](Self::commit)
    /// is refused.
    pub fn open_from_start(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let head = require_head(&dir)?;
        let cursor = start_of_trail(&dir)?;
        if cursor.trail_id != head.trail_id {
            return Err(TrailError::Corrupt(format!(
                "{}: HEAD belongs to trail {}, the oldest segment to {}",
                dir.display(),
                head.trail_id,
                cursor.trail_id
            )));
        }
        let (file, _) = open_segment(&dir, cursor.segment_id, head.trail_id)?;
        Ok(Self {
            dir,
            consumer_id: String::new(),
            trail_id: head.trail_id,
            committed: cursor,
            pos: cursor,
            file,
            head,
            read_only: true,
        })
    }

    /// The next complete unit, or `None` when the reader has caught up with
    /// what is durable. Call again later to pick up new units.
    pub fn next_unit(&mut self) -> Result<Option<Unit>> {
        loop {
            let end = self.readable_end()?;
            if self.pos.offset < end {
                return self.read_unit(end).map(Some);
            }
            if self.pos.segment_id < self.head.segment_id {
                // This segment is complete and fully read.
                self.advance_segment()?;
                continue;
            }
            // At the watermark: see whether the writer has moved it.
            let seen = self.head.seq;
            self.refresh_head()?;
            if self.head.seq == seen {
                return Ok(None);
            }
        }
    }

    /// Records `unit` as applied: the cursor moves just past it and is saved
    /// durably. `unit` must come from this reader and must not be older than
    /// the current cursor. Committing only every few units is fine; after a
    /// restart, reading resumes after the last committed one.
    pub fn commit(&mut self, unit: &Unit) -> Result<()> {
        if self.read_only {
            return Err(TrailError::Storage(
                "this reader was opened without a cursor (open_from_start); it can't commit".into(),
            ));
        }
        if unit.last_lsn() < self.committed.last_lsn || unit.last_lsn() > self.pos.last_lsn {
            return Err(TrailError::Storage(format!(
                "consumer '{}': cannot commit the unit ending at LSN {}: the cursor is at \
                 LSN {} and the reader has returned units up to LSN {}",
                self.consumer_id,
                unit.last_lsn(),
                self.committed.last_lsn,
                self.pos.last_lsn
            )));
        }
        let cursor = Cursor {
            trail_id: self.trail_id,
            segment_id: unit.segment_id,
            offset: unit.end_offset,
            last_lsn: unit.last_lsn(),
        };
        save_cursor(&self.dir, &self.consumer_id, &cursor)?;
        self.committed = cursor;
        Ok(())
    }

    /// Calls `f` for every record from the start of the current segment up
    /// to the read position (its schema preamble and the units since).
    ///
    /// After a restart this is how the record layer rebuilds its schema
    /// cache: every segment starts with the schemas in use (design D6), so
    /// the current segment alone holds every schema the next units can
    /// refer to. Records are checked (CRC, LSN) as they are read.
    pub fn for_each_record_before_position(
        &self,
        mut f: impl FnMut(&Record) -> Result<()>,
    ) -> Result<()> {
        let (mut file, header) = open_segment(&self.dir, self.pos.segment_id, self.trail_id)?;
        let path = segment_path(&self.dir, self.pos.segment_id);
        let mut offset = HEADER_LEN;
        let mut expected = header.first_lsn;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_error(&path, e))?;
        while offset < self.pos.offset {
            let frame = read_frame(&mut file, &path, offset, self.pos.offset)?;
            if frame.record.lsn != expected {
                return Err(TrailError::Corrupt(format!(
                    "{} at offset {offset}: LSN {} where {expected} was expected",
                    path.display(),
                    frame.record.lsn
                )));
            }
            offset += frame.frame_len;
            expected += 1;
            f(&frame.record)?;
        }
        Ok(())
    }

    /// The committed cursor.
    pub fn cursor(&self) -> &Cursor {
        &self.committed
    }

    pub fn trail_id(&self) -> TrailId {
        self.trail_id
    }

    pub fn consumer_id(&self) -> &str {
        &self.consumer_id
    }

    /// How far the current segment may be read.
    fn readable_end(&mut self) -> Result<u64> {
        use std::cmp::Ordering::*;
        Ok(match self.pos.segment_id.cmp(&self.head.segment_id) {
            // An older segment is complete: all of it.
            Less => self
                .file
                .metadata()
                .map_err(|e| io_error(&segment_path(&self.dir, self.pos.segment_id), e))?
                .len(),
            Equal => self.head.end_offset,
            // HEAD can lag behind a saved cursor after a power loss (it is
            // never fsynced) until the writer restarts and republishes it.
            // Nothing is readable meanwhile; that's not an error.
            Greater => self.pos.offset,
        })
    }

    fn refresh_head(&mut self) -> Result<()> {
        let head = read_head(&self.dir)?.ok_or_else(|| {
            TrailError::Storage(format!("{}: HEAD disappeared", self.dir.display()))
        })?;
        if head.trail_id != self.trail_id {
            return Err(TrailError::Incompatible(format!(
                "{}: the trail was replaced while reading (now {})",
                self.dir.display(),
                head.trail_id
            )));
        }
        self.head = head;
        Ok(())
    }

    fn advance_segment(&mut self) -> Result<()> {
        let next = self.pos.segment_id + 1;
        let (file, header) = open_segment(&self.dir, next, self.trail_id)?;
        if header.first_lsn != self.pos.last_lsn + 1 {
            return Err(TrailError::Corrupt(format!(
                "segment {next} starts at LSN {}, but segment {} ended at LSN {}",
                header.first_lsn, self.pos.segment_id, self.pos.last_lsn
            )));
        }
        self.file = file;
        self.pos.segment_id = next;
        self.pos.offset = HEADER_LEN;
        Ok(())
    }

    /// Reads one whole unit that must end by `end`.
    fn read_unit(&mut self, end: u64) -> Result<Unit> {
        let path = segment_path(&self.dir, self.pos.segment_id);
        // Always seek: if an earlier read failed halfway, the file position
        // no longer matches `pos`.
        self.file
            .seek(SeekFrom::Start(self.pos.offset))
            .map_err(|e| io_error(&path, e))?;
        let start = self.pos.offset;
        let mut offset = start;
        let mut records = Vec::new();
        loop {
            let frame = read_frame(&mut self.file, &path, offset, end)?;
            let expected = self.pos.last_lsn + 1 + records.len() as u64;
            if frame.record.lsn != expected {
                return Err(TrailError::Corrupt(format!(
                    "{} at offset {offset}: LSN {} where {expected} was expected",
                    path.display(),
                    frame.record.lsn
                )));
            }
            offset += frame.frame_len;
            records.push(frame.record);
            if frame.ends_unit {
                break;
            }
        }
        let unit = Unit {
            segment_id: self.pos.segment_id,
            offset: start,
            end_offset: offset,
            records,
        };
        self.pos.offset = offset;
        self.pos.last_lsn = unit.last_lsn();
        Ok(unit)
    }
}

struct ReadFrame {
    record: Record,
    frame_len: u64,
    ends_unit: bool,
}

/// Reads and verifies the frame at `offset` (where `file` is positioned),
/// which must end by `end`: everything before `end` is durable, so a frame
/// that doesn't fit is damage, not a write in progress.
fn read_frame(file: &mut File, path: &Path, offset: u64, end: u64) -> Result<ReadFrame> {
    let corrupt = |what: String| {
        TrailError::Corrupt(format!("{} at offset {offset}: {what}", path.display()))
    };
    if end - offset < FRAME_HEADER_LEN as u64 {
        return Err(corrupt(format!(
            "a frame header doesn't fit before the durable end at {end}"
        )));
    }
    let mut head = [0u8; FRAME_HEADER_LEN];
    file.read_exact(&mut head).map_err(|e| io_error(path, e))?;
    let header = FrameHeader::parse(&head).map_err(|e| corrupt(e.to_string()))?;
    let frame_len = header.frame_len() as u64;
    if frame_len > end - offset {
        return Err(corrupt(format!(
            "frame of {frame_len} bytes runs past the durable end at {end}"
        )));
    }
    let mut body = vec![0u8; header.body_len];
    let mut stored = [0u8; FRAME_CRC_LEN];
    file.read_exact(&mut body)
        .and_then(|()| file.read_exact(&mut stored))
        .map_err(|e| io_error(path, e))?;
    let actual = crc32c_append(crc32c(&head), &body);
    let stored = u32::from_le_bytes(stored);
    if stored != actual {
        return Err(corrupt(format!(
            "frame CRC32C mismatch: stored 0x{stored:08X}, computed 0x{actual:08X}"
        )));
    }
    header.check_known()?;
    Ok(ReadFrame {
        record: Record {
            record_type: header.record_type,
            lsn: header.lsn,
            body,
        },
        frame_len,
        ends_unit: header.ends_unit(),
    })
}

fn require_head(dir: &Path) -> Result<HeadState> {
    read_head(dir)?.ok_or_else(|| {
        TrailError::Storage(format!(
            "no trail in {}: HEAD is missing (has capture run yet?)",
            dir.display()
        ))
    })
}

/// A cursor at the very start of the oldest segment.
fn start_of_trail(dir: &Path) -> Result<Cursor> {
    let first = *list_segments(dir)?.first().ok_or_else(|| {
        TrailError::Corrupt(format!("{}: HEAD exists but no segments", dir.display()))
    })?;
    let header = read_segment_header(&segment_path(dir, first))?;
    Ok(Cursor {
        trail_id: header.trail_id,
        segment_id: first,
        offset: HEADER_LEN,
        last_lsn: header.first_lsn - 1,
    })
}

/// Opens segment `id` and checks it belongs to `trail_id`.
fn open_segment(dir: &Path, id: u64, trail_id: TrailId) -> Result<(File, SegmentHeader)> {
    let path = segment_path(dir, id);
    let header = read_segment_header(&path)?;
    if header.segment_id != id || header.trail_id != trail_id {
        return Err(TrailError::Corrupt(format!(
            "{}: header says segment {} of trail {}, expected segment {id} of trail {trail_id}",
            path.display(),
            header.segment_id,
            header.trail_id
        )));
    }
    let file = File::open(&path).map_err(|e| io_error(&path, e))?;
    Ok((file, header))
}

/// Checks that a frame closing a unit ends exactly at the cursor's offset
/// and carries the cursor's LSN.
fn verify_cursor(
    dir: &Path,
    consumer_id: &str,
    cursor: &Cursor,
    header: &SegmentHeader,
) -> Result<()> {
    let mismatch = |what: String| {
        TrailError::Corrupt(format!(
            "cursor of consumer '{consumer_id}' (segment {}, offset {}, LSN {}) doesn't \
             match the trail: {what}",
            cursor.segment_id, cursor.offset, cursor.last_lsn
        ))
    };
    if cursor.offset == HEADER_LEN {
        if cursor.last_lsn + 1 != header.first_lsn {
            return Err(mismatch(format!(
                "the segment starts at LSN {}",
                header.first_lsn
            )));
        }
        return Ok(());
    }
    if cursor.offset < HEADER_LEN {
        return Err(mismatch("the offset is inside the segment header".into()));
    }
    let path = segment_path(dir, cursor.segment_id);
    let mut file = File::open(&path).map_err(|e| io_error(&path, e))?;
    let mut scanner = FrameScanner::new(&mut file, HEADER_LEN)?;
    loop {
        match scanner.next_step()? {
            ScanStep::Frame(f) if f.end() < cursor.offset => {}
            ScanStep::Frame(f) if f.end() == cursor.offset => {
                if !f.header.ends_unit() {
                    return Err(mismatch("the offset is inside a unit".into()));
                }
                if f.header.lsn != cursor.last_lsn {
                    return Err(mismatch(format!(
                        "the unit ending there has LSN {}",
                        f.header.lsn
                    )));
                }
                return Ok(());
            }
            ScanStep::Frame(_) => {
                return Err(mismatch("the offset is inside a frame".into()));
            }
            ScanStep::Corrupt { offset, error } => {
                return Err(mismatch(format!(
                    "the frame at offset {offset}, before the cursor, is damaged: {error}"
                )));
            }
            ScanStep::End | ScanStep::Incomplete { .. } => {
                return Err(mismatch("the segment ends before the offset".into()))
            }
        }
    }
}

fn validate_consumer_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= MAX_CONSUMER_ID_LEN
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    if ok {
        Ok(())
    } else {
        Err(TrailError::Storage(format!(
            "invalid consumer id {id:?}: use 1–{MAX_CONSUMER_ID_LEN} ASCII letters, digits, \
             '_' or '-'"
        )))
    }
}

fn load_cursor(dir: &Path, consumer_id: &str) -> Result<Option<Cursor>> {
    let path = Cursor::path(dir, consumer_id);
    match fs::read(&path) {
        Ok(bytes) => Cursor::decode(&bytes).map(Some).map_err(|e| match e {
            TrailError::Corrupt(m) => TrailError::Corrupt(format!("{}: {m}", path.display())),
            TrailError::Incompatible(m) => {
                TrailError::Incompatible(format!("{}: {m}", path.display()))
            }
            other => other,
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error(&path, e)),
    }
}

fn save_cursor(dir: &Path, consumer_id: &str, cursor: &Cursor) -> Result<()> {
    let path = Cursor::path(dir, consumer_id);
    let consumers = dir.join(CONSUMERS_DIR);
    if !consumers.exists() {
        fs::create_dir_all(&consumers).map_err(|e| io_error(&consumers, e))?;
        crate::fsutil::sync_dir(dir).map_err(|e| io_error(dir, e))?;
    }
    write_atomic(&path, &cursor.encode()).map_err(|e| io_error(&path, e))
}

fn io_error(path: &Path, e: io::Error) -> TrailError {
    TrailError::Storage(format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests;
