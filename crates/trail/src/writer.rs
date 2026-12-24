//! The trail format v3 writer: whole units only, recovery to the last
//! complete unit, and the `HEAD` watermark.
//!
//! # Units
//!
//! Everything is appended as an atomic **unit**: one or more frames whose
//! last frame carries [`FLAG_END_OF_UNIT`]. A source transaction is one unit
//! (`Begin, Change…, Commit`); so is a standalone `Position` record, and the
//! schema preamble at the start of a segment. A unit is encoded into memory,
//! written with a single `write_all`, fsynced (under
//! [`SyncPolicy::OnCommit`]), and only then published in `HEAD`.
//!
//! # Recovery: what may be cut off
//!
//! `HEAD` marks what readers may have seen. On startup the writer scans the
//! newest segment and:
//!
//! - **beyond `HEAD`**, cuts the segment back to the end of the last complete
//!   unit. That removes torn writes, garbage left by the file system and
//!   unfinished transactions (defect B3). Nothing is lost: no reader has seen
//!   those bytes, and capture resumes from the last unit that remains, so the
//!   source sends them again;
//! - **inside `HEAD`**, treats any damage as fatal and changes nothing
//!   (problem P5). Those bytes were durable and may have been consumed;
//!   repairing them silently could lose or duplicate data downstream.
//!
//! # After a failure
//!
//! If a write, fsync or `HEAD` update fails, the writer stops accepting
//! writes (defect B10). After a failed `fsync` the kernel may already have
//! dropped the dirty pages, so retrying can report success for data that
//! never reached the disk (PostgreSQL's "fsyncgate", 2018). The only safe
//! continuation is a restart, which runs recovery.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::codec::Encoder;
use crate::error::{Result, TrailError};
use crate::frame::{FrameStart, FLAG_END_OF_UNIT};
use crate::fsutil::sync_dir;
use crate::head::{read_head, HeadState, HeadWriter};
use crate::lock::TrailLock;
use crate::scan::{FrameScanner, ScanStep};
use crate::segment::{
    parse_segment_file_name, segment_file_name, SegmentHeader, TrailId, SEGMENT_HEADER_LEN,
};

/// Default segment size at which the writer starts a new segment (128 MiB).
pub const DEFAULT_MAX_SEGMENT_SIZE: u64 = 128 * 1024 * 1024;

const HEADER_LEN: u64 = SEGMENT_HEADER_LEN as u64;

/// When appended units are fsynced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    /// fsync every unit before publishing it in `HEAD` (the default).
    OnCommit,
    /// Never fsync; leave flushing to the OS. A process crash loses nothing
    /// (the data is in the page cache), but a power loss can lose units that
    /// readers already consumed. For tests and benchmarks only.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterOptions {
    /// Once a segment reaches this size, the next unit goes into a new
    /// segment. A soft limit: a segment always takes at least one unit, so
    /// it can exceed this by up to one unit.
    pub max_segment_size: u64,
    pub sync_policy: SyncPolicy,
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self {
            max_segment_size: DEFAULT_MAX_SEGMENT_SIZE,
            sync_policy: SyncPolicy::OnCommit,
        }
    }
}

/// Where a committed unit landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitInfo {
    pub segment_id: u64,
    /// Offset of the unit's first frame in the segment.
    pub offset: u64,
    /// Bytes the unit takes on disk.
    pub len: u64,
    pub first_lsn: u64,
    pub last_lsn: u64,
}

/// What [`TrailWriter::open`] found and repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// The directory held no trail, so a new one was created.
    pub created: bool,
    /// Newest segment files removed because their header never reached the
    /// disk (a crash while starting a new segment).
    pub removed_segments: Vec<u64>,
    /// Bytes cut off the end of the newest segment (beyond `HEAD` only).
    pub truncated_bytes: u64,
}

struct ActiveSegment {
    id: u64,
    file: File,
    size: u64,
}

/// Appends units to a trail directory. Only one may exist per directory at a
/// time (enforced by [`TrailLock`]).
pub struct TrailWriter {
    dir: PathBuf,
    options: WriterOptions,
    trail_id: TrailId,
    segment: ActiveSegment,
    next_lsn: u64,
    head: HeadWriter,
    /// Reused encode buffer for the unit being built.
    buf: Vec<u8>,
    /// Records written at the start of every new segment (design D6).
    preamble: Vec<(u8, Vec<u8>)>,
    /// Set after a failed write; see the module docs.
    poisoned: bool,
    recovery: RecoveryReport,
    #[cfg(test)]
    fail_next_write: bool,
    _lock: TrailLock,
}

impl TrailWriter {
    /// Opens the trail in `dir`, creating it if the directory holds none,
    /// and runs recovery (see the module docs).
    pub fn open(dir: impl Into<PathBuf>, options: WriterOptions) -> Result<Self> {
        let dir = dir.into();
        if options.max_segment_size == 0 {
            return Err(TrailError::Storage(
                "max_segment_size must be at least 1 byte".into(),
            ));
        }
        fs::create_dir_all(&dir).map_err(|e| {
            TrailError::Storage(format!(
                "cannot create trail directory {}: {e}",
                dir.display()
            ))
        })?;
        let lock = TrailLock::acquire(&dir)?;
        reject_cdc2(&dir)?;

        let head = read_head(&dir)?;
        let mut ids = list_segments(&dir)?;
        let mut report = RecoveryReport::default();

        if ids.is_empty() {
            if let Some(h) = head {
                return Err(TrailError::Corrupt(format!(
                    "{}: HEAD describes segment {} of trail {}, but there are no segment files",
                    dir.display(),
                    h.segment_id,
                    h.trail_id
                )));
            }
            return Self::create(dir, options, lock, report);
        }
        for pair in ids.windows(2) {
            if pair[1] != pair[0] + 1 {
                return Err(TrailError::Corrupt(format!(
                    "{}: segment {} is missing (found {} and {})",
                    dir.display(),
                    pair[0] + 1,
                    pair[0],
                    pair[1]
                )));
            }
        }
        if let Some(h) = head {
            if h.segment_id < ids[0] || h.segment_id > ids[ids.len() - 1] {
                return Err(TrailError::Corrupt(format!(
                    "{}: HEAD points to segment {}, which doesn't exist",
                    dir.display(),
                    h.segment_id
                )));
            }
        }

        // A crash while starting a new segment can leave a file whose
        // header never reached the disk. If HEAD never pointed into it, no
        // reader has seen it and it holds no unit: remove it.
        loop {
            let last_id = ids[ids.len() - 1];
            let path = segment_path(&dir, last_id);
            let observed = head.is_some_and(|h| h.segment_id >= last_id);
            match read_segment_header(&path) {
                Ok(_) => break,
                Err(TrailError::Corrupt(why)) if !observed => {
                    tracing::warn!(
                        "removing {}: its header was never completely written ({why})",
                        path.display()
                    );
                    fs::remove_file(&path).map_err(|e| {
                        TrailError::Storage(format!("cannot remove {}: {e}", path.display()))
                    })?;
                    sync_dir(&dir).map_err(|e| sync_dir_error(&dir, e))?;
                    report.removed_segments.push(last_id);
                    ids.pop();
                    if ids.is_empty() {
                        return Self::create(dir, options, lock, report);
                    }
                }
                Err(e) => return Err(e),
            }
        }

        let headers = ids
            .iter()
            .map(|&id| read_segment_header(&segment_path(&dir, id)))
            .collect::<Result<Vec<_>>>()?;
        let trail_id = headers[0].trail_id;
        for (pos, (&id, h)) in ids.iter().zip(&headers).enumerate() {
            let path = segment_path(&dir, id);
            if h.segment_id != id {
                return Err(TrailError::Corrupt(format!(
                    "{}: header says segment {}",
                    path.display(),
                    h.segment_id
                )));
            }
            if h.trail_id != trail_id {
                return Err(TrailError::Corrupt(format!(
                    "{}: belongs to another trail ({}, expected {trail_id})",
                    path.display(),
                    h.trail_id
                )));
            }
            if pos > 0 && h.first_lsn < headers[pos - 1].first_lsn {
                return Err(TrailError::Corrupt(format!(
                    "{}: first LSN {} is lower than the previous segment's {}",
                    path.display(),
                    h.first_lsn,
                    headers[pos - 1].first_lsn
                )));
            }
        }
        if let Some(h) = head {
            if h.trail_id != trail_id {
                return Err(TrailError::Corrupt(format!(
                    "{}: HEAD belongs to trail {}, the segments to {trail_id}",
                    dir.display(),
                    h.trail_id
                )));
            }
        }

        let last = headers[headers.len() - 1];
        let (file, end, next_lsn, truncated) = recover_last_segment(&dir, &last, head)?;
        report.truncated_bytes = truncated;

        let mut head_writer = HeadWriter::open(&dir, head.map_or(0, |h| h.seq))?;
        head_writer
            .publish(trail_id, last.segment_id, end, next_lsn - 1)
            .map_err(|e| TrailError::Storage(format!("cannot update HEAD: {e}")))?;

        Ok(Self {
            dir,
            options,
            trail_id,
            segment: ActiveSegment {
                id: last.segment_id,
                file,
                size: end,
            },
            next_lsn,
            head: head_writer,
            buf: Vec::new(),
            preamble: Vec::new(),
            poisoned: false,
            recovery: report,
            #[cfg(test)]
            fail_next_write: false,
            _lock: lock,
        })
    }

    /// Starts a brand-new trail: segment 1 holding only its header.
    fn create(
        dir: PathBuf,
        options: WriterOptions,
        lock: TrailLock,
        mut report: RecoveryReport,
    ) -> Result<Self> {
        let trail_id = TrailId::random();
        let header = SegmentHeader {
            trail_id,
            segment_id: 1,
            first_lsn: 1,
            created_at_ms: now_ms(),
        };
        let file = create_segment(&dir, &header)?;
        let mut head = HeadWriter::open(&dir, 0)?;
        head.publish(trail_id, 1, HEADER_LEN, 0)
            .map_err(|e| TrailError::Storage(format!("cannot write HEAD: {e}")))?;
        tracing::info!("created trail {trail_id} in {}", dir.display());
        report.created = true;
        Ok(Self {
            dir,
            options,
            trail_id,
            segment: ActiveSegment {
                id: 1,
                file,
                size: HEADER_LEN,
            },
            next_lsn: 1,
            head,
            buf: Vec::new(),
            preamble: Vec::new(),
            poisoned: false,
            recovery: report,
            #[cfg(test)]
            fail_next_write: false,
            _lock: lock,
        })
    }

    /// Starts building a unit. Nothing reaches the file until
    /// [`UnitBuilder::commit`]; dropping the builder discards the unit.
    pub fn begin_unit(&mut self) -> Result<UnitBuilder<'_>> {
        self.check_usable()?;
        self.buf.clear();
        Ok(UnitBuilder {
            writer: self,
            frames: 0,
        })
    }

    /// Appends a unit of already-encoded bodies; the last one closes it.
    pub fn append_unit(&mut self, records: &[(u8, &[u8])]) -> Result<UnitInfo> {
        let Some((last, rest)) = records.split_last() else {
            return Err(TrailError::Storage(
                "a unit needs at least one record".into(),
            ));
        };
        let mut unit = self.begin_unit()?;
        for &(record_type, body) in rest {
            unit.record(record_type, |e| e.raw(body))?;
        }
        unit.commit(last.0, |e| e.raw(last.1))
    }

    /// Sets the records written as a unit at the start of every new segment
    /// (the schema preamble, design D6). Takes effect at the next roll.
    pub fn set_preamble(&mut self, records: Vec<(u8, Vec<u8>)>) {
        self.preamble = records;
    }

    /// Closes the current segment and starts the next one (normally done
    /// automatically when a segment reaches `max_segment_size`).
    pub fn roll_segment(&mut self) -> Result<()> {
        self.check_usable()?;
        let result = self.roll_inner();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn trail_id(&self) -> TrailId {
        self.trail_id
    }

    pub fn next_lsn(&self) -> u64 {
        self.next_lsn
    }

    pub fn current_segment_id(&self) -> u64 {
        self.segment.id
    }

    pub fn current_segment_size(&self) -> u64 {
        self.segment.size
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What recovery found when this writer was opened.
    pub fn recovery(&self) -> &RecoveryReport {
        &self.recovery
    }

    fn check_usable(&self) -> Result<()> {
        if self.poisoned {
            return Err(TrailError::Storage(
                "the trail writer stopped after an earlier write failure; \
                 restart the process so recovery can repair the trail"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Writes the unit in `buf` (`frames` frames), then rolls if the segment
    /// is full.
    fn write_unit(&mut self, frames: u64) -> Result<UnitInfo> {
        let info = self.write_buffered(frames)?;
        if self.segment.size >= self.options.max_segment_size {
            self.roll_segment()?;
        }
        Ok(info)
    }

    /// Writes `buf`, fsyncs it per policy and publishes it in `HEAD`. Any
    /// failure poisons the writer.
    fn write_buffered(&mut self, frames: u64) -> Result<UnitInfo> {
        self.check_usable()?;
        let offset = self.segment.size;
        let len = self.buf.len() as u64;
        let written = (|| -> io::Result<()> {
            #[cfg(test)]
            if std::mem::take(&mut self.fail_next_write) {
                return Err(io::Error::other("injected write failure"));
            }
            self.segment.file.write_all(&self.buf)?;
            if self.options.sync_policy == SyncPolicy::OnCommit {
                self.segment.file.sync_data()?;
            }
            Ok(())
        })();
        if let Err(e) = written {
            self.poisoned = true;
            return Err(TrailError::Storage(format!(
                "writing segment {}: {e}; the writer has stopped, restart to recover",
                self.segment.id
            )));
        }
        self.segment.size += len;
        let first_lsn = self.next_lsn;
        self.next_lsn += frames;
        let last_lsn = self.next_lsn - 1;
        if let Err(e) =
            self.head
                .publish(self.trail_id, self.segment.id, self.segment.size, last_lsn)
        {
            self.poisoned = true;
            return Err(TrailError::Storage(format!(
                "updating HEAD: {e}; the writer has stopped, restart to recover"
            )));
        }
        Ok(UnitInfo {
            segment_id: self.segment.id,
            offset,
            len,
            first_lsn,
            last_lsn,
        })
    }

    fn roll_inner(&mut self) -> Result<()> {
        let header = SegmentHeader {
            trail_id: self.trail_id,
            segment_id: self.segment.id + 1,
            first_lsn: self.next_lsn,
            created_at_ms: now_ms(),
        };
        let file = create_segment(&self.dir, &header)?;
        tracing::info!(
            "trail segment {} closed at {} bytes; started segment {}",
            self.segment.id,
            self.segment.size,
            header.segment_id
        );
        self.segment = ActiveSegment {
            id: header.segment_id,
            file,
            size: HEADER_LEN,
        };

        if self.preamble.is_empty() {
            // Tell readers the previous segment is complete.
            self.head
                .publish(
                    self.trail_id,
                    self.segment.id,
                    HEADER_LEN,
                    self.next_lsn - 1,
                )
                .map_err(|e| TrailError::Storage(format!("updating HEAD: {e}")))?;
            return Ok(());
        }
        self.buf.clear();
        let count = self.preamble.len();
        for (i, (record_type, body)) in self.preamble.iter().enumerate() {
            let flags = if i + 1 == count { FLAG_END_OF_UNIT } else { 0 };
            let frame = FrameStart::begin(&mut self.buf);
            self.buf.extend_from_slice(body);
            frame.finish(&mut self.buf, *record_type, flags, self.next_lsn + i as u64)?;
        }
        self.write_buffered(count as u64).map(|_| ())
    }
}

/// Builds one unit in the writer's buffer. Obtained from
/// [`TrailWriter::begin_unit`].
pub struct UnitBuilder<'w> {
    writer: &'w mut TrailWriter,
    frames: u64,
}

impl UnitBuilder<'_> {
    /// Adds a record whose body `encode` writes; returns the LSN it will
    /// have once the unit is committed.
    pub fn record(
        &mut self,
        record_type: u8,
        encode: impl FnOnce(&mut Encoder<'_>),
    ) -> Result<u64> {
        self.push(record_type, 0, encode)
    }

    /// Adds the closing record and writes the whole unit.
    pub fn commit(
        mut self,
        record_type: u8,
        encode: impl FnOnce(&mut Encoder<'_>),
    ) -> Result<UnitInfo> {
        self.push(record_type, FLAG_END_OF_UNIT, encode)?;
        self.writer.write_unit(self.frames)
    }

    fn push(
        &mut self,
        record_type: u8,
        flags: u8,
        encode: impl FnOnce(&mut Encoder<'_>),
    ) -> Result<u64> {
        let lsn = self.writer.next_lsn + self.frames;
        let buf = &mut self.writer.buf;
        let frame = FrameStart::begin(buf);
        encode(&mut Encoder::new(buf));
        frame.finish(buf, record_type, flags, lsn)?;
        self.frames += 1;
        Ok(lsn)
    }
}

/// Scans the newest segment and cuts off whatever follows the last complete
/// unit, provided it lies beyond `HEAD`. Returns the open file (positioned at
/// its end), the end offset, the next LSN and the number of bytes removed.
fn recover_last_segment(
    dir: &Path,
    header: &SegmentHeader,
    head: Option<HeadState>,
) -> Result<(File, u64, u64, u64)> {
    let path = segment_path(dir, header.segment_id);
    let fail = |offset: u64, what: String| {
        TrailError::Corrupt(format!(
            "segment {} ({}) at offset {offset}: {what}",
            header.segment_id,
            path.display()
        ))
    };
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| TrailError::Storage(format!("cannot open {}: {e}", path.display())))?;

    // Bytes of this segment that readers may have seen.
    let observed_end = match head {
        Some(h) if h.segment_id == header.segment_id => h.end_offset,
        _ => HEADER_LEN,
    };

    let mut expected_lsn = header.first_lsn;
    let mut unit_end = HEADER_LEN;
    let mut next_lsn = header.first_lsn; // LSN after the last complete unit
    let mut head_on_boundary = observed_end == HEADER_LEN;
    let mut scanner = FrameScanner::new(&mut file, HEADER_LEN)?;
    let stop = loop {
        match scanner.next_step()? {
            ScanStep::Frame(f) => {
                if f.header.lsn != expected_lsn {
                    // A valid checksum with the wrong LSN is a writer bug,
                    // not a torn write: never repair it.
                    return Err(fail(
                        f.offset,
                        format!("LSN {} where {expected_lsn} was expected", f.header.lsn),
                    ));
                }
                expected_lsn += 1;
                if f.header.ends_unit() {
                    unit_end = f.end();
                    next_lsn = f.header.lsn + 1;
                    if unit_end == observed_end {
                        head_on_boundary = true;
                    }
                }
            }
            ScanStep::End => break None,
            ScanStep::Incomplete { offset } => {
                break Some((offset, "the frame here is incomplete".to_string()))
            }
            ScanStep::Corrupt { offset, error } => break Some((offset, error.to_string())),
        }
    };

    if let Some((offset, why)) = &stop {
        if *offset < observed_end {
            return Err(fail(
                *offset,
                format!(
                    "{why}. This is inside the durable region that readers may have \
                     consumed (HEAD ends at {observed_end}), so it is not repaired \
                     automatically"
                ),
            ));
        }
    }
    if unit_end < observed_end || !head_on_boundary {
        return Err(fail(
            unit_end,
            format!(
                "HEAD says {observed_end} bytes were durable, but complete units end at \
                 {unit_end}; data that was fsynced is missing or damaged"
            ),
        ));
    }

    let file_len = file
        .metadata()
        .map_err(|e| TrailError::Storage(format!("cannot stat {}: {e}", path.display())))?
        .len();
    let truncated = file_len - unit_end;
    if truncated > 0 {
        let reason = stop.map_or_else(
            || "an unfinished unit".to_string(),
            |(offset, why)| format!("{why} (offset {offset})"),
        );
        tracing::warn!(
            "recovery: cutting {truncated} bytes after offset {unit_end} from {} ({reason}); \
             they were never published, and capture will fetch them again",
            path.display()
        );
        file.set_len(unit_end)
            .and_then(|()| file.sync_all())
            .map_err(|e| TrailError::Storage(format!("cannot truncate {}: {e}", path.display())))?;
    }
    file.seek(SeekFrom::Start(unit_end))
        .map_err(|e| TrailError::Storage(format!("cannot seek {}: {e}", path.display())))?;
    Ok((file, unit_end, next_lsn, truncated))
}

/// Refuses a directory that still holds a CDC2 trail.
fn reject_cdc2(dir: &Path) -> Result<()> {
    for entry in read_dir(dir)? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("trail_") && name.ends_with(".dat") {
            return Err(TrailError::Incompatible(format!(
                "{} holds a trail in the old CDC2 format ({name}). It can't be read by this \
                 version; move the directory aside and capture again",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Ids of the v3 segment files in `dir`, sorted.
pub(crate) fn list_segments(dir: &Path) -> Result<Vec<u64>> {
    let mut ids: Vec<u64> = read_dir(dir)?
        .into_iter()
        .filter_map(|e| parse_segment_file_name(&e.file_name().to_string_lossy()))
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

fn read_dir(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    fs::read_dir(dir)
        .and_then(|it| it.collect::<io::Result<Vec<_>>>())
        .map_err(|e| TrailError::Storage(format!("cannot list {}: {e}", dir.display())))
}

pub(crate) fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(segment_file_name(id))
}

pub(crate) fn read_segment_header(path: &Path) -> Result<SegmentHeader> {
    let file = File::open(path)
        .map_err(|e| TrailError::Storage(format!("cannot open {}: {e}", path.display())))?;
    let mut bytes = Vec::with_capacity(SEGMENT_HEADER_LEN);
    file.take(HEADER_LEN)
        .read_to_end(&mut bytes)
        .map_err(|e| TrailError::Storage(format!("cannot read {}: {e}", path.display())))?;
    SegmentHeader::decode(&bytes).map_err(|e| match e {
        TrailError::Corrupt(m) => TrailError::Corrupt(format!("{}: {m}", path.display())),
        TrailError::Incompatible(m) => TrailError::Incompatible(format!("{}: {m}", path.display())),
        other => other,
    })
}

/// Creates a segment file holding just its header, durably: the header is
/// fsynced, then the directory, so the new file can't vanish (defect B9).
fn create_segment(dir: &Path, header: &SegmentHeader) -> Result<File> {
    let path = segment_path(dir, header.segment_id);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| TrailError::Storage(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(&header.encode())
        .and_then(|()| file.sync_all())
        .map_err(|e| TrailError::Storage(format!("cannot write {}: {e}", path.display())))?;
    sync_dir(dir).map_err(|e| sync_dir_error(dir, e))?;
    Ok(file)
}

fn sync_dir_error(dir: &Path, e: io::Error) -> TrailError {
    TrailError::Storage(format!("cannot sync directory {}: {e}", dir.display()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests;
