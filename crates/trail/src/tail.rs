//! What capture needs to know about a trail before it resumes: which
//! source it belongs to, where to resume, and the current table schemas.
//!
//! The trail is the checkpoint (design D4), so all of this comes from the
//! trail itself:
//!
//! - **Source:** the `SourceInfo` record. Capture writes it as the first
//!   unit of a trail, and it opens every later segment's preamble.
//! - **Resume position:** the last `Commit`, `Position` or `Ddl` record.
//!   Every unit capture writes ends with one of them, except a segment's
//!   preamble, and a segment only rolls over after a unit; so the newest
//!   segment holds one, or else the one before it does. If there is none
//!   at all, the trail has only its `SourceInfo` and resumes from its start.
//! - **Schemas:** every segment's preamble repeats the current schemas
//!   (design D6), so the newest segment alone is enough.
//!
//! Call [`read_tail`] after [`TrailWriter::open`](crate::TrailWriter::open)
//! has run recovery and while the writer holds the trail's lock, so the
//! files can't change underneath.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use changetrail_core::TableSchema;

use crate::error::{Result, TrailError};
use crate::frame::FRAME_HEADER_LEN;
use crate::record::{record_type, RecordBody, SourcePos};
use crate::scan::{FrameScanner, ScanStep};
use crate::segment::SEGMENT_HEADER_LEN;
use crate::writer::{list_segments, segment_path};

/// The `SourceInfo` of a trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub server_uuid: String,
    pub server_version: String,
    /// Where capture started this trail.
    pub start: SourcePos,
}

/// The state capture resumes from.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrailTail {
    /// `None` only for a trail capture has never written to.
    pub source: Option<SourceInfo>,
    /// Where to resume reading the source: the last `Commit` / `Position` /
    /// `Ddl` position, or the trail's start if there is none yet.
    pub resume_from: Option<SourcePos>,
    /// Every schema currently in use, by `table_ref`.
    pub schemas: BTreeMap<u32, TableSchema>,
    /// The highest `table_ref` seen; new schemas get higher ones.
    pub max_table_ref: u32,
}

/// Reads the tail state of the trail in `dir`.
pub fn read_tail(dir: &Path) -> Result<TrailTail> {
    let ids = list_segments(dir)?;
    let Some(&newest) = ids.last() else {
        return Ok(TrailTail::default());
    };

    let mut tail = TrailTail::default();
    for body in records_of(dir, newest, |t| {
        matches!(
            t,
            record_type::SOURCE_INFO
                | record_type::TABLE_SCHEMA
                | record_type::COMMIT
                | record_type::POSITION
                | record_type::DDL
        )
    })? {
        match body {
            RecordBody::SourceInfo {
                server_uuid,
                server_version,
                start,
            } => {
                tail.source.get_or_insert(SourceInfo {
                    server_uuid,
                    server_version,
                    start,
                });
            }
            RecordBody::TableSchema { table_ref, schema } => {
                tail.max_table_ref = tail.max_table_ref.max(table_ref);
                tail.schemas.insert(table_ref, schema);
            }
            RecordBody::Commit { next, .. }
            | RecordBody::Position { next, .. }
            | RecordBody::Ddl { next, .. } => tail.resume_from = Some(next),
            _ => {}
        }
    }

    // A segment that holds only its preamble: the position is in the one
    // before.
    let mut older = ids.iter().rev().skip(1);
    while tail.resume_from.is_none() {
        let Some(&id) = older.next() else { break };
        tail.resume_from = records_of(dir, id, |t| {
            matches!(
                t,
                record_type::COMMIT | record_type::POSITION | record_type::DDL
            )
        })?
        .into_iter()
        .filter_map(|body| match body {
            RecordBody::Commit { next, .. }
            | RecordBody::Position { next, .. }
            | RecordBody::Ddl { next, .. } => Some(next),
            _ => None,
        })
        .next_back();
    }

    match &tail.source {
        Some(source) => {
            if tail.resume_from.is_none() {
                tail.resume_from = Some(source.start.clone());
            }
        }
        // Capture writes SourceInfo first, so only an untouched trail
        // (segment 1, no records) may lack it.
        None => {
            let has_records = newest > 1
                || std::fs::metadata(segment_path(dir, newest))
                    .map_err(|e| TrailError::Storage(format!("{}: {e}", dir.display())))?
                    .len()
                    > SEGMENT_HEADER_LEN as u64;
            if has_records {
                return Err(TrailError::Corrupt(format!(
                    "{}: segment {newest} has records but no SourceInfo",
                    dir.display()
                )));
            }
        }
    }
    Ok(tail)
}

/// The decoded bodies of the records in segment `id` whose type `wanted`
/// accepts, in order. Other records are skipped by length.
fn records_of(dir: &Path, id: u64, wanted: impl Fn(u8) -> bool) -> Result<Vec<RecordBody>> {
    let path = segment_path(dir, id);
    let io = |e: std::io::Error| TrailError::Storage(format!("{}: {e}", path.display()));
    let mut file = File::open(&path).map_err(io)?;

    let mut picked = Vec::new();
    let mut scanner = FrameScanner::new(&mut file, SEGMENT_HEADER_LEN as u64)?;
    loop {
        match scanner.next_step()? {
            ScanStep::Frame(f) if wanted(f.header.record_type) => picked.push(f),
            ScanStep::Frame(_) => {}
            ScanStep::End => break,
            ScanStep::Incomplete { offset } | ScanStep::Corrupt { offset, .. } => {
                // Recovery has already run, so this is damage.
                return Err(TrailError::Corrupt(format!(
                    "{} at offset {offset}: unreadable frame after recovery",
                    path.display()
                )));
            }
        }
    }

    let mut bodies = Vec::with_capacity(picked.len());
    for f in picked {
        let mut body = vec![0u8; f.header.body_len];
        file.seek(SeekFrom::Start(f.offset + FRAME_HEADER_LEN as u64))
            .and_then(|_| file.read_exact(&mut body))
            .map_err(io)?;
        let decoded = RecordBody::decode(f.header.record_type, &body).map_err(|e| match e {
            TrailError::Incompatible(m) => {
                TrailError::Incompatible(format!("{} at LSN {}: {m}", path.display(), f.header.lsn))
            }
            other => other,
        })?;
        bodies.push(decoded);
    }
    Ok(bodies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::RowChange;
    use crate::{TrailWriter, WriterOptions};
    use changetrail_core::RowValue;
    use std::path::PathBuf;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tail_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn pos(p: u64) -> SourcePos {
        SourcePos {
            binlog_file: "binlog.000001".into(),
            binlog_pos: p,
            gtid_set: None,
        }
    }

    fn source_info() -> RecordBody {
        RecordBody::SourceInfo {
            server_uuid: "uuid-1".into(),
            server_version: "8.0.46".into(),
            start: pos(4),
        }
    }

    fn schema(table: &str) -> TableSchema {
        TableSchema {
            schema: "db".into(),
            table: table.into(),
            columns: vec![],
            primary_key: vec![],
        }
    }

    fn tx(w: &mut TrailWriter, table_ref: Option<(u32, &str)>, next: u64) {
        let mut unit = w.begin_unit().unwrap();
        unit.add_record(&RecordBody::Begin {
            xid: 1,
            gtid: None,
            commit_ts_us: 0,
            change_count: 1,
            start: pos(next - 10),
        })
        .unwrap();
        if let Some((r, t)) = table_ref {
            unit.add_record(&RecordBody::TableSchema {
                table_ref: r,
                schema: schema(t),
            })
            .unwrap();
        }
        unit.add_record(&RecordBody::Change {
            table_ref: 1,
            change: RowChange::Insert {
                after: vec![Some(RowValue::Int(1))],
            },
        })
        .unwrap();
        unit.commit_record(&RecordBody::Commit {
            xid: 1,
            gtid: None,
            next: pos(next),
        })
        .unwrap();
    }

    #[test]
    fn an_untouched_trail_has_no_tail() {
        let dir = test_dir("empty");
        let w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
        assert_eq!(read_tail(&dir).unwrap(), TrailTail::default());
        drop(w);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn source_info_alone_resumes_from_the_start() {
        let dir = test_dir("source_only");
        let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
        w.begin_unit()
            .unwrap()
            .commit_record(&source_info())
            .unwrap();
        let tail = read_tail(&dir).unwrap();
        assert_eq!(tail.source.unwrap().server_uuid, "uuid-1");
        assert_eq!(tail.resume_from, Some(pos(4)));
        drop(w);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resumes_after_the_last_commit_with_the_latest_schemas() {
        let dir = test_dir("commits");
        let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
        w.begin_unit()
            .unwrap()
            .commit_record(&source_info())
            .unwrap();
        tx(&mut w, Some((1, "a")), 100);
        tx(&mut w, Some((2, "b")), 200);
        tx(&mut w, None, 300);
        let tail = read_tail(&dir).unwrap();
        assert_eq!(tail.resume_from, Some(pos(300)));
        assert_eq!(tail.max_table_ref, 2);
        assert_eq!(tail.schemas.len(), 2);
        assert_eq!(tail.schemas[&2].table, "b");
        drop(w);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_preamble_only_segment_looks_back_for_the_position() {
        let dir = test_dir("preamble_only");
        let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
        w.begin_unit()
            .unwrap()
            .commit_record(&source_info())
            .unwrap();
        tx(&mut w, Some((1, "a")), 100);
        w.set_preamble(vec![
            (record_type::SOURCE_INFO, source_info().to_bytes()),
            (
                record_type::TABLE_SCHEMA,
                RecordBody::TableSchema {
                    table_ref: 1,
                    schema: schema("a"),
                }
                .to_bytes(),
            ),
        ]);
        w.roll_segment().unwrap();
        let tail = read_tail(&dir).unwrap();
        assert_eq!(tail.resume_from, Some(pos(100)));
        assert_eq!(tail.source.unwrap().start, pos(4));
        assert_eq!(tail.schemas[&1].table, "a");
        drop(w);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_without_source_info_are_corrupt() {
        let dir = test_dir("no_source");
        let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
        tx(&mut w, None, 100);
        let err = read_tail(&dir).unwrap_err();
        assert!(err.to_string().contains("no SourceInfo"), "{err}");
        drop(w);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
