use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use crate::errors::{MySqlError, Result};
use crate::trail::record::TrailRecord;
use crate::trail::writer::TrailWriter;

/// Persistent progress state for an individual consumer reading from trail files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsumerCursor {
    /// Unique identifier for this consumer (e.g. "postgres_target", "redis_cache")
    pub consumer_id: String,
    /// Active segment file ID (e.g. 1 for trail_000001.dat)
    pub segment_id: u64,
    /// Byte offset within the segment file
    pub byte_offset: u64,
    /// Last processed Log Sequence Number (LSN)
    pub last_applied_lsn: u64,
    /// Timestamp when this cursor was persisted
    pub updated_at_secs: u64,
}

impl ConsumerCursor {
    pub fn new(
        consumer_id: impl Into<String>,
        segment_id: u64,
        byte_offset: u64,
        last_applied_lsn: u64,
    ) -> Self {
        let updated_at_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            consumer_id: consumer_id.into(),
            segment_id,
            byte_offset,
            last_applied_lsn,
            updated_at_secs,
        }
    }

    /// Returns the standard path for this consumer's cursor file: `{trail_dir}/consumers/{consumer_id}.json`
    pub fn path(trail_dir: &Path, consumer_id: &str) -> PathBuf {
        trail_dir.join("consumers").join(format!("{}.json", consumer_id))
    }

    /// Loads the consumer cursor from disk if it exists.
    pub fn load(trail_dir: &Path, consumer_id: &str) -> Result<Option<Self>> {
        let path = Self::path(trail_dir, consumer_id);
        if !path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(&path).map_err(|e| {
            MySqlError::CommandError(format!("Failed to read consumer cursor {:?}: {}", path, e))
        })?;
        let cursor: ConsumerCursor = serde_json::from_str(&content).map_err(|e| {
            MySqlError::CommandError(format!(
                "Failed to parse consumer cursor JSON from {:?}: {}",
                path, e
            ))
        })?;
        Ok(Some(cursor))
    }

    /// Atomically persists the consumer cursor to disk (writes to temp file, flushes, renames).
    pub fn save(&mut self, trail_dir: &Path) -> Result<()> {
        self.updated_at_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let path = Self::path(trail_dir, &self.consumer_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                MySqlError::CommandError(format!(
                    "Failed to create consumer cursor dir {:?}: {}",
                    parent, e
                ))
            })?;
        }

        let json_data = serde_json::to_string_pretty(self).map_err(|e| {
            MySqlError::CommandError(format!("Failed to serialize consumer cursor: {}", e))
        })?;

        let tmp_path = path.with_extension("tmp");
        {
            let mut file = File::create(&tmp_path).map_err(|e| {
                MySqlError::CommandError(format!(
                    "Failed to create temp cursor file {:?}: {}",
                    tmp_path, e
                ))
            })?;
            file.write_all(json_data.as_bytes()).map_err(|e| {
                MySqlError::CommandError(format!("Failed to write cursor data: {}", e))
            })?;
            file.flush().map_err(|e| {
                MySqlError::CommandError(format!("Failed to flush cursor data: {}", e))
            })?;
        }

        fs::rename(&tmp_path, &path).map_err(|e| {
            MySqlError::CommandError(format!("Failed to atomically rename cursor file: {}", e))
        })?;

        Ok(())
    }
}

/// Sequential, cursor-based reader for consuming Change Data Capture trail logs on-demand.
pub struct TrailReader {
    /// Root trail directory containing segment files and consumer state
    trail_dir: PathBuf,
    /// Active consumer progress cursor
    cursor: ConsumerCursor,
    /// Currently open segment file handle
    current_file: Option<File>,
    /// Read buffer for record framing and decoding
    read_buf: Vec<u8>,
}

impl TrailReader {
    /// Opens a reader for a specific consumer, loading its saved cursor from disk
    /// or starting from segment 1, offset 0 if no cursor exists.
    pub fn open(trail_dir: impl Into<PathBuf>, consumer_id: impl Into<String>) -> Result<Self> {
        let trail_dir = trail_dir.into();
        let consumer_id = consumer_id.into();

        let cursor = match ConsumerCursor::load(&trail_dir, &consumer_id)? {
            Some(c) => c,
            None => ConsumerCursor::new(consumer_id, 1, 0, 0),
        };

        Self::open_from_cursor(trail_dir, cursor)
    }

    /// Opens a reader starting from an explicit cursor position.
    pub fn open_from_cursor(trail_dir: impl Into<PathBuf>, cursor: ConsumerCursor) -> Result<Self> {
        let trail_dir = trail_dir.into();
        let mut reader = Self {
            trail_dir,
            cursor,
            current_file: None,
            read_buf: Vec::with_capacity(64 * 1024),
        };
        reader.open_current_segment()?;
        Ok(reader)
    }

    /// Opens the file handle for the segment identified by `self.cursor.segment_id`
    /// and seeks to `self.cursor.byte_offset`.
    fn open_current_segment(&mut self) -> Result<()> {
        let path = TrailWriter::segment_path(&self.trail_dir, self.cursor.segment_id);
        if path.exists() {
            let mut file = OpenOptions::new()
                .read(true)
                .open(&path)
                .map_err(|e| {
                    MySqlError::CommandError(format!("Failed to open segment {:?}: {}", path, e))
                })?;

            file.seek(SeekFrom::Start(self.cursor.byte_offset))
                .map_err(|e| {
                    MySqlError::CommandError(format!(
                        "Failed to seek to offset {} in {:?}: {}",
                        self.cursor.byte_offset, path, e
                    ))
                })?;

            self.current_file = Some(file);
        } else {
            self.current_file = None;
        }
        self.read_buf.clear();
        Ok(())
    }

    /// Reads and returns the next record from the trail logs.
    ///
    /// Returns:
    /// - `Ok(Some(record))`: Successfully read and validated a record.
    /// - `Ok(None)`: Currently at the end of the latest segment (caught up with live changes).
    /// - `Err(...)`: I/O error or data corruption.
    pub fn next_record(&mut self) -> Result<Option<TrailRecord>> {
        loop {
            // 1. If we have bytes in our buffer, attempt to decode a record
            if !self.read_buf.is_empty() {
                match TrailRecord::decode(&self.read_buf)? {
                    Some((record, bytes_consumed)) => {
                        // Advance byte offset and LSN
                        self.cursor.byte_offset += bytes_consumed as u64;
                        self.cursor.last_applied_lsn = record.lsn;

                        // Drain consumed bytes from buffer
                        self.read_buf.drain(..bytes_consumed);

                        return Ok(Some(record));
                    }
                    None => {
                        // Buffer has partial record, need to read more bytes from disk
                    }
                }
            }

            // 2. If we don't have an open file, check if current segment exists now
            if self.current_file.is_none() {
                self.open_current_segment()?;
                if self.current_file.is_none() {
                    return Ok(None);
                }
            }

            // 3. Read more bytes from the current segment file into buffer
            let file = self.current_file.as_mut().unwrap();
            let mut temp_chunk = [0u8; 32 * 1024];
            let bytes_read = file.read(&mut temp_chunk).map_err(|e| {
                MySqlError::CommandError(format!("Failed to read from trail segment: {}", e))
            })?;

            if bytes_read > 0 {
                self.read_buf.extend_from_slice(&temp_chunk[..bytes_read]);
                continue;
            }

            // 4. bytes_read == 0: Reached EOF of the current segment file.
            // Check if the NEXT sequential segment file exists on disk (auto-roll transition)
            let next_segment_id = self.cursor.segment_id + 1;
            let next_segment_path = TrailWriter::segment_path(&self.trail_dir, next_segment_id);

            if next_segment_path.exists() {
                // Roll to next segment!
                tracing::info!(
                    "📖 Consumer '{}' transitioning to next segment: {} -> {}",
                    self.cursor.consumer_id,
                    self.cursor.segment_id,
                    next_segment_id
                );
                self.cursor.segment_id = next_segment_id;
                self.cursor.byte_offset = 0;
                self.open_current_segment()?;
                continue;
            }

            // 5. No newer segment exists; caught up at the tip of the log
            return Ok(None);
        }
    }

    /// Commits the current reader cursor position atomically to disk.
    pub fn commit_cursor(&mut self) -> Result<()> {
        self.cursor.save(&self.trail_dir)
    }

    /// Returns a reference to the active consumer cursor.
    pub fn cursor(&self) -> &ConsumerCursor {
        &self.cursor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trail::record::{Operation, RecordPayload, SourceCoordinates};
    use crate::trail::writer::SyncPolicy;
    use std::collections::HashMap;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("reader_test_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_source() -> SourceCoordinates {
        SourceCoordinates {
            server_id: 1,
            binlog_file: "binlog.000006".to_string(),
            binlog_pos: 1540,
            xid: Some(42),
        }
    }

    #[test]
    fn test_consumer_cursor_save_and_load() {
        let dir = test_dir("cursor_save_load");
        let mut cursor = ConsumerCursor::new("test_consumer", 2, 4096, 150);

        cursor.save(&dir).unwrap();

        let loaded = ConsumerCursor::load(&dir, "test_consumer").unwrap().expect("Cursor must exist");
        assert_eq!(loaded.consumer_id, "test_consumer");
        assert_eq!(loaded.segment_id, 2);
        assert_eq!(loaded.byte_offset, 4096);
        assert_eq!(loaded.last_applied_lsn, 150);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_trail_reader_sequential_read_and_commit() {
        let dir = test_dir("reader_seq");

        // 1. Write 3 records to trail
        {
            let mut writer = TrailWriter::open(&dir).unwrap();
            let mut rec1 = TrailRecord::new_begin(0, 1729000000000, 42, sample_source());
            writer.append(&mut rec1).unwrap();

            let mut rec2 = TrailRecord::new_change(
                0,
                1729000000001,
                Operation::Insert,
                "db".into(),
                "tbl".into(),
                sample_source(),
                None,
                Some(HashMap::new()),
            );
            writer.append(&mut rec2).unwrap();

            let mut rec3 = TrailRecord::new_commit(0, 1729000000002, 42, sample_source());
            writer.append(&mut rec3).unwrap();
        }

        // 2. Open reader for consumer "postgres"
        {
            let mut reader = TrailReader::open(&dir, "postgres").unwrap();

            let r1 = reader.next_record().unwrap().expect("Record 1 must exist");
            assert_eq!(r1.lsn, 1);

            let r2 = reader.next_record().unwrap().expect("Record 2 must exist");
            assert_eq!(r2.lsn, 2);

            let r3 = reader.next_record().unwrap().expect("Record 3 must exist");
            assert_eq!(r3.lsn, 3);

            // Reached EOF
            assert!(reader.next_record().unwrap().is_none());

            // Commit progress
            reader.commit_cursor().unwrap();
            assert_eq!(reader.cursor().last_applied_lsn, 3);
        }

        // 3. Re-open reader: should resume from commit and see 0 records (already caught up)
        {
            let mut reader = TrailReader::open(&dir, "postgres").unwrap();
            assert_eq!(reader.cursor().last_applied_lsn, 3);
            assert!(reader.next_record().unwrap().is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_trail_reader_multi_segment_transition() {
        let dir = test_dir("multi_seg_reader");

        // 1. Write across multiple segments (max size 250 bytes)
        {
            let mut writer = TrailWriter::open_with_options(&dir, 250, SyncPolicy::None).unwrap();
            for i in 1..=6 {
                let mut rec = TrailRecord::new_commit(0, 1729000000000 + i, 100 + i, sample_source());
                writer.append(&mut rec).unwrap();
            }
            assert!(writer.current_segment_id() > 1);
        }

        // 2. Read all records seamlessly across segments
        {
            let mut reader = TrailReader::open(&dir, "target_app").unwrap();
            let mut lsns = Vec::new();

            while let Some(record) = reader.next_record().unwrap() {
                lsns.push(record.lsn);
            }

            assert_eq!(lsns, vec![1, 2, 3, 4, 5, 6]);
            assert!(reader.cursor().segment_id > 1);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_multiple_independent_consumers() {
        let dir = test_dir("multi_consumers");

        // Write 4 records
        {
            let mut writer = TrailWriter::open(&dir).unwrap();
            for i in 1..=4 {
                let mut rec = TrailRecord::new_commit(0, 1729000000000 + i, 100 + i, sample_source());
                writer.append(&mut rec).unwrap();
            }
        }

        // Consumer A reads all 4
        {
            let mut reader_a = TrailReader::open(&dir, "consumer_a").unwrap();
            let mut count = 0;
            while reader_a.next_record().unwrap().is_some() {
                count += 1;
            }
            assert_eq!(count, 4);
            reader_a.commit_cursor().unwrap();
        }

        // Consumer B reads only 2
        {
            let mut reader_b = TrailReader::open(&dir, "consumer_b").unwrap();
            let _ = reader_b.next_record().unwrap().unwrap();
            let _ = reader_b.next_record().unwrap().unwrap();
            reader_b.commit_cursor().unwrap();
        }

        // Verify independent cursors
        let cursor_a = ConsumerCursor::load(&dir, "consumer_a").unwrap().unwrap();
        let cursor_b = ConsumerCursor::load(&dir, "consumer_b").unwrap().unwrap();

        assert_eq!(cursor_a.last_applied_lsn, 4);
        assert_eq!(cursor_b.last_applied_lsn, 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
