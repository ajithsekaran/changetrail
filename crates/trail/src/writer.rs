use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::{Result, TrailError};
use crate::fsutil::sync_dir;
use crate::lock::TrailLock;
use crate::record::{RecordType, TrailRecord};

/// Default maximum size for a trail segment before auto-rolling (128 MiB).
pub const DEFAULT_MAX_SEGMENT_SIZE: u64 = 128 * 1024 * 1024;

/// Prefix for trail segment files.
pub const SEGMENT_PREFIX: &str = "trail_";

/// Extension for trail segment files.
pub const SEGMENT_EXT: &str = ".dat";

/// Durability sync policy for writing trail records to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPolicy {
    /// Flush and sync OS buffers to physical disk on every transaction COMMIT (recommended).
    OnCommit,
    /// Flush and sync after every single record write (extreme durability, lower throughput).
    EveryRecord,
    /// Rely on the operating system page cache to flush asynchronously (maximum throughput).
    None,
}

/// Durable, append-only Segment Writer for Change Data Capture trail logs.
pub struct TrailWriter {
    /// Root directory storing trail segment files (e.g. "data/trail")
    dir: PathBuf,
    /// Maximum allowed byte size per segment file before auto-rolling
    max_segment_size: u64,
    /// Active durability sync policy
    sync_policy: SyncPolicy,
    /// Current active segment numeric ID (1-indexed: 1 -> trail_000001.dat)
    current_segment_id: u64,
    /// Open file handle for the current active segment
    current_file: File,
    /// Current byte length of the active segment file
    current_segment_size: u64,
    /// Monotonically increasing next Log Sequence Number (LSN)
    next_lsn: u64,
    /// Exclusive lock on the trail directory, held for the writer's lifetime
    /// so a second writer can't interleave records into the same segment.
    _lock: TrailLock,
}

impl TrailWriter {
    /// Opens or initializes a TrailWriter in the specified directory using the default 128 MiB segment size and OnCommit sync.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with_options(dir, DEFAULT_MAX_SEGMENT_SIZE, SyncPolicy::OnCommit)
    }

    /// Opens or initializes a TrailWriter with custom segment size and sync policy.
    pub fn open_with_options(
        dir: impl Into<PathBuf>,
        max_segment_size: u64,
        sync_policy: SyncPolicy,
    ) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| {
            TrailError::Storage(format!("Failed to create trail directory {:?}: {}", dir, e))
        })?;

        // Before touching any segment: refuse to run alongside another writer.
        let lock = TrailLock::acquire(&dir)?;

        // 1. Discover existing segments in the directory
        let mut segment_ids = Self::list_segment_ids(&dir)?;
        segment_ids.sort_unstable();

        let (current_segment_id, current_file, current_segment_size, next_lsn) =
            if segment_ids.is_empty() {
                // First startup: initialize segment #1
                let segment_id = 1u64;
                let path = Self::segment_path(&dir, segment_id);
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&path)
                    .map_err(|e| {
                        TrailError::Storage(format!(
                            "Failed to create initial trail segment {:?}: {}",
                            path, e
                        ))
                    })?;
                Self::sync_new_entry(&dir)?;
                (segment_id, file, 0u64, 1u64)
            } else {
                // Warm restart: inspect the latest segment and perform crash-recovery validation
                let latest_id = *segment_ids.last().unwrap();
                let path = Self::segment_path(&dir, latest_id);
                let (file, valid_size, highest_lsn) = Self::recover_segment(&path)?;
                (latest_id, file, valid_size, highest_lsn + 1)
            };

        Ok(Self {
            dir,
            max_segment_size,
            sync_policy,
            current_segment_id,
            current_file,
            current_segment_size,
            next_lsn,
            _lock: lock,
        })
    }

    /// Makes a newly created segment file's directory entry durable. Without
    /// this, a power loss could lose the whole file, including transactions
    /// that were fsynced into it (defect B9).
    fn sync_new_entry(dir: &Path) -> Result<()> {
        sync_dir(dir).map_err(|e| {
            TrailError::Storage(format!(
                "Failed to sync trail directory {}: {e}",
                dir.display()
            ))
        })
    }

    /// Appends a TrailRecord to the active segment file, automatically assigning the next LSN,
    /// rolling to a new segment if necessary, and enforcing the sync policy.
    ///
    /// Returns `(segment_id, byte_offset)` pointing to where the record was written.
    pub fn append(&mut self, record: &mut TrailRecord) -> Result<(u64, u64)> {
        // Encode with the next LSN, but only use it up once encoding has
        // succeeded: a rejected record (e.g. too large) must not leave a gap
        // in the LSN sequence (defect B8).
        record.lsn = self.next_lsn;
        let encoded = record.encode()?;
        self.next_lsn += 1;
        let encoded_len = encoded.len() as u64;

        // Auto-roll to next segment if writing this record would exceed max_segment_size
        // (unless the active segment is empty, in which case we must write even if record > max_segment_size)
        if self.current_segment_size > 0
            && (self.current_segment_size + encoded_len > self.max_segment_size)
        {
            self.roll_segment()?;
        }

        let segment_id = self.current_segment_id;
        let offset = self.current_segment_size;

        // Append to the active segment file
        self.current_file.write_all(&encoded).map_err(|e| {
            TrailError::Storage(format!(
                "Failed to write record to trail segment {}: {}",
                segment_id, e
            ))
        })?;

        self.current_segment_size += encoded_len;

        // Apply Durability Sync Policy
        let should_sync = match self.sync_policy {
            SyncPolicy::EveryRecord => true,
            SyncPolicy::OnCommit => record.record_type == RecordType::Commit,
            SyncPolicy::None => false,
        };

        if should_sync {
            self.flush_to_disk()?;
        }

        Ok((segment_id, offset))
    }

    /// Closes the current segment and opens the next sequential segment (e.g. trail_000001 -> trail_000002).
    pub fn roll_segment(&mut self) -> Result<()> {
        // Ensure all bytes in current segment are flushed to disk
        self.flush_to_disk()?;

        let next_id = self.current_segment_id + 1;
        let next_path = Self::segment_path(&self.dir, next_id);

        let next_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&next_path)
            .map_err(|e| {
                TrailError::Storage(format!(
                    "Failed to create new rolled trail segment {:?}: {}",
                    next_path, e
                ))
            })?;
        Self::sync_new_entry(&self.dir)?;

        tracing::info!(
            "🔄 Rolled trail segment: {} -> {} (final size: {} bytes)",
            self.current_segment_id,
            next_id,
            self.current_segment_size
        );

        self.current_segment_id = next_id;
        self.current_file = next_file;
        self.current_segment_size = 0;

        Ok(())
    }

    /// Flushes user-space buffers and syncs physical disk pages for the active segment file.
    pub fn flush_to_disk(&mut self) -> Result<()> {
        self.current_file
            .flush()
            .map_err(|e| TrailError::Storage(format!("Failed to flush trail buffer: {}", e)))?;
        self.current_file.sync_data().map_err(|e| {
            TrailError::Storage(format!("Failed to sync trail file to disk: {}", e))
        })?;
        Ok(())
    }

    /// Returns the active segment ID.
    pub fn current_segment_id(&self) -> u64 {
        self.current_segment_id
    }

    /// Returns the current active segment file length in bytes.
    pub fn current_segment_size(&self) -> u64 {
        self.current_segment_size
    }

    /// Returns the next LSN to be assigned.
    pub fn next_lsn(&self) -> u64 {
        self.next_lsn
    }

    /// Constructs the standard path for a segment file: `data/trail/trail_000001.dat`.
    pub fn segment_path(dir: &Path, segment_id: u64) -> PathBuf {
        dir.join(format!(
            "{}{:06}{}",
            SEGMENT_PREFIX, segment_id, SEGMENT_EXT
        ))
    }

    /// Scans a directory and returns all existing segment IDs.
    pub fn list_segment_ids(dir: &Path) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        if !dir.exists() {
            return Ok(ids);
        }

        let entries = fs::read_dir(dir).map_err(|e| {
            TrailError::Storage(format!("Failed to read trail directory {:?}: {}", dir, e))
        })?;

        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(SEGMENT_PREFIX) && name.ends_with(SEGMENT_EXT) {
                    let num_part = &name[SEGMENT_PREFIX.len()..name.len() - SEGMENT_EXT.len()];
                    if let Ok(id) = num_part.parse::<u64>() {
                        ids.push(id);
                    }
                }
            }
        }

        Ok(ids)
    }

    /// Crash recovery validator:
    /// Scans an existing segment file from byte 0, validating each record with CRC32.
    /// If an incomplete record, torn write, or corrupted byte is found at EOF:
    /// Truncates the file back to the last known valid record boundary and seeks to the end.
    ///
    /// Returns: `(open_file_handle, valid_size_in_bytes, highest_lsn_found)`
    fn recover_segment(path: &Path) -> Result<(File, u64, u64)> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| {
                TrailError::Storage(format!(
                    "Failed to open segment {:?} for recovery: {}",
                    path, e
                ))
            })?;

        let file_len = file
            .metadata()
            .map_err(|e| {
                TrailError::Storage(format!("Failed to get metadata for {:?}: {}", path, e))
            })?
            .len();

        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(|e| {
            TrailError::Storage(format!(
                "Failed to read segment {:?} for recovery: {}",
                path, e
            ))
        })?;

        let mut offset = 0usize;
        let mut last_valid_offset = 0usize;
        let mut highest_lsn = 0u64;

        while offset < data.len() {
            let slice = &data[offset..];
            match TrailRecord::decode(slice) {
                Ok(Some((record, consumed))) => {
                    highest_lsn = highest_lsn.max(record.lsn);
                    offset += consumed;
                    last_valid_offset = offset;
                }
                Ok(None) => {
                    // Incomplete / torn write at EOF
                    tracing::warn!(
                        "Incomplete record detected at offset {} in segment {:?}. Truncating {} trailing bytes.",
                        offset, path, data.len() - offset
                    );
                    break;
                }
                Err(TrailError::Incompatible(msg)) => {
                    // Intact data in a format this build cannot read. Truncating
                    // it would delete committed changes, so refuse to start.
                    return Err(TrailError::Incompatible(format!(
                        "segment {path:?} at offset {offset}: {msg}"
                    )));
                }
                Err(e) => {
                    // Corrupted record / CRC mismatch
                    tracing::warn!(
                        "Corrupted record detected at offset {} in segment {:?} ({}). Truncating {} corrupt bytes.",
                        offset, path, e, data.len() - offset
                    );
                    break;
                }
            }
        }

        // If corrupted or partial trailing bytes were detected, truncate the file atomically
        if (last_valid_offset as u64) < file_len {
            file.set_len(last_valid_offset as u64).map_err(|e| {
                TrailError::Storage(format!(
                    "Failed to truncate corrupt tail of {:?}: {}",
                    path, e
                ))
            })?;
            file.sync_all().map_err(|e| {
                TrailError::Storage(format!(
                    "Failed to sync truncated segment {:?}: {}",
                    path, e
                ))
            })?;
            tracing::info!(
                "Successfully self-healed segment {:?}: truncated from {} -> {} bytes.",
                path,
                file_len,
                last_valid_offset
            );
        }

        // Seek file cursor to the end of valid data so future appends continue cleanly
        file.seek(SeekFrom::Start(last_valid_offset as u64))
            .map_err(|e| {
                TrailError::Storage(format!(
                    "Failed to seek to end of segment {:?}: {}",
                    path, e
                ))
            })?;

        Ok((file, last_valid_offset as u64, highest_lsn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Operation, SourceCoordinates};
    use std::collections::HashMap;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("trail_test_{}_{}", name, std::process::id()));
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
    fn test_trail_writer_basic_append() {
        let dir = test_dir("basic_append");
        let mut writer = TrailWriter::open(&dir).unwrap();

        assert_eq!(writer.current_segment_id(), 1);
        assert_eq!(writer.next_lsn(), 1);

        let mut rec1 = TrailRecord::new_begin(0, 1729000000000, 42, sample_source());
        let (seg_id, offset) = writer.append(&mut rec1).unwrap();
        assert_eq!(seg_id, 1);
        assert_eq!(offset, 0);
        assert_eq!(rec1.lsn, 1);
        assert_eq!(writer.next_lsn(), 2);

        let mut rec2 = TrailRecord::new_commit(0, 1729000000001, 42, sample_source());
        let (seg_id, offset2) = writer.append(&mut rec2).unwrap();
        assert_eq!(seg_id, 1);
        assert!(offset2 > offset);
        assert_eq!(rec2.lsn, 2);
        assert_eq!(writer.next_lsn(), 3);

        // Verify segment file exists on disk
        let segment_path = TrailWriter::segment_path(&dir, 1);
        assert!(segment_path.exists());
        assert_eq!(
            fs::metadata(&segment_path).unwrap().len(),
            writer.current_segment_size()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_trail_writer_auto_roll() {
        let dir = test_dir("auto_roll");
        // Set small segment size threshold (250 bytes) so it rolls after 1-2 records
        let mut writer = TrailWriter::open_with_options(&dir, 250, SyncPolicy::None).unwrap();

        assert_eq!(writer.current_segment_id(), 1);

        for i in 1..=5 {
            let mut rec = TrailRecord::new_commit(0, 1729000000000 + i, 100 + i, sample_source());
            writer.append(&mut rec).unwrap();
        }

        // Must have rolled beyond segment 1
        assert!(writer.current_segment_id() > 1);

        // Verify multiple segment files exist
        let ids = TrailWriter::list_segment_ids(&dir).unwrap();
        assert!(ids.len() > 1);
        assert!(ids.contains(&1));
        assert!(ids.contains(&2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_trail_writer_crash_recovery_and_truncation() {
        let dir = test_dir("crash_recovery");

        // 1. Write 2 valid records
        {
            let mut writer = TrailWriter::open(&dir).unwrap();
            let mut rec1 = TrailRecord::new_begin(0, 1729000000000, 42, sample_source());
            writer.append(&mut rec1).unwrap();

            let mut rec2 = TrailRecord::new_commit(0, 1729000000001, 42, sample_source());
            writer.append(&mut rec2).unwrap();
            writer.flush_to_disk().unwrap();
        }

        let segment_path = TrailWriter::segment_path(&dir, 1);
        let valid_len = fs::metadata(&segment_path).unwrap().len();

        // 2. Simulate a crash / torn write by appending corrupted garbage bytes
        {
            let mut file = OpenOptions::new().append(true).open(&segment_path).unwrap();
            file.write_all(b"CORRUPTED_PARTIAL_BYTES").unwrap();
            file.flush().unwrap();
        }

        let corrupt_len = fs::metadata(&segment_path).unwrap().len();
        assert!(corrupt_len > valid_len);

        // 3. Re-open writer: should self-heal and truncate back to valid_len
        {
            let mut writer = TrailWriter::open(&dir).unwrap();
            assert_eq!(writer.current_segment_id(), 1);
            assert_eq!(writer.current_segment_size(), valid_len);
            assert_eq!(writer.next_lsn(), 3); // next LSN is 3 because 1 and 2 were valid

            // File on disk must have been truncated back to valid_len
            let healed_len = fs::metadata(&segment_path).unwrap().len();
            assert_eq!(healed_len, valid_len);

            // 4. Append a 3rd record: must succeed cleanly without corrupted offset gaps
            let mut rec3 = TrailRecord::new_change(
                0,
                1729000000002,
                Operation::Insert,
                "db".to_string(),
                "tbl".to_string(),
                sample_source(),
                None,
                Some(HashMap::new()),
            );
            let (seg_id, offset) = writer.append(&mut rec3).unwrap();
            assert_eq!(seg_id, 1);
            assert_eq!(offset, valid_len);
            assert_eq!(rec3.lsn, 3);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// A segment from an older format version is intact data, not a torn
    /// write. Opening must fail and leave every byte in place; the old
    /// recovery logic would have "self-healed" it by truncating to zero.
    #[test]
    fn test_trail_writer_refuses_to_truncate_old_format() {
        let dir = test_dir("old_format");
        fs::create_dir_all(&dir).unwrap();

        let mut v1 = TrailRecord::new_begin(1, 0, 42, sample_source())
            .encode()
            .unwrap();
        v1[0..4].copy_from_slice(&crate::record::TRAIL_MAGIC_V1);
        let body_len = v1.len() - 4;
        let crc = crate::crc::crc32(&v1[..body_len]);
        v1[body_len..].copy_from_slice(&crc.to_le_bytes());

        let segment_path = TrailWriter::segment_path(&dir, 1);
        fs::write(&segment_path, &v1).unwrap();

        let err = TrailWriter::open(&dir).err().expect("open must fail");
        assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
        assert_eq!(fs::read(&segment_path).unwrap(), v1, "segment was modified");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_writer_on_the_same_directory_is_refused() {
        let dir = test_dir("locked");
        let first = TrailWriter::open(&dir).unwrap();
        let err = TrailWriter::open(&dir)
            .err()
            .expect("second writer must fail");
        assert!(matches!(err, TrailError::Locked(_)), "{err}");

        // The lock goes away with the writer, so a restart works.
        drop(first);
        TrailWriter::open(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejected_record_does_not_use_up_an_lsn() {
        let dir = test_dir("lsn_gap");
        let mut writer = TrailWriter::open(&dir).unwrap();

        let mut ok = TrailRecord::new_begin(0, 0, 1, sample_source());
        writer.append(&mut ok).unwrap();
        assert_eq!(ok.lsn, 1);

        // A value whose JSON encoding exceeds the 64 MiB CDC2 record limit.
        let mut row = HashMap::new();
        row.insert(
            "big".to_string(),
            changetrail_core::RowValue::Text("x".repeat(65 * 1024 * 1024)),
        );
        let mut too_big = TrailRecord::new_change(
            0,
            0,
            Operation::Insert,
            "db".into(),
            "t".into(),
            sample_source(),
            None,
            Some(row),
        );
        assert!(writer.append(&mut too_big).is_err());
        assert_eq!(
            writer.next_lsn(),
            2,
            "the failed record must not consume LSN 2"
        );

        let mut next = TrailRecord::new_commit(0, 0, 1, sample_source());
        writer.append(&mut next).unwrap();
        assert_eq!(next.lsn, 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
