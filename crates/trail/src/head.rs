//! `HEAD`: the durable watermark (design D5).
//!
//! `HEAD` tells readers how far into the trail it is safe to read: the end
//! of the last unit (transaction, `Position` record...) that has been
//! completely written and, under `sync_policy = "on_commit"`, fsynced.
//!
//! # Why two slots
//!
//! The file holds two 64-byte slots, and each update overwrites the *older*
//! one (`seq % 2`). A crash in the middle of an update can tear at most the
//! slot being written; the other still holds the previous state. Readers
//! take the valid slot with the higher `seq`. File systems protect their
//! superblocks the same way.
//!
//! # Why no fsync
//!
//! `HEAD` is written *after* the data it describes is durable, and is never
//! fsynced itself. If an update is lost, `HEAD` is merely behind, which is
//! safe: readers see a little less. It is never ahead of durable data (under
//! `on_commit`), and at startup the writer rewrites it from the trail.
//!
//! # Slot layout (64 bytes, little-endian)
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic `"CTHD"` |
//! | 4 | 2 | format version = 3 |
//! | 6 | 2 | reserved (0) |
//! | 8 | 8 | `seq`, +1 per update |
//! | 16 | 16 | trail id |
//! | 32 | 8 | segment id |
//! | 40 | 8 | end offset: bytes of that segment readers may read |
//! | 48 | 8 | LSN of the last frame before the end offset (0 if none yet) |
//! | 56 | 4 | reserved (0) |
//! | 60 | 4 | CRC32C of bytes 0–59 |

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crc::crc32c;
use crate::error::{Result, TrailError};
use crate::segment::{TrailId, FORMAT_VERSION};

/// Name of the watermark file inside a trail directory.
pub const HEAD_FILE_NAME: &str = "HEAD";

const HEAD_MAGIC: [u8; 4] = *b"CTHD";
const SLOT_LEN: usize = 64;

/// What one `HEAD` slot says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadState {
    pub seq: u64,
    pub trail_id: TrailId,
    pub segment_id: u64,
    /// Readers may read segment `segment_id` up to this byte offset, and
    /// every earlier segment completely.
    pub end_offset: u64,
    /// LSN of the last frame before `end_offset`; 0 if the trail has none.
    pub last_lsn: u64,
}

impl HeadState {
    fn encode(&self) -> [u8; SLOT_LEN] {
        let mut b = [0u8; SLOT_LEN];
        b[0..4].copy_from_slice(&HEAD_MAGIC);
        b[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[8..16].copy_from_slice(&self.seq.to_le_bytes());
        b[16..32].copy_from_slice(self.trail_id.as_bytes());
        b[32..40].copy_from_slice(&self.segment_id.to_le_bytes());
        b[40..48].copy_from_slice(&self.end_offset.to_le_bytes());
        b[48..56].copy_from_slice(&self.last_lsn.to_le_bytes());
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// `None` for a slot that is empty, torn or damaged: the other slot
    /// then decides.
    fn decode(b: &[u8]) -> Option<Self> {
        let b: &[u8; SLOT_LEN] = b.try_into().ok()?;
        let crc = u32::from_le_bytes(b[60..64].try_into().expect("4 bytes"));
        if b[0..4] != HEAD_MAGIC
            || crc != crc32c(&b[..60])
            || u16::from_le_bytes([b[4], b[5]]) != FORMAT_VERSION
        {
            return None;
        }
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"));
        Some(Self {
            seq: u64_at(8),
            trail_id: TrailId::from_bytes(b[16..32].try_into().expect("16 bytes")),
            segment_id: u64_at(32),
            end_offset: u64_at(40),
            last_lsn: u64_at(48),
        })
    }
}

/// Reads the newest valid `HEAD` slot of the trail in `dir`.
///
/// `Ok(None)` if there is no `HEAD` file or neither slot is valid (a trail
/// whose first update never completed): nothing is readable yet.
pub fn read_head(dir: &Path) -> Result<Option<HeadState>> {
    let path = dir.join(HEAD_FILE_NAME);
    let mut bytes = Vec::with_capacity(2 * SLOT_LEN);
    match File::open(&path) {
        Ok(f) => {
            // Never more than the two slots, whatever the file's size.
            f.take(2 * SLOT_LEN as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| TrailError::Storage(format!("cannot read {}: {e}", path.display())))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(TrailError::Storage(format!(
                "cannot open {}: {e}",
                path.display()
            )))
        }
    }
    let slot = |i: usize| {
        bytes
            .get(i * SLOT_LEN..(i + 1) * SLOT_LEN)
            .and_then(HeadState::decode)
    };
    Ok(match (slot(0), slot(1)) {
        (Some(a), Some(b)) => Some(if a.seq >= b.seq { a } else { b }),
        (a, b) => a.or(b),
    })
}

/// Publishes new watermark states. Owned by the trail writer.
#[derive(Debug)]
pub struct HeadWriter {
    file: File,
    seq: u64,
}

impl HeadWriter {
    /// Opens (or creates) `HEAD` in `dir`. The next published state gets
    /// `last_seq + 1`; pass the `seq` of the state read at startup (0 for
    /// none) so the sequence keeps increasing across restarts.
    pub fn open(dir: &Path, last_seq: u64) -> Result<Self> {
        let path = dir.join(HEAD_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| TrailError::Storage(format!("cannot open {}: {e}", path.display())))?;
        Ok(Self {
            file,
            seq: last_seq,
        })
    }

    /// Writes the next state into the older slot. Deliberately no fsync
    /// (see the module docs).
    pub fn publish(
        &mut self,
        trail_id: TrailId,
        segment_id: u64,
        end_offset: u64,
        last_lsn: u64,
    ) -> io::Result<HeadState> {
        let state = HeadState {
            seq: self.seq + 1,
            trail_id,
            segment_id,
            end_offset,
            last_lsn,
        };
        let slot = state.seq % 2;
        self.file.seek(SeekFrom::Start(slot * SLOT_LEN as u64))?;
        self.file.write_all(&state.encode())?;
        self.seq = state.seq;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("head_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn id() -> TrailId {
        TrailId::from_bytes([7; 16])
    }

    #[test]
    fn missing_file_means_nothing_readable() {
        let dir = test_dir("missing");
        assert_eq!(read_head(&dir).unwrap(), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn newest_state_wins_and_slots_alternate() {
        let dir = test_dir("alternate");
        let mut w = HeadWriter::open(&dir, 0).unwrap();
        for n in 1..=5u64 {
            let published = w.publish(id(), 1, 64 + n * 100, n).unwrap();
            assert_eq!(published.seq, n);
            assert_eq!(read_head(&dir).unwrap(), Some(published));
        }
        // Two slots only, however many updates.
        assert_eq!(fs::metadata(dir.join(HEAD_FILE_NAME)).unwrap().len(), 128);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_torn_update_falls_back_to_the_previous_state() {
        let dir = test_dir("torn");
        let mut w = HeadWriter::open(&dir, 0).unwrap();
        let older = w.publish(id(), 1, 100, 1).unwrap(); // seq 1 -> slot 1
        let newer = w.publish(id(), 1, 200, 2).unwrap(); // seq 2 -> slot 0
        let path = dir.join(HEAD_FILE_NAME);

        // Damage the newest slot (slot 0), as a crash mid-write would.
        let mut bytes = fs::read(&path).unwrap();
        bytes[45] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read_head(&dir).unwrap(), Some(older));

        // Damage both: nothing is readable.
        bytes[64 + 45] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read_head(&dir).unwrap(), None);
        let _ = newer;
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_half_written_first_slot_is_ignored() {
        let dir = test_dir("short");
        let mut w = HeadWriter::open(&dir, 0).unwrap();
        let first = w.publish(id(), 1, 64, 0).unwrap(); // seq 1 -> slot 1 (bytes 64..128)
        let path = dir.join(HEAD_FILE_NAME);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..100]).unwrap(); // slot 1 cut short
        assert_eq!(read_head(&dir).unwrap(), None);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read_head(&dir).unwrap(), Some(first));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sequence_continues_after_reopening() {
        let dir = test_dir("reopen");
        let mut w = HeadWriter::open(&dir, 0).unwrap();
        w.publish(id(), 1, 100, 1).unwrap();
        w.publish(id(), 1, 200, 2).unwrap();
        drop(w);
        let last = read_head(&dir).unwrap().unwrap();
        let mut w = HeadWriter::open(&dir, last.seq).unwrap();
        let next = w.publish(id(), 2, 64, 2).unwrap();
        assert_eq!(next.seq, 3);
        assert_eq!(read_head(&dir).unwrap(), Some(next));
        fs::remove_dir_all(&dir).unwrap();
    }
}
