use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use crate::error::{CaptureError, Result};

/// Represents persistent CDC progress coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Checkpoint {
    /// Active binary log filename (e.g. "binlog.000006")
    pub binlog_file: String,
    /// Next byte position in the binary log to resume from
    pub binlog_pos: u32,
    /// Optional transaction ID of the last committed transaction
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xid: Option<u64>,
    /// Server ID of the MySQL master
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<u32>,
    /// Unix timestamp when this checkpoint was updated
    pub updated_at_secs: u64,
}

impl Checkpoint {
    pub fn new(
        binlog_file: String,
        binlog_pos: u32,
        xid: Option<u64>,
        server_id: Option<u32>,
    ) -> Self {
        let updated_at_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            binlog_file,
            binlog_pos,
            xid,
            server_id,
            updated_at_secs,
        }
    }
}

/// Manages atomic loading and saving of CDC checkpoints to disk.
pub struct CheckpointManager {
    path: PathBuf,
}

impl CheckpointManager {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Loads the saved checkpoint from disk if it exists.
    pub fn load(&self) -> Result<Option<Checkpoint>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(&self.path).map_err(|e| {
            CaptureError::Checkpoint(format!(
                "Failed to read checkpoint file {:?}: {}",
                self.path, e
            ))
        })?;
        let checkpoint: Checkpoint = serde_json::from_str(&content).map_err(|e| {
            CaptureError::Checkpoint(format!(
                "Failed to parse checkpoint JSON from {:?}: {}",
                self.path, e
            ))
        })?;
        Ok(Some(checkpoint))
    }

    /// Atomically persists a checkpoint to disk (write to temp file, flush, then atomic rename).
    pub fn save(&self, checkpoint: &Checkpoint) -> Result<()> {
        let json_data = serde_json::to_string_pretty(checkpoint).map_err(|e| {
            CaptureError::Checkpoint(format!("Failed to serialize checkpoint: {}", e))
        })?;

        // Ensure parent directory exists
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| {
                    CaptureError::Checkpoint(format!(
                        "Failed to create checkpoint directory {:?}: {}",
                        parent, e
                    ))
                })?;
            }
        }

        // Write to temporary file in the same directory for atomic rename
        let tmp_path = self.path.with_extension("tmp");
        {
            let mut file = File::create(&tmp_path).map_err(|e| {
                CaptureError::Checkpoint(format!(
                    "Failed to create temporary checkpoint file {:?}: {}",
                    tmp_path, e
                ))
            })?;
            file.write_all(json_data.as_bytes()).map_err(|e| {
                CaptureError::Checkpoint(format!("Failed to write checkpoint data: {}", e))
            })?;
            file.flush().map_err(|e| {
                CaptureError::Checkpoint(format!("Failed to flush checkpoint data: {}", e))
            })?;
        }

        // Atomically rename tmp file over target checkpoint path
        fs::rename(&tmp_path, &self.path).map_err(|e| {
            CaptureError::Checkpoint(format!(
                "Failed to atomically rename checkpoint file: {}",
                e
            ))
        })?;

        Ok(())
    }

    /// Clears the checkpoint file (useful for reset/testing).
    #[allow(dead_code)]
    pub fn clear(&self) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path).map_err(|e| {
                CaptureError::Checkpoint(format!(
                    "Failed to delete checkpoint file {:?}: {}",
                    self.path, e
                ))
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checkpoint_save_and_load() {
        let temp_dir = std::env::temp_dir();
        let cp_path = temp_dir.join(format!("test_checkpoint_{}.json", std::process::id()));
        let mgr = CheckpointManager::new(&cp_path);

        // Ensure start clean
        let _ = mgr.clear();
        assert_eq!(mgr.load().unwrap(), None);

        // Save a checkpoint
        let cp = Checkpoint::new("binlog.000042".to_string(), 1540, Some(9999), Some(1));
        mgr.save(&cp).unwrap();

        // Load and verify
        let loaded = mgr.load().unwrap().expect("Checkpoint must exist");
        assert_eq!(loaded.binlog_file, "binlog.000042");
        assert_eq!(loaded.binlog_pos, 1540);
        assert_eq!(loaded.xid, Some(9999));
        assert_eq!(loaded.server_id, Some(1));

        // Cleanup
        mgr.clear().unwrap();
        assert_eq!(mgr.load().unwrap(), None);
    }
}
