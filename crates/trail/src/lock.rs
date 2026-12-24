//! The single-writer lock on a trail directory (design D8).
//!
//! Two capture processes appending to the same segment would interleave
//! their records and corrupt the trail. The writer therefore holds an
//! exclusive lock on `<trail dir>/LOCK` for as long as it lives.
//!
//! The lock is an OS file lock (`flock` on Unix, `LockFileEx` on Windows),
//! not the mere existence of the file. The OS releases it when the process
//! exits for any reason, including `kill -9` and crashes, so a leftover
//! `LOCK` file never blocks a restart and needs no manual cleanup.
//!
//! Limitation: file locks are unreliable on some network file systems
//! (older NFS). A trail directory belongs on a local disk anyway, because
//! fsync semantics on network storage vary as well.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use crate::error::{Result, TrailError};

/// Name of the lock file inside a trail directory.
pub const LOCK_FILE_NAME: &str = "LOCK";

/// Proof that this process owns a trail directory. Dropping it releases
/// the lock.
#[derive(Debug)]
pub struct TrailLock {
    // Held only to keep the lock: closing the file releases it.
    _file: File,
    path: PathBuf,
}

impl TrailLock {
    /// Takes the lock on `dir`, failing immediately with
    /// [`TrailError::Locked`] if another process (or another writer in this
    /// process) already holds it. The directory must exist.
    pub fn acquire(dir: &Path) -> Result<Self> {
        let path = dir.join(LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| {
                TrailError::Storage(format!("cannot open lock file {}: {e}", path.display()))
            })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file, path }),
            Err(TryLockError::WouldBlock) => Err(TrailError::Locked(dir.to_path_buf())),
            Err(TryLockError::Error(e)) => Err(TrailError::Storage(format!(
                "cannot lock {}: {e}",
                path.display()
            ))),
        }
    }

    /// Path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lock_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn second_holder_is_refused_until_the_first_is_dropped() {
        let dir = test_dir("exclusive");
        let first = TrailLock::acquire(&dir).unwrap();
        assert!(first.path().ends_with(LOCK_FILE_NAME));

        // A second open file description conflicts even within one process.
        let err = TrailLock::acquire(&dir).unwrap_err();
        assert!(
            matches!(err, TrailError::Locked(ref d) if d == &dir),
            "{err}"
        );
        assert!(err.to_string().contains("another"), "{err}");

        drop(first);
        // The LOCK file still exists, but it is no longer locked.
        assert!(dir.join(LOCK_FILE_NAME).exists());
        TrailLock::acquire(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_a_storage_error() {
        let dir = test_dir("missing").join("nope");
        let err = TrailLock::acquire(&dir).unwrap_err();
        assert!(matches!(err, TrailError::Storage(_)), "{err}");
    }
}
