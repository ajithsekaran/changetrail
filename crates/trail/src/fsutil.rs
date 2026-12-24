//! Small file-system helpers whose whole point is surviving a power loss.
//!
//! Writing a file and renaming it is *atomic* (readers see the old or the new
//! file, never a mix) but not *durable* on its own:
//!
//! - the new file's bytes may still be only in the OS page cache, so after a
//!   power loss the rename can survive while the data doesn't, leaving an
//!   empty or partly written file (a classic ext4 failure);
//! - the rename itself is a change to the *directory*, which has its own
//!   cache and must be fsynced separately.
//!
//! `File::flush` doesn't help with either: for `std::fs::File` it does
//! nothing, because `File` has no user-space buffer. Only `sync_all` /
//! `sync_data` reach the disk.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

/// Replaces `path` with `contents` so that after a crash or power loss the
/// file holds either the complete old contents or the complete new ones.
///
/// Steps: write a temp file next to `path`, fsync it, rename it over `path`,
/// then fsync the directory so the rename itself is on disk. The parent
/// directory must already exist. On failure the temp file is removed (best
/// effort) and `path` is left as it was.
pub fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    let dir = parent_dir(path);

    // Hidden, and in the same directory: rename is only atomic within one
    // file system.
    let mut tmp_name = OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(".tmp");
    let tmp_path = dir.join(tmp_name);

    let result = (|| {
        let mut file = File::create(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        sync_dir(dir)
    })();

    if result.is_err() {
        // Fails harmlessly with NotFound if the rename already happened.
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Makes changes to a directory's entries (files created, renamed or
/// removed in it) durable.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Windows can't open a directory as a plain `File`, and NTFS journals
/// directory changes itself, so there is nothing to do.
#[cfg(not(unix))]
pub fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// The directory containing `path`; `.` for a bare file name.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fsutil_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn creates_then_replaces_and_leaves_no_temp_file() {
        let dir = test_dir("replace");
        let path = dir.join("cursor.json");

        write_atomic(&path, b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");

        write_atomic(&path, b"second, longer").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second, longer");

        write_atomic(&path, b"3").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"3");

        assert_eq!(entries(&dir), vec!["cursor.json"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failure_leaves_target_untouched_and_cleans_up() {
        let dir = test_dir("failure");
        let path = dir.join("state");
        write_atomic(&path, b"good").unwrap();

        // Renaming a file over a non-empty directory fails on every platform.
        let blocker = dir.join("blocker");
        fs::create_dir(&blocker).unwrap();
        fs::write(blocker.join("x"), b"").unwrap();
        assert!(write_atomic(&blocker, b"new").is_err());

        assert_eq!(fs::read(&path).unwrap(), b"good");
        assert_eq!(entries(&dir), vec!["blocker", "state"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_an_error() {
        let dir = test_dir("missing");
        let path = dir.join("no_such_dir").join("state");
        assert_eq!(
            write_atomic(&path, b"x").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn path_without_file_name_is_rejected() {
        let err = write_atomic(Path::new("/"), b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
