use std::path::PathBuf;

use thiserror::Error;

/// Errors produced by the trail storage engine.
#[derive(Error, Debug)]
pub enum TrailError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// On-disk data failed validation: bad magic, impossible length, CRC
    /// mismatch, unknown record type or undecodable payload.
    #[error("trail data corruption: {0}")]
    Corrupt(String),

    /// The data is intact (magic and CRC32 are valid) but was written in a
    /// format this build cannot read: an older/newer trail format version or
    /// an unknown payload. This is never "repaired" by truncation.
    #[error("incompatible trail data: {0}")]
    Incompatible(String),

    /// A storage operation failed (opening/creating/syncing segment or cursor
    /// files, serializing records, size limits exceeded).
    #[error("trail storage error: {0}")]
    Storage(String),

    /// Another writer holds the trail directory's lock (design D8).
    #[error(
        "trail directory '{}' is in use by another process \
         (is another `changetrail capture` running?)",
        .0.display()
    )]
    Locked(PathBuf),
}

pub type Result<T> = std::result::Result<T, TrailError>;
