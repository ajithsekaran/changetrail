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

    /// A storage operation failed (opening/creating/syncing segment or cursor
    /// files, serializing records, size limits exceeded).
    #[error("trail storage error: {0}")]
    Storage(String),
}

pub type Result<T> = std::result::Result<T, TrailError>;
