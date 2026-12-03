use cdc_trail::TrailError;
use mysql_binlog::MySqlError;
use thiserror::Error;

/// Errors produced while capturing changes from MySQL into the trail.
#[derive(Error, Debug)]
pub enum CaptureError {
    /// Protocol, network or authentication failure talking to MySQL.
    #[error(transparent)]
    MySql(#[from] MySqlError),

    /// Failure writing to or reading from the trail.
    #[error(transparent)]
    Trail(#[from] TrailError),

    /// Failure loading or persisting the capture checkpoint.
    #[error("checkpoint error: {0}")]
    Checkpoint(String),
}

pub type Result<T> = std::result::Result<T, CaptureError>;
