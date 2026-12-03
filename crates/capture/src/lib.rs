//! Change capture: turns a stream of MySQL binlog events into committed
//! [`Transaction`]s, maps them to trail records, and checkpoints progress.

pub mod cdc;
pub mod checkpoint;
pub mod error;

pub use cdc::{RowChange, Transaction, TransactionAccumulator};
pub use checkpoint::{Checkpoint, CheckpointManager};
pub use error::{CaptureError, Result};
