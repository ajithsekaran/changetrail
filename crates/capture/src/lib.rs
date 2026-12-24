//! Change capture: turns MySQL binlog events into committed transactions
//! and writes them to the trail, which is also where capture resumes from.

pub mod cdc;
pub mod error;
pub mod output;

pub use cdc::{format_image, CaptureEvent, CapturedChange, Transaction, TransactionAccumulator};
pub use error::{CaptureError, Result};
pub use output::TrailOutput;
