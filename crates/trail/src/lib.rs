//! Append-only, checksummed trail storage (trail format v3).
//!
//! The format is specified in `docs/design/trail-format-v3.md`. A capture
//! process appends atomic units through a [`TrailWriter`]; any number of
//! consumers read them independently through a [`TrailReader`], each with
//! its own [`Cursor`]. [`RecordBody`] gives the records their meaning.

pub mod codec;
pub mod crc;
pub mod error;
pub mod frame;
pub mod fsutil;
pub mod head;
pub mod lock;
pub mod reader;
pub mod record;
pub mod scan;
pub mod segment;
pub mod tail;
#[cfg(test)]
mod testutil;
pub mod verify;
pub mod writer;

pub use crc::crc32c;
pub use error::{Result, TrailError};
pub use fsutil::write_atomic;
pub use lock::TrailLock;
pub use reader::{Cursor, Record, TrailReader, Unit, CONSUMERS_DIR};
pub use record::{encode_change, record_type, Gtid, Image, RecordBody, RowChange, SourcePos};
pub use segment::{SegmentHeader, TrailId};
pub use tail::{read_tail, SourceInfo, TrailTail};
pub use verify::{verify, Problem, VerifyReport};
pub use writer::{
    RecoveryReport, SyncPolicy, TrailWriter, UnitBuilder, UnitInfo, WriterOptions,
    DEFAULT_MAX_SEGMENT_SIZE,
};
