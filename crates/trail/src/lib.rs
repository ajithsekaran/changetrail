//! Append-only, checksummed trail storage (store-and-forward).
//!
//! A capture process appends [`TrailRecord`]s through a [`TrailWriter`]; any
//! number of downstream consumers read them independently via [`TrailReader`],
//! each persisting its own [`ConsumerCursor`].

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
#[cfg(test)]
mod testutil;
pub mod v3;
pub mod writer;

pub use crc::{crc32, crc32c};
pub use error::{Result, TrailError};
pub use fsutil::write_atomic;
pub use lock::TrailLock;
pub use reader::{ConsumerCursor, TrailReader};
pub use record::{
    Operation, RecordPayload, RecordType, SourceCoordinates, TrailRecord, HEADER_SIZE,
    MAX_RECORD_SIZE, MIN_RECORD_SIZE, TRAIL_MAGIC, TRAIL_MAGIC_V1,
};
pub use segment::{SegmentHeader, TrailId};
pub use writer::{SyncPolicy, TrailWriter, DEFAULT_MAX_SEGMENT_SIZE};
