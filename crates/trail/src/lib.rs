//! Append-only, checksummed trail storage (store-and-forward).
//!
//! A capture process appends [`TrailRecord`]s through a [`TrailWriter`]; any
//! number of downstream consumers read them independently via [`TrailReader`],
//! each persisting its own [`ConsumerCursor`].

pub mod codec;
pub mod crc;
pub mod error;
pub mod reader;
pub mod record;
pub mod writer;

pub use crc::crc32;
pub use error::{Result, TrailError};
pub use reader::{ConsumerCursor, TrailReader};
pub use record::{
    Operation, RecordPayload, RecordType, SourceCoordinates, TrailRecord, HEADER_SIZE,
    MAX_RECORD_SIZE, MIN_RECORD_SIZE, TRAIL_MAGIC, TRAIL_MAGIC_V1,
};
pub use writer::{SyncPolicy, TrailWriter, DEFAULT_MAX_SEGMENT_SIZE};
