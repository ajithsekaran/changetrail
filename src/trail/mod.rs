#![allow(dead_code, unused_imports)]

pub mod crc;
pub mod reader;
pub mod record;
pub mod writer;

pub use crc::crc32;
pub use reader::{ConsumerCursor, TrailReader};
pub use record::{
    Operation, RecordPayload, RecordType, SourceCoordinates, TrailRecord, HEADER_SIZE,
    MAX_RECORD_SIZE, MIN_RECORD_SIZE, TRAIL_MAGIC,
};
pub use writer::{SyncPolicy, TrailWriter, DEFAULT_MAX_SEGMENT_SIZE};
