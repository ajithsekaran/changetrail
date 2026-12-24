//! Trail format v3 (`docs/design/trail-format-v3.md`).
//!
//! Built alongside the CDC2 code in the crate root while the implementation
//! steps land; step 5 switches capture over, removes CDC2 and moves these
//! types to the crate root.

pub mod reader;
pub mod record;
pub mod writer;

pub use reader::{Cursor, Record, TrailReader, Unit, CONSUMERS_DIR};
pub use record::{record_type, Gtid, Image, RecordBody, RowChange, SourcePos};

pub use writer::{
    RecoveryReport, SyncPolicy, TrailWriter, UnitBuilder, UnitInfo, WriterOptions,
    DEFAULT_MAX_SEGMENT_SIZE,
};
