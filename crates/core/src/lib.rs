//! Source- and target-agnostic data model shared by every crate in the engine.
//!
//! Anything that both a capture source (e.g. MySQL) and the trail / sinks need
//! to agree on lives here, so that those crates never depend on each other.

mod schema;
mod value;

pub use schema::{ColumnSchema, ColumnType, SourceType, TableSchema};
pub use value::{Date, DateTime, RowValue, Time, Timestamp};
