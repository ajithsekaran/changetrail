//! MySQL client/replication wire protocol.
//!
//! - [`network`]: 4-byte MySQL packet framing over TCP
//! - [`connection`]: handshake, authentication, `COM_QUERY`, replica registration, binlog dump
//! - [`protocol`]: wire constants, packet structs and binlog event / row decoders
//!
//! This crate knows nothing about trails, checkpoints or sinks; it only speaks MySQL.

mod auth;
pub mod connection;
pub mod errors;
pub mod network;
pub mod protocol;

pub use connection::{Connection, ConnectionOptions};
pub use errors::{MySqlError, Result};
