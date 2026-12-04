use thiserror::Error;

use crate::protocol::err::ErrPacket;

#[derive(Error, Debug)]
pub enum MySqlError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The server rejected a command and said why (an `ERR_Packet`), e.g.
    /// access denied, unknown table, or binlog position no longer available.
    /// Branch on `.code`, not on the message text.
    #[error("MySQL server error: {0}")]
    Server(ErrPacket),

    #[error("MySQL protocol violation: {0}")]
    ProtocolViolation(String),

    /// Client-side authentication failure (e.g. invalid server RSA key).
    /// Credentials rejected by the server arrive as [`MySqlError::Server`].
    #[error("MySQL authentication failed: {0}")]
    AuthFailed(String),

    #[error("MySQL command execution error: {0}")]
    CommandError(String),

    #[error("Unsupported protocol version {0}")]
    UnsupportedProtocol(u8),

    #[error("Packet too large: {0} bytes")]
    PacketTooLarge(usize),
}

pub type Result<T> = std::result::Result<T, MySqlError>;
