use thiserror::Error;

#[derive(Error, Debug)]
pub enum MySqlError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("MySQL protocol violation: {0}")]
    ProtocolViolation(String),
    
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
