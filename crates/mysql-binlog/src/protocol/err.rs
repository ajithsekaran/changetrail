//! The MySQL `ERR_Packet`: how the server reports a failed command.
//!
//! ```text
//! Offset  Size  Field
//! 0       1     header       0xFF
//! 1       2     error_code   u16 little-endian (e.g. 1045, 1236)
//! 3       1     marker       '#'  (present with CLIENT_PROTOCOL_41)
//! 4       5     sql_state    e.g. "28000", "HY000"
//! 9       ..    message      human-readable text, to end of packet
//! ```
//!
//! The error code is what callers should branch on (for example 1236,
//! `ER_MASTER_FATAL_ERROR_READING_BINLOG`, means the requested binlog position
//! is gone); the message text is for humans and may change between versions.

use std::fmt;

use crate::errors::{MySqlError, Result};
use crate::protocol::constants::ERR_PACKET;

/// A decoded `ERR_Packet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrPacket {
    pub code: u16,
    /// Five-character SQLSTATE, or empty if the server omitted it.
    pub sql_state: String,
    pub message: String,
}

impl ErrPacket {
    /// Server error 1236: the binlog file/position requested by a replica can
    /// no longer be read (typically purged).
    pub const ER_MASTER_FATAL_ERROR_READING_BINLOG: u16 = 1236;

    /// Returns true if `payload` is an `ERR_Packet` (first byte 0xFF).
    pub fn is_err(payload: &[u8]) -> bool {
        payload.first() == Some(&ERR_PACKET)
    }

    pub fn parse(payload: &[u8]) -> Result<Self> {
        if !Self::is_err(payload) {
            return Err(MySqlError::ProtocolViolation(
                "ERR_Packet must start with 0xFF".into(),
            ));
        }
        if payload.len() < 3 {
            return Err(MySqlError::ProtocolViolation(format!(
                "truncated ERR_Packet: {} bytes, need at least 3 for the error code",
                payload.len()
            )));
        }
        let code = u16::from_le_bytes([payload[1], payload[2]]);
        let rest = &payload[3..];

        // The '#' marker and SQLSTATE are only present when the session
        // negotiated CLIENT_PROTOCOL_41 (we always do), but parse defensively.
        let (sql_state, message) = match rest {
            [b'#', state @ ..] if state.len() >= 5 => (
                String::from_utf8_lossy(&state[..5]).into_owned(),
                &state[5..],
            ),
            _ => (String::new(), rest),
        };

        Ok(Self {
            code,
            sql_state,
            message: String::from_utf8_lossy(message).into_owned(),
        })
    }

    /// Parses `payload` as an `ERR_Packet`, falling back to a protocol
    /// violation that still carries what we could read if it is malformed.
    pub fn into_error(payload: &[u8]) -> MySqlError {
        match Self::parse(payload) {
            Ok(err) => MySqlError::Server(err),
            Err(e) => e,
        }
    }
}

impl fmt::Display for ErrPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Mirrors the mysql client: `ERROR 1045 (28000): Access denied…`.
        // SQLSTATE and message are both optional on the wire, so each part
        // is printed only when present (no dangling "()" or ": ").
        write!(f, "ERROR {}", self.code)?;
        if !self.sql_state.is_empty() {
            write!(f, " ({})", self.sql_state)?;
        }
        if !self.message.is_empty() {
            write!(f, ": {}", self.message)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_bytes(code: u16, state: &str, msg: &str) -> Vec<u8> {
        let mut b = vec![0xFF];
        b.extend_from_slice(&code.to_le_bytes());
        b.push(b'#');
        b.extend_from_slice(state.as_bytes());
        b.extend_from_slice(msg.as_bytes());
        b
    }

    #[test]
    fn parses_protocol_41_err_packet() {
        let bytes = err_bytes(1045, "28000", "Access denied for user 'x'@'%'");
        let err = ErrPacket::parse(&bytes).unwrap();
        assert_eq!(err.code, 1045);
        assert_eq!(err.sql_state, "28000");
        assert_eq!(err.message, "Access denied for user 'x'@'%'");
        assert_eq!(
            err.to_string(),
            "ERROR 1045 (28000): Access denied for user 'x'@'%'"
        );
    }

    #[test]
    fn parses_err_packet_without_sql_state() {
        let mut bytes = vec![0xFF];
        bytes.extend_from_slice(&1236u16.to_le_bytes());
        bytes.extend_from_slice(b"Could not find first log file name");
        let err = ErrPacket::parse(&bytes).unwrap();
        assert_eq!(err.code, ErrPacket::ER_MASTER_FATAL_ERROR_READING_BINLOG);
        assert_eq!(err.sql_state, "");
        assert_eq!(err.message, "Could not find first log file name");
    }

    #[test]
    fn rejects_truncated_and_non_err_packets() {
        assert!(ErrPacket::parse(&[0xFF, 0x01]).is_err());
        assert!(ErrPacket::parse(&[0x00, 0x00, 0x00]).is_err());
        assert!(ErrPacket::parse(&[]).is_err());
        assert!(matches!(
            ErrPacket::into_error(&[0xFF]),
            MySqlError::ProtocolViolation(_)
        ));
    }

    #[test]
    fn display_omits_missing_parts() {
        let err = |sql_state: &str, message: &str| ErrPacket {
            code: 1040,
            sql_state: sql_state.into(),
            message: message.into(),
        };
        assert_eq!(
            err("08004", "Too many connections").to_string(),
            "ERROR 1040 (08004): Too many connections"
        );
        assert_eq!(
            err("", "Too many connections").to_string(),
            "ERROR 1040: Too many connections"
        );
        assert_eq!(err("08004", "").to_string(), "ERROR 1040 (08004)");
        assert_eq!(err("", "").to_string(), "ERROR 1040");
    }

    #[test]
    fn parses_code_only_err_packet() {
        let mut bytes = vec![0xFF];
        bytes.extend_from_slice(&1054u16.to_le_bytes());
        let err = ErrPacket::parse(&bytes).unwrap();
        assert_eq!(
            (err.code, err.sql_state.as_str(), err.message.as_str()),
            (1054, "", "")
        );
    }
}
