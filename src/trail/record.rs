use std::collections::HashMap;
use serde::{Deserialize, Serialize};

use crate::errors::{MySqlError, Result};
use crate::protocol::packets::RowValue;
use crate::trail::crc::crc32;

/// Magic 4-byte marker at the start of every trail record ("CDC1" in ASCII).
pub const TRAIL_MAGIC: [u8; 4] = [0x43, 0x44, 0x43, 0x31];

/// Fixed header size in bytes:
/// - 4 bytes Magic
/// - 4 bytes Total Length (u32 LE)
/// - 8 bytes LSN (u64 LE)
/// - 8 bytes Timestamp Milliseconds (u64 LE)
/// - 1 byte Record Type (u8)
/// - 3 bytes Reserved / Flags
pub const HEADER_SIZE: usize = 28;

/// Footer size in bytes (4-byte CRC32 LE).
pub const CRC_SIZE: usize = 4;

/// Minimum valid record size on disk (empty payload).
pub const MIN_RECORD_SIZE: usize = HEADER_SIZE + CRC_SIZE;

/// Maximum allowable record size (64 MB safety limit to prevent OOM on corrupt length).
pub const MAX_RECORD_SIZE: usize = 64 * 1024 * 1024;

/// Type marker for records stored in a trail segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecordType {
    /// Transaction begin marker (corresponds to QUERY_EVENT "BEGIN")
    Begin = 0x01,
    /// Row-level change mutation (WRITE_ROWS, UPDATE_ROWS, DELETE_ROWS)
    Change = 0x02,
    /// Transaction commit marker (corresponds to XID_EVENT)
    Commit = 0x03,
    /// Periodic heartbeat marker
    Heartbeat = 0x04,
    /// DDL / Schema change marker
    Schema = 0x05,
}

impl TryFrom<u8> for RecordType {
    type Error = MySqlError;

    fn try_from(val: u8) -> std::result::Result<Self, Self::Error> {
        match val {
            0x01 => Ok(RecordType::Begin),
            0x02 => Ok(RecordType::Change),
            0x03 => Ok(RecordType::Commit),
            0x04 => Ok(RecordType::Heartbeat),
            0x05 => Ok(RecordType::Schema),
            other => Err(MySqlError::ProtocolViolation(format!(
                "Invalid or unsupported Trail RecordType byte: 0x{:02X}",
                other
            ))),
        }
    }
}

/// The specific row mutation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    #[serde(rename = "c")]
    Insert,
    #[serde(rename = "u")]
    Update,
    #[serde(rename = "d")]
    Delete,
}

/// Provenance metadata pinpointing exactly where a change originated in MySQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCoordinates {
    /// Server ID of the MySQL instance
    pub server_id: u32,
    /// Binlog file where this event occurred (e.g. "binlog.000006")
    pub binlog_file: String,
    /// Byte offset in the binlog file
    pub binlog_pos: u32,
    /// Optional transaction ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xid: Option<u64>,
}

/// The structured payload of a Trail record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum RecordPayload {
    Begin {
        xid: u64,
        source: SourceCoordinates,
    },
    Change {
        op: Operation,
        schema: String,
        table: String,
        source: SourceCoordinates,
        #[serde(skip_serializing_if = "Option::is_none")]
        before: Option<HashMap<String, RowValue>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        after: Option<HashMap<String, RowValue>>,
    },
    Commit {
        xid: u64,
        source: SourceCoordinates,
    },
    Heartbeat {
        source: SourceCoordinates,
    },
    Schema {
        schema: String,
        query: String,
        source: SourceCoordinates,
    },
}

/// A framed, durable record stored sequentially in trail segment files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrailRecord {
    /// Globally monotonic Log Sequence Number (LSN)
    pub lsn: u64,
    /// Timestamp in epoch milliseconds
    pub timestamp_ms: u64,
    /// Type of trail record
    pub record_type: RecordType,
    /// Structured payload
    pub payload: RecordPayload,
}

impl TrailRecord {
    /// Creates a BEGIN transaction record.
    pub fn new_begin(lsn: u64, timestamp_ms: u64, xid: u64, source: SourceCoordinates) -> Self {
        Self {
            lsn,
            timestamp_ms,
            record_type: RecordType::Begin,
            payload: RecordPayload::Begin { xid, source },
        }
    }

    /// Creates a row-level CHANGE record.
    #[allow(clippy::too_many_arguments)]
    pub fn new_change(
        lsn: u64,
        timestamp_ms: u64,
        op: Operation,
        schema: String,
        table: String,
        source: SourceCoordinates,
        before: Option<HashMap<String, RowValue>>,
        after: Option<HashMap<String, RowValue>>,
    ) -> Self {
        Self {
            lsn,
            timestamp_ms,
            record_type: RecordType::Change,
            payload: RecordPayload::Change {
                op,
                schema,
                table,
                source,
                before,
                after,
            },
        }
    }

    /// Creates a COMMIT transaction record.
    pub fn new_commit(lsn: u64, timestamp_ms: u64, xid: u64, source: SourceCoordinates) -> Self {
        Self {
            lsn,
            timestamp_ms,
            record_type: RecordType::Commit,
            payload: RecordPayload::Commit { xid, source },
        }
    }

    /// Creates a HEARTBEAT record.
    pub fn new_heartbeat(lsn: u64, timestamp_ms: u64, source: SourceCoordinates) -> Self {
        Self {
            lsn,
            timestamp_ms,
            record_type: RecordType::Heartbeat,
            payload: RecordPayload::Heartbeat { source },
        }
    }

    /// Encodes this record into framed binary bytes ready to append to disk:
    /// `[Magic (4B)][Total Len (4B)][LSN (8B)][Timestamp (8B)][Type (1B)][Reserved (3B)][JSON Payload (NB)][CRC32 (4B)]`
    pub fn encode(&self) -> Result<Vec<u8>> {
        let payload_bytes = serde_json::to_vec(&self.payload).map_err(|e| {
            MySqlError::CommandError(format!("Failed to serialize trail payload: {}", e))
        })?;

        let total_len = HEADER_SIZE + payload_bytes.len() + CRC_SIZE;
        if total_len > MAX_RECORD_SIZE {
            return Err(MySqlError::CommandError(format!(
                "Trail record size {} exceeds maximum allowable limit of {} bytes",
                total_len, MAX_RECORD_SIZE
            )));
        }

        let mut buf = Vec::with_capacity(total_len);

        // 1. Magic bytes (4 bytes)
        buf.extend_from_slice(&TRAIL_MAGIC);

        // 2. Total record length (4 bytes u32 LE)
        buf.extend_from_slice(&(total_len as u32).to_le_bytes());

        // 3. LSN (8 bytes u64 LE)
        buf.extend_from_slice(&self.lsn.to_le_bytes());

        // 4. Timestamp ms (8 bytes u64 LE)
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());

        // 5. Record Type (1 byte u8)
        buf.push(self.record_type as u8);

        // 6. Reserved (3 bytes)
        buf.extend_from_slice(&[0u8; 3]);

        // 7. Payload bytes
        buf.extend_from_slice(&payload_bytes);

        // 8. CRC32 Checksum over all preceding bytes (header + payload)
        let checksum = crc32(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());

        Ok(buf)
    }

    /// Decodes a single framed record from the start of `buf`.
    ///
    /// Returns:
    /// - `Ok(Some((record, bytes_consumed)))`: A complete, validated record was parsed.
    /// - `Ok(None)`: Buffer has insufficient bytes for a complete record (partial/torn write at EOF).
    /// - `Err(...)`: Framing violation, invalid magic, or CRC32 checksum mismatch (corruption).
    pub fn decode(buf: &[u8]) -> Result<Option<(TrailRecord, usize)>> {
        // Must have at least enough bytes for the fixed header
        if buf.len() < HEADER_SIZE {
            return Ok(None);
        }

        // 1. Verify Magic
        if buf[0..4] != TRAIL_MAGIC {
            return Err(MySqlError::ProtocolViolation(format!(
                "Invalid Trail record magic bytes: [0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}] (expected 'CDC1')",
                buf[0], buf[1], buf[2], buf[3]
            )));
        }

        // 2. Read Total Length
        let total_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;

        if total_len < MIN_RECORD_SIZE {
            return Err(MySqlError::ProtocolViolation(format!(
                "Corrupt Trail record length: {} bytes (minimum is {} bytes)",
                total_len, MIN_RECORD_SIZE
            )));
        }

        if total_len > MAX_RECORD_SIZE {
            return Err(MySqlError::ProtocolViolation(format!(
                "Trail record length {} bytes exceeds safety limit {}",
                total_len, MAX_RECORD_SIZE
            )));
        }

        // Incomplete record: wait for more bytes from disk
        if buf.len() < total_len {
            return Ok(None);
        }

        // 3. Verify CRC32 Checksum
        let payload_and_header = &buf[..total_len - CRC_SIZE];
        let expected_crc = u32::from_le_bytes([
            buf[total_len - 4],
            buf[total_len - 3],
            buf[total_len - 2],
            buf[total_len - 1],
        ]);

        let actual_crc = crc32(payload_and_header);
        if actual_crc != expected_crc {
            return Err(MySqlError::ProtocolViolation(format!(
                "Trail record CRC32 mismatch! Expected 0x{:08X}, computed 0x{:08X} (data corruption detected)",
                expected_crc, actual_crc
            )));
        }

        // 4. Parse Header Fields
        let lsn = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let timestamp_ms = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let record_type = RecordType::try_from(buf[24])?;

        // 5. Parse Payload
        let payload_slice = &buf[HEADER_SIZE..total_len - CRC_SIZE];
        let payload: RecordPayload = serde_json::from_slice(payload_slice).map_err(|e| {
            MySqlError::ProtocolViolation(format!("Failed to deserialize trail payload JSON: {}", e))
        })?;

        Ok(Some((
            TrailRecord {
                lsn,
                timestamp_ms,
                record_type,
                payload,
            },
            total_len,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_source() -> SourceCoordinates {
        SourceCoordinates {
            server_id: 1,
            binlog_file: "binlog.000006".to_string(),
            binlog_pos: 1540,
            xid: Some(42),
        }
    }

    #[test]
    fn test_trail_record_encode_decode_roundtrip() {
        let mut row_after = HashMap::new();
        row_after.insert("id".to_string(), RowValue::Long(101));
        row_after.insert("name".to_string(), RowValue::String("Keyboard".to_string()));
        row_after.insert("price".to_string(), RowValue::Decimal("89.99".to_string()));

        let record = TrailRecord::new_change(
            1,
            1729000000123,
            Operation::Insert,
            "inventory".to_string(),
            "products".to_string(),
            sample_source(),
            None,
            Some(row_after),
        );

        let encoded = record.encode().unwrap();
        assert!(encoded.len() > MIN_RECORD_SIZE);
        assert_eq!(&encoded[0..4], &TRAIL_MAGIC);

        // Decode
        let (decoded, consumed) = TrailRecord::decode(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.lsn, 1);
        assert_eq!(decoded.timestamp_ms, 1729000000123);
        assert_eq!(decoded.record_type, RecordType::Change);

        match decoded.payload {
            RecordPayload::Change {
                op,
                schema,
                table,
                after,
                ..
            } => {
                assert_eq!(op, Operation::Insert);
                assert_eq!(schema, "inventory");
                assert_eq!(table, "products");
                let after_map = after.unwrap();
                assert_eq!(after_map.get("id"), Some(&RowValue::LongLong(101)));
                assert_eq!(
                    after_map.get("name"),
                    Some(&RowValue::String("Keyboard".to_string()))
                );
                assert_eq!(
                    after_map.get("price"),
                    Some(&RowValue::String("89.99".to_string()))
                );
            }
            _ => panic!("Expected Change payload"),
        }
    }

    #[test]
    fn test_trail_record_crc_corruption_detection() {
        let record = TrailRecord::new_commit(10, 1729000000000, 42, sample_source());
        let mut encoded = record.encode().unwrap();

        // Corrupt a byte in the payload
        let mid = encoded.len() / 2;
        encoded[mid] ^= 0xFF;

        // Decode must fail with CRC32 mismatch
        let res = TrailRecord::decode(&encoded);
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("CRC32 mismatch"));
    }

    #[test]
    fn test_trail_record_torn_write_partial_buffer() {
        let record = TrailRecord::new_begin(5, 1729000000000, 42, sample_source());
        let encoded = record.encode().unwrap();

        // Pass truncated slice: should return Ok(None) without panicking or erroring
        assert_eq!(TrailRecord::decode(&encoded[..10]).unwrap(), None);
        assert_eq!(TrailRecord::decode(&encoded[..encoded.len() - 2]).unwrap(), None);
    }

    #[test]
    fn test_trail_record_invalid_magic() {
        let mut bad_buf = vec![0x00, 0x00, 0x00, 0x00];
        bad_buf.extend_from_slice(&[0u8; 30]);

        let res = TrailRecord::decode(&bad_buf);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Invalid Trail record magic"));
    }
}
