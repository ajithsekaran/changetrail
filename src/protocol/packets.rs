#![allow(dead_code)]

use crate::errors::{MySqlError, Result};
use crate::protocol::capabilities::CLIENT_PLUGIN_AUTH;
use crate::protocol::constants::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug)]
pub struct HandshakeV10 {
    pub protocol_version: u8,
    pub server_version: String,
    pub connection_id: u32,
    pub auth_plugin_data: Vec<u8>,
    pub capability_flags: u32,
    pub character_set: u8,
    pub status_flags: u16,
    pub auth_plugin_name: String,
}

//MySQL's Initial Handshake (Protocol v10)
//Offset  Length  Field
//------------------------------------------------------------------------
//0       1       protocol_version        must be 0x0a (10)
//1       N+1     server_version          null-terminated string
//N+2     4       connection_id           little-endian u32
//N+6     8       auth_plugin_data_1      first 8 bytes of nonce
//N+14    1       filler                  always 0x00
//N+15    2       capability_flags_low    lower 16 bits
//N+17    1       character_set           server's default charset
//N+18    2       status_flags            server status
//N+20    2       capability_flags_high   upper 16 bits
//N+22    1       auth_plugin_data_len    total nonce length
//N+23    10      reserved                all zeros
//N+33    12+     auth_plugin_data_2      rest of the nonce (min 12 bytes)
//?       1       filler                  0x00
//?       N+1     auth_plugin_name        null-terminated string

impl HandshakeV10 {
    pub fn parse(payload: &[u8]) -> crate::errors::Result<Self> {
        // This will act as a cursor
        let mut pos = 0usize;

        // writing this macro as I will be repeatedly checking if pos + N > payload.len()
        macro_rules! ensure_bytes {
            ($n:expr) => {
                if pos + $n > payload.len() {
                    let remaining = payload.len().saturating_sub(pos);
                    return Err(MySqlError::ProtocolViolation(format!(
                        "truncated handshake: at offset {}, need {} bytes, only {} remain",
                        pos, $n, remaining
                    )));
                }
            };
        }

        // Field 1: protocol_version (1 byte)
        // Must be exactly 10 (0x0a), anything else means we are connected to a
        // MySQL 3.x server or something that is not MySQL at all.

        if payload.is_empty() {
            return Err(MySqlError::ProtocolViolation(
                "Empty handshake packet".into(),
            ));
        }

        let protocol_version = payload[0];
        if protocol_version != 10 {
            return Err(MySqlError::UnsupportedProtocol(protocol_version));
        }
        pos += 1;

        // Field 2: server_version (null-terminated string)
        // we scan forward from pos until we find a 0x00 byte.
        // .position() returns the index *within the slice*, not the absolute offset

        let find_null = payload[pos..].iter().position(|&b| b == 0).ok_or_else(|| {
            MySqlError::ProtocolViolation("Incomplete server version string in handshake".into())
        })?;

        let server_version = String::from_utf8_lossy(&payload[pos..pos + find_null]).to_string();

        pos += find_null + 1; // move past null byte

        // ── Field 3: connection_id (4 bytes, little-endian u32) ────────────
        // This is our session ID on the server. Useful for debugging.

        ensure_bytes!(4);
        let connection_id = u32::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;

        // auth_plugin_data_part_1 (8 bytes)
        // assuming auth_plugin_data_1 is always going to be 8 byte long
        ensure_bytes!(8);

        let auth_plugin_data_1: Vec<u8> = payload[pos..pos + 8].to_vec();
        pos += 8;

        // Field 5 : filler 1 byte --> read it do not use it
        ensure_bytes!(1);

        let _filler = payload[pos];
        pos += 1;

        // Field 6 : capability_flags_low - 2 bytes
        ensure_bytes!(2);

        let cap_low: u16 = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        // Field 7: character_set - 1 byte
        ensure_bytes!(1);

        let character_set: u8 = payload[pos];
        pos += 1;

        //Field 8: status_flags - 2 bytes
        ensure_bytes!(2);
        let status_flags: u16 = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        // Field 9 : capability_flags_high - 2 bytes
        ensure_bytes!(2);

        let cap_high = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        // Field 10: auth_plugin_data_len (1 byte)
        ensure_bytes!(1);
        let auth_plugin_data_len = payload[pos];
        pos += 1;

        // Field 11: reserved
        ensure_bytes!(10);
        pos += 10; // skipping 10 bytes of reserved data

        // capability_flags -> combine cap_high and cap_low

        let capability_flags = (cap_high as u32) << 16 | cap_low as u32;

        // Field 12: auth_plugin_data_part_2 (variable length)
        // Note: Part 2 is at least 13 bytes on the wire (12 bytes nonce + 1 byte null terminator)
        let part2_len = std::cmp::max(13, (auth_plugin_data_len as usize).saturating_sub(8));
        ensure_bytes!(part2_len);
        let mut auth_plugin_data_2 = payload[pos..pos + part2_len].to_vec();
        pos += part2_len;

        // trim trailing null terminator byte(s) from part 2
        while auth_plugin_data_2.last() == Some(&0x00) {
            auth_plugin_data_2.pop();
        }

        // Combine part1 + part2 into the final nonce
        let mut auth_plugin_data = auth_plugin_data_1;
        auth_plugin_data.extend_from_slice(&auth_plugin_data_2);

        // Field 13: auth_plugin_name (conditional string)
        // Bit 19 (0x0008_0000) of capability_flags indicates if the server supports pluggable auth.
        // If Bit 19 is set, the server includes auth_plugin_name as a null-terminated string.
        // If Bit 19 is NOT set (older MySQL versions), default to "mysql_native_password".
        // const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
        let auth_plugin_name = if capability_flags & CLIENT_PLUGIN_AUTH != 0 {
            // Read null-terminated string
            let find_null = payload[pos..].iter().position(|&b| b == 0).ok_or_else(|| {
                MySqlError::ProtocolViolation("Missing null terminator in auth_plugin_name".into())
            })?;

            String::from_utf8_lossy(&payload[pos..pos + find_null]).to_string()
        } else {
            "mysql_native_password".to_string()
        };

        // Return the parsed handshake
        Ok(HandshakeV10 {
            protocol_version,
            server_version,
            connection_id,
            auth_plugin_data,
            capability_flags,
            character_set,
            status_flags,
            auth_plugin_name,
        })
    }
}

/// Decodes a MySQL Length-Encoded Integer from payload at pos.
/// Returns Ok(Some(value)) for numbers, or Ok(None) if byte is 0xFB (251 = NULL).
pub fn read_lenenc_int(payload: &[u8], pos: &mut usize) -> Result<Option<u64>> {
    if *pos >= payload.len() {
        return Err(MySqlError::ProtocolViolation(
            "Unexpected EOF reading length-encoded int".into(),
        ));
    }

    let first = payload[*pos];
    *pos += 1;

    match first {
        0..=250 => Ok(Some(first as u64)),
        251 => Ok(None), // NULL value
        252 => {
            if *pos + 2 > payload.len() {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated 2-byte lenenc int".into(),
                ));
            }
            let val = u16::from_le_bytes([payload[*pos], payload[*pos + 1]]);
            *pos += 2;
            Ok(Some(val as u64))
        }
        253 => {
            if *pos + 3 > payload.len() {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated 3-byte lenenc int".into(),
                ));
            }

            let val = (payload[*pos] as u64)
                | ((payload[*pos + 1] as u64) << 8)
                | ((payload[*pos + 2] as u64) << 16);
            *pos += 3;
            Ok(Some(val))
        }
        254 => {
            if *pos + 8 > payload.len() {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated 8-byte lenenc int".into(),
                ));
            }

            let val = u64::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
                payload[*pos + 4],
                payload[*pos + 5],
                payload[*pos + 6],
                payload[*pos + 7],
            ]);
            *pos += 8;
            Ok(Some(val))
        }
        _ => Err(MySqlError::ProtocolViolation(
            "Invalid length-encoded int first byte".into(),
        )),
    }
}

/// Decodes a MySQL Length-Encoded String from payload at pos.
/// Returns Ok(Some(String)) for text, or Ok(None) for NULL values.
pub fn read_lenenc_str(payload: &[u8], pos: &mut usize) -> Result<Option<String>> {
    match read_lenenc_int(payload, pos)? {
        None => Ok(None),
        Some(len) => {
            let len = len as usize;
            if *pos + len > payload.len() {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated length-encoded string".into(),
                ));
            }
            let str_bytes = &payload[*pos..*pos + len];
            *pos += len;
            Ok(Some(String::from_utf8_lossy(str_bytes).to_string()))
        }
    }
}

/// Represents column metadata returned by MySQL.
#[derive(Debug, Clone)]
pub struct ColumnDef {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub column_type: u8,
}

impl ColumnDef {
    /// Parse a MySQL Column Definition41 packet.
    ///
    /// Payload layout:
    /// - 6 fields length-encoded strings: catalog, schema, table, org_table, name, org_name
    /// - 1 byte: fixed_length (0x0C = 12 bytes follow)
    /// - 2 bytes: character_set (u16 LE)
    /// - 4 bytes: column_length (u32 LE)
    /// - 1 byte: column_type (u8)
    /// - 2 bytes: flags (u16 LE)
    /// - 1 byte: decimals (u8)
    /// - 2 bytes: reserved padding (0x00 0x00)
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut pos = 0usize;

        let _catalog = read_lenenc_str(payload, &mut pos)?.unwrap_or_else(|| "def".to_string());

        let schema = read_lenenc_str(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Missing schema in column definition".into())
        })?;

        let table = read_lenenc_str(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Missing table in column definition".into())
        })?;

        let _org_table = read_lenenc_str(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Missing original table in column definition".into())
        })?;

        let name = read_lenenc_str(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Missing column name in column definition".into())
        })?;

        let _org_col_name = read_lenenc_str(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation(
                "Missing original column name in column definition".into(),
            )
        })?;

        // Ensure we have at least 13 bytes remaining:
        // 1 byte for fixed_length (0x0C) + 12 bytes for fixed-length metadata fields
        if pos + 13 > payload.len() {
            return Err(MySqlError::ProtocolViolation(
                "Truncated column definition fixed-length fields".into(),
            ));
        }

        let _fixed_length = payload[pos]; // always 0x0C (12)
        pos += 1;

        let _character_set = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        let _column_length = u32::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;

        let column_type = payload[pos];
        pos += 1;

        let _flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        let _decimals = payload[pos];
        pos += 1;

        // Skip 2 reserved bytes
        let _ = pos;

        Ok(ColumnDef {
            schema,
            table,
            name,
            column_type,
        })
    }
}

/// Represents the complete result of a SELECT query.
#[derive(Debug)]
pub struct QueryResult {
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<Vec<Option<String>>>,
}

// COM_QUERY Response Wire Packet Layout
// ──────────────────────────────────────────────────────────────────────────────────────────
// Packet Type                 First Byte Header      Follow-up Data
// ──────────────────────────────────────────────────────────────────────────────────────────
// 1. ERR Packet               0xFF                   u16 Error Code + SQLState + Error String
// 2. OK Packet                0x00                   Affected Rows + Last Insert ID
// 3. Resultset Stream:
//    - Packet 1 (seq=1)       1 ..= 250              Column Count N (lenenc_int)
//    - Packets 2..N+1         lenenc_str             N x ColumnDefinition41 Packets
//    - Packet N+2             0xFE / 0x00            Metadata End Marker (EOF / OK)
//    - Packets N+3..N+R+2     lenenc_str / 0xFB      R x Row Packets (N cells per row)
//    - Packet N+R+3           0xFE / 0x00            Resultset End Marker (EOF / OK)

// ┌────────────────────────────────────────────────────────────────────────────────────────┐
// │ STAGE 1: Column Count Packet (seq = 1)                                                 │
// │   First byte: lenenc_int (1..=250) specifying Column Count N                           │
// └────────────────────────────────────────────────────────────────────────────────────────┘

// ┌────────────────────────────────────────────────────────────────────────────────────────┐
// │ STAGE 2: Column Definition Packets (seq = 2 .. N+1)                                    │
// │   N separate packets (1 packet per column).                                            │
// │   Each packet contains:                                                                │
// │     - catalog       (lenenc_str, always "def")                                         │
// │     - schema        (lenenc_str, database name)                                        │
// │     - table         (lenenc_str, table name)                                           │
// │     - org_table     (lenenc_str, original table name)                                  │
// │     - name          (lenenc_str, column name/alias)                                    │
// │     - org_name      (lenenc_str, original column name)                                 │
// │     - fixed_length  (1 byte, 0x0C = 12 bytes follow)                                   │
// │     - character_set (2 bytes u16 LE)                                                   │
// │     - column_length (4 bytes u32 LE)                                                   │
// │     - column_type   (1 byte u8, e.g. 0xFD = VAR_STRING)                                │
// └────────────────────────────────────────────────────────────────────────────────────────┘

// ┌────────────────────────────────────────────────────────────────────────────────────────┐
// │ STAGE 3: Metadata End Marker Packet (seq = N+2)                                        │
// │   Payload: 0xFE (EOF Packet) or 0x00 (OK Packet). Signals column defs are finished.    │
// └────────────────────────────────────────────────────────────────────────────────────────┘

// ┌────────────────────────────────────────────────────────────────────────────────────────┐
// │ STAGE 4: Row Data Packets (seq = N+3 .. N+R+2)                                         │
// │   R separate packets (1 packet per row record).                                        │
// │   Each row packet contains N concatenated length-encoded strings:                      │
// │     - Normal string: [ lenenc_int (len), string_bytes ]                                │
// │     - NULL cell:     [ 0xFB (251) ]                                                    │
// └────────────────────────────────────────────────────────────────────────────────────────┘

// ┌────────────────────────────────────────────────────────────────────────────────────────┐
// │ STAGE 5: Resultset End Marker Packet (seq = N+R+3)                                     │
// │   Payload: 0xFE (EOF Packet) or 0x00 (OK Packet). Signals end of query result.         │
// └────────────────────────────────────────────────────────────────────────────────────────┘

//first Byte	Format	                Bytes Read After	Value Range
//0..=250	    Direct 1-byte value	    0 extra bytes	    0 .. 250
//251 (0xFB)	NULL marker	            0 extra bytes	    Returns None (NULL)
//252 (0xFC)	16-bit integer	        2 bytes (u16)	    251 .. 65,535
//253 (0xFD)	24-bit integer	        3 bytes (u24)	    65,536 .. 16,777,215
//254 (0xFE)	64-bit integer	        8 bytes (u64)	    > 16,777,215

//----------------------------------------------------------------------------------------

/// Standard 19-byte MySQL Binlog Event Header.
#[derive(Debug, Clone)]
pub struct BinlogEventHeader {
    pub timestamp: u32,
    pub event_type: u8,
    pub server_id: u32,
    pub event_length: u32,
    pub next_position: u32,
    pub flags: u16,
}
impl BinlogEventHeader {
    /// Parses the 19-byte Binlog Event Header starting at payload[1..20].
    pub fn parse(payload: &[u8]) -> Result<Self> {
        // Byte 0: Network Status Byte (0x00)
        // Bytes 1..4: Timestamp (u32,little-endian)
        // Byte 5: Event Type (u8)
        // Bytes 6..9: Server ID (u32,little-endian)
        // Bytes 10..13: Event Length (u32,little-endian)
        // Bytes 14..17: Next Position (u32,little-endian)
        // Bytes 18..19: Flags (u16,little-endian)
        if payload.len() < 20 || payload[0] != 0x00 {
            return Err(MySqlError::ProtocolViolation(
                "Invalid binlog event packet".into(),
            ));
        }
        let header_bytes = &payload[1..20];
        let timestamp = u32::from_le_bytes([
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ]);
        let event_type = header_bytes[4];
        let server_id = u32::from_le_bytes([
            header_bytes[5],
            header_bytes[6],
            header_bytes[7],
            header_bytes[8],
        ]);
        let event_length = u32::from_le_bytes([
            header_bytes[9],
            header_bytes[10],
            header_bytes[11],
            header_bytes[12],
        ]);
        let next_position = u32::from_le_bytes([
            header_bytes[13],
            header_bytes[14],
            header_bytes[15],
            header_bytes[16],
        ]);
        let flags = u16::from_le_bytes([header_bytes[17], header_bytes[18]]);
        Ok(BinlogEventHeader {
            timestamp,
            event_type,
            server_id,
            event_length,
            next_position,
            flags,
        })
    }
}

// ──────────────────────────────────────────────────────────────────────────────────────────
// QUERY_EVENT (0x02) Wire Packet Layout & Byte Offsets
// ──────────────────────────────────────────────────────────────────────────────────────────
// Offset (in packet)   Length               Field Name          Type / Encoding         Description
// ──────────────────────────────────────────────────────────────────────────────────────────
// 0                    1 byte               status_byte         u8 (0x00)               Network framing OK byte
// 1 .. 19              19 bytes             event_header        BinlogEventHeader       Timestamp, Type=0x02, Length, etc.
// ────────────────────────────────────────── POST-HEADER (Offset 20) ───────────────────────
// 20 .. 23             4 bytes              slave_proxy_id      u32 Little-Endian       Thread ID / connection ID
// 24 .. 27             4 bytes              execution_time      u32 Little-Endian       Query execution time (seconds)
// 28                   1 byte               schema_len          u8                      Length of schema name
// 29 .. 30             2 bytes              error_code          u16 Little-Endian       Server error code (0 = success)
// 31 .. 32             2 bytes              status_vars_len     u16 Little-Endian       Length of status variables block
// ────────────────────────────────────────── VARIABLE BODY (Offset 33) ─────────────────────
// 33 .. +status_vars   status_vars_len      status_vars         [u8; status_vars_len]   Session variables, flags, charset
// Cursor .. +schema    schema_len bytes     schema_name         ASCII / UTF-8           Default database schema name
// Cursor + schema      1 byte               null_terminator     0x00                    Null byte terminating schema
// Cursor .. Tail - 4   variable             query               UTF-8 string            The raw SQL query (e.g. "BEGIN")
// Tail - 4 .. Tail     4 bytes              crc32               u32 Little-Endian       CRC32 checksum of event
// ──────────────────────────────────────────────────────────────────────────────────────────

/// Represents a parsed QUERY_EVENT (0x02) from MySQL binlog.
/// Used to demarcate transaction boundaries (e.g. "BEGIN") or record DDL executions.
#[derive(Debug, Clone)]
pub struct QueryEvent {
    /// Thread ID that executed the query (slave_proxy_id)
    pub thread_id: u32,
    /// Execution time in seconds
    pub execution_time: u32,
    /// Server error code (0 indicates success)
    pub error_code: u16,
    /// Default schema name when the query ran
    pub schema: String,
    /// The SQL query string
    pub query: String,
}

impl QueryEvent {
    /// Parses a QUERY_EVENT starting at index 20, up to payload.len() - 4 (CRC32).
    pub fn parse(payload: &[u8]) -> Result<Self> {
        // Minimum size: 1 byte status + 19 bytes header + 13 bytes post-header + 4 bytes CRC32 = 37 bytes
        if payload.len() < 37 {
            return Err(MySqlError::ProtocolViolation(
                "QUERY_EVENT payload too short".into(),
            ));
        }

        let body_limit = payload.len().saturating_sub(4); // Exclude 4-byte CRC32 tail
        let mut pos = 20usize;

        // 1. Thread ID (slave_proxy_id): 4 bytes u32 LE
        let thread_id = u32::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;

        // 2. Execution time: 4 bytes u32 LE
        let execution_time = u32::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;

        // 3. Schema length: 1 byte u8
        let schema_len = payload[pos] as usize;
        pos += 1;

        // 4. Error code: 2 bytes u16 LE
        let error_code = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;

        // 5. Status vars length: 2 bytes u16 LE
        let status_vars_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;

        // 6. Skip status variables
        if pos + status_vars_len > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated status variables in QUERY_EVENT".into(),
            ));
        }
        pos += status_vars_len;

        // 7. Read schema (schema_len bytes)
        if pos + schema_len > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated schema in QUERY_EVENT".into(),
            ));
        }
        let schema = String::from_utf8_lossy(&payload[pos..pos + schema_len]).to_string();
        pos += schema_len;

        // 8. Skip null terminator for schema if present
        if pos < body_limit && payload[pos] == 0x00 {
            pos += 1;
        }

        // 9. Read SQL query string up to body_limit
        let query = if pos < body_limit {
            String::from_utf8_lossy(&payload[pos..body_limit]).to_string()
        } else {
            String::new()
        };

        Ok(QueryEvent {
            thread_id,
            execution_time,
            error_code,
            schema,
            query,
        })
    }

    /// Returns true if this QUERY_EVENT represents the start of a transaction ("BEGIN").
    pub fn is_begin(&self) -> bool {
        self.query.trim().eq_ignore_ascii_case("BEGIN")
    }

    /// Returns true if this QUERY_EVENT represents a transaction commit ("COMMIT").
    pub fn is_commit(&self) -> bool {
        self.query.trim().eq_ignore_ascii_case("COMMIT")
    }

    /// Returns true if this QUERY_EVENT represents a rollback ("ROLLBACK").
    pub fn is_rollback(&self) -> bool {
        self.query.trim().eq_ignore_ascii_case("ROLLBACK")
    }
}

// ──────────────────────────────────────────────────────────────────────────────────────────
// ROTATE_EVENT (0x04) Wire Packet Layout & Byte Offsets
// ──────────────────────────────────────────────────────────────────────────────────────────
// Offset (in packet)   Length               Field Name          Type / Encoding         Description
// ──────────────────────────────────────────────────────────────────────────────────────────
// 0                    1 byte               status_byte         u8 (0x00)               Network framing OK byte
// 1 .. 19              19 bytes             event_header        BinlogEventHeader       Timestamp, Type=0x04, Length, etc.
// ────────────────────────────────────────── EVENT BODY (Offset 20) ────────────────────────
// 20 .. 27             8 bytes              position            u64 Little-Endian       Position in next log file (usually 4)
// 28 .. Tail - 4       N bytes              new_log_ident       ASCII string            Filename of next binary log
// Tail - 4 .. Tail     4 bytes              crc32               u32 Little-Endian       CRC32 checksum of event
// ──────────────────────────────────────────────────────────────────────────────────────────

/// Represents a parsed ROTATE_EVENT (0x04) notifying the reader of a binlog file rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateEvent {
    /// Position within the new binary log file where streaming continues (usually 4).
    pub next_position: u64,
    /// Filename of the next binary log file (e.g., "binlog.000007").
    pub filename: String,
}

impl RotateEvent {
    /// Parses a ROTATE_EVENT payload.
    pub fn parse(payload: &[u8]) -> Result<Self> {
        // 1 byte status + 19 bytes header + 8 bytes position + 4 bytes CRC32 = 32 bytes minimum
        if payload.len() < 32 {
            return Err(MySqlError::ProtocolViolation(
                "ROTATE_EVENT payload too short".into(),
            ));
        }

        let mut pos_bytes = [0u8; 8];
        pos_bytes.copy_from_slice(&payload[20..28]);
        let next_position = u64::from_le_bytes(pos_bytes);

        // Filename is payload[28..payload.len() - 4] (excluding 4-byte CRC32)
        let filename_bytes = &payload[28..payload.len() - 4];
        let filename = String::from_utf8_lossy(filename_bytes)
            .trim_end_matches('\0')
            .to_string();

        Ok(Self {
            next_position,
            filename,
        })
    }
}

// ──────────────────────────────────────────────────────────────────────────────────────────
// XID_EVENT (0x10) Wire Packet Layout & Byte Offsets
// ──────────────────────────────────────────────────────────────────────────────────────────
// Offset (in packet)   Length               Field Name          Type / Encoding         Description
// ──────────────────────────────────────────────────────────────────────────────────────────
// 0                    1 byte               status_byte         u8 (0x00)               Network framing OK byte
// 1 .. 19              19 bytes             event_header        BinlogEventHeader       Timestamp, Type=0x10, Length, etc.
// ────────────────────────────────────────── EVENT BODY (Offset 20) ────────────────────────
// 20 .. 27             8 bytes              xid                 u64 Little-Endian       Two-Phase Commit Transaction ID
// 28 .. 31             4 bytes              crc32               u32 Little-Endian       CRC32 checksum of event
// ──────────────────────────────────────────────────────────────────────────────────────────

/// Represents a parsed XID_EVENT (0x10) indicating a transaction commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XidEvent {
    /// 64-bit Transaction ID assigned by MySQL storage engine
    pub xid: u64,
}

impl XidEvent {
    /// Parses an XID_EVENT payload starting at index 20.
    pub fn parse(payload: &[u8]) -> Result<Self> {
        // 1 byte status + 19 bytes header + 8 bytes xid = 28 bytes minimum
        if payload.len() < 28 {
            return Err(MySqlError::ProtocolViolation(
                "XID_EVENT payload too short".into(),
            ));
        }

        let mut xid_bytes = [0u8; 8];
        xid_bytes.copy_from_slice(&payload[20..28]);
        let xid = u64::from_le_bytes(xid_bytes);

        Ok(XidEvent { xid })
    }
}

// ──────────────────────────────────────────────────────────────────────────────────────────
// TABLE_MAP_EVENT (0x13) Wire Packet Layout & Byte Offsets
// ──────────────────────────────────────────────────────────────────────────────────────────
// Offset (in packet)   Length               Field Name          Type / Encoding         Description
// ──────────────────────────────────────────────────────────────────────────────────────────
// 0                    1 byte               status_byte         u8 (0x00)               Network framing OK byte
// 1 .. 19              19 bytes             event_header        BinlogEventHeader       Timestamp, Type=0x13, Length, etc.
// ────────────────────────────────────────── EVENT BODY (Offset 20) ────────────────────────
// 20 .. 25             6 bytes              table_id            u48 Little-Endian       Numeric table ID (0..2^48 - 1)
// 26 .. 27             2 bytes              flags               u16 Little-Endian       Reserved table map flags
// 28                   1 byte               schema_len          u8                      Length of schema name string
// 29 .. 28+schema_len  schema_len bytes     schema_name         ASCII / UTF-8           Database schema name
// 29+schema_len        1 byte               null_terminator     0x00                    Null terminator
// +1                   1 byte               table_len           u8                      Length of table name string
// +2 .. +1+table_len   table_len bytes      table_name          ASCII / UTF-8           Table name
// +2+table_len         1 byte               null_terminator     0x00                    Null terminator
// Cursor               lenenc_int           col_count           1..9 bytes              Number of columns in table (N)
// Cursor .. +N         N bytes              column_types        [u8; N]                 1 byte per column: MySQL Type ID
// Cursor               lenenc_int           metadata_len        1..9 bytes              Length of metadata block in bytes (M)
// Cursor .. +M         M bytes              metadata            [u8; M]                 Type-dependent column metadata
// Cursor .. +K         (N+7)/8 bytes        null_bits           [u8; (N+7)/8]           Bitmask of nullable columns
// Tail - 4 .. Tail     4 bytes              crc32               u32 Little-Endian       CRC32 checksum of event
// ──────────────────────────────────────────────────────────────────────────────────────────

/// Represents a parsed TABLE_MAP_EVENT (0x13) from MySQL binlog.
#[derive(Debug, Clone)]
pub struct TableMapEvent {
    /// 6-byte table ID assigned by MySQL (u48 stored as u64)
    pub table_id: u64,
    /// Database / schema name (e.g. "production_db")
    pub schema: String,
    /// Table name (e.g. "users")
    pub table: String,
    /// 1-byte MySQL type opcode per column (length = N)
    pub column_types: Vec<u8>,
    /// Unpacked metadata word per column (length = N)
    pub column_metadata: Vec<u16>,
    /// Bitmask indicating whether column i is nullable (length = (N+7)/8)
    pub null_bits: Vec<u8>,
    /// Resolved column names fetched asynchronously from INFORMATION_SCHEMA
    pub column_names: Vec<String>,
}

impl TableMapEvent {
    /// Parses a TABLE_MAP_EVENT body starting at index 20, excluding the 4-byte CRC32 tail.
    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.len() < 24 {
            return Err(MySqlError::ProtocolViolation(
                "Invalid table map event packet".into(),
            ));
        }

        let body_limit = payload.len() - 4; // Exclude 4-byte CRC32 checksum at tail
        let mut pos = 20usize; // Event body starts at offset 20 (after 19-byte header + status byte)

        // 1. Read 6-byte table_id (u48 Little-Endian)
        let mut table_id_bytes = [0u8; 8];
        table_id_bytes[..6].copy_from_slice(&payload[pos..pos + 6]);
        let table_id = u64::from_le_bytes(table_id_bytes);
        pos += 6;

        // 2. Skip 2 bytes flags
        pos += 2;

        // 3. Read schema name (1 byte len + string + 0x00 null byte)
        let schema_len = payload[pos] as usize;
        pos += 1;
        if pos + schema_len + 1 > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated schema name in table map event".into(),
            ));
        }

        let schema_bytes = &payload[pos..pos + schema_len];
        let schema = String::from_utf8_lossy(schema_bytes).to_string();
        pos += schema_len + 1;

        // 4. Read table name (1 byte len + string + 0x00 null byte)
        let table_len = payload[pos] as usize;
        pos += 1;
        if pos + table_len + 1 > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated table in TABLE_MAP".into(),
            ));
        }
        let table = String::from_utf8_lossy(&payload[pos..pos + table_len]).to_string();
        pos += table_len + 1;

        // 5. Read column_count (lenenc_int)
        let col_count = read_lenenc_int(payload, &mut pos)?
            .ok_or_else(|| MySqlError::ProtocolViolation("Invalid col_count in TABLE_MAP".into()))?
            as usize;

        // 6. Read column_types array (col_count bytes)
        if pos + col_count > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated column_types in TABLE_MAP".into(),
            ));
        }
        let column_types = payload[pos..pos + col_count].to_vec();
        pos += col_count;

        // 7. Read column metadata
        let metadata_len = read_lenenc_int(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Invalid metadata length in TABLE_MAP".into())
        })? as usize;

        if pos + metadata_len > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated metadata block in TABLE_MAP".into(),
            ));
        }

        let metadata_end = pos + metadata_len;
        let mut column_metadata = Vec::with_capacity(col_count);

        for &col_type in &column_types {
            let meta = match col_type {
                MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
                    if pos + 2 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated VARCHAR metadata".into(),
                        ));
                    }
                    let val = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                    pos += 2;
                    val
                }
                MYSQL_TYPE_NEWDECIMAL => {
                    if pos + 2 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated NEWDECIMAL metadata".into(),
                        ));
                    }
                    let precision = payload[pos] as u16;
                    let decimals = payload[pos + 1] as u16;
                    pos += 2;
                    (precision << 8) | decimals
                }
                MYSQL_TYPE_STRING => {
                    if pos + 2 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated STRING metadata".into(),
                        ));
                    }
                    let b0 = payload[pos] as u16;
                    let b1 = payload[pos + 1] as u16;
                    pos += 2;
                    (b0 << 8) | b1
                }
                MYSQL_TYPE_BIT => {
                    if pos + 2 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated BIT metadata".into(),
                        ));
                    }
                    let val = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                    pos += 2;
                    val
                }
                MYSQL_TYPE_BLOB
                | MYSQL_TYPE_TINY_BLOB
                | MYSQL_TYPE_MEDIUM_BLOB
                | MYSQL_TYPE_LONG_BLOB
                | MYSQL_TYPE_JSON
                | MYSQL_TYPE_GEOMETRY => {
                    if pos + 1 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated BLOB/JSON metadata".into(),
                        ));
                    }
                    let val = payload[pos] as u16;
                    pos += 1;
                    val
                }
                MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE => {
                    if pos + 1 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated FLOAT/DOUBLE metadata".into(),
                        ));
                    }
                    let val = payload[pos] as u16;
                    pos += 1;
                    val
                }
                MYSQL_TYPE_TIME2 | MYSQL_TYPE_DATETIME2 | MYSQL_TYPE_TIMESTAMP2 => {
                    if pos + 1 > metadata_end {
                        return Err(MySqlError::ProtocolViolation(
                            "Truncated temporal metadata".into(),
                        ));
                    }
                    let val = payload[pos] as u16;
                    pos += 1;
                    val
                }
                _ => 0,
            };
            column_metadata.push(meta);
        }

        // Fast-forward to the end of the metadata block
        pos = metadata_end;

        // 8. Read null_bits bitmask: col_count.div_ceil(8) bytes
        let null_bytes_len = col_count.div_ceil(8);
        if pos + null_bytes_len > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated null_bits in TABLE_MAP".into(),
            ));
        }
        let null_bits = payload[pos..pos + null_bytes_len].to_vec();
        pos += null_bytes_len;
        let _ = pos;

        Ok(TableMapEvent {
            table_id,
            schema,
            table,
            column_types,
            column_metadata,
            null_bits,
            column_names: Vec::new(),
        })
    }
}

// ──────────────────────────────────────────────────────────────────────────────────────────
// ROWS_EVENT_V2 (WRITE_ROWS 0x1E, UPDATE_ROWS 0x1F, DELETE_ROWS 0x20) Wire Packet Layout
// ──────────────────────────────────────────────────────────────────────────────────────────
// Offset (in packet)   Length               Field Name                  Type / Encoding         Description
// ──────────────────────────────────────────────────────────────────────────────────────────
// 0                    1 byte               status_byte                 u8 (0x00)               Network framing OK byte
// 1 .. 19              19 bytes             event_header                BinlogEventHeader       Timestamp, Type, Length, NextPos, Flags
// ────────────────────────────────────────── EVENT BODY (Offset 20) ────────────────────────
// 20 .. 25             6 bytes              table_id                    u48 Little-Endian       Numeric table ID linking to TableMapEvent
// 26 .. 27             2 bytes              flags                       u16 Little-Endian       Statement flags (e.g. STMT_END_F)
// 28 .. 29             2 bytes              extra_data_len              u16 Little-Endian       Length of extra data (includes 2-byte len)
// 30 .. 30+extra_len-2 extra_data_len-2     extra_data                  raw bytes               Optional NDB/partition metadata
// Cursor               lenenc_int           column_count                1..9 bytes              Number of columns in table (N)
// Cursor .. +K         (N+7)/8 bytes        columns_present_bitmap1     [u8; (N+7)/8]           Bitmask of columns present in row
// Cursor .. +K         (N+7)/8 bytes        [columns_present_bitmap2]   [u8; (N+7)/8]           Only in UPDATE (0x1F): After-image bitmask
// Cursor .. Tail - 4   variable             rows_data                   Raw row stream          Repeated row records (null bits + cells)
// Tail - 4 .. Tail     4 bytes              crc32                       u32 Little-Endian       CRC32 checksum of event
// ──────────────────────────────────────────────────────────────────────────────────────────

/// Represents a parsed Rows Event Header (WRITE_ROWS 0x1E, UPDATE_ROWS 0x1F, DELETE_ROWS 0x20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowsEventHeader {
    /// 6-byte table ID assigned by MySQL (u48 stored as u64) linking to TableMapEvent
    pub table_id: u64,
    /// Statement execution flags
    pub flags: u16,
    /// Total number of columns in the table
    pub column_count: u64,
}

impl RowsEventHeader {
    /// Parses the header of a ROWS_EVENT payload starting at index 20.
    /// Returns the parsed header and the byte offset (cursor) where the body begins.
    pub fn parse(payload: &[u8]) -> Result<(Self, usize)> {
        if payload.len() < 30 {
            return Err(MySqlError::ProtocolViolation(
                "ROWS_EVENT payload too short".into(),
            ));
        }
        let mut pos = 20usize;
        // 1. Read 6-byte table_id (u48 Little-Endian)
        let mut table_id_bytes = [0u8; 8];
        table_id_bytes[..6].copy_from_slice(&payload[pos..pos + 6]);
        let table_id = u64::from_le_bytes(table_id_bytes);
        pos += 6;
        // 2. Read 2 bytes flags
        let flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;
        // 3. Read 2-byte extra_data_len and skip extra_data
        let extra_data_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        if extra_data_len > 2 {
            pos += extra_data_len - 2; // Extra data includes extra_data_len bytes
        }
        // 4. Read column_count (lenenc_int)
        let column_count = read_lenenc_int(payload, &mut pos)?.ok_or_else(|| {
            MySqlError::ProtocolViolation("Invalid col_count in ROWS_EVENT".into())
        })?;
        Ok((
            RowsEventHeader {
                table_id,
                flags,
                column_count,
            },
            pos,
        ))
    }
}

/// Tests whether a specific bit (0-indexed) is set to 1 in a little-endian byte array.
#[inline]
pub fn is_bit_set(bitmap: &[u8], bit_index: usize) -> bool {
    let byte_idx = bit_index / 8;
    let bit_offset = bit_index % 8;
    if byte_idx >= bitmap.len() {
        return false;
    }
    (bitmap[byte_idx] & (1 << bit_offset)) != 0
}

/// Represents a strongly-typed column value deserialized from a MySQL row image.
#[derive(Debug, Clone, PartialEq)]
pub enum RowValue {
    Null,
    Tiny(i8),
    Short(i16),
    Int24(i32),
    Long(i32),
    LongLong(i64),
    Float(f32),
    Double(f64),
    Decimal(String),
    String(String),
    Blob(Vec<u8>),
    Date(String),
    Time(String),
    DateTime(String),
    Timestamp(u32),
    Year(u16),
    Unknown(u8),
}

impl std::fmt::Display for RowValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RowValue::Null => write!(f, "NULL"),
            RowValue::Tiny(v) => write!(f, "{}", v),
            RowValue::Short(v) => write!(f, "{}", v),
            RowValue::Int24(v) => write!(f, "{}", v),
            RowValue::Long(v) => write!(f, "{}", v),
            RowValue::LongLong(v) => write!(f, "{}", v),
            RowValue::Float(v) => write!(f, "{}", v),
            RowValue::Double(v) => write!(f, "{}", v),
            RowValue::Decimal(v) => write!(f, "{}", v),
            RowValue::String(s) => write!(f, "'{}'", s),
            RowValue::Blob(b) => write!(f, "BLOB({} bytes)", b.len()),
            RowValue::Date(s) => write!(f, "{}", s),
            RowValue::Time(s) => write!(f, "{}", s),
            RowValue::DateTime(s) => write!(f, "{}", s),
            RowValue::Timestamp(v) => write!(f, "TIMESTAMP({})", v),
            RowValue::Year(v) => write!(f, "{}", v),
            RowValue::Unknown(t) => write!(f, "UNKNOWN(0x{:02X})", t),
        }
    }
}

impl Serialize for RowValue {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            RowValue::Null => serializer.serialize_none(),
            RowValue::Tiny(v) => serializer.serialize_i8(*v),
            RowValue::Short(v) => serializer.serialize_i16(*v),
            RowValue::Int24(v) | RowValue::Long(v) => serializer.serialize_i32(*v),
            RowValue::LongLong(v) => serializer.serialize_i64(*v),
            RowValue::Float(v) => serializer.serialize_f32(*v),
            RowValue::Double(v) => serializer.serialize_f64(*v),
            RowValue::Decimal(s) => serializer.serialize_str(s),
            RowValue::String(s) => serializer.serialize_str(s),
            RowValue::Blob(b) => serializer.serialize_str(&hex::encode(b)),
            RowValue::Date(s) | RowValue::Time(s) | RowValue::DateTime(s) => {
                serializer.serialize_str(s)
            }
            RowValue::Timestamp(v) => serializer.serialize_u32(*v),
            RowValue::Year(v) => serializer.serialize_u16(*v),
            RowValue::Unknown(t) => serializer.serialize_str(&format!("0x{:02X}", t)),
        }
    }
}

impl<'de> Deserialize<'de> for RowValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RowValueVisitor;

        impl<'de> serde::de::Visitor<'de> for RowValueVisitor {
            type Value = RowValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a valid JSON primitive value for RowValue")
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Null)
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Null)
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Tiny(if v { 1 } else { 0 }))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::LongLong(v))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::LongLong(v as i64))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Double(v))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::String(v))
            }
        }

        deserializer.deserialize_any(RowValueVisitor)
    }
}

/// Reads a single column cell value from payload at pos according to its MySQL column type and metadata.
pub fn read_cell_value(
    payload: &[u8],
    pos: &mut usize,
    col_type: u8,
    col_meta: u16,
    limit: usize,
) -> Result<RowValue> {
    match col_type {
        MYSQL_TYPE_TINY => {
            if *pos + 1 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated TINY".into()));
            }
            let val = payload[*pos] as i8;
            *pos += 1;
            Ok(RowValue::Tiny(val))
        }
        MYSQL_TYPE_SHORT => {
            if *pos + 2 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated SHORT".into()));
            }
            let val = i16::from_le_bytes([payload[*pos], payload[*pos + 1]]);
            *pos += 2;
            Ok(RowValue::Short(val))
        }
        MYSQL_TYPE_INT24 => {
            if *pos + 3 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated INT24".into()));
            }
            let u = (payload[*pos] as u32)
                | ((payload[*pos + 1] as u32) << 8)
                | ((payload[*pos + 2] as u32) << 16);
            *pos += 3;
            // Sign extend 24-bit to 32-bit:
            let val = if u & 0x800000 != 0 {
                (u | 0xFF000000) as i32
            } else {
                u as i32
            };
            Ok(RowValue::Int24(val))
        }
        MYSQL_TYPE_LONG => {
            if *pos + 4 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated LONG".into()));
            }
            let val = i32::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
            ]);
            *pos += 4;
            Ok(RowValue::Long(val))
        }
        MYSQL_TYPE_LONGLONG => {
            if *pos + 8 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated LONGLONG".into()));
            }
            let val = i64::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
                payload[*pos + 4],
                payload[*pos + 5],
                payload[*pos + 6],
                payload[*pos + 7],
            ]);
            *pos += 8;
            Ok(RowValue::LongLong(val))
        }
        MYSQL_TYPE_FLOAT => {
            if *pos + 4 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated FLOAT".into()));
            }
            let val = f32::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
            ]);
            *pos += 4;
            Ok(RowValue::Float(val))
        }
        MYSQL_TYPE_DOUBLE => {
            if *pos + 8 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated DOUBLE".into()));
            }
            let val = f64::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
                payload[*pos + 4],
                payload[*pos + 5],
                payload[*pos + 6],
                payload[*pos + 7],
            ]);
            *pos += 8;
            Ok(RowValue::Double(val))
        }
        MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
            read_len_prefixed_string(payload, pos, col_meta as usize, limit, "VARCHAR")
        }
        MYSQL_TYPE_STRING => {
            // Byte 0 encodes real type + inverted length bits [9:8] in bits [5:4]; Byte 1 holds length [7:0].
            let b0 = ((col_meta >> 8) & 0xFF) as usize;
            let b1 = (col_meta & 0xFF) as usize;
            let max_len = (((b0 & 0x30) ^ 0x30) << 4) | b1;
            read_len_prefixed_string(payload, pos, max_len, limit, "STRING")
        }
        MYSQL_TYPE_BLOB
        | MYSQL_TYPE_TINY_BLOB
        | MYSQL_TYPE_MEDIUM_BLOB
        | MYSQL_TYPE_LONG_BLOB
        | MYSQL_TYPE_JSON
        | MYSQL_TYPE_GEOMETRY => {
            let len_bytes = (col_meta as usize).max(1);
            if *pos + len_bytes > limit {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated BLOB length prefix".into(),
                ));
            }
            let mut blob_len = 0usize;
            for i in 0..len_bytes {
                blob_len |= (payload[*pos + i] as usize) << (i * 8);
            }
            *pos += len_bytes;
            if *pos + blob_len > limit {
                return Err(MySqlError::ProtocolViolation("Truncated BLOB data".into()));
            }
            let data = payload[*pos..*pos + blob_len].to_vec();
            *pos += blob_len;
            Ok(RowValue::Blob(data))
        }
        MYSQL_TYPE_TIMESTAMP => {
            if *pos + 4 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated TIMESTAMP".into()));
            }
            let val = u32::from_le_bytes([
                payload[*pos],
                payload[*pos + 1],
                payload[*pos + 2],
                payload[*pos + 3],
            ]);
            *pos += 4;
            Ok(RowValue::Timestamp(val))
        }
        MYSQL_TYPE_YEAR => {
            if *pos + 1 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated YEAR".into()));
            }
            let val = (payload[*pos] as u16) + 1900;
            *pos += 1;
            Ok(RowValue::Year(val))
        }
        MYSQL_TYPE_DATE => {
            if *pos + 3 > limit {
                return Err(MySqlError::ProtocolViolation("Truncated DATE".into()));
            }
            let val = (payload[*pos] as u32)
                | ((payload[*pos + 1] as u32) << 8)
                | ((payload[*pos + 2] as u32) << 16);
            *pos += 3;
            let day = val & 31;
            let month = (val >> 5) & 15;
            let year = val >> 9;
            Ok(RowValue::Date(format!(
                "{:04}-{:02}-{:02}",
                year, month, day
            )))
        }
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
            let precision = (col_meta >> 8) as usize;
            let scale = (col_meta & 0xFF) as usize;
            let val = decode_new_decimal(payload, pos, precision, scale, limit)?;
            Ok(RowValue::Decimal(val))
        }
        MYSQL_TYPE_DATETIME2 => {
            let fsp = col_meta as usize;
            read_datetime2(payload, pos, fsp, limit)
        }
        MYSQL_TYPE_TIMESTAMP2 => {
            let fsp = col_meta as usize;
            read_timestamp2(payload, pos, fsp, limit)
        }
        MYSQL_TYPE_TIME2 => {
            let fsp = col_meta as usize;
            read_time2(payload, pos, fsp, limit)
        }
        _ => Err(MySqlError::ProtocolViolation(format!(
            "Unsupported or unhandled MySQL column type: 0x{:02X}",
            col_type
        ))),
    }
}

fn read_len_prefixed_string(
    payload: &[u8],
    pos: &mut usize,
    max_len: usize,
    limit: usize,
    type_name: &str,
) -> Result<RowValue> {
    let str_len = if max_len > 255 {
        if *pos + 2 > limit {
            return Err(MySqlError::ProtocolViolation(format!(
                "Truncated 2-byte {} length",
                type_name
            )));
        }
        let len = u16::from_le_bytes([payload[*pos], payload[*pos + 1]]) as usize;
        *pos += 2;
        len
    } else {
        if *pos + 1 > limit {
            return Err(MySqlError::ProtocolViolation(format!(
                "Truncated 1-byte {} length",
                type_name
            )));
        }
        let len = payload[*pos] as usize;
        *pos += 1;
        len
    };
    if *pos + str_len > limit {
        return Err(MySqlError::ProtocolViolation(format!(
            "Truncated {} data",
            type_name
        )));
    }
    let s = String::from_utf8_lossy(&payload[*pos..*pos + str_len]).to_string();
    *pos += str_len;
    Ok(RowValue::String(s))
}

const DIG_PER_DEC: usize = 9;
const DIG_TO_BYTES: [usize; 10] = [0, 1, 1, 2, 2, 3, 3, 4, 4, 4];
const FSP_BYTES: [usize; 7] = [0, 1, 1, 2, 2, 3, 3];

/// Decodes MySQL's packed binary format for NEWDECIMAL (MYSQL_TYPE_NEWDECIMAL / 0xF6).
pub fn decode_new_decimal(
    payload: &[u8],
    pos: &mut usize,
    precision: usize,
    scale: usize,
    limit: usize,
) -> Result<String> {
    let int_digits = precision.saturating_sub(scale);
    let int_full = int_digits / DIG_PER_DEC;
    let int_rem = int_digits % DIG_PER_DEC;

    let frac_full = scale / DIG_PER_DEC;
    let frac_rem = scale % DIG_PER_DEC;

    let total_bytes =
        (int_full * 4) + DIG_TO_BYTES[int_rem] + (frac_full * 4) + DIG_TO_BYTES[frac_rem];

    if *pos + total_bytes > limit {
        return Err(MySqlError::ProtocolViolation(
            "Truncated NEWDECIMAL data".into(),
        ));
    }

    let mut buf = payload[*pos..*pos + total_bytes].to_vec();
    *pos += total_bytes;

    if total_bytes == 0 {
        return Ok("0".to_string());
    }

    // High bit of first byte is sign bit (1 = positive, 0 = negative)
    let is_negative = (buf[0] & 0x80) == 0;
    let mask: u8 = if is_negative { 0xFF } else { 0x00 };
    buf[0] ^= 0x80;

    let mut cur = 0usize;
    let read_chunk = |cur: &mut usize, dig_count: usize, buf: &[u8]| -> u32 {
        let size = DIG_TO_BYTES[dig_count];
        let mut val = 0u32;
        for i in 0..size {
            val = (val << 8) | ((buf[*cur + i] ^ mask) as u32);
        }
        *cur += size;
        val
    };

    let mut int_parts = Vec::new();
    if int_rem > 0 {
        let val = read_chunk(&mut cur, int_rem, &buf);
        int_parts.push(format!("{}", val));
    }
    for _ in 0..int_full {
        let val = read_chunk(&mut cur, DIG_PER_DEC, &buf);
        if int_parts.is_empty() {
            int_parts.push(format!("{}", val));
        } else {
            int_parts.push(format!("{:09}", val));
        }
    }

    let mut frac_parts = Vec::new();
    for _ in 0..frac_full {
        let val = read_chunk(&mut cur, DIG_PER_DEC, &buf);
        frac_parts.push(format!("{:09}", val));
    }
    if frac_rem > 0 {
        let val = read_chunk(&mut cur, frac_rem, &buf);
        frac_parts.push(format!("{:0width$}", val, width = frac_rem));
    }

    let raw_int = if int_parts.is_empty() {
        "0".to_string()
    } else {
        int_parts.join("")
    };
    let trimmed_int = raw_int.trim_start_matches('0');
    let int_str = if trimmed_int.is_empty() {
        "0"
    } else {
        trimmed_int
    };

    let is_zero = int_str == "0" && frac_parts.iter().all(|s| s.chars().all(|c| c == '0'));
    let mut result = if is_negative && !is_zero {
        format!("-{}", int_str)
    } else {
        int_str.to_string()
    };

    if scale > 0 {
        result.push('.');
        result.push_str(&frac_parts.join(""));
    }

    Ok(result)
}

fn read_datetime2(payload: &[u8], pos: &mut usize, fsp: usize, limit: usize) -> Result<RowValue> {
    let extra = FSP_BYTES[fsp.min(6)];
    if *pos + 5 + extra > limit {
        return Err(MySqlError::ProtocolViolation("Truncated DATETIME2".into()));
    }
    let mut u: u64 = 0;
    for i in 0..5 {
        u = (u << 8) | (payload[*pos + i] as u64);
    }
    *pos += 5;

    let mut frac = 0u32;
    for i in 0..extra {
        frac = (frac << 8) | (payload[*pos + i] as u32);
    }
    *pos += extra;

    let val = u & ((1u64 << 40) - 1);
    let ym = (val >> 22) & 0x1FFFF;
    let year = ym / 13;
    let month = ym % 13;
    let day = (val >> 17) & 0x1F;
    let hour = (val >> 12) & 0x1F;
    let minute = (val >> 6) & 0x3F;
    let second = val & 0x3F;

    let frac = if fsp % 2 == 1 { frac / 10 } else { frac };

    let s = if extra > 0 {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:0width$}",
            year,
            month,
            day,
            hour,
            minute,
            second,
            frac,
            width = fsp
        )
    } else {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            year, month, day, hour, minute, second
        )
    };
    Ok(RowValue::DateTime(s))
}

fn read_timestamp2(payload: &[u8], pos: &mut usize, fsp: usize, limit: usize) -> Result<RowValue> {
    let extra = FSP_BYTES[fsp.min(6)];
    if *pos + 4 + extra > limit {
        return Err(MySqlError::ProtocolViolation("Truncated TIMESTAMP2".into()));
    }
    let sec = u32::from_be_bytes([
        payload[*pos],
        payload[*pos + 1],
        payload[*pos + 2],
        payload[*pos + 3],
    ]);
    *pos += 4;
    *pos += extra;
    Ok(RowValue::Timestamp(sec))
}

fn read_time2(payload: &[u8], pos: &mut usize, fsp: usize, limit: usize) -> Result<RowValue> {
    let extra = FSP_BYTES[fsp.min(6)];
    if *pos + 3 + extra > limit {
        return Err(MySqlError::ProtocolViolation("Truncated TIME2".into()));
    }
    let u = ((payload[*pos] as u32) << 16)
        | ((payload[*pos + 1] as u32) << 8)
        | (payload[*pos + 2] as u32);
    *pos += 3;

    let mut frac = 0u32;
    for i in 0..extra {
        frac = (frac << 8) | (payload[*pos + i] as u32);
    }
    *pos += extra;

    let hour = (u >> 12) & 0x3FF;
    let minute = (u >> 6) & 0x3F;
    let second = u & 0x3F;
    let frac = if fsp % 2 == 1 { frac / 10 } else { frac };

    let s = if extra > 0 {
        format!(
            "{:02}:{:02}:{:02}.{:0width$}",
            hour,
            minute,
            second,
            frac,
            width = fsp
        )
    } else {
        format!("{:02}:{:02}:{:02}", hour, minute, second)
    };
    Ok(RowValue::Time(s))
}

/// Represents a parsed CDC Row Event containing deserialized rows.
#[derive(Debug, Clone)]
pub struct RowsEvent {
    pub header: RowsEventHeader,
    /// Deserialized rows for WRITE_ROWS (inserted) or DELETE_ROWS (deleted)
    pub rows: Vec<Vec<RowValue>>,
    /// Deserialized row pairs for UPDATE_ROWS: (before_image, after_image)
    pub update_rows: Vec<(Vec<RowValue>, Vec<RowValue>)>,
}

impl RowsEvent {
    /// Parses a complete ROWS_EVENT payload using the schema metadata in table_map,
    /// starting at `pos` where RowsEventHeader finished reading.
    pub fn parse(
        payload: &[u8],
        event_type: u8,
        header: RowsEventHeader,
        mut pos: usize,
        table_map: &TableMapEvent,
    ) -> Result<Self> {
        let body_limit = payload.len().saturating_sub(4); // Exclude 4-byte CRC32 tail

        // 1. Read columns-present bitmask(s)
        let col_count = table_map.column_types.len();
        let bitmap_len = col_count.div_ceil(8);

        if pos + bitmap_len > body_limit {
            return Err(MySqlError::ProtocolViolation(
                "Truncated columns-present bitmap".into(),
            ));
        }
        let cols_present1 = payload[pos..pos + bitmap_len].to_vec();
        pos += bitmap_len;

        let is_update = event_type == UPDATE_ROWS_EVENT_V2;
        let cols_present2 = if is_update {
            if pos + bitmap_len > body_limit {
                return Err(MySqlError::ProtocolViolation(
                    "Truncated columns-present bitmap 2".into(),
                ));
            }
            let b2 = payload[pos..pos + bitmap_len].to_vec();
            pos += bitmap_len;
            Some(b2)
        } else {
            None
        };

        let parse_row_image =
            |payload: &[u8], pos: &mut usize, cols_bitmap: &[u8]| -> Result<Vec<RowValue>> {
                // Count number of columns present (bits set to 1)
                let mut num_present = 0usize;
                for i in 0..col_count {
                    if is_bit_set(cols_bitmap, i) {
                        num_present += 1;
                    }
                }

                let null_mask_len = num_present.div_ceil(8);
                if *pos + null_mask_len > body_limit {
                    return Err(MySqlError::ProtocolViolation(
                        "Truncated row null mask".into(),
                    ));
                }
                let row_null_mask = &payload[*pos..*pos + null_mask_len];
                *pos += null_mask_len;

                let mut row = Vec::with_capacity(col_count);
                let mut present_col_idx = 0;

                for i in 0..col_count {
                    if is_bit_set(cols_bitmap, i) {
                        let is_null = is_bit_set(row_null_mask, present_col_idx);
                        present_col_idx += 1;

                        if is_null {
                            row.push(RowValue::Null);
                        } else {
                            let val = read_cell_value(
                                payload,
                                pos,
                                table_map.column_types[i],
                                table_map.column_metadata[i],
                                body_limit,
                            )?;
                            row.push(val);
                        }
                    }
                }
                Ok(row)
            };

        let mut rows = Vec::new();
        let mut update_rows = Vec::new();

        while pos < body_limit {
            if is_update {
                let before = parse_row_image(payload, &mut pos, &cols_present1)?;
                let after = parse_row_image(payload, &mut pos, cols_present2.as_ref().unwrap())?;
                update_rows.push((before, after));
            } else {
                let row = parse_row_image(payload, &mut pos, &cols_present1)?;
                rows.push(row);
            }
        }

        Ok(RowsEvent {
            header,
            rows,
            update_rows,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_new_decimal_positive() {
        // DECIMAL(10, 2) value 129.99
        // 8 int digits -> 4 bytes [0x80, 0x00, 0x00, 0x81] (129 with sign bit set)
        // 2 frac digits -> 1 byte [0x63] (99)
        let payload = vec![0x80, 0x00, 0x00, 0x81, 0x63];
        let mut pos = 0;
        let val = decode_new_decimal(&payload, &mut pos, 10, 2, payload.len()).unwrap();
        assert_eq!(val, "129.99");
        assert_eq!(pos, 5);
    }

    #[test]
    fn test_decode_new_decimal_negative() {
        // DECIMAL(10, 2) value -129.99
        // 8 int digits -> 4 bytes [0x7F, 0xFF, 0xFF, 0x7E] (inverted, sign bit 0)
        // 2 frac digits -> 1 byte [0x9C] (inverted 0x63)
        let payload = vec![0x7F, 0xFF, 0xFF, 0x7E, 0x9C];
        let mut pos = 0;
        let val = decode_new_decimal(&payload, &mut pos, 10, 2, payload.len()).unwrap();
        assert_eq!(val, "-129.99");
        assert_eq!(pos, 5);
    }

    #[test]
    fn test_read_datetime2() {
        // 2026-10-27 14:30:15.456 (fsp = 3)
        // 5 bytes for datetime + 2 bytes for fsp=3 (4560 = 0x11D0)
        let payload = vec![0x19, 0xBB, 0x36, 0xE7, 0x8F, 0x11, 0xD0];
        let mut pos = 0;
        let val = read_datetime2(&payload, &mut pos, 3, payload.len()).unwrap();
        match val {
            RowValue::DateTime(s) => assert_eq!(s, "2026-10-27 14:30:15.456"),
            _ => panic!("Expected DateTime"),
        }
        assert_eq!(pos, 7);
    }

    #[test]
    fn test_parse_rotate_event() {
        let mut payload = vec![0x00]; // Status OK
        payload.extend_from_slice(&[0u8; 19]); // 19-byte common header
        payload[5] = 0x04; // ROTATE_EVENT type
        payload.extend_from_slice(&4u64.to_le_bytes()); // Next position = 4
        payload.extend_from_slice(b"binlog.000007"); // New filename
        payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // 4-byte CRC32 checksum

        let rotate = RotateEvent::parse(&payload).unwrap();
        assert_eq!(rotate.next_position, 4);
        assert_eq!(rotate.filename, "binlog.000007");
    }

    #[test]
    fn test_read_string_metadata_lengths() {
        // Short CHAR(10): b0 = 0xFE, b1 = 10 -> 1-byte length prefix
        let meta_short = (0xFEu16 << 8) | 10;
        let payload_short = vec![5, b'h', b'e', b'l', b'l', b'o'];
        let mut pos = 0;
        let val = read_cell_value(
            &payload_short,
            &mut pos,
            MYSQL_TYPE_STRING,
            meta_short,
            payload_short.len(),
        )
        .unwrap();
        assert_eq!(val, RowValue::String("hello".to_string()));
        assert_eq!(pos, 6);

        // Long CHAR(200) utf8mb4 (800 bytes = 0x320):
        // b0 = 0xFE ^ ((0x320 >> 4) & 0x30) = 0xCE, b1 = 0x20 -> 2-byte LE length prefix
        let meta_long = (0xCEu16 << 8) | 0x20;
        let mut payload_long = vec![0x04, 0x01]; // 260 in LE
        payload_long.extend(std::iter::repeat_n(b'a', 260));
        let mut pos_long = 0;
        let val_long = read_cell_value(
            &payload_long,
            &mut pos_long,
            MYSQL_TYPE_STRING,
            meta_long,
            payload_long.len(),
        )
        .unwrap();
        assert_eq!(val_long, RowValue::String("a".repeat(260)));
        assert_eq!(pos_long, 262);
    }
}
