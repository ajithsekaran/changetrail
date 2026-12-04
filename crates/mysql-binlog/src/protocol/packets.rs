#![allow(dead_code)]

use crate::errors::{MySqlError, Result};
use crate::protocol::capabilities::CLIENT_PLUGIN_AUTH;
use crate::protocol::constants::EOF_PACKET;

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

/// Returns true if `payload` is an `EOF_Packet` (end of column definitions or
/// end of rows in a text result set).
///
/// An EOF packet starts with 0xFE **and is shorter than 9 bytes**. The length
/// check matters: inside a result set a row can also start with 0xFE, when
/// its first value is 16 MiB or longer (0xFE introduces an 8-byte length,
/// so such a row is always at least 9 bytes long).
pub fn is_eof_packet(payload: &[u8]) -> bool {
    payload.first() == Some(&EOF_PACKET) && payload.len() < 9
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn eof_packet_is_recognised_by_marker_and_length() {
        // Real EOF: 0xFE + warnings(2) + status(2).
        assert!(is_eof_packet(&[0xFE, 0, 0, 0x02, 0]));
        // A row whose first cell is >= 16 MiB: 0xFE + 8-byte length + data.
        let mut big_row = vec![0xFE];
        big_row.extend_from_slice(&(1u64 << 24).to_le_bytes());
        assert!(!is_eof_packet(&big_row));
        // A row whose first cell is '' (length 0) starts like an OK packet.
        assert!(!is_eof_packet(&[0x00, 0x01, b'1']));
        assert!(!is_eof_packet(&[]));
    }
}
