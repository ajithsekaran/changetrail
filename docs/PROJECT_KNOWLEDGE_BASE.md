# `mysql_engine` — Project Knowledge Base & Architecture Context

> **Snapshot Date:** 2026-12-01  
> **Crate:** `mysql_engine` (`v0.1.0`, Rust Edition `2021`, verified on `rustc 1.100.0`)  
> **Architecture:** Pure-Rust MySQL Binary Log CDC Capture & Store-and-Forward Trail Engine

---

## 1. Project Vision & Architectural Philosophy

`mysql_engine` is a self-contained, zero-broker **Change Data Capture (CDC)** engine modeled after **Oracle GoldenGate** and **Qlik Replicate**. Rather than depending on external message brokers (such as Kafka or ZooKeeper), it speaks the MySQL client/replication wire protocol directly over TCP, reconstructs atomic transactions from row-based binary logs, and persists changes into **local, binary-framed, checksummed, append-only Trail Files**.

Downstream targets (databases, caches, data loaders, microservices) attach to the local trail directory using independent consumer cursors and pull records at their own pace without blocking MySQL replication.

### End-to-End Dataflow

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                               MySQL Server                                   │
│    (ROW-format binary logging + CRC32 checksums + 5s replication heartbeats) │
└───────────────────────┬─────────────────────────────────┬────────────────────┘
                        │ COM_BINLOG_DUMP (TCP stream)    │ COM_QUERY (Metadata)
                        ▼                                 ▼
              ┌───────────────────┐             ┌───────────────────────┐
              │  Main Connection  │             │  Metadata Connection  │
              │    (conn)         │             │     (meta_conn)       │
              └─────────┬─────────┘             └───────────┬───────────┘
                        │ Raw packets                       │ INFORMATION_SCHEMA &
                        ▼                                   │ SHOW MASTER STATUS
              ┌───────────────────┐                         │
              │ Protocol Parsers  │◄────────────────────────┘
              │ (packets.rs)      │   Column names cached per table_id
              └─────────┬─────────┘
                        │ Binlog events (QUERY, TABLE_MAP, ROWS_V2, XID, ROTATE)
                        ▼
              ┌───────────────────────┐
              │ TransactionAccumulator│  Buffers BEGIN -> ROW mutations -> XID
              │      (cdc.rs)         │
              └─────────┬─────────────┘
                        │ Committed Transaction (Begin + Changes + Commit)
            ┌───────────┴───────────┐
            ▼                       ▼
┌───────────────────────┐ ┌───────────────────────────────┐
│   CheckpointManager   │ │          TrailWriter          │
│   (checkpoint.json)   │ │  (data/trail/trail_000001.dat)│
│  Atomic temp+rename   │ │  20 MiB auto-roll + CRC32     │
└───────────────────────┘ └───────────────┬───────────────┘
                                          │ Decoupled sequential pull
                                          ▼
                            ┌───────────────────────────────┐
                            │          TrailReader          │
                            │  (consumers/{id}.json cursor) │
                            └───────────────────────────────┘
```

---

## 2. Repository Structure & Module Map

```text
mysql-engine/
├── Cargo.toml                  # Dependencies & Tokio feature flags
├── Cargo.lock                  # Locked dependency graph
├── .gitignore                  # Ignores /target, checkpoint*.json*, data/, *.dat
├── checkpoint.json             # Runtime capture progress file (generated)
├── data/
│   └── trail/                  # Runtime trail segments & consumer cursors (generated)
│       ├── trail_000001.dat
│       └── consumers/
│           └── postgres_target.json
└── src/
    ├── main.rs                 # Entrypoint, connections, streaming loop, target task
    ├── errors.rs               # Unified MySqlError enum & Result alias
    ├── network/
    │   └── mod.rs              # MySQL 4-byte packet framing (read_packet / write_packet)
    ├── auth/
    │   └── mod.rs              # mysql_native_password, caching_sha2_password, RSA-OAEP
    ├── connection.rs           # Handshake, COM_QUERY, COM_REGISTER_SLAVE, COM_BINLOG_DUMP
    ├── protocol/
    │   ├── mod.rs              # Re-exports protocol submodules
    │   ├── capabilities.rs     # Client capability bitmask (DEFAULT_CAPABILITIES)
    │   ├── constants.rs        # Command IDs, packet markers, binlog event & column types
    │   └── packets.rs          # Wire structs, row deserializers, decimal/temporal decoders
    ├── cdc.rs                  # TransactionAccumulator, Transaction, RowChange, trail mapping
    ├── checkpoint.rs           # Checkpoint & atomic CheckpointManager
    └── trail/
        ├── mod.rs              # Re-exports Trail storage API
        ├── crc.rs              # IEEE 802.3 CRC32 lookup-table implementation
        ├── record.rs           # Binary framed TrailRecord codec & JSON payloads
        ├── writer.rs           # Append-only TrailWriter, auto-roll, torn-write recovery
        └── reader.rs           # TrailReader & persistent ConsumerCursor
```

### Dependencies (`Cargo.toml`)

| Crate | Purpose |
| :--- | :--- |
| `tokio` (`net`, `io-util`, `rt-multi-thread`, `macros`, `signal`, `time`) | Async TCP networking, `select!` event loop, `Ctrl+C` shutdown, consumer timer |
| `serde` (`derive`), `serde_json` | Trail record payloads, `RowValue` JSON mapping, checkpoint & cursor persistence |
| `thiserror`, `anyhow` | Typed `MySqlError` definitions (`errors.rs`) and top-level error propagation |
| `tracing`, `tracing-subscriber` (`env-filter`) | Structured logging (`mysql_engine=debug` filter in `main.rs`) |
| `sha1`, `sha2`, `rsa`, `rand` | MySQL authentication plugins & RSA-OAEP public key password encryption |
| `bytes`, `hex` | Byte helpers and hex encoding for serialized `RowValue::Blob` |

---

## 3. Subsystem Deep Dive

### 3.1 Error Handling ([`src/errors.rs`](src/errors.rs))

Defines `MySqlError` and `pub type Result<T> = std::result::Result<T, MySqlError>`:
- `Io(std::io::Error)`
- `ProtocolViolation(String)` — malformed MySQL frames, truncated binlog bytes, unsupported column types, invalid trail magic/CRC
- `AuthFailed(String)` — authentication rejection or invalid server RSA PEM key
- `CommandError(String)` — SQL errors (`ERR_PACKET`), file I/O errors in checkpoint/trail storage
- `UnsupportedProtocol(u8)` — non-v10 handshake
- `PacketTooLarge(usize)` — payload exceeding `0xFF_FFFF`

### 3.2 Network Framing ([`src/network/mod.rs`](src/network/mod.rs))

Implements MySQL's 4-byte packet framing over `tokio::net::TcpStream`:
- Bytes `0..3`: 24-bit Little-Endian payload length (capped at `MAX_PACKET_SIZE = 0xFF_FFFF`, 16 MiB - 1).
- Byte `3`: 8-bit packet sequence number (`seq`).
- `read_packet(&mut TcpStream) -> Result<(u8, Vec<u8>)>`
- `write_packet(&mut TcpStream, seq: u8, payload: &[u8]) -> Result<()>`

### 3.3 Authentication & Connection Management ([`src/auth/mod.rs`](src/auth/mod.rs), [`src/connection.rs`](src/connection.rs))

- **Capabilities ([`src/protocol/capabilities.rs`](src/protocol/capabilities.rs))**:
  `DEFAULT_CAPABILITIES = CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH` (`0x0008_8201`).
- **Handshake & Auth Flow (`Connection::connect`)**:
  1. Reads initial server `HandshakeV10` packet (protocol version `10`, version string, connection ID, 20-byte auth nonce across part 1 + part 2, plugin name).
  2. Supports both `caching_sha2_password` and `mysql_native_password`, plus `AuthSwitchRequest` (`0xFE`) and `AuthMoreData` (`0x01`):
     - `AUTH_FAST_SUCCESS` (`0x03`): Fast-auth succeeded.
     - `AUTH_PERFORM_FULL` (`0x04`): Sends `0x02` to request the server's RSA public key PEM, XORs `password\0` with the 20-byte nonce, encrypts with RSA-OAEP (`Sha1`) via `encrypt_with_rsa_pubkey`, and sends ciphertext.
- **Replication & Metadata Methods (`Connection`)**:
  - `query(&str) -> Result<QueryResult>`: Sends `COM_QUERY` (`0x03`), handles `OK_PACKET`, `ERR_PACKET`, or parses full text-protocol result sets (`ColumnDef` + length-encoded row cells).
  - `register_slave(server_id: u32)`: Sends `COM_REGISTER_SLAVE` (`0x15`) registering host `"rust-cdc"`.
  - `request_binlog_dump(server_id: u32, filename: &str, pos: u32)`: Sends `COM_BINLOG_DUMP` (`0x12`) to initiate the live event stream.
  - `fetch_column_names(schema, table)`: Queries `INFORMATION_SCHEMA.COLUMNS` ordered by `ORDINAL_POSITION`.
  - `get_master_status() -> Result<(String, u32)>`: Queries `SHOW MASTER STATUS;` with fallback to `SHOW BINARY LOG STATUS;` (MySQL 8.4+ compatibility) to dynamically discover `(binlog_file, binlog_pos)`.

### 3.4 MySQL Binary Log Protocol Parsers ([`src/protocol/packets.rs`](src/protocol/packets.rs))

Every binlog network packet starts with `0x00` (OK status byte at index `0`) followed by a 19-byte `BinlogEventHeader` (`payload[1..20]`) and a 4-byte CRC32 checksum tail (excluded via `payload.len().saturating_sub(4)`).

#### Implemented Event Parsers

| Event Type | Code | Struct | Parsed Fields |
| :--- | :--- | :--- | :--- |
| `QUERY_EVENT` | `0x02` | `QueryEvent` | `thread_id`, `execution_time`, `error_code`, `schema`, `query` (+ `is_begin()`, `is_commit()`, `is_rollback()`) |
| `ROTATE_EVENT` | `0x04` | `RotateEvent` | `next_position` (`u64` LE), `filename` (next binlog file identifier) |
| `FORMAT_DESCRIPTION_EVENT` | `0x0F` | *(Header logged)* | Logged in `main.rs` |
| `XID_EVENT` | `0x10` | `XidEvent` | `xid` (`u64` LE 2PC transaction ID) |
| `TABLE_MAP_EVENT` | `0x13` | `TableMapEvent` | `table_id` (48-bit LE -> `u64`), `schema`, `table`, `column_types`, `column_metadata`, `null_bits`, `column_names` |
| `WRITE_ROWS_EVENT_V2` | `0x1E` | `RowsEventHeader` + `RowsEvent` | `rows: Vec<Vec<RowValue>>` |
| `UPDATE_ROWS_EVENT_V2` | `0x1F` | `RowsEventHeader` + `RowsEvent` | `update_rows: Vec<(Vec<RowValue>, Vec<RowValue>)>` (before/after images) |
| `DELETE_ROWS_EVENT_V2` | `0x20` | `RowsEventHeader` + `RowsEvent` | `rows: Vec<Vec<RowValue>>` |
| `HEARTBEAT_LOG_EVENT` | `0x1B` | *(Header logged)* | Keep-alive heartbeat logged at `debug` level |
| `PREVIOUS_GTIDS_LOG_EVENT` | `0x23` | *(Header logged)* | Logged at `debug` level |

#### Row Value Representation & Wire Decoders

`RowValue` encodes typed SQL column values and implements custom `Display`, `Serialize` (flat JSON primitives instead of tagged Rust enums), and `Deserialize`:

- **Integers & Floats:** `MYSQL_TYPE_TINY` (`i8`), `MYSQL_TYPE_SHORT` (`i16`), `MYSQL_TYPE_INT24` (24-bit sign-extended `i32`), `MYSQL_TYPE_LONG` (`i32`), `MYSQL_TYPE_LONGLONG` (`i64`), `MYSQL_TYPE_FLOAT` (`f32`), `MYSQL_TYPE_DOUBLE` (`f64`).
- **Strings:**
  - `MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING`: 1-byte or 2-byte LE length prefix depending on `col_meta > 255` via shared helper `read_len_prefixed_string`.
  - `MYSQL_TYPE_STRING`: Decodes max byte length from 2-byte `col_meta` via `(((b0 & 0x30) ^ 0x30) << 4) | b1` before reading 1-byte or 2-byte LE length prefix.
- **LOB / JSON / Spatial:** `MYSQL_TYPE_BLOB`, `TINY_BLOB`, `MEDIUM_BLOB`, `LONG_BLOB`, `JSON`, `GEOMETRY` -> `RowValue::Blob(Vec<u8>)` (serialized to hex in JSON).
- **Fixed-Point Decimals:** `MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL` -> `decode_new_decimal`:
  - Extracts `precision` and `scale` from `col_meta`.
  - Unpacks big-endian base-$10^9$ groups (`DIG_PER_DEC = 9`, `DIG_TO_BYTES = [0,1,1,2,2,3,3,4,4,4]`).
  - Handles MSB sign bit flip (`^ 0x80`), two's-complement byte inversion (`^ 0xFF`) for negatives, leading-zero trimming on integer part, and `-0` suppression -> `RowValue::Decimal(String)`.
- **Temporal Types:**
  - `MYSQL_TYPE_TIMESTAMP` (4B LE epoch -> `RowValue::Timestamp(u32)`), `MYSQL_TYPE_YEAR` (`byte + 1900`), `MYSQL_TYPE_DATE` (3B packed Y/M/D).
  - `MYSQL_TYPE_DATETIME2`: 5-byte big-endian bit-packed header (`ym = year * 13 + month`, `day`, `hour`, `minute`, `second`) + `FSP_BYTES[fsp]` fractional bytes (divided by 10 when `fsp % 2 == 1`) -> `RowValue::DateTime(String)`.
  - `MYSQL_TYPE_TIMESTAMP2`: 4B big-endian `u32` + skips `FSP_BYTES[fsp]` -> `RowValue::Timestamp(u32)`.
  - `MYSQL_TYPE_TIME2`: 3B big-endian (`hour`, `minute`, `second`) + `FSP_BYTES[fsp]` fractional bytes -> `RowValue::Time(String)`.
- **Fail-Fast Guarantee:** Any unsupported `col_type` returns `Err(MySqlError::ProtocolViolation(...))` rather than skipping without advancing the byte cursor.

### 3.5 Transaction Demarcation ([`src/cdc.rs`](src/cdc.rs))

`TransactionAccumulator` maintains:
- `current_tx: Option<PendingTransaction>` (`start_pos`, `timestamp`, `changes`)
- `table_maps: HashMap<u64, TableMapEvent>`

**Lifecycle in `process_event(&header, &payload)`:**
1. `QUERY_EVENT("BEGIN")` -> Initializes `PendingTransaction` (warns and drops if a previous transaction was left open).
2. `QUERY_EVENT("ROLLBACK")` -> Discards `current_tx`.
3. `WRITE_ROWS_EVENT_V2` / `UPDATE_ROWS_EVENT_V2` / `DELETE_ROWS_EVENT_V2` -> Resolves `table_id` from `table_maps`, maps column indices to cached `column_names` (or `col_{idx}` fallback), and appends `RowChange::{Insert, Update, Delete}`. Lazily starts `PendingTransaction` if DML arrived without an explicit `BEGIN`.
4. `XID_EVENT` -> Pops `PendingTransaction` and returns `Ok(Some(Transaction))`.

`Transaction::to_trail_records(binlog_file, server_id)` emits `[TrailRecord::Begin, ...TrailRecord::Change, TrailRecord::Commit]` with column vectors converted into `HashMap<String, RowValue>` and `ts_ms = timestamp * 1000`.

### 3.6 Checkpointing ([`src/checkpoint.rs`](src/checkpoint.rs))

- `Checkpoint`: `{ binlog_file, binlog_pos, xid, server_id, updated_at_secs }` persisted to `checkpoint.json`.
- `CheckpointManager::save`: Serializes pretty JSON, creates parent directories if needed, writes to `checkpoint.tmp`, flushes, and atomically overwrites via `fs::rename`.

### 3.7 Store-and-Forward Trail Storage Engine ([`src/trail/`](src/trail/mod.rs))

#### Binary Record Frame ([`src/trail/record.rs`](src/trail/record.rs))

```text
Offset      Size       Field          Encoding
──────────────────────────────────────────────────────────────────────
0 .. 4      4 bytes    Magic          ASCII "CDC1" (0x43, 0x44, 0x43, 0x31)
4 .. 8      4 bytes    Total Length   u32 Little-Endian (Header + Payload + CRC)
8 .. 16     8 bytes    LSN            u64 Little-Endian (1-based monotonic)
16 .. 24    8 bytes    Timestamp      u64 Little-Endian (epoch ms)
24          1 byte     RecordType     0x01=Begin, 0x02=Change, 0x03=Commit,
                                      0x04=Heartbeat, 0x05=Schema
25 .. 28    3 bytes    Reserved       0x00, 0x00, 0x00
28 .. N-4   Variable   Payload        UTF-8 JSON (RecordPayload tagged enum)
N-4 .. N    4 bytes    CRC32          u32 Little-Endian IEEE 802.3 checksum
```

- `MAX_RECORD_SIZE`: `64 MiB` (`MIN_RECORD_SIZE = 32 bytes`).
- `TrailRecord::decode(&[u8])`: Returns `Ok(None)` for incomplete/partial EOF reads, `Err` on magic mismatch, invalid length, or CRC32 mismatch, and `Ok(Some((record, consumed)))` on success.

#### Segment Writer ([`src/trail/writer.rs`](src/trail/writer.rs))

- Writes sequential segment files named `trail_000001.dat`, `trail_000002.dat`, etc. in `data/trail`.
- `DEFAULT_MAX_SEGMENT_SIZE = 20 MiB`. When appending would exceed `max_segment_size` (and the current segment is non-empty), `roll_segment()` flushes/syncs the active file and opens `segment_id + 1`.
- `SyncPolicy`:
  - `OnCommit` *(default in `TrailWriter::open`)*: Calls `flush()` + `sync_data()` on every `RecordType::Commit`.
  - `EveryRecord`: Flushes + syncs every record.
  - `None`: Relies on OS page cache.
- **Crash Recovery (`recover_segment`)**: On warm restart, scans the latest segment from offset `0`. If an incomplete write or CRC error is encountered at EOF, truncates the file (`set_len`) back to `last_valid_offset`, calls `sync_all()`, seeks to the valid end, and resumes `next_lsn = highest_lsn + 1`.

#### Sequential Reader & Consumer Cursors ([`src/trail/reader.rs`](src/trail/reader.rs))

- `ConsumerCursor`: `{ consumer_id, segment_id, byte_offset, last_applied_lsn, updated_at_secs }` stored atomically via temp-file + `fs::rename` at `{trail_dir}/consumers/{consumer_id}.json`.
- `TrailReader`:
  - `open(trail_dir, consumer_id)`: Resumes from saved cursor or `(segment 1, offset 0, lsn 0)`.
  - `next_record()`: Buffers reads in 32 KiB chunks (64 KiB initial buffer), validates magic + CRC32, advances `byte_offset` and `last_applied_lsn`, automatically transitions to `segment_id + 1` on EOF when the next `.dat` file exists, and returns `Ok(None)` when caught up to the live tip.
  - `commit_cursor()`: Atomically persists the consumer's current cursor.

---

## 4. Runtime Flow & Configuration ([`src/main.rs`](src/main.rs))

Currently configured directly in `main()`:
- **Target MySQL:** `127.0.0.1:3306`, `user = "root"`, `password = "password"`, `server_id = 999`.
- **Startup sequence:**
  1. Opens two `Connection` instances (`conn` for binlog streaming, `meta_conn` for metadata/status queries).
  2. Prints `SHOW BINARY LOGS;`.
  3. Negotiates session variables: `SET @master_binlog_checksum = @@global.binlog_checksum;` and `SET @master_heartbeat_period = 5000000000;`.
  4. Registers replication slave (`COM_REGISTER_SLAVE`).
  5. Loads `checkpoint.json` if present; otherwise queries `meta_conn.get_master_status()`.
  6. Opens `TrailWriter::open("data/trail")`.
  7. Spawns an async demonstration consumer task (`"postgres_target"`) polling `TrailReader` every `500 ms` and committing its cursor after each consumed batch.
  8. Sends `COM_BINLOG_DUMP` and enters `tokio::select!` loop awaiting either `network::read_packet` or `tokio::signal::ctrl_c()`.
  9. On every `TABLE_MAP_EVENT`, fetches column names from `INFORMATION_SCHEMA.COLUMNS` (if uncached) and registers the table in `TransactionAccumulator`.
  10. On every committed `Transaction`, prints summary, appends trail records via `trail_writer.append()`, and saves `checkpoint.json`.

---

## 5. Verification Status (Last Checked: 2026-12-01)

- `cargo clippy --all-targets -- -D warnings`: **Passed** (0 errors, 0 warnings)
- `cargo build`: **Passed**
- `cargo test`: **20 passed, 0 failed**
  - `checkpoint::tests::test_checkpoint_save_and_load`
  - `cdc::tests::test_transaction_begin_and_xid_commit`
  - `cdc::tests::test_transaction_to_trail_records_roundtrip`
  - `protocol::packets::tests::{test_decode_new_decimal_positive, test_decode_new_decimal_negative, test_read_datetime2, test_parse_rotate_event, test_read_string_metadata_lengths}`
  - `trail::crc::tests::test_crc32_standard_vectors`
  - `trail::record::tests::{test_trail_record_encode_decode_roundtrip, test_trail_record_crc_corruption_detection, test_trail_record_torn_write_partial_buffer, test_trail_record_invalid_magic}`
  - `trail::writer::tests::{test_trail_writer_basic_append, test_trail_writer_auto_roll, test_trail_writer_crash_recovery_and_truncation}`
  - `trail::reader::tests::{test_consumer_cursor_save_and_load, test_trail_reader_sequential_read_and_commit, test_trail_reader_multi_segment_transition, test_multiple_independent_consumers}`

---

## 6. Known Gaps & Production Hardening Backlog

To turn the current Stage 4 codebase into a complete production deployment, the following verified gaps and roadmap items remain:

1. **DDL Detection & Schema Versioning (Planned Milestone 5)**
   - `TransactionAccumulator::process_event` currently logs non-`BEGIN`/non-`ROLLBACK` `QUERY_EVENT`s only at `debug` level; `ALTER TABLE` / DDL statements do not yet invalidate cached `table_maps` entries or emit `RecordPayload::Schema` markers into the trail stream.
   - `TrailRecord` payloads rely on column names resolved at capture time; adding explicit schema-epoch metadata protects historical replay across DDL changes.
2. **Trail Retention, Purge & Disk Safety Cap**
   - Old `trail_*.dat` segments are never deleted yet. Production requires tracking the global low-watermark `last_applied_lsn` across all files in `data/trail/consumers/` (analogous to GoldenGate `PURGEOLDEXTRACTS`) plus a `max_trail_disk_bytes` guard to prevent disk exhaustion.
3. **Reader/Writer Synchronization & Sparse Indexing**
   - `TrailReader` in `main.rs` currently polls on a `500 ms` sleep loop instead of waking immediately via `tokio::sync::Notify` / committed-offset tracking, and has no `.idx` sparse index for $O(\log N)$ LSN/timestamp seeks.
   - Because `TrailWriter` writes to the active segment while `TrailReader` tails it, `SyncPolicy::None` or non-commit intermediate writes could expose partially flushed OS buffers unless bounded by a shared committed byte offset (`AtomicU64`) or commit-only visibility.
4. **MySQL Wire Protocol Edge Cases**
   - `MYSQL_TYPE_ENUM`, `MYSQL_TYPE_SET`, `MYSQL_TYPE_BIT`, `MYSQL_TYPE_TIME`, `MYSQL_TYPE_DATETIME`, and `MYSQL_TYPE_NEWDATE` are not yet decoded in `read_cell_value` (nor are `ENUM`/`SET` sub-type bytes split out inside `MYSQL_TYPE_STRING` metadata).
   - `read_time2` currently reads `hour`/`minute`/`second` without handling MySQL's `TIME2` sign bit (`bit 23`) / negative interval inversion.
   - `read_timestamp2` advances past `FSP_BYTES[fsp]` without preserving fractional sub-second microseconds on `RowValue::Timestamp(u32)`.
   - `QueryEvent::is_commit()` exists in `packets.rs` for non-XID engines (e.g., MyISAM) or explicit `COMMIT` `QUERY_EVENT`s, but `TransactionAccumulator::process_event` currently only finalizes transactions on `XID_EVENT`.
   - `RowValue::Deserialize` maps JSON integers to `RowValue::LongLong` and floats to `RowValue::Double` (original narrow integer/decimal/temporal variants are stringified/widened in JSON).
   - `Connection::fetch_column_names` interpolates `schema` and `table` directly into SQL without escaping.
   - `ROTATE_EVENT` updates `current_binlog_file` in memory, but `checkpoint.json` is only persisted on `XID_EVENT` commit (an idle server rotation without subsequent transactions won't update `checkpoint.json` immediately).
5. **Configuration & Operational Polish**
   - Extract hardcoded connection credentials, `server_id`, `checkpoint.json`, and `data/trail` paths into CLI flags / config file (`.toml` or env vars).
   - Add reconnection with exponential backoff on transient MySQL disconnects and stream-level `ERR_PACKET` handling.
   - Clean up unused `RowValue::Unknown(u8)` or unused `rust_out` scratch binary in the repo root.
