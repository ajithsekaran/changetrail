# changetrail: Project Knowledge Base

> **Last verified:** 2026-12-24 against commit `17efd86` (trail format v3 complete)
> **Toolchain:** Rust 2021 edition, stable `rustc`, minimum 1.89
> **License:** MIT OR Apache-2.0

> **Name:** the project was renamed from `mysql-engine` to **changetrail** on 2026-12-22. Learning notes written earlier use the old names: `mysql-engine` → `changetrail` (binary), `cdc-core` → `changetrail-core`, `cdc-trail` → `changetrail-storage`, `cdc-capture` → `changetrail-capture`, and `MYSQL_ENGINE_*` → `CHANGETRAIL_*`.

This document describes the system **as it is now**: what each part does, how data flows, what is guaranteed and what isn't. For *why* things changed, see the learning notes in [`docs/learning/`](learning/); for the trail's byte-level specification, see [`docs/design/trail-format-v3.md`](design/trail-format-v3.md). When code and this document disagree, the code wins; please update this file in the same commit.

---

## 1. What this is

`changetrail` is a change data capture (CDC) engine written in Rust. It connects to MySQL as a replica, reads the row-based binary log directly over the MySQL wire protocol, rebuilds committed transactions, and writes them to **local, append-only, checksummed trail files**. Downstream consumers read the trail at their own pace, each with its own saved cursor.

It is modelled on Oracle GoldenGate's capture → trail → apply split: no Kafka, no ZooKeeper, no external broker.

- **First target use:** MySQL → ClickHouse, for an in-house workload.
- **Later:** more targets, behind a common sink interface.
- **Supported sources:** MySQL 8.0 and later. MySQL 5.7 is out of scope.

### Status

Phase 0 (foundation) and the trail format redesign (v3) are complete. **It is not production-ready yet.** Capture and the trail are crash-safe and verified against a real server, but there is no sink, no initial snapshot, no GTID positioning, no TLS and no connection timeouts; see [§9](#9-known-limitations-and-open-items) and [§10](#10-roadmap).

---

## 2. Quick start

### 2.1 Source server requirements

The engine checks these at startup and refuses to run, explaining what to change, if any is wrong:

| Setting | Required value | Why |
|---|---|---|
| `log_bin` | `ON` | No binlog, nothing to capture |
| `binlog_format` | `ROW` | Only row events carry the changed values |
| `binlog_row_metadata` | `FULL` | Column names, UNSIGNED flags, charsets, ENUM/SET labels and primary keys travel in the binlog. Set it with `SET PERSIST binlog_row_metadata = 'FULL'` |
| `binlog_checksum` | `CRC32` | The event decoders expect a 4-byte CRC32 at the end of each event |
| `binlog_row_value_options` | must not contain `PARTIAL_JSON` | Partial JSON updates are not decoded yet |
| `binlog_row_image` | `FULL` recommended | Other values only produce a warning; updates and deletes then carry partial before-images |

The MySQL user needs `REPLICATION SLAVE`, `REPLICATION CLIENT` and enough read access to run the startup queries.

### 2.2 Run

```sh
cp config/changetrail.example.toml changetrail.toml   # git-ignored
export CHANGETRAIL_SOURCE__PASSWORD='...'              # keep secrets out of files
cargo run -p changetrail -- check-config               # show resolved config (password redacted)
cargo run -p changetrail -- capture                    # stream changes into the trail
cargo run -p changetrail -- trail dump | head          # look at what was captured (JSON lines)
cargo run -p changetrail -- trail verify               # check the trail end to end
RUST_LOG=debug cargo run -p changetrail -- capture     # verbose logging
```

### 2.3 Test

```sh
cargo test --workspace                       # 197 unit tests + 1 doc test, no server needed
CHANGETRAIL_TEST_MYSQL_PASSWORD=password \
  cargo test -p mysql-binlog --test live_mysql -- --ignored   # 3 tests against a real MySQL
```

---

## 3. Architecture

### 3.1 Crates

The project is a Cargo workspace. Each crate is a layer with a dependency boundary the compiler enforces:

```text
changetrail (binary, crates/cli)
 ├─► changetrail-capture ──► mysql-binlog ──► changetrail-core
 │        └────────► changetrail-storage ─────► changetrail-core
 ├─► mysql-binlog
 ├─► changetrail-storage
 └─► changetrail-core
```

| Crate (package) | Folder | Responsibility | Must not depend on |
|---|---|---|---|
| `changetrail-core` | `crates/core` | The source- and target-neutral data model: `RowValue` and its temporal types; `ColumnType` / `TableSchema` | anything else in the workspace |
| `mysql-binlog` | `crates/mysql-binlog` | MySQL wire protocol: framing, handshake and auth, queries, replica registration, binlog event and row decoding, MySQL type → `ColumnType` | trail, capture |
| `changetrail-storage` | `crates/trail` | Trail format v3: codec, frames, segments, writer with recovery, `HEAD` watermark, reader and cursors, typed records, tail state, verification | MySQL code |
| `changetrail-capture` | `crates/capture` | Turns binlog events into committed transactions and DDL; writes them to the trail and resumes from it | — |
| `changetrail` | `crates/cli` | The program: command-line interface, config, startup checks, capture loop, demo consumer, `trail dump` / `trail verify` | — |

Two rules keep this clean:
- **Targets must never depend on `mysql-binlog`.** A future `sink-clickhouse` crate depends only on `changetrail-storage` and `changetrail-core`. The trail carries neutral column types, so a sink never needs MySQL type codes.
- **Each library crate has its own error type** (`MySqlError`, `TrailError`, `CaptureError`). Errors convert upward with `#[from]`, and the binary uses `anyhow`.

All dependency versions are declared once in the root `Cargo.toml` under `[workspace.dependencies]`; crates opt in with `dep.workspace = true`. Every crate is `publish = false` until final crate names are chosen.

### 3.2 Data flow

```text
 data/trail/  ◄── opened FIRST: LOCK taken, recovery run, resume state read (tail.rs)
   │
 MySQL 8.0+  (ROW binlog, binlog_row_metadata=FULL, CRC32)
   │  meta_conn: startup checks, @@server_uuid, SHOW MASTER STATUS (new trail only)
   │  conn: COM_REGISTER_SLAVE, COM_BINLOG_DUMP from the trail's resume position
   ▼
 network::read_packet        reassembles frames into whole packets (≤ 1 GiB)
   ▼
 capture loop (cli/main.rs)  OK / ERR / EOF;  ROTATE → current file;  TABLE_MAP → register
   │                         HEARTBEAT while idle → Position record (≤ every position_interval_secs)
   ▼
 TransactionAccumulator      BEGIN … ROWS … XID or COMMIT  → Transaction (ordered images + schema)
   │                         statement outside a transaction → Ddl
   ▼
 TrailOutput                 one unit per transaction: Begin, [TableSchema], Change…, Commit(next pos)
   ▼
 TrailWriter                 seg_NNNNNNNNNN.ctrl; write_all → fsync → publish in HEAD
                             roll after a unit; new segment starts with SourceInfo + schemas
   ▼
 TrailReader (demo consumer) whole units up to HEAD; cursor in consumers/<id>.cursor
```

---

## 4. `changetrail-core`: the data model

### 4.1 `RowValue`

`RowValue` ([`crates/core/src/value.rs`](../crates/core/src/value.rs)) is the one type every crate agrees on for a column value. It follows three design rules:

1. **Lossless.** Full 64-bit unsigned integers, exact decimals as text, microsecond temporals, text kept separate from bytes, and MySQL zero dates (`0000-00-00`).
2. **Source-neutral.** Variants say what a value *is* (an unsigned integer), not how MySQL encodes it (`TINY`, `INT24`…). Width, precision and scale belong to the column schema.
3. **Self-describing.** In the trail every value starts with a tag byte ([§7.4](#74-value-encoding)); in JSON (`trail dump`) it is tagged as `{"t":"uint","v":200}`.

| Variant | Holds | Notes |
|---|---|---|
| `Null` | — | |
| `Int(i64)` / `UInt(u64)` | integers | Signedness comes from TABLE_MAP metadata |
| `Float(f32)` / `Double(f64)` | floats | Stored as exact IEEE bits |
| `Decimal(String)` | exact decimal | Canonical text such as `"-129.99"`; never rounded |
| `Text(String)` | character data | Decoded from the column's charset |
| `Bytes(Vec<u8>)` | binary data | Raw in the trail; hex in JSON |
| `Date`, `Time`, `DateTime`, `Timestamp` | temporals | Microsecond precision; `Time` is signed (±838:59:59); `Timestamp` is UTC seconds + micros |
| `Year(u16)` | `YEAR` | `0` is the zero year, otherwise 1901–2155 |
| `Enum(String)` | ENUM label | Index 0 ("invalid value") is `""` |
| `Set(Vec<String>)` | SET members | In definition order |
| `Bit(u64)` | `BIT(n)` | Right-aligned |
| `Json(String)` | JSON document | Canonical JSON text, so decimals inside are exact |

### 4.2 Schemas

[`schema.rs`](../crates/core/src/schema.rs): `TableSchema { schema, table, columns, primary_key }`, `ColumnSchema { name, column_type, nullable, visible, source_type }`.

`ColumnType` is the neutral type a target uses: `Int { bytes, unsigned }`, `Float`, `Double`, `Decimal { precision, scale }`, `Text { max_bytes }`, `Bytes { max_bytes, fixed }`, `Date`, `Time { fsp }`, `DateTime { fsp }`, `Timestamp { fsp }`, `Year`, `Enum { labels }`, `Set { labels }`, `Bit { bits }`, `Json`, `Geometry`.

**Rule:** a column's type says exactly which `RowValue` variant its non-NULL values use (`ColumnType::accepts`). So character data in a charset that can't be decoded losslessly is `Bytes`, because its values are. `SourceType { code, meta, collation }` keeps MySQL's raw description for diagnostics only.

---

## 5. `mysql-binlog`: the MySQL protocol

| Module | What it does |
|---|---|
| [`network.rs`](../crates/mysql-binlog/src/network.rs) | Packet framing. A frame is a 3-byte length, a 1-byte sequence ID and up to `0xFFFFFF` bytes. Larger messages are split across frames; a full frame always means "more follows", and an exact multiple ends with an empty frame. `read_packet` reassembles, checks that sequence IDs are consecutive, and caps the total at 1 GiB. `write_packet` splits and flushes. Both work on any `AsyncRead`/`AsyncWrite`. |
| [`connection.rs`](../crates/mysql-binlog/src/connection.rs) | Handshake (protocol v10; an ERR packet instead of the greeting becomes `MySqlError::Server`), auth, `query()` (text result sets), `register_slave()`, `request_binlog_dump()` (file and position only), `get_master_status()` (falls back to `SHOW BINARY LOG STATUS` for 8.4+). |
| [`auth.rs`](../crates/mysql-binlog/src/auth.rs) | `mysql_native_password`, `caching_sha2_password` fast path, and the full path with RSA-OAEP using the server's public key (works without TLS). |
| [`protocol/err.rs`](../crates/mysql-binlog/src/protocol/err.rs) | `ErrPacket { code, sql_state, message }`. Server errors become `MySqlError::Server(ErrPacket)`; branch on `.code`, for example `1236` (binlog no longer available). |
| [`protocol/reader.rs`](../crates/mysql-binlog/src/protocol/reader.rs) | `ByteReader`, a bounds-checked cursor. Every read checks the remaining length and names what it was reading, so a malformed event is an error, never a panic. |
| [`protocol/packets.rs`](../crates/mysql-binlog/src/protocol/packets.rs) | Handshake, length-encoded integers and strings, column definitions, `is_eof_packet`, the binlog event header, and QUERY, ROTATE and XID events. |
| [`protocol/table_map.rs`](../crates/mysql-binlog/src/protocol/table_map.rs) | TABLE_MAP_EVENT including **optional metadata**: column names, signedness, collations, ENUM/SET labels, geometry type, visibility, primary key. `require_full_metadata()` rejects tables logged without `binlog_row_metadata=FULL`. |
| [`protocol/rows.rs`](../crates/mysql-binlog/src/protocol/rows.rs) | WRITE/UPDATE/DELETE_ROWS v2 events and the per-column decoder `read_cell`. Each value is returned **with its column index**, so partial row images (`MINIMAL`/`NOBLOB`) land in the right column. |
| [`protocol/schema.rs`](../crates/mysql-binlog/src/protocol/schema.rs) | TABLE_MAP → `TableSchema` / `ColumnType`, arm for arm with `read_cell`; a test decodes a sample value for every type and checks the mapped type accepts it. |
| [`protocol/json.rs`](../crates/mysql-binlog/src/protocol/json.rs) | Decoder for MySQL's binary JSON format, producing canonical JSON text. |
| [`protocol/charset.rs`](../crates/mysql-binlog/src/protocol/charset.rs) | Collation ID → encoding. `binary` stays as bytes; `utf8mb4`, `utf8mb3` and `ascii` use strict UTF-8; `latin1` is decoded as Windows-1252; anything else stays as raw bytes. |

### 5.1 Binlog event handling

Each binlog packet is `[0x00 status][19-byte header][body][4-byte CRC32]`.

| Event | Code | Handling |
|---|---|---|
| `QUERY_EVENT` | `0x02` | `BEGIN` opens a transaction; `COMMIT` closes it (non-transactional engines such as MyISAM write no XID); `ROLLBACK` discards it. Other statements inside a transaction (e.g. `SAVEPOINT`) are ignored. A statement **outside** a transaction is DDL and becomes a `Ddl` record. |
| `ROTATE_EVENT` | `0x04` | Updates the current binlog file name. |
| `FORMAT_DESCRIPTION_EVENT` | `0x0F` | Ignored. |
| `XID_EVENT` | `0x10` | Commits the current transaction. |
| `TABLE_MAP_EVENT` | `0x13` | Registered by `table_id`; an unchanged map keeps its already-built schema. |
| `WRITE/UPDATE/DELETE_ROWS_EVENT_V2` | `0x1E`/`0x1F`/`0x20` | Decoded with the registered TABLE_MAP into ordered images. A missing TABLE_MAP is an error, never silently skipped. |
| `HEARTBEAT_LOG_EVENT` | `0x1B` | Sent every `heartbeat_interval_secs` while idle. Outside a transaction, when its position differs from the trail's, a `Position` record is written (at most every `position_interval_secs`). |
| `PREVIOUS_GTIDS_LOG_EVENT` and others | — | Ignored. GTIDs are **not** tracked yet. |

### 5.2 Column type → `ColumnType` / `RowValue`

| MySQL type | `ColumnType` | `RowValue` |
|---|---|---|
| TINYINT … BIGINT | `Int { bytes: 1/2/3/4/8, unsigned }` | `Int`, or `UInt` when UNSIGNED |
| FLOAT / DOUBLE | `Float` / `Double` | `Float` / `Double` |
| DECIMAL(p,s) | `Decimal { precision, scale }` | `Decimal` (exact text) |
| YEAR, DATE | `Year`, `Date` | `Year`, `Date` |
| TIME, DATETIME, TIMESTAMP (fsp 0–6), plus pre-5.6 formats | `Time`/`DateTime`/`Timestamp { fsp }` | same names, microseconds; negative TIME supported |
| CHAR, VARCHAR, TEXT family (utf8/latin1) | `Text { max_bytes }` | `Text` |
| BINARY, VARBINARY, BLOB family, or text in another charset | `Bytes { max_bytes, fixed }` | `Bytes`; BINARY(n) gets its `0x00` padding back |
| ENUM / SET | `Enum` / `Set { labels }` | `Enum` / `Set` |
| BIT(1–64) | `Bit { bits }` | `Bit` |
| JSON | `Json` | `Json` |
| GEOMETRY (and subtypes) | `Geometry` | `Bytes` (MySQL's internal geometry bytes) |

Any other type code is an error that stops capture, rather than being skipped and throwing off every value after it.

---

## 6. `changetrail-capture`: transactions and the trail

**`TransactionAccumulator`** ([`cdc.rs`](../crates/capture/src/cdc.rs)) keeps the open transaction and a map from `table_id` to its TABLE_MAP and built `TableSchema` (an `Arc`, shared by every change of that table).
- ROWS events add `CapturedChange { table, change: RowChange::{Insert, Update, Delete} }`. Images are `Vec<Option<RowValue>>` in column order; `None` means the column isn't in the image.
- `process_event` returns `CaptureEvent::Transaction(Transaction { xid, start_pos, commit_pos, timestamp, changes })` at XID or `COMMIT` (`xid` is `None` for the latter), or `CaptureEvent::Ddl { schema, query, next_pos }`.

**`TrailOutput`** ([`output.rs`](../crates/capture/src/output.rs)) owns the `TrailWriter` and the state needed to write:
- `open` opens the trail (lock + recovery) and reads its tail: `SourceInfo`, the resume position, the current schemas and the highest `table_ref`.
- `start` writes `SourceInfo` for a new trail.
- `write_transaction` writes one unit: `Begin`, a `TableSchema` for every table whose schema is new or changed (new `table_ref`), the `Change`s, and `Commit` with the position after it. Schemas are compared by value, so they survive restarts.
- `write_ddl`, `write_position` write single-record units.
- After any failed write it refuses further writes until a restart rebuilds the state from the trail.

**`CaptureError`** variants: `MySql`, `Trail`, `Inconsistent` (for example a ROWS event with no TABLE_MAP).

---

## 7. `changetrail-storage`: trail format v3

The full specification, with the reasoning behind each decision, is [`docs/design/trail-format-v3.md`](design/trail-format-v3.md). This is the working summary.

### 7.1 Files

```text
<trail dir>/
├── LOCK                     exclusive OS file lock held by the writer (released on any exit)
├── HEAD                     durable watermark: 2 alternating 64-byte slots, each with a CRC32C
├── seg_0000000001.ctrl      64-byte header + frames
└── consumers/<id>.cursor    64-byte cursor (trail id, segment, offset, LSN, CRC32C)
```

- **Segment header:** magic `CHGTRAIL`, format version 3, trail id (random UUID shared by every file of the trail), segment id, first LSN, creation time, CRC32C.
- **Frame:** `[body length u32][record type u8][flags u8][reserved u16][LSN u64][body][CRC32C]`, little-endian. Flag bit 0, `END_OF_UNIT`, marks the last frame of an atomic unit. Bodies may be up to 1 GiB + 1 MiB.
- **Units:** a transaction (`Begin`, `TableSchema`*, `Change`…, `Commit`), a `Position`, a `Ddl`, or a segment preamble (`SourceInfo`, `TableSchema`…).

### 7.2 Records

| Type | Record | Meaning |
|---|---|---|
| `0x01` | `SourceInfo` | Server UUID, version, start position; first unit of a trail and first record of every later segment |
| `0x02` | `TableSchema` | A schema under a `table_ref`; written before the first change that uses it |
| `0x03` | `Begin` | XID, GTID (reserved), commit time (µs), number of changes, start position |
| `0x04` | `Change` | Insert / update / delete, `table_ref`, before and/or after image (presence bitmap + values) |
| `0x05` | `Commit` | XID, GTID (reserved), **position to resume from** |
| `0x06` | `Position` | Progress without a transaction (idle source) |
| `0x07` | `Ddl` | Schema, statement, position after it (recorded, not yet acted on) |

Typed form: `RecordBody` ([`record.rs`](../crates/trail/src/record.rs)). Unknown types, flags or tags are `TrailError::Incompatible`, never treated as corruption.

### 7.3 Writer

[`writer.rs`](../crates/trail/src/writer.rs):
- **Appends whole units:** encode in memory, one `write_all`, fsync (`sync_policy = "on_commit"`), then publish in `HEAD`. A dropped `UnitBuilder` writes nothing. An LSN is assigned only once a record has encoded.
- **Segments roll after a unit** once the segment has reached `max_segment_size_mb` (default 128), so a segment can exceed it by one unit. Each new segment starts with the preamble the caller set.
- **Recovery** scans the newest segment (in 64 KiB chunks) and cuts everything after the last complete unit, **but only after `HEAD`**: torn writes, file-system garbage and unfinished transactions. Damage inside `HEAD`, a `HEAD` ahead of the data, a wrong LSN, a missing middle segment or a segment of another trail stop the writer and change nothing. A newest segment whose header never reached disk is removed if `HEAD` never pointed into it. A directory holding a CDC2 trail is refused.
- **After a failed write, fsync or `HEAD` update** the writer refuses all further writes until restart.
- **Durability helpers:** new segments fsync the file and its directory; small files use `write_atomic` (temp file, fsync, rename, directory fsync).

### 7.4 Value encoding

Each value is a tag byte and a payload: `Null` 0, `Int` 1 (i64), `UInt` 2 (u64), `Float` 3, `Double` 4 (IEEE bits), `Decimal` 5, `Text` 6, `Bytes` 7 (length-prefixed, raw), `Date` 8, `Time` 9, `DateTime` 10, `Timestamp` 11, `Year` 12, `Enum` 13, `Set` 14, `Bit` 15, `Json` 16. Lengths and counts are shortest-form LEB128 varints and are checked against the remaining input before anything is allocated. See [`codec.rs`](../crates/trail/src/codec.rs).

### 7.5 Reader and cursors

[`reader.rs`](../crates/trail/src/reader.rs):
- `TrailReader::open(dir, consumer_id)` resumes from the consumer's cursor (or the oldest segment), after checking the cursor's trail id and that a unit with the cursor's LSN ends exactly at its offset. Consumer ids are `[A-Za-z0-9_-]{1,64}` because they name a file.
- `next_unit()` returns whole units and **never reads past `HEAD`**; inside it, an incomplete frame is an error, never a wait. `Ok(None)` means caught up.
- `commit(&unit)` saves the cursor at the end of that unit (any returned unit not behind the cursor, so batching works).
- `for_each_record_before_position` replays the current segment up to the cursor, to rebuild schemas from its preamble.
- `open_from_start(dir)` is a cursor-less, read-only reader for tools.

[`tail.rs`](../crates/trail/src/tail.rs) reads the resume state for capture; [`verify.rs`](../crates/trail/src/verify.rs) checks a whole trail ([§8.1](#81-commands-and-configuration)).

**`TrailError`** variants: `Io`, `Corrupt`, `Incompatible`, `Storage`, `Locked`.

---

## 8. `changetrail`: the program

### 8.1 Commands and configuration

```text
changetrail [-c <file>] capture                     run the capture pipeline
changetrail [-c <file>] check-config                validate config and print it (secrets redacted)
changetrail trail dump   [--dir D] [--from-lsn N] [--limit N]
                                                    every durable record as JSON lines (read-only)
changetrail trail verify [--dir D]                  check storage, records, meaning and cursors;
                                                    exit 1 on problems (read-only, safe while capturing)
```

The `trail` commands need only a directory: with `--dir` no configuration is loaded; otherwise `trail.dir` comes from the config.

Settings are resolved in layers: **built-in defaults < TOML file < `CHANGETRAIL_*` environment variables**. Nested keys use a double underscore, for example `CHANGETRAIL_SOURCE__PASSWORD`. The config file is chosen with `-c` or `CHANGETRAIL_CONFIG`, defaulting to `changetrail.toml`. Unknown keys are rejected. The password is a `Secret`, which prints as `***`. See [`config/changetrail.example.toml`](../config/changetrail.example.toml).

| Section | Keys (default) |
|---|---|
| `[source]` | `host` (127.0.0.1), `port` (3306), `user` (**required**), `password` (empty), `server_id` (**required**, must be non-zero and unique among replicas) |
| `[capture]` | `start_position` ("current", or `{ file, pos }`; for a **new** trail only), `heartbeat_interval_secs` (5), `position_interval_secs` (10) |
| `[trail]` | `dir` (data/trail), `max_segment_size_mb` (128), `sync_policy` (`on_commit` or `none`) |
| `[log]` | `filter` (info); `RUST_LOG` takes precedence |
| `[demo_consumer]` | `enabled` (true), `consumer_id` (demo), `poll_interval_ms` (500) |

### 8.2 Startup sequence (`capture`)

1. Refuse to start if a `checkpoint.json` from an older version is in the working directory.
2. Open the trail: take `LOCK`, run recovery, read the tail state. A second capture on the same trail fails here, before touching MySQL.
3. Open two connections, `conn` (binlog stream) and `meta_conn` (queries); validate the source settings ([§2.1](#21-source-server-requirements)); read `@@server_uuid` and `@@version`.
4. Choose the start:
   - **existing trail:** refuse if `@@server_uuid` differs from the trail's `SourceInfo`, or if `start_position` names a position other than where the trail started; resume from the trail's last `Commit` / `Position` / `Ddl`;
   - **new trail:** `start_position`, or `SHOW MASTER STATUS` for `"current"`; write `SourceInfo`.
5. Set `@master_binlog_checksum` and `@master_heartbeat_period`, register as a replica, spawn the demo consumer if enabled.
6. Send `COM_BINLOG_DUMP` and loop, one event at a time.

### 8.3 Failure and shutdown behaviour

The engine **fails loudly**. Any of these stops it with a non-zero exit status and an error chain:
- an ERR, EOF, empty or unknown packet on the binlog stream (for example `ERROR 1236` when the resume position points at a purged binlog)
- a decode error, or a ROWS event without its TABLE_MAP
- a trail write error (the writer then refuses further writes)
- a demo consumer failure, whether an error, a panic or an unexpected exit
- any of the refusals in [§8.2](#82-startup-sequence-capture)

**SIGINT (Ctrl+C) and SIGTERM** trigger a clean shutdown with exit status 0. The listeners are registered once, so a signal that arrives while a large transaction is being processed is handled as soon as that event finishes. An unfinished transaction is simply not written; it is captured again on restart.

The **demo consumer** logs each change with column names and commits its cursor after each batch. It stands in for the planned `apply` command and real sinks.

### 8.4 Delivery guarantees

- **Ordering:** trail order is binlog commit order; each transaction is one contiguous unit with consecutive LSNs.
- **Capture → trail: exactly once.** A transaction and its resume position become durable in one fsync, so after any crash capture resumes right after the last transaction in the trail: nothing is lost and nothing is duplicated (verified with `kill -9` during a 2,000-row transaction).
- **Trail → consumer: at least once.** Consumers only see durable, complete units. A unit applied but not yet committed in the cursor is delivered again after a restart, so sinks must be idempotent (the planned ClickHouse sink will use `ReplacingMergeTree` with a version derived from the source position).
- **Durability:** with `on_commit`, a transaction is on disk before it is visible to readers. With `none`, a power loss can lose units readers already saw.

---

## 9. Known limitations and open items

Each bug found is fixed under the project's fix-every-bug rule. These are the known, scheduled gaps.

| Area | Issue | Plan |
|---|---|---|
| Position | File and position only; no GTID tracking or `COM_BINLOG_DUMP_GTID` (the trail already has GTID fields) | Phase 1: support both modes |
| Connection | **No timeouts.** Connecting, the handshake and binlog reads wait forever, so a peer that accepts TCP but never answers hangs the engine silently. Seen 2026-12-22 when another local program held the configured port | Phase 1: connect and handshake timeouts; treat the binlog stream as dead if nothing (not even a heartbeat) arrives within about 2 × `heartbeat_interval_secs` |
| Connection | No TLS, no reconnect or backoff (a supervisor restart is the reconnect today) | Phase 1 / operations milestone |
| Source settings | `binlog_checksum=NONE` and `PARTIAL_JSON` are rejected instead of supported; event CRCs are not verified | Phase 1 |
| Transactions | A whole transaction is held in memory until its commit, and readers return whole units | Spill large transactions to disk; streaming units in the reader |
| DDL | Recorded in the trail but not acted on; a schema change is noticed when the next row arrives | DDL milestone |
| Trail | No retention: segments are never deleted | Operations milestone (delete segments every consumer has passed) |
| Trail | With `sync_policy = "none"`, `HEAD` can run ahead of the disk; a power loss may need manual repair | Documented; `none` is for tests and benchmarks |
| Trail | The segment preamble repeats every schema ever captured | An index file if table counts make it matter |
| Charsets | Charsets other than utf8/latin1/binary arrive as `Bytes` (the column type says so, and the collation is in the schema) | Decoders as needed |
| Product | No ClickHouse sink, no `apply` command, no initial snapshot, no metrics | Roadmap |

---

## 10. Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0. Foundation | Workspace, license, config and CLI, CI, failure handling, framing, type fidelity | **Done** |
| — Trail format v3 | Binary format, crash-safe units, `HEAD` watermark, trail as checkpoint, schemas in the trail, dump/verify | **Done** (see [learning note 03](learning/03-trail-format-v3.md)) |
| 1. Correct capture | GTID and file/position positioning, checksum detection and verification, TLS, timeouts and reconnect | Next |
| 2. ClickHouse sink | `Sink` trait, `apply` command, ClickHouse over HTTP with RowBinary, `ReplacingMergeTree(_version, _is_deleted)`, batching, retry-safe inserts | Planned |
| 3. Initial snapshot | Consistent snapshot plus a recorded binlog/GTID position, then stream; later a non-locking chunked snapshot | Planned (required before real use) |
| 4. DDL | Act on DDL: propagate schema changes to targets | Planned |
| 5. Operations | Metrics, health endpoint, reconnect, trail retention, large-transaction spill, Docker image | Planned |
| 6. Scale and more targets | Benchmarks, profiling, group commit, more sinks | Planned |

---

## 11. Engineering conventions

- **Every bug found is fixed**, even when that needs a redesign. Notable investigations get a `docs/learning/NN-topic.md` note describing the starting point, the evidence and the fix.
- **Verify against a real server.** Protocol fixes are reproduced failing before the change and passing after it (`crates/mysql-binlog/tests/live_mysql.rs`). Run `cargo build` before testing the binary, since `cargo test` and `cargo clippy` don't rebuild it.
- **Check that tests can fail.** For important tests, break the code on purpose once and watch the test fail.
- **File formats are specified in bytes,** in the design document, and pinned by byte-exact tests; Rust types never define what is on disk.
- **Errors:** typed per crate with `thiserror`, `anyhow` in the binary. Never index into data that came from the network or disk without a bounds check; check lengths before allocating; never swallow an error variant (`while let Ok(Some(..))`).
- **No blanket `#![allow(...)]`.** A narrow `#[allow]` needs a comment explaining why.
- **CI** ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs `cargo fmt --check`, clippy, tests and rustdoc, all with `-D warnings` and `--locked`.
- **Commits:** one logical step per commit, an imperative subject line, and a body that explains why.

## 12. Repository map

```text
.github/workflows/ci.yml          CI
config/changetrail.example.toml   annotated example config
crates/core/                      changetrail-core (RowValue, ColumnType, TableSchema)
crates/mysql-binlog/              protocol; tests/live_mysql.rs = live server tests
crates/trail/                     changetrail-storage (trail format v3)
crates/capture/                   changetrail-capture (accumulator, TrailOutput)
crates/cli/                       changetrail binary (main.rs, config.rs, trail_cmd.rs)
README.md                         project front page (GitHub)
docs/PROJECT_KNOWLEDGE_BASE.md    this file
docs/design/                      design documents (trail-format-v3.md)
docs/learning/                    design history and investigations
```

Runtime files (git-ignored): `changetrail.toml`, `data/`.
