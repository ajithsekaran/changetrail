# changetrail: Project Knowledge Base

> **Last verified:** 2026-12-04 against commit `c020fd4` (end of Phase 0)
> **Toolchain:** Rust 2021 edition, stable `rustc`
> **License:** MIT OR Apache-2.0

> **Name:** the project was renamed from `mysql-engine` to **changetrail** on 2026-12-22. Learning notes written earlier use the old names: `mysql-engine` → `changetrail` (binary), `cdc-core` → `changetrail-core`, `cdc-trail` → `changetrail-storage`, `cdc-capture` → `changetrail-capture`, and `MYSQL_ENGINE_*` → `CHANGETRAIL_*`.

This document describes the system **as it is now**: what each part does, how data flows, what is guaranteed and what isn't. For *why* things changed, see the learning notes in [`docs/learning/`](learning/). When code and this document disagree, the code wins; please update this file in the same commit.

---

## 1. What this is

`changetrail` is a change data capture (CDC) engine written in Rust. It connects to MySQL as a replica, reads the row-based binary log directly over the MySQL wire protocol, rebuilds committed transactions, and writes them to **local, append-only, checksummed trail files**. Downstream consumers read the trail at their own pace, each with its own saved cursor.

It is modelled on Oracle GoldenGate's capture → trail → apply split: no Kafka, no ZooKeeper, no external broker.

- **First target use:** MySQL → ClickHouse, for an in-house workload.
- **Later:** more targets, behind a common sink interface.
- **Supported sources:** MySQL 8.0 and later. MySQL 5.7 is out of scope.

### Status

Phase 0 (foundation) is complete. **It is not production-ready yet.** It captures and stores changes correctly for the supported types, but it has no sink, no initial snapshot, no GTID positioning and no DDL handling, and it has the trail-format limits listed in [§9](#9-known-limitations-and-open-items). See [§10](#10-roadmap) for what comes next.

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
RUST_LOG=debug cargo run -p changetrail -- capture     # verbose logging
```

### 2.3 Test

```sh
cargo test --workspace                       # 74 unit tests, no server needed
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
 └─► changetrail-storage
```

| Crate (package) | Folder | Responsibility | Must not depend on |
|---|---|---|---|
| `changetrail-core` | `crates/core` | The source- and target-neutral data model (`RowValue` and its temporal types) | anything else in the workspace |
| `mysql-binlog` | `crates/mysql-binlog` | MySQL wire protocol: framing, handshake and auth, queries, replica registration, binlog event and row decoding | trail, capture |
| `changetrail-storage` | `crates/trail` | Trail storage: record format, segment writer, reader, consumer cursors | MySQL code |
| `changetrail-capture` | `crates/capture` | Turns binlog events into committed transactions, maps them to trail records, checkpoints progress | — |
| `changetrail` | `crates/cli` | The program: command-line interface, config, startup checks, capture loop, demo consumer | — |

Two rules keep this clean:
- **Targets must never depend on `mysql-binlog`.** A future `sink-clickhouse` crate depends only on `changetrail-storage` and `changetrail-core`. That keeps every target independent of the source database.
- **Each library crate has its own error type** (`MySqlError`, `TrailError`, `CaptureError`). Errors convert upward with `#[from]`, and the binary uses `anyhow`.

All dependency versions are declared once in the root `Cargo.toml` under `[workspace.dependencies]`; crates opt in with `dep.workspace = true`. Every crate is `publish = false` until final crate names are chosen.

### 3.2 Data flow

```text
 MySQL 8.0+  (ROW binlog, binlog_row_metadata=FULL, CRC32)
   │  conn: COM_REGISTER_SLAVE, COM_BINLOG_DUMP  ─ one binlog event per packet
   │  meta_conn: startup checks, SHOW MASTER STATUS
   ▼
 network::read_packet        reassembles frames into whole packets (≤ 1 GiB)
   ▼
 capture loop (cli/main.rs)  classifies the packet: OK / ERR / EOF
   │                         ROTATE → current binlog file
   │                         TABLE_MAP → TableMapEvent (names, types, charsets, PK)
   ▼
 TransactionAccumulator      BEGIN … ROWS (decoded with the TABLE_MAP) … XID
   │  Transaction
   ▼
 to_trail_records            [Begin, Change…, Commit]
   ├──► TrailWriter          data/trail/trail_NNNNNN.dat, fsync on Commit
   └──► CheckpointManager    checkpoint.json (binlog file + position), atomic rename
                ▼
 TrailReader (demo consumer) per-consumer cursor in data/trail/consumers/<id>.json
```

---

## 4. `changetrail-core`: the value model

`RowValue` ([`crates/core/src/value.rs`](../crates/core/src/value.rs)) is the one type every crate agrees on for a column value. It follows three design rules:

1. **Lossless.** Full 64-bit unsigned integers, exact decimals as text, microsecond temporals, text kept separate from bytes, and MySQL zero dates (`0000-00-00`).
2. **Source-neutral.** Variants say what a value *is* (an unsigned integer), not how MySQL encodes it (`TINY`, `INT24`…). Width, precision and scale belong to the column schema.
3. **Self-describing when serialized.** Values are written with a tag, for example `{"t":"uint","v":200}`, so reading the trail back reproduces the exact variant.

| Variant | Holds | Notes |
|---|---|---|
| `Null` | — | |
| `Int(i64)` / `UInt(u64)` | integers | Signedness comes from TABLE_MAP metadata |
| `Float(f32)` / `Double(f64)` | floats | |
| `Decimal(String)` | exact decimal | Canonical text such as `"-129.99"`; never rounded |
| `Text(String)` | character data | Decoded from the column's charset |
| `Bytes(Vec<u8>)` | binary data | Serialized as hex (see [§9](#9-known-limitations-and-open-items)) |
| `Date`, `Time`, `DateTime`, `Timestamp` | temporals | Microsecond precision; `Time` is signed (±838:59:59); `Timestamp` is UTC seconds + micros |
| `Year(u16)` | `YEAR` | `0` is the zero year, otherwise 1901–2155 |
| `Enum(String)` | ENUM label | Index 0 ("invalid value") is `""` |
| `Set(Vec<String>)` | SET members | In definition order |
| `Bit(u64)` | `BIT(n)` | Right-aligned |
| `Json(String)` | JSON document | Canonical JSON text, so decimals inside are exact |

---

## 5. `mysql-binlog`: the MySQL protocol

| Module | What it does |
|---|---|
| [`network.rs`](../crates/mysql-binlog/src/network.rs) | Packet framing. A frame is a 3-byte length, a 1-byte sequence ID and up to `0xFFFFFF` bytes. Larger messages are split across frames; a full frame always means "more follows", and an exact multiple ends with an empty frame. `read_packet` reassembles, checks that sequence IDs are consecutive, and caps the total at 1 GiB. `write_packet` splits and flushes. Both work on any `AsyncRead`/`AsyncWrite`. |
| [`connection.rs`](../crates/mysql-binlog/src/connection.rs) | Handshake (protocol v10), auth, `query()` (text result sets), `register_slave()`, `request_binlog_dump()` (file and position only), `get_master_status()` (falls back to `SHOW BINARY LOG STATUS` for 8.4+). |
| [`auth.rs`](../crates/mysql-binlog/src/auth.rs) | `mysql_native_password`, `caching_sha2_password` fast path, and the full path with RSA-OAEP using the server's public key (works without TLS). |
| [`protocol/err.rs`](../crates/mysql-binlog/src/protocol/err.rs) | `ErrPacket { code, sql_state, message }`. Server errors become `MySqlError::Server(ErrPacket)`; branch on `.code`, for example `1236` (binlog no longer available). |
| [`protocol/reader.rs`](../crates/mysql-binlog/src/protocol/reader.rs) | `ByteReader`, a bounds-checked cursor. Every read checks the remaining length and names what it was reading, so a malformed event is an error, never a panic. |
| [`protocol/packets.rs`](../crates/mysql-binlog/src/protocol/packets.rs) | Handshake, length-encoded integers and strings, column definitions, `is_eof_packet`, the binlog event header, and QUERY, ROTATE and XID events. |
| [`protocol/table_map.rs`](../crates/mysql-binlog/src/protocol/table_map.rs) | TABLE_MAP_EVENT including **optional metadata**: column names, signedness, collations, ENUM/SET labels, geometry type, visibility, primary key. `require_full_metadata()` rejects tables logged without `binlog_row_metadata=FULL`. |
| [`protocol/rows.rs`](../crates/mysql-binlog/src/protocol/rows.rs) | WRITE/UPDATE/DELETE_ROWS v2 events and the per-column decoder `read_cell`. Each value is returned **with its column index**, so partial row images (`MINIMAL`/`NOBLOB`) keep the right names. |
| [`protocol/json.rs`](../crates/mysql-binlog/src/protocol/json.rs) | Decoder for MySQL's binary JSON format, producing canonical JSON text. |
| [`protocol/charset.rs`](../crates/mysql-binlog/src/protocol/charset.rs) | Collation ID → encoding. `binary` stays as bytes; `utf8mb4`, `utf8mb3` and `ascii` use strict UTF-8; `latin1` is decoded as Windows-1252; anything else stays as raw bytes. |

### 5.1 Binlog event handling

Each binlog packet is `[0x00 status][19-byte header][body][4-byte CRC32]`.

| Event | Code | Handling |
|---|---|---|
| `QUERY_EVENT` | `0x02` | `BEGIN` starts a transaction and `ROLLBACK` discards it. Anything else, including **DDL**, is only logged at debug level. |
| `ROTATE_EVENT` | `0x04` | Updates the current binlog file name. |
| `FORMAT_DESCRIPTION_EVENT` | `0x0F` | Logged. |
| `XID_EVENT` | `0x10` | Commits the current transaction. |
| `TABLE_MAP_EVENT` | `0x13` | Parsed and registered by `table_id`. |
| `WRITE/UPDATE/DELETE_ROWS_EVENT_V2` | `0x1E`/`0x1F`/`0x20` | Decoded with the registered TABLE_MAP. A missing TABLE_MAP is an error, never silently skipped. |
| `HEARTBEAT_LOG_EVENT` | `0x1B` | Logged at debug level (sent every `heartbeat_interval_secs` while the binlog is idle). |
| `PREVIOUS_GTIDS_LOG_EVENT` | `0x23` | Logged at debug level. GTIDs are **not** tracked yet. |
| other | — | Logged at debug level and ignored. |

### 5.2 Column type → `RowValue`

| MySQL type | `RowValue` |
|---|---|
| TINYINT, SMALLINT, MEDIUMINT, INT, BIGINT | `Int`, or `UInt` when UNSIGNED |
| FLOAT / DOUBLE | `Float` / `Double` |
| DECIMAL | `Decimal` (exact text) |
| YEAR | `Year` |
| DATE | `Date` |
| TIME, DATETIME, TIMESTAMP (fsp 0–6), plus the pre-5.6 v1 formats | `Time`, `DateTime`, `Timestamp` with microseconds; negative TIME supported |
| CHAR, VARCHAR, TEXT family | `Text`, or `Bytes` for an undecodable charset |
| BINARY, VARBINARY, BLOB family | `Bytes`; BINARY(n) gets its `0x00` padding back |
| ENUM / SET | `Enum` / `Set` (labels from TABLE_MAP metadata) |
| BIT(1–64) | `Bit` |
| JSON | `Json` |
| GEOMETRY (and subtypes) | `Bytes` (MySQL's internal geometry bytes) |

Any other type code is an error that stops capture, rather than being skipped and throwing off every value after it.

---

## 6. `changetrail-capture`: transactions and checkpoints

**`TransactionAccumulator`** ([`cdc.rs`](../crates/capture/src/cdc.rs)) keeps the open transaction and a map from `table_id` to `TableMapEvent`.
- `BEGIN` opens a transaction. A second `BEGIN` while one is open logs a warning and drops the earlier changes.
- ROWS events add `RowChange::{Insert, Update, Delete}` entries, each holding `(column name, RowValue)` pairs. If no `BEGIN` was seen, a transaction is opened implicitly.
- `XID` returns the committed `Transaction { xid, start_pos, commit_pos, timestamp, changes }`.
- `Transaction::to_trail_records()` produces `[Begin, Change…, Commit]`. The Begin and Change records carry the start position; the Commit record carries the commit position.

**Checkpoints** ([`checkpoint.rs`](../crates/capture/src/checkpoint.rs)) record `{ binlog_file, binlog_pos, xid, server_id, updated_at_secs }` in `checkpoint.json`. Each save writes a temporary file, flushes it and renames it over the old one (an atomic replace). On startup the engine resumes from the checkpoint, or starts from `SHOW MASTER STATUS` if there is none.

**`CaptureError`** has four variants: `MySql`, `Trail`, `Inconsistent` (for example a ROWS event with no TABLE_MAP) and `Checkpoint`.

---

## 7. `changetrail-storage`: the trail storage engine

### 7.1 Record format (version `CDC2`)

```text
Offset   Size   Field         Encoding
0        4      Magic         "CDC2"   (format version; "CDC1" is recognised and refused)
4        4      Total length  u32 LE   (header + payload + CRC)
8        8      LSN           u64 LE   (1-based, monotonic)
16       8      Timestamp     u64 LE   (epoch ms, from the binlog event)
24       1      Record type   0x01 Begin, 0x02 Change, 0x03 Commit, 0x04 Heartbeat, 0x05 Schema
25       3      Reserved      0x00
28       N      Payload       JSON (RecordPayload, tagged; RowValues tagged as in §4)
28+N     4      CRC32         u32 LE, IEEE 802.3, over bytes 0 .. 28+N
```

- Records are 32 bytes at minimum and **64 MiB at most** (`MAX_RECORD_SIZE`).
- `RecordPayload::Change` holds `op` (`c`/`u`/`d`), `schema`, `table`, source coordinates, and `before`/`after` maps from column name to `RowValue`.
- Only Begin, Change and Commit records are written today. Heartbeat and Schema are defined but unused.

### 7.2 Writer

- Segments are named `trail_000001.dat`, `trail_000002.dat` and so on. A new segment starts when the next record would push the current one past `max_segment_size_mb` (default 128) and the current one isn't empty.
- **Sync policy:** `on_commit` (default) fsyncs at each Commit record, and `none` leaves flushing to the OS. (`every_record` was removed with the v3 design: a whole transaction is the unit of recovery, so an fsync partway through one protects nothing.)
- **Recovery on startup:** scans the newest segment.
  - A torn or corrupt record is truncated away, and appending resumes at the next LSN.
  - Data in an **incompatible format** (valid CRC but an unknown version or payload) is never truncated: startup fails with `TrailError::Incompatible` instead.

### 7.3 Reader and cursors

- Each consumer stores `{ consumer_id, segment_id, byte_offset, last_applied_lsn, updated_at_secs }` in `<trail_dir>/consumers/<id>.json`, saved with the same atomic rename.
- `next_record()` returns:
  - `Ok(Some(record))`: the next record.
  - `Ok(None)`: the reader has caught up with the writer.
  - `Err`: corruption or an I/O failure.

  It moves to the next segment automatically when that segment exists.
- `commit_cursor()` saves the cursor.

**`TrailError`** variants: `Io`, `Corrupt`, `Incompatible`, `Storage`.

---

## 8. `changetrail`: the program

### 8.1 Commands and configuration

```text
changetrail [-c <file>] capture        run the capture pipeline
changetrail [-c <file>] check-config   validate config and print it (secrets redacted)
```

Settings are resolved in layers: **built-in defaults < TOML file < `CHANGETRAIL_*` environment variables**. Nested keys use a double underscore, for example `CHANGETRAIL_SOURCE__PASSWORD`. The config file is chosen with `-c` or `CHANGETRAIL_CONFIG`, defaulting to `changetrail.toml`. Unknown keys are rejected. The password is a `Secret`, which prints as `***`. See [`config/changetrail.example.toml`](../config/changetrail.example.toml).

| Section | Keys (default) |
|---|---|
| `[source]` | `host` (127.0.0.1), `port` (3306), `user` (**required**), `password` (empty), `server_id` (**required**, must be non-zero and unique among replicas) |
| `[capture]` | `checkpoint_file` (checkpoint.json), `heartbeat_interval_secs` (5) |
| `[trail]` | `dir` (data/trail), `max_segment_size_mb` (128), `sync_policy` (on_commit) |
| `[log]` | `filter` (info); `RUST_LOG` takes precedence |
| `[demo_consumer]` | `enabled` (true), `consumer_id` (postgres_target), `poll_interval_ms` (500) |

### 8.2 Startup sequence (`capture`)

1. Open two connections: `conn` for the binlog stream and `meta_conn` for queries.
2. Validate the source settings ([§2.1](#21-source-server-requirements)).
3. Log `SHOW BINARY LOGS`, then set `@master_binlog_checksum` and `@master_heartbeat_period`.
4. Register as a replica (`COM_REGISTER_SLAVE`).
5. Choose the start position: the checkpoint, or `SHOW MASTER STATUS` if there is none.
6. Open the trail writer, which runs recovery. Spawn the demo consumer if it's enabled.
7. Send `COM_BINLOG_DUMP` and loop, processing one event at a time.

### 8.3 Failure and shutdown behaviour

The engine **fails loudly**. Any of these stops it with a non-zero exit status and an error chain:
- an ERR, EOF, empty or unknown packet on the binlog stream (for example `ERROR 1236` when the checkpoint points at a purged binlog)
- a decode error
- a trail write error
- a demo consumer failure, whether an error, a panic or an unexpected exit

**SIGINT (Ctrl+C) and SIGTERM** trigger a clean shutdown with exit status 0. The listeners are registered once, so a signal that arrives while a large transaction is being processed is handled as soon as that event finishes.

The **demo consumer** only logs each record. It stands in for the planned `apply` command and real sinks.

### 8.4 Delivery guarantees today

- **Ordering:** trail order is binlog commit order, and each transaction appears as `Begin … Commit` with consecutive LSNs.
- **At least once, with known gaps:**
  - The trail is written *before* the checkpoint, so a crash between the two re-captures the last transaction, which then appears in the trail twice.
  - A crash in the middle of a transaction can leave an unfinished `Begin`/`Change` sequence in the trail, followed by the full copy after restart.
  - Consumers must treat the Commit record as the unit of visibility. Making the trail the single source of truth for position is planned.
- **Durability:** with `on_commit`, a transaction is on disk once its Commit record is written. Checkpoint save failures are only logged as warnings.

---

## 9. Known limitations and open items

Each bug found is fixed under the project's fix-every-bug rule. The ones below are confirmed and scheduled.

| Area | Issue | Plan |
|---|---|---|
| Trail format | **A single value over about 32 MiB stops capture.** Payloads are JSON with bytes as hex (about 2× expansion), and records are capped at 64 MiB. Confirmed live with a 40 MiB `LONGBLOB` | Binary payload encoding; split oversized values across records |
| Trail format | An oversized record makes its segment exceed `max_segment_size_mb` | Same redesign |
| Trail format | Change records use `HashMap`, so column order is lost on disk | Ordered rows plus schema records |
| Trail format | Column schema (type, precision, fsp, charset, primary key) is not in the trail | Schema records |
| Trail recovery | A CRC mismatch in the *middle* of a segment truncates everything after it, not just a torn tail | Trail hardening |
| Position | File and position only; no GTID tracking or `COM_BINLOG_DUMP_GTID` | Phase 1: support both modes |
| Position | Trail and checkpoint are separate (duplicates after a crash; [§8.4](#84-delivery-guarantees-today)) | Trail as the single source of truth |
| Transactions | Large transactions are held fully in memory until XID | Write changes to the trail as they arrive |
| Transactions | A `COMMIT` query event (for non-transactional engines) does not end a transaction | Phase 1 |
| DDL | DDL is only logged; nothing goes into the trail and cached TABLE_MAPs aren't refreshed | DDL milestone |
| Source settings | `binlog_checksum=NONE` and `PARTIAL_JSON` are rejected instead of supported; event CRCs are not verified | Phase 1 |
| Charsets | Charsets other than utf8/latin1/binary arrive as `Bytes`, and sinks need the collation to interpret them | Schema records carry the collation |
| Connection | No TLS, no reconnect or backoff | Phase 1 / operations milestone |
| Connection | **No timeouts.** Connecting, the handshake and binlog reads wait forever, so a peer that accepts TCP but never answers hangs the engine silently. Seen 2026-12-22 when another local program held the configured port: stuck after `TCP connection established` for minutes, with nothing logged | Phase 1: connect and handshake timeouts; treat the binlog stream as dead if nothing (not even a heartbeat) arrives within about 2 × `heartbeat_interval_secs` |
| Product | No ClickHouse sink, no `apply` command, no initial snapshot, no trail retention or purge, no metrics | Roadmap |

---

## 10. Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0. Foundation | Workspace, license, config and CLI, CI, failure handling, framing, type fidelity | **Done** |
| 1. Correct capture | GTID and file/position positioning, checksum detection and verification, TLS, COMMIT query events, remaining open items | Next |
| — Trail format redesign | Binary payloads, value splitting, ordered columns, schema records, crash-safe position | To be scheduled; likely before the sink, since every target reads this format |
| 2. ClickHouse sink | `Sink` trait, `apply` command, ClickHouse over HTTP with RowBinary, `ReplacingMergeTree(_version, _is_deleted)`, batching, retry-safe inserts | Planned |
| 3. Initial snapshot | Consistent snapshot plus a recorded binlog/GTID position, then stream; later a non-locking chunked snapshot | Planned (required before real use) |
| 4. DDL | Detect, record in the trail, propagate | Planned |
| 5. Operations | Metrics, health endpoint, reconnect, trail retention, crash tests, consistency checker, Docker image | Planned |
| 6. Scale and more targets | Benchmarks, profiling, more sinks | Planned |

---

## 11. Engineering conventions

- **Every bug found is fixed**, even when that needs a redesign. Notable investigations get a `docs/learning/NN-topic.md` note describing the starting point, the evidence and the fix.
- **Verify against a real server.** Protocol fixes are reproduced failing before the change and passing after it (`crates/mysql-binlog/tests/live_mysql.rs`). Run `cargo build` before testing the binary, since `cargo test` and `cargo clippy` don't rebuild it.
- **Errors:** typed per crate with `thiserror`, `anyhow` in the binary. Never index into data that came from the network without a bounds check (`ByteReader`); never swallow an error variant (`while let Ok(Some(..))`).
- **No blanket `#![allow(...)]`.** A narrow `#[allow]` needs a comment explaining why.
- **CI** ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs `cargo fmt --check`, clippy, tests and rustdoc, all with `-D warnings` and `--locked`.
- **Commits:** one logical step per commit, an imperative subject line, and a body that explains why.

## 12. Repository map

```text
.github/workflows/ci.yml          CI
config/changetrail.example.toml  annotated example config
crates/core/                      changetrail-core (RowValue)
crates/mysql-binlog/              protocol; tests/live_mysql.rs = live server tests
crates/trail/                     changetrail-storage
crates/capture/                   changetrail-capture
crates/cli/                       changetrail binary (main.rs, config.rs)
README.md                         project front page (GitHub)
docs/PROJECT_KNOWLEDGE_BASE.md    this file
docs/learning/                    design history and investigations
```

Runtime files (git-ignored): `changetrail.toml`, `checkpoint.json`, `data/`.
