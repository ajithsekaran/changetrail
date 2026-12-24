# changetrail

[![CI](https://github.com/ajithsekaran/changetrail/actions/workflows/ci.yml/badge.svg)](https://github.com/ajithsekaran/changetrail/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Change data capture from MySQL into durable, replayable trail files, written in Rust.**

changetrail connects to MySQL as a replica, reads the row-based binary log directly over the MySQL wire protocol, rebuilds committed transactions, and appends them to local, checksummed, crash-safe **trail files**. Downstream targets read the trail at their own pace, each with its own cursor, so a slow or failed target never holds up capture.

It follows the capture → trail → apply design of tools like Oracle GoldenGate, with no Kafka, ZooKeeper or other broker in between. The first planned target is **ClickHouse**.

> **Status: early development, not production-ready.** Capture and the trail are crash-safe and tested against real MySQL servers. There is no sink, initial snapshot or GTID positioning yet; see the [roadmap](#roadmap).

---

## What works today

- **Speaks the MySQL protocol itself:** handshake, `caching_sha2_password` (including full authentication with RSA when there is no TLS) and `mysql_native_password`, replica registration and binlog streaming. No MySQL client library.
- **Lossless decoding of every MySQL 8.0 column type:** UNSIGNED integers, exact `DECIMAL`, microsecond `DATETIME`/`TIMESTAMP`/`TIME` (including negative `TIME`), `ENUM`, `SET`, `BIT`, MySQL's binary `JSON`, character sets (`utf8mb4`, `latin1`, `binary`…) and zero dates.
- **Column names, signedness and charsets come from the binlog itself** (`binlog_row_metadata=FULL`), so they describe the table as it was when the change happened, not as it is now.
- **Transactions, not just rows:** each committed transaction is written as one atomic unit, `Begin → Change… → Commit`, with consecutive sequence numbers (LSNs).
- **A crash-safe binary trail** ([format spec](docs/design/trail-format-v3.md)): CRC32C on every record, fsync before anything becomes visible, and recovery that removes only what no reader has seen yet. Damage to committed data is reported, never silently "repaired". Values are stored raw, so a 40 MiB blob costs 40 MiB, and records can be up to 1 GiB.
- **The trail is its own checkpoint:** each transaction and the binlog position after it become durable together, so after a crash (even `kill -9`) capture resumes with no lost and no duplicated transactions. The trail also remembers which server it came from and refuses to resume against another one.
- **Schemas travel with the data:** table schemas, with source-neutral column types, are written into the trail when they appear or change, and rows list their values in column order.
- **Independent consumers,** each with a durable cursor that can only point between transactions.
- **Inspect and check a trail** with `changetrail trail dump` (JSON lines) and `changetrail trail verify` (storage, records, types and cursors), even while capture is running.
- **Fails loudly:** server errors keep their MySQL error codes, any failure exits with a non-zero status, and SIGINT/SIGTERM shut down cleanly.
- **Large values:** MySQL messages over 16 MiB are reassembled from multiple frames.

## How it works

```text
 MySQL 8.0+ ── binlog (ROW, metadata=FULL) ──► changetrail capture
                                                 │  decode events with each table's TABLE_MAP
                                                 │  assemble BEGIN … ROWS … XID into a transaction
                                                 ▼
                       data/trail/seg_0000000001.ctrl, seg_0000000002.ctrl …   + HEAD, LOCK
                       [Begin][Schema][Change][Change][Commit] [Begin]…   (CRC32C, fsync per transaction)
                                                 │
                               ┌─────────────────┼─────────────────┐
                               ▼                 ▼                 ▼
                          consumer A        consumer B        consumer C      (own cursor each)
                          (ClickHouse, planned)
```

The code is a Cargo workspace with one crate per layer. The compiler enforces the boundaries:

| Crate | Role |
|---|---|
| [`changetrail-core`](crates/core) | Source- and target-neutral data model (`RowValue`, `ColumnType`, `TableSchema`) |
| [`mysql-binlog`](crates/mysql-binlog) | MySQL wire protocol, authentication, binlog and row decoding |
| [`changetrail-storage`](crates/trail) | Trail format v3: writer with recovery, reader and cursors, records, verification |
| [`changetrail-capture`](crates/capture) | Transaction assembly; writes the trail and resumes from it |
| [`changetrail`](crates/cli) | The command-line program |

Targets depend only on the storage and core crates, never on MySQL code.

## Quick start

You need **Rust** (stable) and **MySQL 8.0 or later**. The easiest way to get MySQL is Docker:

```sh
docker run -d --name changetrail-mysql -e MYSQL_ROOT_PASSWORD=rootpw \
  -p 3306:3306 mysql:8.0 --binlog-row-metadata=FULL
```

On MySQL 8.0, the other required settings (`log_bin=ON`, `binlog_format=ROW`, `binlog_checksum=CRC32`) are already the defaults. changetrail checks all of them at startup and explains what to change if anything is wrong. On an existing server, run `SET PERSIST binlog_row_metadata = 'FULL';`.

Create a user with only the replication privileges it needs:

```sql
CREATE USER 'changetrail'@'%' IDENTIFIED BY 'change-me';
GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'changetrail'@'%';
```

Configure and run:

```sh
git clone https://github.com/ajithsekaran/changetrail.git && cd changetrail
cp config/changetrail.example.toml changetrail.toml   # set user = "changetrail" (git-ignored)
export CHANGETRAIL_SOURCE__PASSWORD='change-me'       # secrets come from the environment
cargo run -p changetrail -- check-config              # show the resolved config, password redacted
cargo run -p changetrail -- capture                   # stream changes; Ctrl+C to stop
```

Make a change in MySQL and watch it arrive:

```text
Source binlog settings OK (format=ROW, row_metadata=FULL, row_image=FULL, checksum=CRC32)
📍 New trail for server 8e489c87-85df-11f1-9bdb-0242ac110002, starting at binlog.000002:157
│ 📦 TRANSACTION COMMITTED | XID: 19 | Binlog Pos: 1649 -> 1836
│ [1] 🔄 UPDATE shop.orders
│      BEFORE: { id: 1, item: 'coffee', amount: 4.50 }
│       AFTER: { id: 1, item: 'coffee', amount: 5.00 }
📝 Written to the trail: LSNs 8..10 in segment 1
```

Stop and start it again: it resumes from the trail itself. Look at what was captured, or check the whole trail, from another terminal:

```sh
cargo run -p changetrail -- trail dump | tail -3     # one JSON object per record
cargo run -p changetrail -- trail verify             # exits with 1 if anything is wrong
```

```text
{"lsn":9,"segment":1,"type":"change","op":"update","table_ref":1,"table":"shop.orders","before":[{"t":"uint","v":1},…],"after":[…]}
```

Every setting can also be given as an environment variable: `CHANGETRAIL_<SECTION>__<KEY>`, for example `CHANGETRAIL_SOURCE__HOST`. See the annotated [example config](config/changetrail.example.toml).

## Development

```sh
cargo test --workspace                                  # unit tests, no server needed
CHANGETRAIL_TEST_MYSQL_PASSWORD=rootpw \
  cargo test -p mysql-binlog --test live_mysql -- --ignored   # tests against a real MySQL
```

CI runs `rustfmt`, `clippy`, the tests and `rustdoc`, all with warnings treated as errors.

## Roadmap

| | Milestone |
|---|---|
| ✅ | **Foundation:** workspace, protocol, lossless types, trail storage, configuration, CI, failure handling |
| ✅ | **Trail format v3:** binary records, crash-safe transaction units, the trail as its own checkpoint, schemas in the trail, `trail dump` / `trail verify` |
| ⏭ | **Correct capture:** GTID and file/position positioning, checksum verification, TLS, timeouts and reconnects |
| ⬜ | **ClickHouse sink:** `apply` command, `ReplacingMergeTree`, batching, retry-safe inserts |
| ⬜ | **Initial snapshot,** then streaming from the snapshot's position |
| ⬜ | **DDL propagation,** metrics, retention, crash testing, more targets |

The [knowledge base](docs/PROJECT_KNOWLEDGE_BASE.md) describes the full design and lists every known limitation.

## Engineering notes

The [`docs/learning/`](docs/learning/) folder records how the design changed, with the evidence: bugs reproduced against a real MySQL server before and after each fix, the bytes on the wire, and the reasoning. Start with [type fidelity](docs/learning/01-rowvalue-and-type-fidelity.md), [packet framing and failure handling](docs/learning/02-packet-framing-and-failure-handling.md) and [trail format v3](docs/learning/03-trail-format-v3.md); the trail's byte-level design is in [`docs/design/`](docs/design/).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
