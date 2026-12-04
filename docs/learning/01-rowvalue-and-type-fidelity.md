# 01 — `RowValue` and type fidelity: where we started

- **Date:** 2026-12-04
- **Codebase state:** commit `84fca83` (Phase 0 step 4: config + CLI)
- **Files examined:** `crates/core/src/value.rs`, `crates/mysql-binlog/src/protocol/packets.rs`, `crates/capture/src/cdc.rs`, `crates/trail/src/record.rs`

This note records how the value model looked in the inherited prototype, what is wrong with it, and why. It is a snapshot of the starting point, kept so we can look back later and see how the design changed. Line numbers refer to the commit above.

---

## 1. What `value.rs` does

`RowValue` is the single type that holds **one column's value in one captured row**. Every layer uses it:

```
binlog bytes ──► read_cell_value() ──► RowValue ──► CdcEvent (cdc.rs) ──► TrailRecord JSON (record.rs) ──► sink
                 (mysql-binlog)        (core)        (capture)             (trail)
```

The file has four parts.

### 1.1 The enum

| Variant | MySQL type | Rust payload |
|---|---|---|
| `Null` | any NULL | — |
| `Tiny` / `Short` / `Int24` / `Long` / `LongLong` | TINYINT / SMALLINT / MEDIUMINT / INT / BIGINT | `i8` / `i16` / `i32` / `i32` / `i64` |
| `Float` / `Double` | FLOAT / DOUBLE | `f32` / `f64` |
| `Decimal` | DECIMAL | `String` (keeps exact digits) |
| `String` / `Blob` | VARCHAR, CHAR, TEXT / BLOB, BINARY (and, by mistake, JSON and GEOMETRY) | `String` / `Vec<u8>` |
| `Date` / `Time` / `DateTime` | DATE / TIME / DATETIME | pre-formatted `String` |
| `Timestamp` | TIMESTAMP | `u32` Unix seconds |
| `Year` | YEAR | `u16` |
| `Unknown(u8)` | meant for unhandled types | raw type code (never actually produced, see §3.5) |

The variant names are **MySQL wire types**, not general data types. Keep this in mind for §4.

### 1.2 `Display`

The text form for logs and debugging. Strings are quoted, blobs show only their length (`BLOB(42 bytes)`) so binary data never reaches logs, and unknown types print their hex code.

### 1.3 `Serialize` (hand-written)

Values are written as **plain JSON values**, not serde's default enum wrapper:

| Value | JSON |
|---|---|
| `Long(1)` | `1` |
| `Null` | `null` |
| `Decimal("19.99")` | `"19.99"` |
| `Blob([0xDE,0xAD])` | `"dead"` (hex) |
| `Timestamp(1700000000)` | `1700000000` |

Readable trail files, but the type information is gone (see §2).

### 1.4 `Deserialize` (visitor)

The deserializer sees only the **shape** of the JSON value, so it maps by shape: `null`→`Null`, bool→`Tiny(0/1)`, any integer→`LongLong`, any float→`Double`, any string→`String`.

> **Rust lesson:** a serde `Visitor` is called with whatever primitive the data format found (`visit_i64`, `visit_str`, …). If the format (JSON here) doesn't carry a type tag, the visitor *cannot* know which variant was meant. You have to either write the tag into the data or supply a schema from outside.

---

## 2. Saving and reloading loses types

| Before | JSON | After reload | Recoverable by the sink? |
|---|---|---|---|
| `Long(101)` | `101` | `LongLong(101)` | yes, if the table schema is known |
| `Decimal("89.99")` | `"89.99"` | `String("89.99")` | yes, with schema (precision/scale are lost) |
| `Date("2024-01-01")` | `"2024-01-01"` | `String(...)` | only with schema |
| `Blob([0xDE,0xAD])` | `"dead"` | `String("dead")` | **no**: hex text can't be told apart from a real string |
| `Timestamp(n)` | `n` | `LongLong(n)` | only with schema |

The existing test **locks this behaviour in**: `crates/trail/src/record.rs:334` inserts `Long(101)` / `Decimal("89.99")`, and lines 372–379 assert they come back as `LongLong(101)` / `String("89.99")`.

---

## 3. Bugs found in the decoder (`packets.rs::read_cell_value`)

Looking at value.rs led us into the decoder, where most of the real damage happens.

### 3.1 UNSIGNED integers are corrupted (**data corruption**)

`packets.rs:1035` — `payload[*pos] as i8`. A `TINYINT UNSIGNED` value of `200` becomes `-56`. The same applies to every width, up to `BIGINT UNSIGNED`.

Why: binlog column **type codes don't record signedness**. That information is only in the TABLE_MAP event's *optional metadata* (`SIGNEDNESS` field, MySQL 8.0.1+, needs `binlog_row_metadata=FULL`). Nothing in the code parses it. `visit_u64`'s `v as i64` in value.rs is a second place the same bug would show up (wraps above `i64::MAX`).

### 3.2 Fractional seconds are discarded (**data loss**)

`read_timestamp2` (`packets.rs:1409`) reads the 4-byte seconds, then **skips** the fraction bytes (`*pos += extra`). `TIMESTAMP(6)` loses its microseconds. Two updates in the same second become indistinguishable, which hurts ordering and deduplication in ClickHouse. `RowValue::Timestamp(u32)` has nowhere to put microseconds anyway (and `u32` seconds run out in 2106).

### 3.3 ENUM and SET are probably misread (**row-level corruption**, not yet tested)

In the binlog, ENUM/SET arrive as `MYSQL_TYPE_STRING`, with the real type (0xF7/0xF8) in the high metadata byte. On the wire they are a **1–2 byte index** (ENUM) or a **1–8 byte bitmap** (SET), not a length-prefixed string. The `STRING` branch (`packets.rs:1126`) reads them as strings. That gives a wrong value and **moves the read position**, so every later column in the row is decoded from the wrong bytes.

### 3.4 JSON is stored as an opaque Blob

`MYSQL_TYPE_JSON` shares the BLOB branch. MySQL's binlog JSON is a **binary format** (JSONB-like), not text. Hex-encoding it gives the sink bytes it can't use. JSON needs its own decoder.

### 3.5 Unhandled types stop the stream; `Unknown` is dead code

The fallback arm (`packets.rs:1212`) returns `ProtocolViolation`. `BIT` (and anything else unhandled) stops replication completely. Nothing ever creates `RowValue::Unknown`.

---

## 4. Why this matters beyond MySQL → ClickHouse

`RowValue` currently mixes two jobs: **what a value is** and **how it looks in JSON**.

- **A new target** (Postgres, Kafka/Avro, Parquet, Iceberg) needs exact types: `bytea` vs `text`, `numeric(p,s)`, `timestamptz` with microseconds, a per-field schema. The trail no longer has that information, so each sink would guess in its own way, and the sinks would slowly disagree with each other.
- **A new source** (e.g. Postgres) has no `Int24` but does have `uuid`, `interval`, arrays, `jsonb`, `inet`. MySQL-shaped variants would either be stretched to fit or gain source-specific additions. Every sink would then handle every source's quirks, so the work grows as sources × sinks.

### Direction agreed for the redesign

A **canonical, lossless, source-neutral value model**, with source and sink details at the edges:

```
source decoder  ──►  canonical RowValue (+ column schema)  ──►  sink-specific mapping
 (MySQL quirks)       (no loss, no wire types)                (ClickHouse/PG/Kafka types)
```

Sketch (not final):

- `Int(i64)` / `UInt(u64)`. Signedness comes from TABLE_MAP metadata. Width lives in the column schema.
- `Decimal { unscaled, scale }` (or a decimal crate).
- `Date`, `Time`, `DateTime`, `Timestamp { secs, micros }` as structured values, not strings.
- `Text(String)` and `Bytes(Vec<u8>)` kept separate.
- `Json(serde_json::Value)`, `Enum(String)`, `Set(Vec<String>)`, `Bit(u64)`; later `Uuid`, `Array`, … for other sources.
- Raw-bytes fallback for unknown types, with a config switch for fail vs. pass-through.
- **Self-describing trail:** either a type tag on each value, or a schema record per table version (Debezium's schema + payload model is the well-known example of this). Then deserialising rebuilds the exact variant, and replay/backfill works without a live MySQL.

---

## 5. Decisions taken

- Treat §3.1–3.3 as **bugs to fix**, not just design debt.
- Project principle from here on: **every bug we find gets fixed**, even if that means redesigning the code around it. The goal is a hardened, production-grade product.
- The value-model redesign belongs **before** the ClickHouse sink is built (Phase 1 in the roadmap), because it changes `cdc_core`, the decoder, the trail format and the tests that build `RowValue`.

---

## 6. What we found when we tested against a real server (2026-12-04)

Tested against MySQL 8.0.46 in Docker, in a throwaway `cdc_typetest` database.

| # | Bug | What the old build did |
|---|---|---|
| 1 | UNSIGNED integers | `200 → -56`, `4000000000 → -294967296`, `u64::MAX → -1` |
| 2 | TIMESTAMP(6) | microseconds dropped |
| 3 | ENUM / SET | read as strings → read position thrown off → **capture crashed** (`Truncated VARCHAR/BLOB data`), and the same event failed again on every restart |
| 4 | JSON | stored as an opaque `BLOB(34 bytes)` of binary JSON |
| 5 | BIT | **capture crashed** (`unhandled type 0x10`) |
| 6 | negative TIME | `-12:34:56.789 → 1011:29:07.5764` (sign offset and fraction "borrow" ignored) |
| 7 | YEAR 0000 | decoded as `1900` |
| 8 | column-name cache | every 2nd transaction on a table came out as `col_0, col_1, …` |
| 9 | MINIMAL row image | values labelled by position, so `tail='d'` became `col_0` |
| 10 | BINARY(n) | the binlog strips the `0x00` padding; `0x61620000` arrived as `ab` |
| 11 | TEXT, latin1, VARBINARY | TEXT went out as a hex blob; everything else through `from_utf8_lossy` (latin1 `é` → `�`) |
| 12 | trail recovery | anything it could not decode, including intact data from another format version, was "self-healed" by **truncating it** |
| 13 | unknown `table_id` | rows were logged as a warning and **dropped** |

## 7. How each was fixed

- **`cdc-core`**: a new canonical `RowValue` (`Int`/`UInt`, `Decimal`, `Text`/`Bytes`, structured `Date`/`Time`/`DateTime`/`Timestamp` with microseconds, `Enum`, `Set`, `Bit`, `Json`). It is serialized with a type tag, so saving and reloading gives back the same variant. A test checks this for every variant.
- **`mysql-binlog`**, split into focused modules:
  - `reader.rs`: a bounds-checked `ByteReader`. A truncated event is now an error rather than a panic.
  - `table_map.rs`: parses the TABLE_MAP **optional metadata** (signedness, column names, charsets, ENUM/SET labels, geometry type, primary key, visibility). This replaced the INFORMATION_SCHEMA lookup (#8).
  - `rows.rs`: every value carries its column index (#9). Signed/unsigned integers (#1), TIME2 decoded exactly like MySQL's `my_time_packed_from_binary` (#6), fractional seconds (#2), YEAR 0 (#7), ENUM/SET via labels (#3), BIT (#5), BINARY padding restored (#10), charset-aware text (#11).
  - `charset.rs`: collation ID → UTF-8 / latin1 (= Windows-1252) / binary / "other". Unknown charsets are kept as raw bytes, never guessed.
  - `json.rs`: a decoder for MySQL's binary JSON into canonical JSON text, including opaque DECIMAL and temporal values (#4). Its output matches `SELECT json_col` byte for byte, apart from whitespace.
- **`cdc-capture`**: a missing TABLE_MAP is now a hard error (#13), and a table without FULL metadata is rejected with instructions.
- **`cdc-trail`**: format version bumped `CDC1 → CDC2`. A record whose CRC32 is valid but whose payload can't be decoded is `Incompatible` and is **never truncated** (#12).
- **CLI**: at startup it refuses to run unless the source has `log_bin=ON`, `binlog_format=ROW`, `binlog_row_metadata=FULL`, `binlog_checksum=CRC32` and no `PARTIAL_JSON`. It warns when `binlog_row_image` is not FULL.

### Things we only learned by testing against the real server

- **Which columns the charset metadata counts.** For a table with JSON, GEOMETRY and mixed-charset string columns, MySQL 8.0.46 wrote exactly 8 collations. JSON and GEOMETRY are not counted. Our first guess (count GEOMETRY) failed on the live server. The real bytes are now a regression test (`real_server_charset_metadata`).
- **Collation 255 is three bytes on the wire.** `utf8mb4_0900_ai_ci`, the 8.0 default, is above 250, so it is encoded as the packed integer `FC FF 00`.
- **The test client's own charset can fool you.** Without `--default-character-set=utf8mb4`, the `mysql` client sent UTF-8 bytes that the server read as latin1, and `hé` was *stored* as `hÃ©`. Compare against what the server actually holds before you blame the decoder.

## 8. Still open (found, not yet fixed)

| Issue | Plan |
|---|---|
| Trail recovery still truncates everything after a CRC mismatch in the **middle** of a segment (bit rot), not just a torn tail | trail hardening |
| Change records use `HashMap`, so column order is lost on disk | schema records / ordered rows |
| Column schema (type, precision, fsp, charset, PK) is not in the trail; sinks would have to look it up | schema records |
| `binlog_checksum=NONE` and `PARTIAL_JSON` are rejected at startup instead of supported | Phase 1 (checksum detection/verification) |
| Charsets other than utf8/latin1/binary arrive as `Bytes` (lossless, but the sink must know the charset) | schema records carry the collation |
