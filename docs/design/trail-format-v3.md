# Design proposal: trail format v3

**Status:** implemented (steps 1–7, commits `61fca5e` … this one), approved 2026-12-24 with the decisions in §10. What changed during implementation is marked *(Refined in step N)* where it happened; the story and the evidence are in [`docs/learning/03-trail-format-v3.md`](../learning/03-trail-format-v3.md).
**Replaces:** trail format CDC2 (`crates/trail/src/record.rs`) and `checkpoint.json`.

---

## 1. Why change the format

CDC2 works, but it has limits that would get in the way of the ClickHouse sink, the initial snapshot and GTID support:

| # | Problem in CDC2 | Effect |
|---|---|---|
| P1 | Payloads are JSON, and binary values are written as hex, so they take twice their size. Records are capped at 64 MiB. | Any value over about 32 MiB stops capture. This was confirmed against a live server with a 40 MiB `LONGBLOB`. |
| P2 | Rows are stored as a `HashMap<String, RowValue>`. | Column order is lost, and every column name is repeated in every row. |
| P3 | The trail doesn't record table schemas. | A sink can't create or check a target table from the trail alone. |
| P4 | Progress is stored in two places: the trail and `checkpoint.json`, which is written *after* the trail. | A crash between the two writes the same transaction to the trail twice. |
| P5 | Recovery truncates at the first bad record, even if that record is in the middle of a file. | A single flipped bit deletes every committed transaction after it, without saying so. |

While reading the code for this proposal I found more defects. None of them is in the knowledge base yet:

| # | Defect (found by reading the code; each gets a test that reproduces it before it's fixed) | Where |
|---|---|---|
| B1 | If saving the checkpoint fails, capture only logs a warning and carries on. The next restart resumes from an older position. | `crates/cli/src/main.rs`, after the trail append |
| B2 | Checkpoint and cursor files are written to a temp file and renamed, but neither the file nor its directory is fsynced (`File::flush` does nothing for `std::fs::File`). After a power loss the file can come back empty or old. | `checkpoint.rs` `save`, `reader.rs` `ConsumerCursor::save` |
| B3 | If the process crashes partway through writing a transaction, the trail ends with `Begin` and some `Change` records but no `Commit`. Recovery keeps them because each record is individually valid. Capture then resumes from the checkpoint and writes the whole transaction again, so consumers see half a transaction followed by the full one. | `writer.rs` `recover_segment` together with the capture loop |
| B4 | A consumer can read records that are not yet fsynced, or that belong to a transaction with no `Commit` yet. It can also save its cursor in the middle of a transaction. | `reader.rs` `next_record` and `commit_cursor` |
| B5 | Nothing stops two `capture` processes from writing to the same trail directory at once, which would corrupt it. | `TrailWriter::open_with_options` |
| B6 | Nothing records which MySQL server the trail came from. If capture is pointed at a different server with the same binlog file names, it resumes from a position that means nothing on that server. | the checkpoint has no server identity |
| B7 | When the binlog is idle, the saved position never advances. If MySQL purges old binlogs in the meantime, the next restart fails with `ERROR 1236`. | position is saved only on commit |
| B8 | An LSN is used up before the record is encoded, so a record that is too large leaves a gap in the LSN sequence. | `TrailWriter::append` |
| B9 | When the writer creates a new segment file it never fsyncs the directory. After a power loss the new file's directory entry can be lost, taking with it transactions that were already fsynced into the file. Found in step 2. | `TrailWriter::open_with_options`, `roll_segment` |
| B10 | After a failed write the writer carries on with a wrong segment size and offset. Capture exits on that error today, so only library users are affected. Found in step 2. | `TrailWriter::append` |

The design below removes P1–P5 and B1–B10.

## 2. Goals and non-goals

**Goals**

1. **Correct after any crash, without operator help.** The trail is always a prefix of the source's committed history: each transaction appears completely or not at all, and never twice.
2. **Lossless and compact.** Values are stored in binary, columns are stored in order, and schemas are stored once instead of in every row.
3. **The trail is the only record of progress.** Capture resumes from the last committed transaction in the trail, and `checkpoint.json` is removed.
4. **Sinks can work from the trail alone.** Table schemas are in the trail, so a sink can create and check target tables.
5. **Ready for GTID and snapshots.** There is room in the format for GTIDs and snapshot records now, so adding them later doesn't need format v4.
6. **Corruption is reported, never silently repaired.** Only the unfinished tail of the newest file may be cut off.

**Non-goals (planned for later steps)**

- **Spilling large transactions to disk.** Capture still holds a whole transaction in memory. The format already allows spilling, so it's a capture-only change later.
- **Retention.** Deleting old segments once every consumer has passed them.
- **Compression.**
- **Readers in other languages.** The format is documented well enough to write one, but we won't.

## 3. Key decisions

### D1. A hand-written binary encoding (not JSON, bincode/postcard, Protobuf or Avro)

| Option | Why not |
|---|---|
| Keep JSON, encode bytes as base64 | Still 33% larger and slow to parse, and column order is still lost. |
| `bincode` / `postcard` (serde-derived) | The file layout follows the Rust types. Renaming or reordering an enum variant silently changes the format on disk, so a refactor could make old trails unreadable or misread them. |
| Protobuf (`prost`) | Handles format evolution well, but adds a build step and generated code, and gives us little: our records are simple and we control both ends. |
| Avro / Arrow | Built for batches and analytics, not an append-only log of single records. |

**Choice:** a small binary encoding written by hand and specified in this document, in the same style as MySQL's own protocol. The bytes on disk follow this spec, not the Rust types. Encoder and decoder live in one module (`crates/trail/src/codec.rs`). Tests check fixed example records byte for byte, so any accidental format change fails the build (see §8).

This is also the part of the project with the most to learn from: varints, endianness, length-prefixed strings, versioning, and checksums.

### D2. No splitting of large values. Raise the record limit instead.

Earlier I suggested splitting large values across several records. I now think it isn't needed:

- A MySQL row event is at most 1 GiB (`max_allowed_packet`). Capture already holds the whole event in memory, and a sink needs the whole value to insert the row. Splitting would save memory at neither end.
- Most of the 32 MiB problem is the hex encoding. A binary payload stores a 40 MiB blob as 40 MiB.

**Choice:** one record per row, with a body of up to **1 GiB + 1 MiB** (the extra MiB covers the headers around the largest MySQL value). The current 64 MiB cap exists only to avoid huge allocations when a length field is corrupt. v3 replaces it with a stronger check: a length is trusted only if the record fits **within the durable watermark** (D5), so a corrupt length can't trigger an allocation.

Segment size stays a soft limit. The writer starts a new segment *after* a unit (D3) once the current one has reached `max_segment_size`, so a segment can exceed the limit by at most one unit, and a single huge unit never needs splitting. This is now documented behaviour, not an open item. *(Refined in step 3: rolling after a unit, rather than before it, means the writer never has to renumber a unit's LSNs to make room for the next segment's schema preamble.)*

### D3. The trail contains only whole, committed transactions

GoldenGate trails work the same way. The rules are:

- A transaction is written as `Begin, Change…, Commit` in one contiguous run, never interleaved with another, and only after MySQL committed it (at the `XID` event).
- More generally, the writer appends atomic **units**: a transaction, a standalone `Position` record, or a segment's schema preamble. The last frame of a unit carries the frame flag `END_OF_UNIT` (§4.2). The writer doesn't need to know what record types mean. *(Refined in step 3: earlier drafts recognised "terminator" record types instead.)*
- On startup, recovery truncates the newest segment back to the end of the **last complete unit**. That removes both a half-written record and an unfinished transaction (B3).
- **What recovery may cut, precisely:** only bytes beyond `HEAD` (D5). No reader can have seen them, and capture resumes from the last unit that remains, so the source sends them again; cutting them loses nothing. Any damage *inside* `HEAD` stops the writer with an error that gives the segment and offset, and nothing is changed (P5). So does a `HEAD` that points beyond the complete units, because that means durable data is missing. The operator decides what to do; a planned `changetrail trail verify` command helps them inspect it.
- A newest segment whose header never reached the disk (a crash while starting it) is removed, provided `HEAD` never pointed into it.

### D4. The trail is the checkpoint

Every `Commit` record stores the source position at which to resume, as a binlog file and position and, later, a GTID. On startup, capture:

1. recovers the trail as described in D3,
2. reads the last `Commit` or `Position` record, which recovery has just scanned past, and
3. resumes the binlog from there.

Because the resume position and the data are made durable by the same fsync, a crash can no longer duplicate a transaction (P4), and a checkpoint write can no longer fail without anyone noticing (B1). `checkpoint.json` and the `capture.checkpoint_file` setting are removed.

**Idle binlogs (B7):** when the binlog position has moved but no transaction was written (idle server, or, later, filtered tables), capture writes a small `Position` record at most every `capture.position_interval_secs` (default 10). This also gives a later sink a heartbeat to measure lag from.

**Source identity (B6):** the first record of a new trail is `SourceInfo`, holding MySQL's `@@server_uuid`, the server version, and the position capture started from. When capture resumes, it compares `@@server_uuid` with this record and refuses to start if they differ.

**Starting a new trail:** a new setting, `capture.start_position = "current"`. It's the default and does what happens today: it starts from the server's current binlog position (`SHOW MASTER STATUS`, renamed `SHOW BINARY LOG STATUS` in 8.2+). You can also give `{ file = "binlog.000042", pos = 4 }`, and a GTID set once GTID support exists. The setting is used **only when the trail is empty**. If the trail already has data and the setting differs from the trail's position, capture refuses to start rather than quietly ignoring it. *(Refined in step 5b: the setting is compared with where the trail **started** (`SourceInfo.start`), not with its current position; otherwise every restart would fail until the setting was removed. `"current"` is always accepted.)*

**How capture finds its position** *(step 5b)*: after recovery it reads the newest segment's `SourceInfo`, schemas and last `Commit` / `Position` / `Ddl`. Every unit capture writes ends with one of those, except a segment preamble, and a segment only rolls over after a unit, so if the newest segment holds only its preamble the position is in the one before. With no such record at all, capture resumes from `SourceInfo.start`.

### D5. A durable watermark: readers never see data that isn't safely on disk

This fixes B4. The writer keeps a small file, `trail/HEAD`, that tells readers **how far it is safe to read**. That is the end of the last transaction that has been both completely written and fsynced.

- After each fsync, the writer overwrites `HEAD` in place with a 64-byte entry: `{seq, segment_id, end_offset, last_lsn, crc}`. The byte layout is documented in `crates/trail/src/head.rs`. `HEAD` holds two such entries and the writer alternates between them, so a write torn by a crash leaves the other one intact. Readers use the valid entry with the higher `seq`. Filesystems use the same trick for their superblocks.
- `HEAD` itself doesn't need an fsync. If the latest update is lost, the watermark is behind, which is safe: readers just see less. At startup, recovery rewrites it from the trail itself.
- Readers never read beyond the watermark. As a result:
  - a reader never sees a transaction that a crash could still remove;
  - inside the watermark, a short or failing record means corruption, never "the writer hasn't finished yet". Without the watermark, a corrupt length field could leave a reader waiting forever.
- **Cost:** one 64-byte write per transaction (or per group of transactions, see §7), with no extra fsync.

With `sync_policy = "none"`, the watermark moves without an fsync, so these guarantees no longer hold. The config docs will say this plainly. That policy is only for tests and benchmarks.

`sync_policy = "every_record"` is removed. Under D3 a fsync in the middle of a transaction protects nothing, because recovery would cut off the unfinished transaction anyway.

### D6. Ordered columns with schemas stored once

- A **`TableSchema`** record describes a table: its columns in order, with each column's name, MySQL type and type details (length, precision and scale, unsigned, nullable, charset, ENUM/SET labels), plus the primary key. All of it comes from the `TABLE_MAP` with `binlog_row_metadata=FULL`. The writer gives each schema a `table_ref` number (u32, starting at 1 and counting up across the whole trail).
- A **`Change`** record refers to its schema by `table_ref` and lists its values **in column order**. A bitmap says which columns are present, which handles `binlog_row_image=MINIMAL`. Column names are no longer repeated in every row.
- **When the schema changes:** capture fingerprints each `TABLE_MAP` (a hash of its column metadata). If a table's fingerprint differs from the one cached, capture writes a new `TableSchema` with a **new** `table_ref` before the next `Change`. Old changes keep pointing at the old schema, so history stays readable after an `ALTER TABLE`.
- **Readers that start mid-trail:** every segment begins with the `TableSchema` records of every table captured so far, preceded by the trail's `SourceInfo` *(added in step 5b, so a segment on its own says which server it belongs to; retention will delete old segments)*. A reader opening at any cursor reads only the current segment from its start, decoding just the `TableSchema` records and skipping the rest by length, then continues from its cursor. This bounds how far back a reader has to look.
  - If a trail ever captures thousands of tables, the repeated schemas could get large. That's acceptable for now, and an index file could replace them later.

### D7. Checksums: switch to CRC32C

The current checksum is the classic CRC-32 (IEEE), computed in software from a lookup table. CRC32C (Castagnoli) detects errors better for data of this size, and modern x86 and ARM processors compute it in hardware, roughly 10–20 times faster. iSCSI, ext4 metadata, Kafka and RocksDB all use it.

**Choice:** use the `crc32c` crate. It's small and widely used, and falls back to software when the CPU has no instruction for it. This is a new dependency; the alternative is to keep our own table-based code and change the polynomial. See open question Q1.

### D8. A lock so only one writer can use a trail

The writer holds an exclusive lock on `trail/LOCK` for as long as it runs, using `std::fs::File::try_lock`, which has been stable since Rust 1.89. A second `capture` on the same directory fails immediately with a clear message (B5). The operating system releases the lock when the process exits, even after a crash, so a stale lock file can't block a restart.

### D9. Every state file is written so it survives a power loss

Cursor files, and any other small state file, are written to a temp file, fsynced, renamed over the old file, and then the **directory** is fsynced. This fixes B2. It goes into one shared helper, `write_atomic(path, bytes)`, so nothing can skip a step.

## 4. On-disk layout

```text
data/trail/
├── LOCK                     writer lock (D8), empty file
├── HEAD                     durable watermark, 2 × 64-byte entries (D5)
├── seg_0000000001.ctrl      segment files (the new name and extension never clash with CDC2's trail_*.dat)
├── seg_0000000002.ctrl
└── consumers/
    └── clickhouse.cursor    one cursor per consumer (binary, CRC-protected)
```

Segment numbers are padded to ten digits, so file names sort in order up to 10 billion segments.

All integers are **little-endian**. A `varint` is unsigned LEB128, as used by Protobuf and WebAssembly. A `str` is a varint length followed by that many UTF-8 bytes, and a `bytes` is a varint length followed by the raw bytes.

### 4.1 Segment header (64 bytes, at offset 0 of every segment)

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `"CHGTRAIL"` |
| 8 | 2 | format version = `3` |
| 10 | 2 | header length = `64` |
| 12 | 4 | flags (0) |
| 16 | 16 | **trail id**: random UUID made when the trail is created and copied into every segment, `HEAD` and every cursor. A segment or cursor from a different trail is rejected. |
| 32 | 8 | segment id |
| 40 | 8 | LSN of the first record in this segment |
| 48 | 8 | created at, Unix milliseconds |
| 56 | 4 | reserved (0) |
| 60 | 4 | CRC32C of bytes 0–59 |

The version lives in the segment header, so records don't need their own magic bytes. If a directory contains `trail_*.dat` files (CDC2), capture refuses to start and explains how to move them aside. That matches what happens with CDC1 today.

### 4.2 Record frame

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | body length `N` (≤ 1 GiB + 1 MiB) |
| 4 | 1 | record type |
| 5 | 1 | flags: bit 0 `END_OF_UNIT` (last frame of an atomic unit, D3); other bits 0 |
| 6 | 2 | reserved (0) |
| 8 | 8 | LSN |
| 16 | N | body (see §4.3) |
| 16+N | 4 | CRC32C of bytes `0 .. 16+N` |

The writer assigns the LSN only *after* the body has been encoded successfully, so a record that fails to encode leaves no gap in the LSN sequence (B8).

### 4.3 Record types and bodies

| Type | Name | Body |
|---|---|---|
| `0x01` | `SourceInfo` | `server_uuid: str`, `server_version: str`, `start: SourcePos` |
| `0x02` | `TableSchema` | see below |
| `0x03` | `Begin` | `xid: u64`, `gtid: OptGtid`, `commit_ts_us: u64`, `change_count: u32`, `start: SourcePos` |
| `0x04` | `Change` | `op: u8` (1=insert, 2=update, 3=delete), `table_ref: u32`, then `before: Image` if update or delete, and `after: Image` if insert or update |
| `0x05` | `Commit` | `xid: u64`, `gtid: OptGtid`, `next: SourcePos` (**where capture resumes**) |
| `0x06` | `Position` | `next: SourcePos`, `ts_us: u64` (D4, idle progress) |
| `0x07` | `Ddl` | `schema: str`, `query: str`, `next: SourcePos` (written for information; acting on DDL is a later phase) |
| `0x20–0x2F` | reserved | snapshot records (`SnapshotBegin` / `SnapshotRow` / `SnapshotEnd`) |

An unknown record type is reported as **incompatible** (`TrailError::Incompatible`), never as corruption: its checksum was valid, so the data is intact but newer than this build.

```text
SourcePos   = binlog_file: str, binlog_pos: u64, gtid_set: OptStr   (gtid_set is filled in by the GTID step)
OptStr      = u8 present(0/1) [, str]
OptGtid     = u8 present(0/1) [, server_uuid: 16 bytes, gno: u64]
Image       = column_count: varint, present_bitmap: ceil(column_count/8) bytes
              (bit i%8 of byte i/8 = column i; unused high bits 0), value × (number of set bits)
TableSchema = table_ref: u32, schema: str, table: str,
              column_count: varint, column × column_count, pk: varint count + varint column indexes
column      = name: str, flags: u8 (bit0 nullable, bit1 invisible), type: ColumnType,
              source_code: u8, source_meta: u16, source_collation: varint (0 = none)
ColumnType  = tag: u8, then per tag:
              1 Int (bytes: u8, unsigned: u8)   2 Float   3 Double   4 Decimal (precision: u8, scale: u8)
              5 Text (max_bytes: varint)   6 Bytes (max_bytes: varint, fixed: u8)   7 Date
              8 Time (fsp: u8)   9 DateTime (fsp: u8)   10 Timestamp (fsp: u8)   11 Year
              12 Enum (labels)   13 Set (labels)   14 Bit (bits: u8)   15 Json   16 Geometry
labels      = varint count, str × count
```

*(Refined in step 5a.)* `TableSchema` stores the **source-neutral** `ColumnType` from `changetrail-core` (decision Q2), so a sink never needs MySQL type codes. The type follows how values are stored: character data in a charset that can't be decoded losslessly is `Bytes`, because its values are. The raw MySQL type code, metadata word and collation are kept next to it for diagnostics only. The earlier `fingerprint` field is gone: capture detects a schema change by comparing whole `TableSchema` values, also after a restart, when they are rebuilt from the trail, so a stored hash would only add a way to disagree.

### 4.4 Value encoding (replaces the JSON `{"t":..,"v":..}` form)

Each value is a one-byte **tag** followed by its payload. Fixed sizes are used where a value has one.

| Tag | Variant | Payload |
|---|---|---|
| 0 | `Null` | none |
| 1 | `Int` | i64 |
| 2 | `UInt` | u64 |
| 3 | `Float` | f32 (IEEE bits) |
| 4 | `Double` | f64 (IEEE bits) |
| 5 | `Decimal` | `str` (canonical text, as now) |
| 6 | `Text` | `str` |
| 7 | `Bytes` | `bytes` (**raw**, so no more doubling: this is P1) |
| 8 | `Date` | u16 year, u8 month, u8 day |
| 9 | `Time` | u8 negative, u32 hours, u8 min, u8 sec, u32 micros |
| 10 | `DateTime` | Date + u8 h, u8 m, u8 s, u32 micros |
| 11 | `Timestamp` | i64 secs, u32 micros |
| 12 | `Year` | u16 |
| 13 | `Enum` | `str` |
| 14 | `Set` | varint count, `str` × count |
| 15 | `Bit` | u64 |
| 16 | `Json` | `str` |

The schema already gives each column's type, so why also tag every value? The tag costs one byte. In return, each value describes itself, a decoder can check it and fail clearly, and a column whose charset we can't decode can still carry `Bytes`. This matches what `RowValue` promises today.

Byte for byte, a typical 10-column row takes about **4–6 times less space** than in CDC2. I'll measure the real figure on the `cdc_typetest` data and report it, instead of trusting this estimate.

*(Measured in step 7: the same typical 10-column row is 662 bytes in CDC2 and 144 bytes in v3, **4.6× smaller**; a blob costs its own size plus about 40 bytes instead of exactly twice its size.)*

## 5. Reader and cursor API (what sinks will use)

```rust
let mut reader = TrailReader::open(dir, "clickhouse")?;   // loads cursor, checks trail id, loads schemas
while let Some(tx) = reader.next_transaction()? {       // only up to the durable watermark
    for change in tx.changes() { /* change.schema(), change.before(), change.after() */ }
    // Make the target durable first, then:
    reader.commit(&tx)?;                                // cursor = end of this tx, saved with write_atomic
}
```

The sketch above is the record-layer API that step 5 builds. Underneath it, the storage-level reader built in step 4 (`v3::TrailReader`) works with raw units: `next_unit()` returns a whole unit of `(record type, LSN, body)` records, `commit(&unit)` saves the cursor, and `for_each_record_before_position` lets the record layer rebuild its schema cache from the current segment's preamble after a restart.

- The reader returns **whole transactions**. A cursor can only point to the end of a transaction, so B4 becomes impossible to express in code, not just discouraged.
- For transactions too large to hold in memory, `next_transaction` will return a *streaming* view that reads changes from disk one by one. It uses less memory, and the API is the same. *(Deferred from step 4 to the large-transaction spill work: until capture can spill, every unit was in capture's memory anyway.)*
- Each cursor records `{trail_id, segment_id, offset, lsn}` plus a CRC, in a 64-byte file `consumers/<id>.cursor` written with `write_atomic`. Consumer ids are limited to ASCII letters, digits, `_` and `-` (at most 64), because they name a file: `../x` must not escape the trail directory.
- `commit` accepts only a unit this reader has returned that isn't behind the cursor. Committing every N units is fine.
- A cursor can be ahead of `HEAD` after a power loss, because `HEAD` is never fsynced. The reader then reports "nothing new" until the writer restarts and republishes `HEAD`; this is not an error.
- When a reader opens, it checks that the record ending just before its cursor has the expected `lsn`. A cursor that doesn't fit the trail is an error, never a silent jump to some other place.

## 6. Migration from CDC2

The project isn't released yet, and the only CDC2 trails are on your laptop, so there's **no converter**. Capture recognises a `trail_*.dat` directory or a leftover `checkpoint.json`, refuses to start, and prints what to do: move the old files aside and capture again. `Incompatible` already works this way for CDC1. The `capture.checkpoint_file` setting is removed, and because the config rejects unknown keys, an old config fails with a clear error that names the removed key.

## 7. Performance notes (none of this blocks correctness)

- **Group commit:** later, capture can fsync once for several small transactions that arrive close together. D3 and D5 already allow this: the watermark just moves further at once. We start with one fsync per transaction, which is today's behaviour, and benchmark later.
- Write path: each transaction is encoded into one reused buffer and written with a single `write_all` call.
- Read path: a reader skips records by their length without decoding them. That's how it rebuilds schemas quickly (D6).

## 8. Testing plan

1. **Fixed byte sequences.** For each value tag and each record type, a hand-checked byte sequence is written into the tests as a literal. Whole example segments go under `crates/trail/tests/golden/`. Encoding must produce exactly those bytes, and decoding them must return the original. This makes the spec in §4 enforceable.
2. **Property tests** (`proptest`, a new dev-dependency): encoding then decoding any random `RowValue`, `Image` or record returns the same value.
3. **Truncate at every byte:** write a small trail of several transactions, cut it off at *every* byte offset, run recovery, and check that the result is exactly the transactions up to the last complete `Commit`. This is what proves B3 is fixed.
4. **Corruption tests:** flip a bit before the last `Commit` and check that recovery refuses to start and gives the position (P5). Flip one bit in each of the two `HEAD` entries and check that readers fall back to the other entry.
5. **Process tests:** a second writer fails because of the lock (B5); resuming against a different `server_uuid` fails (B6); an idle binlog writes `Position` records (B7).
6. **Live tests**, extending `tests/live_mysql.rs` and running the CLI by hand:
   - capture of a 40 MiB `LONGBLOB` succeeds (the P1 regression);
   - after `kill -9` in the middle of a large transaction, a restart produces no duplicate and no partial transaction;
   - after `ALTER TABLE ADD COLUMN`, a second `TableSchema` appears.

## 9. Implementation plan (one commit each, pausing after each for your review)

| Step | Content | Fixes |
|---|---|---|
| 1 | `codec` module: varint, str, value tags, golden + property tests. Not wired into anything yet. | P1 (format) |
| 2 | Segment header, record frame, CRC32C, `write_atomic`, writer `LOCK`, 128 MiB default. Fixes that also apply to the current CDC2 code land now: the lock, `write_atomic` for the cursor and checkpoint, the LSN gap, the directory fsync, and making a checkpoint failure stop capture (B1, done early because it was a one-line change). CDC2 records keep their IEEE CRC until step 3 replaces them, because changing it would make existing CDC2 files unreadable. | B1, B2, B5, B8, B9 |
| 3 | Writer: unit-atomic append (`END_OF_UNIT` flag), recovery to the last complete unit (truncating only beyond `HEAD`), mid-file corruption fatal, `HEAD` watermark, truncate-at-every-byte test, writer refuses further writes after a failed one, `every_record` removed | P5, B3, B10 |
| 4 | Reader: watermark-bounded `next_unit` / `commit`, cursor checks, schema-preamble replay, concurrency test | B4 |
| 5a | Record layer: typed record bodies (§4.3), source-neutral column types in `changetrail-core`, the MySQL → neutral type mapping (checked against the row decoder), typed `add_record` / `commit_record` / `Record::decode`. Not yet used by the program | P2, P3 (format) |
| 5b | Capture switches to v3: `TableSchema` on change, ordered `Image`s, `SourceInfo` + `server_uuid` check, resume from the trail, `Position` records, `start_position`, open the trail before connecting to MySQL; demo consumer on the v3 reader; CDC2 code and `checkpoint.json` removed. Also fixes the known open item that transactions ended by a `COMMIT` statement (MyISAM) stayed buffered and merged into the next one | P2, P3, P4, B6, B7 |
| 6 | `changetrail trail dump` (JSON lines, for humans and debugging) and `changetrail trail verify`. Both are read-only and safe while capture runs. `dump` reads from the start with a cursor-less reader and stops at `HEAD`; `verify` checks storage (headers, CRCs, LSN continuity, unit boundaries, `HEAD`), record decoding, meaning (Begin/Commit pairs, `table_ref`s, image widths, every value against its column type and nullability) and every consumer cursor, and reports bytes after `HEAD` separately (unpublished, and the torn part recovery would cut) | (operations) |
| 7 | `docs/learning/03-trail-format-v3.md`, knowledge-base update, README limits | (docs) |

Steps 2–4 replace the internals of the `changetrail-storage` crate. Step 5 is the first point where the program behaves differently. The demo consumer moves to the new reader in step 5, because it reads what capture writes, and capture writes CDC2 until then.

## 10. Decisions (formerly open questions)

- **Q1. CRC32C:** use the `crc32c` crate. It is hardware-accelerated and falls back to software when the CPU can't help. It's added in step 2.
- **Q2. Column types:** add a source-neutral column type to `changetrail-core` in step 5. It starts small and grows when the ClickHouse sink needs more.
- **Q3. `sync_policy = "every_record"`:** removed. Under D3 it protects nothing.
- **Q4. `max_segment_size_mb`:** the default changes from 20 to **128 MiB**, in step 2.
