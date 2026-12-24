# 03 — Trail format v3: a trail that survives crashes and is its own checkpoint

- **Date:** 2026-12-24
- **Codebase state:** before = `b42d38f` (CDC2 trail + `checkpoint.json`); design `5033448`; implementation `61fca5e` (step 1) … `17efd86` (step 6)
- **Design document:** [`docs/design/trail-format-v3.md`](../design/trail-format-v3.md), the byte-level spec and the decisions (D1–D9) with their alternatives
- **Verified against:** MySQL 8.0.46 (Docker `mysql-test`)

The CDC2 trail worked in the happy path. Planning the ClickHouse sink meant asking what it could rely on after a crash, and the honest answer was "not much": a large value stopped capture, a crash could leave half a transaction followed by the whole one, and the saved position could disagree with the trail. Reading the trail and checkpoint code closely for the redesign turned up ten defects (B1–B10) on top of the five known limits (P1–P5). This note records what they were, how v3 removes each, and how that was proven.

---

## 1. What was wrong

**Known limits of CDC2**

| # | Problem | Effect |
|---|---|---|
| P1 | JSON payloads, bytes as hex, 64 MiB record cap | A value over ~32 MiB stopped capture (live: a 40 MiB `LONGBLOB`, `Trail record size 83886371 exceeds … 67108864`) |
| P2 | Rows stored as `HashMap<String, RowValue>` | Column order lost; every name repeated in every row |
| P3 | No schemas in the trail | A sink couldn't create or check its tables from the trail |
| P4 | Position kept twice: trail, then `checkpoint.json` | A crash between the two writes duplicated a transaction |
| P5 | Recovery truncated at the first bad record, wherever it was | One flipped bit silently deleted every committed transaction after it |

**Defects found while redesigning** (each got a test that failed before its fix)

| # | Defect | Fixed in |
|---|---|---|
| B1 | A failed checkpoint save was only logged; the next restart resumed from an older position | step 2 (then removed with the checkpoint in 5b) |
| B2 | Cursor and checkpoint were written to a temp file and renamed, but **neither the file nor its directory was fsynced**. `File::flush` does nothing for `std::fs::File` | step 2 (`write_atomic`) |
| B3 | A crash mid-transaction left valid `Begin`/`Change` records with no `Commit`. Recovery kept them, capture re-sent the whole transaction: consumers saw it one and a half times | step 3 |
| B4 | Consumers could read records not yet fsynced, or belonging to a transaction without `Commit`, and save their cursor mid-transaction | step 4 |
| B5 | Nothing stopped two `capture` processes from appending to the same segment | step 2 (writer lock) |
| B6 | The trail didn't record which server it came from; pointed at another server with the same binlog names, capture resumed at a meaningless position | step 5b |
| B7 | On an idle source the saved position never moved; once MySQL purged that binlog, the next restart failed with `ERROR 1236` | step 5b (`Position` records) |
| B8 | An LSN was used up before the record was encoded, so a too-large record left a gap | step 2 |
| B9 | Creating a segment file never fsynced the directory; a power loss could lose the whole file, including fsynced transactions in it | step 2 |
| B10 | After a failed write the writer carried on with a wrong size and offset | step 3 |

A known open item from the knowledge base was fixed along the way (step 5b): a transaction ended by a `COMMIT` *statement* (MyISAM writes no XID event) stayed buffered and was merged into the next transaction.

## 2. The design in one page

The details and the alternatives considered are in the design document; this is the shape.

```text
data/trail/
├── LOCK                  exclusive OS lock held by the one writer           (B5)
├── HEAD                  durable watermark: 2 × 64-byte slots, CRC each      (B4)
├── seg_0000000001.ctrl   64-byte header (magic, version, trail id, first LSN) + frames
└── consumers/<id>.cursor 64 bytes: trail id, segment, offset, LSN, CRC      (B2)

frame = [len u32][type u8][flags u8][reserved u16][LSN u64][body][CRC32C]
          flags bit 0 = END_OF_UNIT: last frame of an atomic unit
unit  = a transaction (Begin, TableSchema*, Change…, Commit) | Position | Ddl
        | a segment preamble (SourceInfo, TableSchema…)
```

Five ideas carry the whole design:

1. **A hand-written binary format, specified in a document** (D1). Not JSON (size, order), not `bincode`/`postcard`: those derive the bytes from the Rust types, so renaming an enum variant would silently change the file format. The encoder lives in [`codec.rs`](../../crates/trail/src/codec.rs) and [`record.rs`](../../crates/trail/src/record.rs); byte-exact tests make the spec enforceable.
2. **Whole units only** (D3). A transaction is encoded in memory, written with one `write_all`, fsynced, and only then published. Its last frame carries `END_OF_UNIT`, so the writer needs no knowledge of record types to find unit boundaries.
3. **`HEAD` decides what may be repaired** (D5). `HEAD` marks what readers may have seen. Recovery may cut anything *after* it (no one has seen it, and the source will send it again); anything wrong *before* it is fatal and left untouched. This one rule replaces both CDC2's over-eager truncation (P5) and its under-eager keeping of half transactions (B3).
4. **The trail is the checkpoint** (D4). Every unit capture writes ends with a record carrying the source position after it (`Commit`, `Position`, `Ddl`), and that record becomes durable in the same fsync as the data. There is nothing else to keep in step, so nothing can disagree (P4, B1).
5. **Schemas travel with the data** (D6). A `TableSchema` record precedes the first change that needs it, rows reference it by `table_ref` and list values in column order with a presence bitmap (P2, P3). Every segment opens with a preamble repeating `SourceInfo` and the current schemas, so any segment can be read without the ones before it.

## 3. How each piece works, and why

**Large values (P1).** Bytes are stored raw: a 40 MiB value costs 40 MiB + about 40 bytes. Records may be up to 1 GiB + 1 MiB, the largest MySQL row event plus headroom. Splitting values across records was considered and rejected: capture holds the whole event in memory anyway, and a sink needs the whole value to insert the row, so splitting would save memory at neither end. The old 64 MiB cap existed only to stop a corrupt length from causing a huge allocation; v3 instead checks every length against the bytes actually available (or the durable end) **before** allocating.

**Recovery (B3, P5, B10).** On startup the writer scans the newest segment with [`scan.rs`](../../crates/trail/src/scan.rs), which streams each body through the CRC in 64 KiB chunks so even a 1 GiB record needs no large buffer. It keeps everything up to the last `END_OF_UNIT` frame and cuts the rest, but only if the cut lies after `HEAD`. A newest segment whose header never reached the disk is removed if `HEAD` never pointed into it. After any failed write, fsync or `HEAD` update, the writer refuses further writes: after a failed `fsync` the kernel may already have dropped the dirty pages, so a retry can report success for data that never reached the disk (PostgreSQL's "fsyncgate", 2018). A restart, which runs recovery, is the only safe continuation.

**`HEAD` without fsync (B4).** `HEAD` is written *after* the data it describes is durable and is never fsynced itself. If an update is lost, `HEAD` is merely behind, which is safe: readers see a little less, and the writer republishes it at startup. Two slots written alternately, each with a CRC, mean a torn update always leaves the previous state readable (the trick file systems use for their superblocks).

**Readers (B4).** [`TrailReader`](../../crates/trail/src/reader.rs) never reads past `HEAD`, so inside its range an incomplete frame is damage, never "the writer isn't done yet". `next_unit()` returns whole units and `commit(&unit)` is the only way to move a cursor, so a cursor in the middle of a transaction can't be expressed. A cursor stores the trail id and the LSN at its offset; both are checked on open.

**Atomic small files (B2).** [`fsutil::write_atomic`](../../crates/trail/src/fsutil.rs): write a temp file in the same directory, fsync it, rename it over the target, fsync the directory. Rename alone is atomic (readers see old or new) but not durable.

**Capture (P4, B6, B7).** [`TrailOutput`](../../crates/capture/src/output.rs) opens the trail before MySQL is contacted, reads the resume state from the trail ([`tail.rs`](../../crates/trail/src/tail.rs)), refuses a server whose `@@server_uuid` differs from the trail's `SourceInfo`, and writes a `Position` record while the binlog is idle (at most every `position_interval_secs`).

**Tools.** `changetrail trail dump` prints every durable record as JSON lines without touching any cursor. `changetrail trail verify` checks the storage layer, that every body decodes, and the meaning: `Begin`/`Commit` pairs, known `table_ref`s, image widths, and that every value fits its column's type and nullability.

## 4. Evidence

**Size, measured rather than estimated.** The design document guessed v3 records would be 4–6× smaller. The same typical 10-column row (an unsigned id, text, decimal, int, datetime, enum, text, bit, timestamp, double), encoded both ways:

| Row | CDC2 | v3 |
|---|---|---|
| 10 typical columns | 662 bytes | 144 bytes (**4.6× smaller**) |
| 1 MiB blob | 2,097,399 bytes (2.000 × the value) | 1,048,616 bytes (value + 40) |
| 40 MiB blob | 83,886,327 bytes (over the 64 MiB cap) | 41,943,081 bytes (value + 41) |

**Tests that prove the fixes.** Each test was also checked against a deliberately broken implementation, to be sure it can fail:

| What | Test | Broken on purpose → |
|---|---|---|
| Codec frozen to the spec | byte-exact cases for every value tag and record shape | encoding `u16` big-endian → 3 tests fail |
| B3 / P5 | the trail cut at **every byte**, with `HEAD` current, one update behind, or missing: recovery keeps exactly the complete units and continues with the right LSN | keeping every valid frame (CDC2's rule) → fails |
| B4 | the reader must not return a unit beyond `HEAD` | reading to end of file → fails |
| Concurrency | a writer thread and a reader thread race through 400 transactions and 5+ segment rolls; the reader sees each exactly once, in order, never partially | 10 runs in a row passed |
| Type mapping | a real sample value for each of 31 MySQL column variants decodes to a variant its mapped `ColumnType` accepts | — |

**Live, against MySQL 8.0.46** (step 5b and 6):
- a 40 MiB `LONGBLOB` was captured;
- after `kill -9` during a burst that included a 2,000-row transaction, a brand-new consumer read the whole trail: every one of the 2,094 inserted rows appeared **exactly once**, LSNs strictly increasing;
- after an idle `FLUSH BINARY LOGS`, restart resumed in the new binlog file (B7);
- a second `capture` on the same trail was refused **before** opening a MySQL connection (B5);
- the same trail pointed at a throwaway second server was refused, naming both server UUIDs (B6);
- a conflicting `start_position`, an old CDC2 directory and a leftover `checkpoint.json` were each refused with instructions;
- `trail verify` on a copy with one flipped bit reported the damaged frame's offset and exited with 1.

## 5. Lessons

- **Decide what may be repaired by asking who could have seen it.** Bytes no reader has seen can be dropped and fetched again; bytes a reader may have consumed must never be silently changed. That single question settled torn tails, half transactions, lagging `HEAD` and mid-file damage.
- **One source of truth for progress.** When the data and the position are written separately, some crash will land between them. Put the position *in* the data, and make both durable with one fsync.
- **Rename is atomic, not durable.** Durability needs an fsync of the file *and* of its directory. `File::flush` on a `std::fs::File` does nothing.
- **A failed fsync can't be retried.** Stop writing and recover from what is on disk.
- **A watermark only needs to be safe when it lags.** Then it needs no fsync of its own; two CRC'd slots handle torn writes.
- **Specify file formats in bytes, not in types,** and pin the spec with byte-exact tests. A refactor should never be able to change what is on disk.
- **Make invalid states unrepresentable.** `RowChange::Insert` has no before-image to forget; `commit(&unit)` can't point mid-transaction; the frame header gets its LSN only after the body is valid.
- **Check a length against what exists before allocating for it.**
- **Test crashes exhaustively where you can.** Cutting the file at every byte found cases no hand-picked example would have.
- **Check that a test can fail** by breaking the code on purpose. A test that passes against broken code proves nothing.
- **Measure claims.** "4–6× smaller" was an estimate; 4.6× is a measurement.

## 6. Still open

| Issue | Plan |
|---|---|
| A whole transaction is held in memory until its commit, and readers return whole units | Spill large transactions to disk in capture; streaming units in the reader (same API) |
| File/position only; no GTIDs (the format already has fields for them) | Phase 1 |
| DDL is recorded but not acted on; a schema change is detected only when the next row arrives | DDL milestone |
| No retention: segments are never deleted | Operations milestone; delete segments every consumer has passed (the preamble already makes any segment self-contained) |
| With `sync_policy = "none"`, `HEAD` can run ahead of what is on disk, so a power loss can need manual repair | Documented; `none` is for tests and benchmarks |
| After a power loss, a consumer whose cursor is ahead of the (lagging) `HEAD` waits until the writer restarts | Acceptable: capture is normally restarted by a supervisor |
| The segment preamble repeats every schema ever captured; thousands of tables would make it large | An index file if it ever matters |
| `trail verify` reads the whole trail | Fine at current sizes; an incremental mode later |
