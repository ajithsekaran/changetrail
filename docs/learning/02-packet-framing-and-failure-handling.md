# 02 — Packet framing and failure handling

- **Date:** 2026-12-04
- **Codebase state:** before = commit `0959f4d` (CI); fixes in `632c918` (step 6a) and the step 6b commit
- **Files examined:** `crates/mysql-binlog/src/network.rs`, `crates/mysql-binlog/src/connection.rs`, `crates/cli/src/main.rs`
- **Verified against:** MySQL 8.0.46 (Docker `mysql-test`, `max_allowed_packet` = 64 MiB)

Phase 0 step 6 was planned as two small fixes. Testing each fix against the real server turned up five more bugs (and a later question turned up a sixth) in the same area: what the engine does when bytes are bigger, stranger or later than expected. This note records all of them.

---

## 1. How MySQL frames messages

Every message between client and server travels as one or more *frames*:

```text
Offset  Size  Field
0       3     payload_length   u24 little-endian, 0 ..= 0xFFFFFF
3       1     sequence_id      u8, +1 per frame within one exchange, wraps 255 -> 0
4       N     payload
```

Three bytes hold at most `0xFFFFFF` (16 MiB − 1). A longer message is split up:

```text
message of 20 MiB  ->  [len=0xFFFFFF seq=0][16 MiB−1 bytes]  [len=0x400001 seq=1][rest]
message of exactly 0xFFFFFF bytes  ->  [len=0xFFFFFF seq=0][...]  [len=0 seq=1]   <- empty trailer
```

The rule: **a frame of exactly `0xFFFFFF` bytes always means "more follows"**. So a message whose length is an exact multiple of `0xFFFFFF` must end with an empty frame, otherwise the reader waits for a continuation that never comes.

## 2. Bugs found

| # | Where | Bug | Effect | Found by |
|---|---|---|---|---|
| 1 | `network::read_packet` | Read one frame only; no reassembly | Any message ≥ 16 MiB is cut off. Live: a 20 MiB `LONGBLOB` stopped capture with `truncated BLOB data: need 20971520 bytes, 16777151 left`, and nothing was written | Planned (step 6b) |
| 2 | `network::write_packet` | Rejected payloads ≥ 16 MiB instead of splitting them | Could not send large commands | Planned (step 6b) |
| 3 | `Connection::query` | End of result set detected by first byte only: `0x00` (OK) or `0xFE` (EOF) | A row whose first column is `''` starts with `0x00`, the encoded length 0. A first value ≥ 16 MiB starts with `0xFE`, the 8-byte length marker. Either ends the result early. Live: `SELECT '' , 1 UNION ALL SELECT 'x', 2` returned **zero rows**, and the unread packets were then misread as replies to the next command | Code review while planning 6b |
| 4 | Demo consumer | `while let Ok(Some(r)) = reader.next_record()` | A corrupt trail and "caught up" behave the same, so the consumer silently retried forever | Planned (step 6a) |
| 5 | Capture loop | ERR packet on the binlog stream: print, `break`, return `Ok(())` | Process exited with **status 0** after MySQL refused it, so a supervisor sees a clean stop and does not restart or alert | Code review in 6a |
| 6 | 6 hand-written ERR parsers | Kept bytes `[9..]` only | The numeric error code (e.g. 1236 "binlog purged") was thrown away | Code review in 6a |
| 7 | Capture loop | `tokio::signal::ctrl_c()` created on every loop iteration | A Ctrl+C that arrives while the loop is busy (e.g. writing a large transaction) is **lost**. SIGTERM was not handled at all, so `docker stop` / Kubernetes always ended in a hard kill | Noticed when a live test hung; confirmed with a standalone experiment |
| 8 | `Connection::connect` | Assumed the server's first packet is always the greeting | When MySQL refuses a connection from the TCP connection alone (1040 Too many connections, 1129 Host blocked, 1130 Host not allowed), it sends an ERR packet **instead of** the greeting. Its `0xFF` byte was misread as the protocol version. Live: `Unsupported protocol version 255` instead of `ERROR 1040: Too many connections` | A question about ERR packets without a message (2026-12-10) |

## 3. How each was fixed

**1–2: framing** (`network.rs`). `read_packet` loops while frames are full, checks each continuation's sequence id is `previous + 1` (wrapping), and caps the total at 1 GiB, MySQL's largest possible `max_allowed_packet`, so a corrupt stream cannot make us allocate without limit. It reads each frame straight into the end of one growing buffer, with no temporary copy. `write_packet` splits into frames and always stops after a *short* frame. That one rule covers the empty payload, exact multiples (empty trailer) and everything else. Both functions are now generic over `AsyncRead`/`AsyncWrite`, so the unit tests use an in-memory pipe (`tokio::io::duplex`) and TLS can reuse them. `write_packet` also flushes, because buffered transports such as TLS hold bytes until flushed.

**3: result sets.** We don't request `CLIENT_DEPRECATE_EOF`, so rows end with an EOF packet: first byte `0xFE` **and fewer than 9 bytes**. `is_eof_packet()` encodes exactly that. The column-definitions terminator is now checked too, and a row with leftover bytes after its last column is an error rather than silently ignored, since leftover bytes mean we are out of sync with the server.

**4: consumer.** An explicit `match` handles the three outcomes. Its `JoinHandle` is a branch of the capture loop's `select!`, so a consumer failure stops the engine.

**5–6: server errors.** `protocol::err::ErrPacket { code, sql_state, message }` and `MySqlError::Server(ErrPacket)`. Everything that ends the binlog stream returns an error: an ERR packet, an EOF packet, an empty packet or an unknown first byte.

**7: signals.** `ShutdownSignals` registers SIGINT and SIGTERM listeners once, before the loop. A registered listener buffers a signal until it is polled; a fresh `ctrl_c()` future only sees signals sent after it is created.

**8: refused before the greeting.** `connect` checks the first packet with `ErrPacket::is_err` before parsing it as a greeting. Captured on the wire (MySQL 8.0.46, `max_connections` exceeded): `ff 10 04 54 6f 6f 20 6d 61 6e 79 …`, which is code 1040 followed directly by the message, with **no `#` and no SQLSTATE**, because no capabilities have been agreed at that point. `Display` now leaves out the SQLSTATE and message when they are empty, instead of printing a dangling `: `.

## 4. Lessons

- **`while let` hides variants.** It stops on anything that does not match, so an error looks the same as "no data". Use `match` whenever the non-matching cases mean different things.
- **A spawned task's failure is invisible unless someone awaits its `JoinHandle`.** Its result has two layers: the outer `Result` reports a panic or cancellation (`JoinError`), and the inner one is the task's own result.
- **Exit codes are an interface.** systemd, Docker and Kubernetes decide whether to restart or alert based on them.
- **Branch on error codes, not message text.**
- **Any server packet can be an ERR packet**, including the very first one. Check for `0xFF` before parsing a packet as the type you expect.
- **Never classify packets by first byte alone** when payload data can begin with the same byte.
- **Signals and `select!`:** create long-lived listeners outside the loop. Futures created inside a loop are new each iteration and may miss events that happened in between.
- **Test against the real server, and test the old build too.** Bugs 1 and 3 were reproduced failing before the fix and passing after it (`crates/mysql-binlog/tests/live_mysql.rs`). Bug 7 only showed up because a live test hung.
- **Make sure you are testing the binary you think you are.** `cargo test` and `cargo clippy` do not rebuild `target/debug/<bin>`; one false alarm in this step came from running a stale binary. Run `cargo build` first.

## 5. Still open (found, not yet fixed)

> **Update 2026-12-24:** all three items below are resolved by trail format v3. See [03 — Trail format v3](03-trail-format-v3.md).

| Issue | Evidence | Plan |
|---|---|---|
| **Values over about 32 MiB cannot be captured.** Trail payloads are JSON with binary data as hex, so a value takes about twice its size on disk, and records are capped at 64 MiB | Live: a 40 MiB `LONGBLOB` stopped capture with `Trail record size 83886371 exceeds maximum allowable limit of 67108864 bytes`. A 20 MiB blob made a 42 MiB record. MySQL allows rows up to `max_allowed_packet` (≤ 1 GiB) | Trail format redesign: a binary payload encoding (raw bytes, no hex or JSON) and splitting values larger than a record limit across several records |
| A single trail record larger than `max_segment_size` makes a segment exceed its configured size | The 20 MiB blob produced a 42 MiB segment; segment 1 held only the 154-byte Begin record | Same redesign: decide whether oversized records get their own segment or are always split |
| Checkpoint save failure only logs a warning | `main.rs`: `if let Err(e) = checkpoint_mgr.save(&cp) { warn!(..) }` | Trail as the single source of truth for position (trail hardening) |
