use super::*;
use crate::head::HEAD_FILE_NAME;
use crate::writer::{SyncPolicy, TrailWriter, UnitInfo, WriterOptions};

const SCHEMA: u8 = 0x02;
const BEGIN: u8 = 0x03;
const CHANGE: u8 = 0x04;
const COMMIT: u8 = 0x05;

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("v3r_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn writer(dir: &Path) -> TrailWriter {
    TrailWriter::open(dir, WriterOptions::default()).unwrap()
}

fn small_segments(dir: &Path) -> TrailWriter {
    let options = WriterOptions {
        max_segment_size: 300,
        sync_policy: SyncPolicy::OnCommit,
    };
    TrailWriter::open(dir, options).unwrap()
}

fn write_tx(w: &mut TrailWriter, tag: u8, changes: usize) -> UnitInfo {
    let mut unit = w.begin_unit().unwrap();
    unit.record(BEGIN, |e| e.u8(tag)).unwrap();
    for i in 0..changes {
        unit.record(CHANGE, |e| e.str(&format!("tx {tag} row {i}")))
            .unwrap();
    }
    unit.commit(COMMIT, |e| e.u8(tag)).unwrap()
}

fn types(unit: &Unit) -> Vec<u8> {
    unit.records().iter().map(|r| r.record_type).collect()
}

/// Every unit currently readable.
fn drain(r: &mut TrailReader) -> Vec<Unit> {
    let mut out = Vec::new();
    while let Some(unit) = r.next_unit().unwrap() {
        out.push(unit);
    }
    out
}

#[test]
fn reads_whole_units_in_order_and_tails_new_ones() {
    let dir = test_dir("tail");
    let mut w = writer(&dir);
    let a = write_tx(&mut w, 1, 2);
    write_tx(&mut w, 2, 0);

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    assert_eq!(units.len(), 2);
    assert_eq!(types(&units[0]), [BEGIN, CHANGE, CHANGE, COMMIT]);
    assert_eq!((units[0].first_lsn(), units[0].last_lsn()), (1, 4));
    assert_eq!(
        (units[0].offset(), units[0].end_offset()),
        (a.offset, a.offset + a.len)
    );
    assert_eq!(units[0].records()[1].body, {
        let mut b = Vec::new();
        crate::codec::Encoder::new(&mut b).str("tx 1 row 0");
        b
    });
    assert_eq!(types(&units[1]), [BEGIN, COMMIT]);

    // Caught up; a new unit appears once the writer publishes it.
    assert!(r.next_unit().unwrap().is_none());
    write_tx(&mut w, 3, 1);
    let next = r.next_unit().unwrap().unwrap();
    assert_eq!(next.first_lsn(), 7);
    assert!(r.next_unit().unwrap().is_none());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn never_reads_beyond_head() {
    // The second unit is complete on disk, but HEAD doesn't include it
    // (its update was lost): readers must not see it yet.
    let dir = test_dir("beyond_head");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let head_after_first = fs::read(dir.join(HEAD_FILE_NAME)).unwrap();
    write_tx(&mut w, 2, 0);
    drop(w);
    fs::write(dir.join(HEAD_FILE_NAME), head_after_first).unwrap();

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    assert_eq!(drain(&mut r).len(), 1);

    // When the writer restarts it republishes HEAD from the trail itself.
    drop(writer(&dir));
    let second = r.next_unit().unwrap().unwrap();
    assert_eq!(second.first_lsn(), 3);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn resumes_after_the_last_committed_unit_not_the_last_read() {
    let dir = test_dir("resume");
    let mut w = writer(&dir);
    for tag in 1..=3 {
        write_tx(&mut w, tag, 1);
    }
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    r.commit(&units[0]).unwrap(); // only the first was applied
    assert_eq!(r.cursor().last_lsn, 3);
    drop(r);

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let again = drain(&mut r);
    assert_eq!(again, units[1..]);
    // Committing a later unit without each earlier one is fine (batching).
    r.commit(&again[1]).unwrap();
    drop(r);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    assert!(r.next_unit().unwrap().is_none());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn commit_rejects_units_behind_the_cursor_or_not_yet_read() {
    let dir = test_dir("commit_order");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    write_tx(&mut w, 2, 0);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    r.commit(&units[1]).unwrap();
    let err = r.commit(&units[0]).unwrap_err();
    assert!(err.to_string().contains("cannot commit"), "{err}");

    // A unit read by another reader, beyond what this one has returned.
    let mut ahead = TrailReader::open(&dir, "c2").unwrap();
    write_tx(&mut w, 3, 0);
    let mut behind = TrailReader::open(&dir, "c3").unwrap();
    let third = drain(&mut ahead).pop().unwrap();
    assert!(behind.commit(&third).is_err());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn consumers_have_independent_cursors() {
    let dir = test_dir("independent");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    write_tx(&mut w, 2, 0);
    let mut fast = TrailReader::open(&dir, "fast").unwrap();
    let mut slow = TrailReader::open(&dir, "slow-1").unwrap();
    let all = drain(&mut fast);
    fast.commit(&all[1]).unwrap();
    let first = slow.next_unit().unwrap().unwrap();
    slow.commit(&first).unwrap();
    assert_eq!(
        TrailReader::open(&dir, "fast").unwrap().cursor().last_lsn,
        4
    );
    assert_eq!(
        TrailReader::open(&dir, "slow-1").unwrap().cursor().last_lsn,
        2
    );
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn crosses_segments_and_rebuilds_schemas_from_the_segment_start() {
    let dir = test_dir("segments");
    let mut w = small_segments(&dir);
    w.set_preamble(vec![(SCHEMA, b"t1 v1".to_vec())]);
    for tag in 0..10 {
        write_tx(&mut w, tag, 2);
    }
    assert!(w.current_segment_id() >= 3);

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    let mut expected_lsn = 1;
    for unit in &units {
        for rec in unit.records() {
            assert_eq!(rec.lsn, expected_lsn);
            expected_lsn += 1;
        }
    }
    assert_eq!(expected_lsn, w.next_lsn());
    // Each segment after the first starts with a preamble unit.
    let preambles: Vec<&Unit> = units.iter().filter(|u| types(u) == [SCHEMA]).collect();
    assert_eq!(preambles.len() as u64, w.current_segment_id() - 1);
    assert!(preambles.iter().all(|u| u.offset() == HEADER_LEN));

    // Commit a transaction in the last segment, then restart: the records
    // before the cursor start with that segment's preamble.
    let last_tx = units.iter().rev().find(|u| types(u)[0] == BEGIN).unwrap();
    r.commit(last_tx).unwrap();
    drop(r);
    let r = TrailReader::open(&dir, "c1").unwrap();
    let mut before = Vec::new();
    r.for_each_record_before_position(|rec| {
        before.push((rec.record_type, rec.body.clone()));
        Ok(())
    })
    .unwrap();
    assert_eq!(before[0], (SCHEMA, b"t1 v1".to_vec()));
    assert_eq!(before.last().unwrap().0, COMMIT);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn damage_inside_head_is_an_error_not_a_wait() {
    let dir = test_dir("damage");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let second = write_tx(&mut w, 2, 1);
    drop(w);
    let path = segment_path(&dir, 1);
    let mut bytes = fs::read(&path).unwrap();
    bytes[(second.offset + 18) as usize] ^= 0x01;
    fs::write(&path, bytes).unwrap();

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    assert!(r.next_unit().unwrap().is_some());
    let err = r.next_unit().unwrap_err();
    assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    assert!(
        err.to_string()
            .contains(&format!("offset {}", second.offset)),
        "{err}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_cursor_from_another_trail_is_refused() {
    let dir = test_dir("other_trail");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let unit = r.next_unit().unwrap().unwrap();
    r.commit(&unit).unwrap();
    drop((r, w));

    // The trail is recreated, but the consumers directory survives.
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            fs::remove_file(path).unwrap();
        }
    }
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let err = TrailReader::open(&dir, "c1").err().unwrap();
    assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
    assert!(err.to_string().contains("recreated"), "{err}");
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_cursor_that_does_not_fit_the_trail_is_refused() {
    let dir = test_dir("bad_cursor");
    let mut w = writer(&dir);
    let unit = write_tx(&mut w, 1, 2);
    let trail_id = w.trail_id();
    drop(w);
    let write_cursor = |offset: u64, last_lsn: u64| {
        let cursor = Cursor {
            trail_id,
            segment_id: 1,
            offset,
            last_lsn,
        };
        fs::create_dir_all(dir.join(CONSUMERS_DIR)).unwrap();
        fs::write(Cursor::path(&dir, "c1"), cursor.encode()).unwrap();
    };
    let end = unit.offset + unit.len;
    let cases = [
        (end, 3, "has LSN 4"),                  // right place, wrong LSN
        (unit.offset + 21, 1, "inside a unit"), // after the Begin frame
        (unit.offset + 5, 0, "inside a frame"),
        (end + 100, 4, "ends before"),
        (HEADER_LEN, 5, "starts at LSN 1"),
    ];
    for (offset, lsn, expected) in cases {
        write_cursor(offset, lsn);
        let err = TrailReader::open(&dir, "c1").err().unwrap();
        assert!(err.to_string().contains(expected), "{offset}/{lsn}: {err}");
    }
    write_cursor(end, 4);
    TrailReader::open(&dir, "c1").unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_damaged_cursor_file_is_corrupt() {
    let dir = test_dir("damaged_cursor");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let unit = r.next_unit().unwrap().unwrap();
    r.commit(&unit).unwrap();
    let path = Cursor::path(&dir, "c1");
    let mut bytes = fs::read(&path).unwrap();
    bytes[33] ^= 0x01;
    fs::write(&path, &bytes).unwrap();
    let err = TrailReader::open(&dir, "c1").err().unwrap();
    assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    fs::write(&path, &bytes[..10]).unwrap();
    assert!(TrailReader::open(&dir, "c1").is_err());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_cursor_ahead_of_a_lagging_head_waits_instead_of_failing() {
    // After a power loss HEAD (never fsynced) can be older than a cursor
    // that was saved durably. Until the writer restarts, there's simply
    // nothing new to read.
    let dir = test_dir("lagging_head");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 0);
    let old_head = fs::read(dir.join(HEAD_FILE_NAME)).unwrap();
    write_tx(&mut w, 2, 0);
    drop(w);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    r.commit(&units[1]).unwrap();
    drop(r);
    fs::write(dir.join(HEAD_FILE_NAME), old_head).unwrap();

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    assert!(r.next_unit().unwrap().is_none());
    let mut w = writer(&dir);
    write_tx(&mut w, 3, 0);
    assert_eq!(r.next_unit().unwrap().unwrap().first_lsn(), 5);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn consumer_ids_cannot_escape_the_trail_directory() {
    let dir = test_dir("ids");
    drop(writer(&dir));
    let too_long = "x".repeat(65);
    for bad in ["", "../evil", "a/b", "a.b", "naïve", too_long.as_str()] {
        let err = TrailReader::open(&dir, bad).err().unwrap();
        assert!(
            err.to_string().contains("invalid consumer id"),
            "{bad:?}: {err}"
        );
    }
    TrailReader::open(&dir, "Click_House-1").unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_directory_without_a_trail_is_an_error() {
    let dir = test_dir("no_trail");
    fs::create_dir_all(&dir).unwrap();
    let err = TrailReader::open(&dir, "c1").err().unwrap();
    assert!(err.to_string().contains("HEAD is missing"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cursor_layout_round_trips() {
    let cursor = Cursor {
        trail_id: TrailId::from_bytes([3; 16]),
        segment_id: 9,
        offset: 1234,
        last_lsn: 77,
    };
    let bytes = cursor.encode();
    assert_eq!(&bytes[0..4], b"CTCR");
    assert_eq!(Cursor::decode(&bytes).unwrap(), cursor);
}

#[test]
fn a_reader_running_alongside_the_writer_sees_every_unit_once_in_order() {
    // Real concurrency: HEAD updates, segment rolls and appends race with
    // the reader. It must never see a partial unit, a gap or a duplicate.
    const UNITS: u64 = 400;
    let dir = test_dir("concurrent");
    let options = WriterOptions {
        max_segment_size: 2_000,
        sync_policy: SyncPolicy::None,
    };
    let mut w = TrailWriter::open(&dir, options).unwrap();
    w.set_preamble(vec![(SCHEMA, b"schema".to_vec())]);
    let writer_thread = std::thread::spawn(move || {
        for tag in 0..UNITS {
            write_tx(&mut w, tag as u8, (tag % 4) as usize);
        }
        w.current_segment_id()
    });

    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let mut transactions = 0;
    let mut expected_lsn = 1;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while transactions < UNITS {
        assert!(std::time::Instant::now() < deadline, "reader stalled");
        match r.next_unit().unwrap() {
            Some(unit) => {
                for rec in unit.records() {
                    assert_eq!(rec.lsn, expected_lsn);
                    expected_lsn += 1;
                }
                let t = types(&unit);
                if t[0] == BEGIN {
                    assert_eq!(*t.last().unwrap(), COMMIT, "partial transaction");
                    assert_eq!(unit.records()[0].body, [transactions as u8]);
                    transactions += 1;
                }
                // Commit in batches, as a real consumer would (each commit
                // is an fsync).
                if transactions % 25 == 0 {
                    r.commit(&unit).unwrap();
                }
            }
            None => std::thread::yield_now(),
        }
    }
    let segments = writer_thread.join().unwrap();
    assert!(
        segments > 5,
        "test should cross several segments, got {segments}"
    );
    assert!(r.next_unit().unwrap().is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn open_from_start_reads_everything_and_writes_nothing() {
    let dir = test_dir("from_start");
    let mut w = writer(&dir);
    write_tx(&mut w, 1, 1);
    write_tx(&mut w, 2, 0);
    // A real consumer has moved on; the tool must not care or interfere.
    let mut consumer = TrailReader::open(&dir, "c1").unwrap();
    let first = consumer.next_unit().unwrap().unwrap();
    consumer.commit(&first).unwrap();

    let mut tool = TrailReader::open_from_start(&dir).unwrap();
    let units = drain(&mut tool);
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].first_lsn(), 1);
    let err = tool.commit(&units[1]).unwrap_err();
    assert!(err.to_string().contains("can't commit"), "{err}");

    let cursors: Vec<_> = fs::read_dir(dir.join(CONSUMERS_DIR)).unwrap().collect();
    assert_eq!(cursors.len(), 1, "only c1's cursor exists");
    assert_eq!(TrailReader::open(&dir, "c1").unwrap().cursor().last_lsn, 3);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_cursor_behind_a_damaged_frame_says_so() {
    let dir = test_dir("cursor_damaged");
    let mut w = writer(&dir);
    let first = write_tx(&mut w, 1, 0);
    write_tx(&mut w, 2, 0);
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let units = drain(&mut r);
    r.commit(&units[1]).unwrap();
    drop((r, w));
    let path = segment_path(&dir, 1);
    let mut bytes = fs::read(&path).unwrap();
    bytes[(first.offset + 17) as usize] ^= 0x01;
    fs::write(&path, bytes).unwrap();
    let err = TrailReader::open(&dir, "c1").err().unwrap();
    assert!(
        err.to_string()
            .contains(&format!("frame at offset {}", first.offset)),
        "{err}"
    );
    assert!(err.to_string().contains("is damaged"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}
