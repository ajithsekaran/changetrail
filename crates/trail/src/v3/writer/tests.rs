use super::*;
use crate::frame::{self, Decoded};
use crate::head::HEAD_FILE_NAME;
use crate::lock::LOCK_FILE_NAME;

// Record types are interpreted one layer up; the writer only needs bytes.
const SCHEMA: u8 = 0x02;
const BEGIN: u8 = 0x03;
const CHANGE: u8 = 0x04;
const COMMIT: u8 = 0x05;

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("v3w_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn opts(max_segment_size: u64) -> WriterOptions {
    WriterOptions {
        max_segment_size,
        sync_policy: SyncPolicy::OnCommit,
    }
}

fn open(dir: &Path) -> TrailWriter {
    TrailWriter::open(dir, WriterOptions::default()).unwrap()
}

/// A transaction-shaped unit: Begin, `changes` × Change, Commit.
fn write_tx(w: &mut TrailWriter, tag: u8, changes: usize) -> UnitInfo {
    let mut unit = w.begin_unit().unwrap();
    unit.record(BEGIN, |e| e.u8(tag)).unwrap();
    for i in 0..changes {
        unit.record(CHANGE, |e| {
            e.u8(tag);
            e.str(&format!("row {i} of tx {tag}"));
        })
        .unwrap();
    }
    unit.commit(COMMIT, |e| e.u8(tag)).unwrap()
}

fn seg(dir: &Path, id: u64) -> PathBuf {
    dir.join(segment_file_name(id))
}

fn seg_len(dir: &Path, id: u64) -> u64 {
    fs::metadata(seg(dir, id)).unwrap().len()
}

/// Every frame in a segment file: (type, flags, lsn, body).
fn frames_of(path: &Path) -> Vec<(u8, u8, u64, Vec<u8>)> {
    let bytes = fs::read(path).unwrap();
    let mut rest = &bytes[SEGMENT_HEADER_LEN..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let Decoded::Complete { frame, len } = frame::decode(rest).unwrap() else {
            panic!("incomplete frame in {}", path.display());
        };
        out.push((
            frame.record_type,
            frame.flags,
            frame.lsn,
            frame.body.to_vec(),
        ));
        rest = &rest[len..];
    }
    out
}

fn flip(path: &Path, offset: u64) {
    let mut bytes = fs::read(path).unwrap();
    bytes[offset as usize] ^= 0x40;
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_new_trail_has_segment_1_head_and_lock() {
    let dir = test_dir("new");
    let w = open(&dir);
    assert!(w.recovery().created);
    assert_eq!((w.current_segment_id(), w.next_lsn()), (1, 1));
    assert_eq!(seg_len(&dir, 1), HEADER_LEN);
    let header = read_segment_header(&seg(&dir, 1)).unwrap();
    assert_eq!((header.trail_id, header.first_lsn), (w.trail_id(), 1));
    let head = read_head(&dir).unwrap().unwrap();
    assert_eq!(
        (
            head.trail_id,
            head.segment_id,
            head.end_offset,
            head.last_lsn
        ),
        (w.trail_id(), 1, HEADER_LEN, 0)
    );
    assert!(dir.join(LOCK_FILE_NAME).exists());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn units_get_consecutive_lsns_and_survive_a_restart() {
    let dir = test_dir("lsns");
    let mut w = open(&dir);
    let trail_id = w.trail_id();
    let a = write_tx(&mut w, 1, 2);
    let b = write_tx(&mut w, 2, 2);
    assert_eq!((a.first_lsn, a.last_lsn, a.offset), (1, 4, HEADER_LEN));
    assert_eq!(
        (b.first_lsn, b.last_lsn, b.offset),
        (5, 8, a.offset + a.len)
    );
    let head = read_head(&dir).unwrap().unwrap();
    assert_eq!((head.end_offset, head.last_lsn), (b.offset + b.len, 8));
    drop(w);

    let mut w = open(&dir);
    assert_eq!(w.trail_id(), trail_id);
    assert_eq!(w.next_lsn(), 9);
    assert_eq!(*w.recovery(), RecoveryReport::default());
    let c = write_tx(&mut w, 3, 0);
    assert_eq!((c.first_lsn, c.last_lsn), (9, 10));

    // Only the last frame of each unit carries END_OF_UNIT.
    let flags: Vec<(u8, u8)> = frames_of(&seg(&dir, 1))
        .iter()
        .map(|f| (f.0, f.1))
        .collect();
    assert_eq!(
        flags,
        [
            (BEGIN, 0),
            (CHANGE, 0),
            (CHANGE, 0),
            (COMMIT, 1),
            (BEGIN, 0),
            (CHANGE, 0),
            (CHANGE, 0),
            (COMMIT, 1),
            (BEGIN, 0),
            (COMMIT, 1),
        ]
    );
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_dropped_unit_writes_nothing() {
    let dir = test_dir("dropped");
    let mut w = open(&dir);
    {
        let mut unit = w.begin_unit().unwrap();
        unit.record(BEGIN, |e| e.u8(1)).unwrap();
        // dropped without commit, e.g. the source rolled back
    }
    assert_eq!((w.next_lsn(), w.current_segment_size()), (1, HEADER_LEN));
    assert_eq!(write_tx(&mut w, 2, 0).first_lsn, 1);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

/// The crash test for defect B3. A trail is cut at every possible byte, as
/// a crash during a write could leave it, with HEAD in each state it could
/// have been in: up to date, one update behind (lost on power failure), or
/// missing. Recovery must always keep exactly the complete units and
/// continue with the right LSN.
#[test]
fn truncation_at_every_byte_recovers_to_the_last_complete_unit() {
    let src = test_dir("every_byte_src");
    let mut w = open(&src);
    // (end offset, last LSN, HEAD file bytes) after creation and each unit
    let mut states = vec![(
        HEADER_LEN,
        0u64,
        fs::read(src.join(HEAD_FILE_NAME)).unwrap(),
    )];
    for (tag, changes) in [(1, 0), (2, 3), (3, 1), (4, 2)] {
        let info = write_tx(&mut w, tag, changes);
        states.push((
            info.offset + info.len,
            info.last_lsn,
            fs::read(src.join(HEAD_FILE_NAME)).unwrap(),
        ));
    }
    let segment = fs::read(seg(&src, 1)).unwrap();
    drop(w);

    // fsync is not what this test is about (no test can observe it), and
    // ~2,400 opens with real fsyncs take seconds on macOS (F_FULLFSYNC).
    let fast = WriterOptions {
        sync_policy: SyncPolicy::None,
        ..WriterOptions::default()
    };
    let dir = test_dir("every_byte");
    for cut in HEADER_LEN..=segment.len() as u64 {
        // The newest state whose data fits in `cut` bytes.
        let newest = states.iter().rposition(|s| s.0 <= cut).unwrap();
        let (expect_end, expect_last_lsn, _) = &states[newest];
        let head_variants = [Some(newest), newest.checked_sub(1), None];
        for head in head_variants {
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(seg(&dir, 1), &segment[..cut as usize]).unwrap();
            if let Some(i) = head {
                fs::write(dir.join(HEAD_FILE_NAME), &states[i].2).unwrap();
            }

            let mut w = TrailWriter::open(&dir, fast)
                .unwrap_or_else(|e| panic!("cut {cut}, HEAD {head:?}: {e}"));
            assert_eq!(seg_len(&dir, 1), *expect_end, "cut {cut}, HEAD {head:?}");
            assert_eq!(
                w.next_lsn(),
                expect_last_lsn + 1,
                "cut {cut}, HEAD {head:?}"
            );
            assert_eq!(w.recovery().truncated_bytes, cut - expect_end);

            // The repaired trail takes new units and reopens cleanly.
            write_tx(&mut w, 9, 1);
            drop(w);
            let w = TrailWriter::open(&dir, fast).unwrap();
            assert_eq!(w.next_lsn(), expect_last_lsn + 4);
            assert_eq!(w.recovery().truncated_bytes, 0);
        }
    }
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&src).unwrap();
}

#[test]
fn damage_inside_head_is_fatal_and_nothing_is_cut() {
    let dir = test_dir("damage_inside");
    let mut w = open(&dir);
    write_tx(&mut w, 1, 1);
    let second = write_tx(&mut w, 2, 1);
    write_tx(&mut w, 3, 1);
    drop(w);
    let len_before = seg_len(&dir, 1);

    flip(&seg(&dir, 1), second.offset + 20); // inside the second unit
    let err = TrailWriter::open(&dir, WriterOptions::default())
        .err()
        .unwrap();
    assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    let msg = err.to_string();
    assert!(
        msg.contains("segment 1") && msg.contains(&format!("offset {}", second.offset)),
        "{msg}"
    );
    assert!(msg.contains("not repaired"), "{msg}");
    assert_eq!(
        seg_len(&dir, 1),
        len_before,
        "committed data must not be cut"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn damage_beyond_head_is_cut_off() {
    let dir = test_dir("damage_beyond");
    let mut w = open(&dir);
    write_tx(&mut w, 1, 1);
    let second = write_tx(&mut w, 2, 1);
    let head_after_second = fs::read(dir.join(HEAD_FILE_NAME)).unwrap();
    let third = write_tx(&mut w, 3, 1);
    drop(w);

    // The HEAD update for the third unit was lost, and its bytes are damaged.
    fs::write(dir.join(HEAD_FILE_NAME), head_after_second).unwrap();
    flip(&seg(&dir, 1), third.offset + 20);
    let w = open(&dir);
    assert_eq!(seg_len(&dir, 1), second.offset + second.len);
    assert_eq!(w.next_lsn(), second.last_lsn + 1);
    assert_eq!(w.recovery().truncated_bytes, third.len);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn zeros_left_after_a_crash_are_cut_off() {
    let dir = test_dir("zeros");
    let mut w = open(&dir);
    let unit = write_tx(&mut w, 1, 2);
    drop(w);
    let mut bytes = fs::read(seg(&dir, 1)).unwrap();
    bytes.extend_from_slice(&[0u8; 4096]);
    fs::write(seg(&dir, 1), bytes).unwrap();

    let w = open(&dir);
    assert_eq!(w.recovery().truncated_bytes, 4096);
    assert_eq!(seg_len(&dir, 1), unit.offset + unit.len);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn head_ahead_of_the_data_is_fatal() {
    // HEAD says two units were durable, but the file only holds one: data
    // that readers may have consumed is gone. Never paper over that.
    let dir = test_dir("head_ahead");
    let mut w = open(&dir);
    let first = write_tx(&mut w, 1, 1);
    write_tx(&mut w, 2, 1);
    drop(w);
    let file = OpenOptions::new().write(true).open(seg(&dir, 1)).unwrap();
    file.set_len(first.offset + first.len).unwrap();
    drop(file);

    let err = TrailWriter::open(&dir, WriterOptions::default())
        .err()
        .unwrap();
    assert!(matches!(err, TrailError::Corrupt(_)), "{err}");
    assert!(err.to_string().contains("durable"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn segments_roll_and_each_starts_with_the_preamble() {
    let dir = test_dir("roll");
    let mut w = TrailWriter::open(&dir, opts(300)).unwrap();
    w.set_preamble(vec![
        (SCHEMA, b"schema of t1".to_vec()),
        (SCHEMA, b"schema of t2".to_vec()),
    ]);
    for tag in 0..12 {
        write_tx(&mut w, tag, 2);
    }
    let last_id = w.current_segment_id();
    assert!(last_id >= 3, "expected several segments, got {last_id}");
    let next_lsn = w.next_lsn();
    drop(w);

    let mut expected_lsn = 1;
    for id in 1..=last_id {
        let header = read_segment_header(&seg(&dir, id)).unwrap();
        assert_eq!(header.first_lsn, expected_lsn, "segment {id}");
        let frames = frames_of(&seg(&dir, id));
        if id > 1 {
            // The preamble is a unit of its own at the start of the segment.
            assert_eq!(frames[0].0, SCHEMA);
            assert_eq!(frames[0].3, b"schema of t1");
            assert_eq!((frames[1].0, frames[1].1), (SCHEMA, FLAG_END_OF_UNIT));
            assert_eq!(frames[1].3, b"schema of t2");
        }
        for f in &frames {
            assert_eq!(f.2, expected_lsn, "LSNs continue across segments");
            expected_lsn += 1;
        }
    }
    assert_eq!(expected_lsn, next_lsn);
    assert_eq!(read_head(&dir).unwrap().unwrap().segment_id, last_id);

    let w = TrailWriter::open(&dir, opts(300)).unwrap();
    assert_eq!((w.current_segment_id(), w.next_lsn()), (last_id, next_lsn));
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_segment_whose_header_never_reached_disk_is_removed() {
    let dir = test_dir("torn_roll");
    let mut w = open(&dir);
    write_tx(&mut w, 1, 1);
    let next_lsn = w.next_lsn();
    drop(w);
    // A crash right after creating segment 2, before its header was synced.
    fs::write(seg(&dir, 2), [0u8; 10]).unwrap();

    let mut w = open(&dir);
    assert_eq!(w.recovery().removed_segments, [2]);
    assert!(!seg(&dir, 2).exists());
    assert_eq!((w.current_segment_id(), w.next_lsn()), (1, next_lsn));
    // Rolling again recreates segment 2 properly.
    w.roll_segment().unwrap();
    assert_eq!(
        read_segment_header(&seg(&dir, 2)).unwrap().first_lsn,
        next_lsn
    );
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_failed_write_stops_the_writer_until_restart() {
    let dir = test_dir("poisoned");
    let mut w = open(&dir);
    let good = write_tx(&mut w, 1, 1);
    w.fail_next_write = true;
    let mut unit = w.begin_unit().unwrap();
    unit.record(BEGIN, |e| e.u8(2)).unwrap();
    assert!(unit.commit(COMMIT, |e| e.u8(2)).is_err());

    // Defect B10: no further writes with unknown file state.
    let err = w.begin_unit().err().unwrap();
    assert!(err.to_string().contains("restart"), "{err}");
    assert!(w.roll_segment().is_err());
    drop(w);

    let w = open(&dir);
    assert_eq!(w.next_lsn(), good.last_lsn + 1);
    assert_eq!(seg_len(&dir, 1), good.offset + good.len);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_cdc2_directory_is_refused() {
    let dir = test_dir("cdc2");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("trail_000001.dat"), b"CDC2...").unwrap();
    let err = TrailWriter::open(&dir, WriterOptions::default())
        .err()
        .unwrap();
    assert!(matches!(err, TrailError::Incompatible(_)), "{err}");
    assert!(err.to_string().contains("CDC2"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_segment_from_another_trail_is_refused() {
    let a = test_dir("mix_a");
    let b = test_dir("mix_b");
    let mut wa = open(&a);
    write_tx(&mut wa, 1, 0);
    drop(wa);
    let mut wb = open(&b);
    write_tx(&mut wb, 1, 0);
    wb.roll_segment().unwrap();
    drop(wb);
    fs::copy(seg(&b, 2), seg(&a, 2)).unwrap();

    let err = TrailWriter::open(&a, WriterOptions::default())
        .err()
        .unwrap();
    assert!(err.to_string().contains("another trail"), "{err}");
    fs::remove_dir_all(&a).unwrap();
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn a_missing_middle_segment_is_refused() {
    let dir = test_dir("gap");
    let mut w = open(&dir);
    for _ in 0..2 {
        write_tx(&mut w, 1, 0);
        w.roll_segment().unwrap();
    }
    drop(w);
    fs::remove_file(seg(&dir, 2)).unwrap();
    let err = TrailWriter::open(&dir, WriterOptions::default())
        .err()
        .unwrap();
    assert!(err.to_string().contains("segment 2 is missing"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn append_unit_matches_the_builder() {
    let dir = test_dir("append_unit");
    let mut w = open(&dir);
    let info = w
        .append_unit(&[(BEGIN, b"b"), (CHANGE, b"c"), (COMMIT, b"x")])
        .unwrap();
    assert_eq!((info.first_lsn, info.last_lsn), (1, 3));
    let frames = frames_of(&seg(&dir, 1));
    assert_eq!(frames[2], (COMMIT, FLAG_END_OF_UNIT, 3, b"x".to_vec()));
    assert!(w.append_unit(&[]).is_err());
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sync_policy_none_still_writes_and_recovers() {
    let dir = test_dir("nosync");
    let options = WriterOptions {
        sync_policy: SyncPolicy::None,
        ..WriterOptions::default()
    };
    let mut w = TrailWriter::open(&dir, options).unwrap();
    write_tx(&mut w, 1, 3);
    drop(w);
    let w = TrailWriter::open(&dir, options).unwrap();
    assert_eq!(w.next_lsn(), 6);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}
