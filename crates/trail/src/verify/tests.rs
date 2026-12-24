use super::*;
use crate::head::HEAD_FILE_NAME;
use crate::record::{record_type, SourcePos};
use crate::{SyncPolicy, TrailWriter, UnitInfo, WriterOptions};
use changetrail_core::{ColumnSchema, ColumnType, SourceType};

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("verify_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn pos(p: u64) -> SourcePos {
    SourcePos {
        binlog_file: "binlog.000001".into(),
        binlog_pos: p,
        gtid_set: None,
    }
}

fn source_info() -> RecordBody {
    RecordBody::SourceInfo {
        server_uuid: "u".into(),
        server_version: "8.0".into(),
        start: pos(4),
    }
}

/// `db.t (id INT NOT NULL, name TEXT NULL)`
fn schema() -> TableSchema {
    let col = |name: &str, column_type, nullable| ColumnSchema {
        name: name.into(),
        column_type,
        nullable,
        visible: true,
        source_type: SourceType::default(),
    };
    TableSchema {
        schema: "db".into(),
        table: "t".into(),
        columns: vec![
            col(
                "id",
                ColumnType::Int {
                    bytes: 4,
                    unsigned: false,
                },
                false,
            ),
            col("name", ColumnType::Text { max_bytes: 40 }, true),
        ],
        primary_key: vec![0],
    }
}

fn row(id: i64) -> Image {
    vec![
        Some(RowValue::Int(id)),
        Some(RowValue::Text(format!("n{id}"))),
    ]
}

/// Writes a transaction unit made of `records` between Begin and Commit.
fn tx(w: &mut TrailWriter, xid: u64, announced: u32, records: &[RecordBody]) -> UnitInfo {
    let mut unit = w.begin_unit().unwrap();
    unit.add_record(&RecordBody::Begin {
        xid,
        gtid: None,
        commit_ts_us: 0,
        change_count: announced,
        start: pos(xid * 100),
    })
    .unwrap();
    for r in records {
        unit.add_record(r).unwrap();
    }
    unit.commit_record(&RecordBody::Commit {
        xid,
        gtid: None,
        next: pos(xid * 100 + 50),
    })
    .unwrap()
}

fn insert(table_ref: u32, after: Image) -> RecordBody {
    RecordBody::Change {
        table_ref,
        change: RowChange::Insert { after },
    }
}

fn table_schema(table_ref: u32) -> RecordBody {
    RecordBody::TableSchema {
        table_ref,
        schema: schema(),
    }
}

/// A healthy trail: SourceInfo, three transactions, a Position.
fn healthy(dir: &Path) -> (TrailWriter, Vec<UnitInfo>) {
    let mut w = TrailWriter::open(dir, WriterOptions::default()).unwrap();
    let mut units = vec![w
        .begin_unit()
        .unwrap()
        .commit_record(&source_info())
        .unwrap()];
    units.push(tx(
        &mut w,
        1,
        2,
        &[table_schema(1), insert(1, row(1)), insert(1, row(2))],
    ));
    units.push(tx(&mut w, 2, 1, &[insert(1, row(3))]));
    units.push(tx(&mut w, 3, 1, &[insert(1, row(4))]));
    units.push(
        w.begin_unit()
            .unwrap()
            .commit_record(&RecordBody::Position {
                next: pos(400),
                ts_us: 1,
            })
            .unwrap(),
    );
    (w, units)
}

fn messages(report: &VerifyReport) -> String {
    report
        .problems
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn flip(path: &Path, offset: u64) {
    let mut bytes = fs::read(path).unwrap();
    bytes[offset as usize] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_healthy_trail_passes_and_is_counted() {
    let dir = test_dir("healthy");
    let (w, _) = healthy(&dir);
    let mut reader = TrailReader::open(&dir, "c1").unwrap();
    let u = reader.next_unit().unwrap().unwrap();
    reader.commit(&u).unwrap();

    let report = verify(&dir).unwrap();
    assert!(report.is_ok(), "{}", messages(&report));
    assert_eq!(report.trail_id, Some(w.trail_id()));
    assert_eq!(
        (report.segments, report.units, report.transactions),
        (1, 5, 3)
    );
    // source + (begin schema 2×change commit) + 2×(begin change commit) + position
    assert_eq!((report.records, report.changes), (1 + 5 + 3 + 3 + 1, 4));
    assert_eq!(report.lsn_range, Some((1, 13)));
    assert_eq!((report.unpublished_bytes, report.torn_tail_bytes), (0, 0));
    assert_eq!(report.consumers, [("c1".to_string(), 1)]);
    drop(w);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn damage_inside_head_is_a_problem_with_its_location() {
    let dir = test_dir("damage");
    let (w, units) = healthy(&dir);
    drop(w);
    flip(&segment_path(&dir, 1), units[2].offset + 30);
    let report = verify(&dir).unwrap();
    assert!(!report.is_ok());
    let msg = messages(&report);
    assert!(
        msg.contains(&format!("segment 1 offset {}", units[2].offset)),
        "{msg}"
    );
    assert!(
        msg.contains("CRC32C mismatch") && msg.contains("durable region"),
        "{msg}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bytes_after_head_are_an_unpublished_tail_not_a_problem() {
    let dir = test_dir("tail");
    let (w, units) = healthy(&dir);
    let head_now = fs::read(dir.join(HEAD_FILE_NAME)).unwrap();
    let extra = tx(&mut { w }, 9, 1, &[insert(1, row(9))]);
    // HEAD lost its last update, and a torn write follows.
    fs::write(dir.join(HEAD_FILE_NAME), head_now).unwrap();
    let mut bytes = fs::read(segment_path(&dir, 1)).unwrap();
    bytes.extend_from_slice(&[0xAB; 7]);
    fs::write(segment_path(&dir, 1), bytes).unwrap();

    let report = verify(&dir).unwrap();
    assert!(report.is_ok(), "{}", messages(&report));
    assert_eq!(report.unpublished_bytes, extra.len + 7);
    assert_eq!(
        report.torn_tail_bytes, 7,
        "only the torn bytes would be cut"
    );
    assert_eq!(report.units as usize, units.len() + 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn semantic_problems_are_found() {
    let dir = test_dir("semantics");
    let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
    w.begin_unit()
        .unwrap()
        .commit_record(&source_info())
        .unwrap();
    tx(&mut w, 1, 1, &[table_schema(1), insert(1, row(1))]);
    // Begin announces 2 changes, has 1.
    tx(&mut w, 2, 2, &[insert(1, row(2))]);
    // Unknown table_ref.
    tx(&mut w, 3, 1, &[insert(7, row(3))]);
    // Text in the INT column.
    tx(
        &mut w,
        4,
        1,
        &[insert(1, vec![Some(RowValue::Text("x".into())), None])],
    );
    // NULL in the NOT NULL column.
    tx(&mut w, 5, 1, &[insert(1, vec![Some(RowValue::Null), None])]);
    // Wrong number of columns.
    tx(&mut w, 6, 1, &[insert(1, vec![Some(RowValue::Int(1))])]);
    // A change outside any transaction.
    w.begin_unit()
        .unwrap()
        .commit_record(&insert(1, row(7)))
        .unwrap();
    // Commit closing a different xid.
    let mut unit = w.begin_unit().unwrap();
    unit.add_record(&RecordBody::Begin {
        xid: 8,
        gtid: None,
        commit_ts_us: 0,
        change_count: 0,
        start: pos(1),
    })
    .unwrap();
    unit.commit_record(&RecordBody::Commit {
        xid: 99,
        gtid: None,
        next: pos(2),
    })
    .unwrap();
    drop(w);

    let msg = messages(&verify(&dir).unwrap());
    for expected in [
        "announced 2 changes, the transaction has 1",
        "unknown table_ref 7",
        "column `id` of type Int",
        "holds Text",
        "NULL in NOT NULL column `id`",
        "image has 1 columns, the schema 2",
        "change outside a transaction",
        "Commit xid 99 closes Begin xid 8",
    ] {
        assert!(msg.contains(expected), "missing {expected:?} in:\n{msg}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn segment_and_head_problems_are_found() {
    let dir = test_dir("segments");
    let options = WriterOptions {
        max_segment_size: 200,
        sync_policy: SyncPolicy::OnCommit,
    };
    let mut w = TrailWriter::open(&dir, options).unwrap();
    w.set_preamble(vec![(record_type::SOURCE_INFO, source_info().to_bytes())]);
    w.begin_unit()
        .unwrap()
        .commit_record(&source_info())
        .unwrap();
    for xid in 1..8 {
        tx(&mut w, xid, 0, &[]);
    }
    let last = w.current_segment_id();
    assert!(last >= 3);
    drop(w);
    let report = verify(&dir).unwrap();
    assert!(report.is_ok(), "{}", messages(&report));
    assert_eq!(report.segments, last);

    // A missing middle segment.
    fs::rename(segment_path(&dir, 2), dir.join("aside")).unwrap();
    let msg = messages(&verify(&dir).unwrap());
    assert!(msg.contains("segments 2..2 are missing"), "{msg}");
    fs::rename(dir.join("aside"), segment_path(&dir, 2)).unwrap();

    // A damaged consumer cursor.
    let mut r = TrailReader::open(&dir, "c1").unwrap();
    let u = r.next_unit().unwrap().unwrap();
    r.commit(&u).unwrap();
    let cursor = crate::reader::Cursor::path(&dir, "c1");
    flip(&cursor, 30);
    let msg = messages(&verify(&dir).unwrap());
    assert!(msg.contains("consumer 'c1'"), "{msg}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn no_trail_is_an_error() {
    let dir = test_dir("none");
    fs::create_dir_all(&dir).unwrap();
    assert!(verify(&dir).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
