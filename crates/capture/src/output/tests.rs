use super::*;
use crate::cdc::CapturedChange;
use changetrail_core::{ColumnSchema, ColumnType, RowValue, SourceType};
use changetrail_storage::{RowChange, SyncPolicy, TrailReader};
use std::path::PathBuf;

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("output_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn options(max_segment_size: u64) -> WriterOptions {
    WriterOptions {
        max_segment_size,
        sync_policy: SyncPolicy::OnCommit,
    }
}

fn source() -> SourceInfo {
    SourceInfo {
        server_uuid: "uuid-a".into(),
        server_version: "8.0.46".into(),
        start: pos("binlog.000001", 4),
    }
}

fn table(name: &str, columns: &[&str]) -> Arc<TableSchema> {
    Arc::new(TableSchema {
        schema: "db".into(),
        table: name.into(),
        columns: columns
            .iter()
            .map(|c| ColumnSchema {
                name: c.to_string(),
                column_type: ColumnType::Int {
                    bytes: 4,
                    unsigned: false,
                },
                nullable: true,
                visible: true,
                source_type: SourceType::default(),
            })
            .collect(),
        primary_key: vec![0],
    })
}

fn tx(tables: &[&Arc<TableSchema>], commit_pos: u32) -> Transaction {
    Transaction {
        xid: Some(u64::from(commit_pos)),
        start_pos: commit_pos - 50,
        commit_pos,
        timestamp: 1_700_000_000,
        changes: tables
            .iter()
            .map(|t| CapturedChange {
                table: Arc::clone(t),
                change: RowChange::Insert {
                    after: vec![Some(RowValue::Int(1)); t.columns.len()],
                },
            })
            .collect(),
    }
}

/// The decoded records of every unit a fresh consumer can read.
fn all_records(dir: &Path) -> Vec<RecordBody> {
    let mut reader = TrailReader::open(dir, "test").unwrap();
    let mut out = Vec::new();
    while let Some(unit) = reader.next_unit().unwrap() {
        out.extend(unit.records().iter().map(|r| r.decode().unwrap()));
    }
    out
}

fn kinds(records: &[RecordBody]) -> Vec<&'static str> {
    records
        .iter()
        .map(|r| match r {
            RecordBody::SourceInfo { .. } => "source",
            RecordBody::TableSchema { .. } => "schema",
            RecordBody::Begin { .. } => "begin",
            RecordBody::Change { .. } => "change",
            RecordBody::Commit { .. } => "commit",
            RecordBody::Position { .. } => "position",
            RecordBody::Ddl { .. } => "ddl",
        })
        .collect()
}

#[test]
fn a_new_trail_starts_with_source_info_and_resumes_from_its_start() {
    let dir = test_dir("start");
    let mut out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    assert!(out.source().is_none() && out.resume_from().is_none());
    out.start(source()).unwrap();
    assert!(out.start(source()).is_err(), "a trail has one source");
    drop(out);

    let out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    assert_eq!(out.source(), Some(&source()));
    assert_eq!(out.resume_from(), Some(&source().start));
    drop(out);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn schemas_are_written_once_and_remembered_across_restarts() {
    let dir = test_dir("schemas");
    let orders = table("orders", &["id", "qty"]);
    let mut out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    out.start(source()).unwrap();
    out.write_transaction(&tx(&[&orders, &orders], 100), "binlog.000001")
        .unwrap();
    out.write_transaction(&tx(&[&orders], 200), "binlog.000001")
        .unwrap();
    drop(out);

    // After a restart the schema is rebuilt from the trail: an equal
    // schema (a different Arc) still maps to table_ref 1.
    let mut out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    out.write_transaction(
        &tx(&[&table("orders", &["id", "qty"])], 300),
        "binlog.000001",
    )
    .unwrap();
    // A changed schema gets a new table_ref.
    let altered = table("orders", &["id", "qty", "note"]);
    out.write_transaction(&tx(&[&altered], 400), "binlog.000001")
        .unwrap();
    assert_eq!(out.resume_from().unwrap().binlog_pos, 400);
    drop(out);

    let records = all_records(&dir);
    assert_eq!(
        kinds(&records),
        [
            "source", "begin", "schema", "change", "change", "commit", "begin", "change", "commit",
            "begin", "change", "commit", "begin", "schema", "change", "commit",
        ]
    );
    let refs: Vec<u32> = records
        .iter()
        .filter_map(|r| match r {
            RecordBody::Change { table_ref, .. } => Some(*table_ref),
            _ => None,
        })
        .collect();
    assert_eq!(refs, [1, 1, 1, 1, 2]);
    match &records[13] {
        RecordBody::TableSchema { table_ref, schema } => {
            assert_eq!((*table_ref, schema.columns.len()), (2, 3));
        }
        other => panic!("expected the new schema, got {other:?}"),
    }
    match &records[1] {
        RecordBody::Begin {
            xid,
            change_count,
            commit_ts_us,
            start,
            ..
        } => {
            assert_eq!((*xid, *change_count), (100, 2));
            assert_eq!(*commit_ts_us, 1_700_000_000_000_000);
            assert_eq!(start.binlog_pos, 50);
        }
        other => panic!("expected Begin, got {other:?}"),
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ddl_and_position_records_move_the_resume_position() {
    let dir = test_dir("positions");
    let mut out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    out.start(source()).unwrap();
    out.write_ddl("db", "CREATE TABLE x (id INT)", pos("binlog.000001", 500))
        .unwrap();
    assert_eq!(out.resume_from().unwrap().binlog_pos, 500);
    out.write_position(pos("binlog.000002", 4), 1).unwrap();
    drop(out);
    let out = TrailOutput::open(&dir, options(1 << 20)).unwrap();
    assert_eq!(out.resume_from(), Some(&pos("binlog.000002", 4)));
    drop(out);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn every_new_segment_starts_with_the_source_and_current_schemas() {
    let dir = test_dir("preamble");
    let a = table("a", &["id"]);
    let b = table("b", &["id", "x"]);
    let mut out = TrailOutput::open(&dir, options(400)).unwrap();
    out.start(source()).unwrap();
    for i in 0..10 {
        out.write_transaction(&tx(&[&a, &b], 100 + i * 100), "binlog.000001")
            .unwrap();
    }
    let segments = out.writer().current_segment_id();
    assert!(segments >= 3, "expected rolls, got {segments} segments");
    drop(out);

    // Each later segment opens with [source, schema a, schema b].
    let mut reader = TrailReader::open(&dir, "test").unwrap();
    let mut preambles = 0;
    while let Some(unit) = reader.next_unit().unwrap() {
        if unit.segment_id() > 1 && unit.offset() == 64 {
            let records: Vec<RecordBody> =
                unit.records().iter().map(|r| r.decode().unwrap()).collect();
            assert_eq!(kinds(&records), ["source", "schema", "schema"]);
            preambles += 1;
        }
    }
    assert_eq!(preambles, segments - 1);

    // Restarting in the newest segment still knows both tables.
    let mut out = TrailOutput::open(&dir, options(400)).unwrap();
    assert_eq!(out.resume_from().unwrap().binlog_pos, 1000);
    out.write_transaction(&tx(&[&a, &b], 1100), "binlog.000001")
        .unwrap();
    drop(out);
    let refs: Vec<u32> = all_records(&dir)
        .iter()
        .filter_map(|r| match r {
            RecordBody::TableSchema { table_ref, .. } => Some(*table_ref),
            _ => None,
        })
        .collect();
    assert_eq!(
        refs.iter().max(),
        Some(&2),
        "no table_ref beyond 2: {refs:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
