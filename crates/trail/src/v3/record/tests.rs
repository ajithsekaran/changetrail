use super::*;
use crate::testutil::row_value;
use crate::v3::{TrailReader, TrailWriter, WriterOptions};
use proptest::collection::vec;
use proptest::prelude::*;

fn pos(file: &str, p: u64) -> SourcePos {
    SourcePos {
        binlog_file: file.into(),
        binlog_pos: p,
        gtid_set: None,
    }
}

fn round_trip(body: &RecordBody) {
    let bytes = body.to_bytes();
    let back = RecordBody::decode(body.record_type(), &bytes).unwrap();
    assert_eq!(&back, body);
    assert_eq!(back.to_bytes(), bytes);
}

fn col(name: &str, column_type: ColumnType) -> ColumnSchema {
    ColumnSchema {
        name: name.into(),
        column_type,
        nullable: true,
        visible: true,
        source_type: SourceType::default(),
    }
}

// ── byte-exact encodings ──────────────────────────────────────────────

#[test]
fn position_golden() {
    let body = RecordBody::Position {
        next: pos("binlog.000001", 4),
        ts_us: 1_000_000, // 0x0F4240
    };
    let mut expected = vec![13];
    expected.extend_from_slice(b"binlog.000001");
    expected.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0]); // binlog_pos
    expected.push(0); // no GTID set
    expected.extend_from_slice(&[0x40, 0x42, 0x0F, 0, 0, 0, 0, 0]);
    assert_eq!(body.to_bytes(), expected);
    assert_eq!(body.record_type(), 0x06);
    round_trip(&body);
}

#[test]
fn insert_golden() {
    let body = RecordBody::Change {
        table_ref: 7,
        change: RowChange::Insert {
            after: vec![Some(RowValue::Int(5)), None, Some(RowValue::Null)],
        },
    };
    #[rustfmt::skip]
    let expected = vec![
        1,                              // op: insert
        7, 0, 0, 0,                     // table_ref
        3,                              // column count
        0b101,                          // columns 0 and 2 present
        1, 5, 0, 0, 0, 0, 0, 0, 0,      // Int(5)
        0,                              // NULL (present, but NULL)
    ];
    assert_eq!(body.to_bytes(), expected);
    round_trip(&body);
}

#[test]
fn delete_with_a_two_byte_bitmap_golden() {
    let mut before: Image = vec![None; 9];
    before[8] = Some(RowValue::UInt(1));
    let body = RecordBody::Change {
        table_ref: 1,
        change: RowChange::Delete { before },
    };
    #[rustfmt::skip]
    let expected = vec![
        3,                              // op: delete
        1, 0, 0, 0,
        9,                              // 9 columns -> 2 bitmap bytes
        0x00, 0x01,                     // only column 8 (byte 1, bit 0)
        2, 1, 0, 0, 0, 0, 0, 0, 0,      // UInt(1)
    ];
    assert_eq!(body.to_bytes(), expected);
    round_trip(&body);
}

#[test]
fn commit_with_gtid_golden() {
    let body = RecordBody::Commit {
        xid: 42,
        gtid: Some(Gtid {
            server_uuid: [0x11; 16],
            gno: 7,
        }),
        next: SourcePos {
            binlog_file: "b.1".into(),
            binlog_pos: 100,
            gtid_set: Some("u:1-7".into()),
        },
    };
    let mut expected = vec![42, 0, 0, 0, 0, 0, 0, 0, 1];
    expected.extend_from_slice(&[0x11; 16]);
    expected.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend_from_slice(&[3, b'b', b'.', b'1', 100, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend_from_slice(&[1, 5, b'u', b':', b'1', b'-', b'7']);
    assert_eq!(body.to_bytes(), expected);
    round_trip(&body);
}

#[test]
fn table_schema_golden() {
    let body = RecordBody::TableSchema {
        table_ref: 1,
        schema: TableSchema {
            schema: "db".into(),
            table: "t".into(),
            columns: vec![ColumnSchema {
                name: "id".into(),
                column_type: ColumnType::Int {
                    bytes: 4,
                    unsigned: true,
                },
                nullable: false,
                visible: true,
                source_type: SourceType {
                    code: 3,
                    meta: 0,
                    collation: 0,
                },
            }],
            primary_key: vec![0],
        },
    };
    #[rustfmt::skip]
    let expected = vec![
        1, 0, 0, 0,                     // table_ref
        2, b'd', b'b', 1, b't',         // schema, table
        1,                              // 1 column
        2, b'i', b'd',                  //   name
        0,                              //   flags: NOT NULL, visible
        1, 4, 1,                        //   Int { bytes: 4, unsigned }
        3, 0, 0, 0,                     //   source: code 3, meta 0, collation 0
        1, 0,                           // primary key: column 0
    ];
    assert_eq!(body.to_bytes(), expected);
    round_trip(&body);
}

// ── round trips ───────────────────────────────────────────────────────

#[test]
fn every_column_type_round_trips() {
    let labels = vec!["a".to_string(), "b c".to_string()];
    let types = vec![
        ColumnType::Int {
            bytes: 8,
            unsigned: false,
        },
        ColumnType::Float,
        ColumnType::Double,
        ColumnType::Decimal {
            precision: 65,
            scale: 30,
        },
        ColumnType::Text {
            max_bytes: u32::MAX as u64,
        },
        ColumnType::Bytes {
            max_bytes: 16,
            fixed: true,
        },
        ColumnType::Date,
        ColumnType::Time { fsp: 6 },
        ColumnType::DateTime { fsp: 3 },
        ColumnType::Timestamp { fsp: 0 },
        ColumnType::Year,
        ColumnType::Enum {
            labels: labels.clone(),
        },
        ColumnType::Set { labels },
        ColumnType::Bit { bits: 64 },
        ColumnType::Json,
        ColumnType::Geometry,
    ];
    let mut columns: Vec<ColumnSchema> = types
        .into_iter()
        .enumerate()
        .map(|(i, t)| col(&format!("c{i}"), t))
        .collect();
    columns[3].visible = false;
    columns[4].nullable = false;
    columns[4].source_type = SourceType {
        code: 252,
        meta: 4,
        collation: 255,
    };
    round_trip(&RecordBody::TableSchema {
        table_ref: u32::MAX,
        schema: TableSchema {
            schema: "shop".into(),
            table: "everything".into(),
            columns,
            primary_key: vec![2, 0],
        },
    });
}

#[test]
fn every_record_kind_round_trips() {
    let start = pos("binlog.000042", 1_234_567);
    for body in [
        RecordBody::SourceInfo {
            server_uuid: "3e11fa47-71ca-11e1-9e33-c80aa9429562".into(),
            server_version: "8.0.46".into(),
            start: start.clone(),
        },
        RecordBody::Begin {
            xid: u64::MAX,
            gtid: None,
            commit_ts_us: 1_766_534_400_123_456,
            change_count: 3,
            start: start.clone(),
        },
        RecordBody::Change {
            table_ref: 2,
            change: RowChange::Update {
                before: vec![Some(RowValue::Text("old".into())), None],
                after: vec![Some(RowValue::Text("new".into())), Some(RowValue::Null)],
            },
        },
        RecordBody::Change {
            table_ref: 2,
            change: RowChange::Insert { after: vec![] },
        },
        RecordBody::Ddl {
            schema: "shop".into(),
            query: "ALTER TABLE t ADD COLUMN c INT".into(),
            next: start,
        },
    ] {
        round_trip(&body);
    }
}

fn image() -> impl Strategy<Value = Image> {
    vec(proptest::option::of(row_value()), 0..20)
}

proptest! {
    #[test]
    fn any_change_round_trips(before in image(), after in image(), table_ref in any::<u32>(), op in 0..3u8) {
        let change = match op {
            0 => RowChange::Insert { after },
            1 => RowChange::Update { before, after },
            _ => RowChange::Delete { before },
        };
        let body = RecordBody::Change { table_ref, change };
        let bytes = body.to_bytes();
        let back = RecordBody::decode(record_type::CHANGE, &bytes).unwrap();
        // Compare bytes, not values: NaN != NaN but must survive bit-exactly.
        prop_assert_eq!(back.to_bytes(), bytes);
    }

    #[test]
    fn random_bodies_never_panic(kind in 0u8..10, bytes in vec(any::<u8>(), 0..80)) {
        let _ = RecordBody::decode(kind, &bytes);
    }
}

// ── strict decoding ───────────────────────────────────────────────────

fn decode_err(record_type: u8, bytes: &[u8]) -> TrailError {
    RecordBody::decode(record_type, bytes).unwrap_err()
}

#[test]
fn unknown_record_type_is_incompatible() {
    for t in [0x00, 0x08, 0x20, 0xFF] {
        let err = decode_err(t, &[]);
        assert!(matches!(err, TrailError::Incompatible(_)), "{t}: {err}");
    }
}

#[test]
fn malformed_bodies_are_rejected() {
    let insert = RecordBody::Change {
        table_ref: 1,
        change: RowChange::Insert {
            after: vec![Some(RowValue::Null)],
        },
    }
    .to_bytes();

    let mut bad_op = insert.clone();
    bad_op[0] = 9;
    assert!(decode_err(record_type::CHANGE, &bad_op)
        .to_string()
        .contains("unknown operation 9"));

    let mut trailing = insert.clone();
    trailing.push(0);
    assert!(decode_err(record_type::CHANGE, &trailing)
        .to_string()
        .contains("trailing"));

    let mut stray_bit = insert.clone();
    stray_bit[6] = 0b11; // column 1 present, but there is only 1 column
    assert!(decode_err(record_type::CHANGE, &stray_bit)
        .to_string()
        .contains("beyond the last column"));

    // A Change body is not a Begin body.
    assert!(RecordBody::decode(record_type::BEGIN, &insert).is_err());

    // Every decode error is Incompatible: the CRC had already passed.
    assert!(matches!(
        decode_err(record_type::CHANGE, &bad_op),
        TrailError::Incompatible(_)
    ));
}

#[test]
fn huge_counts_fail_before_allocating() {
    // An image claiming 2^60 columns, with 3 bytes behind it.
    let mut bytes = vec![1, 1, 0, 0, 0];
    Encoder::new(&mut bytes).varint(1 << 60);
    bytes.extend_from_slice(&[0, 0, 0]);
    assert!(decode_err(record_type::CHANGE, &bytes)
        .to_string()
        .contains("can't fit"));
}

#[test]
fn schema_errors_are_caught() {
    let good = RecordBody::TableSchema {
        table_ref: 1,
        schema: TableSchema {
            schema: "d".into(),
            table: "t".into(),
            columns: vec![col("a", ColumnType::Json)],
            primary_key: vec![0],
        },
    }
    .to_bytes();
    // layout: table_ref(4) d(2) t(2) count(1) name(2) flags(1) type(1) source(4) pk(2)
    let flags_at = 4 + 2 + 2 + 1 + 2;
    let mut bad_flags = good.clone();
    bad_flags[flags_at] = 0x80;
    assert!(decode_err(record_type::TABLE_SCHEMA, &bad_flags)
        .to_string()
        .contains("column flags"));

    let mut bad_type = good.clone();
    bad_type[flags_at + 1] = 99;
    assert!(decode_err(record_type::TABLE_SCHEMA, &bad_type)
        .to_string()
        .contains("column type tag 99"));

    let mut bad_pk = good.clone();
    *bad_pk.last_mut().unwrap() = 1;
    assert!(decode_err(record_type::TABLE_SCHEMA, &bad_pk)
        .to_string()
        .contains("doesn't exist"));
}

// ── through the writer and reader ─────────────────────────────────────

#[test]
fn typed_records_survive_the_trail() {
    let dir = std::env::temp_dir().join(format!("v3rec_trail_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut w = TrailWriter::open(&dir, WriterOptions::default()).unwrap();
    let records = vec![
        RecordBody::Begin {
            xid: 9,
            gtid: None,
            commit_ts_us: 1,
            change_count: 1,
            start: pos("binlog.000001", 100),
        },
        RecordBody::Change {
            table_ref: 1,
            change: RowChange::Insert {
                after: vec![Some(RowValue::Bytes(vec![0xAB; 1000]))],
            },
        },
        RecordBody::Commit {
            xid: 9,
            gtid: None,
            next: pos("binlog.000001", 400),
        },
    ];
    let mut unit = w.begin_unit().unwrap();
    for body in &records[..2] {
        unit.add_record(body).unwrap();
    }
    unit.commit_record(&records[2]).unwrap();

    let mut r = TrailReader::open(&dir, "c").unwrap();
    let read: Vec<RecordBody> = r
        .next_unit()
        .unwrap()
        .unwrap()
        .records()
        .iter()
        .map(|rec| rec.decode().unwrap())
        .collect();
    assert_eq!(read, records);
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}
