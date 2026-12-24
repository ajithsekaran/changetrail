use super::*;
use changetrail_core::RowValue;
use mysql_binlog::protocol::table_map::TableColumn;

const UTF8MB4: u32 = 255;

/// The 20 bytes in front of every event: OK byte + 19-byte event header.
fn header(event_type: u8, next_position: u32, event_len: u32) -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(&100u32.to_le_bytes()); // timestamp
    b.push(event_type);
    b.extend_from_slice(&1u32.to_le_bytes()); // server_id
    b.extend_from_slice(&event_len.to_le_bytes());
    b.extend_from_slice(&next_position.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // flags
    b
}

fn event(event_type: u8, next_position: u32, body: &[u8]) -> Vec<u8> {
    let len = (19 + body.len() + 4) as u32;
    let mut p = header(event_type, next_position, len);
    p.extend_from_slice(body);
    p.extend_from_slice(&[0; 4]); // CRC32 (not checked here)
    p
}

fn query(sql: &str, next_position: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes()); // thread id
    body.extend_from_slice(&0u32.to_le_bytes()); // exec time
    body.push(2); // schema length
    body.extend_from_slice(&0u16.to_le_bytes()); // error code
    body.extend_from_slice(&0u16.to_le_bytes()); // status vars length
    body.extend_from_slice(b"db\0");
    body.extend_from_slice(sql.as_bytes());
    event(QUERY_EVENT, next_position, &body)
}

fn xid(xid: u64, next_position: u32) -> Vec<u8> {
    event(XID_EVENT, next_position, &xid.to_le_bytes())
}

fn column(
    name: &str,
    real_type: u8,
    meta: u16,
    unsigned: bool,
    collation: Option<u32>,
) -> TableColumn {
    TableColumn {
        name: name.into(),
        binlog_type: real_type,
        real_type,
        meta,
        nullable: true,
        unsigned,
        collation,
        labels: vec![],
        geometry_type: None,
        visible: true,
    }
}

/// `db.t (id INT UNSIGNED, name VARCHAR(10) utf8mb4)`, table_id 9.
fn table_map() -> TableMapEvent {
    TableMapEvent {
        table_id: 9,
        schema: "db".into(),
        table: "t".into(),
        columns: vec![
            column("id", MYSQL_TYPE_LONG, 0, true, None),
            column("name", MYSQL_TYPE_VARCHAR, 40, false, Some(UTF8MB4)),
        ],
        primary_key: vec![0],
    }
}

/// Row data for `present` columns: NULL bitmap (no NULLs) + values.
fn row(id: u32, name: Option<&str>) -> Vec<u8> {
    let mut b = vec![0u8]; // NULL bitmap
    b.extend_from_slice(&id.to_le_bytes());
    if let Some(name) = name {
        b.push(name.len() as u8);
        b.extend_from_slice(name.as_bytes());
    }
    b
}

/// A ROWS_V2 event for table 9 with the given present-column bitmaps.
fn rows(event_type: u8, bitmaps: &[u8], data: &[Vec<u8>], next_position: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&9u64.to_le_bytes()[..6]); // table id
    body.extend_from_slice(&0u16.to_le_bytes()); // flags
    body.extend_from_slice(&2u16.to_le_bytes()); // extra data length (none)
    body.push(2); // column count
    body.extend_from_slice(bitmaps);
    for d in data {
        body.extend_from_slice(d);
    }
    event(event_type, next_position, &body)
}

fn feed(acc: &mut TransactionAccumulator, packet: &[u8]) -> Option<CaptureEvent> {
    let header = BinlogEventHeader::parse(packet).unwrap();
    acc.process_event(&header, packet).unwrap()
}

fn transaction(event: Option<CaptureEvent>) -> Transaction {
    match event {
        Some(CaptureEvent::Transaction(tx)) => tx,
        other => panic!("expected a transaction, got {other:?}"),
    }
}

#[test]
fn an_insert_becomes_an_ordered_image_with_its_schema() {
    let mut acc = TransactionAccumulator::new();
    let begin = query("BEGIN", 200);
    assert!(feed(&mut acc, &begin).is_none());
    assert!(acc.in_transaction());
    acc.register_table(table_map());
    assert!(feed(
        &mut acc,
        &rows(WRITE_ROWS_EVENT_V2, &[0b11], &[row(7, Some("ab"))], 300)
    )
    .is_none());
    let tx = transaction(feed(&mut acc, &xid(42, 331)));

    assert_eq!(tx.xid, Some(42));
    assert_eq!(
        tx.start_pos,
        200 - begin.len() as u32 + 1,
        "position of the BEGIN event itself"
    );
    assert_eq!(tx.commit_pos, 331);
    assert!(!acc.in_transaction());
    assert_eq!(tx.changes.len(), 1);
    let c = &tx.changes[0];
    assert_eq!(
        (c.table.schema.as_str(), c.table.table.as_str()),
        ("db", "t")
    );
    assert_eq!(c.table.columns[1].name, "name");
    match &c.change {
        RowChange::Insert { after } => assert_eq!(
            after,
            &vec![Some(RowValue::UInt(7)), Some(RowValue::Text("ab".into()))]
        ),
        other => panic!("expected an insert, got {other:?}"),
    }
}

#[test]
fn a_partial_image_keeps_absent_columns_as_none() {
    // binlog_row_image=MINIMAL: a delete carries only the key column.
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    acc.register_table(table_map());
    feed(
        &mut acc,
        &rows(DELETE_ROWS_EVENT_V2, &[0b01], &[row(7, None)], 200),
    );
    let tx = transaction(feed(&mut acc, &xid(1, 231)));
    match &tx.changes[0].change {
        RowChange::Delete { before } => {
            assert_eq!(before, &vec![Some(RowValue::UInt(7)), None])
        }
        other => panic!("expected a delete, got {other:?}"),
    }
}

#[test]
fn an_update_has_both_images() {
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    acc.register_table(table_map());
    let pair = [row(7, Some("a")), row(7, Some("b"))];
    feed(
        &mut acc,
        &rows(UPDATE_ROWS_EVENT_V2, &[0b11, 0b11], &pair, 200),
    );
    let tx = transaction(feed(&mut acc, &xid(1, 231)));
    match &tx.changes[0].change {
        RowChange::Update { before, after } => {
            assert_eq!(before[1], Some(RowValue::Text("a".into())));
            assert_eq!(after[1], Some(RowValue::Text("b".into())));
        }
        other => panic!("expected an update, got {other:?}"),
    }
}

#[test]
fn a_commit_statement_ends_a_non_transactional_transaction() {
    // MyISAM: BEGIN … rows … QUERY "COMMIT" (no XID event). This used to
    // stay buffered and merge into the next transaction.
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    acc.register_table(table_map());
    feed(
        &mut acc,
        &rows(WRITE_ROWS_EVENT_V2, &[0b11], &[row(1, Some("x"))], 200),
    );
    let tx = transaction(feed(&mut acc, &query("COMMIT", 260)));
    assert_eq!(tx.xid, None);
    assert_eq!(tx.commit_pos, 260);
    assert_eq!(tx.changes.len(), 1);
    assert!(!acc.in_transaction());
}

#[test]
fn ddl_outside_a_transaction_is_reported() {
    let mut acc = TransactionAccumulator::new();
    match feed(&mut acc, &query("ALTER TABLE t ADD c INT", 500)) {
        Some(CaptureEvent::Ddl {
            schema,
            query,
            next_pos,
        }) => {
            assert_eq!(
                (schema.as_str(), query.as_str(), next_pos),
                ("db", "ALTER TABLE t ADD c INT", 500)
            );
        }
        other => panic!("expected DDL, got {other:?}"),
    }
}

#[test]
fn a_statement_inside_a_transaction_is_not_ddl() {
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    assert!(feed(&mut acc, &query("SAVEPOINT s1", 150)).is_none());
    assert!(acc.in_transaction());
}

#[test]
fn rollback_discards_buffered_changes() {
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    acc.register_table(table_map());
    feed(
        &mut acc,
        &rows(WRITE_ROWS_EVENT_V2, &[0b11], &[row(1, Some("x"))], 200),
    );
    assert!(feed(&mut acc, &query("ROLLBACK", 250)).is_none());
    assert!(!acc.in_transaction());
    assert!(feed(&mut acc, &xid(1, 300)).is_none());
}

#[test]
fn rows_without_a_table_map_stop_capture() {
    let mut acc = TransactionAccumulator::new();
    feed(&mut acc, &query("BEGIN", 100));
    let packet = rows(WRITE_ROWS_EVENT_V2, &[0b11], &[row(1, Some("x"))], 200);
    let header = BinlogEventHeader::parse(&packet).unwrap();
    let err = acc.process_event(&header, &packet).unwrap_err();
    assert!(matches!(err, CaptureError::Inconsistent(_)), "{err}");
}

#[test]
fn an_unchanged_table_map_reuses_its_schema() {
    let mut acc = TransactionAccumulator::new();
    let mut schemas = Vec::new();
    for map in [table_map(), table_map(), {
        let mut m = table_map();
        m.columns[1].name = "renamed".into();
        m
    }] {
        feed(&mut acc, &query("BEGIN", 100));
        acc.register_table(map);
        feed(
            &mut acc,
            &rows(WRITE_ROWS_EVENT_V2, &[0b11], &[row(1, Some("x"))], 200),
        );
        let tx = transaction(feed(&mut acc, &xid(1, 231)));
        schemas.push(Arc::clone(&tx.changes[0].table));
    }
    assert!(Arc::ptr_eq(&schemas[0], &schemas[1]), "same map, same Arc");
    assert_ne!(schemas[1], schemas[2]);
    assert_eq!(schemas[2].columns[1].name, "renamed");
}
