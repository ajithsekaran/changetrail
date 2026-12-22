#![allow(dead_code)]

use std::collections::HashMap;

use changetrail_core::RowValue;
use changetrail_storage::{Operation, SourceCoordinates, TrailRecord};
use mysql_binlog::protocol::constants::*;
use mysql_binlog::protocol::packets::{BinlogEventHeader, QueryEvent, XidEvent};
use mysql_binlog::protocol::rows::{RowImage, RowsEvent, RowsEventHeader};
use mysql_binlog::protocol::table_map::TableMapEvent;

use crate::error::{CaptureError, Result};

/// High-level change representation for an individual row mutation.
#[derive(Debug, Clone)]
pub enum RowChange {
    /// Row inserted into table
    Insert {
        schema: String,
        table: String,
        columns: Vec<(String, RowValue)>,
    },
    /// Row updated in table: before-image and after-image
    Update {
        schema: String,
        table: String,
        before: Vec<(String, RowValue)>,
        after: Vec<(String, RowValue)>,
    },
    /// Row deleted from table
    Delete {
        schema: String,
        table: String,
        columns: Vec<(String, RowValue)>,
    },
}

impl RowChange {
    pub fn schema(&self) -> &str {
        match self {
            RowChange::Insert { schema, .. } => schema,
            RowChange::Update { schema, .. } => schema,
            RowChange::Delete { schema, .. } => schema,
        }
    }

    pub fn table(&self) -> &str {
        match self {
            RowChange::Insert { table, .. } => table,
            RowChange::Update { table, .. } => table,
            RowChange::Delete { table, .. } => table,
        }
    }

    pub fn op_name(&self) -> &'static str {
        match self {
            RowChange::Insert { .. } => "INSERT",
            RowChange::Update { .. } => "UPDATE",
            RowChange::Delete { .. } => "DELETE",
        }
    }
}

/// Represents an atomic committed database transaction reconstructed from the binlog.
#[derive(Debug, Clone)]
pub struct Transaction {
    /// 64-bit Transaction ID from XID_EVENT
    pub xid: u64,
    /// Starting binlog next_position when transaction began
    pub start_pos: u32,
    /// Commit binlog next_position where XID was recorded
    pub commit_pos: u32,
    /// Binlog event timestamp
    pub timestamp: u32,
    /// Ordered list of row changes that committed atomically in this transaction
    pub changes: Vec<RowChange>,
}

impl Transaction {
    /// Pretty-prints the transaction details and its row mutations to stdout.
    pub fn print_summary(&self) {
        println!("┌─────────────────────────────────────────────────────────────────────────────");
        println!(
            "│ 📦 TRANSACTION COMMITTED | XID: {} | Binlog Pos: {} -> {} | Timestamp: {}",
            self.xid, self.start_pos, self.commit_pos, self.timestamp
        );
        println!("│ Total Mutations: {}", self.changes.len());
        println!("├─────────────────────────────────────────────────────────────────────────────");
        for (i, change) in self.changes.iter().enumerate() {
            match change {
                RowChange::Insert {
                    schema,
                    table,
                    columns,
                } => {
                    println!("│ [{}] ➕ INSERT {}.{}", i + 1, schema, table);
                    let formatted: Vec<String> = columns
                        .iter()
                        .map(|(k, v)| format!("{}: {}", k, v))
                        .collect();
                    println!("│      {{ {} }}", formatted.join(", "));
                }
                RowChange::Update {
                    schema,
                    table,
                    before,
                    after,
                } => {
                    println!("│ [{}] 🔄 UPDATE {}.{}", i + 1, schema, table);
                    let fmt_before: Vec<String> = before
                        .iter()
                        .map(|(k, v)| format!("{}: {}", k, v))
                        .collect();
                    let fmt_after: Vec<String> =
                        after.iter().map(|(k, v)| format!("{}: {}", k, v)).collect();
                    println!("│      BEFORE: {{ {} }}", fmt_before.join(", "));
                    println!("│       AFTER: {{ {} }}", fmt_after.join(", "));
                }
                RowChange::Delete {
                    schema,
                    table,
                    columns,
                } => {
                    println!("│ [{}] ❌ DELETE {}.{}", i + 1, schema, table);
                    let formatted: Vec<String> = columns
                        .iter()
                        .map(|(k, v)| format!("{}: {}", k, v))
                        .collect();
                    println!("│      {{ {} }}", formatted.join(", "));
                }
            }
        }
        println!(
            "└─────────────────────────────────────────────────────────────────────────────\n"
        );
    }

    /// Converts this committed transaction into an ordered sequence of durable TrailRecords:
    /// 1. TrailRecord::Begin
    /// 2. TrailRecord::Change (for each row mutation)
    /// 3. TrailRecord::Commit
    pub fn to_trail_records(&self, binlog_file: &str, server_id: u32) -> Vec<TrailRecord> {
        let mut records = Vec::with_capacity(self.changes.len() + 2);
        let ts_ms = self.timestamp as u64 * 1000;

        let base_source = SourceCoordinates {
            server_id,
            binlog_file: binlog_file.to_string(),
            binlog_pos: self.start_pos,
            xid: Some(self.xid),
        };

        // 1. Begin record
        records.push(TrailRecord::new_begin(
            0,
            ts_ms,
            self.xid,
            base_source.clone(),
        ));

        // 2. Change records
        for change in &self.changes {
            let rec = match change {
                RowChange::Insert {
                    schema,
                    table,
                    columns,
                } => {
                    let after: HashMap<String, RowValue> = columns.iter().cloned().collect();
                    TrailRecord::new_change(
                        0,
                        ts_ms,
                        Operation::Insert,
                        schema.clone(),
                        table.clone(),
                        base_source.clone(),
                        None,
                        Some(after),
                    )
                }
                RowChange::Update {
                    schema,
                    table,
                    before,
                    after,
                } => {
                    let before_map: HashMap<String, RowValue> = before.iter().cloned().collect();
                    let after_map: HashMap<String, RowValue> = after.iter().cloned().collect();
                    TrailRecord::new_change(
                        0,
                        ts_ms,
                        Operation::Update,
                        schema.clone(),
                        table.clone(),
                        base_source.clone(),
                        Some(before_map),
                        Some(after_map),
                    )
                }
                RowChange::Delete {
                    schema,
                    table,
                    columns,
                } => {
                    let before_map: HashMap<String, RowValue> = columns.iter().cloned().collect();
                    TrailRecord::new_change(
                        0,
                        ts_ms,
                        Operation::Delete,
                        schema.clone(),
                        table.clone(),
                        base_source.clone(),
                        Some(before_map),
                        None,
                    )
                }
            };
            records.push(rec);
        }

        // 3. Commit record (source records commit_pos)
        let mut commit_source = base_source;
        commit_source.binlog_pos = self.commit_pos;
        records.push(TrailRecord::new_commit(0, ts_ms, self.xid, commit_source));

        records
    }
}

#[derive(Debug)]
struct PendingTransaction {
    start_pos: u32,
    timestamp: u32,
    changes: Vec<RowChange>,
}

/// Accumulates streaming binlog events across transaction boundaries.
/// Buffers row mutations from BEGIN until XID_EVENT triggers a commit flush.
#[derive(Debug, Default)]
pub struct TransactionAccumulator {
    current_tx: Option<PendingTransaction>,
    table_maps: HashMap<u64, TableMapEvent>,
}

impl TransactionAccumulator {
    pub fn new() -> Self {
        Self {
            current_tx: None,
            table_maps: HashMap::new(),
        }
    }

    /// Registers or updates a table schema mapping from a TABLE_MAP_EVENT.
    pub fn register_table(&mut self, table_map: TableMapEvent) {
        self.table_maps.insert(table_map.table_id, table_map);
    }

    /// Retrieves cached TableMapEvent metadata if known.
    pub fn get_table(&self, table_id: u64) -> Option<&TableMapEvent> {
        self.table_maps.get(&table_id)
    }

    /// Ingests a binlog event and returns Some(Transaction) when an XID commit is encountered.
    pub fn process_event(
        &mut self,
        header: &BinlogEventHeader,
        payload: &[u8],
    ) -> Result<Option<Transaction>> {
        match header.event_type {
            QUERY_EVENT => {
                let query_event = QueryEvent::parse(payload)?;
                if query_event.is_begin() {
                    if let Some(prev) = self.current_tx.take() {
                        tracing::warn!(
                            "Received BEGIN while previous transaction was still open (dropping {} uncommitted events)",
                            prev.changes.len()
                        );
                    }
                    self.current_tx = Some(PendingTransaction {
                        start_pos: header.next_position,
                        timestamp: header.timestamp,
                        changes: Vec::new(),
                    });
                } else if query_event.is_rollback() {
                    if let Some(prev) = self.current_tx.take() {
                        tracing::info!(
                            "Transaction rolled back (discarded {} buffered changes)",
                            prev.changes.len()
                        );
                    }
                } else {
                    tracing::debug!(
                        "QUERY_EVENT on {}: {}",
                        query_event.schema,
                        query_event.query
                    );
                }
                Ok(None)
            }

            WRITE_ROWS_EVENT_V2 | UPDATE_ROWS_EVENT_V2 | DELETE_ROWS_EVENT_V2 => {
                let (rows_header, pos) = RowsEventHeader::parse(payload)?;
                // Every ROWS event is preceded by its TABLE_MAP in the same
                // transaction. If it is missing, dropping the rows would
                // silently lose changes, so stop instead.
                let table_map = self.table_maps.get(&rows_header.table_id).ok_or_else(|| {
                    CaptureError::Inconsistent(format!(
                        "ROWS event for table_id={} without a preceding TABLE_MAP",
                        rows_header.table_id
                    ))
                })?;

                // Names, signedness and charsets come from the TABLE_MAP's
                // optional metadata; without it the values would be wrong.
                table_map.require_full_metadata()?;

                let rows_event =
                    RowsEvent::parse(payload, header.event_type, rows_header, pos, table_map)?;

                // Values carry their column index, so partial row images
                // (binlog_row_image=MINIMAL/NOBLOB) still get the right names.
                let map_row = |image: RowImage| -> Vec<(String, RowValue)> {
                    image
                        .into_iter()
                        .map(|(idx, val)| (table_map.columns[idx].name.clone(), val))
                        .collect()
                };

                let mut new_changes = Vec::new();

                match header.event_type {
                    WRITE_ROWS_EVENT_V2 => {
                        for row in rows_event.rows {
                            new_changes.push(RowChange::Insert {
                                schema: table_map.schema.clone(),
                                table: table_map.table.clone(),
                                columns: map_row(row),
                            });
                        }
                    }
                    UPDATE_ROWS_EVENT_V2 => {
                        for (before, after) in rows_event.update_rows {
                            new_changes.push(RowChange::Update {
                                schema: table_map.schema.clone(),
                                table: table_map.table.clone(),
                                before: map_row(before),
                                after: map_row(after),
                            });
                        }
                    }
                    DELETE_ROWS_EVENT_V2 => {
                        for row in rows_event.rows {
                            new_changes.push(RowChange::Delete {
                                schema: table_map.schema.clone(),
                                table: table_map.table.clone(),
                                columns: map_row(row),
                            });
                        }
                    }
                    _ => unreachable!(),
                }

                // If statement autocommitted without explicit BEGIN, lazily initialize pending transaction
                let pending = self.current_tx.get_or_insert_with(|| PendingTransaction {
                    start_pos: header.next_position,
                    timestamp: header.timestamp,
                    changes: Vec::new(),
                });
                pending.changes.extend(new_changes);

                Ok(None)
            }

            XID_EVENT => {
                let xid_event = XidEvent::parse(payload)?;
                if let Some(pending) = self.current_tx.take() {
                    let tx = Transaction {
                        xid: xid_event.xid,
                        start_pos: pending.start_pos,
                        commit_pos: header.next_position,
                        timestamp: header.timestamp,
                        changes: pending.changes,
                    };
                    Ok(Some(tx))
                } else {
                    tracing::debug!(
                        "Received XID_EVENT without pending transaction: xid={}",
                        xid_event.xid
                    );
                    Ok(None)
                }
            }

            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_header(event_type: u8, next_position: u32, event_len: u32) -> Vec<u8> {
        let mut bytes = vec![0x00]; // 0: OK byte
        bytes.extend_from_slice(&100u32.to_le_bytes()); // 1..4: timestamp
        bytes.push(event_type); // 5: event_type
        bytes.extend_from_slice(&1u32.to_le_bytes()); // 6..9: server_id
        bytes.extend_from_slice(&event_len.to_le_bytes()); // 10..13: event_length
        bytes.extend_from_slice(&next_position.to_le_bytes()); // 14..17: next_position
        bytes.extend_from_slice(&0u16.to_le_bytes()); // 18..19: flags
        bytes
    }

    #[test]
    fn test_transaction_begin_and_xid_commit() {
        let mut accumulator = TransactionAccumulator::new();

        // 1. Build QUERY_EVENT("BEGIN")
        let mut begin_packet = build_test_header(QUERY_EVENT, 154, 46);
        begin_packet.extend_from_slice(&1u32.to_le_bytes()); // slave_proxy_id
        begin_packet.extend_from_slice(&0u32.to_le_bytes()); // exec_time
        begin_packet.push(4); // schema_len
        begin_packet.extend_from_slice(&0u16.to_le_bytes()); // error_code
        begin_packet.extend_from_slice(&0u16.to_le_bytes()); // status_vars_len
        begin_packet.extend_from_slice(b"test"); // schema
        begin_packet.push(0x00); // null terminator
        begin_packet.extend_from_slice(b"BEGIN"); // query
        begin_packet.extend_from_slice(&[0, 0, 0, 0]); // CRC32

        let begin_header = BinlogEventHeader::parse(&begin_packet).unwrap();
        let result = accumulator
            .process_event(&begin_header, &begin_packet)
            .unwrap();
        assert!(result.is_none());
        assert!(accumulator.current_tx.is_some());

        // 2. Build XID_EVENT(xid = 998877)
        let mut xid_packet = build_test_header(XID_EVENT, 320, 32);
        xid_packet.extend_from_slice(&998877u64.to_le_bytes()); // 8-byte xid
        xid_packet.extend_from_slice(&[0, 0, 0, 0]); // CRC32

        let xid_header = BinlogEventHeader::parse(&xid_packet).unwrap();
        let committed = accumulator.process_event(&xid_header, &xid_packet).unwrap();
        assert!(committed.is_some());

        let tx = committed.unwrap();
        assert_eq!(tx.xid, 998877);
        assert_eq!(tx.start_pos, 154);
        assert_eq!(tx.commit_pos, 320);
        assert!(accumulator.current_tx.is_none());
    }

    #[test]
    fn test_transaction_to_trail_records_roundtrip() {
        use changetrail_storage::{RecordPayload, TrailReader, TrailWriter};
        use std::fs;

        let test_dir = std::env::temp_dir().join(format!("tx_trail_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_dir);

        let tx = Transaction {
            xid: 12345,
            start_pos: 1000,
            commit_pos: 1450,
            timestamp: 1729000000,
            changes: vec![
                RowChange::Insert {
                    schema: "inventory".to_string(),
                    table: "products".to_string(),
                    columns: vec![
                        ("id".to_string(), RowValue::Int(1)),
                        ("name".to_string(), RowValue::Text("Widget".to_string())),
                        ("price".to_string(), RowValue::Decimal("19.99".to_string())),
                    ],
                },
                RowChange::Update {
                    schema: "inventory".to_string(),
                    table: "products".to_string(),
                    before: vec![
                        ("id".to_string(), RowValue::Int(1)),
                        ("price".to_string(), RowValue::Decimal("19.99".to_string())),
                    ],
                    after: vec![
                        ("id".to_string(), RowValue::Int(1)),
                        ("price".to_string(), RowValue::Decimal("24.99".to_string())),
                    ],
                },
                RowChange::Delete {
                    schema: "inventory".to_string(),
                    table: "products".to_string(),
                    columns: vec![("id".to_string(), RowValue::Int(1))],
                },
            ],
        };

        // 1. Convert to trail records and append to TrailWriter
        let trail_records = tx.to_trail_records("binlog.000008", 1);
        assert_eq!(trail_records.len(), 5); // Begin + 3 changes + Commit

        {
            let mut writer = TrailWriter::open(&test_dir).unwrap();
            for mut rec in trail_records {
                writer.append(&mut rec).unwrap();
            }
            writer.flush_to_disk().unwrap();
        }

        // 2. Read back with TrailReader
        {
            let mut reader = TrailReader::open(&test_dir, "postgres_sync").unwrap();

            // Record 1: Begin
            let r1 = reader.next_record().unwrap().expect("Begin record");
            assert_eq!(r1.lsn, 1);
            match r1.payload {
                RecordPayload::Begin { xid, source } => {
                    assert_eq!(xid, 12345);
                    assert_eq!(source.binlog_file, "binlog.000008");
                    assert_eq!(source.binlog_pos, 1000);
                }
                _ => panic!("Expected Begin payload"),
            }

            // Record 2: Insert
            let r2 = reader.next_record().unwrap().expect("Insert record");
            assert_eq!(r2.lsn, 2);
            match r2.payload {
                RecordPayload::Change { op, after, .. } => {
                    assert_eq!(op, Operation::Insert);
                    let after_map = after.unwrap();
                    assert_eq!(
                        after_map.get("name"),
                        Some(&RowValue::Text("Widget".into()))
                    );
                    assert_eq!(after_map.get("id"), Some(&RowValue::Int(1)));
                }
                _ => panic!("Expected Change payload"),
            }

            // Record 3: Update
            let r3 = reader.next_record().unwrap().expect("Update record");
            assert_eq!(r3.lsn, 3);
            match r3.payload {
                RecordPayload::Change {
                    op, before, after, ..
                } => {
                    assert_eq!(op, Operation::Update);
                    let before_map = before.unwrap();
                    let after_map = after.unwrap();
                    // Decimals stay decimals through the trail (v1 turned them into strings).
                    assert_eq!(
                        before_map.get("price"),
                        Some(&RowValue::Decimal("19.99".into()))
                    );
                    assert_eq!(
                        after_map.get("price"),
                        Some(&RowValue::Decimal("24.99".into()))
                    );
                }
                _ => panic!("Expected Change payload"),
            }

            // Record 4: Delete
            let r4 = reader.next_record().unwrap().expect("Delete record");
            assert_eq!(r4.lsn, 4);
            match r4.payload {
                RecordPayload::Change {
                    op, before, after, ..
                } => {
                    assert_eq!(op, Operation::Delete);
                    assert!(after.is_none());
                    assert!(before.is_some());
                }
                _ => panic!("Expected Change payload"),
            }

            // Record 5: Commit
            let r5 = reader.next_record().unwrap().expect("Commit record");
            assert_eq!(r5.lsn, 5);
            match r5.payload {
                RecordPayload::Commit { xid, source } => {
                    assert_eq!(xid, 12345);
                    assert_eq!(source.binlog_pos, 1450);
                }
                _ => panic!("Expected Commit payload"),
            }

            // End of stream
            assert!(reader.next_record().unwrap().is_none());

            // Commit cursor
            reader.commit_cursor().unwrap();
        }

        let _ = fs::remove_dir_all(&test_dir);
    }
}
