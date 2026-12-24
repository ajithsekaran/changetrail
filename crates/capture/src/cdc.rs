//! Turns the stream of binlog events into committed transactions and DDL
//! statements.

use std::collections::HashMap;
use std::sync::Arc;

use changetrail_core::TableSchema;
use changetrail_storage::{Image, RowChange};
use mysql_binlog::protocol::constants::*;
use mysql_binlog::protocol::packets::{BinlogEventHeader, QueryEvent, XidEvent};
use mysql_binlog::protocol::rows::{RowImage, RowsEvent, RowsEventHeader};
use mysql_binlog::protocol::schema::table_schema;
use mysql_binlog::protocol::table_map::TableMapEvent;

use crate::error::{CaptureError, Result};

/// One row change, with the schema of its table as of that change.
#[derive(Debug, Clone)]
pub struct CapturedChange {
    pub table: Arc<TableSchema>,
    pub change: RowChange,
}

/// A transaction the source committed.
#[derive(Debug, Clone)]
pub struct Transaction {
    /// The XID of the commit; `None` for a transaction that ended with a
    /// `COMMIT` statement instead (non-transactional engines such as MyISAM).
    pub xid: Option<u64>,
    /// Binlog offset where the transaction starts (informational).
    pub start_pos: u32,
    /// Binlog offset just after the commit: where capture resumes.
    pub commit_pos: u32,
    /// Source commit time, Unix seconds.
    pub timestamp: u32,
    /// Row changes in the order they happened.
    pub changes: Vec<CapturedChange>,
}

/// What the accumulator hands back.
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Transaction(Transaction),
    /// A statement outside any transaction, in practice DDL. `next_pos` is
    /// the binlog offset just after it.
    Ddl {
        schema: String,
        query: String,
        next_pos: u32,
    },
}

impl Transaction {
    /// Prints the transaction for the console demo.
    pub fn print_summary(&self) {
        let xid = self.xid.map_or_else(|| "-".to_string(), |x| x.to_string());
        println!("┌─────────────────────────────────────────────────────────────────────────────");
        println!(
            "│ 📦 TRANSACTION COMMITTED | XID: {xid} | Binlog Pos: {} -> {} | Timestamp: {}",
            self.start_pos, self.commit_pos, self.timestamp
        );
        println!("│ Total Mutations: {}", self.changes.len());
        println!("├─────────────────────────────────────────────────────────────────────────────");
        for (i, c) in self.changes.iter().enumerate() {
            let name = format!("{}.{}", c.table.schema, c.table.table);
            match &c.change {
                RowChange::Insert { after } => {
                    println!("│ [{}] ➕ INSERT {name}", i + 1);
                    println!("│      {}", format_image(&c.table, after));
                }
                RowChange::Update { before, after } => {
                    println!("│ [{}] 🔄 UPDATE {name}", i + 1);
                    println!("│      BEFORE: {}", format_image(&c.table, before));
                    println!("│       AFTER: {}", format_image(&c.table, after));
                }
                RowChange::Delete { before } => {
                    println!("│ [{}] ❌ DELETE {name}", i + 1);
                    println!("│      {}", format_image(&c.table, before));
                }
            }
        }
        println!(
            "└─────────────────────────────────────────────────────────────────────────────\n"
        );
    }
}

/// `{ id: 1, name: 'x' }`, listing only the columns present in the image.
pub fn format_image(table: &TableSchema, image: &Image) -> String {
    let parts: Vec<String> = image
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            let name = table.columns.get(i).map_or("?", |c| c.name.as_str());
            v.as_ref().map(|v| format!("{name}: {v}"))
        })
        .collect();
    format!("{{ {} }}", parts.join(", "))
}

#[derive(Debug)]
struct PendingTransaction {
    start_pos: u32,
    changes: Vec<CapturedChange>,
}

#[derive(Debug)]
struct MappedTable {
    map: TableMapEvent,
    /// Built on first use and kept while the TABLE_MAP stays the same.
    schema: Option<Arc<TableSchema>>,
}

/// Collects row events from `BEGIN` to the commit and hands back whole
/// transactions.
#[derive(Debug, Default)]
pub struct TransactionAccumulator {
    current_tx: Option<PendingTransaction>,
    tables: HashMap<u64, MappedTable>,
}

impl TransactionAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a transaction is open (between `BEGIN` and its commit).
    pub fn in_transaction(&self) -> bool {
        self.current_tx.is_some()
    }

    /// Records a TABLE_MAP. MySQL sends one before the rows of each
    /// transaction; an unchanged map keeps its already-built schema.
    pub fn register_table(&mut self, table_map: TableMapEvent) {
        match self.tables.get_mut(&table_map.table_id) {
            Some(known) if known.map == table_map => {}
            _ => {
                self.tables.insert(
                    table_map.table_id,
                    MappedTable {
                        map: table_map,
                        schema: None,
                    },
                );
            }
        }
    }

    /// Feeds one event. Returns a transaction when it commits, or a DDL
    /// statement when one arrives outside a transaction.
    pub fn process_event(
        &mut self,
        header: &BinlogEventHeader,
        payload: &[u8],
    ) -> Result<Option<CaptureEvent>> {
        match header.event_type {
            QUERY_EVENT => self.on_query(header, payload),
            WRITE_ROWS_EVENT_V2 | UPDATE_ROWS_EVENT_V2 | DELETE_ROWS_EVENT_V2 => {
                self.on_rows(header, payload)?;
                Ok(None)
            }
            XID_EVENT => {
                let xid = XidEvent::parse(payload)?.xid;
                Ok(self.finish(Some(xid), header))
            }
            _ => Ok(None),
        }
    }

    fn on_query(
        &mut self,
        header: &BinlogEventHeader,
        payload: &[u8],
    ) -> Result<Option<CaptureEvent>> {
        let query = QueryEvent::parse(payload)?;
        if query.is_begin() {
            if let Some(prev) = self.current_tx.take() {
                tracing::warn!(
                    "BEGIN while a transaction was still open; dropping its {} uncommitted changes",
                    prev.changes.len()
                );
            }
            self.current_tx = Some(PendingTransaction {
                start_pos: event_start(header),
                changes: Vec::new(),
            });
            Ok(None)
        } else if query.is_commit() {
            // Non-transactional engines (MyISAM) end with a COMMIT
            // statement, not an XID event. Before, these changes stayed
            // buffered and were merged into the next transaction.
            Ok(self.finish(None, header))
        } else if query.is_rollback() {
            if let Some(prev) = self.current_tx.take() {
                tracing::info!(
                    "transaction rolled back; discarded {} buffered changes",
                    prev.changes.len()
                );
            }
            Ok(None)
        } else if self.current_tx.is_some() {
            // e.g. SAVEPOINT inside a transaction: not a change by itself.
            tracing::debug!("statement inside a transaction: {}", query.query);
            Ok(None)
        } else {
            Ok(Some(CaptureEvent::Ddl {
                schema: query.schema,
                query: query.query,
                next_pos: header.next_position,
            }))
        }
    }

    fn on_rows(&mut self, header: &BinlogEventHeader, payload: &[u8]) -> Result<()> {
        let (rows_header, pos) = RowsEventHeader::parse(payload)?;
        // Every ROWS event is preceded by its TABLE_MAP in the same
        // transaction. If it is missing, dropping the rows would silently
        // lose changes, so stop instead.
        let mapped = self.tables.get_mut(&rows_header.table_id).ok_or_else(|| {
            CaptureError::Inconsistent(format!(
                "ROWS event for table_id={} without a preceding TABLE_MAP",
                rows_header.table_id
            ))
        })?;
        let schema = match &mapped.schema {
            Some(s) => Arc::clone(s),
            None => {
                // Names, signedness and charsets come from the TABLE_MAP's
                // optional metadata; without it the values would be wrong.
                mapped.map.require_full_metadata()?;
                let s = Arc::new(table_schema(&mapped.map)?);
                mapped.schema = Some(Arc::clone(&s));
                s
            }
        };
        let rows = RowsEvent::parse(payload, header.event_type, rows_header, pos, &mapped.map)?;

        let width = schema.columns.len();
        let image = |row: RowImage| -> Image {
            let mut image: Image = vec![None; width];
            for (index, value) in row {
                image[index] = Some(value);
            }
            image
        };
        let changes: Vec<RowChange> = match header.event_type {
            WRITE_ROWS_EVENT_V2 => rows
                .rows
                .into_iter()
                .map(|r| RowChange::Insert { after: image(r) })
                .collect(),
            UPDATE_ROWS_EVENT_V2 => rows
                .update_rows
                .into_iter()
                .map(|(b, a)| RowChange::Update {
                    before: image(b),
                    after: image(a),
                })
                .collect(),
            _ => rows
                .rows
                .into_iter()
                .map(|r| RowChange::Delete { before: image(r) })
                .collect(),
        };

        // A statement that autocommitted without an explicit BEGIN.
        let pending = self.current_tx.get_or_insert_with(|| PendingTransaction {
            start_pos: event_start(header),
            changes: Vec::new(),
        });
        pending
            .changes
            .extend(changes.into_iter().map(|change| CapturedChange {
                table: Arc::clone(&schema),
                change,
            }));
        Ok(())
    }

    fn finish(&mut self, xid: Option<u64>, header: &BinlogEventHeader) -> Option<CaptureEvent> {
        match self.current_tx.take() {
            Some(pending) => Some(CaptureEvent::Transaction(Transaction {
                xid,
                start_pos: pending.start_pos,
                commit_pos: header.next_position,
                timestamp: header.timestamp,
                changes: pending.changes,
            })),
            None => {
                tracing::debug!("commit without an open transaction (xid {xid:?})");
                None
            }
        }
    }
}

/// Offset of the event itself (its `next_position` minus its length).
fn event_start(header: &BinlogEventHeader) -> u32 {
    header.next_position.saturating_sub(header.event_length)
}

#[cfg(test)]
mod tests;
