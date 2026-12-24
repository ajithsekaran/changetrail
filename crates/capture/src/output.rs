//! Writes what capture produces into the trail as v3 units, and keeps the
//! state needed to do it: the source identity, the resume position and the
//! table schemas (`table_ref` catalog).
//!
//! Every unit written here ends with a record that carries the source
//! position after it (`Commit`, `Position` or `Ddl`), except a segment's
//! preamble. That is what makes the trail its own checkpoint (design D4):
//! [`TrailOutput::open`] finds the resume position in the trail.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use changetrail_core::TableSchema;
use changetrail_storage::{
    encode_change, read_tail, record_type, RecordBody, SourceInfo, SourcePos, TrailWriter,
    UnitInfo, WriterOptions,
};

use crate::cdc::Transaction;
use crate::error::{CaptureError, Result};

/// The capture side of a trail.
pub struct TrailOutput {
    writer: TrailWriter,
    source: Option<SourceInfo>,
    resume_from: Option<SourcePos>,
    /// Current schema and `table_ref` of each table, by (schema, table).
    tables: HashMap<(String, String), (u32, Arc<TableSchema>)>,
    max_table_ref: u32,
    /// Set after any failed write. The catalog may then mention a
    /// `table_ref` whose schema never reached the trail, so nothing more
    /// may be written until a restart rebuilds the state from the trail.
    failed: bool,
}

impl TrailOutput {
    /// Opens the trail (taking its lock and running recovery) and reads the
    /// state to resume from.
    pub fn open(dir: &Path, options: WriterOptions) -> Result<Self> {
        let writer = TrailWriter::open(dir, options)?;
        let tail = read_tail(dir)?;
        let mut tables = HashMap::new();
        // Ascending table_ref, so a table's newest schema wins.
        for (table_ref, schema) in tail.schemas {
            tables.insert(
                (schema.schema.clone(), schema.table.clone()),
                (table_ref, Arc::new(schema)),
            );
        }
        let mut output = Self {
            writer,
            source: tail.source,
            resume_from: tail.resume_from,
            tables,
            max_table_ref: tail.max_table_ref,
            failed: false,
        };
        output.update_preamble();
        Ok(output)
    }

    /// The source this trail captures, `None` for a new trail.
    pub fn source(&self) -> Option<&SourceInfo> {
        self.source.as_ref()
    }

    /// Where capture resumes; `None` for a new trail.
    pub fn resume_from(&self) -> Option<&SourcePos> {
        self.resume_from.as_ref()
    }

    pub fn writer(&self) -> &TrailWriter {
        &self.writer
    }

    /// Starts a new trail by writing its `SourceInfo`.
    pub fn start(&mut self, source: SourceInfo) -> Result<UnitInfo> {
        if self.source.is_some() {
            return Err(CaptureError::Inconsistent(
                "the trail already has a source".into(),
            ));
        }
        let body = RecordBody::SourceInfo {
            server_uuid: source.server_uuid.clone(),
            server_version: source.server_version.clone(),
            start: source.start.clone(),
        };
        let info = self.guard(|w| w.begin_unit()?.commit_record(&body))?;
        self.resume_from = Some(source.start.clone());
        self.source = Some(source);
        self.update_preamble();
        Ok(info)
    }

    /// Writes a committed transaction as one unit: `Begin`, any new
    /// `TableSchema`s, its `Change`s, `Commit`.
    pub fn write_transaction(&mut self, tx: &Transaction, binlog_file: &str) -> Result<UnitInfo> {
        self.check()?;
        // Checked before the catalog changes below, so a rejected
        // transaction leaves no trace in it.
        let change_count = u32::try_from(tx.changes.len()).map_err(|_| {
            CaptureError::Inconsistent(format!(
                "transaction with {} changes is too large",
                tx.changes.len()
            ))
        })?;
        // Resolve each change's table_ref first. A schema the trail hasn't
        // seen gets a new table_ref and a TableSchema record in this unit,
        // and joins the preamble before the unit is written, so a segment
        // started right after this unit already lists it.
        let mut refs = Vec::with_capacity(tx.changes.len());
        let mut new_schemas = Vec::new();
        for change in &tx.changes {
            let table = &change.table;
            let key = (table.schema.clone(), table.table.clone());
            match self.tables.get(&key) {
                Some((r, known)) if Arc::ptr_eq(known, table) || **known == **table => {
                    refs.push(*r);
                }
                _ => {
                    self.max_table_ref = self.max_table_ref.checked_add(1).ok_or_else(|| {
                        CaptureError::Inconsistent("ran out of table_ref numbers".into())
                    })?;
                    let r = self.max_table_ref;
                    tracing::info!(
                        "schema of {}.{} recorded as table_ref {r} ({} columns)",
                        table.schema,
                        table.table,
                        table.columns.len()
                    );
                    self.tables.insert(key, (r, Arc::clone(table)));
                    new_schemas.push((r, Arc::clone(table)));
                    refs.push(r);
                }
            }
        }
        if !new_schemas.is_empty() {
            self.update_preamble();
        }

        let begin = RecordBody::Begin {
            xid: tx.xid.unwrap_or(0),
            gtid: None,
            commit_ts_us: u64::from(tx.timestamp) * 1_000_000,
            change_count,
            start: pos(binlog_file, tx.start_pos),
        };
        let next = pos(binlog_file, tx.commit_pos);
        let commit = RecordBody::Commit {
            xid: tx.xid.unwrap_or(0),
            gtid: None,
            next: next.clone(),
        };
        let info = self.guard(|w| {
            let mut unit = w.begin_unit()?;
            unit.add_record(&begin)?;
            for (table_ref, schema) in &new_schemas {
                unit.add_record(&RecordBody::TableSchema {
                    table_ref: *table_ref,
                    schema: TableSchema::clone(schema),
                })?;
            }
            for (change, &table_ref) in tx.changes.iter().zip(&refs) {
                unit.record(record_type::CHANGE, |e| {
                    encode_change(e, table_ref, &change.change)
                })?;
            }
            unit.commit_record(&commit)
        })?;
        self.resume_from = Some(next);
        Ok(info)
    }

    /// Records a DDL statement and the position after it.
    pub fn write_ddl(&mut self, schema: &str, query: &str, next: SourcePos) -> Result<UnitInfo> {
        let body = RecordBody::Ddl {
            schema: schema.to_string(),
            query: query.to_string(),
            next: next.clone(),
        };
        let info = self.guard(|w| w.begin_unit()?.commit_record(&body))?;
        self.resume_from = Some(next);
        Ok(info)
    }

    /// Records progress without a transaction (defect B7: otherwise an
    /// idle source's position never advances, and once MySQL purges the
    /// old binlog the next restart fails).
    pub fn write_position(&mut self, next: SourcePos, ts_us: u64) -> Result<UnitInfo> {
        let body = RecordBody::Position {
            next: next.clone(),
            ts_us,
        };
        let info = self.guard(|w| w.begin_unit()?.commit_record(&body))?;
        self.resume_from = Some(next);
        Ok(info)
    }

    fn check(&self) -> Result<()> {
        if self.failed {
            return Err(CaptureError::Inconsistent(
                "an earlier trail write failed; restart to resume from the trail".into(),
            ));
        }
        Ok(())
    }

    /// Runs a write, remembering any failure (see `failed`).
    fn guard(
        &mut self,
        write: impl FnOnce(&mut TrailWriter) -> changetrail_storage::Result<UnitInfo>,
    ) -> Result<UnitInfo> {
        self.check()?;
        write(&mut self.writer).map_err(|e| {
            self.failed = true;
            CaptureError::Trail(e)
        })
    }

    /// Every segment starts with `SourceInfo` and the current schemas.
    fn update_preamble(&mut self) {
        let Some(source) = &self.source else { return };
        let mut records = vec![(
            record_type::SOURCE_INFO,
            RecordBody::SourceInfo {
                server_uuid: source.server_uuid.clone(),
                server_version: source.server_version.clone(),
                start: source.start.clone(),
            }
            .to_bytes(),
        )];
        let mut current: Vec<&(u32, Arc<TableSchema>)> = self.tables.values().collect();
        current.sort_by_key(|(r, _)| *r);
        for (table_ref, schema) in current {
            records.push((
                record_type::TABLE_SCHEMA,
                RecordBody::TableSchema {
                    table_ref: *table_ref,
                    schema: TableSchema::clone(schema),
                }
                .to_bytes(),
            ));
        }
        self.writer.set_preamble(records);
    }
}

fn pos(binlog_file: &str, binlog_pos: u32) -> SourcePos {
    SourcePos {
        binlog_file: binlog_file.to_string(),
        binlog_pos: u64::from(binlog_pos),
        gtid_set: None,
    }
}

#[cfg(test)]
mod tests;
