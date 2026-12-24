//! `changetrail trail dump` and `changetrail trail verify`: look inside a
//! trail without being a consumer.

use std::collections::HashMap;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use anyhow::Context;
use changetrail_storage::{
    verify, Gtid, Image, RecordBody, RowChange, SourcePos, TrailId, TrailReader,
};
use serde_json::{json, Value};

/// Prints every durable record of the trail as one JSON object per line.
///
/// Reads with a cursor-less reader, so it never disturbs a consumer, and
/// stops at `HEAD`, so it shows only what consumers can see.
pub fn dump(dir: &Path, from_lsn: u64, limit: Option<u64>) -> anyhow::Result<()> {
    let mut reader = TrailReader::open_from_start(dir)
        .with_context(|| format!("opening the trail in '{}'", dir.display()))?;
    // table_ref -> "db.table", so each change says which table it touches.
    let mut tables: HashMap<u32, String> = HashMap::new();
    let mut out = BufWriter::new(io::stdout().lock());
    let mut printed = 0u64;

    while let Some(unit) = reader.next_unit()? {
        for record in unit.records() {
            let body = record.decode()?;
            if let RecordBody::TableSchema { table_ref, schema } = &body {
                tables.insert(*table_ref, format!("{}.{}", schema.schema, schema.table));
            }
            if record.lsn < from_lsn {
                continue;
            }
            if limit.is_some_and(|l| printed >= l) {
                return finish(out);
            }
            let line = record_json(record.lsn, unit.segment_id(), &body, &tables);
            match writeln!(out, "{line}") {
                // `changetrail trail dump | head` closes the pipe early.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                other => other.context("writing to stdout")?,
            }
            printed += 1;
        }
    }
    finish(out)
}

fn finish(mut out: impl Write) -> anyhow::Result<()> {
    match out.flush() {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("writing to stdout"),
    }
}

/// One record as JSON. Values keep their type tag (`{"t":"uint","v":7}`);
/// an image is an array in column order, with `null` for a column that
/// isn't in the image (an SQL NULL is `{"t":"null"}`).
pub fn record_json(
    lsn: u64,
    segment: u64,
    body: &RecordBody,
    tables: &HashMap<u32, String>,
) -> Value {
    let fields = match body {
        RecordBody::SourceInfo {
            server_uuid,
            server_version,
            start,
        } => json!({
            "type": "source_info",
            "server_uuid": server_uuid,
            "server_version": server_version,
            "start": pos_json(start),
        }),
        RecordBody::TableSchema { table_ref, schema } => json!({
            "type": "table_schema",
            "table_ref": table_ref,
            "schema": schema,
        }),
        RecordBody::Begin {
            xid,
            gtid,
            commit_ts_us,
            change_count,
            start,
        } => json!({
            "type": "begin",
            "xid": xid,
            "gtid": gtid_json(gtid),
            "commit_ts_us": commit_ts_us,
            "change_count": change_count,
            "start": pos_json(start),
        }),
        RecordBody::Change { table_ref, change } => {
            let (op, before, after) = match change {
                RowChange::Insert { after } => ("insert", None, Some(after)),
                RowChange::Update { before, after } => ("update", Some(before), Some(after)),
                RowChange::Delete { before } => ("delete", Some(before), None),
            };
            let mut v = json!({
                "type": "change",
                "op": op,
                "table_ref": table_ref,
                "table": tables.get(table_ref),
            });
            if let Some(before) = before {
                v["before"] = image_json(before);
            }
            if let Some(after) = after {
                v["after"] = image_json(after);
            }
            v
        }
        RecordBody::Commit { xid, gtid, next } => json!({
            "type": "commit",
            "xid": xid,
            "gtid": gtid_json(gtid),
            "next": pos_json(next),
        }),
        RecordBody::Position { next, ts_us } => json!({
            "type": "position",
            "next": pos_json(next),
            "ts_us": ts_us,
        }),
        RecordBody::Ddl {
            schema,
            query,
            next,
        } => json!({
            "type": "ddl",
            "schema": schema,
            "query": query,
            "next": pos_json(next),
        }),
    };
    // lsn and segment first, then the record's own fields (type first).
    let mut v = json!({ "lsn": lsn, "segment": segment });
    if let (Value::Object(out), Value::Object(fields)) = (&mut v, fields) {
        out.extend(fields);
    }
    v
}

fn pos_json(p: &SourcePos) -> Value {
    json!({ "file": p.binlog_file, "pos": p.binlog_pos, "gtid_set": p.gtid_set })
}

fn gtid_json(g: &Option<Gtid>) -> Value {
    match g {
        None => Value::Null,
        Some(g) => json!({
            "server_uuid": TrailId::from_bytes(g.server_uuid).to_string(),
            "gno": g.gno,
        }),
    }
}

fn image_json(image: &Image) -> Value {
    Value::Array(
        image
            .iter()
            .map(|v| match v {
                None => Value::Null,
                Some(v) => serde_json::to_value(v).expect("RowValue always serializes"),
            })
            .collect(),
    )
}

/// Checks the trail and prints a report; an error (exit 1) if anything is
/// wrong.
pub fn verify_cmd(dir: &Path) -> anyhow::Result<()> {
    let r = verify(dir).with_context(|| format!("verifying '{}'", dir.display()))?;
    match r.trail_id {
        Some(id) => println!("Trail {id} in '{}'", dir.display()),
        None => println!("Trail in '{}'", dir.display()),
    }
    let lsns = r
        .lsn_range
        .map_or_else(|| "none".to_string(), |(a, b)| format!("{a}..{b}"));
    println!(
        "  segments: {} ({} bytes), records: {}, LSNs: {lsns}",
        r.segments, r.bytes, r.records
    );
    println!(
        "  units: {}, transactions: {}, row changes: {}",
        r.units, r.transactions, r.changes
    );
    if let Some(h) = r.head {
        println!(
            "  HEAD: segment {}, offset {}, LSN {}",
            h.segment_id, h.end_offset, h.last_lsn
        );
    }
    println!(
        "  not yet visible to readers: {} bytes (of which {} would be cut by recovery)",
        r.unpublished_bytes, r.torn_tail_bytes
    );
    if r.consumers.is_empty() {
        println!("  consumers: none");
    }
    for (id, lsn) in &r.consumers {
        println!("  consumer '{id}': applied up to LSN {lsn}");
    }
    if r.is_ok() {
        println!("OK: no problems found");
        return Ok(());
    }
    let total = r.problems.len() as u64 + r.problems_omitted;
    println!("{total} problem(s):");
    for p in &r.problems {
        println!("  - {p}");
    }
    if r.problems_omitted > 0 {
        println!("  … and {} more", r.problems_omitted);
    }
    anyhow::bail!("the trail in '{}' has {total} problem(s)", dir.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use changetrail_core::RowValue;

    #[test]
    fn a_change_shows_its_table_and_ordered_image() {
        let tables = HashMap::from([(3, "shop.orders".to_string())]);
        let body = RecordBody::Change {
            table_ref: 3,
            change: RowChange::Update {
                before: vec![Some(RowValue::UInt(7)), None, Some(RowValue::Null)],
                after: vec![
                    Some(RowValue::UInt(7)),
                    Some(RowValue::Bytes(vec![0xAB])),
                    Some(RowValue::Text("x".into())),
                ],
            },
        };
        let v = record_json(42, 1, &body, &tables);
        assert_eq!(
            v,
            json!({
                "type": "change", "op": "update", "table_ref": 3, "table": "shop.orders",
                "before": [{"t": "uint", "v": 7}, null, {"t": "null"}],
                "after": [{"t": "uint", "v": 7}, {"t": "bytes", "v": "ab"}, {"t": "text", "v": "x"}],
                "lsn": 42, "segment": 1,
            })
        );
    }

    #[test]
    fn keys_come_in_reading_order() {
        let body = RecordBody::Position {
            next: SourcePos {
                binlog_file: "b.1".into(),
                binlog_pos: 4,
                gtid_set: None,
            },
            ts_us: 1,
        };
        let text = record_json(7, 2, &body, &HashMap::new()).to_string();
        assert_eq!(
            text,
            r#"{"lsn":7,"segment":2,"type":"position","next":{"file":"b.1","pos":4,"gtid_set":null},"ts_us":1}"#
        );
    }

    #[test]
    fn positions_and_gtids_are_spelled_out() {
        let body = RecordBody::Commit {
            xid: 9,
            gtid: Some(Gtid {
                server_uuid: [0x11; 16],
                gno: 5,
            }),
            next: SourcePos {
                binlog_file: "binlog.000002".into(),
                binlog_pos: 157,
                gtid_set: None,
            },
        };
        let v = record_json(1, 1, &body, &HashMap::new());
        assert_eq!(
            v["next"],
            json!({"file": "binlog.000002", "pos": 157, "gtid_set": null})
        );
        assert_eq!(
            v["gtid"]["server_uuid"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(v["gtid"]["gno"], 5);
    }
}
