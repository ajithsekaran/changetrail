use cdc_capture::{Checkpoint, CheckpointManager, TransactionAccumulator};
use cdc_trail::{TrailReader, TrailWriter};
use mysql_binlog::network;
use mysql_binlog::protocol::constants::*;
use mysql_binlog::protocol::packets::{BinlogEventHeader, RotateEvent, TableMapEvent};
use mysql_binlog::{Connection, ConnectionOptions};
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("mysql_engine=debug,mysql_binlog=debug,cdc_capture=debug,cdc_trail=debug")
        .init();

    let opts = ConnectionOptions {
        host: "127.0.0.1",
        port: 3306,
        user: "root",
        password: "password",
    };

    // 1. Connection #1: Main Binlog Dump Connection
    let mut conn = Connection::connect(opts).await?;

    // 2. Connection #2: Dedicated Metadata Connection for INFORMATION_SCHEMA queries
    let mut meta_conn = Connection::connect(opts).await?;

    info!(
        "Connected to MySQL as ROOT! Connection ID: {}, Server Version: {}",
        conn.connection_id, conn.server_version
    );

    let res = conn.query("SHOW BINARY LOGS;").await?;
    println!("\n=== MySQL Binary Logs ===");
    println!(
        "Columns: {:?}",
        res.columns.iter().map(|c| &c.name).collect::<Vec<_>>()
    );
    for row in &res.rows {
        println!("  Row: {:?}", row);
    }
    println!();

    // Inform MySQL server that our replica session supports CRC32 binlog checksums
    info!("Setting @master_binlog_checksum = @@global.binlog_checksum...");
    conn.query("SET @master_binlog_checksum = @@global.binlog_checksum;")
        .await?;

    // Request replication heartbeats every 5 seconds (5_000_000_000 nanoseconds)
    info!("Setting @master_heartbeat_period = 5s...");
    conn.query("SET @master_heartbeat_period = 5000000000;")
        .await?;

    // Send COM_REGISTER_SLAVE to register as a replication slave
    info!("Registering as replication slave with server_id=999...");
    conn.register_slave(999).await?;
    info!("Slave registration completed");

    // Initialize Checkpoint Manager for progress persistence
    let checkpoint_file = "checkpoint.json";
    let checkpoint_mgr = CheckpointManager::new(checkpoint_file);

    // Determine starting binlog coordinates:
    // 1. If checkpoint exists, resume from saved checkpoint position.
    // 2. Otherwise, dynamically discover active master coordinates from MySQL.
    let (mut current_binlog_file, start_pos) = match checkpoint_mgr.load()? {
        Some(cp) => {
            info!(
                "📍 Found saved checkpoint: file={}, pos={}, last_xid={:?}. Resuming CDC stream...",
                cp.binlog_file, cp.binlog_pos, cp.xid
            );
            (cp.binlog_file, cp.binlog_pos)
        }
        None => {
            info!("No checkpoint file found. Discovering current master status from MySQL...");
            let (file, pos) = meta_conn.get_master_status().await?;
            info!(
                "📍 Discovered active master coordinates: file={}, pos={}. Streaming live changes...",
                file, pos
            );
            (file, pos)
        }
    };

    // Initialize Trail Storage Engine (Store-and-Forward Trail Files)
    let trail_dir = "data/trail";
    let mut trail_writer = TrailWriter::open(trail_dir)?;
    info!(
        "📁 Trail Storage Engine active at '{}' (Segment #{}, Next LSN: {})",
        trail_dir,
        trail_writer.current_segment_id(),
        trail_writer.next_lsn()
    );

    // Start an asynchronous Target Consumer task (simulating an independent downstream app/target)
    let target_consumer_dir = trail_dir.to_string();
    tokio::spawn(async move {
        let mut reader = match TrailReader::open(&target_consumer_dir, "postgres_target") {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("Target consumer failed to open trail reader: {}", e);
                return;
            }
        };

        info!(
            "🎯 Target Consumer 'postgres_target' initialized (Resuming from LSN #{})",
            reader.cursor().last_applied_lsn
        );

        loop {
            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

            let mut batch_count = 0;
            while let Ok(Some(record)) = reader.next_record() {
                batch_count += 1;
                tracing::info!(
                    "🎯 [Target Consumer 'postgres_target'] Consumed LSN #{} | Type: {:?}",
                    record.lsn,
                    record.record_type
                );
            }

            if batch_count > 0 {
                if let Err(e) = reader.commit_cursor() {
                    tracing::warn!("Target consumer failed to commit cursor: {}", e);
                } else {
                    tracing::debug!(
                        "🎯 [Target Consumer 'postgres_target'] Cursor committed at LSN #{}",
                        reader.cursor().last_applied_lsn
                    );
                }
            }
        }
    });

    info!(
        "Requesting binlog dump for {} at pos {}...",
        current_binlog_file, start_pos
    );
    conn.request_binlog_dump(999, &current_binlog_file, start_pos)
        .await?;

    info!("🚀 Streaming live binlog events from MySQL (Press Ctrl+C to stop)...");

    let mut accumulator = TransactionAccumulator::new();
    let mut event_count: u64 = 0;

    loop {
        let event_bytes: Vec<u8> = tokio::select! {
            res = network::read_packet(&mut conn.stream) => {
                let (_seq, bytes): (u8, Vec<u8>) = res?;
                if bytes.is_empty() {
                    info!("Binlog stream EOF reached from server. Closing connection.");
                    break;
                }
                bytes
            }
            _ = tokio::signal::ctrl_c() => {
                println!();
                info!("🛑 Received shutdown signal (Ctrl+C). Gracefully closing CDC engine...");
                break;
            }
        };

        if event_bytes[0] == ERR_PACKET {
            let err_msg = if event_bytes.len() > 9 {
                String::from_utf8_lossy(&event_bytes[9..]).to_string()
            } else {
                "Unknown binlog dump error".to_string()
            };
            eprintln!("\n❌ MySQL Binlog Stream Error: {}\n", err_msg);
            break;
        }

        let header = BinlogEventHeader::parse(&event_bytes)?;
        event_count += 1;

        match header.event_type {
            HEARTBEAT_LOG_EVENT => {
                // Keep-alive heartbeat: log at trace/debug level so console stays clean
                tracing::debug!(
                    "Heartbeat received: server_id={}, next_pos={}",
                    header.server_id,
                    header.next_position
                );
            }
            PREVIOUS_GTIDS_LOG_EVENT => {
                tracing::debug!(
                    "Previous GTIDs event received (pos={})",
                    header.next_position
                );
            }
            ROTATE_EVENT => match RotateEvent::parse(&event_bytes) {
                Ok(rotate) => {
                    info!(
                        "🔄 Binlog rotated: old_file={}, new_file={}, next_pos={}",
                        current_binlog_file, rotate.filename, rotate.next_position
                    );
                    current_binlog_file = rotate.filename;
                }
                Err(e) => {
                    tracing::warn!("Failed to parse ROTATE_EVENT: {}", e);
                }
            },
            FORMAT_DESCRIPTION_EVENT => {
                info!(
                    "📄 Format description event received (server_id={})",
                    header.server_id
                );
            }
            TABLE_MAP_EVENT => {
                let mut table_map = TableMapEvent::parse(&event_bytes)?;

                // Fetch column string names from INFORMATION_SCHEMA if not already cached
                if accumulator
                    .get_table(table_map.table_id)
                    .is_none_or(|t| t.column_names.is_empty())
                {
                    match meta_conn
                        .fetch_column_names(&table_map.schema, &table_map.table)
                        .await
                    {
                        Ok(names) => {
                            table_map.column_names = names;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Failed to fetch column names for {}.{}: {}",
                                table_map.schema,
                                table_map.table,
                                e
                            );
                        }
                    }
                }
                info!(
                    "📍 TABLE_MAP: table_id={}, table={}.{}, cols={:?}",
                    table_map.table_id, table_map.schema, table_map.table, table_map.column_names
                );
                accumulator.register_table(table_map);
            }
            _ => {
                tracing::debug!(
                    "Event #{}: type=0x{:02X}, len={}, next_pos={}",
                    event_count,
                    header.event_type,
                    header.event_length,
                    header.next_position
                );
            }
        }

        // Process event through CDC Transaction Accumulator
        if let Some(tx) = accumulator.process_event(&header, &event_bytes)? {
            tx.print_summary();

            // 1. Write transaction to local durable Trail Files
            let trail_records = tx.to_trail_records(&current_binlog_file, header.server_id);
            let mut first_lsn = 0;
            let mut last_lsn = 0;
            for mut record in trail_records {
                let (_seg, _off) = trail_writer.append(&mut record)?;
                if first_lsn == 0 {
                    first_lsn = record.lsn;
                }
                last_lsn = record.lsn;
            }

            info!(
                "📝 Written to Trail: LSNs {}..{} in Segment #{}",
                first_lsn,
                last_lsn,
                trail_writer.current_segment_id()
            );

            // 2. Persist progress checkpoint atomically on transaction commit
            let cp = Checkpoint::new(
                current_binlog_file.clone(),
                header.next_position,
                Some(tx.xid),
                Some(header.server_id),
            );
            if let Err(e) = checkpoint_mgr.save(&cp) {
                tracing::warn!("Failed to persist checkpoint: {}", e);
            } else {
                tracing::debug!(
                    "💾 Checkpoint saved: file={}, pos={}, xid={}",
                    cp.binlog_file,
                    cp.binlog_pos,
                    tx.xid
                );
            }
        }
    }

    info!("CDC Engine stopped successfully.");
    Ok(())
}
