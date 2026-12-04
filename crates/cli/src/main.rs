mod config;

use std::path::PathBuf;

use anyhow::Context;
use cdc_capture::{Checkpoint, CheckpointManager, TransactionAccumulator};
use cdc_trail::{TrailReader, TrailWriter};
use clap::{Parser, Subcommand};
use mysql_binlog::network;
use mysql_binlog::protocol::constants::*;
use mysql_binlog::protocol::packets::{BinlogEventHeader, RotateEvent};
use mysql_binlog::protocol::table_map::TableMapEvent;
use mysql_binlog::{Connection, ConnectionOptions};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::config::Config;

/// MySQL change-data-capture engine.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(
        short,
        long,
        global = true,
        env = "MYSQL_ENGINE_CONFIG",
        default_value = "mysql-engine.toml"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Stream changes from MySQL into the local trail.
    Capture,
    /// Load and validate the configuration, print it (secrets redacted) and exit.
    CheckConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    match cli.command {
        Command::CheckConfig => {
            let rendered = toml::to_string_pretty(&config).context("rendering configuration")?;
            println!("# Resolved configuration from '{}'", cli.config.display());
            println!("{rendered}");
            Ok(())
        }
        Command::Capture => {
            init_logging(&config.log.filter)?;
            run_capture(config).await
        }
    }
}

/// `RUST_LOG`, when set, overrides the configured filter (standard Rust convention).
fn init_logging(configured_filter: &str) -> anyhow::Result<()> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(env) if !env.is_empty() => EnvFilter::try_new(&env),
        _ => EnvFilter::try_new(configured_filter),
    }
    .context("invalid log filter")?;
    tracing_subscriber::fmt().with_env_filter(filter).init();
    Ok(())
}

async fn run_capture(config: Config) -> anyhow::Result<()> {
    let source = &config.source;
    let opts = ConnectionOptions {
        host: &source.host,
        port: source.port,
        user: &source.user,
        password: source.password.expose(),
    };

    // 1. Connection #1: Main Binlog Dump Connection
    let mut conn = Connection::connect(opts).await?;

    // 2. Connection #2: metadata queries (the dump connection is busy streaming)
    let mut meta_conn = Connection::connect(opts).await?;

    info!(
        "Connected to MySQL as '{}'. Connection ID: {}, Server Version: {}",
        source.user, conn.connection_id, conn.server_version
    );

    validate_source_settings(&mut meta_conn).await?;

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

    // Request replication heartbeats while the binlog is idle (value is in nanoseconds)
    let heartbeat_secs = config.capture.heartbeat_interval_secs;
    info!("Setting @master_heartbeat_period = {}s...", heartbeat_secs);
    conn.query(&format!(
        "SET @master_heartbeat_period = {};",
        heartbeat_secs * 1_000_000_000
    ))
    .await?;

    // Send COM_REGISTER_SLAVE to register as a replication slave
    info!(
        "Registering as replication slave with server_id={}...",
        source.server_id
    );
    conn.register_slave(source.server_id).await?;
    info!("Slave registration completed");

    // Initialize Checkpoint Manager for progress persistence
    let checkpoint_mgr = CheckpointManager::new(&config.capture.checkpoint_file);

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
    let trail_dir = &config.trail.dir;
    let mut trail_writer = TrailWriter::open_with_options(
        trail_dir,
        config.trail.max_segment_size_bytes(),
        config.trail.sync_policy.into(),
    )?;
    info!(
        "📁 Trail Storage Engine active at '{}' (Segment #{}, Next LSN: {})",
        trail_dir.display(),
        trail_writer.current_segment_id(),
        trail_writer.next_lsn()
    );

    if config.demo_consumer.enabled {
        spawn_demo_consumer(trail_dir.clone(), config.demo_consumer.clone());
    }

    info!(
        "Requesting binlog dump for {} at pos {}...",
        current_binlog_file, start_pos
    );
    conn.request_binlog_dump(source.server_id, &current_binlog_file, start_pos)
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
                // Column names, signedness and charsets travel inside the event
                // (binlog_row_metadata=FULL), so no INFORMATION_SCHEMA lookup.
                let table_map = TableMapEvent::parse(&event_bytes)?;
                tracing::debug!(
                    "TABLE_MAP: table_id={}, table={}.{}, cols={:?}",
                    table_map.table_id,
                    table_map.schema,
                    table_map.table,
                    table_map
                        .columns
                        .iter()
                        .map(|c| &c.name)
                        .collect::<Vec<_>>()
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

/// Refuses to start against a source whose settings would make the captured
/// data wrong or incomplete, with a message that says how to fix it.
async fn validate_source_settings(conn: &mut Connection) -> anyhow::Result<()> {
    let res = conn
        .query(
            "SELECT @@global.log_bin, @@global.binlog_format, @@global.binlog_row_metadata, \
             @@global.binlog_row_image, @@global.binlog_row_value_options, \
             @@global.binlog_checksum",
        )
        .await
        .context("reading binlog settings from the source")?;
    let row = res.rows.first().context("no row reading binlog settings")?;
    let get = |i: usize| row.get(i).cloned().flatten().unwrap_or_default();
    let (log_bin, format, metadata, image, value_options, checksum) =
        (get(0), get(1), get(2), get(3), get(4), get(5));

    let mut problems = Vec::new();
    if log_bin != "1" {
        problems.push("binary logging is disabled (log_bin=OFF)".to_string());
    }
    if !format.eq_ignore_ascii_case("ROW") {
        problems.push(format!(
            "binlog_format={format}: only ROW carries the changed row values"
        ));
    }
    if !metadata.eq_ignore_ascii_case("FULL") {
        problems.push(format!(
            "binlog_row_metadata={metadata}: FULL is required to decode UNSIGNED integers, \
             character sets, ENUM/SET values and column names \
             (SET PERSIST binlog_row_metadata=FULL)"
        ));
    }
    if value_options.to_ascii_uppercase().contains("PARTIAL_JSON") {
        problems.push(
            "binlog_row_value_options=PARTIAL_JSON: partial JSON updates are not supported yet"
                .to_string(),
        );
    }
    // The event decoders strip a 4-byte CRC32 tail from every event.
    if !checksum.eq_ignore_ascii_case("CRC32") {
        problems.push(format!(
            "binlog_checksum={checksum}: only CRC32 is supported yet"
        ));
    }
    if !problems.is_empty() {
        anyhow::bail!(
            "the source MySQL server is not configured for change capture:\n  - {}",
            problems.join("\n  - ")
        );
    }
    if !image.eq_ignore_ascii_case("FULL") {
        tracing::warn!(
            "binlog_row_image={image}: row images will contain only some columns; \
             updates and deletes will not carry the full before-image"
        );
    }
    info!(
        "Source binlog settings OK (format=ROW, row_metadata=FULL, row_image={image}, checksum=CRC32)"
    );
    Ok(())
}

/// Temporary in-process consumer that tails the trail and logs each record.
/// It stands in for the real `apply` command until sinks exist.
fn spawn_demo_consumer(trail_dir: PathBuf, cfg: config::DemoConsumerConfig) {
    tokio::spawn(async move {
        let id = cfg.consumer_id;
        let mut reader = match TrailReader::open(&trail_dir, id.as_str()) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("Target consumer failed to open trail reader: {}", e);
                return;
            }
        };

        info!(
            "🎯 Target Consumer '{}' initialized (Resuming from LSN #{})",
            id,
            reader.cursor().last_applied_lsn
        );

        loop {
            tokio::time::sleep(tokio::time::Duration::from_millis(cfg.poll_interval_ms)).await;

            let mut batch_count = 0;
            while let Ok(Some(record)) = reader.next_record() {
                batch_count += 1;
                tracing::info!(
                    "🎯 [Target Consumer '{}'] Consumed LSN #{} | Type: {:?}",
                    id,
                    record.lsn,
                    record.record_type
                );
            }

            if batch_count > 0 {
                if let Err(e) = reader.commit_cursor() {
                    tracing::warn!("Target consumer failed to commit cursor: {}", e);
                } else {
                    tracing::debug!(
                        "🎯 [Target Consumer '{}'] Cursor committed at LSN #{}",
                        id,
                        reader.cursor().last_applied_lsn
                    );
                }
            }
        }
    });
}
