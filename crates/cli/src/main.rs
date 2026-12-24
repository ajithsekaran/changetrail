mod config;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use changetrail_capture::{Checkpoint, CheckpointManager, TransactionAccumulator};
use changetrail_storage::{TrailReader, TrailWriter};
use clap::{Parser, Subcommand};
use mysql_binlog::network;
use mysql_binlog::protocol::constants::*;
use mysql_binlog::protocol::err::ErrPacket;
use mysql_binlog::protocol::packets::{BinlogEventHeader, RotateEvent};
use mysql_binlog::protocol::table_map::TableMapEvent;
use mysql_binlog::{Connection, ConnectionOptions};
use tokio::task::{JoinError, JoinHandle};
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
        env = "CHANGETRAIL_CONFIG",
        default_value = "changetrail.toml"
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

    // The demo consumer runs as a separate task; its handle is watched by the
    // main loop below so that if it fails, the whole engine stops loudly
    // instead of capture carrying on with a dead consumer.
    let mut demo_consumer = config
        .demo_consumer
        .enabled
        .then(|| spawn_demo_consumer(trail_dir.clone(), config.demo_consumer.clone()));

    info!(
        "Requesting binlog dump for {} at pos {}...",
        current_binlog_file, start_pos
    );
    conn.request_binlog_dump(source.server_id, &current_binlog_file, start_pos)
        .await?;

    info!("🚀 Streaming live binlog events from MySQL (Ctrl+C or SIGTERM to stop)...");

    // Register signal listeners once, before the loop. A listener buffers a
    // signal that arrives while the loop is busy (e.g. writing a large
    // transaction to the trail); a fresh `ctrl_c()` per iteration would miss it.
    let mut shutdown = ShutdownSignals::register().context("installing signal handlers")?;

    let mut accumulator = TransactionAccumulator::new();
    let mut event_count: u64 = 0;

    loop {
        let event_bytes: Vec<u8> = tokio::select! {
            res = network::read_packet(&mut conn.stream) => {
                let (_seq, bytes) = res.context("reading from the binlog stream")?;
                bytes
            }
            result = wait_for_task(&mut demo_consumer) => {
                return Err(demo_consumer_exit_error(result));
            }
            signal = shutdown.recv() => {
                info!("🛑 Received {signal}. Gracefully closing CDC engine...");
                break;
            }
        };

        // A blocking COM_BINLOG_DUMP stream never ends on its own: an ERR or
        // EOF packet here means the server stopped serving us. Exit with an
        // error so a supervisor (systemd, Docker, Kubernetes) restarts or alerts.
        match event_bytes.first() {
            Some(&OK_PACKET) => {}
            Some(&ERR_PACKET) => {
                return Err(anyhow::Error::new(ErrPacket::into_error(&event_bytes))
                    .context("MySQL ended the binlog stream with an error"));
            }
            Some(&EOF_PACKET) => anyhow::bail!("MySQL ended the binlog stream (EOF packet)"),
            Some(other) => anyhow::bail!(
                "unexpected binlog stream packet: first byte 0x{other:02X}, {} bytes",
                event_bytes.len()
            ),
            None => anyhow::bail!("empty packet on the binlog stream"),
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
            // A checkpoint that silently stops advancing would make the next
            // restart re-capture everything since (defect B1): stop instead.
            checkpoint_mgr
                .save(&cp)
                .context("saving the capture checkpoint")?;
            tracing::debug!(
                "💾 Checkpoint saved: file={}, pos={}, xid={}",
                cp.binlog_file,
                cp.binlog_pos,
                tx.xid
            );
        }
    }

    if let Some(handle) = demo_consumer.take() {
        handle.abort();
    }
    info!("CDC Engine stopped successfully.");
    Ok(())
}

/// Shutdown requests: Ctrl+C (SIGINT) and, on Unix, SIGTERM, which is what
/// `docker stop`, systemd and Kubernetes send before killing a process.
///
/// Listeners are created once and kept for the life of the loop, so signals
/// that arrive between polls are buffered rather than lost.
struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl ShutdownSignals {
    fn register() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c()?,
            })
        }
    }

    /// Completes when a shutdown signal arrives; returns its name for logging.
    async fn recv(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => "SIGINT (Ctrl+C)",
                _ = self.terminate.recv() => "SIGTERM",
            }
        }
        #[cfg(windows)]
        {
            self.ctrl_c.recv().await;
            "Ctrl+C"
        }
    }
}

/// Awaits a background task if there is one; otherwise never completes, so
/// it can sit in a `select!` without ever winning.
async fn wait_for_task<T>(task: &mut Option<JoinHandle<T>>) -> Result<T, JoinError> {
    match task {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

/// The demo consumer loops forever, so any exit at all is an error.
fn demo_consumer_exit_error(result: Result<anyhow::Result<()>, JoinError>) -> anyhow::Error {
    match result {
        Ok(Err(e)) => e.context("demo consumer failed"),
        Ok(Ok(())) => anyhow::anyhow!("demo consumer exited unexpectedly"),
        Err(join_err) if join_err.is_panic() => {
            anyhow::anyhow!("demo consumer panicked: {join_err}")
        }
        Err(join_err) => anyhow::anyhow!("demo consumer task was cancelled: {join_err}"),
    }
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
///
/// Returns only on failure; the caller treats that as fatal.
fn spawn_demo_consumer(
    trail_dir: PathBuf,
    cfg: config::DemoConsumerConfig,
) -> JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move {
        let id = cfg.consumer_id;
        let mut reader = TrailReader::open(&trail_dir, id.as_str())
            .with_context(|| format!("opening trail reader '{id}' in '{}'", trail_dir.display()))?;

        info!(
            "🎯 Target Consumer '{}' initialized (Resuming from LSN #{})",
            id,
            reader.cursor().last_applied_lsn
        );

        let poll_interval = Duration::from_millis(cfg.poll_interval_ms);
        loop {
            tokio::time::sleep(poll_interval).await;

            // Drain everything available. The three outcomes are distinct:
            //   Ok(Some) -> a record to process
            //   Ok(None) -> caught up with the writer; poll again later
            //   Err      -> corrupt/incompatible trail or I/O failure: stop
            let mut batch_count = 0u64;
            loop {
                let record = match reader.next_record() {
                    Ok(Some(record)) => record,
                    Ok(None) => break,
                    Err(e) => {
                        let c = reader.cursor();
                        return Err(anyhow::Error::new(e).context(format!(
                            "consumer '{id}' cannot read the trail at segment {} offset {} \
                             (last applied LSN {})",
                            c.segment_id, c.byte_offset, c.last_applied_lsn
                        )));
                    }
                };
                batch_count += 1;
                tracing::info!(
                    "🎯 [Target Consumer '{}'] Consumed LSN #{} | Type: {:?}",
                    id,
                    record.lsn,
                    record.record_type
                );
            }

            if batch_count > 0 {
                reader
                    .commit_cursor()
                    .with_context(|| format!("consumer '{id}' failed to persist its cursor"))?;
                tracing::debug!(
                    "🎯 [Target Consumer '{}'] Cursor committed at LSN #{}",
                    id,
                    reader.cursor().last_applied_lsn
                );
            }
        }
    })
}
