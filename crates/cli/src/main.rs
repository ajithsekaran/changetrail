mod config;
mod trail_cmd;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context;
use changetrail_capture::{format_image, CaptureEvent, TrailOutput, TransactionAccumulator};
use changetrail_core::TableSchema;
use changetrail_storage::{
    RecordBody, RowChange, SourceInfo, SourcePos, TrailReader, WriterOptions,
};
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
    /// Inspect a trail (read-only; safe while capture is running).
    #[command(subcommand)]
    Trail(TrailCommand),
}

#[derive(Debug, Subcommand)]
enum TrailCommand {
    /// Print every durable record as one JSON object per line.
    Dump {
        /// Trail directory (default: `trail.dir` from the configuration).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Skip records with a lower LSN.
        #[arg(long, default_value_t = 0)]
        from_lsn: u64,
        /// Stop after this many records.
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Check the trail's integrity and consistency; exits with 1 on problems.
    Verify {
        /// Trail directory (default: `trail.dir` from the configuration).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Command::Trail(cmd) = &cli.command {
        // Trail tools need only the directory; with --dir, no config at all.
        let trail_dir = |dir: &Option<PathBuf>| -> anyhow::Result<PathBuf> {
            match dir {
                Some(d) => Ok(d.clone()),
                None => Ok(Config::load(&cli.config)
                    .context("no --dir given, so the trail directory comes from the configuration")?
                    .trail
                    .dir),
            }
        };
        return match cmd {
            TrailCommand::Dump {
                dir,
                from_lsn,
                limit,
            } => trail_cmd::dump(&trail_dir(dir)?, *from_lsn, *limit),
            TrailCommand::Verify { dir } => trail_cmd::verify_cmd(&trail_dir(dir)?),
        };
    }
    let config = Config::load(&cli.config)?;

    match cli.command {
        Command::Trail(_) => unreachable!("handled above"),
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
    refuse_leftover_checkpoint()?;

    // 1. The trail first: take its lock and run recovery before touching
    // MySQL, so a second capture on the same directory fails immediately
    // and the resume position is known before connecting.
    let trail_dir = &config.trail.dir;
    let mut output = TrailOutput::open(
        trail_dir,
        WriterOptions {
            max_segment_size: config.trail.max_segment_size_bytes(),
            sync_policy: config.trail.sync_policy.into(),
        },
    )
    .with_context(|| format!("opening the trail in '{}'", trail_dir.display()))?;
    log_trail_opened(&output);

    // 2. MySQL: one connection streams the binlog, the other runs queries.
    let source = &config.source;
    let opts = ConnectionOptions {
        host: &source.host,
        port: source.port,
        user: &source.user,
        password: source.password.expose(),
    };
    let mut conn = Connection::connect(opts).await?;
    let mut meta_conn = Connection::connect(opts).await?;
    info!(
        "Connected to MySQL as '{}'. Connection ID: {}, Server Version: {}",
        source.user, conn.connection_id, conn.server_version
    );
    validate_source_settings(&mut meta_conn).await?;
    let (server_uuid, server_version) = server_identity(&mut meta_conn).await?;

    // 3. Where to start: the trail's own position, or for a new trail the
    // configured start.
    let start = match output.source() {
        Some(trail_source) => {
            if trail_source.server_uuid != server_uuid {
                anyhow::bail!(
                    "this trail was captured from MySQL server {} but {}:{} is server {}. \
                     Resuming would read positions that mean nothing on this server. Point \
                     capture at the original server, or use a new trail directory",
                    trail_source.server_uuid,
                    source.host,
                    source.port,
                    server_uuid
                );
            }
            if let Some(configured) = config.capture.start_position.explicit() {
                if configured != trail_source.start {
                    anyhow::bail!(
                        "capture.start_position is {}:{}, but this trail started at {}:{}. \
                         An existing trail always resumes from its own position; set \
                         start_position = \"current\" or use a new trail directory",
                        configured.binlog_file,
                        configured.binlog_pos,
                        trail_source.start.binlog_file,
                        trail_source.start.binlog_pos
                    );
                }
            }
            let resume = output
                .resume_from()
                .cloned()
                .context("the trail has a source but no resume position")?;
            info!(
                "📍 Resuming from the trail at {}:{}",
                resume.binlog_file, resume.binlog_pos
            );
            resume
        }
        None => {
            let start = match config.capture.start_position.explicit() {
                Some(pos) => pos,
                None => {
                    let (file, pos) = meta_conn.get_master_status().await?;
                    SourcePos {
                        binlog_file: file,
                        binlog_pos: u64::from(pos),
                        gtid_set: None,
                    }
                }
            };
            output.start(SourceInfo {
                server_uuid: server_uuid.clone(),
                server_version,
                start: start.clone(),
            })?;
            info!(
                "📍 New trail for server {server_uuid}, starting at {}:{}",
                start.binlog_file, start.binlog_pos
            );
            start
        }
    };
    let start_pos = u32::try_from(start.binlog_pos)
        .with_context(|| format!("binlog position {} exceeds 32 bits", start.binlog_pos))?;

    // 4. Become a replica and start the binlog stream.
    // Tell the server we understand CRC32 event checksums.
    conn.query("SET @master_binlog_checksum = @@global.binlog_checksum;")
        .await?;
    // Heartbeats while the binlog is idle (the value is in nanoseconds).
    let heartbeat_secs = config.capture.heartbeat_interval_secs;
    conn.query(&format!(
        "SET @master_heartbeat_period = {};",
        heartbeat_secs * 1_000_000_000
    ))
    .await?;
    info!(
        "Registering as a replica with server_id={}",
        source.server_id
    );
    conn.register_slave(source.server_id).await?;

    // The demo consumer runs as a separate task; its handle is watched by the
    // main loop below so that if it fails, the whole engine stops loudly
    // instead of capture carrying on with a dead consumer.
    let mut demo_consumer = config
        .demo_consumer
        .enabled
        .then(|| spawn_demo_consumer(trail_dir.clone(), config.demo_consumer.clone()));

    conn.request_binlog_dump(source.server_id, &start.binlog_file, start_pos)
        .await?;
    info!("🚀 Streaming binlog events (Ctrl+C or SIGTERM to stop)...");

    // Register signal listeners once, before the loop. A listener buffers a
    // signal that arrives while the loop is busy (e.g. writing a large
    // transaction to the trail); a fresh `ctrl_c()` per iteration would miss it.
    let mut shutdown = ShutdownSignals::register().context("installing signal handlers")?;

    let mut accumulator = TransactionAccumulator::new();
    let mut current_file = start.binlog_file.clone();
    let position_interval = Duration::from_secs(config.capture.position_interval_secs);
    let mut last_recorded = Instant::now();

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
                info!("🛑 Received {signal}. Stopping capture...");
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
        match header.event_type {
            HEARTBEAT_LOG_EVENT => {
                // The server is idle and caught up: its position is a
                // transaction boundary. Record it now and then (defect B7).
                let resume = output
                    .resume_from()
                    .map(|p| (p.binlog_file.as_str(), p.binlog_pos));
                let here = (current_file.as_str(), u64::from(header.next_position));
                if header.next_position != 0
                    && !accumulator.in_transaction()
                    && resume != Some(here)
                    && last_recorded.elapsed() >= position_interval
                {
                    let next = SourcePos {
                        binlog_file: current_file.clone(),
                        binlog_pos: u64::from(header.next_position),
                        gtid_set: None,
                    };
                    output.write_position(next, unix_micros())?;
                    last_recorded = Instant::now();
                    tracing::debug!("position recorded: {current_file}:{}", header.next_position);
                }
            }
            ROTATE_EVENT => {
                let rotate = RotateEvent::parse(&event_bytes)?;
                if rotate.filename != current_file {
                    info!("🔄 Binlog rotated: {current_file} -> {}", rotate.filename);
                }
                current_file = rotate.filename;
            }
            TABLE_MAP_EVENT => {
                // Column names, signedness and charsets travel inside the event
                // (binlog_row_metadata=FULL), so no INFORMATION_SCHEMA lookup.
                accumulator.register_table(TableMapEvent::parse(&event_bytes)?);
            }
            _ => {}
        }

        match accumulator.process_event(&header, &event_bytes)? {
            Some(CaptureEvent::Transaction(tx)) => {
                tx.print_summary();
                let unit = output.write_transaction(&tx, &current_file)?;
                last_recorded = Instant::now();
                info!(
                    "📝 Written to the trail: LSNs {}..{} in segment {}",
                    unit.first_lsn, unit.last_lsn, unit.segment_id
                );
            }
            Some(CaptureEvent::Ddl {
                schema,
                query,
                next_pos,
            }) => {
                let next = SourcePos {
                    binlog_file: current_file.clone(),
                    binlog_pos: u64::from(next_pos),
                    gtid_set: None,
                };
                let unit = output.write_ddl(&schema, &query, next)?;
                last_recorded = Instant::now();
                info!("📝 DDL recorded at LSN {}: {query}", unit.last_lsn);
            }
            None => {}
        }
    }

    if let Some(handle) = demo_consumer.take() {
        handle.abort();
    }
    info!("Capture stopped.");
    Ok(())
}

/// The trail is the checkpoint now. A `checkpoint.json` left over from an
/// older version would be ignored, so refuse and say so instead.
fn refuse_leftover_checkpoint() -> anyhow::Result<()> {
    let old = std::path::Path::new("checkpoint.json");
    if old.exists() {
        anyhow::bail!(
            "found checkpoint.json from an older changetrail version. The trail itself now \
             records where capture resumes, so this file is no longer used. Move it (and the \
             old trail directory, if any) aside and start again"
        );
    }
    Ok(())
}

fn log_trail_opened(output: &TrailOutput) {
    let w = output.writer();
    let r = w.recovery();
    if r.created {
        info!(
            "📁 Created trail {} in '{}'",
            w.trail_id(),
            w.dir().display()
        );
    } else {
        info!(
            "📁 Opened trail {} in '{}' (segment {}, next LSN {})",
            w.trail_id(),
            w.dir().display(),
            w.current_segment_id(),
            w.next_lsn()
        );
    }
    if r.truncated_bytes > 0 || !r.removed_segments.is_empty() {
        tracing::warn!(
            "trail recovery cut {} unpublished bytes and removed segments {:?}; they will be \
             captured again from MySQL",
            r.truncated_bytes,
            r.removed_segments
        );
    }
}

/// `@@server_uuid` identifies the server a trail belongs to (defect B6).
async fn server_identity(conn: &mut Connection) -> anyhow::Result<(String, String)> {
    let res = conn
        .query("SELECT @@server_uuid, @@version")
        .await
        .context("reading the source server's identity")?;
    let row = res.rows.first().context("no row reading @@server_uuid")?;
    let uuid = row
        .first()
        .cloned()
        .flatten()
        .filter(|u| !u.is_empty())
        .context("the source server has no server_uuid")?;
    let version = row.get(1).cloned().flatten().unwrap_or_default();
    Ok((uuid, version))
}

fn unix_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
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

/// Temporary in-process consumer that tails the trail and logs each change.
/// It stands in for the real `apply` command until sinks exist.
///
/// Returns only on failure; the caller treats that as fatal.
fn spawn_demo_consumer(
    trail_dir: PathBuf,
    cfg: config::DemoConsumerConfig,
) -> JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move {
        let id = cfg.consumer_id;
        let mut reader = TrailReader::open(&trail_dir, &id)
            .with_context(|| format!("opening trail reader '{id}' in '{}'", trail_dir.display()))?;

        // Schemas in use where the cursor is: from the segment's preamble
        // and anything since.
        let mut tables: HashMap<u32, TableSchema> = HashMap::new();
        reader.for_each_record_before_position(|record| {
            if let RecordBody::TableSchema { table_ref, schema } = record.decode()? {
                tables.insert(table_ref, schema);
            }
            Ok(())
        })?;
        info!(
            "🎯 Consumer '{id}' resuming after LSN {} ({} known tables)",
            reader.cursor().last_lsn,
            tables.len()
        );

        let poll_interval = Duration::from_millis(cfg.poll_interval_ms);
        loop {
            tokio::time::sleep(poll_interval).await;
            // Drain everything durable, then commit once for the batch.
            let mut last_unit = None;
            while let Some(unit) = reader.next_unit().with_context(|| {
                format!(
                    "consumer '{id}' cannot read the trail after LSN {}",
                    reader.cursor().last_lsn
                )
            })? {
                for record in unit.records() {
                    match record.decode()? {
                        RecordBody::TableSchema { table_ref, schema } => {
                            tables.insert(table_ref, schema);
                        }
                        RecordBody::Change { table_ref, change } => {
                            let table = tables.get(&table_ref).with_context(|| {
                                format!(
                                    "LSN {}: change refers to table_ref {table_ref}, whose \
                                     schema is not in the trail",
                                    record.lsn
                                )
                            })?;
                            let name = format!("{}.{}", table.schema, table.table);
                            let text = match &change {
                                RowChange::Insert { after } => {
                                    format!("INSERT {name} {}", format_image(table, after))
                                }
                                RowChange::Update { after, .. } => {
                                    format!("UPDATE {name} {}", format_image(table, after))
                                }
                                RowChange::Delete { before } => {
                                    format!("DELETE {name} {}", format_image(table, before))
                                }
                            };
                            info!("🎯 [{id}] LSN {}: {text}", record.lsn);
                        }
                        RecordBody::Ddl { query, .. } => {
                            info!("🎯 [{id}] LSN {}: DDL {query}", record.lsn)
                        }
                        _ => {}
                    }
                }
                last_unit = Some(unit);
            }
            if let Some(unit) = last_unit {
                reader
                    .commit(&unit)
                    .with_context(|| format!("consumer '{id}' failed to save its cursor"))?;
            }
        }
    })
}
