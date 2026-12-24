//! Runtime configuration.
//!
//! Settings are resolved in layers, later layers overriding earlier ones:
//!
//! 1. Built-in defaults (the `Default` impls / `#[serde(default)]` below)
//! 2. The TOML config file (`--config`, default `changetrail.toml`)
//! 3. Environment variables prefixed `CHANGETRAIL_`, with `__` separating
//!    nested keys, e.g. `CHANGETRAIL_SOURCE__PASSWORD=secret` overrides
//!    `[source] password`.
//!
//! Secrets should normally come from the environment so they never need to
//! be written into a file.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use changetrail_storage::SyncPolicy;
use figment::providers::{Env, Format, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};

/// Prefix for environment-variable overrides.
pub const ENV_PREFIX: &str = "CHANGETRAIL_";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub source: SourceConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub trail: TrailConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub demo_consumer: DemoConsumerConfig,
}

/// The MySQL server changes are captured from.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub password: Secret,
    /// Replica `server_id` this engine registers with. Must be non-zero and
    /// unique across every replica of the source server.
    pub server_id: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    /// File that records the last committed binlog position.
    pub checkpoint_file: PathBuf,
    /// How often the server sends heartbeat events when the binlog is idle.
    pub heartbeat_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrailConfig {
    /// Directory holding trail segment files and consumer cursors.
    pub dir: PathBuf,
    /// Size at which the active segment is closed and a new one started.
    pub max_segment_size_mb: u64,
    pub sync_policy: SyncPolicyConfig,
}

/// Serde-friendly mirror of [`SyncPolicy`], spelled in snake_case in TOML.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncPolicyConfig {
    OnCommit,
    None,
}

impl From<SyncPolicyConfig> for SyncPolicy {
    fn from(value: SyncPolicyConfig) -> Self {
        match value {
            SyncPolicyConfig::OnCommit => SyncPolicy::OnCommit,
            SyncPolicyConfig::None => SyncPolicy::None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// `tracing` filter directive, e.g. `info` or `info,changetrail_capture=debug`.
    /// The `RUST_LOG` environment variable takes precedence when set.
    pub filter: String,
}

/// Temporary in-process consumer that tails the trail and logs each record.
/// It will be replaced by the real `apply` command and sinks.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DemoConsumerConfig {
    pub enabled: bool,
    pub consumer_id: String,
    pub poll_interval_ms: u64,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    3306
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            checkpoint_file: PathBuf::from("checkpoint.json"),
            heartbeat_interval_secs: 5,
        }
    }
}

impl Default for TrailConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("data/trail"),
            max_segment_size_mb: 128,
            sync_policy: SyncPolicyConfig::OnCommit,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            filter: "info".to_string(),
        }
    }
}

impl Default for DemoConsumerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            consumer_id: "postgres_target".to_string(),
            poll_interval_ms: 500,
        }
    }
}

impl Config {
    /// Loads configuration from `path` (optional if every required value is
    /// supplied via environment variables) and validates it.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() && std::env::var_os(format!("{ENV_PREFIX}SOURCE__USER")).is_none() {
            bail!(
                "config file '{}' not found (copy config/changetrail.example.toml to get started)",
                path.display()
            );
        }

        let config: Config = Figment::new()
            .merge(Toml::file(path))
            .merge(Env::prefixed(ENV_PREFIX).split("__"))
            .extract()
            .with_context(|| format!("invalid configuration (file: '{}')", path.display()))?;

        config.validate()?;
        Ok(config)
    }

    /// Rejects values that would parse but cannot work at runtime.
    fn validate(&self) -> anyhow::Result<()> {
        if self.source.server_id == 0 {
            bail!("source.server_id must be non-zero (MySQL refuses replicas with server_id 0)");
        }
        if self.source.user.is_empty() {
            bail!("source.user must not be empty");
        }
        if self.source.port == 0 {
            bail!("source.port must be non-zero");
        }
        if self.capture.heartbeat_interval_secs == 0 {
            bail!("capture.heartbeat_interval_secs must be at least 1");
        }
        if self.trail.max_segment_size_mb == 0 {
            bail!("trail.max_segment_size_mb must be at least 1");
        }
        if self.demo_consumer.enabled && self.demo_consumer.consumer_id.is_empty() {
            bail!("demo_consumer.consumer_id must not be empty when enabled");
        }
        Ok(())
    }
}

impl TrailConfig {
    pub fn max_segment_size_bytes(&self) -> u64 {
        self.max_segment_size_mb * 1024 * 1024
    }
}

/// A string that must never appear in logs or debug output.
///
/// `Debug`, `Display` and `Serialize` all print a redacted placeholder; the
/// real value is only reachable through [`Secret::expose`], which makes every
/// use of the secret explicit and easy to audit.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"***\"")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        [source]
        user = "cdc"
        password = "hunter2"
        server_id = 4242
    "#;

    fn parse(toml: &str) -> anyhow::Result<Config> {
        let config: Config = Figment::new().merge(Toml::string(toml)).extract()?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn minimal_config_fills_defaults() {
        let c = parse(MINIMAL).unwrap();
        assert_eq!(c.source.host, "127.0.0.1");
        assert_eq!(c.source.port, 3306);
        assert_eq!(c.source.server_id, 4242);
        assert_eq!(c.trail.dir, PathBuf::from("data/trail"));
        assert_eq!(c.trail.max_segment_size_bytes(), 128 * 1024 * 1024);
        assert!(matches!(c.trail.sync_policy, SyncPolicyConfig::OnCommit));
        assert_eq!(c.capture.heartbeat_interval_secs, 5);
    }

    #[test]
    fn missing_required_field_is_rejected() {
        let err = parse("[source]\nuser = \"cdc\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("server_id"), "{err:#}");
    }

    #[test]
    fn unknown_field_is_rejected() {
        let toml = format!("{MINIMAL}\n[trail]\nmax_segment_mb = 5\n");
        let err = parse(&toml).unwrap_err();
        assert!(format!("{err:#}").contains("max_segment_mb"), "{err:#}");
    }

    #[test]
    fn zero_server_id_is_rejected() {
        let err = parse(&MINIMAL.replace("4242", "0")).unwrap_err();
        assert!(err.to_string().contains("server_id"));
    }

    #[test]
    fn sync_policy_parses_snake_case() {
        let c = parse(&format!("{MINIMAL}\n[trail]\nsync_policy = \"none\"\n")).unwrap();
        assert!(matches!(c.trail.sync_policy, SyncPolicyConfig::None));
    }

    #[test]
    fn removed_every_record_policy_is_rejected() {
        // Removed in trail format v3: a whole transaction is the unit of
        // recovery, so an fsync in the middle of one protects nothing.
        let err = parse(&format!(
            "{MINIMAL}\n[trail]\nsync_policy = \"every_record\"\n"
        ))
        .unwrap_err();
        assert!(format!("{err:#}").contains("every_record"), "{err:#}");
    }

    #[test]
    // figment::Jail's API dictates the closure returns figment::Error; we can't shrink it.
    #[allow(clippy::result_large_err)]
    fn env_overrides_file() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("changetrail.toml", MINIMAL)?;
            jail.set_env("CHANGETRAIL_SOURCE__PASSWORD", "from-env");
            jail.set_env("CHANGETRAIL_SOURCE__PORT", "3307");
            let c = Config::load(Path::new("changetrail.toml")).map_err(|e| e.to_string())?;
            assert_eq!(c.source.password.expose(), "from-env");
            assert_eq!(c.source.port, 3307);
            Ok(())
        });
    }

    #[test]
    fn secret_is_redacted_everywhere() {
        let c = parse(MINIMAL).unwrap();
        let debug = format!("{c:?}");
        let toml = toml::to_string(&c).unwrap();
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(!toml.contains("hunter2"), "{toml}");
        assert_eq!(c.source.password.expose(), "hunter2");
    }
}
