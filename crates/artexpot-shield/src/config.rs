//! Configuration schema, strict validation, compiled hot-path snapshot, and atomic `LastKnownGoodConfig` reload.

use crate::sensor::SensorAssets;
use artexpot_proto::state::{ip_in_cidrs, parse_cidr_list, resolve_secret};
use artexpot_proto::trace::TraceRecorder;
use http::HeaderMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::{fmt, fs};
use thiserror::Error;

pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_PROBE_PATHS: usize = 512;
pub const MIN_RPM_BUDGET: u32 = 30;
pub const MAX_RPM_BUDGET: u32 = 600;
pub const MAX_BLOCK_TTL_SECS: u64 = 300;
pub const MAX_SESSIONS_CEILING: usize = 100_000;
pub const MAX_TARPIT_DELAY_MS: u64 = 2_000;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config exceeds maximum size of {MAX_CONFIG_BYTES} bytes (got {0})")]
    Oversized(usize),
    #[error("failed to read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid config: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShieldMode {
    #[default]
    Observe,
    Enforce,
}
impl ShieldMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProbeMode {
    #[default]
    Exact,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SinkKind {
    Noop,
    #[default]
    Local,
    Webhook,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub mode: ShieldMode,
    pub probe_mode: ProbeMode,
    pub probe_paths: Vec<String>,
    pub journey_prefix: String,
    pub sensor_path: String,
    pub sensor_map_path: String,
    pub beacon_path: String,
    pub verified_bot_header: Option<String>,
    pub verified_bot_value: String,
    pub trusted_proxies: Vec<String>,
    pub edge_secret_file: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub edge_secret: Option<String>,
    pub require_edge_auth: bool,
    pub rpm_budget: u32,
    pub max_sessions: usize,
    pub block_ttl_secs: u64,
    pub tarpit_delay_ms: u64,
    pub site_seed: String,
    pub static_corpus_dir: Option<PathBuf>,
    pub sink_kind: SinkKind,
    pub webhook_url: Option<String>,
    #[serde(default, skip_serializing)]
    pub webhook_secret: Option<String>,
    pub webhook_secret_file: Option<PathBuf>,
    pub webhook_timeout_ms: u64,
    pub webhook_max_writes_per_min: u32,
}

impl fmt::Debug for ShieldConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShieldConfig")
            .field("mode", &self.mode)
            .field("probe_mode", &self.probe_mode)
            .field("probe_paths", &self.probe_paths.len())
            .field("journey_prefix", &self.journey_prefix)
            .field("require_edge_auth", &self.require_edge_auth)
            .field(
                "edge_secret",
                &self.edge_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sink_kind", &self.sink_kind)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            mode: ShieldMode::Observe,
            probe_mode: ProbeMode::Exact,
            probe_paths: [
                "/.env",
                "/.env.local",
                "/.env.production",
                "/.git/config",
                "/.aws/credentials",
                "/backup.sql",
                "/wp-config.php",
                "/phpinfo.php",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            journey_prefix: "/__shield/j/".into(),
            sensor_path: "/__shield/watch.js".into(),
            sensor_map_path: "/__shield/watch.js.map".into(),
            beacon_path: "/__shield/beacon".into(),
            verified_bot_header: Some("x-shield-verified-bot".into()),
            verified_bot_value: "1".into(),
            trusted_proxies: vec!["127.0.0.1/32".into(), "::1/128".into()],
            edge_secret_file: None,
            edge_secret: None,
            require_edge_auth: false,
            rpm_budget: 120,
            max_sessions: 4096,
            block_ttl_secs: 60,
            tarpit_delay_ms: 0,
            site_seed: "artexpot-shield-default-seed".into(),
            static_corpus_dir: None,
            sink_kind: SinkKind::Local,
            webhook_url: None,
            webhook_secret: None,
            webhook_secret_file: None,
            webhook_timeout_ms: 500,
            webhook_max_writes_per_min: 30,
        }
    }
}

fn check(cond: bool, msg: impl Into<String>) -> Result<(), ConfigError> {
    if cond {
        Ok(())
    } else {
        Err(ConfigError::Validation(msg.into()))
    }
}

fn validate_route_path(path: &str, field: &str) -> Result<(), ConfigError> {
    check(
        path.starts_with('/'),
        format!("{field} entry must start with '/': {path}"),
    )?;
    let reserved = path == "/"
        || path == "/.well-known"
        || path.starts_with("/.well-known/")
        || path == "/robots.txt"
        || path.starts_with("/robots.txt/")
        || path.starts_with("/internal");
    check(
        !reserved,
        format!("{field} must not claim reserved route: {path}"),
    )?;
    let bad = path.contains("..")
        || path.bytes().any(|b| {
            matches!(b, b'%' | b'?' | b'#' | b'\\' | b'"' | b'\'' | b'<' | b'>')
                || b.is_ascii_control()
        })
        || path.chars().any(char::is_whitespace);
    check(
        !bad,
        format!("{field} contains forbidden characters: {path}"),
    )
}

impl ShieldConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        check(
            !self.probe_paths.is_empty() && self.probe_paths.len() <= MAX_PROBE_PATHS,
            format!("probe_paths count must be within 1..={MAX_PROBE_PATHS}"),
        )?;
        for p in &self.probe_paths {
            validate_route_path(p, "probe_paths")?;
        }
        for (p, n) in [
            (&self.journey_prefix, "journey_prefix"),
            (&self.sensor_path, "sensor_path"),
            (&self.sensor_map_path, "sensor_map_path"),
            (&self.beacon_path, "beacon_path"),
        ] {
            validate_route_path(p, n)?;
        }
        check(
            self.journey_prefix.ends_with('/'),
            "journey_prefix must end with '/'",
        )?;
        if let Some(hdr) = &self.verified_bot_header {
            let t = hdr.trim();
            check(
                !t.is_empty()
                    && !t.eq_ignore_ascii_case("user-agent")
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "verified_bot_header must be a safe ingress header name and never User-Agent",
            )?;
        }
        check(
            (MIN_RPM_BUDGET..=MAX_RPM_BUDGET).contains(&self.rpm_budget),
            format!("rpm_budget must be within {MIN_RPM_BUDGET}..={MAX_RPM_BUDGET}"),
        )?;
        check(
            (1..=MAX_SESSIONS_CEILING).contains(&self.max_sessions),
            format!("max_sessions must be within 1..={MAX_SESSIONS_CEILING}"),
        )?;
        check(
            (1..=MAX_BLOCK_TTL_SECS).contains(&self.block_ttl_secs),
            format!("block_ttl_secs must be within 1..={MAX_BLOCK_TTL_SECS}"),
        )?;
        check(
            self.tarpit_delay_ms <= MAX_TARPIT_DELAY_MS,
            format!("tarpit_delay_ms must be <= {MAX_TARPIT_DELAY_MS}"),
        )?;
        check(
            !self.site_seed.trim().is_empty(),
            "site_seed must not be empty",
        )?;
        for cidr in &self.trusted_proxies {
            cidr.trim()
                .parse::<IpNet>()
                .map_err(|_| ConfigError::Validation(format!("invalid CIDR: {cidr}")))?;
        }
        if let Some(url) = &self.webhook_url {
            crate::sink::validate_http_url(url)
                .map_err(|e| ConfigError::Validation(e.to_string()))?;
        }
        if self.sink_kind == SinkKind::Webhook {
            check(
                self.webhook_url.is_some(),
                "webhook_url required when sink_kind=webhook",
            )?;
            let env_ok = |k| std::env::var(k).ok().is_some_and(|s| !s.trim().is_empty());
            check(
                self.webhook_secret
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || self.webhook_secret_file.is_some()
                    || env_ok("ARTEXPOT_SHIELD_WEBHOOK_SECRET")
                    || env_ok("ARTEXPOT_SHIELD_WEBHOOK_SECRET_FILE"),
                "webhook secret required when sink_kind=webhook",
            )?;
            check(
                (100..=5_000).contains(&self.webhook_timeout_ms),
                "webhook_timeout_ms must be within 100..=5000",
            )?;
            check(
                (2..=600).contains(&self.webhook_max_writes_per_min),
                "webhook_max_writes_per_min must be within 2..=600",
            )?;
        }
        Ok(())
    }

    pub fn is_verified_bot(&self, headers: &HeaderMap) -> bool {
        self.verified_bot_header
            .as_deref()
            .and_then(|h| headers.get(h))
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.trim()
                    .eq_ignore_ascii_case(self.verified_bot_value.trim())
            })
    }
    pub fn parsed_trusted_proxies(&self) -> Vec<IpNet> {
        parse_cidr_list(&self.trusted_proxies.join("\n"))
    }
    pub fn is_trusted_proxy(&self, peer_ip: IpAddr) -> bool {
        ip_in_cidrs(peer_ip, &self.parsed_trusted_proxies())
    }
    pub fn resolve_edge_secret(&self) -> Result<Option<String>, ConfigError> {
        resolve_secret(
            "ARTEXPOT_SHIELD_EDGE_SECRET_FILE",
            "ARTEXPOT_SHIELD_EDGE_SECRET",
            self.edge_secret_file.as_deref(),
            self.edge_secret.as_deref(),
        )
        .map_err(ConfigError::Io)
    }
    pub fn resolve_webhook_secret(&self) -> Result<Option<String>, ConfigError> {
        resolve_secret(
            "ARTEXPOT_SHIELD_WEBHOOK_SECRET_FILE",
            "ARTEXPOT_SHIELD_WEBHOOK_SECRET",
            self.webhook_secret_file.as_deref(),
            self.webhook_secret.as_deref(),
        )
        .map_err(ConfigError::Io)
    }
    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        if let Ok(raw) = std::env::var("ARTEXPOT_SHIELD_TRUSTED_PROXIES")
            && !raw.trim().is_empty()
        {
            self.trusted_proxies = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Ok(raw) = std::env::var("ARTEXPOT_SHIELD_REQUIRE_EDGE_AUTH") {
            match raw.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => self.require_edge_auth = true,
                "false" | "0" => self.require_edge_auth = false,
                _ => {}
            }
        }
        if let Some(secret) = self.resolve_edge_secret()? {
            self.edge_secret = Some(secret);
        }
        self.validate()
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::Oversized(bytes.len()));
        }
        let cfg: Self = serde_json::from_slice(bytes)?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let len = fs::metadata(path)?.len() as usize;
        if len > MAX_CONFIG_BYTES {
            return Err(ConfigError::Oversized(len));
        }
        Self::from_bytes(&fs::read(path)?)
    }
}

#[derive(Debug)]
pub struct CompiledShieldConfig {
    pub config: ShieldConfig,
    pub generation: u64,
    pub probe_exact: HashSet<String>,
    pub trusted_nets: Vec<IpNet>,
    pub sensor_assets: SensorAssets,
}

impl CompiledShieldConfig {
    pub fn compile(config: ShieldConfig, generation: u64) -> Self {
        let (probe_exact, trusted_nets, sensor_assets) = (
            config.probe_paths.iter().cloned().collect(),
            config.parsed_trusted_proxies(),
            SensorAssets::build(&config),
        );
        Self {
            config,
            generation,
            probe_exact,
            trusted_nets,
            sensor_assets,
        }
    }
    pub fn is_trusted_proxy(&self, peer_ip: IpAddr) -> bool {
        ip_in_cidrs(peer_ip, &self.trusted_nets)
    }
    pub fn is_verified_bot(&self, headers: &HeaderMap) -> bool {
        self.config.is_verified_bot(headers)
    }
}

#[derive(Debug)]
pub struct ConfigManager {
    inner: RwLock<Arc<CompiledShieldConfig>>,
    trace: Option<Arc<TraceRecorder>>,
}

impl ConfigManager {
    pub fn new(initial: ShieldConfig) -> Result<Self, ConfigError> {
        initial.validate()?;
        Ok(Self {
            inner: RwLock::new(Arc::new(CompiledShieldConfig::compile(initial, 1))),
            trace: None,
        })
    }
    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    pub fn snapshot(&self) -> Arc<CompiledShieldConfig> {
        Arc::clone(&self.inner.read().expect("config lock poisoned"))
    }
    pub fn current(&self) -> (ShieldConfig, u64) {
        let s = self.snapshot();
        (s.config.clone(), s.generation)
    }

    pub fn set_mode(&self, mode: ShieldMode) -> ShieldMode {
        let mut g = self.inner.write().expect("config lock poisoned");
        let prev = g.config.mode;
        if prev != mode {
            let mut next = g.config.clone();
            next.mode = mode;
            *g = Arc::new(CompiledShieldConfig::compile(next, g.generation));
        }
        prev
    }

    fn record_bad_reload(&self) {
        if let Some(tr) = &self.trace {
            tr.record_action("ReloadBadConfig", json!({ "configValid": true, "configGen": self.snapshot().generation, "configPanicked": false }));
        }
    }

    pub fn reload_from_bytes(&self, bytes: &[u8]) -> Result<u64, ConfigError> {
        self.reload_from_bytes_with(bytes, |_| Ok(()))
    }
    pub fn reload_from_bytes_with<F: FnOnce(&mut ShieldConfig) -> Result<(), ConfigError>>(
        &self,
        bytes: &[u8],
        transform: F,
    ) -> Result<u64, ConfigError> {
        match ShieldConfig::from_bytes(bytes).and_then(|mut c| {
            transform(&mut c)?;
            c.validate()?;
            Ok(c)
        }) {
            Ok(valid) => {
                let mut g = self.inner.write().expect("config lock poisoned");
                let cfg_gen = g.generation.saturating_add(1);
                *g = Arc::new(CompiledShieldConfig::compile(valid, cfg_gen));
                if let Some(tr) = &self.trace {
                    tr.record_action("ReloadValidConfig", json!({ "configValid": true, "configGen": cfg_gen, "configPanicked": false }));
                }
                Ok(cfg_gen)
            }
            Err(err) => {
                self.record_bad_reload();
                Err(err)
            }
        }
    }

    pub fn reload_from_file(&self, path: &Path) -> Result<u64, ConfigError> {
        self.reload_from_file_with(path, |_| Ok(()))
    }
    pub fn reload_from_file_with<F: FnOnce(&mut ShieldConfig) -> Result<(), ConfigError>>(
        &self,
        path: &Path,
        transform: F,
    ) -> Result<u64, ConfigError> {
        let bytes = fs::metadata(path).map_err(ConfigError::Io).and_then(|m| {
            let len = m.len() as usize;
            if len > MAX_CONFIG_BYTES {
                Err(ConfigError::Oversized(len))
            } else {
                Ok(fs::read(path)?)
            }
        });
        match bytes {
            Ok(b) => self.reload_from_bytes_with(&b, transform),
            Err(e) => {
                self.record_bad_reload();
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_observe_and_valid_and_redacts_secrets_inv_shield_09() {
        let cfg = ShieldConfig {
            edge_secret: Some("top-edge-secret".into()),
            webhook_secret: Some("top-hook-secret".into()),
            ..Default::default()
        };
        assert_eq!(cfg.mode, ShieldMode::Observe);
        assert!(cfg.validate().is_ok());
        let dbg = format!("{cfg:?}");
        let json_s = serde_json::to_string(&cfg).unwrap();
        for s in ["top-edge-secret", "top-hook-secret"] {
            assert!(!dbg.contains(s) && !json_s.contains(s), "leaked secret {s}");
        }
    }

    #[test]
    fn last_known_good_preserves_valid_config_on_bad_or_oversized_reload() {
        let mgr = ConfigManager::new(ShieldConfig::default()).unwrap();
        let (before, gen1) = mgr.current();
        assert_eq!(gen1, 1);
        assert!(mgr.reload_from_bytes(b"{broken json").is_err());
        assert!(matches!(
            mgr.reload_from_bytes(&vec![b' '; MAX_CONFIG_BYTES + 16]),
            Err(ConfigError::Oversized(_))
        ));
        assert!(
            mgr.reload_from_bytes(
                &serde_json::to_vec(&ShieldConfig {
                    verified_bot_header: Some("User-Agent".into()),
                    ..Default::default()
                })
                .unwrap()
            )
            .is_err()
        );
        assert!(
            mgr.reload_from_bytes(
                &serde_json::to_vec(&ShieldConfig {
                    block_ttl_secs: 301,
                    ..Default::default()
                })
                .unwrap()
            )
            .is_err()
        );
        let (after, gen_after) = mgr.current();
        assert_eq!(
            (gen_after, after.mode, after.block_ttl_secs),
            (1, before.mode, before.block_ttl_secs)
        );
        let good = serde_json::to_vec(&ShieldConfig {
            block_ttl_secs: 90,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(mgr.reload_from_bytes(&good).unwrap(), 2);
        assert_eq!(mgr.current().0.block_ttl_secs, 90);
    }

    #[test]
    fn rejects_reserved_routes_and_injection_chars_real_routes_never_diverted() {
        for bad in [
            "/",
            "/.well-known",
            "/.well-known/acme-challenge",
            "/robots.txt",
            "/internal",
            "/internal/shield/check",
            "/internal/",
            "/internal-extra",
            "/__shield/\"+alert(1)+\"",
            "/__shield/'x'",
            "/__shield/<script>",
            "/__shield/a\\b",
            "/__shield/a\nb",
            "/__shield/a b",
        ] {
            let mut cfg = ShieldConfig::default();
            cfg.probe_paths.push(bad.into());
            assert!(cfg.validate().is_err(), "probe_paths accepted {bad}");
            assert!(
                ShieldConfig {
                    journey_prefix: format!("{}/", bad.trim_end_matches('/')),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
            assert!(
                ShieldConfig {
                    sensor_path: bad.into(),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
            assert!(
                ShieldConfig {
                    sensor_map_path: bad.into(),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
            assert!(
                ShieldConfig {
                    beacon_path: bad.into(),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_webhook_url_with_crlf_space_or_control_bytes_inv_shield_05() {
        for bad in [
            "http://127.0.0.1:9000/hook HTTP/1.1\r\nX-Injected: 1\r\n\r\n",
            "https://hooks.example.com/hook\nX-Evil: 1",
            "https://hooks.example.com/my hook",
            "https://hooks.example.com/\x00hook",
        ] {
            let cfg = ShieldConfig {
                sink_kind: SinkKind::Webhook,
                webhook_url: Some(bad.into()),
                webhook_secret: Some("sec".into()),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "webhook_url accepted {bad:?}");
        }
    }

    #[test]
    fn is_trusted_proxy_normalizes_ipv4_mapped_ipv6_inv_shield_02() {
        let cfg = ShieldConfig::default();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(
            cfg.is_trusted_proxy(mapped)
                && CompiledShieldConfig::compile(cfg, 1).is_trusted_proxy(mapped)
        );
    }
}
