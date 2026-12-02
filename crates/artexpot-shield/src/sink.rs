//! `WafBlockSink` trait, shared HTTP/1.1 POST client, `LocalBlockSink`, `WebhookBlockSink`, and `BlockCoordinator`.

use crate::config::{MAX_BLOCK_TTL_SECS, ShieldMode};
use crate::store::now_secs;
use artexpot_proto::crypto::sign_ts_body_hmac;
use artexpot_proto::state::{FileLock, FileStamp, file_stamp, write_bytes_atomic};
use artexpot_proto::trace::TraceRecorder;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;
use std::{fmt, fs};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const WAF_WRITE_WINDOW_SECS: u64 = 60;
pub const WAF_REMOTE_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const WAF_SETTLE_SECS: u64 = 120;
pub type SinkFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
static DEFAULT_TLS: LazyLock<TlsConnector> =
    LazyLock::new(|| build_tls_connector(default_root_store()).expect("default webpki TLS"));

#[derive(Debug, Error)]
pub enum SinkError {
    #[error("sink i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("webhook rate budget exhausted")]
    RateBudgetExhausted,
    #[error("webhook unreachable or failed: {0}")]
    RemoteUnavailable(String),
    #[error("invalid webhook url: {0}")]
    InvalidUrl(String),
}

pub trait WafBlockSink: Send + Sync + fmt::Debug {
    fn name(&self) -> &'static str;
    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>>;
    fn delete_blocks<'a>(&'a self, sources: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>>;
}

#[derive(Debug, Default)]
pub struct NoopSink;
impl WafBlockSink for NoopSink {
    fn name(&self) -> &'static str {
        "noop"
    }
    fn upsert_block<'a>(&'a self, _s: &'a str, _e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
    fn delete_blocks<'a>(&'a self, _s: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PersistedBlocks {
    pub blocks: BTreeMap<String, u64>,
    #[serde(default)]
    pub remote_blocks: BTreeMap<String, u64>,
    #[serde(default)]
    pub pending_deletes: BTreeSet<String>,
    #[serde(default)]
    pub settle: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
struct LocalState {
    blocks: HashMap<String, u64>,
    stamp: Option<FileStamp>,
}

#[derive(Debug)]
pub struct LocalBlockSink {
    state_dir: PathBuf,
    tarpit_delay_ms: u64,
    state: Mutex<LocalState>,
}

impl LocalBlockSink {
    pub fn load(state_dir: impl Into<PathBuf>, tarpit_delay_ms: u64) -> Result<Self, SinkError> {
        let state_dir = state_dir.into();
        fs::create_dir_all(&state_dir)?;
        let sink = Self {
            state_dir,
            tarpit_delay_ms,
            state: Mutex::new(LocalState::default()),
        };
        sink.sync_from_disk_force(now_secs())?;
        Ok(sink)
    }
    fn lock(&self) -> MutexGuard<'_, LocalState> {
        self.state.lock().expect("local blocks lock poisoned")
    }
    pub fn blocks_path(&self) -> PathBuf {
        self.state_dir.join("blocks.json")
    }
    pub fn tarpit_delay_ms(&self) -> u64 {
        self.tarpit_delay_ms
    }
    fn lock_path(&self) -> PathBuf {
        self.state_dir.join(".shield.lock")
    }
    pub fn needs_sync(&self) -> bool {
        self.lock().stamp != file_stamp(&self.blocks_path())
    }
    pub fn sync_from_disk(&self, now: u64) -> Result<(), SinkError> {
        if self.needs_sync() {
            self.sync_from_disk_force(now)
        } else {
            Ok(())
        }
    }

    fn sync_from_disk_force(&self, now: u64) -> Result<(), SinkError> {
        let _lock = FileLock::acquire(&self.lock_path())?;
        let path = self.blocks_path();
        let (disk, stamp) = (read_persisted_blocks(&path), file_stamp(&path));
        let mut g = self.lock();
        g.blocks = disk
            .blocks
            .into_iter()
            .filter(|(_, exp)| *exp > now)
            .collect();
        g.stamp = stamp;
        Ok(())
    }

    fn mutate_blocks<R>(
        &self,
        f: impl FnOnce(&mut PersistedBlocks) -> (bool, R),
    ) -> Result<R, SinkError> {
        let _lock = FileLock::acquire(&self.lock_path())?;
        let path = self.blocks_path();
        let (mut disk, mut g) = (read_persisted_blocks(&path), self.lock());
        let (dirty, res) = f(&mut disk);
        if dirty {
            let data = serde_json::to_vec_pretty(&disk)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            write_bytes_atomic(&path, &data, 0o644)?;
        }
        g.blocks = disk.blocks.into_iter().collect();
        g.stamp = file_stamp(&path);
        Ok(res)
    }

    pub fn block_local(&self, source: &str, expires_at: u64) -> Result<(), SinkError> {
        self.mutate_blocks(|d| {
            d.blocks.insert(source.to_string(), expires_at);
            (true, ())
        })
    }
    pub fn unblock_local(&self, sources: &[String]) -> Result<usize, SinkError> {
        self.mutate_blocks(|d| {
            let removed = sources
                .iter()
                .filter(|s| d.blocks.remove(s.as_str()).is_some())
                .count();
            (removed > 0, removed)
        })
    }
    pub fn clear_all_local(&self) -> Result<Vec<String>, SinkError> {
        self.mutate_blocks(|d| {
            let r: Vec<String> = d.blocks.keys().cloned().collect();
            d.blocks.clear();
            (true, r)
        })
    }
    pub fn expire_local(&self, now: u64) -> Result<Vec<String>, SinkError> {
        self.mutate_blocks(|d| {
            let mut expired = Vec::new();
            d.blocks.retain(|k, exp| {
                if *exp <= now {
                    expired.push(k.clone());
                    false
                } else {
                    true
                }
            });
            (!expired.is_empty(), expired)
        })
    }
    pub(crate) fn persist_remote(
        &self,
        remote_blocks: &HashMap<String, u64>,
        pending_deletes: &BTreeSet<String>,
        settle: &BTreeMap<String, u64>,
    ) -> Result<(), SinkError> {
        self.mutate_blocks(|d| {
            d.remote_blocks = remote_blocks.iter().map(|(k, v)| (k.clone(), *v)).collect();
            d.pending_deletes = pending_deletes.clone();
            d.settle = settle.clone();
            (true, ())
        })
    }
    pub fn active_expiry(&self, source: &str, now: u64) -> Option<u64> {
        self.lock()
            .blocks
            .get(source)
            .copied()
            .filter(|&exp| exp > now)
    }
    pub fn is_blocked(&self, source: &str, now: u64) -> bool {
        self.active_expiry(source, now).is_some()
    }
    pub fn active_blocks(&self, now: u64) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .lock()
            .blocks
            .iter()
            .filter(|(_, e)| **e > now)
            .map(|(k, e)| (k.clone(), *e))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

impl WafBlockSink for LocalBlockSink {
    fn name(&self) -> &'static str {
        "local"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move { self.block_local(s, e) })
    }
    fn delete_blocks<'a>(&'a self, s: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.unblock_local(s)?;
            Ok(())
        })
    }
}

fn read_persisted_blocks(path: &Path) -> PersistedBlocks {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
pub fn sign_webhook_payload(secret: &str, timestamp: u64, body: &[u8]) -> String {
    sign_ts_body_hmac(secret.as_bytes(), timestamp as i64, body)
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedHttpUrl {
    use_tls: bool,
    host_port: String,
    host_header: String,
    server_name: String,
    path: String,
}
pub(crate) fn validate_http_url(url: &str) -> Result<(), SinkError> {
    parse_http_url(url).map(|_| ())
}

pub(crate) fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, SinkError> {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SinkError::InvalidUrl(
            "url contains whitespace or control bytes".into(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(SinkError::InvalidUrl(url.to_string()));
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(SinkError::InvalidUrl(url.to_string()));
    }
    let (server_name, host_port) = if let Some(br) = authority.strip_prefix('[') {
        let end = br
            .find(']')
            .ok_or_else(|| SinkError::InvalidUrl(url.to_string()))?;
        let (host, after) = (&br[..end], &br[end + 1..]);
        if host.is_empty() {
            return Err(SinkError::InvalidUrl(url.to_string()));
        }
        let hp = if after.is_empty() {
            format!("[{host}]:{default_port}")
        } else if after
            .strip_prefix(':')
            .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
        {
            authority.to_string()
        } else {
            return Err(SinkError::InvalidUrl(url.to_string()));
        };
        (host.to_string(), hp)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || !port.parse::<u16>().is_ok_and(|n| n > 0) {
            return Err(SinkError::InvalidUrl(url.to_string()));
        }
        (host.to_string(), authority.to_string())
    } else {
        (authority.to_string(), format!("{authority}:{default_port}"))
    };
    Ok(ParsedHttpUrl {
        use_tls,
        host_port,
        host_header: authority.to_string(),
        server_name,
        path,
    })
}

fn default_root_store() -> RootCertStore {
    let mut r = RootCertStore::empty();
    r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r
}
fn build_tls_connector(roots: RootCertStore) -> Result<TlsConnector, SinkError> {
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| SinkError::InvalidUrl(format!("tls config error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn send_http_post<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    head: &[u8],
    body: &[u8],
) -> std::io::Result<Vec<u8>> {
    s.write_all(head).await?;
    s.write_all(body).await?;
    s.flush().await?;
    let mut resp = Vec::with_capacity(512);
    s.take(4096).read_to_end(&mut resp).await?;
    Ok(resp)
}

async fn post_json_with_connector(
    parsed: &ParsedHttpUrl,
    tls: &TlsConnector,
    headers: &[(&str, String)],
    body: Vec<u8>,
    timeout: Duration,
) -> Result<u16, SinkError> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        parsed.path,
        parsed.host_header,
        body.len()
    );
    for (k, v) in headers {
        if k.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(SinkError::InvalidUrl(
                "header contains control characters".into(),
            ));
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let fut = async {
        let tcp = TcpStream::connect(&parsed.host_port).await?;
        if parsed.use_tls {
            let sni = ServerName::try_from(parsed.server_name.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            send_http_post(tls.connect(sni, tcp).await?, head.as_bytes(), &body).await
        } else {
            send_http_post(tcp, head.as_bytes(), &body).await
        }
    };
    let resp = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| SinkError::RemoteUnavailable("http post timeout".into()))?
        .map_err(|e| SinkError::RemoteUnavailable(e.to_string()))?;
    let first = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| SinkError::RemoteUnavailable(format!("malformed http response: {first}")))
}

/// Shared HTTP/1.1 JSON POST client (HTTP/HTTPS, IPv4/IPv6, CRLF-safe) reused by `artexpot-s3`.
pub async fn post_json(
    url: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
    timeout: Duration,
) -> Result<u16, SinkError> {
    post_json_with_connector(&parse_http_url(url)?, &DEFAULT_TLS, headers, body, timeout).await
}

#[derive(Debug)]
struct WebhookBudgetState {
    window_start_secs: u64,
    writes_in_window: u32,
}

pub struct WebhookBlockSink {
    url: ParsedHttpUrl,
    secret: String,
    timeout: Duration,
    max_writes_per_min: u32,
    tls_connector: TlsConnector,
    budget: Mutex<WebhookBudgetState>,
}

impl fmt::Debug for WebhookBlockSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookBlockSink")
            .field("url", &self.url)
            .field("secret", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_writes_per_min", &self.max_writes_per_min)
            .finish()
    }
}

impl WebhookBlockSink {
    pub fn new(
        url: &str,
        secret: String,
        timeout_ms: u64,
        max_writes_per_min: u32,
    ) -> Result<Self, SinkError> {
        Self::new_with_roots(
            url,
            secret,
            timeout_ms,
            max_writes_per_min,
            default_root_store(),
        )
    }
    pub fn new_with_roots(
        url: &str,
        secret: String,
        timeout_ms: u64,
        max_writes_per_min: u32,
        roots: RootCertStore,
    ) -> Result<Self, SinkError> {
        let parsed = parse_http_url(url)?;
        if secret.trim().is_empty() {
            return Err(SinkError::InvalidUrl("empty webhook secret".into()));
        }
        Ok(Self {
            url: parsed,
            secret,
            timeout: Duration::from_millis(timeout_ms.clamp(100, 5_000)),
            max_writes_per_min: max_writes_per_min.max(1),
            tls_connector: build_tls_connector(roots)?,
            budget: Mutex::new(WebhookBudgetState {
                window_start_secs: now_secs(),
                writes_in_window: 0,
            }),
        })
    }
    fn reserve_write(&self) -> Result<(), SinkError> {
        let (now, mut g) = (
            now_secs(),
            self.budget.lock().expect("webhook budget lock poisoned"),
        );
        if now.saturating_sub(g.window_start_secs) >= WAF_WRITE_WINDOW_SECS {
            g.window_start_secs = now;
            g.writes_in_window = 0;
        }
        if g.writes_in_window >= self.max_writes_per_min {
            return Err(SinkError::RateBudgetExhausted);
        }
        g.writes_in_window += 1;
        Ok(())
    }
    pub fn reset_rate_window(&self) {
        let mut g = self.budget.lock().expect("webhook budget lock poisoned");
        g.window_start_secs = now_secs();
        g.writes_in_window = 0;
    }
    async fn post_signed(&self, payload: &serde_json::Value) -> Result<(), SinkError> {
        self.reserve_write()?;
        let body =
            serde_json::to_vec(payload).map_err(|e| SinkError::RemoteUnavailable(e.to_string()))?;
        let ts = now_secs();
        let headers = [
            ("X-Shield-Managed-By", "artexpot-shield".to_string()),
            ("X-Shield-Timestamp", ts.to_string()),
            (
                "X-Shield-Signature",
                sign_webhook_payload(&self.secret, ts, &body),
            ),
        ];
        let code =
            post_json_with_connector(&self.url, &self.tls_connector, &headers, body, self.timeout)
                .await?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(SinkError::RemoteUnavailable(format!(
                "non-2xx webhook status: {code}"
            )))
        }
    }
}

impl WafBlockSink for WebhookBlockSink {
    fn name(&self) -> &'static str {
        "webhook"
    }
    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        let p = json!({ "action": "upsert", "managed_by": "artexpot-shield", "entries": [{ "source": source, "expires_at": expires_at }] });
        Box::pin(async move { self.post_signed(&p).await })
    }
    fn delete_blocks<'a>(&'a self, sources: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        let p = json!({ "action": "delete", "managed_by": "artexpot-shield", "sources": sources });
        Box::pin(async move {
            if sources.is_empty() {
                Ok(())
            } else {
                self.post_signed(&p).await
            }
        })
    }
}

#[derive(Debug)]
struct CoordinatorState {
    logical_now: u64,
    window_start_secs: u64,
    mode: ShieldMode,
    waf_healthy: bool,
    paused: bool,
    pause_epoch: u64,
    remote_blocks: HashMap<String, u64>,
    pending_deletes: BTreeSet<String>,
    settle: BTreeMap<String, u64>,
    api_writes: u32,
    max_api_writes: u32,
}

impl CoordinatorState {
    fn maybe_reset_window(&mut self, now: u64) {
        if now.saturating_sub(self.window_start_secs) >= WAF_WRITE_WINDOW_SECS {
            self.window_start_secs = now;
            self.api_writes = 0;
        }
    }
    fn record_settle(&mut self, key: &str, now: u64) {
        let deadline = now.saturating_add(WAF_SETTLE_SECS);
        self.settle
            .entry(key.to_string())
            .and_modify(|existing| *existing = (*existing).max(deadline))
            .or_insert(deadline);
    }
    fn retire_deleted(&mut self, keys: &[String], sent_at: u64) {
        for s in keys {
            self.remote_blocks.remove(s);
            if self
                .settle
                .get(s)
                .is_some_and(|&not_before| sent_at < not_before)
            {
                self.pending_deletes.insert(s.clone());
            } else {
                self.pending_deletes.remove(s);
                self.settle.remove(s);
            }
        }
    }
    fn try_reserve_write(&mut self, now: u64) -> bool {
        self.maybe_reset_window(now);
        if self.waf_healthy && self.api_writes + 1 < self.max_api_writes {
            self.api_writes += 1;
            true
        } else {
            false
        }
    }
    fn try_reserve_pause_write(&mut self, now: u64) -> bool {
        self.maybe_reset_window(now);
        if self.waf_healthy && self.api_writes < self.max_api_writes {
            self.api_writes += 1;
            true
        } else {
            false
        }
    }
    fn deletes_leave_no_remote(&self, keys: &[String]) -> bool {
        self.remote_blocks
            .keys()
            .all(|k| keys.iter().any(|d| d == k))
    }
    fn try_reserve_delete_write(&mut self, now: u64, keys: &[String], is_pause: bool) -> bool {
        if is_pause || self.deletes_leave_no_remote(keys) {
            self.try_reserve_pause_write(now)
        } else {
            self.try_reserve_write(now)
        }
    }
    fn enter_pause(&mut self) -> (Vec<String>, bool) {
        let was_paused = self.paused;
        self.paused = true;
        if !was_paused {
            self.pause_epoch = self.pause_epoch.saturating_add(1);
        }
        let mut keys: BTreeSet<String> = self.pending_deletes.clone();
        let mut added = false;
        for k in self.remote_blocks.keys() {
            if self.pending_deletes.insert(k.clone()) {
                added = true;
            }
            keys.insert(k.clone());
        }
        (keys.into_iter().collect(), !was_paused || added)
    }
}

#[derive(Debug)]
pub struct BlockCoordinator {
    _state_dir: PathBuf,
    local: Arc<LocalBlockSink>,
    remote: Option<Arc<dyn WafBlockSink>>,
    remote_io: tokio::sync::Mutex<()>,
    local_gate: Mutex<()>,
    coord: Mutex<CoordinatorState>,
    trace: Option<Arc<TraceRecorder>>,
}

impl BlockCoordinator {
    pub fn new(
        state_dir: impl Into<PathBuf>,
        local: Arc<LocalBlockSink>,
        remote: Option<Arc<dyn WafBlockSink>>,
        max_api_writes: u32,
    ) -> Self {
        let disk = read_persisted_blocks(&local.blocks_path());
        Self {
            _state_dir: state_dir.into(),
            local,
            remote,
            remote_io: tokio::sync::Mutex::new(()),
            local_gate: Mutex::new(()),
            trace: None,
            coord: Mutex::new(CoordinatorState {
                logical_now: 0,
                window_start_secs: now_secs(),
                mode: ShieldMode::Enforce,
                waf_healthy: true,
                paused: false,
                pause_epoch: 0,
                remote_blocks: disk.remote_blocks.into_iter().collect(),
                pending_deletes: disk.pending_deletes,
                settle: disk.settle,
                api_writes: 0,
                max_api_writes: max_api_writes.max(2),
            }),
        }
    }
    fn local_gate(&self) -> MutexGuard<'_, ()> {
        self.local_gate.lock().expect("local_gate lock poisoned")
    }
    fn lock(&self) -> MutexGuard<'_, CoordinatorState> {
        self.coord.lock().expect("coord lock poisoned")
    }
    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    pub fn local(&self) -> &Arc<LocalBlockSink> {
        &self.local
    }
    pub fn sink_name(&self) -> &'static str {
        self.remote
            .as_ref()
            .map(|r| r.name())
            .unwrap_or_else(|| self.local.name())
    }
    pub fn is_paused(&self) -> bool {
        self.lock().paused
    }
    pub fn waf_healthy(&self) -> bool {
        self.lock().waf_healthy
    }
    pub fn pending_deletes(&self) -> Vec<String> {
        self.lock().pending_deletes.iter().cloned().collect()
    }
    pub fn remote_blocks_snapshot(&self) -> BTreeMap<String, u64> {
        self.lock()
            .remote_blocks
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }
    pub fn set_mode(&self, mode: ShieldMode) {
        self.lock().mode = mode;
    }

    fn persist_state(&self) -> Result<(), SinkError> {
        let (remote, pending, settle) = {
            let g = self.lock();
            (
                g.remote_blocks.clone(),
                g.pending_deletes.clone(),
                g.settle.clone(),
            )
        };
        self.local.persist_remote(&remote, &pending, &settle)
    }

    pub async fn block_source(&self, source: &str, ttl_secs: u64) -> Result<u64, SinkError> {
        let ttl = ttl_secs.clamp(1, MAX_BLOCK_TTL_SECS);
        self.block_source_at(source, now_secs().saturating_add(ttl), ttl)
            .await
    }

    async fn call_remote_upsert(&self, source: &str, expires_at: u64) -> bool {
        match &self.remote {
            Some(r) => matches!(
                tokio::time::timeout(WAF_REMOTE_IO_TIMEOUT, r.upsert_block(source, expires_at))
                    .await,
                Ok(Ok(()))
            ),
            None => true,
        }
    }

    async fn call_remote_delete(&self, keys: &[String]) -> bool {
        match &self.remote {
            Some(r) => matches!(
                tokio::time::timeout(WAF_REMOTE_IO_TIMEOUT, r.delete_blocks(keys)).await,
                Ok(Ok(()))
            ),
            None => true,
        }
    }

    fn record_block_trace(&self) {
        if let Some(tr) = &self.trace {
            let g = self.lock();
            let pending: Vec<&String> = g.pending_deletes.iter().collect();
            tr.record_action("BlockSource", json!({ "apiWrites": g.api_writes, "pendingDeletes": pending, "failClosedOccurred": false, "unmanagedMutated": false }));
        }
    }

    pub async fn block_source_at(
        &self,
        source: &str,
        expires_at: u64,
        _logical_ttl: u64,
    ) -> Result<u64, SinkError> {
        let now = now_secs();
        let may_push_remote = {
            let mut g = self.lock();
            if g.paused {
                return Ok(0);
            }
            if let Some(existing) = self.local.active_expiry(source, now) {
                return Ok(existing);
            }
            if self.remote.is_some() {
                g.maybe_reset_window(now);
                g.waf_healthy && g.api_writes + 1 < g.max_api_writes
            } else {
                false
            }
        };
        if may_push_remote {
            let _io = self.remote_io.lock().await;
            let now = now_secs();
            enum RemotePrep {
                Paused,
                Existing(u64),
                Push(u64),
                LocalOnly,
            }
            let prep = {
                let _lg = self.local_gate();
                let early = {
                    let g = self.lock();
                    if g.paused {
                        Some(RemotePrep::Paused)
                    } else {
                        self.local
                            .active_expiry(source, now)
                            .map(RemotePrep::Existing)
                    }
                };
                if let Some(res) = early {
                    res
                } else {
                    self.local.block_local(source, expires_at)?;
                    let mut g = self.lock();
                    if g.try_reserve_write(now) {
                        g.remote_blocks.insert(source.to_string(), expires_at);
                        g.pending_deletes.remove(source);
                        RemotePrep::Push(g.pause_epoch)
                    } else {
                        RemotePrep::LocalOnly
                    }
                }
            };
            match prep {
                RemotePrep::Paused => return Ok(0),
                RemotePrep::Existing(existing) => return Ok(existing),
                RemotePrep::LocalOnly => {
                    self.record_block_trace();
                    return Ok(expires_at);
                }
                RemotePrep::Push(start_epoch) => {
                    self.persist_state()?;
                    let remote_ok = self.call_remote_upsert(source, expires_at).await;
                    let finish_now = now_secs();
                    let paused_during = {
                        let mut g = self.lock();
                        if g.paused || g.pause_epoch != start_epoch {
                            g.remote_blocks.remove(source);
                            g.pending_deletes.insert(source.to_string());
                            if !remote_ok {
                                g.waf_healthy = false;
                                g.record_settle(source, finish_now);
                            }
                            true
                        } else if remote_ok {
                            g.remote_blocks.insert(source.to_string(), expires_at);
                            g.pending_deletes.remove(source);
                            false
                        } else {
                            g.waf_healthy = false;
                            g.pending_deletes.insert(source.to_string());
                            g.record_settle(source, finish_now);
                            false
                        }
                    };
                    self.persist_state()?;
                    if paused_during {
                        return Ok(0);
                    }
                    self.record_block_trace();
                    return Ok(expires_at);
                }
            }
        }
        {
            let _lg = self.local_gate();
            if self.lock().paused {
                return Ok(0);
            }
            self.local.block_local(source, expires_at)?;
        }
        self.record_block_trace();
        Ok(expires_at)
    }

    pub fn check_source_fail_open(&self, source: &str) -> bool {
        let (paused, mode, healthy) = {
            let g = self.lock();
            (g.paused, g.mode, g.waf_healthy)
        };
        if paused || mode == ShieldMode::Observe {
            return false;
        }
        if !healthy {
            if let Some(tr) = &self.trace {
                tr.record_action("AdapterCheck", json!({ "failClosedOccurred": false }));
            }
            return false;
        }
        let now = now_secs();
        let _ = self.local.sync_from_disk(now);
        self.local.is_blocked(source, now)
    }

    pub fn mark_waf_outage(&self) {
        let mut g = self.lock();
        if g.waf_healthy {
            g.waf_healthy = false;
            if let Some(tr) = &self.trace {
                tr.record_action(
                    "WafOutage",
                    json!({ "wafHealthy": false, "failClosedOccurred": false }),
                );
            }
        }
    }

    pub fn set_paused_from_disk(&self, paused: bool) {
        let dirty = {
            let _lg = self.local_gate();
            let dirty = {
                let mut g = self.lock();
                if paused {
                    g.enter_pause().1
                } else {
                    g.paused = false;
                    false
                }
            };
            if paused && (dirty || !self.local.active_blocks(now_secs()).is_empty()) {
                let _ = self.local.clear_all_local();
            }
            dirty
        };
        if dirty {
            let _ = self.persist_state();
        }
    }

    pub async fn recover_and_reconcile(&self) -> Result<usize, SinkError> {
        self.recover_and_reconcile_inner(false).await
    }

    pub async fn signal_waf_healthy_and_reconcile(&self) -> Result<usize, SinkError> {
        self.recover_and_reconcile_inner(true).await
    }

    /// Retries pending remote deletes once an ordinary write slot is free (at most one 60 s window).
    async fn recover_and_reconcile_inner(
        &self,
        explicit_healthy_signal: bool,
    ) -> Result<usize, SinkError> {
        let _io = if self.remote.is_some() {
            Some(self.remote_io.lock().await)
        } else {
            None
        };
        let now = now_secs();
        let (keys, was_healthy) = {
            let mut g = self.lock();
            g.maybe_reset_window(now);
            let was_healthy = g.waf_healthy;
            let pending_keys: Vec<String> = g.pending_deletes.iter().cloned().collect();
            if pending_keys.is_empty() {
                if !explicit_healthy_signal && self.remote.is_some() {
                    return Ok(0);
                }
                (Vec::new(), was_healthy)
            } else {
                let can_spend_reserved =
                    g.waf_healthy && (g.paused || g.deletes_leave_no_remote(&pending_keys));
                let allowed = if can_spend_reserved {
                    g.api_writes < g.max_api_writes
                } else {
                    g.api_writes + 1 < g.max_api_writes
                };
                if !allowed {
                    return Ok(0);
                }
                g.api_writes += 1;
                (pending_keys, was_healthy)
            }
        };
        let sent_at = now_secs();
        if !keys.is_empty() && !self.call_remote_delete(&keys).await {
            {
                let mut g = self.lock();
                g.waf_healthy = false;
            }
            self.persist_state()?;
            return Ok(0);
        }
        let (api_writes, pending_after) = {
            let mut g = self.lock();
            g.waf_healthy = true;
            g.retire_deleted(&keys, sent_at);
            (g.api_writes, g.pending_deletes.clone())
        };
        self.persist_state()?;
        if !was_healthy && let Some(tr) = &self.trace {
            let pending: Vec<&String> = pending_after.iter().collect();
            tr.record_action(
                "WafRecover",
                json!({ "wafHealthy": true, "pendingDeletes": pending, "apiWrites": api_writes }),
            );
        }
        Ok(keys.len())
    }

    async fn apply_remote_deletes(
        &self,
        keys: &[String],
        can_write: bool,
        sent_at: u64,
    ) -> Result<(BTreeSet<String>, u64, u32), SinkError> {
        let ok = if can_write {
            self.call_remote_delete(keys).await
        } else {
            false
        };
        let res = {
            let mut g = self.lock();
            if ok {
                g.retire_deleted(keys, sent_at);
            } else if !keys.is_empty() {
                if can_write {
                    g.waf_healthy = false;
                }
                for s in keys {
                    g.pending_deletes.insert(s.clone());
                }
            }
            (g.pending_deletes.clone(), g.logical_now, g.api_writes)
        };
        self.persist_state()?;
        Ok(res)
    }

    pub async fn reconcile_tick(&self, wall_now: u64) -> Result<usize, SinkError> {
        let _ = self.local.expire_local(wall_now)?;
        let _io = if self.remote.is_some() {
            Some(self.remote_io.lock().await)
        } else {
            None
        };
        let (expired_count, keys, can_write) = {
            let mut g = self.lock();
            g.logical_now = g.logical_now.saturating_add(1);
            g.maybe_reset_window(wall_now);
            let expired: Vec<String> = g
                .remote_blocks
                .iter()
                .filter(|(_, e)| **e <= wall_now)
                .map(|(k, _)| k.clone())
                .collect();
            let mut batch: BTreeSet<String> = expired.iter().cloned().collect();
            if g.waf_healthy {
                for p in &g.pending_deletes {
                    batch.insert(p.clone());
                }
            }
            let keys: Vec<String> = batch.into_iter().collect();
            let paused = g.paused;
            let can = !keys.is_empty() && g.try_reserve_delete_write(wall_now, &keys, paused);
            (expired.len(), keys, can)
        };
        let (pending_copy, next_now, api_writes) = self
            .apply_remote_deletes(&keys, can_write, wall_now)
            .await?;
        if let Some(tr) = &self.trace {
            let pending: Vec<&String> = pending_copy.iter().collect();
            tr.record_action(
                "Tick",
                json!({ "now": next_now, "pendingDeletes": pending, "apiWrites": api_writes }),
            );
        }
        Ok(expired_count)
    }

    pub async fn pause_shield(&self) -> Result<usize, SinkError> {
        {
            let _lg = self.local_gate();
            {
                let mut g = self.lock();
                let _ = g.enter_pause();
            }
            let _ = self.local.clear_all_local()?;
        }
        self.persist_state()?;
        let _io = if self.remote.is_some() {
            Some(self.remote_io.lock().await)
        } else {
            None
        };
        let now = now_secs();
        let (keys, can_write) = {
            let mut g = self.lock();
            let keys = if g.paused {
                g.enter_pause().0
            } else {
                g.pending_deletes.iter().cloned().collect()
            };
            let paused = g.paused;
            let can = !keys.is_empty() && g.try_reserve_delete_write(now, &keys, paused);
            (keys, can)
        };
        let sent_at = now_secs();
        let (pending_copy, _, api_writes) =
            self.apply_remote_deletes(&keys, can_write, sent_at).await?;
        if let Some(tr) = &self.trace {
            let pending: Vec<&String> = pending_copy.iter().collect();
            tr.record_action(
                "PauseShield",
                json!({ "paused": true, "pendingDeletes": pending, "apiWrites": api_writes }),
            );
        }
        Ok(keys.len())
    }

    pub fn resume_shield(&self) {
        let _lg = self.local_gate();
        let mut g = self.lock();
        if g.paused {
            g.paused = false;
            if let Some(tr) = &self.trace {
                tr.record_action("ResumeShield", json!({ "paused": false }));
            }
        }
    }

    pub async fn unblock_source(&self, source: &str) -> Result<bool, SinkError> {
        let sources = vec![source.to_string()];
        if self.remote.is_none() {
            let removed = self.local.unblock_local(&sources)?;
            {
                let mut g = self.lock();
                g.remote_blocks.remove(source);
                g.pending_deletes.remove(source);
                g.settle.remove(source);
            }
            self.persist_state()?;
            return Ok(removed > 0);
        }
        let _io = self.remote_io.lock().await;
        let removed = self.local.unblock_local(&sources)?;
        let can_write = {
            let mut g = self.lock();
            if g.try_reserve_write(now_secs()) {
                true
            } else {
                g.remote_blocks.remove(source);
                g.pending_deletes.insert(source.to_string());
                false
            }
        };
        if !can_write {
            self.persist_state()?;
            return Ok(removed > 0);
        }
        let sent_at = now_secs();
        if !self.call_remote_delete(&sources).await {
            {
                let mut g = self.lock();
                g.waf_healthy = false;
                g.pending_deletes.insert(source.to_string());
            }
            self.persist_state()?;
            return Ok(removed > 0);
        }
        {
            let mut g = self.lock();
            g.retire_deleted(&sources, sent_at);
        }
        self.persist_state()?;
        Ok(removed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn webhook_sink_signs_upserts_and_reconciles_deletes_after_outage() {
        let dir = tempdir().unwrap();
        let (secret, received, fail_mode) = (
            "test-webhook-hmac-secret".to_string(),
            Arc::new(Mutex::new(Vec::<serde_json::Value>::new())),
            Arc::new(AtomicBool::new(false)),
        );
        let (rec_c, fail_c, sec_c) = (
            Arc::clone(&received),
            Arc::clone(&fail_mode),
            secret.clone(),
        );
        let app = Router::new().route(
            "/waf-hook",
            post(move |headers: HeaderMap, body: Bytes| {
                let (rec, fail, sec) = (Arc::clone(&rec_c), Arc::clone(&fail_c), sec_c.clone());
                async move {
                    if fail.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let ts: u64 = headers
                        .get("x-shield-timestamp")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    assert_eq!(
                        headers
                            .get("x-shield-signature")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or(""),
                        sign_webhook_payload(&sec, ts, &body)
                    );
                    assert_eq!(
                        headers
                            .get("x-shield-managed-by")
                            .and_then(|v| v.to_str().ok()),
                        Some("artexpot-shield")
                    );
                    rec.lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(
                WebhookBlockSink::new(&format!("http://{addr}/waf-hook"), secret, 500, 10).unwrap(),
            )),
            10,
        );
        coord.block_source("203.0.113.5", 60).await.unwrap();
        assert!(
            coord.check_source_fail_open("203.0.113.5")
                && received.lock().unwrap()[0]["action"] == "upsert"
        );
        fail_mode.store(true, Ordering::SeqCst);
        coord.reconcile_tick(now_secs() + 120).await.unwrap();
        assert!(
            !coord.waf_healthy()
                && coord.pending_deletes() == vec!["203.0.113.5".to_string()]
                && !coord.check_source_fail_open("203.0.113.5")
        );
        fail_mode.store(false, Ordering::SeqCst);
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 1);
        assert!(
            coord.waf_healthy()
                && coord.pending_deletes().is_empty()
                && received.lock().unwrap()[1]["action"] == "delete"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn recover_and_reconcile_respects_max_api_writes_budget() {
        let dir = tempdir().unwrap();
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(NoopSink)),
            2,
        );
        coord.block_source("203.0.113.44", 60).await.unwrap();
        coord.mark_waf_outage();
        coord.pause_shield().await.unwrap();
        assert_eq!(coord.pending_deletes(), vec!["203.0.113.44".to_string()]);
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 0);
        assert!(!coord.waf_healthy());
        coord.reconcile_tick(now_secs() + 10).await.unwrap();
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 0);
        coord.reconcile_tick(now_secs() + 120).await.unwrap();
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 1);
        assert!(coord.pending_deletes().is_empty() && coord.waf_healthy());
    }

    #[tokio::test]
    async fn remote_blocks_persist_across_restart_and_pause_from_disk_journals_deletes() {
        let dir = tempdir().unwrap();
        let coord1 = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(NoopSink)),
            10,
        );
        coord1.block_source("203.0.113.88", 60).await.unwrap();
        drop(coord1);
        let coord2 = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(NoopSink)),
            10,
        );
        coord2.set_paused_from_disk(true);
        assert_eq!(coord2.pending_deletes(), vec!["203.0.113.88".to_string()]);
        assert_eq!(coord2.recover_and_reconcile().await.unwrap(), 1);
        assert!(coord2.pending_deletes().is_empty());
    }

    #[tokio::test]
    async fn concurrent_blocks_and_unblock_respect_bounded_api_writes_and_pause_race() {
        #[derive(Debug)]
        struct SlowSink {
            calls: Arc<AtomicUsize>,
        }
        impl WafBlockSink for SlowSink {
            fn name(&self) -> &'static str {
                "slow"
            }
            fn upsert_block<'a>(
                &'a self,
                _s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                let c = Arc::clone(&self.calls);
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }
            fn delete_blocks<'a>(
                &'a self,
                _s: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                let c = Arc::clone(&self.calls);
                Box::pin(async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }
        }
        let (dir, calls) = (tempdir().unwrap(), Arc::new(AtomicUsize::new(0)));
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(SlowSink {
                calls: Arc::clone(&calls),
            })),
            2,
        ));
        let (r1, r2) = tokio::join!(
            coord.block_source("198.51.100.1", 60),
            coord.block_source("198.51.100.2", 60)
        );
        r1.unwrap();
        r2.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        coord.unblock_source("198.51.100.1").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            coord
                .pending_deletes()
                .contains(&"198.51.100.1".to_string())
        );
        let (dir2, calls2) = (tempdir().unwrap(), Arc::new(AtomicUsize::new(0)));
        let coord2 = Arc::new(BlockCoordinator::new(
            dir2.path(),
            Arc::new(LocalBlockSink::load(dir2.path(), 0).unwrap()),
            Some(Arc::new(SlowSink { calls: calls2 })),
            10,
        ));
        let cb = Arc::clone(&coord2);
        let blk = tokio::spawn(async move { cb.block_source("198.51.100.9", 60).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        coord2.pause_shield().await.unwrap();
        blk.await.unwrap().unwrap();
        assert!(
            coord2.coord.lock().unwrap().remote_blocks.is_empty()
                && !coord2.local().is_blocked("198.51.100.9", now_secs())
        );
    }

    #[tokio::test]
    async fn post_json_supports_ipv6_and_rejects_crlf_url_inv_shield_05() {
        assert!(
            post_json(
                "http://127.0.0.1:9000/hook HTTP/1.1\r\nX-Inj: 1\r\n\r\n",
                &[],
                vec![],
                Duration::from_millis(50)
            )
            .await
            .is_err()
        );
        let p = parse_http_url("http://[::1]/internal/shield/s3-canary-hit").unwrap();
        assert_eq!(
            (p.host_port.as_str(), p.path.as_str()),
            ("[::1]:80", "/internal/shield/s3-canary-hit")
        );
        let q = parse_http_url("https://hooks.example.com?a=1").unwrap();
        assert_eq!(
            (q.host_port.as_str(), q.path.as_str()),
            ("hooks.example.com:443", "/?a=1")
        );
    }

    #[tokio::test]
    async fn observe_mode_check_source_fail_open_always_allows() {
        let dir = tempdir().unwrap();
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            None,
            10,
        );
        coord.block_source("203.0.113.9", 60).await.unwrap();
        assert!(coord.check_source_fail_open("203.0.113.9"));
        coord.set_mode(ShieldMode::Observe);
        assert!(!coord.check_source_fail_open("203.0.113.9"));
    }

    #[tokio::test]
    async fn webhook_sink_delivers_signed_upsert_and_delete_over_real_tls() {
        use rustls::ServerConfig;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                .unwrap();
        let (cert_der, key_der) = (
            CertificateDer::from(certified.cert.der().to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            )),
        );
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        ));
        let (secret, received) = (
            "https-webhook-secret-v2".to_string(),
            Arc::new(Mutex::new(Vec::<serde_json::Value>::new())),
        );
        let (rec_c, sec_c) = (Arc::clone(&received), secret.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acc, rec, sec) = (acceptor.clone(), Arc::clone(&rec_c), sec_c.clone());
                tokio::spawn(async move {
                    let mut tls = acc.accept(tcp).await.unwrap();
                    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                    while let Ok(n) = tls.read(&mut chunk).await
                        && n > 0
                    {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                            let find_h = |name: &str| {
                                hdr_str.lines().find_map(|l| {
                                    l.split_once(':').and_then(|(k, v)| {
                                        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                                    })
                                })
                            };
                            let cl: usize = find_h("content-length")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                let body = &buf[pos + 4..pos + 4 + cl];
                                let ts: u64 = find_h("x-shield-timestamp")
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                                assert_eq!(
                                    find_h("x-shield-signature").unwrap_or_default(),
                                    sign_webhook_payload(&sec, ts, body)
                                );
                                rec.lock()
                                    .unwrap()
                                    .push(serde_json::from_slice(body).unwrap());
                                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
                                tls.shutdown().await.unwrap();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let sink = WebhookBlockSink::new_with_roots(
            &format!("https://localhost:{}/waf-hook", addr.port()),
            secret,
            2_000,
            10,
            roots,
        )
        .unwrap();
        assert!(!format!("{sink:?}").contains("https-webhook-secret-v2"));
        sink.upsert_block("203.0.113.77", now_secs() + 60)
            .await
            .unwrap();
        sink.delete_blocks(&["203.0.113.77".into()]).await.unwrap();
        let events = received.lock().unwrap().clone();
        assert_eq!(
            (
                events.len(),
                events[0]["action"].as_str(),
                events[1]["action"].as_str()
            ),
            (2, Some("upsert"), Some("delete"))
        );
        srv.abort();
    }

    #[tokio::test]
    async fn empty_queue_recovery_requires_explicit_healthy_signal() {
        let dir = tempdir().unwrap();
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::new(NoopSink)),
            10,
        );
        coord.block_source("203.0.113.55", 60).await.unwrap();
        assert!(coord.check_source_fail_open("203.0.113.55"));
        coord.mark_waf_outage();
        assert!(!coord.waf_healthy() && coord.pending_deletes().is_empty());
        assert!(!coord.check_source_fail_open("203.0.113.55"));
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 0);
        assert!(!coord.waf_healthy() && !coord.check_source_fail_open("203.0.113.55"));
        assert_eq!(coord.signal_waf_healthy_and_reconcile().await.unwrap(), 0);
        assert!(coord.waf_healthy() && coord.check_source_fail_open("203.0.113.55"));
    }

    #[tokio::test]
    async fn failed_upsert_journals_delete_and_recovers_on_next_successful_delete() {
        #[derive(Debug)]
        struct ToggleSink {
            fail: AtomicBool,
            entries: Mutex<BTreeSet<String>>,
        }
        impl WafBlockSink for ToggleSink {
            fn name(&self) -> &'static str {
                "toggle"
            }
            fn upsert_block<'a>(
                &'a self,
                s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async move {
                    self.entries.lock().unwrap().insert(s.to_owned());
                    if self.fail.load(Ordering::SeqCst) {
                        return Err(SinkError::RemoteUnavailable("transient outage".into()));
                    }
                    Ok(())
                })
            }
            fn delete_blocks<'a>(
                &'a self,
                ss: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async move {
                    if self.fail.load(Ordering::SeqCst) {
                        return Err(SinkError::RemoteUnavailable("transient outage".into()));
                    }
                    let mut m = self.entries.lock().unwrap();
                    for s in ss {
                        m.remove(s);
                    }
                    Ok(())
                })
            }
        }

        let dir = tempdir().unwrap();
        let remote = Arc::new(ToggleSink {
            fail: AtomicBool::new(true),
            entries: Mutex::new(BTreeSet::new()),
        });
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            10,
        );
        let key = "203.0.113.66";

        coord.block_source(key, 120).await.unwrap();
        assert!(!coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec![key.to_string()]);
        assert!(!coord.check_source_fail_open(key));

        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 0);
        assert!(!coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec![key.to_string()]);

        remote.fail.store(false, Ordering::SeqCst);
        assert_eq!(coord.recover_and_reconcile().await.unwrap(), 1);
        assert!(coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec![key.to_string()]);
        assert!(!remote.entries.lock().unwrap().contains(key));
        assert!(coord.check_source_fail_open(key));
        coord
            .reconcile_tick(now_secs() + WAF_SETTLE_SECS + 1)
            .await
            .unwrap();
        assert!(coord.pending_deletes().is_empty());
    }

    #[tokio::test]
    async fn single_block_short_ttl_expiry_spends_reserved_slot_and_preserves_multi_block_reserve()
    {
        #[derive(Debug, Default)]
        struct SetSink(Mutex<BTreeSet<String>>);
        impl WafBlockSink for SetSink {
            fn name(&self) -> &'static str {
                "set"
            }
            fn upsert_block<'a>(
                &'a self,
                s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async move {
                    self.0.lock().unwrap().insert(s.to_owned());
                    Ok(())
                })
            }
            fn delete_blocks<'a>(
                &'a self,
                ss: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async move {
                    let mut m = self.0.lock().unwrap();
                    for s in ss {
                        m.remove(s);
                    }
                    Ok(())
                })
            }
        }
        // Budget 2, TTL 1 s, single block: expiry leaves 0 remote blocks so it may spend the pause slot.
        let (dir, remote) = (tempdir().unwrap(), Arc::new(SetSink::default()));
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            2,
        );
        let start = now_secs();
        coord
            .block_source_at("203.0.113.200", start + 1, 1)
            .await
            .unwrap();
        assert_eq!(coord.reconcile_tick(start + 10).await.unwrap(), 1);
        assert!(remote.0.lock().unwrap().is_empty() && coord.pending_deletes().is_empty());
        assert_eq!(coord.pause_shield().await.unwrap(), 0);

        // Budget 3, two blocks: expiring one leaves another active, so the pause slot stays reserved.
        let (dir2, remote2) = (tempdir().unwrap(), Arc::new(SetSink::default()));
        let coord2 = BlockCoordinator::new(
            dir2.path(),
            Arc::new(LocalBlockSink::load(dir2.path(), 0).unwrap()),
            Some(Arc::clone(&remote2) as Arc<dyn WafBlockSink>),
            3,
        );
        coord2
            .block_source_at("203.0.113.201", start + 1, 1)
            .await
            .unwrap();
        coord2
            .block_source_at("203.0.113.202", start + 120, 120)
            .await
            .unwrap();
        assert_eq!(coord2.reconcile_tick(start + 10).await.unwrap(), 1);
        assert_eq!(coord2.pending_deletes(), vec!["203.0.113.201".to_string()]);
        assert_eq!(coord2.pause_shield().await.unwrap(), 2);
        assert!(remote2.0.lock().unwrap().is_empty() && coord2.pending_deletes().is_empty());
    }

    #[tokio::test]
    async fn pause_reserves_write_slot_skips_local_only_and_block_dedups_active() {
        #[derive(Debug, Default)]
        struct CountSink {
            upserts: AtomicUsize,
            deletes: AtomicUsize,
        }
        impl WafBlockSink for CountSink {
            fn name(&self) -> &'static str {
                "count"
            }
            fn upsert_block<'a>(
                &'a self,
                _s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                self.upserts.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
            fn delete_blocks<'a>(
                &'a self,
                _s: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                self.deletes.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }
        // WAF-2 + WAF-3: max=2 reserves 1 write for pause; duplicate block is a no-op; pause clears remote.
        let (dir, remote) = (tempdir().unwrap(), Arc::new(CountSink::default()));
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            2,
        );
        let exp1 = coord.block_source("203.0.113.10", 60).await.unwrap();
        let exp1_dup = coord.block_source("203.0.113.10", 60).await.unwrap();
        assert_eq!(exp1_dup, exp1);
        assert_eq!(remote.upserts.load(Ordering::SeqCst), 1);
        coord.block_source("203.0.113.11", 60).await.unwrap();
        assert_eq!(remote.upserts.load(Ordering::SeqCst), 1);
        assert_eq!(coord.pause_shield().await.unwrap(), 1);
        assert_eq!(remote.deletes.load(Ordering::SeqCst), 1);
        assert!(coord.pending_deletes().is_empty() && coord.waf_healthy());

        // WAF-3 with spare budget: re-blocking an active source returns its expiry and writes nothing.
        let (dir3, remote3) = (tempdir().unwrap(), Arc::new(CountSink::default()));
        let coord3 = BlockCoordinator::new(
            dir3.path(),
            Arc::new(LocalBlockSink::load(dir3.path(), 0).unwrap()),
            Some(Arc::clone(&remote3) as Arc<dyn WafBlockSink>),
            4,
        );
        let first = coord3.block_source("203.0.113.13", 60).await.unwrap();
        assert_eq!(
            coord3.block_source("203.0.113.13", 120).await.unwrap(),
            first
        );
        assert_eq!(remote3.upserts.load(Ordering::SeqCst), 1);

        // WAF-1: local-only block during outage must not enter pending_deletes on pause.
        let dir2 = tempdir().unwrap();
        let coord2 = BlockCoordinator::new(
            dir2.path(),
            Arc::new(LocalBlockSink::load(dir2.path(), 0).unwrap()),
            Some(Arc::new(CountSink::default())),
            2,
        );
        coord2.mark_waf_outage();
        coord2.block_source("203.0.113.12", 60).await.unwrap();
        assert_eq!(coord2.pause_shield().await.unwrap(), 0);
        assert!(coord2.pending_deletes().is_empty());
    }

    #[tokio::test]
    async fn reblock_of_active_source_keeps_first_expiry_on_local_path() {
        #[derive(Debug, Default)]
        struct CountSink {
            upserts: AtomicUsize,
        }
        impl WafBlockSink for CountSink {
            fn name(&self) -> &'static str {
                "count"
            }
            fn upsert_block<'a>(
                &'a self,
                _s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                self.upserts.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
            fn delete_blocks<'a>(
                &'a self,
                _s: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async { Ok(()) })
            }
        }

        // Local-only coordinator (remote = None): re-block with longer TTL keeps first expiry.
        let dir_none = tempdir().unwrap();
        let coord_none = BlockCoordinator::new(
            dir_none.path(),
            Arc::new(LocalBlockSink::load(dir_none.path(), 0).unwrap()),
            None,
            2,
        );
        let first_none = coord_none.block_source("203.0.113.40", 60).await.unwrap();
        let second_none = coord_none.block_source("203.0.113.40", 600).await.unwrap();
        assert_eq!(second_none, first_none);
        assert_eq!(
            coord_none.local().active_expiry("203.0.113.40", now_secs()),
            Some(first_none)
        );

        // Remote coordinator with ordinary write budget spent: re-block keeps first expiry & no extra upsert.
        let dir_spent = tempdir().unwrap();
        let remote = Arc::new(CountSink::default());
        let coord_spent = BlockCoordinator::new(
            dir_spent.path(),
            Arc::new(LocalBlockSink::load(dir_spent.path(), 0).unwrap()),
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            2,
        );
        let first_spent = coord_spent.block_source("203.0.113.41", 60).await.unwrap();
        assert_eq!(remote.upserts.load(Ordering::SeqCst), 1);
        let second_spent = coord_spent.block_source("203.0.113.41", 600).await.unwrap();
        assert_eq!(second_spent, first_spent);
        assert_eq!(
            coord_spent
                .local()
                .active_expiry("203.0.113.41", now_secs()),
            Some(first_spent)
        );
        assert_eq!(remote.upserts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_reblock_of_same_source_upserts_once() {
        #[derive(Debug, Default)]
        struct BarrierSink {
            upserts: AtomicUsize,
            delete_started: tokio::sync::Notify,
            delete_release: tokio::sync::Notify,
        }
        impl WafBlockSink for BarrierSink {
            fn name(&self) -> &'static str {
                "barrier"
            }
            fn upsert_block<'a>(
                &'a self,
                _s: &'a str,
                _e: u64,
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                self.upserts.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
            fn delete_blocks<'a>(
                &'a self,
                _s: &'a [String],
            ) -> SinkFuture<'a, Result<(), SinkError>> {
                Box::pin(async move {
                    self.delete_started.notify_one();
                    self.delete_release.notified().await;
                    Ok(())
                })
            }
        }

        let dir = tempdir().unwrap();
        let remote = Arc::new(BarrierSink::default());
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            10,
        ));
        // Hold remote_io via an unrelated unblock so both concurrent block_source calls
        // deterministically pass the fast-path active_expiry check before either enters remote_io.
        let hold = {
            let c = Arc::clone(&coord);
            tokio::spawn(async move { c.unblock_source("203.0.113.99").await.unwrap() })
        };
        tokio::time::timeout(Duration::from_secs(3), remote.delete_started.notified())
            .await
            .unwrap();
        let first = {
            let c = Arc::clone(&coord);
            tokio::spawn(async move { c.block_source("203.0.113.50", 60).await.unwrap() })
        };
        let second = {
            let c = Arc::clone(&coord);
            tokio::spawn(async move { c.block_source("203.0.113.50", 600).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!first.is_finished() && !second.is_finished());
        remote.delete_release.notify_one();
        hold.await.unwrap();
        let exp1 = first.await.unwrap();
        let exp2 = second.await.unwrap();
        assert_eq!(remote.upserts.load(Ordering::SeqCst), 1);
        assert_eq!(exp2, exp1);
        assert!(exp1 > 0);
        assert_eq!(
            coord.local().active_expiry("203.0.113.50", now_secs()),
            Some(exp1)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_rollback_never_removes_post_resume_block() {
        let dir = tempdir().unwrap();
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::clone(&local),
            None,
            2,
        ));
        let lock_path = local.lock_path();

        // Sweep microsecond delays across A's wake-to-unblock window (line 822 -> 823 on unfixed code)
        // so that on unfixed code B installs after resume and A's key-only rollback removes B's block.
        let delays_us = [
            0u64, 5, 10, 15, 20, 30, 40, 50, 75, 100, 150, 200, 300, 500, 1000, 0, 10, 25, 50, 100,
        ];
        for (round, &delay_us) in delays_us.iter().enumerate() {
            let key = format!("203.0.113.{}", 100 + (round % 100));
            let flock1 = FileLock::acquire(&lock_path).unwrap();
            let task_a = {
                let c = Arc::clone(&coord);
                let k = key.clone();
                tokio::spawn(async move { c.block_source(&k, 60).await.unwrap() })
            };
            tokio::time::sleep(Duration::from_millis(2)).await;
            {
                let mut coord_guard = coord.coord.lock().unwrap();
                drop(flock1);
                let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
                while !local.is_blocked(&key, now_secs()) {
                    assert!(
                        std::time::Instant::now() < wait_deadline,
                        "task A did not install local block in round {round}"
                    );
                    std::thread::yield_now();
                }
                local.clear_all_local().unwrap();
                let _ = coord_guard.enter_pause();
            }
            if delay_us > 0 {
                let until = std::time::Instant::now() + Duration::from_micros(delay_us);
                while std::time::Instant::now() < until {
                    std::hint::spin_loop();
                }
            }
            coord.resume_shield();
            let exp_b = coord.block_source(&key, 600).await.unwrap();
            let _ = task_a.await.unwrap();
            assert!(
                exp_b > 0,
                "post-resume block B must succeed in round {round}"
            );
            assert!(
                local.is_blocked(&key, now_secs()),
                "stale rollback from A removed B's valid post-resume block in round {round} (delay_us={delay_us})"
            );
            assert!(
                LocalBlockSink::load(dir.path(), 0)
                    .unwrap()
                    .is_blocked(&key, now_secs()),
                "stale rollback from A removed B's valid post-resume block on disk in round {round}"
            );
            local.clear_all_local().unwrap();
        }
    }
}
