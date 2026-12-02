//! Passive TLS 1.2+ probe-capture tarpit and authenticated beacon listener.

use artexpot_proto::{
    crypto::{ct_eq, hmac_sha256, sha256},
    state::{
        ReplayLog, append_jsonl_value, format_utc_compact_now, format_utc_rfc3339_now, ip_in_cidrs,
        now_unix_i64, parse_cidr_list, read_jsonl_tail_file, read_secret_file, write_bytes_atomic,
    },
    trace::TraceRecorder,
};
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

pub const HELLO_LEN: usize = 57;
pub const HELLO_HEADER_LEN: usize = 25;
pub const HELLO_WINDOW_SECS: i64 = 120;
pub const DEFAULT_PROBE_HOLD_SECS: u64 = 20;
pub const DEFAULT_MAX_CONNS: usize = 512;
pub const MAX_CONNS_LIMIT: usize = 65_536;
pub const MAX_TRANSCRIPT_BYTES: usize = 4 << 20;
pub const DEFAULT_REPLAY_COMPACT_THRESHOLD: usize = 4096;
const DEFAULT_REPLAY_MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Error)]
pub enum ListenerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("certificate error: {0}")]
    Cert(String),
}

pub fn now_secs() -> i64 {
    now_unix_i64()
}

pub fn build_hello(link_key: &[u8], ts: i64, nonce: [u8; 16], origin: u8) -> [u8; HELLO_LEN] {
    let mut out = [0u8; HELLO_LEN];
    out[..8].copy_from_slice(&(ts as u64).to_be_bytes());
    out[8..24].copy_from_slice(&nonce);
    out[24] = origin;
    let tag = hmac_sha256(link_key, &[&out[..HELLO_HEADER_LEN]]);
    out[25..].copy_from_slice(&tag);
    out
}

pub struct ReplayCache {
    log: ReplayLog,
    window_secs: i64,
    trace: Option<Arc<TraceRecorder>>,
}
impl ReplayCache {
    pub fn load(path: PathBuf, window_secs: i64) -> io::Result<Self> {
        Self::load_inner(path, window_secs, None)
    }
    pub fn load_with_trace(
        path: PathBuf,
        window_secs: i64,
        trace: Arc<TraceRecorder>,
    ) -> io::Result<Self> {
        Self::load_inner(path, window_secs, Some(trace))
    }
    fn load_inner(
        path: PathBuf,
        window_secs: i64,
        trace: Option<Arc<TraceRecorder>>,
    ) -> io::Result<Self> {
        let log = ReplayLog::open(
            path,
            DEFAULT_REPLAY_MAX_ENTRIES,
            DEFAULT_REPLAY_COMPACT_THRESHOLD,
            0,
            now_secs(),
        )?;
        if log.existed_on_load()
            && let Some(tr) = &trace
        {
            tr.record_action(
                "Restart",
                json!({ "sessState": "closed", "logOpen": false }),
            );
        }
        Ok(Self {
            log,
            window_secs,
            trace,
        })
    }
    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    pub fn with_compact_threshold(mut self, threshold: usize) -> Self {
        self.log.set_compact_threshold(threshold);
        self
    }
    pub fn compact(&self, now: i64) -> io::Result<usize> {
        self.log.compact(now)
    }
    pub fn verify_and_record(
        &self,
        link_key: &[u8],
        hello: &[u8],
        now: i64,
    ) -> Result<u8, &'static str> {
        if link_key.is_empty() {
            return Err("listener has no link key");
        }
        if hello.len() != HELLO_LEN {
            return Err("short or no hello");
        }
        if !ct_eq(
            &hmac_sha256(link_key, &[&hello[..HELLO_HEADER_LEN]]),
            &hello[HELLO_HEADER_LEN..],
        ) {
            return Err("bad hello");
        }
        let ts = u64::from_be_bytes(hello[..8].try_into().unwrap()) as i64;
        if now.abs_diff(ts) > u64::try_from(self.window_secs).unwrap_or(0) {
            return Err("expired hello");
        }
        let key_hex = hex::encode(sha256(&[&hello[..HELLO_HEADER_LEN]]));
        let expiry = now
            .saturating_add(self.window_secs.saturating_mul(2))
            .saturating_add(5);
        match self.log.record(&key_hex, expiry, now) {
            Ok(true) => {
                if let Some(tr) = &self.trace {
                    tr.record_action(
                        "AcceptHello",
                        json!({ "sessState": "lingering", "logOpen": true }),
                    );
                }
                Ok(hello[24])
            }
            Ok(false) => Err("replayed hello"),
            Err(_) => Err("replay persist failed"),
        }
    }
}

struct TranscriptInner {
    file: Option<File>,
    size: usize,
    closed: bool,
}

pub struct GuardedTranscript {
    inner: Mutex<TranscriptInner>,
    trace: Option<Arc<TraceRecorder>>,
}
impl GuardedTranscript {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            inner: Mutex::new(TranscriptInner {
                file: Some(file),
                size: 0,
                closed: false,
            }),
            trace: None,
        })
    }
    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    fn trace_closed_attempt(&self) {
        if let Some(tr) = &self.trace {
            tr.record_action(
                "CtlAcquireAndWrite",
                json!({ "ctlState": "idle", "writeAfterClose": false }),
            );
        }
    }
    pub fn acquire_ctl_ref(self: &Arc<Self>) -> Arc<Self> {
        if !self.is_closed()
            && let Some(tr) = &self.trace
        {
            tr.record_action("CtlGrabRef", json!({ "ctlState": "has_ref" }));
        }
        Arc::clone(self)
    }

    pub fn write_note(&self, text: &str) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
            self.trace_closed_attempt();
            return false;
        }
        if let Some(f) = &mut g.file {
            let _ = f.write_all(format!("\n[{}] {text}\n", format_utc_rfc3339_now()).as_bytes());
            return true;
        }
        false
    }

    pub fn write_peer_bytes(&self, data: &[u8]) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if g.closed {
            self.trace_closed_attempt();
            return 0;
        }
        let to_write = MAX_TRANSCRIPT_BYTES.saturating_sub(g.size).min(data.len());
        if to_write > 0
            && let Some(f) = &mut g.file
        {
            let _ = f.write_all(&data[..to_write]);
        }
        g.size += data.len();
        to_write
    }

    pub fn close(&self) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if !g.closed {
            if let Some(tr) = &self.trace {
                tr.record_action(
                    "ServeBeginClose",
                    json!({ "sessState": "closing", "sessLock": "serve" }),
                );
            }
            if let Some(f) = &mut g.file {
                let _ = f.flush();
            }
            g.file = None;
            g.closed = true;
            if let Some(tr) = &self.trace {
                tr.record_action(
                    "ServeFinishClose",
                    json!({ "sessState": "closed", "logOpen": false, "sessLock": "free" }),
                );
            }
        }
        g.size
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().map(|g| g.closed).unwrap_or(true)
    }
}

pub fn parse_allowlist(text: &str) -> Vec<IpNet> {
    parse_cidr_list(text)
}
pub fn ip_in_allowlist(ip: IpAddr, nets: &[IpNet]) -> bool {
    ip_in_cidrs(ip, nets)
}
pub fn write_secret_file(path: &Path, content: &[u8]) -> io::Result<()> {
    write_bytes_atomic(path, content, 0o600)
}
pub fn load_or_create_link_key(path: &Path) -> io::Result<Vec<u8>> {
    match read_secret_file(path) {
        Ok(s) => hex::decode(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            rand::fill(&mut key);
            write_secret_file(path, format!("{}\n", hex::encode(key)).as_bytes())?;
            Ok(key.to_vec())
        }
        Err(e) => Err(e),
    }
}

pub fn generate_self_signed_tls(dir: &Path) -> Result<(PathBuf, PathBuf, String), ListenerError> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let (cert_path, key_path, pin_path) = (
        dir.join("fullchain.pem"),
        dir.join("privkey.pem"),
        dir.join("pin.hex"),
    );
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    let pin_hex = hex::encode(sha256(&[cert.der().as_ref()]));
    fs::write(&cert_path, cert.pem())?;
    write_secret_file(&key_path, key_pair.serialize_pem().as_bytes())?;
    fs::write(&pin_path, format!("{pin_hex}\n"))?;
    Ok((cert_path, key_path, pin_hex))
}

pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, ListenerError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls_err = |e: Box<dyn std::error::Error>| ListenerError::Tls(e.to_string());
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| tls_err(e.into()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| tls_err(e.into()))?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| tls_err(e.into()))?;
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| tls_err(e.into()))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub struct ListenerConfig {
    pub link_key: Vec<u8>,
    pub log_dir: PathBuf,
    pub allowlist: Vec<IpNet>,
    pub probe_hold: Duration,
    pub passive_linger: Duration,
    pub max_conns: usize,
    pub replay_cache: Arc<ReplayCache>,
}

impl ListenerConfig {
    pub fn append_index(&self, mut rec: Value) {
        if let Value::Object(m) = &mut rec {
            m.insert("ts".into(), json!(format_utc_rfc3339_now()));
        } else {
            rec = json!({ "ts": format_utc_rfc3339_now() });
        }
        let _ = append_jsonl_value(&self.log_dir.join("sessions.jsonl"), &rec);
    }

    pub fn close_stale(&self) {
        let Ok(rows) = read_jsonl_tail_file(&self.log_dir.join("sessions.jsonl"), usize::MAX)
        else {
            return;
        };
        let mut last: HashMap<String, Value> = HashMap::new();
        for v in rows {
            if let Some(id) = v.get("id").and_then(Value::as_str) {
                last.insert(id.to_string(), v);
            }
        }
        for (_, mut rec) in last {
            if rec.get("state").and_then(Value::as_str) == Some("open") {
                if let Value::Object(m) = &mut rec {
                    m.insert("state".into(), json!("expired"));
                    m.insert("note".into(), json!("listener restarted"));
                }
                self.append_index(rec);
            }
        }
    }
}

fn origin_name(b: u8) -> &'static str {
    match b {
        b'b' => "build-backend",
        b'i' => "import",
        _ => "unknown",
    }
}
fn new_session_id() -> String {
    let mut rnd = [0u8; 8];
    rand::fill(&mut rnd);
    format!("{}-{}", format_utc_compact_now(), hex::encode(rnd))
}

pub async fn handle_tls_connection(
    cfg: Arc<ListenerConfig>,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
) {
    let Ok(Ok(mut tls)) = timeout(Duration::from_secs(20), acceptor.accept(stream)).await else {
        return;
    };
    let (sid, start, ip) = (new_session_id(), format_utc_rfc3339_now(), peer.ip());
    let mut hello = [0u8; HELLO_LEN];
    let hello_slice = match timeout(Duration::from_secs(8), tls.read_exact(&mut hello)).await {
        Ok(Ok(_)) => &hello[..],
        _ => &[],
    };

    match cfg
        .replay_cache
        .verify_and_record(&cfg.link_key, hello_slice, now_secs())
    {
        Err(reason) => {
            cfg.append_index(json!({ "id": sid, "peer": ip.to_string(), "port": peer.port(), "start": start, "state": "probe", "reason": reason }));
            let mut sink = [0u8; 4096];
            let _ = timeout(cfg.probe_hold, async {
                while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
            })
            .await;
        }
        Ok(origin_byte) => {
            let origin = origin_name(origin_byte);
            if !ip_in_allowlist(ip, &cfg.allowlist) {
                cfg.append_index(json!({ "id": sid, "peer": ip.to_string(), "port": peer.port(), "start": start, "origin": origin, "state": "seen" }));
                let _ = tls.shutdown().await;
                return;
            }
            let transcript_path = cfg.log_dir.join(format!("{sid}.log"));
            cfg.append_index(json!({ "id": sid, "peer": ip.to_string(), "port": peer.port(), "start": start, "origin": origin, "transcript": transcript_path.to_string_lossy(), "state": "open" }));
            let Ok(transcript) = GuardedTranscript::open(&transcript_path) else {
                let _ = tls.shutdown().await;
                return;
            };
            transcript.write_note(&format!(
                "session {sid} peer {ip}:{} origin={origin} mode=passive",
                peer.port()
            ));
            if tls.write_all(&[0x01]).await.is_ok() {
                let _ = tls.flush().await;
                let mut buf = [0u8; 4096];
                let _ = timeout(cfg.passive_linger, async {
                    while let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        transcript.write_peer_bytes(&buf[..n]);
                    }
                })
                .await;
            }
            let total = transcript.close();
            cfg.append_index(json!({ "id": sid, "peer": ip.to_string(), "port": peer.port(), "start": start, "origin": origin, "bytes_received": total, "state": "recorded" }));
        }
    }
    let _ = tls.shutdown().await;
}

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    cfg: Arc<ListenerConfig>,
) -> io::Result<()> {
    if cfg.max_conns == 0 || cfg.max_conns > MAX_CONNS_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("max_conns must be in 1..={MAX_CONNS_LIMIT}"),
        ));
    }
    cfg.close_stale();
    let sem = Arc::new(Semaphore::new(cfg.max_conns));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let (c, a) = (Arc::clone(&cfg), acceptor.clone());
        tokio::spawn(async move {
            let _permit = permit;
            handle_tls_connection(c, a, stream, peer).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};
    use tempfile::tempdir;

    #[test]
    fn replay_cache_survives_daemon_restart() {
        let tmp = tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let link_key = [0xABu8; 32];
        let now = now_secs();
        let hello = build_hello(&link_key, now, [0x11u8; 16], b'i');

        {
            let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS).unwrap();
            assert_eq!(cache.verify_and_record(&link_key, &hello, now), Ok(b'i'));
            assert_eq!(
                cache.verify_and_record(&link_key, &hello, now),
                Err("replayed hello")
            );
        }
        {
            let cache_restarted = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
            assert_eq!(
                cache_restarted.verify_and_record(&link_key, &hello, now + 1),
                Err("replayed hello")
            );
        }
    }

    #[test]
    fn replay_cache_rejects_hello_when_disk_write_fails() {
        let tmp = tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let link_key = [0xCDu8; 32];
        let now = now_secs();
        let hello = build_hello(&link_key, now, [0x77u8; 16], b'i');

        let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS).unwrap();
        // Creating a directory at replay_path forces EISDIR on open/write even when running as root.
        fs::create_dir(&replay_path).unwrap();
        assert!(cache.verify_and_record(&link_key, &hello, now).is_err());

        // Once storage recovers, the rejected hello was never accepted and is accepted exactly once.
        fs::remove_dir(&replay_path).unwrap();
        assert_eq!(cache.verify_and_record(&link_key, &hello, now), Ok(b'i'));
        assert_eq!(
            cache.verify_and_record(&link_key, &hello, now),
            Err("replayed hello")
        );
    }

    #[test]
    fn replay_cache_sees_external_process_appends_before_decide_and_compact() {
        let tmp = tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let key = [0x61u8; 32];
        let now = now_secs();
        let h1 = build_hello(&key, now, [1u8; 16], b'i');
        let h2 = build_hello(&key, now, [2u8; 16], b'b');

        let cache_a = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS).unwrap();
        let cache_b = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS).unwrap();

        assert_eq!(cache_a.verify_and_record(&key, &h1, now), Ok(b'i'));
        assert_eq!(
            cache_b.verify_and_record(&key, &h1, now),
            Err("replayed hello")
        );

        assert_eq!(cache_a.verify_and_record(&key, &h2, now), Ok(b'b'));
        assert_eq!(cache_b.compact(now).unwrap(), 2);

        let reloaded = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
        assert_eq!(
            reloaded.verify_and_record(&key, &h1, now + 1),
            Err("replayed hello")
        );
        assert_eq!(
            reloaded.verify_and_record(&key, &h2, now + 1),
            Err("replayed hello")
        );
    }

    #[test]
    fn replay_cache_does_not_compact_on_every_call_while_live() {
        let tmp = tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let key = [0x71u8; 32];
        let now = now_secs();
        let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS)
            .unwrap()
            .with_compact_threshold(2);

        let h0 = build_hello(&key, now, [0u8; 16], b'i');
        assert_eq!(cache.verify_and_record(&key, &h0, now), Ok(b'i'));
        let ino_before = fs::metadata(&replay_path).unwrap().ino();

        for i in 1u8..=5 {
            let h = build_hello(&key, now, [i; 16], b'i');
            assert_eq!(cache.verify_and_record(&key, &h, now), Ok(b'i'));
        }
        let ino_after = fs::metadata(&replay_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "live entries must not trigger atomic rewrite on every call"
        );
    }

    #[test]
    fn guarded_transcript_prevents_write_after_close() {
        let tmp = tempdir().unwrap();
        let t = GuardedTranscript::open(&tmp.path().join("s1.log")).unwrap();
        assert!(t.write_note("hello"));
        assert_eq!(t.write_peer_bytes(b"telemetry"), 9);
        assert_eq!(t.close(), 9);
        assert!(t.is_closed());
        assert!(!t.write_note("late-write"));
        assert_eq!(t.write_peer_bytes(b"late-bytes"), 0);
    }

    #[test]
    fn allowlist_and_tls_cert_generation() {
        let nets = parse_allowlist("127.0.0.0/8, 10.0.0.1 # loopback\n::1/128\n");
        assert!(ip_in_allowlist("127.0.0.1".parse().unwrap(), &nets));
        assert!(ip_in_allowlist("10.0.0.1".parse().unwrap(), &nets));
        assert!(ip_in_allowlist("::ffff:127.0.0.1".parse().unwrap(), &nets));
        assert!(!ip_in_allowlist("192.0.2.1".parse().unwrap(), &nets));

        let tmp = tempdir().unwrap();
        let tls_dir = tmp.path().join("tls");
        let (cert, key, pin) = generate_self_signed_tls(&tls_dir).unwrap();
        assert_eq!(pin.len(), 64);
        assert_eq!(
            fs::metadata(&tls_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let tok = tmp.path().join("link.token");
        write_secret_file(&tok, b"secret-token\n").unwrap();
        assert_eq!(
            fs::metadata(&tok).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(build_tls_acceptor(&cert, &key).is_ok());
    }

    #[test]
    fn write_secret_file_is_atomic_and_enforces_0600() {
        let tmp = tempdir().unwrap();
        let tok = tmp.path().join("link.token");
        fs::write(&tok, b"old-insecure").unwrap();
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o644)).unwrap();
        let ino_before = fs::metadata(&tok).unwrap().ino();

        write_secret_file(&tok, b"new-secret\n").unwrap();
        let meta = fs::metadata(&tok).unwrap();
        assert_ne!(
            meta.ino(),
            ino_before,
            "atomic write must replace via rename"
        );
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&tok).unwrap(), b"new-secret\n");
    }

    #[test]
    fn load_or_create_link_key_enforces_secret_file_rules() {
        let tmp = tempdir().unwrap();
        let tok = tmp.path().join("link.token");
        let created = load_or_create_link_key(&tok).unwrap();
        assert_eq!(created.len(), 32);
        assert_eq!(load_or_create_link_key(&tok).unwrap(), created);

        fs::set_permissions(&tok, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_link_key(&tok).is_err());

        let link = tmp.path().join("link.sym");
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&tok, &link).unwrap();
        assert!(load_or_create_link_key(&link).is_err());
    }

    #[test]
    fn new_session_id_has_64bit_random_suffix() {
        let a = new_session_id();
        let b = new_session_id();
        let suffix = a.rsplit('-').next().unwrap();
        assert_eq!(
            suffix.len(),
            16,
            "suffix must be 64-bit (16 hex chars), got {a}"
        );
        assert!(suffix.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn close_stale_expires_open_sessions_in_rotated_log() {
        let tmp = tempdir().unwrap();
        let log_dir = tmp.path().join("logs");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(
            log_dir.join("sessions.jsonl.1"),
            concat!(
                "{\"id\":\"s-rot-open\",\"state\":\"open\",\"peer\":\"127.0.0.1\"}\n",
                "{\"id\":\"s-rot-closed\",\"state\":\"open\",\"peer\":\"127.0.0.1\"}\n",
            ),
        )
        .unwrap();
        fs::write(
            log_dir.join("sessions.jsonl"),
            "{\"id\":\"s-rot-closed\",\"state\":\"recorded\",\"peer\":\"127.0.0.1\"}\n",
        )
        .unwrap();

        let cfg = ListenerConfig {
            link_key: vec![0x11; 32],
            log_dir: log_dir.clone(),
            allowlist: Vec::new(),
            probe_hold: Duration::from_secs(1),
            passive_linger: Duration::from_secs(1),
            max_conns: DEFAULT_MAX_CONNS,
            replay_cache: Arc::new(
                ReplayCache::load(log_dir.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
            ),
        };
        cfg.close_stale();

        let lines: Vec<Value> = fs::read_to_string(log_dir.join("sessions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines
                .iter()
                .any(|v| v["id"] == "s-rot-open" && v["state"] == "expired")
        );
        assert!(
            !lines
                .iter()
                .any(|v| v["id"] == "s-rot-closed" && v["state"] == "expired")
        );
    }

    fn test_tls_connector(cert_path: &Path) -> tokio_rustls::TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(cert_path)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        {
            roots.add(c).unwrap();
        }
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
    }

    #[tokio::test]
    async fn serve_enforces_max_conns_and_closes_excess_immediately() {
        let tmp = tempdir().unwrap();
        let (cert_path, key_path, _) = generate_self_signed_tls(&tmp.path().join("tls")).unwrap();
        let acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();
        let connector = test_tls_connector(&cert_path);
        let link_key = [0x8Au8; 32];
        let log_dir = tmp.path().join("logs");

        let cfg = Arc::new(ListenerConfig {
            link_key: link_key.to_vec(),
            log_dir: log_dir.clone(),
            allowlist: parse_allowlist("127.0.0.0/8\n"),
            probe_hold: Duration::from_secs(5),
            passive_linger: Duration::from_secs(5),
            max_conns: 1,
            replay_cache: Arc::new(
                ReplayCache::load(log_dir.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
            ),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve(listener, acceptor, cfg));

        // Client 1 takes the sole connection permit; receiving 0x01 confirms it is actively held.
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls1 = connector.connect(sni.clone(), tcp1).await.unwrap();
        tls1.write_all(&build_hello(&link_key, now_secs(), [1u8; 16], b'i'))
            .await
            .unwrap();
        tls1.flush().await.unwrap();
        let mut ack = [0u8; 1];
        tls1.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [0x01]);

        // Client 2 exceeds max_conns=1 and must be closed immediately (well under passive_linger=5s).
        let mut tcp2 = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let res = timeout(Duration::from_millis(500), tcp2.read(&mut buf))
            .await
            .expect("excess connection must not hang");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "excess connection must be closed immediately, got {res:?}"
        );

        // Release client 1 and confirm a new connection succeeds once the permit is freed.
        drop(tls1);
        let mut succeeded = false;
        for attempt in 0..20u8 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let tcp3 = TcpStream::connect(addr).await.unwrap();
            if let Ok(mut tls3) = connector.connect(sni.clone(), tcp3).await {
                tls3.write_all(&build_hello(
                    &link_key,
                    now_secs(),
                    [attempt + 10; 16],
                    b'i',
                ))
                .await
                .unwrap();
                tls3.flush().await.unwrap();
                if tls3.read_exact(&mut ack).await.is_ok() && ack == [0x01] {
                    succeeded = true;
                    break;
                }
            }
        }
        srv.abort();
        assert!(
            succeeded,
            "permit must be released after active connection closes"
        );
    }

    #[tokio::test]
    async fn live_tls_loopback_probe_seen_and_recorded() {
        let tmp = tempdir().unwrap();
        let tls_dir = tmp.path().join("tls");
        let (cert_path, key_path, _) = generate_self_signed_tls(&tls_dir).unwrap();
        let acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();
        let connector = test_tls_connector(&cert_path);
        let link_key = [0x5Au8; 32];

        let log_dir_1 = tmp.path().join("logs1");
        let cfg_1 = Arc::new(ListenerConfig {
            link_key: link_key.to_vec(),
            log_dir: log_dir_1.clone(),
            allowlist: parse_allowlist("127.0.0.0/8\n"),
            probe_hold: Duration::from_millis(40),
            passive_linger: Duration::from_millis(150),
            max_conns: DEFAULT_MAX_CONNS,
            replay_cache: Arc::new(
                ReplayCache::load(log_dir_1.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
            ),
        });
        let listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_1 = listener_1.local_addr().unwrap();
        let srv_1 = tokio::spawn(serve(listener_1, acceptor.clone(), cfg_1));

        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&[0u8; HELLO_LEN]).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(resp.is_empty());
        }

        let valid_hello = build_hello(&link_key, now_secs(), [0x22u8; 16], b'i');
        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&valid_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut ack = [0u8; 1];
            tls.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0x01]);
            tls.write_all(b"defensive-telemetry-banner\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        }

        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&valid_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(resp.is_empty());
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        srv_1.abort();

        let lines_1: Vec<Value> = fs::read_to_string(log_dir_1.join("sessions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines_1.iter().any(|v| v["state"].as_str() == Some("probe")
                && v["reason"].as_str() == Some("bad hello"))
        );
        assert!(lines_1.iter().any(|v| v["state"].as_str() == Some("probe")
            && v["reason"].as_str() == Some("replayed hello")));
        assert!(
            lines_1
                .iter()
                .any(|v| v["state"].as_str() == Some("recorded")
                    && v["origin"].as_str() == Some("import"))
        );

        let log_dir_2 = tmp.path().join("logs2");
        let cfg_2 = Arc::new(ListenerConfig {
            link_key: link_key.to_vec(),
            log_dir: log_dir_2.clone(),
            allowlist: parse_allowlist("198.51.100.0/24\n"),
            probe_hold: Duration::from_millis(40),
            passive_linger: Duration::from_millis(150),
            max_conns: DEFAULT_MAX_CONNS,
            replay_cache: Arc::new(
                ReplayCache::load(log_dir_2.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
            ),
        });
        let listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_2 = listener_2.local_addr().unwrap();
        let srv_2 = tokio::spawn(serve(listener_2, acceptor, cfg_2));

        let seen_hello = build_hello(&link_key, now_secs(), [0x33u8; 16], b'b');
        {
            let tcp = TcpStream::connect(addr_2).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&seen_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(resp.is_empty());
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        srv_2.abort();

        let lines_2: Vec<Value> = fs::read_to_string(log_dir_2.join("sessions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(lines_2.iter().any(|v| v["state"].as_str() == Some("seen")
            && v["origin"].as_str() == Some("build-backend")));
    }

    #[test]
    fn replay_cache_compaction_prunes_expired_and_preserves_active_defense() {
        let tmp = tempfile::tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let key = [0x33u8; 32];
        let now = now_secs();

        fs::write(
            &replay_path,
            format!("deadbeef01 {}\ndeadbeef02 {}\n", now - 500, now - 10),
        )
        .unwrap();

        let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS)
            .unwrap()
            .with_compact_threshold(2);

        assert_eq!(fs::read_to_string(&replay_path).unwrap().lines().count(), 0);

        let h_old = build_hello(&key, now - 60, [1u8; 16], 1);
        let h_live = build_hello(&key, now, [2u8; 16], 1);
        assert_eq!(cache.verify_and_record(&key, &h_old, now - 60).unwrap(), 1);
        assert_eq!(cache.verify_and_record(&key, &h_live, now).unwrap(), 1);
        assert_eq!(
            cache.verify_and_record(&key, &h_old, now).unwrap_err(),
            "replayed hello"
        );
        assert_eq!(
            cache.verify_and_record(&key, &h_live, now).unwrap_err(),
            "replayed hello"
        );

        let retained = cache.compact(now + 200).unwrap();
        assert_eq!(retained, 1);
        assert_eq!(fs::read_to_string(&replay_path).unwrap().lines().count(), 1);

        let reloaded = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
        assert_eq!(
            reloaded
                .verify_and_record(&key, &h_live, now + 50)
                .unwrap_err(),
            "replayed hello"
        );
    }

    #[test]
    fn replay_cache_rejects_extreme_i64_timestamps_without_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos_extreme.log");
        let cache = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
        let key = [0x44u8; 32];
        let now = 1_764_547_200i64;

        for (i, extreme) in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1]
            .into_iter()
            .enumerate()
        {
            let hello = build_hello(&key, extreme, [i as u8 + 1; 16], 1);
            assert_eq!(
                cache.verify_and_record(&key, &hello, now).unwrap_err(),
                "expired hello"
            );
        }
    }
}
