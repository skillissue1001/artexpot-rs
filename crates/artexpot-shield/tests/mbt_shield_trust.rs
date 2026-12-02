//! Model-based path conformance test for `specs/ShieldTrustAndNonce.tla`
//! (`ShieldTrustAndNonceFixed.cfg`).
//!
//! Replays every arrow-covering path from `tests/mbt/shield_trust_paths.json` against the real
//! `ShieldEngine`, `DecoySessionStore`, `LocalBlockSink`, `BlockCoordinator`, and Axum HTTP router
//! (`tower::ServiceExt::oneshot`), projecting only observable store/disk/HTTP/remote-sink state.

use artexpot_shield::canary::{
    load_or_create_canary_key, mint_s3_canary_credentials, sign_s3_bridge_request,
};
use artexpot_shield::config::{ConfigManager, ShieldConfig, ShieldMode};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::http::router;
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, PersistedBlocks, SinkError, SinkFuture, WafBlockSink,
};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tower::ServiceExt;

const FIXTURE_JSON: &str = include_str!("mbt/shield_trust_paths.json");
const SOURCES: [(&str, &str); 2] = [("s1", "203.0.113.1"), ("s2", "203.0.113.2")];
const EDGE_NONCES: [&str; 1] = ["e1"];
const BRIDGE_TOKENS: [(&str, &str); 1] = [("t1", "11111111111111111111111111111111")];
const STEP_SECS: u64 = 65;
const NONCE_RETENTION_SECS: u64 = STEP_SECS - 1; // expires cleanly on next Tick (+STEP_SECS)
// Blocks installed over HTTP expire at the engine's real clock + TTL, not at the logical clock.
// A TTL 15 s below STEP_SECS keeps every logical expiry exact while up to 15 s of real time pass
// between building the adapter and the action (slow CI); TTL == STEP_SECS failed on any second boundary.
const BLOCK_TTL_SECS: u64 = STEP_SECS - 15;
const SITE_SEED: &str = "mbt-shield-trust-seed";
const MAX_TIME: u64 = 2; // ShieldTrustAndNonceFixed.cfg: MaxTime = 2

#[derive(Debug, Deserialize)]
struct PathsFile {
    #[serde(rename = "arrowTotal")]
    arrow_total: usize,
    paths: Vec<MbtPath>,
}

#[derive(Debug, Deserialize)]
struct MbtPath {
    covers: Vec<usize>,
    init: NodeSnapshot,
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
struct NodeSnapshot {
    state: TrustModelState,
    refused: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Step {
    action: String,
    arrow: usize,
    state: TrustModelState,
    refused: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct TrustModelState {
    now: u64,
    mode: String,
    #[serde(rename = "edgeNonces")]
    edge_nonces: BTreeMap<String, u64>,
    #[serde(rename = "edgeActiveWindow")]
    edge_active_window: BTreeMap<String, u64>,
    #[serde(rename = "beaconNonces")]
    beacon_nonces: BTreeSet<String>,
    #[serde(rename = "localBlocks")]
    local_blocks: BTreeMap<String, u64>,
    #[serde(rename = "remoteBlocksMem")]
    remote_blocks_mem: BTreeMap<String, u64>,
    #[serde(rename = "remoteBlocksActual")]
    remote_blocks_actual: BTreeMap<String, u64>,
    #[serde(rename = "blocksDisk")]
    blocks_disk: BTreeMap<String, u64>,
    #[serde(rename = "mintedCanary")]
    minted_canary: BTreeMap<String, bool>,
    #[serde(rename = "bridgeSeen")]
    bridge_seen: BTreeSet<String>,
    #[serde(rename = "bridgeAccepts")]
    bridge_accepts: BTreeMap<String, u64>,
    #[serde(rename = "authzReturned403InObserve")]
    authz_returned_403_in_observe: bool,
    #[serde(rename = "unboundEscalation")]
    unbound_escalation: bool,
}

/// External WAF sink double surviving `DaemonRestart` (`crates/artexpot-shield/src/sink.rs:35-39`).
#[derive(Debug, Default)]
struct ExternalWafSink {
    blocks: Mutex<BTreeMap<String, u64>>,
}

impl ExternalWafSink {
    fn snapshot(&self) -> BTreeMap<String, u64> {
        self.blocks.lock().expect("external waf lock").clone()
    }
}

impl WafBlockSink for ExternalWafSink {
    fn name(&self) -> &'static str {
        "mbt-external-waf"
    }

    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.blocks
                .lock()
                .expect("external waf lock")
                .insert(source.to_string(), expires_at);
            Ok(())
        })
    }

    fn delete_blocks<'a>(&'a self, sources: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let mut g = self.blocks.lock().expect("external waf lock");
            for s in sources {
                g.remove(s);
            }
            Ok(())
        })
    }
}

fn source_ip(src: &str) -> &'static str {
    SOURCES
        .iter()
        .find_map(|(m, ip)| (*m == src).then_some(*ip))
        .unwrap_or_else(|| panic!("Unmapped: unknown source '{src}'"))
}

fn bridge_hex(tok: &str) -> &'static str {
    BRIDGE_TOKENS
        .iter()
        .find_map(|(m, h)| (*m == tok).then_some(*h))
        .unwrap_or_else(|| panic!("Unmapped: unknown bridge token '{tok}'"))
}

enum TrustAction {
    SwitchModeToggle,
    AcceptEdgeNonce(String),
    BeaconFlood(String),
    MintCanary(&'static str),
    InstallBlock(&'static str),
    AuthzCheck(&'static str),
    S3BridgeEscalate(String, &'static str),
    DaemonRestart,
    Tick,
}

fn parse_action(raw: &str) -> TrustAction {
    // `paths.ts` DOT-label parsing truncates `SwitchMode("enforce")` / `SwitchMode("observe")`
    // at the escaped quote, emitting `"SwitchMode(\\"`. Since ShieldTrustAndNonce has only two
    // modes (`observe` <-> `enforce`) with guard `m # mode`, the target is uniquely the toggle.
    if raw == r"SwitchMode(\" || raw.starts_with("SwitchMode(") {
        return TrustAction::SwitchModeToggle;
    }
    if let Some(arg) = raw
        .strip_prefix("AcceptEdgeNonce(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return TrustAction::AcceptEdgeNonce(arg.to_string());
    }
    if let Some(arg) = raw
        .strip_prefix("BeaconFlood(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return TrustAction::BeaconFlood(arg.to_string());
    }
    if let Some(arg) = raw
        .strip_prefix("MintCanary(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return TrustAction::MintCanary(source_ip(arg));
    }
    if let Some(arg) = raw
        .strip_prefix("InstallBlock(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return TrustAction::InstallBlock(source_ip(arg));
    }
    if let Some(arg) = raw
        .strip_prefix("AuthzCheck(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return TrustAction::AuthzCheck(source_ip(arg));
    }
    if let Some(arg) = raw
        .strip_prefix("S3BridgeEscalate(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((tok, src)) = arg.split_once(',')
    {
        return TrustAction::S3BridgeEscalate(tok.to_string(), source_ip(src));
    }
    match raw {
        "DaemonRestart" => TrustAction::DaemonRestart,
        "Tick" => TrustAction::Tick,
        // Unmapped actions fail explicitly; never fake a mapping.
        other => panic!("Unmapped: ShieldTrustAndNonce action '{other}' has no adapter mapping"),
    }
}

fn req_with_peer(
    method: Method,
    uri: &str,
    peer: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::from(body)).expect("build request");
    req.extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().expect("peer addr")));
    req
}

fn build_engine(state_dir: &Path, remote: Arc<ExternalWafSink>) -> Arc<ShieldEngine> {
    let key_path = state_dir.join("s3_canary.key");
    // load_or_create_canary_key (crates/artexpot-shield/src/canary.rs:58-65)
    let canary_key = load_or_create_canary_key(&key_path).expect("load canary key");
    // DecoySessionStore::load + with_nonce_limits (crates/artexpot-shield/src/store.rs:121, 159-164)
    let store = Arc::new(
        DecoySessionStore::load(state_dir, 16, 120)
            .expect("load store")
            .with_nonce_limits(NONCE_RETENTION_SECS, 16),
    );
    let persisted_mode = store.policy_state().mode;
    let cfg = ShieldConfig {
        mode: persisted_mode,
        block_ttl_secs: BLOCK_TTL_SECS,
        tarpit_delay_ms: 0,
        site_seed: SITE_SEED.to_string(),
        ..Default::default()
    };
    let cm = Arc::new(ConfigManager::new(cfg).expect("config manager"));
    // LocalBlockSink::load (crates/artexpot-shield/src/sink.rs:63-69)
    let local = Arc::new(LocalBlockSink::load(state_dir, 0).expect("load local sink"));
    // BlockCoordinator::new (crates/artexpot-shield/src/sink.rs:296-306)
    let blocks = Arc::new(BlockCoordinator::new(
        state_dir,
        local,
        Some(remote as Arc<dyn WafBlockSink>),
        30,
    ));
    // ShieldEngine::new (crates/artexpot-shield/src/engine.rs:100-103)
    Arc::new(ShieldEngine::new(cm, store, blocks, canary_key))
}

struct ShieldTrustAdapter {
    dir: TempDir,
    engine: Arc<ShieldEngine>,
    remote: Arc<ExternalWafSink>,
    base_ts: u64,
    logical_now: u64,
    edge_active_window: BTreeMap<String, u64>,
    observed_beacons: BTreeMap<String, u64>,
    bridge_accepts: BTreeMap<String, u64>,
    authz_returned_403_in_observe: bool,
    unbound_escalation: bool,
}

impl ShieldTrustAdapter {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let remote = Arc::new(ExternalWafSink::default());
        let engine = build_engine(dir.path(), Arc::clone(&remote));
        let edge_active_window = EDGE_NONCES.iter().map(|n| ((*n).to_string(), 0)).collect();
        let bridge_accepts = BRIDGE_TOKENS
            .iter()
            .map(|(t, _)| ((*t).to_string(), 0))
            .collect();
        Self {
            dir,
            engine,
            remote,
            base_ts: now_secs(),
            logical_now: 0,
            edge_active_window,
            observed_beacons: BTreeMap::new(),
            bridge_accepts,
            authz_returned_403_in_observe: false,
            unbound_escalation: false,
        }
    }

    fn wall_now(&self) -> u64 {
        self.base_ts + self.logical_now * STEP_SECS
    }

    fn to_logical(&self, expires_at: u64) -> u64 {
        if expires_at == 0 {
            0
        } else {
            (expires_at.saturating_sub(self.base_ts) + STEP_SECS / 2) / STEP_SECS
        }
    }

    fn cred_src_for(&self, ip: &str) -> String {
        let (_, _, tag) = mint_s3_canary_credentials(self.engine.canary_key(), ip, SITE_SEED);
        format!("shield_hmac:{tag}")
    }

    async fn apply(&mut self, raw_action: &str) -> bool {
        match parse_action(raw_action) {
            // SwitchMode -> ShieldEngine::set_mode (crates/artexpot-shield/src/engine.rs:134-140)
            TrustAction::SwitchModeToggle => {
                let next = match self.engine.store().policy_state().mode {
                    ShieldMode::Observe => ShieldMode::Enforce,
                    ShieldMode::Enforce => ShieldMode::Observe,
                };
                self.engine.set_mode(next).expect("set_mode");
                true
            }
            // AcceptEdgeNonce(n) -> DecoySessionStore::check_and_record_nonce_at (crates/artexpot-shield/src/store.rs:322-334)
            TrustAction::AcceptEdgeNonce(n) => {
                let accepted = self
                    .engine
                    .store()
                    .check_and_record_nonce_at(&n, self.wall_now())
                    .expect("check_and_record_nonce_at");
                if accepted {
                    self.edge_active_window.insert(n, self.logical_now + 1);
                }
                accepted
            }
            // BeaconFlood(b) -> DecoySessionStore::check_and_record_beacon_nonce_at (crates/artexpot-shield/src/store.rs:338-355)
            TrustAction::BeaconFlood(b) => {
                let now = self.wall_now();
                let accepted = self
                    .engine
                    .store()
                    .check_and_record_beacon_nonce_at(&b, now);
                if accepted {
                    self.observed_beacons
                        .insert(b, now.saturating_add(NONCE_RETENTION_SECS));
                }
                accepted
            }
            // MintCanary(s) -> mint_s3_canary_credentials (canary.rs:67-74) +
            //   DecoySessionStore::admit_trapped_session (store.rs:224) +
            //   DecoySessionStore::record_canary_tag (store.rs:263-275)
            TrustAction::MintCanary(ip) => {
                let (_, _, tag) =
                    mint_s3_canary_credentials(self.engine.canary_key(), ip, SITE_SEED);
                self.engine.store().admit_trapped_session(ip);
                self.engine.store().record_canary_tag(&tag, ip);
                true
            }
            // InstallBlock(s) -> GET /__shield/j/internal/config-manifest.json via router
            //   (crates/artexpot-shield/src/http.rs:30, 183-193 -> engine.rs:265-285)
            TrustAction::InstallBlock(ip) => {
                let app = router(Arc::clone(&self.engine));
                let lead_uri = "/__shield/j/internal/config-manifest.json";
                let first = app
                    .clone()
                    .oneshot(req_with_peer(
                        Method::GET,
                        lead_uri,
                        "127.0.0.1:5000",
                        &[("x-forwarded-for", ip)],
                        vec![],
                    ))
                    .await
                    .expect("lead req 1");
                // In enforce mode without a prior session, first journey-lead hit admits the
                // trapped session (200 decoy-200 without minting a canary); second hit blocks (403).
                if first.status() == StatusCode::OK {
                    let _ = app
                        .oneshot(req_with_peer(
                            Method::GET,
                            lead_uri,
                            "127.0.0.1:5000",
                            &[("x-forwarded-for", ip)],
                            vec![],
                        ))
                        .await
                        .expect("lead req 2");
                }
                true
            }
            // AuthzCheck(s) -> GET /internal/shield/check via router
            //   (crates/artexpot-shield/src/http.rs:26, 123-140)
            TrustAction::AuthzCheck(ip) => {
                let mode_before = self.engine.store().policy_state().mode;
                let resp = router(Arc::clone(&self.engine))
                    .oneshot(req_with_peer(
                        Method::GET,
                        "/internal/shield/check",
                        "127.0.0.1:5000",
                        &[("x-forwarded-for", ip)],
                        vec![],
                    ))
                    .await
                    .expect("ext_authz");
                if mode_before == ShieldMode::Observe && resp.status() == StatusCode::FORBIDDEN {
                    self.authz_returned_403_in_observe = true;
                }
                true
            }
            // S3BridgeEscalate(tok, s) -> POST /internal/shield/s3-canary-hit via router
            //   (crates/artexpot-shield/src/http.rs:28, 167-181 -> store.rs:357-360 -> engine.rs:167-184)
            TrustAction::S3BridgeEscalate(tok, ip) => {
                let cred_src = self.cred_src_for(ip);
                let was_minted = self.engine.store().resolve_canary_tag(&cred_src).is_some();
                let nonce_hex = bridge_hex(&tok);
                let ts = now_secs() as i64;
                let ts_s = ts.to_string();
                let body = format!(
                    "{{\"source\":\"{ip}\",\"cred_src\":\"{cred_src}\",\"nonce\":\"{nonce_hex}\"}}"
                )
                .into_bytes();
                let sig = sign_s3_bridge_request(self.engine.canary_key(), ts, &body);
                let resp = router(Arc::clone(&self.engine))
                    .oneshot(req_with_peer(
                        Method::POST,
                        "/internal/shield/s3-canary-hit",
                        "127.0.0.1:5000",
                        &[
                            ("content-type", "application/json"),
                            ("x-shield-s3-timestamp", &ts_s),
                            ("x-shield-s3-signature", &sig),
                        ],
                        body,
                    ))
                    .await
                    .expect("s3 bridge req");
                if resp.status() == StatusCode::OK {
                    let bytes = axum::body::to_bytes(resp.into_body(), 4096)
                        .await
                        .expect("bridge body");
                    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("bridge json");
                    let escalated = v["escalated"].as_bool().unwrap_or(false);
                    if escalated && !was_minted {
                        self.unbound_escalation = true;
                    }
                    if was_minted {
                        *self.bridge_accepts.entry(tok).or_insert(0) += 1;
                    }
                    was_minted
                } else {
                    false
                }
            }
            // DaemonRestart -> reload ShieldEngine/Store/LocalBlockSink/BlockCoordinator from disk
            //   (store.rs:121, sink.rs:63, sink.rs:296, canary.rs:58, engine.rs:100)
            TrustAction::DaemonRestart => {
                self.engine = build_engine(self.dir.path(), Arc::clone(&self.remote));
                self.observed_beacons.clear();
                true
            }
            // Tick -> BlockCoordinator::reconcile_tick (sink.rs:425-441) +
            //   DecoySessionStore::compact_nonces_at (store.rs:335)
            TrustAction::Tick => {
                self.logical_now += 1;
                let now = self.wall_now();
                self.engine
                    .blocks()
                    .reconcile_tick(now)
                    .await
                    .expect("reconcile_tick");
                self.engine
                    .store()
                    .compact_nonces_at(now)
                    .expect("compact_nonces_at");
                self.observed_beacons.retain(|_, exp| *exp >= now);
                true
            }
        }
    }

    async fn project(&self) -> TrustModelState {
        let wall_now = self.wall_now();

        // Mode observed via HTTP GET /internal/shield/status (http.rs:142-156)
        let status_resp = router(Arc::clone(&self.engine))
            .oneshot(req_with_peer(
                Method::GET,
                "/internal/shield/status",
                "127.0.0.1:5000",
                &[],
                vec![],
            ))
            .await
            .expect("status");
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_bytes = axum::body::to_bytes(status_resp.into_body(), 8192)
            .await
            .expect("status body");
        let status_json: serde_json::Value =
            serde_json::from_slice(&status_bytes).expect("status json");
        let mode = status_json["mode"].as_str().expect("mode str").to_string();

        // Edge nonces observed from seen_nonces.log on disk (store.rs:169, state.rs:192-267)
        let mut edge_nonces: BTreeMap<String, u64> =
            EDGE_NONCES.iter().map(|n| ((*n).to_string(), 0)).collect();
        if let Ok(content) = fs::read_to_string(self.engine.store().nonces_path()) {
            for line in content.lines() {
                let mut parts = line.split_whitespace();
                if let (Some(k), Some(seen_str)) = (parts.next(), parts.next())
                    && let Ok(seen_ts) = seen_str.parse::<u64>()
                    && edge_nonces.contains_key(k)
                    && seen_ts.saturating_add(NONCE_RETENTION_SECS) >= wall_now
                {
                    let logical_exp = self.to_logical(seen_ts) + 1;
                    edge_nonces.insert(k.to_string(), logical_exp);
                }
            }
        }

        // Local blocks observed from LocalBlockSink::active_blocks (sink.rs:121-125)
        let active_local: BTreeMap<String, u64> = self
            .engine
            .blocks()
            .local()
            .active_blocks(wall_now)
            .into_iter()
            .collect();
        // Disk persisted blocks from blocks.json (sink.rs:50-54)
        let disk: PersistedBlocks = fs::read(self.engine.blocks().local().blocks_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // Coordinator in-memory remote blocks and external WAF blocks
        let remote_mem = self.engine.blocks().remote_blocks_snapshot();
        let remote_actual = self.remote.snapshot();

        let mut local_blocks = BTreeMap::new();
        let mut remote_blocks_mem = BTreeMap::new();
        let mut remote_blocks_actual = BTreeMap::new();
        let mut blocks_disk = BTreeMap::new();
        let mut minted_canary = BTreeMap::new();

        for (model_src, ip) in SOURCES {
            let l_exp = active_local.get(ip).copied().unwrap_or(0);
            let rm_exp = remote_mem.get(ip).copied().unwrap_or(0);
            let ra_exp = remote_actual.get(ip).copied().unwrap_or(0);
            let d_exp = disk
                .blocks
                .get(ip)
                .copied()
                .filter(|&e| e > wall_now)
                .unwrap_or(0);

            local_blocks.insert(model_src.to_string(), self.to_logical(l_exp));
            remote_blocks_mem.insert(model_src.to_string(), self.to_logical(rm_exp));
            remote_blocks_actual.insert(model_src.to_string(), self.to_logical(ra_exp));
            blocks_disk.insert(model_src.to_string(), self.to_logical(d_exp));

            // Observable canary binding via DecoySessionStore::resolve_canary_tag (store.rs:276-279)
            let cred_src = self.cred_src_for(ip);
            let bound = self.engine.store().resolve_canary_tag(&cred_src).as_deref() == Some(ip);
            minted_canary.insert(model_src.to_string(), bound);
        }

        // Bridge nonces observed from s3_bridge_nonces.log on disk (store.rs:140)
        let mut bridge_seen = BTreeSet::new();
        if let Ok(content) = fs::read_to_string(self.dir.path().join("s3_bridge_nonces.log")) {
            for line in content.lines() {
                if let Some(hex_key) = line.split_whitespace().next() {
                    for (model_tok, expected_hex) in BRIDGE_TOKENS {
                        if hex_key == expected_hex {
                            bridge_seen.insert(model_tok.to_string());
                        }
                    }
                }
            }
        }

        let beacon_nonces: BTreeSet<String> = self
            .observed_beacons
            .iter()
            .filter(|(_, exp)| **exp >= wall_now)
            .map(|(k, _)| k.clone())
            .collect();

        TrustModelState {
            now: self.logical_now,
            mode,
            edge_nonces,
            edge_active_window: self.edge_active_window.clone(),
            beacon_nonces,
            local_blocks,
            remote_blocks_mem,
            remote_blocks_actual,
            blocks_disk,
            minted_canary,
            bridge_seen,
            bridge_accepts: self.bridge_accepts.clone(),
            authz_returned_403_in_observe: self.authz_returned_403_in_observe,
            unbound_escalation: self.unbound_escalation,
        }
    }
}

fn is_tlc_horizon_refusal(state: &TrustModelState, refused: &str) -> bool {
    // ShieldTrustAndNonceFixed.cfg sets MaxTime = 2 purely to bound TLC's state graph
    // (ShieldTrustAndNonce.tla:104, 155, 217). Production time has no MaxTime = 2 cutoff.
    if refused == "Tick" {
        return state.now >= MAX_TIME;
    }
    if let Some(n) = refused
        .strip_prefix("AcceptEdgeNonce(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return state.edge_nonces.get(n).copied().unwrap_or(0) == 0 && state.now + 1 > MAX_TIME;
    }
    if let Some(s) = refused
        .strip_prefix("InstallBlock(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return state.mode == "enforce"
            && state.local_blocks.get(s).copied().unwrap_or(0) == 0
            && state.now + 1 > MAX_TIME;
    }
    false
}

fn refused_must_return_rejected(refused: &str) -> bool {
    refused.starts_with("AcceptEdgeNonce(") || refused.starts_with("BeaconFlood(")
}

async fn replay_prefix(steps: &[Step], count: usize) -> ShieldTrustAdapter {
    let mut adapter = ShieldTrustAdapter::new();
    for step in steps.iter().take(count) {
        adapter.apply(&step.action).await;
    }
    adapter
}

#[tokio::test]
async fn shield_trust_and_nonce_mbt_path_conformance() {
    let fixture: PathsFile =
        serde_json::from_str(FIXTURE_JSON).expect("parse shield_trust_paths.json");
    let mut total_steps = 0usize;
    let mut total_refused = 0usize;
    let mut horizon_skipped = 0usize;
    let mut covered_arrows = BTreeSet::new();
    let mut divergences: Vec<String> = Vec::new();

    for (pi, path) in fixture.paths.iter().enumerate() {
        for &a in &path.covers {
            covered_arrows.insert(a);
        }
        let mut adapter = ShieldTrustAdapter::new();
        let init_proj = adapter.project().await;
        if init_proj != path.init.state {
            divergences.push(format!(
                "path {pi} init: expected={:?} got={:?}",
                path.init.state, init_proj
            ));
        }
        for refused in &path.init.refused {
            if is_tlc_horizon_refusal(&path.init.state, refused) {
                horizon_skipped += 1;
                continue;
            }
            total_refused += 1;
            let before = adapter.project().await;
            let accepted = adapter.apply(refused).await;
            let after = adapter.project().await;
            if after != before || (refused_must_return_rejected(refused) && accepted) {
                divergences.push(format!(
                    "path {pi} init refused '{refused}': accepted={accepted} before={before:?} after={after:?}"
                ));
                adapter = ShieldTrustAdapter::new();
            }
        }

        for (si, step) in path.steps.iter().enumerate() {
            total_steps += 1;
            covered_arrows.insert(step.arrow);
            adapter.apply(&step.action).await;
            let got = adapter.project().await;
            if got != step.state {
                divergences.push(format!(
                    "path {pi} step {si} ({}): expected={:?} got={:?}",
                    step.action, step.state, got
                ));
            }
            for refused in &step.refused {
                if is_tlc_horizon_refusal(&step.state, refused) {
                    horizon_skipped += 1;
                    continue;
                }
                total_refused += 1;
                let before = adapter.project().await;
                let accepted = adapter.apply(refused).await;
                let after = adapter.project().await;
                if after != before || (refused_must_return_rejected(refused) && accepted) {
                    divergences.push(format!(
                        "path {pi} step {si} ({}) refused '{refused}': accepted={accepted} before={before:?} after={after:?}",
                        step.action
                    ));
                    adapter = replay_prefix(&path.steps, si + 1).await;
                }
            }
        }
    }
    let mut step_divs = 0usize;
    let mut ref_divs = 0usize;
    let mut cats: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in &divergences {
        if d.contains(" refused '") {
            ref_divs += 1;
            let key = d
                .split(" refused '")
                .nth(1)
                .and_then(|s| s.split('\'').next())
                .unwrap_or("?")
                .to_string();
            cats.entry(format!("refused:{key}"))
                .or_default()
                .push(d.clone());
        } else {
            step_divs += 1;
            let key = d
                .split('(')
                .nth(1)
                .and_then(|s| s.split(')').next())
                .unwrap_or("?")
                .to_string();
            cats.entry(format!("step:{key}"))
                .or_default()
                .push(d.clone());
        }
    }
    println!(
        "ShieldTrustAndNonce MBT summary: paths={}, steps={}, refused_checks={} (horizon_skipped={}), arrows={}/{}, divergences={} (step={}, refused={})",
        fixture.paths.len(),
        total_steps,
        total_refused,
        horizon_skipped,
        covered_arrows.len(),
        fixture.arrow_total,
        divergences.len(),
        step_divs,
        ref_divs,
    );
    for (cat, items) in &cats {
        println!(
            "  category {cat} (count={}): sample={}",
            items.len(),
            items[0]
        );
    }
    assert_eq!(
        covered_arrows.len(),
        fixture.arrow_total,
        "expected 100% arrow coverage"
    );
    assert!(
        divergences.is_empty(),
        "ShieldTrustAndNonce MBT found {} divergence(s); first: {}",
        divergences.len(),
        divergences[0]
    );
}

#[test]
fn fixture_pins_match_committed_spec_and_config() {
    use sha2::{Digest, Sha256};
    let pins: serde_json::Value =
        serde_json::from_str(FIXTURE_JSON).expect("parse shield_trust_paths.json");
    for (key, bytes) in [
        (
            "spec",
            &include_bytes!("../../../specs/ShieldTrustAndNonce.tla")[..],
        ),
        (
            "config",
            &include_bytes!("../../../specs/ShieldTrustAndNonceFixed.cfg")[..],
        ),
    ] {
        assert_eq!(
            pins[key]["sha256"].as_str(),
            Some(hex::encode(Sha256::digest(bytes)).as_str()),
            "specs/{} changed after tests/mbt/shield_trust_paths.json was generated; regenerate the paths",
            pins[key]["file"]
        );
    }
}
