//! Core `ShieldEngine` combining `ConfigManager`, `RouteClassifier`, `DecoySessionStore`,
//! `SensorAssets`, `DecoyMaze`, and `BlockCoordinator` (`specs/ShieldPolicy.tla`).

use crate::canary::CANARY_KEY_BYTES;
use crate::classifier::{RealRouteReason, RouteClassifier, RouteDecision};
use crate::config::{CompiledShieldConfig, ConfigError, ConfigManager, ShieldConfig, ShieldMode};
use crate::maze::DecoyMaze;
use crate::sink::{BlockCoordinator, SinkError};
use crate::store::{BudgetDecision, DecoySessionStore, ShieldEvent, SourceTrapState, now_secs};
use artexpot_proto::crypto::ct_eq_hash;
use artexpot_proto::state::{file_stamp, format_utc_rfc3339_now};
use artexpot_proto::trace::TraceRecorder;
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

static REQ_SEED: LazyLock<u32> = LazyLock::new(rand::random);
static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct ShieldReply {
    pub status: StatusCode,
    pub content_type: &'static str,
    pub body: String,
    pub request_id: String,
    pub decision: &'static str,
    pub retry_after_secs: Option<u64>,
    pub noindex: bool,
    pub pass_real: bool,
}

impl ShieldReply {
    fn new(
        status: StatusCode,
        content_type: &'static str,
        decision: &'static str,
        body: String,
        req_id: &str,
    ) -> Self {
        Self {
            status,
            content_type,
            body,
            request_id: req_id.to_string(),
            decision,
            retry_after_secs: None,
            noindex: true,
            pass_real: false,
        }
    }
    fn plain(status: StatusCode, decision: &'static str, body: String, req_id: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", decision, body, req_id)
    }
}

#[derive(Debug, Default)]
pub struct ShieldMetrics {
    pub req_pass_real: AtomicU64,
    pub req_watch_sensor: AtomicU64,
    pub req_watch_beacon: AtomicU64,
    pub req_observe_404: AtomicU64,
    pub req_decoy_200: AtomicU64,
    pub req_throttled_429: AtomicU64,
    pub req_blocked_403: AtomicU64,
    pub req_ext_authz_allow: AtomicU64,
    pub req_ext_authz_block: AtomicU64,
    pub config_reloads_ok: AtomicU64,
    pub config_reloads_rejected: AtomicU64,
    pub s3_canary_escalations: AtomicU64,
    pub edge_auth_rejected: AtomicU64,
}

impl ShieldMetrics {
    fn decision_counters(&self) -> [(&'static str, &AtomicU64); 9] {
        [
            ("pass-real", &self.req_pass_real),
            ("watch-sensor", &self.req_watch_sensor),
            ("watch-beacon", &self.req_watch_beacon),
            ("observe-404", &self.req_observe_404),
            ("decoy-200", &self.req_decoy_200),
            ("throttled-429", &self.req_throttled_429),
            ("blocked-403", &self.req_blocked_403),
            ("allow", &self.req_ext_authz_allow),
            ("block", &self.req_ext_authz_block),
        ]
    }
    pub fn record_decision(&self, decision: &str) {
        if let Some((_, c)) = self
            .decision_counters()
            .into_iter()
            .find(|(k, _)| *k == decision)
        {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn render_prometheus(
        &self,
        active_sessions: usize,
        active_blocks: usize,
        waf_healthy: bool,
    ) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP artexpot_shield_requests_total Total shield HTTP requests by decision.\n# TYPE artexpot_shield_requests_total counter\n");
        for (label, c) in self.decision_counters() {
            let _ = writeln!(
                out,
                "artexpot_shield_requests_total{{decision=\"{label}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "# HELP artexpot_shield_active_sessions Current active decoy session count.\n# TYPE artexpot_shield_active_sessions gauge\nartexpot_shield_active_sessions {active_sessions}\n\
             # HELP artexpot_shield_active_blocks Current active bounded block count.\n# TYPE artexpot_shield_active_blocks gauge\nartexpot_shield_active_blocks {active_blocks}\n\
             # HELP artexpot_shield_config_reloads_total Total shield.json reload attempts by result.\n# TYPE artexpot_shield_config_reloads_total counter\n\
             artexpot_shield_config_reloads_total{{result=\"ok\"}} {}\nartexpot_shield_config_reloads_total{{result=\"rejected\"}} {}\n\
             # HELP artexpot_shield_s3_canary_escalations_total Cross-protocol S3 canary escalations.\n# TYPE artexpot_shield_s3_canary_escalations_total counter\nartexpot_shield_s3_canary_escalations_total {}\n\
             # HELP artexpot_shield_waf_healthy Whether remote WAF sink is healthy (1=healthy, 0=degraded).\n# TYPE artexpot_shield_waf_healthy gauge\nartexpot_shield_waf_healthy {}\n\
             # HELP artexpot_shield_edge_auth_rejected_total Requests rejected by edge HMAC authentication.\n# TYPE artexpot_shield_edge_auth_rejected_total counter\nartexpot_shield_edge_auth_rejected_total {}",
            self.config_reloads_ok.load(Ordering::Relaxed),
            self.config_reloads_rejected.load(Ordering::Relaxed),
            self.s3_canary_escalations.load(Ordering::Relaxed),
            u8::from(waf_healthy),
            self.edge_auth_rejected.load(Ordering::Relaxed),
        );
        out
    }
}

#[derive(Clone, Copy)]
struct ReqCtx<'a> {
    cfg: &'a ShieldConfig,
    method: &'a str,
    path: &'a str,
    source: &'a str,
    req_id: &'a str,
}

pub struct ShieldEngine {
    config: Arc<ConfigManager>,
    store: Arc<DecoySessionStore>,
    blocks: Arc<BlockCoordinator>,
    canary_key: [u8; CANARY_KEY_BYTES],
    internal_token: Option<String>,
    metrics: Arc<ShieldMetrics>,
    policy_trace: Option<Arc<TraceRecorder>>,
}

impl fmt::Debug for ShieldEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShieldEngine")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("blocks", &self.blocks)
            .field("canary_key", &"[REDACTED]")
            .field(
                "internal_token",
                &self.internal_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("metrics", &self.metrics)
            .finish()
    }
}

impl ShieldEngine {
    pub fn new(
        config: Arc<ConfigManager>,
        store: Arc<DecoySessionStore>,
        blocks: Arc<BlockCoordinator>,
        canary_key: [u8; CANARY_KEY_BYTES],
    ) -> Self {
        blocks.set_mode(config.snapshot().config.mode);
        Self {
            config,
            store,
            blocks,
            canary_key,
            internal_token: None,
            metrics: Arc::new(ShieldMetrics::default()),
            policy_trace: None,
        }
    }
    pub fn with_internal_token(mut self, token: Option<String>) -> Self {
        self.internal_token = token.filter(|t| !t.trim().is_empty());
        self
    }
    pub fn with_policy_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.policy_trace = Some(trace);
        self
    }
    pub fn metrics(&self) -> &Arc<ShieldMetrics> {
        &self.metrics
    }
    pub fn has_internal_token(&self) -> bool {
        self.internal_token.is_some()
    }
    pub fn config_manager(&self) -> &Arc<ConfigManager> {
        &self.config
    }
    pub fn store(&self) -> &Arc<DecoySessionStore> {
        &self.store
    }
    pub fn blocks(&self) -> &Arc<BlockCoordinator> {
        &self.blocks
    }
    pub fn canary_key(&self) -> &[u8; CANARY_KEY_BYTES] {
        &self.canary_key
    }

    /// Constant-time verification without length oracle (`INV-SHIELD-10`).
    pub fn verify_internal_token(&self, bearer_token: Option<&str>) -> bool {
        matches!((&self.internal_token, bearer_token), (Some(e), Some(g)) if ct_eq_hash(g.as_bytes(), e.as_bytes()))
    }
    pub fn render_prometheus_metrics(&self) -> String {
        self.metrics.render_prometheus(
            self.store.session_count(),
            self.blocks.local().active_blocks(now_secs()).len(),
            self.blocks.waf_healthy(),
        )
    }

    pub fn sync_from_disk(&self) {
        if let Ok(pol) = self.store.sync_policy_from_disk() {
            self.config.set_mode(pol.mode);
            self.blocks.set_mode(pol.mode);
            self.blocks.set_paused_from_disk(pol.paused);
            if pol.paused {
                if !self.blocks.local().active_blocks(now_secs()).is_empty() {
                    let _ = self.blocks.local().clear_all_local();
                }
            } else {
                let _ = self.blocks.local().sync_from_disk(now_secs());
            }
        }
    }
    pub async fn sync_from_disk_async(self: &Arc<Self>) {
        if !self.store.policy_needs_sync() && !self.blocks.local().needs_sync() {
            return;
        }
        let eng = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || eng.sync_from_disk()).await;
    }

    pub fn set_mode(&self, mode: ShieldMode) -> Result<(), crate::store::StoreError> {
        self.store.set_mode(mode)?;
        let prev = self.config.set_mode(mode);
        self.blocks.set_mode(mode);
        if prev != mode
            && let Some(tr) = &self.policy_trace
        {
            tr.record_action(
                "SetMode",
                json!({ "mode": mode.as_str(), "lastOutcome": "none" }),
            );
        }
        Ok(())
    }

    fn apply_reloaded(&self, cfg_gen: u64) -> u64 {
        let snap = self.config.snapshot();
        self.store.apply_runtime_limits(
            snap.config.mode,
            snap.config.max_sessions,
            snap.config.rpm_budget,
        );
        self.blocks.set_mode(snap.config.mode);
        self.metrics
            .config_reloads_ok
            .fetch_add(1, Ordering::Relaxed);
        cfg_gen
    }
    pub fn reload_config_bytes(&self, bytes: &[u8]) -> Result<u64, ConfigError> {
        self.config
            .reload_from_bytes(bytes)
            .map(|g| self.apply_reloaded(g))
            .inspect_err(|_| {
                self.metrics
                    .config_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
            })
    }
    pub fn reload_config_file(&self, path: &Path) -> Result<u64, ConfigError> {
        let pol = self
            .store
            .sync_policy_from_disk()
            .unwrap_or_else(|_| self.store.policy_state());
        self.config
            .reload_from_file_with(path, |c| {
                c.apply_env_overrides()?;
                c.mode = pol.mode;
                Ok(())
            })
            .map(|g| {
                self.blocks.set_paused_from_disk(pol.paused);
                self.apply_reloaded(g)
            })
            .inspect_err(|_| {
                self.metrics
                    .config_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
            })
    }

    pub async fn unblock_source(&self, source: &str) -> Result<bool, SinkError> {
        let (had_block, had_session) = (
            self.blocks.unblock_source(source).await?,
            self.store.clear_session(source),
        );
        if (had_block || had_session)
            && let Some(tr) = &self.policy_trace
        {
            tr.record_action("UnblockSource", json!({ "sourceState": "clean", "decoyServed": false, "leadFollowed": false, "lastOutcome": "none" }));
        }
        Ok(had_block || had_session)
    }

    pub async fn record_s3_canary_hit_by_cred(&self, cred_src: &str) -> Result<bool, SinkError> {
        match self.store.resolve_canary_tag(cred_src) {
            Some(src) => self.record_s3_canary_hit(&src).await,
            None => Ok(false),
        }
    }

    pub async fn record_s3_canary_hit(&self, source: &str) -> Result<bool, SinkError> {
        let snap = self.config.snapshot();
        let cfg = &snap.config;
        if cfg.mode != ShieldMode::Enforce
            || self.blocks.is_paused()
            || !self
                .store
                .get_session(source)
                .is_some_and(|s| s.decoy_served)
        {
            return Ok(false);
        }
        self.store.mark_blocked(source);
        self.blocks.block_source(source, cfg.block_ttl_secs).await?;
        self.metrics
            .s3_canary_escalations
            .fetch_add(1, Ordering::Relaxed);
        if let Some(tr) = &self.policy_trace {
            tr.record_action("FollowDecoyLead", json!({ "sourceState": "blocked", "leadFollowed": true, "lastOutcome": "blocked_403" }));
        }
        let req_id = next_request_id();
        self.log_event(
            ReqCtx {
                cfg,
                method: "S3",
                path: "/s3-canary",
                source,
                req_id: &req_id,
            },
            "s3_canary_lead",
            "blocked_403",
            403,
            Some("cross-protocol s3 canary key reuse".into()),
        );
        Ok(true)
    }

    pub async fn handle_request(
        &self,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
        source: &str,
        body: &[u8],
    ) -> ShieldReply {
        let reply = self
            .handle_request_inner(method, raw_path, headers, source, body)
            .await;
        self.metrics.record_decision(reply.decision);
        reply
    }

    fn log_event(
        &self,
        c: ReqCtx<'_>,
        route: &str,
        action: &str,
        status: u16,
        detail: Option<String>,
    ) {
        let _ = self.store.append_event(&ShieldEvent {
            ts: format_utc_rfc3339_now(),
            request_id: c.req_id.to_string(),
            source: c.source.to_string(),
            method: c.method.to_string(),
            path: c.path.to_string(),
            route: route.to_string(),
            action: action.to_string(),
            mode: c.cfg.mode,
            status,
            detail,
        });
    }
    fn trace_probe_decoy(&self, state: SourceTrapState) {
        if let Some(tr) = &self.policy_trace {
            tr.record_action("ProbeDecoyPath", json!({ "sourceState": state.as_str(), "decoyServed": true, "lastOutcome": "decoy_200", "originSecretLeaked": false }));
        }
    }
    fn observe_reply(&self, c: ReqCtx<'_>, trace_action: &str, route: &str) -> ShieldReply {
        if let Some(tr) = &self.policy_trace {
            tr.record_action(
                trace_action,
                json!({ "lastOutcome": "observe_404", "observeActed": false }),
            );
        }
        self.log_event(c, route, "observe_404", 404, None);
        ShieldReply::plain(
            StatusCode::NOT_FOUND,
            "observe-404",
            "Not Found\n".into(),
            c.req_id,
        )
    }
    fn throttled_reply(&self, c: ReqCtx<'_>, route: &str, retry_after_secs: u64) -> ShieldReply {
        self.log_event(
            c,
            route,
            "throttled_429",
            429,
            Some(format!("retry_after={retry_after_secs}")),
        );
        let mut r = ShieldReply::plain(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled-429",
            "Too Many Requests\n".into(),
            c.req_id,
        );
        r.retry_after_secs = Some(retry_after_secs);
        r
    }
    async fn blocked_reply(&self, c: ReqCtx<'_>, reason: &str) -> ShieldReply {
        let delay = self.blocks.local().tarpit_delay_ms();
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.log_event(
            c,
            reason,
            "blocked_403",
            403,
            Some(format!("ttl_secs={}", c.cfg.block_ttl_secs)),
        );
        ShieldReply::plain(
            StatusCode::FORBIDDEN,
            "blocked-403",
            format!("Forbidden (request_id={})\n", c.req_id),
            c.req_id,
        )
    }

    async fn handle_request_inner(
        &self,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
        source: &str,
        body: &[u8],
    ) -> ShieldReply {
        let (snap, req_id) = (self.config.snapshot(), next_request_id());
        let cfg = &snap.config;
        let ctx = |path| ReqCtx {
            cfg,
            method: method.as_str(),
            path,
            source,
            req_id: &req_id,
        };
        match RouteClassifier::classify_compiled(&snap, method, raw_path, headers) {
            RouteDecision::PassReal(reason) => {
                if let Some(tr) = &self.policy_trace {
                    tr.record_action(
                        "RequestRealRoute",
                        json!({ "lastOutcome": "pass_real", "realRouteDiverted": false }),
                    );
                }
                let detail = match reason {
                    RealRouteReason::VerifiedBot => "verified_bot",
                    RealRouteReason::WellKnown => "well_known",
                    RealRouteReason::WriteOrNonRead => "write_or_non_read",
                    RealRouteReason::InvalidOrTraversalPath => "invalid_or_traversal",
                    RealRouteReason::PublicRoute => "public_route",
                };
                ShieldReply {
                    status: StatusCode::OK,
                    content_type: "application/json; charset=utf-8",
                    body: format!("{{\"decision\":\"pass-real\",\"reason\":\"{detail}\"}}\n"),
                    request_id: req_id,
                    decision: "pass-real",
                    retry_after_secs: None,
                    noindex: false,
                    pass_real: true,
                }
            }
            RouteDecision::WatchSensor => ShieldReply::new(
                StatusCode::OK,
                "application/javascript; charset=utf-8",
                "watch-sensor",
                snap.sensor_assets.js_body.clone(),
                &req_id,
            ),
            RouteDecision::WatchBeacon => {
                let c = ctx(raw_path);
                if let BudgetDecision::Throttled { retry_after_secs } =
                    self.store.consume_budget(source, now_secs())
                {
                    return self.throttled_reply(c, "watch_beacon", retry_after_secs);
                }
                let ok = headers
                    .get("x-shield-nonce")
                    .and_then(|v| v.to_str().ok())
                    .is_none_or(|n| self.store.check_and_record_beacon_nonce(n));
                self.log_event(
                    c,
                    "watch_beacon",
                    if ok {
                        "beacon_recorded"
                    } else {
                        "beacon_replay_ignored"
                    },
                    204,
                    Some(format!("bytes={}", body.len())),
                );
                ShieldReply::plain(
                    StatusCode::NO_CONTENT,
                    "watch-beacon",
                    String::new(),
                    &req_id,
                )
            }
            RouteDecision::HoneySourceMap => {
                self.handle_lead_or_map(&snap, ctx(raw_path), true).await
            }
            RouteDecision::JourneyLead { subpath } => {
                self.handle_lead_or_map(&snap, ctx(&subpath), false).await
            }
            RouteDecision::DecoyProbe { canonical_path } => {
                self.handle_decoy_probe(ctx(&canonical_path)).await
            }
        }
    }

    async fn handle_decoy_probe(&self, c: ReqCtx<'_>) -> ShieldReply {
        if c.cfg.mode == ShieldMode::Observe || self.blocks.is_paused() {
            return self.observe_reply(c, "ProbeDecoyPath", "decoy_probe");
        }
        if self.blocks.check_source_fail_open(c.source) {
            if let Some(tr) = &self.policy_trace {
                tr.record_action(
                    "ProbeDecoyPath",
                    json!({ "sourceState": "blocked", "lastOutcome": "blocked_403" }),
                );
            }
            return self.blocked_reply(c, "active_block").await;
        }
        if let BudgetDecision::Throttled { retry_after_secs } =
            self.store.consume_budget(c.source, now_secs())
        {
            return self.throttled_reply(c, "decoy_probe", retry_after_secs);
        }
        let sess = self.store.admit_trapped_session_kind(c.source, true);
        let decoy = DecoyMaze::render_probe(c.cfg, &self.canary_key, c.source, c.path);
        if let Some(tag) = &decoy.minted_s3_tag {
            self.store.record_canary_tag(tag, c.source);
        }
        self.trace_probe_decoy(sess.state);
        self.log_event(
            c,
            "decoy_probe",
            "decoy_200",
            200,
            Some(format!(
                "lead={} s3_canary={}",
                decoy.journey_lead,
                decoy.minted_s3_key.is_some()
            )),
        );
        ShieldReply::new(
            StatusCode::OK,
            decoy.content_type,
            "decoy-200",
            decoy.body,
            c.req_id,
        )
    }

    async fn handle_lead_or_map(
        &self,
        snap: &CompiledShieldConfig,
        c: ReqCtx<'_>,
        is_map: bool,
    ) -> ShieldReply {
        let route = if is_map {
            "honey_source_map"
        } else {
            "journey_lead"
        };
        if c.cfg.mode == ShieldMode::Observe || self.blocks.is_paused() {
            return self.observe_reply(c, "FollowDecoyLead", route);
        }
        if self.blocks.check_source_fail_open(c.source) {
            return self.blocked_reply(c, "active_block").await;
        }
        self.store.reset_expired_block(c.source);
        if let BudgetDecision::Throttled { retry_after_secs } =
            self.store.consume_budget(c.source, now_secs())
        {
            return self.throttled_reply(c, route, retry_after_secs);
        }
        // TrapRequiresDecoyLead: watch.js.map alone never escalates without a prior decoy probe.
        if self.store.get_session(c.source).is_some_and(|s| {
            s.decoy_served && s.state != SourceTrapState::Clean && (!is_map || s.probed_decoy)
        }) {
            self.store.mark_blocked(c.source);
            let _ = self
                .blocks
                .block_source(c.source, c.cfg.block_ttl_secs)
                .await;
            if let Some(tr) = &self.policy_trace {
                tr.record_action("FollowDecoyLead", json!({ "sourceState": "blocked", "leadFollowed": true, "lastOutcome": "blocked_403" }));
            }
            return self.blocked_reply(c, route).await;
        }
        let sess = self.store.admit_trapped_session_kind(c.source, false);
        let (ct, body) = if is_map {
            (
                "application/json; charset=utf-8",
                snap.sensor_assets.map_body.clone(),
            )
        } else {
            let d = DecoyMaze::render_journey(c.cfg, c.source, c.path);
            (d.content_type, d.body)
        };
        self.trace_probe_decoy(sess.state);
        self.log_event(
            c,
            route,
            "decoy_200",
            200,
            Some("initial trap lead served".into()),
        );
        ShieldReply::new(StatusCode::OK, ct, "decoy-200", body, c.req_id)
    }
}

pub fn next_request_id() -> String {
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "shd-{:08x}{:08x}",
        *REQ_SEED ^ ((seq >> 32) as u32),
        seq as u32
    )
}

pub fn spawn_config_watcher(
    engine: Arc<ShieldEngine>,
    config_path: PathBuf,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let mut last_stamp = file_stamp(&config_path);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll_interval);
        interval.tick().await;
        loop {
            interval.tick().await;
            let cur = file_stamp(&config_path);
            if cur.is_some() && cur != last_stamp {
                last_stamp = cur;
                match engine.reload_config_file(&config_path) {
                    Ok(g) => eprintln!(
                        "artexpot-shield hot-reloaded {} (config_gen={g})",
                        config_path.display()
                    ),
                    Err(e) => eprintln!(
                        "artexpot-shield rejected config reload {}: {e}",
                        config_path.display()
                    ),
                }
            }
        }
    })
}

#[cfg(unix)]
pub fn spawn_sighup_reloader(
    engine: Arc<ShieldEngine>,
    config_path: PathBuf,
) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sig = signal(SignalKind::hangup()).ok()?;
    Some(tokio::spawn(async move {
        while sig.recv().await.is_some() {
            match engine.reload_config_file(&config_path) {
                Ok(g) => eprintln!(
                    "artexpot-shield SIGHUP reloaded {} (config_gen={g})",
                    config_path.display()
                ),
                Err(e) => eprintln!(
                    "artexpot-shield SIGHUP rejected {}: {e}",
                    config_path.display()
                ),
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_canary_key;
    use crate::sink::LocalBlockSink;
    use tempfile::tempdir;

    fn make_engine(dir: &Path, cfg: ShieldConfig) -> Arc<ShieldEngine> {
        let cm = Arc::new(ConfigManager::new(cfg.clone()).unwrap());
        let store =
            Arc::new(DecoySessionStore::load(dir, cfg.max_sessions, cfg.rpm_budget).unwrap());
        let local = Arc::new(LocalBlockSink::load(dir, 0).unwrap());
        let coord = Arc::new(BlockCoordinator::new(dir, local, None, 30));
        Arc::new(ShieldEngine::new(cm, store, coord, generate_canary_key()))
    }

    #[tokio::test]
    async fn observe_never_acts_and_enforce_requires_two_step_decoy_lead() {
        let dir = tempdir().unwrap();
        let engine = make_engine(dir.path(), ShieldConfig::default());
        let hdrs = HeaderMap::new();
        let r1 = engine
            .handle_request(&Method::GET, "/.env", &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r1.status, StatusCode::NOT_FOUND);
        assert!(r1.noindex && engine.store().get_session("203.0.113.9").is_none());

        engine.set_mode(ShieldMode::Enforce).unwrap();
        let r2 = engine
            .handle_request(&Method::GET, "/.env", &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r2.status, StatusCode::OK);
        assert!(
            r2.request_id.starts_with("shd-")
                && r2.body.contains("AWS_ACCESS_KEY_ID=")
                && r2.body.contains("/__shield/j/")
        );
        assert!(!engine.blocks().check_source_fail_open("203.0.113.9"));

        let lead = r2
            .body
            .lines()
            .find(|l| l.starts_with("INTERNAL_SNAPSHOT_URL="))
            .unwrap()
            .trim_start_matches("INTERNAL_SNAPSHOT_URL=");
        let r3 = engine
            .handle_request(&Method::GET, lead, &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r3.status, StatusCode::FORBIDDEN);
        assert!(r3.noindex && engine.blocks().check_source_fail_open("203.0.113.9"));
        assert!(
            engine.unblock_source("203.0.113.9").await.unwrap()
                && !engine.blocks().check_source_fail_open("203.0.113.9")
        );
    }

    #[tokio::test]
    async fn watch_map_alone_never_blocks_and_expired_block_returns_to_trapped() {
        let dir = tempdir().unwrap();
        let engine = make_engine(dir.path(), ShieldConfig::default());
        engine.set_mode(ShieldMode::Enforce).unwrap();
        let hdrs = HeaderMap::new();
        for _ in 0..3 {
            assert_eq!(
                engine
                    .handle_request(
                        &Method::GET,
                        "/__shield/watch.js.map",
                        &hdrs,
                        "198.51.100.20",
                        b""
                    )
                    .await
                    .status,
                StatusCode::OK
            );
        }
        assert!(!engine.blocks().check_source_fail_open("198.51.100.20"));
        assert_eq!(
            engine
                .handle_request(
                    &Method::GET,
                    "/__shield/j/internal/config-manifest.json",
                    &hdrs,
                    "198.51.100.20",
                    b""
                )
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        engine
            .blocks()
            .local()
            .unblock_local(&["198.51.100.20".into()])
            .unwrap();
        assert_eq!(
            engine
                .handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.20", b"")
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(
            engine.store().get_session("198.51.100.20").unwrap().state,
            SourceTrapState::Trapped
        );
    }

    #[tokio::test]
    async fn watch_beacon_consumes_rpm_budget_and_hot_reload_propagates_limits() {
        let dir = tempdir().unwrap();
        let engine = make_engine(
            dir.path(),
            ShieldConfig {
                rpm_budget: 30,
                max_sessions: 4,
                ..Default::default()
            },
        );
        engine.set_mode(ShieldMode::Enforce).unwrap();
        let hdrs = HeaderMap::new();
        for _ in 0..30 {
            assert_eq!(
                engine
                    .handle_request(
                        &Method::POST,
                        "/__shield/beacon",
                        &hdrs,
                        "203.0.113.33",
                        b"{}"
                    )
                    .await
                    .status,
                StatusCode::NO_CONTENT
            );
        }
        assert_eq!(
            engine
                .handle_request(
                    &Method::POST,
                    "/__shield/beacon",
                    &hdrs,
                    "203.0.113.33",
                    b"{}"
                )
                .await
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
        let updated = ShieldConfig {
            mode: ShieldMode::Enforce,
            rpm_budget: 35,
            max_sessions: 2,
            ..Default::default()
        };
        engine
            .reload_config_bytes(&serde_json::to_vec(&updated).unwrap())
            .unwrap();
        assert_eq!(
            engine
                .handle_request(
                    &Method::POST,
                    "/__shield/beacon",
                    &hdrs,
                    "203.0.113.33",
                    b"{}"
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
    }

    #[test]
    fn verify_internal_token_handles_mismatched_lengths_and_none_inv_shield_10() {
        let dir = tempdir().unwrap();
        let cm = Arc::new(ConfigManager::new(ShieldConfig::default()).unwrap());
        let store = Arc::new(DecoySessionStore::load(dir.path(), 8, 60).unwrap());
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let coord = Arc::new(BlockCoordinator::new(dir.path(), local, None, 30));
        let eng = ShieldEngine::new(cm, store, coord, generate_canary_key())
            .with_internal_token(Some("secret-token-value".into()));
        assert!(eng.verify_internal_token(Some("secret-token-value")));
        for bad in [
            Some(""),
            Some("secret"),
            Some("secret-token-value-extra"),
            None,
        ] {
            assert!(!eng.verify_internal_token(bad));
        }
    }

    #[tokio::test]
    async fn live_config_watcher_reloads_valid_preserves_policy_mode_and_rejects_invalid() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("shield.json");
        let initial = ShieldConfig::default();
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();
        let engine = make_engine(dir.path(), initial);
        engine.store().set_mode_off().unwrap();
        engine.sync_from_disk();
        assert_eq!(
            engine.config_manager().current().0.mode,
            ShieldMode::Observe
        );
        assert!(engine.blocks().is_paused());

        let watcher = spawn_config_watcher(
            Arc::clone(&engine),
            cfg_path.clone(),
            Duration::from_millis(50),
        );
        let mut updated = ShieldConfig {
            mode: ShieldMode::Enforce,
            ..Default::default()
        };
        updated.probe_paths.push("/admin-canary-v2".into());
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&updated).unwrap()).unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        let (cur_cfg, cur_gen) = engine.config_manager().current();
        assert!(
            cur_gen >= 2
                && cur_cfg
                    .probe_paths
                    .contains(&"/admin-canary-v2".to_string())
                && cur_cfg.mode == ShieldMode::Observe
                && engine.blocks().is_paused()
        );
        assert_eq!(
            engine.metrics().config_reloads_ok.load(Ordering::Relaxed),
            1
        );

        std::fs::write(&cfg_path, b"{ invalid json !!!").unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        let (after_bad, after_bad_gen) = engine.config_manager().current();
        assert_eq!(after_bad_gen, cur_gen);
        assert!(
            after_bad
                .probe_paths
                .contains(&"/admin-canary-v2".to_string())
        );
        assert_eq!(
            engine
                .metrics()
                .config_reloads_rejected
                .load(Ordering::Relaxed),
            1
        );
        watcher.abort();
    }
}
