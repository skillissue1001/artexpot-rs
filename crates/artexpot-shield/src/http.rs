//! Axum HTTP routers for `artexpot-shield` (single-listener and dual-listener topologies).

use crate::canary::{verify_edge_signature, verify_s3_bridge_request};
use crate::config::ShieldMode;
use crate::engine::{ShieldEngine, ShieldReply, next_request_id};
use crate::store::now_secs;
use artexpot_proto::state::ip_in_cidrs;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Clone)]
struct RouterState {
    engine: Arc<ShieldEngine>,
    dedicated_internal: bool,
}

pub fn router(engine: Arc<ShieldEngine>) -> Router {
    Router::new()
        .route("/internal/shield/check", get(handle_ext_authz_check))
        .route("/internal/shield/status", get(handle_status))
        .route("/internal/shield/s3-canary-hit", post(handle_s3_canary_hit))
        .route("/metrics", get(handle_metrics))
        .fallback(handle_shield_request)
        .with_state(RouterState {
            engine,
            dedicated_internal: false,
        })
}

async fn edge_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [("x-robots-tag", "noindex, nofollow")],
        "Not Found\n",
    )
        .into_response()
}

pub fn edge_router(engine: Arc<ShieldEngine>) -> Router {
    Router::new()
        .route("/internal/shield/check", get(handle_ext_authz_check))
        .route("/internal/shield/status", any(edge_not_found))
        .route("/internal/shield/s3-canary-hit", any(edge_not_found))
        .route("/metrics", any(edge_not_found))
        .fallback(handle_shield_request)
        .with_state(RouterState {
            engine,
            dedicated_internal: false,
        })
}

pub fn internal_router(engine: Arc<ShieldEngine>) -> Router {
    Router::new()
        .route("/internal/shield/status", get(handle_status))
        .route("/internal/shield/s3-canary-hit", post(handle_s3_canary_hit))
        .route("/metrics", get(handle_metrics))
        .with_state(RouterState {
            engine,
            dedicated_internal: true,
        })
}

fn hdr<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k)?.to_str().ok()
}
fn norm_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}
fn parse_norm_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok().map(norm_ip)
}
fn peer_ip(req: &Request<Body>) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| norm_ip(ci.0.ip()))
}
fn bearer_token(h: &HeaderMap) -> Option<&str> {
    let (scheme, tok) = hdr(h, "authorization")?.trim().split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !tok.trim().is_empty()).then_some(tok.trim())
}
fn admin_ok(state: &RouterState, req: &Request<Body>) -> bool {
    if state.engine.has_internal_token() {
        state
            .engine
            .verify_internal_token(bearer_token(req.headers()))
    } else {
        state.dedicated_internal || peer_ip(req).is_some_and(|ip| ip.is_loopback())
    }
}
fn unauth_admin() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Bearer")],
        "Unauthorized\n",
    )
        .into_response()
}

/// Walk `X-Forwarded-For` right-to-left skipping `trusted_nets`, accepting only valid `IpAddr` (`INV-SHIELD-01`).
fn header_client_ip(headers: &HeaderMap, trusted_nets: &[IpNet]) -> Option<String> {
    if let Some(xff) = hdr(headers, "x-forwarded-for") {
        let mut fallback = None;
        for raw in xff.rsplit(',').filter(|s| !s.trim().is_empty()) {
            let Some(ip) = parse_norm_ip(raw) else {
                break;
            };
            if !ip_in_cidrs(ip, trusted_nets) {
                return Some(ip.to_string());
            }
            fallback.get_or_insert(ip);
        }
        if let Some(ip) = fallback {
            return Some(ip.to_string());
        }
    }
    hdr(headers, "x-real-ip")
        .and_then(parse_norm_ip)
        .map(|ip| ip.to_string())
}

enum EdgeContext {
    Resolved {
        source: String,
        raw_path: String,
        headers: HeaderMap,
    },
    Rejected,
}

fn strip_untrusted(headers: &HeaderMap, bot_hdr: Option<&str>) -> HeaderMap {
    let mut clean = headers.clone();
    for h in [
        "x-forwarded-for",
        "x-real-ip",
        "x-shield-original-uri",
        "x-shield-verified-bot",
    ] {
        clean.remove(h);
    }
    if let Some(h) = bot_hdr {
        clean.remove(h);
    }
    clean
}

fn resolve_edge_context(
    engine: &ShieldEngine,
    method: &Method,
    uri_path: &str,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    is_authz: bool,
) -> EdgeContext {
    let snap = engine.config_manager().snapshot();
    let cfg = &snap.config;
    let peer_str = peer
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .to_string();
    let cand_ip = header_client_ip(headers, &snap.trusted_nets).unwrap_or_else(|| peer_str.clone());
    let cand_path = if is_authz {
        uri_path.to_string()
    } else {
        hdr(headers, "x-shield-original-uri")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(uri_path)
            .to_string()
    };
    let untrusted = || EdgeContext::Resolved {
        source: peer_str.clone(),
        raw_path: uri_path.to_string(),
        headers: strip_untrusted(headers, cfg.verified_bot_header.as_deref()),
    };

    if let Some(secret) = cfg.edge_secret.as_deref().filter(|s| !s.is_empty())
        && (headers.contains_key("x-shield-edge-sig") || headers.contains_key("x-shield-edge-ts"))
    {
        if let Some(nonce) = verify_edge_signature(
            secret.as_bytes(),
            hdr(headers, "x-shield-edge-ts"),
            hdr(headers, "x-shield-nonce"),
            hdr(headers, "x-shield-edge-sig"),
            method.as_str(),
            &cand_path,
            &cand_ip,
            snap.is_verified_bot(headers),
            now_secs() as i64,
        ) && engine
            .store()
            .check_and_record_nonce(&format!("edge:{nonce}"))
            .unwrap_or(false)
        {
            let mut clean = headers.clone();
            clean.remove("x-shield-nonce");
            return EdgeContext::Resolved {
                source: cand_ip,
                raw_path: cand_path,
                headers: clean,
            };
        }
        engine
            .metrics()
            .edge_auth_rejected
            .fetch_add(1, Ordering::Relaxed);
        return if cfg.require_edge_auth {
            EdgeContext::Rejected
        } else {
            untrusted()
        };
    }
    if cfg.require_edge_auth {
        engine
            .metrics()
            .edge_auth_rejected
            .fetch_add(1, Ordering::Relaxed);
        return EdgeContext::Rejected;
    }
    if peer.is_some_and(|ip| snap.is_trusted_proxy(ip)) {
        return EdgeContext::Resolved {
            source: cand_ip,
            raw_path: cand_path,
            headers: headers.clone(),
        };
    }
    untrusted()
}

async fn handle_ext_authz_check(State(state): State<RouterState>, req: Request<Body>) -> Response {
    let engine = &state.engine;
    engine.sync_from_disk_async().await;
    let source = match resolve_edge_context(
        engine,
        req.method(),
        req.uri().path(),
        req.headers(),
        peer_ip(&req),
        true,
    ) {
        EdgeContext::Resolved { source, .. } => source,
        EdgeContext::Rejected => {
            return (
                StatusCode::UNAUTHORIZED,
                [("x-shield-decision", "edge-auth-rejected")],
                "Unauthorized\n",
            )
                .into_response();
        }
    };
    let req_id = next_request_id();
    let blocked = engine.config_manager().snapshot().config.mode != ShieldMode::Observe
        && !engine.blocks().is_paused()
        && engine.blocks().check_source_fail_open(&source);
    let (status, decision, body) = if blocked {
        (
            StatusCode::FORBIDDEN,
            "block",
            format!("Forbidden (request_id={req_id})\n"),
        )
    } else {
        (StatusCode::OK, "allow", "ok\n".into())
    };
    engine.metrics().record_decision(decision);
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert("x-shield-decision", HeaderValue::from_static(decision));
    if let Ok(v) = HeaderValue::from_str(&req_id) {
        h.insert("x-request-id", v);
    }
    if blocked {
        h.insert(
            "x-robots-tag",
            HeaderValue::from_static("noindex, nofollow"),
        );
    }
    resp
}

async fn handle_status(State(state): State<RouterState>, req: Request<Body>) -> Response {
    if !admin_ok(&state, &req) {
        return unauth_admin();
    }
    let engine = &state.engine;
    engine.sync_from_disk_async().await;
    let (snap, pol) = (
        engine.config_manager().snapshot(),
        engine.store().policy_state(),
    );
    let cfg = &snap.config;
    let payload = json!({
        "mode": pol.mode.as_str(), "paused": pol.paused || engine.blocks().is_paused(), "policy_gen": pol.policy_gen,
        "config_gen": snap.generation, "sink": engine.blocks().sink_name(), "waf_healthy": engine.blocks().waf_healthy(),
        "active_sessions": engine.store().session_count(), "active_blocks": engine.blocks().local().active_blocks(now_secs()).len(),
        "probe_mode": cfg.probe_mode, "probe_paths": cfg.probe_paths.len(), "journey_prefix": cfg.journey_prefix,
        "block_ttl_secs": cfg.block_ttl_secs, "rpm_budget": cfg.rpm_budget,
        "require_edge_auth": cfg.require_edge_auth, "trusted_proxies": cfg.trusted_proxies,
    });
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
    )
        .into_response()
}

async fn handle_metrics(State(state): State<RouterState>, req: Request<Body>) -> Response {
    if !admin_ok(&state, &req) {
        return unauth_admin();
    }
    state.engine.sync_from_disk_async().await;
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.engine.render_prometheus_metrics(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct S3CanaryHitReq {
    #[serde(default)]
    cred_src: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

async fn handle_s3_canary_hit(
    State(state): State<RouterState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (engine, now) = (&state.engine, now_secs() as i64);
    let (ts_hdr, sig_hdr) = (
        hdr(&headers, "x-shield-s3-timestamp"),
        hdr(&headers, "x-shield-s3-signature"),
    );
    if !verify_s3_bridge_request(engine.canary_key(), ts_hdr, sig_hdr, &body, now) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized\n").into_response();
    }
    let Some(ts) = ts_hdr.and_then(|s| s.trim().parse::<i64>().ok()) else {
        return (StatusCode::UNAUTHORIZED, "Unauthorized\n").into_response();
    };
    let Ok(req) = serde_json::from_slice::<S3CanaryHitReq>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json\n").into_response();
    };
    if req.nonce.as_deref().is_none_or(|n| {
        !engine
            .store()
            .check_and_record_bridge_nonce(n, ts.saturating_add(120), now)
            .unwrap_or(false)
    }) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized\n").into_response();
    }
    engine.sync_from_disk_async().await;
    let escalated = match req.cred_src.as_deref() {
        Some(c) => engine
            .record_s3_canary_hit_by_cred(c)
            .await
            .unwrap_or(false),
        None => false,
    };
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        format!("{{\"escalated\":{escalated}}}\n"),
    )
        .into_response()
}

async fn handle_shield_request(State(state): State<RouterState>, req: Request<Body>) -> Response {
    let engine = &state.engine;
    engine.sync_from_disk_async().await;
    let (method, uri) = (req.method().clone(), req.uri().clone());
    let (source, raw_path, headers) = match resolve_edge_context(
        engine,
        &method,
        uri.path(),
        req.headers(),
        peer_ip(&req),
        false,
    ) {
        EdgeContext::Resolved {
            source,
            raw_path,
            headers,
        } => (source, raw_path, headers),
        EdgeContext::Rejected => {
            return (
                StatusCode::NOT_FOUND,
                [
                    ("content-type", "text/plain; charset=utf-8"),
                    ("x-robots-tag", "noindex, nofollow"),
                    ("x-shield-decision", "edge-auth-rejected"),
                ],
                "Not Found\n",
            )
                .into_response();
        }
    };
    let body = axum::body::to_bytes(req.into_body(), 16 * 1024)
        .await
        .unwrap_or_default();
    into_http_response(
        engine
            .handle_request(&method, &raw_path, &headers, &source, &body)
            .await,
    )
}

fn into_http_response(reply: ShieldReply) -> Response {
    let mut resp = (reply.status, reply.body).into_response();
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static(reply.content_type));
    h.insert(
        "x-shield-decision",
        HeaderValue::from_static(reply.decision),
    );
    if let Ok(v) = HeaderValue::from_str(&reply.request_id) {
        h.insert("x-request-id", v);
    }
    if reply.noindex {
        h.insert(
            "x-robots-tag",
            HeaderValue::from_static("noindex, nofollow"),
        );
    }
    if let Some(secs) = reply.retry_after_secs
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        h.insert("retry-after", v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{
        generate_canary_key, sign_edge_request, sign_s3_bridge_request, verify_s3_canary_key,
    };
    use crate::config::{ConfigManager, ShieldConfig, ShieldMode};
    use crate::sink::{BlockCoordinator, LocalBlockSink};
    use crate::store::DecoySessionStore;
    use tempfile::tempdir;
    use tower::ServiceExt;

    fn test_engine(
        cfg: ShieldConfig,
        internal_token: Option<String>,
    ) -> (tempfile::TempDir, Arc<ShieldEngine>) {
        let dir = tempdir().unwrap();
        let cm = Arc::new(ConfigManager::new(cfg.clone()).unwrap());
        let store = Arc::new(
            DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap(),
        );
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let blocks = Arc::new(BlockCoordinator::new(dir.path(), local, None, 30));
        (
            dir,
            Arc::new(
                ShieldEngine::new(cm, store, blocks, generate_canary_key())
                    .with_internal_token(internal_token),
            ),
        )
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
        let mut req = builder.body(Body::from(body)).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        req
    }

    #[tokio::test]
    async fn internal_status_and_metrics_enforce_loopback_ipv4_mapped_and_bearer_token() {
        let (_d1, eng_no_tok) = test_engine(ShieldConfig::default(), None);
        let app = router(Arc::clone(&eng_no_tok));
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/internal/shield/status",
                    "198.51.100.10:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/metrics",
                    "198.51.100.10:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/internal/shield/status",
                    "127.0.0.1:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/internal/shield/status",
                    "[::ffff:127.0.0.1]:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let m_lo = app
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "127.0.0.1:4444",
                &[],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(m_lo.status(), StatusCode::OK);
        let metrics_text = String::from_utf8(
            axum::body::to_bytes(m_lo.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        for expected in [
            "artexpot_shield_requests_total",
            "artexpot_shield_active_sessions",
            "artexpot_shield_active_blocks",
            "artexpot_shield_config_reloads_total",
            "artexpot_shield_s3_canary_escalations_total",
            "artexpot_shield_waf_healthy",
            "artexpot_shield_edge_auth_rejected_total",
        ] {
            assert!(metrics_text.contains(expected), "missing metric {expected}");
        }

        let (_d2, eng_tok) = test_engine(ShieldConfig::default(), Some("super-secret-tok".into()));
        let app_tok = router(eng_tok);
        assert_eq!(
            app_tok
                .clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/metrics",
                    "127.0.0.1:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app_tok
                .clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/metrics",
                    "127.0.0.1:4444",
                    &[("authorization", "Bearer wrong-tok")],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app_tok
                .oneshot(req_with_peer(
                    Method::GET,
                    "/metrics",
                    "198.51.100.10:4444",
                    &[("authorization", "Bearer super-secret-tok")],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn edge_router_never_exposes_internal_admin_or_s3_bridge() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        let (edge, internal) = (
            edge_router(Arc::clone(&eng)),
            internal_router(Arc::clone(&eng)),
        );
        for (method, path) in [
            (Method::GET, "/internal/shield/status"),
            (Method::GET, "/metrics"),
            (Method::POST, "/internal/shield/s3-canary-hit"),
        ] {
            assert_eq!(
                edge.clone()
                    .oneshot(req_with_peer(method, path, "127.0.0.1:4444", &[], vec![]))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            internal
                .oneshot(req_with_peer(
                    Method::GET,
                    "/metrics",
                    "10.0.0.5:4444",
                    &[],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn s3_canary_hit_requires_hmac_nonce_replay_and_binds_cred_src_inv_shield_04() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));

        let probe = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.8")],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);
        let probe_text = String::from_utf8(
            axum::body::to_bytes(probe.into_body(), 8192)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let cred_src = verify_s3_canary_key(
            eng.canary_key(),
            probe_text
                .lines()
                .find_map(|l| l.strip_prefix("AWS_ACCESS_KEY_ID="))
                .unwrap()
                .trim(),
        )
        .unwrap();

        let body = format!("{{\"source\":\"127.0.0.1\",\"cred_src\":\"{cred_src}\",\"nonce\":\"0123456789abcdef0123456789abcdef\"}}").into_bytes();
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::POST,
                    "/internal/shield/s3-canary-hit",
                    "127.0.0.1:5000",
                    &[("content-type", "application/json")],
                    body.clone()
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let ts = now_secs() as i64;
        let ts_s = ts.to_string();
        let no_nonce =
            format!("{{\"source\":\"203.0.113.8\",\"cred_src\":\"{cred_src}\"}}").into_bytes();
        let no_nonce_sig = sign_s3_bridge_request(eng.canary_key(), ts, &no_nonce);
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::POST,
                    "/internal/shield/s3-canary-hit",
                    "127.0.0.1:5000",
                    &[
                        ("content-type", "application/json"),
                        ("x-shield-s3-timestamp", &ts_s),
                        ("x-shield-s3-signature", &no_nonce_sig)
                    ],
                    no_nonce
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let (old_ts, old_ts_s) = (ts - 120, (ts - 120).to_string());
        let old_sig = sign_s3_bridge_request(eng.canary_key(), old_ts, &body);
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::POST,
                    "/internal/shield/s3-canary-hit",
                    "127.0.0.1:5000",
                    &[
                        ("content-type", "application/json"),
                        ("x-shield-s3-timestamp", &old_ts_s),
                        ("x-shield-s3-signature", &old_sig)
                    ],
                    body.clone()
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let unk_body = br#"{"source":"203.0.113.8","cred_src":"shield_hmac:ffffffff","nonce":"abcdef0123456789abcdef0123456789"}"#.to_vec();
        let unk_sig = sign_s3_bridge_request(eng.canary_key(), ts, &unk_body);
        let unk = app
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                "/internal/shield/s3-canary-hit",
                "127.0.0.1:5000",
                &[
                    ("content-type", "application/json"),
                    ("x-shield-s3-timestamp", &ts_s),
                    ("x-shield-s3-signature", &unk_sig),
                ],
                unk_body,
            ))
            .await
            .unwrap();
        assert_eq!(unk.status(), StatusCode::OK);
        assert!(
            String::from_utf8(
                axum::body::to_bytes(unk.into_body(), 1024)
                    .await
                    .unwrap()
                    .to_vec()
            )
            .unwrap()
            .contains("\"escalated\":false")
        );
        assert!(!eng.blocks().check_source_fail_open("203.0.113.8"));

        let sig = sign_s3_bridge_request(eng.canary_key(), ts, &body);
        let ok = app
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                "/internal/shield/s3-canary-hit",
                "127.0.0.1:5000",
                &[
                    ("content-type", "application/json"),
                    ("x-shield-s3-timestamp", &ts_s),
                    ("x-shield-s3-signature", &sig),
                ],
                body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(
            String::from_utf8(
                axum::body::to_bytes(ok.into_body(), 1024)
                    .await
                    .unwrap()
                    .to_vec()
            )
            .unwrap()
            .contains("\"escalated\":true")
        );
        assert!(
            eng.blocks().check_source_fail_open("203.0.113.8")
                && eng.metrics().s3_canary_escalations.load(Ordering::Relaxed) == 1
        );

        let replay = app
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
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            eng.metrics().s3_canary_escalations.load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn xff_walks_right_to_left_skipping_trusted_proxies_and_rejecting_invalid_inv_shield_01()
    {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/.env",
                    "127.0.0.1:5000",
                    &[("x-forwarded-for", "198.51.100.1, 203.0.113.50, 127.0.0.1")],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(
            eng.store().get_session("203.0.113.50").is_some()
                && eng.store().get_session("198.51.100.1").is_none()
        );
        assert_eq!(
            app.oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "not-an-ip-at-all")],
                vec![]
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
        assert!(
            eng.store().get_session("not-an-ip-at-all").is_none()
                && eng.store().get_session("127.0.0.1").is_some()
        );
    }

    #[tokio::test]
    async fn observe_mode_ext_authz_allows_even_with_existing_block() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        eng.blocks().block_source("203.0.113.9", 60).await.unwrap();
        let app = router(Arc::clone(&eng));
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/internal/shield/check",
                    "127.0.0.1:5000",
                    &[("x-forwarded-for", "203.0.113.9")],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        eng.set_mode(ShieldMode::Observe).unwrap();
        assert_eq!(
            app.oneshot(req_with_peer(
                Method::GET,
                "/internal/shield/check",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.9")],
                vec![]
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_spoof_forwarded_or_verified_bot_headers() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let resp = router(Arc::clone(&eng))
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "198.51.100.77:6000",
                &[
                    ("x-forwarded-for", "203.0.113.1"),
                    ("x-shield-verified-bot", "1"),
                    ("x-shield-original-uri", "/"),
                ],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-shield-decision")
                .and_then(|v| v.to_str().ok()),
            Some("decoy-200")
        );
        assert!(
            eng.store().get_session("198.51.100.77").is_some()
                && eng.store().get_session("203.0.113.1").is_none()
        );
    }

    #[tokio::test]
    async fn require_edge_auth_enforces_hmac_and_rejects_nonce_replay() {
        let (_dir, eng) = test_engine(
            ShieldConfig {
                edge_secret: Some("edge-parity-secret-v2".into()),
                require_edge_auth: true,
                ..Default::default()
            },
            None,
        );
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/internal/shield/check",
                    "127.0.0.1:5000",
                    &[("x-forwarded-for", "203.0.113.42")],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let decoy_unauth = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.42")],
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(decoy_unauth.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            decoy_unauth
                .headers()
                .get("x-robots-tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow")
        );
        assert_eq!(eng.metrics().edge_auth_rejected.load(Ordering::Relaxed), 2);

        let (ts, nonce) = (now_secs() as i64, "unique-nonce-0001");
        let ts_s = ts.to_string();
        let sig = sign_edge_request(
            b"edge-parity-secret-v2",
            ts,
            nonce,
            "GET",
            "/.env",
            "203.0.113.42",
            false,
        );
        assert_eq!(
            app.clone()
                .oneshot(req_with_peer(
                    Method::GET,
                    "/.env",
                    "198.51.100.99:5000",
                    &[
                        ("x-forwarded-for", "203.0.113.42"),
                        ("x-shield-edge-ts", &ts_s),
                        ("x-shield-nonce", nonce),
                        ("x-shield-edge-sig", &sig)
                    ],
                    vec![]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(eng.store().get_session("203.0.113.42").is_some());
        assert_eq!(
            app.oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "198.51.100.99:5000",
                &[
                    ("x-forwarded-for", "203.0.113.42"),
                    ("x-shield-edge-ts", &ts_s),
                    ("x-shield-nonce", nonce),
                    ("x-shield-edge-sig", &sig)
                ],
                vec![]
            ))
            .await
            .unwrap()
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(eng.metrics().edge_auth_rejected.load(Ordering::Relaxed), 3);
    }
}
