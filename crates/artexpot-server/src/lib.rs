//! Defensive HTTP callback sink and authenticated ArtexPot v2 session server.

use artexpot_proto::{
    session::SessionEngine,
    state::{append_jsonl_value, format_utc_rfc3339_now},
};
use axum::{
    Router,
    body::{Body, HttpBody as _},
    extract::{ConnectInfo, State},
    http::{HeaderValue, Request, StatusCode, header::USER_AGENT},
    response::Response,
};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

const MAX_LOG_BODY: usize = 65_536;
const MAX_PROTO_BODY: usize = 1 << 20;

pub struct ServerState {
    pub log_path: PathBuf,
    pub engine: Option<Arc<SessionEngine>>,
}
impl ServerState {
    pub fn new(log_path: PathBuf, engine: Option<Arc<SessionEngine>>) -> Self {
        Self { log_path, engine }
    }
}
pub fn router(state: Arc<ServerState>) -> Router {
    Router::new().fallback(handle_any).with_state(state)
}

async fn read_body_capped(
    mut body: Body,
    cap: usize,
    declared: Option<u64>,
) -> (Vec<u8>, Option<u64>, bool) {
    let known = declared.or_else(|| body.size_hint().exact());
    let mut buf = Vec::with_capacity(known.map_or(0, |n| (n as usize).min(cap)));
    let (mut seen, mut truncated) = (0u64, false);
    while let Some(Ok(frame)) = body.frame().await {
        let Some(chunk) = frame.data_ref() else {
            continue;
        };
        seen = seen.saturating_add(chunk.len() as u64);
        if buf.len() < cap {
            buf.extend_from_slice(&chunk[..(cap - buf.len()).min(chunk.len())]);
        }
        if seen > cap as u64 {
            truncated = true;
            if known.is_some() || seen >= MAX_PROTO_BODY as u64 {
                break;
            }
        }
    }
    let real_len = if !truncated {
        Some(seen)
    } else if let Some(n) = known {
        Some(n.max(seen))
    } else if seen < MAX_PROTO_BODY as u64 {
        Some(seen)
    } else {
        None
    };
    (buf, real_len, truncated)
}

fn reply_with(ct: &'static str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", HeaderValue::from_static(ct))
        .body(body.into())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_any(State(state): State<Arc<ServerState>>, req: Request<Body>) -> Response {
    let method = req.method().as_str().to_string();
    let path_only = req.uri().path().to_string();
    let full_path = req
        .uri()
        .path_and_query()
        .map_or_else(|| path_only.clone(), |pq| pq.as_str().to_string());
    let src = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(|| "unknown".into(), |ci| ci.0.ip().to_string());
    let declared = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let (mut hdr_map, mut ua) = (Map::new(), String::new());
    for (k, v) in req.headers() {
        let val = v.to_str().unwrap_or("").to_string();
        if k == USER_AGENT {
            ua = val.clone();
        }
        match hdr_map.get_mut(k.as_str()) {
            None => {
                hdr_map.insert(k.as_str().into(), Value::String(val));
            }
            Some(Value::Array(arr)) => arr.push(Value::String(val)),
            Some(slot) => {
                let prev = slot.take();
                *slot = Value::Array(vec![prev, Value::String(val)]);
            }
        }
    }

    let is_proto = state
        .engine
        .as_ref()
        .is_some_and(|e| e.conf().path == path_only);
    let (body, real_len, truncated) = read_body_capped(
        req.into_body(),
        if is_proto {
            MAX_PROTO_BODY
        } else {
            MAX_LOG_BODY
        },
        declared,
    )
    .await;

    let mut rec = json!({ "ts": format_utc_rfc3339_now(), "src": src, "method": method, "path": full_path, "headers": hdr_map });
    if let Value::Object(m) = &mut rec {
        if is_proto {
            m.insert(
                "body".into(),
                json!(
                    base64::engine::general_purpose::STANDARD.encode(&body[..body.len().min(4096)])
                ),
            );
            m.insert("body_b64".into(), json!(true));
        } else {
            m.insert(
                "body".into(),
                json!(String::from_utf8_lossy(
                    &body[..body.len().min(MAX_LOG_BODY)]
                )),
            );
        }
        if let Some(len) = real_len {
            m.insert("blen".into(), json!(len));
        }
        if truncated {
            m.insert("truncated".into(), json!(true));
        }
    }
    let _ = append_jsonl_value(&state.log_path, &rec);

    if is_proto
        && !truncated
        && let Some(engine) = state.engine.clone()
        && let Ok(Some(reply)) =
            tokio::task::spawn_blocking(move || engine.handle_frame(&method, &body, &src, &ua))
                .await
    {
        return reply_with("application/octet-stream", reply);
    }
    reply_with("text/plain", "ok\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use artexpot_proto::session::LoopbackClient;
    use artexpot_proto::state::StateStore;
    use std::fs;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn http_sink_decoy_and_authenticated_session_flow() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-http-1", 3600, 1, false).unwrap();
        let engine = Arc::new(
            SessionEngine::load(store.clone(), b"{\"mode\":\"defensive\"}".to_vec()).unwrap(),
        );
        let log_path = tmp.path().join("callbacks.jsonl");
        let state = Arc::new(ServerState::new(log_path.clone(), Some(engine)));
        let app = router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let (status_get, body_get) = raw_http_request(addr, "GET", "/probe", &[], b"").await;
        assert_eq!(status_get, 200);
        assert_eq!(body_get, b"ok\n");

        let (status_bad, body_bad) =
            raw_http_request(addr, "POST", "/v2/telemetry", &[], b"garbage").await;
        assert_eq!(status_bad, 200);
        assert_eq!(body_bad, b"ok\n");

        let (hs, x, a, z) = LoopbackClient::build_handshake("selftest-http-1", &s_pub).unwrap();
        let (status_hs, body_hs) = raw_http_request(addr, "POST", "/v2/telemetry", &[], &hs).await;
        assert_eq!(status_hs, 200);
        assert_ne!(body_hs, b"ok\n");

        let mut cli =
            LoopbackClient::complete_handshake("selftest-http-1", &x, &a, &z, &body_hs).unwrap();
        assert_eq!(cli.descriptor, b"{\"mode\":\"defensive\"}");

        let (q, poll) = cli.build_message(json!({ "m": "p" })).unwrap();
        let (status_p, body_p) = raw_http_request(addr, "POST", "/v2/telemetry", &[], &poll).await;
        assert_eq!(status_p, 200);
        let reply = cli.open_reply(q, &body_p).unwrap();
        assert_eq!(reply["q"].as_u64(), Some(q));

        srv.abort();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert_eq!(logged.lines().count(), 4);
    }

    #[tokio::test]
    async fn inv_server_01_oversized_body_logs_prefix_truncated_and_real_len() {
        let tmp = tempdir().unwrap();
        let log_path = tmp.path().join("callbacks.jsonl");
        let app = router(Arc::new(ServerState::new(log_path.clone(), None)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let mut payload = vec![b'X'; MAX_LOG_BODY];
        payload.extend_from_slice(&vec![b'Y'; 6144]);
        let total = payload.len() as u64;
        let (status, resp_body) = raw_http_request(addr, "POST", "/probe", &[], &payload).await;
        assert_eq!(status, 200);
        assert_eq!(resp_body, b"ok\n");
        srv.abort();

        let rec: Value = serde_json::from_str(
            fs::read_to_string(&log_path)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let logged_body = rec["body"].as_str().unwrap();
        assert_eq!(logged_body.len(), MAX_LOG_BODY);
        assert!(logged_body.bytes().all(|b| b == b'X'));
        assert_eq!(rec["truncated"].as_bool(), Some(true));
        assert_eq!(rec["blen"].as_u64(), Some(total));
    }

    #[tokio::test]
    async fn oversized_chunked_body_logs_prefix_truncated_and_real_len() {
        let tmp = tempdir().unwrap();
        let log_path = tmp.path().join("callbacks.jsonl");
        let app = router(Arc::new(ServerState::new(log_path.clone(), None)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"POST /probe HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let c1 = vec![b'A'; MAX_LOG_BODY];
        let c2 = vec![b'B'; 4096];
        s.write_all(format!("{:x}\r\n", c1.len()).as_bytes())
            .await
            .unwrap();
        s.write_all(&c1).await.unwrap();
        s.write_all(b"\r\n").await.unwrap();
        s.write_all(format!("{:x}\r\n", c2.len()).as_bytes())
            .await
            .unwrap();
        s.write_all(&c2).await.unwrap();
        s.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        srv.abort();

        let rec: Value = serde_json::from_str(
            fs::read_to_string(&log_path)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let logged_body = rec["body"].as_str().unwrap();
        assert_eq!(logged_body.len(), MAX_LOG_BODY);
        assert!(logged_body.bytes().all(|b| b == b'A'));
        assert_eq!(rec["truncated"].as_bool(), Some(true));
        assert_eq!(rec["blen"].as_u64(), Some((MAX_LOG_BODY + 4096) as u64));
    }

    #[tokio::test]
    async fn inv_server_01_multi_value_headers_preserved_as_array() {
        let tmp = tempdir().unwrap();
        let log_path = tmp.path().join("callbacks.jsonl");
        let app = router(Arc::new(ServerState::new(log_path.clone(), None)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let hdrs = [
            ("X-Forwarded-For", "198.51.100.1"),
            ("X-Forwarded-For", "198.51.100.2"),
            ("X-Single", "only"),
        ];
        let (status, _) = raw_http_request(addr, "GET", "/probe", &hdrs, b"").await;
        assert_eq!(status, 200);
        srv.abort();

        let rec: Value = serde_json::from_str(
            fs::read_to_string(&log_path)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rec["headers"]["x-forwarded-for"],
            json!(["198.51.100.1", "198.51.100.2"])
        );
        assert_eq!(rec["headers"]["x-single"], json!("only"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proto_handle_frame_runs_in_spawn_blocking_without_stalling_runtime() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-block-1", 3600, 1, false).unwrap();
        let engine = Arc::new(
            SessionEngine::load(store.clone(), b"{\"mode\":\"defensive\"}".to_vec()).unwrap(),
        );
        let log_path = tmp.path().join("callbacks.jsonl");
        let app = router(Arc::new(ServerState::new(log_path.clone(), Some(engine))));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Hold state flock so handle_frame blocks until released; on current_thread an inline call would stall /probe.
        let flock = store.lock().unwrap();
        let (hs, _, _, _) = LoopbackClient::build_handshake("selftest-block-1", &s_pub).unwrap();
        let hs_task =
            tokio::spawn(
                async move { raw_http_request(addr, "POST", "/v2/telemetry", &[], &hs).await },
            );
        for _ in 0..50 {
            if fs::read_to_string(&log_path).is_ok_and(|s| s.lines().count() >= 1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let (probe_status, probe_body) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            raw_http_request(addr, "GET", "/probe", &[], b""),
        )
        .await
        .expect("probe must not stall while handle_frame blocks");
        assert_eq!(probe_status, 200);
        assert_eq!(probe_body, b"ok\n");

        drop(flock);
        let (hs_status, hs_body) = tokio::time::timeout(std::time::Duration::from_secs(5), hs_task)
            .await
            .expect("handshake finishes after flock release")
            .unwrap();
        assert_eq!(hs_status, 200);
        assert_ne!(hs_body, b"ok\n");
        srv.abort();

        assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
    }

    async fn raw_http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&resp[..sep]);
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, resp[sep + 4..].to_vec())
    }
}
