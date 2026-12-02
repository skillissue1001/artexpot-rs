//! Live execution conformance tests against ALL 6 formally verified TLA+ specs:
//! - `specs/SessionServer.tla`
//! - `specs/CanaryHandshake.tla`
//! - `specs/TlsListener.tla`
//! - `specs/ShieldPolicy.tla`
//! - `specs/ShieldBudgetAndSession.tla`
//! - `specs/WafBlockSink.tla`
//!
//! Every TLA+ trace action is emitted directly by production engines/stores
//! via `Optional Arc<TraceRecorder>` (zero test-side `record_action` calls),
//! plus live loopback HTTP + cross-protocol S3 canary + CLI smoke tests.

use artexpot_listener::{GuardedTranscript, ReplayCache, build_hello, now_secs};
use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::{QueuedDirective, StateStore};
use artexpot_proto::trace::TraceRecorder;
use artexpot_s3::{DEFAULT_MTIME_SECS, S3Config, router as s3_router};
use artexpot_shield::canary::{generate_canary_key, verify_s3_canary_key};
use artexpot_shield::config::{ConfigManager, ShieldConfig, ShieldMode};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::http::router as shield_router;
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, NoopSink, SinkError, SinkFuture, WafBlockSink,
};
use artexpot_shield::store::{BudgetDecision, DecoySessionStore};
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn specs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("specs")
}

fn find_everystate() -> PathBuf {
    if let Ok(p) = std::env::var("EVERYSTATE_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/node/bin/everystate");
        if local.is_file() {
            return local;
        }
    }
    PathBuf::from("everystate")
}

fn assert_trace_conforms(spec_file: &str, cfg_file: &str, trace_path: &Path) {
    let specs = specs_dir();
    let bin = find_everystate();
    let output = Command::new(&bin)
        .current_dir(&specs)
        .arg("conform")
        .arg("-config")
        .arg(specs.join(cfg_file))
        .arg("-trace")
        .arg(trace_path)
        .arg(specs.join(spec_file))
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to run `{}`: {e}\nInstall everystate with `npm i -g everystate` or set EVERYSTATE_BIN=/path/to/everystate",
                bin.display()
            )
        });

    assert!(
        output.status.success(),
        "everystate conform failed for {spec_file} ({cfg_file})\nexit: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn live_session_server_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let store = StateStore::new(dir.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();
    store.register("selftest-conf-01", 3600, 1, false).unwrap();

    // Attach live production trace recorder directly to SessionEngine
    let trace_path = dir.path().join("session_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());
    recorder.record_init(json!({
        "lastSeq": 0,
        "queued": ["t1", "t2"],
        "delivered": [],
        "received": [],
        "lost": [],
        "resultExists": false,
        "resultWrites": 0,
        "tmpCollision": false,
    }));

    let engine = SessionEngine::load(store.clone(), b"inert-telemetry".to_vec())
        .unwrap()
        .with_trace(Arc::clone(&recorder));

    // Establish live authenticated session first
    let (hs_req, x_priv, a_bytes, z) =
        LoopbackClient::build_handshake("selftest-conf-01", &s_pub).unwrap();
    let hs_resp = engine
        .handle_frame("POST", &hs_req, "127.0.0.1", "conformance-agent")
        .expect("handshake succeeds");
    let mut client =
        LoopbackClient::complete_handshake("selftest-conf-01", &x_priv, &a_bytes, &z, &hs_resp)
            .expect("client handshake completes");
    let sid_hex = hex::encode(client.keys.sid);

    // Enqueue two directives matching Tasks = {"t1", "t2"} in SessionServerFixed.cfg
    for tid in ["t1", "t2"] {
        store
            .enqueue_directive(
                "selftest-conf-01",
                &sid_hex,
                &QueuedDirective {
                    id: tid.to_string(),
                    sha: "deadbeef".to_string(),
                    p: "bm9vcA==".to_string(),
                    s: "c2ln".to_string(),
                },
            )
            .unwrap();
    }

    // Real poll q=1 delivers both queued tasks atomically under lock, emitting
    // BeginDeliver -> DeliverStep -> DeliverStep -> FinishDeliver directly from SessionEngine.
    let (q1, poll_frame) = client.build_message(json!({ "m": "p" })).unwrap();
    let poll_reply = engine
        .handle_frame("POST", &poll_frame, "127.0.0.1", "conformance-agent")
        .expect("poll reply");
    let dec = client.open_reply(q1, &poll_reply).expect("decrypt reply");
    let tasks = dec["t"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0]["p"], "bm9vcA==");
    assert_eq!(tasks[1]["p"], "bm9vcA==");

    // Verify queue dir is empty and delivered dir holds both tasks
    let q_dir = store.v2_dir().join("queue").join(&sid_hex);
    let d_dir = store.v2_dir().join("delivered").join(&sid_hex);
    assert_eq!(std::fs::read_dir(&q_dir).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(&d_dir).unwrap().count(), 2);

    // Real write-once result submission (q=2) emits BeginWriteResult -> BeginDeliver -> FinishDeliver
    let (_q2, res_frame) = client
        .build_message(json!({
            "m": "r",
            "id": "t1",
            "rc": 0,
            "o": "ok",
            "e": "",
        }))
        .unwrap();
    let _ = engine
        .handle_frame("POST", &res_frame, "127.0.0.1", "conformance-agent")
        .expect("result reply");

    // Duplicate result submission for same tid (q=3) must NOT overwrite or emit a second write
    let (_q3, dup_frame) = client
        .build_message(json!({
            "m": "r",
            "id": "t1",
            "rc": 99,
            "o": "tampered",
            "e": "",
        }))
        .unwrap();
    let _ = engine
        .handle_frame("POST", &dup_frame, "127.0.0.1", "conformance-agent")
        .expect("dup reply");

    let res_file = store
        .v2_dir()
        .join("results")
        .join("selftest-conf-01")
        .join(&sid_hex)
        .join("t1.json");
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&res_file).unwrap()).unwrap();
    assert_eq!(
        stored["rc"], 0,
        "write-once result file must preserve first write"
    );

    assert_trace_conforms("SessionServer.tla", "SessionServerFixed.cfg", &trace_path);
}

#[test]
fn live_canary_handshake_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let trace_path = dir.path().join("handshake_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());

    let store = StateStore::new(dir.path().join("v2")).with_trace(Arc::clone(&recorder));
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();

    // Active gen 1 registration (non-force initial state)
    store.register("selftest-hs-01", 3600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"inert".to_vec())
        .unwrap()
        .with_trace(Arc::clone(&recorder));

    recorder.record_init(json!({
        "now": 0,
        "regState": "active",
        "regGen": 1,
        "regUsed": 0,
        "zombieResurrection": false,
        "lostForceReg": false,
    }));

    // Client c1 performs one-shot handshake (serialized under flock);
    // production SessionEngine emits HandshakeLoad + HandshakeCommit.
    let (hs_req, _x_priv, _a_bytes, _z) =
        LoopbackClient::build_handshake("selftest-hs-01", &s_pub).unwrap();
    let reply = engine.handle_frame("POST", &hs_req, "127.0.0.1", "ua");
    assert!(reply.is_some());

    // Replay of exact same DH public value A is rejected;
    // production SessionEngine emits HandshakeRejectReplay.
    assert!(
        engine
            .handle_frame("POST", &hs_req, "127.0.0.1", "ua")
            .is_none(),
        "replayed DH A must be rejected"
    );

    // Operator unregisters under flock; production StateStore emits Unregister.
    assert!(store.unregister("selftest-hs-01").unwrap());

    // Operator force-registers fresh generation under flock;
    // production StateStore persists monotonic gen=2 and emits ForceRegister.
    let reg2 = store.register("selftest-hs-01", 3600, 1, true).unwrap();
    assert_eq!(reg2.used, 0);
    assert_eq!(reg2.generation, 2);

    assert_trace_conforms(
        "CanaryHandshake.tla",
        "CanaryHandshakeFixed.cfg",
        &trace_path,
    );
}

#[test]
fn live_tls_listener_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let cache_path = dir.path().join("seen_hellos.txt");
    let log_path = dir.path().join("session.log");
    let link_key = b"test-link-key-32-bytes-minimum!!";
    let now = now_secs();
    let hello = build_hello(link_key, now, [0x42; 16], 1);

    let trace_path = dir.path().join("tls_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());
    recorder.record_init(json!({
        "now": 0,
        "seenMem": [],
        "seenDisk": [],
        "sessState": "none",
        "logOpen": false,
        "writeAfterClose": false,
    }));

    // Accept hello h1 and open guarded transcript;
    // production ReplayCache emits AcceptHello.
    let cache =
        ReplayCache::load_with_trace(cache_path.clone(), 120, Arc::clone(&recorder)).unwrap();
    assert_eq!(cache.verify_and_record(link_key, &hello, now), Ok(1));
    let transcript = Arc::new(
        GuardedTranscript::open(&log_path)
            .unwrap()
            .with_trace(Arc::clone(&recorder)),
    );
    assert!(!transcript.is_closed());

    // Control handler grabs Arc reference while session is lingering;
    // production GuardedTranscript emits CtlGrabRef.
    let ctl_ref = transcript.acquire_ctl_ref();

    // Serve closes guarded transcript;
    // production GuardedTranscript emits ServeBeginClose + ServeFinishClose.
    transcript.close();
    assert!(transcript.is_closed());

    // Control handler attempts write after close -> safely rejected (0 bytes written);
    // production GuardedTranscript emits CtlAcquireAndWrite.
    assert_eq!(ctl_ref.write_peer_bytes(b"late-write"), 0);

    // Simulate daemon restart: drop cache, reopen from disk ->
    // production ReplayCache emits Restart and still rejects replayed hello h1.
    drop(cache);
    let restarted = ReplayCache::load_with_trace(cache_path, 120, Arc::clone(&recorder)).unwrap();
    assert_eq!(
        restarted.verify_and_record(link_key, &hello, now + 1),
        Err("replayed hello"),
        "restarted daemon must still reject replayed hello h1"
    );

    assert_trace_conforms("TlsListener.tla", "TlsListenerFixed.cfg", &trace_path);
}

#[test]
fn cross_process_flock_handshake_vs_cli_concurrency() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let v2 = state.join("c2").join("v2");
    let ctl = env!("CARGO_BIN_EXE_artexpot-ctl");

    let store = StateStore::new(&v2);
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();
    let engine = Arc::new(SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap());

    // Phase A: concurrent handshakes vs child-process `artexpot-ctl unregister`
    // Invariant (NoZombieRegistration): once unregister succeeds, registration is NEVER resurrected.
    for i in 0..10u32 {
        let canary = format!("selftest-unreg-{i:02}");
        store.register(&canary, 3600, 4, false).unwrap();
        let (hs1, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();
        let (hs2, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();

        let eng = Arc::clone(&engine);
        let t_hs = std::thread::spawn(move || {
            let _ = eng.handle_frame("POST", &hs1, "127.0.0.1", "race-1");
            let _ = eng.handle_frame("POST", &hs2, "127.0.0.1", "race-2");
        });

        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args(["unregister", &canary])
            .output()
            .expect("spawn artexpot-ctl unregister");
        assert!(
            out.status.success(),
            "unregister failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        t_hs.join().unwrap();

        assert!(
            store
                .list_registrations()
                .unwrap()
                .iter()
                .all(|r| r.canary != canary),
            "zombie resurrection detected for {canary} after cross-process unregister"
        );
    }

    // Phase B: concurrent handshake vs child-process `artexpot-ctl register --force`
    // Invariant (NoLostForceRegister): gen-2 force registration (max=5) is NEVER clobbered by gen-1 handshake.
    for i in 0..10u32 {
        let canary = format!("selftest-force-{i:02}");
        store.register(&canary, 3600, 1, false).unwrap();
        let (hs, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();

        let eng = Arc::clone(&engine);
        let t_hs = std::thread::spawn(move || {
            let _ = eng.handle_frame("POST", &hs, "127.0.0.1", "race-force");
        });

        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args([
                "register", &canary, "--ttl", "3600", "--max", "5", "--force",
            ])
            .output()
            .expect("spawn artexpot-ctl register --force");
        assert!(
            out.status.success(),
            "register --force failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        t_hs.join().unwrap();

        let reg = store
            .list_registrations()
            .unwrap()
            .into_iter()
            .find(|r| r.canary == canary)
            .expect("force-registered canary must exist");
        assert_eq!(
            reg.generation, 2,
            "lost force-registration generation for {canary}"
        );
        assert_eq!(
            reg.max, 5,
            "force-registered max=5 was clobbered by stale handshake for {canary}"
        );
        assert!(
            reg.used <= 1,
            "unexpected used count {} for {canary}",
            reg.used
        );
    }
}

#[test]
fn cli_end_to_end_smoke_test() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let ctl = env!("CARGO_BIN_EXE_artexpot-ctl");

    let run = |args: &[&str]| {
        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args(args)
            .output()
            .expect("spawn artexpot-ctl");
        assert!(
            out.status.success(),
            "artexpot-ctl {:?} failed\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let out = run(&["keygen", "--bits", "2048"]);
    assert!(out.contains("RSA-2048"));
    assert!(state.join("keys/c2_priv.pem").exists());
    assert!(state.join("pub.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(state.join("keys"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(state.join("keys/c2_priv.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let out = run(&["init", "--path", "/v2/telemetry", "--life", "3600"]);
    assert!(out.contains("dh_pub_fp="));

    let out = run(&[
        "register",
        "artexcanary-i0-deadbeef",
        "--ttl",
        "3600",
        "--max",
        "1",
    ]);
    assert!(out.contains("registered artexcanary-i0-deadbeef"));

    let out = run(&["selftest", "--canary", "artexcanary-i0-deadbeef"]);
    assert!(out.contains("SELFTEST OK"));

    let out = run(&["list"]);
    assert!(out.contains("artexcanary-i0-deadbeef"));

    let out = run(&["timeline", "--limit", "10"]);
    assert!(out.contains("hs_ok"));

    let out = run(&["unregister", "artexcanary-i0-deadbeef"]);
    assert!(out.contains("unregistered artexcanary-i0-deadbeef"));
}

#[tokio::test]
async fn live_shield_policy_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let trace_path = dir.path().join("shield_policy_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());

    recorder.record_init(json!({
        "mode": "observe",
        "configValid": true,
        "configGen": 1,
        "sourceState": "clean",
        "decoyServed": false,
        "leadFollowed": false,
        "lastOutcome": "none",
        "realRouteDiverted": false,
        "originSecretLeaked": false,
        "observeActed": false,
        "configPanicked": false,
    }));

    let cfg = ShieldConfig::default();
    let cfg_mgr = Arc::new(
        ConfigManager::new(cfg.clone())
            .unwrap()
            .with_trace(Arc::clone(&recorder)),
    );
    let store =
        Arc::new(DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap());
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let blocks = Arc::new(BlockCoordinator::new(
        dir.path(),
        local,
        Some(Arc::new(NoopSink)),
        16,
    ));
    let engine = ShieldEngine::new(Arc::clone(&cfg_mgr), store, blocks, generate_canary_key())
        .with_policy_trace(Arc::clone(&recorder));

    let hdrs = HeaderMap::new();

    // 1. Real public route -> RequestRealRoute
    let r = engine
        .handle_request(&Method::GET, "/pricing", &hdrs, "s1", &[])
        .await;
    assert!(r.pass_real);

    // 2. Decoy probe in Observe mode -> 404, RequestDecoyInObserve
    let r = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "s1", &[])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // 3. Invalid config reload -> rejected, preserves last-known-good (ReloadBadConfig)
    assert!(cfg_mgr.reload_from_bytes(b"{not valid json").is_err());

    // 4. Valid config reload -> bumps configGen to 2 (ReloadValidConfig)
    let mut cfg2 = cfg.clone();
    cfg2.site_seed = "reloaded-seed-v2".to_string();
    let new_gen = cfg_mgr
        .reload_from_bytes(&serde_json::to_vec(&cfg2).unwrap())
        .unwrap();
    assert_eq!(new_gen, 2);

    // 5. Switch to Enforce mode -> SetMode
    engine.set_mode(ShieldMode::Enforce).unwrap();

    // 6. Probe /.env in Enforce -> 200 synthetic decoy, RequestDecoyInEnforce (trapped, not blocked)
    let r = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "s1", &[])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("AWS_ACCESS_KEY_ID="));

    // 7. Follow journeyPrefix lead -> FollowDecoyLead (now blocked, returns 403!)
    let journey = format!("{}backup-index", cfg.journey_prefix);
    let r = engine
        .handle_request(&Method::GET, &journey, &hdrs, "s1", &[])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!r.request_id.is_empty());

    // 8. Subsequent request from blocked source -> RequestWhileBlocked (403 + x-request-id)
    let r = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "s1", &[])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!r.request_id.is_empty());

    assert_trace_conforms("ShieldPolicy.tla", "ShieldPolicyFixed.cfg", &trace_path);
}

#[test]
fn live_shield_budget_and_session_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let trace_path = dir.path().join("shield_budget_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());

    recorder.record_init(json!({
        "mode": "observe",
        "sessions": [],
        "rpmCount": { "s1": 0, "s2": 0, "s3": 0 },
        "throttled": { "s1": false, "s2": false, "s3": false },
        "seenNoncesMem": [],
        "seenNoncesDisk": [],
        "nonceAccepts": { "n1": 0, "n2": 0 },
        "policyGen": 1,
        "writerLoadedGen": 0,
        "staleClobber": false,
    }));

    // MaxSessions = 2, MaxRpm = 2 matching ShieldBudgetAndSessionFixed.cfg
    let store = DecoySessionStore::load_with_trace(dir.path(), 2, 2, Arc::clone(&recorder))
        .unwrap()
        .with_trace_sources(&["s1", "s2", "s3"]);

    // 1. Switch to Enforce mode (emits SwitchMode + UpdatePolicy)
    store.set_mode(ShieldMode::Enforce).unwrap();

    // 2. Consume per-source RPM budget for s1: 1 -> Allowed, 2 -> Allowed, 3 -> Throttled
    let now = artexpot_shield::store::now_secs();
    assert_eq!(store.consume_budget("s1", now), BudgetDecision::Allowed);
    assert_eq!(store.consume_budget("s1", now), BudgetDecision::Allowed);
    assert!(matches!(
        store.consume_budget("s1", now),
        BudgetDecision::Throttled { .. }
    ));

    // 3. Admit trapped sessions up to MaxSessions=2, then s3 evicts oldest s1
    let _ = store.admit_trapped_session("s1");
    let _ = store.admit_trapped_session("s2");
    assert_eq!(store.session_count(), 2);
    let _ = store.admit_trapped_session("s3");
    assert_eq!(store.session_count(), 2);

    // 4. Persist edge nonce n1 under flock, restart store, verify replay is rejected
    assert!(store.check_and_record_nonce("n1").unwrap());
    drop(store);

    let restarted =
        DecoySessionStore::load_with_trace(dir.path(), 2, 2, Arc::clone(&recorder)).unwrap();
    assert!(
        !restarted.check_and_record_nonce("n1").unwrap(),
        "restarted store must reject persisted nonce n1"
    );
    assert!(restarted.check_and_record_nonce("n2").unwrap());

    assert_trace_conforms(
        "ShieldBudgetAndSession.tla",
        "ShieldBudgetAndSessionFixed.cfg",
        &trace_path,
    );
}

#[derive(Debug)]
struct ControllableRemoteSink {
    healthy: Arc<AtomicBool>,
}

impl WafBlockSink for ControllableRemoteSink {
    fn name(&self) -> &'static str {
        "controllable-test-waf"
    }

    fn upsert_block<'a>(
        &'a self,
        _source: &'a str,
        _expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        let ok = self.healthy.load(Ordering::SeqCst);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(SinkError::RemoteUnavailable("simulated outage".to_string()))
            }
        })
    }

    fn delete_blocks<'a>(
        &'a self,
        _sources: &'a [String],
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        let ok = self.healthy.load(Ordering::SeqCst);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(SinkError::RemoteUnavailable("simulated outage".to_string()))
            }
        })
    }
}

#[tokio::test]
async fn live_waf_block_sink_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let trace_path = dir.path().join("waf_sink_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());

    recorder.record_init(json!({
        "now": 0,
        "wafHealthy": true,
        "paused": false,
        "localBlocks": { "s1": 0, "s2": 0 },
        "remoteBlocks": { "s1": 0, "s2": 0 },
        "pendingDeletes": [],
        "apiWrites": 0,
        "failClosedOccurred": false,
        "unmanagedMutated": false,
    }));

    let healthy = Arc::new(AtomicBool::new(true));
    let remote = Arc::new(ControllableRemoteSink {
        healthy: Arc::clone(&healthy),
    });
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord =
        BlockCoordinator::new(dir.path(), local, Some(remote), 2).with_trace(Arc::clone(&recorder));

    // 1. Block s1 with logical TTL=1 (local + remote write, apiWrites=1)
    let t0 = artexpot_shield::store::now_secs();
    coord.block_source_at("s1", t0 + 60, 1).await.unwrap();

    // 2. Remote WAF fails -> fail-open check returns false (AdapterCheck)
    healthy.store(false, Ordering::SeqCst);
    coord.mark_waf_outage();
    assert!(!coord.check_source_fail_open("s1"));

    // 3. Tick advances clock past TTL -> s1 expires locally and is journaled in pendingDeletes
    coord.reconcile_tick(t0 + 60).await.unwrap();

    // 4. WAF recovers -> WafRecover reconciles pendingDeletes in 1 batched API write
    healthy.store(true, Ordering::SeqCst);
    let reconciled = coord.recover_and_reconcile().await.unwrap();
    assert_eq!(reconciled, 1);

    // 5. Advance tick to open a fresh API write window, then Block s2 -> PauseShield -> ResumeShield
    coord.reconcile_tick(t0 + 120).await.unwrap();
    coord.block_source_at("s2", t0 + 180, 1).await.unwrap();
    let cleared = coord.pause_shield().await.unwrap();
    assert!(cleared >= 1);
    coord.resume_shield();

    assert_trace_conforms("WafBlockSink.tla", "WafBlockSinkFixed.cfg", &trace_path);
}

async fn http_roundtrip(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn live_shield_and_s3_cross_protocol_loopback_e2e() {
    let dir = tempdir().unwrap();
    let shield_state = dir.path().join("shield-state");
    let canary_key_path = dir.path().join("canary/s3_canary.key");
    let s3_root = dir.path().join("s3-buckets");
    let s3_log = dir.path().join("s3-state/s3_access.jsonl");
    std::fs::create_dir_all(s3_root.join("backups/2026")).unwrap();
    std::fs::write(
        s3_root.join("backups/2026/manifest.txt"),
        b"decoy-s3-object",
    )
    .unwrap();

    let ctl = env!("CARGO_BIN_EXE_artexpot-ctl");
    let run_ctl = |args: &[&str]| {
        let out = Command::new(ctl)
            .arg("--shield-state-dir")
            .arg(&shield_state)
            .arg("--shield-canary-key")
            .arg(&canary_key_path)
            .args(args)
            .output()
            .expect("spawn artexpot-ctl shield");
        assert!(
            out.status.success(),
            "artexpot-ctl {:?} failed\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // 1. Initialize Shield via CLI (starts in safe Observe mode + creates 0600 s3_canary.key)
    let init_out = run_ctl(&["shield", "init"]);
    assert!(init_out.contains("\"mode\": \"observe\""));
    assert!(canary_key_path.exists());

    // 2. Preview routes & snippet via CLI
    let preview_env = run_ctl(&["shield", "preview-route", "/.env"]);
    assert!(preview_env.contains("DecoyProbe"));
    let preview_bot = run_ctl(&["shield", "preview-route", "/.env", "--verified-bot"]);
    assert!(preview_bot.contains("VerifiedBot"));
    let snippet_out = run_ctl(&[
        "shield",
        "snippet",
        "--origin",
        "https://edge.example.invalid",
    ]);
    assert!(snippet_out.contains("sha384-"));

    // 3. Boot live artexpot-shield + artexpot-s3 on loopback sharing ONLY s3_canary.key
    let canary_key = artexpot_shield::canary::load_canary_key_file(&canary_key_path).unwrap();
    let cfg = ShieldConfig::from_file(&shield_state.join("shield.json")).unwrap();
    let cfg_mgr = Arc::new(ConfigManager::new(cfg.clone()).unwrap());
    let store =
        Arc::new(DecoySessionStore::load(&shield_state, cfg.max_sessions, cfg.rpm_budget).unwrap());
    let local = Arc::new(LocalBlockSink::load(&shield_state, 0).unwrap());
    let blocks = Arc::new(BlockCoordinator::new(&shield_state, local, None, 30));
    let engine = Arc::new(ShieldEngine::new(cfg_mgr, store, blocks, canary_key));

    let shield_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shield_addr = shield_listener.local_addr().unwrap();
    let shield_app = shield_router(Arc::clone(&engine));
    let shield_srv = tokio::spawn(async move {
        let _ = axum::serve(
            shield_listener,
            shield_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let s3_cfg = Arc::new(S3Config {
        root: s3_root,
        creds: HashMap::new(),
        mtime_secs: DEFAULT_MTIME_SECS,
        log_path: Some(s3_log.clone()),
        shield_canary_key: Some(canary_key),
        shield_notify_url: Some(format!(
            "http://{shield_addr}/internal/shield/s3-canary-hit"
        )),
    });
    let s3_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_app = s3_router(s3_cfg);
    let s3_srv = tokio::spawn(async move {
        let _ = axum::serve(
            s3_listener,
            s3_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 4. In Observe mode, GET /.env returns 404 (never traps)
    let resp = http_roundtrip(
        shield_addr,
        "GET /.env HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp}");

    // 5. Switch to Enforce mode via CLI; running artexpot-shield syncs policy.json live!
    let mode_out = run_ctl(&["shield", "mode", "enforce"]);
    assert!(mode_out.contains("\"mode\": \"enforce\""));

    let resp = http_roundtrip(
        shield_addr,
        "GET /.env HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
    assert!(resp.to_ascii_lowercase().contains("x-robots-tag: noindex"));
    assert!(resp.to_ascii_lowercase().contains("x-request-id:"));

    let minted_ak = resp
        .lines()
        .find_map(|l| l.strip_prefix("AWS_ACCESS_KEY_ID="))
        .expect("synthetic /.env must contain AWS_ACCESS_KEY_ID")
        .trim()
        .to_string();
    let expected_src =
        verify_s3_canary_key(&canary_key, &minted_ak).expect("minted key must verify");

    // 6. Attacker tries the minted S3 canary key against live artexpot-s3 -> 200 + attributed log!
    let s3_resp = http_roundtrip(
        s3_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: AWS4-HMAC-SHA256 Credential={minted_ak}/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: aws-cli/2.15\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(s3_resp.starts_with("HTTP/1.1 200 OK"), "got: {s3_resp}");
    assert!(s3_resp.contains("<Name>backups</Name>"));

    let s3_entries: Vec<serde_json::Value> = std::fs::read_to_string(&s3_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(s3_entries.len(), 1);
    assert_eq!(
        s3_entries[0]["cred_src"].as_str(),
        Some(expected_src.as_str())
    );

    // Step 6's async signed bridge hit escalates 203.0.113.55 via cred_src tag->source binding
    let mut step6_escalated = false;
    for _ in 0..20 {
        let chk = http_roundtrip(
            shield_addr,
            "GET /internal/shield/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
        )
        .await;
        if chk.starts_with("HTTP/1.1 403 Forbidden") {
            step6_escalated = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        step6_escalated,
        "step 6 artexpot-s3 canary hit must escalate 203.0.113.55 to 403 via cred_src binding"
    );

    // 7. Attacker follows journeyPrefix lead -> triggers bounded 403 block on ext_authz & ingress
    let journey_req = format!(
        "GET {}backup-index HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
        cfg.journey_prefix
    );
    let _ = http_roundtrip(shield_addr, &journey_req).await;

    let check_blocked = http_roundtrip(
        shield_addr,
        "GET /internal/shield/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        check_blocked.starts_with("HTTP/1.1 403 Forbidden"),
        "got: {check_blocked}"
    );
    assert!(check_blocked.to_ascii_lowercase().contains("x-request-id:"));

    // 8. Operator unblocks via CLI -> ext_authz immediately allows again!
    let unblock_out = run_ctl(&["shield", "unblock", "203.0.113.55"]);
    assert!(unblock_out.contains("\"unblocked\": true"));

    let check_unblocked = http_roundtrip(
        shield_addr,
        "GET /internal/shield/check HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        check_unblocked.starts_with("HTTP/1.1 200 OK"),
        "got: {check_unblocked}"
    );

    // 9. Live cross-protocol S3 -> Shield signed escalation + 401 unsigned rejection + /metrics
    let unsigned_body = r#"{"source":"127.0.0.1"}"#;
    let unsigned_bridge = http_roundtrip(
        shield_addr,
        &format!(
            "POST /internal/shield/s3-canary-hit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unsigned_body}",
            unsigned_body.len()
        ),
    )
    .await;
    assert!(
        unsigned_bridge.starts_with("HTTP/1.1 401 Unauthorized"),
        "unsigned s3-canary-hit must be rejected with 401, got: {unsigned_bridge}"
    );

    // Re-sending a captured signed bridge request with the same nonce must return 401 (INV-SHIELD-04)
    let replay_ts = artexpot_shield::store::now_secs() as i64;
    let replay_body = r#"{"source":"127.0.0.1","cred_src":"shield_hmac:00000000","nonce":"00112233445566778899aabbccddeeff"}"#;
    let replay_sig = artexpot_shield::canary::sign_s3_bridge_request(
        &canary_key,
        replay_ts,
        replay_body.as_bytes(),
    );
    let replay_req = format!(
        "POST /internal/shield/s3-canary-hit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Shield-S3-Timestamp: {replay_ts}\r\nX-Shield-S3-Signature: {replay_sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{replay_body}",
        replay_body.len()
    );
    let first_bridge = http_roundtrip(shield_addr, &replay_req).await;
    assert!(
        first_bridge.starts_with("HTTP/1.1 200 OK") && first_bridge.contains("\"escalated\":false"),
        "unmatched signed bridge request must return 200 escalated:false, got: {first_bridge}"
    );
    let replayed_bridge = http_roundtrip(shield_addr, &replay_req).await;
    assert!(
        replayed_bridge.starts_with("HTTP/1.1 401 Unauthorized"),
        "replayed signed bridge request must return 401, got: {replayed_bridge}"
    );

    // Trap direct loopback peer 127.0.0.1 (no X-Forwarded-For) so peer_ip matches artexpot-s3 TCP peer
    let lo_probe = http_roundtrip(
        shield_addr,
        "GET /.env HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(lo_probe.starts_with("HTTP/1.1 200 OK"), "got: {lo_probe}");
    let lo_minted_ak = lo_probe
        .lines()
        .find_map(|l| l.strip_prefix("AWS_ACCESS_KEY_ID="))
        .expect("synthetic /.env must contain AWS_ACCESS_KEY_ID")
        .trim()
        .to_string();

    // Replay the minted key on live artexpot-s3 -> async signed POST escalates 127.0.0.1 on Shield!
    let s3_hit = http_roundtrip(
        s3_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: AWS4-HMAC-SHA256 Credential={lo_minted_ak}/20261201/us-east-1/s3/aws4_request\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(s3_hit.starts_with("HTTP/1.1 200 OK"), "got: {s3_hit}");

    let mut escalated_block = false;
    for _ in 0..20 {
        let chk = http_roundtrip(
            shield_addr,
            "GET /internal/shield/check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        if chk.starts_with("HTTP/1.1 403 Forbidden") {
            escalated_block = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        escalated_block,
        "artexpot-s3 verified shield_hmac hit must escalate trapped peer 127.0.0.1 to 403 on Shield"
    );

    let metrics_resp = http_roundtrip(
        shield_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        metrics_resp.starts_with("HTTP/1.1 200 OK"),
        "got: {metrics_resp}"
    );
    assert!(
        metrics_resp.contains("artexpot_shield_s3_canary_escalations_total 2"),
        "expected s3_canary_escalations_total=2 in /metrics, got:\n{metrics_resp}"
    );

    // 10. CLI status, activity, selftest all pass
    let status_out = run_ctl(&["shield", "status"]);
    assert!(status_out.contains("\"mode\": \"enforce\""));
    let activity_out = run_ctl(&["shield", "activity", "--limit", "10"]);
    assert!(activity_out.contains("203.0.113.55"));
    let selftest_out = run_ctl(&["shield", "selftest"]);
    assert!(selftest_out.contains("SHIELD SELFTEST OK"));

    shield_srv.abort();
    s3_srv.abort();
}
