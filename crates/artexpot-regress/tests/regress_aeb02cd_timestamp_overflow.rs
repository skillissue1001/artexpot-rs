use artexpot_listener::{HELLO_WINDOW_SECS, ReplayCache, build_hello};
use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, now_unix_secs, raw_http, wait_tcp_ready,
};
use proptest::prelude::*;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_aeb02cd_listener_rejects_extreme_timestamps_without_panic() {
    let tmp = tempdir().unwrap();
    let cache = ReplayCache::load(tmp.path().join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap();
    let link_key = [0x42u8; 32];

    let mut runner = det_runner(0xaeb02cd1, 32);
    let extreme_ts = prop_oneof![
        i64::MIN..=(i64::MIN + 1_000_000_000),
        (i64::MAX - 1_000_000_000)..=i64::MAX,
    ];
    let strat = (extreme_ts, any::<[u8; 16]>());

    runner
        .run(&strat, |(ts, nonce)| {
            let hello = build_hello(&link_key, ts, nonce, b'i');
            let res = cache.verify_and_record(&link_key, &hello, now_unix_secs());
            prop_assert!(
                res.is_err(),
                "extreme timestamp {ts} must be cleanly rejected as expired without panicking"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_aeb02cd_shield_s3_bridge_handles_extreme_timestamps() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("shield.json"),
        serde_json::to_vec_pretty(&json!({
            "mode": "enforce",
            "site_seed": "seed-aeb02cd-s3"
        }))
        .unwrap(),
    )
    .unwrap();

    let key_path = tmp.path().join("s3_canary.key");
    let addr = free_loopback_addr();
    let bin = find_bin("artexpot-shield");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        &addr.to_string(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--canary-key-file",
        key_path.to_str().unwrap(),
    ]);
    let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-shield");
    wait_tcp_ready(addr, &mut child, Duration::from_secs(5));

    let mut runner = det_runner(0xaeb02cd2, 12);
    let strat = i64::MIN..=(i64::MIN + 1_000_000);
    runner
        .run(&strat, |ts| {
            let ts_str = ts.to_string();
            let body = br#"{"source":"198.51.100.7"}"#;
            let resp = raw_http(
                addr,
                "POST",
                "/internal/shield/s3-canary-hit",
                &[
                    ("Content-Type", "application/json"),
                    ("X-Shield-S3-Timestamp", &ts_str),
                    ("X-Shield-S3-Signature", "sha256=deadbeef"),
                ],
                body,
            );
            prop_assert!(
                resp.is_ok(),
                "extreme X-Shield-S3-Timestamp={ts} caused connection drop/panic: {:?}",
                resp.err()
            );
            prop_assert_eq!(resp.unwrap().status, 401);
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_aeb02cd_shield_edge_sig_handles_extreme_timestamps() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("shield.json"),
        serde_json::to_vec_pretty(&json!({
            "mode": "observe",
            "site_seed": "seed-aeb02cd-edge",
            "edge_secret": "test-edge-secret-for-overflow",
            "require_edge_auth": true
        }))
        .unwrap(),
    )
    .unwrap();

    let key_path = tmp.path().join("s3_canary.key");
    let addr = free_loopback_addr();
    let bin = find_bin("artexpot-shield");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        &addr.to_string(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--canary-key-file",
        key_path.to_str().unwrap(),
    ]);
    let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-shield");
    wait_tcp_ready(addr, &mut child, Duration::from_secs(5));

    let mut runner = det_runner(0xaeb02cd3, 12);
    let strat = i64::MIN..=(i64::MIN + 1_000_000);
    runner
        .run(&strat, |ts| {
            let ts_str = ts.to_string();
            let resp = raw_http(
                addr,
                "GET",
                "/.env",
                &[
                    ("X-Shield-Edge-Ts", &ts_str),
                    ("X-Shield-Nonce", "0123456789abcdef0123456789abcdef"),
                    ("X-Shield-Edge-Sig", "sha256=deadbeef"),
                ],
                &[],
            );
            prop_assert!(
                resp.is_ok(),
                "extreme X-Shield-Edge-Ts={ts} caused connection drop/panic: {:?}",
                resp.err()
            );
            let status = resp.unwrap().status;
            prop_assert!(
                matches!(status, 401 | 404),
                "expected clean 401 or 404 rejection on extreme X-Shield-Edge-Ts, got {status}"
            );
            Ok(())
        })
        .unwrap();
}
