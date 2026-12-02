use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, raw_http, wait_tcp_ready,
};
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_ae4aaeb_edge_router_returns_explicit_404_for_internal() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("shield.json"),
        serde_json::to_vec_pretty(&json!({
            "mode": "observe",
            "site_seed": "seed-ae4aaeb"
        }))
        .unwrap(),
    )
    .unwrap();

    let key_path = tmp.path().join("s3_canary.key");
    let edge_addr = free_loopback_addr();
    let int_addr = free_loopback_addr();
    let bin = find_bin("artexpot-shield");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        &edge_addr.to_string(),
        "--internal-listen",
        &int_addr.to_string(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--canary-key-file",
        key_path.to_str().unwrap(),
    ]);
    let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-shield");
    wait_tcp_ready(edge_addr, &mut child, Duration::from_secs(5));
    wait_tcp_ready(int_addr, &mut child, Duration::from_secs(5));

    let methods = ["GET", "POST", "HEAD"];
    let paths = [
        "/internal/shield/status",
        "/internal/shield/s3-canary-hit",
        "/metrics",
    ];

    let mut runner = det_runner(0xae4aaeb1, 18);
    let strat = (0usize..methods.len(), 0usize..paths.len());
    runner
        .run(&strat, |(m_idx, p_idx)| {
            let method = methods[m_idx];
            let path = paths[p_idx];
            let body = if method == "POST" { b"{}".as_slice() } else { b"".as_slice() };
            let resp = raw_http(edge_addr, method, path, &[], body).unwrap();
            proptest::prop_assert_eq!(
                resp.status,
                404,
                "edge_router must return 404 for {} {}, got {}",
                method,
                path,
                resp.status
            );
            let decision = resp.headers.get("x-shield-decision").map(String::as_str);
            proptest::prop_assert_ne!(
                decision,
                Some("pass-real"),
                "edge_router must NOT return x-shield-decision: pass-real for internal route {} {}",
                method,
                path
            );
            let robots = resp
                .headers
                .get("x-robots-tag")
                .map(String::as_str)
                .unwrap_or("");
            proptest::prop_assert!(
                robots.contains("noindex"),
                "edge_router explicit 404 for {method} {path} must emit X-Robots-Tag: noindex, nofollow; got {robots:?}"
            );
            Ok(())
        })
        .unwrap();
}
