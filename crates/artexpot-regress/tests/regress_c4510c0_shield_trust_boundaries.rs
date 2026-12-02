use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, raw_http, wait_tcp_ready,
};
use artexpot_shield::config::ShieldConfig;
use proptest::prelude::*;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_c4510c0_s3_canary_hit_rejects_unauthenticated() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join("shield.json"),
        serde_json::to_vec_pretty(&json!({
            "mode": "enforce",
            "site_seed": "seed-c4510c0-s3",
            "trusted_proxies": ["127.0.0.1/32"]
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

    let mut runner = det_runner(0xc4510c01, 12);
    let strat = (1u8..=250u8, any::<bool>());
    runner
        .run(&strat, |(octet, send_bad_sig)| {
            let ip = format!("198.51.100.{octet}");
            let body = serde_json::to_vec(&json!({ "source": ip })).unwrap();
            let resp = if send_bad_sig {
                raw_http(
                    addr,
                    "POST",
                    "/internal/shield/s3-canary-hit",
                    &[
                        ("Content-Type", "application/json"),
                        ("X-Shield-S3-Timestamp", "1700000000"),
                        ("X-Shield-S3-Signature", "sha256=0000000000000000"),
                    ],
                    &body,
                )
                .unwrap()
            } else {
                raw_http(
                    addr,
                    "POST",
                    "/internal/shield/s3-canary-hit",
                    &[("Content-Type", "application/json")],
                    &body,
                )
                .unwrap()
            };
            prop_assert_eq!(
                resp.status,
                401,
                "unauthenticated POST /internal/shield/s3-canary-hit must return 401, got {}",
                resp.status
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_c4510c0_untrusted_proxy_headers_ignored() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    // trusted_proxies explicitly excludes 127.0.0.1!
    fs::write(
        state_dir.join("shield.json"),
        serde_json::to_vec_pretty(&json!({
            "mode": "observe",
            "site_seed": "seed-c4510c0-proxy",
            "trusted_proxies": ["10.99.99.99/32"]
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

    let decoys = [
        "/.env",
        "/.git/config",
        "/.aws/credentials",
        "/backup.sql",
        "/wp-config.php",
    ];
    let mut runner = det_runner(0xc4510c02, 12);
    let strat = (0usize..decoys.len(), 1u8..=250u8);
    runner
        .run(&strat, |(idx, octet)| {
            let path = decoys[idx];
            let spoof_ip = format!("203.0.113.{octet}");
            let resp = raw_http(
                addr,
                "GET",
                path,
                &[
                    ("X-Shield-Verified-Bot", "1"),
                    ("X-Forwarded-For", &spoof_ip),
                ],
                &[],
            )
            .unwrap();
            let decision = resp
                .headers
                .get("x-shield-decision")
                .map(String::as_str)
                .unwrap_or("");
            prop_assert_eq!(
                decision,
                "observe-404",
                "untrusted peer sending spoofed X-Shield-Verified-Bot: 1 on {} must NOT bypass decoy to pass-real",
                path
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_c4510c0_internal_status_requires_bearer_token() {
    let bin = find_bin("artexpot-shield");
    let mut runner = det_runner(0xc4510c03, 4);
    let strat = "[A-Za-z0-9]{16,28}";

    runner
        .run(&strat, |token| {
            let tmp = tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            fs::write(
                state_dir.join("shield.json"),
                serde_json::to_vec_pretty(&json!({
                    "mode": "observe",
                    "site_seed": "seed-c4510c0-status"
                }))
                .unwrap(),
            )
            .unwrap();

            let key_path = tmp.path().join("s3_canary.key");
            let addr = free_loopback_addr();
            let mut cmd = Command::new(&bin);
            cmd.env("ARTEXPOT_SHIELD_INTERNAL_TOKEN", &token);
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

            let no_auth = raw_http(addr, "GET", "/internal/shield/status", &[], &[]).unwrap();
            prop_assert_eq!(
                no_auth.status,
                401,
                "GET /internal/shield/status without Bearer token must return 401 when ARTEXPOT_SHIELD_INTERNAL_TOKEN is set"
            );

            let wrong_auth = raw_http(
                addr,
                "GET",
                "/internal/shield/status",
                &[("Authorization", "Bearer wrong-token-value")],
                &[],
            )
            .unwrap();
            prop_assert_eq!(wrong_auth.status, 401);

            let good_hdr = format!("Bearer {token}");
            let good_auth = raw_http(
                addr,
                "GET",
                "/internal/shield/status",
                &[("Authorization", &good_hdr)],
                &[],
            )
            .unwrap();
            prop_assert_eq!(good_auth.status, 200);
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_c4510c0_shield_config_debug_redacts_webhook_secret() {
    let mut runner = det_runner(0xc4510c04, 24);
    let strat = "[A-Za-z0-9]{12,32}";
    runner
        .run(&strat, |secret| {
            let cfg = ShieldConfig {
                webhook_secret: Some(secret.clone()),
                ..ShieldConfig::default()
            };
            let dbg = format!("{cfg:?}");
            prop_assert!(
                !dbg.contains(&secret),
                "ShieldConfig Debug output must never leak plaintext webhook_secret"
            );
            prop_assert!(
                dbg.contains("[REDACTED]"),
                "ShieldConfig Debug output must show [REDACTED] for webhook_secret"
            );
            Ok(())
        })
        .unwrap();
}
