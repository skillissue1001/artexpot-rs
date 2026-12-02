use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, now_unix_secs, raw_http,
    read_canary_key_file, sign_s3_bridge, wait_tcp_ready,
};
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, SinkError, SinkFuture, WafBlockSink,
};
use proptest::prelude::*;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_6603650_config_rejects_internal_route_shadowing() {
    let ctl = find_bin("artexpot-ctl");
    let mut runner = det_runner(0x66036501, 12);
    let internal_path = prop_oneof![
        Just("/internal".to_string()),
        "[a-z][a-z0-9_-]{1,12}".prop_map(|s| format!("/internal/{s}")),
        "[a-z][a-z0-9_-]{1,8}".prop_map(|s| format!("/internal/shield/{s}")),
    ];
    let strat = (internal_path, 0usize..=3);

    runner
        .run(&strat, |(bad_path, slot)| {
            let tmp = tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();

            let cfg = match slot {
                0 => json!({ "probe_paths": [bad_path], "site_seed": "seed1" }),
                1 => json!({ "sensor_path": bad_path, "site_seed": "seed1" }),
                2 => json!({ "beacon_path": bad_path, "site_seed": "seed1" }),
                _ => json!({ "journey_prefix": format!("{bad_path}/"), "site_seed": "seed1" }),
            };
            fs::write(
                state_dir.join("shield.json"),
                serde_json::to_vec_pretty(&cfg).unwrap(),
            )
            .unwrap();

            let out = Command::new(&ctl)
                .args([
                    "--shield-state-dir",
                    state_dir.to_str().unwrap(),
                    "shield",
                    "status",
                ])
                .output()
                .expect("run artexpot-ctl shield status");

            prop_assert!(
                !out.status.success(),
                "shield config shadowing reserved route {bad_path} (slot={slot}) must be rejected"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_6603650_sensor_guards_webdriver_and_privacy() {
    let shield = find_bin("artexpot-shield");
    let ctl = find_bin("artexpot-ctl");
    let mut runner = det_runner(0x66036502, 4);
    let strat = "[a-z][a-z0-9_-]{4,14}";

    runner
        .run(&strat, |seed| {
            let tmp = tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            fs::write(
                state_dir.join("shield.json"),
                serde_json::to_vec_pretty(&json!({
                    "mode": "observe",
                    "site_seed": seed,
                }))
                .unwrap(),
            )
            .unwrap();

            let key_path = tmp.path().join("s3_canary.key");
            let addr = free_loopback_addr();
            let mut cmd = Command::new(&shield);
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

            let js_resp = raw_http(addr, "GET", "/__shield/watch.js", &[], &[]).unwrap();
            prop_assert_eq!(js_resp.status, 200);
            let js = String::from_utf8_lossy(&js_resp.body);

            prop_assert!(
                js.contains("navigator.webdriver === true") || js.contains("navigator.webdriver===true"),
                "sensor JS must guard telemetry strictly behind navigator.webdriver === true; got:\n{js}"
            );
            prop_assert!(
                js.contains("credentials: \"omit\"") || js.contains("credentials:\"omit\""),
                "sensor JS must use cookieless credentials: omit"
            );
            prop_assert!(
                js.contains("referrerPolicy: \"no-referrer\"") || js.contains("referrerPolicy:\"no-referrer\""),
                "sensor JS must set referrerPolicy: no-referrer"
            );
            prop_assert!(!js.contains("sendBeacon"), "sensor JS must not use sendBeacon");
            prop_assert!(!js.contains("timeZone"), "sensor JS must not fingerprint timezone");
            prop_assert!(!js.contains("screen.width"), "sensor JS must not fingerprint screen.width");

            let snip = Command::new(&ctl)
                .args([
                    "--shield-state-dir",
                    state_dir.to_str().unwrap(),
                    "shield",
                    "snippet",
                    "--origin",
                    "https://example.invalid",
                ])
                .output()
                .expect("run artexpot-ctl shield snippet");
            prop_assert!(snip.status.success());
            let snip_json: serde_json::Value = serde_json::from_slice(&snip.stdout).unwrap();
            let script_tag = snip_json
                .get("script_tag")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            prop_assert!(
                script_tag.contains("referrerpolicy=\"no-referrer\""),
                "snippet script_tag must include referrerpolicy=\"no-referrer\"; got: {script_tag}"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_6603650_mode_off_pause_sync_stops_blocks() {
    let shield = find_bin("artexpot-shield");
    let mut runner = det_runner(0x66036503, 4);
    let strat = 10u8..=240u8;

    runner
        .run(&strat, |octet| {
            let tmp = tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            fs::write(
                state_dir.join("shield.json"),
                serde_json::to_vec_pretty(&json!({
                    "mode": "enforce",
                    "site_seed": format!("pause-seed-{octet}"),
                    "trusted_proxies": ["127.0.0.1/32"]
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                state_dir.join("policy.json"),
                serde_json::to_vec_pretty(&json!({
                    "mode": "enforce",
                    "paused": false,
                    "policy_gen": 1,
                    "updated_at": "2026-12-01T00:00:00Z"
                }))
                .unwrap(),
            )
            .unwrap();

            let key_path = tmp.path().join("s3_canary.key");
            let addr = free_loopback_addr();
            let mut cmd = Command::new(&shield);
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

            let attacker_ip = format!("198.51.100.{octet}");
            // 1. Establish decoy lead while unpaused
            let decoy = raw_http(
                addr,
                "GET",
                "/.env",
                &[("X-Forwarded-For", &attacker_ip)],
                &[],
            )
            .unwrap();
            prop_assert_eq!(decoy.status, 200);

            // 2. Flip policy.json on disk to paused=true (keeping mode=enforce) so
            //    ShieldEngine::sync_from_disk() MUST sync paused into BlockCoordinator.
            fs::write(
                state_dir.join("policy.json"),
                serde_json::to_vec_pretty(&json!({
                    "mode": "enforce",
                    "paused": true,
                    "policy_gen": 2,
                    "updated_at": "2026-12-01T00:01:00Z"
                }))
                .unwrap(),
            )
            .unwrap();

            // 3. Send a valid signed S3 canary hit for attacker_ip. Later releases escalate only the
            //    source bound to the credential tag minted into the decoy, and need a one-time nonce;
            //    earlier releases read only `source` and ignore the extra fields.
            let canary_key = read_canary_key_file(&key_path);
            let decoy_text = String::from_utf8_lossy(&decoy.body);
            let cred_src = decoy_text
                .lines()
                .find_map(|l| l.trim().strip_prefix("AWS_ACCESS_KEY_ID="))
                .map(str::trim)
                .filter(|ak| ak.len() == 20)
                .map(|ak| format!("shield_hmac:{}", ak[4..12].to_ascii_lowercase()));
            let mut req = json!({ "source": attacker_ip, "nonce": format!("{:032x}", 0x6603_6503_u128 << 64 | octet as u128) });
            if let Some(c) = &cred_src {
                req["cred_src"] = json!(c);
            }
            let body = serde_json::to_vec(&req).unwrap();
            let ts = now_unix_secs();
            let ts_str = ts.to_string();
            let sig = sign_s3_bridge(&canary_key, ts, &body);

            let hit = raw_http(
                addr,
                "POST",
                "/internal/shield/s3-canary-hit",
                &[
                    ("Content-Type", "application/json"),
                    ("X-Shield-S3-Timestamp", &ts_str),
                    ("X-Shield-S3-Signature", &sig),
                ],
                &body,
            )
            .unwrap();
            prop_assert_eq!(hit.status, 200);
            let v: serde_json::Value = serde_json::from_slice(&hit.body).unwrap();
            prop_assert_eq!(
                v.get("escalated").and_then(|b| b.as_bool()),
                Some(false),
                "when policy.json has paused=true, ShieldEngine::sync_from_disk must sync paused into BlockCoordinator and refuse to escalate/block; got {}",
                v
            );
            Ok(())
        })
        .unwrap();
}

#[derive(Debug, Default)]
struct CountingSink {
    upserts: AtomicU32,
    deletes: AtomicU32,
}

impl WafBlockSink for CountingSink {
    fn name(&self) -> &'static str {
        "counting-test"
    }

    fn upsert_block<'a>(
        &'a self,
        _source: &'a str,
        _expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        self.upserts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn delete_blocks<'a>(
        &'a self,
        _sources: &'a [String],
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn prop_6603650_recover_reconcile_respects_write_budget() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = det_runner(0x66036504, 12);
    let strat = 1u32..=4u32;

    runner
        .run(&strat, |max_writes| {
            rt.block_on(async {
                let tmp = tempdir().unwrap();
                let local = Arc::new(LocalBlockSink::load(tmp.path(), 0).unwrap());
                let sink = Arc::new(CountingSink::default());
                let coord = BlockCoordinator::new(
                    tmp.path(),
                    local,
                    Some(sink.clone() as Arc<dyn WafBlockSink>),
                    max_writes,
                );

                // Spend the write budget with block_source calls. Later releases keep the last
                // write of each window for pause and clamp the budget to at least 2, so fewer
                // blocks may reach the remote sink; every block still runs.
                for i in 0..max_writes {
                    let ip = format!("203.0.113.{}", i + 1);
                    coord.block_source(&ip, 60).await.unwrap();
                }
                let budget = max_writes.max(2);
                let upserts_used = sink.upserts.load(Ordering::SeqCst);
                prop_assert!(
                    (1..=max_writes).contains(&upserts_used),
                    "expected 1..={} remote upserts, got {}",
                    max_writes,
                    upserts_used
                );

                // Simulate WAF outage and pause shield -> queues pending deletes without consuming budget.
                coord.mark_waf_outage();
                coord.pause_shield().await.unwrap();

                // Budget is already exhausted: recover_and_reconcile MUST NOT issue a remote delete!
                let reconciled = coord.recover_and_reconcile().await.unwrap();
                let deletes_issued = sink.deletes.load(Ordering::SeqCst);
                prop_assert_eq!(
                    reconciled,
                    0,
                    "recover_and_reconcile must defer pending deletes when api_writes >= max_api_writes ({})",
                    max_writes
                );
                prop_assert_eq!(
                    deletes_issued,
                    0,
                    "remote delete_blocks must not be called past max_api_writes ({})",
                    max_writes
                );
                prop_assert!(
                    upserts_used + deletes_issued <= budget,
                    "remote writes {} exceed the window budget {}",
                    upserts_used + deletes_issued,
                    budget
                );
                Ok(())
            })
        })
        .unwrap();
}
