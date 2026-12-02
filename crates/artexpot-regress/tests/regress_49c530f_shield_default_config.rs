use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, raw_http, wait_tcp_ready,
};
use proptest::prelude::*;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_49c530f_shield_loads_default_shield_json() {
    let bin = find_bin("artexpot-shield");
    let mut runner = det_runner(0x49c530f1, 4);
    let strat = "[a-z][a-z0-9]{4,12}";
    runner
        .run(&strat, |slug| {
            let tmp = tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            let custom_probe = format!("/custom-decoy-{slug}.env");

            // Write ONLY shield.json (no config.json) and launch artexpot-shield without --config.
            let cfg = json!({
                "mode": "observe",
                "probe_paths": [custom_probe],
                "site_seed": format!("seed-{slug}")
            });
            fs::write(
                state_dir.join("shield.json"),
                serde_json::to_vec_pretty(&cfg).unwrap(),
            )
            .unwrap();

            let key_path = tmp.path().join("s3_canary.key");
            let addr = free_loopback_addr();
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

            let resp = raw_http(addr, "GET", &custom_probe, &[], &[]).unwrap();
            let decision = resp
                .headers
                .get("x-shield-decision")
                .map(String::as_str)
                .unwrap_or("");
            prop_assert_eq!(
                decision,
                "observe-404",
                "artexpot-shield without --config must load <state-dir>/shield.json and classify {} as observe-404 (not pass-real)",
                custom_probe
            );
            Ok(())
        })
        .unwrap();
}
