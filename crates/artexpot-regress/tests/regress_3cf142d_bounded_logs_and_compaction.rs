use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, now_unix_secs, raw_http, wait_tcp_ready,
};
use proptest::prelude::*;
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_3cf142d_jsonl_rotates_at_max_log_bytes() {
    let bin = find_bin("artexpot-s3");
    let mut runner = det_runner(0x3cf142d1, 4);
    let strat = 256u64..=640u64;

    runner
        .run(&strat, |max_bytes| {
            let tmp = tempdir().unwrap();
            let root = tmp.path().join("buckets");
            let bucket = root.join("rot-bucket");
            fs::create_dir_all(&bucket).unwrap();
            fs::write(bucket.join("obj.txt"), b"hello-rotation").unwrap();

            let creds = tmp.path().join("creds.json");
            fs::write(
                &creds,
                r#"{"REGRESSAKID":{"buckets":["rot-bucket"],"src":"regress"}}"#,
            )
            .unwrap();
            let log_path = tmp.path().join("s3_access.jsonl");
            let rotated_path = tmp.path().join("s3_access.jsonl.1");

            let addr = free_loopback_addr();
            let mut cmd = Command::new(&bin);
            cmd.env("ARTEXPOT_MAX_LOG_BYTES", max_bytes.to_string());
            cmd.args([
                "--listen",
                &addr.to_string(),
                "--root",
                root.to_str().unwrap(),
                "--creds-json",
                creds.to_str().unwrap(),
                "--log",
                log_path.to_str().unwrap(),
            ]);
            let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-s3");
            wait_tcp_ready(addr, &mut child, Duration::from_secs(5));

            // Each access log line is ~140+ bytes; 16 requests easily exceed 640 bytes.
            for i in 0..16 {
                let resp = raw_http(
                    addr,
                    "GET",
                    "/rot-bucket/obj.txt",
                    &[
                        ("Authorization", "AWS REGRESSAKID:sig"),
                        (
                            "User-Agent",
                            &format!("regress-rot-agent-{i:02}-padding-0123456789"),
                        ),
                    ],
                    &[],
                )
                .unwrap();
                prop_assert_eq!(resp.status, 200);
            }
            drop(child);

            prop_assert!(
                rotated_path.exists(),
                "expected rotated JSONL log {} when ARTEXPOT_MAX_LOG_BYTES={max_bytes}",
                rotated_path.display()
            );
            let active_len = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
            prop_assert!(
                active_len <= max_bytes + 512,
                "active log must remain bounded after rotation: len={active_len} cap={max_bytes}"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_3cf142d_replay_cache_compacts_expired_on_load() {
    let bin = find_bin("artexpot-listener");
    let mut runner = det_runner(0x3cf142d2, 4);
    let strat = (5usize..=20, 1usize..=5);

    runner
        .run(&strat, |(expired_count, active_count)| {
            let tmp = tempdir().unwrap();
            let conf_dir = tmp.path().join("conf");
            let log_dir = tmp.path().join("logs");
            fs::create_dir_all(&log_dir).unwrap();

            let now = now_unix_secs();
            let mut lines = String::new();
            for i in 0..expired_count {
                lines.push_str(&format!("expired_{i:04} {}\n", now - 3600 - (i as i64)));
            }
            for i in 0..active_count {
                lines.push_str(&format!("active_{i:04} {}\n", now + 3600 + (i as i64)));
            }
            let seen_path = log_dir.join("seen_hellos.log");
            fs::write(&seen_path, &lines).unwrap();

            let addr = free_loopback_addr();
            let mut cmd = Command::new(&bin);
            cmd.args([
                "--listen",
                &addr.to_string(),
                "--conf-dir",
                conf_dir.to_str().unwrap(),
                "--log-dir",
                log_dir.to_str().unwrap(),
            ]);
            let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-listener");
            wait_tcp_ready(addr, &mut child, Duration::from_secs(5));
            drop(child);

            let after = fs::read_to_string(&seen_path).unwrap();
            let retained: Vec<&str> = after.lines().filter(|l| !l.trim().is_empty()).collect();
            prop_assert_eq!(
                retained.len(),
                active_count,
                "seen_hellos.log must compact expired entries on startup: expected {} active lines, got {}",
                active_count,
                retained.len()
            );
            for i in 0..active_count {
                let needle = format!("active_{i:04} ");
                prop_assert!(
                    retained.iter().any(|l| l.starts_with(&needle)),
                    "active entry {needle} must survive compaction"
                );
            }
            Ok(())
        })
        .unwrap();
}
