use artexpot_regress::{ChildGuard, det_runner, find_bin, free_loopback_addr, wait_tcp_ready};
use proptest::prelude::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_55e50e3_listener_enforces_0700_dirs_and_0600_secrets() {
    let bin = find_bin("artexpot-listener");
    let mut runner = det_runner(0x55e50e31, 4);
    let strat = "[a-z][a-z0-9_-]{2,10}";
    runner
        .run(&strat, |slug| {
            let tmp = tempdir().unwrap();
            let conf_dir = tmp.path().join(format!("conf-{slug}"));
            let log_dir = tmp.path().join(format!("logs-{slug}"));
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

            let conf_mode = fs::metadata(&conf_dir).unwrap().permissions().mode() & 0o777;
            let tls_mode = fs::metadata(conf_dir.join("tls"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let key_mode = fs::metadata(conf_dir.join("tls").join("privkey.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let token_mode = fs::metadata(conf_dir.join("link.token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;

            prop_assert_eq!(
                conf_mode,
                0o700,
                "conf_dir must have mode 0o700, got {:o}",
                conf_mode
            );
            prop_assert_eq!(
                tls_mode,
                0o700,
                "tls dir must have mode 0o700, got {:o}",
                tls_mode
            );
            prop_assert_eq!(
                key_mode,
                0o600,
                "privkey.pem must have mode 0o600, got {:o}",
                key_mode
            );
            prop_assert_eq!(
                token_mode,
                0o600,
                "link.token must have mode 0o600, got {:o}",
                token_mode
            );
            Ok(())
        })
        .unwrap();
}
