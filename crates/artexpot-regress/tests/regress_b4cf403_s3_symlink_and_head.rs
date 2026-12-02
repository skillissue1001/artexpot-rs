use artexpot_regress::{
    ChildGuard, det_runner, find_bin, free_loopback_addr, raw_http, wait_tcp_ready,
};
use proptest::prelude::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn prop_b4cf403_s3_rejects_symlinks_in_list_and_get() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("buckets");
    let bucket = root.join("decoy-bucket");
    fs::create_dir_all(&bucket).unwrap();

    let outside_secret = tmp.path().join("outside-secret.txt");
    fs::write(&outside_secret, b"OUTSIDE_SECRET_DATA").unwrap();
    let real_file = bucket.join("legit.txt");
    fs::write(&real_file, b"LEGIT_DECOY_CONTENT").unwrap();
    let creds = tmp.path().join("creds.json");
    fs::write(
        &creds,
        r#"{"REGRESSAKID":{"buckets":["decoy-bucket"],"src":"regress"}}"#,
    )
    .unwrap();
    let auth = [("Authorization", "AWS REGRESSAKID:sig")];

    let addr = free_loopback_addr();
    let bin = find_bin("artexpot-s3");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        &addr.to_string(),
        "--root",
        root.to_str().unwrap(),
        "--creds-json",
        creds.to_str().unwrap(),
    ]);
    let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-s3");
    wait_tcp_ready(addr, &mut child, Duration::from_secs(5));

    let mut runner = det_runner(0xb4cf4031, 10);
    let strat = "[a-z][a-z0-9_-]{2,10}";
    runner
        .run(&strat, |slug| {
            let ext_name = format!("ext-{slug}.txt");
            let intra_name = format!("intra-{slug}.txt");
            let ext_link = bucket.join(&ext_name);
            let intra_link = bucket.join(&intra_name);
            let _ = fs::remove_file(&ext_link);
            let _ = fs::remove_file(&intra_link);
            symlink(&outside_secret, &ext_link).unwrap();
            symlink(&real_file, &intra_link).unwrap();

            let list_resp = raw_http(addr, "GET", "/decoy-bucket?list-type=2", &auth, &[]).unwrap();
            let list_xml = String::from_utf8_lossy(&list_resp.body);
            let ext_get = raw_http(
                addr,
                "GET",
                &format!("/decoy-bucket/{ext_name}"),
                &auth,
                &[],
            )
            .unwrap();
            let intra_get = raw_http(
                addr,
                "GET",
                &format!("/decoy-bucket/{intra_name}"),
                &auth,
                &[],
            )
            .unwrap();
            let intra_head = raw_http(
                addr,
                "HEAD",
                &format!("/decoy-bucket/{intra_name}"),
                &auth,
                &[],
            )
            .unwrap();

            let _ = fs::remove_file(&ext_link);
            let _ = fs::remove_file(&intra_link);

            prop_assert_eq!(list_resp.status, 200);
            prop_assert!(
                !list_xml.contains(&ext_name),
                "ListObjectsV2 must never list external symlink {ext_name}"
            );
            prop_assert!(
                !list_xml.contains(&intra_name),
                "ListObjectsV2 must never list intra-bucket symlink {intra_name}"
            );
            prop_assert_eq!(ext_get.status, 404, "GET external symlink must return 404");
            prop_assert_eq!(
                intra_get.status,
                404,
                "GET intra-bucket symlink must return 404"
            );
            prop_assert_eq!(
                intra_head.status,
                404,
                "HEAD intra-bucket symlink must return 404"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_b4cf403_s3_head_preserves_content_length() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("buckets");
    let bucket = root.join("head-bucket");
    fs::create_dir_all(&bucket).unwrap();

    let creds = tmp.path().join("creds.json");
    fs::write(
        &creds,
        r#"{"REGRESSAKID":{"buckets":["head-bucket"],"src":"regress"}}"#,
    )
    .unwrap();
    let auth = [("Authorization", "AWS REGRESSAKID:sig")];

    let addr = free_loopback_addr();
    let bin = find_bin("artexpot-s3");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        &addr.to_string(),
        "--root",
        root.to_str().unwrap(),
        "--creds-json",
        creds.to_str().unwrap(),
    ]);
    let mut child = ChildGuard::spawn(&mut cmd).expect("spawn artexpot-s3");
    wait_tcp_ready(addr, &mut child, Duration::from_secs(5));

    let mut runner = det_runner(0xb4cf4032, 16);
    let strat = (
        "[a-z][a-z0-9_-]{2,10}",
        prop::collection::vec(any::<u8>(), 1..=2048),
    );
    runner
        .run(&strat, |(slug, payload)| {
            let obj_name = format!("{slug}.bin");
            let obj_path = bucket.join(&obj_name);
            fs::write(&obj_path, &payload).unwrap();
            let resp = raw_http(
                addr,
                "HEAD",
                &format!("/head-bucket/{obj_name}"),
                &auth,
                &[],
            )
            .unwrap();
            let _ = fs::remove_file(&obj_path);

            prop_assert_eq!(resp.status, 200);
            prop_assert!(resp.body.is_empty(), "HEAD wire body must be empty");
            let cl = resp.headers.get("content-length").map(String::as_str);
            let expected = payload.len().to_string();
            prop_assert_eq!(
                cl,
                Some(expected.as_str()),
                "HEAD Content-Length must equal real object byte length {}",
                payload.len()
            );
            Ok(())
        })
        .unwrap();
}
