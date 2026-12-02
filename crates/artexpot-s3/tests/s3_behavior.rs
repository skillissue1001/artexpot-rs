use artexpot_s3::{
    DEFAULT_MTIME_SECS, S3Config, S3Credential, handle_s3, notify_shield_canary_hit, router,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use md5::{Digest, Md5};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn sample_cfg(root: PathBuf) -> (S3Config, HeaderMap) {
    let mut creds = HashMap::new();
    creds.insert(
        "AKIAEXAMPLE123".to_string(),
        S3Credential {
            buckets: vec!["backups".into()],
            src: Some("decoy".into()),
        },
    );
    let cfg = S3Config {
        root,
        creds,
        mtime_secs: DEFAULT_MTIME_SECS,
        log_path: None,
        shield_canary_key: None,
        shield_notify_url: None,
    };
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        HeaderValue::from_static(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request",
        ),
    );
    (cfg, h)
}

fn header_val<'a>(headers: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    xml.split(&open).nth(1)?.split(&close).next()
}

fn md5_hex(bytes: &[u8]) -> String {
    hex::encode(Md5::digest(bytes))
}

fn md5_file_oracle(path: &std::path::Path) -> String {
    use std::io::Read;
    let mut f = fs::File::open(path).unwrap();
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

#[test]
fn list_objects_reflects_in_place_overwrite_size_and_etag() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    fs::write(root.join("backups/a.txt"), b"hello").unwrap();

    let (cfg, h) = sample_cfg(root.clone());
    let l1 = String::from_utf8(handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h).body)
        .unwrap();
    assert_eq!(xml_tag(&l1, "Size"), Some("5"), "{l1}");
    let etag1 = format!("&#34;{}&#34;", md5_hex(b"hello"));
    assert_eq!(xml_tag(&l1, "ETag"), Some(etag1.as_str()), "{l1}");

    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(root.join("backups/a.txt"), b"hello world!!").unwrap();

    let get = handle_s3(&cfg, &Method::GET, "/backups/a.txt", "", &h);
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.body, b"hello world!!");
    let expected_md5 = md5_hex(b"hello world!!");
    assert_eq!(
        header_val(&get.headers, "etag"),
        Some(format!("\"{expected_md5}\"").as_str())
    );

    let l2 = String::from_utf8(handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h).body)
        .unwrap();
    assert_eq!(
        xml_tag(&l2, "Size"),
        Some("13"),
        "listing Size is stale after in-place overwrite: {l2}"
    );
    let expected_xml_etag = format!("&#34;{expected_md5}&#34;");
    assert_eq!(
        xml_tag(&l2, "ETag"),
        Some(expected_xml_etag.as_str()),
        "listing ETag is stale after in-place overwrite: {l2}"
    );

    // Same-length in-place overwrite after mtime tick must also refresh ETag.
    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(root.join("backups/a.txt"), b"HELLO WORLD!!").unwrap();
    let l3 = String::from_utf8(handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h).body)
        .unwrap();
    let expected_md5_3 = md5_hex(b"HELLO WORLD!!");
    let expected_xml_etag_3 = format!("&#34;{expected_md5_3}&#34;");
    assert_eq!(
        xml_tag(&l3, "ETag"),
        Some(expected_xml_etag_3.as_str()),
        "listing ETag is stale after same-length in-place overwrite: {l3}"
    );
}

#[test]
fn symlinked_root_serves_listed_objects_and_refuses_bucket_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("data");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(real.join("backups")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(real.join("backups/a.txt"), b"decoy").unwrap();
    fs::write(outside.join("secret.txt"), b"secret").unwrap();
    symlink(&outside, real.join("evil")).unwrap();

    let root = tmp.path().join("buckets-link");
    symlink(&real, &root).unwrap();

    let (mut cfg, h) = sample_cfg(root);
    let canary_key = [0x22u8; 32];
    cfg.shield_canary_key = Some(canary_key);
    cfg.creds
        .get_mut("AKIAEXAMPLE123")
        .unwrap()
        .buckets
        .push("evil".into());

    let list = handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h);
    let lx = String::from_utf8(list.body).unwrap();
    assert_eq!(list.status, StatusCode::OK);
    assert!(lx.contains("<Key>a.txt</Key>"), "{lx}");

    let get = handle_s3(&cfg, &Method::GET, "/backups/a.txt", "", &h);
    assert_eq!(
        get.status,
        StatusCode::OK,
        "listed object not retrievable under symlinked --root"
    );
    assert_eq!(get.body, b"decoy");

    let head = handle_s3(&cfg, &Method::HEAD, "/backups/a.txt", "", &h);
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(header_val(&head.headers, "content-length"), Some("5"));

    // Bucket symlinks inside the root stay refused.
    let evil = handle_s3(&cfg, &Method::GET, "/evil/secret.txt", "", &h);
    assert_eq!(evil.status, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&evil.body).contains("NoSuchBucket"));

    // Shield-HMAC ListBuckets discovers real buckets under a symlinked root and skips symlink buckets.
    let (ak, _, _) =
        artexpot_shield::canary::mint_s3_canary_credentials(&canary_key, "198.51.100.9", "site");
    let mut sh = HeaderMap::new();
    sh.insert(
        "authorization",
        HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential={ak}/20261201/us-east-1/s3/aws4_request"
        ))
        .unwrap(),
    );
    let buckets = String::from_utf8(handle_s3(&cfg, &Method::GET, "/", "", &sh).body).unwrap();
    assert!(buckets.contains("<Name>backups</Name>"), "{buckets}");
    assert!(!buckets.contains("<Name>evil</Name>"), "{buckets}");
}

#[tokio::test]
async fn shield_notify_url_empty_or_root_path_defaults_to_canary_hit_route() {
    for (suffix, expected_path) in [
        ("", "/internal/shield/s3-canary-hit"),
        ("/", "/internal/shield/s3-canary-hit"),
        ("/custom/hook", "/custom/hook"),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{suffix}", l.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string()
        });
        notify_shield_canary_hit(&url, &[7u8; 32], "203.0.113.9", "shield_hmac:abc")
            .await
            .unwrap();
        let line = tokio::time::timeout(std::time::Duration::from_secs(2), srv)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            line,
            format!("POST {expected_path} HTTP/1.1"),
            "unexpected request line for notify url {url}"
        );
    }
}

#[tokio::test]
async fn large_object_over_64mib_is_listed_headed_and_streamed_with_matching_etag() {
    use std::io::{Seek, SeekFrom, Write};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    let obj_path = root.join("backups/db-dump.sql.gz");
    let mut f = fs::File::create(&obj_path).unwrap();
    f.write_all(b"HDR-START").unwrap();
    f.seek(SeekFrom::Start(32 << 20)).unwrap();
    f.write_all(b"MID-32M").unwrap();
    f.seek(SeekFrom::Start(64 << 20)).unwrap();
    f.write_all(b"TAIL-END!").unwrap();
    f.sync_data().unwrap();
    let large_len = f.metadata().unwrap().len();
    assert_eq!(large_len, (64 << 20) + 9);
    drop(f);

    let expected_md5 = md5_file_oracle(&obj_path);
    let expected_quoted_etag = format!("\"{expected_md5}\"");
    let expected_xml_etag = format!("&#34;{expected_md5}&#34;");
    let expected_len_str = large_len.to_string();

    let (cfg, h) = sample_cfg(root);
    let lx = String::from_utf8(handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h).body)
        .unwrap();
    assert!(
        lx.contains("<Key>db-dump.sql.gz</Key>"),
        "64 MiB+1 object missing from listing: {lx}"
    );
    assert_eq!(
        xml_tag(&lx, "Size"),
        Some(expected_len_str.as_str()),
        "{lx}"
    );
    assert_eq!(
        xml_tag(&lx, "ETag"),
        Some(expected_xml_etag.as_str()),
        "{lx}"
    );

    let head = handle_s3(&cfg, &Method::HEAD, "/backups/db-dump.sql.gz", "", &h);
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(
        header_val(&head.headers, "content-length"),
        Some(expected_len_str.as_str())
    );
    assert_eq!(
        header_val(&head.headers, "etag"),
        Some(expected_quoted_etag.as_str())
    );

    // Live HTTP GET must stream all 64 MiB + 1 bytes with matching Content-Length and ETag.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(Arc::new(cfg));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let mut sock = TcpStream::connect(addr).await.unwrap();
    let req = "GET /backups/db-dump.sql.gz HTTP/1.1\r\n\
               Host: localhost\r\n\
               Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request\r\n\
               Connection: close\r\n\r\n";
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();

    let mut head_buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut body_hasher = Md5::new();
    let mut body_bytes = 0u64;
    let mut header_end = None;
    loop {
        let n = sock.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        if header_end.is_none() {
            head_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let tail = &head_buf[pos + 4..];
                body_hasher.update(tail);
                body_bytes += tail.len() as u64;
            }
        } else {
            body_hasher.update(&chunk[..n]);
            body_bytes += n as u64;
        }
    }
    srv.abort();

    let pos = header_end.expect("response must include HTTP headers");
    let head_str = String::from_utf8_lossy(&head_buf[..pos]);
    assert!(head_str.starts_with("HTTP/1.1 200 OK"), "{head_str}");
    assert!(
        head_str
            .to_ascii_lowercase()
            .contains(&format!("content-length: {large_len}")),
        "{head_str}"
    );
    assert!(
        head_str.contains(&format!("etag: {expected_quoted_etag}"))
            || head_str.contains(&format!("ETag: {expected_quoted_etag}")),
        "{head_str}"
    );
    assert_eq!(body_bytes, large_len);
    assert_eq!(hex::encode(body_hasher.finalize()), expected_md5);
}

#[test]
fn fifo_object_returns_404_without_blocking_and_is_omitted_from_listing() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    fs::write(root.join("backups/normal.txt"), b"ok").unwrap();
    let fifo = root.join("backups/pipe.txt");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );

    let (cfg, h) = sample_cfg(root);
    let list = String::from_utf8(handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &h).body)
        .unwrap();
    assert!(list.contains("<Key>normal.txt</Key>"), "{list}");
    assert!(
        !list.contains("pipe.txt"),
        "FIFO must be omitted from listing: {list}"
    );

    for method in [Method::GET, Method::HEAD] {
        let (tx, rx) = mpsc::channel();
        let (c, hh, mm) = (cfg.clone(), h.clone(), method.clone());
        std::thread::spawn(move || {
            let reply = handle_s3(&c, &mm, "/backups/pipe.txt", "", &hh);
            let _ = tx.send((
                reply.status,
                String::from_utf8_lossy(&reply.body).into_owned(),
            ));
        });
        let res = rx.recv_timeout(Duration::from_secs(1));
        if res.is_err() {
            // Unblock a stuck FIFO open so the test process exits cleanly.
            let _ = fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        let (status, body) =
            res.unwrap_or_else(|e| panic!("{method} /backups/pipe.txt (FIFO) timed out: {e:?}"));
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} FIFO must return 404"
        );
        if method == Method::GET {
            assert!(body.contains("NoSuchKey"), "{body}");
        }
    }
}

async fn read_http_get_object(
    addr: SocketAddr,
    path: &str,
) -> Result<(StatusCode, Option<u64>, Option<String>, u64, String), std::io::Error> {
    let mut sock = TcpStream::connect(addr).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request\r\n\
         Connection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).await?;
    sock.flush().await?;

    let mut head_buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut body_hasher = Md5::new();
    let mut body_bytes = 0u64;
    let mut header_end = None;
    loop {
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if header_end.is_none() {
            head_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let tail = &head_buf[pos + 4..];
                body_hasher.update(tail);
                body_bytes += tail.len() as u64;
            }
        } else {
            body_hasher.update(&chunk[..n]);
            body_bytes += n as u64;
        }
    }
    let pos = header_end.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "missing HTTP headers")
    })?;
    let head_str = String::from_utf8_lossy(&head_buf[..pos]);
    let code: u16 = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let content_length = head_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<u64>().ok())?
    });
    let etag = head_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("etag")
            .then(|| v.trim().trim_matches('"').to_string())
    });
    Ok((
        status,
        content_length,
        etag,
        body_bytes,
        hex::encode(body_hasher.finalize()),
    ))
}

#[tokio::test]
async fn large_get_through_live_router_aborts_on_in_place_rewrite_and_matches_when_unchanged() {
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    let obj_path = root.join("backups/big.bin");
    let len = (2 << 20) + 1;
    fs::write(&obj_path, vec![b'X'; len]).unwrap();
    let expected_x_md5 = md5_file_oracle(&obj_path);

    let (cfg, h) = sample_cfg(root);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(Arc::new(cfg.clone()));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Unchanged 2 MiB object streams completely with matching ETag.
    let (status, cl, etag, body_bytes, body_md5) = read_http_get_object(addr, "/backups/big.bin")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cl, Some(len as u64));
    assert_eq!(body_bytes, len as u64);
    assert_eq!(etag.as_deref(), Some(expected_x_md5.as_str()));
    assert_eq!(body_md5, expected_x_md5);

    // Concurrent same-size in-place rewrites must never produce a complete body whose MD5 != ETag.
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, p2) = (Arc::clone(&stop), obj_path.clone());
    let writer = std::thread::spawn(move || {
        let f = fs::OpenOptions::new().write(true).open(&p2).unwrap();
        let (x, y) = (vec![b'X'; len], vec![b'Y'; len]);
        let mut i = 0u64;
        while !s2.load(Ordering::Relaxed) {
            f.write_all_at(if i.is_multiple_of(2) { &y } else { &x }, 0)
                .unwrap();
            i += 1;
        }
    });

    let mut live_mismatched_complete = 0usize;
    let mut live_aborted_or_incomplete = 0usize;
    for _ in 0..30 {
        match read_http_get_object(addr, "/backups/big.bin").await {
            Err(_) => live_aborted_or_incomplete += 1,
            Ok((st, cl, etag, body_bytes, body_md5)) => {
                if st != StatusCode::OK || cl != Some(body_bytes) {
                    live_aborted_or_incomplete += 1;
                } else if etag.as_deref() != Some(body_md5.as_str()) {
                    live_mismatched_complete += 1;
                }
            }
        }
    }

    let mut direct_mismatched = 0usize;
    for _ in 0..20 {
        let r = handle_s3(&cfg, &Method::GET, "/backups/big.bin", "", &h);
        if r.status == StatusCode::OK {
            let etag = header_val(&r.headers, "etag")
                .map(|v| v.trim_matches('"'))
                .unwrap_or("");
            if md5_hex(&r.body) != etag {
                direct_mismatched += 1;
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    srv.abort();

    assert_eq!(
        live_mismatched_complete, 0,
        "live router served {live_mismatched_complete} complete bodies whose MD5 differed from ETag"
    );
    assert_eq!(
        direct_mismatched, 0,
        "handle_s3 served {direct_mismatched} bodies whose MD5 differed from ETag"
    );
    assert!(
        live_aborted_or_incomplete > 0,
        "expected at least one aborted/incomplete live stream during concurrent rewrite"
    );
}

async fn get_streamed_with_midstream_hook<F>(
    cfg: S3Config,
    path: &str,
    trigger_after_bytes: usize,
    hook: F,
) -> (StatusCode, Option<u64>, Option<String>, u64, String)
where
    F: FnOnce(),
{
    let srv_sock = tokio::net::TcpSocket::new_v4().unwrap();
    srv_sock.set_reuseaddr(true).unwrap();
    let _ = srv_sock.set_send_buffer_size(4096);
    srv_sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = srv_sock.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(Arc::new(cfg));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let cli_sock = tokio::net::TcpSocket::new_v4().unwrap();
    let _ = cli_sock.set_recv_buffer_size(4096);
    let mut sock = cli_sock.connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request\r\n\
         Connection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();

    let mut head_buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let mut body_hasher = Md5::new();
    let mut body_bytes = 0u64;
    let mut header_end = None;
    let mut pending_hook = Some(hook);
    loop {
        let n = match sock.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if header_end.is_none() {
            head_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                let tail = &head_buf[pos + 4..];
                body_hasher.update(tail);
                body_bytes += tail.len() as u64;
            }
        } else {
            body_hasher.update(&chunk[..n]);
            body_bytes += n as u64;
        }
        if body_bytes as usize >= trigger_after_bytes
            && let Some(f) = pending_hook.take()
        {
            f();
        }
    }
    srv.abort();
    assert!(
        pending_hook.is_none(),
        "mid-stream hook never fired (body_bytes={body_bytes})"
    );

    let pos = header_end.expect("response must include HTTP headers");
    let head_str = String::from_utf8_lossy(&head_buf[..pos]);
    let code: u16 = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let content_length = head_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<u64>().ok())?
    });
    let etag = head_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("etag")
            .then(|| v.trim().trim_matches('"').to_string())
    });
    (
        status,
        content_length,
        etag,
        body_bytes,
        hex::encode(body_hasher.finalize()),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_get_completes_when_object_chmodded_mid_stream() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    let obj_path = root.join("backups/chmod-2m.bin");
    let len = 2 << 20;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    fs::write(&obj_path, &payload).unwrap();
    let expected_md5 = md5_hex(&payload);

    let (cfg, _) = sample_cfg(root);
    let obj_for_hook = obj_path.clone();
    let (status, cl, etag, body_bytes, body_md5) =
        get_streamed_with_midstream_hook(cfg, "/backups/chmod-2m.bin", 64 * 1024, move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&obj_for_hook, fs::Permissions::from_mode(0o640)).unwrap();
        })
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(cl, Some(len as u64));
    assert_eq!(
        body_bytes, len as u64,
        "2 MiB download aborted on mid-stream chmod (received {body_bytes}/{len} bytes)"
    );
    assert_eq!(etag.as_deref(), Some(expected_md5.as_str()));
    assert_eq!(body_md5, expected_md5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_get_completes_when_object_replaced_by_rename_mid_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buckets");
    fs::create_dir_all(root.join("backups")).unwrap();
    let obj_path = root.join("backups/rename-2m.bin");
    let tmp_path = root.join("backups/.rename-2m.bin.tmp");
    let len = 2 << 20;
    let payload: Vec<u8> = (0..len).map(|i| ((i * 7) % 251) as u8).collect();
    fs::write(&obj_path, &payload).unwrap();
    let expected_md5 = md5_hex(&payload);

    let (cfg, h) = sample_cfg(root);
    let obj_for_hook = obj_path.clone();
    let tmp_for_hook = tmp_path.clone();
    let (status, cl, etag, body_bytes, body_md5) = get_streamed_with_midstream_hook(
        cfg.clone(),
        "/backups/rename-2m.bin",
        64 * 1024,
        move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::write(&tmp_for_hook, b"replaced-version").unwrap();
            fs::rename(&tmp_for_hook, &obj_for_hook).unwrap();
        },
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(cl, Some(len as u64));
    assert_eq!(
        body_bytes, len as u64,
        "2 MiB download aborted on mid-stream atomic rename (received {body_bytes}/{len} bytes)"
    );
    assert_eq!(etag.as_deref(), Some(expected_md5.as_str()));
    assert_eq!(body_md5, expected_md5);

    // Subsequent GET sees the newly renamed version.
    let next = handle_s3(&cfg, &Method::GET, "/backups/rename-2m.bin", "", &h);
    assert_eq!(next.status, StatusCode::OK);
    assert_eq!(next.body, b"replaced-version");
}
