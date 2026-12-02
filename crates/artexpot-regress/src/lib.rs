use artexpot_proto::crypto::hmac_sha256;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const S3_BRIDGE_AUTH_DOMAIN: &[u8] = b"artexpot-shield:s3-bridge-auth:v1";

pub fn det_runner(seed_tag: u64, cases: u32) -> TestRunner {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&seed_tag.to_le_bytes());
    seed[8..16].copy_from_slice(&(seed_tag ^ 0x9e37_79b9_7f4a_7c15).to_le_bytes());
    seed[16..24].copy_from_slice(&seed_tag.rotate_left(17).to_le_bytes());
    seed[24..32].copy_from_slice(&(!seed_tag).to_le_bytes());
    let cfg = ProptestConfig {
        cases,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        ..ProptestConfig::default()
    };
    TestRunner::new_with_rng(cfg, TestRng::from_seed(RngAlgorithm::ChaCha, &seed))
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
pub fn find_bin(name: &str) -> PathBuf {
    if let Some(dir) = std::env::var_os("ARTEXPOT_BIN_DIR") {
        let p = PathBuf::from(dir).join(name);
        if p.exists() {
            return p;
        }
    }
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors().skip(1).take(6) {
        let candidate = ancestor.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "expected binary {name} in ancestor directory of {} (build workspace binaries first)",
        exe.display()
    );
}
pub struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { child: Some(child) })
    }

    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub fn free_loopback_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    l.local_addr().expect("local_addr")
}

pub fn wait_tcp_ready(addr: SocketAddr, child: &mut ChildGuard, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited early with status {status} before listening on {addr}");
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for daemon on {addr}");
}

#[derive(Debug, Clone)]
pub struct HttpResp {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

fn decode_chunked(mut src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&src[..pos])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let Ok(len) = usize::from_str_radix(len_str, 16) else {
            break;
        };
        src = &src[pos + 2..];
        if len == 0 || src.len() < len {
            break;
        }
        out.extend_from_slice(&src[..len]);
        src = &src[len..];
        if src.starts_with(b"\r\n") {
            src = &src[2..];
        }
    }
    out
}

pub fn raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<HttpResp> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server closed connection without HTTP response",
        ));
    }

    let hdr_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let head = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing status line"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad status line: {status_line}"),
            )
        })?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &buf[hdr_end + 4..];
    let decoded_body = if method.eq_ignore_ascii_case("HEAD") {
        raw_body.to_vec()
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResp {
        status,
        headers,
        body: decoded_body,
    })
}

pub fn sign_s3_bridge(canary_key: &[u8], ts: i64, body: &[u8]) -> String {
    let bridge_key = hmac_sha256(canary_key, &[S3_BRIDGE_AUTH_DOMAIN]);
    let ts_str = ts.to_string();
    let mac = hmac_sha256(&bridge_key, &[ts_str.as_bytes(), b".", body]);
    format!("sha256={}", hex::encode(mac))
}

pub fn read_canary_key_file(path: &Path) -> [u8; 32] {
    let txt = fs::read_to_string(path).expect("read canary key file");
    let bytes = hex::decode(txt.trim()).expect("hex decode canary key");
    assert_eq!(bytes.len(), 32, "expected 32-byte canary key");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}
