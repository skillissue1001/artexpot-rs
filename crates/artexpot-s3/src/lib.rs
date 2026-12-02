//! Read-only S3-compatible decoy endpoint (MinIO persona).

use artexpot_proto::state::{
    append_jsonl_value, format_utc_http_date, format_utc_iso_millis, format_utc_rfc3339_now,
    now_unix_i64,
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
};
use futures_core::Stream;
use md5::{Digest, Md5};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, ReadBuf};

pub const DEFAULT_MTIME_SECS: i64 = 1_795_659_000;
const INLINE_READ_LIMIT: u64 = 1 << 20;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const ETAG_CACHE_MAX_ENTRIES: usize = 4096;
const DEFAULT_SHIELD_NOTIFY_PATH: &str = "/internal/shield/s3-canary-hit";
const OWNER_XML: &str = "<Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner>";
const HOST_ID: &str = "dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8";
const XML_HDR: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
const S3_NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryStamp {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    len: u64,
}

#[derive(Clone)]
struct BucketFile {
    rel: String,
    path: PathBuf,
    stamp: EntryStamp,
    size: u64,
    etag: String,
}
#[derive(Clone)]
struct BucketCacheEntry {
    dir_stamps: Vec<(PathBuf, EntryStamp)>,
    files: Arc<Vec<BucketFile>>,
}
type RootBucketsEntry = (EntryStamp, Arc<Vec<String>>);
type EtagCacheEntry = (EntryStamp, [u8; 16]);
static BUCKET_CACHE: LazyLock<Mutex<HashMap<PathBuf, BucketCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static ROOT_BUCKETS_CACHE: LazyLock<Mutex<HashMap<PathBuf, RootBucketsEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static ETAG_CACHE: LazyLock<Mutex<HashMap<PathBuf, EtagCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Credential {
    pub buckets: Vec<String>,
    #[serde(default)]
    pub src: Option<String>,
}
#[derive(Clone)]
pub struct S3Config {
    pub root: PathBuf,
    pub creds: HashMap<String, S3Credential>,
    pub mtime_secs: i64,
    pub log_path: Option<PathBuf>,
    pub shield_canary_key: Option<[u8; 32]>,
    pub shield_notify_url: Option<String>,
}
impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("root", &self.root)
            .field("creds", &self.creds.len())
            .field("mtime_secs", &self.mtime_secs)
            .field("log_path", &self.log_path)
            .field(
                "shield_canary_key",
                &self.shield_canary_key.map(|_| "<redacted>"),
            )
            .field("shield_notify_url", &self.shield_notify_url)
            .finish()
    }
}
#[derive(Debug)]
pub struct S3Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub cred_src: Option<String>,
}
fn stamp_from_meta(m: &fs::Metadata) -> EntryStamp {
    EntryStamp {
        dev: m.dev(),
        ino: m.ino(),
        mtime_sec: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        ctime_sec: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
        len: m.len(),
    }
}

fn dir_stamp(path: &Path) -> Option<EntryStamp> {
    let m = fs::symlink_metadata(path).ok()?;
    m.file_type().is_dir().then(|| stamp_from_meta(&m))
}

fn file_lstat_stamp(path: &Path) -> Option<EntryStamp> {
    let m = fs::symlink_metadata(path).ok()?;
    m.file_type().is_file().then(|| stamp_from_meta(&m))
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn resolve_root(root: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(root).ok()?;
    canon.is_dir().then_some(canon)
}

fn cache_insert<V>(map: &mut HashMap<PathBuf, V>, key: &Path, val: V) {
    if map.len() >= 64 && !map.contains_key(key) {
        map.clear();
    }
    map.insert(key.to_path_buf(), val);
}

fn etag_cache_get(path: &Path, stamp: EntryStamp) -> Option<[u8; 16]> {
    ETAG_CACHE
        .lock()
        .ok()
        .and_then(|c| c.get(path).filter(|(st, _)| *st == stamp).map(|(_, e)| *e))
}

fn etag_cache_put(path: &Path, stamp: EntryStamp, digest: [u8; 16]) {
    if let Ok(mut c) = ETAG_CACHE.lock() {
        if c.len() >= ETAG_CACHE_MAX_ENTRIES && !c.contains_key(path) {
            c.clear();
        }
        c.insert(path.to_path_buf(), (stamp, digest));
    }
}

fn open_contained_file(canon_root: &Path, rel: &str) -> Option<(fs::File, fs::Metadata, PathBuf)> {
    if rel.is_empty() || rel.contains('\0') {
        return None;
    }
    let mut cur = canon_root.to_path_buf();
    let mut depth = 0usize;
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        if fs::symlink_metadata(&cur).ok()?.file_type().is_symlink() {
            return None;
        }
        depth += 1;
    }
    if depth == 0 {
        return None;
    }
    let canon_file = fs::canonicalize(&cur).ok()?;
    if !canon_file.starts_with(canon_root) {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&cur)
        .ok()?;
    let meta = file.metadata().ok()?;
    meta.file_type()
        .is_file()
        .then_some((file, meta, canon_file))
}

fn stream_md5_and_size(mut reader: impl Read) -> io::Result<([u8; 16], u64)> {
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

fn hash_opened_file(
    canon_path: &Path,
    file: &mut fs::File,
    meta_before: &fs::Metadata,
) -> Option<(EntryStamp, u64, [u8; 16], bool)> {
    let stamp_before = stamp_from_meta(meta_before);
    if let Some(digest) = etag_cache_get(canon_path, stamp_before) {
        return Some((stamp_before, stamp_before.len, digest, false));
    }
    let (digest, bytes_read) = stream_md5_and_size(&mut *file).ok()?;
    let stamp_after = file.metadata().ok().map(|m| stamp_from_meta(&m))?;
    if stamp_after == stamp_before && bytes_read == stamp_after.len {
        etag_cache_put(canon_path, stamp_after, digest);
    }
    Some((stamp_after, bytes_read, digest, true))
}

fn discover_decoy_buckets(canon_root: &Path) -> Arc<Vec<String>> {
    let Some(st) = dir_stamp(canon_root) else {
        return Arc::new(Vec::new());
    };
    if let Ok(c) = ROOT_BUCKETS_CACHE.lock()
        && let Some((cst, bs)) = c.get(canon_root)
        && *cst == st
    {
        return Arc::clone(bs);
    }
    let mut buckets = Vec::new();
    if let Ok(entries) = fs::read_dir(canon_root) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_symlink()
                && ft.is_dir()
                && let Some(n) = entry.file_name().to_str()
                && !n.starts_with('.')
            {
                buckets.push(n.to_string());
            }
        }
    }
    buckets.sort();
    let out = Arc::new(buckets);
    if let Ok(mut c) = ROOT_BUCKETS_CACHE.lock() {
        cache_insert(&mut c, canon_root, (st, Arc::clone(&out)));
    }
    out
}

fn bucket_file_entry(canon_base: &Path, rel: String, canon_path: PathBuf) -> Option<BucketFile> {
    let lstat = file_lstat_stamp(&canon_path)?;
    if let Some(digest) = etag_cache_get(&canon_path, lstat) {
        return Some(BucketFile {
            rel,
            path: canon_path,
            stamp: lstat,
            size: lstat.len,
            etag: hex::encode(digest),
        });
    }
    let (mut file, meta, opened_canon) = open_contained_file(canon_base, &rel)?;
    let (stamp, size, digest, _) = hash_opened_file(&opened_canon, &mut file, &meta)?;
    Some(BucketFile {
        rel,
        path: opened_canon,
        stamp,
        size,
        etag: hex::encode(digest),
    })
}

fn walk_bucket_files(base: &Path) -> BucketCacheEntry {
    let (Ok(canon_base), Some(base_stamp)) = (fs::canonicalize(base), dir_stamp(base)) else {
        return BucketCacheEntry {
            dir_stamps: Vec::new(),
            files: Arc::new(Vec::new()),
        };
    };
    let mut dir_stamps = vec![(canon_base.clone(), base_stamp)];
    let mut out = Vec::new();
    let mut stack = vec![canon_base.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            let Ok(cp) = fs::canonicalize(&p) else {
                continue;
            };
            if !cp.starts_with(&canon_base) {
                continue;
            }
            if ft.is_dir() {
                if let Some(st) = dir_stamp(&cp) {
                    dir_stamps.push((cp.clone(), st));
                }
                stack.push(cp);
            } else if ft.is_file()
                && let Ok(rel) = cp.strip_prefix(&canon_base)
            {
                let rel_str = rel.to_string_lossy().into_owned();
                if let Some(bf) = bucket_file_entry(&canon_base, rel_str, cp) {
                    out.push(bf);
                }
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    BucketCacheEntry {
        dir_stamps,
        files: Arc::new(out),
    }
}

fn refresh_cached_files(canon_base: &Path, cached: &[BucketFile]) -> Option<Vec<BucketFile>> {
    let mut refreshed = Vec::with_capacity(cached.len());
    for f in cached {
        if file_lstat_stamp(&f.path) == Some(f.stamp) {
            refreshed.push(f.clone());
            continue;
        }
        refreshed.push(bucket_file_entry(
            canon_base,
            f.rel.clone(),
            f.path.clone(),
        )?);
    }
    Some(refreshed)
}

fn list_bucket_files(bucket_dir: &Path) -> Arc<Vec<BucketFile>> {
    let cached = BUCKET_CACHE
        .lock()
        .ok()
        .and_then(|c| c.get(bucket_dir).cloned());
    if let Some(entry) = cached
        && !entry.dir_stamps.is_empty()
        && entry
            .dir_stamps
            .iter()
            .all(|(p, st)| dir_stamp(p) == Some(*st))
    {
        if entry
            .files
            .iter()
            .all(|f| file_lstat_stamp(&f.path) == Some(f.stamp))
        {
            return entry.files;
        }
        if let Ok(canon_base) = fs::canonicalize(bucket_dir)
            && let Some(updated) = refresh_cached_files(&canon_base, &entry.files)
        {
            let files = Arc::new(updated);
            if let Ok(mut c) = BUCKET_CACHE.lock() {
                cache_insert(
                    &mut c,
                    bucket_dir,
                    BucketCacheEntry {
                        dir_stamps: entry.dir_stamps,
                        files: Arc::clone(&files),
                    },
                );
            }
            return files;
        }
    }
    let entry = walk_bucket_files(bucket_dir);
    let files = Arc::clone(&entry.files);
    if !entry.dir_stamps.is_empty()
        && let Ok(mut c) = BUCKET_CACHE.lock()
    {
        cache_insert(&mut c, bucket_dir, entry);
    }
    files
}

fn host_no_port(h: &HeaderMap) -> String {
    h.get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}
fn extract_vhost_bucket(host: &str) -> Option<&str> {
    let b = &host[..host.find(".s3.")?];
    ((2..=62).contains(&b.len())
        && b.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-'))
    .then_some(b)
}
pub fn is_s3_request(headers: &HeaderMap, raw_query: &str) -> bool {
    let host = host_no_port(headers);
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    extract_vhost_bucket(&host).is_some()
        || host.starts_with("s3.")
        || auth.starts_with("AWS4-HMAC-SHA256")
        || auth.starts_with("AWS ")
        || raw_query.contains("X-Amz-Credential")
}

fn extract_access_key(headers: &HeaderMap, query: &BTreeMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(pos) = auth.find("Credential=") {
            let rest = &auth[pos + "Credential=".len()..];
            let end = rest
                .find(|c: char| c == '/' || c == ',' || c.is_whitespace())
                .unwrap_or(rest.len());
            if end > 0 {
                return Some(rest[..end].to_string());
            }
        }
        if let Some(rest) = auth.strip_prefix("AWS ")
            && let Some((ak, _)) = rest.split_once(':')
            && !ak.is_empty()
        {
            return Some(ak.to_string());
        }
    }
    query
        .get("X-Amz-Credential")
        .and_then(|c| c.split('/').next())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.entry(percent_decode_str(k).decode_utf8_lossy().into_owned())
            .or_insert_with(|| percent_decode_str(v).decode_utf8_lossy().into_owned());
    }
    map
}

fn decode_safe_key(raw_key: &str) -> Option<String> {
    let mut out = String::with_capacity(raw_key.len());
    for (i, seg) in raw_key.split('/').enumerate() {
        if seg.is_empty() {
            return None;
        }
        let dec = percent_decode_str(seg).decode_utf8().ok()?;
        if dec.is_empty() || dec == "." || dec == ".." || dec.contains(['/', '\\', '\0']) {
            return None;
        }
        if i > 0 {
            out.push('/');
        }
        out.push_str(&dec);
    }
    (!out.is_empty()).then_some(out)
}

fn rid() -> String {
    format!("{:016X}", rand::random::<u64>())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Drop characters forbidden by XML 1.0 Section 2.2.
            '\x00'..='\x08' | '\x0B' | '\x0C' | '\x0E'..='\x1F' | '\u{FFFE}' | '\u{FFFF}' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn base_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Server", "MinIO".into()),
        ("x-amz-request-id", rid()),
        ("Vary", "Origin, Accept-Encoding".into()),
        ("X-Content-Type-Options", "nosniff".into()),
    ]
}
fn xml_reply(status: StatusCode, body: String, cred_src: Option<String>) -> S3Reply {
    S3Reply {
        status,
        body: body.into_bytes(),
        content_type: "application/xml",
        headers: base_headers(),
        cred_src,
    }
}
fn s3_error(
    code: &str,
    status: StatusCode,
    msg: &str,
    resource: &str,
    cred_src: Option<String>,
) -> S3Reply {
    xml_reply(
        status,
        format!(
            "{XML_HDR}<Error><Code>{code}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{}</RequestId><HostId>{HOST_ID}</HostId></Error>",
            xml_escape(msg),
            xml_escape(resource),
            rid()
        ),
        cred_src,
    )
}
fn list_buckets_reply(buckets: &[String], src: Option<String>) -> S3Reply {
    let mut xml =
        format!("{XML_HDR}<ListAllMyBucketsResult xmlns=\"{S3_NS}\">{OWNER_XML}<Buckets>");
    for b in buckets {
        let _ = write!(
            xml,
            "<Bucket><Name>{}</Name><CreationDate>2024-02-11T09:12:40.000Z</CreationDate></Bucket>",
            xml_escape(b)
        );
    }
    xml.push_str("</Buckets></ListAllMyBucketsResult>");
    xml_reply(StatusCode::OK, xml, src)
}

fn list_objects_reply(
    cfg: &S3Config,
    bucket: &str,
    bucket_dir: &Path,
    query: &BTreeMap<String, String>,
    src: Option<String>,
) -> S3Reply {
    if query.contains_key("location") {
        return xml_reply(
            StatusCode::OK,
            format!(
                "{XML_HDR}<LocationConstraint xmlns=\"{S3_NS}\">us-east-1</LocationConstraint>"
            ),
            src,
        );
    }
    let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
    let delim = query.get("delimiter").map(String::as_str).unwrap_or("");
    let mtime_iso = format_utc_iso_millis(cfg.mtime_secs, 0);
    let (mut contents_xml, mut count, mut prefixes) = (String::new(), 0usize, Vec::<String>::new());
    for f in list_bucket_files(bucket_dir).iter() {
        let Some(rest) = f.rel.strip_prefix(prefix) else {
            continue;
        };
        if !delim.is_empty()
            && let Some((head, _)) = rest.split_once(delim)
        {
            let cp = format!("{prefix}{head}{delim}");
            if prefixes.last().is_none_or(|p| p != &cp) {
                prefixes.push(cp);
            }
            continue;
        }
        count += 1;
        let _ = write!(
            contents_xml,
            "<Contents><Key>{}</Key><LastModified>{mtime_iso}</LastModified><ETag>&#34;{}&#34;</ETag><Size>{}</Size>{OWNER_XML}<StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&f.rel),
            f.etag,
            f.size
        );
    }
    let mut cps = String::new();
    for p in &prefixes {
        let _ = write!(
            cps,
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            xml_escape(p)
        );
    }
    let head = if query.get("list-type").map(String::as_str) == Some("2") {
        format!("<KeyCount>{}</KeyCount>", count + prefixes.len())
    } else {
        "<Marker></Marker>".to_string()
    };
    let delim_xml = if delim.is_empty() {
        String::new()
    } else {
        format!("<Delimiter>{}</Delimiter>", xml_escape(delim))
    };
    xml_reply(
        StatusCode::OK,
        format!(
            "{XML_HDR}<ListBucketResult xmlns=\"{S3_NS}\"><Name>{}</Name><Prefix>{}</Prefix>{head}<MaxKeys>1000</MaxKeys>{delim_xml}<IsTruncated>false</IsTruncated>{contents_xml}{cps}</ListBucketResult>",
            xml_escape(bucket),
            xml_escape(prefix)
        ),
        src,
    )
}
enum S3Body {
    Bytes(Vec<u8>),
    File {
        file: fs::File,
        stat_file: fs::File,
        len: u64,
        expected_stamp: EntryStamp,
        expected_md5: [u8; 16],
    },
}

struct PreparedReply {
    status: StatusCode,
    body: S3Body,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    cred_src: Option<String>,
}

impl PreparedReply {
    fn from_reply(mut reply: S3Reply, method: &Method) -> Self {
        reply
            .headers
            .push(("Content-Length", reply.body.len().to_string()));
        if method == Method::HEAD {
            reply.body.clear();
        }
        Self {
            status: reply.status,
            body: S3Body::Bytes(reply.body),
            content_type: reply.content_type,
            headers: reply.headers,
            cred_src: reply.cred_src,
        }
    }

    fn into_s3_reply(self) -> S3Reply {
        let body = match self.body {
            S3Body::Bytes(b) => b,
            S3Body::File { file, len, .. } => {
                let mut buf = Vec::with_capacity(len.min(INLINE_READ_LIMIT) as usize);
                let _ = file.take(len).read_to_end(&mut buf);
                buf
            }
        };
        S3Reply {
            status: self.status,
            body,
            content_type: self.content_type,
            headers: self.headers,
            cred_src: self.cred_src,
        }
    }
}

fn verify_fd_stamp(stat_file: &fs::File, expected: EntryStamp) -> io::Result<()> {
    let cur = stat_file.metadata().map(|m| stamp_from_meta(&m))?;
    if cur != expected {
        return Err(io::Error::other("object modified during stream"));
    }
    Ok(())
}

struct FileChunkStream {
    file: tokio::fs::File,
    stat_file: fs::File,
    expected_stamp: EntryStamp,
    expected_md5: [u8; 16],
    hasher: Md5,
    remaining: u64,
    buf: Vec<u8>,
}

impl FileChunkStream {
    fn new(
        file: tokio::fs::File,
        stat_file: fs::File,
        len: u64,
        expected_stamp: EntryStamp,
        expected_md5: [u8; 16],
    ) -> Self {
        Self {
            file,
            stat_file,
            expected_stamp,
            expected_md5,
            hasher: Md5::new(),
            remaining: len,
            buf: vec![0u8; STREAM_CHUNK_BYTES],
        }
    }
}

impl Stream for FileChunkStream {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let to_read = self.remaining.min(STREAM_CHUNK_BYTES as u64) as usize;
        let Self {
            file,
            stat_file,
            expected_stamp,
            expected_md5,
            hasher,
            remaining,
            buf,
        } = &mut *self;
        let mut read_buf = ReadBuf::new(&mut buf[..to_read]);
        match Pin::new(file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                *remaining = 0;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    *remaining = 0;
                    if let Err(e) = verify_fd_stamp(stat_file, *expected_stamp) {
                        return Poll::Ready(Some(Err(e)));
                    }
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "object truncated during stream",
                    ))));
                }
                if filled.len() < to_read
                    && let Err(e) = verify_fd_stamp(stat_file, *expected_stamp)
                {
                    *remaining = 0;
                    return Poll::Ready(Some(Err(e)));
                }
                hasher.update(filled);
                *remaining -= filled.len() as u64;
                if *remaining == 0 {
                    if let Err(e) = verify_fd_stamp(stat_file, *expected_stamp) {
                        return Poll::Ready(Some(Err(e)));
                    }
                    let actual: [u8; 16] = hasher.finalize_reset().into();
                    if actual != *expected_md5 {
                        return Poll::Ready(Some(Err(io::Error::other(
                            "object digest changed during stream",
                        ))));
                    }
                }
                Poll::Ready(Some(Ok(Bytes::copy_from_slice(filled))))
            }
        }
    }
}

pub fn handle_s3(
    cfg: &S3Config,
    method: &Method,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
) -> S3Reply {
    prepare_s3_reply(cfg, method, raw_path, raw_query, headers, false).into_s3_reply()
}

fn object_reply(
    cfg: &S3Config,
    method: &Method,
    canon_root: &Path,
    rel: &str,
    src: Option<String>,
    stream_large: bool,
) -> PreparedReply {
    let no_such_key = |src| {
        PreparedReply::from_reply(
            s3_error(
                "NoSuchKey",
                StatusCode::NOT_FOUND,
                "The specified key does not exist.",
                &format!("/{rel}"),
                src,
            ),
            method,
        )
    };
    let Some((mut file, meta, canon_file)) = open_contained_file(canon_root, rel) else {
        return no_such_key(src);
    };
    let (size, etag, body) = if method == Method::HEAD {
        let Some((_, size, digest, _)) = hash_opened_file(&canon_file, &mut file, &meta) else {
            return no_such_key(src);
        };
        (size, hex::encode(digest), S3Body::Bytes(Vec::new()))
    } else if !stream_large || meta.len() <= INLINE_READ_LIMIT {
        let stamp_before = stamp_from_meta(&meta);
        let mut data = Vec::with_capacity(meta.len().min(INLINE_READ_LIMIT) as usize);
        if file.read_to_end(&mut data).is_err() {
            return no_such_key(src);
        }
        let digest: [u8; 16] = Md5::digest(&data).into();
        if let Ok(m_after) = file.metadata() {
            let stamp_after = stamp_from_meta(&m_after);
            if stamp_after == stamp_before && data.len() as u64 == stamp_after.len {
                etag_cache_put(&canon_file, stamp_after, digest);
            }
        }
        let size = data.len() as u64;
        (size, hex::encode(digest), S3Body::Bytes(data))
    } else {
        let stamp_before = stamp_from_meta(&meta);
        let Some((_, _, digest, was_read)) = hash_opened_file(&canon_file, &mut file, &meta) else {
            return no_such_key(src);
        };
        if was_read && file.seek(SeekFrom::Start(0)).is_err() {
            return no_such_key(src);
        }
        let Ok(stat_file) = file.try_clone() else {
            return no_such_key(src);
        };
        let len = stamp_before.len;
        (
            len,
            hex::encode(digest),
            S3Body::File {
                file,
                stat_file,
                len,
                expected_stamp: stamp_before,
                expected_md5: digest,
            },
        )
    };
    let mut hdrs = base_headers();
    hdrs.extend([
        ("ETag", format!("\"{etag}\"")),
        ("Last-Modified", format_utc_http_date(cfg.mtime_secs)),
        ("Accept-Ranges", "bytes".into()),
        ("Content-Length", size.to_string()),
    ]);
    PreparedReply {
        status: StatusCode::OK,
        body,
        content_type: "application/octet-stream",
        headers: hdrs,
        cred_src: src,
    }
}

fn prepare_s3_reply(
    cfg: &S3Config,
    method: &Method,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    stream_large: bool,
) -> PreparedReply {
    let query = parse_query(raw_query);
    let host = host_no_port(headers);
    let decoded_path = percent_decode_str(raw_path).decode_utf8_lossy();
    let rest = raw_path.strip_prefix('/').unwrap_or(raw_path);
    let (bucket, raw_key) = if let Some(b) = extract_vhost_bucket(&host) {
        (b.to_string(), rest)
    } else {
        let (rb, rk) = rest.split_once('/').unwrap_or((rest, ""));
        (percent_decode_str(rb).decode_utf8_lossy().into_owned(), rk)
    };
    let Some(ak) = extract_access_key(headers, &query) else {
        return PreparedReply::from_reply(
            s3_error(
                "AccessDenied",
                StatusCode::FORBIDDEN,
                "Access Denied.",
                &decoded_path,
                None,
            ),
            method,
        );
    };
    let (static_buckets, src) = if let Some(c) = cfg.creds.get(&ak) {
        (Some(c.buckets.as_slice()), c.src.clone())
    } else if let Some(canary_key) = &cfg.shield_canary_key
        && let Some(shield_src) = artexpot_shield::canary::verify_s3_canary_key(canary_key, &ak)
    {
        (None, Some(shield_src))
    } else {
        return PreparedReply::from_reply(
            s3_error(
                "InvalidAccessKeyId",
                StatusCode::FORBIDDEN,
                "The Access Key Id you provided does not exist in our records.",
                &decoded_path,
                None,
            ),
            method,
        );
    };
    if method != Method::GET && method != Method::HEAD {
        return PreparedReply::from_reply(
            s3_error(
                "AccessDenied",
                StatusCode::FORBIDDEN,
                "Access Denied.",
                &decoded_path,
                src,
            ),
            method,
        );
    }
    let canon_root = resolve_root(&cfg.root);
    if bucket.is_empty() && raw_key.is_empty() {
        let reply = match static_buckets {
            Some(bs) => list_buckets_reply(bs, src),
            None => match canon_root.as_deref() {
                Some(r) => list_buckets_reply(&discover_decoy_buckets(r), src),
                None => list_buckets_reply(&[], src),
            },
        };
        return PreparedReply::from_reply(reply, method);
    }
    let Some(canon_root) = canon_root else {
        return PreparedReply::from_reply(
            s3_error(
                "NoSuchBucket",
                StatusCode::NOT_FOUND,
                "The specified bucket does not exist",
                &bucket,
                src,
            ),
            method,
        );
    };
    let bucket_dir = canon_root.join(&bucket);
    if bucket.is_empty()
        || bucket.contains(['/', '\\', '\0'])
        || bucket == "."
        || bucket == ".."
        || !is_real_dir(&bucket_dir)
    {
        return PreparedReply::from_reply(
            s3_error(
                "NoSuchBucket",
                StatusCode::NOT_FOUND,
                "The specified bucket does not exist",
                &bucket,
                src,
            ),
            method,
        );
    }
    if !static_buckets.map_or(!bucket.starts_with('.'), |bs| {
        bs.iter().any(|b| b == &bucket)
    }) {
        return PreparedReply::from_reply(
            s3_error(
                "AccessDenied",
                StatusCode::FORBIDDEN,
                "Access Denied.",
                &format!("/{bucket}"),
                src,
            ),
            method,
        );
    }
    if raw_key.is_empty() {
        return PreparedReply::from_reply(
            list_objects_reply(cfg, &bucket, &bucket_dir, &query, src),
            method,
        );
    }
    let Some(key) = decode_safe_key(raw_key) else {
        return PreparedReply::from_reply(
            s3_error(
                "NoSuchKey",
                StatusCode::NOT_FOUND,
                "The specified key does not exist.",
                &format!(
                    "/{bucket}/{}",
                    percent_decode_str(raw_key).decode_utf8_lossy()
                ),
                src,
            ),
            method,
        );
    };
    let rel = format!("{bucket}/{key}");
    object_reply(cfg, method, &canon_root, &rel, src, stream_large)
}

pub fn router(cfg: Arc<S3Config>) -> Router {
    Router::new().fallback(handle_axum).with_state(cfg)
}

async fn handle_axum(State(cfg): State<Arc<S3Config>>, req: Request<Body>) -> Response {
    let (method, uri, headers) = (
        req.method().clone(),
        req.uri().clone(),
        req.headers().clone(),
    );
    let peer_src = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let full_path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(uri.path())
        .to_string();
    let cfg_blocking = Arc::clone(&cfg);
    let method_blocking = method.clone();
    let path_blocking = uri.path().to_string();
    let query_blocking = uri.query().unwrap_or("").to_string();
    let headers_blocking = headers.clone();
    let Ok(reply) = tokio::task::spawn_blocking(move || {
        prepare_s3_reply(
            &cfg_blocking,
            &method_blocking,
            &path_blocking,
            &query_blocking,
            &headers_blocking,
            true,
        )
    })
    .await
    else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    };
    if let Some(cred_src) = &reply.cred_src
        && cred_src.starts_with("shield_hmac:")
        && let (Some(url), Some(canary_key)) = (&cfg.shield_notify_url, cfg.shield_canary_key)
    {
        let (u, s, c) = (url.clone(), peer_src.clone(), cred_src.clone());
        tokio::spawn(async move {
            let _ = notify_shield_canary_hit(&u, &canary_key, &s, &c).await;
        });
    }
    if let Some(log_path) = &cfg.log_path {
        let _ = append_jsonl_value(
            log_path,
            &json!({
                "ts": format_utc_rfc3339_now(), "src": peer_src, "method": method.as_str(),
                "path": full_path, "status": reply.status.as_u16(), "cred_src": reply.cred_src, "ua": ua,
            }),
        );
    }
    let mut builder = Response::builder()
        .status(reply.status)
        .header("Content-Type", reply.content_type);
    for (k, v) in reply.headers {
        if let Ok(hv) = HeaderValue::from_str(&v) {
            builder = builder.header(k, hv);
        }
    }
    let body = match reply.body {
        S3Body::Bytes(b) => Body::from(b),
        S3Body::File {
            file,
            stat_file,
            len,
            expected_stamp,
            expected_md5,
        } => Body::from_stream(FileChunkStream::new(
            tokio::fs::File::from_std(file),
            stat_file,
            len,
            expected_stamp,
            expected_md5,
        )),
    };
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn normalize_shield_notify_url(url: &str) -> Cow<'_, str> {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Cow::Borrowed(url);
    }
    let Some(scheme_len) = url
        .starts_with("http://")
        .then_some("http://".len())
        .or_else(|| url.starts_with("https://").then_some("https://".len()))
    else {
        return Cow::Borrowed(url);
    };
    let (before_frag, _) = url.split_once('#').unwrap_or((url, ""));
    let rest = &before_frag[scheme_len..];
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Cow::Borrowed(url);
    }
    let after_auth = &rest[auth_end..];
    let (path, query) = match after_auth.find('?') {
        Some(q) => (&after_auth[..q], &after_auth[q..]),
        None => (after_auth, ""),
    };
    if path.is_empty() || path == "/" {
        Cow::Owned(format!(
            "{}{authority}{DEFAULT_SHIELD_NOTIFY_PATH}{query}",
            &before_frag[..scheme_len]
        ))
    } else {
        Cow::Borrowed(before_frag)
    }
}

pub async fn notify_shield_canary_hit(
    url: &str,
    canary_key: &[u8; 32],
    source: &str,
    cred_src: &str,
) -> Result<(), std::io::Error> {
    let mut nonce = [0u8; 16];
    rand::fill(&mut nonce);
    let body = serde_json::to_vec(
        &json!({ "source": source, "cred_src": cred_src, "nonce": hex::encode(nonce) }),
    )
    .unwrap_or_default();
    let ts = now_unix_i64();
    let headers = [
        ("X-Shield-S3-Timestamp", ts.to_string()),
        (
            "X-Shield-S3-Signature",
            artexpot_shield::canary::sign_s3_bridge_request(canary_key, ts, &body),
        ),
    ];
    let target = normalize_shield_notify_url(url);
    let _ =
        artexpot_shield::sink::post_json(&target, &headers, body, Duration::from_millis(250)).await;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_roundtrip(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn content_length(r: &S3Reply) -> Option<&str> {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.as_str())
    }

    fn sample_cfg_and_hdrs(root: PathBuf, buckets: Vec<&str>) -> (S3Config, HeaderMap) {
        let mut creds = HashMap::new();
        creds.insert(
            "AKIAEXAMPLE123".to_string(),
            S3Credential {
                buckets: buckets.into_iter().map(str::to_string).collect(),
                src: Some("decoy-backup-key".to_string()),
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
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "authorization",
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request",
            ),
        );
        (cfg, hdrs)
    }

    #[test]
    fn s3_config_debug_redacts_canary_key_inv_proto_02() {
        let (mut cfg, _) = sample_cfg_and_hdrs(PathBuf::from("/tmp/x"), vec!["backups"]);
        cfg.shield_canary_key = Some([0xAB; 32]);
        let dbg = format!("{cfg:?}");
        assert!(
            dbg.contains("<redacted>")
                && !dbg.contains("171")
                && !dbg.to_ascii_lowercase().contains("abab"),
            "{dbg}"
        );
    }

    #[test]
    fn s3_list_get_and_traversal_defense() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();
        fs::write(root.join("backups/2026/my file.txt"), b"spaced-ok").unwrap();
        fs::write(tmp.path().join("secret.txt"), b"outside-root").unwrap();
        fs::create_dir_all(tmp.path().join("outside-dir")).unwrap();
        fs::write(tmp.path().join("outside-dir/leak.txt"), b"leaked").unwrap();
        symlink(
            tmp.path().join("secret.txt"),
            root.join("backups/escape.txt"),
        )
        .unwrap();
        symlink(tmp.path().join("outside-dir"), root.join("backups/linkdir")).unwrap();
        symlink(root.join("backups"), root.join("backups/loop")).unwrap();

        let (cfg, hdrs) = sample_cfg_and_hdrs(root, vec!["backups"]);

        // ListBuckets
        let r = handle_s3(&cfg, &Method::GET, "/", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.cred_src.as_deref(), Some("decoy-backup-key"));
        assert!(String::from_utf8_lossy(&r.body).contains("<Name>backups</Name>"));

        // ListObjectsV2 with delimiter — symlinks and symlink loops must be skipped
        let r = handle_s3(
            &cfg,
            &Method::GET,
            "/backups",
            "list-type=2&delimiter=/",
            &hdrs,
        );
        assert_eq!(r.status, StatusCode::OK);
        let xml = String::from_utf8_lossy(&r.body);
        assert!(xml.contains("<Prefix>2026/</Prefix>"));
        assert!(xml.contains("<KeyCount>1</KeyCount>"));
        assert!(!xml.contains("escape.txt"));
        assert!(!xml.contains("linkdir"));
        assert!(!xml.contains("loop"));

        // GET object (normal and percent-encoded space)
        let r = handle_s3(&cfg, &Method::GET, "/backups/2026/manifest.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, b"decoy-manifest");

        let r = handle_s3(&cfg, &Method::GET, "/backups/2026/my%20file.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, b"spaced-ok");

        // HEAD object must report real non-zero Content-Length and empty body
        let r = handle_s3(&cfg, &Method::HEAD, "/backups/2026/manifest.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.is_empty());
        assert_eq!(content_length(&r), Some("14"));

        // Traversal, percent-encoded separators, double slashes, and symlinks -> 404 NoSuchKey
        for bad in [
            "/backups/../../secret.txt",
            "/backups/%2e%2e/secret.txt",
            "/backups/..%2fsecret.txt",
            "/backups/2026%2fmanifest.txt",
            "/backups/2026%2Fmanifest.txt",
            "/backups/2026%5cmanifest.txt",
            "/backups/2026//manifest.txt",
            "/backups//2026/manifest.txt",
            "/backups/escape.txt",
            "/backups/linkdir/leak.txt",
        ] {
            let r = handle_s3(&cfg, &Method::GET, bad, "", &hdrs);
            assert_eq!(r.status, StatusCode::NOT_FOUND, "expected 404 for {bad}");
            assert!(
                String::from_utf8_lossy(&r.body).contains("NoSuchKey"),
                "expected NoSuchKey for {bad}"
            );
        }

        // Write method must be denied
        let r = handle_s3(&cfg, &Method::PUT, "/backups/new.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn symlink_bucket_treated_as_missing_no_such_bucket() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let outside = tmp.path().join("outside-bucket");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
        symlink(&outside, root.join("evil")).unwrap();

        let (cfg, hdrs) = sample_cfg_and_hdrs(root, vec!["evil"]);
        for (path, q) in [
            ("/evil", "list-type=2"),
            ("/evil", "location"),
            ("/evil/secret.txt", ""),
        ] {
            let r = handle_s3(&cfg, &Method::GET, path, q, &hdrs);
            assert_eq!(
                r.status,
                StatusCode::NOT_FOUND,
                "symlink bucket {path} must 404"
            );
            assert!(
                String::from_utf8_lossy(&r.body).contains("NoSuchBucket"),
                "symlink bucket {path} must return NoSuchBucket"
            );
        }
    }

    #[test]
    fn list_objects_cache_reuses_and_invalidates_on_subdir_change() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let sub = root.join("backups/sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("a.txt"), b"alpha").unwrap();

        let (cfg, hdrs) = sample_cfg_and_hdrs(root.clone(), vec!["backups"]);

        let r1 = handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &hdrs);
        assert_eq!(r1.status, StatusCode::OK);
        let xml1 = String::from_utf8_lossy(&r1.body);
        assert!(xml1.contains("<Key>sub/a.txt</Key>"));
        assert!(!xml1.contains("sub/b.txt"));

        // Verify entry is cached in BUCKET_CACHE
        {
            let cache = BUCKET_CACHE.lock().unwrap();
            assert!(cache.contains_key(&root.join("backups")));
        }

        // Wait past coarse filesystem mtime granularity, then add a file inside subdir
        std::thread::sleep(Duration::from_millis(25));
        fs::write(sub.join("b.txt"), b"beta").unwrap();

        let r2 = handle_s3(&cfg, &Method::GET, "/backups", "list-type=2", &hdrs);
        assert_eq!(r2.status, StatusCode::OK);
        let xml2 = String::from_utf8_lossy(&r2.body);
        assert!(xml2.contains("<Key>sub/a.txt</Key>"));
        assert!(xml2.contains("<Key>sub/b.txt</Key>"));

        // ListBuckets cache with shield_hmac key picks up a new bucket and skips symlinks
        let canary_key = [0x33u8; 32];
        let (ak, _, _) = artexpot_shield::canary::mint_s3_canary_credentials(
            &canary_key,
            "198.51.100.7",
            "site",
        );
        let c_cfg = S3Config {
            root: root.clone(),
            creds: HashMap::new(),
            mtime_secs: DEFAULT_MTIME_SECS,
            log_path: None,
            shield_canary_key: Some(canary_key),
            shield_notify_url: None,
        };
        let mut c_hdrs = HeaderMap::new();
        c_hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={ak}/20261201/us-east-1/s3/aws4_request"
            ))
            .unwrap(),
        );
        let b1 = String::from_utf8_lossy(&handle_s3(&c_cfg, &Method::GET, "/", "", &c_hdrs).body)
            .into_owned();
        assert!(b1.contains("<Name>backups</Name>") && !b1.contains("<Name>archives</Name>"));
        std::thread::sleep(Duration::from_millis(25));
        fs::create_dir_all(root.join("archives")).unwrap();
        let outside = tmp.path().join("outside-link");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("linked")).unwrap();
        let b2 = String::from_utf8_lossy(&handle_s3(&c_cfg, &Method::GET, "/", "", &c_hdrs).body)
            .into_owned();
        assert!(b2.contains("<Name>backups</Name>") && b2.contains("<Name>archives</Name>"));
        assert!(!b2.contains("<Name>linked</Name>"));
    }

    #[test]
    fn head_has_empty_body_and_exact_get_content_length_for_all_replies() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();

        let (cfg, hdrs) = sample_cfg_and_hdrs(root, vec!["backups"]);
        let no_hdrs = HeaderMap::new();

        let cases: &[(&str, &str, &HeaderMap, StatusCode)] = &[
            ("/", "", &hdrs, StatusCode::OK),
            ("/backups", "list-type=2", &hdrs, StatusCode::OK),
            ("/backups", "location", &hdrs, StatusCode::OK),
            ("/backups/2026/manifest.txt", "", &hdrs, StatusCode::OK),
            ("/backups/missing.txt", "", &hdrs, StatusCode::NOT_FOUND),
            ("/no-such-bucket", "", &hdrs, StatusCode::NOT_FOUND),
            ("/", "", &no_hdrs, StatusCode::FORBIDDEN),
        ];

        for &(path, query, h, expected_status) in cases {
            let get_r = handle_s3(&cfg, &Method::GET, path, query, h);
            let head_r = handle_s3(&cfg, &Method::HEAD, path, query, h);
            assert_eq!(
                get_r.status, expected_status,
                "GET status for {path}?{query}"
            );
            assert_eq!(
                head_r.status, get_r.status,
                "HEAD status for {path}?{query}"
            );
            assert!(
                head_r.body.is_empty(),
                "HEAD body must be empty for {path}?{query}"
            );
            let expected_len = get_r.body.len().to_string();
            assert_eq!(
                content_length(&get_r),
                Some(expected_len.as_str()),
                "GET Content-Length mismatch for {path}?{query}"
            );
            assert_eq!(
                content_length(&head_r),
                Some(expected_len.as_str()),
                "HEAD Content-Length mismatch for {path}?{query}"
            );
        }
    }

    #[test]
    fn xml_escape_drops_xml10_forbidden_controls_and_escapes_markup() {
        let raw = "a\x00b\x08c\t\n\rd\x0Be\x0Cf\x0Eg\x1Fh&<>\"'";
        let esc = xml_escape(raw);
        assert_eq!(esc, "abc\t\n\rdefgh&amp;&lt;&gt;&quot;&apos;");
    }

    proptest! {
        #[test]
        fn xml_escape_proptest_well_formed(input in ".*") {
            let esc = xml_escape(&input);
            for b in esc.bytes() {
                prop_assert!(
                    !matches!(b, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F),
                    "forbidden XML 1.0 byte 0x{b:02x} in {esc:?}"
                );
            }
            prop_assert!(!esc.contains('<'));
            prop_assert!(!esc.contains('>'));
            let mut rest = esc.as_str();
            while let Some(idx) = rest.find('&') {
                let tail = &rest[idx..];
                let valid = tail.starts_with("&amp;")
                    || tail.starts_with("&lt;")
                    || tail.starts_with("&gt;")
                    || tail.starts_with("&quot;")
                    || tail.starts_with("&apos;");
                prop_assert!(valid, "raw '&' in {esc:?}");
                rest = &tail[1..];
            }
        }
    }

    #[tokio::test]
    async fn shield_canary_notify_sends_signed_json_with_random_32hex_nonce() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
                captured.push(String::from_utf8(buf).unwrap());
            }
            captured
        });

        let key = [0x42u8; 32];
        let url = format!("http://{addr}/internal/shield/s3-canary-hit");
        notify_shield_canary_hit(&url, &key, "203.0.113.9", "shield_hmac:deadbeef")
            .await
            .unwrap();
        notify_shield_canary_hit(&url, &key, "203.0.113.9", "shield_hmac:deadbeef")
            .await
            .unwrap();

        let reqs = server.await.unwrap();
        assert_eq!(reqs.len(), 2);
        let mut nonces = Vec::new();
        for raw in &reqs {
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("POST /internal/shield/s3-canary-hit HTTP/1.1"));
            let ts = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("x-shield-s3-timestamp")
                    .then(|| v.trim())
            });
            let sig = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("x-shield-s3-signature")
                    .then(|| v.trim())
            });
            assert!(
                artexpot_shield::canary::verify_s3_bridge_request(
                    &key,
                    ts,
                    sig,
                    body.as_bytes(),
                    now_unix_i64(),
                ),
                "signature must verify for {raw}"
            );
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(v["source"].as_str(), Some("203.0.113.9"));
            assert_eq!(v["cred_src"].as_str(), Some("shield_hmac:deadbeef"));
            let nonce = v["nonce"].as_str().expect("nonce field required");
            assert_eq!(nonce.len(), 32);
            assert!(
                nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            nonces.push(nonce.to_string());
        }
        assert_ne!(nonces[0], nonces[1], "nonce must be random per request");
    }

    #[tokio::test]
    async fn live_s3_loopback_http_and_access_log() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let log_path = tmp.path().join("state/s3_access.jsonl");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();
        fs::write(tmp.path().join("secret.txt"), b"outside-root").unwrap();
        symlink(
            tmp.path().join("secret.txt"),
            root.join("backups/escape.txt"),
        )
        .unwrap();
        symlink(root.join("backups"), root.join("backups/loop")).unwrap();

        let (mut cfg, _) = sample_cfg_and_hdrs(root, vec!["backups"]);
        cfg.log_path = Some(log_path.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(Arc::new(cfg));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let auth = "Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: s3-probe-test\r\nConnection: close\r\n\r\n";

        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("<Name>backups</Name>"));

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups?list-type=2 HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("<Key>2026/manifest.txt</Key>"));
        assert!(!resp.contains("escape.txt"));
        assert!(!resp.contains("loop"));

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("\r\n\r\ndecoy-manifest"));

        let resp = http_roundtrip(
            addr,
            &format!("HEAD /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let (head_part, body_part) = resp.split_once("\r\n\r\n").unwrap();
        assert!(body_part.is_empty());
        assert!(
            head_part
                .to_ascii_lowercase()
                .contains("content-length: 14")
        );

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/../../secret.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/escape.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));

        srv.abort();

        let entries: Vec<serde_json::Value> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 6);
        for e in &entries {
            assert_eq!(e["src"].as_str(), Some("127.0.0.1"));
            assert_eq!(e["cred_src"].as_str(), Some("decoy-backup-key"));
            assert_eq!(e["ua"].as_str(), Some("s3-probe-test"));
            assert!(e["ts"].as_str().unwrap().ends_with('Z'));
        }
        assert_eq!(entries[3]["method"].as_str(), Some("HEAD"));
        assert_eq!(entries[3]["status"].as_u64(), Some(200));
        assert_eq!(entries[4]["status"].as_u64(), Some(404));
        assert_eq!(entries[5]["status"].as_u64(), Some(404));
    }

    #[tokio::test]
    async fn live_s3_verifies_shield_hmac_canary_keys_and_logs_attribution() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let log_path = tmp.path().join("state/s3_access.jsonl");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();

        let canary_key = [0x5Au8; 32];
        let (access_key_id, _secret_key, visitor_tag) =
            artexpot_shield::canary::mint_s3_canary_credentials(
                &canary_key,
                "203.0.113.42",
                "test-site",
            );
        let expected_cred_src = format!("shield_hmac:{visitor_tag}");

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let cfg = Arc::new(S3Config {
            root,
            creds: HashMap::new(),
            mtime_secs: DEFAULT_MTIME_SECS,
            log_path: Some(log_path.clone()),
            shield_canary_key: Some(canary_key),
            shield_notify_url: Some(format!(
                "http://{closed_addr}/internal/shield/s3-canary-hit"
            )),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(cfg);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let auth = format!(
            "Authorization: AWS4-HMAC-SHA256 Credential={access_key_id}/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: aws-cli/2.15\r\nConnection: close\r\n\r\n"
        );
        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("<Name>backups</Name>"));

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("decoy-manifest"));

        let resp = http_roundtrip(
            addr,
            &format!(
                "PUT /backups/evil.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n{auth}"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        let mut tampered = access_key_id.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        let bad_auth = format!(
            "Authorization: AWS4-HMAC-SHA256 Credential={tampered}/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: aws-cli/2.15\r\nConnection: close\r\n\r\n"
        );
        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{bad_auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp.contains("InvalidAccessKeyId"));

        srv.abort();

        let entries: Vec<serde_json::Value> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert_eq!(
            entries[1]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert_eq!(
            entries[2]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert!(entries[3]["cred_src"].is_null());
    }

    #[tokio::test]
    async fn streaming_body_aborts_when_object_rewritten_after_first_chunk() {
        use std::os::unix::fs::FileExt;

        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        fs::create_dir_all(root.join("backups")).unwrap();
        let obj_path = root.join("backups/streamed.bin");
        let len = (2 << 20) + 1;
        fs::write(&obj_path, vec![b'A'; len]).unwrap();

        let (cfg, _) = sample_cfg_and_hdrs(root, vec!["backups"]);
        let cfg = Arc::new(cfg);

        let make_req = || {
            Request::builder()
                .method(Method::GET)
                .uri("/backups/streamed.bin")
                .header("host", "localhost")
                .header(
                    "authorization",
                    "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request",
                )
                .body(Body::empty())
                .unwrap()
        };

        // Unchanged object streams all bytes with matching MD5 == ETag.
        let resp = handle_axum(State(Arc::clone(&cfg)), make_req()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .trim_matches('"')
            .to_string();
        let mut stream = resp.into_body().into_data_stream();
        let mut hasher = Md5::new();
        let mut total = 0usize;
        while let Some(chunk) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
        {
            let bytes = chunk.expect("unchanged object stream must not error");
            hasher.update(&bytes);
            total += bytes.len();
        }
        assert_eq!(total, len);
        assert_eq!(hex::encode(hasher.finalize()), etag);

        // Rewrite the file in place (same size) after receiving the first chunk: stream must error before full Content-Length.
        let resp = handle_axum(State(Arc::clone(&cfg)), make_req()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut stream = resp.into_body().into_data_stream();
        let first = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx))
            .await
            .expect("first chunk must exist")
            .expect("first chunk must succeed");
        assert!(!first.is_empty());
        let mut received = first.len();

        std::thread::sleep(Duration::from_millis(25));
        let wf = fs::OpenOptions::new().write(true).open(&obj_path).unwrap();
        wf.write_all_at(&vec![b'B'; len], 0).unwrap();
        drop(wf);

        let mut saw_error = false;
        while let Some(chunk) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
        {
            match chunk {
                Ok(bytes) => received += bytes.len(),
                Err(_) => {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(
            saw_error,
            "expected stream error after in-place rewrite, but received {received}/{len} bytes cleanly"
        );
        assert!(
            received < len,
            "stream must abort before sending full Content-Length ({received}/{len})"
        );
    }
}
