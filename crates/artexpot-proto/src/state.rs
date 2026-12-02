//! Cross-process `flock`-coordinated state store and shared storage/network primitives.

use crate::crypto::{DhSecret, dh_pub_from_secret, dh_secret_from_hex, generate_dh_keypair};
use crate::gate::{GATE_PATTERN, is_valid_canary, is_valid_id, is_valid_sid};
use crate::trace::TraceRecorder;
use ipnet::IpNet;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write},
};
use std::{
    net::IpAddr,
    os::unix::{
        fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
pub const DEFAULT_MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
pub(crate) struct OpenLog {
    file: File,
    dev: u64,
    ino: u64,
    written_bytes: u64,
    last_stat_bytes: u64,
    unverified_writes: u32,
    last_stat: Instant,
}
impl OpenLog {
    pub(crate) fn write_raw(
        slot: &mut Option<Self>,
        path: &Path,
        payload: &[u8],
        max_bytes: u64,
    ) -> io::Result<()> {
        let limit = max_bytes.max(1);
        if let Some(e) = slot.as_mut()
            && e.try_write(path, payload, limit)?
        {
            return Ok(());
        }
        *slot = Self::open_and_write(path, payload, limit)?;
        Ok(())
    }
    fn try_write(&mut self, path: &Path, payload: &[u8], limit: u64) -> io::Result<bool> {
        let plen = payload.len() as u64;
        let stat_budget = (limit / 8).clamp(1, 65_536);
        let skip_stat = self.written_bytes.saturating_add(plen) < limit
            && self.unverified_writes < 128
            && self.written_bytes.saturating_sub(self.last_stat_bytes) < stat_budget
            && self.last_stat.elapsed() < Duration::from_millis(50);
        if skip_stat {
            self.file.write_all(payload)?;
            self.written_bytes = self.written_bytes.saturating_add(plen);
            self.unverified_writes += 1;
            return Ok(true);
        }
        if let Ok(m) = fs::metadata(path)
            && m.dev() == self.dev
            && m.ino() == self.ino
            && m.len() < limit
        {
            self.file.write_all(payload)?;
            self.written_bytes = m.len().saturating_add(plen);
            self.last_stat_bytes = m.len();
            self.unverified_writes = 0;
            self.last_stat = Instant::now();
            return Ok(true);
        }
        Ok(false)
    }
    fn open_and_write(path: &Path, payload: &[u8], limit: u64) -> io::Result<Option<Self>> {
        ensure_parent(path)?;
        let _guard = FileLock::acquire(&lock_path_for(path, "rot"))?;
        if let Ok(m) = fs::metadata(path)
            && m.len() >= limit
        {
            fs::rename(path, rotated_log_path(path))?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(payload)?;
        Ok(f.metadata().ok().map(|m| {
            let len = m.len();
            Self {
                file: f,
                dev: m.dev(),
                ino: m.ino(),
                written_bytes: len,
                last_stat_bytes: len,
                unverified_writes: 0,
                last_stat: Instant::now(),
            }
        }))
    }
}
static LOG_CACHE: LazyLock<Mutex<HashMap<PathBuf, OpenLog>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
fn io_err(kind: ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}
fn ensure_parent(path: &Path) -> io::Result<()> {
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    Ok(())
}
fn lock_path_for(path: &Path, tag: &str) -> PathBuf {
    path.with_file_name(format!(
        ".{}.{tag}.lock",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file")
    ))
}
pub fn configured_max_log_bytes() -> u64 {
    std::env::var("ARTEXPOT_MAX_LOG_BYTES")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_LOG_BYTES)
}
pub fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}
pub fn now_unix_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
pub fn now_unix_i64() -> i64 {
    now_unix_u64() as i64
}
pub fn utc_now_unix() -> i64 {
    now_unix_i64()
}
pub fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn utc_parts(ts: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let (days, secs, z) = (
        ts.div_euclid(86_400),
        ts.rem_euclid(86_400) as u32,
        ts.div_euclid(86_400) + 719_468,
    );
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        (doy - (153 * mp + 2) / 5 + 1) as u32,
        (if mp < 10 { mp + 3 } else { mp - 9 }) as u32,
    );
    (
        yoe as i64 + era * 400 + i64::from(m <= 2),
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        (days + 4).rem_euclid(7) as usize,
    )
}
pub fn format_utc_rfc3339_secs(ts: i64) -> String {
    let (y, m, d, h, mi, s, _) = utc_parts(ts);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}
pub fn format_utc_iso_millis(ts: i64, ms: u32) -> String {
    let (y, m, d, h, mi, s, _) = utc_parts(ts);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
}
pub(crate) fn write_utc_iso_millis(w: &mut impl Write, ts: i64, ms: u32) -> io::Result<()> {
    let (y, m, d, h, mi, s, _) = utc_parts(ts);
    if (0..=9999).contains(&y) {
        let y = y as u32;
        let buf = [
            b'0' + (y / 1000) as u8,
            b'0' + ((y / 100) % 10) as u8,
            b'0' + ((y / 10) % 10) as u8,
            b'0' + (y % 10) as u8,
            b'-',
            b'0' + (m / 10) as u8,
            b'0' + (m % 10) as u8,
            b'-',
            b'0' + (d / 10) as u8,
            b'0' + (d % 10) as u8,
            b'T',
            b'0' + (h / 10) as u8,
            b'0' + (h % 10) as u8,
            b':',
            b'0' + (mi / 10) as u8,
            b'0' + (mi % 10) as u8,
            b':',
            b'0' + (s / 10) as u8,
            b'0' + (s % 10) as u8,
            b'.',
            b'0' + (ms / 100) as u8,
            b'0' + ((ms / 10) % 10) as u8,
            b'0' + (ms % 10) as u8,
            b'Z',
        ];
        return w.write_all(&buf);
    }
    write!(w, "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
}
pub fn format_utc_http_date(ts: i64) -> String {
    const W: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, h, mi, s, w) = utc_parts(ts);
    format!(
        "{}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} GMT",
        W[w],
        M[(m as usize - 1).min(11)]
    )
}
pub fn format_utc_rfc3339_now() -> String {
    format_utc_rfc3339_secs(now_unix_i64())
}
pub fn format_utc_compact_now() -> String {
    let (y, m, d, h, mi, s, _) = utc_parts(now_unix_i64());
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}{s:02}")
}
pub fn now_iso() -> (f64, String) {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (
        d.as_secs_f64(),
        format_utc_iso_millis(d.as_secs() as i64, d.subsec_millis()),
    )
}

fn write_bytes_atomic_impl(path: &Path, data: &[u8], mode: u32, sync: bool) -> io::Result<()> {
    ensure_parent(path)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        ".{}.{}.{seq}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        if sync {
            f.sync_data()?;
        }
        Ok(())
    })()
    .and_then(|()| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}
pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    write_bytes_atomic_impl(path, data, mode, true)
}
pub fn read_secret_file(path: &Path) -> io::Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                io_err(ErrorKind::InvalidInput, "secret file is a symlink")
            } else {
                e
            }
        })?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io_err(
            ErrorKind::InvalidInput,
            "secret file is not regular",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io_err(
            ErrorKind::PermissionDenied,
            format!("insecure mode {:04o}", mode),
        ));
    }
    let mut raw = String::new();
    f.read_to_string(&mut raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Err(io_err(ErrorKind::InvalidData, "secret file is empty"))
    } else {
        Ok(trimmed.to_string())
    }
}
pub fn resolve_secret(
    env_file: &str,
    env_val: &str,
    cfg_file: Option<&Path>,
    cfg_val: Option<&str>,
) -> io::Result<Option<String>> {
    if !env_file.is_empty()
        && let Ok(p) = std::env::var(env_file)
        && !p.trim().is_empty()
    {
        return read_secret_file(Path::new(p.trim())).map(Some);
    }
    if !env_val.is_empty()
        && let Ok(v) = std::env::var(env_val)
        && !v.trim().is_empty()
    {
        return Ok(Some(v.trim().to_string()));
    }
    if let Some(p) = cfg_file {
        return read_secret_file(p).map(Some);
    }
    Ok(cfg_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string))
}
pub fn read_contained_file(root: &Path, rel: &str, max_bytes: Option<u64>) -> Option<Vec<u8>> {
    if rel.is_empty()
        || rel.contains('\0')
        || fs::symlink_metadata(root).ok()?.file_type().is_symlink()
    {
        return None;
    }
    let (root_canon, mut cur, mut depth) =
        (fs::canonicalize(root).ok()?, root.to_path_buf(), 0usize);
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
    if depth == 0 || !fs::canonicalize(&cur).ok()?.starts_with(&root_canon) {
        return None;
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&cur)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.file_type().is_file() || max_bytes.is_some_and(|lim| meta.len() > lim) {
        return None;
    }
    let mut buf = Vec::new();
    match max_bytes {
        Some(lim) => {
            f.take(lim.saturating_add(1)).read_to_end(&mut buf).ok()?;
            ((buf.len() as u64) <= lim).then_some(buf)
        }
        None => {
            f.read_to_end(&mut buf).ok()?;
            Some(buf)
        }
    }
}
pub fn parse_cidr_list(text: &str) -> Vec<IpNet> {
    text.lines()
        .flat_map(|l| l.split('#').next().unwrap_or("").split(','))
        .filter_map(|t| {
            let s = t.trim();
            if s.is_empty() {
                None
            } else {
                s.parse::<IpNet>()
                    .ok()
                    .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
            }
        })
        .collect()
}
pub fn ip_in_cidrs(ip: IpAddr, nets: &[IpNet]) -> bool {
    let norm = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|n| n.contains(&norm))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub len: u64,
}
pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = fs::metadata(path).ok()?;
    Some(FileStamp {
        dev: m.dev(),
        ino: m.ino(),
        mtime_sec: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        len: m.len(),
    })
}
#[derive(Debug)]
pub struct CachedJson<T> {
    path: PathBuf,
    stamp: Option<FileStamp>,
    value: T,
}
impl<T> CachedJson<T> {
    pub fn new(path: PathBuf, value: T) -> Self {
        let stamp = file_stamp(&path);
        Self { path, stamp, value }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn stamp(&self) -> Option<FileStamp> {
        self.stamp
    }
    pub fn get(&self) -> &T {
        &self.value
    }
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.value
    }
    pub fn set_after_write(&mut self, value: T) {
        self.value = value;
        self.stamp = file_stamp(&self.path);
    }
}
impl<T: DeserializeOwned> CachedJson<T> {
    pub fn sync(&mut self) -> io::Result<bool> {
        let cur = file_stamp(&self.path);
        if cur == self.stamp {
            return Ok(false);
        }
        let Some(st) = cur else {
            self.stamp = None;
            return Ok(false);
        };
        self.value = serde_json::from_slice(&fs::read(&self.path)?)
            .map_err(|e| io_err(ErrorKind::InvalidData, e.to_string()))?;
        self.stamp = Some(st);
        Ok(true)
    }
}
fn append_jsonl_raw_bounded(path: &Path, payload: &[u8], max_bytes: u64) -> io::Result<()> {
    let limit = max_bytes.max(1);
    if let Ok(mut c) = LOG_CACHE.lock()
        && let Some(e) = c.get_mut(path)
        && e.try_write(path, payload, limit)?
    {
        return Ok(());
    }
    if let Some(open) = OpenLog::open_and_write(path, payload, limit)?
        && let Ok(mut c) = LOG_CACHE.lock()
    {
        if c.len() >= 64 && !c.contains_key(path) {
            c.clear();
        }
        c.insert(path.to_path_buf(), open);
    }
    Ok(())
}
pub fn append_jsonl_bounded(path: &Path, line: &str, max_bytes: u64) -> io::Result<()> {
    let b = line.as_bytes();
    if b.len() < 4096 {
        let mut stack = [0u8; 4096];
        stack[..b.len()].copy_from_slice(b);
        stack[b.len()] = b'\n';
        return append_jsonl_raw_bounded(path, &stack[..b.len() + 1], max_bytes);
    }
    let mut payload = Vec::with_capacity(b.len() + 1);
    payload.extend_from_slice(b);
    payload.push(b'\n');
    append_jsonl_raw_bounded(path, &payload, max_bytes)
}
pub fn append_jsonl_default(path: &Path, line: &str) -> io::Result<()> {
    append_jsonl_bounded(path, line, configured_max_log_bytes())
}
pub fn append_jsonl_value(path: &Path, val: &impl Serialize) -> io::Result<()> {
    append_jsonl_default(
        path,
        &serde_json::to_string(val).map_err(|e| io_err(ErrorKind::InvalidData, e.to_string()))?,
    )
}
fn read_tail_values(path: &Path, limit: usize) -> io::Result<Vec<Value>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let (mut pos, mut chunks, mut nl, mut buf) =
        (f.seek(SeekFrom::End(0))?, Vec::new(), 0usize, Vec::new());
    while pos > 0 {
        let take = pos.min(8192) as usize;
        pos -= take as u64;
        f.seek(SeekFrom::Start(pos))?;
        let mut chunk = vec![0u8; take];
        f.read_exact(&mut chunk)?;
        nl += chunk.iter().filter(|&&b| b == b'\n').count();
        chunks.push(chunk);
        if nl > limit || pos == 0 {
            buf.clear();
            for c in chunks.iter().rev() {
                buf.extend_from_slice(c);
            }
            let mut vals: Vec<Value> = buf
                .split(|&b| b == b'\n')
                .filter_map(|s| serde_json::from_slice(s).ok())
                .collect();
            if vals.len() >= limit || pos == 0 {
                vals.drain(..vals.len().saturating_sub(limit));
                return Ok(vals);
            }
        }
    }
    Ok(Vec::new())
}
pub fn read_jsonl_tail_file(path: &Path, limit: usize) -> io::Result<Vec<Value>> {
    let active = read_tail_values(path, limit)?;
    if active.len() >= limit {
        return Ok(active);
    }
    let mut prev = read_tail_values(&rotated_log_path(path), limit - active.len())?;
    prev.extend(active);
    Ok(prev)
}

#[derive(Default)]
struct FileCursor {
    file: Option<File>,
    dev: u64,
    ino: u64,
    off: u64,
}
impl FileCursor {
    fn reset(&mut self) {
        *self = Self::default();
    }
}
fn read_incremental_lines(
    path: &Path,
    cur: &mut FileCursor,
    mut on_ev: impl FnMut(Option<&str>),
) -> io::Result<()> {
    let m = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            cur.reset();
            on_ev(None);
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let same_file =
        cur.file.is_some() && m.dev() == cur.dev && m.ino() == cur.ino && m.len() >= cur.off;
    if !same_file {
        let f = File::open(path)?;
        let fm = f.metadata()?;
        *cur = FileCursor {
            dev: fm.dev(),
            ino: fm.ino(),
            off: 0,
            file: Some(f),
        };
        on_ev(None);
        if fm.len() == 0 {
            return Ok(());
        }
    } else if m.len() == cur.off {
        return Ok(());
    }
    let res = (|| -> io::Result<()> {
        let f = cur.file.as_mut().unwrap();
        f.seek(SeekFrom::Start(cur.off))?;
        let (mut reader, mut line) = (BufReader::new(f), String::new());
        while {
            line.clear();
            reader.read_line(&mut line)? > 0
        } {
            cur.off += line.len() as u64;
            on_ev(Some(&line));
        }
        Ok(())
    })();
    if res.is_err() {
        cur.reset();
    }
    res
}

/// Lines are `"{key} {expiry - stored_offset}"`, the format earlier releases wrote: the listener stores the
/// expiry (offset 0), Shield's edge nonce log stores the time seen (offset = nonce retention).
pub struct ReplayLog {
    path: PathBuf,
    lock_path: PathBuf,
    max_entries: usize,
    compact_threshold: usize,
    offset: i64,
    existed_on_load: bool,
    inner: Mutex<ReplayInner>,
}
struct ReplaySlot {
    key: Arc<str>,
    exp: i64,
    seq: u64,
}
#[derive(Default)]
struct ReplayIndex {
    entries: HashMap<Arc<str>, usize>,
    slots: Vec<Option<ReplaySlot>>,
    free: Vec<usize>,
    expiry_heap: BinaryHeap<Reverse<(i64, u64, usize)>>,
    evict_order: VecDeque<(u64, usize)>,
    next_seq: u64,
}
impl ReplayIndex {
    fn clear(&mut self) {
        self.entries.clear();
        self.slots.clear();
        self.free.clear();
        self.expiry_heap.clear();
        self.evict_order.clear();
        self.next_seq = 0;
    }
    fn len(&self) -> usize {
        self.entries.len()
    }
    fn is_live(&self, key: &str, now: i64) -> bool {
        self.entries
            .get(key)
            .and_then(|&idx| self.slots[idx].as_ref())
            .is_some_and(|s| s.exp >= now)
    }
    fn active_count(&self, now: i64) -> usize {
        self.slots.iter().flatten().filter(|s| s.exp >= now).count()
    }
    fn slot_matches(&self, idx: usize, seq: u64) -> bool {
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|s| s.seq == seq)
    }
    fn remove_if_seq(&mut self, idx: usize, seq: u64) {
        if self.slot_matches(idx, seq)
            && let Some(slot) = self.slots[idx].take()
        {
            self.entries.remove(&slot.key);
            self.free.push(idx);
        }
    }
    fn prune_expired(&mut self, now: i64) {
        while self
            .expiry_heap
            .peek()
            .is_some_and(|Reverse((e, _, _))| *e < now)
        {
            if let Some(Reverse((_, s, idx))) = self.expiry_heap.pop() {
                self.remove_if_seq(idx, s);
            }
        }
        while self
            .evict_order
            .front()
            .is_some_and(|&(s, idx)| !self.slot_matches(idx, s))
        {
            self.evict_order.pop_front();
        }
        if self.evict_order.len() > self.entries.len().max(16).saturating_mul(2) {
            self.evict_order.retain(|&(s, idx)| {
                self.slots
                    .get(idx)
                    .and_then(Option::as_ref)
                    .is_some_and(|slot| slot.seq == s)
            });
        }
    }
    fn insert(&mut self, key: &str, exp: i64, now: i64, max_entries: usize) {
        if exp < now {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let idx = if let Some(&existing) = self.entries.get(key) {
            if let Some(slot) = self.slots[existing].as_mut() {
                slot.exp = exp;
                slot.seq = seq;
            }
            existing
        } else {
            let k: Arc<str> = Arc::from(key);
            let slot = ReplaySlot {
                key: Arc::clone(&k),
                exp,
                seq,
            };
            let idx = if let Some(free_idx) = self.free.pop() {
                self.slots[free_idx] = Some(slot);
                free_idx
            } else {
                let idx = self.slots.len();
                self.slots.push(Some(slot));
                idx
            };
            self.entries.insert(k, idx);
            idx
        };
        self.expiry_heap.push(Reverse((exp, seq, idx)));
        self.evict_order.push_back((seq, idx));
        if self.entries.len() > max_entries {
            self.prune_expired(now);
        }
        while self.entries.len() > max_entries {
            let Some((s, evict_idx)) = self.evict_order.pop_front() else {
                break;
            };
            self.remove_if_seq(evict_idx, s);
        }
        if self.expiry_heap.len() > self.entries.len().max(16).saturating_mul(2) {
            self.expiry_heap.retain(|Reverse((_, s, i))| {
                self.slots
                    .get(*i)
                    .and_then(Option::as_ref)
                    .is_some_and(|slot| slot.seq == *s)
            });
        }
    }
    fn retain_and_rebuild(&mut self, now: i64) {
        let mut live: Vec<ReplaySlot> = self
            .slots
            .drain(..)
            .flatten()
            .filter(|s| s.exp >= now)
            .collect();
        live.sort_unstable_by_key(|s| s.seq);
        self.entries.clear();
        self.free.clear();
        self.expiry_heap.clear();
        self.evict_order.clear();
        for (idx, slot) in live.into_iter().enumerate() {
            self.entries.insert(Arc::clone(&slot.key), idx);
            self.expiry_heap.push(Reverse((slot.exp, slot.seq, idx)));
            self.evict_order.push_back((slot.seq, idx));
            self.slots.push(Some(slot));
        }
    }
}
const REPLAY_SLAB_SIZE: u64 = 65_536;
static SPACE_SLAB: [u8; REPLAY_SLAB_SIZE as usize] = [b' '; REPLAY_SLAB_SIZE as usize];

struct HeldFlock {
    fd: i32,
}
impl HeldFlock {
    fn lock(file: &File) -> io::Result<Self> {
        let fd = file.as_raw_fd();
        loop {
            if unsafe { libc::flock(fd, libc::LOCK_EX) } == 0 {
                return Ok(Self { fd });
            }
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
impl Drop for HeldFlock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

fn read_at_fill(f: &File, mut off: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match f.read_at(&mut buf[total..], off) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                off += n as u64;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn write_slab_tail(f: &File, mut off: u64, new_alloc: u64) -> io::Result<()> {
    let pad_end = new_alloc - 1;
    while off < pad_end {
        let chunk = ((pad_end - off) as usize).min(SPACE_SLAB.len());
        f.write_all_at(&SPACE_SLAB[..chunk], off)?;
        off += chunk as u64;
    }
    f.write_all_at(b"\n", pad_end)
}

#[derive(Clone, Copy)]
struct ReplayScanCtx {
    now: i64,
    offset: i64,
    max_entries: usize,
}

#[derive(Default)]
struct ReplayInner {
    lock_file: Option<File>,
    index: ReplayIndex,
    disk_lines: usize,
    file: Option<File>,
    writable: bool,
    dev: u64,
    ino: u64,
    write_off: u64,
    alloc_len: u64,
    needs_newline: bool,
}
fn parse_replay_line(line: &str) -> Option<(&str, i64)> {
    let mut p = line.split_whitespace();
    let (k, v) = (p.next()?, p.next()?);
    if p.next().is_some() {
        return None;
    }
    v.parse().ok().map(|v| (k, v))
}
impl ReplayInner {
    fn reset_file_state(&mut self) {
        self.file = None;
        self.writable = false;
        self.dev = 0;
        self.ino = 0;
        self.write_off = 0;
        self.alloc_len = 0;
        self.needs_newline = false;
    }
    fn reset_all(&mut self) {
        self.index.clear();
        self.disk_lines = 0;
        self.reset_file_state();
    }
    fn ingest_line(&mut self, raw: &[u8], ctx: ReplayScanCtx) {
        let Ok(s) = std::str::from_utf8(raw) else {
            if !raw.iter().all(u8::is_ascii_whitespace) {
                self.disk_lines += 1;
            }
            return;
        };
        if !s.trim().is_empty() {
            self.disk_lines += 1;
        }
        if let Some((k, v)) = parse_replay_line(s) {
            self.index
                .insert(k, v.saturating_add(ctx.offset), ctx.now, ctx.max_entries);
        }
    }
    fn scan_range(
        &mut self,
        start_off: u64,
        file_len: u64,
        initial: Option<&[u8]>,
        stop_on_pad: bool,
        ctx: ReplayScanCtx,
    ) -> io::Result<()> {
        let mut pos = start_off;
        let mut last_content_end = self.write_off;
        let mut last_byte = None;
        let mut consec_spaces = 0u32;
        let mut line_buf = Vec::with_capacity(128);
        let mut chunk_buf = [0u8; 4096];
        let mut init_slice = initial;
        while pos < file_len {
            let chunk: &[u8] = if let Some(init) = init_slice.take() {
                init
            } else {
                let f = self.file.as_ref().unwrap();
                let to_read = ((file_len - pos) as usize).min(chunk_buf.len());
                let n = read_at_fill(f, pos, &mut chunk_buf[..to_read])?;
                if n == 0 {
                    break;
                }
                &chunk_buf[..n]
            };
            for (idx, &b) in chunk.iter().enumerate() {
                let byte_off = pos + idx as u64;
                last_byte = Some(b);
                if b == b' ' {
                    consec_spaces += 1;
                    if consec_spaces == 1 {
                        line_buf.push(b);
                    } else if stop_on_pad {
                        if !line_buf.is_empty() {
                            self.ingest_line(&line_buf, ctx);
                            line_buf.clear();
                        }
                        self.write_off = last_content_end;
                        return Ok(());
                    }
                    continue;
                }
                consec_spaces = 0;
                if b == b'\n' {
                    if !line_buf.is_empty() {
                        self.ingest_line(&line_buf, ctx);
                        line_buf.clear();
                    }
                } else {
                    if !matches!(b, b'\r' | b'\t') {
                        last_content_end = byte_off + 1;
                    }
                    line_buf.push(b);
                }
            }
            pos += chunk.len() as u64;
        }
        if !line_buf.is_empty() {
            self.ingest_line(&line_buf, ctx);
        }
        self.write_off = last_content_end;
        self.alloc_len = file_len;
        self.needs_newline = last_byte.is_some_and(|b| b != b'\n');
        Ok(())
    }
    fn sync_file(
        &mut self,
        path: &Path,
        now: i64,
        offset: i64,
        max_entries: usize,
    ) -> io::Result<()> {
        let ctx = ReplayScanCtx {
            now,
            offset,
            max_entries,
        };
        let m = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.reset_all();
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if !m.is_file() {
            return Err(io::Error::from_raw_os_error(libc::EISDIR));
        }
        let same_file = self.file.as_ref().is_some_and(|f| {
            f.metadata().is_ok_and(|fm| {
                fm.nlink() > 0
                    && m.dev() == self.dev
                    && m.ino() == self.ino
                    && m.len() >= self.alloc_len
            })
        });
        if !same_file {
            let (f, writable) = match OpenOptions::new().read(true).write(true).open(path) {
                Ok(f) => (f, true),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => (File::open(path)?, false),
                Err(e) => return Err(e),
            };
            let fm = f.metadata()?;
            self.reset_all();
            self.dev = fm.dev();
            self.ino = fm.ino();
            self.alloc_len = fm.len();
            self.file = Some(f);
            self.writable = writable;
            if fm.len() == 0 {
                return Ok(());
            }
            let res = self.scan_range(0, fm.len(), None, false, ctx);
            if res.is_err() {
                self.reset_all();
            }
            return res;
        }
        let file_len = m.len();
        if file_len == self.alloc_len {
            if self.write_off >= file_len {
                return Ok(());
            }
            let mut probe = [0u8; 4096];
            let to_read = ((file_len - self.write_off) as usize).min(probe.len());
            let n = read_at_fill(
                self.file.as_ref().unwrap(),
                self.write_off,
                &mut probe[..to_read],
            )?;
            if n == 0
                || probe[0] == b' '
                || (n == 1 && probe[0] == b'\n' && self.write_off + 1 == file_len)
            {
                return Ok(());
            }
            let start = self.write_off;
            return self.scan_range(start, file_len, Some(&probe[..n]), true, ctx);
        }
        let start = self.write_off;
        self.scan_range(start, file_len, None, false, ctx)
    }
    fn write_record_slab(&mut self, path: &Path, rec: &[u8]) -> io::Result<()> {
        if self.file.is_none() || !self.writable {
            ensure_parent(path)?;
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?;
            let fm = f.metadata()?;
            self.dev = fm.dev();
            self.ino = fm.ino();
            self.alloc_len = fm.len();
            self.file = Some(f);
            self.writable = true;
        }
        let end_off = self.write_off + rec.len() as u64;
        let f = self.file.as_ref().unwrap();
        let res = if end_off < self.alloc_len && !self.needs_newline {
            f.write_all_at(rec, self.write_off)
                .and_then(|()| f.sync_data())
                .map(|()| {
                    self.write_off = end_off;
                })
        } else {
            let new_alloc = (end_off + 1).div_ceil(REPLAY_SLAB_SIZE) * REPLAY_SLAB_SIZE;
            f.write_all_at(rec, self.write_off)
                .and_then(|()| write_slab_tail(f, end_off, new_alloc))
                .and_then(|()| f.sync_data())
                .map(|()| {
                    self.write_off = end_off;
                    self.alloc_len = new_alloc;
                    self.needs_newline = false;
                })
        };
        if res.is_err() {
            self.reset_file_state();
        }
        res
    }
    fn compact_file(&mut self, path: &Path, now: i64, offset: i64) -> io::Result<usize> {
        self.index.retain_and_rebuild(now);
        let mut buf = String::with_capacity(self.index.len() * 48);
        for slot in self.index.slots.iter().flatten() {
            let _ = fmt::Write::write_fmt(
                &mut buf,
                format_args!("{} {}\n", slot.key, slot.exp.saturating_sub(offset)),
            );
        }
        write_bytes_atomic(path, buf.as_bytes(), 0o600)?;
        self.disk_lines = self.index.len();
        self.reset_file_state();
        if let Ok(f) = OpenOptions::new().read(true).write(true).open(path)
            && let Ok(fm) = f.metadata()
        {
            self.dev = fm.dev();
            self.ino = fm.ino();
            self.alloc_len = fm.len();
            self.write_off = if buf.is_empty() {
                0
            } else {
                (buf.len() - 1) as u64
            };
            self.file = Some(f);
            self.writable = true;
        }
        Ok(self.index.len())
    }
}
impl ReplayLog {
    pub fn open(
        path: impl Into<PathBuf>,
        max_entries: usize,
        compact_threshold: usize,
        stored_offset: i64,
        now: i64,
    ) -> io::Result<Self> {
        let path = path.into();
        let log = Self {
            lock_path: lock_path_for(&path, "replay"),
            existed_on_load: path.exists(),
            path,
            offset: stored_offset,
            max_entries: max_entries.max(1),
            compact_threshold: compact_threshold.max(1),
            inner: Mutex::new(ReplayInner::default()),
        };
        if log.existed_on_load {
            log.with_locked(now, |g| {
                if g.disk_lines > g.index.len() || g.needs_newline {
                    let _ = g.compact_file(&log.path, now, log.offset);
                }
                Ok(())
            })?;
        }
        Ok(log)
    }
    pub fn existed_on_load(&self) -> bool {
        self.existed_on_load
    }
    pub fn set_compact_threshold(&mut self, threshold: usize) {
        self.compact_threshold = threshold.max(1);
    }
    fn with_locked<R>(
        &self,
        now: i64,
        f: impl FnOnce(&mut ReplayInner) -> io::Result<R>,
    ) -> io::Result<R> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("replay lock poisoned"))?;
        let g = &mut *guard;
        if g.lock_file.is_none() {
            ensure_parent(&self.lock_path)?;
            let lf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&self.lock_path)?;
            g.lock_file = Some(lf);
        }
        let _flock = HeldFlock::lock(g.lock_file.as_ref().unwrap())?;
        g.sync_file(&self.path, now, self.offset, self.max_entries)?;
        f(g)
    }
    pub fn record(&self, key: &str, expiry: i64, now: i64) -> io::Result<bool> {
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(io_err(ErrorKind::InvalidInput, "invalid replay key"));
        }
        self.with_locked(now, |g| {
            g.index.prune_expired(now);
            if g.index.is_live(key, now) {
                return Ok(false);
            }
            let stored_val = expiry.saturating_sub(self.offset);
            let prefix = if g.write_off > 0 { "\n" } else { "" };
            let mut stack = [0u8; 256];
            let mut heap = Vec::new();
            let rec: &[u8] = if key.len() <= 220 {
                let mut cur = io::Cursor::new(&mut stack[..]);
                write!(cur, "{prefix}{key} {stored_val}")?;
                let n = cur.position() as usize;
                &stack[..n]
            } else {
                write!(heap, "{prefix}{key} {stored_val}")?;
                &heap
            };
            g.write_record_slab(&self.path, rec)?;
            g.disk_lines += 1;
            g.index.insert(key, expiry, now, self.max_entries);
            if g.disk_lines >= self.compact_threshold
                && (g.disk_lines >= g.index.len().saturating_mul(2)
                    || g.index.len() > self.max_entries)
            {
                g.compact_file(&self.path, now, self.offset)?;
            }
            Ok(true)
        })
    }
    pub fn compact(&self, now: i64) -> io::Result<usize> {
        self.with_locked(now, |g| g.compact_file(&self.path, now, self.offset))
    }
    pub fn active_count(&self, now: i64) -> usize {
        self.inner
            .lock()
            .map(|g| g.index.active_count(now))
            .unwrap_or(0)
    }
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid canary: {0}")]
    InvalidCanary(String),
    #[error("invalid identifier: {0}")]
    InvalidId(String),
    #[error("registration already exists for canary {0}")]
    AlreadyRegistered(String),
    #[error("invalid hex in state file: {0}")]
    InvalidHex(String),
}
pub struct FileLock {
    file: File,
}
impl FileLock {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        ensure_parent(path)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConf {
    pub path: String,
    pub gate: String,
    pub life: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct DhFile {
    pub s: String,
    pub created: f64,
}
impl fmt::Debug for DhFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhFile")
            .field("s", &"[REDACTED]")
            .field("created", &self.created)
            .finish()
    }
}
fn default_gen() -> u64 {
    1
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Registration {
    pub canary: String,
    pub kc: String,
    pub created: f64,
    pub na: f64,
    pub max: u32,
    pub used: u32,
    pub sids: Vec<String>,
    #[serde(default = "default_gen")]
    pub generation: u64,
}
impl fmt::Debug for Registration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration")
            .field("canary", &self.canary)
            .field("kc", &"[REDACTED]")
            .field("na", &self.na)
            .field("used", &self.used)
            .field("max", &self.max)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedDirective {
    pub id: String,
    pub sha: String,
    pub p: String,
    pub s: String,
}

pub fn write_json_atomic<T: Serialize>(path: &Path, val: &T, mode: u32) -> Result<(), StateError> {
    Ok(write_bytes_atomic(path, &serde_json::to_vec(val)?, mode)?)
}
pub(crate) fn write_json_atomic_nosync<T: Serialize>(
    path: &Path,
    val: &T,
    mode: u32,
) -> Result<(), StateError> {
    Ok(write_bytes_atomic_impl(
        path,
        &serde_json::to_vec(val)?,
        mode,
        false,
    )?)
}
pub fn write_json_once<T: Serialize>(path: &Path, val: &T, mode: u32) -> Result<bool, StateError> {
    ensure_parent(path)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
    {
        Ok(mut f) => {
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.write_all(&serde_json::to_vec(val)?)?;
            f.sync_data()?;
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(StateError::Io(e)),
    }
}
fn read_dir_json<T: DeserializeOwned>(dir: &Path) -> io::Result<Vec<T>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Ok(b) = fs::read(&p)
            && let Ok(v) = serde_json::from_slice(&b)
        {
            out.push(v);
        }
    }
    Ok(out)
}
#[derive(Default)]
pub struct SeenACache {
    pub hashes: HashSet<[u8; 32]>,
    cur: FileCursor,
}
#[derive(Debug, Clone)]
pub struct StateStore {
    v2_dir: PathBuf,
    trace: Option<Arc<TraceRecorder>>,
}

impl StateStore {
    pub fn new(v2_dir: impl Into<PathBuf>) -> Self {
        Self {
            v2_dir: v2_dir.into(),
            trace: None,
        }
    }
    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    pub fn trace(&self) -> Option<&Arc<TraceRecorder>> {
        self.trace.as_ref()
    }
    pub fn v2_dir(&self) -> &Path {
        &self.v2_dir
    }
    pub fn lock_path(&self) -> PathBuf {
        self.v2_dir.join(".state.lock")
    }
    pub fn lock(&self) -> Result<FileLock, StateError> {
        Ok(FileLock::acquire(&self.lock_path())?)
    }
    pub fn reg_path(&self, canary: &str) -> PathBuf {
        self.v2_dir.join("reg").join(format!("{canary}.json"))
    }
    fn gen_path(&self, canary: &str) -> PathBuf {
        self.v2_dir.join("reg").join(format!(".gen-{canary}"))
    }
    fn read_generation(&self, canary: &str) -> u64 {
        fs::read_to_string(self.gen_path(canary))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }
    fn check_canary(c: &str) -> Result<(), StateError> {
        is_valid_canary(c)
            .then_some(())
            .ok_or_else(|| StateError::InvalidCanary(c.to_string()))
    }
    pub fn init(&self, path: &str, life: u64) -> Result<String, StateError> {
        fs::create_dir_all(&self.v2_dir)?;
        let _guard = self.lock()?;
        for sub in ["reg", "sessions", "queue", "delivered", "results"] {
            fs::create_dir_all(self.v2_dir.join(sub))?;
        }
        let dh_path = self.v2_dir.join("dh.json");
        let s_priv = if dh_path.exists() {
            self.load_dh_secret()?
        } else {
            let (s_exp, _) = generate_dh_keypair();
            write_json_atomic(
                &dh_path,
                &DhFile {
                    s: s_exp.to_hex(),
                    created: now_epoch_f64(),
                },
                0o600,
            )?;
            self.append_event("dh_key_created", false, json!({}))?;
            s_exp
        };
        write_json_atomic(
            &self.v2_dir.join("conf.json"),
            &ServerConf {
                path: path.to_string(),
                gate: GATE_PATTERN.to_string(),
                life,
            },
            0o644,
        )?;
        Ok(hex::encode(dh_pub_from_secret(&s_priv)))
    }
    pub fn load_conf(&self) -> Result<ServerConf, StateError> {
        Ok(serde_json::from_slice(&fs::read(
            self.v2_dir.join("conf.json"),
        )?)?)
    }
    pub fn load_dh_secret(&self) -> Result<DhSecret, StateError> {
        let dh: DhFile = serde_json::from_slice(&fs::read(self.v2_dir.join("dh.json"))?)?;
        dh_secret_from_hex(&dh.s).map_err(|_| StateError::InvalidHex("dh.json s".into()))
    }
    pub fn sync_seen_a(&self, cache: &mut SeenACache) -> Result<(), StateError> {
        read_incremental_lines(
            &self.v2_dir.join("hsA.txt"),
            &mut cache.cur,
            |ev| match ev {
                None => cache.hashes.clear(),
                Some(l) => {
                    let mut d = [0u8; 32];
                    if hex::decode_to_slice(l.trim(), &mut d).is_ok() {
                        cache.hashes.insert(d);
                    }
                }
            },
        )?;
        Ok(())
    }
    pub fn load_seen_a(&self) -> Result<HashSet<String>, StateError> {
        let mut c = SeenACache::default();
        self.sync_seen_a(&mut c)?;
        Ok(c.hashes.into_iter().map(hex::encode).collect())
    }
    pub fn register(
        &self,
        canary: &str,
        ttl_secs: u64,
        max_sessions: u32,
        force: bool,
    ) -> Result<Registration, StateError> {
        Self::check_canary(canary)?;
        let (_guard, p) = (self.lock()?, self.reg_path(canary));
        let file_gen = if p.exists() {
            let ex: Registration = serde_json::from_slice(&fs::read(&p)?)?;
            if !force {
                return Err(StateError::AlreadyRegistered(canary.to_string()));
            }
            ex.generation
        } else {
            0
        };
        let (next_gen, mut kc, now) = (
            file_gen.max(self.read_generation(canary)) + 1,
            [0u8; 32],
            now_epoch_f64(),
        );
        rand::fill(&mut kc);
        let reg = Registration {
            canary: canary.to_string(),
            kc: hex::encode(kc),
            created: (now * 1000.0).round() / 1000.0,
            na: ((now + ttl_secs as f64) * 1000.0).round() / 1000.0,
            max: max_sessions,
            used: 0,
            sids: Vec::new(),
            generation: next_gen,
        };
        write_json_atomic(&p, &reg, 0o600)?;
        write_bytes_atomic(
            &self.gen_path(canary),
            format!("{next_gen}\n").as_bytes(),
            0o600,
        )?;
        if force && let Some(tr) = &self.trace {
            tr.record_action("ForceRegister", json!({ "regState": "active", "regGen": reg.generation, "regUsed": reg.used, "lostForceReg": false }));
        }
        self.append_event("registered", false, json!({ "canary": canary, "na": reg.na, "max": reg.max, "generation": reg.generation, "by": "artexpot-ctl" }))?;
        Ok(reg)
    }
    pub fn unregister(&self, canary: &str) -> Result<bool, StateError> {
        Self::check_canary(canary)?;
        let (_guard, p) = (self.lock()?, self.reg_path(canary));
        if !p.exists() {
            return Ok(false);
        }
        if let Ok(raw) = fs::read(&p)
            && let Ok(ex) = serde_json::from_slice::<Registration>(&raw)
        {
            let _ = write_bytes_atomic(
                &self.gen_path(canary),
                format!("{}\n", self.read_generation(canary).max(ex.generation)).as_bytes(),
                0o600,
            );
        }
        fs::remove_file(&p)?;
        if let Some(tr) = &self.trace {
            tr.record_action(
                "Unregister",
                json!({ "regState": "absent", "zombieResurrection": false }),
            );
        }
        self.append_event("unregistered", false, json!({ "canary": canary }))?;
        Ok(true)
    }
    pub fn list_registrations(&self) -> Result<Vec<Registration>, StateError> {
        let _guard = self.lock()?;
        let mut out: Vec<Registration> = read_dir_json(&self.v2_dir.join("reg"))?;
        for r in &mut out {
            r.kc.clear();
        }
        out.sort_by(|a, b| a.canary.cmp(&b.canary));
        Ok(out)
    }
    pub fn list_sessions(&self) -> Result<Vec<Value>, StateError> {
        Ok(read_dir_json(&self.v2_dir.join("sessions"))?)
    }
    pub fn enqueue_directive(
        &self,
        canary: &str,
        sid_hex: &str,
        item: &QueuedDirective,
    ) -> Result<(), StateError> {
        Self::check_canary(canary)?;
        if !is_valid_sid(sid_hex) {
            return Err(StateError::InvalidId(sid_hex.to_string()));
        }
        if !is_valid_id(&item.id) {
            return Err(StateError::InvalidId(item.id.clone()));
        }
        let _guard = self.lock()?;
        write_json_atomic(
            &self
                .v2_dir
                .join("queue")
                .join(sid_hex)
                .join(format!("{}.json", item.id)),
            item,
            0o600,
        )?;
        self.append_event("queued", false, json!({ "authed": true, "sid": sid_hex, "canary": canary, "id": item.id, "file": format!("{}.json", item.id), "payload_sha256": item.sha }))
    }
    pub fn append_event(&self, kind: &str, alert: bool, extra: Value) -> Result<(), StateError> {
        fs::create_dir_all(&self.v2_dir)?;
        let (t, iso) = now_iso();
        let mut obj = serde_json::Map::from_iter([
            ("t".into(), json!((t * 1000.0).round() / 1000.0)),
            ("iso".into(), json!(iso)),
            ("ev".into(), json!(kind)),
        ]);
        if let Value::Object(map) = extra {
            obj.extend(map);
        }
        let line = serde_json::to_string(&Value::Object(obj))?;
        append_jsonl_default(&self.v2_dir.join("timeline.jsonl"), &line)?;
        if alert {
            append_jsonl_default(&self.v2_dir.join("alerts.jsonl"), &line)?;
        }
        Ok(())
    }
    pub fn read_jsonl_tail(
        &self,
        filename: &str,
        max_lines: usize,
    ) -> Result<Vec<Value>, StateError> {
        Ok(read_jsonl_tail_file(
            &self.v2_dir.join(filename),
            max_lines,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn bounded_jsonl_rotates_atomically_and_tail_spans_rotation() {
        let dir = tempdir().unwrap();
        let (log_path, backup) = (
            dir.path().join("events.jsonl"),
            rotated_log_path(&dir.path().join("events.jsonl")),
        );
        let (l1, l2, l3) = (
            r#"{"seq":1,"payload":"aaaaaaaaaaaaaaaaaaaa"}"#,
            r#"{"seq":2,"payload":"bbbbbbbbbbbbbbbbbbbb"}"#,
            r#"{"seq":3,"payload":"cccccccccccccccccccc"}"#,
        );
        append_jsonl_bounded(&log_path, l1, 60).unwrap();
        assert!(!backup.exists());
        append_jsonl_bounded(&log_path, l2, 60).unwrap();
        assert!(!backup.exists());
        append_jsonl_bounded(&log_path, l3, 60).unwrap();
        assert!(backup.exists());
        assert_eq!(fs::read_to_string(&log_path).unwrap().trim(), l3);
        let rotated = fs::read_to_string(&backup).unwrap();
        assert!(rotated.contains(l1) && rotated.contains(l2));
        let seqs: Vec<u64> = read_jsonl_tail_file(&log_path, 3)
            .unwrap()
            .iter()
            .map(|v| v["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, vec![1, 2, 3]);
    }

    #[test]
    fn read_secret_file_enforces_mode_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let secret = dir.path().join("secret.key");
        fs::write(&secret, "super-secret-value\n").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_secret_file(&secret).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&secret).unwrap(), "super-secret-value");
        let link = dir.path().join("secret.link");
        symlink(&secret, &link).unwrap();
        assert_eq!(
            read_secret_file(&link).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn read_contained_file_blocks_root_intermediate_and_leaf_symlinks() {
        let dir = tempdir().unwrap();
        let (root, outside) = (dir.path().join("root"), dir.path().join("outside"));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("sub/ok.txt"), b"hello").unwrap();
        fs::write(outside.join("secret.txt"), b"nope").unwrap();
        symlink(&outside, root.join("linkdir")).unwrap();
        symlink(outside.join("secret.txt"), root.join("sub/leaf.link")).unwrap();
        let root_link = dir.path().join("root.link");
        symlink(&root, &root_link).unwrap();
        assert_eq!(
            read_contained_file(&root, "sub/ok.txt", Some(16)).unwrap(),
            b"hello"
        );
        assert!(read_contained_file(&root, "sub/ok.txt", Some(3)).is_none());
        assert!(read_contained_file(&root, "../outside/secret.txt", None).is_none());
        assert!(read_contained_file(&root, "linkdir/secret.txt", None).is_none());
        assert!(read_contained_file(&root, "sub/leaf.link", None).is_none());
        assert!(read_contained_file(&root_link, "sub/ok.txt", None).is_none());
    }

    #[test]
    fn replay_log_dedupes_cross_instance_and_avoids_compaction_thrash() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("replay.log");
        let log_a = ReplayLog::open(&p, 100, 10, 0, 1000).unwrap();
        let log_b = ReplayLog::open(&p, 100, 10, 0, 1000).unwrap();
        assert!(log_a.record("k1", 1100, 1000).unwrap());
        assert!(!log_a.record("k1", 1100, 1000).unwrap());
        assert!(!log_b.record("k1", 1100, 1000).unwrap());
        let ino_before = fs::metadata(&p).unwrap().ino();
        for i in 0..20 {
            assert!(log_a.record(&format!("active-{i}"), 2000, 1000).unwrap());
        }
        assert_eq!(fs::metadata(&p).unwrap().ino(), ino_before);
        assert!(log_a.record("fresh-after-expiry", 3000, 2500).unwrap());
        assert_eq!(log_a.active_count(2500), 1);
    }

    #[test]
    fn replay_log_keeps_legacy_line_format_and_value_meaning() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("seen_hellos.log");
        fs::write(&p, "old_expired 900\nold_live 1100\n").unwrap();
        let log = ReplayLog::open(&p, 100, 10, 0, 1000).unwrap();
        assert!(!log.record("old_live", 1200, 1000).unwrap());
        assert_eq!(fs::read_to_string(&p).unwrap(), "old_live 1100\n");
        assert!(log.record("new", 1300, 1000).unwrap());
        let raw_p = fs::read_to_string(&p).unwrap();
        assert!(raw_p.ends_with('\n'));
        assert_eq!(raw_p.lines().last().map(str::trim), Some("new 1300"));
        let q = dir.path().join("seen_nonces.log");
        fs::write(&q, "edge:n1 1000\n").unwrap();
        let nonces = ReplayLog::open(&q, 100, 10, 60, 1050).unwrap();
        assert!(!nonces.record("edge:n1", 1110, 1050).unwrap());
        assert!(nonces.record("edge:n2", 1110, 1050).unwrap());
        let raw_q = fs::read_to_string(&q).unwrap();
        assert!(raw_q.ends_with('\n'));
        assert_eq!(raw_q.lines().last().map(str::trim), Some("edge:n2 1050"));
        assert!(nonces.record("edge:n1", 1121, 1061).unwrap());
        assert!(nonces.record("has space", 1, 0).is_err());
    }

    #[test]
    fn cidr_normalizes_ipv4_mapped_ipv6_and_debug_redacts_secrets() {
        let nets = parse_cidr_list("10.0.0.0/8 # internal\n192.168.1.5, 2001:db8::/32");
        assert!(ip_in_cidrs("10.1.2.3".parse().unwrap(), &nets));
        assert!(ip_in_cidrs("::ffff:10.1.2.3".parse().unwrap(), &nets));
        assert!(ip_in_cidrs("::ffff:192.168.1.5".parse().unwrap(), &nets));
        assert!(!ip_in_cidrs("::ffff:192.168.1.6".parse().unwrap(), &nets));
        assert!(ip_in_cidrs("2001:db8::1".parse().unwrap(), &nets));
        let dh = DhFile {
            s: "deadbeef".into(),
            created: 1.0,
        };
        let reg = Registration {
            canary: "selftest-1".into(),
            kc: "supersecretkc".into(),
            created: 1.0,
            na: 2.0,
            max: 1,
            used: 0,
            sids: vec![],
            generation: 1,
        };
        assert!(
            !format!("{dh:?}").contains("deadbeef")
                && !format!("{reg:?}").contains("supersecretkc")
        );
    }

    #[test]
    fn utc_formatters_match_known_rfc3339_and_http_date_vectors() {
        assert_eq!(format_utc_rfc3339_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_utc_rfc3339_secs(951_827_696), "2000-02-29T12:34:56Z");
        assert_eq!(
            format_utc_http_date(951_827_696),
            "Tue, 29 Feb 2000 12:34:56 GMT"
        );
        assert_eq!(
            format_utc_rfc3339_secs(1_796_083_200),
            "2026-12-01T00:00:00Z"
        );
        assert_eq!(
            format_utc_http_date(1_796_083_200),
            "Tue, 01 Dec 2026 00:00:00 GMT"
        );
        assert_eq!(
            format_utc_iso_millis(1_796_083_200, 42),
            "2026-12-01T00:00:00.042Z"
        );
    }

    #[test]
    fn write_bytes_atomic_concurrent_same_path_never_collides() {
        let dir = tempdir().unwrap();
        let path = Arc::new(dir.path().join("shared.json"));
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let p = Arc::clone(&path);
                std::thread::spawn(move || {
                    for i in 0..40 {
                        write_bytes_atomic(
                            &p,
                            format!("{{\"t\":{t},\"i\":{i}}}\n").as_bytes(),
                            0o600,
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let parsed: Value = serde_json::from_slice(&fs::read(path.as_ref()).unwrap()).unwrap();
        assert!(parsed.is_object());
    }
}
