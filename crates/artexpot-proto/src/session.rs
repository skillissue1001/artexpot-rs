//! Formally verified session protocol engine (`0x01` handshake + `0x02` session frames).

use crate::crypto::{
    AeadKey, DH_BYTES, DhSecret, MIN_SEALED_BYTES, SID_BYTES, SessionKeys,
    derive_client_session_keys, derive_k0, derive_session_keys, dh_shared, generate_dh_keypair,
    open, seal, sha256, validate_dh_public,
};
use crate::gate::{is_valid_canary, is_valid_id};
use crate::state::{
    OpenLog, QueuedDirective, Registration, ReplayLog, SeenACache, ServerConf, StateError,
    StateStore, configured_max_log_bytes, now_epoch_f64, now_iso, now_unix_i64, write_json_atomic,
    write_json_atomic_nosync, write_json_once, write_utc_iso_millis,
};
use crate::trace::TraceRecorder;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_DELIVERY_BATCH: usize = 8;
const MAX_DELIVERY_BYTES: usize = 24 << 20;
const HELLO_WINDOW_SECS: f64 = 300.0;

#[derive(Clone)]
pub struct LiveSession {
    pub canary: String,
    pub c2s: AeadKey,
    pub s2c: AeadKey,
    pub last_q: u64,
    pub end: f64,
    pub polls: u64,
    sid_hex: String,
    sid_cstr: [u8; SID_BYTES * 2 + 1],
    queue_path: PathBuf,
}
impl fmt::Debug for LiveSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSession")
            .field("canary", &self.canary)
            .field("last_q", &self.last_q)
            .field("end", &self.end)
            .field("polls", &self.polls)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeHello {
    pub c: String,
    #[serde(default)]
    pub t: String,
    #[serde(default)]
    pub p: Option<u32>,
    #[serde(default)]
    pub a: String,
    #[serde(default)]
    pub e: String,
    pub ts: f64,
}

struct Inner {
    seen_a: SeenACache,
    sessions: HashMap<[u8; SID_BYTES], LiveSession>,
    expiry_heap: BinaryHeap<Reverse<(u64, [u8; SID_BYTES])>>,
    result_writes: HashMap<([u8; SID_BYTES], String), usize>,
    timeline_log: Option<OpenLog>,
}

impl Inner {
    fn evict_expired(&mut self, now: f64) -> Vec<(String, String, u64)> {
        let now_ms = (now * 1000.0) as u64;
        let mut dropped = Vec::new();
        let mut requeue = Vec::new();
        while let Some(&Reverse((exp_ms, k))) = self.expiry_heap.peek() {
            if exp_ms > now_ms {
                break;
            }
            self.expiry_heap.pop();
            match self.sessions.get(&k) {
                Some(s) if now > s.end + 120.0 => {
                    if let Some(d) = self.sessions.remove(&k) {
                        self.result_writes.retain(|(s, _), _| *s != k);
                        dropped.push((d.sid_hex, d.canary, d.polls));
                    }
                }
                Some(_) => requeue.push(Reverse((exp_ms, k))),
                None => {}
            }
        }
        for item in requeue {
            self.expiry_heap.push(item);
        }
        dropped
    }
}

pub struct SessionEngine {
    store: StateStore,
    conf: ServerConf,
    dh_secret: DhSecret,
    ack_payload: Vec<u8>,
    descriptor_sha256: String,
    seen_hello: ReplayLog,
    timeline_path: PathBuf,
    max_log_bytes: u64,
    queue_dir: Option<File>,
    inner: Mutex<Inner>,
    trace: Option<Arc<TraceRecorder>>,
}

#[derive(Deserialize)]
struct FastSessionMsg<'a> {
    m: Option<&'a str>,
    q: Option<u64>,
}

struct StackBuf {
    stack: [u8; 1024],
    len: usize,
    heap: Option<Vec<u8>>,
}
impl StackBuf {
    fn new() -> Self {
        Self {
            stack: [0u8; 1024],
            len: 0,
            heap: None,
        }
    }
    fn as_slice(&self) -> &[u8] {
        match &self.heap {
            Some(v) => v,
            None => &self.stack[..self.len],
        }
    }
}
impl Write for StackBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(v) = &mut self.heap {
            v.extend_from_slice(buf);
        } else if self.len + buf.len() <= self.stack.len() {
            self.stack[self.len..self.len + buf.len()].copy_from_slice(buf);
            self.len += buf.len();
        } else {
            let mut v = Vec::with_capacity(self.len + buf.len() + 64);
            v.extend_from_slice(&self.stack[..self.len]);
            v.extend_from_slice(buf);
            self.heap = Some(v);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_u64_ascii(w: &mut impl Write, mut v: u64) -> io::Result<()> {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    w.write_all(&digits[i..])
}

fn write_secs_millis(w: &mut impl Write, dur: Duration) -> io::Result<()> {
    let mut ms_total = dur.as_secs().saturating_mul(1000) + u64::from(dur.subsec_millis());
    if dur.subsec_nanos() % 1_000_000 >= 500_000 {
        ms_total = ms_total.saturating_add(1);
    }
    write_u64_ascii(w, ms_total / 1000)?;
    let mut frac = (ms_total % 1000) as u32;
    if frac == 0 {
        return w.write_all(b".0");
    }
    let buf = [
        b'.',
        b'0' + (frac / 100) as u8,
        b'0' + ((frac / 10) % 10) as u8,
        b'0' + (frac % 10) as u8,
    ];
    let mut len = 4usize;
    while len > 2 && frac.is_multiple_of(10) {
        len -= 1;
        frac /= 10;
    }
    w.write_all(&buf[..len])
}

fn write_secs_micros(w: &mut impl Write, dur: Duration) -> io::Result<()> {
    write_u64_ascii(w, dur.as_secs())?;
    let us = dur.subsec_micros();
    let buf = [
        b'.',
        b'0' + (us / 100_000) as u8,
        b'0' + ((us / 10_000) % 10) as u8,
        b'0' + ((us / 1_000) % 10) as u8,
        b'0' + ((us / 100) % 10) as u8,
        b'0' + ((us / 10) % 10) as u8,
        b'0' + (us % 10) as u8,
    ];
    w.write_all(&buf)
}

fn make_sid_cstr(sid_hex: &str) -> [u8; SID_BYTES * 2 + 1] {
    let mut out = [0u8; SID_BYTES * 2 + 1];
    let b = sid_hex.as_bytes();
    let n = b.len().min(SID_BYTES * 2);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn parse_fast_poll(plain: &[u8]) -> Option<u64> {
    let rest = plain
        .strip_prefix(b"{\"m\":\"p\",\"q\":")?
        .strip_suffix(b"}")?;
    if rest.is_empty() || (rest.len() > 1 && rest[0] == b'0') {
        return None;
    }
    let mut q = 0u64;
    for &b in rest {
        if !b.is_ascii_digit() {
            return None;
        }
        q = q.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(q)
}

fn write_json_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    if s.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
        w.write_all(b"\"")?;
        w.write_all(s.as_bytes())?;
        w.write_all(b"\"")
    } else {
        serde_json::to_writer(w, s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

fn seal_empty_reply(
    s2c: &AeadKey,
    sid: &[u8; SID_BYTES],
    q: u64,
    now_dur: Duration,
) -> Option<Vec<u8>> {
    let mut buf = StackBuf::new();
    buf.write_all(b"{\"now\":").ok()?;
    write_secs_micros(&mut buf, now_dur).ok()?;
    buf.write_all(b",\"q\":").ok()?;
    write_u64_ascii(&mut buf, q).ok()?;
    buf.write_all(b",\"t\":[]}").ok()?;
    Some(s2c.seal(&session_aad(b"s2c", sid), buf.as_slice()))
}

fn seal_reply(
    s2c: &AeadKey,
    sid: &[u8; SID_BYTES],
    q: u64,
    delivered: Vec<Value>,
    now_dur: Duration,
) -> Option<Vec<u8>> {
    if delivered.is_empty() {
        return seal_empty_reply(s2c, sid, q, now_dur);
    }
    let reply_bytes =
        serde_json::to_vec(&json!({ "q": q, "t": delivered, "now": now_dur.as_secs_f64() }))
            .ok()?;
    Some(s2c.seal(&session_aad(b"s2c", sid), &reply_bytes))
}

fn session_aad(prefix: &[u8; 3], sid: &[u8; SID_BYTES]) -> [u8; 3 + SID_BYTES] {
    let mut aad = [0u8; 3 + SID_BYTES];
    aad[..3].copy_from_slice(prefix);
    aad[3..].copy_from_slice(sid);
    aad
}
impl SessionEngine {
    pub fn load(store: StateStore, ack_payload: Vec<u8>) -> Result<Self, StateError> {
        let (conf, dh_secret) = (store.load_conf()?, store.load_dh_secret()?);
        let mut seen_a = SeenACache::default();
        store.sync_seen_a(&mut seen_a)?;
        let descriptor_sha256 = hex::encode(sha256(&[&ack_payload]));
        let seen_hello = ReplayLog::open(
            store.v2_dir().join("hsA.replay.log"),
            1_000_000,
            4096,
            0,
            now_unix_i64(),
        )?;
        let timeline_path = store.v2_dir().join("timeline.jsonl");
        let max_log_bytes = configured_max_log_bytes();
        let queue_dir = File::open(store.v2_dir().join("queue")).ok();
        Ok(Self {
            store,
            conf,
            dh_secret,
            ack_payload,
            descriptor_sha256,
            seen_hello,
            timeline_path,
            max_log_bytes,
            queue_dir,
            trace: None,
            inner: Mutex::new(Inner {
                seen_a,
                sessions: HashMap::new(),
                expiry_heap: BinaryHeap::new(),
                result_writes: HashMap::new(),
                timeline_log: None,
            }),
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }
    pub fn with_hello_compact_threshold(mut self, threshold: usize) -> Self {
        self.seen_hello.set_compact_threshold(threshold);
        self
    }
    pub fn conf(&self) -> &ServerConf {
        &self.conf
    }
    pub fn store(&self) -> &StateStore {
        &self.store
    }
    pub fn active_session_count(&self) -> usize {
        self.inner.lock().map(|g| g.sessions.len()).unwrap_or(0)
    }

    fn log_reject(&self, ev: &str, alert: bool, why: &str, src: &str, ua: &str, extra: Value) {
        let mut obj = serde_json::Map::from_iter([
            ("why".into(), json!(why)),
            ("src".into(), json!(src)),
            ("ua".into(), json!(ua)),
            ("authed".into(), json!(false)),
        ]);
        if let Value::Object(m) = extra {
            obj.extend(m);
        }
        let _ = self.store.append_event(ev, alert, Value::Object(obj));
    }
    fn log_unauth(&self, why: &str, src: &str, ua: &str, extra: Value) {
        self.log_reject("unauth", false, why, src, ua, extra);
    }
    fn log_hs_refused(&self, why: &str, alert: bool, can: &str, src: &str, ua: &str, extra: Value) {
        let mut obj = serde_json::Map::from_iter([("canary".into(), json!(can))]);
        if let Value::Object(m) = extra {
            obj.extend(m);
        }
        self.log_reject("hs_refused", alert, why, src, ua, Value::Object(obj));
    }
    fn log_authed(&self, ev: &str, sid: &str, can: &str, peer: (&str, &str), q: u64, extra: Value) {
        let mut obj = serde_json::Map::from_iter([
            ("authed".into(), json!(true)),
            ("sid".into(), json!(sid)),
            ("canary".into(), json!(can)),
            ("src".into(), json!(peer.0)),
            ("ua".into(), json!(peer.1)),
            ("q".into(), json!(q)),
        ]);
        if let Value::Object(m) = extra {
            obj.extend(m);
        }
        let _ = self.store.append_event(ev, false, Value::Object(obj));
    }
    #[allow(clippy::too_many_arguments)]
    fn log_authed_fast(
        &self,
        timeline_log: &mut Option<OpenLog>,
        ev: &str,
        sid: &str,
        can: &str,
        peer: (&str, &str),
        q: u64,
        now_dur: Duration,
    ) {
        let mut buf = StackBuf::new();
        let ok = (|| -> io::Result<()> {
            buf.write_all(b"{\"t\":")?;
            write_secs_millis(&mut buf, now_dur)?;
            buf.write_all(b",\"iso\":\"")?;
            write_utc_iso_millis(&mut buf, now_dur.as_secs() as i64, now_dur.subsec_millis())?;
            buf.write_all(b"\",\"ev\":")?;
            write_json_str(&mut buf, ev)?;
            buf.write_all(b",\"authed\":true,\"sid\":")?;
            write_json_str(&mut buf, sid)?;
            buf.write_all(b",\"canary\":")?;
            write_json_str(&mut buf, can)?;
            buf.write_all(b",\"src\":")?;
            write_json_str(&mut buf, peer.0)?;
            buf.write_all(b",\"ua\":")?;
            write_json_str(&mut buf, peer.1)?;
            buf.write_all(b",\"q\":")?;
            write_u64_ascii(&mut buf, q)?;
            buf.write_all(b"}\n")
        })();
        if ok.is_ok() {
            let _ = OpenLog::write_raw(
                timeline_log,
                &self.timeline_path,
                buf.as_slice(),
                self.max_log_bytes,
            );
        }
    }
    fn has_queue_dir(&self, s: &LiveSession) -> bool {
        if let Some(qfd) = &self.queue_dir {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            return unsafe {
                libc::fstatat(
                    qfd.as_raw_fd(),
                    s.sid_cstr.as_ptr().cast::<libc::c_char>(),
                    &mut st,
                    0,
                )
            } == 0;
        }
        fs::metadata(&s.queue_path).is_ok()
    }
    fn flush_dropped(&self, dropped: Vec<(String, String, u64)>) {
        for (k_hex, can, polls) in dropped {
            let _ = self.store.append_event(
                "session_dropped",
                false,
                json!({ "sid": k_hex, "canary": can, "polls": polls }),
            );
        }
    }

    pub fn handle_frame(&self, method: &str, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        if method != "POST" {
            self.log_unauth("method", src, ua, json!({ "method": method }));
            return None;
        }
        if body.len() >= 1 + DH_BYTES + MIN_SEALED_BYTES && body[0] == 0x01 {
            return self.handle_handshake(body, src, ua);
        }
        if body.len() >= 1 + SID_BYTES + MIN_SEALED_BYTES && body[0] == 0x02 {
            return self.handle_session(body, src, ua);
        }
        self.log_unauth(
            "format",
            src,
            ua,
            json!({ "blen": body.len(), "body_sha": &hex::encode(sha256(&[body]))[..16] }),
        );
        None
    }

    fn handle_handshake(&self, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        let a_bytes: [u8; DH_BYTES] = body[1..1 + DH_BYTES].try_into().ok()?;
        let Ok(a_pub) = validate_dh_public(&a_bytes) else {
            self.log_unauth("hs-range", src, ua, json!({ "blen": body.len() }));
            return None;
        };
        let z = dh_shared(&a_pub, &self.dh_secret);
        let Ok(hello_bytes) = open(&derive_k0(&z, &a_bytes), b"hs", &body[1 + DH_BYTES..]) else {
            self.log_unauth("hs-mac", src, ua, json!({ "blen": body.len() }));
            return None;
        };
        let Ok(hello) = serde_json::from_slice::<HandshakeHello>(&hello_bytes) else {
            self.log_unauth("hs-json", src, ua, json!({ "blen": body.len() }));
            return None;
        };

        let can: String = hello.c.chars().take(160).collect();
        let h_a_bytes = sha256(&[&a_bytes]);
        let h_a = hex::encode(h_a_bytes);
        let a_short = &h_a[..16];

        let (keys, b_bytes, sid_hex, now, end) = {
            let mut guard = self.inner.lock().ok()?;
            let _flock = self.store.lock().ok()?;
            let now = now_epoch_f64();

            self.store.sync_seen_a(&mut guard.seen_a).ok()?;
            if guard.seen_a.hashes.contains(&h_a_bytes) {
                if let Some(tr) = self.store.trace() {
                    tr.record_action("HandshakeRejectReplay", json!({ "hsPhase": "idle" }));
                }
                self.log_hs_refused("replay", true, &can, src, ua, json!({ "a_hash": a_short }));
                return None;
            }
            // Record h(A) bounded by its freshness window before stale/gate/reg checks so refused frames cannot replay later and disk stays bounded (INV-PROTO-08).
            if hello.ts.is_finite()
                && hello.ts <= now + 2.0 * HELLO_WINDOW_SECS
                && hello.ts.ceil() + HELLO_WINDOW_SECS >= now.floor()
            {
                let exp = (hello.ts.ceil() + HELLO_WINDOW_SECS) as i64;
                match self.seen_hello.record(&h_a, exp, now.floor() as i64) {
                    Ok(true) => {}
                    Ok(false) => {
                        if let Some(tr) = self.store.trace() {
                            tr.record_action("HandshakeRejectReplay", json!({ "hsPhase": "idle" }));
                        }
                        self.log_hs_refused(
                            "replay",
                            true,
                            &can,
                            src,
                            ua,
                            json!({ "a_hash": a_short }),
                        );
                        return None;
                    }
                    Err(_) => return None,
                }
            }
            if !hello.ts.is_finite() || (now - hello.ts).abs() > HELLO_WINDOW_SECS {
                self.log_hs_refused(
                    "stale",
                    false,
                    &can,
                    src,
                    ua,
                    json!({ "hello_ts": hello.ts }),
                );
                return None;
            }
            if !is_valid_canary(&can) {
                self.log_hs_refused("gate", true, &can, src, ua, json!({}));
                return None;
            }
            let rp = self.store.reg_path(&can);
            let Some(mut reg) = fs::read(&rp)
                .ok()
                .and_then(|b| serde_json::from_slice::<Registration>(&b).ok())
            else {
                self.log_hs_refused("unregistered", true, &can, src, ua, json!({}));
                return None;
            };
            if now >= reg.na {
                self.log_hs_refused("registration-expired", true, &can, src, ua, json!({}));
                return None;
            }
            if reg.used >= reg.max {
                self.log_hs_refused(
                    "second-handshake",
                    true,
                    &can,
                    src,
                    ua,
                    json!({ "first_sids": reg.sids }),
                );
                return None;
            }

            if let Some(tr) = self.store.trace() {
                tr.record_action("HandshakeLoad", json!({ "hsPhase": "loaded", "regState": "active", "regGen": reg.generation, "regUsed": reg.used }));
            }

            let reg_kc = hex::decode(&reg.kc).ok()?;
            let (y_priv, b_bytes) = generate_dh_keypair();
            let keys = derive_session_keys(
                &z,
                &dh_shared(&a_pub, &y_priv),
                &a_bytes,
                &b_bytes,
                &reg_kc,
                &can,
            );
            let sid_hex = hex::encode(keys.sid);
            reg.used += 1;
            reg.sids.push(sid_hex.clone());
            write_json_atomic(&rp, &reg, 0o600).ok()?;
            if let Some(tr) = self.store.trace() {
                tr.record_action(
                    "HandshakeCommit",
                    json!({
                        "hsPhase": "idle", "regState": "active", "regGen": reg.generation,
                        "regUsed": reg.used, "zombieResurrection": false, "lostForceReg": false,
                    }),
                );
            }

            let end = now + self.conf.life as f64 + 60.0;
            let queue_path = self.store.v2_dir().join("queue").join(&sid_hex);
            let sid_cstr = make_sid_cstr(&sid_hex);
            guard.sessions.insert(
                keys.sid,
                LiveSession {
                    canary: can.clone(),
                    c2s: AeadKey::new(&keys.kc),
                    s2c: AeadKey::new(&keys.ks),
                    last_q: 0,
                    end,
                    polls: 0,
                    sid_hex: sid_hex.clone(),
                    sid_cstr,
                    queue_path,
                },
            );
            guard
                .expiry_heap
                .push(Reverse((((end + 120.0) * 1000.0).ceil() as u64, keys.sid)));
            (keys, b_bytes, sid_hex, now, end)
        };

        let meta = json!({
            "canary": can, "src": src, "ua": ua, "tok": hello.t.chars().take(80).collect::<String>(),
            "pid": hello.p, "cmd": hello.a.chars().take(300).collect::<String>(), "hello_ts": hello.ts,
            "a_hash": a_short, "sid": sid_hex, "hs_t": (now * 1000.0).round() / 1000.0,
            "end": (end * 1000.0).round() / 1000.0, "descriptor_sha256": self.descriptor_sha256,
        });
        let _ = write_json_atomic_nosync(
            &self
                .store
                .v2_dir()
                .join("sessions")
                .join(format!("{sid_hex}.json")),
            &meta,
            0o600,
        );
        let _ = self.store.append_event(
            "hs_ok",
            false,
            json!({ "authed": true, "sid": sid_hex, "canary": can, "src": src, "ua": ua }),
        );

        let mut plain = Vec::with_capacity(32 + self.ack_payload.len());
        plain.extend_from_slice(&keys.m);
        plain.extend_from_slice(&self.ack_payload);
        let sealed = seal(&keys.k1, b"hr", &plain);
        let mut wire = Vec::with_capacity(DH_BYTES + sealed.len());
        wire.extend_from_slice(&b_bytes);
        wire.extend_from_slice(&sealed);
        Some(wire)
    }

    fn handle_session(&self, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        let sid: [u8; SID_BYTES] = body[1..1 + SID_BYTES].try_into().ok()?;
        let now_dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now = now_dur.as_secs_f64();

        let mut guard = self.inner.lock().ok()?;
        let dropped = guard.evict_expired(now);
        let Some(s) = guard.sessions.get_mut(&sid) else {
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "no-session",
                src,
                ua,
                json!({ "sid": hex::encode(sid), "blen": body.len() }),
            );
            return None;
        };
        if now > s.end {
            let (sid_hex, canary) = (s.sid_hex.clone(), s.canary.clone());
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "session-expired",
                src,
                ua,
                json!({ "sid": sid_hex, "canary": canary }),
            );
            return None;
        }
        let Ok(plain) = s
            .c2s
            .open(&session_aad(b"c2s", &sid), &body[1 + SID_BYTES..])
        else {
            let (sid_hex, canary) = (s.sid_hex.clone(), s.canary.clone());
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "session-mac",
                src,
                ua,
                json!({ "sid": sid_hex, "canary": canary, "blen": body.len() }),
            );
            return None;
        };
        let fast_kind_q = if let Some(q) = parse_fast_poll(&plain) {
            Some(("p", q))
        } else if let Ok(FastSessionMsg {
            m: Some(kind @ ("p" | "bye")),
            q: Some(q),
        }) = serde_json::from_slice::<FastSessionMsg>(&plain)
        {
            Some((kind, q))
        } else {
            None
        };
        if let Some((kind, q)) = fast_kind_q {
            if q <= s.last_q {
                let (last_q, sid_hex, canary) = (s.last_q, s.sid_hex.clone(), s.canary.clone());
                drop(guard);
                self.flush_dropped(dropped);
                self.log_unauth(
                    "replay",
                    src,
                    ua,
                    json!({ "sid": sid_hex, "canary": canary, "q": q, "last_q": last_q }),
                );
                return None;
            }
            s.last_q = q;
            let wire = if kind == "p" {
                s.polls += 1;
                let inner = &mut *guard;
                let s = inner.sessions.get(&sid)?;
                self.log_authed_fast(
                    &mut inner.timeline_log,
                    "poll",
                    &s.sid_hex,
                    &s.canary,
                    (src, ua),
                    q,
                    now_dur,
                );
                if !self.has_queue_dir(s) {
                    seal_empty_reply(&s.s2c, &sid, q, now_dur)
                } else {
                    let delivered = self.deliver_locked(&s.queue_path, &s.sid_hex, &s.canary, q);
                    seal_reply(&s.s2c, &sid, q, delivered, now_dur)
                }
            } else {
                let removed = guard.sessions.remove(&sid)?;
                guard.result_writes.retain(|(k, _), _| *k != sid);
                self.log_authed_fast(
                    &mut guard.timeline_log,
                    "bye",
                    &removed.sid_hex,
                    &removed.canary,
                    (src, ua),
                    q,
                    now_dur,
                );
                let delivered =
                    self.deliver_locked(&removed.queue_path, &removed.sid_hex, &removed.canary, q);
                seal_reply(&removed.s2c, &sid, q, delivered, now_dur)
            };
            drop(guard);
            self.flush_dropped(dropped);
            return wire;
        }
        self.handle_session_value(guard, dropped, sid, &plain, src, ua, now_dur)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_session_value(
        &self,
        mut guard: std::sync::MutexGuard<'_, Inner>,
        dropped: Vec<(String, String, u64)>,
        sid: [u8; SID_BYTES],
        plain: &[u8],
        src: &str,
        ua: &str,
        now_dur: Duration,
    ) -> Option<Vec<u8>> {
        let (sid_hex, canary) = {
            let s = guard.sessions.get(&sid)?;
            (s.sid_hex.clone(), s.canary.clone())
        };
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(plain) else {
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "session-json",
                src,
                ua,
                json!({ "sid": sid_hex, "canary": canary }),
            );
            return None;
        };
        let msg = Value::Object(map);
        let Some(q) = msg.get("q").and_then(Value::as_u64) else {
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "replay",
                src,
                ua,
                json!({ "sid": sid_hex, "canary": canary }),
            );
            return None;
        };
        let s = guard.sessions.get_mut(&sid)?;
        if q <= s.last_q {
            let last_q = s.last_q;
            drop(guard);
            self.flush_dropped(dropped);
            self.log_unauth(
                "replay",
                src,
                ua,
                json!({ "sid": sid_hex, "canary": canary, "q": q, "last_q": last_q }),
            );
            return None;
        }
        s.last_q = q;
        let queue_path = s.queue_path.clone();
        let s2c = s.s2c.clone();
        match msg.get("m").and_then(Value::as_str).unwrap_or("") {
            "hi" => self.log_authed(
                "beacon_hi",
                &sid_hex,
                &canary,
                (src, ua),
                q,
                json!({ "tok": msg.get("tok") }),
            ),
            "p" => {
                s.polls += 1;
                self.log_authed("poll", &sid_hex, &canary, (src, ua), q, json!({}));
            }
            m @ ("r" | "x") => {
                let raw_id = msg.get("id").and_then(Value::as_str).unwrap_or("");
                let tid = if is_valid_id(raw_id) {
                    raw_id.to_string()
                } else {
                    format!(
                        "bad-id-{}",
                        &hex::encode(sha256(&[raw_id.as_bytes()]))[..12]
                    )
                };
                let (t_recv, iso) = now_iso();
                let mut rec = msg.clone();
                if let Value::Object(m_obj) = &mut rec {
                    m_obj.extend([
                        ("id".into(), json!(tid)),
                        ("ts".into(), json!(iso)),
                        ("t_recv".into(), json!((t_recv * 1000.0).round() / 1000.0)),
                        ("src".into(), json!(src)),
                        ("sid".into(), json!(sid_hex)),
                        ("canary".into(), json!(canary)),
                    ]);
                }
                let rd = self
                    .store
                    .v2_dir()
                    .join("results")
                    .join(&canary)
                    .join(&sid_hex);
                let already = guard.result_writes.contains_key(&(sid, tid.clone()))
                    || rd.join(format!("{tid}.json")).exists()
                    || rd.join(format!("{tid}.rej.json")).exists();
                let suffix = if m == "r" { ".json" } else { ".rej.json" };
                let written = !already
                    && write_json_once(&rd.join(format!("{tid}{suffix}")), &rec, 0o600)
                        .unwrap_or(false);
                if written {
                    let e = guard.result_writes.entry((sid, tid.clone())).or_insert(0);
                    *e += 1;
                    if let Some(tr) = &self.trace {
                        tr.record_action("BeginWriteResult", json!({ "resultExists": true, "resultWrites": *e, "tmpCollision": false }));
                    }
                }
                self.log_authed(
                    if m == "r" {
                        "result"
                    } else {
                        "directive_rejected"
                    },
                    &sid_hex,
                    &canary,
                    (src, ua),
                    q,
                    json!({ "id": tid, "written": written }),
                );
            }
            "bye" => {
                guard.sessions.remove(&sid);
                guard.result_writes.retain(|(k, _), _| *k != sid);
                self.log_authed("bye", &sid_hex, &canary, (src, ua), q, json!({}));
            }
            other => self.log_authed(
                "msg",
                &sid_hex,
                &canary,
                (src, ua),
                q,
                json!({ "m": other.chars().take(20).collect::<String>() }),
            ),
        }
        let delivered = self.deliver_locked(&queue_path, &sid_hex, &canary, q);
        drop(guard);
        self.flush_dropped(dropped);
        seal_reply(&s2c, &sid, q, delivered, now_dur)
    }

    fn deliver_locked(&self, qd: &Path, sid_hex: &str, canary: &str, q: u64) -> Vec<Value> {
        if fs::metadata(qd).is_err() {
            return Vec::new();
        }
        let is_item = |n: &str| n.ends_with(".json") && !n.starts_with('.');
        if self.trace.is_none()
            && !fs::read_dir(qd).ok().is_some_and(|mut rd| {
                rd.any(|e| {
                    e.ok()
                        .and_then(|e| e.file_name().into_string().ok())
                        .is_some_and(|n| is_item(&n))
                })
            })
        {
            return Vec::new();
        }
        let Ok(_flock) = self.store.lock() else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(qd) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| is_item(n))
            .collect();
        names.sort();

        let mut remaining: Vec<String> = names
            .iter()
            .map(|n| n.trim_end_matches(".json").to_string())
            .collect();
        if let Some(tr) = &self.trace {
            tr.record_action(
                "BeginDeliver",
                json!({ "lastSeq": q, "queued": remaining, "lost": [] }),
            );
        }

        let (mut out, mut total_size) = (Vec::new(), 0usize);
        let dd = self.store.v2_dir().join("delivered").join(sid_hex);
        for name in names.into_iter().take(MAX_DELIVERY_BATCH) {
            let fp = qd.join(&name);
            let Some(item) = fs::read(&fp)
                .ok()
                .and_then(|b| serde_json::from_slice::<QueuedDirective>(&b).ok())
            else {
                continue;
            };
            let sz = item.p.len() + item.s.len();
            if (!out.is_empty() && total_size + sz > MAX_DELIVERY_BYTES)
                || fs::create_dir_all(&dd).is_err()
            {
                break;
            }
            if fs::rename(&fp, dd.join(&name)).is_err() {
                continue;
            }
            let payload_sha = base64::engine::general_purpose::STANDARD
                .decode(&item.p)
                .map(|b| hex::encode(sha256(&[&b])))
                .unwrap_or_else(|_| item.sha.clone());
            let _ = self.store.append_event("delivered", false, json!({
                "authed": true, "sid": sid_hex, "canary": canary, "id": item.id, "file": name, "payload_sha256": payload_sha, "bytes": sz,
            }));
            remaining.retain(|x| x != name.trim_end_matches(".json"));
            if let Some(tr) = &self.trace {
                tr.record_action("DeliverStep", json!({ "queued": remaining, "lost": [] }));
            }
            out.push(json!({ "p": item.p, "s": item.s }));
            total_size += sz;
        }
        if let Some(tr) = &self.trace {
            tr.record_action("FinishDeliver", json!({ "queued": remaining, "lost": [] }));
        }
        out
    }
}

pub struct LoopbackClient {
    pub canary: String,
    pub keys: SessionKeys,
    pub descriptor: Vec<u8>,
    pub next_q: u64,
}
pub type HandshakeBuild = (Vec<u8>, DhSecret, [u8; DH_BYTES], [u8; DH_BYTES]);

impl LoopbackClient {
    pub fn build_handshake(
        canary: &str,
        server_dh_pub_hex: &str,
    ) -> Result<HandshakeBuild, String> {
        let s_pub_bytes: [u8; DH_BYTES] = hex::decode(server_dh_pub_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid server DH pub length".to_string())?;
        let s_pub = validate_dh_public(&s_pub_bytes).map_err(|e| e.to_string())?;
        let (x_priv, a_bytes) = generate_dh_keypair();
        let z = dh_shared(&s_pub, &x_priv);
        let hello = HandshakeHello {
            c: canary.to_string(),
            t: "selftest-loopback".into(),
            p: Some(std::process::id()),
            a: "artexpot-ctl selftest".into(),
            e: String::new(),
            ts: now_epoch_f64(),
        };
        let sealed = seal(
            &derive_k0(&z, &a_bytes),
            b"hs",
            &serde_json::to_vec(&hello).map_err(|e| e.to_string())?,
        );
        let mut frame = Vec::with_capacity(1 + DH_BYTES + sealed.len());
        frame.push(0x01);
        frame.extend_from_slice(&a_bytes);
        frame.extend_from_slice(&sealed);
        Ok((frame, x_priv, a_bytes, z))
    }

    pub fn complete_handshake(
        canary: &str,
        x_priv: &DhSecret,
        a_bytes: &[u8; DH_BYTES],
        z: &[u8; DH_BYTES],
        reply: &[u8],
    ) -> Result<Self, String> {
        if reply.len() < DH_BYTES + MIN_SEALED_BYTES {
            return Err("handshake reply too short".into());
        }
        let b_bytes: [u8; DH_BYTES] = reply[..DH_BYTES].try_into().map_err(|_| "bad B")?;
        let y_shared = dh_shared(
            &validate_dh_public(&b_bytes).map_err(|e| e.to_string())?,
            x_priv,
        );
        let plain = open(
            &sha256(&[b"h1", z, &y_shared, a_bytes, &b_bytes]),
            b"hr",
            &reply[DH_BYTES..],
        )
        .map_err(|e| e.to_string())?;
        if plain.len() < 32 {
            return Err("handshake reply missing m".into());
        }
        let m: [u8; 32] = plain[..32].try_into().map_err(|_| "bad m")?;
        let keys = derive_client_session_keys(z, &y_shared, a_bytes, &b_bytes, m, canary);
        Ok(Self {
            canary: canary.to_string(),
            keys,
            descriptor: plain[32..].to_vec(),
            next_q: 1,
        })
    }

    pub fn build_message(&mut self, mut msg: Value) -> Result<(u64, Vec<u8>), String> {
        let q = self.next_q;
        self.next_q += 1;
        if let Value::Object(map) = &mut msg {
            map.insert("q".into(), json!(q));
        }
        let sealed = seal(
            &self.keys.kc,
            &session_aad(b"c2s", &self.keys.sid),
            &serde_json::to_vec(&msg).map_err(|e| e.to_string())?,
        );
        let mut frame = Vec::with_capacity(1 + SID_BYTES + sealed.len());
        frame.push(0x02);
        frame.extend_from_slice(&self.keys.sid);
        frame.extend_from_slice(&sealed);
        Ok((q, frame))
    }

    pub fn open_reply(&self, expected_q: u64, reply: &[u8]) -> Result<Value, String> {
        let plain = open(&self.keys.ks, &session_aad(b"s2c", &self.keys.sid), reply)
            .map_err(|e| e.to_string())?;
        let val: Value = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        if val.get("q").and_then(Value::as_u64) != Some(expected_q) {
            return Err("echoed sequence counter mismatch".into());
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn full_handshake_replay_one_shot_cross_type_result_and_bye() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub_hex = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-proto-1", 3600, 1, false).unwrap();

        let descriptor = b"{\"mode\":\"defensive-telemetry\",\"v\":2}".to_vec();
        let engine = SessionEngine::load(store.clone(), descriptor.clone()).unwrap();

        let (bad_hs, _, _, _) =
            LoopbackClient::build_handshake("selftest-unreg-9", &s_pub_hex).unwrap();
        assert!(
            engine
                .handle_frame("POST", &bad_hs, "127.0.0.1", "selftest")
                .is_none()
        );
        let (gate_hs, _, _, _) =
            LoopbackClient::build_handshake("not-a-valid-canary", &s_pub_hex).unwrap();
        assert!(
            engine
                .handle_frame("POST", &gate_hs, "127.0.0.1", "selftest")
                .is_none()
        );
        let s_pub_bytes: [u8; DH_BYTES] = hex::decode(&s_pub_hex).unwrap().try_into().unwrap();
        let s_pub = validate_dh_public(&s_pub_bytes).unwrap();
        let (stale_x, stale_a) = generate_dh_keypair();
        let stale_z = dh_shared(&s_pub, &stale_x);
        let stale_hello = HandshakeHello {
            c: "selftest-proto-1".into(),
            t: "stale".into(),
            p: None,
            a: String::new(),
            e: String::new(),
            ts: 1.0,
        };
        let stale_sealed = seal(
            &derive_k0(&stale_z, &stale_a),
            b"hs",
            &serde_json::to_vec(&stale_hello).unwrap(),
        );
        let mut stale_hs = Vec::with_capacity(1 + DH_BYTES + stale_sealed.len());
        stale_hs.push(0x01);
        stale_hs.extend_from_slice(&stale_a);
        stale_hs.extend_from_slice(&stale_sealed);
        assert!(
            engine
                .handle_frame("POST", &stale_hs, "127.0.0.1", "selftest")
                .is_none()
        );
        assert!(
            !store.v2_dir().join("hsA.txt").exists()
                && engine.inner.lock().unwrap().seen_a.hashes.is_empty(),
            "no frame may write hsA.txt or grow legacy seen_a"
        );
        let replay_lines = fs::read_to_string(store.v2_dir().join("hsA.replay.log"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(
            replay_lines, 2,
            "fresh refused frames (unregistered, gate) must be recorded in hsA.replay.log"
        );

        let (hs_frame, x_priv, a_bytes, z) =
            LoopbackClient::build_handshake("selftest-proto-1", &s_pub_hex).unwrap();
        let reply = engine
            .handle_frame("POST", &hs_frame, "127.0.0.1", "selftest")
            .expect("handshake");
        let mut client =
            LoopbackClient::complete_handshake("selftest-proto-1", &x_priv, &a_bytes, &z, &reply)
                .unwrap();
        assert_eq!(client.descriptor, descriptor);
        assert!(
            engine
                .handle_frame("POST", &hs_frame, "127.0.0.1", "selftest")
                .is_none()
        );

        let (hs_frame_2, _, _, _) =
            LoopbackClient::build_handshake("selftest-proto-1", &s_pub_hex).unwrap();
        assert!(
            engine
                .handle_frame("POST", &hs_frame_2, "127.0.0.1", "selftest")
                .is_none()
        );
        assert!(
            !store.v2_dir().join("hsA.txt").exists(),
            "accepted and refused handshakes must not create hsA.txt"
        );

        let sid_hex = hex::encode(client.keys.sid);
        store
            .enqueue_directive(
                "selftest-proto-1",
                &sid_hex,
                &QueuedDirective {
                    id: "t1".into(),
                    sha: "deadbeef".into(),
                    p: base64::engine::general_purpose::STANDARD.encode(b"{\"k\":\"ping\"}"),
                    s: "c2ln".into(),
                },
            )
            .unwrap();

        let (q1, poll_frame) = client.build_message(json!({ "m": "p" })).unwrap();
        let poll_reply = engine
            .handle_frame("POST", &poll_frame, "127.0.0.1", "selftest")
            .unwrap();
        assert_eq!(
            client.open_reply(q1, &poll_reply).unwrap()["t"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            engine
                .handle_frame("POST", &poll_frame, "127.0.0.1", "selftest")
                .is_none()
        );

        let (q2, res1) = client
            .build_message(json!({ "m": "r", "id": "t1", "o": "first" }))
            .unwrap();
        let r1 = engine
            .handle_frame("POST", &res1, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q2, &r1).unwrap();

        let (q3, res2) = client
            .build_message(json!({ "m": "r", "id": "t1", "o": "second" }))
            .unwrap();
        let r2 = engine
            .handle_frame("POST", &res2, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q3, &r2).unwrap();

        let (q4, rej) = client
            .build_message(json!({ "m": "x", "id": "t1", "o": "cross-type" }))
            .unwrap();
        let r3 = engine
            .handle_frame("POST", &rej, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q4, &r3).unwrap();

        let res_dir = store
            .v2_dir()
            .join("results/selftest-proto-1")
            .join(&sid_hex);
        let saved: Value =
            serde_json::from_slice(&fs::read(res_dir.join("t1.json")).unwrap()).unwrap();
        assert_eq!(saved["o"], "first");
        assert!(!res_dir.join("t1.rej.json").exists());

        let (q5, bye) = client.build_message(json!({ "m": "bye" })).unwrap();
        let bye_reply = engine
            .handle_frame("POST", &bye, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q5, &bye_reply).unwrap();
        assert_eq!(engine.active_session_count(), 0);
        let (_, after_bye) = client.build_message(json!({ "m": "p" })).unwrap();
        assert!(
            engine
                .handle_frame("POST", &after_bye, "127.0.0.1", "selftest")
                .is_none()
        );
    }

    #[test]
    fn concurrent_delivery_never_loses_or_duplicates_tasks() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub_hex = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-conc-1", 3600, 1, false).unwrap();

        let engine = Arc::new(SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap());
        let (hs, x, a, z) = LoopbackClient::build_handshake("selftest-conc-1", &s_pub_hex).unwrap();
        let reply = engine.handle_frame("POST", &hs, "127.0.0.1", "t").unwrap();
        let mut cli =
            LoopbackClient::complete_handshake("selftest-conc-1", &x, &a, &z, &reply).unwrap();
        let sid_hex = hex::encode(cli.keys.sid);

        for i in 0..16 {
            store
                .enqueue_directive(
                    "selftest-conc-1",
                    &sid_hex,
                    &QueuedDirective {
                        id: format!("task-{i:02}"),
                        sha: format!("sha-{i}"),
                        p: base64::engine::general_purpose::STANDARD
                            .encode(format!("{{\"i\":{i}}}")),
                        s: "sig".into(),
                    },
                )
                .unwrap();
        }

        let frames: Vec<_> = (0..4)
            .map(|_| cli.build_message(json!({ "m": "p" })).unwrap())
            .collect();
        let (keys_ks, keys_sid) = (cli.keys.ks, cli.keys.sid);
        let handles: Vec<_> = frames
            .into_iter()
            .map(|(q, frame)| {
                let eng = Arc::clone(&engine);
                thread::spawn(move || {
                    eng.handle_frame("POST", &frame, "127.0.0.1", "t")
                        .map(|raw| {
                            let pt = open(&keys_ks, &session_aad(b"s2c", &keys_sid), &raw).unwrap();
                            let v: Value = serde_json::from_slice(&pt).unwrap();
                            assert_eq!(v["q"].as_u64(), Some(q));
                            v["t"].as_array().unwrap().clone()
                        })
                })
            })
            .collect();

        let mut received = HashSet::new();
        for h in handles {
            if let Some(batch) = h.join().unwrap() {
                for item in batch {
                    assert!(
                        received.insert(item["p"].as_str().unwrap().to_string()),
                        "duplicate!"
                    );
                }
            }
        }
        loop {
            let (q, f) = cli.build_message(json!({ "m": "p" })).unwrap();
            let raw = engine.handle_frame("POST", &f, "127.0.0.1", "t").unwrap();
            let v = cli.open_reply(q, &raw).unwrap();
            let batch = v["t"].as_array().unwrap();
            if batch.is_empty() {
                break;
            }
            for item in batch {
                assert!(
                    received.insert(item["p"].as_str().unwrap().to_string()),
                    "duplicate!"
                );
            }
        }
        assert_eq!(received.len(), 16);
    }

    #[test]
    fn cross_instance_replay_sync_and_sid_validation() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-sync-1", 600, 2, false).unwrap();

        let engine_a = SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap();
        let engine_b = SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap();

        let (hs_req, _, _, _) = LoopbackClient::build_handshake("selftest-sync-1", &s_pub).unwrap();
        assert!(
            engine_a
                .handle_frame("POST", &hs_req, "127.0.0.1", "a")
                .is_some()
        );
        assert!(
            engine_b
                .handle_frame("POST", &hs_req, "127.0.0.1", "b")
                .is_none()
        );

        let item = QueuedDirective {
            id: "t1".into(),
            sha: "00".into(),
            p: "bm9vcA==".into(),
            s: "c2ln".into(),
        };
        assert!(matches!(
            store.enqueue_directive("selftest-sync-1", "../../etc", &item),
            Err(StateError::InvalidId(_))
        ));
        assert!(matches!(
            store.enqueue_directive("selftest-sync-1", "ABCDEF0123456789ABCDEF0123456789", &item),
            Err(StateError::InvalidId(_))
        ));
        assert!(matches!(
            store.enqueue_directive(
                "not-a-valid-canary",
                "0123456789abcdef0123456789abcdef",
                &item
            ),
            Err(StateError::InvalidCanary(_))
        ));
        let dot_item = QueuedDirective {
            id: ".t1".into(),
            ..item
        };
        assert!(matches!(
            store.enqueue_directive(
                "selftest-sync-1",
                "0123456789abcdef0123456789abcdef",
                &dot_item
            ),
            Err(StateError::InvalidId(_))
        ));
    }

    #[test]
    fn handshake_samples_now_after_lock_and_rejects_expired_reg() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-exp-1", 1, 1, false).unwrap();
        let engine = Arc::new(SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap());
        let (hs, _, _, _) = LoopbackClient::build_handshake("selftest-exp-1", &s_pub).unwrap();
        let lock = store.lock().unwrap();
        let eng_t = Arc::clone(&engine);
        let handle = thread::spawn(move || eng_t.handle_frame("POST", &hs, "127.0.0.1", "t"));
        thread::sleep(std::time::Duration::from_millis(1200));
        drop(lock);
        assert!(
            handle.join().unwrap().is_none(),
            "expired registration must be rejected after waiting on lock"
        );
    }

    #[test]
    fn handshake_rejects_when_seen_a_persist_fails() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-persist-1", 600, 1, false).unwrap();
        let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
        let (hs, _, _, _) = LoopbackClient::build_handshake("selftest-persist-1", &s_pub).unwrap();
        // Dangling symlink into a nonexistent directory: metadata() sees NotFound on sync,
        // while open(O_CREAT) in ReplayLog::record fails with ENOENT even as root.
        std::os::unix::fs::symlink(
            tmp.path().join("no-such-dir").join("hsA.replay.log"),
            store.v2_dir().join("hsA.replay.log"),
        )
        .unwrap();
        assert!(engine.handle_frame("POST", &hs, "127.0.0.1", "t").is_none());
    }

    #[test]
    fn evict_expired_never_strands_session_on_same_ms_boundary() {
        let mut inner = Inner {
            seen_a: SeenACache::default(),
            sessions: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
            result_writes: HashMap::new(),
            timeline_log: None,
        };
        let sid = [9u8; SID_BYTES];
        let sid_hex = hex::encode(sid);
        let end = 1_000.000_5_f64;
        let key = AeadKey::new(&[1u8; 32]);
        inner.sessions.insert(
            sid,
            LiveSession {
                canary: "selftest-x".into(),
                c2s: key.clone(),
                s2c: key,
                last_q: 0,
                end,
                polls: 0,
                sid_cstr: make_sid_cstr(&sid_hex),
                sid_hex,
                queue_path: PathBuf::new(),
            },
        );
        inner
            .expiry_heap
            .push(Reverse((((end + 120.0) * 1000.0) as u64, sid)));
        let d1 = inner.evict_expired(1_120.000_2);
        assert!(d1.is_empty());
        let d2 = inner.evict_expired(1_000_000.0);
        assert_eq!(d2.len(), 1);
        assert_eq!(
            inner.sessions.len(),
            0,
            "session stranded: removed from heap but never from map"
        );
    }
}
