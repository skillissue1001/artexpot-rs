//! Flock-backed decoy session store, bounded RPM budgets, ReplayLog nonces, and tag->source map.

use crate::config::ShieldMode;
use artexpot_proto::state::{
    FileLock, FileStamp, ReplayLog, append_jsonl_value, file_stamp, format_utc_rfc3339_now,
    read_jsonl_tail_file, write_bytes_atomic,
};
use artexpot_proto::trace::TraceRecorder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;

pub use artexpot_proto::state::now_unix_u64 as now_secs;

pub const DEFAULT_NONCE_RETENTION_SECS: u64 = 300;
pub const DEFAULT_MAX_NONCES: usize = 16_384;
pub const DEFAULT_MAX_BEACON_NONCES: usize = 16_384;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyState {
    pub mode: ShieldMode,
    pub policy_gen: u64,
    pub paused: bool,
    pub updated_at: String,
}
impl Default for PolicyState {
    fn default() -> Self {
        Self {
            mode: ShieldMode::Observe,
            policy_gen: 1,
            paused: false,
            updated_at: format_utc_rfc3339_now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceTrapState {
    Clean,
    Trapped,
    Blocked,
}
impl SourceTrapState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Trapped => "trapped",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceSession {
    pub state: SourceTrapState,
    pub decoy_served: bool,
    pub probed_decoy: bool,
    pub lead_followed: bool,
    pub created_order: u64,
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone)]
struct BudgetWindow {
    window_start_secs: u64,
    count: u32,
    throttled: bool,
}

#[derive(Debug)]
struct StoreInner {
    mode: ShieldMode,
    max_sessions: usize,
    rpm_budget: u32,
    order_seq: u64,
    sessions: HashMap<String, SourceSession>,
    session_order: VecDeque<(u64, String)>,
    budgets: HashMap<String, BudgetWindow>,
    budget_order: VecDeque<String>,
    canary_tags: HashMap<String, String>,
    canary_tag_order: VecDeque<String>,
    beacon_nonces: HashMap<Box<str>, u64>,
    beacon_order: VecDeque<(u64, Box<str>)>,
    nonce_retention_secs: u64,
    nonce_max_entries: usize,
    policy_gen: u64,
    paused: bool,
    policy_stamp: Option<FileStamp>,
    trace_nonces: BTreeSet<String>,
}

impl StoreInner {
    fn clear_throttles(&mut self) {
        for b in self.budgets.values_mut() {
            b.throttled = false;
        }
    }
    fn policy_snapshot(&self) -> PolicyState {
        PolicyState {
            mode: self.mode,
            policy_gen: self.policy_gen,
            paused: self.paused,
            updated_at: format_utc_rfc3339_now(),
        }
    }
    fn evict_sessions_to_cap(&mut self) {
        while self.sessions.len() > self.max_sessions {
            let Some((ord, victim)) = self.session_order.pop_front() else {
                break;
            };
            if self
                .sessions
                .get(&victim)
                .is_some_and(|s| s.created_order == ord)
            {
                self.sessions.remove(&victim);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    Allowed,
    Throttled { retry_after_secs: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldEvent {
    pub ts: String,
    pub request_id: String,
    pub source: String,
    pub method: String,
    pub path: String,
    pub route: String,
    pub action: String,
    pub mode: ShieldMode,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub struct DecoySessionStore {
    state_dir: PathBuf,
    edge_nonces: ReplayLog,
    bridge_nonces: ReplayLog,
    inner: Mutex<StoreInner>,
    trace: Option<Arc<TraceRecorder>>,
    trace_sources: Vec<String>,
}

impl fmt::Debug for DecoySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecoySessionStore")
            .field("state_dir", &self.state_dir)
            .finish_non_exhaustive()
    }
}

fn load_trace_nonces(path: &Path, now: i64) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(f) = File::open(path) {
        for t in BufReader::new(f).lines().map_while(Result::ok) {
            let t = t.trim();
            if let mut p = t.split_whitespace()
                && let (Some(k), Some(seen)) = (p.next(), p.next())
                && seen
                    .parse::<i64>()
                    .is_ok_and(|s| s.saturating_add(DEFAULT_NONCE_RETENTION_SECS as i64) >= now)
            {
                set.insert(k.to_string());
            }
        }
    }
    set
}

fn read_policy_or_default(path: &Path) -> Result<PolicyState, StoreError> {
    if path.exists() {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    } else {
        Ok(PolicyState::default())
    }
}
fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_nonce(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_whitespace)
}

enum PolicyTraceKind {
    SetMode,
    CliBump,
    None,
}

impl DecoySessionStore {
    pub fn load(
        state_dir: impl Into<PathBuf>,
        max_sessions: usize,
        rpm_budget: u32,
    ) -> Result<Self, StoreError> {
        Self::load_inner(state_dir.into(), max_sessions, rpm_budget, None)
    }
    pub fn load_with_trace(
        state_dir: impl Into<PathBuf>,
        max_sessions: usize,
        rpm_budget: u32,
        trace: Arc<TraceRecorder>,
    ) -> Result<Self, StoreError> {
        Self::load_inner(state_dir.into(), max_sessions, rpm_budget, Some(trace))
    }
    pub fn with_trace_sources(mut self, sources: &[&str]) -> Self {
        self.trace_sources = sources.iter().map(|s| (*s).to_string()).collect();
        self
    }
    fn lock(&self) -> MutexGuard<'_, StoreInner> {
        self.inner.lock().expect("store lock poisoned")
    }
    fn lock_path(&self) -> PathBuf {
        self.state_dir.join(".shield.lock")
    }

    fn load_inner(
        state_dir: PathBuf,
        max_sessions: usize,
        rpm_budget: u32,
        trace: Option<Arc<TraceRecorder>>,
    ) -> Result<Self, StoreError> {
        fs::create_dir_all(&state_dir)?;
        let policy_path = state_dir.join("policy.json");
        let policy = {
            let _lock = FileLock::acquire(&state_dir.join(".shield.lock"))?;
            if policy_path.exists() {
                serde_json::from_slice(&fs::read(&policy_path)?)?
            } else {
                let p = PolicyState::default();
                write_bytes_atomic(&policy_path, &serde_json::to_vec_pretty(&p)?, 0o644)?;
                p
            }
        };
        let (policy_stamp, now, nonce_path) = (
            file_stamp(&policy_path),
            now_secs() as i64,
            state_dir.join("seen_nonces.log"),
        );
        let edge_nonces = ReplayLog::open(
            &nonce_path,
            DEFAULT_MAX_NONCES,
            DEFAULT_MAX_NONCES,
            DEFAULT_NONCE_RETENTION_SECS as i64,
            now,
        )?;
        let bridge_nonces = ReplayLog::open(
            state_dir.join("s3_bridge_nonces.log"),
            DEFAULT_MAX_NONCES,
            DEFAULT_MAX_NONCES,
            0,
            now,
        )?;
        let trace_nonces = if let Some(tr) = &trace
            && edge_nonces.existed_on_load()
        {
            let set = load_trace_nonces(&nonce_path, now);
            let sorted: Vec<&String> = set.iter().collect();
            tr.record_action(
                "DaemonRestart",
                json!({ "seenNoncesMem": sorted, "writerLoadedGen": 0 }),
            );
            set
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            state_dir,
            edge_nonces,
            bridge_nonces,
            trace,
            trace_sources: Vec::new(),
            inner: Mutex::new(StoreInner {
                mode: policy.mode,
                max_sessions: max_sessions.max(1),
                rpm_budget: rpm_budget.max(1),
                order_seq: 0,
                sessions: HashMap::new(),
                session_order: VecDeque::new(),
                budgets: HashMap::new(),
                budget_order: VecDeque::new(),
                canary_tags: HashMap::new(),
                canary_tag_order: VecDeque::new(),
                beacon_nonces: HashMap::new(),
                beacon_order: VecDeque::new(),
                nonce_retention_secs: DEFAULT_NONCE_RETENTION_SECS,
                nonce_max_entries: DEFAULT_MAX_NONCES,
                policy_gen: policy.policy_gen,
                paused: policy.paused,
                policy_stamp,
                trace_nonces,
            }),
        })
    }

    pub fn with_nonce_limits(mut self, retention_secs: u64, max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        {
            let mut g = self.lock();
            g.nonce_retention_secs = retention_secs.max(1);
            g.nonce_max_entries = cap;
        }
        self.edge_nonces = ReplayLog::open(
            self.nonces_path(),
            cap,
            cap,
            retention_secs.max(1) as i64,
            now_secs() as i64,
        )
        .expect("reopen nonce log");
        self
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
    pub fn policy_path(&self) -> PathBuf {
        self.state_dir.join("policy.json")
    }
    pub fn events_path(&self) -> PathBuf {
        self.state_dir.join("shield_events.jsonl")
    }
    pub fn nonces_path(&self) -> PathBuf {
        self.state_dir.join("seen_nonces.log")
    }
    pub fn policy_needs_sync(&self) -> bool {
        self.lock().policy_stamp != file_stamp(&self.policy_path())
    }
    pub fn policy_state(&self) -> PolicyState {
        self.lock().policy_snapshot()
    }

    pub fn sync_policy_from_disk(&self) -> Result<PolicyState, StoreError> {
        let path = self.policy_path();
        if self.lock().policy_stamp == file_stamp(&path) {
            return Ok(self.policy_state());
        }
        let _lock = FileLock::acquire(&self.lock_path())?;
        let (policy, stamp) = (read_policy_or_default(&path)?, file_stamp(&path));
        let mut g = self.lock();
        let prev = g.mode;
        g.mode = policy.mode;
        g.policy_gen = policy.policy_gen;
        g.paused = policy.paused;
        g.policy_stamp = stamp;
        if policy.mode == ShieldMode::Observe && prev != ShieldMode::Observe {
            g.clear_throttles();
        }
        Ok(policy)
    }

    pub fn apply_runtime_limits(&self, mode: ShieldMode, max_sessions: usize, rpm_budget: u32) {
        let mut g = self.lock();
        g.mode = mode;
        g.max_sessions = max_sessions.max(1);
        g.rpm_budget = rpm_budget.max(1);
        if mode == ShieldMode::Observe {
            g.clear_throttles();
        }
        g.evict_sessions_to_cap();
    }

    fn update_policy(
        &self,
        mutate: impl FnOnce(&mut PolicyState),
        kind: PolicyTraceKind,
    ) -> Result<PolicyState, StoreError> {
        let _lock = FileLock::acquire(&self.lock_path())?;
        let path = self.policy_path();
        let mut disk = read_policy_or_default(&path)?;
        let mut g = self.lock();
        let (prev_mode, loaded_gen) = (disk.mode, disk.policy_gen);
        mutate(&mut disk);
        if let Some(tr) = &self.trace
            && matches!(kind, PolicyTraceKind::SetMode)
        {
            if prev_mode != disk.mode {
                if disk.mode == ShieldMode::Observe {
                    g.clear_throttles();
                }
                tr.record_action("SwitchMode", json!({ "mode": disk.mode.as_str() }));
            }
            tr.record_action("PolicyBeginWrite", json!({ "writerLoadedGen": loaded_gen }));
        }
        disk.policy_gen = disk.policy_gen.saturating_add(1);
        disk.updated_at = format_utc_rfc3339_now();
        write_bytes_atomic(&path, &serde_json::to_vec_pretty(&disk)?, 0o644)?;
        g.mode = disk.mode;
        g.paused = disk.paused;
        g.policy_gen = disk.policy_gen;
        g.policy_stamp = file_stamp(&path);
        if disk.mode == ShieldMode::Observe {
            g.clear_throttles();
        }
        if let Some(tr) = &self.trace {
            match kind {
                PolicyTraceKind::SetMode => tr.record_action("PolicyFinishWrite", json!({ "policyGen": disk.policy_gen, "writerLoadedGen": 0, "staleClobber": false })),
                PolicyTraceKind::CliBump => tr.record_action("PolicyCliBump", json!({ "policyGen": disk.policy_gen })),
                PolicyTraceKind::None => {}
            }
        }
        Ok(disk)
    }

    pub fn set_mode(&self, new_mode: ShieldMode) -> Result<PolicyState, StoreError> {
        self.update_policy(
            |d| {
                d.mode = new_mode;
                d.paused = false;
            },
            PolicyTraceKind::SetMode,
        )
    }
    pub fn set_mode_off(&self) -> Result<PolicyState, StoreError> {
        self.update_policy(
            |d| {
                d.mode = ShieldMode::Observe;
                d.paused = true;
            },
            PolicyTraceKind::None,
        )
    }
    pub fn set_paused(&self, paused: bool) -> Result<PolicyState, StoreError> {
        self.update_policy(|d| d.paused = paused, PolicyTraceKind::CliBump)
    }
    pub fn admit_trapped_session(&self, source: &str) -> SourceSession {
        self.admit_trapped_session_kind(source, true)
    }

    pub fn admit_trapped_session_kind(&self, source: &str, is_probe: bool) -> SourceSession {
        let (now, mut g) = (now_secs(), self.lock());
        let existed = g.sessions.contains_key(source);
        if !existed {
            g.order_seq = g.order_seq.saturating_add(1);
            let ord = g.order_seq;
            g.sessions.insert(
                source.to_string(),
                SourceSession {
                    state: SourceTrapState::Trapped,
                    decoy_served: true,
                    probed_decoy: is_probe,
                    lead_followed: false,
                    created_order: ord,
                    last_seen_secs: now,
                },
            );
            g.session_order.push_back((ord, source.to_string()));
            g.evict_sessions_to_cap();
        } else if let Some(e) = g.sessions.get_mut(source) {
            e.state = SourceTrapState::Trapped;
            e.decoy_served = true;
            e.probed_decoy |= is_probe;
            e.lead_followed = false;
            e.last_seen_secs = now;
        }
        let result = g.sessions.get(source).cloned().expect("session inserted");
        if !existed && let Some(tr) = &self.trace {
            let mut active: Vec<&String> = g.sessions.keys().collect();
            active.sort();
            tr.record_action("AdmitSession", json!({ "sessions": active }));
        }
        result
    }

    pub fn get_session(&self, source: &str) -> Option<SourceSession> {
        self.lock().sessions.get(source).cloned()
    }
    pub fn mark_blocked(&self, source: &str) -> Option<SourceSession> {
        let mut g = self.lock();
        let s = g.sessions.get_mut(source).filter(|s| s.decoy_served)?;
        s.state = SourceTrapState::Blocked;
        s.lead_followed = true;
        s.last_seen_secs = now_secs();
        Some(s.clone())
    }
    pub fn reset_expired_block(&self, source: &str) {
        if let Some(s) = self.lock().sessions.get_mut(source)
            && s.state == SourceTrapState::Blocked
        {
            s.state = SourceTrapState::Trapped;
            s.lead_followed = false;
        }
    }
    pub fn clear_session(&self, source: &str) -> bool {
        self.lock().sessions.remove(source).is_some()
    }
    pub fn clear_all_sessions(&self) {
        let mut g = self.lock();
        g.sessions.clear();
        g.session_order.clear();
    }
    pub fn session_count(&self) -> usize {
        self.lock().sessions.len()
    }

    pub fn record_canary_tag(&self, tag: &str, source: &str) {
        let mut g = self.lock();
        let is_new = !g.canary_tags.contains_key(tag);
        g.canary_tags.insert(tag.to_string(), source.to_string());
        if is_new {
            g.canary_tag_order.push_back(tag.to_string());
            let cap = g.max_sessions;
            while g.canary_tags.len() > cap {
                let Some(old) = g.canary_tag_order.pop_front() else {
                    break;
                };
                g.canary_tags.remove(&old);
            }
        }
    }
    pub fn resolve_canary_tag(&self, cred_src: &str) -> Option<String> {
        let tag = cred_src.strip_prefix("shield_hmac:")?;
        is_lower_hex(tag, 8)
            .then(|| self.lock().canary_tags.get(tag).cloned())
            .flatten()
    }

    pub fn consume_budget(&self, source: &str, now: u64) -> BudgetDecision {
        let mut g = self.lock();
        if g.mode == ShieldMode::Observe {
            if let Some(w) = g.budgets.get_mut(source) {
                w.throttled = false;
            }
            if let Some(tr) = &self.trace {
                tr.record_action("ConsumeBudget", json!({}));
            }
            return BudgetDecision::Allowed;
        }
        let (max_rpm, max_budgets) = (g.rpm_budget, g.max_sessions.max(4096));
        if !g.budgets.contains_key(source) {
            if g.budgets.len() >= max_budgets {
                g.budgets
                    .retain(|_, w| now.saturating_sub(w.window_start_secs) < 60);
                while g.budgets.len() >= max_budgets {
                    let Some(old) = g.budget_order.pop_front() else {
                        break;
                    };
                    g.budgets.remove(&old);
                }
            }
            g.budgets.insert(
                source.to_string(),
                BudgetWindow {
                    window_start_secs: now,
                    count: 0,
                    throttled: false,
                },
            );
            g.budget_order.push_back(source.to_string());
        }
        let e = g.budgets.get_mut(source).expect("budget inserted");
        if now.saturating_sub(e.window_start_secs) >= 60 {
            *e = BudgetWindow {
                window_start_secs: now,
                count: 0,
                throttled: false,
            };
        }
        let decision = if e.count < max_rpm {
            e.count += 1;
            BudgetDecision::Allowed
        } else {
            e.throttled = true;
            BudgetDecision::Throttled {
                retry_after_secs: 60u64
                    .saturating_sub(now.saturating_sub(e.window_start_secs))
                    .max(1),
            }
        };
        if let Some(tr) = &self.trace {
            let mut rpm: BTreeMap<String, u32> =
                self.trace_sources.iter().map(|s| (s.clone(), 0)).collect();
            let mut thr: BTreeMap<String, bool> = self
                .trace_sources
                .iter()
                .map(|s| (s.clone(), false))
                .collect();
            for (k, v) in &g.budgets {
                rpm.insert(k.clone(), v.count);
                thr.insert(k.clone(), v.throttled);
            }
            tr.record_action(
                "ConsumeBudget",
                json!({ "rpmCount": rpm, "throttled": thr }),
            );
        }
        decision
    }

    pub fn reset_budget_windows(&self) {
        let (now, mut g) = (now_secs(), self.lock());
        for w in g.budgets.values_mut() {
            *w = BudgetWindow {
                window_start_secs: now,
                count: 0,
                throttled: false,
            };
        }
        if let Some(tr) = &self.trace {
            tr.record_action("ResetWindow", json!({}));
        }
    }

    pub fn check_and_record_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        self.check_and_record_nonce_at(nonce, now_secs())
    }
    pub fn check_and_record_nonce_at(&self, nonce: &str, now: u64) -> Result<bool, StoreError> {
        let t = nonce.trim();
        if !valid_nonce(t) {
            return Ok(false);
        }
        let ret = self.lock().nonce_retention_secs;
        let ok = self
            .edge_nonces
            .record(t, (now as i64).saturating_add(ret as i64), now as i64)?;
        if ok && let Some(tr) = &self.trace {
            let mut g = self.lock();
            g.trace_nonces.insert(t.to_string());
            let sorted: Vec<&String> = g.trace_nonces.iter().collect();
            tr.record_action(
                "AcceptNonce",
                json!({ "seenNoncesMem": sorted, "seenNoncesDisk": sorted }),
            );
        }
        Ok(ok)
    }
    pub fn compact_nonces_at(&self, now: u64) -> Result<usize, StoreError> {
        Ok(self.edge_nonces.compact(now as i64)?)
    }
    pub fn check_and_record_beacon_nonce(&self, nonce: &str) -> bool {
        self.check_and_record_beacon_nonce_at(nonce, now_secs())
    }

    pub fn check_and_record_beacon_nonce_at(&self, nonce: &str, now: u64) -> bool {
        let t = nonce.trim();
        if !valid_nonce(t) {
            return false;
        }
        let mut g = self.lock();
        let ret = g.nonce_retention_secs;
        while g.beacon_order.front().is_some_and(|(e, _)| *e < now) {
            if let Some((e, k)) = g.beacon_order.pop_front()
                && g.beacon_nonces.get(&k) == Some(&e)
            {
                g.beacon_nonces.remove(&k);
            }
        }
        if g.beacon_nonces.get(t).is_some_and(|&exp| exp >= now) {
            return false;
        }
        let (exp, key): (u64, Box<str>) = (now.saturating_add(ret), t.into());
        g.beacon_nonces.insert(key.clone(), exp);
        g.beacon_order.push_back((exp, key));
        while g.beacon_nonces.len() > DEFAULT_MAX_BEACON_NONCES {
            let Some((e, k)) = g.beacon_order.pop_front() else {
                break;
            };
            if g.beacon_nonces.get(&k) == Some(&e) {
                g.beacon_nonces.remove(&k);
            }
        }
        true
    }

    pub fn check_and_record_bridge_nonce(
        &self,
        nonce: &str,
        expiry: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        if !is_lower_hex(nonce, 32) {
            return Ok(false);
        }
        Ok(self.bridge_nonces.record(nonce, expiry, now)?)
    }
    pub fn append_event(&self, event: &ShieldEvent) -> io::Result<()> {
        append_jsonl_value(&self.events_path(), event)
    }
    pub fn read_recent_events(&self, limit: usize) -> io::Result<Vec<Value>> {
        read_jsonl_tail_file(&self.events_path(), limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn bounded_cardinality_evicts_oldest_and_nonces_persist_across_restart() {
        let dir = tempdir().unwrap();
        let store = DecoySessionStore::load(dir.path(), 2, 2).unwrap();
        store.set_mode(ShieldMode::Enforce).unwrap();
        store.admit_trapped_session("s1");
        store.admit_trapped_session("s2");
        assert_eq!(store.session_count(), 2);
        store.admit_trapped_session("s3");
        assert_eq!(store.session_count(), 2);
        assert!(
            store.get_session("s1").is_none()
                && store.get_session("s2").is_some()
                && store.get_session("s3").is_some()
        );
        let now = now_secs();
        assert_eq!(store.consume_budget("s2", now), BudgetDecision::Allowed);
        assert_eq!(store.consume_budget("s2", now), BudgetDecision::Allowed);
        assert!(matches!(
            store.consume_budget("s2", now),
            BudgetDecision::Throttled { .. }
        ));
        assert!(
            store.check_and_record_nonce("nonce-abc").unwrap()
                && !store.check_and_record_nonce("nonce-abc").unwrap()
        );
        let reloaded = DecoySessionStore::load(dir.path(), 2, 2).unwrap();
        assert!(
            !reloaded.check_and_record_nonce("nonce-abc").unwrap()
                && reloaded.check_and_record_nonce("nonce-def").unwrap()
        );
    }

    #[test]
    fn nonce_log_compaction_prunes_stale_entries_while_preserving_active_replay_defense() {
        let dir = tempdir().unwrap();
        let store = DecoySessionStore::load(dir.path(), 4, 10)
            .unwrap()
            .with_nonce_limits(120, 3);
        let t0 = now_secs();
        for (n, ts) in [
            ("n1", t0 - 200),
            ("n2", t0 - 150),
            ("n3", t0 - 10),
            ("n4", t0),
        ] {
            assert!(store.check_and_record_nonce_at(n, ts).unwrap());
        }
        let lines: Vec<String> = fs::read_to_string(store.nonces_path())
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(
            !store.check_and_record_nonce_at("n3", t0 + 1).unwrap()
                && !store.check_and_record_nonce_at("n4", t0 + 1).unwrap()
        );
        let reloaded = DecoySessionStore::load(dir.path(), 4, 10).unwrap();
        assert!(
            !reloaded.check_and_record_nonce("n3").unwrap()
                && !reloaded.check_and_record_nonce("n4").unwrap()
                && reloaded.check_and_record_nonce("n5").unwrap()
        );
    }

    #[test]
    fn beacon_flood_never_evicts_edge_nonce_edge_nonce_accepted_at_most_once() {
        let dir = tempdir().unwrap();
        let store = DecoySessionStore::load(dir.path(), 4, 60)
            .unwrap()
            .with_nonce_limits(120, 4);
        let t0 = now_secs();
        assert!(store.check_and_record_nonce_at("edge:live-1", t0).unwrap());
        for i in 0..20_000u32 {
            assert!(store.check_and_record_beacon_nonce_at(&format!("b-{i}"), t0 + 1));
        }
        assert!(
            !store
                .check_and_record_nonce_at("edge:live-1", t0 + 2)
                .unwrap()
        );
    }

    #[test]
    fn budgets_map_is_bounded_under_unique_source_flood() {
        let dir = tempdir().unwrap();
        let store = DecoySessionStore::load(dir.path(), 8, 60).unwrap();
        store.set_mode(ShieldMode::Enforce).unwrap();
        let t0 = now_secs();
        for i in 0..5_000u32 {
            let _ = store.consume_budget(&format!("198.18.{}.{}", i / 256, i % 256), t0);
        }
        assert!(store.inner.lock().unwrap().budgets.len() <= 4096);
    }
}
