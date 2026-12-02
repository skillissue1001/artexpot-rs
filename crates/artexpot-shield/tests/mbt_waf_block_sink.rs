//! Model-based path conformance test for `specs/WafBlockSink.tla` (`WafBlockSinkFixed.cfg`).
//!
//! Replays every arrow-covering path from `tests/mbt/waf_sink_paths.json` against the real
//! `LocalBlockSink` and `BlockCoordinator` with a counting/failing `WafBlockSink` test double,
//! projecting only observable state (coordinator getters, `LocalBlockSink`, `blocks.json`, and
//! remote sink state) and checking every refused action leaves the projection unchanged.

use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, PersistedBlocks, SinkError, SinkFuture,
    WAF_WRITE_WINDOW_SECS, WafBlockSink,
};
use artexpot_shield::store::now_secs;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const FIXTURE_JSON: &str = include_str!("mbt/waf_sink_paths.json");
const SOURCES: [(&str, &str); 2] = [("s1", "203.0.113.1"), ("s2", "203.0.113.2")];
const UNMANAGED_SOURCE: &str = "198.51.100.250";
const MAX_API_WRITES: u32 = 2; // WafBlockSinkFixed.cfg: MaxApiWritesPerWindow = 2
const STEP_SECS: u64 = WAF_WRITE_WINDOW_SECS + 5; // > 60s window so each Tick resets rate window

#[derive(Debug, Deserialize)]
struct PathsFile {
    #[serde(rename = "arrowTotal")]
    arrow_total: usize,
    paths: Vec<MbtPath>,
}

#[derive(Debug, Deserialize)]
struct MbtPath {
    covers: Vec<usize>,
    init: NodeSnapshot,
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
struct NodeSnapshot {
    state: WafModelState,
    refused: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Step {
    action: String,
    arrow: usize,
    state: WafModelState,
    refused: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct WafModelState {
    now: u64,
    #[serde(rename = "wafHealthy")]
    waf_healthy: bool,
    paused: bool,
    #[serde(rename = "localBlocks")]
    local_blocks: BTreeMap<String, u64>,
    #[serde(rename = "remoteBlocks")]
    remote_blocks: BTreeMap<String, u64>,
    #[serde(rename = "pendingDeletes")]
    pending_deletes: BTreeSet<String>,
    #[serde(rename = "apiWrites")]
    api_writes: u32,
    #[serde(rename = "failClosedOccurred")]
    fail_closed_occurred: bool,
    #[serde(rename = "unmanagedMutated")]
    unmanaged_mutated: bool,
}

#[derive(Debug)]
struct RemoteSinkInner {
    healthy: bool,
    blocks: BTreeMap<String, u64>,
    window_writes: u32,
    unmanaged_mutated: bool,
}

/// Counting/failing `WafBlockSink` implementation (`crates/artexpot-shield/src/sink.rs:35-39`).
#[derive(Debug)]
struct CountingRemoteSink {
    inner: Mutex<RemoteSinkInner>,
}

impl CountingRemoteSink {
    fn new() -> Self {
        let mut blocks = BTreeMap::new();
        blocks.insert(UNMANAGED_SOURCE.to_string(), u64::MAX);
        Self {
            inner: Mutex::new(RemoteSinkInner {
                healthy: true,
                blocks,
                window_writes: 0,
                unmanaged_mutated: false,
            }),
        }
    }

    fn set_healthy(&self, healthy: bool) {
        self.inner.lock().expect("remote sink lock").healthy = healthy;
    }

    fn reset_window_writes(&self) {
        self.inner.lock().expect("remote sink lock").window_writes = 0;
    }

    fn window_writes(&self) -> u32 {
        self.inner.lock().expect("remote sink lock").window_writes
    }

    fn snapshot_blocks(&self) -> BTreeMap<String, u64> {
        self.inner.lock().expect("remote sink lock").blocks.clone()
    }

    fn unmanaged_mutated(&self) -> bool {
        let g = self.inner.lock().expect("remote sink lock");
        g.unmanaged_mutated || g.blocks.get(UNMANAGED_SOURCE) != Some(&u64::MAX)
    }
}

fn is_managed_ip(ip: &str) -> bool {
    SOURCES.iter().any(|(_, mapped)| *mapped == ip)
}

impl WafBlockSink for CountingRemoteSink {
    fn name(&self) -> &'static str {
        "mbt-counting-remote"
    }

    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let mut g = self.inner.lock().expect("remote sink lock");
            if !g.healthy {
                return Err(SinkError::RemoteUnavailable("simulated waf outage".into()));
            }
            g.window_writes += 1;
            if !is_managed_ip(source) {
                g.unmanaged_mutated = true;
            }
            g.blocks.insert(source.to_string(), expires_at);
            Ok(())
        })
    }

    fn delete_blocks<'a>(&'a self, sources: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let mut g = self.inner.lock().expect("remote sink lock");
            if !g.healthy {
                return Err(SinkError::RemoteUnavailable("simulated waf outage".into()));
            }
            g.window_writes += 1;
            for src in sources {
                if !is_managed_ip(src) {
                    g.unmanaged_mutated = true;
                }
                g.blocks.remove(src);
            }
            Ok(())
        })
    }
}

fn model_source_to_ip(src: &str) -> &'static str {
    SOURCES
        .iter()
        .find_map(|(m, ip)| (*m == src).then_some(*ip))
        .unwrap_or_else(|| panic!("Unmapped: unknown source '{src}'"))
}

fn ip_to_model_source(ip: &str) -> String {
    SOURCES
        .iter()
        .find_map(|(m, mapped)| (*mapped == ip).then(|| (*m).to_string()))
        .unwrap_or_else(|| ip.to_string())
}

enum WafAction {
    BlockSource(&'static str),
    AdapterCheck(&'static str),
    WafOutage,
    WafRecover,
    Tick,
    PauseShield,
    ResumeShield,
}

fn parse_action(raw: &str) -> WafAction {
    if let Some(arg) = raw
        .strip_prefix("BlockSource(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return WafAction::BlockSource(model_source_to_ip(arg));
    }
    if let Some(arg) = raw
        .strip_prefix("AdapterCheck(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return WafAction::AdapterCheck(model_source_to_ip(arg));
    }
    match raw {
        "WafOutage" => WafAction::WafOutage,
        "WafRecover" => WafAction::WafRecover,
        "Tick" => WafAction::Tick,
        "PauseShield" => WafAction::PauseShield,
        "ResumeShield" => WafAction::ResumeShield,
        // Unmapped actions fail explicitly; never fake a mapping.
        other => panic!("Unmapped: WafBlockSink action '{other}' has no adapter mapping"),
    }
}

struct WafSinkAdapter {
    _dir: TempDir,
    coord: BlockCoordinator,
    remote: Arc<CountingRemoteSink>,
    base_ts: u64,
    logical_now: u64,
    fail_closed_occurred: bool,
}

impl WafSinkAdapter {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        // LocalBlockSink::load (crates/artexpot-shield/src/sink.rs:63-69)
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).expect("load local sink"));
        let remote = Arc::new(CountingRemoteSink::new());
        // BlockCoordinator::new (crates/artexpot-shield/src/sink.rs:296-306)
        let coord = BlockCoordinator::new(
            dir.path(),
            local,
            Some(Arc::clone(&remote) as Arc<dyn WafBlockSink>),
            MAX_API_WRITES,
        );
        Self {
            _dir: dir,
            coord,
            remote,
            base_ts: now_secs(),
            logical_now: 0,
            fail_closed_occurred: false,
        }
    }

    fn wall_now(&self) -> u64 {
        self.base_ts + self.logical_now * STEP_SECS
    }

    fn to_logical(&self, expires_at: u64) -> u64 {
        if expires_at == 0 {
            0
        } else {
            (expires_at.saturating_sub(self.base_ts) + STEP_SECS / 2) / STEP_SECS
        }
    }

    async fn apply(&mut self, raw_action: &str) {
        match parse_action(raw_action) {
            // BlockSource(s) -> BlockCoordinator::block_source_at (crates/artexpot-shield/src/sink.rs:326-353)
            WafAction::BlockSource(ip) => {
                let expires_at = self.base_ts + (self.logical_now + 1) * STEP_SECS;
                self.coord
                    .block_source_at(ip, expires_at, STEP_SECS)
                    .await
                    .expect("block_source_at");
            }
            // AdapterCheck(s) -> BlockCoordinator::check_source_fail_open (crates/artexpot-shield/src/sink.rs:355-365)
            WafAction::AdapterCheck(ip) => {
                let was_down = !self.coord.waf_healthy();
                let blocked = self.coord.check_source_fail_open(ip);
                if was_down && blocked {
                    self.fail_closed_occurred = true;
                }
            }
            // WafOutage -> BlockCoordinator::mark_waf_outage (crates/artexpot-shield/src/sink.rs:367-373)
            WafAction::WafOutage => {
                self.remote.set_healthy(false);
                self.coord.mark_waf_outage();
            }
            // WafRecover -> BlockCoordinator::recover_and_reconcile (crates/artexpot-shield/src/sink.rs:388-406)
            WafAction::WafRecover => {
                self.remote.set_healthy(true);
                self.coord
                    .signal_waf_healthy_and_reconcile()
                    .await
                    .expect("signal_waf_healthy_and_reconcile");
                // Keep fake remote health aligned if coordinator refused recovery due to rate budget.
                self.remote.set_healthy(self.coord.waf_healthy());
            }
            // Tick -> BlockCoordinator::reconcile_tick (crates/artexpot-shield/src/sink.rs:425-441)
            WafAction::Tick => {
                self.logical_now += 1;
                self.remote.reset_window_writes();
                self.coord
                    .reconcile_tick(self.wall_now())
                    .await
                    .expect("reconcile_tick");
            }
            // PauseShield -> BlockCoordinator::pause_shield (crates/artexpot-shield/src/sink.rs:443-459)
            WafAction::PauseShield => {
                self.coord.pause_shield().await.expect("pause_shield");
            }
            // ResumeShield -> BlockCoordinator::resume_shield (crates/artexpot-shield/src/sink.rs:461-467)
            WafAction::ResumeShield => {
                self.coord.resume_shield();
            }
        }
    }

    fn project(&self) -> WafModelState {
        let wall_now = self.wall_now();
        // Observable local blocks from LocalBlockSink::active_blocks (sink.rs:121-125)
        let active_local: BTreeMap<String, u64> = self
            .coord
            .local()
            .active_blocks(wall_now)
            .into_iter()
            .collect();
        // Cross-check blocks.json on disk agrees with LocalBlockSink active blocks.
        let disk: PersistedBlocks = fs::read(self.coord.local().blocks_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let disk_active: BTreeMap<String, u64> = disk
            .blocks
            .into_iter()
            .filter(|(_, exp)| *exp > wall_now)
            .collect();
        assert_eq!(
            active_local, disk_active,
            "LocalBlockSink in-memory blocks diverged from blocks.json"
        );

        let remote_raw = self.remote.snapshot_blocks();
        let mut local_blocks = BTreeMap::new();
        let mut remote_blocks = BTreeMap::new();
        for (model_src, ip) in SOURCES {
            let l_exp = active_local.get(ip).copied().unwrap_or(0);
            let r_exp = remote_raw.get(ip).copied().unwrap_or(0);
            local_blocks.insert(model_src.to_string(), self.to_logical(l_exp));
            remote_blocks.insert(model_src.to_string(), self.to_logical(r_exp));
        }

        let pending_deletes: BTreeSet<String> = self
            .coord
            .pending_deletes()
            .into_iter()
            .map(|ip| ip_to_model_source(&ip))
            .collect();

        WafModelState {
            now: self.logical_now,
            waf_healthy: self.coord.waf_healthy(),
            paused: self.coord.is_paused(),
            local_blocks,
            remote_blocks,
            pending_deletes,
            api_writes: self.remote.window_writes(),
            fail_closed_occurred: self.fail_closed_occurred,
            unmanaged_mutated: self.remote.unmanaged_mutated(),
        }
    }
}

async fn replay_prefix(steps: &[Step], count: usize) -> WafSinkAdapter {
    let mut adapter = WafSinkAdapter::new();
    for step in steps.iter().take(count) {
        adapter.apply(&step.action).await;
    }
    adapter
}

#[tokio::test]
async fn waf_block_sink_mbt_path_conformance() {
    let fixture: PathsFile = serde_json::from_str(FIXTURE_JSON).expect("parse waf_sink_paths.json");
    let mut total_steps = 0usize;
    let mut total_refused = 0usize;
    let mut covered_arrows = BTreeSet::new();
    let mut divergences: Vec<String> = Vec::new();

    for (pi, path) in fixture.paths.iter().enumerate() {
        for &a in &path.covers {
            covered_arrows.insert(a);
        }
        let mut adapter = WafSinkAdapter::new();
        let init_proj = adapter.project();
        if init_proj != path.init.state {
            divergences.push(format!(
                "path {pi} init: expected={:?} got={:?}",
                path.init.state, init_proj
            ));
        }
        if !path.init.state.paused {
            assert!(
                !path.init.refused.iter().any(|r| r == "PauseShield"),
                "PauseAlwaysEnabled violated at path {pi} init"
            );
        }
        for refused in &path.init.refused {
            total_refused += 1;
            let before = adapter.project();
            adapter.apply(refused).await;
            let after = adapter.project();
            if after != before {
                divergences.push(format!(
                    "path {pi} init refused '{refused}': mutated state before={before:?} after={after:?}"
                ));
                adapter = WafSinkAdapter::new();
            }
        }

        for (si, step) in path.steps.iter().enumerate() {
            total_steps += 1;
            covered_arrows.insert(step.arrow);
            adapter.apply(&step.action).await;
            let got = adapter.project();
            if got != step.state {
                divergences.push(format!(
                    "path {pi} step {si} ({}): expected={:?} got={:?}",
                    step.action, step.state, got
                ));
            }
            if !step.state.paused {
                assert!(
                    !step.refused.iter().any(|r| r == "PauseShield"),
                    "PauseAlwaysEnabled violated at path {pi} step {si} ({})",
                    step.action
                );
            }
            for refused in &step.refused {
                total_refused += 1;
                let before = adapter.project();
                adapter.apply(refused).await;
                let after = adapter.project();
                if after != before {
                    divergences.push(format!(
                        "path {pi} step {si} ({}) refused '{refused}': mutated state before={before:?} after={after:?}",
                        step.action
                    ));
                    adapter = replay_prefix(&path.steps, si + 1).await;
                }
            }
        }
    }

    let mut step_divs = 0usize;
    let mut ref_divs = 0usize;
    let mut cats: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in &divergences {
        if d.contains(" refused '") {
            ref_divs += 1;
            let key = d
                .split(" refused '")
                .nth(1)
                .and_then(|s| s.split('\'').next())
                .unwrap_or("?")
                .to_string();
            cats.entry(format!("refused:{key}"))
                .or_default()
                .push(d.clone());
        } else {
            step_divs += 1;
            let key = d
                .split('(')
                .nth(1)
                .and_then(|s| s.split(')').next())
                .unwrap_or("?")
                .to_string();
            cats.entry(format!("step:{key}"))
                .or_default()
                .push(d.clone());
        }
    }
    println!(
        "WafBlockSink MBT summary: paths={}, steps={}, refused_checks={}, arrows={}/{}, divergences={} (step={}, refused={})",
        fixture.paths.len(),
        total_steps,
        total_refused,
        covered_arrows.len(),
        fixture.arrow_total,
        divergences.len(),
        step_divs,
        ref_divs,
    );
    for (cat, items) in &cats {
        println!(
            "  category {cat} (count={}): sample={}",
            items.len(),
            items[0]
        );
    }
    assert_eq!(
        covered_arrows.len(),
        fixture.arrow_total,
        "expected 100% arrow coverage"
    );
    assert!(
        divergences.is_empty(),
        "WafBlockSink MBT found {} divergence(s); first: {}",
        divergences.len(),
        divergences[0]
    );
}

#[test]
fn fixture_pins_match_committed_spec_and_config() {
    use sha2::{Digest, Sha256};
    let pins: serde_json::Value =
        serde_json::from_str(FIXTURE_JSON).expect("parse waf_sink_paths.json");
    for (key, bytes) in [
        (
            "spec",
            &include_bytes!("../../../specs/WafBlockSink.tla")[..],
        ),
        (
            "config",
            &include_bytes!("../../../specs/WafBlockSinkFixed.cfg")[..],
        ),
    ] {
        assert_eq!(
            pins[key]["sha256"].as_str(),
            Some(hex::encode(Sha256::digest(bytes)).as_str()),
            "specs/{} changed after tests/mbt/waf_sink_paths.json was generated; regenerate the paths",
            pins[key]["file"]
        );
    }
}
