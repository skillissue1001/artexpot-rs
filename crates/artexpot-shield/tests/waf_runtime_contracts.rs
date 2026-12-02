use artexpot_shield::config::{ConfigManager, ShieldConfig, ShieldMode};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::http::{edge_router, router};
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, PersistedBlocks, SinkError, SinkFuture, WAF_SETTLE_SECS,
    WafBlockSink,
};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Debug, Default)]
struct Remote {
    entries: Mutex<BTreeSet<String>>,
    fail_deletes: AtomicBool,
}

impl Remote {
    fn snapshot(&self) -> Vec<String> {
        self.entries.lock().unwrap().iter().cloned().collect()
    }
}

impl WafBlockSink for Remote {
    fn name(&self) -> &'static str {
        "memory"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, _e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.entries.lock().unwrap().insert(s.to_owned());
            Ok(())
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            if self.fail_deletes.load(Ordering::SeqCst) {
                return Err(SinkError::RemoteUnavailable("delete failed".into()));
            }
            let mut m = self.entries.lock().unwrap();
            for s in ss {
                m.remove(s);
            }
            Ok(())
        })
    }
}

#[derive(Debug, Default)]
struct LostAck(Remote);

impl WafBlockSink for LostAck {
    fn name(&self) -> &'static str {
        "applied-without-ack"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.0.upsert_block(s, e).await?;
            Err(SinkError::RemoteUnavailable(
                "response lost after application".into(),
            ))
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        self.0.delete_blocks(ss)
    }
}

#[derive(Debug)]
struct Offline;

impl WafBlockSink for Offline {
    fn name(&self) -> &'static str {
        "offline"
    }
    fn upsert_block<'a>(&'a self, _: &'a str, _: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async {
            Err(SinkError::RemoteUnavailable(
                "service still offline".to_owned(),
            ))
        })
    }
    fn delete_blocks<'a>(&'a self, _: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async {
            Err(SinkError::RemoteUnavailable(
                "service still offline".to_owned(),
            ))
        })
    }
}

#[tokio::test]
async fn disk_pause_spends_reserved_slot_and_preserves_unmanaged_entry() {
    let dir = tempfile::tempdir().unwrap();
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let remote = Arc::new(Remote::default());
    remote
        .entries
        .lock()
        .unwrap()
        .insert("unmanaged".to_owned());
    let coord = BlockCoordinator::new(dir.path(), local.clone(), Some(remote.clone()), 2);
    coord.block_source("owned", 120).await.unwrap();
    let _ = local.clear_all_local().unwrap();
    coord.set_paused_from_disk(true);
    let _expired = coord.reconcile_tick(now_secs()).await.unwrap();
    let _recovered = coord.recover_and_reconcile().await.unwrap();
    assert_eq!(
        remote.snapshot(),
        ["unmanaged"],
        "disk pause must spend the reserved write on managed blocks"
    );
    assert!(coord.pending_deletes().is_empty());

    // Failure keeps pending deletes and never touches unmanaged entries.
    let dir2 = tempfile::tempdir().unwrap();
    let local2 = Arc::new(LocalBlockSink::load(dir2.path(), 0).unwrap());
    let remote2 = Arc::new(Remote::default());
    remote2
        .entries
        .lock()
        .unwrap()
        .insert("unmanaged".to_owned());
    let coord2 = BlockCoordinator::new(dir2.path(), local2, Some(remote2.clone()), 2);
    coord2.block_source("owned", 120).await.unwrap();
    remote2.fail_deletes.store(true, Ordering::SeqCst);
    coord2.set_paused_from_disk(true);
    let _ = coord2.reconcile_tick(now_secs()).await.unwrap();
    assert_eq!(coord2.pending_deletes(), vec!["owned".to_string()]);
    assert!(!coord2.waf_healthy());
    assert_eq!(remote2.snapshot(), ["owned", "unmanaged"]);
}

#[tokio::test]
async fn already_paused_on_startup_reconciles_remote_block() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(Remote::default());
    let first_local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let first = BlockCoordinator::new(dir.path(), first_local.clone(), Some(remote.clone()), 2);
    first.block_source("owned", 120).await.unwrap();
    drop(first);
    DecoySessionStore::load(dir.path(), 32, 60)
        .unwrap()
        .set_mode_off()
        .unwrap();
    first_local.clear_all_local().unwrap();
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord = Arc::new(BlockCoordinator::new(
        dir.path(),
        local,
        Some(remote.clone()),
        2,
    ));
    let store = Arc::new(DecoySessionStore::load(dir.path(), 32, 60).unwrap());
    let pol = store.policy_state();
    let engine = Arc::new(ShieldEngine::new(
        Arc::new(
            ConfigManager::new(ShieldConfig {
                mode: ShieldMode::Observe,
                ..Default::default()
            })
            .unwrap(),
        ),
        store,
        coord.clone(),
        [0u8; 32],
    ));
    assert!(pol.paused);
    engine.sync_from_disk_async().await;
    let _expired = coord.reconcile_tick(now_secs()).await.unwrap();
    if !coord.waf_healthy() && !coord.pending_deletes().is_empty() {
        coord.recover_and_reconcile().await.unwrap();
    }
    assert!(
        coord.is_paused() && remote.snapshot().is_empty(),
        "persisted operator pause must apply on startup"
    );
}

#[tokio::test]
async fn background_recovery_keeps_failing_open_during_outage() {
    let dir = tempfile::tempdir().unwrap();
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord = BlockCoordinator::new(dir.path(), local, Some(Arc::new(Offline)), 2);
    coord.block_source("fixture-source", 120).await.unwrap();
    assert!(!coord.waf_healthy() && !coord.check_source_fail_open("fixture-source"));
    let _expired = coord.reconcile_tick(now_secs()).await.unwrap();
    if !coord.waf_healthy() || !coord.pending_deletes().is_empty() {
        coord.recover_and_reconcile().await.unwrap();
    }
    let blocked = coord.check_source_fail_open("fixture-source");
    assert!(
        !coord.waf_healthy() && !blocked,
        "a failed transport must stay fail-open until actual recovery"
    );
}

#[tokio::test]
async fn restart_can_undo_applied_block_with_lost_ack() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(LostAck::default());
    let load = || {
        BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote.clone()),
            2,
        )
    };
    {
        let coord = load();
        coord.block_source("owned", 120).await.unwrap();
        assert!(!coord.waf_healthy());
    }
    let coord = load();
    let cleared = coord.pause_shield().await.unwrap();
    assert_eq!(cleared, 1);
    assert!(
        remote.0.snapshot().is_empty(),
        "pause must undo an applied write even when its response was lost"
    );
}

#[tokio::test]
async fn tick_inside_write_window_expires_remote_block() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(Remote::default());
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord = BlockCoordinator::new(dir.path(), local, Some(remote.clone()), 2);
    let start = now_secs();
    coord
        .block_source_at("short-lived", start + 1, 1)
        .await
        .unwrap();
    let _expired = coord.reconcile_tick(start + 10).await.unwrap();
    let _recovered = coord.recover_and_reconcile().await.unwrap();
    assert!(
        remote.snapshot().is_empty() && coord.pending_deletes().is_empty() && coord.waf_healthy(),
        "healthy WAF retained an expired block after the production interval"
    );
}

#[tokio::test]
async fn ttl_tick_does_not_hide_external_cli_unblock() {
    let dir = tempfile::tempdir().unwrap();
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord = BlockCoordinator::new(dir.path(), local, None, 30);
    coord.block_source("fixture-source", 120).await.unwrap();
    assert!(coord.check_source_fail_open("fixture-source"));
    let cli_local = LocalBlockSink::load(dir.path(), 0).unwrap();
    assert_eq!(
        cli_local
            .unblock_local(&["fixture-source".to_owned()])
            .unwrap(),
        1
    );
    coord.reconcile_tick(now_secs()).await.unwrap();
    let from_disk = LocalBlockSink::load(dir.path(), 0)
        .unwrap()
        .is_blocked("fixture-source", now_secs());
    let from_daemon = coord.check_source_fail_open("fixture-source");
    assert!(
        !from_disk && !from_daemon,
        "an acknowledged unblock must survive an intervening TTL tick"
    );
}

#[tokio::test]
async fn status_keeps_edge_configuration_fields() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ShieldConfig::default();
    let expected = cfg.trusted_proxies.clone();
    let store =
        Arc::new(DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap());
    let blocks = Arc::new(BlockCoordinator::new(
        dir.path(),
        Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
        None,
        30,
    ));
    let app = router(Arc::new(ShieldEngine::new(
        Arc::new(ConfigManager::new(cfg).unwrap()),
        store,
        blocks,
        [0u8; 32],
    )));
    let mut req = Request::get("/internal/shield/status")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    let out = app.oneshot(req).await.unwrap();
    assert_eq!(out.status(), StatusCode::OK);
    let data: serde_json::Value =
        serde_json::from_slice(&to_bytes(out.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(
        data.get("require_edge_auth"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(
        data.get("trusted_proxies"),
        Some(&serde_json::json!(expected))
    );
}

#[tokio::test]
async fn edge_router_pass_real_hides_shield_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ShieldConfig::default();
    let store =
        Arc::new(DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap());
    let blocks = Arc::new(BlockCoordinator::new(
        dir.path(),
        Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
        None,
        30,
    ));
    let engine = Arc::new(ShieldEngine::new(
        Arc::new(ConfigManager::new(cfg).unwrap()),
        store,
        blocks,
        [0u8; 32],
    ));
    engine.set_mode(ShieldMode::Enforce).unwrap();
    let app = edge_router(engine);

    for path in ["/%2eenv", "/a/../.env"] {
        let mut req = Request::get(path).body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {path}");
        assert_eq!(
            resp.headers()
                .get("x-shield-decision")
                .and_then(|v| v.to_str().ok()),
            Some("pass-real"),
            "path {path}"
        );
        assert_eq!(
            resp.headers()
                .get("x-robots-tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow"),
            "path {path}"
        );
        assert!(resp.headers().get("x-request-id").is_some(), "path {path}");
        let body =
            String::from_utf8(to_bytes(resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(
            !body.contains("pass-real") && !body.contains("decision"),
            "pass-real body leaked Shield metadata for {path}: {body:?}"
        );
    }

    // /internal/shield/check remains unchanged (200 ok for unblocked source).
    let mut check_req = Request::get("/internal/shield/check")
        .body(Body::empty())
        .unwrap();
    check_req
        .extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    let check_resp = app.oneshot(check_req).await.unwrap();
    assert_eq!(check_resp.status(), StatusCode::OK);
    assert_eq!(
        check_resp
            .headers()
            .get("x-shield-decision")
            .and_then(|v| v.to_str().ok()),
        Some("allow")
    );
}

#[derive(Debug, Default)]
struct HoldDelete {
    remote: Remote,
    started: tokio::sync::Notify,
    finish: tokio::sync::Notify,
    hold: AtomicBool,
}

impl WafBlockSink for HoldDelete {
    fn name(&self) -> &'static str {
        "hold-delete"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        self.remote.upsert_block(s, e)
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            if self.hold.swap(false, Ordering::SeqCst) {
                self.started.notify_one();
                self.finish.notified().await;
            }
            self.remote.delete_blocks(ss).await
        })
    }
}

#[derive(Debug, Default)]
struct HoldUpsert {
    remote: Remote,
    started: tokio::sync::Notify,
    finish: tokio::sync::Notify,
    attempts: Mutex<Vec<&'static str>>,
}

impl WafBlockSink for HoldUpsert {
    fn name(&self) -> &'static str {
        "hold-upsert"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.attempts.lock().unwrap().push("upsert");
            self.started.notify_one();
            self.finish.notified().await;
            self.remote.upsert_block(s, e).await
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.attempts.lock().unwrap().push("delete");
            self.remote.delete_blocks(ss).await
        })
    }
}

#[tokio::test]
async fn paused_tick_completion_does_not_forget_post_resume_rule() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(HoldDelete::default());
    remote.hold.store(true, Ordering::SeqCst);
    let coord = Arc::new(BlockCoordinator::new(
        dir.path(),
        Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
        Some(remote.clone()),
        5,
    ));
    coord.block_source("first", 120).await.unwrap();
    coord.set_paused_from_disk(true);
    let task = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move {
            c.reconcile_tick(now_secs()).await.unwrap();
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), remote.started.notified())
        .await
        .unwrap();
    coord.resume_shield();
    let install = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source("after-resume", 120).await.unwrap() })
    };
    tokio::task::yield_now().await;
    remote.finish.notify_one();
    task.await.unwrap();
    install.await.unwrap();
    let known = coord.remote_blocks_snapshot();
    assert!(
        known.contains_key("after-resume") && remote.remote.snapshot() == ["after-resume"],
        "prior paused tick must not forget the post-resume rule (known={known:?})"
    );
    let cleared = coord.pause_shield().await.unwrap();
    assert_eq!(cleared, 1);
    assert!(
        remote.remote.snapshot().is_empty(),
        "prior paused tick must not forget the post-resume rule"
    );

    // Same-key re-block after resume must also survive a stale delete ACK from the prior generation.
    let dir2 = tempfile::tempdir().unwrap();
    let remote2 = Arc::new(HoldDelete::default());
    remote2.hold.store(true, Ordering::SeqCst);
    let coord2 = Arc::new(BlockCoordinator::new(
        dir2.path(),
        Arc::new(LocalBlockSink::load(dir2.path(), 0).unwrap()),
        Some(remote2.clone()),
        5,
    ));
    coord2.block_source("same", 120).await.unwrap();
    coord2.set_paused_from_disk(true);
    let task2 = {
        let c = Arc::clone(&coord2);
        tokio::spawn(async move {
            c.reconcile_tick(now_secs()).await.unwrap();
        })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        remote2.started.notified(),
    )
    .await
    .unwrap();
    coord2.resume_shield();
    let install2 = {
        let c = Arc::clone(&coord2);
        tokio::spawn(async move { c.block_source("same", 120).await.unwrap() })
    };
    tokio::task::yield_now().await;
    remote2.finish.notify_one();
    task2.await.unwrap();
    install2.await.unwrap();
    assert!(
        coord2.remote_blocks_snapshot().contains_key("same")
            && remote2.remote.snapshot() == ["same"],
        "stale delete ACK must not erase a newer generation of the same key"
    );
    let cleared2 = coord2.pause_shield().await.unwrap();
    assert_eq!(cleared2, 1);
    assert!(remote2.remote.snapshot().is_empty());
}

#[tokio::test]
async fn pause_does_not_spend_its_last_write_before_inflight_upsert_settles() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(HoldUpsert::default());
    let coord = Arc::new(BlockCoordinator::new(
        dir.path(),
        Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
        Some(remote.clone()),
        2,
    ));
    let start = now_secs();
    let task = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source_at("owned", start + 120, 120).await.unwrap() })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), remote.started.notified())
        .await
        .unwrap();
    let pause = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.pause_shield().await.unwrap() })
    };
    let completed_before_upsert =
        tokio::time::timeout(std::time::Duration::from_millis(250), async {
            while !pause.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    remote.finish.notify_one();
    let _ = task.await.unwrap();
    pause.await.unwrap();
    coord.reconcile_tick(start + 10).await.unwrap();
    let attempts = remote.attempts.lock().unwrap().clone();
    let entries = remote.remote.snapshot();
    assert!(
        entries.is_empty(),
        "healthy acknowledged pause must not leave a late upsert behind the window budget (completed_before_upsert={completed_before_upsert} attempts={attempts:?} pending={:?} entries={entries:?})",
        coord.pending_deletes()
    );
    assert!(!completed_before_upsert);
    assert!(coord.pending_deletes().is_empty());
    assert_eq!(attempts, ["upsert", "delete"]);
}

#[tokio::test]
async fn paused_tick_same_key_keeps_provider_and_restored_tracking_equal() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(HoldDelete::default());
    remote.hold.store(true, Ordering::SeqCst);
    let load = || {
        Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote.clone()),
            5,
        ))
    };
    let coord = load();
    coord.block_source("same", 120).await.unwrap();
    coord.set_paused_from_disk(true);
    let tick = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.reconcile_tick(now_secs()).await.unwrap() })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), remote.started.notified())
        .await
        .unwrap();
    coord.resume_shield();
    let install = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source("same", 240).await.unwrap() })
    };
    let installed_before_delete =
        tokio::time::timeout(std::time::Duration::from_millis(250), async {
            while !install.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    remote.finish.notify_one();
    tick.await.unwrap();
    let expiry = install.await.unwrap();
    let tracked: Vec<String> = coord.remote_blocks_snapshot().into_keys().collect();
    drop(coord);
    let restored: Vec<String> = load().remote_blocks_snapshot().into_keys().collect();
    let external = remote.remote.snapshot();
    assert_eq!(
        external,
        ["same"],
        "a stale delete must not remove an installed generation at the provider (installed_before_delete={installed_before_delete} expiry_set={} tracked={tracked:?} restored={restored:?})",
        expiry > 0
    );
    assert_eq!(tracked, external);
    assert_eq!(restored, external);
    assert!(!installed_before_delete);
}

#[tokio::test]
async fn resumed_block_survives_older_recovery_delete_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(HoldDelete::default());
    let load = || {
        Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote.clone()),
            5,
        ))
    };
    {
        let first = load();
        first.block_source("same", 120).await.unwrap();
        first.set_paused_from_disk(true);
        assert_eq!(first.pending_deletes(), ["same"]);
    }
    let coord = load();
    assert!(coord.remote_blocks_snapshot().contains_key("same"));
    assert_eq!(coord.pending_deletes(), ["same"]);
    remote.hold.store(true, Ordering::SeqCst);
    let recovery = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.recover_and_reconcile().await.unwrap() })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), remote.started.notified())
        .await
        .unwrap();
    let upsert = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source("same", 240).await.unwrap() })
    };
    let upsert_before_recovery =
        tokio::time::timeout(std::time::Duration::from_millis(250), async {
            while !upsert.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    remote.finish.notify_one();
    let count = recovery.await.unwrap();
    upsert.await.unwrap();
    let tracked: Vec<String> = coord.remote_blocks_snapshot().into_keys().collect();
    let external = remote.remote.snapshot();
    assert_eq!(
        external,
        ["same"],
        "recovery must not delete the newly installed generation at the provider (upsert_before_recovery={upsert_before_recovery} recovery_deleted={count} tracked={tracked:?})"
    );
    assert_eq!(tracked, external);
    assert!(!upsert_before_recovery);
    assert!(coord.pending_deletes().is_empty());
}

#[tokio::test]
async fn unblock_settles_inflight_upsert_before_deleting() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(HoldUpsert::default());
    let coord = Arc::new(BlockCoordinator::new(
        dir.path(),
        Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
        Some(remote.clone()),
        5,
    ));
    let upsert = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source("owned", 120).await.unwrap() })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), remote.started.notified())
        .await
        .unwrap();
    let unblock = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.unblock_source("owned").await.unwrap() })
    };
    let acknowledged_before_upsert =
        tokio::time::timeout(std::time::Duration::from_millis(250), async {
            while !unblock.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    remote.finish.notify_one();
    upsert.await.unwrap();
    let removed = unblock.await.unwrap();
    let tracked: Vec<String> = coord.remote_blocks_snapshot().into_keys().collect();
    let external = remote.remote.snapshot();
    assert!(
        removed && external.is_empty(),
        "acknowledged unblock must remove the in-flight rule (ack_before_upsert={acknowledged_before_upsert} removed={removed} external={external:?} tracked={tracked:?})"
    );
    assert_eq!(tracked, external);
    assert!(!acknowledged_before_upsert);
}

#[derive(Debug, Default)]
struct HungSink {
    remote: Remote,
    hang_upsert: AtomicBool,
    hang_delete: AtomicBool,
    upsert_started: tokio::sync::Notify,
}

impl WafBlockSink for HungSink {
    fn name(&self) -> &'static str {
        "hung"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.upsert_started.notify_one();
            if self.hang_upsert.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.remote.upsert_block(s, e).await
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            if self.hang_delete.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.remote.delete_blocks(ss).await
        })
    }
}

#[tokio::test]
async fn hung_remote_sink_times_out_and_keeps_pause_pending() {
    let bound = std::time::Duration::from_secs(12);

    let hung_delete = async {
        let dir = tempfile::tempdir().unwrap();
        let remote = Arc::new(HungSink::default());
        remote.hang_delete.store(true, Ordering::SeqCst);
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote),
            5,
        ));
        coord.block_source("owned", 120).await.unwrap();
        let paused = tokio::time::timeout(bound, coord.pause_shield())
            .await
            .expect("pause_shield must complete within remote timeout when delete hangs")
            .unwrap();
        assert_eq!(paused, 1);
        assert!(coord.is_paused());
        assert!(!coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec!["owned".to_string()]);
    };

    let hung_upsert = async {
        let dir = tempfile::tempdir().unwrap();
        let remote = Arc::new(HungSink::default());
        remote.hang_upsert.store(true, Ordering::SeqCst);
        remote.hang_delete.store(true, Ordering::SeqCst);
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote.clone()),
            5,
        ));
        let blk = {
            let c = Arc::clone(&coord);
            tokio::spawn(async move { c.block_source("owned", 120).await.unwrap() })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            remote.upsert_started.notified(),
        )
        .await
        .unwrap();
        let paused = tokio::time::timeout(bound, coord.pause_shield())
            .await
            .expect("pause_shield must complete within remote timeout when upsert hangs")
            .unwrap();
        blk.await.unwrap();
        assert_eq!(paused, 1);
        assert!(coord.is_paused());
        assert!(!coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec!["owned".to_string()]);
    };

    tokio::join!(hung_delete, hung_upsert);
}

#[derive(Debug, Default)]
struct LateUpsert {
    entries: Arc<Mutex<BTreeSet<String>>>,
    accepted: Arc<tokio::sync::Notify>,
    apply_late: Arc<tokio::sync::Notify>,
    applied: Arc<tokio::sync::Notify>,
    deleted: Mutex<usize>,
}

impl WafBlockSink for LateUpsert {
    fn name(&self) -> &'static str {
        "late-upsert"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, _: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let s = s.to_owned();
            let (entries, apply, applied) = (
                self.entries.clone(),
                self.apply_late.clone(),
                self.applied.clone(),
            );
            tokio::spawn(async move {
                apply.notified().await;
                entries.lock().unwrap().insert(s);
                applied.notify_one();
            });
            self.accepted.notify_one();
            std::future::pending().await
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let mut entries = self.entries.lock().unwrap();
            for s in ss {
                entries.remove(s);
            }
            *self.deleted.lock().unwrap() += 1;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn timed_out_upsert_landing_after_cleanup_is_deleted_again_after_settle() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(LateUpsert::default());
    let load = || {
        Arc::new(BlockCoordinator::new(
            dir.path(),
            Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap()),
            Some(remote.clone()),
            3,
        ))
    };
    let t0 = now_secs();
    let c = load();
    let upsert = {
        let c = Arc::clone(&c);
        tokio::spawn(async move { c.block_source("owned", 120).await.unwrap() })
    };
    remote.accepted.notified().await;
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    upsert.await.unwrap();
    assert!(!c.waf_healthy());
    assert_eq!(c.pending_deletes(), ["owned"]);
    c.pause_shield().await.unwrap();
    let cleared = c.recover_and_reconcile().await.unwrap();
    assert_eq!(cleared, 1);
    assert!(c.waf_healthy());
    // Before settle elapses, a restart must still remember the key as pending.
    drop(c);
    let restored = load();
    restored.set_paused_from_disk(true);
    let pending_after_reload = restored.pending_deletes();
    // A tick before settle still keeps the key pending for post-settle cleanup.
    restored.reconcile_tick(t0 + 10).await.unwrap();
    let pending_before_settle = restored.pending_deletes();
    // The timed-out provider request finally applies after the earlier cleanup deletes.
    remote.apply_late.notify_one();
    remote.applied.notified().await;
    assert_eq!(
        remote
            .entries
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        ["owned"]
    );
    // A tick past the settle window deletes the late-applied rule and retires the pending key.
    restored
        .reconcile_tick(t0 + WAF_SETTLE_SECS + 1)
        .await
        .unwrap();
    let external = remote.entries.lock().unwrap().clone();
    let pending_after_settle = restored.pending_deletes();
    drop(restored);
    let final_pending = load().pending_deletes();
    assert!(
        external.is_empty(),
        "late-applied timed-out upsert must be deleted after settle (pending_after_reload={pending_after_reload:?} pending_before_settle={pending_before_settle:?} pending_after_settle={pending_after_settle:?} external={external:?})"
    );
    assert_eq!(pending_after_reload, ["owned"]);
    assert_eq!(pending_before_settle, ["owned"]);
    assert!(pending_after_settle.is_empty());
    assert!(final_pending.is_empty());
}

#[derive(Debug, Default)]
struct SlowQueueSink {
    remote: Remote,
    upserts: Mutex<Vec<String>>,
    delete_started: tokio::sync::Notify,
}

impl WafBlockSink for SlowQueueSink {
    fn name(&self) -> &'static str {
        "slow-queue"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, e: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.upserts.lock().unwrap().push(s.to_owned());
            self.remote.upsert_block(s, e).await
        })
    }
    fn delete_blocks<'a>(&'a self, ss: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.delete_started.notify_one();
            tokio::time::sleep(std::time::Duration::from_secs(9)).await;
            self.remote.delete_blocks(ss).await
        })
    }
}

#[tokio::test(start_paused = true)]
async fn pause_latches_before_queued_remote_commands() {
    let dir = tempfile::tempdir().unwrap();
    let remote = Arc::new(SlowQueueSink::default());
    let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
    let coord = Arc::new(BlockCoordinator::new(
        dir.path(),
        local,
        Some(remote.clone()),
        10,
    ));
    let cfg = ShieldConfig {
        mode: ShieldMode::Enforce,
        ..Default::default()
    };
    let store =
        Arc::new(DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap());
    let engine = Arc::new(ShieldEngine::new(
        Arc::new(ConfigManager::new(cfg).unwrap()),
        store,
        Arc::clone(&coord),
        [0u8; 32],
    ));
    engine.set_mode(ShieldMode::Enforce).unwrap();

    coord.block_source("203.0.113.77", 120).await.unwrap();
    assert!(coord.check_source_fail_open("203.0.113.77"));
    let headers = axum::http::HeaderMap::new();
    let before = engine
        .handle_request(
            &axum::http::Method::GET,
            "/.env",
            &headers,
            "203.0.113.77",
            &[],
        )
        .await;
    assert_eq!(before.status, StatusCode::FORBIDDEN);

    // Queue three slow deletes ahead of pause, plus a queued upsert waiting behind them.
    let a = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.unblock_source("203.0.113.1").await.unwrap() })
    };
    remote.delete_started.notified().await;
    let b = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.unblock_source("203.0.113.2").await.unwrap() })
    };
    let d = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.unblock_source("203.0.113.3").await.unwrap() })
    };
    let queued_upsert = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.block_source("203.0.113.88", 120).await.unwrap() })
    };
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    let started = tokio::time::Instant::now();
    let pause = {
        let c = Arc::clone(&coord);
        tokio::spawn(async move { c.pause_shield().await.unwrap() })
    };
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    // Before the queued remote deletes drain (0 ns elapsed), pause is already latched and fail-open.
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    assert!(!pause.is_finished());
    assert!(
        coord.is_paused(),
        "pause_shield must latch paused=true before waiting on queued remote_io"
    );
    assert!(!coord.check_source_fail_open("203.0.113.77"));
    let during = engine
        .handle_request(
            &axum::http::Method::GET,
            "/.env",
            &headers,
            "203.0.113.77",
            &[],
        )
        .await;
    assert_eq!(during.status, StatusCode::NOT_FOUND);
    assert_eq!(coord.block_source("203.0.113.89", 120).await.unwrap(), 0);

    // Drain the queue; neither the queued upsert nor post-latch upsert reaches the provider.
    a.await.unwrap();
    b.await.unwrap();
    d.await.unwrap();
    assert_eq!(queued_upsert.await.unwrap(), 0);
    let cleared = pause.await.unwrap();
    assert_eq!(cleared, 1);
    assert_eq!(
        remote.upserts.lock().unwrap().as_slice(),
        ["203.0.113.77"],
        "queued upserts must abort after the pause latch and never reach the provider"
    );
    assert!(remote.remote.snapshot().is_empty());
}

#[derive(Debug, Default)]
struct HoldAck {
    entries: Mutex<BTreeSet<String>>,
    deleted: tokio::sync::Notify,
    ack: tokio::sync::Notify,
    hold: AtomicBool,
}

impl WafBlockSink for HoldAck {
    fn name(&self) -> &'static str {
        "hold-ack"
    }
    fn upsert_block<'a>(&'a self, s: &'a str, _: u64) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.entries.lock().unwrap().insert(s.to_owned());
            Ok(())
        })
    }
    fn delete_blocks<'a>(&'a self, keys: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            {
                let mut entries = self.entries.lock().unwrap();
                for key in keys {
                    entries.remove(key);
                }
            }
            if self.hold.swap(false, Ordering::SeqCst) {
                self.deleted.notify_one();
                self.ack.notified().await;
            }
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn delete_sent_before_settle_never_retires_a_late_applied_write() {
    let s = "owned".to_string();
    let deadline = now_secs() + 2;

    let setup = || {
        let dir = tempfile::tempdir().unwrap();
        let remote = Arc::new(HoldAck::default());
        remote.hold.store(true, Ordering::SeqCst);
        let mut disk = PersistedBlocks::default();
        disk.pending_deletes.insert(s.clone());
        disk.settle.insert(s.clone(), deadline);
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        std::fs::write(local.blocks_path(), serde_json::to_vec(&disk).unwrap()).unwrap();
        let coord = Arc::new(BlockCoordinator::new(
            dir.path(),
            local,
            Some(remote.clone()),
            5,
        ));
        (dir, remote, coord)
    };

    let (_dir_rec, remote_rec, coord_rec) = setup();
    let (_dir_unb, remote_unb, coord_unb) = setup();

    let rec_task = {
        let c = Arc::clone(&coord_rec);
        tokio::spawn(async move { c.recover_and_reconcile().await.unwrap() })
    };
    let unb_task = {
        let c = Arc::clone(&coord_unb);
        let k = s.clone();
        tokio::spawn(async move { c.unblock_source(&k).await.unwrap() })
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        remote_rec.deleted.notified(),
    )
    .await
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        remote_unb.deleted.notified(),
    )
    .await
    .unwrap();

    // Provider applies the old timed-out upsert after delete applied, before the settle deadline.
    remote_rec.entries.lock().unwrap().insert(s.clone());
    remote_unb.entries.lock().unwrap().insert(s.clone());
    assert!(
        now_secs() < deadline,
        "setup must apply late upsert before settle deadline"
    );

    // Advance wall clock past the settle deadline while virtual time stays paused so
    // the in-flight delete ACK arrives at/after settle without hitting the 10s I/O timeout.
    while now_secs() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    remote_rec.ack.notify_one();
    remote_unb.ack.notify_one();

    assert_eq!(rec_task.await.unwrap(), 1);
    let _ = unb_task.await.unwrap();

    for (label, coord, remote) in [
        ("recover_and_reconcile", &coord_rec, &remote_rec),
        ("unblock_source", &coord_unb, &remote_unb),
    ] {
        let pending = coord.pending_deletes();
        let on_disk: PersistedBlocks =
            serde_json::from_slice(&std::fs::read(coord.local().blocks_path()).unwrap()).unwrap();
        let external = remote.entries.lock().unwrap().clone();
        assert_eq!(
            pending,
            std::slice::from_ref(&s),
            "{label}: a delete sent before settle must not retire uncertainty even if ACK crosses settle (disk_settle={:?} external={external:?})",
            on_disk.settle
        );
        assert_eq!(on_disk.settle.get(&s), Some(&deadline));
        assert!(external.contains(&s));

        // A subsequent delete sent at/after settle removes the late-applied rule and retires it.
        coord.reconcile_tick(deadline).await.unwrap();
        let after_disk: PersistedBlocks =
            serde_json::from_slice(&std::fs::read(coord.local().blocks_path()).unwrap()).unwrap();
        assert!(remote.entries.lock().unwrap().is_empty());
        assert!(coord.pending_deletes().is_empty());
        assert!(after_disk.settle.is_empty());
    }
}
