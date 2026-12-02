//! `artexpot-shield` daemon binary: self-hostable, observe-by-default defensive web deception engine.

use artexpot_proto::state::resolve_secret;
use artexpot_shield::canary::load_or_create_canary_key;
use artexpot_shield::config::{ConfigManager, ShieldConfig, SinkKind};
#[cfg(unix)]
use artexpot_shield::engine::spawn_sighup_reloader;
use artexpot_shield::engine::{ShieldEngine, spawn_config_watcher};
use artexpot_shield::http::{edge_router, internal_router, router};
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, NoopSink, WafBlockSink, WebhookBlockSink,
};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use axum::Router;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-shield",
    about = "Self-hostable observe-by-default defensive web deception & active-defense engine"
)]
struct Args {
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_LISTEN",
        default_value = "127.0.0.1:18070"
    )]
    listen: SocketAddr,
    /// Optional dedicated internal/admin listener for `/internal/shield/status`,
    /// `/internal/shield/s3-canary-hit`, and `/metrics` (e.g. `127.0.0.1:18071`).
    /// When set, `--listen` exposes only `/internal/shield/check` and decoy/sensor/beacon routes.
    #[arg(long, env = "ARTEXPOT_SHIELD_INTERNAL_LISTEN")]
    internal_listen: Option<SocketAddr>,
    /// Optional path to a `0o600` file containing the internal admin bearer token.
    #[arg(long, env = "ARTEXPOT_SHIELD_INTERNAL_TOKEN_FILE")]
    internal_token_file: Option<PathBuf>,
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_STATE",
        default_value = "/var/lib/artexpot-shield"
    )]
    state_dir: PathBuf,
    #[arg(long, env = "ARTEXPOT_SHIELD_CONFIG")]
    config: Option<PathBuf>,
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_CANARY_KEY",
        default_value = "/run/artexpot-canary/s3_canary.key"
    )]
    canary_key_file: PathBuf,
}

async fn serve_app(listener: TcpListener, app: Router) -> std::io::Result<()> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    std::fs::create_dir_all(&args.state_dir)?;

    let config_path = args
        .config
        .unwrap_or_else(|| args.state_dir.join("shield.json"));
    let mut cfg = if config_path.exists() {
        ShieldConfig::from_file(&config_path)?
    } else {
        ShieldConfig::default()
    };
    let internal_token = resolve_secret(
        "ARTEXPOT_SHIELD_INTERNAL_TOKEN_FILE",
        "ARTEXPOT_SHIELD_INTERNAL_TOKEN",
        args.internal_token_file.as_deref(),
        None,
    )?;
    let canary_key = load_or_create_canary_key(&args.canary_key_file)?;
    let store = Arc::new(DecoySessionStore::load(
        &args.state_dir,
        cfg.max_sessions,
        cfg.rpm_budget,
    )?);
    let pol = store.policy_state();

    cfg.apply_env_overrides()?;
    cfg.mode = pol.mode;
    let config_mgr = Arc::new(ConfigManager::new(cfg.clone())?);
    let local_sink = Arc::new(LocalBlockSink::load(&args.state_dir, cfg.tarpit_delay_ms)?);
    let remote_sink: Option<Arc<dyn WafBlockSink>> = match cfg.sink_kind {
        SinkKind::Noop => Some(Arc::new(NoopSink)),
        SinkKind::Local => None,
        SinkKind::Webhook => {
            let url = cfg
                .webhook_url
                .as_deref()
                .ok_or("webhook_url required for sink_kind=webhook")?;
            let secret = cfg
                .resolve_webhook_secret()?
                .ok_or("webhook secret required for sink_kind=webhook")?;
            Some(Arc::new(WebhookBlockSink::new(
                url,
                secret,
                cfg.webhook_timeout_ms,
                cfg.webhook_max_writes_per_min,
            )?))
        }
    };
    let coord = Arc::new(BlockCoordinator::new(
        &args.state_dir,
        local_sink,
        remote_sink,
        cfg.webhook_max_writes_per_min,
    ));
    if pol.paused {
        let _ = coord.pause_shield().await;
    }

    let bg = Arc::clone(&coord);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let _ = bg.reconcile_tick(now_secs()).await;
            if !bg.waf_healthy() && !bg.pending_deletes().is_empty() {
                let _ = bg.recover_and_reconcile().await;
            }
        }
    });

    let engine = Arc::new(
        ShieldEngine::new(config_mgr, store, coord, canary_key).with_internal_token(internal_token),
    );
    let _watcher = spawn_config_watcher(
        Arc::clone(&engine),
        config_path.clone(),
        Duration::from_secs(2),
    );
    #[cfg(unix)]
    let _sighup = spawn_sighup_reloader(Arc::clone(&engine), config_path);

    let mode_s = pol.mode.as_str();
    if let Some(internal_addr) = args.internal_listen {
        let (edge_l, int_l) = (
            TcpListener::bind(args.listen).await?,
            TcpListener::bind(internal_addr).await?,
        );
        println!(
            "artexpot-shield listening on edge={} internal={} (mode={mode_s}, sink={:?}, require_edge_auth={})",
            edge_l.local_addr()?,
            int_l.local_addr()?,
            cfg.sink_kind,
            cfg.require_edge_auth
        );
        tokio::try_join!(
            serve_app(edge_l, edge_router(Arc::clone(&engine))),
            serve_app(int_l, internal_router(engine))
        )?;
    } else {
        let l = TcpListener::bind(args.listen).await?;
        println!(
            "artexpot-shield listening on {} (mode={mode_s}, sink={:?}, require_edge_auth={})",
            l.local_addr()?,
            cfg.sink_kind,
            cfg.require_edge_auth
        );
        serve_app(l, router(engine)).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn daemon_help_describes_internal_listener_and_token_file() {
        let help = Args::command().render_long_help().to_string();
        assert!(
            help.contains("Optional dedicated internal/admin listener"),
            "missing --internal-listen description in help:\n{help}"
        );
        assert!(
            help.contains(
                "Optional path to a `0o600` file containing the internal admin bearer token"
            ),
            "missing --internal-token-file description in help:\n{help}"
        );
    }
}
