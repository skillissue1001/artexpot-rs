//! Operator CLI for the defensive ArtexPot Rust rewrite (`artexpot-ctl`).

use artexpot_proto::crypto::{generate_rsa_keypair, rsa_sign, rsa_verify};
use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::{StateStore, read_jsonl_tail_file, write_bytes_atomic};
use artexpot_shield::canary::{
    generate_canary_key, load_or_create_canary_key, verify_s3_canary_key, write_canary_key_file,
};
use artexpot_shield::classifier::RouteClassifier;
use artexpot_shield::config::{ConfigManager, ShieldConfig, ShieldMode};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::sensor::SensorAssets;
use artexpot_shield::sink::{BlockCoordinator, LocalBlockSink, NoopSink};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use clap::{Parser, Subcommand, ValueEnum};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde::Serialize;
use serde_json::json;
use std::error::Error;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type AnyErr = Box<dyn Error>;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-ctl",
    about = "Defensive operator CLI for artexpot-rs"
)]
struct Cli {
    /// Root state directory (contains keys/, pub.json, c2/v2/)
    #[arg(long, env = "ARTEXPOT_STATE", default_value = "/state")]
    state_dir: PathBuf,
    /// Shield state directory (strictly isolated from artexpot-server keys)
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_STATE",
        default_value = "/var/lib/artexpot-shield"
    )]
    shield_state_dir: PathBuf,
    /// Shared 32-byte S3 canary HMAC key path
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_CANARY_KEY",
        default_value = "/run/artexpot-canary/s3_canary.key"
    )]
    shield_canary_key: PathBuf,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Observe,
    Enforce,
    Off,
}

#[derive(Subcommand, Debug)]
enum ShieldCommand {
    /// Initialize shield.json (Observe mode), policy.json, and dedicated 0600 s3_canary.key
    Init {
        #[arg(long, default_value = "artexpot-shield-default-seed")]
        site_seed: String,
        #[arg(long, default_value = "/__shield/j/")]
        journey_prefix: String,
        #[arg(long)]
        force: bool,
    },
    /// Switch Shield mode between observe (safe default), enforce, or off (emergency pause)
    Mode {
        #[arg(value_enum)]
        mode: ModeArg,
    },
    /// Print current Shield mode, generation, active blocks, and route summary
    Status,
    /// Dry-run route classification against current shield.json without mutating state
    PreviewRoute {
        path: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        verified_bot: bool,
    },
    /// Emit Mode 1 async Watch sensor script tag with exact SHA-384 SRI integrity hash
    Snippet {
        #[arg(long, default_value = "https://shield.example.invalid")]
        origin: String,
    },
    /// Immediately unblock a source IP from local Shield blocks
    Unblock { source: String },
    /// Print recent Shield activity events as JSON
    Activity {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run an isolated local end-to-end Shield self-test
    Selftest,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate an RSA-3072 PKCS#1 v1.5 signing keypair
    Keygen {
        #[arg(long)]
        force: bool,
        #[arg(long, default_value_t = 3072)]
        bits: usize,
    },
    /// Initialize v2 state directory and server MODP-2048 DH key
    Init {
        #[arg(long, default_value = "/v2/telemetry")]
        path: String,
        #[arg(long, default_value_t = 3600)]
        life: u64,
    },
    /// Register a lab canary (serialized with server via POSIX flock)
    Register {
        canary: String,
        #[arg(long, default_value_t = 43200)]
        ttl: u64,
        #[arg(long, default_value_t = 1)]
        max: u32,
        #[arg(long)]
        force: bool,
    },
    /// Remove a canary registration (serialized with server via POSIX flock)
    Unregister { canary: String },
    /// List registrations, sessions, and recent alerts
    List,
    /// Print recent timeline events
    Timeline {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run a local loopback protocol self-test against the initialized state store
    Selftest {
        #[arg(long, default_value = "selftest-loopback-1")]
        canary: String,
    },
    /// Manage the self-hosted HTTP deception shield (`artexpot-shield`)
    Shield {
        #[command(subcommand)]
        cmd: ShieldCommand,
    },
}

fn print_json(val: &impl Serialize) -> Result<(), AnyErr> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn load_shield_config(state_dir: &Path) -> Result<ShieldConfig, AnyErr> {
    let p = state_dir.join("shield.json");
    Ok(if p.exists() {
        ShieldConfig::from_file(&p)?
    } else {
        ShieldConfig::default()
    })
}

fn main() -> Result<(), AnyErr> {
    let cli = Cli::parse();
    let v2_dir = cli.state_dir.join("c2").join("v2");
    let store = StateStore::new(&v2_dir);

    match cli.cmd {
        Command::Keygen { force, bits } => {
            let keys_dir = cli.state_dir.join("keys");
            let priv_path = keys_dir.join("c2_priv.pem");
            if priv_path.exists() && !force {
                return Err(format!(
                    "private key already exists at {}; pass --force to replace",
                    priv_path.display()
                )
                .into());
            }
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&keys_dir)?;
            fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700))?;
            let (pem, pub_json) = generate_rsa_keypair(bits)?;
            write_bytes_atomic(&priv_path, pem.as_bytes(), 0o600)?;
            write_bytes_atomic(
                &cli.state_dir.join("pub.json"),
                &serde_json::to_vec_pretty(&pub_json)?,
                0o644,
            )?;
            let sig = rsa_sign(&pem, b"self-check")?;
            if !rsa_verify(&pub_json, b"self-check", &sig)? {
                return Err("fresh RSA key failed self-verification".into());
            }
            println!(
                "RSA-{bits} keypair written (fp={}, self-check=ok)",
                pub_json.fp
            );
        }
        Command::Init { path, life } => {
            let s_pub = store.init(&path, life)?;
            write_bytes_atomic(
                &cli.state_dir.join("dh_pub.hex"),
                format!("{s_pub}\n").as_bytes(),
                0o644,
            )?;
            println!(
                "initialized {} (path={path}, dh_pub_fp={})",
                v2_dir.display(),
                &s_pub[..16]
            );
        }
        Command::Register {
            canary,
            ttl,
            max,
            force,
        } => {
            let reg = store.register(&canary, ttl, max, force)?;
            println!(
                "registered {} (max={}, generation={}, na={:.0})",
                reg.canary, reg.max, reg.generation, reg.na
            );
        }
        Command::Unregister { canary } => {
            println!(
                "{}",
                if store.unregister(&canary)? {
                    format!("unregistered {canary}")
                } else {
                    format!("was not registered: {canary}")
                }
            );
        }
        Command::List => print_json(&json!({
            "registrations": store.list_registrations()?,
            "sessions": store.list_sessions()?,
            "alerts": store.read_jsonl_tail("alerts.jsonl", 50)?,
        }))?,
        Command::Timeline { limit } => {
            print_json(&store.read_jsonl_tail("timeline.jsonl", limit)?)?
        }
        Command::Selftest { canary } => {
            let dh_pub_hex = fs::read_to_string(cli.state_dir.join("dh_pub.hex"))?
                .trim()
                .to_string();
            store.register(&canary, 600, 1, true)?;
            let engine = SessionEngine::load(
                store,
                b"{\"mode\":\"defensive-telemetry\",\"v\":2}".to_vec(),
            )?;
            let (hs, x, a, z) = LoopbackClient::build_handshake(&canary, &dh_pub_hex)?;
            let reply = engine
                .handle_frame("POST", &hs, "127.0.0.1", "artexpot-ctl-selftest")
                .ok_or("handshake rejected")?;
            let mut client = LoopbackClient::complete_handshake(&canary, &x, &a, &z, &reply)?;
            let (q, poll) = client.build_message(json!({ "m": "p" }))?;
            let poll_reply = engine
                .handle_frame("POST", &poll, "127.0.0.1", "artexpot-ctl-selftest")
                .ok_or("poll rejected")?;
            let dec = client.open_reply(q, &poll_reply)?;
            if engine
                .handle_frame("POST", &poll, "127.0.0.1", "artexpot-ctl-selftest")
                .is_some()
            {
                return Err("SECURITY FAILURE: replayed session message was accepted".into());
            }
            println!(
                "SELFTEST OK: canary={canary} sid={} echoed_q={} replay_rejected=true",
                hex::encode(client.keys.sid),
                dec["q"]
            );
        }
        Command::Shield { cmd } => {
            handle_shield_command(&cli.shield_state_dir, &cli.shield_canary_key, cmd)?
        }
    }
    Ok(())
}

fn handle_shield_command(
    state_dir: &Path,
    canary_key_path: &Path,
    cmd: ShieldCommand,
) -> Result<(), AnyErr> {
    match cmd {
        ShieldCommand::Init {
            site_seed,
            journey_prefix,
            force,
        } => {
            fs::create_dir_all(state_dir)?;
            let cfg_path = state_dir.join("shield.json");
            let cfg = ShieldConfig {
                mode: ShieldMode::Observe,
                site_seed,
                journey_prefix,
                ..Default::default()
            };
            cfg.validate()?;
            if !cfg_path.exists() || force {
                write_bytes_atomic(&cfg_path, &serde_json::to_vec_pretty(&cfg)?, 0o644)?;
            }
            if force {
                write_canary_key_file(canary_key_path, &generate_canary_key())?;
            } else {
                let _ = load_or_create_canary_key(canary_key_path)?;
            }
            let pol = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?
                .policy_state();
            print_json(&json!({
                "initialized": true, "state_dir": state_dir.display().to_string(),
                "config_path": cfg_path.display().to_string(), "canary_key_path": canary_key_path.display().to_string(),
                "mode": pol.mode.as_str(), "policy_gen": pol.policy_gen,
            }))?;
        }
        ShieldCommand::Mode { mode } => {
            let cfg = load_shield_config(state_dir)?;
            let store = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?;
            let (pol, cleared) = match mode {
                ModeArg::Enforce => (store.set_mode(ShieldMode::Enforce)?, 0),
                ModeArg::Off | ModeArg::Observe => {
                    let pol = if matches!(mode, ModeArg::Off) {
                        store.set_mode_off()?
                    } else {
                        store.set_mode(ShieldMode::Observe)?
                    };
                    (
                        pol,
                        LocalBlockSink::load(state_dir, 0)?.clear_all_local()?.len(),
                    )
                }
            };
            print_json(
                &json!({ "mode": pol.mode.as_str(), "paused": pol.paused, "policy_gen": pol.policy_gen, "cleared_local_blocks": cleared }),
            )?;
        }
        ShieldCommand::Status => {
            let cfg = load_shield_config(state_dir)?;
            let pol = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?
                .policy_state();
            let blocks = LocalBlockSink::load(state_dir, 0)?.active_blocks(now_secs());
            print_json(&json!({
                "state_dir": state_dir.display().to_string(), "mode": pol.mode.as_str(), "paused": pol.paused,
                "policy_gen": pol.policy_gen, "probe_mode": cfg.probe_mode, "journey_prefix": cfg.journey_prefix,
                "sensor_path": cfg.sensor_path, "sensor_map_path": cfg.sensor_map_path, "beacon_path": cfg.beacon_path,
                "active_block_count": blocks.len(), "active_blocks": blocks,
                "canary_key_present": canary_key_path.exists(), "probe_path_count": cfg.probe_paths.len(),
            }))?;
        }
        ShieldCommand::PreviewRoute {
            path,
            method,
            verified_bot,
        } => {
            let cfg = load_shield_config(state_dir)?;
            let parsed_method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())?;
            let mut headers = HeaderMap::new();
            if verified_bot && let Some(hdr) = &cfg.verified_bot_header {
                headers.insert(
                    HeaderName::from_bytes(hdr.as_bytes())?,
                    HeaderValue::from_str(&cfg.verified_bot_value)?,
                );
            }
            let decision = RouteClassifier::classify(&cfg, &parsed_method, &path, &headers);
            print_json(&json!({
                "method": parsed_method.as_str(), "path": path, "verified_bot": verified_bot,
                "probe_mode": cfg.probe_mode, "decision": format!("{decision:?}"),
            }))?;
        }
        ShieldCommand::Snippet { origin } => {
            let s = SensorAssets::build(&load_shield_config(state_dir)?);
            print_json(
                &json!({ "script_tag": s.script_tag(Some(&origin)), "sri_integrity": s.js_sri, "script_path": s.sensor_path, "map_path": s.sensor_map_path }),
            )?;
        }
        ShieldCommand::Unblock { source } => {
            let removed =
                LocalBlockSink::load(state_dir, 0)?.unblock_local(std::slice::from_ref(&source))?;
            print_json(&json!({ "source": source, "unblocked": removed > 0 }))?;
        }
        ShieldCommand::Activity { limit } => print_json(&read_jsonl_tail_file(
            &state_dir.join("shield_events.jsonl"),
            limit,
        )?)?,
        ShieldCommand::Selftest => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run_shield_selftest())?,
    }
    Ok(())
}

async fn run_shield_selftest() -> Result<(), AnyErr> {
    let base =
        std::env::temp_dir().join(format!("artexpot-shield-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    let (canary_key, cfg, hdrs) = (
        generate_canary_key(),
        ShieldConfig::default(),
        HeaderMap::new(),
    );
    let engine = ShieldEngine::new(
        Arc::new(ConfigManager::new(cfg.clone())?),
        Arc::new(DecoySessionStore::load(
            &base,
            cfg.max_sessions,
            cfg.rpm_budget,
        )?),
        Arc::new(BlockCoordinator::new(
            &base,
            Arc::new(LocalBlockSink::load(&base, 0)?),
            Some(Arc::new(NoopSink)),
            64,
        )),
        canary_key,
    );
    let res = async {
        let obs = engine.handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[]).await;
        if obs.status != StatusCode::NOT_FOUND { return Err(format!("expected 404 in observe mode, got {}", obs.status).into()); }
        engine.set_mode(ShieldMode::Enforce)?;
        let env_r = engine.handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[]).await;
        if env_r.status != StatusCode::OK { return Err(format!("expected 200 synthetic decoy, got {}", env_r.status).into()); }
        let ak = env_r.body.lines().find_map(|l| l.strip_prefix("AWS_ACCESS_KEY_ID=")).ok_or("missing AWS_ACCESS_KEY_ID")?.trim();
        let verified = verify_s3_canary_key(&canary_key, ak).ok_or("minted S3 canary key failed HMAC verification")?;
        let _ = engine.handle_request(&Method::GET, &format!("{}backup-index", cfg.journey_prefix), &hdrs, "198.51.100.77", &[]).await;
        let blk = engine.handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[]).await;
        if blk.status != StatusCode::FORBIDDEN || blk.request_id.is_empty() { return Err(format!("expected 403, got {}", blk.status).into()); }
        if !engine.blocks().unblock_source("198.51.100.77").await? { return Err("expected unblock_source to remove active block".into()); }
        println!("SHIELD SELFTEST OK: observe=404 enforce_decoy=200 canary_src={verified} block=403 x_request_id={} unblock=true", blk.request_id);
        Ok::<(), AnyErr>(())
    }.await;
    let _ = fs::remove_dir_all(&base);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn shield_subcommand_help_describes_commands_and_emergency_pause() {
        let mut cmd = Cli::command();
        let shield = cmd
            .find_subcommand_mut("shield")
            .expect("shield subcommand");
        let help = shield.render_help().to_string();
        for expected in [
            "Manage the self-hosted HTTP deception shield",
            "off (emergency pause)",
            "Initialize shield.json",
            "Immediately unblock a source IP",
        ] {
            assert!(
                help.contains(expected),
                "missing {expected:?} in `artexpot-ctl shield --help`:\n{help}"
            );
        }
    }
}
