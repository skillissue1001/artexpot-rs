use artexpot_s3::{DEFAULT_MTIME_SECS, S3Config, S3Credential, router};
use clap::Parser;
use std::{collections::HashMap, fs, net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-s3",
    about = "Read-only MinIO-persona S3 decoy object store"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:18090")]
    listen: SocketAddr,
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    creds_json: PathBuf,
    #[arg(long, default_value = "/state/s3_access.jsonl")]
    log: PathBuf,
    #[arg(long, env = "ARTEXPOT_S3_SHIELD_CANARY_KEY_FILE")]
    shield_canary_key_file: Option<PathBuf>,
    #[arg(long, env = "ARTEXPOT_S3_SHIELD_NOTIFY_URL")]
    shield_notify_url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let creds: HashMap<String, S3Credential> =
        serde_json::from_slice(&fs::read(&args.creds_json)?)?;
    let shield_canary_key = args
        .shield_canary_key_file
        .as_deref()
        .map(artexpot_shield::canary::load_canary_key_file)
        .transpose()?;
    let root = fs::canonicalize(&args.root)?;
    let cfg = Arc::new(S3Config {
        root,
        creds,
        mtime_secs: DEFAULT_MTIME_SECS,
        log_path: Some(args.log),
        shield_canary_key,
        shield_notify_url: args.shield_notify_url.filter(|u| !u.trim().is_empty()),
    });
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("artexpot-s3 listening on {}", listener.local_addr()?);
    axum::serve(
        listener,
        router(cfg).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
