use artexpot_proto::{session::SessionEngine, state::StateStore};
use artexpot_server::{ServerState, router};
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-server",
    about = "Defensive HTTP callback sink and authenticated ArtexPot v2 session server"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:18080")]
    listen: SocketAddr,
    #[arg(long, default_value = "/state/callbacks.jsonl")]
    log: PathBuf,
    #[arg(long, default_value = "/state/c2/v2")]
    v2_dir: PathBuf,
    #[arg(long, default_value = "{\"mode\":\"defensive-telemetry\",\"v\":2}")]
    descriptor: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let engine =
        match SessionEngine::load(StateStore::new(&args.v2_dir), args.descriptor.into_bytes()) {
            Ok(e) => {
                println!("v2 protocol enabled on path {}", e.conf().path);
                Some(Arc::new(e))
            }
            Err(err) => {
                eprintln!(
                    "v2 protocol not initialized ({err}); running as passive callback sink only"
                );
                None
            }
        };
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("artexpot-server listening on {}", listener.local_addr()?);
    axum::serve(
        listener,
        router(Arc::new(ServerState::new(args.log, engine)))
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
