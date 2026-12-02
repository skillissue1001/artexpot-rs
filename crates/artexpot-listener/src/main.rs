use artexpot_listener::{
    DEFAULT_MAX_CONNS, DEFAULT_PROBE_HOLD_SECS, HELLO_WINDOW_SECS, ListenerConfig, MAX_CONNS_LIMIT,
    ReplayCache, build_tls_acceptor, generate_self_signed_tls, load_or_create_link_key,
    parse_allowlist, serve,
};
use clap::Parser;
use std::{
    fs, net::SocketAddr, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration,
};
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-listener",
    about = "Passive TLS 1.2+ probe-capture tarpit and authenticated beacon listener"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:62311")]
    listen: SocketAddr,
    #[arg(long, default_value = "/etc/artexpot-listener")]
    conf_dir: PathBuf,
    #[arg(long, default_value = "/var/log/artexpot-listener")]
    log_dir: PathBuf,
    #[arg(long, default_value_t = DEFAULT_PROBE_HOLD_SECS)]
    probe_hold_secs: u64,
    #[arg(long, default_value_t = 30)]
    passive_linger_secs: u64,
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONNS,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=MAX_CONNS_LIMIT as u64)
    )]
    max_conns: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    fs::create_dir_all(&args.conf_dir)?;
    fs::set_permissions(&args.conf_dir, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(&args.log_dir)?;

    let tls_dir = args.conf_dir.join("tls");
    let (cert_path, key_path) = (tls_dir.join("fullchain.pem"), tls_dir.join("privkey.pem"));
    if !cert_path.exists() || !key_path.exists() {
        let (_, _, pin) = generate_self_signed_tls(&tls_dir)?;
        println!("generated self-signed P-256 cert, pin={pin}");
    }

    let link_key = load_or_create_link_key(&args.conf_dir.join("link.token"))?;
    let auto_path = args.conf_dir.join("auto.list");
    let allowlist = parse_allowlist(&if auto_path.exists() {
        fs::read_to_string(&auto_path)?
    } else {
        "127.0.0.0/8\n::1/128\n".into()
    });
    let cfg = Arc::new(ListenerConfig {
        link_key,
        log_dir: args.log_dir.clone(),
        allowlist,
        probe_hold: Duration::from_secs(args.probe_hold_secs),
        passive_linger: Duration::from_secs(args.passive_linger_secs),
        max_conns: args.max_conns,
        replay_cache: Arc::new(ReplayCache::load(
            args.log_dir.join("seen_hellos.log"),
            HELLO_WINDOW_SECS,
        )?),
    });
    let listener = TcpListener::bind(args.listen).await?;
    println!(
        "artexpot-listener (passive) listening on {}",
        listener.local_addr()?
    );
    serve(listener, build_tls_acceptor(&cert_path, &key_path)?, cfg).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_max_conns_default_and_override() {
        let def = Args::try_parse_from(["artexpot-listener"]).unwrap();
        assert_eq!(def.max_conns, 512);
        let custom = Args::try_parse_from(["artexpot-listener", "--max-conns", "17"]).unwrap();
        assert_eq!(custom.max_conns, 17);
    }

    #[test]
    fn cli_max_conns_rejects_out_of_range() {
        assert!(Args::try_parse_from(["artexpot-listener", "--max-conns", "0"]).is_err());
        assert!(Args::try_parse_from(["artexpot-listener", "--max-conns", "65537"]).is_err());
        assert_eq!(
            Args::try_parse_from(["artexpot-listener", "--max-conns", "1"])
                .unwrap()
                .max_conns,
            1
        );
        assert_eq!(
            Args::try_parse_from(["artexpot-listener", "--max-conns", "65536"])
                .unwrap()
                .max_conns,
            65_536
        );
    }
}
