use artexpot_listener::{
    HELLO_WINDOW_SECS, ListenerConfig, ReplayCache, build_hello, build_tls_acceptor,
    generate_self_signed_tls, ip_in_allowlist, now_secs, parse_allowlist, serve,
};
use std::fs;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

fn test_cfg(dir: &std::path::Path, max_conns: usize) -> Arc<ListenerConfig> {
    Arc::new(ListenerConfig {
        link_key: vec![1u8; 32],
        log_dir: dir.join("log"),
        allowlist: vec![],
        probe_hold: Duration::from_secs(2),
        passive_linger: Duration::from_secs(1),
        max_conns,
        replay_cache: Arc::new(ReplayCache::load(dir.join("seen.log"), HELLO_WINDOW_SECS).unwrap()),
    })
}

#[test]
fn torn_tail_line_does_not_lose_next_recorded_hello() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("seen_hellos.log");
    fs::write(&p, b"9f86d081884c7d659a2feaa0c55ad015").unwrap();
    let key = [0xABu8; 32];
    let now = now_secs();
    let hello = build_hello(&key, now, [0x42u8; 16], b'i');
    {
        let c = ReplayCache::load(p.clone(), HELLO_WINDOW_SECS).unwrap();
        assert_eq!(c.verify_and_record(&key, &hello, now), Ok(b'i'));
        assert_eq!(
            c.verify_and_record(&key, &hello, now),
            Err("replayed hello")
        );
    }
    let c2 = ReplayCache::load(p.clone(), HELLO_WINDOW_SECS).unwrap();
    let r = c2.verify_and_record(&key, &hello, now + 1);
    assert_eq!(
        r,
        Err("replayed hello"),
        "replay accepted after restart; on-disk={:?}",
        fs::read_to_string(&p).unwrap()
    );
}

#[test]
fn v6_allowlist_does_not_admit_mapped_v4_peer() {
    let nets = parse_allowlist("::/0\n");
    assert!(
        !ip_in_allowlist("::ffff:198.51.100.7".parse().unwrap(), &nets),
        "IPv4-mapped IPv6 peer must not match IPv6-only allowlist ::/0"
    );
}

#[tokio::test]
async fn serve_rejects_zero_and_excessive_max_conns() {
    let tmp = tempfile::tempdir().unwrap();
    let (c, k, _) = generate_self_signed_tls(&tmp.path().join("tls")).unwrap();
    let acceptor = build_tls_acceptor(&c, &k).unwrap();

    for bad in [0usize, 65_537, usize::MAX] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let j = tokio::spawn(serve(l, acceptor.clone(), test_cfg(tmp.path(), bad)));
        let r = tokio::time::timeout(Duration::from_millis(500), j).await;
        match r {
            Ok(Ok(Err(e))) => assert_eq!(e.kind(), ErrorKind::InvalidInput),
            other => panic!("expected Err(InvalidInput) for max_conns={bad}, got {other:?}"),
        }
    }
}
