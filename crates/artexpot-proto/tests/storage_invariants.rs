use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::{ReplayLog, StateStore, ip_in_cidrs, parse_cidr_list};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;

#[test]
fn replay_log_torn_tail_keeps_next_record() {
    for torn in [
        &b"abcd 17"[..],
        &b"9f86d081884c7d659a2feaa0c55ad015"[..],
        &b"livekey 2500"[..],
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("r.log");
        fs::write(&p, torn).unwrap();
        {
            let log = ReplayLog::open(&p, 100, 100, 0, 1000).unwrap();
            assert!(log.record("k2", 2000, 1000).unwrap());
        }
        let log2 = ReplayLog::open(&p, 100, 100, 0, 1001).unwrap();
        let r = log2.record("k2", 2000, 1001);
        assert!(
            matches!(r, Ok(false)),
            "fsynced record lost after reopen with torn tail {:?}: {r:?} (disk={:?})",
            String::from_utf8_lossy(torn),
            fs::read_to_string(&p).unwrap()
        );
    }

    // Mid-session torn append while an instance is already open.
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("mid.log");
    let log = ReplayLog::open(&p, 100, 100, 0, 1000).unwrap();
    assert!(log.record("k1", 2000, 1000).unwrap());
    OpenOptions::new()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"torn_partial_without_nl")
        .unwrap();
    assert!(log.record("k2", 2000, 1000).unwrap());
    drop(log);
    let log2 = ReplayLog::open(&p, 100, 100, 0, 1001).unwrap();
    assert!(!log2.record("k1", 2000, 1001).unwrap());
    assert!(!log2.record("k2", 2000, 1001).unwrap());
}

#[test]
fn replay_log_cross_instance_dedupe_survives_compaction_inode_reuse() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("r.log");
    let a = ReplayLog::open(&p, 10_000, 1_000_000, 0, 1000).unwrap();
    let b = ReplayLog::open(&p, 10_000, 1_000_000, 0, 1000).unwrap();
    for i in 0..5 {
        assert!(b.record(&format!("k{i:02}"), 5000, 1000).unwrap());
    }
    assert!(!a.record("k00", 5000, 1000).unwrap());
    let mut accepted_replays = Vec::new();
    for round in 0..40 {
        let ino_before = fs::metadata(&p).unwrap().ino();
        let key = format!("n{round:02}");
        assert!(b.record(&key, 5000, 1000).unwrap());
        b.compact(1000).unwrap();
        b.compact(1000).unwrap();
        let ino_after = fs::metadata(&p).unwrap().ino();
        if a.record(&key, 5000, 1000).unwrap() {
            accepted_replays.push((round, key, ino_before, ino_after));
        }
    }
    assert!(
        accepted_replays.is_empty(),
        "instance A accepted keys B had already recorded across compaction: {accepted_replays:?}"
    );
}

#[test]
fn refused_handshake_frame_cannot_be_replayed_after_reregister() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-rereg-1", 3600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    let h1 = LoopbackClient::build_handshake("selftest-rereg-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &h1, "198.51.100.1", "victim")
            .is_some()
    );
    let h2 = LoopbackClient::build_handshake("selftest-rereg-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &h2, "198.51.100.1", "victim")
            .is_none()
    );
    store.register("selftest-rereg-1", 3600, 1, true).unwrap();
    let replay = engine.handle_frame("POST", &h2, "203.0.113.66", "attacker");
    assert!(
        replay.is_none(),
        "captured refused frame replayed into an hs_ok session after re-register"
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "replay");
    let h3 = LoopbackClient::build_handshake("selftest-rereg-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &h3, "198.51.100.1", "victim")
            .is_some(),
        "legitimate fresh handshake must succeed after re-register"
    );
}

#[test]
fn expired_handshake_frame_cannot_be_replayed_after_reregister() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-exp-rereg-1", 0, 1, false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(10));
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();

    let h_exp = LoopbackClient::build_handshake("selftest-exp-rereg-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &h_exp, "198.51.100.1", "victim")
            .is_none()
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "registration-expired");

    store
        .register("selftest-exp-rereg-1", 3600, 1, true)
        .unwrap();
    let replay = engine.handle_frame("POST", &h_exp, "203.0.113.66", "attacker");
    assert!(
        replay.is_none(),
        "captured registration-expired frame replayed after re-register"
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "replay");

    let h_fresh = LoopbackClient::build_handshake("selftest-exp-rereg-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &h_fresh, "198.51.100.1", "victim")
            .is_some(),
        "legitimate fresh handshake must succeed after re-register"
    );
}

#[test]
fn replay_log_rejects_unicode_whitespace_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("r.log");
    let log = ReplayLog::open(&p, 100, 100, 0, 1000).unwrap();
    for bad in ["nonce\u{000B}abc", "nonce\u{00A0}abc", "nonce\u{2028}abc"] {
        let res = log.record(bad, 2000, 1000);
        assert!(
            matches!(&res, Err(e) if e.kind() == ErrorKind::InvalidInput),
            "expected InvalidInput for key {bad:?}, got {res:?}"
        );
    }
}

#[test]
fn ip_in_cidrs_v6_net_does_not_admit_mapped_v4_peer() {
    let nets = parse_cidr_list("::/0\n");
    assert!(
        !ip_in_cidrs("::ffff:198.51.100.7".parse().unwrap(), &nets),
        "IPv4-mapped IPv6 peer must not match IPv6-only CIDR ::/0"
    );
    assert!(ip_in_cidrs("2001:db8::1".parse().unwrap(), &nets));
}

#[test]
fn seen_a_survives_torn_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    store.init("/v2/telemetry", 600).unwrap();
    fs::write(store.v2_dir().join("hsA.txt"), b"9f86d081").unwrap();
    let h = "a".repeat(64);
    store.append_seen_a(&h).unwrap();
    let set = store.load_seen_a().unwrap();
    assert!(
        set.contains(&h),
        "appended hash lost after torn tail: {:?}",
        fs::read_to_string(store.v2_dir().join("hsA.txt")).unwrap()
    );
}
