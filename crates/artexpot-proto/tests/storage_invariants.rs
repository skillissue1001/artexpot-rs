use artexpot_proto::crypto::{
    DH_BYTES, derive_k0, dh_shared, generate_dh_keypair, seal, validate_dh_public,
};
use artexpot_proto::session::{HandshakeHello, LoopbackClient, SessionEngine};
use artexpot_proto::state::{
    ReplayLog, StateStore, ip_in_cidrs, now_epoch_f64, parse_cidr_list, read_contained_file,
};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::mpsc;
use std::time::Duration;

fn build_handshake_at(canary: &str, s_pub_hex: &str, ts: f64) -> Vec<u8> {
    let b: [u8; DH_BYTES] = hex::decode(s_pub_hex).unwrap().try_into().unwrap();
    let s_pub = validate_dh_public(&b).unwrap();
    let (x, a) = generate_dh_keypair();
    let z = dh_shared(&s_pub, &x);
    let hello = HandshakeHello {
        c: canary.into(),
        t: "t".into(),
        p: None,
        a: String::new(),
        e: String::new(),
        ts,
    };
    let sealed = seal(
        &derive_k0(&z, &a),
        b"hs",
        &serde_json::to_vec(&hello).unwrap(),
    );
    let mut f = Vec::with_capacity(1 + DH_BYTES + sealed.len());
    f.push(0x01);
    f.extend_from_slice(&a);
    f.extend_from_slice(&sealed);
    f
}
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
fn exhausted_registration_does_not_grow_hsa_and_replay_log_compacts() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-grow-1", 3600, 1, false).unwrap();
    let threshold = 64usize;
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec())
        .unwrap()
        .with_hello_compact_threshold(threshold);
    let ok = LoopbackClient::build_handshake("selftest-grow-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &ok, "198.51.100.1", "victim")
            .is_some()
    );
    for _ in 0..200 {
        let f = build_handshake_at("selftest-grow-1", &s_pub, now_epoch_f64() - 297.0);
        assert!(
            engine
                .handle_frame("POST", &f, "203.0.113.9", "flood")
                .is_none()
        );
    }
    assert!(
        !store.v2_dir().join("hsA.txt").exists(),
        "refused second-handshakes must leave hsA.txt untouched"
    );
    std::thread::sleep(Duration::from_secs(5));
    let probe = build_handshake_at("selftest-grow-1", &s_pub, now_epoch_f64() - 297.0);
    assert!(
        engine
            .handle_frame("POST", &probe, "203.0.113.9", "flood")
            .is_none()
    );
    let replay_lines = fs::read_to_string(store.v2_dir().join("hsA.replay.log"))
        .unwrap()
        .lines()
        .count();
    let live = 2usize; // 1 accepted (still within 300s) + 1 probe
    let bound = threshold.max(2 * live);
    assert!(
        replay_lines <= bound,
        "hsA.replay.log must compact to <= {bound} lines once expired, got {replay_lines}"
    );
    assert!(!store.v2_dir().join("hsA.txt").exists());

    // Deterministic out-of-order expiry check on ReplayLog directly (no head-of-line blocking).
    let p = tmp.path().join("ooo.log");
    let log = ReplayLog::open(&p, 1_000_000, 64, 0, 1000).unwrap();
    assert!(log.record("front_long", 1900, 1000).unwrap());
    for i in 0..200 {
        assert!(log.record(&format!("short_{i}"), 1003, 1000).unwrap());
    }
    assert!(log.record("probe", 1500, 1010).unwrap());
    let lines_after = fs::read_to_string(&p).unwrap().lines().count();
    assert!(
        lines_after <= 2,
        "expired entries behind a long-lived entry must compact immediately, got {lines_after}"
    );
}

#[test]
fn unregistered_frame_cannot_be_replayed_after_late_register() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    let f = build_handshake_at("selftest-late-1", &s_pub, now_epoch_f64());
    assert!(
        engine
            .handle_frame("POST", &f, "198.51.100.1", "victim")
            .is_none()
    );
    store.register("selftest-late-1", 3600, 1, false).unwrap();
    let replay = engine.handle_frame("POST", &f, "203.0.113.66", "observer");
    assert!(
        replay.is_none(),
        "unregistered frame replayed after late registration"
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "replay");
    let legit = LoopbackClient::build_handshake("selftest-late-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &legit, "198.51.100.1", "victim")
            .is_some(),
        "fresh legitimate handshake must succeed after late registration"
    );
}

#[test]
fn future_stale_frame_cannot_be_replayed_when_fresh() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-fut-1", 3600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    let f = build_handshake_at("selftest-fut-1", &s_pub, now_epoch_f64() + 303.0);
    assert!(
        engine
            .handle_frame("POST", &f, "198.51.100.1", "victim")
            .is_none()
    );
    std::thread::sleep(Duration::from_millis(4000));
    let replay = engine.handle_frame("POST", &f, "203.0.113.66", "observer");
    assert!(
        replay.is_none(),
        "captured future-stale frame replayed once fresh"
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "replay");
    let legit = LoopbackClient::build_handshake("selftest-fut-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine
            .handle_frame("POST", &legit, "198.51.100.1", "victim")
            .is_some(),
        "fresh legitimate handshake must succeed after future-stale replay rejection"
    );
}

#[test]
fn unwritable_replay_log_refuses_handshake() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-unw-1", 600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    std::os::unix::fs::symlink(
        tmp.path().join("no-such-dir").join("hsA.replay.log"),
        store.v2_dir().join("hsA.replay.log"),
    )
    .unwrap();
    let hs = LoopbackClient::build_handshake("selftest-unw-1", &s_pub)
        .unwrap()
        .0;
    assert!(
        engine.handle_frame("POST", &hs, "127.0.0.1", "t").is_none(),
        "handshake must fail closed when hsA.replay.log is unwritable"
    );
}

#[test]
fn read_contained_file_rejects_fifo_without_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let fifo = root.join("pipe.html");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = mpsc::channel();
    let root_c = root.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_contained_file(&root_c, "pipe.html", Some(4096)));
    });
    match rx.recv_timeout(Duration::from_secs(1)) {
        Ok(res) => assert!(
            res.is_none(),
            "FIFO inside contained dir must be refused, got {res:?}"
        ),
        Err(e) => {
            // Unblock the stuck reader so the test process can exit cleanly.
            let _ = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
            panic!("read_contained_file blocked on FIFO beyond 1 s: {e}");
        }
    }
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
fn legacy_hsa_txt_entries_remain_rejected_on_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-legacy-1", 3600, 2, false).unwrap();
    let (hs, _, a_bytes, _) = LoopbackClient::build_handshake("selftest-legacy-1", &s_pub).unwrap();
    let h_a = hex::encode(artexpot_proto::crypto::sha256(&[&a_bytes]));
    let initial = format!("{h_a}\n9f86d081");
    fs::write(store.v2_dir().join("hsA.txt"), &initial).unwrap();

    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    assert!(
        engine
            .handle_frame("POST", &hs, "203.0.113.66", "legacy-replay")
            .is_none(),
        "pre-upgrade hsA.txt entry must still be rejected as replay"
    );
    let events = store.read_jsonl_tail("timeline.jsonl", 1).unwrap();
    assert_eq!(events[0]["ev"], "hs_refused");
    assert_eq!(events[0]["why"], "replay");
    assert_eq!(
        fs::read_to_string(store.v2_dir().join("hsA.txt")).unwrap(),
        initial,
        "hsA.txt must remain read-only"
    );
}

#[test]
fn replay_log_full_evicts_oldest_inserted_not_sooner_expiry() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("r.log");
    let log = ReplayLog::open(&p, 4, 1_000_000, 0, 1000).unwrap();
    for i in 0..4 {
        assert!(log.record(&format!("far{i}"), 1900, 1000).unwrap());
    }
    assert!(log.record("legit", 1300, 1000).unwrap());
    assert!(
        !log.record("legit", 1300, 1001).unwrap(),
        "newer live entry with sooner expiry must not be evicted before older entries"
    );
    assert!(
        log.record("far0", 1900, 1001).unwrap(),
        "oldest-inserted entry far0 must have been evicted when cap was exceeded"
    );
    // Preserves insertion order across compaction too.
    log.compact(1001).unwrap();
    assert!(log.record("after_compact", 1200, 1001).unwrap());
    assert!(
        !log.record("after_compact", 1200, 1002).unwrap(),
        "newer entry inserted after compaction must survive cap eviction"
    );
    assert!(
        !log.record("legit", 1300, 1002).unwrap(),
        "legit inserted after far1..far3 must survive eviction of far1/far2"
    );
}

#[test]
fn replay_log_reload_prunes_expired_before_evicting_live_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("r.log");
    let a = ReplayLog::open(&p, 4, 1_000_000, 0, 1000).unwrap();
    let b = ReplayLog::open(&p, 4, 1_000_000, 0, 1000).unwrap();
    assert!(a.record("victim", 1900, 1000).unwrap());
    assert!(a.record("s1", 1001, 1000).unwrap());
    assert!(a.record("s2", 1001, 1000).unwrap());
    for k in ["n1", "n2", "n3"] {
        assert!(b.record(k, 1900, 1002).unwrap());
    }
    let via_b = b.record("victim", 1900, 1002).unwrap();
    let via_a = a.record("victim", 1900, 1002).unwrap();
    assert!(
        !via_a && !via_b,
        "live entry 'victim' evicted during incremental reload while expired entries remained: via_b={via_b}, via_a={via_a}"
    );
}

#[test]
fn replay_log_cross_instance_sees_pwrite_in_preallocated_slab_same_size() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("slab.log");
    let a = ReplayLog::open(&p, 10_000, 100_000, 0, 1000).unwrap();
    let b = ReplayLog::open(&p, 10_000, 100_000, 0, 1000).unwrap();

    assert!(a.record("k0", 5000, 1000).unwrap());
    let slab_len = fs::metadata(&p).unwrap().len();
    assert_eq!(slab_len, 65_536);
    assert!(!b.record("k0", 5000, 1000).unwrap());

    for i in 1..50 {
        let ka = format!("a{i:03}");
        let kb = format!("b{i:03}");
        assert!(a.record(&ka, 5000, 1000).unwrap());
        assert_eq!(fs::metadata(&p).unwrap().len(), slab_len);
        assert!(
            !b.record(&ka, 5000, 1000).unwrap(),
            "instance B missed instance A pwrite {ka} inside same-size slab"
        );
        assert!(b.record(&kb, 5000, 1000).unwrap());
        assert_eq!(fs::metadata(&p).unwrap().len(), slab_len);
        assert!(
            !a.record(&kb, 5000, 1000).unwrap(),
            "instance A missed instance B pwrite {kb} inside same-size slab"
        );
    }

    // Cross the 64 KiB slab boundary and verify peer sync + reopen across boundary.
    for i in 0..1000 {
        let k = format!("{i:064x}");
        assert!(a.record(&k, 5000, 1000).unwrap());
    }
    let grown_len = fs::metadata(&p).unwrap().len();
    assert!(
        grown_len >= 131_072,
        "expected slab growth, got {grown_len}"
    );
    assert!(!b.record(&format!("{:064x}", 0), 5000, 1000).unwrap());
    assert!(!b.record(&format!("{:064x}", 999), 5000, 1000).unwrap());

    let c = ReplayLog::open(&p, 10_000, 100_000, 0, 1000).unwrap();
    assert!(!c.record("k0", 5000, 1000).unwrap());
    assert!(!c.record("a049", 5000, 1000).unwrap());
    assert!(!c.record("b049", 5000, 1000).unwrap());
    assert!(!c.record(&format!("{:064x}", 999), 5000, 1000).unwrap());
}

#[test]
fn replay_log_preallocated_slab_preserves_exact_line_count_and_utf8() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("lines.log");
    let log = ReplayLog::open(&p, 1000, 10_000, 0, 1000).unwrap();
    for i in 0..25 {
        assert!(
            log.record(&format!("entry_{i:02}"), 5000 + i, 1000)
                .unwrap()
        );
    }
    let raw = fs::read_to_string(&p).unwrap();
    assert_eq!(raw.len(), 65_536);
    assert!(raw.ends_with('\n'));
    assert_eq!(raw.lines().count(), 25);
    for (i, line) in raw.lines().enumerate() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(
            parts,
            vec![format!("entry_{i:02}"), format!("{}", 5000 + i as i64)]
        );
    }
}

#[test]
fn session_fast_poll_and_bye_preserve_timeline_schema_and_escaping() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::new(tmp.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 600).unwrap();
    store.register("selftest-fast-1", 3600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap();
    let (hs, x, a, z) = LoopbackClient::build_handshake("selftest-fast-1", &s_pub).unwrap();
    let hs_rep = engine.handle_frame("POST", &hs, "127.0.0.1", "ua").unwrap();
    let mut cli =
        LoopbackClient::complete_handshake("selftest-fast-1", &x, &a, &z, &hs_rep).unwrap();
    let ua = "agent \"quoted\" \\ slash\tline";

    let (q1, poll) = cli.build_message(serde_json::json!({ "m": "p" })).unwrap();
    let rep1 = engine.handle_frame("POST", &poll, "127.0.0.1", ua).unwrap();
    let val1 = cli.open_reply(q1, &rep1).unwrap();
    assert_eq!(val1["q"], 1);
    assert_eq!(val1["t"].as_array().unwrap().len(), 0);
    assert!(val1["now"].as_f64().is_some());

    let (q2, bye) = cli
        .build_message(serde_json::json!({ "m": "bye" }))
        .unwrap();
    let rep2 = engine.handle_frame("POST", &bye, "127.0.0.1", ua).unwrap();
    let val2 = cli.open_reply(q2, &rep2).unwrap();
    assert_eq!(val2["q"], 2);

    let events = store.read_jsonl_tail("timeline.jsonl", 2).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["ev"], "poll");
    assert_eq!(events[0]["authed"], true);
    assert_eq!(events[0]["canary"], "selftest-fast-1");
    assert_eq!(events[0]["src"], "127.0.0.1");
    assert_eq!(events[0]["ua"], ua);
    assert_eq!(events[0]["q"], 1);
    assert!(events[0]["t"].as_f64().is_some());
    assert!(events[0]["iso"].as_str().unwrap().ends_with('Z'));
    assert_eq!(events[1]["ev"], "bye");
    assert_eq!(events[1]["q"], 2);
    assert_eq!(events[1]["ua"], ua);
}
