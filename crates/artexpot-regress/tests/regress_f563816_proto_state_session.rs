use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::{QueuedDirective, StateStore};
use artexpot_regress::det_runner;
use proptest::prelude::*;
use tempfile::tempdir;

fn valid_canary_strat() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9]{4,14}".prop_map(|s| format!("selftest-{s}")),
        ("[0-9]", "[0-9a-f]{8}").prop_map(|(d, h)| format!("artexcanary-i{d}-{h}")),
    ]
}

#[test]
fn prop_f563816_gen_monotonic_across_unregister() {
    let mut runner = det_runner(0xf5638161, 16);
    let strat = (valid_canary_strat(), 1usize..=4);
    runner
        .run(&strat, |(canary, cycles)| {
            let tmp = tempdir().unwrap();
            let store = StateStore::new(tmp.path());
            store.init("/cb", 300).unwrap();

            let mut prev_gen = 0u64;
            for _ in 0..cycles {
                let reg = store.register(&canary, 3600, 4, true).unwrap();
                prop_assert!(
                    reg.generation > prev_gen,
                    "generation must advance monotonically across unregister: prev={prev_gen} cur={}",
                    reg.generation
                );
                prev_gen = reg.generation;
                let removed = store.unregister(&canary).unwrap();
                prop_assert!(removed, "unregister must remove active registration");
            }
            let final_reg = store.register(&canary, 3600, 4, true).unwrap();
            prop_assert!(
                final_reg.generation > prev_gen,
                "post-unregister register(--force) must exceed previous generation: prev={prev_gen} got={}",
                final_reg.generation
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_f563816_cross_instance_hsa_replay_rejected() {
    let mut runner = det_runner(0xf5638162, 4);
    let strat = valid_canary_strat();
    runner
        .run(&strat, |canary| {
            let tmp = tempdir().unwrap();
            let store = StateStore::new(tmp.path());
            let pub_hex = store.init("/cb", 300).unwrap();
            store.register(&canary, 3600, 4, false).unwrap();

            // Load two independent SessionEngine instances BEFORE any handshake occurs.
            let engine_a = SessionEngine::load(StateStore::new(tmp.path()), vec![]).unwrap();
            let engine_b = SessionEngine::load(StateStore::new(tmp.path()), vec![]).unwrap();

            let (frame, _x_priv, _a_bytes, _z) =
                LoopbackClient::build_handshake(&canary, &pub_hex).unwrap();

            let first = engine_a.handle_frame("POST", &frame, "198.51.100.1", "regress/1");
            prop_assert!(
                first.is_some(),
                "first instance must accept fresh handshake"
            );

            let replay = engine_b.handle_frame("POST", &frame, "198.51.100.2", "regress/1");
            prop_assert!(
                replay.is_none(),
                "second live SessionEngine sharing StateStore must reject replayed DH A"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn prop_f563816_enqueue_directive_rejects_invalid_sid_and_canary() {
    let mut runner = det_runner(0xf5638163, 32);
    let bad_sid_strat = prop_oneof![
        "[0-9A-F]{32}".prop_filter("has uppercase", |s| s
            .bytes()
            .any(|b| b.is_ascii_uppercase())),
        "[0-9a-f]{1,31}",
        "[0-9a-f]{33,48}",
        "[a-z]{1,8}".prop_map(|s| format!("../{s}")),
        "[0-9a-f]{31}".prop_map(|s| format!("{s}g")),
    ];
    let bad_canary_strat = prop_oneof![
        Just(String::new()),
        "[a-z]{1,8}".prop_map(|s| format!("../{s}")),
        "[a-z]{2,8}".prop_map(|s| format!("{s} bad")),
    ];
    let strat = (bad_sid_strat, bad_canary_strat);

    runner
        .run(&strat, |(bad_sid, bad_canary)| {
            let tmp = tempdir().unwrap();
            let store = StateStore::new(tmp.path());
            store.init("/cb", 300).unwrap();

            let item = QueuedDirective {
                id: "dir1".to_string(),
                sha: "0".repeat(64),
                p: "payload".to_string(),
                s: "sig".to_string(),
            };

            let r1 = store.enqueue_directive("selftest-valid1", &bad_sid, &item);
            prop_assert!(
                r1.is_err(),
                "enqueue_directive must reject invalid sid_hex={bad_sid:?}"
            );

            let valid_sid = "0123456789abcdef0123456789abcdef";
            let r2 = store.enqueue_directive(&bad_canary, valid_sid, &item);
            prop_assert!(
                r2.is_err(),
                "enqueue_directive must reject invalid canary={bad_canary:?}"
            );
            Ok(())
        })
        .unwrap();
}
