---
name: formal-shield
description: Re-run and maintain the formal checks of Shield's WAF block sink (pause always clears blocks, bounded writes) and trust boundary (nonce replay, S3 bridge binding, observe mode). Use when sink.rs, store.rs, engine.rs, http.rs or the two TLA+ specs change.
---

# Formal checks for Shield

Two checks, each a TLA+ model plus a model-based test that replays every arrow of the model's state graph against the real crate:

| Check | Model | Conformance test |
|---|---|---|
| `waf-pause-clears-blocks` | `specs/WafBlockSink.tla` + `WafBlockSinkFixed.cfg` | `crates/artexpot-shield/tests/mbt_waf_block_sink.rs` |
| `shield-trust-replay-binding` | `specs/ShieldTrustAndNonce.tla` + `ShieldTrustAndNonceFixed.cfg` | `crates/artexpot-shield/tests/mbt_shield_trust.rs` |

The coverage record is `formal.json` beside this file: properties, bounds, covered files pinned by sha256, and breaks that prove the checks fail when a guard is removed. Statechart handoffs and reports are in `waf/` and `trust/`.

## Run

```sh
npm install -g everystate@0.4.5   # same version as CI
sh specs/verify.sh && cargo test -p artexpot-shield
```

`verify.sh` must print `PASS` for every Fixed config and `FAIL*` (expected invariant, exit 12) for every Buggy config. The shield tests must pass, including both `mbt_*` tests and `fixture_pins_match_committed_spec_and_config`.

## Bounds and what is not covered

- WafBlockSink: 2 sources, time 0..3, TTL 1, 2 WAF writes per window (184 states). The test replays 41 paths, 133 steps, all 53 arrows and 661 refused actions.
- ShieldTrustAndNonce: 2 sources, 1 edge nonce, 2 beacon nonces, 1 bridge token, pool size 1, time 0..2, TTL 1 (1,656 states). The test replays 183 paths, 655 steps, all 204 arrows and 1,971 refused actions.
- With 2 writes per window and TTL 1, a second remote write while a block is still active cannot happen in the model. The re-block guard in `BlockCoordinator::block_source_at` is therefore proved by the unit test `sink::tests::pause_reserves_write_slot_skips_local_only_and_block_dedups_active`, not by the model test (see the `WAF-reblock-writes-again` break).
- Not modeled: several Shield processes sharing one state directory, clock steps backwards, and the real Cloudflare or webhook API beyond "a write succeeds or fails".

## Real bug or model error

- A Fixed config fails in `verify.sh`: read the counterexample trace. If each step matches code a reviewer can open, it is a real bug: fix the code. Never weaken or drop an invariant to make it pass.
- An `mbt_*` test reports a step divergence: the code and the model disagree on a reachable path. Replay the printed path as a unit test. If the code is right and the model is wrong, change the model, say why in a spec comment, and keep every invariant.
- A refused-action divergence means the code changed state for an action the model forbids there; treat it as a missing guard in the code until proved otherwise.

## Update after a change

1. Code change in a covered file: run the command above, then update the file's `sha256` and `syncCommit` in `formal.json`. Re-run each break of that file and replace its log in `breaks/`.
2. Spec or config change: `fixture_pins_match_committed_spec_and_config` fails until the path fixtures in `crates/artexpot-shield/tests/mbt/` are regenerated from the new model. Then rerun the statechart report for the Fixed config, update the four hashes and `codeSha` in `waf/handoff.json` or `trust/handoff.json`, and give a reader sentence for every new invariant.
3. A break whose `find` text no longer occurs exactly once: write the same mutation against the new code and prove it again (the test passes on the code, fails on the mutant).
