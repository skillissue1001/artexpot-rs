# Shield Safety Invariants and Formal Trace Conformance

Active web deception carries an inherent operational risk: an overly aggressive rule, a misconfigured proxy, or a malformed configuration edit can disrupt legitimate users far faster than an attacker can. `artexpot-shield` addresses this by encoding explicit safety invariants into both its architecture and its formal verification pipeline.

![artexpot-shield Internals](../walkthrough/cards/artexpot-shield.png)

## Why Observe-by-Default Separates Policy From Configuration

Deploying an active deception engine directly into blocking mode on an unfamiliar application invites false positives. Defaulting every new installation to observe mode lets operators verify routing, header sanitization, and telemetry on real traffic before any decoy payload is served or any block is issued.

Separating live enforcement state from route and budget configuration preserves that safety margin over time. Because runtime enforcement mode and the emergency pause switch live in their own lock-synchronized policy state rather than inside the general configuration file, routine edits to probe lists or rate budgets cannot inadvertently turn an observe-only deployment into an enforcing one. Conversely, pausing enforcement clears active local blocks immediately across live workers without requiring a process restart or a rollback of route definitions.

## Fail-Open Origin Traffic vs degrade-404 on Shield Routes

In reverse-proxy security architectures, treating every upstream error the same way creates a dangerous trade-off between availability and security.

Legitimate application routes and optional block prechecks must fail open. If the deception daemon is restarting, saturated, or unreachable within the proxy timeout budget, real users should reach the origin application without noticing an outage. The same principle governs remote WAF webhook propagation: when a downstream webhook becomes unhealthy, local traffic continues to flow while pending block deletions are recorded durably for reconciliation once connectivity returns, avoiding permanent ghost blocks. A block write whose outcome is unknown, because it failed or timed out, may still be applied by the WAF later, so its delete is repeated until a delete sent after a 120 s settle window succeeds.

Decoy probe paths, sensor scripts, and telemetry beacons require the opposite failure behavior. If an edge proxy failed open on a probe path such as a decoy environment file, an adversary could deliberately saturate the deception daemon to force the proxy to pass the probe straight through to the real origin. Degrading unavailable deception routes to a plain non-indexable `404` response neutralizes that bypass while still keeping origin traffic completely insulated from Shield availability.

## Preventing False Positives and Resource Exhaustion

Several design constraints work together so enforcement remains predictable under adversarial load:

- **Confirmation before blocking**: a single accidental hit on a probe URL should never lock out a shared office or carrier-grade NAT address. Requiring follow-through on a decoy journey lead or replay of a minted S3 canary credential separates opportunistic scanners from ordinary browsing, while standard metadata endpoints, non-beacon write methods, and ingress-verified crawlers remain unconditionally exempt.
- **Strict resource ceilings**: capping per-source request rates, active decoy session counts, disk-persisted nonce history, rotated JSONL log sizes, and maximum block lifetimes ensures that no flood of synthetic traffic can exhaust memory, fill disks, or impose unbounded lockouts.
- **Last-known-good configuration reloading**: validating every candidate configuration reload completely in memory before swapping it in guarantees that a syntax error, oversized file, or forbidden route claim is rejected cleanly while the previously valid configuration continues serving traffic without interruption.

## Bridging TLA+ Models to Production Rust Execution

![Formal Verification Pipeline](../walkthrough/cards/formal-verification.png)

Formal specifications often lose value when production code evolves independently of the abstract model. `artexpot-rs` mitigates specification drift through two complementary verification mechanisms.

First, the formal suite pairs every verified design model with intentionally broken regression models representing historical upstream concurrency bugs (including accepting expired registrations, caught by `NoExpiredAccepted` in `CanaryHandshake.tla`) and Shield failure modes. `ShieldTrustAndNonce.tla` adds dedicated proofs that Watch beacon floods cannot evict active edge HMAC nonces (`EdgeNonceNotEvictedByBeacon`), `observe` mode never returns `403` on `/internal/shield/check` even when residual blocks remain (`ObserveNeverBlocksAuthz`), and S3-to-Shield escalations reject replayed nonces and unbound `cred_src` tags (`S3BridgeReplayAndBindingSafe`), alongside `ShieldPolicy.tla`, `ShieldBudgetAndSession.tla`, and `WafBlockSink.tla` covering one-shot blocking, unbounded session growth, edge nonce replay, stale WAF blocks, and fail-closed degradation. Keeping negative regressions alongside passing specifications confirms that each stated invariant actually catches the failure mode it was written to prevent.

Second, production Rust components emit structured state-transition traces during automated test runs that are checked directly against the TLA+ specifications by `everystate`. Whenever a code change violates a modeled transition or invariant, trace conformance fails in continuous integration rather than allowing silent divergence between the specification and the binary.

For the full catalog of specifications, regression configurations, and CI checks, see [artexpot-ctl CLI and TLA+ Verification Suite](../reference/cli-and-formal-specs.md).
