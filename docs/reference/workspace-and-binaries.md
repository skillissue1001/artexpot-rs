# Workspace Crates, Binaries, Ports, and Environment Variables

This reference lists the Cargo workspace crates, runtime binaries, command-line flags, container services, ports, volumes, and environment variables in `artexpot-rs` v0.3.1 (Rust edition `2024`).

## Workspace Crates

`Cargo.toml` defines seven workspace members:

| Crate | Path | Type | Responsibility |
| --- | --- | --- | --- |
| `artexpot-proto` | `crates/artexpot-proto` | Library | v2 cryptographic handshake (`0x01`), encrypted framing (`0x02`, SHA-256 CTR + HMAC-SHA256), MODP-2048 DH, RSA-3072 PKCS#1 v1.5 signing, `flock`-serialized state store, `read_secret_file`, JSONL log rotation, and `TraceRecorder` |
| `artexpot-shield` | `crates/artexpot-shield` | Library + Binary | HTTP web deception engine, `RouteClassifier`, `DecoyMaze`, `SensorAssets`, `DecoySessionStore`, `BlockCoordinator`, split edge/internal HTTP routers, and S3/Edge HMAC verification |
| `artexpot-s3` | `crates/artexpot-s3` | Library + Binary | Read-only MinIO-persona S3 decoy object store, symlink-rejecting path guard, SigV4/SigV2 access key attribution, and signed S3-to-Shield canary escalation client |
| `artexpot-server` | `crates/artexpot-server` | Library + Binary | HTTP callback sink and authenticated v2 session server |
| `artexpot-listener` | `crates/artexpot-listener` | Library + Binary | Passive TLS 1.2+ probe-capture tarpit, 57-byte HMAC hello verifier, `ReplayCache` (`seen_hellos.log`), and `GuardedTranscript` |
| `artexpot-ctl` | `crates/artexpot-ctl` | Binary | Operator CLI for v2 state management, canary registration, loopback self-tests, and `artexpot-shield` administration |
| `artexpot-regress` | `crates/artexpot-regress` | Library (`publish = false`) | Tests-only crate with property tests, one file per historical bug fix; see [Regression Test Suites](cli-and-formal-specs.md#regression-test-suites) |

## Runtime Binaries and CLI Flags

All five binaries are compiled as multi-stage targets in `Dockerfile` (UID/GID `10001:10001`, Debian `bookworm-slim` runtime base, OCI license label `PolyForm-Noncommercial-1.0.0`).

### `artexpot-server`

| Flag | Environment Variable | Binary Default | Description |
| --- | --- | --- | --- |
| `--listen` | None | `0.0.0.0:18080` | TCP bind address for HTTP callback sink and v2 endpoint |
| `--log` | None | `/state/callbacks.jsonl` | Path to rotated JSONL callback telemetry log |
| `--v2-dir` | None | `/state/c2/v2` | Path to initialized v2 state store directory |
| `--descriptor` | None | `{"mode":"defensive-telemetry","v":2}` | JSON descriptor payload returned on authenticated v2 handshakes |

### `artexpot-shield`

| Flag | Environment Variable | Binary Default | Description |
| --- | --- | --- | --- |
| `--listen` | `ARTEXPOT_SHIELD_LISTEN` | `127.0.0.1:18070` | Edge HTTP bind address (`/internal/shield/check` plus sensor, beacon, and decoy routes when `--internal-listen` is set) |
| `--internal-listen` | `ARTEXPOT_SHIELD_INTERNAL_LISTEN` | None | Optional dedicated internal/admin bind address (`/internal/shield/status`, `/internal/shield/s3-canary-hit`, `/metrics`) |
| `--internal-token-file` | `ARTEXPOT_SHIELD_INTERNAL_TOKEN_FILE` | None | Optional `0o600` regular file containing the constant-time Bearer token for internal status and metrics |
| `--state-dir` | `ARTEXPOT_SHIELD_STATE` | `/var/lib/artexpot-shield` | Compartmented Shield state directory (`shield.json`, `policy.json`, `blocks.json`, `seen_nonces.log`, `s3_bridge_nonces.log`, `shield_events.jsonl`, `.shield.lock`) |
| `--config` | `ARTEXPOT_SHIELD_CONFIG` | `<state_dir>/shield.json` | Explicit path to `shield.json` configuration file |
| `--canary-key-file` | `ARTEXPOT_SHIELD_CANARY_KEY` | `/run/artexpot-canary/s3_canary.key` | Dedicated 32-byte hex-encoded HMAC key for S3 canary minting and S3-to-Shield bridge verification |

### `artexpot-s3`

| Flag | Environment Variable | Binary Default | Description |
| --- | --- | --- | --- |
| `--listen` | None | `127.0.0.1:18090` | TCP bind address for S3 HTTP listener |
| `--root` | None | Required | Read-only root directory of decoy buckets (`./deploy/s3/buckets` in Compose) |
| `--creds-json` | None | Required | JSON map of static decoy access keys (`./deploy/s3/creds.json` in Compose) |
| `--log` | None | `/state/s3_access.jsonl` | Path to rotated JSONL access log (`/var/log/artexpot-s3/s3_access.jsonl` in Compose) |
| `--shield-canary-key-file` | `ARTEXPOT_S3_SHIELD_CANARY_KEY_FILE` | None | Optional read-only path to `s3_canary.key` for stateless `shield_hmac:<tag>` verification |
| `--shield-notify-url` | `ARTEXPOT_S3_SHIELD_NOTIFY_URL` | None | Optional internal `http://` or `https://` URL (IPv4, hostname, or IPv6 literal host) for signed S3 canary hit notifications (`http://artexpot-shield:18071/internal/shield/s3-canary-hit` in Compose) |

`HEAD` replies return an empty body and include `Content-Length` on every reply (objects, listings, and errors). Symlinked bucket directories return `NoSuchBucket`, and XML responses drop characters forbidden in XML 1.0. For the signed bridge payload sent to `--shield-notify-url`, see [S3-to-Shield Bridge HMAC](shield-http-and-config.md#s3-to-shield-bridge-hmac-post-internalshields3-canary-hit).

### `artexpot-listener`

| Flag | Environment Variable | Binary Default | Description |
| --- | --- | --- | --- |
| `--listen` | None | `0.0.0.0:62311` | TCP bind address for passive TLS 1.2+ listener |
| `--conf-dir` | None | `/etc/artexpot-listener` | Config directory (`0o700`) holding `tls/fullchain.pem`, `tls/privkey.pem`, `link.token`, and `auto.list` |
| `--log-dir` | None | `/var/log/artexpot-listener` | Log directory holding `seen_hellos.log` (120-second replay window) and `sessions.jsonl` |
| `--probe-hold-secs` | None | `20` (`30` in `compose.yaml`) | Hold duration in seconds for unauthenticated probe connections |
| `--passive-linger-secs` | None | `30` | Passive linger duration in seconds for authenticated sessions |
| `--max-conns` | None | `512` | Maximum concurrent TLS connections (`DEFAULT_MAX_CONNS`); excess connections are closed at once |

`link.token` is read only when it is a regular, non-symlink file with owner-only `0o600` permissions. Accepted and probe sessions receive an identifier formatted as `<UTC>-<16-hex>` with a 64-bit random suffix.

### `artexpot-ctl`

Global flags are listed in [artexpot-ctl CLI and TLA+ Verification Suite](cli-and-formal-specs.md).

## Docker Compose Services, Ports, and Volumes

`compose.yaml` runs every container with `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `tmpfs: [/tmp:rw,noexec,nosuid,size=16m]`, and bridge network `artexpot-net`.

| Service | Container Ports | Default Host Binding | Mounted Volumes | Healthcheck |
| --- | --- | --- | --- | --- |
| `artexpot-init` | None | None | `artexpot-state:/state` | One-shot (`/usr/local/bin/init-state.sh`) |
| `artexpot-server` | `18080/tcp` | `127.0.0.1:18080` | `artexpot-state:/state` | Kernel TCP listen check on `:46A0` |
| `artexpot-shield-init` | None | None | `artexpot-shield-state:/var/lib/artexpot-shield`, `artexpot-shield-canary:/run/artexpot-canary` | One-shot (`artexpot-ctl shield init`) |
| `artexpot-shield` | `18070/tcp`, `18071/tcp` | `127.0.0.1:18070` (`18071` internal only) | `artexpot-shield-state:/var/lib/artexpot-shield`, `artexpot-shield-canary:/run/artexpot-canary` | Kernel TCP listen check on `:4696` and `:4697` |
| `artexpot-s3` | `18090/tcp` | `127.0.0.1:18090` | `./deploy/s3:/decoy:ro`, `artexpot-s3-logs:/var/log/artexpot-s3`, `artexpot-shield-canary:/run/artexpot-canary:ro` | Kernel TCP listen check on `:46AA` |
| `artexpot-listener` | `62311/tcp` | `127.0.0.1:62311` | `artexpot-listener-conf:/etc/artexpot-listener`, `artexpot-listener-logs:/var/log/artexpot-listener` | Kernel TCP listen check on `:F367` |
| `artexpot-ctl` (`operator` profile) | None | None | `artexpot-state`, `artexpot-shield-state`, `artexpot-shield-canary` | On-demand CLI container |

## Environment Variables (`.env.example` and Process Overrides)

| Variable | Default | Scope | Description |
| --- | --- | --- | --- |
| `ARTEXPOT_BIND_IP` | `127.0.0.1` | `compose.yaml` | Host bind IP for published container ports |
| `ARTEXPOT_SERVER_PORT` | `18080` | `compose.yaml` | Host port mapped to `artexpot-server:18080` |
| `ARTEXPOT_S3_PORT` | `18090` | `compose.yaml` | Host port mapped to `artexpot-s3:18090` |
| `ARTEXPOT_LISTENER_PORT` | `62311` | `compose.yaml` | Host port mapped to `artexpot-listener:62311` |
| `ARTEXPOT_SHIELD_PORT` | `18070` | `compose.yaml` | Host port mapped to `artexpot-shield:18070` |
| `ARTEXPOT_V2_PATH` | `/v2/telemetry` | `artexpot-init` | HTTP path registered for v2 protocol frames |
| `ARTEXPOT_V2_LIFE` | `3600` | `artexpot-init` | v2 server DH key lifetime in seconds |
| `ARTEXPOT_INIT_CANARY` | Unset | `artexpot-init` | Optional lab canary pre-registered during stack init |
| `ARTEXPOT_PROBE_HOLD_SECS` | `30` | `artexpot-listener` | Compose override for unauthenticated TLS probe hold duration |
| `ARTEXPOT_PASSIVE_LINGER_SECS` | `30` | `artexpot-listener` | Compose override for authenticated session linger duration |
| `ARTEXPOT_SHIELD_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128,172.16.0.0/12` | `artexpot-shield` | Comma-separated CIDRs permitted to supply forwarding and `X-Shield-*` headers |
| `ARTEXPOT_SHIELD_INTERNAL_TOKEN` | Unset | `artexpot-shield` | Optional Bearer token for `/internal/shield/status` and `/metrics` |
| `ARTEXPOT_SHIELD_INTERNAL_TOKEN_FILE` | Unset | `artexpot-shield` | Optional `0o600` file path for internal admin Bearer token (takes precedence over env token) |
| `ARTEXPOT_SHIELD_REQUIRE_EDGE_AUTH` | Unset | `artexpot-shield` | Process override (`true`/`1`/`false`/`0`) for `require_edge_auth` |
| `ARTEXPOT_SHIELD_EDGE_SECRET_FILE` | Unset | `artexpot-shield` | Highest-precedence `0o600` file path for Edge HMAC secret |
| `ARTEXPOT_SHIELD_EDGE_SECRET` | Unset | `artexpot-shield` | Environment fallback for Edge HMAC secret |
| `ARTEXPOT_SHIELD_WEBHOOK_SECRET_FILE` | Unset | `artexpot-shield` | Highest-precedence `0o600` file path for webhook block sink secret |
| `ARTEXPOT_SHIELD_WEBHOOK_SECRET` | Unset | `artexpot-shield` | Environment fallback for webhook block sink secret |
| `ARTEXPOT_S3_SHIELD_NOTIFY_URL` | `http://artexpot-shield:18071/internal/shield/s3-canary-hit` | `artexpot-s3` | Internal URL for signed S3-to-Shield canary escalation POSTs |
| `ARTEXPOT_MAX_LOG_BYTES` | `10485760` | All services | Maximum bytes per JSONL log file before atomic rotation to `<file>.1` |
