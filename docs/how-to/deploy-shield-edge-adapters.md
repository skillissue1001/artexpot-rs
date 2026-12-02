# Deploy artexpot-shield Behind Nginx, Caddy, or Cloudflare Workers

Use this guide to route decoy probe paths, Watch sensor assets, and optional `ext_authz` block checks through `artexpot-shield` while keeping real origin traffic fast and isolated.

![Shield Trust Boundary](../walkthrough/cards/shield-trust-boundary.png)

## Prerequisites

- A running `artexpot-shield` instance bound with split listeners (`--listen` for edge `:18070`, `--internal-listen` for internal `:18071`). Never publish port `18071` to untrusted networks.
- An origin application (the examples below assume `127.0.0.1:8080`).
- Operator access to `shield.json` or `ARTEXPOT_SHIELD_*` environment variables.

## 1. Configure trusted_proxies on artexpot-shield

`artexpot-shield` only trusts `X-Forwarded-For`, `X-Shield-Verified-Bot`, and `X-Shield-Original-Uri` when the direct TCP peer IP matches a CIDR in `trusted_proxies`.

Set `trusted_proxies` in `shield.json` or override it at process start with `ARTEXPOT_SHIELD_TRUSTED_PROXIES`:

```sh
ARTEXPOT_SHIELD_TRUSTED_PROXIES="127.0.0.1/32,::1/128,172.16.0.0/12"
```

Keep `trusted_proxies` scoped strictly to the IP or subnet of your Nginx, Caddy, or tunnel ingress host. When the direct TCP peer is in `trusted_proxies`, `artexpot-shield` walks `X-Forwarded-For` right-to-left, skipping addresses in `trusted_proxies`, and selects the first untrusted valid IP as the client source (falling back to the last trusted entry, `X-Real-IP`, or the peer IP). IPv4-mapped IPv6 addresses (such as `::ffff:127.0.0.1`) on the peer socket or forwarded headers are normalized to IPv4 before matching `trusted_proxies`. Direct requests from peers outside `trusted_proxies` have client-supplied forwarding and `X-Shield-*` headers ignored.

## 2. Choose and Configure Your Edge Adapter

Every reference adapter in `deploy/shield/` enforces the same routing boundaries:

- Always exempt `/.well-known/*` and `/robots.txt` directly to origin.
- Route only `POST /__shield/beacon`, `GET`/`HEAD` sensor assets (`/__shield/watch.js`, `/__shield/watch.js.map`), `GET`/`HEAD` journey leads (`/__shield/j/*`), and `GET`/`HEAD` decoy probe paths to `artexpot-shield`.
- Strip `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, `X-Real-IP`, and all spoofable `X-Shield-*` headers before proxying to `artexpot-shield`.
- Apply short `200ms` to `250ms` timeouts: optional `/internal/shield/check` subrequests fail open (`200`) to origin, while Shield decoy/sensor/beacon routes degrade to a plain `404` with `X-Robots-Tag: noindex, nofollow` and `X-Shield-Decision: degrade-404`.

### Option A: Nginx (`deploy/shield/nginx.conf`)

1. Copy `deploy/shield/nginx.conf` into your Nginx site configuration directory and replace `server_name example.com`, `real_origin` (`127.0.0.1:8080`), and `artexpot_shield` (`127.0.0.1:18070`) with your upstream addresses.
2. Verify that every `location` block proxying to `artexpot_shield` clears `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, `X-Real-IP`, and `X-Shield-*` headers, sets `proxy_set_header X-Forwarded-For $remote_addr;`, routes only `POST` on `/__shield/beacon` and only `GET`/`HEAD` on sensor, map, journey, and decoy routes to `artexpot_shield`, and passes other HTTP methods to `real_origin`.
3. Keep `error_page 500 502 503 504 = @shield_degrade_404;` on `/__shield/` and exact decoy routes so a Shield outage cannot leak `/.env` to `real_origin`.
4. To enforce short-TTL Shield blocks across all origin routes, uncomment `auth_request /_shield_authz;` inside `location /`. That subrequest uses `error_page 500 502 503 504 =200 @authz_fail_open;` so origin traffic continues uninterrupted if Shield times out.
5. Validate and reload Nginx:

```sh
nginx -t && nginx -s reload
```

### Option B: Caddy v2 (`deploy/shield/caddy.conf`)

1. Adapt `deploy/shield/caddy.conf` for your site hostname, origin port (`127.0.0.1:8080`), and Shield edge port (`127.0.0.1:18070`).
2. Keep the `@exempt` matcher (`/.well-known/*`, `/robots.txt`) ahead of `@shield_sensor` and `@shield_decoys`.
3. Keep `header_up -Cookie`, `-Authorization`, `-Proxy-Authorization`, `-X-API-Key`, `-X-Auth-Token`, `-X-Shield-*`, `-X-Real-IP`, and `header_up X-Forwarded-For {remote_host}` on the Shield reverse-proxy blocks (`@shield_beacon` matching `POST`, `@shield_sensor` and `@shield_decoys` matching `GET HEAD`, with other methods falling through to the origin `handle`), together with `dial_timeout 200ms` and `response_header_timeout 250ms`.
4. Keep the `handle_errors` block matching status codes `500, 502, 503, 504` on `/__shield/*` and decoy probe paths so unreachable Shield errors degrade to `404` with `X-Shield-Decision: degrade-404`.
5. Validate and reload Caddy:

```sh
caddy validate --config /etc/caddy/Caddyfile && caddy reload --config /etc/caddy/Caddyfile
```

### Option C: Cloudflare Worker (`deploy/shield/cloudflare-worker.mjs`)

1. Copy `deploy/shield/wrangler.example.toml` to `wrangler.toml`. Keep `workers_dev = false` and `preview_urls = false` so no unrouted public `*.workers.dev` endpoint is exposed.
2. Set `SHIELD_ORIGIN` in `[vars]` to your private or tunnelled `artexpot-shield` edge URL, keep `SHIELD_TIMEOUT_MS = "250"`, and set `SHIELD_PRECHECK_BLOCK = "true"` only when you want fail-open prechecks against `/internal/shield/check` on public routes.
3. Add your explicit `routes = [ { pattern = "example.com/*", zone_name = "example.com" } ]` binding.
4. Optionally customize route matching with `SHIELD_ROUTES_JSON` (matching `probeMode`, `probePaths`, `journeyPrefix`, `sensorPath`, `sensorMapPath`, and `beaconPath`). `loadConfig` rejects `/`, `/.well-known`, `/.well-known/*`, `/robots.txt`, `/robots.txt/*`, and `/internal*` for `journeyPrefix`, `sensorPath`, `sensorMapPath`, and `beaconPath` (falling back to defaults), and filters `/`, `/.well-known`, `/.well-known/*`, and `/robots.txt` from `probePaths`.
5. Keep `canonicalizePath` aligned with Rust `RouteClassifier`: paths with encoded dots (`%2e`), encoded separators (`%2f`, `%5c`), `%00`, backslashes, or control bytes return `null` and pass to origin unchanged. `POST /__shield/beacon` reads request bodies up to `4096` bytes (`4 KiB`), and if Shield returns `x-shield-decision: pass-real` on a decoy, sensor, or beacon route, the Worker returns `404` (`X-Shield-Decision: degrade-404`, `X-Robots-Tag: noindex, nofollow`) instead of forwarding to origin.
6. Run the adapter unit test suite locally before deploying (see [Regression Test Suites](../reference/cli-and-formal-specs.md#regression-test-suites) for the edge-adapter regression suite):

```sh
node --test deploy/shield/cloudflare-worker.test.mjs
```

7. Deploy with Wrangler (`wrangler deploy`).

## 3. Enable Optional Edge HMAC Authentication

When your edge adapter connects over a tunnel or shared private network (especially Cloudflare Workers), enable cryptographic edge authentication so untrusted peers cannot forge requests to `:18070`.

1. Generate a high-entropy shared secret into a `0o600` non-symlink file readable only by UID `10001`:

```sh
umask 077
openssl rand -hex 32 > /var/lib/artexpot-shield/edge.secret
chmod 0600 /var/lib/artexpot-shield/edge.secret
```

2. Configure `artexpot-shield` to require signed edge requests by setting `require_edge_auth` and `edge_secret_file` in `shield.json`:

```json
{
  "require_edge_auth": true,
  "edge_secret_file": "/var/lib/artexpot-shield/edge.secret"
}
```

Alternatively, pass `ARTEXPOT_SHIELD_REQUIRE_EDGE_AUTH=true` and `ARTEXPOT_SHIELD_EDGE_SECRET_FILE=/var/lib/artexpot-shield/edge.secret` in the environment.

3. For Cloudflare Workers, upload the identical secret via Wrangler (never commit it in `wrangler.toml`):

```sh
wrangler secret put SHIELD_EDGE_SECRET
```

When `SHIELD_EDGE_SECRET` is set, `cloudflare-worker.mjs` automatically attaches `X-Shield-Edge-Ts`, `X-Shield-Nonce` (16 random hex-encoded bytes), and `X-Shield-Edge-Sig` (`sha256=<hex>` over `{ts}.{nonce}.{METHOD}.{path}.{client_ip}.{verified_bot_0_or_1}`). `artexpot-shield` enforces a 60-second clock skew window and persists each nonce in `seen_nonces.log` under `flock` to reject replays.

## 4. Verify Degradation and Header Stripping

1. Send a request to a real origin route with `artexpot-shield` stopped and confirm origin returns `200` (fail-open on `/_shield_authz` / `SHIELD_PRECHECK_BLOCK`).
2. Send `GET /.env` while `artexpot-shield` is stopped and confirm the edge returns `404` with `X-Shield-Decision: degrade-404` and `X-Robots-Tag: noindex, nofollow`.
3. Restart `artexpot-shield` and verify a spoofed `X-Shield-Verified-Bot: 1` header from an external client is stripped by the edge adapter rather than bypassing Shield classification.
4. Check `/metrics` on `:18071` and confirm `artexpot_shield_edge_auth_rejected_total` stays at `0` during normal edge traffic.
