import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEPLOY_DIR =
  process.env.ARTEXPOT_SHIELD_DEPLOY_DIR ||
  path.dirname(fileURLToPath(import.meta.url));

async function loadWorker() {
  const url = pathToFileURL(path.join(DEPLOY_DIR, "cloudflare-worker.mjs")).href;
  return import(url);
}

function readConf(name) {
  return fs.readFileSync(path.join(DEPLOY_DIR, name), "utf8");
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

function randHex(rng, bytes) {
  let out = "";
  for (let i = 0; i < bytes; i++) {
    out += Math.floor(rng() * 256)
      .toString(16)
      .padStart(2, "0");
  }
  return out;
}

const DECOY_PATHS = [
  "/.env",
  "/.env.local",
  "/.env.production",
  "/.git/config",
  "/.aws/credentials",
  "/backup.sql",
  "/wp-config.php",
  "/phpinfo.php",
];

// Bug 6603650-worker-spoofed-verified-bot:
// Client-supplied x-shield-verified-bot: 1 MUST NEVER bypass Shield without Cloudflare runtime metadata.
test("prop_6603650_worker_ignores_spoofed_verified_bot_header", async () => {
  const { isVerifiedBot, classifyEdgeRoute, loadConfig, handleRequest } = await loadWorker();
  const cfg = loadConfig({ SHIELD_ORIGIN: "https://shield.internal" });
  const rng = mulberry32(0x66036501);

  for (let i = 0; i < 40; i++) {
    const decoyPath = pick(rng, DECOY_PATHS);
    const ip = `198.51.100.${1 + (i % 250)}`;
    const req = new Request(`https://example.com${decoyPath}`, {
      method: pick(rng, ["GET", "HEAD"]),
      headers: {
        "x-shield-verified-bot": "1",
        "cf-connecting-ip": ip,
        "user-agent": `BotSpoof/${randHex(rng, 4)}`,
      },
    });

    assert.equal(
      isVerifiedBot(req),
      false,
      `iter ${i}: spoofed x-shield-verified-bot header must never classify as verified bot`
    );
    const route = classifyEdgeRoute(req, cfg);
    assert.equal(
      route.kind,
      "shield_decoy",
      `iter ${i}: decoy path ${decoyPath} with spoofed header must route to shield_decoy, got ${route.kind} (${route.reason})`
    );

    let forwardedTarget = null;
    const resp = await handleRequest(
      req,
      { SHIELD_ORIGIN: "https://shield.internal" },
      async (input) => {
        forwardedTarget = typeof input === "string" ? input : input.url;
        return new Response("DECOY=1\n", {
          status: 200,
          headers: { "x-shield-decision": "serve-decoy" },
        });
      }
    );
    assert.equal(resp.status, 200);
    assert.ok(
      String(forwardedTarget).startsWith("https://shield.internal/"),
      `iter ${i}: request must go to shield origin, got ${forwardedTarget}`
    );
  }
});

// Bug 6603650-worker-decoy-5xx-timeout-failopen:
// Shield 5xx or network error/timeout on decoy/sensor/beacon MUST degrade to 404 (noindex, nofollow),
// NEVER fail open to the real origin.
test("prop_6603650_worker_degrades_decoy_5xx_and_timeout_to_404", async () => {
  const { handleRequest } = await loadWorker();
  const rng = mulberry32(0x66036502);
  const shieldPaths = [
    ...DECOY_PATHS,
    "/__shield/watch.js",
    "/__shield/watch.js.map",
    "/__shield/j/step1",
  ];
  const errStatuses = [500, 502, 503, 504, 520, 522, 524];

  for (let i = 0; i < 40; i++) {
    const p = pick(rng, shieldPaths);
    const simulateThrow = i % 2 === 1;
    const errStatus = pick(rng, errStatuses);
    let originCalled = false;

    const req = new Request(`https://example.com${p}`, {
      method: "GET",
      headers: { "cf-connecting-ip": `203.0.113.${1 + (i % 250)}` },
    });

    const resp = await handleRequest(
      req,
      { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "150" },
      async (input) => {
        const url = typeof input === "string" ? input : input.url;
        if (url.startsWith("https://shield.internal")) {
          if (simulateThrow) {
            throw new Error("simulated timeout / network failure");
          }
          return new Response("Upstream Error", { status: errStatus });
        }
        originCalled = true;
        return new Response("REAL_SECRET_ORIGIN", { status: 200 });
      }
    );

    assert.equal(
      originCalled,
      false,
      `iter ${i} (${p}): origin MUST NEVER be called when Shield fails (${simulateThrow ? "throw" : errStatus})`
    );
    assert.equal(
      resp.status,
      404,
      `iter ${i} (${p}): expected degrade 404, got ${resp.status}`
    );
    assert.match(
      resp.headers.get("x-robots-tag") || "",
      /noindex/i,
      `iter ${i} (${p}): degraded 404 must set X-Robots-Tag: noindex, nofollow`
    );
  }
});

// Bug 6603650-edge-conf-strip-and-degrade:
// nginx.conf and caddy.conf must strip X-Shield-Verified-Bot, X-Shield-Original-Uri, X-Real-IP
// in every Shield proxy block, and nginx.conf must degrade decoy/sensor 5xx to 404 (not @origin_fail_open).
test("prop_6603650_edge_confs_strip_spoofable_headers_and_degrade_nginx", () => {
  const nginx = readConf("nginx.conf");
  const caddy = readConf("caddy.conf");

  assert.doesNotMatch(
    nginx,
    /error_page\s+500\s+502\s+503\s+504\s*=\s*@origin_fail_open/,
    "nginx.conf must degrade decoy/sensor 5xx to 404, not @origin_fail_open"
  );
  assert.match(
    nginx,
    /return\s+404\b/,
    "nginx.conf must define a 404 degrade fallback for Shield errors"
  );

  // Check every nginx location block that proxies to artexpot_shield
  const nginxBlocks = nginx.split(/location\s+/).slice(1).filter((b) => b.includes("artexpot_shield"));
  assert.ok(nginxBlocks.length >= 3, `expected >=3 nginx Shield blocks, got ${nginxBlocks.length}`);
  for (const hdr of ["X-Shield-Verified-Bot", "X-Shield-Original-Uri", "X-Real-IP"]) {
    for (let i = 0; i < nginxBlocks.length; i++) {
      assert.match(
        nginxBlocks[i],
        new RegExp(`proxy_set_header\\s+${hdr}\\s+""`, "i"),
        `nginx Shield block #${i} must strip ${hdr}`
      );
    }
  }

  // Check every caddy reverse_proxy block targeting Shield (:18070)
  const caddyBlocks = caddy.split(/reverse_proxy\s+/).slice(1).filter((b) => b.includes("18070"));
  assert.ok(caddyBlocks.length >= 2, `expected >=2 caddy Shield blocks, got ${caddyBlocks.length}`);
  for (const hdr of ["X-Shield-Verified-Bot", "X-Shield-Original-Uri", "X-Real-IP"]) {
    for (let i = 0; i < caddyBlocks.length; i++) {
      assert.match(
        caddyBlocks[i],
        new RegExp(`header_up\\s+-${hdr}\\b`, "i"),
        `caddy Shield block #${i} must strip ${hdr}`
      );
    }
  }
});

// Bug c4510c0-worker-xff-empty-fallback:
// Whitespace or leading-comma x-forwarded-for (without cf-connecting-ip) must fall back to "0.0.0.0",
// never forwarding an empty x-forwarded-for string.
test("prop_c4510c0_worker_xff_empty_leading_comma_falls_back", async () => {
  const { handleRequest } = await loadWorker();
  const rng = mulberry32(0xc4510c01);
  const badXffs = [
    ", 198.51.100.1",
    " , 203.0.113.5",
    ",",
    "   ,  10.0.0.1",
    ", , 192.0.2.9",
  ];

  for (let i = 0; i < 30; i++) {
    const decoy = pick(rng, DECOY_PATHS);
    const xff = pick(rng, badXffs);
    let forwardedXff = null;
    const req = new Request(`https://example.com${decoy}`, {
      method: "GET",
      headers: { "x-forwarded-for": xff },
    });

    await handleRequest(
      req,
      { SHIELD_ORIGIN: "https://shield.internal" },
      async (_url, init) => {
        forwardedXff = new Headers(init.headers).get("x-forwarded-for");
        return new Response("DECOY=1\n", {
          status: 200,
          headers: { "x-shield-decision": "serve-decoy" },
        });
      }
    );

    assert.equal(
      forwardedXff,
      "0.0.0.0",
      `iter ${i} (xff=${JSON.stringify(xff)}): forwarded x-forwarded-for must fall back to 0.0.0.0, got ${JSON.stringify(forwardedXff)}`
    );
  }
});

// Bug 7fed540-caddy-degrade-404-parity:
// caddy.conf must define handle_errors degrade-404 parity (X-Robots-Tag + X-Shield-Decision: degrade-404),
// and nginx.conf degrade handler must emit X-Shield-Decision: degrade-404.
test("prop_7fed540_edge_confs_caddy_degrade_404_and_header_parity", () => {
  const nginx = readConf("nginx.conf");
  const caddy = readConf("caddy.conf");

  assert.match(
    caddy,
    /handle_errors\s*\{/,
    "caddy.conf must include handle_errors block for Shield 5xx degrade-404 parity"
  );
  assert.match(
    caddy,
    /X-Shield-Decision\s+"degrade-404"/,
    "caddy.conf handle_errors must emit X-Shield-Decision degrade-404"
  );
  assert.match(
    caddy,
    /X-Robots-Tag\s+"noindex,\s*nofollow"/,
    "caddy.conf handle_errors must emit X-Robots-Tag noindex, nofollow"
  );
  assert.match(
    nginx,
    /add_header\s+X-Shield-Decision\s+"degrade-404"/,
    "nginx.conf @shield_degrade_404 must emit X-Shield-Decision degrade-404"
  );
});

// Bug aeb02cd-edge-conf-canonical-headers:
// Every Shield proxy block in nginx.conf and caddy.conf must strip the exact canonical headers
// checked by artexpot-shield (X-Shield-Edge-Ts, X-Shield-Nonce, X-Shield-Edge-Sig,
// X-Shield-S3-Timestamp, X-Shield-S3-Signature), not wrong names like X-Shield-Timestamp.
test("prop_aeb02cd_edge_confs_strip_canonical_shield_auth_headers", () => {
  const nginx = readConf("nginx.conf");
  const caddy = readConf("caddy.conf");

  const canonicalHeaders = [
    "X-Shield-Edge-Ts",
    "X-Shield-Nonce",
    "X-Shield-Edge-Sig",
    "X-Shield-S3-Timestamp",
    "X-Shield-S3-Signature",
  ];

  const nginxBlocks = nginx.split(/location\s+/).slice(1).filter((b) => b.includes("artexpot_shield"));
  assert.ok(nginxBlocks.length >= 3, `expected >=3 nginx Shield blocks, got ${nginxBlocks.length}`);
  for (const hdr of canonicalHeaders) {
    for (let i = 0; i < nginxBlocks.length; i++) {
      assert.match(
        nginxBlocks[i],
        new RegExp(`proxy_set_header\\s+${hdr}\\s+""`, "i"),
        `nginx Shield block #${i} must strip canonical header ${hdr}`
      );
    }
  }

  const caddyBlocks = caddy.split(/reverse_proxy\s+/).slice(1).filter((b) => b.includes("18070"));
  assert.ok(caddyBlocks.length >= 2, `expected >=2 caddy Shield blocks, got ${caddyBlocks.length}`);
  for (const hdr of canonicalHeaders) {
    for (let i = 0; i < caddyBlocks.length; i++) {
      assert.match(
        caddyBlocks[i],
        new RegExp(`header_up\\s+-${hdr}\\b`, "i"),
        `caddy Shield block #${i} must strip canonical header ${hdr}`
      );
    }
  }
});
