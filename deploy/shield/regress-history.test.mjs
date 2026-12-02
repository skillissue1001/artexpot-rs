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
function extractBraceBlock(text, openBraceIdx) {
  let depth = 0;
  for (let i = openBraceIdx; i < text.length; i++) {
    if (text[i] === "{") depth++;
    else if (text[i] === "}") {
      depth--;
      if (depth === 0) return { body: text.slice(openBraceIdx + 1, i), end: i };
    }
  }
  throw new Error("unclosed brace block");
}

function parseNginxLocations(nginxText) {
  const locations = [];
  const re = /\blocation\s+([^{]+)\{/g;
  let m;
  while ((m = re.exec(nginxText)) !== null) {
    const { body, end } = extractBraceBlock(nginxText, re.lastIndex - 1);
    locations.push({ header: m[1].trim(), body });
    re.lastIndex = end + 1;
  }
  return locations;
}

function parseCaddyNamedMatchers(blockText) {
  const matchers = new Map();
  const re = /^\s*(@[A-Za-z0-9_]+)\s*\{/gm;
  let m;
  while ((m = re.exec(blockText)) !== null) {
    const { body, end } = extractBraceBlock(blockText, re.lastIndex - 1);
    matchers.set(m[1], body);
    re.lastIndex = end + 1;
  }
  return matchers;
}

function parseCaddyHandles(blockText) {
  const handles = [];
  const re = /\bhandle\s+(@[A-Za-z0-9_]+)\s*\{/g;
  let m;
  while ((m = re.exec(blockText)) !== null) {
    const { body, end } = extractBraceBlock(blockText, re.lastIndex - 1);
    handles.push({ matcher: m[1], body });
    re.lastIndex = end + 1;
  }
  return handles;
}

function parseCaddyShieldReverseProxies(caddyText) {
  const proxies = [];
  const re = /\breverse_proxy\s+([^{;\n]+)\{/g;
  let m;
  while ((m = re.exec(caddyText)) !== null) {
    const { body, end } = extractBraceBlock(caddyText, re.lastIndex - 1);
    if (m[1].includes("18070")) {
      proxies.push({ upstream: m[1].trim(), body });
    }
    re.lastIndex = end + 1;
  }
  return proxies;
}

function caddyMatcherMatches(matcherBody, method, testPath) {
  const methodLine = matcherBody.match(/^\s*method\s+(.+)$/m);
  if (methodLine) {
    const allowed = methodLine[1].trim().split(/\s+/);
    if (!allowed.includes(method)) return false;
  }
  const regexpMatches = [...matcherBody.matchAll(/^\s*path_regexp\s+(?:[A-Za-z0-9_]+\s+)?(\S+)$/gm)];
  if (regexpMatches.length > 0) {
    for (const rm of regexpMatches) {
      const pattern = rm[1];
      const ci = pattern.startsWith("(?i)");
      const re = new RegExp(ci ? pattern.slice(4) : pattern, ci ? "i" : "");
      if (!re.test(testPath)) return false;
    }
    return true;
  }
  const pathLine = matcherBody.match(/^\s*path\s+(.+)$/m);
  if (pathLine) {
    const patterns = pathLine[1].trim().split(/\s+/);
    const lower = testPath.toLowerCase();
    const hit = patterns.some((p) => {
      const lp = p.toLowerCase();
      return lp.endsWith("*") ? lower.startsWith(lp.slice(0, -1)) : lower === lp;
    });
    if (!hit) return false;
    const notPathLine = matcherBody.match(/^\s*not\s+path\s+(.+)$/m);
    if (notPathLine) {
      const excluded = notPathLine[1].trim().split(/\s+/);
      if (excluded.some((p) => lower === p.toLowerCase())) return false;
    }
    return true;
  }
  return false;
}

test("prop_6603650_worker_degrades_decoy_5xx_and_timeout_to_404", async () => {
  const { handleRequest } = await loadWorker();
  const rng = mulberry32(0x66036502);
  const shieldTargets = [
    ...DECOY_PATHS.map((path) => ({ method: "GET", path })),
    { method: "GET", path: "/__shield/watch.js" },
    { method: "GET", path: "/__shield/watch.js.map" },
    { method: "GET", path: "/__shield/j/step1" },
    { method: "POST", path: "/__shield/beacon", body: '{"event":"probe"}' },
  ];
  const errStatuses = [500, 502, 503, 504, 520, 522, 524];
  const cases = [
    { target: { method: "POST", path: "/__shield/beacon", body: '{"event":"probe"}' }, simulateThrow: false, errStatus: 503 },
    { target: { method: "POST", path: "/__shield/beacon", body: '{"event":"probe"}' }, simulateThrow: true, errStatus: 503 },
  ];
  for (let i = 0; i < 40; i++) {
    cases.push({ target: pick(rng, shieldTargets), simulateThrow: i % 2 === 1, errStatus: pick(rng, errStatuses) });
  }

  for (let i = 0; i < cases.length; i++) {
    const { target, simulateThrow, errStatus } = cases[i];
    let originCalled = false;

    const init = {
      method: target.method,
      headers: { "cf-connecting-ip": `203.0.113.${1 + (i % 250)}` },
    };
    if (target.body !== undefined) {
      init.body = target.body;
      init.headers["content-type"] = "application/json";
    }
    const req = new Request(`https://example.com${target.path}`, init);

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
      `iter ${i} (${target.method} ${target.path}): origin MUST NEVER be called when Shield fails (${simulateThrow ? "throw" : errStatus})`
    );
    assert.equal(
      resp.status,
      404,
      `iter ${i} (${target.method} ${target.path}): expected degrade 404, got ${resp.status}`
    );
    assert.match(
      resp.headers.get("x-robots-tag") || "",
      /noindex/i,
      `iter ${i} (${target.method} ${target.path}): degraded 404 must set X-Robots-Tag: noindex, nofollow`
    );
  }
});

// Bug 6603650-edge-conf-strip-and-degrade:
// nginx.conf and caddy.conf must strip X-Shield-Verified-Bot, X-Shield-Original-Uri, X-Real-IP
// in every Shield proxy block, and every nginx decoy/sensor/beacon block must degrade 5xx to a
// named location that returns 404 (never failing open to real_origin).
test("prop_6603650_edge_confs_strip_spoofable_headers_and_degrade_nginx", () => {
  const nginx = readConf("nginx.conf");
  const caddy = readConf("caddy.conf");

  const locations = parseNginxLocations(nginx);
  const namedLocations = new Map(
    locations.filter((l) => l.header.startsWith("@")).map((l) => [l.header, l.body])
  );
  const shieldLocations = locations.filter((l) => /proxy_pass\s+http:\/\/artexpot_shield\b/.test(l.body));
  assert.ok(shieldLocations.length >= 3, `expected >=3 nginx Shield locations, got ${shieldLocations.length}`);

  for (const loc of shieldLocations) {
    for (const hdr of ["X-Shield-Verified-Bot", "X-Shield-Original-Uri", "X-Real-IP"]) {
      assert.match(
        loc.body,
        new RegExp(`proxy_set_header\\s+${hdr}\\s+""`, "i"),
        `nginx Shield location (${loc.header}) must strip ${hdr}`
      );
    }
    if (loc.header === "= /_shield_authz") continue;
    assert.match(
      loc.body,
      /proxy_intercept_errors\s+on\s*;/,
      `nginx Shield location (${loc.header}) must enable proxy_intercept_errors`
    );
    const ep = loc.body.match(/error_page\s+500\s+502\s+503\s+504\s*=\s*(@[A-Za-z0-9_]+)\s*;/);
    assert.ok(ep, `nginx Shield location (${loc.header}) must map 500-504 to a named degrade location`);
    const targetName = ep[1];
    const targetBody = namedLocations.get(targetName);
    assert.ok(targetBody, `nginx degrade target ${targetName} referenced by (${loc.header}) must exist`);
    assert.doesNotMatch(
      targetBody,
      /\bproxy_pass\b/,
      `nginx degrade target ${targetName} must NEVER proxy_pass to origin`
    );
    assert.match(
      targetBody,
      /\breturn\s+404\b/,
      `nginx degrade target ${targetName} must return 404`
    );
    assert.match(
      targetBody,
      /add_header\s+X-Robots-Tag\s+"noindex,\s*nofollow"\s+always\s*;/i,
      `nginx degrade target ${targetName} must set X-Robots-Tag noindex, nofollow`
    );
  }

  // Check every caddy reverse_proxy block targeting Shield (:18070)
  const caddyBlocks = parseCaddyShieldReverseProxies(caddy);
  assert.ok(caddyBlocks.length >= 2, `expected >=2 caddy Shield blocks, got ${caddyBlocks.length}`);
  for (const hdr of ["X-Shield-Verified-Bot", "X-Shield-Original-Uri", "X-Real-IP"]) {
    for (let i = 0; i < caddyBlocks.length; i++) {
      assert.match(
        caddyBlocks[i].body,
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

  const heMatch = caddy.match(/\bhandle_errors\s*\{/);
  assert.ok(heMatch, "caddy.conf must include handle_errors block for Shield 5xx degrade-404 parity");
  const { body: heBody } = extractBraceBlock(caddy, heMatch.index + heMatch[0].length - 1);
  const heMatchers = parseCaddyNamedMatchers(heBody);
  const heHandles = parseCaddyHandles(heBody);

  const requiredRoutes = [
    ...DECOY_PATHS.map((p) => ["GET", p]),
    ["GET", "/__shield/watch.js"],
    ["GET", "/__shield/watch.js.map"],
    ["GET", "/__shield/j/abc"],
    ["POST", "/__shield/beacon"],
  ];
  for (const [method, routePath] of requiredRoutes) {
    const matchedHandle = heHandles.find((h) => {
      const mb = heMatchers.get(h.matcher);
      return mb && /500/.test(mb) && /502/.test(mb) && /503/.test(mb) && /504/.test(mb) && caddyMatcherMatches(mb, method, routePath);
    });
    assert.ok(
      matchedHandle,
      `caddy.conf handle_errors must cover ${method} ${routePath} on 500/502/503/504`
    );
    assert.doesNotMatch(matchedHandle.body, /\breverse_proxy\b/, `handle_errors ${matchedHandle.matcher} must never reverse_proxy`);
    assert.match(matchedHandle.body, /X-Shield-Decision\s+"degrade-404"/, `handle_errors ${matchedHandle.matcher} must emit degrade-404`);
    assert.match(matchedHandle.body, /X-Robots-Tag\s+"noindex,\s*nofollow"/, `handle_errors ${matchedHandle.matcher} must emit noindex, nofollow`);
    assert.match(matchedHandle.body, /\brespond\b[^\n]*\b404\b/, `handle_errors ${matchedHandle.matcher} must respond 404`);
  }

  assert.match(
    nginx,
    /add_header\s+X-Shield-Decision\s+"degrade-404"/,
    "nginx.conf @shield_degrade_404 must emit X-Shield-Decision degrade-404"
  );
});

// Head-only (NEON-7, not a history row): every Caddy Shield reverse_proxy degrades a live upstream 5xx to 404.
test("caddy_shield_proxies_degrade_upstream_5xx_status_to_404", () => {
  const caddy = readConf("caddy.conf");
  // Every Caddy Shield reverse_proxy must also degrade live upstream 5xx via handle_response.
  const caddyProxies = parseCaddyShieldReverseProxies(caddy);
  assert.ok(caddyProxies.length >= 3, `expected >=3 caddy Shield reverse_proxy blocks, got ${caddyProxies.length}`);
  for (let i = 0; i < caddyProxies.length; i++) {
    const p = caddyProxies[i].body;
    const pMatchers = parseCaddyNamedMatchers(p);
    const hrRe = /\bhandle_response\s+(@[A-Za-z0-9_]+)\s*\{/g;
    let found5xx = false;
    let m;
    while ((m = hrRe.exec(p)) !== null) {
      const { body: hrBody, end } = extractBraceBlock(p, hrRe.lastIndex - 1);
      hrRe.lastIndex = end + 1;
      const mb = pMatchers.get(m[1]) || "";
      if (/\bstatus\s+5xx\b/.test(mb)) {
        found5xx = true;
        assert.match(hrBody, /X-Shield-Decision\s+"degrade-404"/, `caddy Shield block #${i} 5xx handle_response must emit degrade-404`);
        assert.match(hrBody, /X-Robots-Tag\s+"noindex,\s*nofollow"/, `caddy Shield block #${i} 5xx handle_response must emit noindex`);
        assert.match(hrBody, /\brespond\b[^\n]*\b404\b/, `caddy Shield block #${i} 5xx handle_response must respond 404`);
      }
    }
    assert.ok(found5xx, `caddy Shield reverse_proxy block #${i} must degrade upstream status 5xx to 404 via handle_response`);
  }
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

test("edge_confs_degrade_shield_pass_real_to_404_without_shield_body", () => {
  const nginx = readConf("nginx.conf");
  const caddy = readConf("caddy.conf");

  const locations = parseNginxLocations(nginx);
  const namedLocations = new Map(
    locations.filter((l) => l.header.startsWith("@")).map((l) => [l.header, l.body])
  );
  const shieldLocations = locations.filter(
    (l) => /proxy_pass\s+http:\/\/artexpot_shield\b/.test(l.body) && l.header !== "= /_shield_authz"
  );
  assert.ok(shieldLocations.length >= 3);
  for (const loc of shieldLocations) {
    const ep404 = loc.body.match(/error_page\s+404\s*=\s*(@[A-Za-z0-9_]+)\s*;/);
    assert.ok(ep404, `nginx Shield location (${loc.header}) must intercept 404 pass-real responses`);
    const targetBody = namedLocations.get(ep404[1]);
    assert.ok(targetBody, `nginx 404 handler ${ep404[1]} must exist`);
    assert.match(
      targetBody,
      /\$upstream_http_x_shield_decision\s*=\s*"pass-real"/,
      `nginx 404 handler ${ep404[1]} must check $upstream_http_x_shield_decision = "pass-real"`
    );
    assert.match(targetBody, /X-Shield-Decision\s+"degrade-404"/, `nginx ${ep404[1]} must rewrite pass-real to degrade-404`);
    assert.match(targetBody, /\breturn\s+404\b/, `nginx ${ep404[1]} must return 404 without forwarding Shield body`);
    assert.doesNotMatch(targetBody, /\bproxy_pass\b/, `nginx ${ep404[1]} must never proxy_pass`);
  }

  const caddyProxies = parseCaddyShieldReverseProxies(caddy);
  assert.ok(caddyProxies.length >= 3);
  for (let i = 0; i < caddyProxies.length; i++) {
    const p = caddyProxies[i].body;
    const pMatchers = parseCaddyNamedMatchers(p);
    const hrRe = /\bhandle_response\s+(@[A-Za-z0-9_]+)\s*\{/g;
    let foundPassReal = false;
    let m;
    while ((m = hrRe.exec(p)) !== null) {
      const { body: hrBody, end } = extractBraceBlock(p, hrRe.lastIndex - 1);
      hrRe.lastIndex = end + 1;
      const mb = pMatchers.get(m[1]) || "";
      if (/header\s+X-Shield-Decision\s+pass-real\b/i.test(mb)) {
        foundPassReal = true;
        assert.doesNotMatch(hrBody, /\bcopy_response\b/, `caddy block #${i} pass-real handler must not copy Shield body`);
        assert.match(hrBody, /X-Shield-Decision\s+"degrade-404"/, `caddy block #${i} pass-real handler must emit degrade-404`);
        assert.match(hrBody, /\brespond\b[^\n]*\b404\b/, `caddy block #${i} pass-real handler must respond 404`);
      }
    }
    assert.ok(foundPassReal, `caddy Shield block #${i} must intercept X-Shield-Decision: pass-real via handle_response`);
  }
});

test("caddy_shield_matchers_are_case_sensitive_for_uppercase_routes", () => {
  const caddy = readConf("caddy.conf");
  const topMatchers = parseCaddyNamedMatchers(caddy);
  for (const name of ["@shield_sensor", "@shield_beacon", "@shield_decoys"]) {
    const body = topMatchers.get(name);
    assert.ok(body, `caddy.conf must define ${name}`);
    assert.match(body, /^\s*path_regexp\s+/m, `${name} must use case-sensitive path_regexp, not case-insensitive path`);
    assert.doesNotMatch(body, /\(\?i\)/, `${name} path_regexp must not use (?i)`);
  }
  // Uppercase real routes MUST NOT match any Shield matcher.
  for (const [method, upperPath] of [
    ["GET", "/.ENV"],
    ["GET", "/__shield/WATCH.JS"],
    ["GET", "/__Shield/j/abc"],
    ["POST", "/__shield/BEACON"],
  ]) {
    for (const name of ["@shield_sensor", "@shield_beacon", "@shield_decoys"]) {
      assert.equal(
        caddyMatcherMatches(topMatchers.get(name), method, upperPath),
        false,
        `${name} must not match uppercase ${method} ${upperPath}`
      );
    }
  }
  // Lowercase Shield routes MUST match.
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_sensor"), "GET", "/__shield/watch.js"), true);
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_sensor"), "GET", "/__shield/watch.js.map"), true);
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_beacon"), "POST", "/__shield/beacon"), true);
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_decoys"), "GET", "/.env"), true);
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_decoys"), "GET", "/__shield/j/abc"), true);
  assert.equal(caddyMatcherMatches(topMatchers.get("@shield_decoys"), "GET", "/__shield/j/"), false);
});

test("nginx_non_matching_methods_redirect_to_clean_origin_location", () => {
  const nginx = readConf("nginx.conf");
  const locations = parseNginxLocations(nginx);
  const namedLocations = new Map(
    locations.filter((l) => l.header.startsWith("@")).map((l) => [l.header, l.body])
  );
  const shieldLocations = locations.filter(
    (l) => /proxy_pass\s+http:\/\/artexpot_shield\b/.test(l.body) && l.header !== "= /_shield_authz"
  );
  assert.ok(shieldLocations.length >= 3);
  for (const loc of shieldLocations) {
    assert.doesNotMatch(
      loc.body,
      /if\s*\([^\n{]*\$request_method[^\n{]*\)\s*\{[^}]*proxy_pass\s+http:\/\/real_origin\b/,
      `nginx Shield location (${loc.header}) must not call proxy_pass http://real_origin inside if (inherits decoy stripping)`
    );
    const ep = loc.body.match(/error_page\s+418\s*=\s*(@[A-Za-z0-9_]+)\s*;/);
    assert.ok(ep, `nginx Shield location (${loc.header}) must route non-matching methods via error_page 418 = @origin`);
    assert.match(loc.body, /if\s*\([^\n{]*\$request_method[^\n{]*\)\s*\{\s*return\s+418\s*;\s*\}/);
    const originBody = namedLocations.get(ep[1]);
    assert.ok(originBody, `nginx clean origin location ${ep[1]} must exist`);
    assert.match(originBody, /proxy_pass\s+http:\/\/real_origin\s*;/);
    assert.doesNotMatch(originBody, /proxy_pass_request_body\s+off|proxy_set_header\s+(Cookie|Authorization|Content-Length)\s+""/i);
  }
});
