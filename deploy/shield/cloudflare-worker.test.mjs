import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_CONFIG,
  canonicalizePath,
  classifyEdgeRoute,
  computeEdgeSignature,
  generateNonce,
  handleRequest,
  loadConfig,
} from "./cloudflare-worker.mjs";

test("real routes, well-known, robots.txt, writes, and Cloudflare verified bots bypass Shield", () => {
  const cfCategoryBot = new Request("https://site.example/.env");
  cfCategoryBot.cf = { verifiedBotCategory: "Search Engine Crawler" };

  const cfBotMgmt = new Request("https://site.example/.env");
  cfBotMgmt.cf = { botManagement: { verifiedBot: true } };

  const originCases = [
    new Request("https://site.example/pricing"),
    new Request("https://site.example/.well-known/acme-challenge/token-123"),
    new Request("https://site.example/robots.txt"),
    new Request("https://site.example/.env", { method: "POST" }),
    cfCategoryBot,
    cfBotMgmt,
    new Request("https://site.example/..%2f.env"),
  ];
  for (const req of originCases) {
    const d = classifyEdgeRoute(req, DEFAULT_CONFIG);
    assert.equal(d.kind, "origin", `expected origin for ${req.method} ${req.url}`);
  }
  assert.equal(classifyEdgeRoute(cfCategoryBot, DEFAULT_CONFIG).reason, "verified_bot");
  assert.equal(classifyEdgeRoute(cfBotMgmt, DEFAULT_CONFIG).reason, "verified_bot");

  // Client-spoofed x-shield-verified-bot header without Cloudflare runtime cf metadata MUST NOT bypass Shield
  const spoofedReq = new Request("https://site.example/.env", {
    headers: { "x-shield-verified-bot": "1" },
  });
  const spoofedDecision = classifyEdgeRoute(spoofedReq, DEFAULT_CONFIG);
  assert.equal(spoofedDecision.kind, "shield_decoy");
  assert.equal(spoofedDecision.canonical, "/.env");
});

test("canonicalizePath rejects traversal and null bytes", () => {
  assert.equal(canonicalizePath("/.env"), "/.env");
  assert.equal(canonicalizePath("//.env"), "/.env");
  assert.equal(canonicalizePath("/a/../.env"), null);
  assert.equal(canonicalizePath("/%2e%2e/.env"), null);
  assert.equal(canonicalizePath("/.env%00.txt"), null);
});

test("decoy probe strips sensitive headers and body before forwarding to Shield", async () => {
  const seen = [];
  const fakeFetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    seen.push({ url, init });
    if (url.startsWith("https://shield.internal")) {
      const headers = new Headers(init.headers);
      assert.equal(headers.get("cookie"), null, "Cookie must NEVER be forwarded to Shield");
      assert.equal(
        headers.get("authorization"),
        null,
        "Authorization must NEVER be forwarded to Shield"
      );
      assert.equal(headers.get("x-api-key"), null, "X-API-Key must NEVER be forwarded to Shield");
      assert.equal(init.body, undefined, "GET decoy probe must not forward a request body");
      assert.equal(headers.get("x-forwarded-for"), "203.0.113.10");
      return new Response("AWS_ACCESS_KEY_ID=DECOY\n", {
        status: 200,
        headers: {
          "x-robots-tag": "noindex",
          "x-request-id": "shd-test-1",
          "x-shield-decision": "decoy",
        },
      });
    }
    return new Response("origin-ok", { status: 200 });
  };

  const req = new Request("https://site.example/.env", {
    method: "GET",
    headers: {
      cookie: "session=topsecret",
      authorization: "Bearer real-prod-token",
      "x-api-key": "real-api-key",
      "cf-connecting-ip": "203.0.113.10",
      "user-agent": "probe-scanner/1.0",
    },
  });

  const resp = await handleRequest(
    req,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "250" },
    fakeFetch
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("x-robots-tag"), "noindex");
  assert.equal(resp.headers.get("x-request-id"), "shd-test-1");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, "https://shield.internal/.env");
});

test("decoy timeout or 5xx degrades to plain 404 without calling origin", async () => {
  let originCalls = 0;
  const timeoutFetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://shield.internal")) {
      return new Promise((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    }
    originCalls += 1;
    return new Response("origin-must-not-be-called", { status: 200 });
  };

  const req1 = new Request("https://site.example/.env", { method: "GET" });
  const resp1 = await handleRequest(
    req1,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "50" },
    timeoutFetch
  );
  assert.equal(resp1.status, 404);
  assert.equal(resp1.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(resp1.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(resp1.headers.get("x-shield-decision"), "degrade-404");
  assert.equal(originCalls, 0);

  const fiveXxFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://shield.internal")) {
      return new Response("bad gateway", { status: 502 });
    }
    originCalls += 1;
    return new Response("origin-must-not-be-called", { status: 200 });
  };

  const req2 = new Request("https://site.example/.git/config", { method: "GET" });
  const resp2 = await handleRequest(
    req2,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "250" },
    fiveXxFetch
  );
  assert.equal(resp2.status, 404);
  assert.equal(resp2.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(resp2.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(resp2.headers.get("x-shield-decision"), "degrade-404");
  assert.equal(originCalls, 0);
});

test("precheck block enforces 403 for confirmed attackers and fails open to origin on timeout or 5xx", async () => {
  const blockFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url === "https://shield.internal/internal/shield/check") {
      return new Response("Forbidden", {
        status: 403,
        headers: { "x-request-id": "shd-blocked-99", "x-shield-decision": "block" },
      });
    }
    return new Response("origin", { status: 200 });
  };

  const req = new Request("https://site.example/pricing", {
    headers: { "cf-connecting-ip": "198.51.100.99" },
  });
  const blocked = await handleRequest(
    req,
    {
      SHIELD_ORIGIN: "https://shield.internal",
      SHIELD_PRECHECK_BLOCK: "true",
    },
    blockFetch
  );
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get("x-request-id"), "shd-blocked-99");

  // Timeout on /internal/shield/check MUST fail open to origin (200)
  const timeoutPrecheckFetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    if (url === "https://shield.internal/internal/shield/check") {
      return new Promise((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    }
    return new Response("origin-pricing-ok", { status: 200 });
  };
  const failOpenTimeout = await handleRequest(
    new Request("https://site.example/pricing", {
      headers: { "cf-connecting-ip": "198.51.100.100" },
    }),
    {
      SHIELD_ORIGIN: "https://shield.internal",
      SHIELD_PRECHECK_BLOCK: "true",
      SHIELD_TIMEOUT_MS: "50",
    },
    timeoutPrecheckFetch
  );
  assert.equal(failOpenTimeout.status, 200);
  assert.equal(await failOpenTimeout.text(), "origin-pricing-ok");

  // 503 on /internal/shield/check MUST fail open to origin (200)
  const fiveXxPrecheckFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url === "https://shield.internal/internal/shield/check") {
      return new Response("unavailable", { status: 503 });
    }
    return new Response("origin-pricing-503-open", { status: 200 });
  };
  const failOpen5xx = await handleRequest(
    new Request("https://site.example/pricing", {
      headers: { "cf-connecting-ip": "198.51.100.101" },
    }),
    {
      SHIELD_ORIGIN: "https://shield.internal",
      SHIELD_PRECHECK_BLOCK: "true",
    },
    fiveXxPrecheckFetch
  );
  assert.equal(failOpen5xx.status, 200);
  assert.equal(await failOpen5xx.text(), "origin-pricing-503-open");
});

test("Web Crypto HMAC-SHA256 matches Rust artexpot-shield golden vector exactly", async () => {
  const sig = await computeEdgeSignature(
    "edge-parity-secret-v2",
    "1764547200",
    "deadbeef01020304",
    "GET",
    "/.env",
    "203.0.113.42",
    false
  );
  assert.equal(
    sig,
    "sha256=d11d7f67c87d6b39abe0091b327e05aa98c73a6c23cfc507285fd02aa5c376f7"
  );
});

test("generateNonce produces unique 32-char lowercase hex nonces", () => {
  const seen = new Set();
  for (let i = 0; i < 64; i += 1) {
    const n = generateNonce();
    assert.match(n, /^[0-9a-f]{32}$/);
    assert.equal(seen.has(n), false);
    seen.add(n);
  }
});

test("decoy subrequests sign with Web Crypto HMAC, use unique nonces, and strip sensitive headers", async () => {
  const captured = [];
  const mockFetch = async (url, init) => {
    captured.push({ url, init });
    return new Response("Not Found\n", {
      status: 404,
      headers: { "x-robots-tag": "noindex, nofollow" },
    });
  };

  const env = {
    SHIELD_ORIGIN: "https://shield.internal",
    SHIELD_EDGE_SECRET: "edge-parity-secret-v2",
  };

  for (let i = 0; i < 2; i += 1) {
    const req = new Request("https://example.com/.env", {
      method: "GET",
      headers: {
        "cf-connecting-ip": "203.0.113.42",
        cookie: "session=topsecret",
        authorization: "Bearer real-user-jwt",
        "proxy-authorization": "Basic abc",
        "x-api-key": "sk_live_secret",
        "x-auth-token": "tok_secret",
        "x-shield-verified-bot": "1",
        "user-agent": "scanner/1.0",
      },
    });
    const resp = await handleRequest(req, env, mockFetch);
    assert.equal(resp.status, 404);
  }

  assert.equal(captured.length, 2);
  const nonces = new Set();
  for (const call of captured) {
    assert.equal(call.url, "https://shield.internal/.env");
    const h = call.init.headers;
    assert.equal(h.get("cookie"), null);
    assert.equal(h.get("authorization"), null);
    assert.equal(h.get("proxy-authorization"), null);
    assert.equal(h.get("x-api-key"), null);
    assert.equal(h.get("x-auth-token"), null);
    assert.equal(h.get("x-shield-verified-bot"), null);
    assert.equal(h.get("x-forwarded-for"), "203.0.113.42");

    const ts = h.get("x-shield-edge-ts");
    const nonce = h.get("x-shield-nonce");
    const sig = h.get("x-shield-edge-sig");
    assert.ok(ts && /^\d+$/.test(ts));
    assert.ok(nonce && /^[0-9a-f]{32}$/.test(nonce));
    nonces.add(nonce);

    const expected = await computeEdgeSignature(
      "edge-parity-secret-v2",
      ts,
      nonce,
      "GET",
      "/.env",
      "203.0.113.42",
      false
    );
    assert.equal(sig, expected);
  }
  assert.equal(nonces.size, 2);
});

test("precheckBlock signs /internal/shield/check and fails open on 401 while decoy degrades 5xx to 404", async () => {
  const calls = [];
  const mockFetch = async (urlOrReq, init) => {
    if (typeof urlOrReq === "string" && urlOrReq.endsWith("/internal/shield/check")) {
      calls.push({ kind: "check", url: urlOrReq, headers: init.headers });
      // Simulate edge-auth 401 -> must fail open to origin, never misclassify as 403!
      return new Response("Unauthorized\n", { status: 401 });
    }
    if (typeof urlOrReq === "string" && urlOrReq.endsWith("/.env")) {
      calls.push({ kind: "decoy", url: urlOrReq, headers: init.headers });
      return new Response("Bad Gateway", { status: 502 });
    }
    calls.push({ kind: "origin", url: urlOrReq.url });
    return new Response("origin-ok", { status: 200 });
  };

  const env = {
    SHIELD_ORIGIN: "https://shield.internal",
    SHIELD_EDGE_SECRET: "edge-parity-secret-v2",
    SHIELD_PRECHECK_BLOCK: "true",
  };

  const realResp = await handleRequest(
    new Request("https://example.com/", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    }),
    env,
    mockFetch
  );
  assert.equal(realResp.status, 200);
  assert.equal(await realResp.text(), "origin-ok");
  assert.equal(calls[0].kind, "check");
  assert.ok(calls[0].headers.get("x-shield-edge-sig")?.startsWith("sha256="));
  assert.equal(calls[1].kind, "origin");

  const decoyResp = await handleRequest(
    new Request("https://example.com/.env", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    }),
    env,
    mockFetch
  );
  assert.equal(decoyResp.status, 404);
  assert.equal(decoyResp.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(decoyResp.headers.get("x-shield-decision"), "degrade-404");
});

test("canonicalizePath matches Rust classifier parity on encoded traversal and control chars", () => {
  assert.equal(canonicalizePath("/%2eenv"), null);
  assert.equal(canonicalizePath("/%2Eenv"), null);
  assert.equal(canonicalizePath("/%2f.."), null);
  assert.equal(canonicalizePath("/%2F.env"), null);
  assert.equal(canonicalizePath("/%5c"), null);
  assert.equal(canonicalizePath("/%5C.env"), null);
  assert.equal(canonicalizePath("/%0a"), null);
  assert.equal(canonicalizePath("/%0D"), null);
  assert.equal(canonicalizePath("/%7f"), null);
  assert.equal(canonicalizePath("/foo\x01bar"), null);
  assert.equal(canonicalizePath("/foo\x7fbar"), null);
  assert.equal(canonicalizePath("/foo\\bar"), null);
  assert.equal(canonicalizePath("/a/./.env"), null);
  assert.equal(canonicalizePath("/hello%20world"), "/hello world");
});

test("loadConfig strips real routes from probePaths and rejects unsafe sensor/journey/beacon overrides", () => {
  const cfg = loadConfig({
    SHIELD_ROUTES_JSON: JSON.stringify({
      probeMode: "exact",
      probePaths: [
        "/",
        "/.well-known",
        "/.well-known/acme-challenge/x",
        "/robots.txt",
        "/%2eenv",
        "/.env",
      ],
      sensorPath: "/.well-known/acme-challenge/x",
      sensorMapPath: "/robots.txt",
      beaconPath: "/internal/shield/check",
      journeyPrefix: "/",
    }),
  });
  assert.deepEqual(cfg.probePaths, ["/.env"]);
  assert.equal(cfg.probePathSet.has("/.env"), true);
  assert.equal(cfg.probePathSet.has("/"), false);
  assert.equal(cfg.probePathSet.has("/robots.txt"), false);
  assert.equal(cfg.sensorPath, DEFAULT_CONFIG.sensorPath);
  assert.equal(cfg.sensorMapPath, DEFAULT_CONFIG.sensorMapPath);
  assert.equal(cfg.beaconPath, DEFAULT_CONFIG.beaconPath);
  assert.equal(cfg.journeyPrefix, DEFAULT_CONFIG.journeyPrefix);

  const cfgRootSensor = loadConfig({
    SHIELD_ROUTES_JSON: JSON.stringify({
      sensorPath: "/",
      journeyPrefix: "/internal/shield/",
    }),
  });
  assert.equal(cfgRootSensor.sensorPath, DEFAULT_CONFIG.sensorPath);
  assert.equal(cfgRootSensor.journeyPrefix, DEFAULT_CONFIG.journeyPrefix);
});

test("oversized beacon body stream is bounded to 4096 bytes and cancels remaining stream", async () => {
  let chunksPulled = 0;
  let streamCanceled = false;
  const chunkBytes = new Uint8Array(1024).fill(0x61); // 'a'
  const stream = new ReadableStream({
    pull(controller) {
      chunksPulled += 1;
      if (chunksPulled > 64) {
        controller.close();
        return;
      }
      controller.enqueue(chunkBytes);
    },
    cancel() {
      streamCanceled = true;
    },
  });

  let forwardedBody = null;
  const mockFetch = async (url, init) => {
    forwardedBody = init.body;
    return new Response(null, { status: 204 });
  };

  const req = new Request("https://site.example/__shield/beacon", {
    method: "POST",
    body: stream,
    duplex: "half",
    headers: { "cf-connecting-ip": "203.0.113.55" },
  });

  const resp = await handleRequest(
    req,
    { SHIELD_ORIGIN: "https://shield.internal" },
    mockFetch
  );
  assert.equal(resp.status, 204);
  assert.equal(typeof forwardedBody, "string");
  assert.equal(Buffer.byteLength(forwardedBody, "utf8"), 4096);
  assert.equal(streamCanceled, true);
  assert.ok(chunksPulled <= 5, `expected bounded pulls <= 5, got ${chunksPulled}`);
});

test("config-drift pass-real on Worker-listed decoy degrades to 404 without calling origin", async () => {
  let originCalls = 0;
  const driftFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://shield.internal")) {
      return new Response(JSON.stringify({ decision: "pass-real" }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          "x-shield-decision": "pass-real",
        },
      });
    }
    originCalls += 1;
    return new Response("origin-secret-leak", { status: 200 });
  };

  const resp = await handleRequest(
    new Request("https://site.example/.env", {
      method: "GET",
      headers: { "cf-connecting-ip": "203.0.113.77" },
    }),
    { SHIELD_ORIGIN: "https://shield.internal" },
    driftFetch
  );
  assert.equal(resp.status, 404);
  assert.equal(resp.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(resp.headers.get("x-shield-decision"), "degrade-404");
  assert.equal(originCalls, 0);
});

test("module-scope config and CryptoKey caches produce identical valid HMAC across repeated calls", async () => {
  const env = {
    SHIELD_ORIGIN: "https://shield.internal",
    SHIELD_EDGE_SECRET: "fake-edge-cache-secret",
    SHIELD_ROUTES_JSON: JSON.stringify({
      probeMode: "exact",
      probePaths: ["/.env", "/backup.sql"],
    }),
  };
  const cfg1 = loadConfig(env);
  const cfg2 = loadConfig(env);
  assert.strictEqual(cfg1, cfg2);
  assert.equal(cfg1.probePathSet.has("/.env"), true);

  const sig1 = await computeEdgeSignature(
    "fake-edge-cache-secret",
    "1764547200",
    "deadbeef01020304",
    "GET",
    "/.env",
    "203.0.113.42",
    false
  );
  const sig2 = await computeEdgeSignature(
    "fake-edge-cache-secret",
    "1764547200",
    "deadbeef01020304",
    "GET",
    "/.env",
    "203.0.113.42",
    false
  );
  assert.equal(
    sig1,
    "sha256=bf3ffbf10b48377509d4ff03af1b9be1ac86ea625f372f578e3db1a3c01b4cad"
  );
  assert.equal(sig1, sig2);
});
