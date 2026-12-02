// artexpot-shield Cloudflare Worker edge adapter (Web APIs only).
// Keep `workers_dev = false` in wrangler.toml so *.workers.dev is never exposed.

const TEXT_ENCODER = new TextEncoder();
const FATAL_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });
const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

const MAX_BEACON_BYTES = 4096;
const MAX_PROBE_PATHS = 512;
const MAX_CACHE = 16;

const BAD_RAW_RE = /[\x00-\x1f\x7f\\]|%(?:00|2[ef]|5c)/i;
const BAD_DEC_RE = /[\x00-\x1f\x7f\\]/;
const DOT_SEG_RE = /(?:^|\/)\.\.?(?:\/|$)/;
const BAD_ROUTE_CONFIG_RE = /\.\.|[%?#\\"'<>]|[\x00-\x1f\x7f]|\s/;
const DEFAULT_PROBE_PATHS = Object.freeze([
  "/.env", "/.env.local", "/.env.production", "/.git/config",
  "/.aws/credentials", "/backup.sql", "/wp-config.php", "/phpinfo.php",
]);

export const DEFAULT_CONFIG = Object.freeze({
  probeMode: "exact",
  probePaths: DEFAULT_PROBE_PATHS,
  probePathSet: new Set(DEFAULT_PROBE_PATHS),
  journeyPrefix: "/__shield/j/",
  sensorPath: "/__shield/watch.js",
  sensorMapPath: "/__shield/watch.js.map",
  beaconPath: "/__shield/beacon",
  timeoutMs: 250,
  precheckBlock: false,
});

export const STRIPPED_HEADERS = new Set([
  "cookie", "authorization", "proxy-authorization",
  "x-api-key", "x-auth-token", "host", "content-length",
]);

const CONFIG_CACHE = new WeakMap();
const HMAC_KEYS = new Map();

const DECISION_VERIFIED_BOT = Object.freeze({ kind: "origin", reason: "verified_bot" });
const DECISION_INVALID = Object.freeze({ kind: "origin", reason: "invalid_or_traversal" });
const DECISION_WELL_KNOWN = Object.freeze({ kind: "origin", reason: "well_known" });
const DECISION_WRITE_METHOD = Object.freeze({ kind: "origin", reason: "write_method" });
const DECISION_PUBLIC_ROUTE = Object.freeze({ kind: "origin", reason: "public_route" });

const isWellKnownPath = (c) =>
  c === "/.well-known" || c.startsWith("/.well-known/") || c === "/robots.txt";
const isReservedRoutePath = (c) =>
  c === "/" || isWellKnownPath(c) || c.startsWith("/robots.txt/") || c.startsWith("/internal");

function hexVal(b) {
  if (b >= 48 && b <= 57) return b - 48;
  if (b >= 65 && b <= 70) return b - 55;
  if (b >= 97 && b <= 102) return b - 87;
  return -1;
}

function percentDecodeUtf8(input) {
  const src = TEXT_ENCODER.encode(input);
  const out = new Uint8Array(src.length);
  let j = 0;
  for (let i = 0; i < src.length; ) {
    if (src[i] === 37 && i + 2 < src.length) {
      const hi = hexVal(src[i + 1]);
      const lo = hexVal(src[i + 2]);
      if (hi !== -1 && lo !== -1) {
        out[j++] = (hi << 4) | lo;
        i += 3;
        continue;
      }
    }
    out[j++] = src[i++];
  }
  try {
    return FATAL_UTF8_DECODER.decode(out.subarray(0, j));
  } catch {
    return null;
  }
}

export function canonicalizePath(rawPathname) {
  if (typeof rawPathname !== "string") return null;
  const q = rawPathname.indexOf("?");
  const h = rawPathname.indexOf("#");
  let end = rawPathname.length;
  if (q !== -1 && q < end) end = q;
  if (h !== -1 && h < end) end = h;
  const pathOnly = end === rawPathname.length ? rawPathname : rawPathname.slice(0, end);
  if (pathOnly.charCodeAt(0) !== 47 || BAD_RAW_RE.test(pathOnly)) return null;
  let path = pathOnly;
  if (path.includes("%")) {
    path = percentDecodeUtf8(path);
    if (path === null || BAD_DEC_RE.test(path)) return null;
  }
  if (DOT_SEG_RE.test(path)) return null;
  return path.includes("//") ? path.replace(/\/{2,}/g, "/") : path;
}

function validateRoutePath(value, trailingSlash = false) {
  if (typeof value !== "string" || value.charCodeAt(0) !== 47 || BAD_ROUTE_CONFIG_RE.test(value)) {
    return null;
  }
  const candidate = trailingSlash && !value.endsWith("/") ? `${value}/` : value;
  if (isReservedRoutePath(candidate)) return null;
  const canonical = canonicalizePath(candidate);
  return canonical && !isReservedRoutePath(canonical) ? canonical : null;
}

function pathPrefixMatches(canonical, probe) {
  const base = probe.replace(/\/+$/, "");
  return (
    base.length > 0 &&
    (canonical === base ||
      (canonical.length > base.length && canonical.charCodeAt(base.length) === 47 && canonical.startsWith(base)))
  );
}

function compileConfig(rawRoutes, rawTimeout, rawPrecheck) {
  const cfg = { ...DEFAULT_CONFIG };
  if (rawRoutes.trim()) {
    try {
      const parsed = JSON.parse(rawRoutes);
      if (parsed && typeof parsed === "object") {
        if (parsed.probeMode === "exact" || parsed.probeMode === "path") {
          cfg.probeMode = parsed.probeMode;
        }
        if (Array.isArray(parsed.probePaths) && parsed.probePaths.length <= MAX_PROBE_PATHS) {
          const valid = parsed.probePaths.map((p) => validateRoutePath(p)).filter(Boolean);
          if (valid.length > 0) cfg.probePaths = Object.freeze(valid);
        }
        cfg.journeyPrefix = validateRoutePath(parsed.journeyPrefix, true) || cfg.journeyPrefix;
        cfg.sensorPath = validateRoutePath(parsed.sensorPath) || cfg.sensorPath;
        cfg.sensorMapPath = validateRoutePath(parsed.sensorMapPath) || cfg.sensorMapPath;
        cfg.beaconPath = validateRoutePath(parsed.beaconPath) || cfg.beaconPath;
      }
    } catch {
      // Fail-safe: keep default route fields on malformed SHIELD_ROUTES_JSON
    }
  }
  const ms = Number(rawTimeout);
  if (rawTimeout !== "" && Number.isFinite(ms) && ms >= 50 && ms <= 1000) cfg.timeoutMs = ms;
  if (rawPrecheck.toLowerCase() === "true") cfg.precheckBlock = true;
  cfg.probePathSet =
    cfg.probeMode === "exact"
      ? cfg.probePaths === DEFAULT_PROBE_PATHS
        ? DEFAULT_CONFIG.probePathSet
        : new Set(cfg.probePaths)
      : null;
  return Object.freeze(cfg);
}

export function loadConfig(env) {
  if (!env || typeof env !== "object") return DEFAULT_CONFIG;
  const rawRoutes = typeof env.SHIELD_ROUTES_JSON === "string" ? env.SHIELD_ROUTES_JSON : "";
  const rawTimeout = env.SHIELD_TIMEOUT_MS !== undefined ? String(env.SHIELD_TIMEOUT_MS) : "";
  const rawPrecheck = env.SHIELD_PRECHECK_BLOCK !== undefined ? String(env.SHIELD_PRECHECK_BLOCK) : "";
  if (!rawRoutes && !rawTimeout && !rawPrecheck) return DEFAULT_CONFIG;
  const hit = CONFIG_CACHE.get(env);
  if (hit && hit.r === rawRoutes && hit.t === rawTimeout && hit.p === rawPrecheck) return hit.cfg;
  const cfg = compileConfig(rawRoutes, rawTimeout, rawPrecheck);
  CONFIG_CACHE.set(env, { r: rawRoutes, t: rawTimeout, p: rawPrecheck, cfg });
  return cfg;
}

export function isVerifiedBot(request) {
  // Trust only Cloudflare runtime verified-bot metadata, never client headers.
  const cf = request.cf;
  return Boolean(cf && typeof cf === "object" && (cf.verifiedBotCategory || cf.botManagement?.verifiedBot === true));
}

function extractRawPathname(rawUrl) {
  const start = rawUrl.startsWith("https://") ? 8 : rawUrl.startsWith("http://") ? 7 : -1;
  if (start === -1 || rawUrl.includes("\\")) return new URL(rawUrl).pathname;
  const slash = rawUrl.indexOf("/", start);
  const q = rawUrl.indexOf("?", start);
  const h = rawUrl.indexOf("#", start);
  let end = rawUrl.length;
  if (q !== -1 && q < end) end = q;
  if (h !== -1 && h < end) end = h;
  return slash === -1 || slash > end ? "/" : rawUrl.slice(slash, end);
}

export function classifyEdgeRoute(request, cfg) {
  if (isVerifiedBot(request)) return DECISION_VERIFIED_BOT;
  const canonical = canonicalizePath(extractRawPathname(request.url));
  if (!canonical) return DECISION_INVALID;
  if (isWellKnownPath(canonical)) return DECISION_WELL_KNOWN;

  const method = request.method.toUpperCase();
  if (method === "POST" && canonical === cfg.beaconPath) return { kind: "shield_beacon", canonical };
  if (method !== "GET" && method !== "HEAD") return DECISION_WRITE_METHOD;
  if (canonical === cfg.sensorPath || canonical === cfg.sensorMapPath) return { kind: "shield_sensor", canonical };
  if (canonical.startsWith(cfg.journeyPrefix) && canonical.length > cfg.journeyPrefix.length) {
    return { kind: "shield_decoy", canonical };
  }
  const matched =
    cfg.probeMode === "exact"
      ? cfg.probePathSet instanceof Set
        ? cfg.probePathSet.has(canonical)
        : cfg.probePaths.includes(canonical)
      : cfg.probePaths.some((p) => pathPrefixMatches(canonical, p));
  return matched ? { kind: "shield_decoy", canonical } : DECISION_PUBLIC_ROUTE;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += HEX_LUT[bytes[i]];
  return out;
}

export function generateNonce() {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
}

function getHmacKey(secret) {
  const cached = HMAC_KEYS.get(secret);
  if (cached) return cached;
  if (HMAC_KEYS.size >= MAX_CACHE) HMAC_KEYS.delete(HMAC_KEYS.keys().next().value);
  const pending = globalThis.crypto.subtle
    .importKey("raw", TEXT_ENCODER.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
    .then(
      (key) => {
        if (HMAC_KEYS.get(secret) === pending) HMAC_KEYS.set(secret, key);
        return key;
      },
      (err) => {
        if (HMAC_KEYS.get(secret) === pending) HMAC_KEYS.delete(secret);
        throw err;
      }
    );
  HMAC_KEYS.set(secret, pending);
  return pending;
}

export async function computeEdgeSignature(secret, ts, nonce, method, path, clientIp, verifiedBot) {
  const entry = getHmacKey(secret);
  const key = typeof entry.then === "function" ? await entry : entry;
  const payload = `${ts}.${nonce}.${method.toUpperCase()}.${path}.${clientIp}.${verifiedBot ? "1" : "0"}`;
  const sigBuf = await globalThis.crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(payload));
  return `sha256=${bytesToHex(new Uint8Array(sigBuf))}`;
}

async function prepareShieldHeaders(request, env, method, path) {
  const headers = new Headers();
  const rawIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "0.0.0.0";
  const comma = rawIp.indexOf(",");
  const clientIp = (comma === -1 ? rawIp : rawIp.slice(0, comma)).trim() || "0.0.0.0";
  headers.set("x-forwarded-for", clientIp);

  const ua = request.headers.get("user-agent");
  if (ua) headers.set("user-agent", ua.slice(0, 512));
  const accept = request.headers.get("accept");
  if (accept) headers.set("accept", accept.slice(0, 256));

  const secret = env && typeof env.SHIELD_EDGE_SECRET === "string" ? env.SHIELD_EDGE_SECRET.trim() : "";
  if (secret) {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = generateNonce();
    headers.set("x-shield-edge-ts", ts);
    headers.set("x-shield-nonce", nonce);
    headers.set("x-shield-edge-sig", await computeEdgeSignature(secret, ts, nonce, method, path, clientIp, false));
  }
  return headers;
}

async function readBoundedBytes(request, maxBytes = MAX_BEACON_BYTES) {
  if (!request.body?.getReader) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      const take = value.byteLength > maxBytes - total ? value.subarray(0, maxBytes - total) : value;
      chunks.push(take);
      total += take.byteLength;
      if (total >= maxBytes) {
        truncated = true;
        break;
      }
    }
  } finally {
    if (truncated) {
      try {
        await reader.cancel();
      } catch {}
    }
    reader.releaseLock();
  }
  if (total === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0];
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  init.signal = controller.signal;
  try {
    return await fetchImpl(url, init);
  } finally {
    clearTimeout(timer);
  }
}

function degradeDecoyNotFound() {
  return new Response("Not Found\n", {
    status: 404,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "x-robots-tag": "noindex, nofollow",
      "x-shield-decision": "degrade-404",
    },
  });
}

export async function handleRequest(request, env = {}, fetchImpl = globalThis.fetch) {
  const rawOrigin = env && env.SHIELD_ORIGIN ? String(env.SHIELD_ORIGIN) : "";
  const shieldOrigin = rawOrigin.endsWith("/") ? rawOrigin.replace(/\/+$/, "") : rawOrigin;
  if (!shieldOrigin) return fetchImpl(request);

  const cfg = loadConfig(env);
  const decision = classifyEdgeRoute(request, cfg);

  if (decision.kind === "origin") {
    if (cfg.precheckBlock && decision.reason === "public_route") {
      try {
        const headers = await prepareShieldHeaders(request, env, "GET", "/internal/shield/check");
        const checkResp = await fetchWithTimeout(
          fetchImpl,
          `${shieldOrigin}/internal/shield/check`,
          { method: "GET", headers },
          cfg.timeoutMs
        );
        if (checkResp.status === 403) return checkResp;
      } catch {
        // Fail open on timeout or network error
      }
    }
    return fetchImpl(request);
  }

  const method = request.method.toUpperCase();
  const wireUrl = new URL(`${shieldOrigin}${extractRawPathname(request.url)}`);
  const headers = await prepareShieldHeaders(request, env, method, wireUrl.pathname);
  const init = { method, headers };

  if (decision.kind === "shield_beacon") {
    headers.set("content-type", "application/json");
    try {
      init.body = await readBoundedBytes(request, MAX_BEACON_BYTES);
    } catch {
      init.body = TEXT_ENCODER.encode("{}");
    }
  }

  try {
    const shieldResp = await fetchWithTimeout(fetchImpl, wireUrl.href, init, cfg.timeoutMs);
    if (shieldResp.status >= 500 || shieldResp.headers.get("x-shield-decision") === "pass-real") {
      return degradeDecoyNotFound();
    }
    return shieldResp;
  } catch {
    return degradeDecoyNotFound();
  }
}

export default {
  fetch: (request, env) => handleRequest(request, env, globalThis.fetch),
};
