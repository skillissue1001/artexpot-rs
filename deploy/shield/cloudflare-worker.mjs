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
const UNSAFE_WIRE_PATH_RE = /[\x00-\x20\x7f-\uffff"<>\\^`{}?#]/;

const SHA256_K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const SHA256_IV = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const SHA_W = new Int32Array(64);
const SHA_S = new Int32Array(8);
const SHA_PAD = new Uint8Array(128);
const PAYLOAD_SCRATCH = new Uint8Array(512);
const NONCE_POOL = new Uint8Array(4096);
let noncePoolOffset = NONCE_POOL.length;
let cachedTsSec = -1;
let cachedTsStr = "";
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
const EMPTY_ENV = Object.freeze({
  cfg: DEFAULT_CONFIG,
  shieldOrigin: "",
  cleanOrigin: false,
  edgeSecret: "",
});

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

function isCleanHttpOrigin(origin) {
  if (!origin) return false;
  try {
    const u = new URL(origin);
    return (
      (u.protocol === "http:" || u.protocol === "https:") &&
      u.origin === origin &&
      u.pathname === "/" &&
      u.search === "" &&
      u.hash === ""
    );
  } catch {
    return false;
  }
}

function envCacheHit(hit, env) {
  return Boolean(
    hit &&
      hit.r === env.SHIELD_ROUTES_JSON &&
      hit.t === env.SHIELD_TIMEOUT_MS &&
      hit.p === env.SHIELD_PRECHECK_BLOCK &&
      hit.o === env.SHIELD_ORIGIN &&
      hit.s === env.SHIELD_EDGE_SECRET
  );
}

function selectConfigForEnv(env, prev) {
  if (
    prev &&
    prev.r === env.SHIELD_ROUTES_JSON &&
    prev.t === env.SHIELD_TIMEOUT_MS &&
    prev.p === env.SHIELD_PRECHECK_BLOCK
  ) {
    return prev.cfg;
  }
  const rawRoutes = typeof env.SHIELD_ROUTES_JSON === "string" ? env.SHIELD_ROUTES_JSON : "";
  const rawTimeout = env.SHIELD_TIMEOUT_MS !== undefined ? String(env.SHIELD_TIMEOUT_MS) : "";
  const rawPrecheck = env.SHIELD_PRECHECK_BLOCK !== undefined ? String(env.SHIELD_PRECHECK_BLOCK) : "";
  if (!rawRoutes && !rawTimeout && !rawPrecheck) return DEFAULT_CONFIG;
  return compileConfig(rawRoutes, rawTimeout, rawPrecheck);
}

function resolveEnv(env) {
  if (!env || typeof env !== "object") return EMPTY_ENV;
  const hit = CONFIG_CACHE.get(env);
  if (envCacheHit(hit, env)) return hit;
  const cfg = selectConfigForEnv(env, hit);
  const rawOrigin = env.SHIELD_ORIGIN ? String(env.SHIELD_ORIGIN) : "";
  const shieldOrigin = rawOrigin.endsWith("/") ? rawOrigin.replace(/\/+$/, "") : rawOrigin;
  const edgeSecret = typeof env.SHIELD_EDGE_SECRET === "string" ? env.SHIELD_EDGE_SECRET.trim() : "";
  const entry = {
    r: env.SHIELD_ROUTES_JSON,
    t: env.SHIELD_TIMEOUT_MS,
    p: env.SHIELD_PRECHECK_BLOCK,
    o: env.SHIELD_ORIGIN,
    s: env.SHIELD_EDGE_SECRET,
    cfg,
    shieldOrigin,
    cleanOrigin: isCleanHttpOrigin(shieldOrigin),
    edgeSecret,
  };
  CONFIG_CACHE.set(env, entry);
  return entry;
}

export function loadConfig(env) {
  return resolveEnv(env).cfg;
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

function classifyCanonical(canonical, method, cfg) {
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

export function classifyEdgeRoute(request, cfg) {
  if (isVerifiedBot(request)) return DECISION_VERIFIED_BOT;
  const canonical = canonicalizePath(extractRawPathname(request.url));
  if (!canonical) return DECISION_INVALID;
  if (isWellKnownPath(canonical)) return DECISION_WELL_KNOWN;
  return classifyCanonical(canonical, request.method.toUpperCase(), cfg);
}

export function generateNonce() {
  if (noncePoolOffset + 16 > NONCE_POOL.length) {
    globalThis.crypto.getRandomValues(NONCE_POOL);
    noncePoolOffset = 0;
  }
  const o = noncePoolOffset;
  noncePoolOffset = o + 16;
  return (
    HEX_LUT[NONCE_POOL[o]] +
    HEX_LUT[NONCE_POOL[o + 1]] +
    HEX_LUT[NONCE_POOL[o + 2]] +
    HEX_LUT[NONCE_POOL[o + 3]] +
    HEX_LUT[NONCE_POOL[o + 4]] +
    HEX_LUT[NONCE_POOL[o + 5]] +
    HEX_LUT[NONCE_POOL[o + 6]] +
    HEX_LUT[NONCE_POOL[o + 7]] +
    HEX_LUT[NONCE_POOL[o + 8]] +
    HEX_LUT[NONCE_POOL[o + 9]] +
    HEX_LUT[NONCE_POOL[o + 10]] +
    HEX_LUT[NONCE_POOL[o + 11]] +
    HEX_LUT[NONCE_POOL[o + 12]] +
    HEX_LUT[NONCE_POOL[o + 13]] +
    HEX_LUT[NONCE_POOL[o + 14]] +
    HEX_LUT[NONCE_POOL[o + 15]]
  );
}

function sha256CompressWords(state, w) {
  for (let i = 16; i < 64; i += 1) {
    const x = w[i - 15];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const y = w[i - 2];
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = state[0];
  let b = state[1];
  let c = state[2];
  let d = state[3];
  let e = state[4];
  let f = state[5];
  let g = state[6];
  let h = state[7];
  for (let i = 0; i < 64; i += 1) {
    const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + s1 + ch + SHA256_K[i] + w[i]) | 0;
    const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (s0 + maj) | 0;
    h = g;
    g = f;
    f = e;
    e = (d + t1) | 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) | 0;
  }
  state[0] = (state[0] + a) | 0;
  state[1] = (state[1] + b) | 0;
  state[2] = (state[2] + c) | 0;
  state[3] = (state[3] + d) | 0;
  state[4] = (state[4] + e) | 0;
  state[5] = (state[5] + f) | 0;
  state[6] = (state[6] + g) | 0;
  state[7] = (state[7] + h) | 0;
}

function sha256CompressBlock(state, bytes, offset) {
  for (let i = 0; i < 16; i += 1) {
    const j = offset + (i << 2);
    SHA_W[i] = (bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3];
  }
  sha256CompressWords(state, SHA_W);
}

function sha256Finish(state, bytes, len, prefixBytes) {
  let offset = 0;
  while (offset + 64 <= len) {
    sha256CompressBlock(state, bytes, offset);
    offset += 64;
  }
  const rem = len - offset;
  const padLen = rem < 56 ? 64 : 128;
  const lenPos = padLen - 8;
  for (let i = 0; i < rem; i += 1) SHA_PAD[i] = bytes[offset + i];
  SHA_PAD[rem] = 0x80;
  SHA_PAD.fill(0, rem + 1, lenPos);
  const totalBytes = prefixBytes + len;
  const hiBits = Math.floor(totalBytes / 0x20000000);
  const loBits = (totalBytes << 3) >>> 0;
  SHA_PAD[lenPos] = (hiBits >>> 24) & 0xff;
  SHA_PAD[lenPos + 1] = (hiBits >>> 16) & 0xff;
  SHA_PAD[lenPos + 2] = (hiBits >>> 8) & 0xff;
  SHA_PAD[lenPos + 3] = hiBits & 0xff;
  SHA_PAD[lenPos + 4] = (loBits >>> 24) & 0xff;
  SHA_PAD[lenPos + 5] = (loBits >>> 16) & 0xff;
  SHA_PAD[lenPos + 6] = (loBits >>> 8) & 0xff;
  SHA_PAD[lenPos + 7] = loBits & 0xff;
  sha256CompressBlock(state, SHA_PAD, 0);
  if (padLen === 128) sha256CompressBlock(state, SHA_PAD, 64);
}

function deriveHmacState(secret) {
  const rawKey = TEXT_ENCODER.encode(secret);
  const keyBlock = new Uint8Array(64);
  if (rawKey.length > 64) {
    SHA_S.set(SHA256_IV);
    sha256Finish(SHA_S, rawKey, rawKey.length, 0);
    for (let i = 0; i < 8; i += 1) {
      const v = SHA_S[i];
      const j = i << 2;
      keyBlock[j] = (v >>> 24) & 0xff;
      keyBlock[j + 1] = (v >>> 16) & 0xff;
      keyBlock[j + 2] = (v >>> 8) & 0xff;
      keyBlock[j + 3] = v & 0xff;
    }
  } else {
    keyBlock.set(rawKey);
  }
  const ipadBlock = new Uint8Array(64);
  const opadBlock = new Uint8Array(64);
  for (let i = 0; i < 64; i += 1) {
    ipadBlock[i] = keyBlock[i] ^ 0x36;
    opadBlock[i] = keyBlock[i] ^ 0x5c;
  }
  const ipadState = new Int32Array(SHA256_IV);
  sha256CompressBlock(ipadState, ipadBlock, 0);
  const opadState = new Int32Array(SHA256_IV);
  sha256CompressBlock(opadState, opadBlock, 0);
  return { ipadState, opadState };
}

function getHmacState(secret) {
  const cached = HMAC_KEYS.get(secret);
  if (cached) return cached;
  if (HMAC_KEYS.size >= MAX_CACHE) HMAC_KEYS.delete(HMAC_KEYS.keys().next().value);
  const state = deriveHmacState(secret);
  HMAC_KEYS.set(secret, state);
  return state;
}

function encodePayloadBytes(str) {
  const n = str.length;
  if (n <= PAYLOAD_SCRATCH.length) {
    for (let i = 0; i < n; i += 1) {
      const c = str.charCodeAt(i);
      if (c >= 0x80) return TEXT_ENCODER.encode(str);
      PAYLOAD_SCRATCH[i] = c;
    }
    return PAYLOAD_SCRATCH;
  }
  return TEXT_ENCODER.encode(str);
}

function formatSha256Hex(state) {
  let out = "sha256=";
  for (let i = 0; i < 8; i += 1) {
    const v = state[i];
    out +=
      HEX_LUT[(v >>> 24) & 0xff] +
      HEX_LUT[(v >>> 16) & 0xff] +
      HEX_LUT[(v >>> 8) & 0xff] +
      HEX_LUT[v & 0xff];
  }
  return out;
}

function computeEdgeSignatureSync(secret, ts, nonce, method, path, clientIp, verifiedBot) {
  const { ipadState, opadState } = getHmacState(secret);
  const payload = `${ts}.${nonce}.${method.toUpperCase()}.${path}.${clientIp}.${verifiedBot ? "1" : "0"}`;
  const bytes = encodePayloadBytes(payload);
  const len = bytes === PAYLOAD_SCRATCH ? payload.length : bytes.length;
  SHA_S.set(ipadState);
  sha256Finish(SHA_S, bytes, len, 64);
  for (let i = 0; i < 8; i += 1) SHA_W[i] = SHA_S[i];
  SHA_W[8] = -2147483648;
  SHA_W.fill(0, 9, 15);
  SHA_W[15] = 768;
  SHA_S.set(opadState);
  sha256CompressWords(SHA_S, SHA_W);
  return formatSha256Hex(SHA_S);
}

export async function computeEdgeSignature(secret, ts, nonce, method, path, clientIp, verifiedBot) {
  return computeEdgeSignatureSync(secret, ts, nonce, method, path, clientIp, verifiedBot);
}

function currentEpochSecStr() {
  const sec = Math.floor(Date.now() / 1000);
  if (sec !== cachedTsSec) {
    cachedTsSec = sec;
    cachedTsStr = String(sec);
  }
  return cachedTsStr;
}

function prepareShieldHeaders(request, edgeSecret, method, path) {
  const headers = new Headers();
  const rawIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "0.0.0.0";
  const comma = rawIp.indexOf(",");
  const clientIp = (comma === -1 ? rawIp : rawIp.slice(0, comma)).trim() || "0.0.0.0";
  headers.set("x-forwarded-for", clientIp);

  const ua = request.headers.get("user-agent");
  if (ua) headers.set("user-agent", ua.slice(0, 512));
  const accept = request.headers.get("accept");
  if (accept) headers.set("accept", accept.slice(0, 256));

  if (edgeSecret) {
    const ts = currentEpochSecStr();
    const nonce = generateNonce();
    headers.set("x-shield-edge-ts", ts);
    headers.set("x-shield-nonce", nonce);
    headers.set("x-shield-edge-sig", computeEdgeSignatureSync(edgeSecret, ts, nonce, method, path, clientIp, false));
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

function resolveWireTarget(shieldOrigin, cleanOrigin, rawPath) {
  if (cleanOrigin && rawPath.charCodeAt(0) === 47 && !UNSAFE_WIRE_PATH_RE.test(rawPath)) {
    return { href: `${shieldOrigin}${rawPath}`, pathname: rawPath };
  }
  const wireUrl = new URL(`${shieldOrigin}${rawPath}`);
  return { href: wireUrl.href, pathname: wireUrl.pathname };
}

async function handlePrecheckOrigin(request, resolved, fetchImpl) {
  try {
    const headers = prepareShieldHeaders(request, resolved.edgeSecret, "GET", "/internal/shield/check");
    const checkResp = await fetchWithTimeout(
      fetchImpl,
      `${resolved.shieldOrigin}/internal/shield/check`,
      { method: "GET", headers },
      resolved.cfg.timeoutMs
    );
    if (checkResp.status === 403) return checkResp;
  } catch {
    // Fail open on timeout or network error
  }
  return fetchImpl(request);
}

async function forwardToShield(request, decision, method, rawPath, resolved, fetchImpl) {
  const wire = resolveWireTarget(resolved.shieldOrigin, resolved.cleanOrigin, rawPath);
  const headers = prepareShieldHeaders(request, resolved.edgeSecret, method, wire.pathname);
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
    const shieldResp = await fetchWithTimeout(fetchImpl, wire.href, init, resolved.cfg.timeoutMs);
    if (shieldResp.status >= 500 || shieldResp.headers.get("x-shield-decision") === "pass-real") {
      return degradeDecoyNotFound();
    }
    return shieldResp;
  } catch {
    return degradeDecoyNotFound();
  }
}

export function handleRequest(request, env = {}, fetchImpl = globalThis.fetch) {
  const resolved = resolveEnv(env);
  if (!resolved.shieldOrigin || isVerifiedBot(request)) return fetchImpl(request);

  const rawPath = extractRawPathname(request.url);
  const canonical = canonicalizePath(rawPath);
  if (!canonical || isWellKnownPath(canonical)) return fetchImpl(request);

  const method = request.method.toUpperCase();
  const decision = classifyCanonical(canonical, method, resolved.cfg);
  if (decision.kind === "origin") {
    if (resolved.cfg.precheckBlock && decision.reason === "public_route") {
      return handlePrecheckOrigin(request, resolved, fetchImpl);
    }
    return fetchImpl(request);
  }
  return forwardToShield(request, decision, method, rawPath, resolved, fetchImpl);
}

export default {
  fetch: (request, env) => handleRequest(request, env, globalThis.fetch),
};
