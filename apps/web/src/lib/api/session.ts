/**
 * Per-Caller Session Isolation for the Glacier Workbench (GPT-6.2-sol Round-2 `M1`).
 *
 * `hpm-api` accepts `X-HPM-Session: <HPM_SESSION_TOKEN>:<caller_sid>` (with `caller_sid` matching
 * `^[a-fA-F0-9_-]{16,64}$`) and isolates every strategy cache AND the SSE / WS streams by the
 * BLAKE3 hash of that full value. This module gives every browser its own `caller_sid`:
 *
 * - Cookie `hpm_sid` = `<32-hex random sid>.<base64url HMAC-SHA256(sid)>`, `HttpOnly;
 *   SameSite=Strict; Path=/` (+ `Secure` over HTTPS). The HMAC key is
 *   `HPM_SESSION_COOKIE_SECRET`, falling back to `HPM_SESSION_TOKEN` (server-side only).
 * - Verification recomputes the HMAC and compares it in constant time; anything malformed,
 *   truncated or forged yields `null` (fail closed).
 * - Pure Web Crypto (`crypto.subtle`, `crypto.getRandomValues`, `btoa`/`atob`), so the same code
 *   runs in Edge middleware, Node route handlers and React Server Components.
 *
 * The shared `HPM_SESSION_TOKEN` is NEVER sent upstream on its own on behalf of a browser: callers
 * without a verified `hpm_sid` get no credentials at all.
 */

export const SESSION_COOKIE_NAME = "hpm_sid";

/**
 * Internal request header carrying the (still HMAC-signed) session cookie value from middleware
 * to the current SSR render. It is stripped from every external request by `middleware.ts`, and
 * readers re-verify the signature, so a spoofed value can never select a foreign bucket.
 */
export const INTERNAL_SID_HEADER = "x-hpm-internal-sid";

/** Caller sid regex accepted by `hpm-api` (`is_valid_caller_sid`). */
export const CALLER_SID_PATTERN = /^[a-fA-F0-9_-]{16,64}$/;

const SID_BYTES = 16;
const SID_PATTERN = /^[a-f0-9]{32}$/;
/** 32-byte HMAC-SHA256 tag → 43 unpadded base64url characters. */
const SIG_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const HMAC_LABEL = "hpm_sid.v1:";

const encoder = new TextEncoder();

let cachedKey: { readonly secret: string; readonly key: Promise<CryptoKey> } | null = null;

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error("Web Crypto (crypto.subtle) is unavailable in this runtime");
  }
  return c.subtle;
}

function importHmacKey(secret: string): Promise<CryptoKey> {
  if (cachedKey && cachedKey.secret === secret) return cachedKey.key;
  const key = subtle().importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  cachedKey = { secret, key };
  return key;
}

async function hmacSid(sid: string, secret: string): Promise<Uint8Array> {
  const key = await importHmacKey(secret);
  const mac = await subtle().sign("HMAC", key, encoder.encode(`${HMAC_LABEL}${sid}`));
  return new Uint8Array(mac);
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array | null {
  try {
    const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Constant-time byte comparison (no early exit on the first differing byte). */
function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Server-side HMAC secret for `hpm_sid`: `HPM_SESSION_COOKIE_SECRET`, else `HPM_SESSION_TOKEN`.
 * Returns `null` when neither is configured (no per-caller sessions can be minted or verified).
 */
export function resolveSessionCookieSecret(): string | null {
  const explicit = process.env.HPM_SESSION_COOKIE_SECRET;
  if (explicit && explicit.length > 0) return explicit;
  const token = process.env.HPM_SESSION_TOKEN;
  return token && token.length > 0 ? token : null;
}

/** The configured `hpm-api` root session token (server-side only), or `null`. */
export function resolveRootSessionToken(): string | null {
  const token = process.env.HPM_SESSION_TOKEN;
  return token && token.length > 0 ? token : null;
}

/** Mints a fresh random caller sid plus its signed cookie value. */
export async function mintSignedSessionCookie(
  secret: string,
): Promise<{ readonly sid: string; readonly cookieValue: string }> {
  const raw = new Uint8Array(SID_BYTES);
  globalThis.crypto.getRandomValues(raw);
  const sid = toHex(raw);
  const sig = toBase64Url(await hmacSid(sid, secret));
  return { sid, cookieValue: `${sid}.${sig}` };
}

export const VERIFIED_SESSION_CACHE_MAX_SECRETS = 4;
export const VERIFIED_SESSION_CACHE_MAX_ENTRIES = 512;
export const VERIFIED_SESSION_CACHE_TTL_MS = 5 * 60 * 1000;

interface VerifiedSessionEntry {
  readonly sid: string;
  readonly expiresAtMs: number;
}

/**
 * Positive-only bounded LRU cache mapping `secret -> Map<rawCookieValue, Frozen<VerifiedSessionEntry>>`.
 *
 * Security invariants:
 * 1. Populated STRICTLY after constant-time HMAC-SHA256 verification succeeds; malformed,
 *    truncated, foreign-secret, or forged cookies NEVER enter the cache (zero cache-eviction DoS).
 * 2. Bound to BOTH the exact trimmed cookie value AND the exact active signing secret; secret
 *    rotation immediately misses the previous bucket.
 * 3. Every cache hit re-checks `Date.now() < entry.expiresAtMs` and immediately evicts expired
 *    entries so an expired cache entry is never returned.
 * 4. Entries are `Object.freeze`-sealed and callers receive the immutable primitive `sid` string.
 * 5. Pure JS `Map` + `Date.now()` — 100% Edge Runtime, Node, and RSC compatible.
 */
const verifiedSessionCache = new Map<string, Map<string, VerifiedSessionEntry>>();

function lookupVerifiedSession(secret: string, value: string, nowMs: number): string | null {
  const bucket = verifiedSessionCache.get(secret);
  if (!bucket) return null;
  const entry = bucket.get(value);
  if (!entry) return null;
  if (nowMs >= entry.expiresAtMs) {
    bucket.delete(value);
    if (bucket.size === 0) {
      verifiedSessionCache.delete(secret);
    }
    return null;
  }
  // LRU refresh on live hit
  bucket.delete(value);
  bucket.set(value, entry);
  return entry.sid;
}

function rememberVerifiedSession(secret: string, value: string, sid: string, nowMs: number): void {
  let bucket = verifiedSessionCache.get(secret);
  if (!bucket) {
    if (verifiedSessionCache.size >= VERIFIED_SESSION_CACHE_MAX_SECRETS) {
      const oldestSecret = verifiedSessionCache.keys().next().value;
      if (oldestSecret !== undefined) verifiedSessionCache.delete(oldestSecret);
    }
    bucket = new Map<string, VerifiedSessionEntry>();
    verifiedSessionCache.set(secret, bucket);
  }
  if (bucket.has(value)) {
    bucket.delete(value);
  } else if (bucket.size >= VERIFIED_SESSION_CACHE_MAX_ENTRIES) {
    // Evict expired head entries first, then oldest LRU entry to enforce hard cap
    for (const [k, existing] of bucket) {
      if (nowMs >= existing.expiresAtMs) {
        bucket.delete(k);
      } else {
        break;
      }
    }
    while (bucket.size >= VERIFIED_SESSION_CACHE_MAX_ENTRIES) {
      const oldestValue = bucket.keys().next().value;
      if (oldestValue === undefined) break;
      bucket.delete(oldestValue);
    }
  }
  bucket.set(
    value,
    Object.freeze({
      sid,
      expiresAtMs: nowMs + VERIFIED_SESSION_CACHE_TTL_MS,
    }),
  );
}

/**
 * Verifies a signed `hpm_sid` cookie value and returns the validated `caller_sid`, or `null` if
 * the value is missing, malformed or carries a forged / foreign signature.
 */
export async function verifySignedSessionCookie(
  rawCookie: string | null | undefined,
  secret: string | null | undefined,
): Promise<string | null> {
  if (!rawCookie || !secret) return null;
  const value = rawCookie.trim();
  if (value.length !== 32 + 1 + 43) return null;
  const cachedSid = lookupVerifiedSession(secret, value, Date.now());
  if (cachedSid !== null) return cachedSid;
  const dot = value.indexOf(".");
  if (dot !== 32) return null;
  const sid = value.slice(0, dot);
  const sigText = value.slice(dot + 1);
  if (!SID_PATTERN.test(sid) || !SIG_PATTERN.test(sigText)) return null;
  const provided = fromBase64Url(sigText);
  if (!provided || provided.length !== 32) return null;
  let expected: Uint8Array;
  try {
    expected = await hmacSid(sid, secret);
  } catch {
    return null;
  }
  if (constantTimeEqual(provided, expected) && CALLER_SID_PATTERN.test(sid)) {
    rememberVerifiedSession(secret, value, sid, Date.now());
    return sid;
  }
  return null;
}

/** Serializes the `Set-Cookie` value: `hpm_sid=…; Path=/; HttpOnly; SameSite=Strict[; Secure]`. */
export function serializeSessionCookie(cookieValue: string, options: { readonly secure: boolean }): string {
  return `${SESSION_COOKIE_NAME}=${cookieValue}; Path=/; HttpOnly; SameSite=Strict${
    options.secure ? "; Secure" : ""
  }`;
}

/** Builds the per-caller scoped `X-HPM-Session` value `<token>:<caller_sid>`. */
export function scopedSessionHeader(rootToken: string, callerSid: string): string | null {
  if (!rootToken || !CALLER_SID_PATTERN.test(callerSid)) return null;
  return `${rootToken}:${callerSid}`;
}
