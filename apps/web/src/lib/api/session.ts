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
 * - Zero-dependency pure-TypeScript FIPS-180-4 SHA-256 + RFC-2104 precomputed `(ipad, opad)`
 *   midstate HMAC-SHA256 with `crypto.getRandomValues` CSPRNG, so the same code runs
 *   synchronously inside `async` helpers across Edge middleware, Node route handlers, and React
 *   Server Components without per-request `crypto.subtle` FFI / microtask round-trips.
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

/**
 * Internal request header set exclusively by `middleware.ts` on Next.js client-side App Router
 * RSC navigations / prefetches (`!isDocumentNavigation`). Stripped from external requests before
 * setting so SSR document loads always render full initial data while client hops reuse the
 * tab-scoped `workbenchCache`.
 */
export const INTERNAL_RSC_HEADER = "x-hpm-internal-rsc";

/** Caller sid regex accepted by `hpm-api` (`is_valid_caller_sid`). */
export const CALLER_SID_PATTERN = /^[a-fA-F0-9_-]{16,64}$/;

const SID_BYTES = 16;
const SID_HEX_LEN = 32;
/** 32-byte HMAC-SHA256 tag -> 43 unpadded base64url characters. */
const SIG_B64URL_LEN = 43;
const COOKIE_VALUE_LEN = SID_HEX_LEN + 1 + SIG_B64URL_LEN;

// Big-endian packed ASCII prefix `"hpm_sid.v1:"` (11 bytes):
// 0x68 0x70 0x6d 0x5f | 0x73 0x69 0x64 0x2e | 0x76 0x31 0x3a
const HMAC_PREFIX_W0 = 0x68706d5f;
const HMAC_PREFIX_W1 = 0x7369642e;
const HMAC_PREFIX_W2_HI = 0x76313a00;
// Total bit length for inner block: (64-byte ipad + 11-byte prefix + 32-byte sid) * 8 = 856.
const HMAC_INNER_BIT_LEN = (64 + 11 + SID_HEX_LEN) * 8;
// Total bit length for outer block: (64-byte opad + 32-byte inner digest) * 8 = 768.
const HMAC_OUTER_BIT_LEN = (64 + 32) * 8;

// FIPS-180-4 SHA-256 round constants and initial hash values.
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

const HEX_DIGITS = "0123456789abcdef";
const HEX_LUT: readonly string[] = Array.from(
  { length: 256 },
  (_, i) => HEX_DIGITS.charAt(i >>> 4) + HEX_DIGITS.charAt(i & 0x0f),
);

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64URL_ENC_CODES = new Uint8Array(64);
const B64URL_DEC = new Int8Array(128).fill(-1);
for (let i = 0; i < 64; i += 1) {
  const code = B64URL_ALPHABET.charCodeAt(i);
  B64URL_ENC_CODES[i] = code;
  B64URL_DEC[code] = i;
}

const encoder = new TextEncoder();

// Module-level synchronous scratch buffers (zero `await` suspension points inside hot paths).
const SHA_W = new Int32Array(64);
const SHA_H = new Int32Array(8);
const SIG_BYTES = new Uint8Array(32);
const RAND_BUF = new Uint8Array(SID_BYTES);
const B64_OUT_CODES: number[] = Array.from({ length: SIG_B64URL_LEN }, () => 0);

interface HmacMidstate {
  readonly secret: string;
  readonly inner: Int32Array;
  readonly outer: Int32Array;
}

let cachedMidstate: HmacMidstate | null = null;

/** 8-way unrolled 32-bit FIPS-180-4 SHA-256 compression function with zero register swaps. */
function sha256CompressBlock(state: Int32Array, w: Int32Array): void {
  for (let i = 16; i < 64; i += 1) {
    const w15 = w[i - 15]!;
    const w2 = w[i - 2]!;
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) | 0;
  }

  let a = state[0]!;
  let b = state[1]!;
  let c = state[2]!;
  let d = state[3]!;
  let e = state[4]!;
  let f = state[5]!;
  let g = state[6]!;
  let h = state[7]!;

  for (let i = 0; i < 64; i += 8) {
    let t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + SHA256_K[i]! + w[i]!) | 0;
    let t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    d = (d + t1) | 0; h = (t1 + t2) | 0;

    t1 = (g + (((d >>> 6) | (d << 26)) ^ ((d >>> 11) | (d << 21)) ^ ((d >>> 25) | (d << 7))) + ((d & e) ^ (~d & f)) + SHA256_K[i + 1]! + w[i + 1]!) | 0;
    t2 = ((((h >>> 2) | (h << 30)) ^ ((h >>> 13) | (h << 19)) ^ ((h >>> 22) | (h << 10))) + ((h & a) ^ (h & b) ^ (a & b))) | 0;
    c = (c + t1) | 0; g = (t1 + t2) | 0;

    t1 = (f + (((c >>> 6) | (c << 26)) ^ ((c >>> 11) | (c << 21)) ^ ((c >>> 25) | (c << 7))) + ((c & d) ^ (~c & e)) + SHA256_K[i + 2]! + w[i + 2]!) | 0;
    t2 = ((((g >>> 2) | (g << 30)) ^ ((g >>> 13) | (g << 19)) ^ ((g >>> 22) | (g << 10))) + ((g & h) ^ (g & a) ^ (h & a))) | 0;
    b = (b + t1) | 0; f = (t1 + t2) | 0;

    t1 = (e + (((b >>> 6) | (b << 26)) ^ ((b >>> 11) | (b << 21)) ^ ((b >>> 25) | (b << 7))) + ((b & c) ^ (~b & d)) + SHA256_K[i + 3]! + w[i + 3]!) | 0;
    t2 = ((((f >>> 2) | (f << 30)) ^ ((f >>> 13) | (f << 19)) ^ ((f >>> 22) | (f << 10))) + ((f & g) ^ (f & h) ^ (g & h))) | 0;
    a = (a + t1) | 0; e = (t1 + t2) | 0;

    t1 = (d + (((a >>> 6) | (a << 26)) ^ ((a >>> 11) | (a << 21)) ^ ((a >>> 25) | (a << 7))) + ((a & b) ^ (~a & c)) + SHA256_K[i + 4]! + w[i + 4]!) | 0;
    t2 = ((((e >>> 2) | (e << 30)) ^ ((e >>> 13) | (e << 19)) ^ ((e >>> 22) | (e << 10))) + ((e & f) ^ (e & g) ^ (f & g))) | 0;
    h = (h + t1) | 0; d = (t1 + t2) | 0;

    t1 = (c + (((h >>> 6) | (h << 26)) ^ ((h >>> 11) | (h << 21)) ^ ((h >>> 25) | (h << 7))) + ((h & a) ^ (~h & b)) + SHA256_K[i + 5]! + w[i + 5]!) | 0;
    t2 = ((((d >>> 2) | (d << 30)) ^ ((d >>> 13) | (d << 19)) ^ ((d >>> 22) | (d << 10))) + ((d & e) ^ (d & f) ^ (e & f))) | 0;
    g = (g + t1) | 0; c = (t1 + t2) | 0;

    t1 = (b + (((g >>> 6) | (g << 26)) ^ ((g >>> 11) | (g << 21)) ^ ((g >>> 25) | (g << 7))) + ((g & h) ^ (~g & a)) + SHA256_K[i + 6]! + w[i + 6]!) | 0;
    t2 = ((((c >>> 2) | (c << 30)) ^ ((c >>> 13) | (c << 19)) ^ ((c >>> 22) | (c << 10))) + ((c & d) ^ (c & e) ^ (d & e))) | 0;
    f = (f + t1) | 0; b = (t1 + t2) | 0;

    t1 = (a + (((f >>> 6) | (f << 26)) ^ ((f >>> 11) | (f << 21)) ^ ((f >>> 25) | (f << 7))) + ((f & g) ^ (~f & h)) + SHA256_K[i + 7]! + w[i + 7]!) | 0;
    t2 = ((((b >>> 2) | (b << 30)) ^ ((b >>> 13) | (b << 19)) ^ ((b >>> 22) | (b << 10))) + ((b & c) ^ (b & d) ^ (c & d))) | 0;
    e = (e + t1) | 0; a = (t1 + t2) | 0;
  }

  state[0] = (state[0]! + a) | 0;
  state[1] = (state[1]! + b) | 0;
  state[2] = (state[2]! + c) | 0;
  state[3] = (state[3]! + d) | 0;
  state[4] = (state[4]! + e) | 0;
  state[5] = (state[5]! + f) | 0;
  state[6] = (state[6]! + g) | 0;
  state[7] = (state[7]! + h) | 0;
}

/** Full SHA-256 digest used strictly on cold HMAC key derivation when UTF-8(secret) > 64 bytes. */
function sha256Full(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const h = new Int32Array(SHA256_IV);
  const w = new Int32Array(64);
  const len = bytes.length;
  let off = 0;

  while (off + 64 <= len) {
    for (let i = 0; i < 16; i += 1, off += 4) {
      w[i] =
        (bytes[off]! << 24) |
        (bytes[off + 1]! << 16) |
        (bytes[off + 2]! << 8) |
        bytes[off + 3]!;
    }
    sha256CompressBlock(h, w);
  }

  const block = new Uint8Array(64);
  const rem = len - off;
  for (let i = 0; i < rem; i += 1) {
    block[i] = bytes[off + i]!;
  }
  block[rem] = 0x80;
  if (rem >= 56) {
    for (let i = 0; i < 16; i += 1) {
      const o = i << 2;
      w[i] = (block[o]! << 24) | (block[o + 1]! << 16) | (block[o + 2]! << 8) | block[o + 3]!;
    }
    sha256CompressBlock(h, w);
    block.fill(0);
  }

  for (let i = 0; i < 14; i += 1) {
    const o = i << 2;
    w[i] = (block[o]! << 24) | (block[o + 1]! << 16) | (block[o + 2]! << 8) | block[o + 3]!;
  }
  w[14] = Math.floor(len / 0x20000000) | 0;
  w[15] = (len << 3) | 0;
  sha256CompressBlock(h, w);

  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i += 1) {
    const v = h[i]!;
    const o = i << 2;
    out[o] = (v >>> 24) & 0xff;
    out[o + 1] = (v >>> 16) & 0xff;
    out[o + 2] = (v >>> 8) & 0xff;
    out[o + 3] = v & 0xff;
  }
  block.fill(0);
  w.fill(0);
  return out;
}

/**
 * Precomputes and caches the RFC-2104 inner (`key ^ 0x36`) and outer (`key ^ 0x5c`) SHA-256
 * midstates for `secret` so per-request HMAC verification executes only 2 block compressions.
 */
function getHmacMidstate(secret: string): HmacMidstate {
  if (cachedMidstate !== null && cachedMidstate.secret === secret) {
    return cachedMidstate;
  }
  let keyBytes = encoder.encode(secret);
  if (keyBytes.length === 0) {
    throw new Error("HMAC secret must not be empty");
  }
  if (keyBytes.length > 64) {
    keyBytes = sha256Full(keyBytes);
  }
  const keyBlock = new Uint8Array(64);
  keyBlock.set(keyBytes);

  const inner = new Int32Array(SHA256_IV);
  for (let i = 0; i < 16; i += 1) {
    const o = i << 2;
    SHA_W[i] =
      ((keyBlock[o]! ^ 0x36) << 24) |
      ((keyBlock[o + 1]! ^ 0x36) << 16) |
      ((keyBlock[o + 2]! ^ 0x36) << 8) |
      (keyBlock[o + 3]! ^ 0x36);
  }
  sha256CompressBlock(inner, SHA_W);

  const outer = new Int32Array(SHA256_IV);
  for (let i = 0; i < 16; i += 1) {
    const o = i << 2;
    SHA_W[i] =
      ((keyBlock[o]! ^ 0x5c) << 24) |
      ((keyBlock[o + 1]! ^ 0x5c) << 16) |
      ((keyBlock[o + 2]! ^ 0x5c) << 8) |
      (keyBlock[o + 3]! ^ 0x5c);
  }
  sha256CompressBlock(outer, SHA_W);

  keyBlock.fill(0);
  SHA_W.fill(0);

  const entry: HmacMidstate = { secret, inner, outer };
  cachedMidstate = entry;
  return entry;
}

/**
 * Computes `HMAC-SHA256(secret, "hpm_sid.v1:" + sid)` directly from the 32 ASCII bytes starting
 * at index 0 of `sidSource` into module scratch `SHA_H` with zero heap allocations.
 */
function computeSidHmacWords(sidSource: string, secret: string): Int32Array {
  const { inner, outer } = getHmacMidstate(secret);

  // Inner hash: midstate(key ^ 0x36) + "hpm_sid.v1:" (11B) + sid (32B) + 0x80 + 856 bits
  SHA_H[0] = inner[0]!;
  SHA_H[1] = inner[1]!;
  SHA_H[2] = inner[2]!;
  SHA_H[3] = inner[3]!;
  SHA_H[4] = inner[4]!;
  SHA_H[5] = inner[5]!;
  SHA_H[6] = inner[6]!;
  SHA_H[7] = inner[7]!;

  SHA_W[0] = HMAC_PREFIX_W0;
  SHA_W[1] = HMAC_PREFIX_W1;
  SHA_W[2] = HMAC_PREFIX_W2_HI | sidSource.charCodeAt(0);
  SHA_W[3] =
    (sidSource.charCodeAt(1) << 24) |
    (sidSource.charCodeAt(2) << 16) |
    (sidSource.charCodeAt(3) << 8) |
    sidSource.charCodeAt(4);
  SHA_W[4] =
    (sidSource.charCodeAt(5) << 24) |
    (sidSource.charCodeAt(6) << 16) |
    (sidSource.charCodeAt(7) << 8) |
    sidSource.charCodeAt(8);
  SHA_W[5] =
    (sidSource.charCodeAt(9) << 24) |
    (sidSource.charCodeAt(10) << 16) |
    (sidSource.charCodeAt(11) << 8) |
    sidSource.charCodeAt(12);
  SHA_W[6] =
    (sidSource.charCodeAt(13) << 24) |
    (sidSource.charCodeAt(14) << 16) |
    (sidSource.charCodeAt(15) << 8) |
    sidSource.charCodeAt(16);
  SHA_W[7] =
    (sidSource.charCodeAt(17) << 24) |
    (sidSource.charCodeAt(18) << 16) |
    (sidSource.charCodeAt(19) << 8) |
    sidSource.charCodeAt(20);
  SHA_W[8] =
    (sidSource.charCodeAt(21) << 24) |
    (sidSource.charCodeAt(22) << 16) |
    (sidSource.charCodeAt(23) << 8) |
    sidSource.charCodeAt(24);
  SHA_W[9] =
    (sidSource.charCodeAt(25) << 24) |
    (sidSource.charCodeAt(26) << 16) |
    (sidSource.charCodeAt(27) << 8) |
    sidSource.charCodeAt(28);
  SHA_W[10] =
    (sidSource.charCodeAt(29) << 24) |
    (sidSource.charCodeAt(30) << 16) |
    (sidSource.charCodeAt(31) << 8) |
    0x80;
  SHA_W[11] = 0;
  SHA_W[12] = 0;
  SHA_W[13] = 0;
  SHA_W[14] = 0;
  SHA_W[15] = HMAC_INNER_BIT_LEN;
  sha256CompressBlock(SHA_H, SHA_W);

  // Outer hash: midstate(key ^ 0x5c) + 32-byte inner digest + 0x80 + 768 bits
  SHA_W[0] = SHA_H[0]!;
  SHA_W[1] = SHA_H[1]!;
  SHA_W[2] = SHA_H[2]!;
  SHA_W[3] = SHA_H[3]!;
  SHA_W[4] = SHA_H[4]!;
  SHA_W[5] = SHA_H[5]!;
  SHA_W[6] = SHA_H[6]!;
  SHA_W[7] = SHA_H[7]!;
  SHA_W[8] = 0x80000000 | 0;
  SHA_W[9] = 0;
  SHA_W[10] = 0;
  SHA_W[11] = 0;
  SHA_W[12] = 0;
  SHA_W[13] = 0;
  SHA_W[14] = 0;
  SHA_W[15] = HMAC_OUTER_BIT_LEN;

  SHA_H[0] = outer[0]!;
  SHA_H[1] = outer[1]!;
  SHA_H[2] = outer[2]!;
  SHA_H[3] = outer[3]!;
  SHA_H[4] = outer[4]!;
  SHA_H[5] = outer[5]!;
  SHA_H[6] = outer[6]!;
  SHA_H[7] = outer[7]!;
  sha256CompressBlock(SHA_H, SHA_W);

  return SHA_H;
}

function fillRandomBytes(out: Uint8Array): void {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function") {
    throw new Error("Web Crypto (crypto.getRandomValues) is unavailable in this runtime");
  }
  c.getRandomValues(out);
}

/** Encodes the 8 big-endian SHA-256 digest words in `words` into 43 unpadded base64url chars. */
function encodeMacWordsBase64Url(words: Int32Array): string {
  for (let i = 0; i < 8; i += 1) {
    const v = words[i]!;
    const o = i << 2;
    SIG_BYTES[o] = (v >>> 24) & 0xff;
    SIG_BYTES[o + 1] = (v >>> 16) & 0xff;
    SIG_BYTES[o + 2] = (v >>> 8) & 0xff;
    SIG_BYTES[o + 3] = v & 0xff;
  }
  let o = 0;
  for (let i = 0; i < 30; i += 3) {
    const triple = (SIG_BYTES[i]! << 16) | (SIG_BYTES[i + 1]! << 8) | SIG_BYTES[i + 2]!;
    B64_OUT_CODES[o] = B64URL_ENC_CODES[(triple >>> 18) & 0x3f]!;
    B64_OUT_CODES[o + 1] = B64URL_ENC_CODES[(triple >>> 12) & 0x3f]!;
    B64_OUT_CODES[o + 2] = B64URL_ENC_CODES[(triple >>> 6) & 0x3f]!;
    B64_OUT_CODES[o + 3] = B64URL_ENC_CODES[triple & 0x3f]!;
    o += 4;
  }
  const b30 = SIG_BYTES[30]!;
  const b31 = SIG_BYTES[31]!;
  B64_OUT_CODES[40] = B64URL_ENC_CODES[b30 >>> 2]!;
  B64_OUT_CODES[41] = B64URL_ENC_CODES[((b30 & 0x03) << 4) | (b31 >>> 4)]!;
  B64_OUT_CODES[42] = B64URL_ENC_CODES[(b31 & 0x0f) << 2]!;
  return String.fromCharCode.apply(null, B64_OUT_CODES);
}

/**
 * Decodes 43 unpadded base64url chars starting at `start` in `value` directly into `SIG_BYTES`.
 * Preserves exact `SIG_PATTERN` validation and `atob(b64 + "=")` decoding parity.
 */
function decodeSigBase64Url(value: string, start: number): boolean {
  let s = start;
  let bIdx = 0;
  for (let g = 0; g < 10; g += 1) {
    const x0 = value.charCodeAt(s);
    const x1 = value.charCodeAt(s + 1);
    const x2 = value.charCodeAt(s + 2);
    const x3 = value.charCodeAt(s + 3);
    if ((x0 | x1 | x2 | x3) > 127) return false;
    const v0 = B64URL_DEC[x0]!;
    const v1 = B64URL_DEC[x1]!;
    const v2 = B64URL_DEC[x2]!;
    const v3 = B64URL_DEC[x3]!;
    if ((v0 | v1 | v2 | v3) < 0) return false;
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    SIG_BYTES[bIdx] = (triple >>> 16) & 0xff;
    SIG_BYTES[bIdx + 1] = (triple >>> 8) & 0xff;
    SIG_BYTES[bIdx + 2] = triple & 0xff;
    bIdx += 3;
    s += 4;
  }
  const y0 = value.charCodeAt(s);
  const y1 = value.charCodeAt(s + 1);
  const y2 = value.charCodeAt(s + 2);
  if ((y0 | y1 | y2) > 127) return false;
  const u0 = B64URL_DEC[y0]!;
  const u1 = B64URL_DEC[y1]!;
  const u2 = B64URL_DEC[y2]!;
  if ((u0 | u1 | u2) < 0) return false;
  SIG_BYTES[30] = (u0 << 2) | (u1 >>> 4);
  SIG_BYTES[31] = ((u1 & 0x0f) << 4) | (u2 >>> 2);
  return true;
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
  fillRandomBytes(RAND_BUF);
  const sid =
    HEX_LUT[RAND_BUF[0]!]! +
    HEX_LUT[RAND_BUF[1]!]! +
    HEX_LUT[RAND_BUF[2]!]! +
    HEX_LUT[RAND_BUF[3]!]! +
    HEX_LUT[RAND_BUF[4]!]! +
    HEX_LUT[RAND_BUF[5]!]! +
    HEX_LUT[RAND_BUF[6]!]! +
    HEX_LUT[RAND_BUF[7]!]! +
    HEX_LUT[RAND_BUF[8]!]! +
    HEX_LUT[RAND_BUF[9]!]! +
    HEX_LUT[RAND_BUF[10]!]! +
    HEX_LUT[RAND_BUF[11]!]! +
    HEX_LUT[RAND_BUF[12]!]! +
    HEX_LUT[RAND_BUF[13]!]! +
    HEX_LUT[RAND_BUF[14]!]! +
    HEX_LUT[RAND_BUF[15]!]!;
  const sig = encodeMacWordsBase64Url(computeSidHmacWords(sid, secret));
  return { sid, cookieValue: `${sid}.${sig}` };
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
  let value = rawCookie;
  const firstCode = value.charCodeAt(0);
  const lastCode = value.charCodeAt(value.length - 1);
  if (firstCode <= 0x20 || firstCode >= 0x7f || lastCode <= 0x20 || lastCode >= 0x7f) {
    value = rawCookie.trim();
  }
  if (value.length !== COOKIE_VALUE_LEN || value.charCodeAt(SID_HEX_LEN) !== 46 /* '.' */) {
    return null;
  }
  for (let i = 0; i < SID_HEX_LEN; i += 1) {
    const c = value.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) {
      return null;
    }
  }
  if (!decodeSigBase64Url(value, SID_HEX_LEN + 1)) {
    return null;
  }

  let expected: Int32Array;
  try {
    expected = computeSidHmacWords(value, secret);
  } catch {
    return null;
  }

  // Constant-time 32-byte comparison across all 8 words (no early exit on first mismatch).
  let diff = 0;
  for (let i = 0; i < 8; i += 1) {
    const o = i << 2;
    const provided =
      (SIG_BYTES[o]! << 24) |
      (SIG_BYTES[o + 1]! << 16) |
      (SIG_BYTES[o + 2]! << 8) |
      SIG_BYTES[o + 3]!;
    diff |= provided ^ expected[i]!;
  }
  return diff === 0 ? value.slice(0, SID_HEX_LEN) : null;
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
