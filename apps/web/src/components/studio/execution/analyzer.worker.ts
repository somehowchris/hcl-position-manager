// The studio forbids fetch/XHR, even to its own static catalog. Bundle the
// production WASM bytes and pinned catalog in this worker at build time.
import init, * as wasm from "../../../../public/wasm/hpm_wasm.js";
import binary from "../../../../public/wasm/hpm_wasm_bg.wasm?url&inline";
import catalog from "../../../../public/wasm/hpm-catalog.gz.bin?url&inline";
import type { LspWorkerRequest } from "@/features/score/lsp/types";

const BASE64_PAD = 254;
const BASE64_WS = 253;
const BASE64_INVALID = 255;
const BASE64_LUT = new Uint8Array(256).fill(BASE64_INVALID);
{
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < alphabet.length; i += 1) {
    BASE64_LUT[alphabet.charCodeAt(i)] = i;
  }
  BASE64_LUT[61] = BASE64_PAD; // '='
  BASE64_LUT[9] = BASE64_WS; // '\t'
  BASE64_LUT[10] = BASE64_WS; // '\n'
  BASE64_LUT[12] = BASE64_WS; // '\f'
  BASE64_LUT[13] = BASE64_WS; // '\r'
  BASE64_LUT[32] = BASE64_WS; // ' '
}

function decodeBase64LutSlow(base64: string): Uint8Array<ArrayBuffer> {
  const len = base64.length;
  const vals = new Uint8Array(len);
  let count = 0;
  let seenPad = false;
  let padCount = 0;
  for (let i = 0; i < len; i += 1) {
    const code = base64.charCodeAt(i);
    if (code > 127) {
      throw new Error("Invalid base64 character");
    }
    const v = BASE64_LUT[code]!;
    if (v === BASE64_WS) continue;
    if (v === BASE64_PAD) {
      seenPad = true;
      padCount += 1;
      if (padCount > 2) {
        throw new Error("Invalid base64 padding");
      }
      continue;
    }
    if (v === BASE64_INVALID || seenPad) {
      throw new Error("Invalid base64 character");
    }
    vals[count] = v;
    count += 1;
  }
  const rem = count & 3;
  if (rem === 1 || (padCount > 0 && ((count + padCount) & 3) !== 0)) {
    throw new Error("Invalid base64 length");
  }
  const outLen = (count >>> 2) * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(outLen);
  const fullEnd = count - rem;
  let o = 0;
  for (let i = 0; i < fullEnd; i += 4) {
    const triple =
      (vals[i]! << 18) | (vals[i + 1]! << 12) | (vals[i + 2]! << 6) | vals[i + 3]!;
    out[o] = (triple >>> 16) & 0xff;
    out[o + 1] = (triple >>> 8) & 0xff;
    out[o + 2] = triple & 0xff;
    o += 3;
  }
  if (rem === 2) {
    out[o] = (vals[fullEnd]! << 2) | (vals[fullEnd + 1]! >>> 4);
  } else if (rem === 3) {
    const a = vals[fullEnd]!;
    const b = vals[fullEnd + 1]!;
    const c = vals[fullEnd + 2]!;
    out[o] = (a << 2) | (b >>> 4);
    out[o + 1] = ((b & 0x0f) << 4) | (c >>> 2);
  }
  return out;
}

/**
 * Direct 256-entry 4-character Base64 LUT decoder avoiding `atob()`'s intermediate
 * Latin-1 string and `Uint8Array.from`'s per-byte JS callback overhead.
 */
export function decodeBase64Lut(base64: string): Uint8Array<ArrayBuffer> {
  const len = base64.length;
  if (len === 0) return new Uint8Array(0);
  if ((len & 3) !== 0) return decodeBase64LutSlow(base64);

  const pad =
    (base64.charCodeAt(len - 1) === 61 ? 1 : 0) + (base64.charCodeAt(len - 2) === 61 ? 1 : 0);
  const outLen = (len >>> 2) * 3 - pad;
  if (outLen <= 0) return decodeBase64LutSlow(base64);

  const out = new Uint8Array(outLen);
  const fullEnd = pad > 0 ? len - 4 : len;
  let o = 0;
  for (let i = 0; i < fullEnd; i += 4) {
    const c0 = base64.charCodeAt(i);
    const c1 = base64.charCodeAt(i + 1);
    const c2 = base64.charCodeAt(i + 2);
    const c3 = base64.charCodeAt(i + 3);
    if ((c0 | c1 | c2 | c3) > 127) return decodeBase64LutSlow(base64);
    const a = BASE64_LUT[c0]!;
    const b = BASE64_LUT[c1]!;
    const c = BASE64_LUT[c2]!;
    const d = BASE64_LUT[c3]!;
    if (((a | b | c | d) & 0xc0) !== 0) return decodeBase64LutSlow(base64);
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    out[o] = (triple >>> 16) & 0xff;
    out[o + 1] = (triple >>> 8) & 0xff;
    out[o + 2] = triple & 0xff;
    o += 3;
  }

  if (pad > 0) {
    const c0 = base64.charCodeAt(fullEnd);
    const c1 = base64.charCodeAt(fullEnd + 1);
    const c2 = base64.charCodeAt(fullEnd + 2);
    if ((c0 | c1 | c2) > 127) return decodeBase64LutSlow(base64);
    const a = BASE64_LUT[c0]!;
    const b = BASE64_LUT[c1]!;
    if (((a | b) & 0xc0) !== 0) return decodeBase64LutSlow(base64);
    if (pad === 2) {
      out[o] = (a << 2) | (b >>> 4);
      return out;
    }
    const c = BASE64_LUT[c2]!;
    if ((c & 0xc0) !== 0) return decodeBase64LutSlow(base64);
    out[o] = (a << 2) | (b >>> 4);
    out[o + 1] = ((b & 0x0f) << 4) | (c >>> 2);
  }
  return out;
}

interface Uint8ArrayWithFromBase64 {
  fromBase64?: (input: string) => Uint8Array<ArrayBuffer>;
}

/**
 * Decodes a `data:...;base64,<payload>` URL (or raw Base64 payload) into a `Uint8Array`.
 * Uses native `Uint8Array.fromBase64` when available and falls back to `decodeBase64Lut`.
 */
export function decodeBase64DataUrl(dataUrl: string): Uint8Array<ArrayBuffer> {
  const comma = dataUrl.indexOf(",");
  const raw = comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
  if (raw.length === 0) return new Uint8Array(0);
  const fromBase64 = (Uint8Array as unknown as Uint8ArrayWithFromBase64).fromBase64;
  if (typeof fromBase64 === "function") {
    return fromBase64.call(Uint8Array, raw);
  }
  return decodeBase64Lut(raw);
}

async function setup() {
  const wasmBytes = decodeBase64DataUrl(binary);
  const catalogBytes = decodeBase64DataUrl(catalog);
  const [, catalogJson] = await Promise.all([
    init({ module_or_path: wasmBytes }),
    new Response(
      new Blob([catalogBytes]).stream().pipeThrough(new DecompressionStream("gzip")),
    ).text(),
  ]);
  return JSON.parse(wasm.init_catalog(catalogJson)).ok;
}

if (typeof self !== "undefined" && typeof self.postMessage === "function") {
  const ready = setup().catch(() => false);
  self.onmessage = async ({ data, ports }: MessageEvent<LspWorkerRequest>) => {
    const reply = ports[0]!;
    try {
      if (!(await ready) || data.type === "init") return reply.postMessage(null);
      reply.postMessage(JSON.parse(wasm[data.type](JSON.stringify(data.payload))));
    } catch {
      reply.postMessage(null);
    } finally {
      reply.close();
    }
  };
}
