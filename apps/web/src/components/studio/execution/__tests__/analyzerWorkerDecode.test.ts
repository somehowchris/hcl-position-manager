import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type * as Base64DataUrlModule from "../base64DataUrl";

async function loadBase64DataUrlModule(): Promise<typeof Base64DataUrlModule> {
  const directTsUrl = new URL("../base64DataUrl.ts", import.meta.url);
  if (existsSync(fileURLToPath(directTsUrl))) {
    return (await import(directTsUrl.href)) as typeof Base64DataUrlModule;
  }
  return await import("../base64DataUrl");
}

const { decodeBase64DataUrl, decodeBase64Lut } = await loadBase64DataUrlModule();

function legacyUnpack(dataUrl: string): Uint8Array {
  return Uint8Array.from(atob(dataUrl.slice(dataUrl.indexOf(",") + 1)), (c) => c.charCodeAt(0));
}

function toBase64DataUrl(bytes: Uint8Array, mime = "application/octet-stream"): string {
  return `data:${mime};base64,${Buffer.from(bytes).toString("base64")}`;
}

test("decodeBase64DataUrl and decodeBase64Lut match legacy atob across empty, padding, binary, and whitespace cases", () => {
  // Empty payload (with and without data URL prefix).
  assert.deepEqual(decodeBase64DataUrl(""), new Uint8Array(0));
  assert.deepEqual(decodeBase64DataUrl("data:application/octet-stream;base64,"), new Uint8Array(0));
  assert.deepEqual(decodeBase64Lut(""), new Uint8Array(0));
  assert.deepEqual(decodeBase64Lut("   \r\n\t "), new Uint8Array(0));

  // Exhaustive 0..64 byte lengths covering 0, 1, and 2 '=' padding boundaries and every byte 0x00..0xFF.
  for (let len = 0; len <= 64; len += 1) {
    const src = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) {
      src[i] = (i * 37 + len * 13) & 0xff;
    }
    const dataUrl = toBase64DataUrl(src);
    const raw = dataUrl.slice(dataUrl.indexOf(",") + 1);
    const expected = legacyUnpack(dataUrl);

    assert.deepEqual(decodeBase64DataUrl(dataUrl), expected, `fromBase64 mismatch at len=${len}`);
    assert.deepEqual(decodeBase64Lut(raw), expected, `LUT mismatch at len=${len}`);
    assert.deepEqual(decodeBase64DataUrl(raw), expected, `raw payload mismatch at len=${len}`);
  }

  // All 256 byte values in a single buffer.
  const allBytes = Uint8Array.from({ length: 256 }, (_, i) => i);
  const allUrl = toBase64DataUrl(allBytes);
  const allRaw = allUrl.slice(allUrl.indexOf(",") + 1);
  assert.deepEqual(decodeBase64DataUrl(allUrl), allBytes);
  assert.deepEqual(decodeBase64Lut(allRaw), allBytes);

  // Whitespace-interleaved Base64 and unpadded valid tails (matching WHATWG atob).
  const spacedUrl = "data:text/plain;base64,  SGVs\r\n\t bG8g V29y\fbGQ=  ";
  const expectedSpaced = legacyUnpack(spacedUrl);
  assert.deepEqual(decodeBase64DataUrl(spacedUrl), expectedSpaced);
  assert.deepEqual(decodeBase64Lut(spacedUrl.slice(spacedUrl.indexOf(",") + 1)), expectedSpaced);

  for (const unpadded of ["QQ", "QUI", "QUJD", "QUJDRA", "QUJDRU"]) {
    const expected = legacyUnpack(unpadded);
    assert.deepEqual(decodeBase64DataUrl(unpadded), expected);
    assert.deepEqual(decodeBase64Lut(unpadded), expected);
  }

  // Invalid inputs reject cleanly.
  assert.throws(() => decodeBase64Lut("A"));
  assert.throws(() => decodeBase64Lut("AB==="));
  assert.throws(() => decodeBase64Lut("QU!D"));
  assert.throws(() => decodeBase64Lut("Q=JD"));
});

test("decodeBase64DataUrl and decodeBase64Lut match real 2.33 MB WASM binary and pinned gzip catalog byte-for-byte", () => {
  const relativePublicWasmDir = fileURLToPath(new URL("../../../../../public/wasm", import.meta.url));
  const publicWasmDir = existsSync(relativePublicWasmDir)
    ? relativePublicWasmDir
    : path.resolve(process.cwd(), "public/wasm");
  for (const filename of ["hpm_wasm_bg.wasm", "hpm-catalog.gz.bin"]) {
    const expected = new Uint8Array(readFileSync(path.join(publicWasmDir, filename)));
    assert.ok(expected.byteLength > 100_000, `${filename} should be non-trivial`);

    const dataUrl = toBase64DataUrl(expected);
    const raw = dataUrl.slice(dataUrl.indexOf(",") + 1);

    const viaAuto = decodeBase64DataUrl(dataUrl);
    const viaLut = decodeBase64Lut(raw);

    assert.equal(viaAuto.byteLength, expected.byteLength, `${filename} auto length`);
    assert.equal(viaLut.byteLength, expected.byteLength, `${filename} LUT length`);
    assert.equal(Buffer.compare(viaAuto, expected), 0, `${filename} auto byte parity`);
    assert.equal(Buffer.compare(viaLut, expected), 0, `${filename} LUT byte parity`);
  }
});

test("decodeBase64DataUrl falls back cleanly to decodeBase64Lut when Uint8Array.fromBase64 is absent", () => {
  const ctor = Uint8Array as unknown as { fromBase64?: unknown };
  const original = ctor.fromBase64;
  try {
    ctor.fromBase64 = undefined;
    const payload = Uint8Array.from({ length: 1025 }, (_, i) => (i * 17 + 5) & 0xff);
    const dataUrl = toBase64DataUrl(payload);
    const decoded = decodeBase64DataUrl(dataUrl);
    assert.equal(Buffer.compare(decoded, payload), 0);
  } finally {
    ctor.fromBase64 = original;
  }
});
