import assert from "node:assert/strict";
import test from "node:test";
import {
  LineByteIndex,
  clampSpanToDoc,
  createLineByteIndex,
  lineColToUtf16Offset,
  spanFromUtf16,
  utf16OffsetToLineCol,
  utf16OffsetToUtf8Byte,
  utf8ByteOffsetToUtf16,
} from "./utf16";

test("utf8/utf16 round-trip handles starter HCL ellipsis U+2026 (3 UTF-8 bytes, 1 UTF-16 code unit)", () => {
  const src = 'workspace "g" {\n  # owner = "0x…" # comment\n  chain = "base"\n}';
  const ellipsisIdx = src.indexOf("…");
  assert.ok(ellipsisIdx > 0);
  const chainIdx = src.indexOf("chain");

  // Before ellipsis: ASCII 1:1
  assert.equal(utf16OffsetToUtf8Byte(src, ellipsisIdx), ellipsisIdx);
  // After ellipsis: UTF-8 byte offset is +2 ahead of UTF-16 offset
  const chainBytes = utf16OffsetToUtf8Byte(src, chainIdx);
  assert.equal(chainBytes, chainIdx + 2);
  assert.equal(utf8ByteOffsetToUtf16(src, chainBytes), chainIdx);

  const span = spanFromUtf16(src, chainIdx, chainIdx + 5);
  assert.equal(span.start_utf16, chainIdx);
  assert.equal(span.end_utf16, chainIdx + 5);
  assert.equal(span.start_byte, chainIdx + 2);
  assert.equal(span.end_byte, chainIdx + 7);
  assert.equal(span.line, 3);
  assert.equal(span.col, 3);
  assert.equal(span.length, 5);
});

test("utf8/utf16 handles Swiss-German umlauts, non-breaking hyphens, and astral surrogate pairs", () => {
  const src = '# Prüfung EIP\u20111559 🧊\nasset "weth" {}';
  const assetIdx = src.indexOf("asset");
  const byteOffset = utf16OffsetToUtf8Byte(src, assetIdx);
  // ü (2B/1u -> +1), U+2011 (3B/1u -> +2), 🧊 (4B/2u -> +2) => total +5 bytes vs UTF-16
  assert.equal(byteOffset, assetIdx + 5);
  assert.equal(utf8ByteOffsetToUtf16(src, byteOffset), assetIdx);

  // Mid-character byte offset snaps cleanly to start of code point
  const cubeIdx = src.indexOf("🧊");
  const cubeByte = utf16OffsetToUtf8Byte(src, cubeIdx);
  assert.equal(utf8ByteOffsetToUtf16(src, cubeByte + 2), cubeIdx);
});

test("line/col mapping handles CRLF and clamps out-of-bounds safely", () => {
  const src = "line1\r\nline2\r\nline3";
  const line2Start = src.indexOf("line2");
  assert.deepEqual(utf16OffsetToLineCol(src, line2Start + 3), { line: 2, col: 4 });
  assert.equal(lineColToUtf16Offset(src, 2, 4), line2Start + 3);
  // Clamp column past line end (excludes \r)
  assert.equal(lineColToUtf16Offset(src, 1, 99), 5);
  // Clamp negative & oversized offsets
  assert.equal(utf8ByteOffsetToUtf16(src, -5), 0);
  assert.equal(utf8ByteOffsetToUtf16(src, 9999), src.length);

  const clamped = clampSpanToDoc(
    {
      start_utf16: 500,
      end_utf16: 600,
      start_byte: 500,
      end_byte: 600,
      line: 10,
      col: 1,
      end_line: 10,
      end_col: 10,
      length: 10,
    },
    src.length,
    src,
  );
  assert.equal(clamped.from, src.length);
  assert.equal(clamped.to, src.length);
});

test("LineByteIndex matches standalone UTF-8/UTF-16/line-col/span functions bit-for-bit across ASCII, Unicode, surrogate pairs, lone surrogates, and CRLF", () => {
  const samples = [
    "",
    'workspace "ascii" {\n  chain = "base"\n}\n',
    "line1\r\nline2\r\nline3",
    '# Prüfung EIP\u20111559 🧊 "0x…" café 日本語\r\nasset "weth" {\n  # trailing\n}',
    "a\u00e4\u2011\u2026\uD83E\uDDCA\r\nb\uD800x\uDC00\n🧊end",
  ];

  for (const src of samples) {
    const idx = createLineByteIndex(src);
    assert.ok(idx instanceof LineByteIndex);
    const expectedAscii = Array.from(src).every((ch) => ch.charCodeAt(0) <= 0x7f);
    assert.equal(idx.isAscii, expectedAscii);

    // Exhaustive UTF-16 offset sweep (including out-of-bounds and mid-surrogate indices)
    for (let i = -2; i <= src.length + 2; i++) {
      assert.equal(idx.utf16OffsetToUtf8Byte(i), utf16OffsetToUtf8Byte(src, i));
      assert.deepEqual(idx.utf16OffsetToLineCol(i), utf16OffsetToLineCol(src, i));
      assert.deepEqual(idx.spanFromUtf16(i, i), spanFromUtf16(src, i, i));
      assert.deepEqual(idx.spanFromUtf16(i, i + 4), spanFromUtf16(src, i, i + 4));
      assert.deepEqual(idx.spanFromUtf16(i, src.length), spanFromUtf16(src, i, src.length));
    }

    // Exhaustive UTF-8 byte offset sweep
    const totalBytes = utf16OffsetToUtf8Byte(src, src.length);
    for (let b = -2; b <= totalBytes + 2; b++) {
      assert.equal(idx.utf8ByteOffsetToUtf16(b), utf8ByteOffsetToUtf16(src, b));
    }

    // Line/col sweep (including past-last-line and past-EOL)
    for (let line = 0; line <= idx.lineStarts.length + 2; line++) {
      for (let col = 0; col <= 16; col++) {
        assert.equal(idx.lineColToUtf16Offset(line, col), lineColToUtf16Offset(src, line, col));
      }
    }
  }
});
