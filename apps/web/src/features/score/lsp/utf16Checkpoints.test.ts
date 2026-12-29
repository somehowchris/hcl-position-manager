import assert from "node:assert/strict";
import test from "node:test";
import { definitionFallback } from "./fallbackAnalyzer";
import {
  clampSpanToDoc,
  lineColToUtf16Offset,
  spanFromUtf16,
  utf16OffsetToLineCol,
  utf16OffsetToUtf8Byte,
  utf8ByteOffsetToUtf16,
} from "./utf16";

test("byte checkpoints preserve every interior byte and UTF-16 offset across a split pair", () => {
  const source = "a".repeat(511) + "🧊" + "ü…\ud800x\udc00🚀\n".repeat(180);
  let utf16 = 0;
  let bytes = 0;
  for (const char of source) {
    const width = Buffer.byteLength(char);
    for (let i = 0; i < char.length; i++) {
      assert.equal(utf16OffsetToUtf8Byte(source, utf16 + i), bytes);
    }
    for (let i = 0; i < width; i++) {
      assert.equal(utf8ByteOffsetToUtf16(source, bytes + i), utf16);
    }
    utf16 += char.length;
    bytes += width;
  }
  assert.equal(utf8ByteOffsetToUtf16(source, bytes), source.length);
  assert.equal(utf16OffsetToUtf8Byte(source, source.length), bytes);

  const span = spanFromUtf16(source, 512, 513);
  assert.equal(span.start_byte, 511);
  assert.equal(span.end_byte, 515);
  assert.equal(span.col, 513);
  assert.deepEqual(
    clampSpanToDoc({ ...span, start_utf16: NaN, end_utf16: NaN }, source.length, source),
    { from: 511, to: 513 },
  );
});

test("a slice ending before a low surrogate counts the high surrogate alone", () => {
  for (const size of [511, 512, 513, 1024, 1025]) {
    const source = ("a".repeat(size - 1) + "🚀").slice(0, size);
    const bytes = Buffer.byteLength(source);
    assert.equal(utf16OffsetToUtf8Byte(source, size), bytes);
    assert.equal(utf8ByteOffsetToUtf16(source, bytes), size);
  }
});

test("line lookups keep the actual line start across long lines and split CRLF", () => {
  const source = "\n".repeat(510) + "x\r\n" + "a".repeat(4096) + "\r\n\nend\r";
  const start = 513;
  const end = start + 4096;
  assert.equal(lineColToUtf16Offset(source, 512, Infinity), end);
  assert.equal(lineColToUtf16Offset(source, 512, 2), start + 1);
  assert.equal(lineColToUtf16Offset(source, 511, Infinity), 511);
  assert.equal(lineColToUtf16Offset(source, 513, Infinity), end + 2);
  assert.equal(lineColToUtf16Offset(source, Infinity, Infinity), source.length);
  assert.deepEqual(utf16OffsetToLineCol(source, end + 1), { line: 512, col: 4098 });
  assert.deepEqual(utf16OffsetToLineCol(source, 512), { line: 511, col: 3 });
  assert.deepEqual(utf16OffsetToLineCol(source, start), { line: 512, col: 1 });
});

test("line-only edits switch between dense and sparse chunks without losing CRLF boundaries", () => {
  const dense = "a\r\n\n".repeat(128);
  const sparse = "🧊".repeat(255) + "\r\n";
  for (const first of [dense, sparse, dense]) {
    const source = first + dense + sparse.repeat(10) + dense + "end";
    const lines = source.split(/\r?\n/);
    for (const offset of [source.length, 512, 1024, 1536, 1534, 511, 6144, 6145]) {
      const prefix = source.slice(0, offset);
      const line = prefix.split("\n").length;
      const start = prefix.lastIndexOf("\n") + 1;
      assert.deepEqual(utf16OffsetToLineCol(source, offset), { line, col: offset - start + 1 });
      assert.equal(lineColToUtf16Offset(source, line, 1), start);
      assert.equal(lineColToUtf16Offset(source, line, Infinity), start + lines[line - 1]!.length);
    }
  }
});

test("fractional, non-finite and out-of-range inputs keep the scalar scan semantics", () => {
  const source = "x".repeat(1024) + "\ny\n";
  assert.equal(utf8ByteOffsetToUtf16(source, NaN), source.length);
  assert.equal(utf16OffsetToUtf8Byte(source, Infinity), source.length);
  assert.equal(utf16OffsetToUtf8Byte(source, NaN), 0);
  assert.equal(utf16OffsetToUtf8Byte(source, 1024.75), 1024);
  assert.equal(utf8ByteOffsetToUtf16(source, 1024.75), 1024);
  assert.deepEqual(utf16OffsetToLineCol(source, 1024.75), { line: 2, col: 0.75 });
  assert.deepEqual(utf16OffsetToLineCol(source, NaN), { line: 1, col: NaN });
  assert.equal(lineColToUtf16Offset(source, 1.5, 1.5), 1025.5);
  assert.equal(lineColToUtf16Offset(source, NaN, 4), 3);
  assert.equal(lineColToUtf16Offset(source, 1, NaN), NaN);
  assert.equal(lineColToUtf16Offset(source, -Infinity, -2), 0);
});

test("go to definition replaces both prefixes on equal-length edits and undo", () => {
  const prefix = "# " + "x".repeat(1600);
  const suffix = '\nasset "weth" {}\nposition "p" { receipt_asset = asset.weth }';
  for (const edit of ["aa", "ü\n", "aa"]) {
    const source = prefix + edit + "# " + "y".repeat(600) + suffix;
    const cursor = source.lastIndexOf("weth");
    const span = definitionFallback({ source, cursor_utf16: cursor }).definition?.target_span;
    assert.ok(span);
    const start = source.indexOf('"weth"');
    assert.equal(span.start_byte, Buffer.byteLength(source.slice(0, start)));
    assert.equal(span.line, edit === "aa" ? 2 : 3);
    assert.equal(span.col, 7);
    assert.equal(utf8ByteOffsetToUtf16(source, span.start_byte), start);
    assert.equal(lineColToUtf16Offset(source, span.line, span.col), start);
  }
});
