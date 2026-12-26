/**
 * UTF-8 byte <-> UTF-16 code-unit offset & line/column bridge for CodeMirror 6 + Rust WASM spans.
 *
 * Crucial because starter HCL and comments contain multi-byte UTF-8 characters such as
 * `"0x…"` (U+2026: 3 UTF-8 bytes, 1 UTF-16 code unit), non-breaking hyphens (U+2011),
 * Swiss-German umlauts, or astral Unicode surrogate pairs (4 UTF-8 bytes, 2 UTF-16 units).
 */

import type { SpanDto } from "./types";

function utf8ByteLengthOfCodePoint(cp: number): number {
  if (cp <= 0x7f) return 1;
  if (cp <= 0x7ff) return 2;
  if (cp <= 0xffff) return 3;
  return 4;
}

/**
 * Converts a UTF-8 byte offset in `source` into the exact UTF-16 code-unit offset used by
 * JavaScript strings and CodeMirror 6 documents. Out-of-range offsets clamp cleanly to `[0, source.length]`.
 */
export function utf8ByteOffsetToUtf16(source: string, byteOffset: number): number {
  if (byteOffset <= 0 || source.length === 0) return 0;

  let bytes = 0;
  let i = 0;
  while (i < source.length) {
    if (bytes >= byteOffset) {
      return i;
    }
    const cp = source.codePointAt(i);
    if (cp === undefined) break;
    const stepBytes = utf8ByteLengthOfCodePoint(cp);
    const stepUnits = cp > 0xffff ? 2 : 1;
    if (bytes + stepBytes > byteOffset) {
      return i;
    }
    bytes += stepBytes;
    i += stepUnits;
  }
  return source.length;
}

/**
 * Converts a UTF-16 code-unit offset in `source` into the exact UTF-8 byte offset.
 */
export function utf16OffsetToUtf8Byte(source: string, utf16Offset: number): number {
  const clamped = Math.max(0, Math.min(utf16Offset, source.length));
  let bytes = 0;
  let i = 0;
  while (i < clamped) {
    const cp = source.codePointAt(i);
    if (cp === undefined) break;
    const stepUnits = cp > 0xffff ? 2 : 1;
    if (i + stepUnits > clamped) {
      // Mid-surrogate offset: stop before partial code point
      break;
    }
    bytes += utf8ByteLengthOfCodePoint(cp);
    i += stepUnits;
  }
  return bytes;
}

/**
 * Maps a UTF-16 offset to 1-based `{ line, col }` (handling both LF and CRLF line endings).
 */
export function utf16OffsetToLineCol(
  source: string,
  utf16Offset: number,
): { readonly line: number; readonly col: number } {
  const clamped = Math.max(0, Math.min(utf16Offset, source.length));
  let line = 1;
  let lineStart = 0;
  for (let i = 0; i < clamped; i++) {
    if (source.charCodeAt(i) === 0x0a) {
      line += 1;
      lineStart = i + 1;
    }
  }
  return { line, col: clamped - lineStart + 1 };
}

/**
 * Maps 1-based `{ line, col }` (UTF-16 column) to a clamped UTF-16 offset in `source`.
 */
export function lineColToUtf16Offset(source: string, line: number, col: number): number {
  const targetLine = Math.max(1, line);
  const targetCol = Math.max(1, col);
  let currentLine = 1;
  let lineStart = 0;

  for (let i = 0; i < source.length && currentLine < targetLine; i++) {
    if (source.charCodeAt(i) === 0x0a) {
      currentLine += 1;
      lineStart = i + 1;
    }
  }

  // Find end of this line (excluding trailing \r or \n)
  let lineEnd = source.length;
  for (let i = lineStart; i < source.length; i++) {
    const ch = source.charCodeAt(i);
    if (ch === 0x0a) {
      lineEnd = i > lineStart && source.charCodeAt(i - 1) === 0x0d ? i - 1 : i;
      break;
    }
  }

  return Math.min(lineStart + (targetCol - 1), lineEnd);
}

/**
 * Constructs a complete `SpanDto` from inclusive/exclusive UTF-16 offsets in `source`.
 */
export function spanFromUtf16(source: string, startUtf16: number, endUtf16: number): SpanDto {
  const start = Math.max(0, Math.min(startUtf16, source.length));
  const end = Math.max(start, Math.min(endUtf16, source.length));
  const startByte = utf16OffsetToUtf8Byte(source, start);
  const endByte = utf16OffsetToUtf8Byte(source, end);
  const startLc = utf16OffsetToLineCol(source, start);
  const endLc = utf16OffsetToLineCol(source, end);
  return {
    start_utf16: start,
    end_utf16: end,
    start_byte: startByte,
    end_byte: endByte,
    line: startLc.line,
    col: startLc.col,
    end_line: endLc.line,
    end_col: endLc.col,
    length: Math.max(1, end - start),
  };
}

/**
 * Clamps a wire `SpanDto` safely to a CodeMirror document length.
 * Falls back to UTF-8 byte conversion or line/col only if UTF-16 fields are missing/out-of-bounds.
 */
export function clampSpanToDoc(
  span: SpanDto,
  docLength: number,
  source?: string,
): { readonly from: number; readonly to: number } {
  if (docLength <= 0) return { from: 0, to: 0 };

  let rawFrom = span.start_utf16;
  let rawTo = span.end_utf16;

  if (
    (!Number.isFinite(rawFrom) || !Number.isFinite(rawTo)) &&
    source !== undefined &&
    Number.isFinite(span.start_byte)
  ) {
    rawFrom = utf8ByteOffsetToUtf16(source, span.start_byte);
    rawTo = utf8ByteOffsetToUtf16(source, Math.max(span.start_byte, span.end_byte));
  }

  const from = Math.max(0, Math.min(Math.trunc(rawFrom), docLength));
  const candidateTo = Math.max(from, Math.min(Math.trunc(rawTo), docLength));
  const to =
    candidateTo > from
      ? candidateTo
      : Math.min(docLength, from + Math.max(0, Math.trunc(span.length || 1)));

  return { from, to: Math.max(from, to) };
}
