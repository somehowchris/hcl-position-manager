/**
 * UTF-8 byte <-> UTF-16 code-unit offset & line/column bridge for CodeMirror 6 + Rust WASM spans.
 *
 * Crucial because starter HCL and comments contain multi-byte UTF-8 characters such as
 * `"0x…"` (U+2026: 3 UTF-8 bytes, 1 UTF-16 code unit), non-breaking hyphens (U+2011),
 * Swiss-German umlauts, or astral Unicode surrogate pairs (4 UTF-8 bytes, 2 UTF-16 units).
 */

import type { SpanDto } from "./types";

interface BytePoint {
  readonly utf16: number;
  readonly bytes: number;
}

interface LinePoint {
  readonly utf16: number;
  readonly line: number;
  readonly lineStart: number;
}

const ORIGIN = { utf16: 0, bytes: 0, line: 1, lineStart: 0 };
const STRIDE = 512;
const LINE_SAMPLE_STRIDES = 8;
const MAX_SOURCE_UNITS = 8 * 1024 * 1024;
let indexedSource = "";
let bytePoints: BytePoint[] = [ORIGIN];
let linePoints: LinePoint[] = [ORIGIN];

// Keep one exact source, with at most 16,384 checkpoints per table beyond the origin.
// Build byte and line prefixes independently so a line-only lookup never counts UTF-8 bytes.
function prepareIndex(source: string, key: "utf16" | "bytes" | "line", target: number): boolean {
  const eligible = source.length >= STRIDE && source.length <= MAX_SOURCE_UNITS;
  // Avoid comparing entire equal-length documents for lookups near the top.
  if (
    eligible &&
    target < STRIDE &&
    (key !== "line" || nextLinePoint(source, ORIGIN).line > target)
  ) {
    return false;
  }

  // Switching to a short or oversized document also releases the previous index.
  const next = eligible ? source : "";
  if (next !== indexedSource) {
    bytePoints = [ORIGIN];
    linePoints = [ORIGIN];
  }
  indexedSource = next;
  return eligible;
}

function atOrBefore<K extends string, T extends Record<K, number>>(
  points: readonly T[],
  key: K,
  target: number,
): T {
  let lo = 0;
  let hi = points.length;
  while (lo + 1 < hi) {
    const mid = (lo + hi) >>> 1;
    if (points[mid]![key] <= target) lo = mid;
    else hi = mid;
  }
  return points[lo]!;
}

// A slice can end on a lone high surrogate. Read that final unit directly so a
// low surrogate outside the slice can never contribute to a cached byte count.
function readCodePoint(source: string, i: number): number {
  return i + 1 < source.length ? source.codePointAt(i)! : source.charCodeAt(i);
}

function bytePoint(source: string, key: keyof BytePoint, target: number): BytePoint {
  if (!prepareIndex(source, key, target)) return ORIGIN;

  let last = bytePoints[bytePoints.length - 1]!;
  while (last[key] + STRIDE <= target && last.utf16 + STRIDE <= source.length) {
    let { utf16, bytes } = last;
    const limit = utf16 + STRIDE;
    if (/[\u0080-\uffff]/.test(source.slice(utf16, limit))) {
      // Finish the whole code point if the stride would split a surrogate pair.
      while (utf16 < limit) {
        const cp = readCodePoint(source, utf16);
        bytes += utf8ByteLengthOfCodePoint(cp);
        utf16 += cp > 0xffff ? 2 : 1;
      }
    } else {
      utf16 = limit;
      bytes += STRIDE;
    }
    last = { utf16, bytes };
    bytePoints.push(last);
  }
  return atOrBefore(bytePoints, key, target);
}

function nextLinePoint(source: string, last: LinePoint, sampleStart: LinePoint = ORIGIN): LinePoint {
  const utf16 = last.utf16 + STRIDE;
  let { line, lineStart } = last;
  // Scan the first chunk directly. Keep doing so while recent lines average at most
  // eight units, where repeated short indexOf calls are more expensive.
  if (last.utf16 - sampleStart.utf16 <= (last.line - sampleStart.line) * 8) {
    for (let i = last.utf16; i < utf16; i++) {
      if (source.charCodeAt(i) === 0x0a) {
        line++;
        lineStart = i + 1;
      }
    }
  } else {
    const chunk = source.slice(last.utf16, utf16);
    for (let i = chunk.indexOf("\n"); i !== -1; i = chunk.indexOf("\n", i + 1)) {
      line++;
      lineStart = last.utf16 + i + 1;
    }
  }
  return { utf16, line, lineStart };
}

function linePoint(source: string, key: "utf16" | "line", target: number): LinePoint {
  if (!prepareIndex(source, key, target)) return ORIGIN;

  let last = linePoints[linePoints.length - 1]!;
  while (last[key] <= target && last.utf16 + STRIDE <= source.length) {
    // Smooth out alternating chunks, but let a dense prefix age out on long lines.
    const sampleStart = linePoints[Math.max(0, linePoints.length - 1 - LINE_SAMPLE_STRIDES)]!;
    last = nextLinePoint(source, last, sampleStart);
    linePoints.push(last);
  }
  // The last checkpoint on a line also records its start, even across many strides.
  return atOrBefore(linePoints, key, target);
}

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

  let { bytes, utf16: i } = bytePoint(source, "bytes", byteOffset);
  while (i < source.length) {
    if (bytes >= byteOffset) {
      return i;
    }
    const cp = readCodePoint(source, i);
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
  let { bytes, utf16: i } = bytePoint(source, "utf16", clamped);
  while (i < clamped) {
    const cp = readCodePoint(source, i);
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
  const point = linePoint(source, "utf16", clamped);
  let { line, lineStart } = point;
  for (let i = point.utf16; i < clamped; i++) {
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
  const targetLine = Math.ceil(Math.max(1, line));
  const targetCol = Math.max(1, col);
  const point = linePoint(source, "line", targetLine);
  let { line: currentLine, lineStart } = point;

  for (let i = point.utf16; i < source.length && currentLine < targetLine; i++) {
    if (source.charCodeAt(i) === 0x0a) {
      currentLine += 1;
      lineStart = i + 1;
    }
  }

  // Find end of this line (excluding trailing \r or \n)
  let lineEnd = source.length;
  for (let i = Math.max(lineStart, point.utf16); i < source.length; i++) {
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
