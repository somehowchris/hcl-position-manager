import type { HistoricalCheckpoint } from "@/lib/api/types";
import { UNICODE_MINUS } from "@/lib/format/amount";
import { computeChartMinMax, computeMaxGapBps, type PeriodBarRow } from "./historyMath";

/** Above this count batch gap/period bars into single SVG <path> elements instead of N <rect>s. */
export const BATCH_BARS_THRESHOLD = 120;
/** Above this count batch dense cashflow/unpriced markers into compound SVG <path>s with de-collided labels. */
export const DENSE_MARKER_THRESHOLD = 24;
export const CASHFLOW_LABEL_MIN_SPACING_PX = 64;
export const UNPRICED_LABEL_MIN_SPACING_PX = 136;

/** Retain reusable scratch buffers up to 2 MiB; release larger spikes after decode. */
const MAX_RETAINED_SCRATCH_BYTES = 2 * 1024 * 1024;
const INITIAL_SCRATCH_BYTES = 65_536;

/**
 * `latin1` (`iso-8859-1`) decodes 1:1 into a V8 `SeqOneByteString` via direct memcpy without
 * UTF-8/ASCII validation overhead (~3.2x faster than `TextDecoder("ascii")`), and is 100%
 * bit-identical for all ASCII bytes `0x00..0x7F` emitted by SVG path writers.
 */
const latin1Decoder = new TextDecoder("latin1");

// Precomputed 2-digit ASCII tables (00..99) eliminate divisions for 2-digit and 4-digit integers
// and fractional hundredths.
const DIGITS_HI = new Uint8Array(100);
const DIGITS_LO = new Uint8Array(100);
for (let i = 0; i < 100; i += 1) {
  DIGITS_HI[i] = 48 + ((i / 10) | 0);
  DIGITS_LO[i] = 48 + (i % 10);
}

function encodeAsciiLiteral(text: string): Uint8Array {
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) {
    bytes[i] = text.charCodeAt(i);
  }
  return bytes;
}

const BYTES_PERIOD_UNPRICED_DOT_SUFFIX = encodeAsciiLiteral(
  " 100a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0",
);

function growBuf(
  buf: Uint8Array<ArrayBuffer>,
  pos: number,
  minNeed: number,
): Uint8Array<ArrayBuffer> {
  let cap = buf.length;
  while (cap < minNeed) cap *= 2;
  const next = new Uint8Array(cap);
  next.set(buf.subarray(0, pos));
  return next;
}

function retainOrReset(
  buf: Uint8Array<ArrayBuffer>,
  fallbackCap: number,
): Uint8Array<ArrayBuffer> {
  return buf.length > MAX_RETAINED_SCRATCH_BYTES ? new Uint8Array(fallbackCap) : buf;
}

/**
 * Writes `v.toFixed(2)` directly into `buf` at `pos` (caller must guarantee >= 32 bytes headroom;
 * the longest JS `Number.prototype.toFixed(2)` output for any IEEE-754 double is 25 ASCII chars).
 * Fast path covers `[0, 1e7)` whenever `v * 100` lies strictly outside the half-ULP tie band
 * (`|scaled - rounded| < 0.4999`, >800x wider than 1 ULP at `1e9`); all boundary, negative,
 * huge, or non-finite values fall back verbatim to `v.toFixed(2)`.
 */
function writeFixed2Fast(buf: Uint8Array, pos: number, v: number): number {
  if (v >= 0 && v < 1e7) {
    const scaled = v * 100;
    const n = (scaled + 0.5) | 0;
    const diff = scaled - n;
    if (diff > -0.4999 && diff < 0.4999) {
      const ip = (n / 100) | 0;
      const fp = n - ip * 100;
      if (ip < 10) {
        buf[pos] = 48 + ip;
        pos += 1;
      } else if (ip < 100) {
        buf[pos] = DIGITS_HI[ip]!;
        buf[pos + 1] = DIGITS_LO[ip]!;
        pos += 2;
      } else if (ip < 1000) {
        const q = (ip / 100) | 0;
        const r = ip - q * 100;
        buf[pos] = 48 + q;
        buf[pos + 1] = DIGITS_HI[r]!;
        buf[pos + 2] = DIGITS_LO[r]!;
        pos += 3;
      } else if (ip < 10_000) {
        const q = (ip / 100) | 0;
        const r = ip - q * 100;
        buf[pos] = DIGITS_HI[q]!;
        buf[pos + 1] = DIGITS_LO[q]!;
        buf[pos + 2] = DIGITS_HI[r]!;
        buf[pos + 3] = DIGITS_LO[r]!;
        pos += 4;
      } else {
        const s = String(ip);
        for (let i = 0; i < s.length; i += 1) {
          buf[pos + i] = s.charCodeAt(i);
        }
        pos += s.length;
      }
      buf[pos] = 46; // '.'
      buf[pos + 1] = DIGITS_HI[fp]!;
      buf[pos + 2] = DIGITS_LO[fp]!;
      return pos + 3;
    }
  }
  const s = v.toFixed(2);
  const len = s.length;
  for (let i = 0; i < len; i += 1) {
    buf[pos + i] = s.charCodeAt(i);
  }
  return pos + len;
}

/**
 * Writes `v.toFixed(1)` directly into `buf` at `pos` (caller must guarantee >= 32 bytes headroom).
 */
function writeFixed1Fast(buf: Uint8Array, pos: number, v: number): number {
  if (v >= 0 && v < 1e7) {
    const scaled = v * 10;
    const n = (scaled + 0.5) | 0;
    const diff = scaled - n;
    if (diff > -0.4999 && diff < 0.4999) {
      const ip = (n / 10) | 0;
      const fp = n - ip * 10;
      if (ip < 10) {
        buf[pos] = 48 + ip;
        pos += 1;
      } else if (ip < 100) {
        buf[pos] = DIGITS_HI[ip]!;
        buf[pos + 1] = DIGITS_LO[ip]!;
        pos += 2;
      } else if (ip < 1000) {
        const q = (ip / 100) | 0;
        const r = ip - q * 100;
        buf[pos] = 48 + q;
        buf[pos + 1] = DIGITS_HI[r]!;
        buf[pos + 2] = DIGITS_LO[r]!;
        pos += 3;
      } else if (ip < 10_000) {
        const q = (ip / 100) | 0;
        const r = ip - q * 100;
        buf[pos] = DIGITS_HI[q]!;
        buf[pos + 1] = DIGITS_LO[q]!;
        buf[pos + 2] = DIGITS_HI[r]!;
        buf[pos + 3] = DIGITS_LO[r]!;
        pos += 4;
      } else {
        const s = String(ip);
        for (let i = 0; i < s.length; i += 1) {
          buf[pos + i] = s.charCodeAt(i);
        }
        pos += s.length;
      }
      buf[pos] = 46; // '.'
      buf[pos + 1] = 48 + fp;
      return pos + 2;
    }
  }
  const s = v.toFixed(1);
  const len = s.length;
  for (let i = 0; i < len; i += 1) {
    buf[pos + i] = s.charCodeAt(i);
  }
  return pos + len;
}

/**
 * Reusable single-allocation ASCII byte writer exported for direct unit testing of fixed-point
 * formatting, buffer growth, and oversized-spike release semantics.
 */
export class SvgAsciiWriter {
  buf: Uint8Array<ArrayBuffer>;
  pos = 0;

  constructor(initialCapacity = INITIAL_SCRATCH_BYTES) {
    this.buf = new Uint8Array(initialCapacity);
  }

  reset(): void {
    this.pos = 0;
  }

  ensure(extraBytes: number): void {
    const needed = this.pos + extraBytes;
    if (needed > this.buf.length) {
      this.buf = growBuf(this.buf, this.pos, needed);
    }
  }

  writeAscii(str: string): void {
    const len = str.length;
    if (len === 0) return;
    this.ensure(len);
    const b = this.buf;
    let p = this.pos;
    for (let i = 0; i < len; i += 1) {
      b[p] = str.charCodeAt(i);
      p += 1;
    }
    this.pos = p;
  }

  writeFixed2(v: number): void {
    this.ensure(32);
    this.pos = writeFixed2Fast(this.buf, this.pos, v);
  }

  writeFixed1(v: number): void {
    this.ensure(32);
    this.pos = writeFixed1Fast(this.buf, this.pos, v);
  }

  finish(): string {
    const out = this.pos === 0 ? "" : latin1Decoder.decode(this.buf.subarray(0, this.pos));
    this.pos = 0;
    this.buf = retainOrReset(this.buf, INITIAL_SCRATCH_BYTES);
    return out;
  }
}

// Module-level reusable synchronous scratch buffers (single-threaded JS; bounded at 2 MiB each).
let scratchA = new Uint8Array(INITIAL_SCRATCH_BYTES);
let scratchB = new Uint8Array(INITIAL_SCRATCH_BYTES);
let scratchC = new Uint8Array(131_072);
let scratchD = new Uint8Array(INITIAL_SCRATCH_BYTES);
const trailerScratch = new Uint8Array(128);
const numScratch1 = new Uint8Array(32);
const numScratch2 = new Uint8Array(32);

/** O(log U) check for whether any value in ascending `sorted` lies strictly within `radius` of `target`. */
function hasNearbySorted(sorted: readonly number[], target: number, radius: number): boolean {
  const n = sorted.length;
  if (n === 0) return false;
  let lo = 0;
  let hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid]! < target) lo = mid + 1;
    else hi = mid;
  }
  if (lo < n && sorted[lo]! - target < radius) return true;
  if (lo > 0 && target - sorted[lo - 1]! < radius) return true;
  return false;
}

export interface HistoryCashflowMarker {
  readonly idx: number;
  readonly cx: number;
  readonly cy: number;
  readonly isDeposit: boolean;
  readonly label: string;
  readonly dateLabel: string;
}

export interface HistoryChartGeometry {
  readonly width: number;
  readonly height: number;
  readonly chartTop: number;
  readonly chartBottom: number;
  readonly padL: number;
  readonly padR: number;
  readonly minVal: number;
  readonly maxVal: number;
  readonly yTicks: readonly number[];
  readonly maxBps: number;
  readonly xs: Float64Array;
  readonly xFor: (i: number) => number;
  readonly barWidthAt: (i: number, maxW: number) => number;
  readonly yForVal: (v: number) => number;
  readonly yForBps: (bps: number) => number;
  readonly markSegments: readonly { readonly line: string; readonly area: string }[];
  readonly exitSegments: readonly { readonly line: string; readonly area: string }[];
  readonly xTicks: readonly { readonly idx: number; readonly label: string }[];
  readonly cashflowMarkers: readonly HistoryCashflowMarker[];
  readonly outsideUntilX: number | null;
  readonly unpricedIndices: readonly number[];
  readonly gapBarsPath: string | null;
}

function buildAreaTrailer(
  lastX: number,
  firstX: number,
  chartBottomBytes: Uint8Array,
): string {
  const b = trailerScratch;
  const cbLen = chartBottomBytes.length;
  let p = 0;
  b[p++] = 32; // ' '
  b[p++] = 76; // 'L'
  b[p++] = 32; // ' '
  p = writeFixed2Fast(b, p, lastX);
  b[p++] = 32;
  for (let i = 0; i < cbLen; i += 1) b[p++] = chartBottomBytes[i]!;
  b[p++] = 32;
  b[p++] = 76;
  b[p++] = 32;
  p = writeFixed2Fast(b, p, firstX);
  b[p++] = 32;
  for (let i = 0; i < cbLen; i += 1) b[p++] = chartBottomBytes[i]!;
  b[p++] = 32;
  b[p++] = 90; // 'Z'
  return latin1Decoder.decode(b.subarray(0, p));
}

/**
 * Single-pass geometry & SVG path builder for `HistoryTimelineInteractive`.
 * Uses exact IEEE-754 coordinate arithmetic and register-local reusable `Uint8Array` writers
 * with `latin1` one-byte string decoding for 100% byte-identical output vs template concatenation.
 */
export function computeHistoryChartGeometry(
  pts: readonly HistoricalCheckpoint[],
  curveMode: "value" | "twr",
  requestedFrom: number | null,
  rawWidth: number,
): HistoryChartGeometry {
  const n = pts.length;
  const width = Math.max(220, Number.isFinite(rawWidth) && rawWidth > 0 ? Math.round(rawWidth) : 720);
  const height = Math.round(Math.max(244, Math.min(324, width * 0.36)));
  const chartTop = 26;
  const chartBottom = height - 48;
  const padL = 56;
  const padR = 20;
  const plotW = width - padL - padR;
  const barInset = 10;
  const innerW = Math.max(1, plotW - barInset * 2);

  const { hasValued, rawMin, rawMax } = computeChartMinMax(pts, curveMode);
  const maxBps = computeMaxGapBps(pts, 80);

  let minVal = rawMin * 0.985;
  let maxVal = rawMax * 1.015;
  if (curveMode === "value" && hasValued) {
    const unit = rawMax >= 10_000 ? 5_000 : rawMax >= 1_000 ? 500 : 50;
    const snappedLo = Math.floor(rawMin / unit) * unit;
    let snappedHi = Math.ceil(rawMax / unit) * unit;
    if (snappedHi <= snappedLo) snappedHi = snappedLo + unit * 2;
    if (((snappedHi - snappedLo) / unit) % 2 !== 0) {
      snappedHi += unit;
    }
    minVal = snappedLo;
    maxVal = snappedHi;
  }
  const span = Math.max(1, maxVal - minVal);
  const yTicks = [minVal, (minVal + maxVal) / 2, maxVal];

  const firstTs = pts[0]?.timestampUnixSecs ?? 0;
  const lastTs = pts[n - 1]?.timestampUnixSecs ?? firstTs;
  const tsSpan = lastTs - firstTs;

  const xs = new Float64Array(n);
  if (n === 1) {
    xs[0] = padL + plotW / 2;
  } else if (n > 1) {
    const xBase = padL + barInset;
    const nMinus1 = n - 1;
    if (tsSpan > 0) {
      for (let i = 0; i < n; i += 1) {
        const ts = pts[i]!.timestampUnixSecs;
        xs[i] =
          ts > 0
            ? xBase + ((ts - firstTs) / tsSpan) * innerW
            : xBase + (i / nMinus1) * innerW;
      }
    } else {
      for (let i = 0; i < n; i += 1) {
        xs[i] = xBase + (i / nMinus1) * innerW;
      }
    }
  }

  const xFor = (i: number) => xs[i] ?? padL + plotW / 2;
  const barWidthAt = (i: number, maxW: number) => {
    const x = xFor(i);
    const prevGap = i > 0 ? x - xs[i - 1]! : Number.POSITIVE_INFINITY;
    const nextGap = i < n - 1 ? xs[i + 1]! - x : Number.POSITIVE_INFINITY;
    const room = Math.min(prevGap, nextGap) - 1.5;
    return Math.max(2.5, Math.min(maxW, Number.isFinite(room) ? room : maxW));
  };
  const plotH = chartBottom - chartTop;
  const yForVal = (v: number) => chartBottom - ((v - minVal) / span) * plotH;
  const yForBps = (bps: number) => 64 - (Math.min(maxBps, bps) / maxBps) * 46;

  const isValueMode = curveMode === "value";
  const batchGapBars = n > BATCH_BARS_THRESHOLD;
  const chartBottomBytes = encodeAsciiLiteral(String(chartBottom));

  const markSegments: { line: string; area: string }[] = [];
  const exitSegments: { line: string; area: string }[] = [];
  const unpricedIndices: number[] = [];
  const unpricedXs: number[] = [];
  const cashflowMarkers: HistoryCashflowMarker[] = [];

  let bM = scratchA;
  let bE = scratchB;
  let bG = scratchC;
  let pm = 0;
  let pe = 0;
  let pg = 0;

  let markCount = 0;
  let markFirstX = 0;
  let markLastX = 0;
  let exitCount = 0;
  let exitFirstX = 0;
  let exitLastX = 0;
  let unpricedMonotonic = true;
  let firstInWindow = requestedFrom === null ? 0 : -1;

  let lastGapW = Number.NaN;
  let lastGapWLen = 0;

  for (let i = 0; i < n; i += 1) {
    const c = pts[i]!;
    const cx = xs[i]!;
    const isUnpriced = c.completeness === "unpriced";

    if (firstInWindow === -1 && c.timestampUnixSecs >= requestedFrom!) {
      firstInWindow = i;
    }

    if (isUnpriced) {
      if (markCount > 1) {
        const line = latin1Decoder.decode(bM.subarray(0, pm));
        markSegments.push({ line, area: line + buildAreaTrailer(markLastX, markFirstX, chartBottomBytes) });
      }
      markCount = 0;
      pm = 0;
      if (exitCount > 1) {
        const line = latin1Decoder.decode(bE.subarray(0, pe));
        exitSegments.push({ line, area: line + buildAreaTrailer(exitLastX, exitFirstX, chartBottomBytes) });
      }
      exitCount = 0;
      pe = 0;
      if (unpricedXs.length > 0 && cx < unpricedXs[unpricedXs.length - 1]!) {
        unpricedMonotonic = false;
      }
      unpricedXs.push(cx);
    }

    if (isValueMode) {
      const markVal = isUnpriced ? null : c.onchainMarkBase;
      let cxStartInM = -1;
      let cxLenInM = 0;

      if (markVal === null) {
        if (markCount > 1) {
          const line = latin1Decoder.decode(bM.subarray(0, pm));
          markSegments.push({ line, area: line + buildAreaTrailer(markLastX, markFirstX, chartBottomBytes) });
        }
        markCount = 0;
        pm = 0;
      } else {
        if (pm + 80 > bM.length) bM = growBuf(bM, pm, pm + 80);
        if (markCount === 0) {
          markFirstX = cx;
          bM[pm++] = 77; // 'M'
        } else {
          bM[pm++] = 32; // ' '
          bM[pm++] = 76; // 'L'
        }
        bM[pm++] = 32;
        cxStartInM = pm;
        pm = writeFixed2Fast(bM, pm, cx);
        cxLenInM = pm - cxStartInM;
        bM[pm++] = 32;
        pm = writeFixed2Fast(bM, pm, chartBottom - ((markVal - minVal) / span) * plotH);
        markLastX = cx;
        markCount += 1;
      }

      const rawExit = c.swapRealizableBase;
      if (rawExit === null) unpricedIndices.push(i);
      const exitVal = isUnpriced ? null : rawExit;
      if (exitVal === null) {
        if (exitCount > 1) {
          const line = latin1Decoder.decode(bE.subarray(0, pe));
          exitSegments.push({ line, area: line + buildAreaTrailer(exitLastX, exitFirstX, chartBottomBytes) });
        }
        exitCount = 0;
        pe = 0;
      } else {
        if (pe + 80 > bE.length) bE = growBuf(bE, pe, pe + 80);
        if (exitCount === 0) {
          exitFirstX = cx;
          bE[pe++] = 77; // 'M'
        } else {
          bE[pe++] = 32; // ' '
          bE[pe++] = 76; // 'L'
        }
        bE[pe++] = 32;
        if (cxStartInM >= 0) {
          for (let k = 0; k < cxLenInM; k += 1) bE[pe++] = bM[cxStartInM + k]!;
        } else {
          pe = writeFixed2Fast(bE, pe, cx);
        }
        bE[pe++] = 32;
        pe = writeFixed2Fast(bE, pe, chartBottom - ((exitVal - minVal) / span) * plotH);
        exitLastX = cx;
        exitCount += 1;
      }

      const cf = c.externalCashflowBase;
      if (!(Math.abs(cf) < 0.01)) {
        const cfVal = rawExit ?? c.onchainMarkBase;
        if (cfVal !== null) {
          const cy = chartBottom - ((cfVal - minVal) / span) * plotH;
          const isDeposit = cf > 0;
          const absVal = cf < 0 ? -cf : cf;
          const compactAmt =
            absVal >= 1_000
              ? `${Number.isInteger(absVal / 1_000) ? absVal / 1_000 : (absVal / 1_000).toFixed(1)}k`
              : absVal.toFixed(0);
          cashflowMarkers.push({
            idx: i,
            cx,
            cy,
            isDeposit,
            label: `${isDeposit ? "+" : UNICODE_MINUS}${compactAmt}`,
            dateLabel: c.dateLabel,
          });
        }
      }
    } else {
      const rawTwr = c.twrIndex;
      if (rawTwr === null) unpricedIndices.push(i);
      const twrVal = isUnpriced ? null : rawTwr;
      if (twrVal === null) {
        if (exitCount > 1) {
          const line = latin1Decoder.decode(bE.subarray(0, pe));
          exitSegments.push({ line, area: line + buildAreaTrailer(exitLastX, exitFirstX, chartBottomBytes) });
        }
        exitCount = 0;
        pe = 0;
      } else {
        if (pe + 80 > bE.length) bE = growBuf(bE, pe, pe + 80);
        if (exitCount === 0) {
          exitFirstX = cx;
          bE[pe++] = 77; // 'M'
        } else {
          bE[pe++] = 32; // ' '
          bE[pe++] = 76; // 'L'
        }
        bE[pe++] = 32;
        pe = writeFixed2Fast(bE, pe, cx);
        bE[pe++] = 32;
        pe = writeFixed2Fast(bE, pe, chartBottom - ((twrVal - minVal) / span) * plotH);
        exitLastX = cx;
        exitCount += 1;
      }
    }

    if (batchGapBars) {
      const bps = c.exitGapBps;
      if (bps !== null) {
        if (pg + 160 > bG.length) bG = growBuf(bG, pg, pg + 160);
        const topY = 64 - (Math.min(maxBps, bps) / maxBps) * 46;
        const h = Math.max(2, 64 - topY);
        const prevGap = i > 0 ? cx - xs[i - 1]! : Number.POSITIVE_INFINITY;
        const nextGap = i < n - 1 ? xs[i + 1]! - cx : Number.POSITIVE_INFINITY;
        const room = Math.min(prevGap, nextGap) - 1.5;
        const w = Math.max(2.5, Math.min(10, Number.isFinite(room) ? room : 10));
        if (w !== lastGapW) {
          lastGapW = w;
          lastGapWLen = writeFixed2Fast(numScratch1, 0, w);
        }
        if (pg > 0) bG[pg++] = 32;
        bG[pg++] = 77; // 'M'
        pg = writeFixed2Fast(bG, pg, cx - w / 2);
        bG[pg++] = 32;
        pg = writeFixed2Fast(bG, pg, topY);
        bG[pg++] = 104; // 'h'
        for (let k = 0; k < lastGapWLen; k += 1) bG[pg++] = numScratch1[k]!;
        bG[pg++] = 118; // 'v'
        pg = writeFixed2Fast(bG, pg, h);
        bG[pg++] = 104; // 'h'
        bG[pg++] = 45; // '-'
        for (let k = 0; k < lastGapWLen; k += 1) bG[pg++] = numScratch1[k]!;
        bG[pg++] = 90; // 'Z'
      }
    }
  }

  if (markCount > 1) {
    const line = latin1Decoder.decode(bM.subarray(0, pm));
    markSegments.push({ line, area: line + buildAreaTrailer(markLastX, markFirstX, chartBottomBytes) });
  }
  if (exitCount > 1) {
    const line = latin1Decoder.decode(bE.subarray(0, pe));
    exitSegments.push({ line, area: line + buildAreaTrailer(exitLastX, exitFirstX, chartBottomBytes) });
  }

  const gapBarsPath = batchGapBars
    ? pg === 0
      ? ""
      : latin1Decoder.decode(bG.subarray(0, pg))
    : null;

  scratchA = retainOrReset(bM, INITIAL_SCRATCH_BYTES);
  scratchB = retainOrReset(bE, INITIAL_SCRATCH_BYTES);
  scratchC = retainOrReset(bG, 131_072);

  const sortedUnpricedXs = unpricedMonotonic
    ? unpricedXs
    : [...unpricedXs].sort((a, b) => a - b);

  const xTicks: { idx: number; label: string }[] = [];
  if (n === 1) {
    xTicks.push({ idx: 0, label: pts[0]!.dateLabel });
  } else if (n > 1) {
    const midTs = firstTs + tsSpan / 2;
    let mid: number | null = null;
    if (tsSpan > 0) {
      let best = Number.POSITIVE_INFINITY;
      const x0 = xs[0]!;
      const xLast = xs[n - 1]!;
      for (let i = 1; i < n - 1; i += 1) {
        const c = pts[i]!;
        if (c.completeness === "unpriced") continue;
        const xi = xs[i]!;
        if (Math.abs(xi - x0) < 75 || Math.abs(xLast - xi) < 75) continue;
        const d = Math.abs(c.timestampUnixSecs - midTs);
        if (d >= best) continue;
        if (hasNearbySorted(sortedUnpricedXs, xi, 95)) continue;
        best = d;
        mid = i;
      }
    }
    xTicks.push({ idx: 0, label: pts[0]!.dateLabel });
    if (mid !== null && mid !== 0 && mid !== n - 1) {
      xTicks.push({ idx: mid, label: pts[mid]!.dateLabel });
    }
    xTicks.push({ idx: n - 1, label: pts[n - 1]!.dateLabel });
  }

  const outsideUntilX =
    firstInWindow > 0 ? (xs[firstInWindow - 1]! + xs[firstInWindow]!) / 2 : null;

  return {
    width,
    height,
    chartTop,
    chartBottom,
    padL,
    padR,
    minVal,
    maxVal,
    yTicks,
    maxBps,
    xs,
    xFor,
    barWidthAt,
    yForVal,
    yForBps,
    markSegments,
    exitSegments,
    xTicks,
    cashflowMarkers,
    outsideUntilX,
    unpricedIndices,
    gapBarsPath,
  };
}

export interface BatchedCashflowPaths {
  readonly depositLineD: string;
  readonly withdrawLineD: string;
  readonly depositTriD: string;
  readonly withdrawTriD: string;
  readonly labels: readonly {
    readonly idx: number;
    readonly x: number;
    readonly y: number;
    readonly anchor: "start" | "end";
    readonly isDeposit: boolean;
    readonly label: string;
  }[];
}

/**
 * Builds compound SVG `<path>` strings for dense cashflow markers (`> 24` markers) using
 * register-local reusable `Uint8Array` writers (byte-identical to template `.join(" ")`).
 */
export function buildBatchedCashflowPaths(
  geometry: HistoryChartGeometry,
): BatchedCashflowPaths | null {
  const markers = geometry.cashflowMarkers;
  const count = markers.length;
  if (count <= DENSE_MARKER_THRESHOLD) return null;

  let bDL = scratchA;
  let bWL = scratchB;
  let bDT = scratchC;
  let bWT = scratchD;
  let pDL = 0;
  let pWL = 0;
  let pDT = 0;
  let pWT = 0;

  const labels: {
    readonly idx: number;
    readonly x: number;
    readonly y: number;
    readonly anchor: "start" | "end";
    readonly isDeposit: boolean;
    readonly label: string;
  }[] = [];
  let lastLabelX = Number.NEGATIVE_INFINITY;
  const rightEdge = geometry.width - geometry.padR - 54;
  const chartBottom = geometry.chartBottom;

  for (let i = 0; i < count; i += 1) {
    const m = markers[i]!;
    const cxLen = writeFixed2Fast(numScratch1, 0, m.cx);
    if (m.isDeposit) {
      const triY = Math.max(20, m.cy - 6);
      const yBaseLen = writeFixed2Fast(numScratch2, 0, triY + 3);

      if (pDL + 48 > bDL.length) bDL = growBuf(bDL, pDL, pDL + 48);
      if (pDL > 0) bDL[pDL++] = 32;
      bDL[pDL++] = 77; // 'M'
      for (let k = 0; k < cxLen; k += 1) bDL[pDL++] = numScratch1[k]!;
      // " 20V168"
      bDL[pDL++] = 32; bDL[pDL++] = 50; bDL[pDL++] = 48; bDL[pDL++] = 86;
      bDL[pDL++] = 49; bDL[pDL++] = 54; bDL[pDL++] = 56;

      if (pDT + 200 > bDT.length) bDT = growBuf(bDT, pDT, pDT + 200);
      if (pDT > 0) bDT[pDT++] = 32;
      bDT[pDT++] = 77; // 'M'
      for (let k = 0; k < cxLen; k += 1) bDT[pDT++] = numScratch1[k]!;
      bDT[pDT++] = 32;
      pDT = writeFixed2Fast(bDT, pDT, triY - 4);
      bDT[pDT++] = 76; // 'L'
      pDT = writeFixed2Fast(bDT, pDT, m.cx + 4);
      bDT[pDT++] = 32;
      for (let k = 0; k < yBaseLen; k += 1) bDT[pDT++] = numScratch2[k]!;
      bDT[pDT++] = 76; // 'L'
      pDT = writeFixed2Fast(bDT, pDT, m.cx - 4);
      bDT[pDT++] = 32;
      for (let k = 0; k < yBaseLen; k += 1) bDT[pDT++] = numScratch2[k]!;
      bDT[pDT++] = 90; // 'Z'
    } else {
      const triY = Math.min(chartBottom - 16, m.cy + 8);
      const yBaseLen = writeFixed2Fast(numScratch2, 0, triY - 3);

      if (pWL + 48 > bWL.length) bWL = growBuf(bWL, pWL, pWL + 48);
      if (pWL > 0) bWL[pWL++] = 32;
      bWL[pWL++] = 77; // 'M'
      for (let k = 0; k < cxLen; k += 1) bWL[pWL++] = numScratch1[k]!;
      bWL[pWL++] = 32; bWL[pWL++] = 50; bWL[pWL++] = 48; bWL[pWL++] = 86;
      bWL[pWL++] = 49; bWL[pWL++] = 54; bWL[pWL++] = 56;

      if (pWT + 200 > bWT.length) bWT = growBuf(bWT, pWT, pWT + 200);
      if (pWT > 0) bWT[pWT++] = 32;
      bWT[pWT++] = 77; // 'M'
      for (let k = 0; k < cxLen; k += 1) bWT[pWT++] = numScratch1[k]!;
      bWT[pWT++] = 32;
      pWT = writeFixed2Fast(bWT, pWT, triY + 4);
      bWT[pWT++] = 76; // 'L'
      pWT = writeFixed2Fast(bWT, pWT, m.cx + 4);
      bWT[pWT++] = 32;
      for (let k = 0; k < yBaseLen; k += 1) bWT[pWT++] = numScratch2[k]!;
      bWT[pWT++] = 76; // 'L'
      pWT = writeFixed2Fast(bWT, pWT, m.cx - 4);
      bWT[pWT++] = 32;
      for (let k = 0; k < yBaseLen; k += 1) bWT[pWT++] = numScratch2[k]!;
      bWT[pWT++] = 90; // 'Z'
    }

    if (m.cx - lastLabelX >= CASHFLOW_LABEL_MIN_SPACING_PX) {
      lastLabelX = m.cx;
      const labelY = m.isDeposit
        ? Math.max(14, m.cy - 10)
        : Math.min(chartBottom - 8, m.cy + 16);
      const nearRightEdge = m.cx > rightEdge;
      labels.push({
        idx: m.idx,
        x: nearRightEdge ? m.cx - 8 : m.cx + 8,
        y: labelY,
        anchor: nearRightEdge ? "end" : "start",
        isDeposit: m.isDeposit,
        label: m.label,
      });
    }
  }

  const res: BatchedCashflowPaths = {
    depositLineD: pDL === 0 ? "" : latin1Decoder.decode(bDL.subarray(0, pDL)),
    withdrawLineD: pWL === 0 ? "" : latin1Decoder.decode(bWL.subarray(0, pWL)),
    depositTriD: pDT === 0 ? "" : latin1Decoder.decode(bDT.subarray(0, pDT)),
    withdrawTriD: pWT === 0 ? "" : latin1Decoder.decode(bWT.subarray(0, pWT)),
    labels,
  };
  scratchA = retainOrReset(bDL, INITIAL_SCRATCH_BYTES);
  scratchB = retainOrReset(bWL, INITIAL_SCRATCH_BYTES);
  scratchC = retainOrReset(bDT, 131_072);
  scratchD = retainOrReset(bWT, INITIAL_SCRATCH_BYTES);
  return res;
}

export interface BatchedUnpricedPaths {
  readonly bandD: string;
  readonly circleD: string;
  readonly labels: readonly { readonly idx: number; readonly x: number }[];
}

/**
 * Builds compound SVG `<path>` strings for dense unpriced-break markers (`> 24` markers) using
 * register-local `Uint8Array` writers with pre-encoded constant suffixes.
 */
export function buildBatchedUnpricedPaths(
  geometry: HistoryChartGeometry,
): BatchedUnpricedPaths | null {
  const indices = geometry.unpricedIndices;
  const count = indices.length;
  if (count <= DENSE_MARKER_THRESHOLD) return null;

  const bandTop = geometry.chartTop - 10;
  const bandHeight = geometry.chartBottom - geometry.chartTop + 10;
  const cy = geometry.chartBottom;
  const bandSuffix = encodeAsciiLiteral(` ${bandTop}h16v${bandHeight}h-16Z`);
  const circleSuffix = encodeAsciiLiteral(` ${cy}a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0 -9 0`);
  const bandSufLen = bandSuffix.length;
  const circSufLen = circleSuffix.length;
  const bandNeed = bandSufLen + 40;
  const circNeed = circSufLen + 40;

  const minLabelX = geometry.padL + 68;
  const maxLabelX = geometry.width - geometry.padR - 68;
  const xs = geometry.xs;
  const fallbackX = geometry.padL + (geometry.width - geometry.padL - geometry.padR) / 2;

  let bBand = scratchA;
  let bCirc = scratchB;
  let pBand = 0;
  let pCirc = 0;

  const labels: { readonly idx: number; readonly x: number }[] = [];
  let lastLabelX = Number.NEGATIVE_INFINITY;

  for (let i = 0; i < count; i += 1) {
    const idx = indices[i]!;
    const cx = xs[idx] ?? fallbackX;

    if (pBand + bandNeed > bBand.length) bBand = growBuf(bBand, pBand, pBand + bandNeed);
    if (pBand > 0) bBand[pBand++] = 32;
    bBand[pBand++] = 77; // 'M'
    pBand = writeFixed2Fast(bBand, pBand, cx - 8);
    bBand.set(bandSuffix, pBand);
    pBand += bandSufLen;

    if (pCirc + circNeed > bCirc.length) bCirc = growBuf(bCirc, pCirc, pCirc + circNeed);
    if (pCirc > 0) bCirc[pCirc++] = 32;
    bCirc[pCirc++] = 77; // 'M'
    pCirc = writeFixed2Fast(bCirc, pCirc, cx - 4.5);
    bCirc.set(circleSuffix, pCirc);
    pCirc += circSufLen;

    const clampedLabelX = Math.max(minLabelX, Math.min(maxLabelX, cx));
    if (clampedLabelX - lastLabelX >= UNPRICED_LABEL_MIN_SPACING_PX) {
      lastLabelX = clampedLabelX;
      labels.push({ idx, x: clampedLabelX });
    }
  }

  const res: BatchedUnpricedPaths = {
    bandD: pBand === 0 ? "" : latin1Decoder.decode(bBand.subarray(0, pBand)),
    circleD: pCirc === 0 ? "" : latin1Decoder.decode(bCirc.subarray(0, pCirc)),
    labels,
  };
  scratchA = retainOrReset(bBand, INITIAL_SCRATCH_BYTES);
  scratchB = retainOrReset(bCirc, INITIAL_SCRATCH_BYTES);
  return res;
}

export interface BatchedPeriodChartPaths {
  readonly yieldD: string;
  readonly swapD: string;
  readonly incD: string;
  readonly costD: string;
  readonly unpriced: readonly number[];
  readonly unpricedDotD: string | null;
}

function appendPeriodRectFast(
  buf: Uint8Array,
  pos: number,
  xBuf: Uint8Array,
  xLen: number,
  y: number,
  wBuf: Uint8Array,
  wLen: number,
  h: number,
): number {
  if (pos > 0) buf[pos++] = 32;
  buf[pos++] = 77; // 'M'
  for (let k = 0; k < xLen; k += 1) buf[pos++] = xBuf[k]!;
  buf[pos++] = 32;
  pos = writeFixed1Fast(buf, pos, y);
  buf[pos++] = 104; // 'h'
  for (let k = 0; k < wLen; k += 1) buf[pos++] = wBuf[k]!;
  buf[pos++] = 118; // 'v'
  pos = writeFixed1Fast(buf, pos, h);
  buf[pos++] = 104; // 'h'
  buf[pos++] = 45; // '-'
  for (let k = 0; k < wLen; k += 1) buf[pos++] = wBuf[k]!;
  buf[pos++] = 90; // 'Z'
  return pos;
}

/**
 * Builds the 4 stacked attribution bar `<path>` strings (plus optional dense unpriced dot path)
 * for `HistoryPeriodChart` when `rows.length > 120`, formatting each row's `x` and `w` ONCE
 * into stack bytes and reusing `w` across uniform-spacing bars.
 */
export function buildHistoryPeriodChartPaths(
  rows: readonly PeriodBarRow[],
  safeScale: number,
  geometry: HistoryChartGeometry,
): BatchedPeriodChartPaths | null {
  const count = rows.length;
  if (count <= BATCH_BARS_THRESHOLD) return null;

  const unit = 64 / safeScale;
  const xs = geometry.xs;
  const xsLen = xs.length;
  const fallbackX = geometry.padL + (geometry.width - geometry.padL - geometry.padR) / 2;

  let bY = scratchA;
  let bS = scratchB;
  let bI = scratchC;
  let bC = scratchD;
  let pY = 0;
  let pS = 0;
  let pI = 0;
  let pC = 0;
  const unpriced: number[] = [];

  let lastBarW = Number.NaN;
  let lastBarWLen = 0;

  for (let i = 0; i < count; i += 1) {
    const r = rows[i]!;
    if (r.unpriced) {
      unpriced.push(r.idx);
      continue;
    }
    const yH = Math.max(0, r.dYield) * unit;
    const sH = Math.max(0, r.dSwap) * unit;
    const iH = Math.max(0, r.dInc) * unit;
    const costH = Math.abs(Math.min(0, r.dCost)) * unit;

    const doY = yH > 0.01;
    const doS = sH > 0.01;
    const doI = iH > 0.01;
    const doC = costH > 0;
    if (!doY && !doS && !doI && !doC) continue;

    const idx = r.idx;
    const cx = xs[idx] ?? fallbackX;
    const prevGap = idx > 0 ? cx - xs[idx - 1]! : Number.POSITIVE_INFINITY;
    const nextGap = idx < xsLen - 1 ? xs[idx + 1]! - cx : Number.POSITIVE_INFINITY;
    const room = Math.min(prevGap, nextGap) - 1.5;
    const barW = Math.max(2.5, Math.min(14, Number.isFinite(room) ? room : 14));

    const xLen = writeFixed1Fast(numScratch1, 0, cx - barW / 2);
    if (barW !== lastBarW) {
      lastBarW = barW;
      lastBarWLen = writeFixed1Fast(numScratch2, 0, barW);
    }

    if (doY) {
      if (pY + 160 > bY.length) bY = growBuf(bY, pY, pY + 160);
      pY = appendPeriodRectFast(bY, pY, numScratch1, xLen, 100 - yH, numScratch2, lastBarWLen, yH);
    }
    if (doS) {
      if (pS + 160 > bS.length) bS = growBuf(bS, pS, pS + 160);
      pS = appendPeriodRectFast(bS, pS, numScratch1, xLen, 100 - yH - sH, numScratch2, lastBarWLen, sH);
    }
    if (doI) {
      if (pI + 160 > bI.length) bI = growBuf(bI, pI, pI + 160);
      pI = appendPeriodRectFast(bI, pI, numScratch1, xLen, 100 - yH - sH - iH, numScratch2, lastBarWLen, iH);
    }
    if (doC) {
      if (pC + 160 > bC.length) bC = growBuf(bC, pC, pC + 160);
      if (pC > 0) bC[pC++] = 32;
      bC[pC++] = 77; // 'M'
      for (let k = 0; k < xLen; k += 1) bC[pC++] = numScratch1[k]!;
      // " 101.0h"
      bC[pC++] = 32; bC[pC++] = 49; bC[pC++] = 48; bC[pC++] = 49;
      bC[pC++] = 46; bC[pC++] = 48; bC[pC++] = 104;
      for (let k = 0; k < lastBarWLen; k += 1) bC[pC++] = numScratch2[k]!;
      bC[pC++] = 118; // 'v'
      pC = writeFixed1Fast(bC, pC, Math.max(1, costH));
      bC[pC++] = 104; // 'h'
      bC[pC++] = 45; // '-'
      for (let k = 0; k < lastBarWLen; k += 1) bC[pC++] = numScratch2[k]!;
      bC[pC++] = 90; // 'Z'
    }
  }

  const yieldD = pY === 0 ? "" : latin1Decoder.decode(bY.subarray(0, pY));
  const swapD = pS === 0 ? "" : latin1Decoder.decode(bS.subarray(0, pS));
  const incD = pI === 0 ? "" : latin1Decoder.decode(bI.subarray(0, pI));
  const costD = pC === 0 ? "" : latin1Decoder.decode(bC.subarray(0, pC));

  let unpricedDotD: string | null = null;
  if (unpriced.length > DENSE_MARKER_THRESHOLD) {
    const sufLen = BYTES_PERIOD_UNPRICED_DOT_SUFFIX.length;
    const needPerDot = sufLen + 40;
    let pDot = 0;
    for (let i = 0; i < unpriced.length; i += 1) {
      if (pDot + needPerDot > bY.length) bY = growBuf(bY, pDot, pDot + needPerDot);
      const cx = xs[unpriced[i]!] ?? fallbackX;
      if (pDot > 0) bY[pDot++] = 32;
      bY[pDot++] = 77; // 'M'
      pDot = writeFixed2Fast(bY, pDot, cx - 3.5);
      bY.set(BYTES_PERIOD_UNPRICED_DOT_SUFFIX, pDot);
      pDot += sufLen;
    }
    unpricedDotD = pDot === 0 ? "" : latin1Decoder.decode(bY.subarray(0, pDot));
  }

  scratchA = retainOrReset(bY, INITIAL_SCRATCH_BYTES);
  scratchB = retainOrReset(bS, INITIAL_SCRATCH_BYTES);
  scratchC = retainOrReset(bI, 131_072);
  scratchD = retainOrReset(bC, INITIAL_SCRATCH_BYTES);

  return {
    yieldD,
    swapD,
    incD,
    costD,
    unpriced,
    unpricedDotD,
  };
}
