import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import { UNICODE_MINUS } from "@/lib/format/amount";
import { computeChartMinMax, computeMaxGapBps, computePeriodBars, type PeriodBarRow } from "./historyMath";
import {
  BATCH_BARS_THRESHOLD,
  buildBatchedCashflowPaths,
  buildBatchedUnpricedPaths,
  buildHistoryPeriodChartPaths,
  CASHFLOW_LABEL_MIN_SPACING_PX,
  computeHistoryChartGeometry,
  DENSE_MARKER_THRESHOLD,
  SvgAsciiWriter,
  UNPRICED_LABEL_MIN_SPACING_PX,
  type HistoryChartGeometry,
} from "./historyChartPaths";

function sha256(text: string): string {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function makeAdversarialSeries(
  count: number,
  opts?: { unpricedMod?: number; cashflowMod?: number; nonMonotonic?: boolean },
): HistoricalCheckpoint[] {
  const unpricedMod = opts?.unpricedMod ?? 17;
  const cashflowMod = opts?.cashflowMod ?? 11;
  const baseTs = 1_700_000_000;
  const pts: HistoricalCheckpoint[] = [];
  for (let i = 0; i < count; i += 1) {
    const unpriced = unpricedMod > 0 && i % unpricedMod === 5;
    const missingExitOnly = !unpriced && i % 53 === 19;
    const missingMarkOnly = !unpriced && i % 67 === 23;
    const tsOffset = opts?.nonMonotonic && i % 29 === 3 ? (i - 2) * 3600 : i * 3600;
    pts.push({
      timestampUnixSecs: baseTs + tsOffset,
      dateLabel: `2025-01-${String((i % 28) + 1).padStart(2, "0")}`,
      chain: "Base",
      blockNumber: 20_000_000 + i * 300,
      blockHash: `0x${i.toString(16).padStart(64, "0")}`,
      onchainMarkBase: unpriced || missingMarkOnly ? null : 50_000 + Math.sin(i * 0.13) * 4_200 + i * 7.35,
      swapRealizableBase:
        unpriced || missingExitOnly ? null : 49_750 + Math.sin(i * 0.13) * 4_180 + i * 7.21,
      exitGapBps: unpriced ? null : (i * 19) % 145,
      twrIndex: unpriced || missingExitOnly ? null : 100 + Math.cos(i * 0.07) * 14.25 + i * 0.005,
      mwrBps: 500,
      externalCashflowBase:
        cashflowMod > 0 && i % cashflowMod === 0
          ? i % (cashflowMod * 2) === 0
            ? 1250 + (i % 7) * 100
            : -(420 + (i % 5) * 130)
          : 0,
      nativeYieldBase: i * 2.55,
      swapFeesBase: i * 0.83,
      incentivesBase: i * 1.17,
      protocolFeesBase: -i * 0.21,
      gasFeesBase: -i * 0.13,
      borrowInterestBase: -i * 0.05,
      realizedPnlBase: i * 1.5,
      unrealizedPnlBase: i * 3.0,
      completeness: unpriced ? "unpriced" : "complete",
    });
  }
  return pts;
}

function referenceGeometry(
  pts: readonly HistoricalCheckpoint[],
  curveMode: "value" | "twr",
  requestedFrom: number | null,
  rawWidth: number,
) {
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
    if (((snappedHi - snappedLo) / unit) % 2 !== 0) snappedHi += unit;
    minVal = snappedLo;
    maxVal = snappedHi;
  }
  const span = Math.max(1, maxVal - minVal);
  const firstTs = pts[0]?.timestampUnixSecs ?? 0;
  const lastTs = pts[pts.length - 1]?.timestampUnixSecs ?? firstTs;
  const tsSpan = lastTs - firstTs;

  const xs = new Float64Array(pts.length);
  for (let i = 0; i < pts.length; i += 1) {
    if (pts.length <= 1) {
      xs[i] = padL + plotW / 2;
    } else {
      const ts = pts[i]!.timestampUnixSecs;
      xs[i] =
        tsSpan > 0 && ts > 0
          ? padL + barInset + ((ts - firstTs) / tsSpan) * innerW
          : padL + barInset + (i / (pts.length - 1)) * innerW;
    }
  }
  const xFor = (i: number) => xs[i] ?? padL + plotW / 2;
  const barWidthAt = (i: number, maxW: number) => {
    const x = xFor(i);
    const prevGap = i > 0 ? x - xs[i - 1]! : Number.POSITIVE_INFINITY;
    const nextGap = i < pts.length - 1 ? xs[i + 1]! - x : Number.POSITIVE_INFINITY;
    const room = Math.min(prevGap, nextGap) - 1.5;
    return Math.max(2.5, Math.min(maxW, Number.isFinite(room) ? room : maxW));
  };
  const yForVal = (v: number) => chartBottom - ((v - minVal) / span) * (chartBottom - chartTop);
  const yForBps = (bps: number) => 64 - (Math.min(maxBps, bps) / maxBps) * 46;

  const buildSegments = (selector: (c: HistoricalCheckpoint) => number | null) => {
    const segments: { line: string; area: string }[] = [];
    let parts: string[] = [];
    let firstX = 0;
    let lastX = 0;
    const finish = () => {
      if (parts.length > 1) {
        const line = parts.join(" ");
        segments.push({
          line,
          area: `${line} L ${lastX.toFixed(2)} ${chartBottom} L ${firstX.toFixed(2)} ${chartBottom} Z`,
        });
      }
      parts = [];
    };
    for (let i = 0; i < pts.length; i += 1) {
      const c = pts[i]!;
      const value = c.completeness === "unpriced" ? null : selector(c);
      if (value === null) {
        finish();
      } else {
        const x = xs[i]!;
        const y = yForVal(value);
        if (parts.length === 0) firstX = x;
        lastX = x;
        parts.push(`${parts.length === 0 ? "M" : "L"} ${x.toFixed(2)} ${y.toFixed(2)}`);
      }
    }
    finish();
    return segments;
  };

  const markSegments = curveMode === "value" ? buildSegments((c) => c.onchainMarkBase) : [];
  const exitSegments =
    curveMode === "value"
      ? buildSegments((c) => c.swapRealizableBase)
      : buildSegments((c) => c.twrIndex);

  const unpricedIndices: number[] = [];
  const unpricedXs: number[] = [];
  for (let i = 0; i < pts.length; i += 1) {
    const c = pts[i]!;
    const val = curveMode === "value" ? c.swapRealizableBase : c.twrIndex;
    if (val === null) unpricedIndices.push(i);
    if (c.completeness === "unpriced") unpricedXs.push(xs[i]!);
  }
  const cashflowMarkers = [];
  if (curveMode === "value") {
    for (let idx = 0; idx < pts.length; idx += 1) {
      const c = pts[idx]!;
      if (Math.abs(c.externalCashflowBase) < 0.01) continue;
      const val = c.swapRealizableBase ?? c.onchainMarkBase;
      if (val === null) continue;
      const cx = xs[idx]!;
      const cy = yForVal(val);
      const isDeposit = c.externalCashflowBase > 0;
      const absVal = Math.abs(c.externalCashflowBase);
      const compactAmt =
        absVal >= 1_000
          ? `${Number.isInteger(absVal / 1_000) ? absVal / 1_000 : (absVal / 1_000).toFixed(1)}k`
          : absVal.toFixed(0);
      cashflowMarkers.push({
        idx,
        cx,
        cy,
        isDeposit,
        label: `${isDeposit ? "+" : UNICODE_MINUS}${compactAmt}`,
        dateLabel: c.dateLabel,
      });
    }
  }
  const firstInWindow =
    requestedFrom !== null ? pts.findIndex((c) => c.timestampUnixSecs >= requestedFrom) : 0;
  const outsideUntilX =
    firstInWindow > 0 ? (xs[firstInWindow - 1]! + xs[firstInWindow]!) / 2 : null;

  let gapBarsPath: string | null = null;
  if (pts.length > BATCH_BARS_THRESHOLD) {
    const parts: string[] = [];
    for (let i = 0; i < pts.length; i += 1) {
      const bps = pts[i]!.exitGapBps;
      if (bps === null) continue;
      const cx = xs[i]!;
      const topY = yForBps(bps);
      const h = Math.max(2, 64 - topY);
      const w = barWidthAt(i, 10);
      parts.push(`M${(cx - w / 2).toFixed(2)} ${topY.toFixed(2)}h${w.toFixed(2)}v${h.toFixed(2)}h-${w.toFixed(2)}Z`);
    }
    gapBarsPath = parts.join(" ");
  }

  return { markSegments, exitSegments, unpricedIndices, cashflowMarkers, outsideUntilX, gapBarsPath };
}

function referenceBatchedCashflows(geometry: HistoryChartGeometry) {
  const markers = geometry.cashflowMarkers;
  if (markers.length <= DENSE_MARKER_THRESHOLD) return null;
  const depositLines: string[] = [];
  const withdrawLines: string[] = [];
  const depositTris: string[] = [];
  const withdrawTris: string[] = [];
  const labels = [];
  let lastLabelX = Number.NEGATIVE_INFINITY;
  for (const m of markers) {
    const cxStr = m.cx.toFixed(2);
    const triY = m.isDeposit
      ? Math.max(20, m.cy - 6)
      : Math.min(geometry.chartBottom - 16, m.cy + 8);
    if (m.isDeposit) {
      depositLines.push(`M${cxStr} 20V168`);
      depositTris.push(
        `M${cxStr} ${(triY - 4).toFixed(2)}L${(m.cx + 4).toFixed(2)} ${(triY + 3).toFixed(2)}L${(m.cx - 4).toFixed(2)} ${(triY + 3).toFixed(2)}Z`,
      );
    } else {
      withdrawLines.push(`M${cxStr} 20V168`);
      withdrawTris.push(
        `M${cxStr} ${(triY + 4).toFixed(2)}L${(m.cx + 4).toFixed(2)} ${(triY - 3).toFixed(2)}L${(m.cx - 4).toFixed(2)} ${(triY - 3).toFixed(2)}Z`,
      );
    }
    if (m.cx - lastLabelX >= CASHFLOW_LABEL_MIN_SPACING_PX) {
      lastLabelX = m.cx;
      const labelY = m.isDeposit
        ? Math.max(14, m.cy - 10)
        : Math.min(geometry.chartBottom - 8, m.cy + 16);
      const nearRightEdge = m.cx > geometry.width - geometry.padR - 54;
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
  return {
    depositLineD: depositLines.join(" "),
    withdrawLineD: withdrawLines.join(" "),
    depositTriD: depositTris.join(" "),
    withdrawTriD: withdrawTris.join(" "),
    labels,
  };
}

function referenceBatchedUnpriced(geometry: HistoryChartGeometry) {
  const indices = geometry.unpricedIndices;
  if (indices.length <= DENSE_MARKER_THRESHOLD) return null;
  const bandTop = geometry.chartTop - 10;
  const bandHeight = geometry.chartBottom - geometry.chartTop + 10;
  const cy = geometry.chartBottom;
  const bandParts: string[] = [];
  const circleParts: string[] = [];
  const labels = [];
  let lastLabelX = Number.NEGATIVE_INFINITY;
  for (const idx of indices) {
    const cx = geometry.xFor(idx);
    bandParts.push(`M${(cx - 8).toFixed(2)} ${bandTop}h16v${bandHeight}h-16Z`);
    circleParts.push(`M${(cx - 4.5).toFixed(2)} ${cy}a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0 -9 0`);
    const clampedLabelX = Math.max(
      geometry.padL + 68,
      Math.min(geometry.width - geometry.padR - 68, cx),
    );
    if (clampedLabelX - lastLabelX >= UNPRICED_LABEL_MIN_SPACING_PX) {
      lastLabelX = clampedLabelX;
      labels.push({ idx, x: clampedLabelX });
    }
  }
  return { bandD: bandParts.join(" "), circleD: circleParts.join(" "), labels };
}

function referencePeriodPaths(
  rows: readonly PeriodBarRow[],
  safeScale: number,
  geometry: HistoryChartGeometry,
) {
  if (rows.length <= BATCH_BARS_THRESHOLD) return null;
  const unit = 64 / safeScale;
  const yieldParts: string[] = [];
  const swapParts: string[] = [];
  const incParts: string[] = [];
  const costParts: string[] = [];
  const unpriced: number[] = [];
  const pushRect = (out: string[], xStr: string, y: number, wStr: string, h: number) => {
    if (h <= 0.01) return;
    out.push(`M${xStr} ${y.toFixed(1)}h${wStr}v${h.toFixed(1)}h-${wStr}Z`);
  };
  for (const r of rows) {
    if (r.unpriced) {
      unpriced.push(r.idx);
      continue;
    }
    const cx = geometry.xFor(r.idx);
    const barW = geometry.barWidthAt(r.idx, 14);
    const xStr = (cx - barW / 2).toFixed(1);
    const wStr = barW.toFixed(1);
    const yH = Math.max(0, r.dYield) * unit;
    const sH = Math.max(0, r.dSwap) * unit;
    const iH = Math.max(0, r.dInc) * unit;
    const costH = Math.abs(Math.min(0, r.dCost)) * unit;
    pushRect(yieldParts, xStr, 100 - yH, wStr, yH);
    pushRect(swapParts, xStr, 100 - yH - sH, wStr, sH);
    pushRect(incParts, xStr, 100 - yH - sH - iH, wStr, iH);
    if (costH > 0) pushRect(costParts, xStr, 101, wStr, Math.max(1, costH));
  }
  let unpricedDotD: string | null = null;
  if (unpriced.length > DENSE_MARKER_THRESHOLD) {
    unpricedDotD = unpriced
      .map((idx) => `M${(geometry.xFor(idx) - 3.5).toFixed(2)} 100a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0`)
      .join(" ");
  }
  return {
    yieldD: yieldParts.join(" "),
    swapD: swapParts.join(" "),
    incD: incParts.join(" "),
    costD: costParts.join(" "),
    unpriced,
    unpricedDotD,
  };
}

test("SvgAsciiWriter writeFixed2 and writeFixed1 match Number.prototype.toFixed across ties, negatives, division boundaries, and non-finite inputs", () => {
  const w = new SvgAsciiWriter(16); // Force repeated dynamic buffer growth too
  const edgeValues = [
    0,
    -0,
    -0.0001,
    -0.004,
    -0.005,
    -0.01,
    -123.456,
    0.004,
    0.0049999999,
    0.005,
    0.0050000001,
    1.005,
    2.675,
    35.855,
    28.99999,
    29,
    29.0,
    29.00001,
    58,
    57.99999,
    99.995,
    99.999,
    100,
    999.995,
    9999.995,
    10000,
    9999999.99,
    9999999.999,
    1e7,
    1e12,
    1e20,
    -1e20,
    1e21,
    Number.MAX_VALUE,
    -Number.MAX_VALUE,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
  ];
  for (const v of edgeValues) {
    w.reset();
    w.writeFixed2(v);
    assert.equal(w.finish(), v.toFixed(2), `writeFixed2 mismatch for ${Object.is(v, -0) ? "-0" : v}`);

    w.reset();
    w.writeFixed1(v);
    assert.equal(w.finish(), v.toFixed(1), `writeFixed1 mismatch for ${Object.is(v, -0) ? "-0" : v}`);
  }

  // Sweep 50,000 exact centi-step & tie-adjacent values (including 29, 58, 116, 232, 2900, 5800...)
  for (let i = 0; i <= 50_000; i += 1) {
    const v1 = i / 200; // hits every .000, .005, .010, .015 tie up to 250.000
    w.reset();
    w.writeFixed2(v1);
    assert.equal(w.finish(), v1.toFixed(2), `sweep writeFixed2 failed at ${v1}`);
    w.reset();
    w.writeFixed1(v1);
    assert.equal(w.finish(), v1.toFixed(1), `sweep writeFixed1 failed at ${v1}`);
  }

  // Verify oversized buffer spike (> 2 MiB) is cleanly shrunk back after finish()
  const spike = new SvgAsciiWriter(16);
  spike.ensure(2 * 1024 * 1024 + 128);
  spike.writeAscii("M0.00 0.00");
  assert.equal(spike.finish(), "M0.00 0.00");
  assert.ok(spike.buf.length <= 65_536, "oversized scratch buffer must be released after finish()");
});

test("computeHistoryChartGeometry and batched SVG path builders match naive reference byte-for-byte", () => {
  const configs: {
    label: string;
    pts: HistoricalCheckpoint[];
    mode: "value" | "twr";
    requestedFrom: number | null;
    width: number;
  }[] = [
    { label: "empty", pts: [], mode: "value", requestedFrom: null, width: 720 },
    { label: "single", pts: makeAdversarialSeries(1), mode: "value", requestedFrom: null, width: 720 },
    { label: "dense-value-365", pts: makeAdversarialSeries(365), mode: "value", requestedFrom: 1_700_036_000, width: 960 },
    { label: "dense-twr-365", pts: makeAdversarialSeries(365), mode: "twr", requestedFrom: null, width: 390 },
    {
      label: "non-monotonic-1200",
      pts: makeAdversarialSeries(1200, { nonMonotonic: true }),
      mode: "value",
      requestedFrom: 1_700_100_000,
      width: 1280,
    },
  ];

  for (const cfg of configs) {
    const actual = computeHistoryChartGeometry(cfg.pts, cfg.mode, cfg.requestedFrom, cfg.width);
    const expected = referenceGeometry(cfg.pts, cfg.mode, cfg.requestedFrom, cfg.width);

    assert.equal(
      sha256(JSON.stringify(actual.markSegments)),
      sha256(JSON.stringify(expected.markSegments)),
      `${cfg.label}: markSegments mismatch`,
    );
    assert.equal(
      sha256(JSON.stringify(actual.exitSegments)),
      sha256(JSON.stringify(expected.exitSegments)),
      `${cfg.label}: exitSegments mismatch`,
    );
    assert.deepEqual(actual.unpricedIndices, expected.unpricedIndices, `${cfg.label}: unpricedIndices`);
    assert.deepEqual(actual.cashflowMarkers, expected.cashflowMarkers, `${cfg.label}: cashflowMarkers`);
    assert.equal(actual.outsideUntilX, expected.outsideUntilX, `${cfg.label}: outsideUntilX`);
    assert.equal(actual.gapBarsPath, expected.gapBarsPath, `${cfg.label}: gapBarsPath`);

    assert.deepEqual(
      buildBatchedCashflowPaths(actual),
      referenceBatchedCashflows(actual),
      `${cfg.label}: batchedCashflows`,
    );
    assert.deepEqual(
      buildBatchedUnpricedPaths(actual),
      referenceBatchedUnpriced(actual),
      `${cfg.label}: batchedUnpriced`,
    );

    const periodBars = computePeriodBars(cfg.pts);
    const safeScale = Number.isFinite(periodBars.scale) && periodBars.scale > 0 ? periodBars.scale : 1;
    assert.deepEqual(
      buildHistoryPeriodChartPaths(periodBars.rows, safeScale, actual),
      referencePeriodPaths(periodBars.rows, safeScale, actual),
      `${cfg.label}: batchedPeriodPaths`,
    );
  }
});
