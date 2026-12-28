"use client";

import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import { formatDecimalString, UNICODE_MINUS, type AppLocale } from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";
import { computeChartMinMax, computeMaxGapBps, type PeriodBarRow } from "./historyMath";

export type { PeriodBarRow };

/** Below this count render individual per-checkpoint hit rects; above it use one O(log N) pointer-capture rect. */
const SINGLE_HIT_RECT_THRESHOLD = 64;
/** Above this count batch gap/period bars into single SVG <path> elements instead of N <rect>s. */
const BATCH_BARS_THRESHOLD = 120;
/** Above this count batch dense cashflow/unpriced markers into compound SVG <path>s with de-collided labels. */
const DENSE_MARKER_THRESHOLD = 24;
const CASHFLOW_LABEL_MIN_SPACING_PX = 64;
const UNPRICED_LABEL_MIN_SPACING_PX = 136;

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
  readonly cashflowMarkers: readonly {
    readonly idx: number;
    readonly cx: number;
    readonly cy: number;
    readonly isDeposit: boolean;
    readonly label: string;
    readonly dateLabel: string;
  }[];
  readonly outsideUntilX: number | null;
  readonly unpricedIndices: readonly number[];
  readonly gapBarsPath: string | null;
}

/** O(log N) nearest index lookup on monotonically non-decreasing `xs`. */
export function nearestCheckpointIndex(xs: Float64Array, targetX: number): number {
  const n = xs.length;
  if (n <= 1) return 0;
  let lo = 0;
  let hi = n - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid]! < targetX) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0 && Math.abs(xs[lo - 1]! - targetX) <= Math.abs(xs[lo]! - targetX)) {
    return lo - 1;
  }
  return lo;
}

export function computeHistoryChartGeometry(
  pts: readonly HistoricalCheckpoint[],
  curveMode: "value" | "twr",
  requestedFrom: number | null,
  rawWidth: number,
): HistoryChartGeometry {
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
    const finishSegment = () => {
      if (parts.length > 1) {
        const line = parts.join(" ");
        segments.push({
          line,
          area: `${line} L ${lastX.toFixed(2)} ${chartBottom} L ${firstX.toFixed(2)} ${chartBottom} Z`,
        });
      }
      parts = [];
    };

    for (let index = 0; index < pts.length; index += 1) {
      const checkpoint = pts[index]!;
      const value = checkpoint.completeness === "unpriced" ? null : selector(checkpoint);
      if (value === null) {
        finishSegment();
      } else {
        const x = xs[index]!;
        const y = yForVal(value);
        if (parts.length === 0) firstX = x;
        lastX = x;
        parts.push(`${parts.length === 0 ? "M" : "L"} ${x.toFixed(2)} ${y.toFixed(2)}`);
      }
    }
    finishSegment();
    return segments;
  };

  const markSegments = curveMode === "value" ? buildSegments((c) => c.onchainMarkBase) : [];
  const exitSegments =
    curveMode === "value"
      ? buildSegments((c) => c.swapRealizableBase)
      : buildSegments((c) => c.twrIndex);

  const unpricedIndices: number[] = [];
  const unpricedXs: number[] = [];
  let unpricedMonotonic = true;
  for (let i = 0; i < pts.length; i += 1) {
    const c = pts[i]!;
    const val = curveMode === "value" ? c.swapRealizableBase : c.twrIndex;
    if (val === null) unpricedIndices.push(i);
    if (c.completeness === "unpriced") {
      const ux = xs[i]!;
      if (unpricedXs.length > 0 && ux < unpricedXs[unpricedXs.length - 1]!) {
        unpricedMonotonic = false;
      }
      unpricedXs.push(ux);
    }
  }
  const sortedUnpricedXs = unpricedMonotonic
    ? unpricedXs
    : [...unpricedXs].sort((a, b) => a - b);

  const xTicks: { idx: number; label: string }[] = [];
  if (pts.length === 1) {
    xTicks.push({ idx: 0, label: pts[0]!.dateLabel });
  } else if (pts.length > 1) {
    const midTs = firstTs + tsSpan / 2;
    let mid: number | null = null;
    if (tsSpan > 0) {
      let best = Number.POSITIVE_INFINITY;
      const x0 = xs[0]!;
      const xLast = xs[pts.length - 1]!;
      for (let i = 1; i < pts.length - 1; i += 1) {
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
    const indices = Array.from(
      new Set(mid !== null ? [0, mid, pts.length - 1] : [0, pts.length - 1]),
    );
    for (const i of indices) {
      xTicks.push({ idx: i, label: pts[i]!.dateLabel });
    }
  }

  const cashflowMarkers: {
    idx: number;
    cx: number;
    cy: number;
    isDeposit: boolean;
    label: string;
    dateLabel: string;
  }[] = [];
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
      const label = `${isDeposit ? "+" : UNICODE_MINUS}${compactAmt}`;
      cashflowMarkers.push({ idx, cx, cy, isDeposit, label, dateLabel: c.dateLabel });
    }
  }

  const firstInWindow =
    requestedFrom !== null ? pts.findIndex((c) => c.timestampUnixSecs >= requestedFrom) : 0;
  const outsideUntilX =
    firstInWindow > 0 ? (xs[firstInWindow - 1]! + xs[firstInWindow]!) / 2 : null;

  // For dense series (> 120 checkpoints), build ONE compound SVG path for all gap bars.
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
      const x0 = (cx - w / 2).toFixed(2);
      parts.push(`M${x0} ${topY.toFixed(2)}h${w.toFixed(2)}v${h.toFixed(2)}h-${w.toFixed(2)}Z`);
    }
    gapBarsPath = parts.join(" ");
  }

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

/** Memoized static base layer for the equity / TWR chart — NEVER re-renders on scrub or pin. */
const HistoryNavStaticLayer = memo(function HistoryNavStaticLayer({
  checkpoints,
  geometry,
  curveMode,
  t,
}: {
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly geometry: HistoryChartGeometry;
  readonly curveMode: "value" | "twr";
  readonly t: (key: MessageKey) => string;
}) {
  const showStaticPointDots = checkpoints.length <= SINGLE_HIT_RECT_THRESHOLD;

  const batchedCashflows = useMemo(() => {
    const markers = geometry.cashflowMarkers;
    if (markers.length <= DENSE_MARKER_THRESHOLD) return null;
    const depositLines: string[] = [];
    const withdrawLines: string[] = [];
    const depositTris: string[] = [];
    const withdrawTris: string[] = [];
    const labels: {
      readonly idx: number;
      readonly x: number;
      readonly y: number;
      readonly anchor: "start" | "end";
      readonly isDeposit: boolean;
      readonly label: string;
    }[] = [];
    let lastLabelX = Number.NEGATIVE_INFINITY;

    for (let i = 0; i < markers.length; i += 1) {
      const m = markers[i]!;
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
  }, [geometry]);

  const batchedUnpriced = useMemo(() => {
    const indices = geometry.unpricedIndices;
    if (indices.length <= DENSE_MARKER_THRESHOLD) return null;
    const bandTop = geometry.chartTop - 10;
    const bandHeight = geometry.chartBottom - geometry.chartTop + 10;
    const cy = geometry.chartBottom;
    const bandParts: string[] = [];
    const circleParts: string[] = [];
    const labels: { readonly idx: number; readonly x: number }[] = [];
    let lastLabelX = Number.NEGATIVE_INFINITY;

    for (let i = 0; i < indices.length; i += 1) {
      const idx = indices[i]!;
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

    return {
      bandD: bandParts.join(" "),
      circleD: circleParts.join(" "),
      labels,
    };
  }, [geometry]);

  return (
    <>
      {geometry.outsideUntilX !== null && (
        <g aria-hidden="true">
          <rect
            x={geometry.padL}
            y="18"
            width={Math.max(0, geometry.outsideUntilX - geometry.padL)}
            height={geometry.chartBottom - 18}
            fill="var(--well)"
            fillOpacity="0.8"
          />
          <text x={geometry.padL + 4} y="30" fill="var(--ink-2)" fontSize="11">
            {t("history.outsideWindow")}
          </text>
        </g>
      )}

      {geometry.yTicks.map((val, tIdx) => {
        const y = geometry.yForVal(val);
        return (
          <g key={`${tIdx}-${val}`}>
            <line
              x1={geometry.padL}
              y1={y}
              x2={geometry.width - geometry.padR}
              y2={y}
              stroke="var(--rule)"
            />
            <text
              x={geometry.padL - 8}
              y={y + 4}
              textAnchor="end"
              fill="var(--ink-3)"
              fontSize="11"
              fontFamily="var(--font-mono)"
            >
              {curveMode === "value"
                ? val >= 1000
                  ? `${Math.round(val / 1000)}k`
                  : val.toFixed(0)
                : val.toFixed(1)}
            </text>
          </g>
        );
      })}

      {geometry.xTicks.map((tick) => {
        const tx = geometry.xFor(tick.idx);
        return (
          <text
            key={tick.idx}
            x={tx}
            y={geometry.height - 8}
            textAnchor={
              tick.idx === 0
                ? "start"
                : tick.idx === checkpoints.length - 1
                  ? "end"
                  : "middle"
            }
            fill="var(--ink-3)"
            fontSize="11"
            fontFamily="var(--font-mono)"
          >
            {tick.label}
          </text>
        );
      })}

      {batchedCashflows ? (
        <g data-testid="history-cashflow-marker-batched" data-batched-cashflows="true">
          {batchedCashflows.depositLineD && (
            <path
              d={batchedCashflows.depositLineD}
              fill="none"
              stroke="var(--glacier)"
              strokeWidth="1"
              strokeDasharray="2 3"
              strokeOpacity="0.65"
            />
          )}
          {batchedCashflows.withdrawLineD && (
            <path
              d={batchedCashflows.withdrawLineD}
              fill="none"
              stroke="var(--ember-ink)"
              strokeWidth="1"
              strokeDasharray="2 3"
              strokeOpacity="0.65"
            />
          )}
          {batchedCashflows.depositTriD && (
            <path d={batchedCashflows.depositTriD} fill="var(--glacier)" />
          )}
          {batchedCashflows.withdrawTriD && (
            <path d={batchedCashflows.withdrawTriD} fill="var(--ember-ink)" />
          )}
          {batchedCashflows.labels.map((m) => (
            <text
              key={`cfl-${m.idx}`}
              x={m.x}
              y={m.y}
              textAnchor={m.anchor}
              fill={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
              stroke="var(--paper)"
              strokeWidth="4"
              strokeLinejoin="round"
              paintOrder="stroke"
              fontSize="10.5"
              fontWeight="500"
              fontFamily="var(--font-mono)"
            >
              {m.label}
            </text>
          ))}
        </g>
      ) : (
        geometry.cashflowMarkers.map((m) => {
          const labelY = m.isDeposit
            ? Math.max(14, m.cy - 10)
            : Math.min(geometry.chartBottom - 8, m.cy + 16);
          const triY = m.isDeposit
            ? Math.max(20, m.cy - 6)
            : Math.min(geometry.chartBottom - 16, m.cy + 8);
          const nearRightEdge = m.cx > geometry.width - geometry.padR - 54;
          const labelX = nearRightEdge ? m.cx - 8 : m.cx + 8;
          const labelAnchor = nearRightEdge ? "end" : "start";
          return (
            <g key={`cf-${m.idx}`} data-testid={`history-cashflow-marker-${m.idx}`}>
              <line
                x1={m.cx}
                y1="20"
                x2={m.cx}
                y2="168"
                stroke={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
                strokeWidth="1"
                strokeDasharray="2 3"
                strokeOpacity="0.65"
              />
              <polygon
                points={
                  m.isDeposit
                    ? `${m.cx},${triY - 4} ${m.cx + 4},${triY + 3} ${m.cx - 4},${triY + 3}`
                    : `${m.cx},${triY + 4} ${m.cx + 4},${triY - 3} ${m.cx - 4},${triY - 3}`
                }
                fill={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
              />
              <text
                x={labelX}
                y={labelY}
                textAnchor={labelAnchor}
                fill={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
                stroke="var(--paper)"
                strokeWidth="4"
                strokeLinejoin="round"
                paintOrder="stroke"
                fontSize="10.5"
                fontWeight="500"
                fontFamily="var(--font-mono)"
              >
                {m.label}
              </text>
            </g>
          );
        })
      )}

      {geometry.exitSegments.length > DENSE_MARKER_THRESHOLD ? (
        <path
          d={geometry.exitSegments.map((s) => s.area).join(" ")}
          className="viz-timeline-area"
        />
      ) : (
        geometry.exitSegments.map(({ area }, idx) => (
          <path key={`area-${idx}`} d={area} className="viz-timeline-area" />
        ))
      )}
      {geometry.markSegments.length > DENSE_MARKER_THRESHOLD ? (
        <path
          d={geometry.markSegments.map((s) => s.line).join(" ")}
          fill="none"
          className="viz-timeline-mark"
          strokeWidth="1.5"
          strokeDasharray="4 4"
          vectorEffect="non-scaling-stroke"
        />
      ) : (
        geometry.markSegments.map(({ line }, idx) => (
          <path
            key={`m-${idx}`}
            d={line}
            fill="none"
            className="viz-timeline-mark"
            strokeWidth="1.5"
            strokeDasharray="4 4"
            vectorEffect="non-scaling-stroke"
          />
        ))
      )}
      {geometry.exitSegments.length > DENSE_MARKER_THRESHOLD ? (
        <path
          d={geometry.exitSegments.map((s) => s.line).join(" ")}
          fill="none"
          className="viz-timeline-line"
          vectorEffect="non-scaling-stroke"
        />
      ) : (
        geometry.exitSegments.map(({ line }, idx) => (
          <path
            key={`e-${idx}`}
            d={line}
            fill="none"
            className="viz-timeline-line"
            vectorEffect="non-scaling-stroke"
          />
        ))
      )}

      {/* Unpriced / unavailable breaks */}
      {batchedUnpriced ? (
        <g pointerEvents="none" data-batched-unpriced="true">
          {batchedUnpriced.bandD && (
            <path d={batchedUnpriced.bandD} fill="var(--well)" fillOpacity="0.5" />
          )}
          {batchedUnpriced.circleD && (
            <path
              d={batchedUnpriced.circleD}
              fill="var(--paper)"
              stroke="var(--ink-2)"
              strokeWidth="1.5"
            />
          )}
          {batchedUnpriced.labels.map(({ idx, x }) => {
            const c = checkpoints[idx]!;
            return (
              <text
                key={`unpl-${idx}`}
                x={x}
                y={geometry.chartBottom + 22}
                textAnchor="middle"
                fill="var(--ink-2)"
                fontSize="11"
              >
                <tspan fontFamily="var(--font-mono)">{c.dateLabel}</tspan>
                {` · ${t(c.completeness === "unpriced" ? "fin.unpriced" : "history.unavailablePoint")}`}
              </text>
            );
          })}
        </g>
      ) : (
        geometry.unpricedIndices.map((idx) => {
          const c = checkpoints[idx]!;
          const cx = geometry.xFor(idx);
          const clampedLabelX = Math.max(
            geometry.padL + 68,
            Math.min(geometry.width - geometry.padR - 68, cx),
          );
          return (
            <g key={`unp-${idx}`} pointerEvents="none">
              <rect
                x={cx - 8}
                y={geometry.chartTop - 10}
                width="16"
                height={geometry.chartBottom - geometry.chartTop + 10}
                fill="var(--well)"
                fillOpacity="0.5"
              />
              <circle
                cx={cx}
                cy={geometry.chartBottom}
                r="4.5"
                fill="var(--paper)"
                stroke="var(--ink-2)"
                strokeWidth="1.5"
              />
              <text
                x={clampedLabelX}
                y={geometry.chartBottom + 22}
                textAnchor="middle"
                fill="var(--ink-2)"
                fontSize="11"
              >
                <tspan fontFamily="var(--font-mono)">{c.dateLabel}</tspan>
                {` · ${t(c.completeness === "unpriced" ? "fin.unpriced" : "history.unavailablePoint")}`}
              </text>
            </g>
          );
        })
      )}

      {/* Small series keep idle per-point dots; dense series (>64) rely on the crisp polyline + active dot */}
      {showStaticPointDots &&
        checkpoints.map((c, idx) => {
          const val = curveMode === "value" ? c.swapRealizableBase : c.twrIndex;
          if (val === null) return null;
          return (
            <circle
              key={`pt-${idx}`}
              cx={geometry.xFor(idx)}
              cy={geometry.yForVal(val)}
              r="2.25"
              fill="var(--lagoon-ink)"
              pointerEvents="none"
            />
          );
        })}
    </>
  );
});

/** Memoized hit layer: small series keep per-checkpoint rects; dense series (>64) use ONE pointer-capture rect. */
const HistoryNavHitLayer = memo(function HistoryNavHitLayer({
  checkpoints,
  geometry,
  onHoverIdx,
  onLeave,
  onPinIdx,
}: {
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly geometry: HistoryChartGeometry;
  readonly onHoverIdx: (idx: number) => void;
  readonly onLeave: () => void;
  readonly onPinIdx: (idx: number) => void;
}) {
  const rectRef = useRef<SVGRectElement | null>(null);
  const lastHoveredRef = useRef<number | null>(null);

  const indexFromClientX = useCallback(
    (clientX: number): number => {
      const rectEl = rectRef.current;
      const svgEl = rectEl?.ownerSVGElement;
      if (!svgEl) return 0;
      const bounds = svgEl.getBoundingClientRect();
      if (bounds.width <= 0) return 0;
      const svgX = ((clientX - bounds.left) / bounds.width) * geometry.width;
      return nearestCheckpointIndex(geometry.xs, svgX);
    },
    [geometry.width, geometry.xs],
  );

  if (checkpoints.length > SINGLE_HIT_RECT_THRESHOLD) {
    const xStart = geometry.padL - 8;
    const hitW = Math.max(1, geometry.width - geometry.padR + 8 - xStart);
    return (
      <g className="viz-timeline-hit">
        <rect
          ref={rectRef}
          x={xStart}
          y={16}
          width={hitW}
          height={Math.max(1, geometry.chartBottom - 4)}
          fill="transparent"
          onMouseMove={(ev) => {
            const idx = indexFromClientX(ev.clientX);
            if (idx !== lastHoveredRef.current) {
              lastHoveredRef.current = idx;
              onHoverIdx(idx);
            }
          }}
          onMouseLeave={() => {
            lastHoveredRef.current = null;
            onLeave();
          }}
          onClick={(ev) => {
            const idx = indexFromClientX(ev.clientX);
            onPinIdx(idx);
          }}
        />
      </g>
    );
  }

  return (
    <>
      {checkpoints.map((c, idx) => {
        const cx = geometry.xFor(idx);
        const hitStart = idx === 0 ? geometry.padL - 8 : (geometry.xFor(idx - 1) + cx) / 2;
        const hitEnd =
          idx === checkpoints.length - 1
            ? geometry.width - geometry.padR + 8
            : (cx + geometry.xFor(idx + 1)) / 2;
        return (
          <g
            key={`${c.timestampUnixSecs}-${idx}`}
            className="viz-timeline-hit"
            onMouseEnter={() => onHoverIdx(idx)}
            onMouseLeave={onLeave}
            onClick={() => onPinIdx(idx)}
          >
            <rect
              x={hitStart}
              y="16"
              width={Math.max(0, hitEnd - hitStart)}
              height={geometry.chartBottom - 4}
              fill="transparent"
            />
          </g>
        );
      })}
    </>
  );
});

/** Memoized aligned Exit Gap strip — isolated from hover/scrub, batched into 1 <path> when > 120 checkpoints. */
const HistoryGapStrip = memo(function HistoryGapStrip({
  checkpoints,
  geometry,
  pinnedIdx,
  onPinIdx,
  t,
}: {
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly geometry: HistoryChartGeometry;
  readonly pinnedIdx: number;
  readonly onPinIdx: (idx: number) => void;
  readonly t: (key: MessageKey) => string;
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const pinnedCp = checkpoints[pinnedIdx];

  const handleBatchedClick = useCallback(
    (ev: React.MouseEvent<SVGRectElement>) => {
      const svgEl = svgRef.current;
      if (!svgEl) return;
      const bounds = svgEl.getBoundingClientRect();
      if (bounds.width <= 0) return;
      const svgX = ((ev.clientX - bounds.left) / bounds.width) * geometry.width;
      onPinIdx(nearestCheckpointIndex(geometry.xs, svgX));
    },
    [geometry.width, geometry.xs, onPinIdx],
  );

  return (
    <div className="history-gap-plot">
      <p className="type-caption font-medium text-ink-2">{t("history.exitGapStrip")}</p>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${geometry.width} 76`}
        className="w-full h-auto block"
        data-testid="history-gap-strip-svg"
        role="img"
        aria-label={t("history.gapStripAria")}
      >
        <SvgPatternsDefs idPrefix="eg" />
        <line
          x1={geometry.padL}
          y1="64"
          x2={geometry.width - geometry.padR}
          y2="64"
          stroke="var(--line-control)"
        />
        <text
          x={geometry.padL - 8}
          y="67"
          textAnchor="end"
          fill="var(--ink-3)"
          fontSize="11"
          fontFamily="var(--font-mono)"
        >
          0
        </text>
        <text
          x={geometry.padL - 8}
          y="22"
          textAnchor="end"
          fill="var(--ink-3)"
          fontSize="11"
          fontFamily="var(--font-mono)"
        >
          {geometry.maxBps} bps
        </text>
        <line
          x1={geometry.xFor(pinnedIdx)}
          x2={geometry.xFor(pinnedIdx)}
          y1="8"
          y2="64"
          stroke="var(--glacier)"
          opacity=".7"
          pointerEvents="none"
        />
        {geometry.gapBarsPath !== null ? (
          <>
            <path
              d={geometry.gapBarsPath}
              fill="url(#eg-gap)"
              stroke="var(--ink-2)"
              strokeWidth="0.75"
              pointerEvents="none"
            />
            {pinnedCp && pinnedCp.exitGapBps !== null && (() => {
              const cx = geometry.xFor(pinnedIdx);
              const topY = geometry.yForBps(pinnedCp.exitGapBps);
              const h = Math.max(2, 64 - topY);
              const gapW = geometry.barWidthAt(pinnedIdx, 10);
              return (
                <rect
                  x={cx - gapW / 2}
                  y={topY}
                  width={gapW}
                  height={h}
                  rx="1.5"
                  fill="var(--glacier)"
                  stroke="var(--ink-2)"
                  strokeWidth="0.75"
                  pointerEvents="none"
                />
              );
            })()}
            <rect
              x={geometry.padL - 8}
              y={8}
              width={Math.max(1, geometry.width - geometry.padL - geometry.padR + 16)}
              height={58}
              fill="transparent"
              onClick={handleBatchedClick}
              className="cursor-pointer"
            />
          </>
        ) : (
          checkpoints.map((c, idx) => {
            const cx = geometry.xFor(idx);
            if (c.exitGapBps === null) return null;
            const topY = geometry.yForBps(c.exitGapBps);
            const h = Math.max(2, 64 - topY);
            const gapW = geometry.barWidthAt(idx, 10);
            return (
              <rect
                key={`gap-${c.timestampUnixSecs}-${idx}`}
                x={cx - gapW / 2}
                y={topY}
                width={gapW}
                height={h}
                rx="1.5"
                fill={idx === pinnedIdx ? "var(--glacier)" : "url(#eg-gap)"}
                stroke="var(--ink-2)"
                strokeWidth="0.75"
                onClick={() => onPinIdx(idx)}
                className="cursor-pointer"
              />
            );
          })
        )}
      </svg>
    </div>
  );
});

/**
 * Interactive timeline wrapper owning hover (`pointerIdx`) and keyboard (`keyboardIdx`) state
 * locally so scrubbing NEVER re-renders `HistoricalAnalyticsView`, static SVG paths, gap strip,
 * pinned card, waterfall, or lots table.
 */
export const HistoryTimelineInteractive = memo(function HistoryTimelineInteractive({
  checkpoints,
  geometry,
  curveMode,
  ccy,
  locale,
  pinnedIdx,
  onPinIdx,
  onFocusPinnedCard,
  plotRef,
  t,
}: {
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly geometry: HistoryChartGeometry;
  readonly curveMode: "value" | "twr";
  readonly ccy: string;
  readonly locale: AppLocale;
  readonly pinnedIdx: number;
  readonly onPinIdx: (idx: number) => void;
  readonly onFocusPinnedCard: () => void;
  readonly plotRef: (element: HTMLElement | null) => void;
  readonly t: (key: MessageKey) => string;
}) {
  const [pointerIdx, setPointerIdx] = useState<number | null>(null);
  const [keyboardIdx, setKeyboardIdx] = useState<number | null>(null);

  useEffect(() => {
    setPointerIdx(null);
    setKeyboardIdx(null);
  }, [checkpoints]);

  const pinAndReset = useCallback(
    (index: number) => {
      setPointerIdx(null);
      setKeyboardIdx(null);
      onPinIdx(index);
    },
    [onPinIdx],
  );

  const clearPointer = useCallback(() => setPointerIdx(null), []);

  const cursorIdx = keyboardIdx ?? pointerIdx ?? pinnedIdx;
  const activeCheckpoint = checkpoints[cursorIdx] ?? checkpoints[0] ?? null;
  const pinnedCheckpoint = checkpoints[pinnedIdx] ?? checkpoints[checkpoints.length - 1] ?? null;

  const handleScrubberKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLDivElement>) => {
      if (checkpoints.length === 0) return;
      const last = checkpoints.length - 1;
      const cur = keyboardIdx ?? pinnedIdx;
      if (ev.key === "ArrowLeft" || ev.key === "ArrowDown") {
        ev.preventDefault();
        setKeyboardIdx(Math.max(0, cur - 1));
      } else if (ev.key === "ArrowRight" || ev.key === "ArrowUp") {
        ev.preventDefault();
        setKeyboardIdx(Math.min(last, cur + 1));
      } else if (ev.key === "Home") {
        ev.preventDefault();
        setKeyboardIdx(0);
      } else if (ev.key === "End") {
        ev.preventDefault();
        setKeyboardIdx(last);
      } else if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        pinAndReset(cur);
      }
    },
    [checkpoints.length, keyboardIdx, pinnedIdx, pinAndReset],
  );

  if (!activeCheckpoint || !pinnedCheckpoint) return null;

  const activeSeriesValue =
    curveMode === "value" ? activeCheckpoint.swapRealizableBase : activeCheckpoint.twrIndex;
  const money = (n: number) => formatDecimalString(n.toFixed(2), { locale });
  const activeSeriesLabel =
    activeSeriesValue == null
      ? t(activeCheckpoint.completeness === "unpriced" ? "fin.unpriced" : "history.attr.notReported")
      : curveMode === "value"
        ? `${money(activeSeriesValue)} ${ccy}`
        : `${t("history.twrIndex")} ${money(activeSeriesValue)}`;

  const pinnedVal =
    curveMode === "value" ? pinnedCheckpoint.swapRealizableBase : pinnedCheckpoint.twrIndex;
  const pinnedX = geometry.xFor(pinnedIdx);
  const cursorX = geometry.xFor(cursorIdx);

  return (
    <>
      <div className="history-plot-stack">
        <div ref={plotRef} className="min-w-0">
          <svg
            viewBox={`0 0 ${geometry.width} ${geometry.height}`}
            className="history-equity-plot w-full h-auto block"
            data-testid="history-nav-svg"
            role="img"
            aria-label={t(curveMode === "twr" ? "history.chartTwrAria" : "history.chartAria")}
          >
            <HistoryNavStaticLayer
              checkpoints={checkpoints}
              geometry={geometry}
              curveMode={curveMode}
              t={t}
            />

            {/* Tiny active crosshair + pinned/cursor dot overlay (only 2-4 SVG nodes updated per scrub!) */}
            <g pointerEvents="none">
              <line
                x1={pinnedX}
                y1={geometry.chartTop - 10}
                x2={pinnedX}
                y2={geometry.chartBottom}
                stroke="var(--glacier)"
                strokeWidth="1.25"
              />
              {pinnedVal === null ? (
                <circle
                  cx={pinnedX}
                  cy={geometry.chartBottom}
                  r="4.5"
                  fill="var(--paper)"
                  stroke="var(--glacier)"
                  strokeWidth="1.5"
                />
              ) : (
                <circle
                  cx={pinnedX}
                  cy={geometry.yForVal(pinnedVal)}
                  r="4.5"
                  fill="var(--glacier)"
                  stroke="var(--paper)"
                  strokeWidth="1.5"
                />
              )}
              {cursorIdx !== pinnedIdx && (
                <>
                  <line
                    x1={cursorX}
                    y1={geometry.chartTop - 10}
                    x2={cursorX}
                    y2={geometry.chartBottom}
                    stroke="var(--glacier)"
                    strokeWidth="1"
                    strokeDasharray="3 3"
                  />
                  {activeSeriesValue === null ? (
                    <circle
                      cx={cursorX}
                      cy={geometry.chartBottom}
                      r="4.5"
                      fill="var(--paper)"
                      stroke="var(--glacier)"
                      strokeWidth="1.5"
                    />
                  ) : (
                    <circle
                      cx={cursorX}
                      cy={geometry.yForVal(activeSeriesValue)}
                      r="3.5"
                      fill="var(--glacier)"
                    />
                  )}
                </>
              )}
            </g>

            <HistoryNavHitLayer
              checkpoints={checkpoints}
              geometry={geometry}
              onHoverIdx={setPointerIdx}
              onLeave={clearPointer}
              onPinIdx={pinAndReset}
            />
          </svg>

          <HistoryGapStrip
            checkpoints={checkpoints}
            geometry={geometry}
            pinnedIdx={pinnedIdx}
            onPinIdx={pinAndReset}
            t={t}
          />
        </div>
      </div>

      {/* Keyboard-focusable checkpoint selector (Left/Right arrows + Enter updates inspector) */}
      <div className="history-checkpoint-control">
        <div
          role="slider"
          tabIndex={0}
          data-testid="history-checkpoint-selector"
          aria-label={t("history.checkpointSelector")}
          aria-valuemin={1}
          aria-valuemax={checkpoints.length}
          aria-valuenow={cursorIdx + 1}
          aria-valuetext={`${activeCheckpoint.dateLabel} · ${activeSeriesLabel}`}
          aria-describedby="history-scrubber-instructions"
          onFocus={() => {
            setPointerIdx(null);
            setKeyboardIdx(pinnedIdx);
          }}
          onBlur={() => setKeyboardIdx(null)}
          onKeyDown={handleScrubberKeyDown}
          className="history-scrubber"
        >
          <span className="history-cursor-date type-hash" data-ui-number="true">
            {activeCheckpoint.dateLabel}
          </span>
          <span className="history-cursor-value">{activeSeriesLabel}</span>
          <span className="history-cursor-index type-hash" data-ui-number="true">
            {cursorIdx + 1} / {checkpoints.length}
          </span>
          {cursorIdx !== pinnedIdx && (
            <span className="history-cursor-preview">{t("history.preview")}</span>
          )}
        </div>
        <div className="history-checkpoint-arrows">
          <button
            type="button"
            data-testid="history-checkpoint-prev"
            aria-label={t("history.checkpointPrev")}
            disabled={pinnedIdx <= 0}
            onClick={() => pinAndReset(Math.max(0, pinnedIdx - 1))}
            className="history-arrow"
          >
            <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
              <path d="m14 5-7 7 7 7" fill="none" stroke="currentColor" strokeWidth="1.5" />
            </svg>
          </button>
          <button
            type="button"
            data-testid="history-checkpoint-next"
            aria-label={t("history.checkpointNext")}
            disabled={pinnedIdx >= checkpoints.length - 1}
            onClick={() => pinAndReset(Math.min(checkpoints.length - 1, pinnedIdx + 1))}
            className="history-arrow"
          >
            <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
              <path d="m10 5 7 7-7 7" fill="none" stroke="currentColor" strokeWidth="1.5" />
            </svg>
          </button>
        </div>
      </div>
      <button
        type="button"
        className="history-quiet-action history-pin-details"
        onClick={onFocusPinnedCard}
      >
        {t("history.pinDetails")}
      </button>
      <figcaption className="sr-only" id="history-scrubber-instructions">
        {t("history.checkpointHint")}
      </figcaption>
    </>
  );
});

/** Memoized per-period attribution bar chart (batched into 4 SVG <path>s when > 120 periods). */
export const HistoryPeriodChart = memo(function HistoryPeriodChart({
  rows,
  scale,
  geometry,
  ccy,
  locale,
  t,
}: {
  readonly rows: readonly PeriodBarRow[];
  readonly scale: number;
  readonly geometry: HistoryChartGeometry;
  readonly ccy: string;
  readonly locale: AppLocale;
  readonly t: (key: MessageKey) => string;
}) {
  const safeScale = Number.isFinite(scale) && scale > 0 ? scale : 1;
  const batchedPaths = useMemo(() => {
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

    for (let i = 0; i < rows.length; i += 1) {
      const r = rows[i]!;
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
      const dotParts: string[] = [];
      for (let i = 0; i < unpriced.length; i += 1) {
        const cx = geometry.xFor(unpriced[i]!);
        dotParts.push(`M${(cx - 3.5).toFixed(2)} 100a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0 -7 0`);
      }
      unpricedDotD = dotParts.join(" ");
    }

    return {
      yieldD: yieldParts.join(" "),
      swapD: swapParts.join(" "),
      incD: incParts.join(" "),
      costD: costParts.join(" "),
      unpriced,
      unpricedDotD,
    };
  }, [rows, safeScale, geometry]);

  return (
    <figure className="m-0 space-y-2">
      <svg
        viewBox={`0 0 ${geometry.width} 172`}
        style={{ maxWidth: geometry.width }}
        className="history-period-plot w-full h-auto block"
        data-testid="history-period-svg"
        role="img"
        aria-label={t("history.periods.aria")}
      >
        <SvgPatternsDefs idPrefix="pb" />
        <line
          x1={geometry.padL}
          y1="100"
          x2={geometry.width - geometry.padR}
          y2="100"
          stroke="var(--line-control)"
        />
        <text
          x={geometry.padL - 8}
          y="104"
          textAnchor="end"
          fill="var(--ink-3)"
          fontSize="11"
          fontFamily="var(--font-mono)"
        >
          0
        </text>
        <text
          x={geometry.padL - 8}
          y="40"
          textAnchor="end"
          fill="var(--ink-3)"
          fontSize="11"
          fontFamily="var(--font-mono)"
        >
          {formatDecimalString(safeScale.toFixed(0), { locale, compact: true })}
        </text>
        {batchedPaths ? (
          <>
            {batchedPaths.yieldD && <path d={batchedPaths.yieldD} fill="url(#pb-yield)" />}
            {batchedPaths.swapD && <path d={batchedPaths.swapD} fill="url(#pb-principal)" />}
            {batchedPaths.incD && <path d={batchedPaths.incD} fill="url(#pb-incentives)" />}
            {batchedPaths.costD && <path d={batchedPaths.costD} fill="url(#pb-costs)" />}
            {batchedPaths.unpricedDotD !== null ? (
              <path
                d={batchedPaths.unpricedDotD}
                fill="var(--paper)"
                stroke="var(--ink-2)"
                strokeWidth="1.25"
                data-batched-period-unpriced="true"
              />
            ) : (
              batchedPaths.unpriced.map((idx) => (
                <circle
                  key={`pb-u-${idx}`}
                  cx={geometry.xFor(idx)}
                  cy="100"
                  r="3.5"
                  fill="var(--paper)"
                  stroke="var(--ink-2)"
                  strokeWidth="1.25"
                />
              ))
            )}
          </>
        ) : (
          rows.map((r) => {
            const cx = geometry.xFor(r.idx);
            const barW = geometry.barWidthAt(r.idx, 14);
            const unit = 64 / safeScale;
            const yH = Math.max(0, r.dYield) * unit;
            const sH = Math.max(0, r.dSwap) * unit;
            const iH = Math.max(0, r.dInc) * unit;
            const costH = Math.abs(Math.min(0, r.dCost)) * unit;
            if (r.unpriced) {
              return (
                <circle
                  key={`pb-${r.idx}`}
                  cx={cx}
                  cy="100"
                  r="3.5"
                  fill="var(--paper)"
                  stroke="var(--ink-2)"
                  strokeWidth="1.25"
                />
              );
            }
            return (
              <g key={`pb-${r.idx}`}>
                <rect x={cx - barW / 2} y={100 - yH} width={barW} height={yH} fill="url(#pb-yield)" />
                <rect x={cx - barW / 2} y={100 - yH - sH} width={barW} height={sH} fill="url(#pb-principal)" />
                <rect x={cx - barW / 2} y={100 - yH - sH - iH} width={barW} height={iH} fill="url(#pb-incentives)" />
                {costH > 0 && (
                  <rect x={cx - barW / 2} y={101} width={barW} height={Math.max(1, costH)} fill="url(#pb-costs)" />
                )}
              </g>
            );
          })
        )}
      </svg>
      <ul className="flex flex-wrap items-center gap-x-5 gap-y-1 type-caption text-ink-2">
        <li className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-gain" />
          {t("history.attr.yield")}
        </li>
        <li className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-principal" />
          {t("history.attr.swapFees")}
        </li>
        <li className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-incentives" />
          {t("history.attr.incentives")}
        </li>
        <li className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-cost" />
          {t("history.periods.costs")}
        </li>
        <li className="text-ink-3" data-ui-number="true">
          {formatDecimalString(safeScale.toFixed(0), { locale, compact: true })} {ccy}{" "}
          {t("history.periods.scaleMax")}
        </li>
      </ul>
    </figure>
  );
});
