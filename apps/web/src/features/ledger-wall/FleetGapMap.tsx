"use client";

import React, { memo, useCallback, useEffect, useMemo, useRef } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { MuseumLabel } from "@/components/glacier/Surfaces";
import type { FleetPositionRow } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { formatBps, formatInteger, type AppLocale } from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";
import { usePlotWidth } from "@/lib/usePlotWidth";

type RiskBand = FleetPositionRow["riskBand"];

/** Switch scatter marks from per-point SVG nodes to a DPR-scaled HTML5 canvas above this count. */
const CANVAS_SCATTER_THRESHOLD = 150;
const HIT_RADIUS_PX = 14;
const HIT_CELL_PX = 14;

const SEVERITY_RANK: Record<RiskBand, number> = {
  critical: 0,
  elevated: 1,
  caution: 2,
  nominal: 3,
  unassessed: 4,
};

const BAND_KEYS: Record<RiskBand, MessageKey> = {
  nominal: "fleet.band.nominal",
  caution: "fleet.band.caution",
  elevated: "fleet.band.elevated",
  critical: "fleet.band.critical",
  unassessed: "fleet.band.unassessed",
};

interface PlottedPoint {
  readonly row: FleetPositionRow & { readonly exitBase: number; readonly gapBps: number };
  readonly cx: number;
  readonly cy: number;
}

interface OutlierLabel extends PlottedPoint {
  readonly anchor: "start" | "end";
  readonly below: boolean;
  readonly lx: number;
  readonly ly: number;
}

interface GapMapGeometry {
  readonly W: number;
  readonly H: number;
  readonly padL: number;
  readonly padR: number;
  readonly top: number;
  readonly base: number;
  readonly yMax: number;
  readonly xFor: (size: number) => number;
  readonly yFor: (bps: number) => number;
  readonly xTicks: readonly number[];
  readonly yTicks: readonly number[];
  readonly points: readonly PlottedPoint[];
  readonly nonOutlierPoints: readonly PlottedPoint[];
  readonly nonOutlierPointsByBand: Readonly<Record<RiskBand, readonly PlottedPoint[]>>;
  readonly pointById: ReadonlyMap<string, PlottedPoint>;
  readonly spatialGrid: ReadonlyMap<number, readonly PlottedPoint[]>;
  readonly labels: readonly OutlierLabel[];
  readonly bandCounts: Record<RiskBand, number>;
  readonly visibleBands: readonly ("nominal" | "caution" | "elevated" | "critical")[];
  readonly plottedCount: number;
  readonly unplotted: number;
}

const BAND_DRAW_ORDER: readonly RiskBand[] = [
  "unassessed",
  "nominal",
  "caution",
  "elevated",
  "critical",
];

function isBetterOutlier(
  cand: FleetPositionRow & { readonly exitBase: number; readonly gapBps: number },
  incumbent: FleetPositionRow & { readonly exitBase: number; readonly gapBps: number },
): boolean {
  if (cand.gapBps !== incumbent.gapBps) return cand.gapBps > incumbent.gapBps;
  if (cand.exitBase !== incumbent.exitBase) return cand.exitBase > incumbent.exitBase;
  return SEVERITY_RANK[cand.riskBand] > SEVERITY_RANK[incumbent.riskBand];
}

function cellKey(gx: number, gy: number): number {
  return ((gx + 2048) << 12) | (gy + 2048);
}

function formatSizeTick(value: number): string {
  if (value >= 1_000_000_000) {
    const n = value / 1_000_000_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}B`;
  }
  if (value >= 1_000_000) {
    const n = value / 1_000_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}M`;
  }
  if (value >= 1_000) {
    const n = value / 1_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}k`;
  }
  return String(value);
}

/** Band glyph used by the Gap Map (for <= 150 points) and its legend. */
function BandMark({
  band,
  cx,
  cy,
}: {
  readonly band: RiskBand;
  readonly cx: number;
  readonly cy: number;
}) {
  switch (band) {
    case "critical":
      return (
        <polygon
          points={`${cx},${cy - 5} ${cx + 5},${cy} ${cx},${cy + 5} ${cx - 5},${cy}`}
          fill="var(--garnet-mark)"
          stroke="var(--garnet-ink)"
          strokeWidth="1.25"
        />
      );
    case "elevated":
      return (
        <polygon
          points={`${cx},${cy - 4.75} ${cx + 4.75},${cy + 3.75} ${cx - 4.75},${cy + 3.75}`}
          fill="var(--ember-mark)"
          stroke="var(--ember-ink)"
          strokeWidth="1.25"
        />
      );
    case "caution":
      return (
        <polygon
          points={`${cx},${cy - 4.5} ${cx + 4.5},${cy + 3.5} ${cx - 4.5},${cy + 3.5}`}
          fill="var(--saffron-wash)"
          stroke="var(--saffron-ink)"
          strokeWidth="1.25"
        />
      );
    default:
      return (
        <circle
          cx={cx}
          cy={cy}
          r="3"
          fill="var(--lagoon-mark)"
          stroke="var(--lagoon-ink)"
          strokeWidth="0.75"
        />
      );
  }
}

export function buildGapMapGeometry(
  allRows: readonly FleetPositionRow[],
  W: number,
): GapMapGeometry {
  const padL = 44;
  const padR = 16;
  const top = 48;
  const base = W > 640 ? 184 : 212;
  const H = base + 36;

  type PlottedRow = FleetPositionRow & { readonly exitBase: number; readonly gapBps: number };
  const rowsByBand: Record<RiskBand, PlottedRow[]> = {
    unassessed: [],
    nominal: [],
    caution: [],
    elevated: [],
    critical: [],
  };
  let plottedCount = 0;
  let minSize = Number.POSITIVE_INFINITY;
  let maxSize = Number.NEGATIVE_INFINITY;
  let maxGap = 0;

  const maxOutliers = W < 480 ? 1 : 2;
  let topOutlier1: PlottedRow | null = null;
  let topOutlier2: PlottedRow | null = null;

  // Single O(N) pass: bucket by riskBand (replaces O(N log N) severity sort), compute domain
  // extrema, band counts, and exact top-1/top-2 outliers (replaces O(N log N) outlier sort).
  for (let i = 0; i < allRows.length; i += 1) {
    const raw = allRows[i]!;
    if (raw.exitBase !== null && raw.exitBase > 0 && raw.gapBps !== null) {
      const row = raw as PlottedRow;
      rowsByBand[row.riskBand].push(row);
      plottedCount += 1;
      if (row.exitBase < minSize) minSize = row.exitBase;
      if (row.exitBase > maxSize) maxSize = row.exitBase;
      if (row.gapBps > maxGap) maxGap = row.gapBps;

      if (row.gapBps > RISK_THRESHOLDS.spreadCapBps) {
        if (topOutlier1 === null || isBetterOutlier(row, topOutlier1)) {
          if (maxOutliers > 1) topOutlier2 = topOutlier1;
          topOutlier1 = row;
        } else if (
          maxOutliers > 1 &&
          (topOutlier2 === null || isBetterOutlier(row, topOutlier2))
        ) {
          topOutlier2 = row;
        }
      }
    }
  }

  const unplotted = allRows.length - plottedCount;
  if (plottedCount === 0) {
    minSize = 1_000;
    maxSize = 100_000;
  }

  const loLog = Math.log10(Math.max(Number.MIN_VALUE, minSize * 0.85));
  const hiLog = Math.max(loLog + 0.25, Math.log10(maxSize) + Math.log10(1.15));
  const logSpan = hiLog - loLog;
  const yMax = Math.max(300, Math.ceil((maxGap * 1.1) / 50) * 50);

  const plotW = W - padL - padR;
  const plotH = base - top;
  const invLogSpan = 1 / logSpan;
  const invYMax = 1 / yMax;

  const round2 = (v: number) => Math.round(v * 100) / 100;
  const xFor = (size: number) =>
    round2(padL + (Math.log10(size) - loLog) * invLogSpan * plotW);
  const yFor = (bps: number) =>
    round2(base - Math.max(0, Math.min(yMax, bps)) * invYMax * plotH);

  const xTicks: number[] = [];
  let lastTickX = -Infinity;
  for (let decade = Math.floor(loLog); decade <= Math.ceil(hiLog); decade += 1) {
    for (const mantissa of [1, 2.5, 5]) {
      const val = Number((mantissa * 10 ** decade).toPrecision(3));
      const log = Math.log10(val);
      if (!Number.isFinite(log) || log < loLog || log > hiLog) continue;
      const tx = xFor(val);
      if (tx - lastTickX < 52) continue;
      xTicks.push(val);
      lastTickX = tx;
    }
  }
  if (xTicks.length < 2) {
    xTicks.splice(
      0,
      xTicks.length,
      10 ** (loLog + 0.1 * logSpan),
      10 ** (hiLog - 0.1 * logSpan),
    );
  }
  const yTicks = Array.from(
    new Set([0, RISK_THRESHOLDS.spreadCautionBps, RISK_THRESHOLDS.spreadCapBps, yMax]),
  ).filter((v) => v <= yMax);

  const bandCounts: Record<RiskBand, number> = {
    nominal: rowsByBand.nominal.length,
    caution: rowsByBand.caution.length,
    elevated: rowsByBand.elevated.length,
    critical: rowsByBand.critical.length,
    unassessed: rowsByBand.unassessed.length,
  };
  const visibleBands = (["nominal", "caution", "elevated", "critical"] as const).filter(
    (b) => bandCounts[b] > 0,
  );

  const outlierId1 = topOutlier1 ? topOutlier1.positionId : null;
  const outlierId2 = topOutlier2 ? topOutlier2.positionId : null;

  const points: PlottedPoint[] = [];
  const nonOutlierPoints: PlottedPoint[] = [];
  const nonOutlierPointsByBand: Record<RiskBand, PlottedPoint[]> = {
    unassessed: [],
    nominal: [],
    caution: [],
    elevated: [],
    critical: [],
  };
  let outlierPt1: PlottedPoint | null = null;
  let outlierPt2: PlottedPoint | null = null;

  for (let b = 0; b < BAND_DRAW_ORDER.length; b += 1) {
    const band = BAND_DRAW_ORDER[b]!;
    const bandRows = rowsByBand[band];
    const bandNonOutliers = nonOutlierPointsByBand[band];
    for (let i = 0; i < bandRows.length; i += 1) {
      const row = bandRows[i]!;
      const cx = xFor(row.exitBase);
      const cy = yFor(row.gapBps);
      const pt: PlottedPoint = { row, cx, cy };
      points.push(pt);
      if (row.positionId === outlierId1) {
        outlierPt1 = pt;
      } else if (row.positionId === outlierId2) {
        outlierPt2 = pt;
      } else {
        nonOutlierPoints.push(pt);
        bandNonOutliers.push(pt);
      }
    }
  }

  const outliers: PlottedPoint[] = [];
  if (outlierPt1) outliers.push(outlierPt1);
  if (outlierPt2) outliers.push(outlierPt2);

  const placed: { cx: number; ly: number }[] = [];
  const labels: OutlierLabel[] = outliers.map((o) => {
    const anchor: "start" | "end" = o.cx > W - 210 ? "end" : "start";
    let ly = Math.max(14, o.cy - 16);
    for (const p of placed) {
      if (Math.abs(p.cx - o.cx) < 240 && Math.abs(p.ly - ly) < 16) {
        ly = Math.max(14, Math.min(ly, p.ly) - 16);
      }
    }
    placed.push({ cx: o.cx, ly });
    return { ...o, anchor, below: false, lx: anchor === "end" ? o.cx + 3 : o.cx - 3, ly };
  });

  // Lazily materialize hit-test grid and ID index on first click/selection so mount, resize,
  // and live SSE updates incur zero Map/array allocation overhead when idle.
  let lazyPointById: Map<string, PlottedPoint> | null = null;
  let lazySpatialGrid: Map<number, PlottedPoint[]> | null = null;

  return {
    W,
    H,
    padL,
    padR,
    top,
    base,
    yMax,
    xFor,
    yFor,
    xTicks,
    yTicks,
    points,
    nonOutlierPoints,
    nonOutlierPointsByBand,
    get pointById(): ReadonlyMap<string, PlottedPoint> {
      if (!lazyPointById) {
        lazyPointById = new Map<string, PlottedPoint>();
        for (let i = 0; i < points.length; i += 1) {
          const pt = points[i]!;
          lazyPointById.set(pt.row.positionId, pt);
        }
      }
      return lazyPointById;
    },
    get spatialGrid(): ReadonlyMap<number, readonly PlottedPoint[]> {
      if (!lazySpatialGrid) {
        lazySpatialGrid = new Map<number, PlottedPoint[]>();
        for (let i = 0; i < points.length; i += 1) {
          const pt = points[i]!;
          const gx = Math.floor(pt.cx / HIT_CELL_PX);
          const gy = Math.floor(pt.cy / HIT_CELL_PX);
          const key = cellKey(gx, gy);
          let bucket = lazySpatialGrid.get(key);
          if (!bucket) {
            bucket = [];
            lazySpatialGrid.set(key, bucket);
          }
          bucket.push(pt);
        }
      }
      return lazySpatialGrid;
    },
    labels,
    bandCounts,
    visibleBands,
    plottedCount,
    unplotted,
  };
}

type ResolvedCanvasPalette = Record<
  RiskBand,
  { readonly fill: string; readonly stroke: string; readonly lineWidth: number }
>;

interface PaletteCacheEntry {
  key: string;
  palette: ResolvedCanvasPalette;
}

const CANVAS_TOKEN_NAMES = [
  "--garnet-mark",
  "--garnet-ink",
  "--ember-mark",
  "--ember-ink",
  "--saffron-wash",
  "--saffron-ink",
  "--lagoon-mark",
  "--lagoon-ink",
] as const;

let cachedCanvasPalette: PaletteCacheEntry | null = null;

function computePaletteThemeKey(scheme: string, cvd: string, contrast: string): string {
  const root = document.documentElement;
  const forced =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(forced-colors: active)").matches
      ? "1"
      : "0";
  const prefersDark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "1"
      : "0";
  return `${scheme}|${cvd}|${contrast}|${root.dataset.scheme ?? ""}|${root.dataset.cvd ?? ""}|${root.dataset.contrast ?? ""}|${forced}|${prefersDark}`;
}

/**
 * Resolves all 8 Glacier Ledger scatter tokens in a SINGLE style recalc (zero write-read
 * interleaving) and caches the resolved palette across resizes and SSE ticks until theme,
 * CVD, contrast, or forced-colors actually changes.
 */
function resolveCanvasPalette(
  host: Element,
  scheme: string,
  cvd: string,
  contrast: string,
): ResolvedCanvasPalette {
  const key = computePaletteThemeKey(scheme, cvd, contrast);
  if (cachedCanvasPalette && cachedCanvasPalette.key === key) {
    return cachedCanvasPalette.palette;
  }

  const container = document.createElement("span");
  container.style.position = "absolute";
  container.style.visibility = "hidden";
  container.style.pointerEvents = "none";
  const probes: HTMLSpanElement[] = [];
  for (let i = 0; i < CANVAS_TOKEN_NAMES.length; i += 1) {
    const s = document.createElement("span");
    s.style.color = `var(${CANVAS_TOKEN_NAMES[i]!})`;
    container.appendChild(s);
    probes.push(s);
  }
  host.appendChild(container);
  // All 8 reads happen after a single append -> strictly 1 style recalc total (down from 10).
  const colors = probes.map((s) => getComputedStyle(s).color);
  container.remove();

  const nominalStyle = {
    fill: colors[6]!,
    stroke: colors[7]!,
    lineWidth: 0.75,
  };
  const palette: ResolvedCanvasPalette = {
    critical: { fill: colors[0]!, stroke: colors[1]!, lineWidth: 1.25 },
    elevated: { fill: colors[2]!, stroke: colors[3]!, lineWidth: 1.25 },
    caution: { fill: colors[4]!, stroke: colors[5]!, lineWidth: 1.25 },
    nominal: nominalStyle,
    unassessed: nominalStyle,
  };
  cachedCanvasPalette = { key, palette };
  return palette;
}

type ScatterBands = GapMapGeometry["nonOutlierPointsByBand"];

// A dense nominal band can take seconds to rasterize. Leave its pixels in
// place only if all other marks, old and new, fit above it. Allow space
// for the largest 5px mark, stroke joins and antialiasing on both sides.
function isolatedAlertHeight(before: ScatterBands, after: ScatterBands): number | null {
  if (before.unassessed.length || after.unassessed.length) return null;
  const a = before.nominal;
  const b = after.nominal;
  if (a.length < 1024 || a.length !== b.length) return null;
  let top = Infinity;
  for (let i = 0; i < b.length; i++) {
    if (a[i]!.cx !== b[i]!.cx || a[i]!.cy !== b[i]!.cy) return null;
    top = Math.min(top, b[i]!.cy);
  }
  let bottom = -Infinity;
  for (const groups of [before, after]) {
    for (const band of [groups.caution, groups.elevated, groups.critical]) {
      for (const point of band) bottom = Math.max(bottom, point.cy);
    }
  }
  return Number.isFinite(bottom) && top - bottom > 20 ? bottom + 10 : null;
}

/**
 * DPR-scaled HTML5 canvas scatter layer for dense fleets (> 150 positions).
 * Reads resolved OKLCH/system colors strictly from CSS palette custom properties at draw time
 * (zero hardcoded color literals) and redraws automatically on theme/CVD/contrast changes.
 */
const CanvasScatterLayer = memo(function CanvasScatterLayer({
  width,
  height,
  rows,
  pointsByBand,
  scheme,
  cvd,
  contrast,
}: {
  readonly width: number;
  readonly height: number;
  readonly rows: readonly FleetPositionRow[];
  readonly pointsByBand: Readonly<Record<RiskBand, readonly PlottedPoint[]>>;
  readonly scheme: string;
  readonly cvd: string;
  readonly contrast: string;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const drawRef = useRef<() => void>(() => {});

  // One prior viewport for repeated rotations and split-pane toggles.
  const spare = useRef<HTMLCanvasElement | null>(null);
  const mounted = useRef(false);
  const lastDraw = useRef<{
    rows: readonly FleetPositionRow[];
    palette: ResolvedCanvasPalette;
    dpr: number;
    marks: ScatterBands;
  } | null>(null);

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 3);
    const pixelW = Math.max(1, Math.round(width * dpr));
    const pixelH = Math.max(1, Math.round(height * dpr));
    const previous = lastDraw.current;
    lastDraw.current = null;
    const saved = spare.current;
    spare.current = null;
    if (ctx.isContextLost?.()) return;
    const resized = canvas.width !== pixelW || canvas.height !== pixelH;
    const host = canvas.parentElement ?? document.body;
    const palette = resolveCanvasPalette(host, scheme, cvd, contrast);
    // Only a resize within one immutable snapshot can swap bitmaps.
    // At most 4 MiB of RGBA pixels retained and 4 MiB transiently copied.
    const reusable = mounted.current && resized && dpr >= 1 && previous?.dpr === dpr &&
      previous.rows === rows && previous.palette === palette &&
      canvas.width * canvas.height <= 1_048_576 && pixelW * pixelH <= 1_048_576 &&
      BAND_DRAW_ORDER.some((band) => pointsByBand[band].length >= 2048);
    if (reusable) {
      const copy = document.createElement("canvas");
      copy.width = canvas.width;
      copy.height = canvas.height;
      const buffer = copy.getContext("2d");
      if (buffer && !buffer.isContextLost?.()) {
        buffer.drawImage(canvas, 0, 0);
        copy.addEventListener("contextlost", () => { copy.width = 0; }, { once: true });
        spare.current = copy;
      }
    }
    if (resized) {
      canvas.width = pixelW;
      canvas.height = pixelH;
      if (
        reusable && saved?.width === pixelW && saved.height === pixelH &&
        !saved.getContext("2d")?.isContextLost?.()
      ) {
        ctx.drawImage(saved, 0, 0);
        lastDraw.current = { palette, dpr, rows, marks: pointsByBand };
        return;
      }
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const partial = !resized && dpr >= 1 && previous?.dpr === dpr && previous.palette === palette
      ? isolatedAlertHeight(previous.marks, pointsByBand)
      : null;
    ctx.clearRect(0, 0, width, partial ?? height);

    // Draw pre-bucketed bands directly in ascending severity order (1x O(N) total, zero rescans).
    for (let b = 0; b < BAND_DRAW_ORDER.length; b += 1) {
      const band = BAND_DRAW_ORDER[b]!;
      if (partial !== null && band === "nominal") continue;
      const bucket = pointsByBand[band];
      const len = bucket.length;
      if (len === 0) continue;

      const style = palette[band];
      ctx.fillStyle = style.fill;
      ctx.strokeStyle = style.stroke;
      ctx.lineWidth = style.lineWidth;
      ctx.beginPath();
      if (band === "critical") {
        for (let i = 0; i < len; i += 1) {
          const { cx, cy } = bucket[i]!;
          ctx.moveTo(cx, cy - 5);
          ctx.lineTo(cx + 5, cy);
          ctx.lineTo(cx, cy + 5);
          ctx.lineTo(cx - 5, cy);
          ctx.closePath();
        }
      } else if (band === "elevated") {
        for (let i = 0; i < len; i += 1) {
          const { cx, cy } = bucket[i]!;
          ctx.moveTo(cx, cy - 4.75);
          ctx.lineTo(cx + 4.75, cy + 3.75);
          ctx.lineTo(cx - 4.75, cy + 3.75);
          ctx.closePath();
        }
      } else if (band === "caution") {
        for (let i = 0; i < len; i += 1) {
          const { cx, cy } = bucket[i]!;
          ctx.moveTo(cx, cy - 4.5);
          ctx.lineTo(cx + 4.5, cy + 3.5);
          ctx.lineTo(cx - 4.5, cy + 3.5);
          ctx.closePath();
        }
      } else {
        const tau = Math.PI * 2;
        // Each band is filled and stroked as a single path. Coincident circles
        // trace the same contour, but submitting thousands of copies can stall
        // the rasterizer. Thin strokes and tiny paths can blend differently.
        // Preserve those paths and keep all rows for selection and hit testing.
        const seen = len >= 2048 && ctx.getTransform().a >= 2 ? new Set<string>() : null;
        for (let i = 0; i < len; i += 1) {
          const { cx, cy } = bucket[i]!;
          if (seen) {
            const key = `${cx}:${cy}`;
            if (i >= 32 && seen.has(key)) continue;
            if (seen.size < 32_768) seen.add(key);
          }
          ctx.moveTo(cx + 3, cy);
          ctx.arc(cx, cy, 3, 0, tau);
        }
      }
      ctx.fill();
      ctx.stroke();
    }
    lastDraw.current = { palette, dpr, rows, marks: pointsByBand };
  }, [width, height, rows, pointsByBand, scheme, cvd, contrast]);

  drawRef.current = draw;

  useEffect(() => {
    draw();
  }, [draw]);

  // Attach theme/forced-colors observers once per canvas mount instead of tearing down on every resize.
  useEffect(() => {
    const canvas = canvasRef.current;
    // The first layout replaces the SSR width estimate. Never save it.
    const ready = requestAnimationFrame(() => { mounted.current = true; });
    const lost = () => { lastDraw.current = null; spare.current = null; };
    canvas?.addEventListener("contextlost", lost);
    const onThemeChange = () => {
      cachedCanvasPalette = null;
      drawRef.current();
    };
    const forcedColorsMedia = window.matchMedia("(forced-colors: active)");
    const prefersDarkMedia = window.matchMedia("(prefers-color-scheme: dark)");
    forcedColorsMedia.addEventListener("change", onThemeChange);
    prefersDarkMedia.addEventListener("change", onThemeChange);
    const attrObserver = new MutationObserver(onThemeChange);
    attrObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-scheme", "data-cvd", "data-contrast"],
    });
    return () => {
      forcedColorsMedia.removeEventListener("change", onThemeChange);
      prefersDarkMedia.removeEventListener("change", onThemeChange);
      attrObserver.disconnect();
      canvas?.removeEventListener("contextlost", lost);
      cancelAnimationFrame(ready);
      mounted.current = false;
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fleet-gap-canvas pointer-events-none absolute inset-0 h-full w-full"
    />
  );
});

/** Memoized static SVG layer (axes, ticks, cap line, outlier buttons, and SVG marks for small fleets). */
const GapMapStaticSvgContent = memo(function GapMapStaticSvgContent({
  gapMap,
  useCanvas,
  baseCurrency,
  locale,
  onLocatePosition,
  t,
}: {
  readonly gapMap: GapMapGeometry;
  readonly useCanvas: boolean;
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly onLocatePosition: (positionId: string) => void;
  readonly t: (key: MessageKey) => string;
}) {
  return (
    <>
      {/* Y grid, 100 bps guide and 250 bps mandate cap */}
      {gapMap.yTicks.map((tick) => (
        <g key={`y-${tick}`}>
          <line
            x1={gapMap.padL}
            y1={gapMap.yFor(tick)}
            x2={gapMap.W - gapMap.padR}
            y2={gapMap.yFor(tick)}
            stroke={tick === RISK_THRESHOLDS.spreadCapBps ? "var(--saffron-ink)" : "var(--rule)"}
            strokeDasharray={
              tick === 0 ? undefined : tick === RISK_THRESHOLDS.spreadCapBps ? "4 3" : "3 3"
            }
          />
          <text
            x={gapMap.padL - 8}
            y={gapMap.yFor(tick) + 4}
            textAnchor="end"
            fill="var(--ink-3)"
            fontSize="11"
            fontFamily="var(--font-mono)"
          >
            {tick}
          </text>
        </g>
      ))}
      <text
        x={gapMap.padL + 6}
        y={gapMap.yFor(RISK_THRESHOLDS.spreadCapBps) - 5}
        textAnchor="start"
        fill="var(--saffron-ink)"
        stroke="var(--paper)"
        strokeWidth="4"
        strokeLinejoin="round"
        paintOrder="stroke"
        fontSize="11"
        fontFamily="var(--font-mono)"
      >
        {t("fleet.gapMap.cap")}
      </text>

      {/* Axes */}
      <line
        x1={gapMap.padL}
        y1={gapMap.base}
        x2={gapMap.W - gapMap.padR}
        y2={gapMap.base}
        stroke="var(--line-control)"
      />
      <line
        x1={gapMap.padL}
        y1={gapMap.top}
        x2={gapMap.padL}
        y2={gapMap.base}
        stroke="var(--line-control)"
      />

      {/* Data-fitted log x ticks */}
      {gapMap.xTicks.map((val) => {
        const tx = gapMap.xFor(val);
        return (
          <g key={`x-${val}`}>
            <line
              x1={tx}
              y1={gapMap.base}
              x2={tx}
              y2={gapMap.base + 5}
              stroke="var(--line-control)"
            />
            <text
              x={tx}
              y={gapMap.base + 17}
              textAnchor="middle"
              fill="var(--ink-3)"
              fontSize="11"
              fontFamily="var(--font-mono)"
            >
              {formatSizeTick(val)}
            </text>
          </g>
        );
      })}
      <text
        x={(gapMap.W + gapMap.padL) / 2}
        y={gapMap.base + 32}
        textAnchor="middle"
        fill="var(--ink-3)"
        fontSize="11"
      >
        {`${t("fleet.gapMap.axisX")} (${baseCurrency}, ${t("fleet.gapMap.logScale")}) · ${t("fleet.gapMap.axisY")}`}
      </text>

      {/* Small fleets (<= 150 points) keep direct SVG marks with data-position-id for touch/DOM parity */}
      {!useCanvas && (
        <g>
          {gapMap.nonOutlierPoints.map((pt) => (
            <g key={pt.row.positionId} data-position-id={pt.row.positionId}>
              <BandMark band={pt.row.riskBand} cx={pt.cx} cy={pt.cy} />
            </g>
          ))}
        </g>
      )}

      {/* Outliers at full strength with position name anchored at mark */}
      {gapMap.labels.map((o) => {
        const fullLabel = `${o.row.label} · ${formatBps(o.row.gapBps, locale, { decimals: 0 })}`;
        const labelLimit = Math.floor(
          (o.anchor === "end" ? o.lx - 6 : gapMap.W - o.lx - 6) / 6.5,
        );
        const visibleLabel =
          fullLabel.length <= labelLimit
            ? fullLabel
            : `${fullLabel.slice(0, Math.max(1, labelLimit - 1))}…`;
        return (
          <g
            key={`out-${o.row.positionId}`}
            className="viz-scatter-outlier"
            role="button"
            tabIndex={0}
            aria-label={`${o.row.label} · ${t("fleet.gapMap.locate")}`}
            onClick={() => onLocatePosition(o.row.positionId)}
            onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                onLocatePosition(o.row.positionId);
              }
            }}
          >
            <title>{fullLabel}</title>
            <circle className="viz-scatter-halo" cx={o.cx} cy={o.cy} r="10" fill="transparent" />
            <BandMark band={o.row.riskBand} cx={o.cx} cy={o.cy} />
            <line
              x1={o.cx}
              y1={o.below ? o.cy + 6 : o.cy - 6}
              x2={o.cx}
              y2={o.below ? o.ly - 10 : o.ly + 3}
              stroke="var(--ink-2)"
              strokeWidth="1"
            />
            <text
              x={o.lx}
              y={o.ly}
              textAnchor={o.anchor}
              fill="var(--ink)"
              stroke="var(--paper)"
              strokeWidth="4"
              strokeLinejoin="round"
              paintOrder="stroke"
              fontSize="11"
              fontWeight="500"
            >
              {visibleLabel}
            </text>
          </g>
        );
      })}
    </>
  );
});

export interface FleetGapMapProps {
  readonly allRows: readonly FleetPositionRow[];
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly selectedPositionId: string | null;
  readonly onSelectPosition: (positionId: string) => void;
  readonly onLocatePosition: (positionId: string) => void;
  readonly t: (key: MessageKey) => string;
}

export const FleetGapMap = memo(function FleetGapMap({
  allRows,
  baseCurrency,
  locale,
  selectedPositionId,
  onSelectPosition,
  onLocatePosition,
  t,
}: FleetGapMapProps) {
  const { scheme, cvd, contrast } = usePreferences();
  const plot = usePlotWidth(560);

  const gapMap = useMemo(() => buildGapMapGeometry(allRows, plot.width), [allRows, plot.width]);
  const useCanvas = gapMap.plottedCount > CANVAS_SCATTER_THRESHOLD;
  const selectedPlotPoint = selectedPositionId
    ? gapMap.pointById.get(selectedPositionId)
    : undefined;

  const pickPlotPoint = useCallback(
    (event: React.MouseEvent<SVGSVGElement>) => {
      if ((event.target as Element).closest('[role="button"]')) return;
      const bounds = event.currentTarget.getBoundingClientRect();
      if (bounds.width <= 0 || bounds.height <= 0) return;
      const px = ((event.clientX - bounds.left) / bounds.width) * gapMap.W;
      const py = ((event.clientY - bounds.top) / bounds.height) * gapMap.H;
      const gx = Math.floor(px / HIT_CELL_PX);
      const gy = Math.floor(py / HIT_CELL_PX);

      let nearest: PlottedPoint | undefined;
      let nearestDistance = HIT_RADIUS_PX * HIT_RADIUS_PX;
      for (let dx = -1; dx <= 1; dx += 1) {
        for (let dy = -1; dy <= 1; dy += 1) {
          const bucket = gapMap.spatialGrid.get(cellKey(gx + dx, gy + dy));
          if (!bucket) continue;
          for (let i = 0; i < bucket.length; i += 1) {
            const pt = bucket[i]!;
            const distSq = (pt.cx - px) ** 2 + (pt.cy - py) ** 2;
            if (distSq > nearestDistance) continue;
            nearest = pt;
            nearestDistance = distSq;
          }
        }
      }
      if (nearest) onSelectPosition(nearest.row.positionId);
    },
    [gapMap, onSelectPosition],
  );

  return (
    <figure ref={plot.ref} className="m-0">
      {gapMap.plottedCount === 0 ? (
        <p data-testid="fleet-plot-empty" className="fleet-plot-empty px-4 py-8 type-body-sm text-ink-2">
          {t("fleet.gapMap.empty")}
        </p>
      ) : (
        <>
          <div className="relative">
            {useCanvas && (
              <CanvasScatterLayer
                width={gapMap.W}
                height={gapMap.H}
                rows={allRows}
                pointsByBand={gapMap.nonOutlierPointsByBand}
                scheme={scheme}
                cvd={cvd}
                contrast={contrast}
              />
            )}
            <svg
              viewBox={`0 0 ${gapMap.W} ${gapMap.H}`}
              className="fleet-gap-plot relative z-10 w-full h-auto block"
              onClick={pickPlotPoint}
              role="group"
              aria-label={t("fleet.gapMap.aria")}
            >
              <GapMapStaticSvgContent
                gapMap={gapMap}
                useCanvas={useCanvas}
                baseCurrency={baseCurrency}
                locale={locale}
                onLocatePosition={onLocatePosition}
                t={t}
              />
              {selectedPlotPoint && (
                <g className="fleet-plot-selection" aria-hidden="true" pointerEvents="none">
                  <line
                    x1={selectedPlotPoint.cx}
                    x2={selectedPlotPoint.cx}
                    y1={selectedPlotPoint.cy}
                    y2={gapMap.base}
                  />
                  <circle cx={selectedPlotPoint.cx} cy={selectedPlotPoint.cy} r="9" />
                </g>
              )}
            </svg>
          </div>

          {/* Shape legend: only non-zero risk bands shown with counts */}
          <ul
            data-testid="fleet-gapmap-legend"
            className="mt-1.5 flex flex-wrap items-center gap-x-5 gap-y-1 type-caption text-ink-2"
          >
            {gapMap.visibleBands.map((band) => (
              <li key={band} className="inline-flex items-center gap-1.5">
                <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
                  <BandMark band={band} cx={6} cy={6.5} />
                </svg>
                <span data-ui-number="true">
                  {t(BAND_KEYS[band])} ({formatInteger(gapMap.bandCounts[band], locale)})
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      <MuseumLabel
        className="fleet-chart-note mt-1"
        finding={`${t("fleet.gapMap.plotted")} · ${formatInteger(gapMap.plottedCount, locale)}`}
        detail={
          gapMap.unplotted > 0
            ? `${t("fleet.gapMap.detail")} ${t("fleet.gapMap.unplotted")} · ${formatInteger(gapMap.unplotted, locale)}`
            : t("fleet.gapMap.detail")
        }
      />
    </figure>
  );
});
