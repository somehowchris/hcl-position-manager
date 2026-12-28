import { memo, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type { FleetPositionRow } from "@/lib/api/types";
import { usePlotWidth } from "@/lib/usePlotWidth";
import { type Candidate, Num, Page, Risk, Ruler, cap, explanation, fleet, focusInView, label, tag } from "./Portfolio";
import "./scatter.css";

const points = fleet.filter(row => row.markBase !== null && row.markBase > 0 && row.gapBps !== null)
  .sort((a, b) => a.markBase! - b.markBase!);
const exceptionIndices = buildExceptionIndices(points, cap);
const initial = exceptionIndices.length > 0 ? exceptionIndices[exceptionIndices.length - 1]! : -1;
const LOG_DOMAIN_SPAN = Math.log(160000 / 2000);
const CELL_KEY_OFFSET = 1_048_576;
const CELL_KEY_STRIDE = 2_097_152;
const HIT_RADIUS_PX = 22;
const WINDOW_EPS = 1e-9;
const DIST_SQ_GUARD_FACTOR = 1 + 1e-12;

export type ScatterMark = {
  readonly row: FleetPositionRow;
  readonly x: number;
  readonly y: number;
};

export type ScatterLayout = {
  readonly left: number;
  readonly right: number;
  readonly floor: number;
  readonly marks: readonly ScatterMark[];
  readonly isXSorted: boolean;
  readonly clusters: readonly (readonly ScatterMark[])[];
  readonly alerts: readonly (readonly ScatterMark[])[];
  readonly alertGroupByMarkIndex: Int32Array;
  readonly densest: number;
  readonly nominal: number;
  readonly maxAlerts: number;
};

// Collect indices of above-cap outlier points in a single O(N) pass so
// "Next outlier" navigation runs in O(log E) without scanning all points.
export function buildExceptionIndices(
  pts: readonly FleetPositionRow[],
  capValue: number,
): Int32Array {
  let count = 0;
  for (let i = 0; i < pts.length; i++) {
    const gap = pts[i]!.gapBps;
    if (gap !== null && gap > capValue) count += 1;
  }
  const indices = new Int32Array(count);
  let write = 0;
  for (let i = 0; i < pts.length; i++) {
    const gap = pts[i]!.gapBps;
    if (gap !== null && gap > capValue) {
      indices[write++] = i;
    }
  }
  return indices;
}

// Binary search the earliest outlier strictly above `currentMarkBase`,
// wrapping to the first outlier when already at or past the highest mark.
export function findNextOutlierMarkIndex(
  pts: readonly FleetPositionRow[],
  excIndices: Int32Array,
  currentMarkBase: number,
): number {
  const len = excIndices.length;
  if (len === 0) return -1;
  let lo = 0;
  let hi = len;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (pts[excIndices[mid]!]!.markBase! > currentMarkBase) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  return lo < len ? excIndices[lo]! : excIndices[0]!;
}

// Find the closest mark within `maxRadius` pixels (preserving exact earliest-index
// Math.hypot tie-breaking). When `isXSorted` holds, binary-search the x-window
// [pointerX - maxRadius, pointerX + maxRadius] in O(log N + K) instead of O(N).
export function findClosestScatterMark(
  marks: readonly ScatterMark[],
  pointerX: number,
  pointerY: number,
  maxRadius = HIT_RADIUS_PX,
  isXSorted = true,
): number {
  const len = marks.length;
  if (len === 0 || !Number.isFinite(pointerX) || !Number.isFinite(pointerY) || !(maxRadius >= 0)) {
    return -1;
  }

  let start = 0;
  let end = len;
  const finiteRadius = Number.isFinite(maxRadius);
  if (isXSorted && finiteRadius) {
    const xPad = Math.abs(pointerX) * 1e-12 + WINDOW_EPS;
    const minX = pointerX - maxRadius - xPad;
    const maxX = pointerX + maxRadius + xPad;

    let lo = 0;
    let hi = len;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (marks[mid]!.x < minX) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    start = lo;

    // Upper bound for maxX (first index with x > maxX)
    hi = len;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (marks[mid]!.x <= maxX) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    end = lo;
    if (start >= end) return -1;
  }

  let bestIdx = -1;
  let bestDist = maxRadius;
  let bestDistSqGuard = finiteRadius
    ? maxRadius * maxRadius * DIST_SQ_GUARD_FACTOR + 1e-12
    : Infinity;

  for (let i = start; i < end; i++) {
    const mark = marks[i]!;
    const dy = mark.y - pointerY;
    if (finiteRadius && (dy < -bestDist || dy > bestDist)) continue;
    const dx = mark.x - pointerX;
    if (finiteRadius && (dx < -bestDist || dx > bestDist)) continue;
    const d2 = dx * dx + dy * dy;
    if (d2 > bestDistSqGuard) continue;
    const d = Math.hypot(dx, dy);
    if (d <= maxRadius && (bestIdx === -1 || d < bestDist)) {
      bestIdx = i;
      bestDist = d;
      bestDistSqGuard = d * d * DIST_SQ_GUARD_FACTOR + 1e-12;
    }
  }
  return bestIdx;
}

// Preserve all points in the hit test, slider and table. At chart resolution
// group nominal points by screen cell and overlapping alerts by severity using
// spatial hash buckets in O(N) while preserving earliest-group tie breaking.
export function computeScatterLayout(
  pts: readonly FleetPositionRow[],
  width: number,
  height: number,
  capValue: number,
): ScatterLayout {
  const left = 37;
  const right = width - 16;
  const floor = height - 29;
  const xSpan = right - left;
  const ySpan = floor - 40;

  const marks: ScatterMark[] = [];
  let isXSorted = true;
  let prevX = -Infinity;
  const bins = new Map<number | string, ScatterMark[]>();
  const alerts: ScatterMark[][] = [];
  const alertBuckets = new Map<string, Map<number, Map<number, number>>>();
  const alertGroupByMarkIndex = new Int32Array(pts.length);
  alertGroupByMarkIndex.fill(-1);

  for (let i = 0; i < pts.length; i++) {
    const p = pts[i]!;
    const mx = left + xSpan * Math.log(p.markBase! / 2000) / LOG_DOMAIN_SPAN;
    const my = floor - p.gapBps! * ySpan / 320;
    if (!Number.isFinite(mx) || mx < prevX) {
      isXSorted = false;
    }
    prevX = mx;
    const mark: ScatterMark = { row: p, x: mx, y: my };
    marks.push(mark);

    if (p.exceptionNote || p.gapBps! > capValue) {
      let byY = alertBuckets.get(p.riskBand);
      if (!byY) {
        byY = new Map<number, Map<number, number>>();
        alertBuckets.set(p.riskBand, byY);
      }
      let byBx = byY.get(my);
      if (!byBx) {
        byBx = new Map<number, number>();
        byY.set(my, byBx);
      }
      const bx = Math.floor(mx / 12);
      let bestIdx = -1;
      for (let offset = -1; offset <= 1; offset++) {
        const gIdx = byBx.get(bx + offset);
        if (gIdx === undefined) continue;
        if (bestIdx !== -1 && gIdx >= bestIdx) continue;
        if (Math.abs(alerts[gIdx]![0]!.x - mx) < 12) {
          bestIdx = gIdx;
        }
      }
      if (bestIdx !== -1) {
        alerts[bestIdx]!.push(mark);
        alertGroupByMarkIndex[i] = bestIdx;
      } else {
        const newIdx = alerts.length;
        byBx.set(bx, newIdx);
        alerts.push([mark]);
        alertGroupByMarkIndex[i] = newIdx;
      }
      continue;
    }

    const cx = Math.floor(mx / 12);
    const cy = Math.floor(my / 10);
    const key: number | string =
      cx >= -CELL_KEY_OFFSET && cx < CELL_KEY_OFFSET && cy >= -CELL_KEY_OFFSET && cy < CELL_KEY_OFFSET
        ? (cx + CELL_KEY_OFFSET) * CELL_KEY_STRIDE + (cy + CELL_KEY_OFFSET)
        : cx + "/" + cy;
    const bin = bins.get(key);
    if (bin) bin.push(mark);
    else bins.set(key, [mark]);
  }

  const clusters = [...bins.values()];
  let densest = -Infinity;
  let nominal = 0;
  for (let i = 0; i < clusters.length; i++) {
    const len = clusters[i]!.length;
    nominal += len;
    if (len > densest) densest = len;
  }
  let maxAlerts = -Infinity;
  for (let i = 0; i < alerts.length; i++) {
    const len = alerts[i]!.length;
    if (len > maxAlerts) maxAlerts = len;
  }

  return {
    left,
    right,
    floor,
    marks,
    isXSorted,
    clusters,
    alerts,
    alertGroupByMarkIndex,
    densest,
    nominal,
    maxAlerts,
  };
}

const GRID_VALUES = [0, 100, 200, 310] as const;
const NARROW_TICKS = [2500, 10000, 50000, 125000] as const;
const WIDE_TICKS = [2500, 5000, 10000, 25000, 50000, 100000] as const;

const StaticScatterBackdrop = memo(function StaticScatterBackdrop({
  width,
  height,
  layout,
}: {
  width: number;
  height: number;
  layout: ScatterLayout;
}) {
  const { left, right, floor, clusters } = layout;
  const x = (amount: number) => left + (right - left) * Math.log(amount / 2000) / LOG_DOMAIN_SPAN;
  const y = (gap: number) => floor - gap * (floor - 40) / 320;
  const tickValues = width < 480 ? NARROW_TICKS : WIDE_TICKS;
  return <>
    {GRID_VALUES.map(value => <g key={value}>
      <line x1={left} x2={right} y1={y(value)} y2={y(value)} stroke="var(--hairline)" />
      <text x={left - 9} y={y(value) + 4} textAnchor="end">{value}</text>
    </g>)}
    {tickValues.map(value => <text key={value} x={x(value)} y={height - 6} textAnchor="middle">{value / 1000}k</text>)}
    <line x1={left} x2={right} y1={y(cap)} y2={y(cap)} stroke="var(--line-control)" strokeDasharray="4 4" />
    <text x={left} y={y(cap) + 15}>Cap {cap}</text>
    {clusters.map(group => {
      const p = group[Math.floor(group.length / 2)]!;
      return <circle key={p.row.positionId} cx={p.x} cy={p.y} data-count={group.length}
        r={Math.min(4, 2 + Math.log2(group.length) / 2)} fill="var(--tone-slate-solid)" />;
    })}
  </>;
});

export function FleetScatter({ option }: Candidate) {
  const [index, setIndex] = useState(initial);
  const { ref, width } = usePlotWidth(600);
  const hint = useId();
  const activeRow = useRef<HTMLDivElement>(null);
  const gridNavigation = useRef(false);
  const row = points[index]!;
  const height = option === "C" ? 225 : width < 500 ? 280 : 334;
  const layout = useMemo(() => computeScatterLayout(points, width, height, cap), [width, height]);
  const { left, right, floor, marks, isXSorted, alerts, alertGroupByMarkIndex, densest, nominal, maxAlerts } = layout;
  const selected = marks[index]!;
  const selectedAlertGroup = alertGroupByMarkIndex[index] ?? -1;
  const pinX = Math.max(left + 38, Math.min(right - 38, selected.x));
  const pageSize = option === "C" ? 11 : 5;
  const start = Math.min(points.length - pageSize, Math.max(0, index - Math.floor(pageSize / 2)));
  useLayoutEffect(() => {
    if (!gridNavigation.current) return;
    focusInView(activeRow.current);
    gridNavigation.current = false;
  }, [index]);
  function navigate(event: KeyboardEvent) {
    const dest = {
      ArrowRight: index + 1, ArrowLeft: index - 1, ArrowDown: index + 1, ArrowUp: index - 1,
      Home: 0, End: points.length - 1, PageDown: index + pageSize, PageUp: index - pageSize,
    }[event.key];
    if (dest === undefined) return;
    event.preventDefault();
    const next = Math.max(0, Math.min(points.length - 1, dest));
    if (next === index) return;
    gridNavigation.current = event.currentTarget.getAttribute("role") === "grid";
    setIndex(next);
  }

  const chart = <div className="pf-map">
    <div className="pf-between"><strong>Exit gap · bp</strong><small>Mark · USDC, log scale</small></div>
    <div ref={ref} role="slider" tabIndex={0} aria-label="Select Fleet point by mark" aria-describedby={hint}
      aria-valuemin={1} aria-valuemax={points.length} aria-valuenow={index + 1}
      aria-valuetext={row.label + ", mark " + row.markBase + " USDC, exit " + row.exitBase + " USDC, gap " + row.gapBps + " bp"} onKeyDown={navigate}
      className="pf-plot" onClick={event => {
        const bounds = event.currentTarget.getBoundingClientRect();
        const pointerX = (event.clientX - bounds.x) * width / bounds.width;
        const pointerY = (event.clientY - bounds.y) * height / bounds.height;
        // Keep the entire 44px target available for isolated marks, sharing
        // overlapping space by proximity. The pin always refers to this row.
        if (!(event.target instanceof Element && event.target.closest(".pf-pin"))) {
          const closest = findClosestScatterMark(marks, pointerX, pointerY, HIT_RADIUS_PX, isXSorted);
          if (closest !== -1) setIndex(closest);
        }
        event.currentTarget.focus({ preventScroll: true });
      }}>
      <svg width="100%" height={height} aria-hidden="true">
        <StaticScatterBackdrop width={width} height={height} layout={layout} />
        {alerts.map((group, gi) => {
          const p = gi === selectedAlertGroup ? selected : group[0]!;
          return <g key={p.row.positionId} transform={"translate(" + p.x + " " + p.y + ")"}>
            {p.row.gapBps! > cap ? <path d="M0 -5 5 0 0 5 -5 0Z" fill="var(--loss-mark)" /> :
              <path d="M0 -4 4 3 -4 3Z" fill="var(--tone-saffron-border)" />}
          </g>;
        })}
        <line x1={selected.x} x2={selected.x} y1={selected.y + 10} y2={floor} stroke="var(--brand)" strokeDasharray="2 3"/>
        <g className="pf-pin">
          <circle cx={selected.x} cy={selected.y} r="10" stroke="var(--surface)" strokeWidth="5" fill="none" />
          <circle cx={selected.x} cy={selected.y} r="10" stroke="var(--brand)" strokeWidth="2" fill="none" />
          {row.riskBand === "nominal" && <circle cx={selected.x} cy={selected.y} r="3" fill="var(--brand)" />}
          <line x1={selected.x} x2={pinX} y1={selected.y - 10} y2={selected.y - 19} stroke="var(--brand)" />
          <rect x={pinX - 38} y={selected.y - 40} width="76" height="22" rx="3" fill="var(--field)" stroke="var(--field-ink)" />
          <text x={pinX} y={selected.y - 25} textAnchor="middle" fill="var(--field-ink)">{tag(row)}</text>
        </g>
      </svg>
    </div>
    <div className="pf-between pf-key">
      <span>● Nominal {nominal}</span><span>▲ Review {marks.length - nominal - exceptionIndices.length}</span><span>◆ Above cap {exceptionIndices.length}</span>
    </div>
    <small>Up to {densest} per dot{maxAlerts > 1 && " · up to " + maxAlerts + " per alert mark"}</small>
    <small id={hint}>Tap a point or use arrow keys to inspect adjacent positions.</small>
  </div>;

  const evidence = <aside className="pf-point" aria-label="Selected point">
    <div className="pf-between"><span className="pf-id">{tag(row)}</span><Risk row={row} /></div>
    <h2 className="studio-type-section">{label(row)}</h2>
    <p>{row.chain} · {explanation(row)}</p>
    <dl className="pf-pairs">
      <div><dt>Mark</dt><dd><Num value={row.markBase} unit=" USDC" /></dd></div>
      <div><dt>Solo exit</dt><dd><Num value={row.exitBase} unit=" USDC" /></dd></div>
      <div><dt>Gap</dt><dd><Ruler gap={row.gapBps} /></dd></div>
    </dl>
  </aside>;

  const records = <div className="pf-nearby">
    <div className="pf-between pf-foot"><strong>Fleet · by mark</strong><span>{index + 1} / {points.length}</span></div>
    <div role="grid" aria-label="Nearby Fleet positions" aria-rowcount={points.length + 1}
      className="studio-type-table" onKeyDown={navigate}>
      <div role="row" className="pf-neighbor" aria-rowindex={1}>
        {["Position", "Mark", "Solo exit", "Gap"].map(name => <span role="columnheader" key={name}>{name}</span>)}
      </div>
      {points.slice(start, start + pageSize).map((p, i) => <div role="row" key={p.positionId} className="pf-neighbor"
        aria-rowindex={start + i + 2} aria-selected={p === row} tabIndex={p === row ? 0 : -1}
        ref={p === row ? activeRow : undefined}
        onClick={() => { gridNavigation.current = p !== row; setIndex(start + i); }}>
        <span role="rowheader">{tag(p)} <span>{label(p)}</span></span>
        <span role="gridcell"><Num value={p.markBase} /></span>
        <span role="gridcell"><Num value={p.exitBase} /></span>
        <span role="gridcell">{p.gapBps} bp</span>
      </div>)}
    </div>
  </div>;

  return <Page section="Fleet" title="Exit friction" actions={<>
    <span>{exceptionIndices.length} above {cap} bp</span>
    <button onClick={() => {
      const next = findNextOutlierMarkIndex(points, exceptionIndices, row.markBase!);
      if (next !== -1) setIndex(next);
    }}>Next outlier →</button>
  </>}>
    <section className="pf-scatter pf-plane" data-option={option}>
      {option === "C" ? <>{records}<div>{chart}{evidence}</div></> : <><div className="pf-map-layout">{chart}{evidence}</div>{records}</>}
    </section>
  </Page>;
}
