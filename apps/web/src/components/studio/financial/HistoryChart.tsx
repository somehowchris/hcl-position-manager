import { memo, useId, useMemo, useState, type PointerEvent } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatUtcTimestamp, formatUtcIsoDate } from "@/lib/format/amount";
import { usePlotWidth } from "@/lib/usePlotWidth";
import { Amount, HistoryContext, Sheet, Switch } from "./Shared";
import { decimal, missing, missingDate, series, type Candidate, type Checkpoint } from "./model";
import "./chart.css";

const first = series[0]!;
const last = series[series.length - 1]!;
const end = series.length - 1;
const missingIndex = series.indexOf(missing);
const TWR_TICKS = [0n, 250n, 500n, 750n, 1000n] as const;
const VALUE_TICKS = [40000n, 50000n, 60000n, 70000n, 80000n] as const;
const TWR_METRICS: readonly HistoryMetric[] = ["twr"];
const VALUE_METRICS: readonly HistoryMetric[] = ["exit", "mark"];

export type HistoryMetric = "mark" | "exit" | "twr";

export interface HistoryGeometry {
  readonly xs: Float64Array;
  readonly isMonotonic: boolean;
  readonly paths: Readonly<Record<HistoryMetric, readonly string[]>>;
}

function value(item: Checkpoint, metric: HistoryMetric) {
  if (item.completeness !== "complete") return null;
  const raw = metric === "mark" ? item.onchain_mark_base_raw :
    metric === "exit" ? item.swap_realizable_base_raw : item.cumulative_twr_bps;
  return raw === null ? null : BigInt(raw);
}

function projectY(
  raw: bigint,
  lowScaled: bigint,
  heightScaled: bigint,
  spanScaled: bigint,
  base: number,
): number {
  const offset = ((raw - lowScaled) * heightScaled) / spanScaled;
  return base - Number(offset) / 100;
}

/**
 * Precomputes checkpoint X coordinates and SVG path strings for `checkpoints`.
 * Memoized on plot geometry & measure mode so pointer scrubbing runs in O(log N)
 * instead of rebuilding every BigInt-projected SVG path on every pointer move.
 */
export function buildHistoryGeometry(
  checkpoints: readonly Checkpoint[],
  left: number,
  width: number,
  height: number,
  base: number,
  twr: boolean,
  low: bigint,
  high: bigint,
): HistoryGeometry {
  const count = checkpoints.length;
  const xs = new Float64Array(count);
  let isMonotonic = true;

  if (count > 0) {
    const firstTs = checkpoints[0]!.timestamp_unix_secs;
    const lastTs = checkpoints[count - 1]!.timestamp_unix_secs;
    const span = lastTs - firstTs;
    for (let i = 0; i < count; i += 1) {
      const ts = checkpoints[i]!.timestamp_unix_secs;
      const xVal = span === 0 ? left : left + (width * (ts - firstTs)) / span;
      xs[i] = xVal;
      if (i > 0 && xVal < xs[i - 1]!) {
        isMonotonic = false;
      }
    }
  }

  const unit = twr ? 1n : 1000000n;
  const lowScaled = low * unit;
  const heightScaled = BigInt(height) * 100n;
  const spanScaled = (high - low) * unit;
  const activeMetrics = twr ? TWR_METRICS : VALUE_METRICS;

  const paths: Record<HistoryMetric, string[]> = { mark: [], exit: [], twr: [] };
  for (const metric of activeMetrics) {
    const out = paths[metric];
    let parts: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const raw = value(checkpoints[i]!, metric);
      if (raw === null) {
        if (parts.length > 0) {
          out.push("M" + parts.join(" L"));
          parts = [];
        }
      } else {
        parts.push(`${xs[i]!} ${projectY(raw, lowScaled, heightScaled, spanScaled, base)}`);
      }
    }
    if (parts.length > 0) {
      out.push("M" + parts.join(" L"));
    }
  }

  return { xs, isMonotonic, paths };
}

/**
 * Returns the index of the checkpoint whose X coordinate is closest to `px`.
 * Exact tie-breaking matches left-to-right strict `<` reduction (earliest index wins ties).
 */
export function findNearestCheckpointIndex(
  xs: Float64Array,
  px: number,
  isMonotonic = true,
): number {
  const len = xs.length;
  if (len <= 1) return 0;

  if (!isMonotonic) {
    let best = 0;
    let bestDist = Math.abs(xs[0]! - px);
    for (let i = 1; i < len; i += 1) {
      const dist = Math.abs(xs[i]! - px);
      if (dist < bestDist) {
        best = i;
        bestDist = dist;
      }
    }
    return best;
  }

  let lo = 0;
  let hi = len - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid]! < px) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  if (lo > 0 && Math.abs(xs[lo - 1]! - px) <= Math.abs(xs[lo]! - px)) {
    let cand = lo - 1;
    const targetX = xs[cand]!;
    while (cand > 0 && xs[cand - 1]! === targetX) {
      cand -= 1;
    }
    return cand;
  }
  return lo;
}

function Reading({ item, metric }: { item: Checkpoint; metric: HistoryMetric }) {
  const raw = value(item, metric);
  if (raw === null) return <>— {reason(item, metric)}</>;
  return metric === "twr" ? <><Amount raw={raw} signed decimals={2} />%</> : <Amount raw={raw} />;
}

function reason(item: Checkpoint, metric: HistoryMetric) {
  if (metric === "exit") return "Unavailable";
  return metric === "mark" || item.completeness !== "complete" ? "Unpriced" : "No baseline";
}

function gap(item: Checkpoint) {
  return item.inefficiency_gap_bps === null ? "— Unavailable" : item.inefficiency_gap_bps + " bp";
}

const ChartTable = memo(function ChartTable({ twr }: { twr: boolean }) {
  return <table className="fin-checkpoints">
    <caption>Checkpoints · UTC · {twr ? "Cumulative time-weighted return" : "USDC"}</caption>
    <thead><tr><th>Date</th>{twr ? <th>TWR</th> : <><th>Mark</th><th>Exit</th></>}<th>Gap</th></tr></thead>
    <tbody>{series.map(item => <tr key={item.block_hash}>
      <th scope="row">{formatUtcIsoDate(item.timestamp_unix_secs)}</th>
      {twr ? <td><Reading item={item} metric="twr" /></td> : <>
        <td><Reading item={item} metric="mark" /></td><td><Reading item={item} metric="exit" /></td>
      </>}
      <td>{gap(item)}</td>
    </tr>)}</tbody>
  </table>;
});

export function HistoryChart({ option }: Candidate) {
  const [mode, setMode] = useState<"Value" | "TWR">("Value");
  const [cursor, setCursor] = useState(end);
  const [pin, setPin] = useState<number | null>(null);
  const { locale } = usePreferences();
  const hint = useId();
  const plot = usePlotWidth(720);
  const twr = mode === "TWR";
  const current = series[cursor]!;
  const metrics = twr ? TWR_METRICS : VALUE_METRICS;
  const ticks = twr ? TWR_TICKS : VALUE_TICKS;
  const low = ticks[0];
  const high = ticks[ticks.length - 1]!;
  const left = 60;
  const width = plot.width - left - 12;
  const height = option === "B" ? 172 : 220;
  const base = height + 40;
  const strip = option === "A" ? 84 : 0;

  const geometry = useMemo(
    () => buildHistoryGeometry(series, left, width, height, base, twr, low, high),
    [width, height, base, twr, low, high],
  );

  const unit = twr ? 1n : 1000000n;
  const lowScaled = low * unit;
  const heightScaled = BigInt(height) * 100n;
  const spanScaled = (high - low) * unit;
  const y = (raw: bigint) => projectY(raw, lowScaled, heightScaled, spanScaled, base);

  const missingX = geometry.xs[missingIndex]!;
  const currentX = geometry.xs[cursor]!;
  const firstX = geometry.xs[0]!;
  const lastX = geometry.xs[end]!;

  function nearest(event: PointerEvent) {
    const px = event.clientX - event.currentTarget.getBoundingClientRect().left;
    return findNearestCheckpointIndex(geometry.xs, px, geometry.isMonotonic);
  }
  function reset() { setPin(null); setCursor(end); }
  const active = pin === null ? "Inspecting" : pin === cursor ? "Pinned" : "Inspecting away from pin";
  const description = metrics.map(metric => {
    const raw = value(current, metric);
    return metric + " " + (raw === null ? reason(current, metric) : decimal(raw, locale, twr ? 2 : 6, twr) + (twr ? "%" : " USDC"));
  });
  const legend = <div className="fin-legend">
    {twr ? <span>Time-weighted return</span> : <>
      <span><i />Accounting mark</span><span><i />Realizable exit</span>
    </>}
    <span>{twr ? "%" : "USDC"}</span>
  </div>;
  const readout = <div className="fin-readout" aria-live="polite">
    <div>
      <strong>{active}</strong>
      <div className="studio-type-hash">{formatUtcTimestamp(current.timestamp_unix_secs)}</div>
      <div className="studio-type-hash">Base #<Amount raw={BigInt(current.block_number)} decimals={0} /></div>
    </div>
    <dl className="fin-ledger">
      {twr ? <div><dt>TWR</dt><dd><Reading item={current} metric="twr" /></dd></div> : <>
        <div><dt>Mark</dt><dd><Reading item={current} metric="mark" /></dd></div>
        <div><dt>Exit</dt><dd><Reading item={current} metric="exit" /></dd></div>
      </>}
      <div><dt>Gap</dt><dd>{gap(current)}</dd></div>
    </dl>
  </div>;
  return <Sheet title="Value history" context={<HistoryContext />} controls={<>
    {legend}
    {option === "C" && <Switch label="Measure" values={["Value", "TWR"]} value={mode} onChange={setMode} />}
  </>}>
    <div className="fin-timeline" data-chart={option}>
      {option !== "B" && readout}
      <div className="fin-plot" ref={plot.ref} role="slider" tabIndex={0} aria-label="Checkpoint"
        aria-valuemin={1} aria-valuemax={series.length} aria-valuenow={cursor + 1} aria-describedby={hint}
        aria-valuetext={[active, formatUtcTimestamp(current.timestamp_unix_secs), ...description, gap(current)].join(", ")}
        onPointerMove={e => { if (pin === null && e.pointerType !== "touch") setCursor(nearest(e)); }}
        onPointerLeave={e => { if (!e.currentTarget.matches(":focus-visible")) setCursor(pin ?? end); }}
        onPointerDown={e => { const next = nearest(e); setPin(next); setCursor(next); }}
        onKeyDown={e => {
          switch (e.key) {
            case "ArrowLeft": case "ArrowDown": setCursor(Math.max(0, cursor - 1)); break;
            case "ArrowRight": case "ArrowUp": setCursor(Math.min(end, cursor + 1)); break;
            case "Home": setCursor(0); break;
            case "End": setCursor(end); break;
            case "Enter": case " ": setPin(cursor); break;
            case "Escape": reset(); break;
            default: return;
          }
          e.preventDefault();
        }}>
        <svg width={plot.width} height={base + strip + 34} aria-hidden="true">
          {ticks.map(tick => <g key={tick.toString()} transform={`translate(0 ${y(twr ? tick : tick * 1000000n)})`}>
            <text x={left - 8} y={4} textAnchor="end">{decimal(tick, locale, twr ? 2 : 0)}{twr && "%"}</text>
            <line x1={left} x2={left + width} stroke="var(--hairline)" />
          </g>)}
          <text className="fin-break-label" x={missingX} y={16} textAnchor="middle">{missingDate} · missing price</text>
          <rect data-break="true" x={missingX - 4} width="8" y={24} height={height + 16} fill="var(--tone-saffron-bg)" />
          <path d={`M${missingX} 24 V${base}`} stroke="var(--tone-saffron-border)" strokeDasharray="2 4" />
          {metrics.map(metric => geometry.paths[metric].map((d, i) => <path key={metric + i} d={d} data-series={metric}
            stroke={metric === "mark" ? "var(--ink)" : "var(--gain-mark)"} fill="none"
            strokeWidth={metric === "mark" ? 1.5 : 2} strokeDasharray={metric === "mark" ? "6 4" : undefined}
            vectorEffect="non-scaling-stroke" />))}
          {strip > 0 && <g>
            <text className="fin-gap-label" x={left} y={base + 28}>Exit gap · 0–80 bp</text>
            <rect x={missingX - 4} width="8" y={base + strip - 40} height="40" fill="var(--tone-saffron-bg)" />
            <path d={`M${missingX} ${base + strip - 40} v40`} stroke="var(--tone-saffron-border)" strokeDasharray="2 4" />
            {series.map((c, idx) => c.inefficiency_gap_bps === null ? null :
              <line key={c.block_number} data-gap-bar={c.inefficiency_gap_bps} x1={geometry.xs[idx]!} x2={geometry.xs[idx]!}
                y1={base + strip} y2={base + strip - c.inefficiency_gap_bps / 2}
                stroke="var(--loss-mark)" strokeWidth={Math.min(8, width / 80)} />)}
          </g>}
          <path d={`M${currentX} 30 V${base}${strip ? " m0 44 v40" : ""}`} stroke="var(--brand)" className="fin-cursor" />
          {metrics.map(metric => {
            const raw = value(current, metric);
            return raw === null ? null : <circle key={metric} cx={currentX} cy={y(raw)} r="3" stroke="var(--surface)" fill="var(--ink)" />;
          })}
          {[
            { checkpoint: first, xPos: firstX, anchor: "start" as const },
            { checkpoint: missing, xPos: missingX, anchor: "middle" as const },
            { checkpoint: last, xPos: lastX, anchor: "end" as const },
          ].map(({ checkpoint, xPos, anchor }) => <text key={checkpoint.block_hash}
            x={xPos} y={base + strip + 22} textAnchor={anchor}>
            {formatUtcIsoDate(checkpoint.timestamp_unix_secs).slice(5)}
          </text>)}
        </svg>
      </div>
      {option === "B" && readout}
    </div>
    <div className="fin-tools fin-note">
      <p id={hint}>← → inspect · Enter or tap to pin · Esc to reset
        <span className="sr-only"> · {missingDate} missing oracle price. No interpolation.</span>
      </p>
      <button type="button" onClick={reset}>Reset</button>
    </div>
    {pin !== null && <div className="fin-pin" role="status">
      <strong>Pinned · {formatUtcTimestamp(series[pin]!.timestamp_unix_secs)}</strong>
      <span>Exit · <Reading item={series[pin]!} metric="exit" /></span>
      <span className="studio-type-hash">Base · {series[pin]!.block_hash}</span>
    </div>}
    {option === "C" ? <ChartTable twr={twr} /> : <details open={option === "A"} className="fin-table-disclosure">
      <summary>Checkpoint table · {series.length} observations</summary><ChartTable twr={false} />
    </details>}
  </Sheet>;
}
