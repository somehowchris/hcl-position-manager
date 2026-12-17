import { useId, useState, type PointerEvent } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatUtcTimestamp, formatUtcIsoDate } from "@/lib/format/amount";
import { usePlotWidth } from "@/lib/usePlotWidth";
import { Amount, HistoryContext, Sheet, Switch } from "./Shared";
import { decimal, missing, missingDate, series, type Candidate, type Checkpoint } from "./model";
import "./chart.css";

const first = series[0]!;
const last = series[series.length - 1]!;
const end = series.length - 1;
const timeSpan = last.timestamp_unix_secs - first.timestamp_unix_secs;
type Metric = "mark" | "exit" | "twr";

function value(item: Checkpoint, metric: Metric) {
  if (item.completeness !== "complete") return null;
  const raw = metric === "mark" ? item.onchain_mark_base_raw :
    metric === "exit" ? item.swap_realizable_base_raw : item.cumulative_twr_bps;
  return raw === null ? null : BigInt(raw);
}

function Reading({ item, metric }: { item: Checkpoint; metric: Metric }) {
  const raw = value(item, metric);
  if (raw === null) return <>— {reason(item, metric)}</>;
  return metric === "twr" ? <><Amount raw={raw} signed decimals={2} />%</> : <Amount raw={raw} />;
}

function reason(item: Checkpoint, metric: Metric) {
  if (metric === "exit") return "Unavailable";
  return metric === "mark" || item.completeness !== "complete" ? "Unpriced" : "No baseline";
}

function gap(item: Checkpoint) {
  return item.inefficiency_gap_bps === null ? "— Unavailable" : item.inefficiency_gap_bps + " bp";
}

function ChartTable({ twr }: { twr: boolean }) {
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
}

export function HistoryChart({ option }: Candidate) {
  const [mode, setMode] = useState<"Value" | "TWR">("Value");
  const [cursor, setCursor] = useState(end);
  const [pin, setPin] = useState<number | null>(null);
  const { locale } = usePreferences();
  const hint = useId();
  const plot = usePlotWidth(720);
  const twr = mode === "TWR";
  const current = series[cursor]!;
  const metrics: Metric[] = twr ? ["twr"] : ["exit", "mark"];
  const ticks = twr ? [0n, 250n, 500n, 750n, 1000n] : [40000n, 50000n, 60000n, 70000n, 80000n];
  const low = ticks[0]!;
  const high = ticks[ticks.length - 1]!;
  const left = 60;
  const width = plot.width - left - 12;
  const height = option === "B" ? 172 : 220;
  const base = height + 40;
  const strip = option === "A" ? 84 : 0;
  const x = (c: Checkpoint) => left + width * (c.timestamp_unix_secs - first.timestamp_unix_secs) / timeSpan;
  const y = (raw: bigint) => {
    const unit = twr ? 1n : 1000000n;
    const offset = ((raw - low * unit) * BigInt(height) * 100n) / ((high - low) * unit);
    return base - Number(offset) / 100;
  };
  function lines(metric: Metric) {
    const paths: string[] = [];
    let path = "";
    for (const item of series) {
      const raw = value(item, metric);
      if (raw === null) {
        if (path) paths.push(path);
        path = "";
      } else {
        path += `${path ? " L" : "M"}${x(item)} ${y(raw)}`;
      }
    }
    return path ? [...paths, path] : paths;
  }
  function nearest(event: PointerEvent) {
    const px = event.clientX - event.currentTarget.getBoundingClientRect().left;
    return series.reduce((best, c, i) =>
      Math.abs(x(c) - px) < Math.abs(x(series[best]!) - px) ? i : best, 0);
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
          <text className="fin-break-label" x={x(missing)} y={16} textAnchor="middle">{missingDate} · missing price</text>
          <rect data-break="true" x={x(missing) - 4} width="8" y={24} height={height + 16} fill="var(--tone-saffron-bg)" />
          <path d={`M${x(missing)} 24 V${base}`} stroke="var(--tone-saffron-border)" strokeDasharray="2 4" />
          {metrics.map(metric => lines(metric).map((d, i) => <path key={metric + i} d={d} data-series={metric}
            stroke={metric === "mark" ? "var(--ink)" : "var(--gain-mark)"} fill="none"
            strokeWidth={metric === "mark" ? 1.5 : 2} strokeDasharray={metric === "mark" ? "6 4" : undefined}
            vectorEffect="non-scaling-stroke" />))}
          {strip > 0 && <g>
            <text className="fin-gap-label" x={left} y={base + 28}>Exit gap · 0–80 bp</text>
            <rect x={x(missing) - 4} width="8" y={base + strip - 40} height="40" fill="var(--tone-saffron-bg)" />
            <path d={`M${x(missing)} ${base + strip - 40} v40`} stroke="var(--tone-saffron-border)" strokeDasharray="2 4" />
            {series.map(c => c.inefficiency_gap_bps === null ? null :
              <line key={c.block_number} data-gap-bar={c.inefficiency_gap_bps} x1={x(c)} x2={x(c)}
                y1={base + strip} y2={base + strip - c.inefficiency_gap_bps / 2}
                stroke="var(--loss-mark)" strokeWidth={Math.min(8, width / 80)} />)}
          </g>}
          <path d={`M${x(current)} 30 V${base}${strip ? " m0 44 v40" : ""}`} stroke="var(--brand)" className="fin-cursor" />
          {metrics.map(metric => {
            const raw = value(current, metric);
            return raw === null ? null : <circle key={metric} cx={x(current)} cy={y(raw)} r="3" stroke="var(--surface)" fill="var(--ink)" />;
          })}
          {[first, missing, last].map((c, index) => <text key={c.block_hash}
            x={x(c)} y={base + strip + 22} textAnchor={index === 0 ? "start" : index === 1 ? "middle" : "end"}>
            {formatUtcIsoDate(c.timestamp_unix_secs).slice(5)}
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
