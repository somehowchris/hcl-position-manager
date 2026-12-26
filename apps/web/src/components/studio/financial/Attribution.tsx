import { useState } from "react";
import { formatUtcIsoDate } from "@/lib/format/amount";
import { HistoryContext, Sheet, Amount, Warning } from "./Shared";
import { Waterfall, type Step } from "./Bridge";
import { analysis, percent, series, summary, type Candidate, type Checkpoint } from "./model";
import "./attribution.css";

const pnl = BigInt(summary.total_pnl_base_raw);
const openNav = BigInt(summary.start_nav_base_raw);
const closeNav = BigInt(summary.end_nav_base_raw);
const cashflow = BigInt(summary.net_external_cashflow_base_raw);
const difference = closeNav - openNav - cashflow - pnl;
const partial = series.filter(c => c.completeness !== "complete");

// Yield and swap fees are earned. The report carries gas and protocol fees as cost magnitudes.
// Closing with a price residual does not establish an observed price return.
function parts(item: Checkpoint, total: bigint, previous?: Checkpoint): Step[] {
  function delta(field: "native_yield_base_raw" | "swap_fees_base_raw" | "incentives_base_raw" |
    "protocol_fees_base_raw" | "gas_fees_base_raw") {
    return BigInt(item[field]) - (previous ? BigInt(previous[field]) : 0n);
  }
  const reported: Step[] = [
    { label: "Native yield", raw: delta("native_yield_base_raw"), paint: "exit" },
    { label: "Swap fees earned", raw: delta("swap_fees_base_raw"), paint: "swap" },
    { label: "Incentives", raw: delta("incentives_base_raw"), paint: "reward" },
    { label: "Fees and gas", raw: -delta("protocol_fees_base_raw") - delta("gas_fees_base_raw"), paint: "cost" },
  ];
  const residual = reported.reduce((sum, step) => sum - step.raw, total);
  return [...reported, { label: "Price residual", raw: residual, paint: "price" }];
}

const totals = parts(series[series.length - 1]!, pnl);
const periods = series.slice(1).map((item, index) => {
  const previous = series[index]!;
  const from = previous.onchain_mark_base_raw;
  const to = item.onchain_mark_base_raw;
  const date = formatUtcIsoDate(item.timestamp_unix_secs);
  if (from === null || to === null) return { date, steps: null };
  const change = BigInt(to) - BigInt(from) - BigInt(item.external_cashflow_base_raw);
  return { date, steps: parts(item, change, previous) };
});
const maxSide = periods.reduce((max, period) => {
  if (!period.steps) return max;
  const positive = period.steps.reduce((sum, step) => step.raw > 0n ? sum + step.raw : sum, 0n);
  const negative = period.steps.reduce((sum, step) => step.raw < 0n ? sum - step.raw : sum, 0n);
  return [positive, negative].reduce((a, b) => a > b ? a : b, max);
}, 0n);

function Ledger({ steps }: { steps: Step[] }) {
  return <dl className="fin-ledger fin-contributions">
    {steps.map(({ label, raw, paint }) => <div key={label}>
      <dt className="fin-row"><span className="fin-key" data-paint={paint} />{label}{paint === "price" && " · computed"}</dt>
      <dd><Amount raw={raw} signed /></dd>
      {paint === "price" && <dd className="fin-muted fin-residual"><span>What remains of P&amp;L after the reported gains and costs. This can include unreported effects.</span></dd>}
    </div>)}
  </dl>;
}

function Periods() {
  const [selected, setSelected] = useState(11);
  const perPage = 5;
  const start = selected - selected % perPage;
  const period = periods[selected]!;
  return <>
    <div className="fin-tools">
      <h2 className="studio-type-title">Contribution by period</h2>
      <span>−<Amount raw={maxSide} /> ↔ +<Amount raw={maxSide} /> USDC</span>
    </div>
    <div className="fin-tools fin-pages">
      <button type="button" disabled={start === 0} onClick={() => setSelected(start - 1)}>← Previous</button>
      <span>{start + 1}–{start + perPage} / {periods.length}</span>
      <button type="button" disabled={start + perPage >= periods.length} onClick={() => setSelected(start + perPage)}>Next →</button>
    </div>
    <div className="fin-periods" role="group" aria-label="Period ending">
      {periods.slice(start, start + perPage).map(({ date, steps }, index) =>
        <button key={date} type="button" aria-pressed={start + index === selected} aria-label={date + (steps ? "" : " unavailable")}
          onClick={() => setSelected(start + index)}>
          <span className="fin-bars" aria-hidden="true">
            {steps ? [true, false].map(positive => <span key={String(positive)}>
              {steps.filter(s => (s.raw > 0n) === positive).map(({ raw, label, paint }) =>
                <i key={label} data-paint={paint} style={{ height: percent(positive ? raw : -raw, maxSide) }} />)}
            </span>) : <span className="fin-break">×</span>}
          </span>
          <span>{date.slice(5)}</span>
        </button>)}
    </div>
    <div aria-live="polite" className="fin-stack">
      <h3 className="studio-type-title">Period ending {period.date} · USDC</h3>
      {period.steps ? <Ledger steps={period.steps} /> :
        <p>— Price unavailable at one endpoint. No period return calculated.</p>}
    </div>
  </>;
}

export type ReconciliationPreview = {
  readonly csvCount: number;
  readonly jsonCount: number;
  readonly csvPreview: string | undefined;
  readonly jsonPreview: string | undefined;
};

export function buildReconciliationPreview(
  reconciliationCsv: string,
  reconciliationJson: string,
  partialBlockHash: string | undefined,
): ReconciliationPreview {
  const rows = reconciliationCsv.trimEnd().split(/\r?\n/).slice(1);
  const json = JSON.parse(reconciliationJson) as typeof analysis.export;
  const csvPreview =
    partialBlockHash === undefined ? undefined : rows.find(row => row.includes(partialBlockHash));
  const jsonPreview =
    partialBlockHash === undefined
      ? undefined
      : JSON.stringify(json.series.find(c => c.block_hash === partialBlockHash), null, 2);
  return {
    csvCount: rows.length,
    jsonCount: json.series.length,
    csvPreview,
    jsonPreview,
  };
}

const reconciliationPreview = buildReconciliationPreview(
  analysis.reconciliation_csv,
  analysis.reconciliation_json,
  partial[0]?.block_hash,
);

function Reconciliation() {
  const [format, setFormat] = useState<"CSV" | "JSON" | null>(null);
  return <>
    <details>
      <summary>Discrepancies · {partial.length} partial checkpoint · NAV difference <Amount raw={difference} signed /></summary>
      <dl className="fin-ledger">
        <div><dt>Opening NAV</dt><dd><Amount raw={openNav} /></dd></div>
        <div><dt>External cash flow</dt><dd><Amount raw={cashflow} signed /></dd></div>
        <div><dt>Window P&amp;L</dt><dd><Amount raw={pnl} signed /></dd></div>
        <div><dt>Closing NAV</dt><dd><Amount raw={closeNav} /></dd></div>
        <div><dt>Borrow interest</dt><dd>— Not reported</dd></div>
      </dl>
      {partial.map(c => <p key={c.block_hash}>{formatUtcIsoDate(c.timestamp_unix_secs)} · Mark and exit missing at block #{c.block_number}.</p>)}
    </details>
    <div className="fin-tools fin-note">
      <h2 className="studio-type-title">Reconciliation exports</h2>
      <div className="fin-row">
        {(["CSV", "JSON"] as const).map(type => <button type="button" key={type} aria-pressed={type === format}
          onClick={() => setFormat(type === format ? null : type)}>Preview {type}</button>)}
      </div>
    </div>
    <p>{reconciliationPreview.csvCount} CSV records · {reconciliationPreview.jsonCount} JSON checkpoints · Partial valuations remain empty in CSV and null in JSON.</p>
    {format && <div className="fin-preview" role="status">
      <strong>{format} preview · Partial checkpoint only</strong>
      <code>{format === "CSV" ? reconciliationPreview.csvPreview : reconciliationPreview.jsonPreview}</code>
    </div>}
  </>;
}

export function Attribution({ option }: Candidate) {
  return <Sheet title="Return attribution" context={<HistoryContext />} controls={<>
    <span className="fin-row studio-type-title">Window P&amp;L · USDC
      <span className="fin-partial studio-type-label">⚠ {partial.length} partial checkpoint</span>
    </span>
    <Amount className="studio-type-figure" raw={pnl} signed />
  </>}>
    {option === "A" && <Waterfall steps={[...totals, { label: "Window P&L", raw: pnl, paint: "exit", total: true }]} />}
    {option === "B" && <Periods />}
    {option === "C" && <Ledger steps={totals} />}
    {option === "A" && <div className="fin-note">The price residual is P&amp;L less reported contributions. It includes any unreported effects.</div>}
    <Warning />
    <Reconciliation />
  </Sheet>;
}
