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

function skipJsonWs(text: string, pos: number, len: number): number {
  let p = pos;
  while (p < len) {
    const c = text.charCodeAt(p);
    if (c === 32 || c === 10 || c === 13 || c === 9) p += 1;
    else break;
  }
  return p;
}

function isJsonIdentChar(c: number): boolean {
  return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95;
}

// With zero backslashes in `text`, a string literal cannot contain `"`, so `{ WS "[A-Za-z0-9_]+" WS :`
// can never occur inside a string literal in valid JSON (a closing `"` cannot be followed by an ident).
function isProvenObjectOpen(text: string, openPos: number, len: number): boolean {
  let p = openPos + 1;
  while (p < len) {
    const c = text.charCodeAt(p);
    if (c === 32 || c === 10 || c === 13 || c === 9) p += 1;
    else break;
  }
  if (p >= len || text.charCodeAt(p) !== 34) return false;
  p += 1;
  const keyStart = p;
  while (p < len && isJsonIdentChar(text.charCodeAt(p))) p += 1;
  if (p === keyStart || p >= len || text.charCodeAt(p) !== 34) return false;
  p += 1;
  while (p < len) {
    const c = text.charCodeAt(p);
    if (c === 32 || c === 10 || c === 13 || c === 9) p += 1;
    else break;
  }
  return p < len && text.charCodeAt(p) === 58;
}

function skipJsonValueNoEscapes(text: string, pos: number, len: number): number {
  let p = skipJsonWs(text, pos, len);
  if (p >= len) return -1;
  const c = text.charCodeAt(p);
  if (c === 34) {
    const closeQuote = text.indexOf('"', p + 1);
    return closeQuote === -1 ? -1 : closeQuote + 1;
  }
  if (c === 123 || c === 91) {
    const stack: number[] = [c === 123 ? 125 : 93];
    p += 1;
    while (p < len && stack.length > 0) {
      const ch = text.charCodeAt(p);
      if (ch === 34) {
        const closeQuote = text.indexOf('"', p + 1);
        if (closeQuote === -1) return -1;
        p = closeQuote + 1;
        continue;
      }
      if (ch === 123) stack.push(125);
      else if (ch === 91) stack.push(93);
      else if (ch === 125 || ch === 93) {
        if (stack.pop() !== ch) return -1;
      }
      p += 1;
    }
    return stack.length === 0 ? p : -1;
  }
  while (p < len) {
    const ch = text.charCodeAt(p);
    if (ch === 44 || ch === 125 || ch === 93 || ch === 32 || ch === 10 || ch === 13 || ch === 9) break;
    p += 1;
  }
  return p;
}

function scanReconciliationCsv(
  reconciliationCsv: string,
  partialBlockHash: string | undefined,
): { readonly csvCount: number; readonly csvPreview: string | undefined } {
  let end = reconciliationCsv.length;
  while (end > 0) {
    const c = reconciliationCsv.charCodeAt(end - 1);
    if (c === 32 || c === 10 || c === 13 || c === 9 || c === 12 || c === 11 || c === 0xa0) {
      end -= 1;
    } else if (c > 127) {
      end = reconciliationCsv.trimEnd().length;
      break;
    } else {
      break;
    }
  }

  const firstNl = reconciliationCsv.indexOf("\n");
  if (firstNl === -1 || firstNl >= end) {
    return { csvCount: 0, csvPreview: undefined };
  }

  const dataStart = firstNl + 1;
  let csvCount = 1;
  let pos = dataStart;
  while (true) {
    const nl = reconciliationCsv.indexOf("\n", pos);
    if (nl === -1 || nl >= end) break;
    csvCount += 1;
    pos = nl + 1;
  }

  let csvPreview: string | undefined;
  if (partialBlockHash !== undefined) {
    const needleLen = partialBlockHash.length;
    if (needleLen === 0) {
      const nl = reconciliationCsv.indexOf("\n", dataStart);
      const hasNl = nl !== -1 && nl < end;
      let rowEnd = hasNl ? nl : end;
      if (hasNl && rowEnd > dataStart && reconciliationCsv.charCodeAt(rowEnd - 1) === 13) {
        rowEnd -= 1;
      }
      csvPreview = reconciliationCsv.slice(dataStart, rowEnd);
    } else if (!partialBlockHash.includes("\n")) {
      let searchFrom = dataStart;
      while (searchFrom <= end) {
        const hit = reconciliationCsv.indexOf(partialBlockHash, searchFrom);
        if (hit === -1 || hit + needleLen > end) break;
        const prevNl = reconciliationCsv.lastIndexOf("\n", hit - 1);
        const rowStart = prevNl < dataStart ? dataStart : prevNl + 1;
        const nextNl = reconciliationCsv.indexOf("\n", hit);
        const hasNl = nextNl !== -1 && nextNl < end;
        let rowEnd = hasNl ? nextNl : end;
        if (hasNl && rowEnd > rowStart && reconciliationCsv.charCodeAt(rowEnd - 1) === 13) {
          rowEnd -= 1;
        }
        if (hit + needleLen <= rowEnd) {
          csvPreview = reconciliationCsv.slice(rowStart, rowEnd);
          break;
        }
        if (!hasNl) break;
        searchFrom = nextNl + 1;
      }
    }
  }

  return { csvCount, csvPreview };
}

function scanReconciliationJson(
  raw: string,
  partialBlockHash: string | undefined,
): { readonly jsonCount: number; readonly jsonPreview: string | undefined } | null {
  if (raw.includes("\\")) return null;
  const len = raw.length;
  let pos = skipJsonWs(raw, 0, len);
  if (pos >= len || raw.charCodeAt(pos) !== 123) return null;
  pos = skipJsonWs(raw, pos + 1, len);

  let arrStart = -1;
  while (pos < len) {
    const ch = raw.charCodeAt(pos);
    if (ch !== 34) return null;
    const keyEnd = raw.indexOf('"', pos + 1);
    if (keyEnd === -1) return null;
    const isSeries = keyEnd - pos === 7 && raw.startsWith("series", pos + 1);
    pos = skipJsonWs(raw, keyEnd + 1, len);
    if (pos >= len || raw.charCodeAt(pos) !== 58) return null;
    pos = skipJsonWs(raw, pos + 1, len);
    if (isSeries) {
      if (pos >= len || raw.charCodeAt(pos) !== 91) return null;
      arrStart = pos;
      break;
    }
    pos = skipJsonValueNoEscapes(raw, pos, len);
    if (pos === -1) return null;
    pos = skipJsonWs(raw, pos, len);
    if (pos >= len || raw.charCodeAt(pos) !== 44) return null;
    pos = skipJsonWs(raw, pos + 1, len);
  }
  if (arrStart === -1) return null;

  const arrEnd = raw.indexOf("]", arrStart + 1);
  if (arrEnd === -1) return null;
  const innerBracket = raw.indexOf("[", arrStart + 1);
  if (innerBracket !== -1 && innerBracket < arrEnd) return null;

  // Verify the remaining root keys after `]` contain no duplicate `"series"` key and
  // close cleanly at EOF, which also proves `arrEnd` is structural (not inside a string).
  let tail = skipJsonWs(raw, arrEnd + 1, len);
  if (tail >= len) return null;
  while (true) {
    const tc = raw.charCodeAt(tail);
    if (tc === 125) {
      tail = skipJsonWs(raw, tail + 1, len);
      if (tail !== len) return null;
      break;
    }
    if (tc !== 44) return null;
    tail = skipJsonWs(raw, tail + 1, len);
    if (tail >= len || raw.charCodeAt(tail) !== 34) return null;
    let kp = tail + 1;
    while (kp < len && isJsonIdentChar(raw.charCodeAt(kp))) kp += 1;
    if (kp === tail + 1 || kp >= len || raw.charCodeAt(kp) !== 34) return null;
    if (kp - tail === 7 && raw.startsWith("series", tail + 1)) return null;
    tail = skipJsonWs(raw, kp + 1, len);
    if (tail >= len || raw.charCodeAt(tail) !== 58) return null;
    tail = skipJsonValueNoEscapes(raw, tail + 1, len);
    if (tail === -1) return null;
    tail = skipJsonWs(raw, tail, len);
    if (tail >= len) return null;
  }

  let needle = "";
  let nextHit = -1;
  if (partialBlockHash !== undefined) {
    if (partialBlockHash.includes('"') || partialBlockHash.includes("\\")) return null;
    needle = `"${partialBlockHash}"`;
    const firstHit = raw.indexOf(needle, arrStart + 1);
    nextHit = firstHit !== -1 && firstHit < arrEnd ? firstHit : -1;
  }

  let jsonCount = 0;
  let jsonPreview: string | undefined;
  let p = skipJsonWs(raw, arrStart + 1, arrEnd);
  if (p < arrEnd) {
    while (true) {
      if (raw.charCodeAt(p) !== 123 || !isProvenObjectOpen(raw, p, arrEnd)) return null;
      const close = raw.indexOf("}", p + 1);
      if (close === -1 || close >= arrEnd) return null;
      if (nextHit !== -1 && nextHit < close) {
        if (nextHit > p) {
          const parsed = JSON.parse(raw.slice(p, close + 1)) as { readonly block_hash?: unknown } | null;
          if (parsed !== null && typeof parsed === "object" && parsed.block_hash === partialBlockHash) {
            jsonPreview = JSON.stringify(parsed, null, 2);
            nextHit = -1;
          } else {
            const h = raw.indexOf(needle, close + 1);
            nextHit = h !== -1 && h < arrEnd ? h : -1;
          }
        } else {
          const h = raw.indexOf(needle, close + 1);
          nextHit = h !== -1 && h < arrEnd ? h : -1;
        }
      }
      jsonCount += 1;
      let after = close + 1;
      while (after < arrEnd) {
        const c = raw.charCodeAt(after);
        if (c === 32 || c === 10 || c === 13 || c === 9) after += 1;
        else break;
      }
      if (after === arrEnd) break;
      if (raw.charCodeAt(after) !== 44) return null;
      p = after + 1;
      while (p < arrEnd) {
        const c = raw.charCodeAt(p);
        if (c === 32 || c === 10 || c === 13 || c === 9) p += 1;
        else break;
      }
      if (p >= arrEnd) return null;
    }
  }

  return { jsonCount, jsonPreview };
}

export function buildReconciliationPreview(
  reconciliationCsv: string,
  reconciliationJson: string,
  partialBlockHash: string | undefined,
): ReconciliationPreview {
  const { csvCount, csvPreview } = scanReconciliationCsv(reconciliationCsv, partialBlockHash);
  const fastJson = scanReconciliationJson(reconciliationJson, partialBlockHash);
  if (fastJson !== null) {
    return {
      csvCount,
      jsonCount: fastJson.jsonCount,
      csvPreview,
      jsonPreview: fastJson.jsonPreview,
    };
  }
  const json = JSON.parse(reconciliationJson) as typeof analysis.export;
  const jsonPreview =
    partialBlockHash === undefined
      ? undefined
      : JSON.stringify(json.series.find(c => c.block_hash === partialBlockHash), null, 2);
  return {
    csvCount,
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
