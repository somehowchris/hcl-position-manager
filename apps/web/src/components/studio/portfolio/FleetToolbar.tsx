import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { FleetPositionRow } from "@/lib/api/types";
import { scaleRawToDecimalString } from "@/lib/format/amount";
import { type Candidate, Num, Page, Risk, explanation, focusInView, label, partialFleet, tag } from "./Portfolio";
import "./toolbar.css";

const views = ["All", "Review", "No exit"] as const;
export type FleetToolbarView = (typeof views)[number];
const chains = [...new Set(partialFleet.map(row => row.chain))];
const initialCount = 5;
const batch = 10;

export interface FleetSearchEntry {
  readonly chainLower: string;
  readonly searchText: string;
  readonly exitMicros: bigint | null;
}

export type ParsedQueryToken =
  | { readonly kind: "chain"; readonly value: string }
  | { readonly kind: "protocol"; readonly value: string }
  | { readonly kind: "risk"; readonly value: string }
  | { readonly kind: "gapGt"; readonly threshold: number }
  | { readonly kind: "text"; readonly value: string };

export interface FleetToolbarState {
  readonly rows: readonly FleetPositionRow[];
  readonly quotedCount: number;
  readonly quotedSubtotal: string | null;
  readonly viewCounts: Readonly<Record<FleetToolbarView, number>>;
}

/**
 * Precomputes lowercase search text and exact integer-micro exit amounts once per fleet snapshot.
 */
export function buildFleetSearchIndex(snapshot: readonly FleetPositionRow[]): readonly FleetSearchEntry[] {
  return snapshot.map(row => ({
    chainLower: row.chain.toLowerCase(),
    searchText: `${row.label} ${row.protocol} ${row.positionId}`.toLowerCase(),
    // Each USDC quote in fixture 04 fits exactly in integer micros.
    exitMicros: row.exitBase === null ? null : BigInt(Math.round(row.exitBase * 1e6)),
  }));
}

/**
 * Parses a toolbar query string into structured tokens once per render instead of per row.
 */
export function parseFleetQuery(query: string): readonly ParsedQueryToken[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [];
  const rawTokens = trimmed.split(/\s+/);
  const parsed: ParsedQueryToken[] = [];
  for (const token of rawTokens) {
    if (token.startsWith("chain:")) {
      parsed.push({ kind: "chain", value: token.slice(6) });
    } else if (token.startsWith("protocol:")) {
      parsed.push({ kind: "protocol", value: token.slice(9) });
    } else if (token.startsWith("risk:")) {
      parsed.push({ kind: "risk", value: token.slice(5) });
    } else if (token.startsWith("gap>")) {
      parsed.push({ kind: "gapGt", threshold: Number(token.slice(4)) });
    } else {
      parsed.push({ kind: "text", value: token });
    }
  }
  return parsed;
}

function matchesParsedQuery(
  row: FleetPositionRow,
  entry: FleetSearchEntry,
  tokens: readonly ParsedQueryToken[],
): boolean {
  for (const token of tokens) {
    switch (token.kind) {
      case "chain":
        if (!entry.chainLower.includes(token.value)) return false;
        break;
      case "protocol":
        if (!row.protocol.includes(token.value)) return false;
        break;
      case "risk":
        if (row.riskBand !== token.value) return false;
        break;
      case "gapGt":
        if (row.gapBps === null || !(row.gapBps > token.threshold)) return false;
        break;
      case "text":
        if (!entry.searchText.includes(token.value)) return false;
        break;
    }
  }
  return true;
}

/**
 * Single-pass toolbar filter computing active view rows, all 3 view badge counts,
 * quoted count, and exact BigInt quoted subtotal in one scan over `snapshot`.
 */
export function filterFleetToolbar(
  snapshot: readonly FleetPositionRow[],
  index: readonly FleetSearchEntry[],
  chain: string,
  query: string,
  view: FleetToolbarView,
): FleetToolbarState {
  const tokens = parseFleetQuery(query);
  const hasTokens = tokens.length > 0;
  const rows: FleetPositionRow[] = [];
  let allCount = 0;
  let reviewCount = 0;
  let noExitCount = 0;
  let quotedCount = 0;
  let quotedMicros = 0n;

  for (let i = 0; i < snapshot.length; i += 1) {
    const row = snapshot[i]!;
    if (chain && row.chain !== chain) continue;
    const entry = index[i]!;
    if (hasTokens && !matchesParsedQuery(row, entry, tokens)) continue;

    allCount += 1;
    const isReview = row.exceptionNote !== null;
    const isNoExit = row.exitBase === null;
    if (isReview) reviewCount += 1;
    if (isNoExit) noExitCount += 1;

    const inView = view === "All" ? true : view === "Review" ? isReview : isNoExit;
    if (inView) {
      rows.push(row);
      if (entry.exitMicros !== null) {
        quotedCount += 1;
        quotedMicros += entry.exitMicros;
      }
    }
  }

  return {
    rows,
    quotedCount,
    quotedSubtotal: quotedCount > 0 ? scaleRawToDecimalString(String(quotedMicros), 6) : null,
    viewCounts: { All: allCount, Review: reviewCount, "No exit": noExitCount },
  };
}

const partialFleetIndex = buildFleetSearchIndex(partialFleet);
const { quotedCount: pricedCount, quotedSubtotal: fleetQuotedSubtotal } = filterFleetToolbar(
  partialFleet,
  partialFleetIndex,
  "",
  "",
  "All",
);

export function FleetToolbar({ option }: Candidate) {
  const [view, setView] = useState<FleetToolbarView>("Review");
  const [chain, setChain] = useState("");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState(initialCount);
  const more = useRef<HTMLButtonElement>(null);
  const firstAdded = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (limit > initialCount) focusInView(more.current ?? firstAdded.current);
  }, [limit]);

  const { rows, quotedCount, quotedSubtotal, viewCounts } = useMemo(
    () => filterFleetToolbar(partialFleet, partialFleetIndex, chain, query, view),
    [chain, query, view],
  );

  const filters = <>
    <div className="pf-tools pf-views" role="group" aria-label="Views">
      {views.map(key => <button key={key} aria-pressed={view === key} onClick={() => setView(key)}>
        {option === "B" ? ["scope:all", "needs:review", "exit:missing"][views.indexOf(key)] : key}
        {" "}<span>{viewCounts[key]}</span>
        {option === "A" && key === view && <span aria-hidden="true" className="pf-quoted"> · {quotedCount} quoted</span>}
      </button>)}
    </div>
    <select aria-label="Chain" value={chain} onChange={e => setChain(e.target.value)}>
      <option value="">All chains</option>
      {chains.map(name => <option key={name}>{name}</option>)}
    </select>
  </>;
  const search = <input type="search" aria-label="Find positions" placeholder={option === "B" ? "chain:base gap>250" : "Find position or protocol"}
    value={query} onChange={e => setQuery(e.target.value)} />;
  const reset = <button className="pf-link" onClick={() => { setChain(""); setQuery(""); setView("All"); }}>Clear filters</button>;

  return <Page section="Fleet" title="Position queue" actions={<span className="pf-badge pf-warn">△ Partial snapshot · Stale coverage</span>}>
    <dl className="pf-strip" aria-label="Whole fleet">
      <div><dt>All positions</dt><dd>{partialFleet.length}</dd></div>
      <div><dt>Chains</dt><dd>{chains.length}</dd></div>
      <div><dt>Quoted exits</dt><dd>{pricedCount} / {partialFleet.length}</dd></div>
      <div><dt>Quoted subtotal · USDC</dt><dd><Num value={fleetQuotedSubtotal} /></dd></div>
    </dl>
    <details className="pf-coverage">
      <summary>3 exits excluded from the fleet subtotal</summary>
      <p>One route is missing, one price is missing and one exit is locked. Snapshot coverage is stale. Refresh before acting.</p>
    </details>
    <section className="pf-plane pf-toolbar" data-option={option}>
      {option === "A" ? <div className="pf-tools pf-filters">{filters}{search}{reset}</div> :
        option === "B" ? <div className="pf-tools pf-query">{filters}{search}{reset}</div> : <>
        <div className="pf-between pf-utility">
          <h2 className="studio-type-section">{view === "Review" ? "Needs review" : view} · {rows.length}</h2>
          <button aria-expanded={open} onClick={() => setOpen(!open)}>Filters {open ? "−" : "+"}</button>
        </div>
        {open && <div className="pf-tools pf-filters">{search}{filters}{reset}</div>}
      </>}
      <div role="status" className="pf-between pf-results">
        <strong>{rows.length} matching {rows.length === 1 ? "position" : "positions"}</strong>
        <span>Matching exits · {quotedCount} quoted · <Num value={quotedSubtotal} reason="None quoted" unit=" USDC" /></span>
      </div>
      {rows.slice(0, limit).map((row, i) => <div className="pf-preview" key={row.positionId}
        tabIndex={-1} ref={i === limit - batch ? firstAdded : undefined}>
        <span><small>{tag(row)}</small> {label(row)}</span>
        <span>{row.chain}</span><Risk row={row} /><span>{explanation(row)}</span>
      </div>)}
      <footer className="pf-between pf-foot">
        {rows.length ? <span>Showing {Math.min(limit, rows.length)} of {rows.length}</span> : <span>No matches. Clear filters to start again.</span>}
        {rows.length > limit && <button ref={more} onClick={() => setLimit(limit + batch)}>Show more</button>}
        {!rows.length && option === "C" && !open && reset}
      </footer>
    </section>
  </Page>;
}
