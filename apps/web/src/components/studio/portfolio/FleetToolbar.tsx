import { useLayoutEffect, useRef, useState } from "react";
import type { FleetPositionRow } from "@/lib/api/types";
import { scaleRawToDecimalString } from "@/lib/format/amount";
import { type Candidate, Num, Page, Risk, explanation, focusInView, label, partialFleet, tag } from "./Portfolio";
import "./toolbar.css";

const views = ["All", "Review", "No exit"] as const;
const chains = [...new Set(partialFleet.map(row => row.chain))];
const initialCount = 5;
const batch = 10;

function matchesQuery(row: FleetPositionRow, query: string) {
  return query.trim().toLowerCase().split(/\s+/).every(token => {
    if (token.startsWith("chain:")) return row.chain.toLowerCase().includes(token.slice(6));
    if (token.startsWith("protocol:")) return row.protocol.includes(token.slice(9));
    if (token.startsWith("risk:")) return row.riskBand === token.slice(5);
    if (token.startsWith("gap>")) return row.gapBps !== null && row.gapBps > Number(token.slice(4));
    return [row.label, row.protocol, row.positionId].join(" ").toLowerCase().includes(token);
  });
}

function matches(row: FleetPositionRow, view: typeof views[number]) {
  if (view === "Review") return row.exceptionNote !== null;
  if (view === "No exit") return row.exitBase === null;
  return true;
}

function subtotal(rows: FleetPositionRow[]) {
  // Each USDC quote in fixture 04 fits exactly in integer micros.
  const micros = rows.reduce((total, row) => total + BigInt(Math.round(row.exitBase! * 1e6)), 0n);
  return rows.length ? scaleRawToDecimalString(String(micros), 6) : null;
}

const priced = partialFleet.filter(row => row.exitBase !== null);

export function FleetToolbar({ option }: Candidate) {
  const [view, setView] = useState<typeof views[number]>("Review");
  const [chain, setChain] = useState("");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState(initialCount);
  const more = useRef<HTMLButtonElement>(null);
  const firstAdded = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (limit > initialCount) focusInView(more.current ?? firstAdded.current);
  }, [limit]);
  const found = partialFleet.filter(row => (!chain || row.chain === chain) && matchesQuery(row, query));
  const rows = found.filter(row => matches(row, view));
  const quotes = rows.filter(row => row.exitBase !== null);
  const filters = <>
    <div className="pf-tools pf-views" role="group" aria-label="Views">
      {views.map(key => <button key={key} aria-pressed={view === key} onClick={() => setView(key)}>
        {option === "B" ? ["scope:all", "needs:review", "exit:missing"][views.indexOf(key)] : key}
        {" "}<span>{found.filter(row => matches(row, key)).length}</span>
        {option === "A" && key === view && <span aria-hidden="true" className="pf-quoted"> · {quotes.length} quoted</span>}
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
      <div><dt>Quoted exits</dt><dd>{priced.length} / {partialFleet.length}</dd></div>
      <div><dt>Quoted subtotal · USDC</dt><dd><Num value={subtotal(priced)} /></dd></div>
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
        <span>Matching exits · {quotes.length} quoted · <Num value={subtotal(quotes)} reason="None quoted" unit=" USDC" /></span>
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
