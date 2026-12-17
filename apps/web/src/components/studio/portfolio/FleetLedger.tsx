import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { defaultRangeExtractor, useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import type { FleetPositionRow } from "@/lib/api/types";
import { type Candidate, Num, Page, Risk, Ruler, cap, exitReason, explanation, fleet, focusInView, label, partialFleet, tag } from "./Portfolio";
import "./ledger.css";

type Sort = "markBase" | "gapBps" | "exitBase";

function ordered(rows: readonly FleetPositionRow[], key: Sort, descending: boolean) {
  return [...rows].sort((a, b) => {
    const x = a[key], y = b[key];
    if (x === null || y === null) return Number(x === null) - Number(y === null);
    return descending ? y - x : x - y;
  });
}

// A deterministic quote replay scales both sides equally, preserving the gap.
function replay(rows: readonly FleetPositionRow[], updated: boolean) {
  return rows.map((row, i) => {
    if (!updated || i !== 3 || row.markBase === null || row.exitBase === null) return row;
    return { ...row, markBase: row.markBase * 2, exitBase: row.exitBase * 2 };
  });
}

function useInspection() {
  const [pinned, setPinned] = useState(false);
  const [over, setOver] = useState(false);
  const [focused, setFocused] = useState(false);
  const [updated, setUpdated] = useState(false);
  const [frozen, setFrozen] = useState<boolean | null>(null);
  const inspecting = pinned || over || focused;
  // Capture the ordering at inspection start. Neither a second price change
  // nor a brief re-entry during the release delay should move a row early.
  useLayoutEffect(() => {
    if (inspecting) setFrozen(value => value ?? updated);
  }, [inspecting, updated]);
  useEffect(() => {
    if (inspecting || frozen === null) return;
    const timer = window.setTimeout(() => setFrozen(null), 800);
    return () => window.clearTimeout(timer);
  }, [inspecting, frozen]);
  return {
    pinned, setPinned, setOver, setFocused, updated, settled: frozen ?? updated, inspecting,
    quote: () => setUpdated(value => !value),
    release: () => { setPinned(false); setOver(false); setFocused(false); },
  };
}

export function FleetLedger({ option }: Candidate) {
  const { density } = usePreferences();
  const [selected, select] = useState(fleet[0]!.positionId);
  const [sort, setSort] = useState<Sort>("markBase");
  const [descending, setDescending] = useState(false);
  const [filter, setFilter] = useState("");
  const [partial, setPartial] = useState(false);
  const inspection = useInspection();
  const { updated, settled } = inspection;
  const scroll = useRef<HTMLDivElement>(null);
  const focusRequested = useRef(false);
  const [touch, setTouch] = useState(() => window.matchMedia("(pointer: coarse)").matches);
  const height = Math.max(touch || density === "calm" ? 48 : 0,
    density === "dense" ? 32 : option === "C" ? 40 : option === "B" ? 36 : 42);

  const { rows, moves } = useMemo(() => {
    const snapshot = partial ? partialFleet : fleet;
    const live = new Map(replay(snapshot, updated).map(row => [row.positionId, row]));
    const current = replay(snapshot, settled).filter(row =>
      [row.label, row.positionId, row.chain, row.protocol, row.riskBand].join(" ").toLowerCase().includes(filter.trim().toLowerCase()));
    const rows = ordered(current, sort, descending).map(row => live.get(row.positionId)!);
    const moves = settled === updated ? 0 : ordered(rows, sort, descending)
      .filter((row, i) => row.positionId !== rows[i]?.positionId).length;
    return { rows, moves };
  }, [partial, updated, settled, sort, descending, filter]);
  const index = rows.findIndex(row => row.positionId === selected);
  const active = Math.max(0, index);
  const current = rows[active];
  const virtual = useVirtualizer<HTMLDivElement, HTMLDivElement>({
    count: rows.length,
    getScrollElement: () => scroll.current,
    estimateSize: () => height,
    // Measure in layout pixels even when the page is magnified with CSS zoom.
    measureElement: element => element.offsetHeight,
    getItemKey: i => rows[i]!.positionId,
    overscan: 4,
    // Keep the keyboard target mounted while the user scrolls away from it.
    rangeExtractor: range => !rows.length ? [] : [...new Set([...defaultRangeExtractor(range), active])].sort((a, b) => a - b),
  });
  const items = virtual.getVirtualItems();
  const selectedItem = items.find(item => item.index === active);
  useEffect(() => {
    const media = window.matchMedia("(pointer: coarse)");
    const sync = () => setTouch(media.matches);
    media.addEventListener("change", sync);
    return () => media.removeEventListener("change", sync);
  }, []);
  useLayoutEffect(() => { virtual.measure(); }, [height, virtual]);
  useLayoutEffect(() => {
    if (!current) return;
    // A jump mounts the destination before its neighbors. Remeasuring those
    // rows (e.g. with text spacing) can shift the focused row after the jump.
    const target = scroll.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (target && (focusRequested.current || target === document.activeElement)) {
      focusInView(target);
      focusRequested.current = false;
    } else virtual.scrollToIndex(active, { align: "auto" });
  }, [active, current, virtual, selectedItem?.start, selectedItem?.size]);

  function move(event: KeyboardEvent<HTMLDivElement>, i: number) {
    const dest = { ArrowUp: i - 1, ArrowDown: i + 1, Home: 0, End: rows.length - 1 }[event.key];
    if (event.key === "Escape") inspection.release();
    if (event.key.toLowerCase() === "u" && !event.ctrlKey && !event.metaKey) inspection.quote();
    if (dest === undefined) return;
    event.preventDefault();
    const next = rows[dest];
    if (next && next.positionId !== selected) {
      focusRequested.current = true;
      select(next.positionId);
    } else if (next) focusInView(event.currentTarget);
  }

  return <Page section="Fleet" title="Position ledger" actions={<>
    <button aria-pressed={partial} onClick={() => setPartial(!partial)}>Partial snapshot</button>
    <button aria-pressed={inspection.pinned} onClick={() => inspection.setPinned(!inspection.pinned)}>
      {inspection.pinned ? "Release order" : "Hold order"}
    </button>
    <button onClick={inspection.quote}>Replay quote</button>
  </>}>
    <section className="pf-ledger pf-plane" data-option={option}>
      <div className="pf-between pf-ledger-tools">
        <div className="pf-tools">
          <input type="search" aria-label="Filter positions" placeholder="Position, chain or risk" value={filter} onChange={e => setFilter(e.target.value)} />
          <select aria-label="Sort by" value={sort} onChange={e => setSort(e.target.value as Sort)}>
            <option value="markBase">Mark</option><option value="exitBase">Exit</option><option value="gapBps">Gap</option>
          </select>
          <button onClick={() => setDescending(!descending)}>{descending ? "↓ High first" : "↑ Low first"}</button>
        </div>
        <div className="pf-tools">
          <span>{rows.length} of {fleet.length}</span>
          <span role="status" className={"pf-badge" + (moves ? " pf-warn" : "")}>
            {moves ? moves + " moves pending" : inspection.inspecting ? "Order held" : "Order current"}
          </span>
        </div>
      </div>
      {partial && <p className="pf-callout pf-warn">Stale snapshot · 3 exits unavailable. Refresh before acting.</p>}
      <div role="grid" aria-label="Fleet positions in USDC" aria-rowcount={rows.length + 1} className="studio-type-table">
        <div role="row" aria-rowindex={1} className="pf-line pf-columns">
          <span role="columnheader">Position</span>
          <span role="columnheader">Chain</span>
          <span role="columnheader">Principal</span>
          <span role="columnheader">Mark</span>
          <span role="columnheader">Solo exit</span>
          <span role="columnheader">Exit gap</span>
          <span role="columnheader">Risk<span className="pf-gap-label"> · Gap</span></span>
        </div>
        <div role="rowgroup" ref={scroll} className="pf-scroll"
          style={{ blockSize: "round(down, clamp(17rem, 57dvh, 38rem), " + height + "px)" }}
          onPointerEnter={event => inspection.setOver(event.pointerType === "mouse")}
          onPointerLeave={() => inspection.setOver(false)}
          onFocus={() => inspection.setFocused(true)}
          onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) inspection.setFocused(false); }}>
          <div role="presentation" style={{ height: virtual.getTotalSize(), position: "relative" }}>
            {items.map(item => {
              const row = rows[item.index]!;
              return <div role="row" className="pf-line" key={row.positionId} data-position={row.positionId}
                aria-rowindex={item.index + 2} aria-selected={active === item.index} tabIndex={active === item.index ? 0 : -1}
                ref={virtual.measureElement} data-index={item.index} style={{ minHeight: height, top: item.start }}
                onKeyDown={e => move(e, item.index)} onFocus={() => select(row.positionId)}
                onClick={e => e.currentTarget.focus()}>
                <div role="rowheader">
                  <span className="pf-id">{tag(row)}</span>
                  <span className="pf-name">{label(row)}</span>
                </div>
                <div role="gridcell">{row.chain}</div>
                <div role="gridcell"><Num value={row.principalBase} /></div>
                <div role="gridcell"><Num value={row.markBase} reason="Unpriced" /></div>
                <div role="gridcell"><Num value={row.exitBase} reason={exitReason(row)} /></div>
                <div role="gridcell"><Ruler gap={row.gapBps} /></div>
                <div role="gridcell">
                  <Risk row={row} />
                  {option === "C" && <>
                    {row.riskBand !== "nominal" && <small className="pf-risk-reason">{explanation(row)}</small>}
                    <small className="pf-risk-gap">{row.gapBps === null ? "— No gap" :
                      <bdi dir="ltr">{row.gapBps} bp{row.gapBps >= cap && " / " + cap + " cap"}</bdi>}</small>
                  </>}
                </div>
              </div>;
            })}
          </div>
        </div>
      </div>
      {current ? <div className="pf-foot pf-between">
        <strong>{current.label}</strong>
        <span>{current.chain} · {current.protocol.replaceAll("_", " ")} · {explanation(current)} · Mark <Num value={current.markBase} reason="Unpriced" /> · Exit <Num value={current.exitBase} reason={exitReason(current)} unit=" USDC" /></span>
      </div> : <div className="pf-foot">No matching positions. <button onClick={() => setFilter("")}>Clear filter</button></div>}
    </section>
    <p className="pf-ledger-note">USDC · Dashed tick at {cap} bp. Point to a row or focus it to hold order. Press U to replay pos-004 and Esc to release.</p>
  </Page>;
}
