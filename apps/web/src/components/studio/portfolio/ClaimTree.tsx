import { useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import type { StrataNodeData } from "@/lib/api/types";
import { strataPortfolio } from "../../../../stories/studio/shared/studioFixtures";
import { type Candidate, claimName, claims, focusInView, Num, Page, Ruler } from "./Portfolio";
import "./claims.css";

type Node = StrataNodeData;
type Branch = { node: Node; parents: Node[] };

function flatten(nodes: readonly Node[], parents: Node[] = []): Branch[] {
  return nodes.flatMap(node => [{ node, parents }, ...flatten(node.children, [...parents, node])]);
}

const layers = flatten(claims);
const owned = layers.filter(({ node }) => !node.isLookThroughOnly);
// The held receipt can sit at the leaf. Walk the same path back to its
// funding exposure when the operator starts with the owned position.
const groups = owned.flatMap(({ node, parents }) => {
  const path = [node, ...parents.toReversed()];
  return path.map((layer, depth) => ({ node: layer, parents: path.slice(0, depth) }));
});
const totals = strataPortfolio.valuation;

export function ClaimTree({ option }: Candidate) {
  const branches = option === "B" ? groups : layers;
  const [collapsed, setCollapsed] = useState<Node[]>([]);
  const [selected, select] = useState(owned[0]!.node);
  const grid = useRef<HTMLDivElement>(null);
  const restoreFocus = useRef(false);
  const current = branches.find(entry => entry.node === selected)!;
  const path = [...current.parents, selected];
  const expandable = branches.filter(({ node }) => branches.some(b => b.parents.at(-1) === node));
  const visible = branches.filter(({ parents }) => !parents.some(parent => collapsed.includes(parent)));
  const focusSelected = () => focusInView(grid.current?.querySelector<HTMLElement>('[aria-selected="true"]') ?? null);
  useLayoutEffect(() => {
    if (restoreFocus.current) focusSelected();
    restoreFocus.current = false;
  }, [selected, collapsed]);
  function focus(node: Node) {
    if (node === selected) focusSelected();
    else {
      restoreFocus.current = true;
      select(node);
    }
  }
  function toggle(node: Node) {
    if (!expandable.some(entry => entry.node === node)) return;
    if (collapsed.includes(node)) setCollapsed(collapsed.filter(n => n !== node));
    else setCollapsed([...collapsed, node]);
    focus(node);
  }
  function navigate(event: KeyboardEvent, branch: Branch, index: number) {
    const { node, parents } = branch;
    const next = visible[index + 1];
    const dest = { Home: visible[0], End: visible.at(-1), ArrowUp: visible[index - 1], ArrowDown: next }[event.key];
    if (dest) focus(dest.node);
    else if (event.key === "ArrowLeft") {
      const parent = parents.at(-1);
      if (next?.parents.at(-1) === node) toggle(node);
      else if (parent) focus(parent);
    } else if (event.key === "ArrowRight") {
      if (collapsed.includes(node)) toggle(node);
      else if (next?.parents.at(-1) === node) focus(next.node);
    } else if (event.key === "Enter" || event.key === " ") toggle(node);
    else if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    event.preventDefault();
  }

  return <Page section="Strata" title={option === "B" ? "Owned claims" : "Claim structure"} actions={<>
    <button onClick={() => {
      focus(current.parents[0] ?? selected);
      setCollapsed(expandable.map(entry => entry.node));
    }}>Collapse all</button>
    <button onClick={() => setCollapsed([])}>Expand all</button>
  </>}>
    <dl className="pf-strip" aria-label="Owned totals" aria-describedby="pf-exclusions">
      <div><dt>Owned mark · USDC</dt><dd><Num value={totals.markBase} /></dd></div>
      <div><dt>Owned exit · USDC</dt><dd><Num value={totals.exitBase} /></dd></div>
      <div><dt>Held positions</dt><dd>{owned.length}</dd></div>
      <div><dt>Excluded layers</dt><dd>{layers.length - owned.length}</dd></div>
    </dl>
    <p className="pf-exclusions" id="pf-exclusions">Owned totals exclude all look-through layers, even when expanded.</p>
    <div className="pf-claims pf-plane" data-option={option}>
      {option === "C" && <nav className="pf-tools pf-path" aria-label="Selected branch">
        {path.map(node => <button key={node.positionId} aria-current={node === selected ? "location" : undefined}
          onClick={() => focus(node)}>{claimName(node)}</button>)}
      </nav>}
      <div role="treegrid" ref={grid} aria-label="Claim layers in USDC" className="studio-type-table">
        <div role="row" className="pf-branch pf-branch-head">
          {["Claim", "Ownership", "Mark", "Solo exit", "Exit gap"].map(name => <span key={name} role="columnheader">{name}</span>)}
        </div>
        {visible.map((branch, i) => {
          const { node, parents } = branch;
          const maturity = node.maturityDate?.match(/maturity_(\d+)d$/)?.[1];
          const open = expandable.some(b => b.node === node) ? !collapsed.includes(node) : undefined;
          return <div role="row" key={node.positionId} data-claim={node.positionId}
            aria-level={parents.length + 1} aria-expanded={open} aria-selected={node === selected}
            className="pf-branch" tabIndex={node === selected ? 0 : -1}
            onKeyDown={e => navigate(e, branch, i)} onClick={() => focus(node)}>
            <div role="rowheader">
              <span className="pf-indent" aria-hidden="true">{parents.map(p => <i key={p.positionId} />)}</span>
              {open !== undefined ? <button tabIndex={-1} aria-label={(open ? "Collapse " : "Expand ") + claimName(node)}
                onClick={e => { e.stopPropagation(); toggle(node); }}>{open ? "−" : "+"}</button> :
                <span className="pf-leaf" aria-hidden="true">◆</span>}
              <span>{claimName(node)}
                <small>{maturity && !node.isLookThroughOnly ? "Matures in " + maturity + " days" : node.layerKind.replaceAll("_", " ")}</small>
              </span>
            </div>
            <div role="gridcell">{node.isLookThroughOnly ? "Look-through" : <span className="pf-badge">Owned</span>}</div>
            <div role="gridcell"><Num value={node.markBase} /></div>
            <div role="gridcell"><Num value={node.exitBase} /></div>
            <div role="gridcell"><Ruler gap={node.gapBps} /></div>
          </div>;
        })}
      </div>
    </div>
    <section className="pf-claim-detail">
      <h2 className="studio-type-title">{selected.label.replaceAll(" -> ", " → ")}</h2>
      <p>{selected.isLookThroughOnly ? "Exposure only" : "Owned"} · {selected.chain} · Mark <Num value={selected.markBase} /> · Solo exit <Num value={selected.exitBase} unit=" USDC" /> · {selected.gapBps} bp</p>
      <p>{selected.riskFlags.map(flag => ({
        clmm_narrow_tick_band: "Narrow liquidity range", pendle_maturity_27d: "Pendle matures in 27 days",
        variable_borrow_rate_412bps: "Variable borrow rate of 4.12%",
      }[flag] ?? flag)).join(" · ")}</p>
    </section>
  </Page>;
}
