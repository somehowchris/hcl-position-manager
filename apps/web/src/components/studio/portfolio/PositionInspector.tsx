import { useEffect, useId, useRef, useState } from "react";
import type { StrataNodeData } from "@/lib/api/types";
import { type Candidate, cap, claimName, claims, focusInView, Num, Page, Ruler } from "./Portfolio";
import "./inspector.css";

function layerList(nodes: readonly StrataNodeData[]): StrataNodeData[] {
  return nodes.flatMap(node => [node, ...layerList(node.children)]);
}
const positions = layerList(claims).sort((a, b) => Number(a.isLookThroughOnly) - Number(b.isLookThroughOnly));

function Evidence({ node, titleId, close, compare }: {
  node: StrataNodeData; titleId: string; close: () => void; compare?: (node: StrataNodeData) => void;
}) {
  const maturity = node.maturityDate?.match(/maturity_(\d+)d$/)?.[1];
  const index = positions.indexOf(node);
  return <div className="pf-evidence">
    <div className="pf-between">
      {compare ? <div className="pf-tools pf-step">
        <button aria-label="Previous claim" onClick={() => compare(positions.at(index - 1)!)}>←</button>
        <span>Claim {index + 1} / {positions.length}</span>
        <button aria-label="Next claim" onClick={() => compare(positions[(index + 1) % positions.length]!)}>→</button>
      </div> : <span className="pf-badge">{node.isLookThroughOnly ? "Look-through · excluded" : "Owned"}</span>}
      <button className="pf-link" onClick={close}>Close ×</button>
    </div>
    <div className="pf-inspection" key={node.positionId} tabIndex={compare ? 0 : undefined}
      role={compare ? "region" : undefined} aria-labelledby={compare ? titleId : undefined}>
      <h2 id={titleId} className="studio-type-section">{claimName(node)}</h2>
      <p className="pf-muted">{compare && (node.isLookThroughOnly ? "Look-through · excluded · " : "Owned · ")}{node.chain} · {node.layerKind.replaceAll("_", " ")}</p>
      <div className="pf-exit">
        <div className="pf-label">Solo exit · USDC</div>
        <div className="studio-type-figure"><Num value={node.exitBase} /></div>
      </div>
      <dl className="pf-pairs">
        <div><dt>Mark</dt><dd><Num value={node.markBase} unit=" USDC" /></dd></div>
        <div><dt>Exit gap</dt><dd><Ruler gap={node.gapBps} /></dd></div>
        <div><dt>Policy cap</dt><dd>{cap} bp · dashed tick</dd></div>
        <div><dt>Maturity</dt><dd>{maturity ? (node.children.length ? "Underlying · " : "") + maturity + " days at pin" : "None reported"}</dd></div>
        <div><dt>Health factor</dt><dd>{node.healthFactorBps === null ? "— Not reported" : <Num value={node.healthFactorBps / 10000} />}</dd></div>
      </dl>
      <section>
        <h3 className="studio-type-title">Attribution · USDC</h3>
        <dl className="pf-pairs">
          <div><dt>Principal</dt><dd><Num value={node.principalBase} /></dd></div>
          <div><dt>Earned</dt><dd><Num signed value={node.yieldBase} /></dd></div>
          <div><dt>Incentives</dt><dd><Num signed value={node.incentivesBase} /></dd></div>
          <div><dt>Fees paid</dt><dd><Num signed value={-Math.abs(Number(node.feesBase))} /></dd></div>
          {Number(node.debtBase) !== 0 && <div><dt>Borrow interest</dt><dd><Num signed value={node.debtBase} /></dd></div>}
        </dl>
      </section>
    </div>
    <details><summary>Source and block</summary>
      <p>{node.provenance.source} · {node.provenance.block}</p>
      <p>{node.provenance.method} · {node.provenance.freshness}</p>
    </details>
  </div>;
}

export function PositionInspector({ option }: Candidate) {
  const [selected, select] = useState<StrataNodeData | null>(positions[0]!);
  const titleId = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (option === "C" && selected && !dialog.current?.open) dialog.current?.showModal();
  }, [option, selected]);
  function close() {
    dialog.current?.close();
    select(null);
    focusInView(trigger.current);
  }
  const evidence = selected && <Evidence node={selected} titleId={titleId} close={close}
    compare={option === "C" ? select : undefined} />;
  return <Page section="Strata" title="Position evidence">
    <div className="pf-inspector" data-option={option}>
      <div className="pf-list pf-plane">
        <div className="pf-between pf-foot"><strong>All claim layers</strong><span>Solo exit · USDC</span></div>
        {positions.map(node => <div key={node.positionId}>
          <button className="pf-record" ref={selected === node ? trigger : undefined}
            aria-expanded={node === selected} aria-haspopup={option === "C" ? "dialog" : undefined}
            onClick={() => node === selected ? close() : select(node)}>
            <span>{claimName(node)}<small>{node.isLookThroughOnly ? "Look-through" : "Owned"} · {node.chain}</small></span>
            <Num value={node.exitBase} />
            <span aria-hidden="true">{node === selected ? "−" : "+"}</span>
          </button>
          {node === selected && option === "B" && evidence}
        </div>)}
      </div>
      {selected && option === "A" && <aside className="studio-e1" aria-labelledby={titleId}>{evidence}</aside>}
      {option === "C" && <dialog className="studio-e2" ref={dialog} aria-labelledby={titleId}
        onCancel={event => { event.preventDefault(); close(); }}>
        {evidence}
        <nav aria-label="Compare claims" className="pf-compare">
          <div className="pf-between"><strong>Claims</strong><span>Solo exit · USDC</span></div>
          {positions.map(node => <button className="pf-record" key={node.positionId} aria-pressed={node === selected}
            onClick={() => select(node)}>
            <span>{claimName(node)}<small>{node.isLookThroughOnly ? "Look-through" : "Owned"}</small></span>
            <Num value={node.exitBase} />
          </button>)}
        </nav>
        <span className="sr-only" role="status">{selected && claimName(selected)}</span>
      </dialog>}
    </div>
  </Page>;
}
