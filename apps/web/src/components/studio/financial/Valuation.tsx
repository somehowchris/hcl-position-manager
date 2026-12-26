import { useState } from "react";
import { Amount, BasisLabel, BasisPicker, Sheet, Switch } from "./Shared";
import { degraded, exitGapRuler, fleet, joint, mark, percent, review, scaleTicks, solo, valuation,
  type Basis, type Candidate } from "./model";
import "./valuation.css";

export function DualValuation({ option }: Candidate) {
  const [basis, setBasis] = useState<Basis>("Solo");
  const exit = basis === "Solo" ? solo : joint;
  const other = basis === "Solo" ? "Joint" : "Solo";
  const rows = [
    { label: "Accounting mark", kind: "mark", raw: mark },
    { label: <BasisLabel basis={basis} />, kind: "exit", raw: exit },
  ];
  return <Sheet title="Exit valuation" controls={<BasisPicker basis={basis} onChange={setBasis} />}>
    <div data-pair={option} className="fin-pair" aria-live="polite">
      {rows.map(({ label, raw, kind }) => <div className="fin-value" key={kind}>
        <span className="fin-row"><span className="fin-key" data-paint={kind} />{label}</span>
        <Amount raw={raw} className={option === "B" ? "studio-type-title" : "studio-type-figure-xl"} />
        <div data-track={kind} className="fin-track" aria-hidden="true">
          <span data-paint={kind} style={{ width: percent(raw, mark) }} />
        </div>
      </div>)}
    </div>
    <div className="fin-dimension studio-type-label"><span>0</span><span>Shared linear scale · USDC</span><Amount raw={mark} /></div>
    <div className="fin-note">
      <dl className="fin-ledger fin-comparison">
        <div><dt className="studio-type-title">{basis} exit less mark</dt>
          <dd><Amount className="studio-type-figure" raw={exit - mark} signed /></dd></div>
        <div><dt>Comparison</dt><dd className="fin-row"><BasisLabel basis={other} />
          <Amount raw={other === "Solo" ? solo : joint} /></dd></div>
      </dl>
      <p className="fin-muted">Joint estimates the proceeds of unwinding positions together.</p>
    </div>
  </Sheet>;
}

// The recorded spread alert names a 100 bp warning and a 250 bp hard cap.
const cap = 250;
const capAt = exitGapRuler(cap).percent;
type Gap = number | "below" | null;
const gaps: { name: string; bp: Gap }[] = [
  { name: "Review · Solo", bp: valuation.inefficiency_gap_bps },
  { name: "Review · caution", bp: review.tier_2_caution.dual_valuation.inefficiency_gap_bps },
  ...fleet.portfolio.positions.slice(0, 2).map(p => ({ name: p.label, bp: p.dual_valuation.inefficiency_gap_bps })),
  { name: "No route", bp: degraded.no_route_dual_valuation.inefficiency_gap_bps },
];
const boundaries: { name: string; bp: Gap }[] = [
  { name: "Zero gap", bp: 0 }, { name: "Below scale", bp: "below" },
  ...scaleTicks.map(({ bp }, i) => ({ bp, name: "Tick " + (i + 1) })),
  { name: "No route", bp: null },
];

function GapText({ bp }: { bp: Gap }) {
  if (bp === null) return <>— Exit unavailable</>;
  if (bp === "below") return <>&lt;1 bp</>;
  return <><Amount raw={BigInt(bp)} decimals={0} /> bp</>;
}

function Distance({ bp }: { bp: Gap }) {
  if (bp === null) return <>No comparison</>;
  if (bp === "below") return <>&gt;249 bp below cap</>;
  if (bp === cap) return <>At cap</>;
  if (bp > cap) return <strong className="fin-breach"><span aria-hidden="true">▲ </span><Amount raw={BigInt(bp - cap)} decimals={0} /> bp over cap</strong>;
  return <><Amount raw={BigInt(cap - bp)} decimals={0} /> bp below cap</>;
}

function Ruler({ bp }: { bp: Gap }) {
  const scale = exitGapRuler(bp === "below" ? 0 : bp);
  return <div className="fin-ruler" data-gap={bp ?? "unavailable"} aria-hidden="true">
    {scaleTicks.map(({ bp: tick, position }) => <i key={tick} style={{ left: position + "%" }} />)}
    <span className="fin-cap" style={{ left: capAt + "%" }} />
    {scale.kind !== "unavailable" && <span data-dot={bp === "below" ? "below" : scale.kind}
      style={{ left: scale.percent + "%" }} />}
  </div>;
}

function Axis() {
  return <div className="fin-axis studio-type-label">
    <span style={{ left: capAt + "%" }} className="fin-cap-label">Cap {cap} bp</span>
    {scaleTicks.map(({ bp, position }) => <span key={bp} style={{ left: position + "%" }}>
      <Amount raw={BigInt(bp)} decimals={0} />
    </span>)}
  </div>;
}

export function ExitGap({ option }: Candidate) {
  const [view, setView] = useState<"Positions" | "Scale key">("Positions");
  const [index, setIndex] = useState(0);
  const rows = view === "Positions" ? gaps : boundaries;
  const focus = rows[index]!;
  return <Sheet title="Exit gap" context="Basis points · log scale" controls={<>
    <h2 className="studio-type-title">Policy cap · {cap} bp</h2>
    <Switch label="Ruler data" values={["Positions", "Scale key"]} value={view} onChange={item => {
      setIndex(0); setView(item);
    }} />
  </>}>
    {option === "A" ? <>
      <div className="fin-tools">
        <select className="fin-position" aria-label="Inspect gap" value={index} onChange={e => setIndex(e.currentTarget.selectedIndex)}>
          {rows.map(({ name }, i) => <option key={name} value={i}>{name}</option>)}
        </select>
        <strong className="studio-type-figure"><GapText bp={focus.bp} /></strong>
      </div>
      <div className="fin-solo-ruler"><Axis /><Ruler bp={focus.bp} /></div>
      <p className="studio-type-title"><Distance bp={focus.bp} /></p>
    </> : <div className="fin-scales" data-scale={option}>
      <Axis />
      {rows.map(({ name, bp }) => <div key={name} className="fin-scale-row">
        <PositionName name={name} />
        <Ruler bp={bp} />
        <div><strong><GapText bp={bp} /></strong>
          {option === "C" && <div className="fin-muted studio-type-label"><Distance bp={bp} /></div>}
        </div>
      </div>)}
    </div>}
    <div className="fin-note">Each quarter spans a tenfold increase from 1 to <Amount raw={10000n} decimals={0} /> bp. The dashed tick marks the policy cap.
      {view === "Scale key" && " Scale examples use an open circle for zero and a diamond for a positive gap below 1 bp."}</div>
  </Sheet>;
}

function PositionName({ name }: { name: string }) {
  const [label, id] = name.split(/ · (?=pos-)/);
  return <span className="fin-position-name">{label}
    {id && <span className="fin-muted studio-type-hash">{id}</span>}
  </span>;
}
