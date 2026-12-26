import { useState, type CSSProperties } from "react";
import { Amount, BasisLabel, BasisPicker, Sheet } from "./Shared";
import { fees, gas, impact, joint, mark, percent, solo, type Basis, type Candidate } from "./model";
import "./bridge.css";

export type Step = {
  label: string;
  raw: bigint;
  paint: "mark" | "exit" | "cost" | "price" | "reward" | "swap";
  total?: boolean;
  basis?: Basis;
};

export function Waterfall({ steps, base = 0n }: {
  steps: Step[]; base?: bigint;
}) {
  let balance = 0n;
  const segments = steps.map(step => {
    const start = step.total ? base : balance;
    balance = step.total ? step.raw : start + step.raw;
    return { ...step, start, end: balance };
  });
  const high = segments.reduce((max, step) => step.end > max ? step.end : max, base);
  const low = segments.reduce((min, step) => step.end < min ? step.end : min, base);
  const span = high - low;
  return <>
    <div className="fin-waterfall">
      {segments.map(({ label, start, end, raw, paint, total, basis }) => {
        const floor = start < end ? start : end;
        const size = start < end ? end - start : start - end;
        return <div className="fin-step" key={label}>
          <span>{basis ? <BasisLabel basis={basis} /> : label}</span>
          <div aria-hidden="true" className="fin-span">
            <span data-paint={paint} style={{ "--start": percent(floor - low, span), "--size": percent(size, span) } as CSSProperties} />
            <i style={{ bottom: percent(end - low, span) }} />
          </div>
          <Amount className="fin-change" raw={raw} signed={!total} />
        </div>;
      })}
    </div>
    <div className="fin-dimension studio-type-label"><Amount raw={low} /><span>Display range · USDC</span><Amount raw={high} /></div>
  </>;
}

const soloCosts: Step[] = [
  { label: "Price impact", raw: -impact, paint: "cost" },
  { label: "Protocol fees", raw: -fees, paint: "cost" },
  { label: "Gas", raw: -gas, paint: "cost" },
];

// Only changes share the enlarged scale. The last running balance is the net endpoint.
function CostLedger({ costs, basis, exit }: { costs: Step[]; basis: Basis; exit: bigint }) {
  const total = mark - exit;
  let deducted = 0n;
  return <div className="fin-cost-ledger">
    <div className="fin-endpoint"><span>Gross mark</span><Amount className="fin-running studio-type-section" raw={mark} /></div>
    <div className="fin-cost-head studio-type-label">
      <span>Change · USDC</span>
      <div className="fin-dimension"><span>0</span><span>Costs only · enlarged scale</span><Amount raw={-total} /></div>
      <span>Balance · USDC</span>
    </div>
    {costs.map(({ label, raw }, i) => {
      const offset = deducted;
      deducted -= raw;
      return <div key={label} className="fin-deduction">
        <span>{label}</span>
        <Amount className="fin-change" raw={raw} signed />
        <div className="fin-span" aria-hidden="true">
          <span data-paint="cost" style={{ marginInlineStart: percent(offset, total), width: percent(-raw, total) }} />
        </div>
        {i < costs.length - 1 && <Amount className="fin-running" raw={mark - deducted} />}
      </div>;
    })}
    <div className="fin-endpoint">
      <strong>Net exit</strong>
      <span className="fin-row"><BasisLabel basis={basis} /><Amount className="fin-running studio-type-figure" raw={exit} /></span>
    </div>
  </div>;
}

export function ProceedsBridge({ option }: Candidate) {
  const [basis, setBasis] = useState<Basis>("Solo");
  const exit = basis === "Solo" ? solo : joint;
  const costs: Step[] = basis === "Solo" ? soloCosts : [{ label: "Joint costs", raw: joint - mark, paint: "cost" }];
  const steps: Step[] = [
    { label: "Gross", raw: mark, paint: "mark", total: true },
    ...costs,
    { label: "Net exit", raw: exit, paint: "exit", total: true, basis },
  ];
  return <Sheet title="Exit proceeds" controls={<BasisPicker basis={basis} onChange={setBasis} />}>
    <div aria-live="polite" className="fin-stack">
      {option === "C" ? <>
        <div className="fin-tools"><span>Gross</span><Amount raw={mark} className="studio-type-figure" /></div>
        <div className="fin-cost-line" aria-hidden="true">
          <span data-paint="mark" />
          <div><span data-paint="exit" style={{ width: percent(exit, mark) }} />
            <span data-paint="cost" style={{ width: percent(mark - exit, mark) }} /></div>
        </div>
        <div className="fin-endpoint"><strong>Net exit</strong>
          <span className="fin-row"><BasisLabel basis={basis} /><Amount raw={exit} className="studio-type-figure-xl" /></span>
        </div>
        <details key={basis} className="fin-note">
          <summary>Cost breakdown · <Amount raw={exit - mark} signed /> USDC</summary>
          <dl className="fin-ledger">
            {costs.map(c => <div key={c.label}>
              <dt>{c.label}</dt><dd><Amount raw={c.raw} signed /></dd>
              <div className="fin-cost-share"><span data-paint="cost" style={{ width: percent(-c.raw, mark - exit) }} /></div>
            </div>)}
          </dl>
        </details>
      </> : option === "B" ? <CostLedger basis={basis} costs={costs} exit={exit} /> : <>
        <Waterfall steps={steps} />
        <div className="fin-tools"><span>Total friction · {basis}</span><Amount raw={exit - mark} className="studio-type-figure" /></div>
      </>}
      {basis === "Joint"
        ? <p className="fin-muted">Joint combines unwinds. No itemized fees were reported.</p>
        : <p className="fin-muted">Solo deducts price impact, protocol fees and network gas.</p>}
    </div>
  </Sheet>;
}
