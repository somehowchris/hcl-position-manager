import { useState, type CSSProperties } from "react";
import { Amount, BasisPicker, Sheet } from "./Shared";
import { fees, gas, impact, joint, mark, percent, solo, type Basis, type Candidate } from "./model";
import "./bridge.css";

export type Step = {
  label: string;
  raw: bigint;
  paint: "mark" | "exit" | "cost" | "price" | "reward" | "swap";
  total?: boolean;
};

export function Waterfall({ steps, base = 0n, ledger = false }: {
  steps: Step[]; base?: bigint; ledger?: boolean;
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
    {ledger && <div className="fin-tools fin-muted studio-type-label"><span>Component · change</span><span>Balance · USDC</span></div>}
    <div className="fin-waterfall" data-ledger={ledger}>
      {segments.map(({ label, start, end, raw, paint, total }) => {
        const floor = start < end ? start : end;
        const size = start < end ? end - start : start - end;
        return <div className="fin-step" key={label}>
          <span>{label}</span>
          <div aria-hidden="true" className="fin-span">
            <span data-paint={paint} style={{ "--start": percent(floor - low, span), "--size": percent(size, span) } as CSSProperties} />
            <i style={{ bottom: percent(end - low, span) }} />
          </div>
          <Amount className="fin-change" raw={raw} signed={!total} />
          {ledger && <Amount className="fin-running" raw={end} />}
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

export function ProceedsBridge({ option }: Candidate) {
  const [basis, setBasis] = useState<Basis>("Solo");
  const exit = basis === "Solo" ? solo : joint;
  const costs: Step[] = basis === "Solo" ? soloCosts : [{ label: "Joint costs", raw: joint - mark, paint: "cost" }];
  const steps: Step[] = [
    { label: "Gross", raw: mark, paint: "mark", total: true },
    ...costs,
    { label: "Net realizable", raw: exit, paint: "exit", total: true },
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
        <div className="fin-tools"><strong>Net realizable</strong><Amount raw={exit} className="studio-type-figure-xl" /></div>
        <details key={basis} className="fin-note">
          <summary>Cost breakdown · <Amount raw={exit - mark} signed /> USDC</summary>
          <dl className="fin-ledger">
            {costs.map(c => <div key={c.label}>
              <dt>{c.label}</dt><dd><Amount raw={c.raw} signed /></dd>
              <div className="fin-cost-share"><span data-paint="cost" style={{ width: percent(-c.raw, mark - exit) }} /></div>
            </div>)}
          </dl>
        </details>
      </> : <>
        <Waterfall steps={steps} base={solo / 100_000_000n * 100_000_000n} ledger={option === "B"} />
        <div className="fin-tools"><span>Total friction · {basis}</span><Amount raw={exit - mark} className="studio-type-figure" /></div>
      </>}
      {basis === "Joint"
        ? <p className="fin-muted">Joint is an estimate. Only its total cost is known. No itemized fees were reported.</p>
        : <p className="fin-muted">The certified Solo exit includes price impact, protocol fees and network gas.</p>}
    </div>
  </Sheet>;
}
