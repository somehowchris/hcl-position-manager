import { useState } from "react";
import { type Candidate, Page } from "./Portfolio";
import "./returns.css";

const samples = [
  { label: "Liquidity fees", cost: 1060, earned: 2450, incentive: 1290 },
  { label: "Vault yield", cost: 2010, earned: 1070, incentive: 166 },
  { label: "Staking", cost: 166, earned: 3680, incentive: 167 },
  { label: "Lending", cost: 1580, earned: 166, incentive: 430 },
  { label: "Idle balance", cost: 0, earned: 0, incentive: 0 },
];
const components = ["cost", "earned", "incentive"] as const;
const names = { cost: "Costs", earned: "Earned", incentive: "Incentives" };
const track = 120;
const pixels = (bps: number) => bps * track / 10000;
const visible = (bps: number) => pixels(bps) >= 2;
const signed = (value: number) => value === 0 ? "0" : (value < 0 ? "−" : "+") + Math.abs(value);

function Bar({ sample }: { sample: typeof samples[number] }) {
  const amounts = { ...sample, cost: -sample.cost };
  const net = amounts.cost + sample.earned + sample.incentive;
  const description = components.map(key => names[key] + " " + signed(amounts[key]) + " bp").join(", ");
  return <div className="pf-return">
    <div>
      <strong>{sample.label}</strong>
      <small className={net < 0 ? "pf-net-loss" : undefined}>Net <bdi dir="ltr">{signed(net)} bp</bdi></small>
    </div>
    <div className="pf-track" role="img" aria-label={description}>
      {components.filter(key => visible(sample[key])).map(key => {
        const offset = key === "incentive" && visible(sample.earned) ? pixels(sample.earned) : 0;
        return <i key={key} data-part={key} style={{
          left: track / 2 + (key === "cost" ? -pixels(sample.cost) : offset), width: pixels(sample[key]),
        }} />;
      })}
    </div>
    {components.map(key => <div key={key} className="pf-amount">
      <small>{names[key]}</small><i aria-hidden="true" data-part={key} /><bdi dir="ltr">{signed(amounts[key])} bp</bdi>
    </div>)}
  </div>;
}

export function ReturnMicrobar({ option }: Candidate) {
  const [boundary, setBoundary] = useState(166);
  return <Page section="Strata" narrow title="Return attribution">
    <div className="pf-between pf-return-key">
      <div className="pf-tools">{components.map(key => <span key={key}><i data-part={key} />{names[key]}</span>)}</div>
      <small>Synthetic returns · basis points</small>
      <p>Fixed zero · ±5,000 bp · Marks under 2 px (below 167 bp) are omitted. Exact values remain in the totals.</p>
    </div>
    <div className="pf-plane pf-returns studio-type-table" data-option={option}>
      {samples.map(sample => <Bar key={sample.label}
        sample={sample.label === "Vault yield" ? { ...sample, incentive: boundary } : sample} />)}
      <div className="pf-foot pf-between">
        <label>Vault incentive <select value={boundary} onChange={e => setBoundary(Number(e.target.value))}>
          {[0, 166, 167, 400].map(bp => <option key={bp} value={bp}>{bp} bp</option>)}
        </select></label>
      </div>
    </div>
  </Page>;
}
