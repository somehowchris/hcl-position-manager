import { useId, useState } from "react";
import { Amount, Sheet } from "./Shared";
import { clean, mark, solo, type Candidate } from "./model";
import "./assets.css";

const assets = clean.report.token_deltas.map(t => ({
  symbol: t.display.split(" ")[1]!,
  raw: BigInt(t.delta_raw_signed),
  id: t.asset,
  chain: t.asset.split(":")[0],
}));

function Token({ index }: { index: number }) {
  const token = assets[index]!;
  return <div className="fin-token">
    <strong>{token.symbol} <span className="fin-chain">Chain {token.chain}</span></strong>
    <Amount raw={token.raw} decimals={18} full signed groupFraction />
  </div>;
}

// Separate the token topology from the only additive quantity, aggregate USDC.
// The split is proportional in the proceeds band, with an outlined sink for the thin cost branch.
function Sankey() {
  const id = useId();
  const split = ((mark - solo) * 100000n) / mark;
  const cut = 100000n - split;
  return <>
    <div className="fin-topology">
      <div><div className="fin-muted">Sent</div><Token index={0} /></div>
      <svg aria-hidden="true" viewBox="0 0 300 120" preserveAspectRatio="none">
        <path d="M0 54 C150 54 150 20 300 20" stroke="var(--brand)" />
        <path d="M0 66 C150 66 150 100 300 100" stroke="var(--gain-mark)" />
      </svg>
      <div><div className="fin-muted">Received</div><Token index={1} /><Token index={2} /></div>
    </div>
    <div className="fin-note">Each path represents one received asset. Token quantities have different units.</div>
    <div className="fin-bridge-flow">
      <div>Gross mark<br /><Amount raw={mark} /></div>
      <svg aria-hidden="true">
        <defs>
          <pattern id={id} width="4" height="4" patternUnits="userSpaceOnUse">
            <circle cx="2" cy="2" r="1" fill="var(--ink-2)" />
          </pattern>
        </defs>
        <rect x="1" y="1" width="22%" height="68%" fill={`url(#${id})`} stroke="var(--ink-2)" />
        <svg viewBox="0 0 300 145000" preserveAspectRatio="none">
          <path d={`M66 0 H300 V${cut} H66 Z`} fill="var(--gain-mark)" />
          <path d={`M66 ${cut} C190 ${cut} 190 ${140000n - split} 300 ${140000n - split} V140000 C190 140000 190 100000 66 100000Z`}
            vectorEffect="non-scaling-stroke" stroke="var(--loss-mark)" fill="var(--loss-mark)" />
        </svg>
      </svg>
      <div className="fin-sink">
        <div>Solo exit<br /><Amount raw={solo} /></div>
        <div>Cost sink<br /><Amount raw={solo - mark} /></div>
      </div>
    </div>
  </>;
}

function Route({ sent }: { sent: boolean }) {
  return <div className="fin-path" aria-hidden="true" data-direction={sent ? "sent" : "received"}>
    <span>Wallet</span>
    <svg viewBox="0 0 64 16" width="64" height="16" fill="none" stroke="var(--brand)" strokeWidth="1.5">
      <path d="M0 8 H61 M54 2 L61 8 L54 14" />
    </svg>
    <span>Bundle</span>
  </div>;
}

export function AssetFlow({ option }: Candidate) {
  const [selected, setSelected] = useState(0);
  const current = assets[selected]!;
  return <Sheet title="Asset flow" context={<>Bundle {clean.report.bundle_id} · Solo</>}>
    <h2 className="studio-type-title">Wallet movements</h2>
    {option === "A" ? <Sankey /> : <>
      {option === "C" && <div className="fin-selection" aria-live="polite">
        <Token index={selected} />
        <Route sent={current.raw < 0n} />
      </div>}
      <table className="fin-asset-table" aria-label="Raw token amounts in whole token units">
        <thead><tr><th>Asset</th>{option === "B" && <th>Transfer</th>}<th>Exact quantity</th></tr></thead>
        <tbody>{assets.map(({ symbol, raw, id, chain }, i) => <tr key={id}>
          <th scope="row">{option === "C"
            ? <button type="button" aria-pressed={i === selected} onClick={() => setSelected(i)}>{symbol}</button>
            : <strong>{symbol}</strong>} <span className="fin-chain">Chain {chain}</span></th>
          {option === "B" && <td><Route sent={raw < 0n} /></td>}
          <td><span className="fin-muted">{raw < 0n ? "Sent" : "Received"} </span>
            <Amount raw={raw} decimals={18} full signed groupFraction /></td>
        </tr>)}</tbody>
      </table>
      <dl className="fin-ledger fin-note">
        <div><dt>Bundle mark · USDC</dt><dd><Amount raw={mark} /></dd></div>
        <div><dt>Costs · USDC</dt><dd><Amount raw={solo - mark} /></dd></div>
        <div><dt>Solo exit · USDC</dt><dd><Amount raw={solo} /></dd></div>
      </dl>
    </>}
    <div className="fin-note">USDC values apply to the entire bundle. Individual asset prices were not reported.</div>
    <details><summary>Asset identifiers</summary>
      <dl className="fin-ledger">{assets.map(({ symbol, id }) => <div key={id}>
        <dt>{symbol}</dt><dd className="studio-type-code">{id}</dd>
      </div>)}</dl>
    </details>
  </Sheet>;
}
