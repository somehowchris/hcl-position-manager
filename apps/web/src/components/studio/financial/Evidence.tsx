import { toChecksumAddress } from "@/lib/evm/eip1559Hash";
import { useId, useRef, useState } from "react";
import { truncateAddress, formatUtcTimestamp } from "@/lib/format/amount";
import { Amount, Inspector, Sheet, Switch } from "./Shared";
import { block, clean, createStudioSpies, degraded, gas, mark, review, solo, type Candidate } from "./model";
import "./evidence.css";

function Observation({ label, outcome, raw }: { label: string; outcome: string; raw: string | null }) {
  const reason = outcome === "unpriced" ? "Missing price" : outcome === "no_executable_route" ? "Unavailable · no route" : "Unavailable";
  return <div data-outcome={outcome}>
    <dt>{label}</dt>
    <dd>{raw === null ? "— " + reason : <Amount raw={raw} />}</dd>
  </div>;
}

const amounts = [
  { label: "Solo exit", raw: solo, method: "Simulated unwind" },
  { label: "Accounting mark", raw: mark, method: "On-chain mark" },
  { label: "Exit costs", raw: solo - mark, method: "Solo exit less mark" },
  { label: "Liabilities", raw: BigInt(clean.claim_graph.total_liabilities_base), method: "Held roots only" },
];

export function AmountProvenance({ option }: Candidate) {
  const [active, setActive] = useState<number | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const id = useId();
  const close = () => {
    setActive(null);
    trigger.current?.focus();
  };
  const unavailable = degraded.no_route_dual_valuation;
  const unpriced = degraded.unpriced_dual_valuation;
  return <Sheet title="Amount evidence" compact>
    <div className="fin-tools">
      <h2 className="studio-type-title">Review · USDC</h2>
      <span className="fin-muted">Focus a figure and press <kbd>i</kbd> for its source</span>
    </div>
    {amounts.map(({ label, raw, method }, index) => {
      const open = active === index;
      const source = <dl className="fin-ledger">
        <div><dt>Exact USDC</dt><dd><Amount raw={raw} full /></dd></div>
        <div><dt>Block</dt><dd className="studio-type-code">Base #<Amount raw={BigInt(block.number)} decimals={0} /></dd></div>
        <div><dt>Source</dt><dd>{index === 3 ? "Claim graph" : "Fork simulation"}</dd></div>
        <div><dt>Freshness</dt><dd>{review.frozen_unix_secs - block.timestamp}s at capture</dd></div>
        <div><dt>Observed</dt><dd className="studio-type-hash">{formatUtcTimestamp(block.timestamp)}</dd></div>
        <div><dt>Method</dt><dd>{method}</dd></div>
      </dl>;
      return <div key={label} className="fin-proof" onKeyDown={e => {
        if (open && e.key === "Escape") close();
      }}>
        <div className="fin-tools"><span>{label}</span>
          <button type="button" aria-expanded={open} aria-keyshortcuts="i" data-proof={option}
            aria-haspopup={option === "C" ? undefined : "dialog"}
            aria-controls={open && option === "C" ? id : undefined}
            ref={open ? trigger : undefined} onClick={() => setActive(open ? null : index)}
            onKeyDown={e => { if (e.key === "i") setActive(index); }}>
            <span className="sr-only">{label} source </span>
            <Amount raw={raw} className={index === 0 ? "studio-type-figure" : "studio-type-title"} />
            {option !== "A" && <span aria-hidden="true">{option === "B" ? "i" : open ? "−" : "+"}</span>}
          </button>
        </div>
        {open && (option === "C"
          ? <section className="fin-source" aria-label={label + " source"} id={id}>{source}</section>
          : <Inspector title={label + " source"} onDismiss={close} anchor={option === "A" ? trigger : undefined}>{source}</Inspector>)}
      </div>;
    })}
    <div className="fin-note"><h2 className="studio-type-title">Unit precision</h2></div>
    <dl className="fin-ledger">
      <div><dt>Solo exit · USDC</dt><dd><Amount raw={solo} full /></dd></div>
      <div><dt>Gas paid · ETH</dt><dd><Amount raw={-BigInt(clean.report.gas_breakdown.total_native_fee_wei)} decimals={18} full /></dd></div>
      <div><dt>One satoshi · cbBTC</dt><dd><Amount raw={1n} decimals={8} full /></dd></div>
    </dl>
    <div className="fin-note"><h2 className="studio-type-title">Degraded RPC</h2></div>
    <dl className="fin-ledger">
      <Observation label="Accounting mark" outcome={unpriced.mark_outcome} raw={unpriced.onchain_mark_base} />
      <Observation label="Realizable exit" outcome={unavailable.unwind_outcome} raw={unavailable.swap_realizable_base} />
    </dl>
  </Sheet>;
}

const tx = review.unsigned_tx_preview[0]!;
const destination = toChecksumAddress(tx.to);

export function Address({ option }: Candidate) {
  const [open, setOpen] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [spies] = useState(createStudioSpies);
  const [deny, setDeny] = useState(false);
  const full = <bdi dir="ltr" className="fin-full studio-type-code">{destination}</bdi>;
  const short = truncateAddress(destination);
  const copy = <button type="button" onClick={async () => {
    try {
      await (deny ? spies.clipboardDenied(destination) : spies.copy(destination));
      setFeedback("Copy simulated. Clipboard unchanged.");
    } catch {
      setFeedback("Clipboard denied. Select the full address to copy manually.");
    }
  }}>Copy address</button>;
  const status = <div role="status">{feedback}{feedback && deny && full}</div>;
  return <Sheet title="Destination" compact context={<>Base · Chain {tx.chain_id}</>}>
    <div className="fin-tools"><h2 className="studio-type-title">Transaction recipient</h2><span className="fin-muted">EIP-55 checksum</span></div>
    <div className="fin-stack">
      <div className="fin-address fin-tools">
        {option === "A" && <button type="button" className="fin-chip" aria-label={destination} aria-expanded={open}
          onKeyDown={e => { if (e.key === "Escape") setOpen(false); }} onClick={() => setOpen(!open)}>
          <span className="studio-type-code">{short}</span>{full}
        </button>}
        {option === "B" && <bdi dir="ltr" className="fin-blocks studio-type-code" aria-label={destination}>
          <span>0x</span>{destination.slice(2).match(/.{4}/g)?.map((group, i) => <span key={i}>{group}</span>)}
        </bdi>}
        {option === "C"
          ? <button type="button" aria-haspopup="dialog" onClick={() => setOpen(true)}>
            <span className="studio-type-code">{short}</span> · Verify address →
          </button> : copy}
      </div>
      {option === "C" && open && <Inspector title="Verify recipient" onDismiss={() => { setOpen(false); setFeedback(""); }}>
        <div className="fin-stack">
          <p>Compare every character with the intended Base recipient, including capitalization.</p>
          {full}
          <dl className="fin-ledger">
            <div><dt>Network</dt><dd>Base · {tx.chain_id}</dd></div>
            <div><dt>Transaction nonce</dt><dd>{tx.nonce}</dd></div>
            <div><dt>Source</dt><dd>Unsigned preview</dd></div>
          </dl>
          {copy}{status}
        </div>
      </Inspector>}
      {option !== "C" && status}
    </div>
    <div className="fin-row fin-note">
      <span>Studio clipboard</span>
      <Switch label="Clipboard simulation" values={["Allow", "Deny"]} value={deny ? "Deny" : "Allow"}
        onChange={value => { setDeny(value === "Deny"); setFeedback(""); }} />
    </div>
  </Sheet>;
}

const figures = [
  ["Accounting mark", mark, "Gross value"],
  ["Realizable exit", solo, "Certified Solo"],
  ["Exit costs", solo - mark, "All deductions"],
  ["Gas", -gas, "Included in costs"],
] as const;

export function FigureStrip({ option }: Candidate) {
  const [precision, setPrecision] = useState<"Summary" | "Exact">("Summary");
  return <Sheet title="Position figures" controls={<>
    <span className="studio-type-title">Solo · USDC</span>
    <Switch label="Precision" values={["Summary", "Exact"]} value={precision} onChange={setPrecision} />
  </>}>
    <dl className="fin-figures" data-format={option} data-full={precision === "Exact"}>
      {figures.map(([label, value, note], index) => <div key={label}>
        <dt>{label}</dt>
        <dd><Amount raw={value} full={precision === "Exact"} className={option === "B" && index < 2 ? "studio-type-figure-xl" : "studio-type-figure"} /></dd>
        <dd className="fin-muted studio-type-label">{note}</dd>
      </div>)}
    </dl>
  </Sheet>;
}
