import { toChecksumAddress } from "@/lib/evm/eip1559Hash";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { truncateAddress, formatUtcTimestamp } from "@/lib/format/amount";
import { Amount, BasisLabel, Inspector, Sheet, Switch } from "./Shared";
import { block, clean, createStudioSpies, degraded, gas, mark, review, solo, type Candidate } from "./model";
import "./evidence.css";

function Observation({ label, outcome, raw }: { label: string; outcome: string; raw: string | null }) {
  const reason = outcome === "unpriced" ? "Unpriced · missing price" : outcome === "no_executable_route" ? "Unavailable · no route" : "Unavailable";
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
      <span className="fin-muted">Tap a figure or focus it and press <kbd>i</kbd> for its source.</span>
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
            onKeyDown={e => { if (e.key === "i" && !e.ctrlKey && !e.metaKey && !e.altKey) setActive(index); }}>
            <span className="sr-only">{label} source </span>
            <Amount raw={raw} className={index === 0 ? "studio-type-figure" : "studio-type-title"} />
            {option !== "A" && <span aria-hidden="true">{option === "B" ? "i" : open ? "−" : "+"}</span>}
          </button>
        </div>
        {open && (option === "C"
          ? <section className="fin-source" aria-label={label + " source"} id={id}>{source}</section>
          : <Inspector title={label + " source"} onDismiss={close} anchor={trigger}>{source}</Inspector>)}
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

// The group spacing is presentational. Selecting the checksum copies one contiguous value.
function Checksum({ blocks = false }: { blocks?: boolean }) {
  return <bdi dir="ltr" className={blocks ? "fin-blocks studio-type-code" : "fin-full studio-type-code"}>
    {[2, 22].map(start => <span className="fin-half" key={start}>
      {start === 2 && "0x"}
      {destination.slice(start, start + 20).match(/.{4}/g)?.map((group, i) => <span key={i}>{group}</span>)}
    </span>)}
  </bdi>;
}

export function Address({ option }: Candidate) {
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState(false);
  const [feedback, setFeedback] = useState<"copied" | "denied" | null>(null);
  const [spies] = useState(createStudioSpies);
  const [deny, setDeny] = useState(false);
  const details = useId();
  const expanded = open || preview;
  const verify = option === "C";
  const fallback = useRef<HTMLInputElement>(null);
  const manual = feedback === "denied";
  function selectAddress() {
    fallback.current?.focus();
    fallback.current?.select();
  }
  useLayoutEffect(() => {
    if (manual) selectAddress();
  }, [manual]);
  async function copy() {
    try {
      await (deny ? spies.clipboardDenied(destination) : spies.copy(destination));
      setFeedback("copied");
    } catch {
      if (manual) selectAddress();
      else setFeedback("denied");
    }
  }
  return <Sheet title="Destination" compact context={verify ? "Unsigned transaction" : <>Base · Chain {tx.chain_id}</>}>
    <div className="fin-tools"><h2 className="studio-type-title">Transaction recipient</h2><span className="fin-muted">EIP-55 checksum</span></div>
    <div className="fin-stack">
      <div className="fin-address fin-tools">
        {manual ? null : option === "A" ?
          <button type="button" className="fin-chip" aria-expanded={expanded}
            onPointerEnter={e => { if (e.pointerType === "mouse") setPreview(true); }}
            onPointerLeave={e => { if (!e.currentTarget.matches(":focus-visible")) setPreview(false); }}
            onFocus={() => setPreview(true)} onBlur={() => setPreview(false)}
            onKeyDown={e => { if (e.key === "Escape") { setOpen(false); setPreview(false); } }}
            onClick={() => { setOpen(!open); setPreview(false); }}>
            {expanded ? <Checksum /> : <span className="studio-type-code">{truncateAddress(destination)}</span>}
          </button> : option === "B" ? <div className="fin-recipient">
            <Checksum blocks />
            <span className="fin-muted">Base · Unsigned preview · Nonce {tx.nonce}</span>
          </div> : <Checksum />}
        <button type="button" className="fin-primary" onClick={copy}>Copy address</button>
        {manual && <label className="fin-manual">Full address for manual copy
          <input ref={fallback} readOnly value={destination} spellCheck={false} dir="ltr"
            onFocus={e => e.currentTarget.select()} onClick={e => e.currentTarget.select()} />
        </label>}
      </div>
      <div role="status">{manual ? "Clipboard denied. Select the full address to copy manually." :
        feedback === "copied" ? "Copy simulated. Clipboard unchanged." : ""}</div>
      {verify && <>
        <div className="fin-tools fin-network">
          <strong>Base · Chain {tx.chain_id}</strong>
          <button type="button" aria-expanded={open} aria-controls={details} onClick={() => setOpen(!open)}
            onKeyDown={e => { if (e.key === "Escape") setOpen(false); }}>
            Verify address <span aria-hidden="true">{open ? "−" : "+"}</span>
          </button>
        </div>
        <dl id={details} hidden={!open} className="fin-ledger fin-source">
          <div><dt>Transaction nonce</dt><dd>{tx.nonce}</dd></div>
          <div><dt>Source</dt><dd>Unsigned preview</dd></div>
        </dl>
      </>}
    </div>
    <div className="fin-row fin-note fin-clipboard">
      <span>Studio clipboard</span>
      <Switch label="Clipboard simulation" values={["Allow", "Deny"]} value={deny ? "Deny" : "Allow"}
        onChange={value => { setDeny(value === "Deny"); setFeedback(null); }} />
    </div>
  </Sheet>;
}

const figures = [
  ["Accounting mark", mark, "Gross value"],
  ["Realizable exit", solo, <BasisLabel key="solo" basis="Solo" />],
  ["Exit costs", solo - mark, "All deductions"],
  ["Gas", -gas, "Included in exit costs"],
] as const;

export function FigureStrip({ option }: Candidate) {
  const [precision, setPrecision] = useState<"Summary" | "Exact">("Summary");
  return <Sheet title="Position figures" controls={<>
    <span className="studio-type-title">Solo · USDC</span>
    <Switch label="Precision" values={["Summary", "Exact"]} value={precision} onChange={setPrecision} />
  </>}>
    <dl className="fin-figures" data-format={option} data-full={precision === "Exact"}>
      {figures.map(([label, value, note], index) => <div key={label} data-subset={label === "Gas"}>
        <dt>{label}</dt>
        <dd><Amount raw={value} full={precision === "Exact"} className={option === "B" && index < 2 ? "studio-type-figure-xl" : "studio-type-figure"} /></dd>
        <dd className="fin-muted studio-type-label">{note}</dd>
      </div>)}
    </dl>
  </Sheet>;
}
