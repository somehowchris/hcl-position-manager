import { useRef, useState, type FormEvent } from "react";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { coverage, Inspector, Sheet, Warning } from "./Shared";
import { analysis, createStudioSpies, type Candidate } from "./model";
import "./query.css";

const snapshot = analysis.export;
function minute(seconds: number) {
  return new Date(seconds * 1000).toISOString().slice(0, 16);
}
const sample = {
  wallet: snapshot.address,
  chain: analysis.chain,
  from: minute(snapshot.from_unix_secs),
  to: minute(snapshot.to_unix_secs),
  method: snapshot.cost_basis_method,
};
const methods = { fifo: "FIFO", weighted_average: "Weighted average", specific_id: "Specific identification" };

export function HistoryQuery({ option }: Candidate) {
  const [draft, setDraft] = useState({ ...sample, wallet: "" });
  const [open, setOpen] = useState(option === "A");
  const editButton = useRef<HTMLButtonElement>(null);
  const message = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<"sample" | "edited" | "match" | "missing">("sample");
  const [notice, setNotice] = useState("");
  const [spies] = useState(createStudioSpies);
  const guided = option === "C";
  const resultCurrent = state === "match";
  function edit(change: Partial<typeof sample>) {
    setDraft({ ...draft, ...change });
    setState("edited");
    setNotice("");
  }
  function run(event: FormEvent) {
    event.preventDefault();
    const matches = draft.wallet.trim().toLowerCase() === sample.wallet.toLowerCase() &&
      draft.chain === sample.chain && draft.method === sample.method &&
      draft.from === sample.from && draft.to === sample.to;
    setState(matches ? "match" : "missing");
    if (matches || option !== "A") {
      setOpen(false);
      editButton.current?.focus();
    } else {
      message.current?.focus();
    }
    setNotice("");
  }
  const form = <form className="fin-query" onSubmit={run}>
    {option !== "A" && <div className="fin-tools">
      <h2 className="studio-type-title">{guided && "1 · "}Wallet</h2>
      <button type="button" className="fin-link" onClick={() => edit(sample)}>Use sample query</button>
    </div>}
    <label>Public address
      <textarea rows={2} required value={draft.wallet} placeholder="0x followed by 40 hex digits" autoComplete="off"
        spellCheck={false} onChange={e => edit({ wallet: e.currentTarget.value })}
        ref={node => node?.setCustomValidity(!draft.wallet || /^0x[0-9a-fA-F]{40}$/.test(draft.wallet.trim())
          ? "" : "Enter a public address with 40 hex digits.")} />
    </label>
    {guided && <h2 className="studio-type-title">2 · Network and accounting</h2>}
    <div className="fin-fields">
      <label>Network<select value={draft.chain} onChange={e => edit({ chain: e.target.value })}>
        <option value="base">Base</option><option value="mainnet">Ethereum</option>
      </select></label>
      <label>Cost basis<select value={draft.method} onChange={e => edit({ method: e.target.value })}>
        {Object.entries(methods).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
    </div>
    {guided && <h2 className="studio-type-title">3 · Time window</h2>}
    <details className="fin-window" onInvalid={e => { e.currentTarget.open = true; }}>
      <summary>Time window · UTC
        <span className="studio-type-hash">{draft.from.replace("T", " ")} → {draft.to.replace("T", " ")}</span>
      </summary>
      <div className="fin-fields">
        <label>From · UTC<input type="datetime-local" required value={draft.from} onChange={e => edit({ from: e.target.value })} /></label>
        <label>To · UTC<input type="datetime-local" required min={draft.from} value={draft.to} onChange={e => edit({ to: e.target.value })} /></label>
      </div>
    </details>
    <div className="fin-tools">
      <span className="fin-muted">{option === "A" ? "Offline · Sample data only" : "Offline preview · Only the sample query has recorded data."}</span>
      <button className="fin-primary" type="submit">Run query</button>
    </div>
  </form>;
  return <Sheet title="Wallet history" context={coverage + " · sample"}>
    <section className="fin-result" data-option={option} aria-label="Result provenance">
      <h2 className="studio-type-title">Sample result</h2>
      <div className="fin-tools">
        <strong className="studio-type-figure">{coverage}</strong>
        <span className="fin-muted">Base · FIFO · Offline</span>
      </div>
      <Warning />
      <div role="status" ref={message} tabIndex={-1}>
        {resultCurrent && <strong className="fin-seal">✓ Sample query matched</strong>}
        {state === "sample" && "Run the sample query to preview downloads."}
        {state === "edited" && "Query edited. Previous result retained. Run the matching query to unlock downloads."}
        {state === "missing" && "No recording for this query. Downloads locked. Showing the previous sample."}
      </div>
    </section>
    <div className="fin-stack fin-editor">
      <div className="fin-tools">
        {option === "A" ? <h2 className="studio-type-section">Query</h2> : <div className="fin-stack">
          <strong>{draft.wallet || "No wallet entered"}</strong>
          <span className="fin-muted">{draft.chain} · {draft.method.replaceAll("_", " ")} · {draft.from.slice(0, 10)} → {draft.to.slice(0, 10)}</span>
        </div>}
        {option === "A" && open && <button type="button" className="fin-link" onClick={() => edit(sample)}>Use sample query</button>}
        <button type="button" ref={editButton} aria-expanded={open} aria-haspopup={guided ? "dialog" : undefined}
          onClick={() => setOpen(!open)}>{open && !guided ? "Collapse" : "Edit query"}</button>
      </div>
      {open && (guided ? <Inspector title="History query" onDismiss={() => setOpen(false)}>{form}</Inspector> : form)}
    </div>
    <section aria-label="Recorded sample" className="fin-record">
      <dl className="fin-ledger">
        <div><dt>Recorded wallet</dt><dd className="studio-type-hash">{snapshot.address}</dd></div>
        <div><dt>Network and basis</dt><dd>{sample.chain} · {sample.method.toUpperCase()}</dd></div>
        <div><dt>Recorded range</dt><dd className="studio-type-hash">
          {formatUtcTimestamp(snapshot.from_unix_secs)} → {formatUtcTimestamp(snapshot.to_unix_secs)}
        </dd></div>
      </dl>
      <div className="fin-row fin-note">
        {["CSV", "JSON"].map(format => <button key={format} disabled={!resultCurrent} type="button" onClick={() => {
          if (!resultCurrent) return;
          spies.export();
          setNotice(format + " download simulated. No file created.");
        }}>Download {format}</button>)}
        <span role="status">{notice}</span>
      </div>
    </section>
  </Sheet>;
}
