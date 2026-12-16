import { useState } from "react";
import { firstTx, signingIntents, STUDIO_NOW, type Candidate } from "./model";
import { Desk, Icon, Ledger, Scenario, type SymbolName } from "./parts";

const choices = {
  UnknownRpcOutcome: "Unknown RPC outcome",
  Pending: "Pending confirmation",
  WalletRejected: "Wallet rejected",
  NonceConflict: "Nonce conflict",
  Expired: "Expired",
  Confirmed: "Confirmed",
};
type Outcome = keyof typeof choices;
type Observation = {
  status: string; icon: SymbolName; title: string; action: string;
  event: string; evidence: string; hash?: string;
};

const observations: Record<Outcome, Observation> = {
  UnknownRpcOutcome: {
    status: signingIntents.unknownRpc.status, icon: "warn", title: "Outcome unknown",
    action: "Wait for the node. Do not submit again. The transaction may already be on-chain.",
    event: "RPC request timed out", evidence: "No definitive response",
  },
  Pending: {
    status: "ReconcilingOnChain", icon: "wait", title: "Confirmation pending",
    action: "Wait for a matching receipt. Do not submit again.",
    event: "Receipt check started", evidence: "Awaiting verification",
  },
  WalletRejected: {
    status: signingIntents.rejected.status, icon: "close", title: "Wallet rejected",
    action: "Wait for the on-chain nonce check. A rejection alone cannot rule out a broadcast.",
    event: "Wallet returned code 4001", evidence: "Nonce check pending",
  },
  NonceConflict: {
    status: signingIntents.nonceConflict.status, icon: "compare", title: "Nonce conflict",
    action: "Stop. Inspect the other transaction that consumed this nonce.",
    event: "Different transaction found", evidence: "Consumed by another transaction",
    hash: signingIntents.nonceConflict.observed_tx_hash,
  },
  Expired: {
    status: signingIntents.expired.status, icon: "clock", title: "Proposal expired",
    action: "Dismiss outstanding wallet prompts. Verify the nonce before simulating again.",
    event: "HPM deadline reached", evidence: "Nonce check pending",
  },
  Confirmed: {
    status: "BroadcastConfirmed", icon: "confirm", title: "Confirmed on-chain",
    action: "The transaction matches this proposal. Keep the receipt for your records.",
    event: "Matching receipt verified", evidence: "Consumed by this transaction",
    hash: "0x" + "d4".repeat(32),
  },
};

function Evidence({ record }: { record: Observation }) {
  return (
    <Ledger rows={[
      ["Chain", `Base (${firstTx.chain_id})`], ["Reserved nonce", firstTx.nonce],
      ["Nonce evidence", record.evidence], ["Observed transaction hash", record.hash ?? "Unavailable · No verified hash"],
      ["Recipient in plan", firstTx.to],
    ]} />
  );
}

export function Reconciliation({ option }: Candidate) {
  const [state, setState] = useState<Outcome>("UnknownRpcOutcome");
  const record = observations[state];
  const confirmed = state === "Confirmed";
  const blocked = state === "Expired" || state === "NonceConflict";
  const verdict = (
    <header className="ho-verdict" role="status" data-status={record.status}
      data-tone={confirmed ? "met" : blocked ? "closed" : "waiting"}>
      <Icon name={record.icon} size={option === "A" ? 40 : 24} />
      <div>
        <h1 className={option === "A" ? "studio-type-verdict" : "studio-type-page"}>{record.title}</h1>
        <p>{record.action}</p>
        <div className="ho-lock ho-between">
          <strong className="ho-inline"><Icon name="lock" size={16} />{confirmed ? "Intent closed" : "Resubmission locked"}</strong>
          <span>Last observed <time dateTime={STUDIO_NOW}>12:00 UTC</time></span>
        </div>
      </div>
    </header>
  );
  return (
    <Desk section="Reconciliation" controls={
      <Scenario label="Recorded outcome" choices={choices} value={state} onChange={setState} />
    }>
      <article key={state} className="ho-paper ho-stack ho-reconcile" data-option={option}>
        <div className="ho-between ho-kicker"><span>Base / Nonce {firstTx.nonce}</span><span>Intent journal</span></div>
        {verdict}
        {option === "A" && (
          <details>
            <summary>{confirmed ? "View receipt" : state === "NonceConflict" ? "Inspect conflicting transaction" : "Inspect nonce evidence"}</summary>
            <Evidence record={record} />
          </details>
        )}
        {option === "B" && <>
          <h2>Event history · UTC</h2>
          <ol className="ho-events">
            <li><code>11:58:00</code>Nonce {firstTx.nonce} reserved on Base</li>
            <li><code>11:58:04</code>Sent to external wallet</li>
            <li><code>12:00:00</code>{record.event}</li>
          </ol>
          <details open><summary>Nonce evidence</summary><Evidence record={record} /></details>
        </>}
        {option === "C" && <>
          <section className="ho-observation">
            <h2 className="studio-type-title">Latest observation</h2>
            <p>{record.event}</p>
          </section>
          <details open><summary>Nonce and transaction hash</summary><Evidence record={record} /></details>
        </>}
      </article>
    </Desk>
  );
}
