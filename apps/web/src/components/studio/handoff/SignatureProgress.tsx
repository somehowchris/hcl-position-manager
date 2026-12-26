import { useState } from "react";
import { deadline, firstTx, signingIntents, type Candidate } from "./model";
import { Desk, Icon, SafeFields, Scenario, type SymbolName } from "./parts";

const states = {
  oneOfTwo: "Collecting signatures",
  twoOfTwo: "Threshold met",
  confirmed: "Broadcast confirmed",
  expired: "Expired",
  shelfLifeExpired: "Co-signing expired",
  superseded: "Superseded",
};
type Stage = keyof typeof states;
const messages: Record<Stage, [SymbolName, string]> = {
  oneOfTwo: ["wait", "One more owner must sign in Safe."],
  twoOfTwo: ["check", "Ready for submission in Safe. On-chain confirmation is still required."],
  confirmed: ["confirm", "Confirmed on-chain. The verified receipt matches this Safe proposal."],
  expired: ["stop", "The handoff expired. Dismiss any open prompt and simulate again."],
  shelfLifeExpired: ["clock", "The co-signing deadline passed. Dismiss outstanding prompts and review a new simulation."],
  superseded: ["compare", "A replacement used this nonce. Stop collecting and inspect the replacement in Safe."],
};
const participants = [
  { name: "Sofia Keller", role: "Treasury", signed: "11:48 UTC" },
  { name: "Noah Meier", role: "Risk", signed: "11:56 UTC" },
];

export function SignatureProgress({ option }: Candidate) {
  const [stage, setStage] = useState<Stage>("oneOfTwo");
  const intent = stage === "confirmed"
    ? { ...signingIntents.twoOfTwo, status: "BroadcastConfirmed" }
    : signingIntents[stage];
  const inactive = !("signed_count" in intent);
  const signed = inactive ? signingIntents.oneOfTwo.signed_count : intent.signed_count;
  const threshold = signingIntents.oneOfTwo.threshold;
  const [symbol, message] = messages[stage];
  const signers = participants.map((person, i) => ({
    ...person, received: i < signed, status: i < signed ? "Signed" : inactive ? "Closed" : "Pending",
  }));
  const count = <span className="ho-count">{signed} of {threshold}</span>;
  const verdict = <div className="ho-stack" role="status" data-status={intent.status}>
    <div className="ho-inline ho-status" data-tone={inactive ? "closed" : signed === threshold ? "met" : "pending"}>
      {option === "B" && count}
      <div>
        <h1 className="ho-inline"><Icon name={symbol} size={22} />{states[stage]}</h1>
        {(stage === "oneOfTwo" || stage === "twoOfTwo") && <strong>No broadcast yet.</strong>}
      </div>
    </div>
    <p>{message}</p>
  </div>;
  return (
    <Desk section="Signature progress" controls={
      <Scenario label="Proposal state" value={stage} choices={states} onChange={setStage} />
    }>
      <article className="ho-paper ho-stack">
        <header className="ho-between ho-kicker"><span>Safe / Base</span><span>Nonce {firstTx.nonce}</span></header>
        {option === "A" && <>
          <div className="ho-between">{count}<span>{inactive ? "Recorded before closure" : "Owner signatures"}</span></div>
          <div className="ho-threshold" role="meter" aria-label="Owner signatures" aria-valuemin={0}
            aria-valuemax={threshold} aria-valuenow={signed}>
            {signers.map(s => <span key={s.name} data-received={s.received} />)}
          </div>
          <ul className="ho-pips">
            {signers.map(s => <li key={s.name}>
              <span className="ho-pip" data-received={s.received}>{s.received && <Icon name="check" size={14} />}</span>
              <div><strong>{s.name}</strong><p className="ho-note">{s.role} · {s.status}</p></div>
            </li>)}
          </ul>
          {verdict}
        </>}
        {option === "B" && <>
          {verdict}
          <h2>Signer ledger</h2>
          <ul className="ho-owners">
            {signers.map(s => <li key={s.name}>
              <div><strong>{s.name}</strong><p className="ho-note">{s.role}</p></div>
              <span className="ho-inline"><Icon name={s.received ? "confirm" : symbol} />{s.status}</span>
              <code>{s.received ? s.signed : inactive ? "Review ended" : "Due 11:55 UTC"}</code>
            </li>)}
          </ul>
        </>}
        {option === "C" && <>
          <div className="ho-summary"><div>{count}<p>Safe threshold</p></div>{verdict}</div>
          <details>
            <summary>{inactive ? "Closed request" : signed === threshold ? "All owners signed" : "1 pending · 1 review overdue"}</summary>
            {signers.map(s => <div key={s.name} className="ho-between ho-person">
              <span>{s.name} · {s.role}</span>
              <strong>{s.received ? `Signed ${s.signed}` : inactive ? "Closed" : "Pending · Due 11:55 UTC"}</strong>
            </div>)}
          </details>
        </>}
        <p className="ho-note">Co-signing deadline · {deadline}</p>
        <details><summary>View Safe proposal</summary><SafeFields /></details>
      </article>
    </Desk>
  );
}
