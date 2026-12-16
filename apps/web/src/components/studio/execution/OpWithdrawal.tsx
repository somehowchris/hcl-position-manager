import { useState } from "react";
import {
  opWithdrawals,
  STUDIO_NOW_MS,
  type OpStackWithdrawalPhase,
} from "../../../../stories/studio/shared/studioFixtures";
import { Flag, Frame, Icon, num, type Candidate } from "./Frame";
import "./bridge.css";

type Phase = Exclude<OpStackWithdrawalPhase, "ProofInvalidated">;
type Receipt = { phase: Phase; recorded: number; reference: string; root?: string };
const challenge = 604_800_000;
const records = {
  initiate: { phase: "Initiate", recorded: STUDIO_NOW_MS, reference: "OP-010" },
  prove: { phase: "Prove", recorded: STUDIO_NOW_MS + 3_600_000, reference: "ETH-041", root: "R1" },
  replace: { phase: "Prove", recorded: STUDIO_NOW_MS + 7_200_000, reference: "ETH-042", root: "R2" },
} satisfies Record<string, Receipt>;
const chains = { Initiate: "Optimism · L2", Prove: "Mainnet · L1", Finalize: "Mainnet · L1" };
const calls = { Initiate: "L2ToL1MessagePasser", Prove: "OptimismPortal2", Finalize: "OptimismPortal2" };
function stamp(time: number) {
  return new Date(time).toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

// A recorded external-wallet transcript, with no signing or wallet transport.
export function OpWithdrawal({ option }: Candidate) {
  const [log, setLog] = useState<Receipt[]>([]);
  const [invalid, setInvalid] = useState(false);
  const [now, setNow] = useState(STUDIO_NOW_MS);
  const proof = log.findLast((item) => item.phase === "Prove" && (!invalid || item.root === records.replace.root));
  const deadline = proof ? proof.recorded + challenge : null;
  const done = log.at(-1)?.phase === "Finalize";
  const rejected = invalid && !proof;
  const locked = deadline !== null && now < deadline;
  // A disputed proof can only move from Prove to ProofInvalidated. Finalize
  // becomes the active phase once the recorded challenge window has closed.
  const phase: OpStackWithdrawalPhase = !log.length
    ? "Initiate"
    : rejected
      ? "ProofInvalidated"
      : proof && !locked
        ? "Finalize"
        : "Prove";
  const next = rejected ? opWithdrawals.invalidated[3] : locked ? "Finalize" : phase;
  const heading = done
    ? "Withdrawal finalized"
    : rejected
      ? "ProofInvalidated → Prove"
      : locked
        ? "7-day challenge window"
        : next + " · Signature " + (proof ? 3 : log.length ? 2 : 1);
  const timing = deadline
    ? "Earliest finalization " + stamp(deadline)
    : rejected
      ? "Root R1 was disputed. A new L1 proof restarts the 7-day window."
      : "The 7-day challenge starts when a proof is recorded.";
  const load = (receipt: Receipt) => {
    setLog([...log, receipt]);
    setNow(receipt.recorded);
  };
  const control = (
    <section className="ex-brief ex-stack">
      {option === "C" && (
        <div className="ex-date">
          <span className="ex-cap">Earliest finalization</span>
          <strong>{done ? "Finalized" : deadline ? stamp(deadline) : rejected ? "Revoked" : "Awaiting proof"}</strong>
        </div>
      )}
      <div role="status" data-phase={phase}>
        <span className="ex-cap">Replay clock · {stamp(now)}</span>
        <h2>{heading}</h2>
        <p>{timing}</p>
      </div>
      <div className="ex-group">
        {done ? (
          <button
            onClick={() => {
              setLog([]);
              setInvalid(false);
              setNow(STUDIO_NOW_MS);
            }}
          >
            Restart replay
          </button>
        ) : locked ? (
          <>
            <button className="ex-primary" onClick={() => setNow(deadline)}>
              Advance replay 7 days
            </button>
            {!invalid && <button onClick={() => setInvalid(true)}>Replay proof invalidation</button>}
          </>
        ) : (
          <button
            className="ex-primary"
            onClick={() => {
              if (!log.length) load(records.initiate);
              else if (!proof) load(invalid ? records.replace : records.prove);
              else if (deadline !== null && now >= deadline)
                load({ phase: "Finalize", recorded: now, reference: "ETH-043", root: proof.root });
            }}
          >
            Load {next} receipt
          </button>
        )}
      </div>
      {invalid && <Flag tone="caution">ETH-041 invalidated · Root R1 cannot be finalized</Flag>}
    </section>
  );
  function milestone(phaseName: Phase) {
    const receipt = phaseName === "Prove" ? proof : log.find((item) => item.phase === phaseName);
    const index = opWithdrawals.normal.indexOf(phaseName);
    return (
      <li key={phaseName} aria-current={!done && phaseName === next ? "step" : undefined}>
        <div>
          <span className="ex-cap">
            Signature {num(index)} · {chains[phaseName]}
          </span>
          <h3>{phaseName}</h3>
        </div>
        <code>{calls[phaseName]}</code>
        <div>
          <Flag tone={receipt ? "check" : phaseName === next && rejected ? "caution" : "pending"}>
            {receipt
              ? receipt.reference + (receipt.root ? " · " + receipt.root : "")
              : phaseName !== next
                ? "Pending"
                : locked
                  ? "Time locked"
                  : rejected
                    ? "Re-prove on L1"
                    : "Awaiting receipt"}
          </Flag>
          {receipt && <p className="ex-note">{stamp(receipt.recorded)}</p>}
        </div>
      </li>
    );
  }
  return (
    <Frame
      section="bridge"
      title="OP Stack withdrawal"
      context={
        <span className="ex-group">
          Optimism <Icon name="next" /> Mainnet
        </span>
      }
    >
      <div className="ex-strip">
        Synthetic replay · Three independent external wallet signatures. No wallet connected.
      </div>
      <div className="ex-withdrawal" data-design={option}>
        {option === "C" && control}
        {option === "B" ? (
          (["L2", "L1"] as const).map((layer) => (
            <section className="ex-chain" key={layer}>
              <h2>{layer === "L2" ? "Optimism" : "Mainnet"}</h2>
              <ol>{opWithdrawals.normal.filter((p) => chains[p].endsWith(layer)).map(milestone)}</ol>
            </section>
          ))
        ) : (
          <ol>{opWithdrawals.normal.map(milestone)}</ol>
        )}
        {option !== "C" && control}
      </div>
      <details>
        <summary>External signature history · {log.length} receipts</summary>
        {!log.length && <p>Load a recorded L2 receipt to begin.</p>}
        {log.map((item) => (
          <p className="ex-strip" key={item.reference}>
            {item.phase} · {chains[item.phase]} · {item.reference} · {stamp(item.recorded)}
            {invalid && item.root === "R1" && " · Invalidated"}
          </p>
        ))}
      </details>
    </Frame>
  );
}
