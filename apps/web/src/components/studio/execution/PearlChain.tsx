import { useState } from "react";
import { destinationReorg, studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { Flag, Frame, Icon, num, type Candidate } from "./Frame";
import "./bridge.css";

const events = studioFixtures.transcript.events;
const observed = events.find((e) => e.event === "bridge.arrival_poll")!.data;
const pin = events.find((e) => e.event === "boundary.resim_ready")!.data.dst_block_number!;
const delivered = studioFixtures.rail.parallel_pre_async.dag.nodes[2]!.token_out[0]!;
const stages = ["Source deposit", "In transit", "Destination fill", "Wave 1 review", "Completion"];
const notes = ["Mainnet · Wave 0", "Across v3", "Base · Finality", "Base · Simulation", "Base · Wave 1"];

// Replaying a reorg drops the entire old receipt. A new one is bound to both
// the replacement block and delivered input before review is possible again.
type Fill = { block: number; amount: string };
type Settlement =
  | { state: "SourceConfirmed" }
  | { state: "DestObservedUnfinalized"; block: number }
  | { state: "SettledReserved"; fill: Fill }
  | { state: "Wave1ResimRequired"; fill: Fill; simulation: Fill };

export function PearlChain({ option }: Candidate) {
  const initial = { block: pin, amount: delivered.amount_raw };
  const [record, setRecord] = useState<Settlement>({ state: "Wave1ResimRequired", fill: initial, simulation: initial });
  const [review, setReview] = useState(false);
  const [rollbacks, setRollbacks] = useState(0);
  const eligible =
    record.state === "Wave1ResimRequired" &&
    record.fill.block === record.simulation.block &&
    record.fill.amount === record.simulation.amount;
  const pending = record.state === "SourceConfirmed";
  const waiting = record.state === "DestObservedUnfinalized";
  const phase = pending ? 1 : waiting ? 2 : 3;
  const title = pending
    ? "Settlement pending"
    : waiting
      ? "Waiting for finality"
      : eligible
        ? "Wave 1 ready for review"
        : "Re-simulation required";
  const confirmations = pending
    ? destinationReorg.current_confirmations
    : waiting
      ? observed.confirmations
      : observed.required_confirmations;
  const guidance = pending
    ? "Destination reorg detected. The old simulation and approval are void. Wait for a canonical fill."
    : waiting
      ? "Base has seen the new fill. Wait for the final confirmation."
      : eligible
        ? "Review the new simulation against the delivered amount. Wave 1 needs separate approval."
        : "Credit is reserved. Simulate Wave 1 again on the new Base block.";
  const milestones = (
    <ol className="ex-pearls" aria-label="Bridge lifecycle">
      {stages.map((stage, i) => (
        <li key={stage} aria-current={i === phase ? "step" : undefined} data-done={i < phase}>
          <span className="ex-pearl">{i < phase ? <Icon name="check" /> : num(i)}</span>
          <div>
            <strong>{stage}</strong>
            <p>{notes[i]}</p>
            <small>{i < phase ? "Confirmed" : i === phase ? "Current" : "Upcoming"}</small>
          </div>
        </li>
      ))}
    </ol>
  );
  const briefing = (
    <div className="ex-brief ex-stack">
      <div className="ex-group">
        <Flag tone={eligible ? "check" : "caution"}>{eligible ? "Simulation matched" : "Approval locked"}</Flag>
        <span className="ex-note">
          {confirmations} / {observed.required_confirmations} confirmations
        </span>
      </div>
      <div role="status" data-state={record.state}>
        <h2>{title}</h2>
        <p>{guidance}</p>
      </div>
      <dl className="ex-ledger">
        <div>
          <dt>Base block</dt>
          <dd className="ex-mono">{pending ? "Awaiting fill" : waiting ? record.block : record.fill.block}</dd>
        </div>
        <div>
          <dt>Reserved credit</dt>
          <dd>
            <bdi dir="ltr">{"fill" in record ? delivered.display : "Pending finality"}</bdi>
          </dd>
        </div>
        <div>
          <dt>Reorganizations</dt>
          <dd>{rollbacks}</dd>
        </div>
      </dl>
      <div className="ex-group">
        {pending && (
          <button
            className="ex-primary"
            onClick={() => setRecord({ state: "DestObservedUnfinalized", block: pin + rollbacks })}
          >
            Observe new fill
          </button>
        )}
        {waiting && (
          <button
            className="ex-primary"
            onClick={() =>
              setRecord({ state: "SettledReserved", fill: { block: record.block, amount: delivered.amount_raw } })
            }
          >
            Confirm finality
          </button>
        )}
        {record.state === "SettledReserved" && (
          <button
            className="ex-primary"
            onClick={() =>
              setRecord({ state: "Wave1ResimRequired", fill: record.fill, simulation: { ...record.fill } })
            }
          >
            Re-simulate Wave 1
          </button>
        )}
        <button
          className="ex-primary"
          disabled={!eligible}
          onClick={() => {
            if (eligible) setReview(true);
          }}
        >
          Review Wave 1
        </button>
        <button
          disabled={pending}
          onClick={() => {
            setReview(false);
            setRollbacks(rollbacks + destinationReorg.reorg_rollback_count);
            setRecord({ state: destinationReorg.state });
          }}
        >
          Replay destination reorg
        </button>
      </div>
      {eligible && review && (
        <div className="ex-paper ex-pad">
          <h3>Wave 1 approval preview</h3>
          <p>
            Base block {record.simulation.block} · <bdi dir="ltr">{delivered.display}</bdi> input. Approval has not been
            granted.
          </p>
          <button onClick={() => setReview(false)}>Close review</button>
        </div>
      )}
    </div>
  );
  return (
    <Frame
      section="bridge"
      title="Across v3"
      context={
        <span className="ex-group">
          Mainnet <Icon name="next" /> Base · Fixture replay
        </span>
      }
    >
      <section className="ex-saga" data-design={option}>
        {option === "C" && (
          <div className="ex-field">
            <span className="ex-cap">Milestone {num(phase)} / 05</span>
            <h2>{stages[phase]}</h2>
          </div>
        )}
        {option !== "C" && milestones}
        {briefing}
        {option === "C" && milestones}
      </section>
    </Frame>
  );
}
