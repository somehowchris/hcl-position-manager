import { useState } from "react";
import { Action, Icon, Ledger, type Specimen } from "./shared";

const stages = [
  ["Compile", "Check the demo strategy before building the plan."],
  ["Plan", "Strategy checked. Build the Solo exit plan."],
  ["Simulate", "Plan prepared. Preview the exit after fees, gas and slippage."],
  ["Review", "Recorded simulation ready. Check the amounts and costs in Review."],
] as const;

/** Step through a recorded example without compiling, signing or contacting a node. */
export function DemoScore({ sample, review }: Pick<Specimen, "sample"> & { review: () => void }) {
  const [step, setStep] = useState(0);
  const [action, message] = stages[step]!;
  return (
    <div className="fd-stack fd-score">
      <div className="fd-copy">
        <h2 className="studio-type-section">Demo strategy · Solo exit</h2>
        <p className="fd-muted">Recorded walkthrough on Base. No wallet or live connection.</p>
      </div>
      <ol className="fd-stages" aria-label="Strategy steps">
        {stages.map(([label], i) => (
          <li key={label} aria-current={i === step ? "step" : undefined}>
            {i < step ? <Icon name="check" /> : <span aria-hidden="true">0{i + 1}</span>}{label}
          </li>
        ))}
      </ol>
      <div className="fd-split">
        <p role="status">{message}</p>
        <Action onClick={() => action === "Review" ? review() : setStep(step + 1)}>
          {action === "Review" ? "Open Review" : action} <Icon name="arrow" />
        </Action>
      </div>
      {action === "Review" && <Ledger sample={sample} />}
    </div>
  );
}
