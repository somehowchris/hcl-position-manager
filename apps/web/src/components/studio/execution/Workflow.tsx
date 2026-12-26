import { useRef, useState, type ReactNode, type Ref } from "react";
import { Icon, num } from "./Frame";
import "./trace.css";

export const steps = ["Compile", "Plan", "Simulate"] as const;

type Props = {
  stage: number;
  busy?: boolean;
  ready: boolean;
  run: (index: number) => void;
  review: () => void;
  trigger: Ref<HTMLButtonElement>;
  children: ReactNode;
};

export function useReviewPreview() {
  const [review, setReview] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  function closeReview() {
    setReview(false);
    requestAnimationFrame(() => trigger.current?.focus());
  }
  return { review, setReview, trigger, closeReview };
}

export function Workflow({ stage, busy, ready, run, review, trigger, children }: Props) {
  return (
    <div className="ex-workflow">
      <div className="ex-group" role="group" aria-label="Score workflow">
        {steps.map((step, i) => (
          <button
            key={step}
            disabled={i > stage}
            aria-disabled={busy && i === 2}
            aria-current={stage === i ? "step" : undefined}
            className={stage === i && !busy ? "ex-primary" : ""}
            onClick={() => {
              // A native disabled button loses focus while waiting for the receipt.
              if (!(busy && i === 2)) run(i);
            }}
          >
            {i < stage ? <Icon name="check" /> : <span aria-hidden="true">{num(i)}</span>} {step}
          </button>
        ))}
      </div>
      <div className="ex-result" role="status">
        {children}
      </div>
      <button ref={trigger} className={ready ? "ex-primary" : ""} disabled={!ready} onClick={review}>
        Open in Review <Icon name="next" />
      </button>
    </div>
  );
}

export type Binding = { planId: string; executionId: string; revision: number };

export function Identity({ receipt }: { receipt: Binding }) {
  return (
    <dl className="ex-ledger">
      <div>
        <dt>Plan ID</dt>
        <dd>
          <code>{receipt.planId}</code>
        </dd>
      </div>
      <div>
        <dt>Execution ID</dt>
        <dd>
          <code>{receipt.executionId}</code>
        </dd>
      </div>
    </dl>
  );
}
