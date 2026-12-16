import { useState } from "react";
import { firstTx, fullPrompts, mismatchedPrompt, transactions, type Candidate } from "./model";
import { Binding, Desk, Icon, Identifier, Ledger, Plan, PlanIdentifiers, useDecisionFocus } from "./parts";

type Kind = keyof typeof fullPrompts;
type Prompt = typeof fullPrompts[Kind];
type Field = readonly [string, string | number];

function fields(wallet: Prompt, option: Candidate["option"]): Field[] {
  switch (wallet.wallet_kind) {
    case "Safe": return [
      ["safeTxHash", wallet.safe_tx_hash], ["Target", wallet.target],
      ["Nonce", wallet.nonce], ["Operation", wallet.operation_label],
    ];
    case "EOA": return [
      ["Target", wallet.target], ["Nonce", wallet.nonce], ["Value", wallet.value_display], ["Method", wallet.method_label],
      ...(option === "C" ? [
        ["Calldata", firstTx.data_hex],
        ["EIP-1559 signing hash", wallet.nonce === firstTx.nonce ? firstTx.signingHash : transactions[1].signingHash],
      ] as const : []),
    ];
    case "EIP-712": return [["Domain hash", wallet.domain_hash], ["Message hash", wallet.message_hash]];
    case "Passkey": return [["Relying party ID", wallet.rp_id], ["Challenge", wallet.challenge]];
  }
}

function promptValue([label, value]: Field, ledger = false) {
  if (label === "Value") return <bdi dir="ltr" data-ui-number>{value}</bdi>;
  return ledger ? value : <Identifier value={value} />;
}

const altered: Record<Kind, Prompt> = {
  Safe: { ...fullPrompts.Safe, ...mismatchedPrompt.presented },
  EOA: { ...fullPrompts.EOA, nonce: firstTx.nonce + 1 },
  "EIP-712": { ...fullPrompts["EIP-712"], message_hash: "0x" + "c3".repeat(31) + "c8" },
  Passkey: { ...fullPrompts.Passkey, rp_id: "studio-test.invalid" },
};

function Comparison({ option, kind, changed }: Candidate & { kind: Kind; changed: boolean }) {
  const expected = fields(fullPrompts[kind], option);
  const prompt = fields(changed ? altered[kind] : fullPrompts[kind], option);
  const difference = prompt.findIndex(([key, value], i) => key !== expected[i]?.[0] || value !== expected[i]?.[1]);
  const [checked, setChecked] = useState<string[]>([]);
  const [step, setStep] = useState(0);
  const [decision, setDecision] = useState<"review" | "rejected" | "compared">("review");
  const blocked = difference >= 0;
  const index = blocked ? difference : step;
  const summary = prompt[index]!;
  const { action, reset } = useDecisionFocus(decision !== "review");
  const needsChecks = option === "B" && checked.length !== prompt.length;
  const reviewingField = option === "C" && !blocked && checked.length < prompt.length;
  const displayRows = (rows: Field[]) => rows.map((row, i) => [
    i === difference && rows === prompt ? `${row[0]} · Mismatch` : row[0], promptValue(row, true),
  ] as const);
  if (decision !== "review") {
    return (
      <div className="ho-stack">
        <p role="status">{decision === "rejected"
          ? "Review stopped. Dismiss the prompt in your external wallet."
          : "Comparison complete. Preview only. No signature requested."}</p>
        {decision === "compared" && <Plan />}
        <button type="button" ref={reset} onClick={() => { setDecision("review"); setStep(0); setChecked([]); }}>Reset review</button>
      </div>
    );
  }

  return (
    <>
      {blocked && <div className="ho-alert" role="alert">
        <Icon name="stop" size={24} />
        <div>
          <strong>{prompt[difference]![0]} mismatch · Do not sign.</strong>
          <p>Wallet shows <Identifier value={prompt[difference]![1]} />. Expected <Identifier value={expected[difference]![1]} />.</p>
        </div>
      </div>}
      {option === "A" && (
        <div className="ho-columns">
          <section className="ho-stack">
            <h2>What your wallet will show</h2>
            <Ledger rows={displayRows(prompt)} />
          </section>
          <section className="ho-stack">
            <h2>HPM plan details</h2>
            <Ledger rows={displayRows(expected)} />
            <Binding />
          </section>
        </div>
      )}
      {option === "B" && (
        <div className="ho-stack">
          <div className="ho-between">
            <h2>What your wallet will show</h2>
            <span className="ho-note">{checked.length} of {prompt.length} checked</span>
          </div>
          <div>
            {prompt.map(([label, value], i) => (
              <label key={label} className="ho-check" data-mismatch={i === difference}>
                <input type="checkbox" checked={checked.includes(label)} disabled={blocked}
                  onChange={event => setChecked(event.target.checked ? [...checked, label] : checked.filter(k => k !== label))} />
                <span>{label}{i === difference && " · Mismatch"}</span>{promptValue([label, value])}
              </label>
            ))}
          </div>
          <details>
            <summary>HPM plan details</summary>
            <Ledger rows={displayRows(expected)} /><Binding />
          </details>
        </div>
      )}
      {option === "C" && (
        <>
          <section className="ho-review" aria-label="Review fields">
            <div className="ho-between">
              <h2>Compare wallet and plan</h2>
              <span className="ho-note" aria-live="polite">{checked.length} of {prompt.length} reviewed</span>
            </div>
            {prompt.map(([label, value], i) => (
              <div className="ho-field-row" key={label} data-active={index === i} data-mismatch={i === difference}>
                <button type="button" disabled={blocked && i !== difference}
                  aria-pressed={index === i} onClick={() => setStep(i)}>
                  {checked.includes(label) && <><Icon name="check" size={16} /><span className="sr-only">Reviewed </span></>}
                  {label}
                </button>
                <dl className="ho-pair">
                  <dt>Wallet</dt><dd>{promptValue([label, value])}</dd>
                  <dt>HPM</dt><dd>{promptValue(expected[i]!)}</dd>
                </dl>
              </div>
            ))}
          </section>
          <details>
            <summary>HPM plan details</summary>
            <PlanIdentifiers />
          </details>
        </>
      )}
      <div className="ho-actions">
        <button type="button" ref={action} onClick={() => setDecision("rejected")}>Reject prompt</button>
        <button type="button" className="ho-primary" disabled={blocked || needsChecks} onClick={() => {
          if (blocked || needsChecks) return;
          if (reviewingField) {
            const reviewed = checked.includes(summary[0]) ? checked : [...checked, summary[0]];
            const next = prompt.findIndex(([name]) => !reviewed.includes(name));
            setChecked(reviewed);
            if (next >= 0) setStep(next);
          } else setDecision("compared");
        }}>
          {reviewingField ? `${summary[0]} matches` : "Continue review"} <Icon name="arrow" />
        </button>
      </div>
    </>
  );
}

export function WalletVerification({ option }: Candidate) {
  const [kind, setKind] = useState<Kind>("Safe");
  const [changed, setChanged] = useState(false);
  return (
    <Desk section="Wallet verification" width={option === "A" ? "wide" : "medium"}
      context={option === "C" && <span className="ho-context">{kind} · Base {firstTx.chain_id}</span>}>
      <article className="ho-paper ho-stack ho-wallet" data-option={option}>
        <h1 className="studio-type-page">Check wallet prompt</h1>
        <p className="ho-note">{option === "B" ? "Tick each field after comparing it with your wallet." : "Compare each field with your external wallet."} Reject any difference.</p>
        {kind === "Passkey" && <p className="ho-note">Studio example with a synthetic challenge.</p>}
        <div className="ho-between">
          <div className="ho-options" role="group" aria-label="Wallet type">
            {Object.values(fullPrompts).map(({ wallet_kind }) =>
              <button type="button" key={wallet_kind} aria-pressed={wallet_kind === kind}
                onClick={() => setKind(wallet_kind)}>{wallet_kind}</button>)}
          </div>
          <label className="ho-inline"><input type="checkbox" checked={changed}
            onChange={event => setChanged(event.target.checked)} />Show mismatched prompt</label>
        </div>
        <Comparison key={kind + String(changed)} kind={kind} option={option} changed={changed} />
      </article>
    </Desk>
  );
}
