import { useState } from "react";
import { firstTx, mismatchedPrompt, signingHandoff, walletVerification, type Candidate, type WalletVerificationView } from "./model";
import { Binding, Desk, Icon, Identifier, Ledger, Plan } from "./parts";
import { truncateAddress } from "@/lib/format/amount";

type Kind = WalletVerificationView["wallet_kind"];
type Field = readonly [string, string | number];

function fields(wallet: WalletVerificationView): Field[] {
  switch (wallet.wallet_kind) {
    case "Safe": return [
      ["safeTxHash", wallet.safe_tx_hash], ["Target", wallet.to_short],
      ["Nonce", wallet.nonce], ["Operation", wallet.operation_label],
    ];
    case "EOA": return [
      ["Target", wallet.to_short], ["Nonce", wallet.nonce], ["Value", wallet.value_display], ["Method", wallet.method_label],
    ];
    case "EIP-712": return [["Domain hash", wallet.domain_hash], ["Message hash", wallet.message_hash]];
    case "Passkey": return [["Relying party ID", wallet.rp_id], ["Challenge (abbreviated)", wallet.challenge_short]];
  }
}

function promptValue([label, value]: Field, ledger = false) {
  if (label === "Value") return <bdi dir="ltr" data-ui-number>{value}</bdi>;
  return ledger ? value : <Identifier value={value} />;
}

const altered: Record<Kind, WalletVerificationView> = {
  Safe: mismatchedPrompt.presented,
  EOA: { ...walletVerification.EOA, nonce: firstTx.nonce + 1 },
  "EIP-712": { ...walletVerification["EIP-712"], message_hash: "0x" + "c3".repeat(31) + "c8" },
  Passkey: { ...walletVerification.Passkey, rp_id: "studio-test.invalid" },
};

function Comparison({ option, kind, changed }: Candidate & { kind: Kind; changed: boolean }) {
  const expected = fields(walletVerification[kind]);
  const prompt = fields(changed ? altered[kind] : walletVerification[kind]);
  const difference = prompt.findIndex(([key, value], i) => key !== expected[i]?.[0] || value !== expected[i]?.[1]);
  const [checked, setChecked] = useState<string[]>([]);
  const [step, setStep] = useState(0);
  const [decision, setDecision] = useState<"review" | "rejected" | "compared">("review");
  const blocked = difference >= 0;
  const index = blocked ? difference : step;
  const last = index === prompt.length - 1;
  const needsChecks = option === "B" && checked.length !== prompt.length;
  const summary = prompt[index]!;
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
        <button type="button" onClick={() => { setDecision("review"); setStep(0); setChecked([]); }}>Reset review</button>
      </div>
    );
  }

  return (
    <>
      {blocked && <div className="ho-alert" role="alert">
        <Icon name="stop" size={24} />
        <div>
          <strong>{prompt[difference]![0]} mismatch · Do not sign.</strong>
          <p>Wallet shows <code>{prompt[difference]![1]}</code>. Expected <code>{expected[difference]![1]}</code>.</p>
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
          <div className="ho-identity studio-field ho-between">
            <span>{kind} · Base · Nonce {firstTx.nonce}</span>
            <code>Execution {truncateAddress(signingHandoff.execution_id)}</code>
          </div>
          <section className="ho-stack" aria-live="polite">
            <div className="ho-kicker">Field {index + 1} / {prompt.length}</div>
            <h2 className="studio-type-page">{summary[0]}</h2>
            <div className="ho-pair">
              <h3>What your wallet will show</h3>{promptValue(summary)}
              <h3>Expected by HPM</h3>{promptValue(expected[index]!)}
            </div>
          </section>
          <details><summary>HPM plan details</summary><Binding /></details>
        </>
      )}
      <div className="ho-actions">
        <button type="button" onClick={() => setDecision("rejected")}>Reject prompt</button>
        {option === "C" && !blocked && step > 0 &&
          <button type="button" onClick={() => setStep(step - 1)}>Previous field</button>}
        <button type="button" className="ho-primary" disabled={blocked || needsChecks} onClick={() => {
          if (blocked || needsChecks) return;
          if (option === "C" && !last) setStep(step + 1);
          else setDecision("compared");
        }}>
          {option === "C" && !last && !blocked ? "Next field" : "Continue review"} <Icon name="arrow" />
        </button>
      </div>
    </>
  );
}

export function WalletVerification({ option }: Candidate) {
  const [kind, setKind] = useState<Kind>("Safe");
  const [changed, setChanged] = useState(false);
  return (
    <Desk section="Wallet verification" width={option === "A" ? "wide" : "medium"}>
      <article className="ho-paper ho-stack">
        <h1 className="studio-type-page">Check the wallet prompt</h1>
        <p className="ho-note">{option === "B" ? "Tick each field after comparing it with your wallet." : "Compare each field with your external wallet."} Reject any difference.</p>
        <div className="ho-between">
          <div className="ho-options" role="group" aria-label="Wallet type">
            {Object.values(walletVerification).map(({ wallet_kind }) =>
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
