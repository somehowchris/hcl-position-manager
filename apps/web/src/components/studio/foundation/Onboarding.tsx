import { useId, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Specimen } from "./shared";
import { Landscape } from "./BrandArt";
import "./entry.css";

const paths = [
  ["Demo portfolio", "Explore recorded values. Export stays locked."],
  ["Watch only", "Inspect a public address without connecting a wallet."],
  ["Local node", "Check for a local eRPC gateway."],
  ["Companion pairing", "Unavailable in this browser preview."],
] as const;

function Entry({ index, sample }: { index: number } & Pick<Specimen, "sample">) {
  const [result, setResult] = useState("");
  const id = useId();
  if (index === 0) return (
    <div className="fd-stack">
      <div className="fd-split"><Lock /><Block sample={sample} /></div>
      <Ledger sample={sample} />
    </div>
  );
  return (
    <div className="fd-copy">
      {index === 1 && (
        <form className="fd-copy" onSubmit={(event) => {
          event.preventDefault();
          setResult("Address format accepted. Connect a gateway to load read-only positions.");
        }}>
          <label className="fd-copy studio-type-control">
            Public EVM address
            <input required type="text" pattern="0x[a-fA-F0-9]{40}" maxLength={42} autoComplete="off" spellCheck={false}
              aria-describedby={id} onChange={() => setResult("")} />
          </label>
          <p className="fd-muted" id={id}>Use 0x and 40 hexadecimal characters. Checked locally.</p>
          <Action type="submit">Check address</Action>
        </form>
      )}
      {index === 2 && (
        <Action kind="secondary" onClick={() => setResult(sample.gateway)}>Check local gateway <Icon name="search" /></Action>
      )}
      <p role="status">{result}</p>
    </div>
  );
}

export function Onboarding({ option, sample }: Specimen) {
  const [step, setStep] = useState(0);
  const [path, setPath] = useState<number | null>(null);
  const id = useId();
  const intro = option === "A";
  const demo = option === "C";
  const choices = (
    <div className="fd-paths">
      {paths.map(([name, description], index) => !(demo && index === 0) && (
        <div key={name} className="fd-path">
          <button type="button" disabled={index === 3} aria-expanded={intro ? undefined : path === index}
            aria-controls={intro ? undefined : id + index} onClick={() => {
              setPath(path === index && !intro ? null : index);
              if (intro) setStep(2);
            }}>
            <span className="studio-type-code" aria-hidden="true">0{demo ? index : index + 1}</span>
            <span className="fd-copy">
              <strong className="studio-type-title">{name}</strong>
              <span className="fd-muted">{description}</span>
            </span>
            {index < 3 && <Icon name={intro ? "arrow" : "down"} />}
          </button>
          {!intro && (
            <div id={id + index} hidden={path !== index}>
              {path === index && <Entry key={index} index={index} sample={sample} />}
            </div>
          )}
        </div>
      ))}
    </div>
  );
  return (
    <Paper context="Welcome" tools={<Lock>Read only</Lock>}>
      <div className="fd-entry" data-option={option}>
        {intro && (
          <>
            <div className="studio-field">
              <div className="fd-frame fd-narrow fd-stack">
                <div className="fd-split">
                  <span className="studio-type-code">0{step + 1} / 03</span>
                  {step > 0 && <Action kind="quiet" onClick={() => setStep(step - 1)}>Back</Action>}
                </div>
                <h1 className="studio-type-verdict" aria-live="polite">
                  {step === 0 ? <>See what you<br />can <em className="studio-type-editorial">realize.</em></> :
                    step === 1 ? "Choose a starting point" : paths[path ?? 0]?.[0]}
                </h1>
                {step === 0 && (
                  <>
                    <p className="fd-muted studio-type-prose">Compare the value on your statement with the amount you could receive after costs.</p>
                    <div><Action onClick={() => setStep(1)}>Get started <Icon name="arrow" /></Action></div>
                  </>
                )}
              </div>
              {step === 0 && <Landscape option="A" />}
            </div>
            {step > 0 && (
              <div className="fd-frame fd-narrow">
                {step === 1 ? choices : <Entry index={path ?? 0} sample={sample} />}
              </div>
            )}
          </>
        )}
        {option === "B" && (
          <div className="fd-frame fd-narrow fd-stack">
            <h1 className="studio-type-page">Open a portfolio</h1>
            {choices}
          </div>
        )}
        {demo && (
          <>
            <div className="studio-field fd-split fd-demo"><Lock />Recorded portfolio · No live connection</div>
            <div className="fd-frame fd-setup">
              <div className="fd-stack">
                <h1 className="studio-type-page">Demo portfolio</h1>
                <Block sample={sample} />
                <Ledger sample={sample} />
              </div>
              <aside className="fd-copy"><h2 className="studio-type-section">Set up your workspace</h2>{choices}</aside>
            </div>
          </>
        )}
        <footer className="fd-frame fd-muted studio-type-label">You keep control of your wallet. HPM never holds signing keys.</footer>
      </div>
    </Paper>
  );
}
