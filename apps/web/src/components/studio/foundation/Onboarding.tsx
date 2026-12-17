import { useId, useLayoutEffect, useRef, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Specimen } from "./shared";
import { Landscape } from "./BrandArt";
import { Navigation } from "./Navigation";
import "./entry.css";

const paths = [
  ["Demo portfolio", "Explore a recorded strategy in Score. Export stays locked."],
  ["Watch only", "Check a public address without connecting a wallet."],
  ["Local node", "Use eRPC, a local gateway that reads data from your blockchain node."],
] as const;

function Entry({ index, sample, openDemo, local }: Pick<Specimen, "sample"> & {
  index: number;
  openDemo: () => void;
  local: () => void;
}) {
  const [result, setResult] = useState("");
  const id = useId();
  if (index === 0) return (
    <div className="fd-stack fd-demo-entry">
      <div className="fd-split"><Lock /><Block sample={sample} /></div>
      <Ledger sample={sample} />
      <div className="fd-split">
        <strong>Demo strategy · Solo exit</strong>
        <Action onClick={openDemo}>Open demo in Score <Icon name="arrow" /></Action>
      </div>
    </div>
  );
  return (
    <div className="fd-copy">
      {index === 1 && (
        <form className="fd-copy" onSubmit={(event) => {
          event.preventDefault();
          setResult("Address format accepted. Use a local node to read positions.");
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
        <>
          <p>eRPC reads blockchain data through your local node. This demo shows a recorded gateway check.</p>
          <Action kind="secondary" onClick={() => setResult(sample.gateway)}>Check local gateway <Icon name="search" /></Action>
        </>
      )}
      <p role="status">{result}</p>
      {index === 1 && result && <Action kind="link" onClick={local}>Go to Local node <Icon name="arrow" /></Action>}
    </div>
  );
}

export function Onboarding({ option, sample }: Specimen) {
  const [step, setStep] = useState(0);
  const [path, setPath] = useState<number | null>(null);
  const [inScore, setInScore] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const localRow = useRef<HTMLButtonElement>(null);
  const returning = useRef(false);
  const started = useRef(false);
  const setup = useRef<HTMLDivElement>(null);
  const id = useId();
  const intro = option === "A";
  const demo = option === "C";
  // Preserve a visible keyboard destination whenever the current step unmounts.
  useLayoutEffect(() => {
    if (inScore) {
      returning.current = true;
    } else if (returning.current) {
      returning.current = false;
      setup.current?.querySelector<HTMLButtonElement>(".fd-demo-entry button")?.focus();
    } else if (started.current) {
      heading.current?.focus();
    }
  }, [step, path, inScore]);
  if (inScore) return <Navigation option={option} sample={sample} back={() => setInScore(false)} />;
  function entry(index: number) {
    return (
      <Entry key={index} index={index} sample={sample} openDemo={() => setInScore(true)} local={() => {
        setPath(2);
        localRow.current?.focus();
      }} />
    );
  }
  const choices = (
    <div className="fd-paths">
      {paths.map(([name, description], index) => !(demo && index === 0) && (
        <div key={name} className="fd-path">
          <button type="button" ref={index === 2 ? localRow : undefined}
            aria-expanded={intro ? undefined : path === index}
            aria-controls={intro ? undefined : id + index} onClick={() => {
              setPath(path === index && !intro ? null : index);
              if (intro) setStep(2);
            }}>
            <span className="studio-type-code" aria-hidden="true">0{demo ? index : index + 1}</span>
            <span className="fd-copy">
              <strong className="studio-type-title">{name}</strong>
              <span className="fd-muted">{description}</span>
            </span>
            <Icon name={intro ? "arrow" : "down"} />
          </button>
          {!intro && (
            <div id={id + index} hidden={path !== index}>
              {path === index && entry(index)}
            </div>
          )}
        </div>
      ))}
      <details>
        <summary className="studio-type-control">Companion pairing · Unavailable</summary>
        <p className="fd-muted">This browser preview cannot pair devices. Use the demo or a watch-only address.</p>
      </details>
    </div>
  );
  return (
    <Paper context="Welcome" tools={<Lock>Read only</Lock>}>
      <div className="fd-entry" data-option={option} ref={setup}>
        {intro && (
          <>
            <div className="studio-field">
              <div className="fd-frame fd-narrow fd-stack">
                <div className="fd-split">
                  <span className="studio-type-code">0{step + 1} / 03</span>
                  {step > 0 && <Action kind="quiet" onClick={() => setStep(step - 1)}>Back</Action>}
                </div>
                <h1 ref={heading} tabIndex={-1} className="studio-type-verdict">
                  {step === 0 ? <>See what you<br />can <em className="studio-type-editorial">realize.</em></> :
                    step === 1 ? "Choose a starting point" : paths[path ?? 0]?.[0]}
                </h1>
                {step === 0 && (
                  <>
                    <p className="fd-muted studio-type-prose">Compare the value on your statement with the amount you could receive after costs.</p>
                    <div><Action onClick={() => { started.current = true; setStep(1); }}>Get started <Icon name="arrow" /></Action></div>
                  </>
                )}
              </div>
              {step === 0 && <Landscape option="A" />}
            </div>
            {step > 0 && (
              <div className="fd-frame fd-narrow">
                {step === 1 ? choices : entry(path ?? 0)}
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
          <div className="fd-frame fd-setup">
            <div className="fd-stack">
              <h1 className="studio-type-page">Demo portfolio</h1>
              <p className="fd-muted">Recorded portfolio · No live connection</p>
              {entry(0)}
            </div>
            <aside className="fd-copy"><h2 className="studio-type-section">Set up your workspace</h2>{choices}</aside>
          </div>
        )}
        <footer className="fd-frame fd-muted studio-type-label">You keep control of your wallet. HPM never holds signing keys.</footer>
      </div>
    </Paper>
  );
}
