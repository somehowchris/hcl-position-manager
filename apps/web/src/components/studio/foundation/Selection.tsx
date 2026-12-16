import { useId, useState } from "react";
import { Amount, Block, Ledger, Paper, type Specimen } from "./shared";
import "./controls.css";

const views = ["Exit", "Costs", "Evidence"];

export function Selection({ option, sample }: Specimen) {
  const id = useId();
  const [selected, select] = useState(0);
  const [solo, setSolo] = useState(true);
  return (
    <Paper context="Review">
      <div className="fd-frame fd-narrow fd-stack fd-selection" data-option={option}>
        <h1 className="studio-type-page">Plan evidence</h1>
        <div className="fd-split fd-bar">
          <div className="fd-copy">
            <span className="studio-type-control" id={id + "-view"}>Evidence view</span>
            <div role="tablist" aria-labelledby={id + "-view"}>
              {views.map((label, i) => (
                <button key={label} role="tab" id={`${id}-tab${i}`} aria-selected={selected === i}
                  aria-controls={`${id}-view${i}`} tabIndex={selected === i ? 0 : -1}
                  onClick={() => select(i)} onKeyDown={(event) => {
                    const next = new Map([
                      ["ArrowRight", (i + 1) % views.length], ["ArrowLeft", (i + views.length - 1) % views.length],
                      ["Home", 0], ["End", views.length - 1],
                    ]).get(event.key);
                    if (next === undefined) return;
                    event.preventDefault();
                    select(next);
                    document.getElementById(`${id}-tab${next}`)?.focus();
                  }}>
                  {option === "C" && <span className="studio-type-hash" aria-hidden="true">0{i + 1}</span>}
                  {label}
                </button>
              ))}
            </div>
          </div>
          <fieldset className="fd-copy">
            <legend className="studio-type-control">Exit basis</legend>
            <div className="fd-basis">
              {["Solo", "Joint"].map((name, i) => (
                <label key={name}>
                  <input type="radio" name={id} value={name} checked={solo === (i === 0)} onChange={() => setSolo(i === 0)} />
                  {name}{i === 1 && <span className="studio-type-label">Estimate</span>}
                </label>
              ))}
            </div>
          </fieldset>
        </div>
        {views.map((label, i) => (
          <div key={label} role="tabpanel" hidden={selected !== i} tabIndex={0} id={`${id}-view${i}`} aria-labelledby={`${id}-tab${i}`}>
            {i === 0 && (
              <div className="fd-copy">
                <h2 className="studio-type-section">{solo ? "Solo exit" : "Joint exit estimate"}</h2>
                <Amount raw={solo ? sample.solo : sample.joint} large />
              </div>
            )}
            {i === 1 && (solo ? <Ledger sample={sample} costs /> : <p>Only the Solo exit has itemized costs in this snapshot.</p>)}
            {i === 2 && <Block sample={sample} />}
          </div>
        ))}
        <p className="fd-rule fd-muted">The simulation covers the Solo exit. Joint is an estimate for comparison.</p>
      </div>
    </Paper>
  );
}
