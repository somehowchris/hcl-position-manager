import { useId, useState } from "react";
import { Action, Amount, Block, Icon, Ledger, Paper, type Specimen } from "./shared";
import "./print.css";

export function Typography({ option, sample }: Specimen) {
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  return (
    <Paper context="Review">
      <div className="fd-frame fd-type" data-option={option}>
        <div className="fd-stack">
          <h1 className="studio-type-verdict">
            Your plan is ready {option === "C" ? <em className="studio-type-editorial">for review.</em> : "for review."}
          </h1>
          <p className="studio-type-prose fd-muted">
            The Solo exit includes gas, slippage and protocol fees. Check the costs before you continue.
          </p>
        </div>
        <section className="fd-rule fd-stack">
          <div className="fd-split">
            <h2 className="studio-type-section">Solo exit</h2>
            <Block sample={sample} />
          </div>
          <Amount raw={sample.solo} large />
          <div>
            <Action kind="secondary" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded(!expanded)}>
              {expanded ? "Hide" : "Inspect"} costs <Icon name="down" />
            </Action>
          </div>
          <div id={id} hidden={!expanded}><Ledger sample={sample} costs /></div>
        </section>
      </div>
    </Paper>
  );
}
