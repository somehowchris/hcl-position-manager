import { useId, useState } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { Action, Block, Icon, Ledger, Paper, type Specimen } from "./shared";
import "./settings.css";

export function SnapshotPin({ option, sample }: Specimen) {
  const [scenario, setScenario] = useState("Recorded");
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  const stale = scenario === "Stale";
  const offline = scenario === "Offline";
  const observed = stale ? sample.block.timestamp + sample.staleAge : sample.observed;
  const age = observed - sample.block.timestamp;
  const indicator = (
    <span className="fd-row studio-type-label" data-pin={scenario}>
      <StatusGlyph state={offline ? "incomplete" : stale ? "caution" : "succeeded"} decorative />
      {offline ? "Offline · Age unknown" : stale ? `Stale · ${age}s old` : `Fresh at capture · ${age}s old`}
    </span>
  );
  return (
    <Paper context="Review">
      <div className="fd-frame fd-narrow fd-stack fd-snapshot" data-option={option}>
        <div className="fd-split">
          <h1 className="studio-type-page">Snapshot</h1>
          <label className="fd-row studio-type-label">
            Scenario
            <select value={scenario} onChange={(event) => setScenario(event.target.value)}>
              {["Recorded", "Stale", "Offline"].map((state) => <option key={state}>{state}</option>)}
            </select>
          </label>
        </div>
        <div className="fd-copy" aria-live="polite">
          {option === "C" ? (
            <>
              <Action kind="secondary" className="fd-pin" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded(!expanded)}>
                <Block sample={sample} />{indicator}<Icon name="down" />
              </Action>
              <div id={id} hidden={!expanded}>
                <dl className="fd-copy fd-pin-details">
                  <dt>Block hash · Chain ID {sample.block.chain_id}</dt>
                  <dd className="studio-type-code">{sample.block.hash}</dd>
                  <dt>{offline ? "Last recorded observation" : "Observed"}</dt>
                  <dd className="studio-type-code">{formatUtcTimestamp(observed)}</dd>
                  <dt>Maximum block age</dt><dd>{sample.maxAge}s</dd>
                </dl>
              </div>
            </>
          ) : (
            <div className="fd-row fd-pin"><Block sample={sample} />{indicator}</div>
          )}
          <p className="fd-muted">
            {offline ? "Last known values only. Reconnect to refresh the pin." :
              stale ? "This pin exceeds the age limit. Refresh before review." : "Recorded example. No live connection."}
          </p>
        </div>
        <Ledger sample={sample} />
      </div>
    </Paper>
  );
}
