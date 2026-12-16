import { useId, useState } from "react";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import type { MessageKey } from "@/lib/i18n/messages";
import { Action, Paper, type Specimen } from "./shared";
import "./controls.css";

const states = [
  ["queued", "slate", "status.queued", "Waiting for a block."],
  ["live", "signal", "status.live", "The simulation is running."],
  ["simulated", "slate", "status.simulated", "The preview has no signing authority."],
  ["succeeded", "lagoon", "status.succeeded", "The simulation completed."],
  ["caution", "saffron", "status.caution", "Refresh the stale block pin."],
  ["failed", "ember", "status.failed", "Repair the strategy and try again."],
  ["critical", "garnet", "status.critical", "Do not sign. Inspect the blocking approval."],
  ["final-sealed", "lagoon", "status.finalSealed", "The receipt has been verified."],
] as const satisfies readonly [StatusGlyphState, string, MessageKey, string][];

export function Status({ option }: Specimen) {
  const { t } = usePreferences();
  const [index, setIndex] = useState(1);
  const [running, setRunning] = useState(true);
  const execution = useGlowClaim(useId(), "live-node", option === "C" && running);
  const observation = useGlowClaim(useId(), "now-marker", option === "C");
  const examples = states.map((item) => !running && item[0] === "live"
    ? ["awaiting-approval", "slate", "status.awaitingApproval", "Resume the paused simulation to continue."] as const
    : item);
  const current = examples[index]!;
  return (
    <Paper context="Activity">
      <div className="fd-frame fd-narrow fd-stack fd-status" data-option={option}>
        <h1 className="studio-type-page">Simulation states</h1>
        <div className="fd-states" role="group" aria-label="Example states">
          {examples.map(([state, tone, key], i) => (
            <button key={state} type="button" aria-pressed={i === index} onClick={() => setIndex(i)}>
              <span className="fd-row studio-type-label" data-glow={state === "live" && execution.isGlowing}
                style={{
                  color: `var(--tone-${tone}-fg)`,
                  borderColor: `var(--tone-${tone}-border)`,
                  background: option === "B" ? `var(--tone-${tone}-bg)` : undefined,
                }}>
                <StatusGlyph state={state} decorative />{state === "awaiting-approval" ? "Paused" : t(key)}
              </span>
            </button>
          ))}
        </div>
        <div className="fd-copy" aria-live="polite">
          <h2 className="studio-type-section">{current[0] === "awaiting-approval" ? "Paused" : t(current[2])}</h2>
          <p>{current[3]}</p>
        </div>
        {option === "C" && (
          <div className="fd-split fd-rule">
            <span className="fd-row" data-glow={observation.isGlowing}>
              <StatusGlyph state="live" decorative />Live observation
            </span>
            <Action kind="secondary" onClick={() => setRunning(!running)}>
              {running ? "Pause" : "Resume"} simulation
            </Action>
          </div>
        )}
      </div>
    </Paper>
  );
}
