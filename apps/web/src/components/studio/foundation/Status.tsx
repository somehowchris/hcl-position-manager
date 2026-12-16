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

const tiers = [
  ["Blocking / Attention", ["critical", "failed", "caution"]],
  ["Active / Verified", ["live", "succeeded", "final-sealed"]],
  ["Neutral / Standby", ["queued", "simulated"]],
] as const;

export function Status({ option }: Specimen) {
  const { t, locale } = usePreferences();
  const [index, setIndex] = useState(1);
  const [running, setRunning] = useState(true);
  const execution = useGlowClaim(useId(), "live-node", option === "C" && running);
  function label(state: StatusGlyphState, key: MessageKey) {
    if (state === "live") return locale === "de-CH" ? "Demo läuft" : "Demo running";
    if (state === "awaiting-approval") return locale === "de-CH" ? "Pausiert" : "Paused";
    return t(key);
  }
  const examples = states.map((item) => !running && item[0] === "live"
    ? ["awaiting-approval", "slate", "status.awaitingApproval", "Resume the paused simulation to continue."] as const
    : item);
  const current = examples[index]!;
  const buttons = examples.map(([state, tone, key], i) => (
    <button key={states[i]![0]} type="button" aria-pressed={i === index} onClick={() => setIndex(i)}
      style={{ color: `var(--tone-${tone}-fg)` }}>
      <span className="fd-row studio-type-label" data-glow={state === "live" && execution.isGlowing}
        style={{
          borderColor: `var(--tone-${tone}-border)`,
          background: option === "B" ? `var(--tone-${tone}-bg)` : undefined,
        }}>
        <StatusGlyph state={state} decorative />{label(state, key)}
      </span>
    </button>
  ));
  return (
    <Paper context="Activity">
      <div className="fd-frame fd-narrow fd-stack fd-status" data-option={option}>
        <h1 className="studio-type-page">Simulation states</h1>
        <div className="fd-states" role="group" aria-label="Example states">
          {option === "A" ? tiers.map(([title, group]) => (
            <section key={title} className="fd-tier">
              <h2 className="studio-type-label fd-muted">{title}</h2>
              {group.map(name => buttons[states.findIndex(([state]) => state === name)])}
            </section>
          )) : buttons}
        </div>
        <div className="fd-copy" aria-live="polite">
          <h2 className="studio-type-section">{label(current[0], current[2])}</h2>
          <p>{current[3]}</p>
        </div>
        {option === "C" && (
          <div className="fd-split fd-rule">
            <span className="fd-row" role="status">
              <StatusGlyph state={running ? "simulated" : "awaiting-approval"} decorative />
              {running ? "Demo running" : "Demo paused"} · Recorded data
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
