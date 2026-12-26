import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { ExportControls, Pin, useReview, type Lock } from "./Review";

type Notice = { title: string; reason: string; recovery: string; action: string; tone: string; glyph: StatusGlyphState };
export const notices: Record<Exclude<Lock, "Hazard">, Notice> = {
  Expired: {
    title: "Expired — Do not sign.", reason: "The previous preview no longer applies to this Solo exit.",
    recovery: "Dismiss any open wallet prompt. Simulate the Solo exit again.", action: "Review expiry steps", tone: "expired", glyph: "critical",
  },
  Offline: {
    title: "Offline", reason: "The local gateway cannot verify this block.",
    recovery: "Reconnect to your local gateway and refresh the block before simulating again.", action: "Reconnect guide", tone: "neutral", glyph: "skipped",
  },
  Demo: {
    title: "Demo locked", reason: "These sample positions are read-only.",
    recovery: "Leave demo mode and run a new simulation with your own local node.", action: "Review setup", tone: "neutral", glyph: "simulated",
  },
  Preview: {
    title: "Preview only", reason: "An offline simulation cannot authorize an export.",
    recovery: "Connect to a live fork and simulate the plan again.", action: "Review requirements", tone: "neutral", glyph: "awaiting-approval",
  },
  MissingCertificate: {
    title: "Missing certificate", reason: "No certificate is available.",
    recovery: "Run a fresh simulation. Check that the result contains a certificate and approval digest.", action: "Review requirements", tone: "neutral", glyph: "incomplete",
  },
  StaleBlockPin: {
    title: "Stale block pin", reason: "The block is 121 seconds old. The limit is 120 seconds.",
    recovery: "Reconnect and refresh the pinned block. Simulate again against the new block.", action: "Refresh guide", tone: "warn", glyph: "caution",
  },
  SimulationPending: {
    title: "Simulation in progress", reason: "The local fork is checking this plan.",
    recovery: "Wait for the simulation to finish and review its certificate.", action: "View pending checks", tone: "live", glyph: "live",
  },
  Reverted: {
    title: "Simulation reverted", reason: "The plan failed on the pinned block.",
    recovery: "Inspect the failed call in the trace. Repair it and run the simulation again.", action: "Review trace steps", tone: "error", glyph: "failed",
  },
  NotSignable: {
    title: "Plan is not signable", reason: "The simulation did not authorize this plan.",
    recovery: "Inspect the trace and obtain a signable certificate before exporting.", action: "Review requirements", tone: "neutral", glyph: "skipped",
  },
  Exit: {
    title: "Exit incomplete", reason: "No executable route for the Solo exit.",
    recovery: "Choose an executable route and simulate again.", action: "Review requirements", tone: "warn", glyph: "incomplete",
  },
  Identity: {
    title: "Review identity changed", reason: "The plan, execution or digest no longer matches the certificate.",
    recovery: "Discard previous previews. Simulate the current plan and check the new digest.", action: "Review identity checks", tone: "warn", glyph: "caution",
  },
  Guards: {
    title: "Guard checks blocked export", reason: "Required guard evidence failed or conflicts with the receipt.",
    recovery: "Inspect the affected call and repair the failed checks before simulating again.", action: "Review guard checks", tone: "error", glyph: "failed",
  },
};

export function LockedStates({ resimulate, rail = false }: { resimulate?: () => void; rail?: boolean }) {
  const { lock, option } = useReview();
  if (!lock || lock === "Hazard") return null;
  const item = notices[lock];
  return (
    <section className={"d-lock d-lock-" + option + " d-" + item.tone} data-lock={lock}>
      {option === "C" && <div className="d-between d-label"><span>Read-only receipt</span><Pin /></div>}
      <div className="d-lock-lead">
        <h2 tabIndex={-1} className="d-row studio-type-section"><StatusGlyph state={item.glyph} size={20} decorative />{item.title}</h2>
        <p>{item.reason}</p>
      </div>
      <div className="d-recovery">
        <p>{item.recovery}</p>
        {resimulate ? <button type="button" className="d-button d-primary" onClick={resimulate}>Resimulate</button> : <details>
          <summary>{item.action}</summary>
          <p>In Review, check the simulation result, block, execution ID and approval digest together.
            A previous export cannot establish readiness for this review.</p>
        </details>}
      </div>
      {!rail && !resimulate && <div className="d-lock-actions d-between">
        <strong>Export locked</strong>
        <ExportControls compact />
      </div>}
    </section>
  );
}
