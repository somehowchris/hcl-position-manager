import { useLayoutEffect, useRef, useState } from "react";
import { deriveVerdict, type VerdictCode } from "@/lib/domain/deriveVerdict";
import type { Guard, Lock, Option, Review } from "@/components/studio/decision/Review";
import {
  createStudioSpies, signGates, STUDIO_NOW_MS, studioFixtures, walletVerification, webVerdicts,
} from "../shared/studioFixtures";

const { review, hazard } = studioFixtures;
const clean = review.tier_1_clean;
const caution = review.tier_2_caution;
const blocked = hazard.simulation;
const lifetime = signGates.Ready.remaining_secs;

export const scenarios = {
  clean: "Clean simulation", caution: "Plan caution", incomplete: "Exit incomplete", expired: "Expired",
  hazard: "Hazard", reverted: "Reverted", simulating: "Simulating", demo: "Demo locked",
  preview: "Preview only", notSignable: "Not signable", offline: "Offline", changed: "Changed execution",
  uncertified: "Uncertified exit", invalidDigest: "Invalid digest", missingPlan: "Missing plan", failed: "Failed guard", conflict: "Contradictory guard", denied: "Clipboard denied",
  Ready: "Native · Ready", BlockedByHazard: "Native · Hazard", Expired: "Native · Expired",
  MissingCertificate: "Missing certificate", StaleBlockPin: "Stale block pin", SimulationPending: "Simulation pending",
  nominal: "21 seconds", warning: "20 seconds", final: "1 second", race: "Expires in 500 ms",
};
export type Scenario = keyof typeof scenarios;
export type Family = "Verdict" | "Caution" | "Hazard" | "LockedStates" | "SignRail" | "CertificateLatch"
  | "HoldToArm" | "DigestConfirm" | "GuardEvidence";

const webLocks: Record<VerdictCode, Lock | null> = {
  ready_to_sign: null, cautions_or_high_value: null, exit_incomplete: "Exit", critical_blocked: "Hazard",
  simulation_reverted: "Reverted", certificate_expired: "Expired", simulating: "SimulationPending",
  preview_only: "Preview", not_signable: "NotSignable",
};

// The fixture exposes the floor only in the revert string. Keep its integer
// base units through the comparison and preserve the original for inspection.
function outputFloor(reason: string) {
  const [, expected, actual] = /expected>=(\d+), actual=(\d+)/.exec(reason) ?? [];
  if (!expected || !actual || BigInt(actual) >= BigInt(expected)) return;
  return { expected, actual, shortfall: String(BigInt(expected) - BigInt(actual)) };
}

function evidence(scenario: Scenario, reviewSource: typeof clean | typeof caution | typeof blocked): Guard[] {
  const hazardVisible = reviewSource === blocked;
  // Fixture 06 has a true on-chain flag AND a reverting receipt. Also exercise
  // that contradiction independently of the blocking risk alerts.
  const conflict = scenario === "conflict" || hazardVisible;
  const source = conflict || scenario === "failed" ? blocked : reviewSource;
  const pin = source.guard_pin_receipts[0];
  if (!pin) return [];
  const verified = scenario !== "failed" && source.guard_verified_onchain;
  const enforced = pin.status === "enforced_verified";
  const call = "Call " + pin.mandatory_guard_call_index;
  return [
    { label: "On-chain receipt", operation: call, detail: verified && !enforced ?
      "The on-chain flag says verified, but the guard reverted." :
      verified ? "The receipt confirms enforcement." : "The guard reverted. Enforcement failed.",
      evidence: pin.status + " · " + pin.guard_address, result: verified !== enforced ? "Conflict" : enforced ? "Passed" : "Failed" },
    { label: "Pinned code", operation: call, detail: pin.codehash_pin_count + " contract hashes pinned.",
      result: pin.codehash_pin_count > 0 && !hazardVisible ? "Passed" : "Failed",
      evidence: hazardVisible ? "Untrusted DELEGATECALL" : pin.checks_digest },
    { label: "Minimum output", operation: call, detail: pin.min_output_check_count + " minimum output checks recorded.",
      floor: enforced ? undefined : outputFloor(blocked.report.revert_reason.reason),
      evidence: enforced ? pin.checks_digest : blocked.report.revert_reason.reason, result: !enforced ? "Failed" : pin.min_output_check_count > 0 ? "Passed" : "Unchecked" },
    { label: "Position health", operation: call, detail: pin.health_check_count ? "Position health checked." : "No health check was recorded.",
      evidence: pin.checks_digest, result: pin.health_check_count > 0 ? "Passed" : "Unchecked" },
  ];
}

function fixture(scenario: Scenario, family: Family) {
  const native = Object.hasOwn(signGates, scenario) ? signGates[scenario as keyof typeof signGates] : null;
  const web = Object.hasOwn(webVerdicts, scenario) ? webVerdicts[scenario as keyof typeof webVerdicts] :
    family === "DigestConfirm" || family === "Caution" ? webVerdicts.caution : webVerdicts.clean;
  const hazardVisible = native?.state === "BlockedByHazard" || web.isHazardSlab;
  const source = hazardVisible ? blocked : web === webVerdicts.caution ? caution : clean;
  const execution = scenario === "changed" ? (source === clean ? caution : clean).execution_id : source.execution_id;
  const plan = scenario === "missingPlan" ? "" : source.plan_id;
  const guards = evidence(scenario, source);
  const certificate = scenario === "uncertified" ? null : source.certificate;
  const digest = scenario === "invalidDigest" ? source.approval_digest.slice(2) : source.approval_digest;
  const hash = /^0x[0-9a-f]{64}$/i;
  const binding = hash.test(plan) && plan === source.report.plan_id && hash.test(execution) &&
    execution === certificate?.execution_id && certificate.block_ref.hash === source.report.block_ref.hash &&
    hash.test(digest) && digest === certificate.approval_digest && digest === source.report.approval_digest &&
    digest.slice(-6) === source.approval_digest_suffix &&
    (native?.state !== "Ready" || (execution === native.execution_id && digest === native.approval_digest));
  let deadline = web.input.certificateExpiresAtUnixSecs === null ? null : web.input.certificateExpiresAtUnixSecs * 1000;
  if (native) deadline = native.state === "Ready" ? native.expires_at_unix_ms :
    native.state === "Expired" ? native.expired_at_unix_ms : null;
  if (!certificate || scenario === "offline" || scenario === "demo" || scenario === "preview") deadline = null;
  const offsets: Partial<Record<Scenario, number>> = { nominal: 21000, warning: 20000, final: 1000, race: 500 };
  const offset = offsets[scenario];
  if (offset !== undefined) deadline = STUDIO_NOW_MS + offset;

  const verdict = deriveVerdict(web.input, STUDIO_NOW_MS / 1000);
  // deriveVerdict permits a Tier 2 review of an incomplete exit. The studio
  // may compare that suffix, but every export intent requires a valued route.
  const valuation = source.dual_valuation;
  const valued = web.input.unwindOutcome === "valued" && web.input.markOutcome === "valued" &&
    valuation.completeness === "complete" && valuation.unwind_outcome === "valued" &&
    valuation.mark_outcome === "valued" && /^\d+$/.test(valuation.swap_realizable_base);
  function blockingReason(): Lock | null {
    if (hazardVisible || source.report.risk_alerts.some((alert) => alert.blocks_approval)) return "Hazard";
    if (native && native.state !== "Ready") return native.state;
    if (scenario === "offline") return "Offline";
    if (scenario === "demo") return "Demo";
    const webLock = webLocks[verdict.code];
    if (webLock) return webLock;
    if (!certificate || deadline === null || !Number.isFinite(deadline)) return "MissingCertificate";
    if (!binding) return "Identity";
    if (!valued) return "Exit";
    if (!guards.length || guards.some((guard) => guard.result !== "Passed")) return "Guards";
    if (!source.report.success || !source.signable || !source.can_approve || !verdict.canSign ||
        source.simulation_mode !== "live_fork" || web.input.simulationMode !== "live_fork") return "NotSignable";
    return null;
  }
  const lock = blockingReason();
  return { native, verdict, source, execution, plan, digest, guards, deadline, lock };
}

// The session is mounted under the fixture revision key. No request, payload
// or confirmation can survive a change to plan, execution, digest or deadline.
export function useSession(family: Family, option: Option, scenario: Scenario, sealGap: number) {
  const [base] = useState(() => fixture(scenario, family));
  const { deadline, verdict, source, native } = base;
  const [started] = useState(Date.now);
  const [spies] = useState(createStudioSpies);
  const [now, setNow] = useState(STUDIO_NOW_MS);
  const [suffix, edit] = useState("");
  const armCount = useRef(0);
  const [armed, setArmed] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [feedback, setFeedback] = useState("");
  const timer = useRef<number | undefined>(undefined);
  const current = useRef({ active: false, open: false, armable: false });
  const seconds = deadline === null ? null : Math.max(0, Math.ceil((deadline - now) / 1000));
  const lock = seconds === 0 ? "Expired" : base.lock;
  const needsDigest = verdict.requiresDigestSuffix || source.confirmation_tier === "tier_2_caution_digest";
  const canCompare = !lock || lock === "Exit";
  const matched = canCompare && /^[0-9a-f]{6}$/i.test(suffix) && suffix.toLowerCase() === base.digest.slice(-6);
  const cleared = !lock && seconds !== null && seconds > 0 && (!needsDigest || matched);
  const eligible = cleared && (family !== "HoldToArm" || armed);
  const receipt = eligible && Boolean(feedback);

  useLayoutEffect(() => {
    if (deadline === null || deadline <= STUDIO_NOW_MS) return;
    let tick: number;
    function update() {
      window.clearTimeout(tick);
      const time = STUDIO_NOW_MS + Date.now() - started;
      setNow((previous) => Math.max(previous, time));
      const left = deadline! - time;
      if (left > 0) tick = window.setTimeout(update, left % 1000 || 1000);
    }
    update();
    document.addEventListener("visibilitychange", update);
    return () => {
      window.clearTimeout(tick);
      document.removeEventListener("visibilitychange", update);
    };
  }, [deadline, started]);

  useLayoutEffect(() => {
    current.current = { active: true, open: eligible, armable: cleared && !armed };
    return () => { current.current.active = false; };
  }, [eligible, armed, cleared]);
  useLayoutEffect(() => {
    if (!eligible) {
      window.clearTimeout(timer.current);
      timer.current = undefined;
      setFeedback("");
      setVerifying(false);
    }
    return () => window.clearTimeout(timer.current);
  }, [eligible]);

  function live() {
    if (!current.current.active || deadline === null) return false;
    const time = STUDIO_NOW_MS + Date.now() - started;
    if (time < deadline) return true;
    setNow(time);
    return false;
  }
  function arm() {
    if (!live() || !current.current.armable) return;
    current.current.armable = false;
    armCount.current++;
    setArmed(true);
  }
  function setSuffix(value: string) {
    window.clearTimeout(timer.current);
    timer.current = undefined;
    setVerifying(false);
    setFeedback("");
    edit(value);
  }
  function intent(action: "export" | "copy" | "download") {
    if (!live() || !current.current.open || timer.current !== undefined) return;
    setVerifying(true);
    timer.current = window.setTimeout(async () => {
      timer.current = undefined;
      if (!live() || !current.current.open) return;
      setVerifying(false);
      if (action === "copy") {
        try {
          if (scenario === "denied") await spies.clipboardDenied();
          else await spies.copy();
          setFeedback("Copy simulated. Clipboard unchanged.");
        } catch {
          setFeedback("Clipboard denied. Select this inert marker manually · STUDIO PREVIEW");
        }
      } else {
        spies.export();
        setFeedback(action === "download" ? "Download simulated. No file created." : "Unsigned preview verified. Nothing sent.");
      }
    }, 300);
  }

  const advisory = source === caution;
  const model: Review = {
    option, lock, plan: base.plan, execution: base.execution, digest: base.digest,
    block: source.report.block_ref.number, walletHash: walletVerification.Safe.safe_tx_hash,
    guards: base.guards, valuation: source.dual_valuation, incomplete: lock === "Exit",
    advisory, warningCount: verdict.warningCount, spread: caution.dual_valuation.inefficiency_gap_bps, threshold: caution.report.risk_alerts[0]!.details.threshold_bps,
    hazard: { spender: blocked.report.approval_deltas[0]!.spender, reason: blocked.report.revert_reason.reason,
      diagnostic: hazard.problem.code, loss: blocked.dual_valuation.inefficiency_gap_base, bps: blocked.dual_valuation.inefficiency_gap_bps },
    seconds, deadline, lifetime, sealGap, suffix: canCompare ? suffix : "", matched, setSuffix, needsDigest,
    armed: !lock && armed, arm, eligible, verifying: eligible && verifying, receipt, feedback, intent,
  };
  return { model, armCount: armCount.current, calls: spies.calls, webCode: native ? undefined : seconds === 0 ? "certificate_expired" : verdict.code,
    nativeCode: native ? seconds === 0 ? "Expired" : native.state : undefined };
}
