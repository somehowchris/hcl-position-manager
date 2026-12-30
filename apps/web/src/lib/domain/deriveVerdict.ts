/**
 * Pure Normative Verdict State Machine (SPEC-10 §6.1 / SPEC-11 F9, M3 / Astra P1-3).
 *
 * First match wins. Eliminates contradictory Review Desk copy — the hero headline NEVER says
 * "Ready to export" when the export gate is locked, preview-only (offline_witness / demo),
 * or awaiting Tier-2 confirmation.
 */

import type { ValuationOutcomeKind } from "@/lib/format/amount";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";

export type SignTier = "disabled" | "tier1" | "tier2";

export type VerdictCode =
  | "critical_blocked"
  | "simulation_reverted"
  | "certificate_expired"
  | "simulating"
  | "preview_only"
  | "not_signable"
  | "exit_incomplete"
  | "cautions_or_high_value"
  | "ready_to_sign";

export interface VerdictAlertInput {
  readonly severity: "info" | "warning" | "critical";
  readonly blocks_approval: boolean;
  readonly summary: string;
}

export interface VerdictInput {
  readonly isSimulating?: boolean;
  readonly simulatingStage?: string;
  readonly success: boolean;
  readonly signable?: boolean;
  readonly isPreviewOnly?: boolean;
  readonly simulationMode?: string;
  readonly confirmationTier?: "tier_1_clean" | "tier_2_caution_digest" | "blocked_hazard" | null;
  readonly riskAlerts: readonly VerdictAlertInput[];
  readonly unwindOutcome: ValuationOutcomeKind;
  readonly markOutcome: ValuationOutcomeKind;
  readonly certificateExpiresAtUnixSecs: number | null;
  readonly absoluteValueBase?: number;
  readonly highValueThresholdBase?: number;
}

export interface DerivedVerdict {
  readonly code: VerdictCode;
  readonly signTier: SignTier;
  readonly canSign: boolean;
  readonly isHazardSlab: boolean;
  readonly isArmedGlow: boolean;
  readonly requiresDigestSuffix: boolean;
  readonly warningCount: number;
  readonly blockingCount: number;
  readonly primaryActionId:
    | "remove_step"
    | "inspect_trace"
    | "resimulate"
    | "none"
    | "review_exits"
    | "review_cautions"
    | "sign_execute";
}

function isOfflineWitnessMode(simulationMode: string | undefined): boolean {
  if (!simulationMode || simulationMode.length < 7) return false;
  if (
    simulationMode === "live_fork" ||
    simulationMode === "revm_fork" ||
    simulationMode === "fork"
  ) {
    return false;
  }
  if (
    simulationMode === "offline_witness" ||
    simulationMode === "offline_sandbox" ||
    simulationMode === "offline"
  ) {
    return true;
  }
  const lower = simulationMode.toLowerCase();
  return lower.includes("offline") && !lower.includes("fork");
}

export function deriveVerdict(input: VerdictInput, nowUnixSecs: number): DerivedVerdict {
  const alerts = input.riskAlerts;
  let blockingCount = 0;
  let warningCount = 0;
  for (let i = 0; i < alerts.length; i += 1) {
    const alert = alerts[i]!;
    if (alert.blocks_approval) {
      blockingCount += 1;
    } else if (alert.severity === "warning") {
      warningCount += 1;
    }
  }

  // Priority 1: Any risk_alerts[].blocks_approval === true or backend blocked_hazard
  if (blockingCount > 0 || input.confirmationTier === "blocked_hazard") {
    return {
      code: "critical_blocked",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: true,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount: blockingCount > 0 ? blockingCount : 1,
      primaryActionId: "remove_step",
    };
  }

  // Priority 2: Simulation reverted
  if (!input.success && !input.isSimulating) {
    return {
      code: "simulation_reverted",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
      primaryActionId: "inspect_trace",
    };
  }

  // Priority 3: Certificate expired
  if (
    !input.isSimulating &&
    input.certificateExpiresAtUnixSecs !== null &&
    nowUnixSecs >= input.certificateExpiresAtUnixSecs
  ) {
    return {
      code: "certificate_expired",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
      primaryActionId: "resimulate",
    };
  }

  // Priority 4: Simulating in progress
  if (input.isSimulating) {
    return {
      code: "simulating",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
      primaryActionId: "none",
    };
  }

  // Priority 5: Preview-only (demo mode or offline_witness / offline sandbox)
  if (input.isPreviewOnly || isOfflineWitnessMode(input.simulationMode)) {
    return {
      code: "preview_only",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
      primaryActionId: "resimulate",
    };
  }

  // Priority 6: Backend explicitly marked plan non-signable
  if (input.signable === false) {
    return {
      code: "not_signable",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
      primaryActionId: "inspect_trace",
    };
  }

  // Priority 7: Exit incomplete / locked / no executable route / unpriced
  if (
    input.unwindOutcome === "locked" ||
    input.unwindOutcome === "no_executable_route" ||
    input.unwindOutcome === "incomplete" ||
    input.unwindOutcome === "unpriced" ||
    input.markOutcome === "unpriced"
  ) {
    return {
      code: "exit_incomplete",
      signTier: "tier2",
      canSign: true,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: true,
      warningCount,
      blockingCount,
      primaryActionId: "review_exits",
    };
  }

  // Priority 8: Warning alerts, backend Tier-2 confirmation, OR value >= high_value_threshold
  const threshold = input.highValueThresholdBase ?? RISK_THRESHOLDS.highValueBase;
  const isHighValue =
    typeof input.absoluteValueBase === "number" && input.absoluteValueBase >= threshold;
  const requiresTier2 = input.confirmationTier === "tier_2_caution_digest";

  if (warningCount > 0 || isHighValue || requiresTier2) {
    return {
      code: "cautions_or_high_value",
      signTier: "tier2",
      canSign: true,
      isHazardSlab: false,
      isArmedGlow: false,
      requiresDigestSuffix: true,
      warningCount,
      blockingCount,
      primaryActionId: "review_cautions",
    };
  }

  // Priority 9: Clean (0 blockers, 0 warnings, valued exits, signable live fork, fresh cert)
  return {
    code: "ready_to_sign",
    signTier: "tier1",
    canSign: true,
    isHazardSlab: false,
    isArmedGlow: true,
    requiresDigestSuffix: false,
    warningCount: 0,
    blockingCount: 0,
    primaryActionId: "sign_execute",
  };
}
