/**
 * Pure Normative Verdict State Machine (SPEC-10 §6.1 / SPEC-11 F9, M3).
 *
 * First match wins. Eliminates contradictory Review Desk copy (never "Ready to sign... 2 cautions").
 */

import type { ValuationOutcomeKind } from "@/lib/format/amount";

export type SignTier = "disabled" | "tier1" | "tier2";

export type VerdictCode =
  | "critical_blocked"
  | "simulation_reverted"
  | "certificate_expired"
  | "simulating"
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

const DEFAULT_HIGH_VALUE_THRESHOLD = 100_000;

export function deriveVerdict(input: VerdictInput, nowUnixSecs: number): DerivedVerdict {
  const blockingAlerts = input.riskAlerts.filter((a) => a.blocks_approval);
  const warningAlerts = input.riskAlerts.filter(
    (a) => !a.blocks_approval && a.severity === "warning",
  );
  const blockingCount = blockingAlerts.length;
  const warningCount = warningAlerts.length;

  // Priority 1: Any risk_alerts[].blocks_approval === true
  if (blockingCount > 0) {
    return {
      code: "critical_blocked",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: true,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount,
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

  // Priority 5: Exit incomplete / locked / no executable route / unpriced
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

  // Priority 6: Warning alerts OR value >= high_value_threshold
  const threshold = input.highValueThresholdBase ?? DEFAULT_HIGH_VALUE_THRESHOLD;
  const isHighValue =
    typeof input.absoluteValueBase === "number" && input.absoluteValueBase >= threshold;

  if (warningCount > 0 || isHighValue) {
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

  // Priority 7: Clean (0 blockers, 0 warnings, valued exits, fresh cert)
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
