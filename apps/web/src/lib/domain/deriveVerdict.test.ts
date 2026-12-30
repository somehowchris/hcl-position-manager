import assert from "node:assert/strict";
import test from "node:test";
import { RISK_THRESHOLDS } from "./riskThresholds";
import {
  deriveVerdict,
  type DerivedVerdict,
  type VerdictAlertInput,
  type VerdictInput,
} from "./deriveVerdict";

function refDeriveVerdict(input: VerdictInput, nowUnixSecs: number): DerivedVerdict {
  const blockingAlerts = input.riskAlerts.filter((a) => a.blocks_approval);
  const warningAlerts = input.riskAlerts.filter(
    (a) => !a.blocks_approval && a.severity === "warning",
  );
  const blockingCount = blockingAlerts.length;
  const warningCount = warningAlerts.length;

  if (blockingCount > 0 || input.confirmationTier === "blocked_hazard") {
    return {
      code: "critical_blocked",
      signTier: "disabled",
      canSign: false,
      isHazardSlab: true,
      isArmedGlow: false,
      requiresDigestSuffix: false,
      warningCount,
      blockingCount: Math.max(blockingCount, 1),
      primaryActionId: "remove_step",
    };
  }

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

  const simModeLower = (input.simulationMode ?? "").toLowerCase();
  const isOfflineWitness =
    simModeLower.includes("offline") && !simModeLower.includes("fork");
  if (input.isPreviewOnly || isOfflineWitness) {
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

function makeBaseInput(overrides: Partial<VerdictInput> = {}): VerdictInput {
  return {
    success: true,
    signable: true,
    isPreviewOnly: false,
    simulationMode: "live_fork",
    confirmationTier: "tier_1_clean",
    riskAlerts: [],
    unwindOutcome: "valued",
    markOutcome: "valued",
    certificateExpiresAtUnixSecs: 2_000,
    absoluteValueBase: 1_000,
    ...overrides,
  };
}

test("deriveVerdict matches reference across all 9 priority tiers and simulationMode edge cases", () => {
  const simModes: readonly (string | undefined)[] = [
    undefined,
    "",
    "fork",
    "live_fork",
    "revm_fork",
    "offline",
    "offline_witness",
    "offline_sandbox",
    "OFFLINE_WITNESS",
    "Offline_Fork",
    "offline_live_fork",
    "DEMO",
    "Custom_Offline_Mode",
  ];
  const alertSets: readonly (readonly VerdictAlertInput[])[] = [
    [],
    [{ severity: "info", blocks_approval: false, summary: "info" }],
    [{ severity: "warning", blocks_approval: false, summary: "warn" }],
    [{ severity: "warning", blocks_approval: true, summary: "blocking warning" }],
    [
      { severity: "critical", blocks_approval: true, summary: "blocker" },
      { severity: "warning", blocks_approval: false, summary: "warn 1" },
      { severity: "warning", blocks_approval: true, summary: "warn blocker" },
    ],
  ];
  const outcomes = [
    "valued",
    "locked",
    "no_executable_route",
    "incomplete",
    "unpriced",
  ] as const;
  const tiers = [
    undefined,
    null,
    "tier_1_clean",
    "tier_2_caution_digest",
    "blocked_hazard",
  ] as const;

  for (const simulationMode of simModes) {
    for (const riskAlerts of alertSets) {
      for (const confirmationTier of tiers) {
        for (const isSimulating of [false, true]) {
          for (const success of [true, false]) {
            const input = makeBaseInput({
              simulationMode,
              riskAlerts,
              confirmationTier,
              isSimulating,
              success,
            });
            for (const now of [1_000, 2_000, 2_500]) {
              assert.deepEqual(deriveVerdict(input, now), refDeriveVerdict(input, now));
            }
          }
        }
      }
    }
  }

  for (const unwindOutcome of outcomes) {
    for (const markOutcome of ["valued", "unpriced"] as const) {
      for (const signable of [true, false, undefined]) {
        for (const isPreviewOnly of [false, true]) {
          for (const absoluteValueBase of [
            undefined,
            RISK_THRESHOLDS.highValueBase - 1,
            RISK_THRESHOLDS.highValueBase,
            RISK_THRESHOLDS.highValueBase + 1,
          ]) {
            const input = makeBaseInput({
              unwindOutcome,
              markOutcome,
              signable,
              isPreviewOnly,
              absoluteValueBase,
            });
            assert.deepEqual(deriveVerdict(input, 1_000), refDeriveVerdict(input, 1_000));
          }
        }
      }
    }
  }
});

test("deriveVerdict matches reference on 5,000-alert stress payloads", () => {
  const alerts: VerdictAlertInput[] = [];
  for (let i = 0; i < 5_000; i += 1) {
    alerts.push({
      severity: i % 5 === 0 ? "warning" : i % 17 === 0 ? "critical" : "info",
      blocks_approval: i % 97 === 0,
      summary: `alert ${i}`,
    });
  }
  const blockedInput = makeBaseInput({ riskAlerts: alerts });
  assert.deepEqual(deriveVerdict(blockedInput, 1_000), refDeriveVerdict(blockedInput, 1_000));

  const nonBlockingAlerts = alerts.map((a) => ({ ...a, blocks_approval: false }));
  const warnInput = makeBaseInput({ riskAlerts: nonBlockingAlerts });
  assert.deepEqual(deriveVerdict(warnInput, 1_000), refDeriveVerdict(warnInput, 1_000));
});
