"use client";

/**
 * Route 1 (`/`): The Review Desk — Firn & Ice Pre-Execution Safety Screen (ADR-026 / SPEC-10 §6.1).
 *
 * Safety contract (N-B1 / GPT-6.2-sol):
 * - ONE `exportUnlocked` predicate gates Sign, Copy and Download (desktop rail + mobile bar):
 *   `!isDemo && !isExpired && review.signable && !verdict.isHazardSlab && verdict.canSign &&
 *   (!requiresDigestConfirmation || digestMatched)`. Both handlers early-return when locked.
 * - Every export goes through a verified `POST /api/hpm/v1/execute` (Tier-2 passes the operator's
 *   `digest_confirmation_suffix`). The client NEVER fabricates or relabels a stub payload.
 * - The sealed payload is cached ONLY under the exact `(planId, executionId, approvalDigest,
 *   expiresAtUnixSecs)` tuple, is dropped whenever the ExecutionId or digest changes, and the
 *   gate (`exportUnlocked && !isExpired`) is re-checked right before any copy, download or display.
 * - `preview_offline` reviews (offline witness, never certified) render as a preview: no export.
 * - Critical HazardSlab offers no export at all: one "Open step in Score" CTA — critical guard
 *   blocks are fail-closed and non-overridable.
 *
 * Surface model: open hairline sections on paper; the Sign Rail is the ONLY elevated card.
 * STRICT ZERO PRIVATE-KEY / SEED / MNEMONIC INPUTS (`INV-CLI-06`).
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  DimensionLine,
  EditorialSheet,
  HairlineRows,
  HairlineWaterfall,
  HazardSlab,
  MuseumLabel,
  QuietToggleGroup,
  StepStrip,
  ToggleDivider,
  VerdictHeroBand,
  type HairlineRow,
  type StepItem,
  type WaterfallStep,
} from "@/components/glacier/Surfaces";
import { AddressChip, Amount, SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import {
  fetchLatestReview,
  requestUnsignedExecution,
  type VerifiedUnsignedExecution,
} from "@/lib/api/client";
import type {
  ApiResult,
  LatestReviewPayload,
  ProceedsBridgeStep,
  ReviewDeskData,
  RiskAlertItem,
  SafetyGuardCheck,
} from "@/lib/api/types";
import { deriveVerdict } from "@/lib/domain/deriveVerdict";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import {
  formatBlockPinList,
  formatBps,
  formatDecimalString,
  formatDurationMinSec,
  formatInteger,
  formatUtcTimeOnly,
  truncateAddress,
  type ValuationOutcomeKind,
} from "@/lib/format/amount";
import {
  humanizeIdentifier,
  humanizeUint256Max,
  isUint256Max,
  splitDecodedCall,
} from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

export interface ReviewDeskViewProps {
  readonly initialResult: ApiResult<LatestReviewPayload>;
}

type ExportState =
  | { readonly kind: "idle" }
  | { readonly kind: "verifying"; readonly key: string }
  | { readonly kind: "sealed"; readonly key: string; readonly data: VerifiedUnsignedExecution }
  | { readonly kind: "error"; readonly key: string; readonly message: string };

/** Cache key for a sealed payload: the exact certificate-bound tuple, never `planId` alone. */
function exportCacheKey(review: ReviewDeskData): string {
  return [
    review.planId,
    review.executionId.trim().toLowerCase(),
    review.approvalDigest.trim().toLowerCase(),
    review.certificateExpiresAtUnixSecs ?? "no-expiry",
  ].join("|");
}

/**
 * Pure elapsed wall-clock helper anchored to the server timestamp (immune to suspended/throttled
 * browser tabs where `setInterval` pauses). Returns `serverAnchorUnixSecs` during SSR before mount.
 */
function computeAnchoredUnixSecs(
  serverAnchorUnixSecs: number,
  clientAnchorMs: number,
  nowMs: number,
): number {
  if (clientAnchorMs <= 0) return serverAnchorUnixSecs;
  const elapsedSecs = Math.max(0, Math.floor((nowMs - clientAnchorMs) / 1000));
  return serverAnchorUnixSecs + elapsedSecs;
}

/** `0x78356e47…c8299` → `["7835", "6e47", …]` 4-hex groups (the `0x` prefix is kept apart). */
function digestGroups(digest: string): { readonly prefix: string; readonly groups: readonly string[] } {
  const trimmed = digest.trim().toLowerCase();
  const prefix = trimmed.startsWith("0x") ? "0x" : "";
  const body = trimmed.slice(prefix.length);
  const groups: string[] = [];
  for (let i = 0; i < body.length; i += 4) groups.push(body.slice(i, i + 4));
  return { prefix, groups };
}

/** State-diff keys such as `0x8b4e…48a2[allowance][0x9c1f…]` soft-wrap only after each `]`. */
function wrapAtBrackets(key: string): React.ReactNode {
  const parts = key.split("]");
  return parts.map((part, idx) => (
    <React.Fragment key={`${idx}-${part}`}>
      {part}
      {idx < parts.length - 1 && (
        <>
          ]<wbr />
        </>
      )}
    </React.Fragment>
  ));
}

const HIGH_VALUE_THRESHOLD_BASE = 100_000;

interface LensGeometry {
  readonly useLens: boolean;
  readonly markPct: number;
  readonly exitPct: number | null;
  readonly breakPct: number;
  readonly windowLo: number;
}

/**
 * Gap Lens geometry in ONE percentage coordinate system shared by the Firn bar, Ice bar, hatched
 * gap and <DimensionLine>. For spreads under 15% the axis is broken at the left and the visible
 * window is a share of the mark: a fixed 500 bps up to 400 bps, then `ceil(1.25 × spread)`. The
 * window is continuous at 400 bps and the drawn gap share (`spread / window`) never decreases as
 * the spread grows, so 41 / 139 / 312 / 401 bps render strictly proportional, monotonic gaps.
 */
function computeLens(mark: number, exit: number | null): LensGeometry {
  if (exit === null || !(mark > 0)) {
    return { useLens: false, markPct: mark > 0 ? 100 : 0, exitPct: null, breakPct: 0, windowLo: 0 };
  }
  const gap = mark - exit;
  const ratio = gap / mark;
  if (gap > 0 && ratio < 0.15) {
    const spreadBps = ratio * 10_000;
    const windowBps = spreadBps <= 400 ? 500 : Math.ceil(spreadBps * 1.25);
    const lo = Math.max(0, mark * (1 - windowBps / 10_000));
    const breakPct = 6;
    const toPct = (v: number) => breakPct + ((v - lo) / (mark - lo)) * (100 - breakPct);
    return { useLens: true, markPct: 100, exitPct: toPct(exit), breakPct, windowLo: lo };
  }
  const max = Math.max(mark, exit, 1);
  return {
    useLens: false,
    markPct: (mark / max) * 100,
    exitPct: (Math.max(0, exit) / max) * 100,
    breakPct: 0,
    windowLo: 0,
  };
}

function AxisBreak({ atPct }: { readonly atPct: number }) {
  return (
    <span
      aria-hidden="true"
      className="absolute inset-y-0 flex w-3 items-center justify-center bg-paper"
      style={{ insetInlineStart: `calc(${atPct}% - 6px)` }}
    >
      <svg width="12" height="28" viewBox="0 0 12 28" fill="none">
        <path d="M2 24L7 4M6 24L11 4" stroke="var(--ink-3)" strokeWidth="1.25" />
      </svg>
    </span>
  );
}

const OUTCOME_KEYS: Record<ValuationOutcomeKind, MessageKey> = {
  valued: "review.outcome.valued",
  locked: "review.outcome.locked",
  unpriced: "fin.unpriced",
  no_executable_route: "review.outcome.noRoute",
  incomplete: "review.outcome.incomplete",
};

export function ReviewDeskView({ initialResult }: ReviewDeskViewProps) {
  const { locale, t } = usePreferences();
  const [result, setResult] = useState<ApiResult<LatestReviewPayload>>(initialResult);
  const [comparatorTab, setComparatorTab] = useState<"bridge" | "sankey">("bridge");
  const [unwindMode, setUnwindMode] = useState<"solo" | "joint">("solo");
  const [digestInput, setDigestInput] = useState("");
  const [hoveredSankeyNode, setHoveredSankeyNode] = useState<string | null>(null);
  const [exportState, setExportState] = useState<ExportState>({ kind: "idle" });
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [jsonOpen, setJsonOpen] = useState(true);
  /** Latest gate + cache key, read AFTER awaits so a stale closure can never release a payload. */
  const exportGateRef = useRef<{
    readonly open: boolean;
    readonly key: string | null;
    readonly expiresAtUnixSecs: number | null;
  }>({
    open: false,
    key: null,
    expiresAtUnixSecs: null,
  });

  // Wall-clock-anchored server clock (immune to suspended browser tabs where setInterval pauses!)
  const initialServerSecs = initialResult.ok ? initialResult.data.serverUnixSecs : 0;
  const clockAnchorRef = useRef<{ serverAnchorUnixSecs: number; clientAnchorMs: number }>({
    serverAnchorUnixSecs: initialServerSecs,
    clientAnchorMs: 0,
  });
  const [nowUnixSecs, setNowUnixSecs] = useState<number>(initialServerSecs);

  const getCurrentAnchoredUnixSecs = useCallback(
    (): number =>
      computeAnchoredUnixSecs(
        clockAnchorRef.current.serverAnchorUnixSecs,
        clockAnchorRef.current.clientAnchorMs,
        Date.now(),
      ),
    [],
  );

  const applyFresh = useCallback((fresh: ApiResult<LatestReviewPayload>) => {
    setResult(fresh);
    if (fresh.ok) {
      clockAnchorRef.current = {
        serverAnchorUnixSecs: fresh.data.serverUnixSecs,
        clientAnchorMs: Date.now(),
      };
      setNowUnixSecs(fresh.data.serverUnixSecs);
    }
  }, []);

  const refreshReview = useCallback(async () => {
    applyFresh(await fetchLatestReview());
  }, [applyFresh]);

  // Client-side mount sync (browser-level mocks / live updates hydrate cleanly)
  useEffect(() => {
    if (clockAnchorRef.current.clientAnchorMs <= 0) {
      clockAnchorRef.current.clientAnchorMs = Date.now();
    }
    let active = true;
    void fetchLatestReview().then((fresh) => {
      if (active) applyFresh(fresh);
    });
    return () => {
      active = false;
    };
  }, [applyFresh]);

  const review: ReviewDeskData | null = result.ok ? result.data.review : null;
  const hasActiveCert = review !== null && review.certificateExpiresAtUnixSecs !== null;
  const reviewExecutionId = review?.executionId ?? "";
  const reviewApprovalDigest = review?.approvalDigest ?? "";

  // A new ExecutionId or approval digest invalidates every cached payload, notice and typed suffix.
  useEffect(() => {
    setExportState({ kind: "idle" });
    setExportNotice(null);
    setDigestInput("");
  }, [reviewExecutionId, reviewApprovalDigest]);

  // Sync display every 1s AND immediately on tab wake (`visibilitychange`) from real elapsed time.
  useEffect(() => {
    if (!hasActiveCert) return undefined;
    if (clockAnchorRef.current.clientAnchorMs <= 0) {
      clockAnchorRef.current.clientAnchorMs = Date.now();
    }
    const syncClock = () => setNowUnixSecs(getCurrentAnchoredUnixSecs());
    const id = window.setInterval(syncClock, 1000);
    const onVisibility = () => {
      if (document.visibilityState === "visible") syncClock();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [hasActiveCert, getCurrentAnchoredUnixSecs]);

  const isDemo = result.ok && result.source === "demo";
  const isPreviewOffline = result.ok && result.data.status === "preview_offline";
  const isPreviewOnly = isDemo || isPreviewOffline;

  const verdict = useMemo(
    () =>
      deriveVerdict(
        review
          ? {
              success: review.passed,
              riskAlerts: review.riskAlerts,
              unwindOutcome: review.unwindOutcome,
              markOutcome: review.markOutcome,
              certificateExpiresAtUnixSecs: review.certificateExpiresAtUnixSecs,
              absoluteValueBase: review.absoluteValueBase,
              highValueThresholdBase: HIGH_VALUE_THRESHOLD_BASE,
            }
          : {
              success: false,
              riskAlerts: [],
              unwindOutcome: "unpriced",
              markOutcome: "unpriced",
              certificateExpiresAtUnixSecs: null,
            },
        nowUnixSecs,
      ),
    [review, nowUnixSecs],
  );

  const expiresAt = review?.certificateExpiresAtUnixSecs ?? null;
  const remainingSecs = expiresAt !== null ? Math.max(0, expiresAt - nowUnixSecs) : null;
  const totalTtlSecs =
    expiresAt !== null && review ? Math.max(1, expiresAt - review.certificateIssuedAtUnixSecs) : 120;
  const ttlVisible = !verdict.isHazardSlab && remainingSecs !== null;
  const remainingRatio =
    ttlVisible && remainingSecs !== null ? Math.min(1, Math.max(0, remainingSecs / totalTtlSecs)) : 0;
  const isExpiringSoon =
    ttlVisible && remainingSecs !== null && remainingSecs > 0 && remainingSecs <= 20;
  const isExpired =
    verdict.code === "certificate_expired" || (remainingSecs !== null && remainingSecs <= 0);

  // ---------------------------------------------------------------------------------------------
  // ONE unified export gate (Sign · Copy · Download · mobile CTA)
  // ---------------------------------------------------------------------------------------------
  const requiresDigestConfirmation =
    verdict.requiresDigestSuffix || review?.verdictTier === "tier_2_caution_digest";
  const expectedSuffix = review?.approvalDigestSuffix ?? "";
  const typedSuffix = digestInput.trim().toLowerCase();
  const digestMatched = expectedSuffix.length === 6 && typedSuffix === expectedSuffix;
  const exportUnlocked =
    review !== null &&
    !isPreviewOnly &&
    !isExpired &&
    review.signable &&
    !verdict.isHazardSlab &&
    verdict.canSign &&
    (!requiresDigestConfirmation || digestMatched);

  const lockReasonKey: MessageKey | null = !review
    ? null
    : isDemo
      ? "review.disabled.demo"
      : isPreviewOffline
        ? "review.disabled.previewOffline"
        : verdict.isHazardSlab
        ? "review.disabled.hazard"
        : isExpired
          ? "review.disabled.expired"
          : verdict.code === "simulation_reverted"
            ? "review.disabled.reverted"
            : !review.signable
              ? "review.disabled.notSignable"
              : requiresDigestConfirmation && !digestMatched
                ? "review.disabled.digest"
                : null;
  const lockDescribedBy = lockReasonKey ? "export-lock-reason" : undefined;

  const currentExportKey = review ? exportCacheKey(review) : null;
  const exportGateOpen = exportUnlocked && !isExpired;
  useEffect(() => {
    exportGateRef.current = {
      open: exportGateOpen,
      key: currentExportKey,
      expiresAtUnixSecs: expiresAt,
    };
  }, [exportGateOpen, currentExportKey, expiresAt]);
  const isVerifying = exportState.kind === "verifying" && exportState.key === currentExportKey;
  // A sealed payload is shown ONLY for the exact tuple it was verified for, and only while the
  // gate is still open (an expired certificate withdraws it from view).
  const sealedForReview =
    exportState.kind === "sealed" && currentExportKey !== null && exportState.key === currentExportKey
      ? exportState
      : null;
  const sealed = sealedForReview && exportGateOpen ? sealedForReview : null;
  const sealedButWithdrawn = sealedForReview !== null && sealed === null;
  const exportError =
    exportState.kind === "error" && exportState.key === currentExportKey ? exportState : null;

  const { isGlowing: isSignGlowing } = useGlowClaim(
    "review-sign-btn",
    "armed-sign",
    verdict.isArmedGlow && exportUnlocked && !sealed,
  );

  /**
   * True ONLY if the gate is STILL open for the same tuple AND the live wall-clock-anchored
   * server timestamp is strictly before the certificate expiry (immune to suspended tabs).
   */
  const gateStillOpenFor = useCallback(
    (key: string | null): boolean => {
      const gate = exportGateRef.current;
      if (!gate.open || key === null || gate.key !== key) return false;
      if (gate.expiresAtUnixSecs === null) return false;
      const liveNow = getCurrentAnchoredUnixSecs();
      if (liveNow >= gate.expiresAtUnixSecs) {
        setNowUnixSecs(liveNow);
        return false;
      }
      return true;
    },
    [getCurrentAnchoredUnixSecs],
  );

  /**
   * Obtains a verified unsigned payload from `POST /v1/execute`, cached ONLY under the exact
   * `(planId, executionId, approvalDigest, expiresAtUnixSecs)` tuple it was verified for.
   */
  const obtainVerifiedPayload = useCallback(async (): Promise<VerifiedUnsignedExecution | null> => {
    if (!exportGateOpen || !review || currentExportKey === null) return null;
    const expectedExpiresAt = review.certificateExpiresAtUnixSecs;
    if (expectedExpiresAt === null) {
      setExportState({ kind: "error", key: currentExportKey, message: t("review.export.invalid") });
      return null;
    }
    const preNow = getCurrentAnchoredUnixSecs();
    if (preNow >= expectedExpiresAt) {
      setNowUnixSecs(preNow);
      return null;
    }
    const key = currentExportKey;
    if (
      exportState.kind === "sealed" &&
      exportState.key === key &&
      exportState.data.expiresAtUnixSecs === expectedExpiresAt
    ) {
      return exportState.data;
    }
    if (!review.rawCertificate) {
      setExportState({ kind: "error", key, message: t("review.export.invalid") });
      return null;
    }
    setExportNotice(null);
    setExportState({ kind: "verifying", key });
    const res = await requestUnsignedExecution({
      executionId: review.executionId,
      approvalDigest: review.approvalDigest,
      certificate: review.rawCertificate,
      expectedExpiresAtUnixSecs: expectedExpiresAt,
      digestConfirmationSuffix: requiresDigestConfirmation ? typedSuffix : undefined,
      getCurrentAnchoredUnixSecs,
      nowUnixSecs: preNow,
    });
    // Re-check live wall-clock expiry and review tuple IMMEDIATELY after await (M6).
    const postAwaitNow = getCurrentAnchoredUnixSecs();
    if (postAwaitNow >= expectedExpiresAt) {
      setNowUnixSecs(postAwaitNow);
      setExportState({ kind: "idle" });
      return null;
    }
    if (!gateStillOpenFor(key)) return null;
    if (!res.ok) {
      setExportState({
        kind: "error",
        key,
        message:
          res.code === "HPM-INVALID-EXECUTE"
            ? t("review.export.invalid")
            : `${t("review.export.refused")}: ${res.title}. ${res.detail}`,
      });
      return null;
    }
    // Verify echoed certificate expiry matches this review's certificate verbatim before sealing.
    if (res.data.expiresAtUnixSecs !== expectedExpiresAt) {
      setExportState({ kind: "error", key, message: t("review.export.invalid") });
      return null;
    }
    setExportState({ kind: "sealed", key, data: res.data });
    setJsonOpen(true);
    return res.data;
  }, [
    exportGateOpen,
    review,
    currentExportKey,
    exportState,
    requiresDigestConfirmation,
    typedSuffix,
    getCurrentAnchoredUnixSecs,
    gateStillOpenFor,
    t,
  ]);

  const handleCopyUnsigned = useCallback(async () => {
    if (!exportGateOpen || !gateStillOpenFor(currentExportKey)) return;
    const key = currentExportKey;
    const expectedExpiresAt = review?.certificateExpiresAtUnixSecs ?? null;
    const data = await obtainVerifiedPayload();
    if (
      !data ||
      expectedExpiresAt === null ||
      data.expiresAtUnixSecs !== expectedExpiresAt ||
      !gateStillOpenFor(key)
    ) {
      return;
    }
    try {
      await navigator.clipboard.writeText(data.json);
      setExportNotice(t("review.export.copied"));
    } catch {
      setExportNotice(t("review.export.ready"));
    }
  }, [exportGateOpen, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

  const handleDownloadUnsigned = useCallback(async () => {
    if (!exportGateOpen || !review || !gateStillOpenFor(currentExportKey)) return;
    const key = currentExportKey;
    const expectedExpiresAt = review.certificateExpiresAtUnixSecs;
    const data = await obtainVerifiedPayload();
    if (
      !data ||
      expectedExpiresAt === null ||
      data.expiresAtUnixSecs !== expectedExpiresAt ||
      !gateStillOpenFor(key)
    ) {
      return;
    }
    const blob = new Blob([data.json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${review.planId.slice(0, 14)}-unsigned-eip1559.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice(t("review.export.downloaded"));
  }, [exportGateOpen, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

  // Fail-Closed HTTP 503 Offline State
  if (!result.ok) {
    return (
      <div key="review-offline" className="space-y-6">
        <OfflineStateCard
          onRetry={refreshReview}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  const lifecycleLabels: readonly { id: string; key: MessageKey }[] = [
    { id: "s-compile", key: "step.compile" },
    { id: "s-resolve", key: "step.resolve" },
    { id: "s-lower", key: "step.lower" },
    { id: "s-sim", key: "step.simulate" },
    { id: "s-cert", key: "step.certify" },
    { id: "s-sign", key: "step.sign" },
    { id: "s-final", key: "step.final" },
  ];

  // Honest Empty State before any simulation has run (ghosted lifecycle strip)
  if (!review || result.data.status === "empty") {
    return (
      <div key="review-empty" className="space-y-6">
        {isDemo && <DemoModeBanner />}
        <StepStrip
          ghosted
          ariaLabel={t("step.lifecycleLabel")}
          steps={lifecycleLabels.map((s) => ({ id: s.id, label: t(s.key), state: "not-started" }))}
        />
        <EmptyStateCard
          title={t("state.emptyReviewTitle")}
          detail={t("state.emptyReviewDetail")}
          testId="review-empty-state"
        />
      </div>
    );
  }

  const ccy = review.baseCurrency;
  const activeRealizableBase =
    unwindMode === "joint" ? review.jointRealizableBase : review.swapRealizableBase;
  const markNum = Number(review.onchainMarkBase ?? "0");
  const exitNum = activeRealizableBase !== null ? Number(activeRealizableBase) : null;
  const lens = computeLens(markNum, exitNum);

  const pinnedBlocksDisplay =
    review.pinnedBlocks.length > 0
      ? formatBlockPinList(review.pinnedBlocks, locale)
      : review.backendLabel;

  // Lifecycle: exactly one current step; the sealed export advances Sign ✓ → Final.
  const signState: StatusGlyphState = sealed
    ? "final-sealed"
    : verdict.isHazardSlab || isExpired || verdict.code === "simulation_reverted"
      ? "failed"
      : isPreviewOffline
        ? "skipped"
        : requiresDigestConfirmation && !digestMatched
          ? "awaiting-approval"
          : "live";
  const stepStates: Record<string, StatusGlyphState> = {
    "s-cert": verdict.isHazardSlab
      ? "critical"
      : isExpired
        ? "caution"
        : verdict.code === "simulation_reverted"
          ? "failed"
          : isPreviewOffline
            ? "skipped"
            : "final-sealed",
    "s-sign": signState,
    "s-final": sealed ? "awaiting-approval" : "not-started",
  };
  const stepItems: readonly StepItem[] = lifecycleLabels.map((s) => ({
    id: s.id,
    label: t(s.key),
    state: stepStates[s.id] ?? "final-sealed",
  }));

  const verdictLead = (() => {
    if (isPreviewOffline && !verdict.isHazardSlab) return t("review.verdict.previewOffline");
    switch (verdict.code) {
      case "critical_blocked":
        return t("review.verdict.critical");
      case "cautions_or_high_value":
        return t("review.verdict.cautions");
      case "exit_incomplete":
        return t("review.verdict.exitIncomplete");
      case "certificate_expired":
        return t("review.verdict.expired");
      case "simulation_reverted":
        return t("review.verdict.reverted");
      case "simulating":
        return t("review.verdict.simulating");
      case "ready_to_sign":
        return t("review.verdict.ready");
    }
  })();

  const verdictContext = (() => {
    if (isPreviewOffline) return t("review.context.previewOffline");
    if (verdict.code === "certificate_expired") return t("review.context.expired");
    if (verdict.code === "simulation_reverted") return t("review.context.reverted");
    if (verdict.code === "exit_incomplete") {
      const markTxt = formatDecimalString(review.onchainMarkBase ?? "0", { locale });
      return `${t("review.accountingMark")} ${markTxt} ${ccy}; ${t("review.context.exitLocked")}`;
    }
    const exitText = formatDecimalString(activeRealizableBase ?? "0", { locale });
    const gasText = formatDecimalString(review.gasBreakdown.totalFeeBase, { locale });
    // The backend reports whole basis points: never invent a decimal ("41 bps", not "41.0 bps").
    const gapText =
      review.inefficiencyGapBps !== null
        ? formatBps(review.inefficiencyGapBps, locale, { decimals: 0 })
        : "—";
    return `${t("review.context.net")} ${exitText} ${ccy} ${t("review.context.realizableAfter")} ${gasText} ${ccy} ${t("review.context.gas")}; ${gapText} ${t("review.context.spread")}.`;
  })();

  const cautionReasons: string[] = [];
  if (verdict.code === "cautions_or_high_value" || verdict.code === "exit_incomplete") {
    for (const alert of review.riskAlerts) {
      if (!alert.blocks_approval && alert.severity === "warning") cautionReasons.push(alert.summary);
    }
    if (verdict.code === "exit_incomplete") cautionReasons.push(t("review.caution.exitIncomplete"));
    if (review.absoluteValueBase >= HIGH_VALUE_THRESHOLD_BASE) {
      cautionReasons.push(
        `${t("review.caution.highValue")} (${formatDecimalString(review.absoluteValueBase.toFixed(2), { locale })} ${ccy})`,
      );
    }
  }

  const bridgeLabelFor = (step: ProceedsBridgeStep): string => {
    switch (step.kind) {
      case "gross":
        return t("review.bridge.gross");
      case "slippage":
        return t("review.bridge.slippage");
      case "protocol_fees":
        return t("review.bridge.protocolFees");
      case "bridge_fee":
        return t("review.bridge.bridgeFee");
      case "gas":
        return t("review.bridge.gas");
      case "net":
        return t("review.bridge.net");
      case "leak":
        return t("review.bridge.leak");
    }
  };

  const costSteps = review.bridgeSteps.filter(
    (s) => s.kind !== "gross" && s.kind !== "net" && Math.abs(s.deltaBase) > 0,
  );
  const waterfallSteps: WaterfallStep[] = costSteps.map((step) => ({
    id: step.id,
    label: bridgeLabelFor(step),
    delta: step.deltaBase,
    tone: "cost",
    value: <Amount value={step.deltaBase.toFixed(2)} signed className="type-body-sm" />,
  }));
  if (review.onchainMarkBase !== null && review.swapRealizableBase !== null) {
    const attributed = markNum + costSteps.reduce((acc, s) => acc + s.deltaBase, 0);
    const residual = Number(review.swapRealizableBase) - attributed;
    if (Math.abs(residual) >= 0.01) {
      waterfallSteps.push({
        id: "residual",
        label: t("review.bridge.residual"),
        delta: residual,
        tone: "residual",
        value: <Amount value={residual.toFixed(2)} signed className="type-body-sm" />,
      });
    }
  }

  const blockingAlerts = review.riskAlerts.filter((a) => a.blocks_approval);
  const blockingAlert = blockingAlerts[0];
  const consequenceSentence = `Exports unsigned ExecutionId ${truncateAddress(review.executionId)} for plan ${truncateAddress(review.planId)} (${activeRealizableBase ?? "exit unavailable"} ${ccy} realizable) after a verified POST /v1/execute.`;

  const railStatus: { state: StatusGlyphState; key: MessageKey } = isPreviewOnly
    ? { state: "skipped", key: "review.cert.preview" }
    : verdict.isHazardSlab
      ? { state: "critical", key: "review.cert.blocked" }
      : isExpired
        ? { state: "failed", key: "review.cert.expired" }
        : verdict.code === "simulation_reverted" || !review.signable
          ? { state: "failed", key: "review.cert.blocked" }
          : requiresDigestConfirmation && !digestMatched
            ? { state: "caution", key: "review.cert.caution" }
            : { state: "final-sealed", key: "review.cert.certified" };

  const ttlAnnouncement = verdict.isHazardSlab
    ? ""
    : isExpired && expiresAt !== null
      ? t("review.ttlExpiredAnnounce")
      : isExpiringSoon
        ? t("review.ttlWarnAnnounce")
        : "";

  const countdownText =
    !ttlVisible || remainingSecs === null
      ? "—"
      : isExpired
        ? t("review.expiredLabel")
        : `${t("review.expiresIn")} ${formatDurationMinSec(remainingSecs)}`;

  const guardTitle = (g: SafetyGuardCheck): string => {
    switch (g.id) {
      case "g-revm":
        return t("review.guard.revm");
      case "g-approvals":
        return t("review.guard.approvals");
      case "g-postcond":
        return t("review.guard.postcond");
      case "g-friction":
        return t("review.guard.friction");
    }
  };
  const guardDetail = (g: SafetyGuardCheck): string => {
    switch (g.detailKind) {
      case "revm_pass":
        return t("review.guard.revmPass");
      case "revm_fail":
        return t("review.guard.revmFail");
      case "approvals_count":
        return `${t("review.guard.approvalsCount")} ${formatInteger(g.count ?? 0, locale)}`;
      case "approvals_none":
        return t("review.guard.approvalsNone");
      case "approvals_blocked":
        return t("review.guard.approvalsBlocked");
      case "postcond_verified":
        return `${t("review.guard.postcondVerified")} ${formatInteger(g.count ?? 0, locale)}`;
      case "postcond_missing":
        return t("review.guard.postcondMissing");
      case "postcond_failed":
        return t("review.guard.postcondFailed");
      case "friction_spread":
        return `${t("review.guard.frictionSpread")} ${formatBps(g.bps ?? 0, locale, { decimals: 0 })}`;
      case "friction_outcome": {
        const outcome = (g.outcome ?? "valued") as ValuationOutcomeKind;
        return `${t("review.guard.frictionOutcome")}: ${t(OUTCOME_KEYS[outcome] ?? "review.outcome.valued")}`;
      }
    }
  };
  const guardsPassed = review.guards.filter((g) => g.status === "pass").length;

  const unlimitedLabel = t("review.hazard.unlimited");
  const evidenceValue = (raw: string): string => {
    if (isUint256Max(raw)) return unlimitedLabel;
    if (raw === "true") return t("review.hazard.yes");
    if (raw === "false") return t("review.hazard.no");
    return humanizeUint256Max(raw, unlimitedLabel).replace(/\s->\s/g, " → ");
  };

  const decodedCallRows = (alert: RiskAlertItem): HairlineRow[] => {
    if (!alert.decodedCall) return [];
    const parts = splitDecodedCall(alert.decodedCall);
    if (!parts) {
      return [{ id: "call", term: t("review.hazard.function"), detail: evidenceValue(alert.decodedCall), mono: true }];
    }
    return [
      { id: "fn", term: t("review.hazard.function"), detail: parts.fn, mono: true },
      ...parts.args.map((arg, idx) => ({
        id: `arg-${idx}`,
        term: arg.key ?? `${t("review.hazard.argument")} ${idx + 1}`,
        detail: evidenceValue(arg.value),
        mono: !isUint256Max(arg.value),
        tone: isUint256Max(arg.value) ? ("garnet" as const) : ("default" as const),
      })),
    ];
  };

  const stateDiffRows = (alert: RiskAlertItem): HairlineRow[] => {
    if (!alert.stateDiff) return [];
    return alert.stateDiff
      .split(/\n|;\s*/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line, idx) => {
        const sep = line.lastIndexOf("]: ") >= 0 ? line.lastIndexOf("]: ") + 1 : line.indexOf(": ");
        const term = sep > 0 ? line.slice(0, sep) : `${t("review.hazard.stateDiff")} ${idx + 1}`;
        const detail = sep > 0 ? line.slice(sep + 1).replace(/^:\s*/, "") : line;
        return {
          id: `diff-${idx}`,
          term: (
            <span className="type-hash" title={term}>
              {wrapAtBrackets(term)}
            </span>
          ),
          detail: evidenceValue(detail),
          tone: "garnet" as const,
        };
      });
  };

  const evidenceRows = (alert: RiskAlertItem): HairlineRow[] =>
    alert.evidence.map((row) => ({
      id: row.key,
      term: humanizeIdentifier(row.key),
      detail: evidenceValue(row.value),
      mono: !isUint256Max(row.value) && /^0x|^\d{6,}|:/.test(row.value),
      tone: isUint256Max(row.value) ? ("garnet" as const) : ("default" as const),
    }));

  const scoreStepHref = blockingAlert
    ? `/score?step=${encodeURIComponent(blockingAlert.stepRef)}`
    : "/score";

  return (
    <div key={`review-${review.planId}`} className="space-y-8 pb-28 lg:pb-8 min-w-0 max-w-full">
      {isDemo && <DemoModeBanner />}

      <StepStrip steps={stepItems} ariaLabel={t("step.lifecycleLabel")} />

      {/* Verdict: HazardSlab on Critical, Cobalt-Glacier band on Clean, Saffron-ruled band otherwise */}
      {verdict.isHazardSlab && blockingAlert ? (
        <HazardSlab
          title={t("review.verdict.critical")}
          summary={blockingAlert.summary}
          counterfactualLabel={t("review.hazardCounterfactual")}
          counterfactualDetail={
            blockingAlert.counterfactual ?? t("review.hazard.fallbackCounterfactual")
          }
        >
          {(() => {
            const callRows = decodedCallRows(blockingAlert);
            const diffRows = stateDiffRows(blockingAlert);
            const fallbackRows =
              callRows.length === 0 && diffRows.length === 0 ? evidenceRows(blockingAlert) : [];
            if (callRows.length === 0 && diffRows.length === 0 && fallbackRows.length === 0) {
              return null;
            }
            return (
              <div className="grid gap-x-10 gap-y-5 md:grid-cols-2 border-t border-garnet-ink/30 pt-4">
                {callRows.length > 0 && (
                  <section aria-labelledby="hazard-decoded-call" className="min-w-0">
                    <h2 id="hazard-decoded-call" className="type-body-medium text-ink">
                      {t("review.hazard.decodedCall")}
                    </h2>
                    <HairlineRows layout="stack" rows={callRows} className="mt-1.5" />
                  </section>
                )}
                {diffRows.length > 0 && (
                  <section aria-labelledby="hazard-state-diff" className="min-w-0">
                    <h2 id="hazard-state-diff" className="type-body-medium text-ink">
                      {t("review.hazard.stateDiff")}
                    </h2>
                    <HairlineRows layout="stack" rows={diffRows} className="mt-1.5" />
                  </section>
                )}
                {fallbackRows.length > 0 && (
                  <section aria-labelledby="hazard-evidence" className="min-w-0 md:col-span-2">
                    <h2 id="hazard-evidence" className="type-body-medium text-ink">
                      {t("review.hazard.evidence")}
                    </h2>
                    <HairlineRows layout="stack" rows={fallbackRows} className="mt-1.5" />
                  </section>
                )}
              </div>
            );
          })()}

          {blockingAlerts.length > 1 && (
            <div className="border-t border-garnet-ink/30 pt-4">
              <h2 className="type-body-medium text-ink">{t("review.hazard.alsoBlocking")}</h2>
              <ul className="mt-1.5 divide-y divide-garnet-ink/20">
                {blockingAlerts.slice(1).map((alert) => (
                  <li key={alert.alert_id} className="flex items-start gap-2.5 py-2.5">
                    <StatusGlyph state="critical" size={14} decorative className="mt-1" />
                    <span className="type-body-sm text-ink">{alert.summary}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="flex flex-col gap-3 border-t border-garnet-ink/30 pt-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2.5" data-ui-actions="hazard-actions">
              <Link
                href={scoreStepHref}
                data-testid="hazard-open-step-link"
                className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10"
              >
                {t("review.hazard.openStep")}
              </Link>
            </div>
            <p className="type-caption text-ink-2 max-w-sm">{t("review.hazard.nonOverridable")}</p>
          </div>
        </HazardSlab>
      ) : (
        <VerdictHeroBand
          tone={verdict.code === "ready_to_sign" && !isPreviewOnly ? "glacier" : "caution"}
          sealed={verdict.code === "ready_to_sign" && !isPreviewOnly}
          sealKey={review.planId}
          glyph={
            isExpired || verdict.code === "simulation_reverted"
              ? "failed"
              : isPreviewOnly
                ? "skipped"
                : "caution"
          }
          headline={verdictLead}
          summary={verdictContext}
          reasonsSlot={
            cautionReasons.length > 0 && !isExpired && !isPreviewOffline ? (
              <div className="space-y-2 pt-1" data-testid="caution-reasons">
                <p className="type-caption font-medium text-ink-2">
                  {t("review.caution.reasonsLabel")}
                </p>
                <ul className="space-y-1.5">
                  {cautionReasons.slice(0, 3).map((reason) => (
                    <li key={reason} className="flex items-start gap-2 type-body-sm text-ink">
                      <StatusGlyph state="caution" size={14} decorative className="mt-1" />
                      <span>{reason}</span>
                    </li>
                  ))}
                </ul>
                {requiresDigestConfirmation && (
                  <p className="type-caption text-ink-2">{t("review.caution.digestHint")}</p>
                )}
              </div>
            ) : undefined
          }
          metaSlot={
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 type-caption">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 ${
                  verdict.code === "ready_to_sign" && !isPreviewOnly
                    ? "bg-on-glacier/15 text-on-glacier border border-on-glacier/25"
                    : "bg-well text-ink border border-rule"
                }`}
              >
                <span>{t("review.planLabel")}</span>
                <span className="type-hash">{truncateAddress(review.planId, 6, 4)}</span>
              </span>
              <span
                data-testid="hero-block-anchor"
                data-ui-number="true"
                className={verdict.code === "ready_to_sign" && !isPreviewOnly ? "text-on-glacier/90" : "text-ink-2"}
              >
                {t("review.pinnedAt")}{" "}
                {review.pinnedBlocks.length > 0
                  ? review.pinnedBlocks.map((b, idx) => (
                      <React.Fragment key={`${b.chain}-${b.number}`}>
                        {idx > 0 && " · "}
                        {b.chain} <span className="type-hash">#{formatInteger(b.number, locale)}</span>
                      </React.Fragment>
                    ))
                  : review.backendLabel}
              </span>
            </div>
          }
          actionSlot={
            isExpired ? (
              <Link
                href="/score"
                data-testid="resimulate-primary-btn"
                className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10"
              >
                {t("review.resimulate")}
              </Link>
            ) : undefined
          }
        />
      )}

      {/* 8 columns of open editorial analysis + the single elevated Sign Rail */}
      <div className="grid grid-cols-1 gap-x-10 gap-y-10 lg:grid-cols-12 items-start">
        <div className="lg:col-span-8 space-y-10 min-w-0">
          {/* Dual valuation: Firn & Ice comparator + Gap Lens + Proceeds Bridge */}
          <figure className="m-0">
            <EditorialSheet as="section" aria-labelledby="review-zone2" className="space-y-6">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                <h2 id="review-zone2" className="type-title text-ink">
                  {t("review.zone2")}
                </h2>
                <div className="flex flex-wrap items-center gap-4">
                  <QuietToggleGroup
                    label={t("review.unwindBasis")}
                    value={unwindMode}
                    onChange={setUnwindMode}
                    options={[
                      { value: "solo", label: t("review.viewModeMark"), testId: "unwind-solo-btn" },
                      { value: "joint", label: t("review.viewModeJoint"), testId: "unwind-joint-btn" },
                    ]}
                  />
                  <ToggleDivider />
                  <div role="tablist" aria-label={t("review.viewLabel")} className="inline-flex items-center gap-4">
                    <button
                      type="button"
                      role="tab"
                      data-testid="tab-comparator"
                      aria-selected={comparatorTab === "bridge"}
                      onClick={() => setComparatorTab("bridge")}
                      className="firn-tab type-caption"
                    >
                      {t("review.tab.comparator")}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      data-testid="tab-sankey"
                      aria-selected={comparatorTab === "sankey"}
                      onClick={() => setComparatorTab("sankey")}
                      className="firn-tab type-caption"
                    >
                      {t("review.tab.sankey")}
                    </button>
                  </div>
                </div>
              </div>

              {comparatorTab === "bridge" ? (
                <div className="space-y-8">
                  <div className="space-y-4" data-testid="ghost-solid-comparator">
                    {lens.useLens && (
                      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 type-caption text-ink-2">
                        <span>{t("review.gapLensNote")}</span>
                        <span data-ui-number="true" className="text-ink-3">
                          {t("review.gapLensWindow")}{" "}
                          {formatDecimalString(lens.windowLo.toFixed(2), { locale })} –{" "}
                          {formatDecimalString(review.onchainMarkBase ?? "0", { locale })} {ccy}
                        </span>
                      </div>
                    )}

                    {/* Firn row: accounting mark (stippled) */}
                    <div className="space-y-1.5" data-slot="dual-val-row">
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="type-body-sm font-medium text-ink-2">{t("review.firnMarkLabel")}</span>
                        <Amount
                          value={review.onchainMarkBase}
                          denom={ccy}
                          outcome={review.markOutcome}
                          data-testid="mark-amount-figure"
                          className="type-body-medium"
                          provenance={{
                            source: t("review.markProvSource"),
                            block: pinnedBlocksDisplay,
                            method: t("review.markProvMethod"),
                            freshness: t("review.provFreshness"),
                          }}
                        />
                      </div>
                      <div
                        className="relative h-7"
                        role="img"
                        aria-label={`${t("review.accountingMark")}: ${review.onchainMarkBase ?? t("fin.unpriced")} ${ccy}`}
                      >
                        <span
                          className="absolute inset-y-0.5 start-0 rounded-md border border-dashed border-ink-2 firn-fill-firn"
                          style={{ width: `${lens.markPct}%`, minWidth: "4px" }}
                        />
                        {lens.useLens && <AxisBreak atPct={lens.breakPct} />}
                      </div>
                    </div>

                    {/* Ice row: realizable unwind + hatched exit gap (same coordinates) */}
                    <div className="space-y-1.5" data-slot="dual-val-row">
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="type-body-sm font-medium text-ink">
                          {unwindMode === "joint" ? t("review.jointUnwind") : t("review.iceExitLabel")}
                        </span>
                        <Amount
                          value={activeRealizableBase}
                          denom={ccy}
                          outcome={review.unwindOutcome}
                          data-testid="net-exit-figure"
                          className="type-body-medium"
                          provenance={{
                            source: t("review.exitProvSource"),
                            block: pinnedBlocksDisplay,
                            method: t("review.exitProvMethod"),
                            freshness: t("review.provFreshness"),
                          }}
                        />
                      </div>
                      <div
                        className="relative h-7"
                        role="img"
                        aria-label={`${t("review.realizableExit")}: ${activeRealizableBase ?? t("fin.exitUnavailable")}`}
                      >
                        {lens.exitPct !== null ? (
                          <>
                            <span
                              className="absolute inset-y-0.5 start-0 rounded-md border border-lagoon-ink firn-fill-ice"
                              style={{ width: `${lens.exitPct}%`, minWidth: "4px" }}
                            />
                            {lens.markPct > lens.exitPct && (
                              <span
                                className="absolute inset-y-0.5 rounded-sm border border-ink-3 firn-fill-gap"
                                style={{
                                  insetInlineStart: `${lens.exitPct}%`,
                                  width: `${lens.markPct - lens.exitPct}%`,
                                  minWidth: "2px",
                                }}
                              />
                            )}
                            {lens.useLens && <AxisBreak atPct={lens.breakPct} />}
                          </>
                        ) : (
                          <span className="absolute inset-y-0.5 inset-x-0 flex items-center justify-center rounded-md border border-line-control firn-fill-gap">
                            <span className="rounded bg-paper px-2 type-caption font-medium text-ink">
                              {t("fin.exitUnavailable")}
                            </span>
                          </span>
                        )}
                      </div>
                    </div>

                    <DimensionLine
                      startPct={lens.exitPct ?? 0}
                      endPct={lens.markPct}
                      label={
                        review.inefficiencyGapBase && review.inefficiencyGapBps !== null
                          ? `${t("review.inefficiencyGap")}: ${formatDecimalString(review.inefficiencyGapBase, { locale, signed: true })} ${ccy} (${formatBps(review.inefficiencyGapBps, locale, { decimals: 0 })})`
                          : `${t("review.inefficiencyGap")}: ${t("fin.exitUnavailable")}`
                      }
                    />
                  </div>

                  {/* Proceeds Bridge: signed floating waterfall on hairline rows */}
                  <section aria-labelledby="review-bridge" className="space-y-3">
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 id="review-bridge" className="type-body-medium text-ink">
                        {t("review.proceedsBridge")}
                      </h3>
                      <span className="type-caption text-ink-3">
                        {ccy} · {t("review.localRevm")}
                      </span>
                    </div>
                    <HairlineWaterfall
                      testId="proceeds-bridge"
                      openLabel={t("review.bridge.gross")}
                      openValue={
                        <Amount
                          value={review.onchainMarkBase}
                          denom={ccy}
                          outcome={review.markOutcome}
                          className="type-body-sm font-medium"
                        />
                      }
                      steps={waterfallSteps}
                      closeLabel={t("review.bridge.net")}
                      closeValue={
                        <Amount
                          value={review.swapRealizableBase}
                          denom={ccy}
                          outcome={review.unwindOutcome}
                          className="type-body-medium"
                        />
                      }
                    />
                  </section>
                </div>
              ) : (
                <div className="space-y-3" data-testid="dual-band-sankey">
                  <svg
                    viewBox="0 0 760 264"
                    className="w-full h-auto block"
                    role="img"
                    aria-label={t("review.sankey.aria")}
                  >
                    <SvgPatternsDefs idPrefix="sk" />
                    <text x="24" y="24" fill="var(--ink-2)" fontSize="12" fontWeight="500">
                      {t("review.sankey.inbound")}
                    </text>
                    <text x="292" y="24" fill="var(--ink-2)" fontSize="12" fontWeight="500">
                      {t("review.sankey.routing")}
                    </text>
                    <text x="556" y="24" fill="var(--ink-2)" fontSize="12" fontWeight="500">
                      {t("review.sankey.outputs")}
                    </text>
                    {(() => {
                      const colX = { 0: 24, 1: 290, 2: 556 } as const;
                      const nodeRects = new Map<string, { x: number; y: number; w: number; h: number }>();
                      const byCol: Record<0 | 1 | 2, (typeof review.sankeyNodes)[number][]> = {
                        0: [],
                        1: [],
                        2: [],
                      };
                      for (const n of review.sankeyNodes) byCol[n.column].push(n);
                      ([0, 1, 2] as const).forEach((col) => {
                        let cursorY = 44;
                        byCol[col].forEach((n) => {
                          const h =
                            n.kind === "leakage"
                              ? 48
                              : Math.max(52, Math.min(108, (n.markValue / Math.max(markNum, 1)) * 116));
                          nodeRects.set(n.id, { x: colX[col], y: cursorY, w: 180, h });
                          cursorY += h + 18;
                        });
                      });
                      const nodeLabel = (id: string, fallback: string): string =>
                        id === "sk-route"
                          ? `${review.gasBreakdown.chain} · ${t("review.localRevm")}`
                          : id === "sk-leak"
                            ? t("review.sankey.friction")
                            : fallback;
                      return (
                        <>
                          {review.sankeyLinks.map((link) => {
                            const src = nodeRects.get(link.source);
                            const dst = nodeRects.get(link.target);
                            if (!src || !dst) return null;
                            const x1 = src.x + src.w;
                            const y1 = src.y + src.h / 2;
                            const x2 = dst.x;
                            const y2 = dst.y + dst.h / 2;
                            const midX = (x1 + x2) / 2;
                            const isDimmed =
                              hoveredSankeyNode !== null &&
                              hoveredSankeyNode !== link.source &&
                              hoveredSankeyNode !== link.target;
                            const outerStrokeW = Math.max(
                              8,
                              Math.min(26, (link.markValue / Math.max(markNum, 1)) * 26),
                            );
                            const innerStrokeW = Math.max(
                              4,
                              outerStrokeW * (link.exitValue / Math.max(link.markValue, 1)),
                            );
                            const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                            return (
                              <g key={link.id} opacity={isDimmed ? 0.25 : 1} className="transition-opacity transition-quick">
                                <path d={d} fill="none" stroke={link.isLeakage ? "var(--ember-wash)" : "var(--rule)"} strokeWidth={outerStrokeW} />
                                <path d={d} fill="none" stroke={link.isLeakage ? "var(--ember-mark)" : "var(--lagoon-mark)"} strokeWidth={innerStrokeW} />
                              </g>
                            );
                          })}
                          {review.sankeyNodes.map((n) => {
                            const r = nodeRects.get(n.id);
                            if (!r) return null;
                            const isDimmed = hoveredSankeyNode !== null && hoveredSankeyNode !== n.id;
                            return (
                              <g
                                key={n.id}
                                opacity={isDimmed ? 0.35 : 1}
                                onMouseEnter={() => setHoveredSankeyNode(n.id)}
                                onMouseLeave={() => setHoveredSankeyNode(null)}
                                className="cursor-pointer transition-opacity transition-quick"
                              >
                                <rect
                                  x={r.x}
                                  y={r.y}
                                  width={r.w}
                                  height={r.h}
                                  rx="10"
                                  fill={n.kind === "leakage" ? "url(#sk-costs)" : "var(--paper)"}
                                  stroke={
                                    n.kind === "leakage"
                                      ? "var(--ember-ink)"
                                      : hoveredSankeyNode === n.id
                                        ? "var(--glacier)"
                                        : "var(--line-control)"
                                  }
                                  strokeWidth="1.25"
                                />
                                <text x={r.x + 12} y={r.y + 22} fill="var(--ink)" fontSize="12" fontWeight="500">
                                  {nodeLabel(n.id, n.label).slice(0, 26)}
                                </text>
                                <text x={r.x + 12} y={r.y + 40} fill="var(--ink-2)" fontSize="11">
                                  {formatDecimalString(n.exitValue.toFixed(2), { locale })} {ccy}
                                </text>
                              </g>
                            );
                          })}
                        </>
                      );
                    })()}
                  </svg>
                </div>
              )}
            </EditorialSheet>
            <MuseumLabel
              finding={comparatorTab === "sankey" ? t("review.sankeyCaptionLead") : t("review.firnCaptionLead")}
              detail={comparatorTab === "sankey" ? t("review.sankeyCaptionBody") : t("review.firnCaptionBody")}
            />
          </figure>

          {/* Net asset flows */}
          <EditorialSheet as="section" aria-labelledby="review-zone1" className="space-y-3">
            <h2 id="review-zone1" className="type-title text-ink">
              {t("review.zone1")}
            </h2>
            <div tabIndex={0} role="region" aria-label={t("review.zone1")} className="overflow-x-auto">
              <table className="w-full border-collapse text-start">
                <thead>
                  <tr className="border-b border-rule">
                    <th className="py-2.5 pe-3 type-th text-start">{t("review.colDirection")}</th>
                    <th className="py-2.5 pe-3 type-th text-start">{t("review.colChain")}</th>
                    <th className="py-2.5 pe-3 type-th text-start">{t("review.colAsset")}</th>
                    <th className="py-2.5 pe-3 type-th text-end">{t("review.colQty")}</th>
                    <th className="py-2.5 pe-3 type-th text-end">{t("review.accountingMark")}</th>
                    <th className="py-2.5 type-th text-end">{t("review.realizableExit")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-rule">
                  {review.flows.map((row) => (
                    <tr key={row.id} className="hover:bg-well/60 transition-colors transition-quick">
                      <td className="py-3 pe-3">
                        <StatusBadge
                          state={row.direction === "out" ? "queued" : "succeeded"}
                          label={row.direction === "out" ? t("review.flowOut") : t("review.flowIn")}
                          tone={row.direction === "out" ? "neutral" : "lagoon"}
                        />
                      </td>
                      <td className="py-3 pe-3 type-body-sm text-ink-2 whitespace-nowrap">{row.chain}</td>
                      <td className="py-3 pe-3 type-body-sm font-medium text-ink">{row.asset}</td>
                      <td className="py-3 pe-3 text-end type-body-sm text-ink whitespace-nowrap" data-ui-number="true">
                        <bdi dir="ltr">{row.formattedQty}</bdi>
                      </td>
                      <td className="py-3 pe-3 text-end whitespace-nowrap">
                        <Amount
                          value={row.markBase}
                          denom={ccy}
                          signed={row.direction === "out"}
                          outcome={row.markOutcome}
                          className="type-body-sm"
                        />
                      </td>
                      <td className="py-3 text-end whitespace-nowrap">
                        <Amount
                          value={row.exitBase}
                          denom={ccy}
                          signed={row.direction === "out"}
                          outcome={row.unwindOutcome}
                          className="type-body-sm"
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </EditorialSheet>

          {/* Safety & invariant guard (post-condition balance guards merged in) + gas */}
          <div className="grid grid-cols-1 gap-x-10 gap-y-10 md:grid-cols-12">
            <EditorialSheet as="section" aria-labelledby="review-zone3" className="space-y-2 md:col-span-7">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 id="review-zone3" className="type-title text-ink">
                  {t("review.zone3")}
                </h2>
                <span className="type-caption text-ink-2" data-ui-number="true" data-testid="guards-summary">
                  {guardsPassed}/{review.guards.length} {t("review.guardsPassed")}
                </span>
              </div>
              <ul className="divide-y divide-rule">
                {review.guards.map((g) => (
                  <li key={g.id} className="py-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <StatusGlyph
                        state={g.status === "critical" ? "critical" : g.status === "warning" ? "caution" : "succeeded"}
                        className="mt-0.5"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="type-body-sm font-medium text-ink">{guardTitle(g)}</div>
                        <p className="type-caption text-ink-2">{guardDetail(g)}</p>
                      </div>
                    </div>
                    {g.id === "g-postcond" && review.postConditionPins.length > 0 && (
                      <ul className="mt-2 ms-7 divide-y divide-rule border-t border-rule">
                        {review.postConditionPins.map((pin) => (
                          <li
                            key={`${pin.index}-${pin.guardAddress}`}
                            className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 py-2"
                          >
                            <span className="type-caption text-ink-2" data-ui-number="true">
                              {t("review.guard.pinLabel")} {pin.index} · {formatInteger(pin.minOutChecks, locale)}{" "}
                              {t("review.guard.minOut")} · {formatInteger(pin.codehashPins, locale)}{" "}
                              {t("review.guard.codehash")}
                            </span>
                            <AddressChip address={pin.guardAddress} />
                          </li>
                        ))}
                      </ul>
                    )}
                  </li>
                ))}
              </ul>
              <Link href="/rails" className="inline-block type-caption font-medium text-glacier hover:underline">
                {t("nav.railMap")} →
              </Link>
            </EditorialSheet>

            <EditorialSheet as="section" aria-labelledby="review-zone5" className="space-y-2 md:col-span-5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 id="review-zone5" className="type-title text-ink">
                  {t("review.zone5")}
                </h2>
                <span className="type-caption text-ink-3">
                  {review.gasBreakdown.label === "simulated" ? t("review.gas.simulated") : t("review.gas.predicted")}
                </span>
              </div>
              <HairlineRows
                rows={[
                  {
                    id: "used",
                    term: t("review.gas.usedLimit"),
                    detail: (
                      <span data-ui-number="true">
                        {formatInteger(review.gasBreakdown.txGasUsed, locale)} /{" "}
                        {formatInteger(review.gasBreakdown.gasLimit, locale)}
                      </span>
                    ),
                  },
                  {
                    id: "exec",
                    term: t("review.gas.execution"),
                    detail: <Amount value={review.gasBreakdown.executionFeeBase} denom={ccy} className="type-body-sm" />,
                  },
                  {
                    id: "l1",
                    term: t("review.gas.l1"),
                    detail: <Amount value={review.gasBreakdown.l1DataFeeBase} denom={ccy} className="type-body-sm" />,
                  },
                  {
                    id: "op",
                    term: t("review.gas.operator"),
                    detail: <Amount value={review.gasBreakdown.operatorFeeBase} denom={ccy} className="type-body-sm" />,
                  },
                  {
                    id: "blob",
                    term: t("review.gas.blob"),
                    detail: <Amount value={review.gasBreakdown.blobFeeBase} denom={ccy} className="type-body-sm" />,
                  },
                  {
                    id: "total",
                    term: <span className="font-medium text-ink">{t("review.gas.total")}</span>,
                    detail: <Amount value={review.gasBreakdown.totalFeeBase} denom={ccy} className="type-body-medium" />,
                  },
                ]}
              />
            </EditorialSheet>
          </div>
        </div>

        {/* The single elevated Sign Rail card */}
        <aside aria-label={t("review.signRailTitle")} className="lg:col-span-4 lg:sticky lg:top-20">
          <EditorialSheet elevated className="p-5 sm:p-6 space-y-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="type-title text-ink">{t("review.signRailTitle")}</h2>
              <span data-testid="sign-rail-status" className="inline-flex items-center gap-1.5 type-caption font-medium text-ink">
                <StatusGlyph state={railStatus.state} size={14} decorative />
                {t(railStatus.key)}
              </span>
            </div>

            {/* Certificate: hairline row + proportional TTL bar (no nested box) */}
            <div
              data-testid="certificate-expiry-box"
              className={`space-y-2 border-t pt-3.5 ${
                isExpired && ttlVisible
                  ? "border-garnet-ink"
                  : isExpiringSoon
                    ? "border-saffron-ink"
                    : "border-rule"
              }`}
            >
              <dl>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="type-body-sm text-ink-2">{t("review.certificate")}</dt>
                  <dd>
                    <time
                      data-testid="certificate-countdown-time"
                      dateTime={expiresAt && ttlVisible ? new Date(expiresAt * 1000).toISOString() : undefined}
                      className={`type-body-sm tabular-nums font-medium ${
                        isExpired && ttlVisible ? "text-garnet-ink" : isExpiringSoon ? "text-saffron-ink" : "text-ink-2"
                      }`}
                    >
                      {countdownText}
                    </time>
                  </dd>
                </div>
              </dl>
              {/* TTL meter: recessed well + hairline track, high-contrast fill; absent when no
                  certificate applies (Hazard, preview, no expiry). */}
              {ttlVisible && remainingSecs !== null && !isPreviewOnly && (
                <div
                  role="meter"
                  data-testid="certificate-ttl-meter"
                  aria-label={t("review.cert.ttlLabel")}
                  aria-valuemin={0}
                  aria-valuemax={totalTtlSecs}
                  aria-valuenow={remainingSecs}
                  aria-valuetext={countdownText}
                  className="firn-ttl-track"
                >
                  <div
                    className="firn-ttl-fill"
                    data-tone={isExpired ? "expired" : isExpiringSoon ? "warn" : "rest"}
                    style={{ width: `${Math.round(remainingRatio * 100)}%` }}
                  />
                </div>
              )}
              {ttlVisible && expiresAt !== null && !isExpired && (
                <p className={`type-caption ${isExpiringSoon ? "text-saffron-ink" : "text-ink-3"}`}>
                  {isExpiringSoon
                    ? t("review.expirySoonWarning")
                    : `${t("review.expiresAt")} ${formatUtcTimeOnly(expiresAt)}`}
                </p>
              )}
              <p className="sr-only" role="status" aria-live="polite" data-testid="ttl-live-region">
                {ttlAnnouncement}
              </p>
            </div>

            {/* Decision-critical figures (all in --ink AAA) */}
            <dl className="space-y-2.5 type-body-sm">
              <div className="flex items-baseline justify-between gap-2">
                <dt className="text-ink-2">{t("review.realizableExit")}</dt>
                <dd>
                  <Amount value={activeRealizableBase} denom={ccy} outcome={review.unwindOutcome} className="type-title" />
                </dd>
              </div>
              <div className="flex items-baseline justify-between gap-2">
                <dt className="text-ink-2">{t("review.accountingMark")}</dt>
                <dd>
                  <Amount value={review.onchainMarkBase} denom={ccy} outcome={review.markOutcome} className="type-body-sm" />
                </dd>
              </div>
              <div className="flex items-baseline justify-between gap-2">
                <dt className="text-ink-2">{t("review.inefficiencyGap")}</dt>
                <dd>
                  <Amount
                    value={review.inefficiencyGapBase}
                    denom={ccy}
                    signed
                    outcome={review.unwindOutcome}
                    className="type-body-sm"
                  />
                </dd>
              </div>
            </dl>

            {/* ExecutionId & approval digest (digest chip shows the full 6-hex tail) */}
            <dl className="space-y-3 border-t border-rule pt-3.5">
              <div className="space-y-1">
                <dt className="type-caption text-ink-2">{t("review.executionId")}</dt>
                <dd>
                  <AddressChip address={review.executionId} />
                </dd>
              </div>
              <div className="space-y-1">
                <dt className="type-caption text-ink-2">{t("review.approvalDigest")}</dt>
                <dd>
                  <AddressChip address={review.approvalDigest} head={6} tail={6} data-testid="approval-digest-chip" />
                </dd>
              </div>
            </dl>

            {/* Tier-2 digest confirmation (paste allowed per WCAG 3.3.8; answer never printed here) */}
            {requiresDigestConfirmation && !isExpired && !verdict.isHazardSlab && (
              <div className="space-y-2 border-t-2 border-saffron-mark pt-3">
                <label htmlFor="approval-digest-input" className="block type-body-sm font-medium text-ink">
                  {t("review.verifyDigest")}
                </label>
                <input
                  id="approval-digest-input"
                  data-testid="approval-digest-input"
                  type="text"
                  autoComplete="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  value={digestInput}
                  onChange={(ev) => setDigestInput(ev.target.value)}
                  placeholder={t("review.digestPlaceholder")}
                  aria-describedby="approval-digest-hint"
                  aria-invalid={typedSuffix.length >= 6 && !digestMatched ? true : undefined}
                  className={`w-full rounded-lg border bg-sheet px-3 py-2 type-hash text-ink min-h-10 ${
                    digestMatched ? "border-lagoon-ink" : "border-line-control"
                  }`}
                />
                <p id="approval-digest-hint" className="flex items-center gap-1.5 type-caption text-ink-2">
                  {digestMatched && <StatusGlyph state="succeeded" size={14} decorative />}
                  {digestMatched ? t("review.digestMatched") : t("review.digestMismatch")}
                </p>
              </div>
            )}

            {/* ONE primary Cobalt pill + quiet secondary actions, all behind `exportUnlocked` */}
            <div className="space-y-2.5 pt-1" data-ui-actions="review-sign-rail">
              {isExpired && (
                <Link
                  href="/score"
                  data-testid="sign-resimulate-link"
                  className="firn-pill-cta w-full px-5 py-3 type-body-medium min-h-11"
                >
                  {t("review.resimulate")}
                </Link>
              )}

              <button
                type="button"
                data-testid="sign-execute-btn"
                data-variant="primary"
                data-glow={isSignGlowing ? "true" : undefined}
                data-agent-confirm={consequenceSentence}
                disabled={!exportUnlocked || isVerifying}
                aria-describedby={lockDescribedBy}
                onClick={handleCopyUnsigned}
                className="firn-pill-cta w-full px-5 py-3 type-body-medium min-h-11 whitespace-nowrap"
              >
                {isVerifying ? t("review.export.verifying") : t("review.signAction")}
              </button>

              {lockReasonKey && (
                <p
                  id="export-lock-reason"
                  data-testid="export-lock-reason"
                  className={`type-caption ${
                    lockReasonKey === "review.disabled.digest" ? "text-ink-2" : "text-garnet-ink"
                  }`}
                >
                  {t(lockReasonKey)}
                </p>
              )}

              <div className="flex flex-col gap-1 pt-1">
                <button
                  type="button"
                  data-testid="copy-unsigned-btn"
                  disabled={!exportUnlocked || isVerifying}
                  aria-describedby={lockDescribedBy}
                  onClick={handleCopyUnsigned}
                  className="firn-ghost-btn w-full type-caption min-h-9"
                >
                  {t("review.exportUnsigned")}
                </button>
                <button
                  type="button"
                  data-testid="download-unsigned-btn"
                  disabled={!exportUnlocked || isVerifying}
                  aria-describedby={lockDescribedBy}
                  onClick={handleDownloadUnsigned}
                  className="firn-ghost-btn w-full type-caption min-h-9"
                >
                  {t("review.downloadUnsigned")}
                </button>
              </div>

              <p role="status" className="type-caption text-ink-2">
                {exportError ? (
                  <span className="text-garnet-ink">{exportError.message}</span>
                ) : sealedButWithdrawn ? (
                  <span className="text-garnet-ink">{t("review.sealed.expired")}</span>
                ) : (
                  exportNotice
                )}
              </p>

              {/* Peak-end: sealed confirmation as a hairline section INSIDE the one rail card (no
                  nested card). Shown only while the gate is open for the exact verified tuple. */}
              {sealed && (
                <section
                  data-testid="sealed-confirmation"
                  aria-labelledby="sealed-title"
                  className="space-y-3 border-t border-rule pt-4"
                >
                  <div className="flex items-center gap-2">
                    <StatusGlyph state="final-sealed" size={16} decorative />
                    <h3 id="sealed-title" className="type-body-medium text-ink">
                      {t("review.sealed.title")}
                    </h3>
                  </div>
                  <p className="type-body-sm text-ink">
                    {t("review.sealed.verifyLead")}{" "}
                    <code className="type-hash font-medium text-ink">
                      …{sealed.data.approvalDigest.slice(-6).toLowerCase()}
                    </code>{" "}
                    {t("review.sealed.verifyTail")}
                  </p>
                  {(() => {
                    const { prefix, groups } = digestGroups(sealed.data.approvalDigest);
                    const tailStart = groups.join("").length - 6;
                    let cursor = 0;
                    return (
                      <dl className="space-y-1 border-t border-rule pt-3" data-testid="sealed-digest-row">
                        <dt className="type-caption text-ink-2">{t("review.sealed.digestLabel")}</dt>
                        <dd
                          className="flex flex-wrap gap-x-1.5 gap-y-0.5 type-hash text-ink-2"
                          aria-label={`${t("review.sealed.digestLabel")}: ${sealed.data.approvalDigest.toLowerCase()}`}
                        >
                          {groups.map((group, gIdx) => {
                            const groupStart = cursor;
                            cursor += group.length;
                            return (
                              <span key={`${gIdx}-${group}`} className="whitespace-nowrap">
                                {gIdx === 0 && prefix}
                                {Array.from(group).map((ch, cIdx) =>
                                  groupStart + cIdx >= tailStart ? (
                                    <span key={cIdx} className="font-medium text-ink">
                                      {ch}
                                    </span>
                                  ) : (
                                    <React.Fragment key={cIdx}>{ch}</React.Fragment>
                                  ),
                                )}
                              </span>
                            );
                          })}
                        </dd>
                      </dl>
                    );
                  })()}
                  <div className="flex items-center justify-between gap-2 border-t border-rule pt-3">
                    <span className="type-caption text-ink-2" data-ui-number="true">
                      {t("review.sealed.payloadLabel")} ·{" "}
                      {formatInteger(sealed.data.unsignedTransactions.length, locale)} {t("review.sealed.transactions")}
                    </span>
                    <button
                      type="button"
                      aria-expanded={jsonOpen}
                      aria-controls="unsigned-json-block"
                      onClick={() => setJsonOpen((prev) => !prev)}
                      className="type-caption font-medium text-ink-2 hover:text-ink"
                    >
                      {jsonOpen ? t("review.sealed.hide") : t("review.sealed.show")}
                    </button>
                  </div>
                  {jsonOpen && (
                    <pre
                      id="unsigned-json-block"
                      tabIndex={0}
                      aria-label={t("review.sealed.payloadLabel")}
                      data-testid="unsigned-eip1559-json"
                      className="max-h-56 overflow-y-auto overflow-x-auto whitespace-pre rounded-lg bg-well px-3 py-2.5 type-hash text-ink"
                    >
                      {sealed.data.json}
                    </pre>
                  )}
                </section>
              )}
            </div>
          </EditorialSheet>
        </aside>
      </div>

      {/* Mobile sticky export bar (< 1024px): plan · countdown · net exit · gated CTA */}
      <div
        data-testid="mobile-sign-bar"
        className="lg:hidden fixed inset-x-0 bottom-0 z-20 border-t border-rule bg-sheet px-4 py-3"
      >
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-2 type-caption text-ink-2">
              <span className="type-hash text-ink">{truncateAddress(review.planId, 4, 4)}</span>
              {ttlVisible && remainingSecs !== null && (
                <>
                  <span aria-hidden="true">·</span>
                  <span
                    className={
                      isExpired
                        ? "text-garnet-ink font-medium"
                        : isExpiringSoon
                          ? "text-saffron-ink font-medium tabular-nums"
                          : "tabular-nums"
                    }
                  >
                    {countdownText}
                  </span>
                </>
              )}
            </div>
            <Amount value={activeRealizableBase} denom={ccy} outcome={review.unwindOutcome} className="type-body-medium" />
          </div>
          {isExpired ? (
            <Link href="/score" className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0">
              {t("review.resimulate")}
            </Link>
          ) : (
            <button
              type="button"
              data-testid="mobile-export-btn"
              disabled={!exportUnlocked || isVerifying}
              aria-describedby={lockDescribedBy}
              data-agent-confirm={consequenceSentence}
              onClick={handleCopyUnsigned}
              className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0 whitespace-nowrap"
            >
              {t("review.mobileExport")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
