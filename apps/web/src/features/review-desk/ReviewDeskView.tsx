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

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { SegmentedControl } from "@/components/affectui/segmented-control-clean";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  AlpineBrandMark,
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
import { RISK_THRESHOLDS, computeCeilBpsFromDecimals } from "@/lib/domain/riskThresholds";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import {
  computeMaxTotalFeeWei,
  formatCalldataSummary,
  formatChainLabelFromId,
  formatWeiToEth,
  formatWeiToGwei,
  toChecksumAddress,
} from "@/lib/evm/eip1559Hash";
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

interface ReviewIdentity {
  readonly planId: string;
  readonly executionId: string;
}

export interface ReviewDeskViewProps {
  readonly initialResult: ApiResult<LatestReviewPayload>;
  readonly expectedReview?: ReviewIdentity;
}

function selectReview(result: ApiResult<LatestReviewPayload>, expected?: ReviewIdentity): ReviewDeskData | null {
  if (!result.ok || !result.data.review) return null;
  const review = result.data.review;
  if (!expected) return review;
  return expected.planId && expected.executionId &&
    expected.planId === review.planId && expected.executionId === review.executionId
    ? review
    : null;
}

type ExportState =
  | { readonly kind: "idle" }
  | { readonly kind: "verifying"; readonly key: string }
  | {
      readonly kind: "clipboard_fallback";
      readonly key: string;
      readonly data: VerifiedUnsignedExecution;
      readonly message: string;
    }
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

/** Normalizes every full EVM address to canonical EIP-55 and aligns matching truncated forms. */
function normalizeAddressesEip55(text: string, knownFullAddresses: readonly string[]): string {
  const checksumMap = new Map<string, string>();
  for (const addr of knownFullAddresses) {
    if (/^0x[0-9a-fA-F]{40}$/.test(addr)) {
      const c = toChecksumAddress(addr);
      checksumMap.set(`${c.slice(0, 6).toLowerCase()}…${c.slice(-4).toLowerCase()}`, `${c.slice(0, 6)}…${c.slice(-4)}`);
    }
  }
  const withFull = text.replace(/0x[0-9a-fA-F]{40}\b/g, (m) => toChecksumAddress(m));
  return withFull.replace(/0x[0-9a-fA-F]{4}(?:…|\.\.\.)[0-9a-fA-F]{4}\b/g, (m) => {
    const key = m.replace("...", "…").toLowerCase();
    return checksumMap.get(key) ?? m.replace("...", "…");
  });
}

function collectAlertAddresses(alert: RiskAlertItem): string[] {
  const pool = [
    alert.summary,
    alert.counterfactual ?? "",
    alert.decodedCall ?? "",
    alert.stateDiff ?? "",
    ...alert.evidence.map((e) => e.value),
  ].join(" ");
  return pool.match(/0x[0-9a-fA-F]{40}\b/g) ?? [];
}

interface LensGeometry {
  readonly useLens: boolean;
  readonly markPct: number;
  readonly exitPct: number | null;
  readonly breakPct: number;
  readonly windowLo: number;
  readonly cautionTickPct: number | null;
  readonly capTickPct: number | null;
}

/**
 * Gap Lens geometry in ONE percentage coordinate system shared by the Firn bar, Ice bar, hatched
 * gap, policy reference ticks (100 bps caution / 250 bps cap), and <DimensionLine>.
 */
function computeLens(mark: number, exit: number | null, capBps: number): LensGeometry {
  if (exit === null || !(mark > 0)) {
    return {
      useLens: false,
      markPct: mark > 0 ? 100 : 0,
      exitPct: null,
      breakPct: 0,
      windowLo: 0,
      cautionTickPct: null,
      capTickPct: null,
    };
  }
  const gap = mark - exit;
  const ratio = gap / mark;
  if (gap > 0 && ratio < 0.15) {
    const spreadBps = ratio * 10_000;
    const windowBps = Math.max(capBps + 100, spreadBps <= 400 ? 500 : Math.ceil(spreadBps * 1.25));
    const lo = Math.max(0, mark * (1 - windowBps / 10_000));
    const breakPct = 6;
    const toPct = (v: number) => breakPct + ((v - lo) / (mark - lo)) * (100 - breakPct);
    const cautionVal = mark * (1 - RISK_THRESHOLDS.spreadCautionBps / 10_000);
    const capVal = mark * (1 - capBps / 10_000);
    const cautionTickPct = cautionVal > lo ? toPct(cautionVal) : null;
    const capTickPct = capVal > lo ? toPct(capVal) : null;
    return {
      useLens: true,
      markPct: 100,
      exitPct: toPct(exit),
      breakPct,
      windowLo: lo,
      cautionTickPct,
      capTickPct,
    };
  }
  const max = Math.max(mark, exit, 1);
  return {
    useLens: false,
    markPct: (mark / max) * 100,
    exitPct: (Math.max(0, exit) / max) * 100,
    breakPct: 0,
    windowLo: 0,
    cautionTickPct: null,
    capTickPct: null,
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

const VERIFICATION_STACK: readonly {
  readonly id: string;
  readonly label: string;
  readonly glyph: React.ReactNode;
}[] = [
  {
    id: "revm",
    label: "REVM 43",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path d="M8 1.75L13.5 4.85V11.15L8 14.25L2.5 11.15V4.85L8 1.75Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
        <path d="M8 1.75V8M8 8L13.5 4.85M8 8L2.5 4.85" stroke="currentColor" strokeWidth="1.2" />
      </svg>
    ),
  },
  {
    id: "aave",
    label: "Aave v3",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path d="M3 13.25L8 2.75L13 13.25" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M5.5 9.25H10.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    id: "pendle",
    label: "Pendle v4",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
        <path d="M8 2.5V8L11.75 10.25" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    id: "across",
    label: "Across v3",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path d="M2.25 11.25C4.5 6.25 11.5 6.25 13.75 11.25" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
        <path d="M4.25 12.75C6 9.5 10 9.5 11.75 12.75" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
        <circle cx="8" cy="4.25" r="1.4" fill="currentColor" />
      </svg>
    ),
  },
  {
    id: "uniswap",
    label: "Uniswap v4",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path d="M2.5 12.5C5.25 12.5 5.75 3.5 8 3.5C10.25 3.5 10.75 12.5 13.5 12.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
        <line x1="2.5" y1="12.5" x2="13.5" y2="12.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    id: "safe",
    label: "Safe 1.4.1",
    glyph: (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <rect x="2.5" y="2.5" width="11" height="11" rx="2.25" stroke="currentColor" strokeWidth="1.4" />
        <rect x="6" y="6" width="4" height="4" rx="0.75" fill="currentColor" />
      </svg>
    ),
  },
];

export function ReviewDeskView({ initialResult, expectedReview }: ReviewDeskViewProps) {
  const { locale, t } = usePreferences();
  const mobileDockRef = useRef<HTMLDivElement>(null);
  const [result, setResult] = useState<ApiResult<LatestReviewPayload>>(initialResult);
  const [comparatorTab, setComparatorTab] = useState<"bridge" | "sankey">("bridge");
  const [unwindMode, setUnwindMode] = useState<"solo" | "joint">("solo");
  const [digestInput, setDigestInput] = useState("");
  const [hoveredSankeyNode, setHoveredSankeyNode] = useState<string | null>(null);
  const [focusedSankeyNode, setFocusedSankeyNode] = useState<string | null>(null);
  const highlightedSankeyNode = focusedSankeyNode ?? hoveredSankeyNode;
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
    const nextReview = selectReview(fresh, expectedReview);
    if (!nextReview?.passed || !nextReview.signable || exportCacheKey(nextReview) !== exportGateRef.current.key) {
      exportGateRef.current = { open: false, key: null, expiresAtUnixSecs: null };
    }
    setResult(fresh);
    if (fresh.ok) {
      clockAnchorRef.current = {
        serverAnchorUnixSecs: fresh.data.serverUnixSecs,
        clientAnchorMs: Date.now(),
      };
      setNowUnixSecs(fresh.data.serverUnixSecs);
    }
  }, [expectedReview]);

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

  const review = selectReview(result, expectedReview);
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
              signable: review.signable,
              isPreviewOnly,
              simulationMode: review.simulationMode,
              confirmationTier: review.verdictTier,
              riskAlerts: review.riskAlerts,
              unwindOutcome: review.unwindOutcome,
              markOutcome: review.markOutcome,
              certificateExpiresAtUnixSecs: review.certificateExpiresAtUnixSecs,
              absoluteValueBase: review.absoluteValueBase,
              highValueThresholdBase: RISK_THRESHOLDS.highValueBase,
            }
          : {
              success: false,
              signable: false,
              riskAlerts: [],
              unwindOutcome: "unpriced",
              markOutcome: "unpriced",
              certificateExpiresAtUnixSecs: null,
            },
        nowUnixSecs,
      ),
    [review, isPreviewOnly, nowUnixSecs],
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
  useLayoutEffect(() => {
    exportGateRef.current = {
      open: exportGateOpen,
      key: currentExportKey,
      expiresAtUnixSecs: expiresAt,
    };
    return () => {
      exportGateRef.current = { open: false, key: null, expiresAtUnixSecs: null };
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
  const clipboardFallbackForReview =
    exportState.kind === "clipboard_fallback" &&
    currentExportKey !== null &&
    exportState.key === currentExportKey
      ? exportState
      : null;
  const clipboardFallback =
    clipboardFallbackForReview && exportGateOpen ? clipboardFallbackForReview : null;
  const verifiedPayloadPanel = sealed ?? clipboardFallback;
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
      (exportState.kind === "sealed" || exportState.kind === "clipboard_fallback") &&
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
    // Verify echoed certificate expiry matches this review's certificate verbatim before returning.
    if (res.data.expiresAtUnixSecs !== expectedExpiresAt) {
      setExportState({ kind: "error", key, message: t("review.export.invalid") });
      return null;
    }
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
      key === null ||
      expectedExpiresAt === null ||
      data.expiresAtUnixSecs !== expectedExpiresAt ||
      !gateStillOpenFor(key)
    ) {
      return;
    }
    try {
      // Await clipboard write BEFORE sealing as "Exported. Sign on your device." (Astra hold #4).
      await navigator.clipboard.writeText(data.json);
      if (!gateStillOpenFor(key)) return;
      setExportState({ kind: "sealed", key, data });
      setJsonOpen(true);
      setExportNotice(t("review.export.copied"));
    } catch {
      if (!gateStillOpenFor(key)) return;
      setExportState({
        kind: "clipboard_fallback",
        key,
        data,
        message: t("review.export.clipboardUnavailable"),
      });
      setJsonOpen(true);
      setExportNotice(null);
    }
  }, [exportGateOpen, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

  const handleDownloadUnsigned = useCallback(async () => {
    if (!exportGateOpen || !review || !gateStillOpenFor(currentExportKey)) return;
    const key = currentExportKey;
    const expectedExpiresAt = review.certificateExpiresAtUnixSecs;
    const data = await obtainVerifiedPayload();
    if (
      !data ||
      key === null ||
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
    setExportState({ kind: "sealed", key, data });
    setJsonOpen(true);
    setExportNotice(t("review.export.downloaded"));
  }, [exportGateOpen, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

  const focusDigestConfirmation = useCallback(() => {
    const el = document.getElementById("approval-digest-input");
    if (!el) return;
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    el.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
    el.focus({ preventScroll: true });
  }, []);

  const scrollToSealedReceipt = useCallback(() => {
    const el = document.getElementById("sealed-confirmation");
    if (!el) return;
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    el.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    el.focus({ preventScroll: true });
  }, []);

  const revealFocusedControl = (event: React.FocusEvent<HTMLDivElement>) => {
    const dock = mobileDockRef.current;
    const target = event.target;
    if (!dock || dock.contains(target) || !target.matches(":focus-visible")) return;

    // Native tab scrolling can leave a target behind a fixed dock that wraps in this locale.
    window.requestAnimationFrame(() => {
      if (document.activeElement !== target || !dock.isConnected) return;
      const dockBounds = dock.getBoundingClientRect();
      if (dockBounds.height === 0) return;
      const overlap = target.getBoundingClientRect().bottom - dockBounds.top + 8;
      if (overlap > 0) window.scrollBy({ top: overlap, behavior: "instant" });
    });
  };

  const [copiedHashKey, setCopiedHashKey] = useState<string | null>(null);
  const handleCopyText = useCallback(async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedHashKey(key);
      window.setTimeout(() => setCopiedHashKey((prev) => (prev === key ? null : prev)), 1600);
    } catch {
      setCopiedHashKey(null);
    }
  }, []);

  // Fail-Closed HTTP 503 Offline State
  if (!result.ok) {
    return (
      <div key="review-offline" className="workbench-content workbench-route-content space-y-6">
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
    { id: "s-sim", key: "step.simulate" },
    { id: "s-review", key: "step.review" },
    { id: "s-export", key: "step.export" },
    { id: "s-ext-sign", key: "step.signExternally" },
  ];

  if (expectedReview && !review) {
    return (
      <EditorialSheet as="section" aria-labelledby="review-identification-heading" className="workbench-content workbench-route-content space-y-4">
        <h1 id="review-identification-heading" className="type-page-title text-ink">
          {t("review.handoff.unavailable")}
        </h1>
        <p role="status" className="max-w-2xl type-body text-ink-2">{t("review.handoff.detail")}</p>
        <div className="flex flex-wrap items-center gap-3">
          <Link href="/score" className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11">
            {t("review.handoff.backToScore")}
          </Link>
          <Link href="/" className="firn-ghost-btn min-h-11 px-3 type-body-sm">
            {t("review.handoff.openLatest")}
          </Link>
        </div>
      </EditorialSheet>
    );
  }

  // Honest Empty State before any simulation has run (ghosted lifecycle strip)
  if (!review || result.data.status === "empty") {
    return (
      <div key="review-empty" className="workbench-content workbench-route-content space-y-6">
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
  const hasJointQuote = review.hasJointQuote !== false && review.jointRealizableBase !== null;
  const jointUnavailable = unwindMode === "joint" && !hasJointQuote;
  const activeRealizableBase =
    unwindMode === "joint" && hasJointQuote ? review.jointRealizableBase : review.swapRealizableBase;
  const activeBasisLabel =
    unwindMode === "joint" && hasJointQuote ? t("review.jointUnwind") : t("review.soloUnwind");
  const markNum = Number(review.onchainMarkBase ?? "0");
  const soloExitNum = review.swapRealizableBase !== null ? Number(review.swapRealizableBase) : null;
  const exitNum = activeRealizableBase !== null ? Number(activeRealizableBase) : null;
  const soloBasisLabel = t("review.soloUnwind");
  const soloGapBase = review.onchainMarkBase !== null && soloExitNum !== null
    ? review.inefficiencyGapBase ?? (soloExitNum - markNum).toFixed(2)
    : null;
  const soloGapBps = review.onchainMarkBase !== null && soloExitNum !== null
    ? review.inefficiencyGapBps ?? computeCeilBpsFromDecimals(review.onchainMarkBase, review.swapRealizableBase)
    : null;
  const jointDelta =
    unwindMode === "joint" && hasJointQuote && exitNum !== null && soloExitNum !== null
      ? exitNum - soloExitNum
      : 0;
  // Reconcile gap amount and bps to the active basis (Solo vs. Joint) everywhere on Review Desk.
  // When computing bps client-side, use policy-boundary upward ceiling integer rounding matching
  // `hpm-kernel/src/risk_guards.rs:105` so UI never understates spread (e.g. 138 vs 139 bps).
  const activeGapBase: string | null =
    exitNum !== null && review.onchainMarkBase !== null
      ? (unwindMode === "solo" || jointUnavailable) && review.inefficiencyGapBase !== null
        ? review.inefficiencyGapBase
        : (exitNum - markNum).toFixed(2)
      : null;
  const activeGapBps: number | null =
    exitNum !== null && markNum > 0
      ? (unwindMode === "solo" || jointUnavailable) && review.inefficiencyGapBps !== null
        ? review.inefficiencyGapBps
        : computeCeilBpsFromDecimals(review.onchainMarkBase, activeRealizableBase)
      : null;
  const effectiveCapBps = review.mandateCapBps ?? RISK_THRESHOLDS.spreadCapBps;
  const effectiveCapLabel =
    review.mandateCapBps != null
      ? `${formatInteger(effectiveCapBps, locale)} ${t("review.gapPolicyMandateCap")}`
      : t("review.gapPolicyCap");
  const lens = computeLens(markNum, exitNum, effectiveCapBps);

  const pinnedBlocksDisplay =
    review.pinnedBlocks.length > 0
      ? formatBlockPinList(review.pinnedBlocks, locale)
      : review.backendLabel;

  // Truthful 4-stage lifecycle: Simulate -> Review -> Export -> Sign externally.
  // Local export completes Export and parks Sign externally at awaiting-approval (NEVER done!).
  const stepStates: Record<string, StatusGlyphState> = {
    "s-sim":
      verdict.code === "simulation_reverted"
        ? "failed"
        : isExpired
          ? "caution"
          : "final-sealed",
    "s-review":
      verdict.code === "simulation_reverted"
        ? "not-started"
        : verdict.isHazardSlab
          ? "critical"
          : isExpired
            ? "skipped"
            : isPreviewOnly || verdict.code === "not_signable"
              ? "caution"
              : requiresDigestConfirmation && !digestMatched && !sealed
                ? "caution"
                : "final-sealed",
    "s-export": sealed
      ? "final-sealed"
      : verdict.code === "simulation_reverted"
        ? "not-started"
        : verdict.isHazardSlab || isExpired || verdict.code === "not_signable"
          ? "failed"
          : isPreviewOnly
            ? "skipped"
            : requiresDigestConfirmation && !digestMatched
              ? "awaiting-approval"
              : "live",
    "s-ext-sign": sealed ? "awaiting-approval" : "not-started",
  };
  const stepItems: readonly StepItem[] = lifecycleLabels.map((s) => ({
    id: s.id,
    label: t(s.key),
    state: stepStates[s.id] ?? "not-started",
  }));

  const verdictLead = (() => {
    if (sealed) return t("review.verdict.exported");
    switch (verdict.code) {
      case "critical_blocked":
        return t("review.verdict.critical");
      case "preview_only":
        return t("review.verdict.previewOffline");
      case "not_signable":
        return t("review.verdict.notSignable");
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
    if (sealed) return t("review.context.exported");
    if (verdict.code === "preview_only") return t("review.context.previewOffline");
    if (verdict.code === "not_signable") return t("review.context.notSignable");
    if (verdict.code === "certificate_expired") return t("review.context.expired");
    if (verdict.code === "simulation_reverted") return t("review.context.reverted");
    if (verdict.code === "exit_incomplete") {
      const markTxt = review.onchainMarkBase === null
        ? t("fin.unpriced")
        : formatDecimalString(review.onchainMarkBase, { locale });
      return `${t("review.accountingMark")} ${markTxt} ${ccy}; ${t("review.context.exitLocked")}`;
    }
    const exitText = review.swapRealizableBase === null
      ? t("fin.unpriced")
      : formatDecimalString(review.swapRealizableBase, { locale });
    const gasText = formatDecimalString(review.gasBreakdown.totalFeeBase, { locale });
    const gapText =
      soloGapBps !== null ? formatBps(soloGapBps, locale, { decimals: 0 }) : "—";
    return `${t("review.context.net")} ${exitText} ${ccy} ${t("review.context.realizableAfter")} ${gasText} ${ccy} ${t("review.context.gas")}; ${gapText} ${t("review.context.spread")} (${soloBasisLabel}).`;
  })();

  const cautionReasons: string[] = [];
  if (verdict.code === "cautions_or_high_value" || verdict.code === "exit_incomplete") {
    for (const alert of review.riskAlerts) {
      if (!alert.blocks_approval && alert.severity === "warning") cautionReasons.push(alert.summary);
    }
    if (verdict.code === "exit_incomplete") cautionReasons.push(t("review.caution.exitIncomplete"));
    if (review.absoluteValueBase >= RISK_THRESHOLDS.highValueBase) {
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
  if (unwindMode === "joint" && Math.abs(jointDelta) >= 0.01) {
    waterfallSteps.push({
      id: "joint-netting",
      label: t("review.bridge.jointNetting"),
      note: `${t("review.bridge.jointNettingNote")} ${formatDecimalString(jointDelta.toFixed(2), { locale, signed: true })} ${ccy}`,
      delta: jointDelta,
      tone: jointDelta > 0 ? "gain" : "cost",
      testId: "bridge-joint-netting-row",
      value: <Amount value={jointDelta.toFixed(2)} signed className="type-body-sm" />,
    });
  }

  // Reconcile Sankey values with active basis (Solo vs. Joint)
  const activeFriction = exitNum !== null ? Math.max(0, markNum - exitNum) : 0;
  const activeSankeyNodes = review.sankeyNodes.map((n) => {
    if (n.kind === "leakage") {
      return { ...n, markValue: activeFriction, exitValue: activeFriction };
    }
    if (n.kind === "intermediate" || n.kind === "output") {
      return { ...n, exitValue: exitNum !== null ? Math.max(0, exitNum) : n.exitValue };
    }
    return n;
  });
  const activeSankeyLinks = review.sankeyLinks.map((link) => {
    if (link.isLeakage) {
      return { ...link, markValue: activeFriction, exitValue: activeFriction };
    }
    if (link.target === "sk-out") {
      return { ...link, exitValue: exitNum !== null ? Math.max(0, exitNum) : link.exitValue };
    }
    return link;
  });

  const blockingAlerts = review.riskAlerts.filter((a) => a.blocks_approval);
  const blockingAlert = blockingAlerts[0];
  const blockingAlertAddrs = blockingAlert ? collectAlertAddresses(blockingAlert) : [];
  const consequenceSentence = `Exports unsigned ExecutionId ${truncateAddress(review.executionId)} for plan ${truncateAddress(review.planId)} (${review.swapRealizableBase ?? "exit unavailable"} ${ccy} realizable) after a verified POST /v1/execute.`;

  const railStatus: { state: StatusGlyphState; key: MessageKey } = sealed
    ? { state: "final-sealed", key: "review.cert.exported" }
    : isPreviewOnly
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
  const evidenceValue = (raw: string, knownAddrs: readonly string[] = []): string => {
    if (isUint256Max(raw)) return unlimitedLabel;
    if (raw === "true") return t("review.hazard.yes");
    if (raw === "false") return t("review.hazard.no");
    return normalizeAddressesEip55(
      humanizeUint256Max(raw, unlimitedLabel).replace(/\s->\s/g, " → "),
      knownAddrs,
    );
  };

  const decodedCallRows = (alert: RiskAlertItem): HairlineRow[] => {
    if (!alert.decodedCall) return [];
    const addrs = collectAlertAddresses(alert);
    const parts = splitDecodedCall(alert.decodedCall);
    if (!parts) {
      return [{ id: "call", term: t("review.hazard.function"), detail: evidenceValue(alert.decodedCall, addrs), mono: true }];
    }
    return [
      { id: "fn", term: t("review.hazard.function"), detail: parts.fn, mono: true },
      ...parts.args.map((arg, idx) => ({
        id: `arg-${idx}`,
        term: arg.key ?? `${t("review.hazard.argument")} ${idx + 1}`,
        detail: evidenceValue(arg.value, addrs),
        mono: !isUint256Max(arg.value),
        tone: isUint256Max(arg.value) ? ("garnet" as const) : ("default" as const),
      })),
    ];
  };

  const stateDiffRows = (alert: RiskAlertItem): HairlineRow[] => {
    if (!alert.stateDiff) return [];
    const addrs = collectAlertAddresses(alert);
    return alert.stateDiff
      .split(/\n|;\s*/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line, idx) => {
        const sep = line.lastIndexOf("]: ") >= 0 ? line.lastIndexOf("]: ") + 1 : line.indexOf(": ");
        const rawTerm = sep > 0 ? line.slice(0, sep) : `${t("review.hazard.stateDiff")} ${idx + 1}`;
        const term = normalizeAddressesEip55(rawTerm, addrs);
        const detail = sep > 0 ? line.slice(sep + 1).replace(/^:\s*/, "") : line;
        return {
          id: `diff-${idx}`,
          term: (
            <span className="type-hash" title={term}>
              {wrapAtBrackets(term)}
            </span>
          ),
          detail: evidenceValue(detail, addrs),
          tone: "garnet" as const,
        };
      });
  };

  const evidenceRows = (alert: RiskAlertItem): HairlineRow[] => {
    const addrs = collectAlertAddresses(alert);
    return alert.evidence.map((row) => ({
      id: row.key,
      term: humanizeIdentifier(row.key),
      detail: evidenceValue(row.value, addrs),
      mono: !isUint256Max(row.value) && /^0x|^\d{6,}|:/.test(row.value),
      tone: isUint256Max(row.value) ? ("garnet" as const) : ("default" as const),
    }));
  };

  const scoreStepHref = blockingAlert
    ? `/score?step=${encodeURIComponent(blockingAlert.stepRef)}`
    : "/score";

  const hasPanorama = (verdict.code === "ready_to_sign" || Boolean(sealed)) && !isPreviewOnly;
  const exitPillMetric =
    review.swapRealizableBase !== null
      ? `${formatDecimalString(review.swapRealizableBase, { locale })} ${ccy}`
      : t("fin.exitUnavailable");
  const flowPillMetric =
    soloGapBps !== null
      ? `−${formatBps(soloGapBps, locale, { decimals: 0 })}`
      : `${formatInteger(review.sankeyNodes.length, locale)}`;
  const assetsPillMetric = `${formatInteger(review.flows.length, locale)} ${t("review.assetsShort")}`;
  const guardsPillMetric = `${guardsPassed}/${review.guards.length}`;
  const exportAction = (
    <button
      type="button"
      data-testid="sign-execute-btn"
      data-variant="primary"
      data-glow={isSignGlowing ? "true" : undefined}
      data-agent-confirm={consequenceSentence}
      disabled={!exportUnlocked || isVerifying}
      aria-describedby={lockDescribedBy}
      onClick={handleCopyUnsigned}
      className={`review-desktop-export firn-pill-cta min-h-11 px-5 py-3 type-body-medium ${hasPanorama ? "review-horizon-action" : "w-full"}`}
    >
      {isVerifying ? t("review.export.verifying") : t("review.signAction")}
    </button>
  );

  return (
    <div
      key={`review-${review.planId}`}
      data-panorama={hasPanorama ? "true" : undefined}
      className="review-desk pb-36 sm:pb-28 lg:pb-8 min-w-0"
      onFocusCapture={revealFocusedControl}
    >
      {isDemo && <div className="workbench-content"><DemoModeBanner /></div>}

      <div className={hasPanorama ? "review-opening" : "workbench-content workbench-route-content"}>
        {verdict.isHazardSlab && blockingAlert ? (
          <HazardSlab
            title={t("review.verdict.critical")}
            summary={normalizeAddressesEip55(blockingAlert.summary, blockingAlertAddrs)}
            counterfactualLabel={t("review.hazardCounterfactual")}
            counterfactualDetail={normalizeAddressesEip55(
              blockingAlert.counterfactual ?? t("review.hazard.fallbackCounterfactual"),
              blockingAlertAddrs,
            )}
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
                  className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-11"
                >
                  {t("review.hazard.openStep")}
                </Link>
              </div>
              <p className="type-caption text-ink-2 max-w-sm">{t("review.hazard.nonOverridable")}</p>
            </div>
          </HazardSlab>
        ) : (
          <VerdictHeroBand
            tone={hasPanorama ? "glacier" : "caution"}
            layout={hasPanorama ? "panorama" : "band"}
            sealed={hasPanorama}
            sealKey={sealed ? `${review.planId}-sealed` : review.planId}
            glyph={
              isExpired || verdict.code === "simulation_reverted" || verdict.code === "not_signable"
                ? "failed"
                : isPreviewOnly
                  ? "skipped"
                  : "caution"
            }
            headline={verdictLead}
            summary={verdictContext}
            reasonsSlot={
              !sealed && cautionReasons.length > 0 && !isExpired && !isPreviewOnly ? (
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
                  {requiresDigestConfirmation && !digestMatched && (
                    <p className="type-caption text-ink-2">{t("review.caution.digestHint")}</p>
                  )}
                </div>
              ) : undefined
            }
            metaSlot={
              <div className={`review-verdict-meta flex flex-wrap items-center gap-x-2.5 gap-y-1 type-caption ${hasPanorama ? "review-verdict-meta-panorama" : ""}`}>
                <span
                  className={
                    hasPanorama
                      ? "inline-flex items-center gap-1 text-on-glacier/85"
                      : "inline-flex items-center gap-1.5 rounded-md px-2.5 py-0.5 bg-well text-ink border border-rule"
                  }
                >
                  <span>{t("review.planLabel")}</span>
                  <span className="type-hash">{truncateAddress(review.planId, 6, 4)}</span>
                </span>
                {hasPanorama && ttlVisible && remainingSecs !== null && (
                  <>
                    <span aria-hidden="true" className="opacity-50">·</span>
                    <span className="review-verdict-expiry tabular-nums" data-warning={isExpiringSoon}>
                      {countdownText}
                    </span>
                  </>
                )}
                {hasPanorama && <span aria-hidden="true" className="opacity-50">·</span>}
                <span
                  data-testid="hero-block-anchor"
                  data-ui-number="true"
                  className={hasPanorama ? "text-on-glacier/85" : "text-ink-2"}
                >
                  {locale === "de-CH" ? `${t("review.pinnedAt")} · ` : `${t("review.pinnedAt")} `}
                  {review.pinnedBlocks.length > 0
                    ? review.pinnedBlocks.map((b, idx) => (
                        <React.Fragment key={`${b.chain}-${b.number}`}>
                          {idx > 0 && " · "}
                          {locale === "de-CH" ? `${b.chain}-Block ` : `${b.chain} `}
                          <span className="type-hash">#{formatInteger(b.number, locale)}</span>
                        </React.Fragment>
                      ))
                    : review.backendLabel}
                </span>
              </div>
            }
            actionSlot={
              hasPanorama ? (
                <div className="review-horizon-actions">
                  {sealed ? (
                    <>
                      <button
                        type="button"
                        data-testid="hero-inspect-receipt-btn"
                        onClick={scrollToSealedReceipt}
                        className="review-desktop-export firn-pill-cta review-horizon-action min-h-11 px-5 py-3 type-body-medium"
                      >
                        {t("review.inspectReceipt")}
                      </button>
                      <button
                        type="button"
                        data-testid="hero-copy-again-btn"
                        onClick={handleCopyUnsigned}
                        className="review-horizon-link type-body-medium"
                      >
                        {t("review.copyPayloadAgain")}
                      </button>
                    </>
                  ) : (
                    <>
                      {exportAction}
                      <a href="#review-export-title" className="review-horizon-link type-body-medium">
                        {t("review.goToCertificate")}
                      </a>
                    </>
                  )}
                </div>
              ) : isExpired ? (
                <Link
                  href="/score"
                  data-testid="resimulate-primary-btn"
                  className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-11"
                >
                  {t("review.resimulate")}
                </Link>
              ) : !sealed &&
                requiresDigestConfirmation &&
                !digestMatched &&
                !isPreviewOnly &&
                verdict.canSign ? (
                <button
                  type="button"
                  data-testid="caution-confirm-digest-btn"
                  onClick={focusDigestConfirmation}
                  className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-11"
                >
                  {t("review.caution.reviewAndConfirm")}
                </button>
              ) : undefined
            }
          />
        )}
      </div>

      {hasPanorama && (
        <section aria-label={t("review.stackAria")} className="review-stack-strip">
          <div className="workbench-content">
            <ul className="review-stack-list">
              {VERIFICATION_STACK.map((item) => (
                <li key={item.id} className="review-stack-item">
                  {item.glyph}
                  <span>{item.label}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      )}

      <div
        className={hasPanorama ? "review-constellation-band" : "workbench-content review-workspace-top"}
        data-sealed={verifiedPayloadPanel ? "true" : undefined}
      >
        <div
          className={hasPanorama ? "review-certificate-scene" : undefined}
          data-sealed={verifiedPayloadPanel ? "true" : undefined}
          data-testid={hasPanorama ? "review-certificate-scene" : undefined}
        >
        {hasPanorama && !verifiedPayloadPanel && (
          <>
            <svg
              className="review-constellation-rays"
              viewBox="0 0 100 100"
              preserveAspectRatio="none"
              aria-hidden="true"
            >
              {/* Four clean diagonal hairline rays converging on the centerpiece instrument */}
              <line x1="38.2" y1="37.5" x2="0" y2="7.5" className="review-ray-primary" vectorEffect="non-scaling-stroke" />
              <line x1="38.2" y1="62.5" x2="0" y2="92.5" className="review-ray-primary" vectorEffect="non-scaling-stroke" />
              <line x1="61.8" y1="37.5" x2="100" y2="7.5" className="review-ray-primary" vectorEffect="non-scaling-stroke" />
              <line x1="61.8" y1="62.5" x2="100" y2="92.5" className="review-ray-primary" vectorEffect="non-scaling-stroke" />
            </svg>
            <div className="review-constellation-dots" aria-hidden="true">
              <span className="review-ray-node review-ray-node-ul-in" />
              <span className="review-ray-node review-ray-node-ll-in" />
              <span className="review-ray-node review-ray-node-ur-in" />
              <span className="review-ray-node review-ray-node-lr-in" />
              <span className="review-ray-node review-ray-node-mid review-ray-node-ul-out" />
              <span className="review-ray-node review-ray-node-mid review-ray-node-ll-out" />
              <span className="review-ray-node review-ray-node-mid review-ray-node-ur-out" />
              <span className="review-ray-node review-ray-node-mid review-ray-node-lr-out" />
            </div>
          </>
        )}
        <aside aria-labelledby="review-export-title">
          <EditorialSheet elevated className="review-decision" data-testid="review-decision">
            <header className="review-decision-heading">
              <div className="flex items-center gap-2.5 min-w-0">
                {hasPanorama && (
                  <span className="review-card-emblem" aria-hidden="true">
                    <AlpineBrandMark size={16} />
                  </span>
                )}
                <div className="min-w-0">
                  <h2 id="review-export-title" className="review-card-title type-title review-anchor" tabIndex={-1}>{t("review.signRailTitle")}</h2>
                  {hasPanorama && !verifiedPayloadPanel && (
                    <p className="review-card-subtitle type-caption" data-ui-number="true">
                      {soloBasisLabel} · {guardsPassed}/{review.guards.length} {t("review.guardsShort")}
                    </p>
                  )}
                </div>
              </div>
              <span data-testid="sign-rail-status" className="inline-flex items-center gap-1.5 type-caption font-medium text-ink shrink-0">
                <StatusGlyph state={railStatus.state} size={14} decorative />
                {t(railStatus.key)}
              </span>
            </header>
            <div className="review-decision-body">
              <div className="review-decision-chamber">
                {hasPanorama && !verifiedPayloadPanel && (
                  <div className="review-chamber-bubble" data-ui-number="true">
                    <span>{t("review.planLabel")} {truncateAddress(review.planId, 6, 4)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{pinnedBlocksDisplay}</span>
                  </div>
                )}
                {/* The export summary describes the reviewed simulation. Joint stays in the evidence panel. */}
                <dl className="review-decision-values type-body-sm">
                  <div className="review-decision-amount">
                    <dt className="text-ink-2">
                      <span>{t("review.realizableExit")}</span>
                      {!(hasPanorama && !verifiedPayloadPanel) && (
                        <span className="block type-caption text-ink-3">{soloBasisLabel}</span>
                      )}
                    </dt>
                    <dd>
                      <Amount
                        value={review.swapRealizableBase}
                        denom={ccy}
                        outcome={review.unwindOutcome}
                        data-testid="rail-exit-figure"
                        className="type-figure"
                      />
                    </dd>
                  </div>
                </dl>
                <div className="review-chamber-inset">
                  {!verdict.isHazardSlab && hasPanorama && !verifiedPayloadPanel && (
                    <div
                      data-testid="certificate-expiry-box"
                      className="review-chamber-expiry"
                    >
                      <div className="review-chamber-pill">
                        <StatusGlyph state={railStatus.state} size={12} decorative />
                        <span>{t("review.certificate")}</span>
                        <span aria-hidden="true">·</span>
                        <time
                          data-testid="certificate-countdown-time"
                          dateTime={expiresAt && ttlVisible ? new Date(expiresAt * 1000).toISOString() : undefined}
                          className="tabular-nums"
                        >
                          {countdownText}
                        </time>
                      </div>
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
                      <p className="sr-only" role="status" aria-live="polite" data-testid="ttl-live-region">
                        {ttlAnnouncement}
                      </p>
                    </div>
                  )}
                  <dl className="review-chamber-kvs type-body-sm">
                    <div className="review-chamber-kv">
                      <dt className="text-ink-2">{t("review.accountingMark")}</dt>
                      <dd>
                        <Amount value={review.onchainMarkBase} denom={ccy} outcome={review.markOutcome} className="type-body-sm" />
                      </dd>
                    </div>
                    <div className="review-chamber-kv">
                      <dt className="text-ink-2">{t("review.inefficiencyGap")}</dt>
                      <dd className="inline-flex items-baseline gap-1.5" data-testid="rail-gap-figure">
                        <Amount
                          value={soloGapBase}
                          denom={ccy}
                          signed
                          outcome={review.unwindOutcome}
                          className="type-body-sm"
                        />
                        {soloGapBps !== null && (
                          <span className="type-caption text-ink-2" data-ui-number="true">
                            ({formatBps(soloGapBps, locale, { decimals: 0 })})
                          </span>
                        )}
                      </dd>
                    </div>
                  </dl>
                </div>
                {!verdict.isHazardSlab && !(hasPanorama && !verifiedPayloadPanel) && (
                  <div
                    data-testid="certificate-expiry-box"
                    className={`review-decision-certificate space-y-2 border-t pt-3.5 ${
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
                )}
              </div>
              {verdict.isHazardSlab ? (
                <div className="review-decision-actions space-y-3" data-ui-actions="hazard-rail-actions">
                  <p id="export-lock-reason" data-testid="export-lock-reason" className="type-body-sm font-medium text-garnet-ink">
                    {t("review.disabled.hazard")}
                  </p>
                  {blockingAlert && (
                    <p className="type-caption text-ink-2">
                      {normalizeAddressesEip55(blockingAlert.summary, blockingAlertAddrs)}
                    </p>
                  )}
                  <Link
                    href={scoreStepHref}
                    data-testid="rail-open-step-link"
                    className="review-desktop-export firn-ghost-btn border border-line-control rounded-full w-full px-5 py-2.5 type-body-sm font-medium text-ink min-h-11"
                  >
                    {t("review.hazard.openStep")}
                  </Link>
                </div>
              ) : (
                <>
                  <div className="review-decision-actions space-y-2" data-ui-actions="review-sign-rail">
                    {unwindMode === "joint" && (
                      <p className="type-caption text-ink-2" data-testid="certified-basis-note">
                        {t("review.certifiedBasisNote")}
                      </p>
                    )}

                    {isExpired && (
                      <Link
                        href="/score"
                        data-testid="sign-resimulate-link"
                        className="review-desktop-export firn-pill-cta w-full px-5 py-3 type-body-medium min-h-11"
                      >
                        {t("review.resimulate")}
                      </Link>
                    )}

                    {!hasPanorama && exportAction}

                    {hasPanorama && !sealed && !isExpired ? (
                      <div className="review-card-footer">
                        <div className="review-card-footer-meta">
                          <span className="inline-flex items-center gap-1.5 type-caption text-ink-2">
                            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true" className="text-glacier shrink-0">
                              <path d="M12 1.5C12.85 7.4 16.6 11.15 22.5 12C16.6 12.85 12.85 16.6 12 22.5C11.15 16.6 7.4 12.85 1.5 12C7.4 11.15 11.15 7.4 12 1.5Z" fill="currentColor" />
                            </svg>
                            <span>{t("review.satelliteZeroCustody")}</span>
                          </span>
                          <button
                            type="button"
                            data-testid="download-unsigned-btn"
                            disabled={!exportUnlocked || isVerifying}
                            aria-describedby={lockDescribedBy}
                            onClick={handleDownloadUnsigned}
                            className="review-card-download-btn type-caption"
                          >
                            {t("review.downloadUnsigned")}
                          </button>
                        </div>
                        <button
                          type="button"
                          data-testid="certificate-export-btn"
                          disabled={!exportUnlocked || isVerifying}
                          aria-describedby={lockDescribedBy}
                          onClick={handleCopyUnsigned}
                          className="review-desktop-export review-card-cta w-full min-h-11 type-body-sm"
                        >
                          <span className="truncate">{isVerifying ? t("review.export.verifying") : t("review.signAction")}</span>
                          <span className="review-card-cta-icon" aria-hidden="true">
                            <svg width="13" height="13" viewBox="0 0 16 16" fill="none">
                              <path d="M3 8.25L13 3L9.5 13L7.5 8.75L3 8.25Z" fill="currentColor" />
                            </svg>
                          </span>
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        data-testid="download-unsigned-btn"
                        disabled={!exportUnlocked || isVerifying}
                        aria-describedby={lockDescribedBy}
                        onClick={handleDownloadUnsigned}
                        className="firn-ghost-btn rounded-lg w-full type-caption min-h-10"
                      >
                        {t("review.downloadUnsigned")}
                      </button>
                    )}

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

                    {(exportError || sealedButWithdrawn || exportNotice) && (
                      <p role="status" className="type-caption text-ink-2">
                        {exportError ? (
                          <span className="text-garnet-ink">{exportError.message}</span>
                        ) : sealedButWithdrawn ? (
                          <span className="text-garnet-ink">{t("review.sealed.expired")}</span>
                        ) : (
                          exportNotice
                        )}
                      </p>
                    )}
                  </div>
                </>
              )}
            </div>
            {verifiedPayloadPanel && (
              <section
                id="sealed-confirmation"
                tabIndex={-1}
                data-testid={sealed ? "sealed-confirmation" : "clipboard-fallback-panel"}
                aria-labelledby="sealed-title"
                className="scroll-mt-20 space-y-4 border-t border-rule pt-4"
              >
                <div className="flex items-center gap-2">
                  <StatusGlyph
                    state={sealed ? "final-sealed" : "caution"}
                    size={16}
                    decorative
                  />
                  <h3 id="sealed-title" className="type-body-medium text-ink">
                    {sealed ? t("review.sealed.title") : t("review.sealed.fallbackTitle")}
                  </h3>
                </div>
                {clipboardFallback ? (
                  <p
                    role="alert"
                    data-testid="clipboard-fallback-alert"
                    className="rounded-lg border border-saffron-ink bg-saffron-wash px-3 py-2 type-caption font-medium text-saffron-ink"
                  >
                    {clipboardFallback.message}
                  </p>
                ) : (
                  <p className="type-body-sm text-ink-2">{t("review.sealed.hwInstruction")}</p>
                )}

                {/* Spacious 2-column ledger sheet: decoded verification fields left, unsigned EIP-1559 JSON right */}
                <div className="review-sealed-grid">
                  <div className="min-w-0 space-y-4">
                {verifiedPayloadPanel.data.txSummaries.map((tx, txIdx) => {
                  const { prefix: hashPrefix, groups: hashGroups } = digestGroups(tx.signingHash);
                  const tailStart = hashGroups.join("").length - 6;
                  let cursor = 0;
                  const chainLabel = formatChainLabelFromId(tx.chainId);
                  const maxTotalFeeWei = computeMaxTotalFeeWei(tx.gasLimit, tx.maxFeePerGasWei);
                  const renderGroupedAddress = (addr: string, testId?: string) => {
                    const body = addr.startsWith("0x") ? addr.slice(2) : addr;
                    const chunks = body.match(/.{1,4}/g) ?? [body];
                    return (
                      <dd
                        className="flex flex-wrap gap-x-1.5 gap-y-0.5 type-hash text-ink-2"
                        aria-label={addr}
                        data-testid={testId}
                      >
                        {chunks.map((chunk, cIdx) => {
                          const isEdge = cIdx === 0 || cIdx === chunks.length - 1;
                          return (
                            <span
                              key={`${cIdx}-${chunk}`}
                              className={`whitespace-nowrap ${isEdge ? "font-medium text-ink" : ""}`}
                            >
                              {cIdx === 0 && addr.startsWith("0x") ? "0x" : ""}
                              {chunk}
                            </span>
                          );
                        })}
                      </dd>
                    );
                  };
                  return (
                    <div
                      key={`${tx.txIndex}-${tx.signingHash}`}
                      data-testid="sealed-tx-summary"
                      className="space-y-2 border-t border-rule pt-3"
                    >
                      {verifiedPayloadPanel.data.txSummaries.length > 1 && (
                        <div className="type-caption font-medium text-ink-2" data-ui-number="true">
                          {t("review.sealed.txHeading")} #{txIdx + 1}
                        </div>
                      )}
                      <dl className="divide-y divide-rule type-caption">
                        <div className="flex items-baseline justify-between gap-3 py-1.5">
                          <dt className="text-ink-2 shrink-0">{t("review.sealed.txChain")}</dt>
                          <dd className="text-ink font-medium text-end" data-ui-number="true">
                            {chainLabel}
                          </dd>
                        </div>
                        {tx.from && (
                          <div className="space-y-1 py-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <dt className="text-ink-2">{t("review.sealed.txFrom")}</dt>
                              <button
                                type="button"
                                onClick={() => handleCopyText(`from-${txIdx}`, tx.from ?? "")}
                                className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-md px-2 py-0.5 type-caption text-ink-2 hover:bg-well hover:text-ink max-lg:min-h-11"
                              >
                                {copiedHashKey === `from-${txIdx}` ? t("fin.copied") : t("fin.copy")}
                              </button>
                            </div>
                            {renderGroupedAddress(tx.from, "sealed-tx-from")}
                          </div>
                        )}
                        <div className="space-y-1 py-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <dt className="text-ink-2">{t("review.sealed.txTo")}</dt>
                            <button
                              type="button"
                              onClick={() => handleCopyText(`to-${txIdx}`, tx.to)}
                              className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-md px-2 py-0.5 type-caption text-ink-2 hover:bg-well hover:text-ink max-lg:min-h-11"
                            >
                              {copiedHashKey === `to-${txIdx}` ? t("fin.copied") : t("fin.copy")}
                            </button>
                          </div>
                          {renderGroupedAddress(tx.to, "sealed-tx-to")}
                        </div>
                        <div className="flex items-baseline justify-between gap-3 py-1.5">
                          <dt className="text-ink-2 shrink-0">{t("review.sealed.txNonce")}</dt>
                          <dd className="type-hash text-ink" data-ui-number="true">
                            {Number.isSafeInteger(Number(tx.nonce))
                              ? formatInteger(Number(tx.nonce), locale)
                              : tx.nonce}
                          </dd>
                        </div>
                        <div className="flex items-baseline justify-between gap-3 py-1.5">
                          <dt className="text-ink-2 shrink-0">{t("review.sealed.txValue")}</dt>
                          <dd className="type-hash text-ink text-end" data-ui-number="true" data-testid="sealed-tx-value">
                            {formatWeiToEth(tx.valueWei)}
                          </dd>
                        </div>
                        <div className="space-y-0.5 py-1.5">
                          <div className="flex items-baseline justify-between gap-3">
                            <dt className="text-ink-2 shrink-0">{t("review.sealed.txMaxTotalFee")}</dt>
                            <dd className="type-hash text-ink text-end" data-ui-number="true" data-testid="sealed-tx-max-total-fee">
                              {formatWeiToEth(maxTotalFeeWei)}
                            </dd>
                          </div>
                          <div className="type-caption text-ink-3 text-end" data-ui-number="true">
                            ({formatWeiToGwei(tx.maxFeePerGasWei)} ×{" "}
                            {Number.isSafeInteger(Number(tx.gasLimit))
                              ? formatInteger(Number(tx.gasLimit), locale)
                              : tx.gasLimit}{" "}
                            gas)
                          </div>
                        </div>
                        <div className="flex items-baseline justify-between gap-3 py-1.5">
                          <dt className="text-ink-2 shrink-0">{t("review.sealed.txPriorityFee")}</dt>
                          <dd className="type-hash text-ink text-end" data-ui-number="true" data-testid="sealed-tx-priority-fee">
                            {formatWeiToGwei(tx.maxPriorityFeePerGasWei)}
                          </dd>
                        </div>
                        <div className="flex items-baseline justify-between gap-3 py-1.5">
                          <dt className="text-ink-2 shrink-0">{t("review.sealed.txCalldata")}</dt>
                          <dd className="type-hash text-ink text-end" data-ui-number="true" data-testid="sealed-tx-calldata">
                            {formatCalldataSummary(tx.dataHex)}
                          </dd>
                        </div>
                        <div className="space-y-1.5 py-2" data-testid="sealed-eip1559-hash-row">
                          <div className="flex items-center justify-between gap-2">
                            <dt className="font-medium text-ink">{t("review.sealed.txSigningHash")}</dt>
                            <button
                              type="button"
                              onClick={() => handleCopyText(`hash-${txIdx}`, tx.signingHash)}
                              className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-md px-2 py-0.5 type-caption text-ink-2 hover:bg-well hover:text-ink max-lg:min-h-11"
                            >
                              {copiedHashKey === `hash-${txIdx}` ? t("fin.copied") : t("fin.copy")}
                            </button>
                          </div>
                          <dd
                            data-testid="sealed-eip1559-hash"
                            aria-label={`${t("review.sealed.txSigningHash")}: ${tx.signingHash}`}
                            className="flex flex-wrap gap-x-1.5 gap-y-0.5 type-hash text-ink-2"
                          >
                            {hashGroups.map((group, gIdx) => {
                              const groupStart = cursor;
                              cursor += group.length;
                              return (
                                <span key={`${gIdx}-${group}`} className="whitespace-nowrap">
                                  {gIdx === 0 && hashPrefix}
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
                        </div>
                      </dl>
                    </div>
                  );
                })}

                {/* BLAKE3 Certificate binding digest — shown ONCE in sealed rail, explicitly for hpm CLI */}
                {(() => {
                  const { prefix, groups } = digestGroups(verifiedPayloadPanel.data.approvalDigest);
                  const tailStart = groups.join("").length - 6;
                  let cursor = 0;
                  return (
                    <dl className="space-y-1 border-t border-rule pt-3" data-testid="sealed-digest-row">
                      <dt className="type-caption text-ink-2">{t("review.sealed.digestLabel")}</dt>
                      <dd
                        className="flex flex-wrap gap-x-1.5 gap-y-0.5 type-hash text-ink-2"
                        aria-label={`${t("review.sealed.digestLabel")}: ${verifiedPayloadPanel.data.approvalDigest.toLowerCase()}`}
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
                  </div>

                {/* Raw unsigned EIP-1559 JSON in dedicated right column with full width, generous height & scroll cue */}
                <div className="min-w-0 space-y-2 border-t border-rule pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="type-caption text-ink-2" data-ui-number="true">
                      {t("review.sealed.payloadLabel")} ·{" "}
                      {formatInteger(verifiedPayloadPanel.data.unsignedTransactions.length, locale)}{" "}
                      {t("review.sealed.transactions")}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        data-testid="copy-unsigned-btn"
                        onClick={handleCopyUnsigned}
                        className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-md px-2 py-0.5 type-caption font-medium text-glacier hover:bg-well hover:underline underline-offset-4 max-lg:min-h-11"
                      >
                        {t("review.exportUnsigned")}
                      </button>
                      <button
                        type="button"
                        aria-expanded={jsonOpen}
                        aria-controls="unsigned-json-block"
                        onClick={() => setJsonOpen((prev) => !prev)}
                        className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-md px-2 py-0.5 type-caption font-medium text-ink-2 hover:bg-well hover:text-ink max-lg:min-h-11"
                      >
                        {jsonOpen ? t("review.sealed.hide") : t("review.sealed.show")}
                      </button>
                    </div>
                  </div>
                  {jsonOpen && (
                    <div className="space-y-1">
                      <pre
                        id="unsigned-json-block"
                        tabIndex={0}
                        aria-label={t("review.sealed.payloadLabel")}
                        data-testid="unsigned-eip1559-json"
                        className="firn-scroll-x-cue max-h-96 w-full overflow-auto whitespace-pre rounded-lg border border-rule bg-well px-3.5 py-3 type-hash text-ink"
                      >
                        {verifiedPayloadPanel.data.json}
                      </pre>
                      <p className="type-caption text-ink-3 text-end">
                        {t("review.sealed.scrollCue")}
                      </p>
                    </div>
                  )}
                </div>
                </div>
              </section>
            )}
            {!verdict.isHazardSlab && (
              <div className="review-decision-proof min-w-0">
                {/* ExecutionId & Certificate binding digest (digest shown ONCE: omitted below when sealed panel already shows it!) */}
                <dl className="space-y-3 border-t border-rule pt-3.5">
                  <div className="space-y-1">
                    <dt className="type-caption text-ink-2">{t("review.executionId")}</dt>
                    <dd>
                      <AddressChip address={review.executionId} />
                    </dd>
                  </div>
                  {!verifiedPayloadPanel && (
                    <div className="space-y-1.5">
                      <dt className="type-caption text-ink-2">{t("review.approvalDigest")}</dt>
                      <dd className="space-y-1.5">
                        <AddressChip address={review.approvalDigest} head={6} tail={6} data-testid="approval-digest-chip" />
                        {/* Tier-2 Caution: expose the FULL 64-hex digest directly for hpm simulate CLI comparison (Fable N9) */}
                        {requiresDigestConfirmation && !isExpired && (() => {
                          const { prefix, groups } = digestGroups(review.approvalDigest);
                          const tailStart = groups.join("").length - 6;
                          let cursor = 0;
                          return (
                            <div
                              data-testid="approval-digest-full"
                              aria-label={`${t("review.approvalDigest")}: ${review.approvalDigest.toLowerCase()}`}
                              className="flex flex-wrap gap-x-1.5 gap-y-0.5 rounded-lg border border-rule bg-well px-2.5 py-2 type-hash text-ink-2"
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
                            </div>
                          );
                        })()}
                      </dd>
                    </div>
                  )}
                </dl>

                {/* Tier-2 digest confirmation (paste allowed per WCAG 3.3.8; answer never printed here) */}
                {requiresDigestConfirmation && !isExpired && (
                  <div className="space-y-2 border-t-2 firn-caution-border pt-3">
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
              </div>
            )}
          </EditorialSheet>
        </aside>
        {hasPanorama && (
          <nav aria-label={t("review.evidenceNavigation")} className="review-evidence-branches">
            <ul>
              <li>
                <a
                  href="#review-zone2"
                  aria-label={t("review.tab.comparator")}
                  onClick={() => setComparatorTab("bridge")}
                  className="review-cobalt-pill"
                >
                  <span className="review-pill-icon" aria-hidden="true">
                    <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
                      <path d="M2.5 11.5L6.5 7.5L9.5 10.5L13.5 4.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </span>
                  <span className="review-pill-label">{t("review.tab.comparator")}</span>
                  <span className="review-pill-metric" aria-hidden="true" data-ui-number="true">
                    · {exitPillMetric}
                  </span>
                </a>
              </li>
              <li>
                <a
                  href="#review-zone2"
                  aria-label={t("review.tab.sankey")}
                  onClick={() => setComparatorTab("sankey")}
                  className="review-cobalt-pill"
                >
                  <span className="review-pill-icon" aria-hidden="true">
                    <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
                      <path d="M2.5 4.5H6C8 4.5 8 11.5 10 11.5H13.5M2.5 11.5H6C8 11.5 8 4.5 10 4.5H13.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                    </svg>
                  </span>
                  <span className="review-pill-label">{t("review.tab.sankey")}</span>
                  <span className="review-pill-metric" aria-hidden="true" data-ui-number="true">
                    · {flowPillMetric}
                  </span>
                </a>
              </li>
              <li>
                <a
                  href="#review-zone1"
                  aria-label={t("review.zone1")}
                  className="review-cobalt-pill"
                >
                  <span className="review-pill-icon" aria-hidden="true">
                    <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
                      <path d="M3 5.5H13M10.5 3L13 5.5L10.5 8M13 10.5H3M5.5 8L3 10.5L5.5 13" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </span>
                  <span className="review-pill-label">{t("review.zone1")}</span>
                  <span className="review-pill-metric" aria-hidden="true" data-ui-number="true">
                    · {assetsPillMetric}
                  </span>
                </a>
              </li>
              <li>
                <a
                  href="#review-zone3"
                  aria-label={t("review.zone3")}
                  className="review-cobalt-pill"
                >
                  <span className="review-pill-icon" aria-hidden="true">
                    <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
                      <path d="M8 2L13 4.25V8C13 11 10.8 13.25 8 14C5.2 13.25 3 11 3 8V4.25L8 2Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
                      <path d="M5.75 8.25L7.25 9.75L10.25 6.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </span>
                  <span className="review-pill-label">{t("review.zone3")}</span>
                  <span className="review-pill-metric" aria-hidden="true" data-ui-number="true">
                    · {guardsPillMetric}
                  </span>
                </a>
              </li>
            </ul>
          </nav>
        )}
        {hasPanorama && !verifiedPayloadPanel && (
          <div className="review-constellation-satellites" aria-hidden="true">
            <span className="review-satellite-pill review-satellite-ul" data-ui-number="true">
              <span className="review-satellite-icon">
                <svg width="10" height="10" viewBox="0 0 16 16" fill="none">
                  <path d="M8 2L13 5V11L8 14L3 11V5L8 2Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
                </svg>
              </span>
              <span className="truncate">{t("review.pinnedAt")} {pinnedBlocksDisplay}</span>
            </span>
            <span className="review-satellite-pill review-satellite-ur" data-ui-number="true">
              <span className="review-satellite-icon">
                <svg width="10" height="10" viewBox="0 0 16 16" fill="none">
                  <path d="M4.5 8.25L7 10.75L11.75 5.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </span>
              <span className="truncate">{t("review.satelliteGas")} · {formatDecimalString(review.gasBreakdown.totalFeeBase, { locale })} {ccy}</span>
            </span>
            <span className="review-satellite-pill review-satellite-ll">
              <span className="review-satellite-icon">
                <svg width="10" height="10" viewBox="0 0 16 16" fill="none">
                  <rect x="4" y="7" width="8" height="6" rx="1.25" stroke="currentColor" strokeWidth="1.6" />
                  <path d="M5.75 7V5.25a2.25 2.25 0 0 1 4.5 0V7" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
                </svg>
              </span>
              <span className="truncate">{t("review.satelliteZeroCustody")}</span>
            </span>
            <span className="review-satellite-pill review-satellite-lr">
              <span className="review-satellite-icon">
                <svg width="10" height="10" viewBox="0 0 16 16" fill="none">
                  <path d="M4.5 8.25L7 10.75L11.75 5.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </span>
              <span className="truncate">{t("review.satelliteLocalRevm")}</span>
            </span>
          </div>
        )}
        </div>
      </div>

      <div className="workbench-content review-workspace" data-panorama={hasPanorama}>
        {hasPanorama && (
          <section className="review-editorial-statement" aria-labelledby="review-editorial-heading">
            <svg
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              aria-hidden="true"
              className="review-editorial-star"
            >
              <path
                d="M12 1.5C12.85 7.4 16.6 11.15 22.5 12C16.6 12.85 12.85 16.6 12 22.5C11.15 16.6 7.4 12.85 1.5 12C7.4 11.15 11.15 7.4 12 1.5Z"
                fill="currentColor"
              />
            </svg>
            <h2 id="review-editorial-heading" className="review-editorial-heading">
              {t("review.statementLead")}{" "}
              <em className="review-editorial-em">{t("review.statementEm")}</em>{" "}
              {t("review.statementTail")}
            </h2>
            <p className="review-editorial-sub type-body-sm">{t("review.statementSub")}</p>
          </section>
        )}

        <div className="review-lifecycle">
          <StepStrip steps={stepItems} ariaLabel={t("step.lifecycleLabel")} />
          <p className="type-caption text-ink-2">{t("fin.zeroCustodyNote")}</p>
        </div>

        <div className="review-analysis space-y-10 min-w-0">
          {/* Dual valuation: Firn & Ice comparator + Gap Lens + Proceeds Bridge */}
          <figure className="m-0">
            <EditorialSheet as="section" aria-labelledby="review-zone2" className="space-y-6">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                <h2 id="review-zone2" className="type-title text-ink review-anchor" tabIndex={-1}>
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
                  <SegmentedControl<"bridge" | "sankey">
                    aria-label={t("review.viewLabel")}
                    kind="tabs"
                    variant="underline"
                    size="sm"
                    value={comparatorTab}
                    onChange={setComparatorTab}
                    options={[
                      { value: "bridge", label: t("review.tab.comparator"), controls: "review-evidence-bridge" },
                      { value: "sankey", label: t("review.tab.sankey"), controls: "review-evidence-sankey" },
                    ]}
                  />
                </div>
              </div>

              {comparatorTab === "bridge" ? (
                <div id="review-evidence-sankey" role="tabpanel" aria-label={t("review.tab.sankey")} hidden />
              ) : (
                <div id="review-evidence-bridge" role="tabpanel" aria-label={t("review.tab.comparator")} hidden />
              )}
              {comparatorTab === "bridge" ? (
                <div id="review-evidence-bridge" role="tabpanel" aria-label={t("review.tab.comparator")} tabIndex={0} className="space-y-8">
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

                    {/* Ice row: realizable unwind + hatched exit gap + policy reference ticks (same coordinates) */}
                    <div className="space-y-1.5" data-slot="dual-val-row">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="inline-flex items-baseline gap-2">
                          <span className="type-body-sm font-medium text-ink">
                            {t("review.iceExitLabel")}
                          </span>
                          <span
                            data-testid="active-basis-badge"
                            className="rounded-full border border-rule bg-well px-2 py-0.5 type-caption text-ink-2"
                          >
                            {activeBasisLabel}
                          </span>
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
                        aria-label={`${t("review.realizableExit")} (${activeBasisLabel}): ${activeRealizableBase ?? t("fin.exitUnavailable")}`}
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
                            {lens.capTickPct !== null && (
                              <span
                                aria-hidden="true"
                                title={effectiveCapLabel}
                                className="absolute inset-y-0 w-px border-s border-dashed border-garnet-ink pointer-events-none"
                                style={{ insetInlineStart: `${lens.capTickPct}%` }}
                              />
                            )}
                            {lens.cautionTickPct !== null && (
                              <span
                                aria-hidden="true"
                                title={t("review.gapPolicyCaution")}
                                className="absolute inset-y-0 w-px border-s border-dashed border-saffron-ink pointer-events-none"
                                style={{ insetInlineStart: `${lens.cautionTickPct}%` }}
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
                      {lens.useLens && (lens.cautionTickPct !== null || lens.capTickPct !== null) && (
                        <div
                          data-testid="gap-policy-ticks"
                          className="flex flex-wrap justify-end gap-x-4 gap-y-1 type-caption"
                        >
                          {lens.capTickPct !== null && (
                            <span className="inline-flex items-center gap-1.5 text-garnet-ink">
                              <span aria-hidden="true" className="h-3 border-s border-dashed border-current" />
                              {effectiveCapLabel}
                            </span>
                          )}
                          {lens.cautionTickPct !== null && (
                            <span className="inline-flex items-center gap-1.5 text-saffron-ink">
                              <span aria-hidden="true" className="h-3 border-s border-dashed border-current" />
                              {t("review.gapPolicyCaution")}
                            </span>
                          )}
                        </div>
                      )}
                      {jointUnavailable && (
                        <p className="type-caption text-ink-2" data-testid="joint-unavailable-note">
                          {t("review.jointUnavailableNote")}
                        </p>
                      )}
                    </div>

                    <DimensionLine
                      startPct={lens.exitPct ?? 0}
                      endPct={lens.markPct}
                      label={
                        activeGapBase && activeGapBps !== null
                          ? `${t("review.inefficiencyGap")} (${activeBasisLabel}): ${formatDecimalString(activeGapBase, { locale, signed: true })} ${ccy} (${formatBps(activeGapBps, locale, { decimals: 0 })})`
                          : `${t("review.inefficiencyGap")}: ${t("fin.exitUnavailable")}`
                      }
                    />
                  </div>

                  {/* Proceeds Bridge: signed floating waterfall on hairline rows, always closing to active exit */}
                  <section aria-labelledby="review-bridge" className="space-y-3">
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 id="review-bridge" className="type-body-medium text-ink">
                        {t("review.proceedsBridge")}
                      </h3>
                      <span className="type-caption text-ink-3">
                        {ccy} · {activeBasisLabel} · {t("review.localRevm")}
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
                      closeLabel={`${t("review.bridge.net")} (${activeBasisLabel})`}
                      closeValue={
                        <Amount
                          value={activeRealizableBase}
                          denom={ccy}
                          outcome={review.unwindOutcome}
                          data-testid="bridge-close-amount"
                          className="type-body-medium"
                        />
                      }
                    />
                  </section>
                </div>
              ) : (
                <div
                  id="review-evidence-sankey"
                  className="viz-stage viz-series-stage viz-flow-scroll"
                  role="tabpanel"
                  aria-label={t("review.tab.sankey")}
                  tabIndex={0}
                  data-testid="dual-band-sankey"
                >
                  <svg
                    viewBox="0 0 760 264"
                    className="w-full h-auto block"
                    role="group"
                    aria-label={t("review.sankey.aria")}
                  >
                    <SvgPatternsDefs idPrefix="sk" />
                    <text x="24" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                      {t("review.sankey.inbound")}
                    </text>
                    <text x="292" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                      {t("review.sankey.routing")}
                    </text>
                    <text x="556" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                      {t("review.sankey.outputs")}
                    </text>
                    {(() => {
                      const colX = { 0: 24, 1: 290, 2: 556 } as const;
                      const nodeRects = new Map<string, { x: number; y: number; w: number; h: number }>();
                      const byCol: Record<0 | 1 | 2, (typeof activeSankeyNodes)[number][]> = {
                        0: [],
                        1: [],
                        2: [],
                      };
                      for (const n of activeSankeyNodes) byCol[n.column].push(n);
                      ([0, 1, 2] as const).forEach((col) => {
                        let cursorY = 44;
                        byCol[col].forEach((n) => {
                          const h =
                            n.kind === "leakage"
                              ? 62
                              : Math.max(66, Math.min(92, (n.markValue / Math.max(markNum, 1)) * 100));
                          nodeRects.set(n.id, { x: colX[col], y: cursorY, w: 184, h });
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
                          {activeSankeyLinks.map((link) => {
                            const src = nodeRects.get(link.source);
                            const dst = nodeRects.get(link.target);
                            if (!src || !dst) return null;
                            const x1 = src.x + src.w;
                            const y1 = src.y + src.h / 2;
                            const x2 = dst.x;
                            const y2 = dst.y + dst.h / 2;
                            const midX = (x1 + x2) / 2;
                            const isDimmed =
                              highlightedSankeyNode !== null &&
                              highlightedSankeyNode !== link.source &&
                              highlightedSankeyNode !== link.target;
                            const outerStrokeW = Math.max(
                              8,
                              Math.min(24, (link.markValue / Math.max(markNum, 1)) * 24),
                            );
                            const innerStrokeW = Math.max(
                              4,
                              outerStrokeW * (link.exitValue / Math.max(link.markValue, 1)),
                            );
                            const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                            return (
                              <g key={link.id} opacity={isDimmed ? 0.25 : 1} className="transition-opacity transition-quick">
                                <path d={d} fill="none" stroke={link.isLeakage ? "var(--ember-wash)" : "var(--well)"} strokeWidth={outerStrokeW} />
                                <path
                                  d={d}
                                  fill="none"
                                  stroke={link.isLeakage ? "var(--ember-mark)" : "var(--lagoon-mark)"}
                                  strokeWidth={innerStrokeW}
                                  strokeDasharray={link.isLeakage ? "6 4" : undefined}
                                />
                              </g>
                            );
                          })}
                          {activeSankeyNodes.map((n) => {
                            const r = nodeRects.get(n.id);
                            if (!r) return null;
                            const midY = r.y + r.h / 2;
                            const isLeakage = n.kind === "leakage";
                            const isOutput = n.kind === "output";
                            const textOffsetX = isOutput ? 18 : 14;
                            return (
                              <g
                                key={n.id}
                                onMouseEnter={() => setHoveredSankeyNode(n.id)}
                                onMouseLeave={() => setHoveredSankeyNode(null)}
                                onFocus={() => setFocusedSankeyNode(n.id)}
                                onBlur={() => setFocusedSankeyNode(null)}
                                className="viz-flow-node"
                                role="img"
                                aria-label={`${nodeLabel(n.id, n.label)} · ${formatDecimalString(n.exitValue.toFixed(2), { locale })} ${ccy}`}
                                tabIndex={0}
                              >
                                <title>{nodeLabel(n.id, n.label)}</title>
                                <rect
                                  x={r.x}
                                  y={r.y}
                                  width={r.w}
                                  height={r.h}
                                  rx="10"
                                  fill={isLeakage ? "var(--ember-wash)" : "var(--sheet)"}
                                  stroke={
                                    isLeakage
                                      ? "var(--ember-ink)"
                                      : highlightedSankeyNode === n.id
                                        ? "var(--glacier)"
                                        : isOutput
                                          ? "var(--lagoon-ink)"
                                          : "var(--line-control)"
                                  }
                                  strokeWidth="1.25"
                                />
                                {/* Clean accent strips keep hatched/color cues strictly separate from text interiors */}
                                {isLeakage && (
                                  <rect
                                    x={r.x + 1}
                                    y={r.y + 1}
                                    width={r.w - 2}
                                    height={6}
                                    rx="4"
                                    fill="url(#sk-costs)"
                                  />
                                )}
                                {isOutput && (
                                  <rect
                                    x={r.x + 2}
                                    y={r.y + 8}
                                    width={4}
                                    height={r.h - 16}
                                    rx="2"
                                    fill="var(--lagoon-mark)"
                                  />
                                )}
                                <text
                                  x={r.x + textOffsetX}
                                  y={isLeakage ? midY - 1 : midY - 4}
                                  fill="var(--ink)"
                                  fontSize="13"
                                  fontWeight="500"
                                >
                                  {nodeLabel(n.id, n.label).slice(0, 22)}
                                </text>
                                <text
                                  x={r.x + textOffsetX}
                                  y={isLeakage ? midY + 18 : midY + 16}
                                  fill={isLeakage ? "var(--ember-ink)" : "var(--ink-2)"}
                                  fontSize="13"
                                  fontWeight={isLeakage ? "500" : "400"}
                                >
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
              finding={
                comparatorTab === "sankey"
                  ? t("review.sankeyCaptionLead")
                  : `${t("review.firnCaptionLead")} (${activeBasisLabel}${activeGapBase && activeGapBps !== null ? ` · ${formatDecimalString(activeGapBase, { locale, signed: true })} ${ccy} / ${formatBps(activeGapBps, locale, { decimals: 0 })}` : ""})`
              }
              detail={comparatorTab === "sankey" ? t("review.sankeyCaptionBody") : t("review.firnCaptionBody")}
            />
          </figure>

          {/* Net asset flows */}
          <EditorialSheet as="section" aria-labelledby="review-zone1" className="space-y-3">
            <h2 id="review-zone1" className="type-title text-ink review-anchor" tabIndex={-1}>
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
                <h2 id="review-zone3" className="type-title text-ink review-anchor" tabIndex={-1}>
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
              <Link
                href="/rails"
                className="inline-flex min-h-6 items-center gap-1 rounded-md px-1 py-0.5 type-caption font-medium text-glacier hover:underline max-lg:min-h-11"
              >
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
      </div>

      {/* Mobile sticky export bar (< 1024px): plan · countdown · net exit · lock reason · actionable CTA */}
      <div
        data-testid="mobile-sign-bar"
        ref={mobileDockRef}
        className="review-mobile-bar lg:hidden fixed inset-x-0 bottom-0 z-20 border-t border-rule bg-sheet px-4 py-3"
      >
        <div className="space-y-1.5">
          {lockReasonKey && !sealed && (
            <p
              data-testid="mobile-lock-reason"
              className={`type-caption leading-snug ${
                lockReasonKey === "review.disabled.digest" ? "text-ink-2" : "text-garnet-ink"
              }`}
            >
              {t(lockReasonKey)}
            </p>
          )}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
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
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <Amount value={review.swapRealizableBase} denom={ccy} outcome={review.unwindOutcome} className="type-body-medium" />
                {unwindMode === "joint" && (
                  <span
                    data-testid="mobile-joint-basis-cue"
                    className="type-caption text-ink-2"
                  >
                    {t("review.certifiedBasisNote")}
                  </span>
                )}
              </div>
            </div>
            {verdict.isHazardSlab ? (
              <Link href={scoreStepHref} className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0 whitespace-nowrap">
                {t("review.hazard.openStep")}
              </Link>
            ) : isExpired ? (
              <Link href="/score" className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0 whitespace-nowrap">
                {t("review.resimulate")}
              </Link>
            ) : sealed ? (
              <button
                type="button"
                data-testid="mobile-view-receipt-btn"
                onClick={scrollToSealedReceipt}
                className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0 whitespace-nowrap"
              >
                {t("review.mobileViewReceipt")}
              </button>
            ) : requiresDigestConfirmation && !digestMatched && !isPreviewOnly && verdict.canSign ? (
              <button
                type="button"
                data-testid="mobile-confirm-digest-btn"
                onClick={focusDigestConfirmation}
                className="firn-pill-cta px-4 py-2.5 type-body-sm min-h-11 shrink-0 whitespace-nowrap"
              >
                {t("review.mobileConfirmDigest")}
              </button>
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
    </div>
  );
}
