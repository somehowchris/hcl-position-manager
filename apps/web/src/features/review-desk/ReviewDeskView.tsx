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
 * - EVERY export, first or repeated, re-reads the latest review as its last step and stops if that
 *   read fails or shows anything else than the review on screen.
 * - `preview_offline` reviews (offline witness, never certified) render as a preview: no export.
 * - Critical HazardSlab offers no export at all: one "Open step in Score" CTA — critical guard
 *   blocks are fail-closed and non-overridable.
 *
 * Surface model: open hairline sections on paper; the Sign Rail is the ONLY elevated card.
 * STRICT ZERO PRIVATE-KEY / SEED / MNEMONIC INPUTS (`INV-CLI-06`).
 */

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  AlpineBrandMark,
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  StepStrip,
  VerdictHeroBand,
  type StepItem,
} from "@/components/glacier/Surfaces";
import { AddressChip, Amount } from "@/components/glacier/FinancialPrimitives";
import {
  fetchLatestReview,
  requestUnsignedExecution,
  type VerifiedUnsignedExecution,
} from "@/lib/api/client";
import type {
  ApiResult,
  LatestReviewPayload,
  ReviewDeskData,
} from "@/lib/api/types";
import { advanceClock, clockSample, hasCertificate, hasVerifiedEvidence, type ClockSample } from "@/lib/domain/certificate";
import {
  evictLatestReviewCache,
  fetchLatestReviewFresh,
  getReviewCacheVersion,
  hydrateLatestReviewCache,
  reconcileInitialLatestReview,
  subscribeReviewInvalidation,
  type ReviewClockAnchor,
} from "@/lib/api/workbenchCache";
import { deriveVerdict } from "@/lib/domain/deriveVerdict";
import { RISK_THRESHOLDS, computeCeilBpsFromDecimals } from "@/lib/domain/riskThresholds";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import {
  computeMaxTotalFeeWei,
  formatCalldataSummary,
  formatChainLabelFromId,
  formatWeiToEth,
  formatWeiToGwei,
} from "@/lib/evm/eip1559Hash";
import {
  formatBlockPinList,
  formatBps,
  formatDecimalString,
  formatInteger,
  truncateAddress,
} from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";
import {
  ReviewDigestConfirmInput,
  ReviewHeroExpiryPill,
  ReviewMobileExpiryCue,
  ReviewPanoramaExpiryBox,
  ReviewStandardExpiryBox,
  createReviewClockStore,
} from "./ReviewDeskClock";
import {
  ReviewComparatorSection,
  ReviewFlowsSection,
  ReviewGuardsAndGasSection,
  ReviewHazardOpening,
  collectAlertAddresses,
  normalizeAddressesEip55,
} from "./ReviewDeskSections";

interface ReviewIdentity {
  readonly planId: string;
  readonly executionId: string;
}

export interface ReviewDeskViewProps {
  readonly initialResult: ApiResult<LatestReviewPayload> | null;
  readonly expectedReview?: ReviewIdentity;
}

function selectReview(
  result: ApiResult<LatestReviewPayload> | null,
  expected?: ReviewIdentity,
): ReviewDeskData | null {
  if (!result || !result.ok || !result.data.review) return null;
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

/** Matches the proxy's own deadline. Needed here for a request that never gets a connection. */
const LATEST_REVIEW_DEADLINE_MS = 10_000;

/** Cache key for a sealed payload: the exact certificate-bound tuple, never `planId` alone. */
function exportCacheKey(review: ReviewDeskData): string {
  return [
    review.planId,
    review.executionId.trim().toLowerCase(),
    review.approvalDigest.trim().toLowerCase(),
    review.certificateExpiresAtUnixSecs ?? "no-expiry",
  ].join("|");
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

export function ReviewDeskView({ initialResult, expectedReview }: ReviewDeskViewProps) {
  const { locale, t } = usePreferences();
  const mobileDockRef = useRef<HTMLDivElement>(null);
  const [initialMountState] = useState<{
    readonly result: ApiResult<LatestReviewPayload> | null;
    readonly anchor: ReviewClockAnchor | null;
    readonly synced: boolean;
    readonly initialNowSecs: number;
  }>(() => {
    const reconciled = reconcileInitialLatestReview(initialResult);
    const matchesExpected =
      !expectedReview || selectReview(reconciled.result, expectedReview) !== null;

    if (!reconciled.shouldFetch && reconciled.clockAnchor !== null && matchesExpected) {
      const nowMs = advanceClock(
        reconciled.clockAnchor.serverMs / 1000,
        reconciled.clockAnchor.start,
        clockSample(),
      );
      return {
        result: reconciled.result,
        anchor: reconciled.clockAnchor,
        synced: true,
        initialNowSecs: Math.floor(nowMs / 1000),
      };
    }

    if (reconciled.result !== null && (matchesExpected || reconciled.result === initialResult)) {
      return {
        result: reconciled.result,
        anchor: null,
        synced: false,
        initialNowSecs: reconciled.result.ok ? reconciled.result.data.serverUnixSecs : 0,
      };
    }

    return { result: null, anchor: null, synced: false, initialNowSecs: 0 };
  });

  const [result, setResult] = useState<ApiResult<LatestReviewPayload> | null>(initialMountState.result);
  const [comparatorTab, setComparatorTab] = useState<"bridge" | "sankey">("bridge");
  const [unwindMode, setUnwindMode] = useState<"solo" | "joint">("solo");
  const [digestMatched, setDigestMatched] = useState(false);
  const digestSuffixRef = useRef("");
  const handleDigestMatchedChange = useCallback((matched: boolean) => {
    setDigestMatched(matched);
  }, []);
  const [exportState, setExportState] = useState<ExportState>({ kind: "idle" });
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  /** The review that replaced the one being exported. Tells the user why that export stopped. */
  const [changedKey, setChangedKey] = useState<string | null>(null);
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

  const initialServerSecs = initialMountState.initialNowSecs;
  const [clockStore] = useState(() => createReviewClockStore(initialServerSecs));
  const [, setExpiryTick] = useState(0);
  const [synced, setSynced] = useState(initialMountState.synced);
  const clock = useRef<ReviewClockAnchor | null>(initialMountState.anchor);
  const expiresAtRef = useRef<number | null>(null);
  const lastClockExpiredRef = useRef(false);
  const rescheduleClockRef = useRef<(() => void) | null>(null);
  const generation = useRef(0);
  const refreshId = useRef(0);

  const readClock = useCallback(() => {
    const anchor = clock.current;
    return anchor ? advanceClock(anchor.serverMs / 1000, anchor.start, clockSample()) : initialServerSecs * 1000;
  }, [initialServerSecs]);
  const getCurrentAnchoredUnixSecs = useCallback(() => Math.floor(readClock() / 1000), [readClock]);

  const syncClockStore = useCallback(
    (nowSecs: number, targetExpiresAt?: number | null) => {
      clockStore.setNowUnixSecs(nowSecs);
      const exp = targetExpiresAt !== undefined ? targetExpiresAt : expiresAtRef.current;
      const nextExpired = exp !== null && nowSecs >= exp;
      if (nextExpired !== lastClockExpiredRef.current) {
        lastClockExpiredRef.current = nextExpired;
        setExpiryTick((n) => n + 1);
      }
    },
    [clockStore],
  );

  // Never give time back to a previously observed certificate, even after a
  // refresh or a longer Execute response. Keep sub-second transit time intact.
  const observeClock = useCallback(
    (key: string | null, serverSecs: number, start: ClockSample, nextExpiresAt?: number | null) => {
      const now = clockSample();
      const serverMs = Math.max(
        advanceClock(serverSecs, start, now),
        key && clock.current?.key === key ? readClock() : 0,
      );
      clock.current = { start: now, serverMs, key };
      syncClockStore(Math.floor(serverMs / 1000), nextExpiresAt);
      rescheduleClockRef.current?.();
    },
    [readClock, syncClockStore],
  );

  const refreshReview = useCallback(async () => {
    const id = ++refreshId.current;
    generation.current++;
    setSynced(false);
    const start = clockSample();
    const { result: fresh, version } = await fetchLatestReviewFresh(fetchLatestReview);
    if (id !== refreshId.current) return;
    const next = selectReview(fresh, expectedReview);
    const key = next ? exportCacheKey(next) : null;
    const nextExpiry = next?.certificateExpiresAtUnixSecs ?? null;
    expiresAtRef.current = nextExpiry;
    if (fresh.ok) {
      observeClock(key, fresh.data.serverUnixSecs, start, nextExpiry);
      hydrateLatestReviewCache(fresh, clock.current, version);
    }
    setResult(fresh);
    setSynced(true);
  }, [expectedReview, observeClock]);

  useEffect(() => {
    const invalidate = () => {
      generation.current++;
      setSynced(false);
      setExportState({ kind: "idle" });
      setExportNotice(null);
      void refreshReview();
    };
    if (!initialMountState.synced) {
      invalidate();
    }
    const unsubscribe = subscribeReviewInvalidation(invalidate);
    return () => {
      refreshId.current++;
      unsubscribe();
    };
  }, [refreshReview, initialMountState.synced]);

  const review = selectReview(result, expectedReview);
  const currentExportKey = review ? exportCacheKey(review) : null;
  const expiresAt = review?.certificateExpiresAtUnixSecs ?? null;
  const evidenceReady = review !== null && result !== null && result.ok && result.source === "live" &&
    result.data.status === "ready" && result.data.passed && result.data.signable && hasVerifiedEvidence(review);

  const clockExpired = expiresAt !== null && clockStore.getSnapshot() >= expiresAt;
  expiresAtRef.current = expiresAt;
  lastClockExpiredRef.current = clockExpired;

  useLayoutEffect(() => {
    setExportState({ kind: "idle" });
    setExportNotice(null);
    setDigestMatched(false);
    digestSuffixRef.current = "";
  }, [currentExportKey, evidenceReady]);

  // Schedule the next *server* second boundary, not a 1s tick from receipt.
  // Leaf countdown components subscribe to `clockStore`; parent re-renders ONLY on expiry.
  useEffect(() => {
    if (!synced || expiresAt === null) {
      rescheduleClockRef.current = null;
      return;
    }
    let timer: number;
    const syncClock = () => {
      window.clearTimeout(timer);
      const now = readClock();
      syncClockStore(Math.floor(now / 1000), expiresAt);
      if (now < expiresAt * 1000) timer = window.setTimeout(syncClock, Math.ceil(1000 - now % 1000));
    };
    rescheduleClockRef.current = syncClock;
    syncClock();
    document.addEventListener("visibilitychange", syncClock);
    window.addEventListener("pageshow", syncClock);
    return () => {
      rescheduleClockRef.current = null;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", syncClock);
      window.removeEventListener("pageshow", syncClock);
    };
  }, [synced, expiresAt, readClock, syncClockStore, result]);

  const isDemo = Boolean(result?.ok && result.source === "demo");
  const isPreviewOffline = Boolean(result?.ok && result.data.status === "preview_offline");
  const isPreviewOnly = isDemo || isPreviewOffline;

  const verdictClockSecs = expiresAt === null ? 0 : clockExpired ? expiresAt : expiresAt - 1;
  const verdict = useMemo(
    () =>
      deriveVerdict(
        review
          ? {
              success: review.passed,
              signable: evidenceReady,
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
        verdictClockSecs,
      ),
    [review, evidenceReady, isPreviewOnly, verdictClockSecs],
  );

  const totalTtlSecs =
    expiresAt !== null && review ? Math.max(1, expiresAt - review.certificateIssuedAtUnixSecs) : 120;
  const ttlVisible = !verdict.isHazardSlab && !!review?.rawCertificate && expiresAt !== null;
  const isExpired = verdict.code === "certificate_expired" || clockExpired;

  // ---------------------------------------------------------------------------------------------
  // ONE unified export gate (Sign · Copy · Download · mobile CTA)
  // ---------------------------------------------------------------------------------------------
  const requiresDigestConfirmation =
    verdict.requiresDigestSuffix || review?.verdictTier === "tier_2_caution_digest";
  const expectedSuffix = review?.approvalDigestSuffix ?? "";
  const exportUnlocked =
    review !== null &&
    !isPreviewOnly &&
    !isExpired &&
    synced && evidenceReady &&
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
            : !hasCertificate(review)
              ? "review.disabled.missing"
              : !evidenceReady
                ? "review.disabled.notSignable"
                : requiresDigestConfirmation && !digestMatched
                  ? "review.disabled.digest"
                  : null;
  const lockDescribedBy = lockReasonKey ? "export-lock-reason" : undefined;

  useLayoutEffect(() => {
    if (!exportUnlocked) {
      setExportState({ kind: "idle" });
      setExportNotice(null);
    }
    exportGateRef.current = {
      open: exportUnlocked,
      key: currentExportKey,
      expiresAtUnixSecs: expiresAt,
    };
    return () => {
      generation.current++;
      exportGateRef.current = { open: false, key: null, expiresAtUnixSecs: null };
    };
  }, [exportUnlocked, currentExportKey, expiresAt]);
  const isVerifying = exportState.kind === "verifying" && exportState.key === currentExportKey;
  // A sealed payload is shown ONLY for the exact tuple it was verified for, and only while the
  // gate is still open (an expired certificate withdraws it from view).
  const sealedForReview =
    exportState.kind === "sealed" && currentExportKey !== null && exportState.key === currentExportKey
      ? exportState
      : null;
  const sealed = sealedForReview && exportUnlocked ? sealedForReview : null;
  const clipboardFallbackForReview =
    exportState.kind === "clipboard_fallback" &&
    currentExportKey !== null &&
    exportState.key === currentExportKey
      ? exportState
      : null;
  const clipboardFallback =
    clipboardFallbackForReview && exportUnlocked ? clipboardFallbackForReview : null;
  const verifiedPayloadPanel = sealed ?? clipboardFallback;
  const exportError =
    exportState.kind === "error" && exportState.key === currentExportKey
      ? exportState.message
      : changedKey !== null && changedKey === currentExportKey
        ? t("review.export.changed")
        : null;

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
    (key: string | null, attempt: number): boolean => {
      const gate = exportGateRef.current;
      if (attempt !== generation.current || !gate.open || key === null || gate.key !== key) return false;
      if (gate.expiresAtUnixSecs === null) return false;
      const liveNow = getCurrentAnchoredUnixSecs();
      if (liveNow >= gate.expiresAtUnixSecs) {
        syncClockStore(liveNow, gate.expiresAtUnixSecs);
        return false;
      }
      return true;
    },
    [getCurrentAnchoredUnixSecs, syncClockStore],
  );

  /**
   * The last step before a payload leaves the page. Another tab can supersede the simulation, the
   * event that says so can be lost, and `/v1/execute` still answers for the older one. So read the
   * latest review again and release the payload only if it is unchanged.
   */
  const confirmStillLatest = useCallback(async (
    shown: ReviewDeskData,
    key: string,
    attempt: number,
  ): Promise<boolean> => {
    const version = getReviewCacheVersion();
    const started = clockSample();
    const deadline = new AbortController();
    const timer = window.setTimeout(() => deadline.abort(), LATEST_REVIEW_DEADLINE_MS);
    const fresh = await fetchLatestReview(deadline.signal);
    window.clearTimeout(timer);
    if (!gateStillOpenFor(key, attempt)) return false;
    if (!fresh.ok) {
      evictLatestReviewCache();
      setExportNotice(null);
      setExportState({ kind: "error", key, message: t("review.export.unconfirmed") });
      return false;
    }
    const latest = selectReview(fresh, expectedReview);
    const latestKey = latest ? exportCacheKey(latest) : null;
    if (fresh.source === "live") {
      observeClock(
        latestKey,
        fresh.data.serverUnixSecs,
        started,
        latest?.certificateExpiresAtUnixSecs ?? null,
      );
      hydrateLatestReviewCache(fresh, clock.current, version);
    } else {
      evictLatestReviewCache();
    }
    if (fresh.source !== "live" || fresh.data.status !== "ready" ||
        !fresh.data.passed || !fresh.data.signable || !latest || latestKey !== key ||
        !hasVerifiedEvidence(latest) || latest.verdictTier !== shown.verdictTier ||
        latest.baseCurrency !== shown.baseCurrency || latest.markOutcome !== shown.markOutcome ||
        latest.unwindOutcome !== shown.unwindOutcome || latest.onchainMarkBase !== shown.onchainMarkBase ||
        latest.swapRealizableBase !== shown.swapRealizableBase ||
        JSON.stringify(latest.riskAlerts) !== JSON.stringify(shown.riskAlerts)) {
      generation.current++;
      setExportState({ kind: "idle" });
      setExportNotice(null);
      setChangedKey(latestKey);
      setResult(fresh);
      return false;
    }
    return gateStillOpenFor(key, attempt);
  }, [expectedReview, gateStillOpenFor, observeClock, t]);

  /**
   * Obtains a verified unsigned payload from `POST /v1/execute`, cached ONLY under the exact
   * `(planId, executionId, approvalDigest, expiresAtUnixSecs)` tuple it was verified for.
   */
  const obtainVerifiedPayload = useCallback(async (attempt: number): Promise<VerifiedUnsignedExecution | null> => {
    if (!exportUnlocked || !review || currentExportKey === null) return null;
    const expectedExpiresAt = review.certificateExpiresAtUnixSecs;
    if (expectedExpiresAt === null) {
      setExportState({ kind: "error", key: currentExportKey, message: t("review.export.invalid") });
      return null;
    }
    const preNow = getCurrentAnchoredUnixSecs();
    if (preNow >= expectedExpiresAt) {
      syncClockStore(preNow, expectedExpiresAt);
      return null;
    }
    const key = currentExportKey;
    if (
      (exportState.kind === "sealed" || exportState.kind === "clipboard_fallback") &&
      exportState.key === key &&
      exportState.data.expiresAtUnixSecs === expectedExpiresAt
    ) {
      return (await confirmStillLatest(review, key, attempt)) ? exportState.data : null;
    }
    if (!review.rawCertificate) {
      setExportState({ kind: "error", key, message: t("review.export.invalid") });
      return null;
    }
    setExportNotice(null);
    setChangedKey(null);
    setExportState({ kind: "verifying", key });
    const started = clockSample();
    const res = await requestUnsignedExecution({
      executionId: review.executionId,
      approvalDigest: review.approvalDigest,
      certificate: review.rawCertificate,
      expectedExpiresAtUnixSecs: expectedExpiresAt,
      digestConfirmationSuffix: requiresDigestConfirmation ? digestSuffixRef.current : undefined,
      getCurrentAnchoredUnixSecs,
      nowUnixSecs: preNow,
    });
    if (!gateStillOpenFor(key, attempt)) return null;
    if (res.ok && res.data.remainingValiditySecs !== undefined) {
      observeClock(key, expectedExpiresAt - res.data.remainingValiditySecs, started, expectedExpiresAt);
      if (!gateStillOpenFor(key, attempt)) return null;
    }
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
    return (await confirmStillLatest(review, key, attempt)) ? res.data : null;
  }, [
    exportUnlocked,
    review,
    currentExportKey,
    exportState,
    confirmStillLatest,
    observeClock,
    requiresDigestConfirmation,
    getCurrentAnchoredUnixSecs,
    syncClockStore,
    gateStillOpenFor,
    t,
  ]);

  const handleCopyUnsigned = useCallback(async () => {
    const attempt = generation.current;
    if (!exportUnlocked || !gateStillOpenFor(currentExportKey, attempt)) return;
    const key = currentExportKey;
    const expectedExpiresAt = review?.certificateExpiresAtUnixSecs ?? null;
    const data = await obtainVerifiedPayload(attempt);
    if (
      !data ||
      key === null ||
      expectedExpiresAt === null ||
      data.expiresAtUnixSecs !== expectedExpiresAt ||
      !gateStillOpenFor(key, attempt)
    ) {
      return;
    }
    try {
      // Await clipboard write BEFORE sealing as "Exported. Sign on your device." (Astra hold #4).
      await navigator.clipboard.writeText(data.json);
      if (!gateStillOpenFor(key, attempt)) return;
      setExportState({ kind: "sealed", key, data });
      setJsonOpen(true);
      setExportNotice(t("review.export.copied"));
    } catch {
      if (!gateStillOpenFor(key, attempt)) return;
      setExportState({
        kind: "clipboard_fallback",
        key,
        data,
        message: t("review.export.clipboardUnavailable"),
      });
      setJsonOpen(true);
      setExportNotice(null);
    }
  }, [exportUnlocked, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

  const handleDownloadUnsigned = useCallback(async () => {
    const attempt = generation.current;
    if (!exportUnlocked || !review || !gateStillOpenFor(currentExportKey, attempt)) return;
    const key = currentExportKey;
    const expectedExpiresAt = review.certificateExpiresAtUnixSecs;
    const data = await obtainVerifiedPayload(attempt);
    if (
      !data ||
      key === null ||
      expectedExpiresAt === null ||
      data.expiresAtUnixSecs !== expectedExpiresAt ||
      !gateStillOpenFor(key, attempt)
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
  }, [exportUnlocked, currentExportKey, review, obtainVerifiedPayload, gateStillOpenFor, t]);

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
    if (!gateStillOpenFor(currentExportKey, generation.current)) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedHashKey(key);
      window.setTimeout(() => setCopiedHashKey((prev) => (prev === key ? null : prev)), 1600);
    } catch {
      setCopiedHashKey(null);
    }
  }, [currentExportKey, gateStillOpenFor]);

  const blockingAlerts = useMemo(
    () => (review ? review.riskAlerts.filter((a) => a.blocks_approval) : []),
    [review],
  );
  const blockingAlert = blockingAlerts[0];
  const blockingAlertSummary = useMemo(
    () =>
      blockingAlert
        ? normalizeAddressesEip55(blockingAlert.summary, collectAlertAddresses(blockingAlert))
        : null,
    [blockingAlert],
  );
  const guardsPassed = useMemo(
    () => (review ? review.guards.filter((g) => g.status === "pass").length : 0),
    [review],
  );

  if (!result) {
    return (
      <div
        key="review-loading"
        className="workbench-content workbench-route-content"
        aria-busy="true"
      />
    );
  }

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
  const preciseStr = (n: number): string => Number(n.toFixed(6)).toString();
  const soloGapBase = review.onchainMarkBase !== null && soloExitNum !== null
    ? review.inefficiencyGapBase ?? preciseStr(soloExitNum - markNum)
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
        : preciseStr(exitNum - markNum)
      : null;
  const activeGapBps: number | null =
    exitNum !== null && markNum > 0
      ? (unwindMode === "solo" || jointUnavailable) && review.inefficiencyGapBps !== null
        ? review.inefficiencyGapBps
        : computeCeilBpsFromDecimals(review.onchainMarkBase, activeRealizableBase)
      : null;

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
        `${t("review.caution.highValue")} (${formatDecimalString(preciseStr(review.absoluteValueBase), { locale })} ${ccy})`,
      );
    }
  }

  const consequenceSentence = `Exports unsigned ExecutionId ${truncateAddress(review.executionId)} for plan ${truncateAddress(review.planId)} (${review.swapRealizableBase ?? "exit unavailable"} ${ccy} realizable) after a verified POST /v1/execute.`;

  const railStatus: { state: StatusGlyphState; key: MessageKey } = sealed
    ? { state: "final-sealed", key: "review.cert.exported" }
    : isPreviewOnly
      ? { state: "skipped", key: "review.cert.preview" }
      : verdict.isHazardSlab
        ? { state: "critical", key: "review.cert.blocked" }
        : isExpired
          ? { state: "failed", key: "review.cert.expired" }
          : verdict.code === "simulation_reverted" || !evidenceReady
            ? { state: "failed", key: "review.cert.blocked" }
            : requiresDigestConfirmation && !digestMatched
              ? { state: "caution", key: "review.cert.caution" }
              : { state: "final-sealed", key: "review.cert.certified" };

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
          <ReviewHazardOpening blockingAlerts={blockingAlerts} scoreStepHref={scoreStepHref} />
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
                {hasPanorama && ttlVisible && (
                  <>
                    <span aria-hidden="true" className="opacity-50">·</span>
                    <ReviewHeroExpiryPill
                      clockStore={clockStore}
                      expiresAt={expiresAt}
                      totalTtlSecs={totalTtlSecs}
                      forceExpired={isExpired}
                    />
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
              <span data-testid="sign-rail-status" data-state={railStatus.state} className="inline-flex items-center gap-1.5 type-caption font-medium text-ink shrink-0">
                <StatusGlyph state={railStatus.state} size={14} decorative />
                {t(railStatus.key)}
              </span>
            </header>
            <div className="review-paper">
            <div className="review-decision-body">
              <div className="review-decision-chamber">
                {hasPanorama && !verifiedPayloadPanel && (
                  <div className="review-chamber-bubble type-hash" data-ui-number="true">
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
                    <ReviewPanoramaExpiryBox
                      clockStore={clockStore}
                      expiresAt={expiresAt}
                      totalTtlSecs={totalTtlSecs}
                      ttlVisible={ttlVisible}
                      isPreviewOnly={isPreviewOnly}
                      forceExpired={isExpired}
                      railStatusState={railStatus.state}
                    />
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
                {ttlVisible && !(hasPanorama && !verifiedPayloadPanel) && (
                  <ReviewStandardExpiryBox
                    clockStore={clockStore}
                    expiresAt={expiresAt}
                    totalTtlSecs={totalTtlSecs}
                    ttlVisible={ttlVisible}
                    isPreviewOnly={isPreviewOnly}
                    forceExpired={isExpired}
                  />
                )}
              </div>
              {verdict.isHazardSlab ? (
                <div className="review-decision-actions space-y-3" data-ui-actions="hazard-rail-actions">
                  <p id="export-lock-reason" data-testid="export-lock-reason" className="type-body-sm font-medium text-garnet-ink">
                    {t("review.disabled.hazard")}
                  </p>
                  {blockingAlertSummary && (
                    <p className="type-caption text-ink-2">{blockingAlertSummary}</p>
                  )}
                  <Link
                    href={scoreStepHref}
                    data-testid="rail-open-step-link"
                    className="review-desktop-export firn-ghost-btn border border-line-control w-full px-5 py-2.5 type-body-sm font-medium text-ink min-h-11"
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
                          isExpired ? "text-garnet-ink" : "text-ink-2"
                        }`}
                      >
                        {t(lockReasonKey)}
                      </p>
                    )}

                    {(exportError || exportNotice) && (
                      <p role="status" className="type-caption text-ink-2">
                        {exportError ? (
                          <span className="text-ember-ink">{exportError}</span>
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
                <dl>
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
                  <ReviewDigestConfirmInput
                    key={`${currentExportKey ?? "none"}-${evidenceReady ? "1" : "0"}`}
                    expectedSuffix={expectedSuffix}
                    digestSuffixRef={digestSuffixRef}
                    onMatchedChange={handleDigestMatchedChange}
                  />
                )}
              </div>
            )}
            </div>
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
        </div>
      </div>

      <div className="workbench-content review-workspace" data-panorama={hasPanorama}>
        <div className="review-lifecycle">
          <StepStrip steps={stepItems} ariaLabel={t("step.lifecycleLabel")} />
          <p className="type-caption text-ink-2">{t("fin.zeroCustodyNote")}</p>
        </div>

        <div className="review-analysis space-y-10 min-w-0">
          <ReviewComparatorSection
            review={review}
            unwindMode={unwindMode}
            onUnwindModeChange={setUnwindMode}
            comparatorTab={comparatorTab}
            onComparatorTabChange={setComparatorTab}
            pinnedBlocksDisplay={pinnedBlocksDisplay}
            activeRealizableBase={activeRealizableBase}
            activeBasisLabel={activeBasisLabel}
            jointUnavailable={jointUnavailable}
            markNum={markNum}
            exitNum={exitNum}
            jointDelta={jointDelta}
            activeGapBase={activeGapBase}
            activeGapBps={activeGapBps}
          />

          <ReviewFlowsSection flows={review.flows} ccy={ccy} />

          <ReviewGuardsAndGasSection
            guards={review.guards}
            guardsPassed={guardsPassed}
            postConditionPins={review.postConditionPins}
            gasBreakdown={review.gasBreakdown}
            ccy={ccy}
          />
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
                isExpired ? "text-garnet-ink" : "text-ink-2"
              }`}
            >
              {t(lockReasonKey)}
            </p>
          )}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-2 type-caption text-ink-2">
                <span className="type-hash text-ink">{truncateAddress(review.planId, 4, 4)}</span>
                {ttlVisible && (
                  <>
                    <span aria-hidden="true">·</span>
                    <ReviewMobileExpiryCue
                      clockStore={clockStore}
                      expiresAt={expiresAt}
                      totalTtlSecs={totalTtlSecs}
                      forceExpired={isExpired}
                    />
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
