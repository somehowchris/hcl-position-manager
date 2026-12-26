"use client";

/**
 * Isolated leaf clock/countdown and Tier-2 digest confirmation components for Review Desk.
 *
 * Isolates the 1 Hz certificate countdown (`useSyncExternalStore`) and per-keystroke
 * digest input state so neither ticks nor unmatched keystrokes re-render the parent
 * `ReviewDeskView` or its heavy flows/pins/state-diff sections, while strictly preserving
 * fail-closed expiry lock semantics.
 */

import React, { useCallback, useRef, useState, useSyncExternalStore } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { formatDurationMinSec, formatUtcTimeOnly } from "@/lib/format/amount";
import {
  computeTtlPhase,
  createReviewClockStore,
  evaluateDigestEdit,
  isValidDigestPaste,
  type ReviewClockStore,
  type TtlPhase,
} from "./reviewDeskLogic";

export { computeTtlPhase, createReviewClockStore, type ReviewClockStore, type TtlPhase };

export function useReviewClockSecs(store: ReviewClockStore): number {
  return useSyncExternalStore(
    store.subscribe,
    store.getSnapshot,
    store.getServerSnapshot,
  );
}

interface CountdownDerived {
  readonly remainingSecs: number | null;
  readonly remainingRatio: number;
  readonly isExpiringSoon: boolean;
  readonly isExpired: boolean;
  readonly countdownText: string;
  readonly ttlAnnouncement: string;
}

function useCountdownState(params: {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly totalTtlSecs: number;
  readonly ttlVisible: boolean;
  readonly isHazardSlab: boolean;
  readonly forceExpired: boolean;
}): CountdownDerived {
  const { t } = usePreferences();
  const nowUnixSecs = useReviewClockSecs(params.clockStore);
  const remainingSecs =
    params.expiresAt !== null ? Math.max(0, params.expiresAt - nowUnixSecs) : null;
  const remainingRatio =
    params.ttlVisible && remainingSecs !== null
      ? Math.min(1, Math.max(0, remainingSecs / params.totalTtlSecs))
      : 0;
  const isExpiringSoon =
    params.ttlVisible && remainingSecs !== null && remainingSecs > 0 && remainingSecs <= 20;
  const isExpired = params.forceExpired || (remainingSecs !== null && remainingSecs <= 0);
  const countdownText =
    !params.ttlVisible || remainingSecs === null
      ? "—"
      : isExpired
        ? t("review.expiredLabel")
        : `${t("review.expiresIn")} ${formatDurationMinSec(remainingSecs)}`;
  const ttlAnnouncement = params.isHazardSlab
    ? ""
    : isExpired && params.expiresAt !== null
      ? t("review.ttlExpiredAnnounce")
      : isExpiringSoon
        ? t("review.ttlWarnAnnounce")
        : "";

  return {
    remainingSecs,
    remainingRatio,
    isExpiringSoon,
    isExpired,
    countdownText,
    ttlAnnouncement,
  };
}

export interface ReviewHeroExpiryPillProps {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly totalTtlSecs: number;
  readonly forceExpired: boolean;
}

export const ReviewHeroExpiryPill = React.memo(function ReviewHeroExpiryPill({
  clockStore,
  expiresAt,
  totalTtlSecs,
  forceExpired,
}: ReviewHeroExpiryPillProps) {
  const { isExpiringSoon, countdownText } = useCountdownState({
    clockStore,
    expiresAt,
    totalTtlSecs,
    ttlVisible: true,
    isHazardSlab: false,
    forceExpired,
  });

  return (
    <span className="review-verdict-expiry tabular-nums" data-warning={isExpiringSoon}>
      {countdownText}
    </span>
  );
});

export interface ReviewPanoramaExpiryBoxProps {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly totalTtlSecs: number;
  readonly ttlVisible: boolean;
  readonly isPreviewOnly: boolean;
  readonly forceExpired: boolean;
  readonly railStatusState: StatusGlyphState;
}

export const ReviewPanoramaExpiryBox = React.memo(function ReviewPanoramaExpiryBox({
  clockStore,
  expiresAt,
  totalTtlSecs,
  ttlVisible,
  isPreviewOnly,
  forceExpired,
  railStatusState,
}: ReviewPanoramaExpiryBoxProps) {
  const { t } = usePreferences();
  const {
    remainingSecs,
    remainingRatio,
    isExpiringSoon,
    isExpired,
    countdownText,
    ttlAnnouncement,
  } = useCountdownState({
    clockStore,
    expiresAt,
    totalTtlSecs,
    ttlVisible,
    isHazardSlab: false,
    forceExpired,
  });

  return (
    <div
      data-testid="certificate-expiry-box"
      className={`review-chamber-expiry ${
        isExpired && ttlVisible
          ? "border-t border-garnet-ink pt-2.5"
          : isExpiringSoon
            ? "border-t border-saffron-ink pt-2.5"
            : ""
      }`.trim()}
    >
      <div className="review-chamber-pill" data-warning={isExpiringSoon}>
        <StatusGlyph state={railStatusState} size={12} decorative />
        <span>{t("review.certificate")}</span>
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
  );
});

export interface ReviewStandardExpiryBoxProps {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly totalTtlSecs: number;
  readonly ttlVisible: boolean;
  readonly isPreviewOnly: boolean;
  readonly forceExpired: boolean;
}

export const ReviewStandardExpiryBox = React.memo(function ReviewStandardExpiryBox({
  clockStore,
  expiresAt,
  totalTtlSecs,
  ttlVisible,
  isPreviewOnly,
  forceExpired,
}: ReviewStandardExpiryBoxProps) {
  const { t } = usePreferences();
  const {
    remainingSecs,
    remainingRatio,
    isExpiringSoon,
    isExpired,
    countdownText,
    ttlAnnouncement,
  } = useCountdownState({
    clockStore,
    expiresAt,
    totalTtlSecs,
    ttlVisible,
    isHazardSlab: false,
    forceExpired,
  });

  return (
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
  );
});

export interface ReviewMobileExpiryCueProps {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly totalTtlSecs: number;
  readonly forceExpired: boolean;
}

export const ReviewMobileExpiryCue = React.memo(function ReviewMobileExpiryCue({
  clockStore,
  expiresAt,
  totalTtlSecs,
  forceExpired,
}: ReviewMobileExpiryCueProps) {
  const { isExpiringSoon, isExpired, countdownText } = useCountdownState({
    clockStore,
    expiresAt,
    totalTtlSecs,
    ttlVisible: true,
    isHazardSlab: false,
    forceExpired,
  });

  return (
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
  );
});

export interface ReviewDigestConfirmInputProps {
  readonly expectedSuffix: string;
  readonly digestSuffixRef: React.MutableRefObject<string>;
  readonly onMatchedChange: (matched: boolean) => void;
}

/**
 * Isolated Tier-2 approval digest confirmation input.
 * Keeps keystroke state local and notifies the parent ONLY when `digestMatched`
 * flips (`false <-> true`), avoiding full-page re-renders on every keystroke.
 */
export const ReviewDigestConfirmInput = React.memo(function ReviewDigestConfirmInput({
  expectedSuffix,
  digestSuffixRef,
  onMatchedChange,
}: ReviewDigestConfirmInputProps) {
  const { t } = usePreferences();
  const [digestInput, setDigestInput] = useState("");
  const [digestRejected, setDigestRejected] = useState(false);
  const lastMatchedRef = useRef(false);

  const editDigest = useCallback(
    (value: string) => {
      const { nextValue, rejected, matched } = evaluateDigestEdit(value, expectedSuffix);
      digestSuffixRef.current = nextValue.toLowerCase();
      setDigestRejected(rejected);
      setDigestInput(nextValue);
      if (matched !== lastMatchedRef.current) {
        lastMatchedRef.current = matched;
        onMatchedChange(matched);
      }
    },
    [expectedSuffix, digestSuffixRef, onMatchedChange],
  );

  const typedSuffix = digestInput.toLowerCase();
  const digestMatched = expectedSuffix.length === 6 && typedSuffix === expectedSuffix;

  return (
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
        onChange={(ev) => editDigest(ev.target.value)}
        onPaste={(ev) => {
          const raw = ev.clipboardData.getData("text/plain");
          if (!isValidDigestPaste(raw)) {
            ev.preventDefault();
            editDigest(raw);
          }
        }}
        placeholder={t("review.digestPlaceholder")}
        aria-describedby="approval-digest-hint"
        aria-invalid={digestRejected || (typedSuffix.length === 6 && !digestMatched)}
        className={`w-full rounded-lg border bg-sheet px-3 py-2 type-hash text-ink min-h-10 ${
          digestMatched ? "border-lagoon-ink" : "border-line-control"
        }`}
      />
      <p role="status" id="approval-digest-hint" className="flex items-center gap-1.5 type-caption text-ink-2">
        {digestMatched && <StatusGlyph state="succeeded" size={14} decorative />}
        {digestRejected ? t("review.digestRejected") : digestMatched ? t("review.digestMatched") : t("review.digestMismatch")}
      </p>
    </div>
  );
});
