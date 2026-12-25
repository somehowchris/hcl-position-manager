"use client";

import React, { memo, useSyncExternalStore } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { formatDurationMinSec, formatUtcTimeOnly } from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";

export type TtlPhase = "fresh" | "expiring_soon" | "expired";

export function computeTtlPhase(nowUnixSecs: number, expiresAt: number | null): TtlPhase {
  if (expiresAt === null) return "fresh";
  const remaining = expiresAt - nowUnixSecs;
  if (remaining <= 0) return "expired";
  if (remaining <= 20) return "expiring_soon";
  return "fresh";
}

/**
 * Isolated 1Hz clock subscription store so per-second countdown ticks only re-render the tiny
 * leaf countdown displays and never re-render the 2,800-line `ReviewDeskView`.
 */
export class ReviewClockStore {
  private nowUnixSecs: number;
  private readonly serverSnapshotSecs: number;
  private readonly listeners = new Set<() => void>();

  constructor(initialSecs: number) {
    this.nowUnixSecs = initialSecs;
    this.serverSnapshotSecs = initialSecs;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): number => this.nowUnixSecs;

  getServerSnapshot = (): number => this.serverSnapshotSecs;

  setNowUnixSecs(next: number): void {
    if (this.nowUnixSecs === next) return;
    this.nowUnixSecs = next;
    for (const listener of this.listeners) {
      listener();
    }
  }
}

function useReviewClockSecs(store: ReviewClockStore): number {
  return useSyncExternalStore(store.subscribe, store.getSnapshot, store.getServerSnapshot);
}

function formatCountdown(
  ttlVisible: boolean,
  remainingSecs: number | null,
  isExpired: boolean,
  t: (key: MessageKey) => string,
): string {
  if (!ttlVisible || remainingSecs === null) return "—";
  if (isExpired) return t("review.expiredLabel");
  return `${t("review.expiresIn")} ${formatDurationMinSec(remainingSecs)}`;
}

const CountdownTimeLeaf = memo(function CountdownTimeLeaf({
  clockStore,
  expiresAt,
  ttlVisible,
  isExpired,
  className,
  t,
}: {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number | null;
  readonly ttlVisible: boolean;
  readonly isExpired: boolean;
  readonly className: string;
  readonly t: (key: MessageKey) => string;
}) {
  const nowUnixSecs = useReviewClockSecs(clockStore);
  const remainingSecs = expiresAt !== null ? Math.max(0, expiresAt - nowUnixSecs) : null;
  const expired = isExpired || (remainingSecs !== null && remainingSecs <= 0);
  const countdownText = formatCountdown(ttlVisible, remainingSecs, expired, t);

  return (
    <time
      data-testid="certificate-countdown-time"
      dateTime={expiresAt && ttlVisible ? new Date(expiresAt * 1000).toISOString() : undefined}
      className={className}
    >
      {countdownText}
    </time>
  );
});

const TtlMeterLeaf = memo(function TtlMeterLeaf({
  clockStore,
  expiresAt,
  issuedAt,
  isExpired,
  isExpiringSoon,
  t,
}: {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number;
  readonly issuedAt: number;
  readonly isExpired: boolean;
  readonly isExpiringSoon: boolean;
  readonly t: (key: MessageKey) => string;
}) {
  const nowUnixSecs = useReviewClockSecs(clockStore);
  const remainingSecs = Math.max(0, expiresAt - nowUnixSecs);
  const totalTtlSecs = Math.max(1, expiresAt - issuedAt);
  const expired = isExpired || remainingSecs <= 0;
  const remainingRatio = Math.min(1, Math.max(0, remainingSecs / totalTtlSecs));
  const countdownText = formatCountdown(true, remainingSecs, expired, t);

  return (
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
        data-tone={expired ? "expired" : isExpiringSoon ? "warn" : "rest"}
        style={{
          width: "100%",
          transform: `scaleX(${remainingRatio})`,
          transformOrigin: "left center",
          transitionProperty: "transform",
        }}
      />
    </div>
  );
});

export const ReviewHeroCountdown = memo(function ReviewHeroCountdown({
  clockStore,
  expiresAt,
  isExpired,
  isExpiringSoon,
  t,
}: {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number;
  readonly isExpired: boolean;
  readonly isExpiringSoon: boolean;
  readonly t: (key: MessageKey) => string;
}) {
  const nowUnixSecs = useReviewClockSecs(clockStore);
  const remainingSecs = Math.max(0, expiresAt - nowUnixSecs);
  const expired = isExpired || remainingSecs <= 0;
  const countdownText = formatCountdown(true, remainingSecs, expired, t);

  return (
    <span className="review-verdict-expiry tabular-nums" data-warning={isExpiringSoon}>
      {countdownText}
    </span>
  );
});

export const ReviewCertificateTtl = memo(function ReviewCertificateTtl({
  clockStore,
  variant,
  expiresAt,
  issuedAt,
  ttlVisible,
  isPreviewOnly,
  isExpired,
  isExpiringSoon,
  railState,
  ttlAnnouncement,
  t,
}: {
  readonly clockStore: ReviewClockStore;
  readonly variant: "panorama" | "band";
  readonly expiresAt: number | null;
  readonly issuedAt: number;
  readonly ttlVisible: boolean;
  readonly isPreviewOnly: boolean;
  readonly isExpired: boolean;
  readonly isExpiringSoon: boolean;
  readonly railState: StatusGlyphState;
  readonly ttlAnnouncement: string;
  readonly t: (key: MessageKey) => string;
}) {
  const showMeter = ttlVisible && expiresAt !== null && !isPreviewOnly;

  if (variant === "panorama") {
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
          <StatusGlyph state={railState} size={12} decorative />
          <span>{t("review.certificate")}</span>
          <CountdownTimeLeaf
            clockStore={clockStore}
            expiresAt={expiresAt}
            ttlVisible={ttlVisible}
            isExpired={isExpired}
            className="tabular-nums"
            t={t}
          />
        </div>
        {showMeter && (
          <TtlMeterLeaf
            clockStore={clockStore}
            expiresAt={expiresAt}
            issuedAt={issuedAt}
            isExpired={isExpired}
            isExpiringSoon={isExpiringSoon}
            t={t}
          />
        )}
        <p className="sr-only" role="status" aria-live="polite" data-testid="ttl-live-region">
          {ttlAnnouncement}
        </p>
      </div>
    );
  }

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
            <CountdownTimeLeaf
              clockStore={clockStore}
              expiresAt={expiresAt}
              ttlVisible={ttlVisible}
              isExpired={isExpired}
              className={`type-body-sm tabular-nums font-medium ${
                isExpired && ttlVisible ? "text-garnet-ink" : isExpiringSoon ? "text-saffron-ink" : "text-ink-2"
              }`}
              t={t}
            />
          </dd>
        </div>
      </dl>
      {showMeter && (
        <TtlMeterLeaf
          clockStore={clockStore}
          expiresAt={expiresAt}
          issuedAt={issuedAt}
          isExpired={isExpired}
          isExpiringSoon={isExpiringSoon}
          t={t}
        />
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

export const ReviewMobileCountdown = memo(function ReviewMobileCountdown({
  clockStore,
  expiresAt,
  isExpired,
  isExpiringSoon,
  t,
}: {
  readonly clockStore: ReviewClockStore;
  readonly expiresAt: number;
  readonly isExpired: boolean;
  readonly isExpiringSoon: boolean;
  readonly t: (key: MessageKey) => string;
}) {
  const nowUnixSecs = useReviewClockSecs(clockStore);
  const remainingSecs = Math.max(0, expiresAt - nowUnixSecs);
  const expired = isExpired || remainingSecs <= 0;
  const countdownText = formatCountdown(true, remainingSecs, expired, t);

  return (
    <span
      className={
        expired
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
