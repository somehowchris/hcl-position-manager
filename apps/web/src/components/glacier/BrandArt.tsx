"use client";

/**
 * Firn & Ice Brand Art, Alpine Peak Mark, Stippled Horizon Vignettes, and Editorial
 * Offline / Empty State Cards (ADR-026 / SPEC-10 §4).
 *
 * - <AlpineBrandMark />: Three stacked glacier strata forming an alpine peak (ZERO collision
 *   with <StatusGlyph> operational shapes!).
 * - <AlpineHorizonVignette />: Bespoke geometric stippled firn + solid crystalline ice ridge
 *   for empty states, offline 503 states, and quiet right-edge framing inside Cobalt-Glacier
 *   hero bands (strictly decorative, NEVER behind text or financial figures!).
 */

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { formatUtcTimeOnly } from "@/lib/format/amount";

export function AlpineBrandMark({
  size = 24,
  className = "",
}: {
  readonly size?: number;
  readonly className?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      data-slot="alpine-brand-mark"
      className={`shrink-0 ${className}`.trim()}
    >
      {/* Alpine crystalline peak */}
      <path d="M12 3L18.5 11H5.5L12 3Z" fill="var(--glacier)" />
      {/* Three compressed firn strata bars */}
      <line
        x1="4"
        y1="14.25"
        x2="20"
        y2="14.25"
        stroke="var(--ink)"
        strokeWidth="1.75"
        strokeLinecap="round"
      />
      <line
        x1="6.5"
        y1="17.75"
        x2="17.5"
        y2="17.75"
        stroke="var(--glacier)"
        strokeWidth="1.75"
        strokeLinecap="round"
      />
      <line
        x1="9.25"
        y1="21"
        x2="14.75"
        y2="21"
        stroke="var(--ink-3)"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function AlpineHorizonVignette({
  variant = "paper",
  className = "",
}: {
  readonly variant?: "paper" | "on-glacier";
  readonly className?: string;
}) {
  const isGlacier = variant === "on-glacier";
  const ridgeFill = isGlacier ? "var(--on-glacier)" : "var(--glacier)";
  const ridgeOpacity = isGlacier ? 0.14 : 0.12;
  const lineStroke = isGlacier ? "var(--on-glacier)" : "var(--ink-2)";
  const lineOpacity = isGlacier ? 0.35 : 0.25;
  const dotFill = isGlacier ? "var(--on-glacier)" : "var(--glacier)";
  const dotOpacity = isGlacier ? 0.42 : 0.32;

  return (
    <svg
      viewBox="0 0 320 112"
      fill="none"
      aria-hidden="true"
      className={`select-none pointer-events-none ${className}`.trim()}
    >
      <defs>
        <pattern
          id={`firn-horizon-dots-${variant}`}
          width="8"
          height="8"
          patternUnits="userSpaceOnUse"
        >
          <circle cx="2" cy="2" r="1.05" fill={dotFill} fillOpacity={dotOpacity} />
        </pattern>
      </defs>

      {/* Distant stippled firn snowfield ridge */}
      <path
        d="M16 92 L78 44 L126 68 L194 20 L256 64 L304 46 L304 92 Z"
        fill={`url(#firn-horizon-dots-${variant})`}
      />

      {/* Foreground crystalline ice ridge */}
      <path
        d="M42 92 L112 52 L160 72 L226 32 L288 92 Z"
        fill={ridgeFill}
        fillOpacity={ridgeOpacity}
      />

      {/* Precision contour wireframes */}
      <path
        d="M16 92 L78 44 L126 68 L194 20 L256 64 L304 46"
        stroke={lineStroke}
        strokeOpacity={lineOpacity}
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <path
        d="M42 92 L112 52 L160 72 L226 32 L288 92"
        stroke={lineStroke}
        strokeOpacity={lineOpacity * 1.2}
        strokeWidth="1.25"
        strokeLinejoin="round"
      />

      {/* Stratified glacier datum hairlines */}
      <line
        x1="12"
        y1="92"
        x2="308"
        y2="92"
        stroke={lineStroke}
        strokeOpacity={lineOpacity}
        strokeWidth="1"
      />
      <line
        x1="56"
        y1="100"
        x2="264"
        y2="100"
        stroke={lineStroke}
        strokeOpacity={lineOpacity * 0.65}
        strokeWidth="1"
        strokeDasharray="3 4"
      />
      <circle cx="194" cy="20" r="2.5" fill={dotFill} fillOpacity={dotOpacity * 1.5} />
      <circle cx="226" cy="32" r="2" fill={dotFill} fillOpacity={dotOpacity * 1.2} />
    </svg>
  );
}

/** Copyable shell command chip (no literal markdown backticks in UI copy). */
export function CommandChip({ command }: { readonly command: string }) {
  const { t } = usePreferences();
  const [copied, setCopied] = useState(false);
  const handleCopy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }, [command]);
  return (
    <span
      data-slot="command-chip"
      className="inline-flex items-center gap-1 rounded-lg border border-rule bg-well py-0.5 ps-2.5 pe-1"
    >
      <code className="type-hash text-ink">{command}</code>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`${t("fin.copy")}: ${command}`}
        className="rounded px-1.5 py-0.5 type-caption text-ink-2 hover:bg-sheet hover:text-ink transition-colors transition-quick"
      >
        {copied ? t("fin.copied") : t("fin.copy")}
      </button>
    </span>
  );
}

function stripMarkdownTicks(text: string): string {
  return text.replace(/`([^`]*)`/g, "$1");
}

/**
 * Fail-closed backend state. A 503 renders the canonical "Backend offline" copy once (the backend's
 * own detail is never repeated beneath it); any other status (e.g. 401 session required) states
 * its real HTTP status, title and detail instead of pretending to be offline.
 */
export function OfflineStateCard({
  onRetry,
  detail,
  status,
  title,
}: {
  readonly onRetry?: () => void | Promise<void>;
  readonly detail?: string;
  readonly status?: number;
  readonly title?: string;
}) {
  const { t } = usePreferences();
  const [lastAttemptUnix, setLastAttemptUnix] = useState<number | null>(null);
  const [retrying, setRetrying] = useState(false);

  useEffect(() => {
    setLastAttemptUnix(Math.floor(Date.now() / 1000));
  }, []);

  const handleRetry = useCallback(async () => {
    if (!onRetry) return;
    setRetrying(true);
    try {
      await onRetry();
    } finally {
      setRetrying(false);
      setLastAttemptUnix(Math.floor(Date.now() / 1000));
    }
  }, [onRetry]);

  const backendDetail = detail ? stripMarkdownTicks(detail) : null;
  const isOffline = status === undefined || status === 503;

  return (
    <section
      role="status"
      data-testid="backend-offline-state"
      className="firn-sheet pt-8 sm:pt-10"
    >
      <div className="grid grid-cols-1 gap-8 md:grid-cols-12 items-center">
        <div className="md:col-span-7 space-y-4">
          <div className="inline-flex items-center gap-2 type-caption font-medium text-ink-2">
            <StatusGlyph state="failed" size={16} decorative />
            <span>
              HTTP {isOffline ? 503 : status} · {isOffline ? t("topbar.offline") : stripMarkdownTicks(title ?? "")}
            </span>
            {lastAttemptUnix !== null && (
              <span className="text-ink-3 font-normal" data-ui-number="true">
                · {t("state.lastAttempt")} {formatUtcTimeOnly(lastAttemptUnix)}
              </span>
            )}
          </div>
          <h1 className="type-verdict text-ink">
            {isOffline || !title ? t("state.offlineTitle") : stripMarkdownTicks(title)}
          </h1>
          <p id="offline-lock-reason" className="type-body-lg text-ink-2">
            {isOffline || !backendDetail ? t("state.offlineDetail") : backendDetail}
          </p>
          {isOffline && (
            <p className="flex flex-wrap items-center gap-2 type-body-sm text-ink-2">
              <span>{t("state.offlineStartHint")}</span>
              <CommandChip command="hpm serve" />
            </p>
          )}
          <div className="flex flex-wrap items-center gap-3 pt-2">
            {onRetry && (
              <button
                type="button"
                data-testid="retry-backend-btn"
                onClick={handleRetry}
                disabled={retrying}
                className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10"
              >
                {t("state.retryConnection")}
              </button>
            )}
            <Link href="/score" className="firn-ghost-btn type-body-sm min-h-10">
              {t("state.openScore")}
            </Link>
            <button
              type="button"
              disabled
              data-testid="sign-execute-btn"
              aria-describedby="offline-lock-reason"
              className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10 whitespace-nowrap"
            >
              {t("review.signAction")}
            </button>
          </div>
        </div>
        <div className="md:col-span-5 flex justify-center md:justify-end">
          <AlpineHorizonVignette variant="paper" className="w-full max-w-xs h-auto" />
        </div>
      </div>
    </section>
  );
}

export function EmptyStateCard({
  title,
  detail,
  actionHref = "/score",
  actionLabel,
  testId = "empty-state-card",
}: {
  readonly title: string;
  readonly detail: string;
  readonly actionHref?: string;
  readonly actionLabel?: string;
  readonly testId?: string;
}) {
  const { t } = usePreferences();

  return (
    <section data-testid={testId} className="firn-sheet pt-8 sm:pt-10">
      <div className="grid grid-cols-1 gap-8 md:grid-cols-12 items-center">
        <div className="md:col-span-7 space-y-4">
          <h1 className="type-verdict text-ink">{title}</h1>
          <p className="type-body-lg text-ink-2">{detail}</p>
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link href={actionHref} className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10">
              {actionLabel ?? t("state.openScore")}
            </Link>
          </div>
        </div>
        <div className="md:col-span-5 flex justify-center md:justify-end">
          <AlpineHorizonVignette variant="paper" className="w-full max-w-xs h-auto" />
        </div>
      </div>
    </section>
  );
}

export function DemoModeBanner() {
  const { t } = usePreferences();
  return (
    <div
      role="status"
      data-testid="demo-mode-banner"
      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-saffron-ink bg-saffron-wash px-4 py-2.5 type-body-sm text-ink"
    >
      <div className="flex items-center gap-2">
        <StatusGlyph state="caution" size={16} decorative />
        <span className="font-medium">{t("state.demoBanner")}</span>
      </div>
    </div>
  );
}
