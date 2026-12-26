"use client";

/**
 * Financial Display Primitives (ADR-026 / SPEC-10 §4.2, §4.3 / SPEC-11 C1-C10, F5, F6).
 *
 * - <Amount>: ALWAYS renders in `--ink` (AAA >= 14:1), tabular-nums, <bdi dir="ltr">,
 *   explicit `+`/`−` (U+2212), unpriced renders `—` + `unpriced` pill (never `0`),
 *   keyboard `i`/`Enter` opens <ProvenancePopover>.
 * - <AddressChip>: EIP-55 middle-truncated >= 6+4 chars, full value on focus, localized copy button.
 * - <SvgPatternsDefs>: Firn stipple + Ice solid + all 8 mandatory CVD+ chart patterns.
 */

import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  formatDecimalString,
  formatBps,
  truncateAddress,
  type ValuationOutcomeKind,
} from "@/lib/format/amount";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { toChecksumAddress } from "@/lib/evm/eip1559Hash";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";

export interface AmountProvenance {
  readonly source: string;
  readonly block: string;
  readonly method: string;
  readonly freshness: string;
}

export interface AmountProps {
  readonly value: string | null | undefined;
  readonly denom?: string;
  readonly signed?: boolean;
  readonly decimals?: number;
  readonly compact?: boolean;
  readonly outcome?: ValuationOutcomeKind;
  readonly prefixAtLeast?: boolean;
  readonly provenance?: AmountProvenance;
  readonly className?: string;
  readonly "data-testid"?: string;
}

function renderAmountInner({
  value,
  denom,
  signed,
  decimals,
  compact,
  outcome,
  prefixAtLeast,
  className,
  locale,
  t,
}: {
  readonly value: string | null | undefined;
  readonly denom?: string;
  readonly signed: boolean;
  readonly decimals?: number;
  readonly compact: boolean;
  readonly outcome: ValuationOutcomeKind;
  readonly prefixAtLeast: boolean;
  readonly className: string;
  readonly locale: ReturnType<typeof usePreferences>["locale"];
  readonly t: ReturnType<typeof usePreferences>["t"];
}) {
  const isUnpriced = outcome === "unpriced" || value === null || value === undefined;
  const isUnavailable = outcome === "locked" || outcome === "no_executable_route";

  const formatted = isUnpriced
    ? "—"
    : formatDecimalString(value, {
        locale,
        signed,
        minimumFractionDigits: decimals ?? 2,
        maximumFractionDigits: decimals,
        compact,
        prefixAtLeast: prefixAtLeast || outcome === "incomplete",
      });

  return (
    <span className="inline-flex items-baseline gap-1.5">
      {outcome === "incomplete" && <StatusGlyph state="incomplete" decorative />}
      <bdi
        dir="ltr"
        data-ui-number="true"
        className={className ? `text-ink tabular-nums ${className}`.trim() : "text-ink tabular-nums"}
      >
        {isUnavailable ? t("fin.exitUnavailable") : formatted}
      </bdi>
      {denom && !isUnavailable && !isUnpriced && (
        <span className="type-caption text-ink-3 font-normal">{denom}</span>
      )}
      {isUnpriced && (
        <span className="inline-flex items-center gap-1 rounded-full border border-line-control bg-well px-2 py-0.5 type-caption text-ink-2">
          <StatusGlyph state="incomplete" decorative />
          {t("fin.unpriced")}
        </span>
      )}
    </span>
  );
}

function ProvenanceAmount({
  value,
  denom,
  signed = false,
  decimals,
  compact = false,
  outcome = "valued",
  prefixAtLeast = false,
  provenance,
  className = "",
  "data-testid": testId,
  locale,
  t,
}: AmountProps & {
  readonly provenance: AmountProvenance;
  readonly locale: ReturnType<typeof usePreferences>["locale"];
  readonly t: ReturnType<typeof usePreferences>["t"];
}) {
  const [open, setOpen] = useState(false);
  const [alignEnd, setAlignEnd] = useState(false);
  const containerRef = useRef<HTMLSpanElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverId = useId();

  const togglePopover = useCallback(() => {
    setOpen((prev) => {
      const next = !prev;
      if (next && triggerRef.current && typeof window !== "undefined") {
        const rect = triggerRef.current.getBoundingClientRect();
        // Flip alignment to `end-0` whenever a 18rem (288px) popover would clip the right edge.
        setAlignEnd(rect.left + 296 > window.innerWidth - 16);
      }
      return next;
    });
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    const onOutside = (ev: Event) => {
      if (ev.target instanceof Node && !containerRef.current?.contains(ev.target)) {
        setOpen(false);
      }
    };
    const onEscape = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape") return;
      ev.stopPropagation();
      setOpen(false);
      triggerRef.current?.focus();
    };
    document.addEventListener("pointerdown", onOutside);
    document.addEventListener("focusin", onOutside);
    document.addEventListener("keydown", onEscape);
    return () => {
      document.removeEventListener("pointerdown", onOutside);
      document.removeEventListener("focusin", onOutside);
      document.removeEventListener("keydown", onEscape);
    };
  }, [open]);

  const onKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLButtonElement>) => {
      if (ev.key === "i" || ev.key === "I") {
        ev.preventDefault();
        togglePopover();
      } else if (ev.key === "Escape") {
        setOpen(false);
      }
    },
    [togglePopover],
  );

  const innerContent = renderAmountInner({
    value,
    denom,
    signed,
    decimals,
    compact,
    outcome,
    prefixAtLeast,
    className,
    locale,
    t,
  });

  return (
    <span ref={containerRef} className="relative inline-flex items-baseline">
      <button
        ref={triggerRef}
        type="button"
        data-testid={testId}
        aria-expanded={open}
        aria-controls={popoverId}
        title={t("fin.provenanceTitle")}
        onClick={togglePopover}
        onKeyDown={onKeyDown}
        className="inline-flex min-h-6 min-w-6 items-baseline rounded-md px-1.5 py-0.5 -mx-1.5 hover:bg-well transition-colors transition-quick"
      >
        {innerContent}
      </button>
      {open && (
        <div
          id={popoverId}
          role="dialog"
          aria-label={t("fin.provenanceTitle")}
          className={`firn-popover absolute ${alignEnd ? "end-0" : "start-0"} top-full z-40 mt-2 w-72 p-4 text-start`}
        >
          <div className="flex items-center justify-between gap-2 pb-2 border-b border-rule">
            <span className="type-body-sm font-medium text-ink">{t("fin.provenanceTitle")}</span>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                triggerRef.current?.focus();
              }}
              className="inline-flex min-h-7 min-w-7 items-center justify-center rounded-md px-2 py-1 type-caption text-ink-2 hover:bg-well hover:text-ink"
            >
              {t("fin.close")}
            </button>
          </div>
          <dl className="mt-2.5 space-y-1.5 type-caption">
            <div className="flex justify-between gap-2">
              <dt className="text-ink-3">{t("fin.source")}</dt>
              <dd className="text-ink text-end font-medium">{provenance.source}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-ink-3">{t("fin.block")}</dt>
              <dd className="text-ink font-mono text-end">{provenance.block}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-ink-3">{t("fin.method")}</dt>
              <dd className="text-ink text-end">{provenance.method}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-ink-3">{t("fin.freshness")}</dt>
              <dd className="text-ink-2 text-end">{provenance.freshness}</dd>
            </div>
          </dl>
        </div>
      )}
    </span>
  );
}

export const Amount = React.memo(function Amount({
  value,
  denom,
  signed = false,
  decimals,
  compact = false,
  outcome = "valued",
  prefixAtLeast = false,
  provenance,
  className = "",
  "data-testid": testId,
}: AmountProps) {
  const { locale, t } = usePreferences();
  if (!provenance) {
    return (
      <span data-testid={testId} className="inline-flex items-baseline">
        {renderAmountInner({
          value,
          denom,
          signed,
          decimals,
          compact,
          outcome,
          prefixAtLeast,
          className,
          locale,
          t,
        })}
      </span>
    );
  }
  return (
    <ProvenanceAmount
      value={value}
      denom={denom}
      signed={signed}
      decimals={decimals}
      compact={compact}
      outcome={outcome}
      prefixAtLeast={prefixAtLeast}
      provenance={provenance}
      className={className}
      data-testid={testId}
      locale={locale}
      t={t}
    />
  );
});

export const AddressChip = React.memo(function AddressChip({
  address: raw,
  label,
  head = 6,
  tail = 4,
  className = "",
  "data-testid": testId,
}: {
  readonly address: string;
  readonly label?: string;
  readonly head?: number;
  readonly tail?: number;
  readonly className?: string;
  readonly "data-testid"?: string;
}) {
  const address = useMemo(
    () => (/^0x[0-9a-f]{40}$/i.test(raw) ? toChecksumAddress(raw) : raw),
    [raw],
  );
  const { t } = usePreferences();
  const [copied, setCopied] = useState(false);

  const handleCopy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(address);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }, [address]);

  return (
    <span
      data-slot="address-chip"
      data-testid={testId}
      className={`address-chip inline-flex items-center gap-1.5 rounded bg-well px-2 py-0.5 ${className}`.trim()}
    >
      {label && <span className="type-caption text-ink-2">{label}</span>}
      <bdi dir="ltr" data-short="" title={address} className="type-hash text-ink select-all">
        {address.length > head + tail + 3 ? (
          <>
            {address.slice(0, head + 2)}…
            <span data-slot="address-tail" className="font-medium">
              {address.slice(-tail)}
            </span>
          </>
        ) : (
          truncateAddress(address, head, tail)
        )}
      </bdi>
      <bdi data-full="" dir="ltr" className="type-hash text-ink select-all">{address}</bdi>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`${t("fin.copyAddress")}: ${address}`}
        title={address}
        className="inline-flex min-h-6 min-w-6 items-center justify-center rounded px-1.5 py-0.5 type-caption text-ink-2 hover:text-ink hover:underline underline-offset-4 transition-colors transition-quick max-lg:min-h-11 max-lg:px-3"
      >
        {copied ? t("fin.copied") : t("fin.copy")}
      </button>
    </span>
  );
});

/**
 * Shared SVG <defs> for Firn & Ice valuation encoding + all 8 CVD+ semantic patterns.
 */
export const SvgPatternsDefs = React.memo(function SvgPatternsDefs({
  idPrefix = "glacier",
}: {
  readonly idPrefix?: string;
}) {
  return (
    <defs>
      {/* Firn (Accounting Mark): porous compressed-snow stipple — CVD-safe by density */}
      <pattern id={`${idPrefix}-firn`} width="6" height="6" patternUnits="userSpaceOnUse">
        <rect width="6" height="6" fill="var(--paper)" />
        <circle cx="1.8" cy="1.8" r="1.1" className="firn-svg-dot-primary" />
        <circle cx="4.8" cy="4.8" r="0.95" className="firn-svg-dot-secondary" />
      </pattern>

      {/* Ice (Realizable Exit): solid crystalline lagoon fill */}
      <pattern id={`${idPrefix}-ice`} width="6" height="6" patternUnits="userSpaceOnUse">
        <rect width="6" height="6" fill="var(--lagoon-mark)" />
      </pattern>

      {/* Principal: Slate solid */}
      <pattern id={`${idPrefix}-principal`} width="6" height="6" patternUnits="userSpaceOnUse">
        <rect width="6" height="6" fill="var(--slate-mark)" />
      </pattern>

      {/* Native Yield: Lagoon solid + fine crystal dot for CVD+ */}
      <pattern id={`${idPrefix}-yield`} width="6" height="6" patternUnits="userSpaceOnUse">
        <rect width="6" height="6" fill="var(--lagoon-mark)" />
        <circle cx="3" cy="3" r="0.85" fill="var(--paper)" fillOpacity="0.38" />
      </pattern>

      {/* Incentives: Lilac 45° stripes */}
      <pattern
        id={`${idPrefix}-incentives`}
        width="6"
        height="6"
        patternUnits="userSpaceOnUse"
        patternTransform="rotate(45)"
      >
        <rect width="6" height="6" fill="var(--lilac-wash)" />
        <line x1="0" y1="0" x2="0" y2="6" stroke="var(--lilac-mark)" strokeWidth="3.2" />
      </pattern>

      {/* Costs (gas/fees/slippage): Ember horizontal lines */}
      <pattern id={`${idPrefix}-costs`} width="6" height="5" patternUnits="userSpaceOnUse">
        <rect width="6" height="5" fill="var(--ember-wash)" />
        <line x1="0" y1="2" x2="6" y2="2" stroke="var(--ember-mark)" strokeWidth="2.4" />
      </pattern>

      {/* Debt / Liability: Ember-ink crosshatch */}
      <pattern id={`${idPrefix}-debt`} width="6" height="6" patternUnits="userSpaceOnUse">
        <rect width="6" height="6" fill="var(--ember-wash)" />
        <path d="M0 0L6 6M6 0L0 6" stroke="var(--ember-ink)" strokeWidth="1.2" />
      </pattern>

      {/* Inefficiency Gap: ink-3 135° hatch */}
      <pattern
        id={`${idPrefix}-gap`}
        width="6"
        height="6"
        patternUnits="userSpaceOnUse"
        patternTransform="rotate(135)"
      >
        <rect width="6" height="6" fill="var(--well)" />
        <line x1="0" y1="0" x2="0" y2="6" stroke="var(--ink-3)" strokeWidth="1.6" />
      </pattern>

      {/* Unpriced: dotted outline, no fill */}
      <pattern id={`${idPrefix}-unpriced`} width="6" height="6" patternUnits="userSpaceOnUse">
        <circle cx="2" cy="2" r="0.95" fill="var(--ink-3)" />
      </pattern>

      {/* Critical: 6px garnet 45° band */}
      <pattern
        id={`${idPrefix}-critical`}
        width="8"
        height="8"
        patternUnits="userSpaceOnUse"
        patternTransform="rotate(45)"
      >
        <rect width="8" height="8" fill="var(--garnet-wash)" />
        <line x1="0" y1="0" x2="0" y2="8" stroke="var(--garnet-mark)" strokeWidth="4" />
      </pattern>
    </defs>
  );
});

// Same four decades and piecewise interpolation as hpm-app-core::format.
// The scale is geometric only, never used to calculate a monetary amount.
const mantissa = Array.from({ length: 91 }, (_, i) => Math.round(2500 * Math.log10(1 + i / 10)));
export function gapPosition(bps: number): number {
  if (bps <= 1) return 0;
  if (bps >= 10000) return 100;
  const decade = bps < 10 ? 0 : bps < 100 ? 1 : bps < 1000 ? 2 : 3;
  const tick = bps * 10 / 10 ** decade;
  const index = Math.floor(tick) - 10;
  const low = mantissa[index]!;
  return (decade * 2500 + low + Math.round((mantissa[index + 1]! - low) * (tick % 1))) / 100;
}

export const ExitGap = React.memo(function ExitGap({
  bps,
  cap = RISK_THRESHOLDS.spreadCapBps,
}: {
  readonly bps: number | null;
  readonly cap?: number;
}) {
  const { locale, t } = usePreferences();
  if (bps === null || !Number.isFinite(bps)) {
    return <span title={t("fin.exitUnavailable")}>—<span className="sr-only"> {t("fin.exitUnavailable")}</span></span>;
  }
  return (
    <span className="exit-gap" data-ui-number="true">
      <bdi dir="ltr">{formatBps(bps, locale, { decimals: Number.isInteger(bps) ? 0 : 1 })}</bdi>
      <span className="exit-gap-track" data-zero={bps === 0} aria-hidden="true"
        style={{ "--gap": `${gapPosition(bps)}%`, "--cap": `${gapPosition(cap)}%` } as React.CSSProperties} />
    </span>
  );
});
