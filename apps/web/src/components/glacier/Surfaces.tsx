"use client";

/**
 * Firn & Ice Editorial Surface Primitives (ADR-026 / SPEC-10 §4).
 *
 * The surface model is open editorial paper: sections sit directly on the bone/night canvas,
 * separated by one crisp `1px --rule` top hairline. `.firn-rail-card` (via
 * `<EditorialSheet elevated>`) is the ONLY elevated card permitted per view.
 *
 * - <EditorialSheet>: open hairline section (or the single elevated rail card).
 * - <VerdictHeroBand>: Cobalt-Glacier Clean band / Saffron-ruled Caution band. The Seal ring
 *   draws once along the band edge, then settles away (no resting double bezel).
 * - <HazardSlab>: 4-sided 2px Garnet border + 6px 45° hazard band for Critical.
 * - <StepStrip>: lifecycle strip with real <StatusGlyph> shapes + screen-reader state text.
 * - <DimensionLine>: ticks in the SAME percentage coordinates as the HTML Firn/Ice bars.
 * - <FigureStrip>: one 4-column editorial figure strip with vertical hairline dividers.
 * - <HairlineWaterfall>: signed floating waterfall on hairline rows (Proceeds Bridge,
 *   History attribution).
 * - <QuietToggleGroup> + <ToggleDivider>: ink-weight choice toggles kept apart from tabs.
 * - <HairlineRows>: hairline-divided `<dl>` rows replacing nested boxes.
 */

import React from "react";
import { AlpineHorizonVignette } from "./AlpineHorizonVignette";
import { Separator } from "@/components/affectui/separator-clean";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatInteger } from "@/lib/format/amount";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";

export interface EditorialSheetProps {
  readonly children: React.ReactNode;
  readonly elevated?: boolean;
  readonly as?: "div" | "section";
  readonly className?: string;
  readonly "aria-label"?: string;
  readonly "aria-labelledby"?: string;
  readonly "data-testid"?: string;
}

export function EditorialSheet({
  children,
  elevated = false,
  as = "div",
  className = "",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "data-testid": testId,
}: EditorialSheetProps) {
  const Tag = as;
  return (
    <Tag
      data-slot={elevated ? "rail-card" : "editorial-sheet"}
      data-testid={testId}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      className={`${elevated ? "firn-rail-card" : "firn-sheet"} ${className}`.trim()}
    >
      {children}
    </Tag>
  );
}

export interface VerdictHeroBandProps {
  readonly tone: "glacier" | "caution" | "paper";
  readonly layout?: "band" | "panorama";
  readonly sealed?: boolean;
  readonly sealKey?: string;
  readonly headline: string;
  readonly summary: string;
  readonly reasonsSlot?: React.ReactNode;
  readonly metaSlot?: React.ReactNode;
  readonly actionSlot?: React.ReactNode;
  /** Leading status glyph for non-glacier tones (defaults to `caution`). */
  readonly glyph?: StatusGlyphState;
  readonly "data-testid"?: string;
}

export function VerdictHeroBand({
  tone,
  layout = "band",
  sealed = false,
  sealKey,
  headline,
  summary,
  reasonsSlot,
  metaSlot,
  actionSlot,
  glyph = "caution",
  "data-testid": testId,
}: VerdictHeroBandProps) {
  const isGlacier = tone === "glacier";
  const isCaution = tone === "caution";

  return (
    <section
      data-slot="verdict-hero"
      data-tone={tone}
      data-layout={layout}
      data-testid={testId ?? "verdict-mount"}
      className={`viz-verdict relative overflow-hidden ${layout === "band" ? "rounded-xl p-6 sm:p-8" : ""} ${
        isGlacier
          ? "bg-glacier-field text-on-glacier"
          : isCaution
            ? "bg-sheet text-ink border firn-caution-border"
            : "bg-sheet text-ink border border-rule"
      }`}
    >
      {/* Seal: drawn ON the band edge (no inset second bezel), then settles away. */}
      {sealed && layout === "band" && (
        <svg
          key={sealKey ?? "sealed"}
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full"
        >
          <rect
            x="0.75"
            y="0.75"
            rx="11.25"
            ry="11.25"
            pathLength={1}
            fill="none"
            stroke={isGlacier ? "var(--on-glacier)" : "var(--glacier)"}
            strokeOpacity={isGlacier ? 0.7 : 0.85}
            strokeWidth="1.5"
            className="glacier-seal-ring"
            style={{ width: "calc(100% - 1.5px)", height: "calc(100% - 1.5px)" }}
          />
        </svg>
      )}

      <div className={layout === "panorama" ? "viz-verdict-content workbench-content" : "relative z-10 max-w-xl space-y-3"}>
        <h1 className={`type-verdict ${isGlacier ? "text-on-glacier" : "text-ink"}`}>
          {!isGlacier && (
            <StatusGlyph state={glyph} size={20} decorative className="me-3 -mt-1.5" />
          )}
          {headline}
        </h1>
        <p className={`type-body-lg ${isGlacier ? "text-on-glacier" : "text-ink-2"}`}>
          {summary}
        </p>

        {reasonsSlot}

        {(metaSlot || actionSlot) && (
          <div className={layout === "panorama" ? "viz-verdict-actions" : "flex flex-wrap items-center gap-3 pt-1"}>
            {metaSlot}
            {actionSlot}
          </div>
        )}
      </div>
      {layout === "panorama" && <AlpineHorizonVignette variant="on-glacier" />}
    </section>
  );
}

export interface HazardSlabProps {
  readonly title: string;
  readonly summary: string;
  readonly counterfactualLabel: string;
  readonly counterfactualDetail: string;
  readonly children?: React.ReactNode;
}

export function HazardSlab({
  title,
  summary,
  counterfactualLabel,
  counterfactualDetail,
  children,
}: HazardSlabProps) {
  return (
    <section
      role="alert"
      data-slot="hazard-slab"
      data-testid="hazard-slab"
      className="rounded-none border-2 border-garnet-ink bg-garnet-wash overflow-hidden"
    >
      <div className="glacier-hazard-band w-full" aria-hidden="true" />
      <div className="p-6 sm:p-7 space-y-5">
        <div className="flex items-start gap-3.5">
          <StatusGlyph state="critical" size={20} className="mt-1.5" />
          <div className="min-w-0 flex-1 space-y-2">
            <h1 className="text-page-mobile font-sans text-garnet-ink">{title}</h1>
            <p className="type-body-lg text-garnet-ink font-medium">{summary}</p>
            <p className="type-body text-ink">
              <span className="font-medium text-garnet-ink">{counterfactualLabel}: </span>
              <span>{counterfactualDetail}</span>
            </p>
          </div>
        </div>
        {children}
      </div>
    </section>
  );
}

export function PageHeader({
  title,
  subtitle,
  rightSlot,
  className = "",
}: {
  readonly title: string;
  readonly subtitle?: React.ReactNode;
  readonly rightSlot?: React.ReactNode;
  readonly className?: string;
}) {
  return (
    <header
      data-slot="page-header"
      className={`operate-hero-band viz-page-header ${className}`.trim()}
    >
      <div className="workbench-content operate-hero-inner flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1.5 min-w-0">
          <h1 className="type-page-title">{title}</h1>
          {subtitle && (
            <div className="operate-hero-subtitle type-body max-w-2xl">{subtitle}</div>
          )}
        </div>
        {rightSlot && <div className="viz-page-actions shrink-0">{rightSlot}</div>}
      </div>
    </header>
  );
}

export function MuseumLabel({
  finding,
  detail,
  className = "",
}: {
  readonly finding: string;
  readonly detail: string;
  readonly className?: string;
}) {
  return (
    <figcaption
      data-slot="museum-label"
      className={`mt-3 type-body-sm text-ink-2 max-w-3xl ${className}`.trim()}
    >
      <span className="font-medium text-ink">{finding}</span> <span>{detail}</span>
    </figcaption>
  );
}

/**
 * Technical dimension callout. `startPct` / `endPct` MUST be expressed in the same percentage
 * coordinate system as the bars it annotates (both measured across the identical full-width
 * track), so the end ticks land on the exact bar edges.
 */
export function DimensionLine({
  label,
  startPct = 0,
  endPct = 100,
  className = "",
}: {
  readonly label: string;
  readonly startPct?: number;
  readonly endPct?: number;
  readonly className?: string;
}) {
  const start = Math.max(0, Math.min(100, Math.min(startPct, endPct)));
  const end = Math.max(0, Math.min(100, Math.max(startPct, endPct)));
  const widthPct = Math.max(0, end - start);

  return (
    <div data-slot="dimension-line" className={`space-y-1.5 ${className}`.trim()}>
      <div className="relative h-3 w-full" aria-hidden="true">
        <div
          className="absolute top-0 bottom-0 flex items-center"
          style={{ insetInlineStart: `${start}%`, width: `${widthPct}%`, minWidth: "1px" }}
        >
          <span className="h-3 w-px bg-line-control shrink-0" />
          <span className="h-px flex-1 bg-line-control" />
          <span className="h-3 w-px bg-line-control shrink-0" />
        </div>
      </div>
      <div className="flex justify-end">
        <span className="type-caption text-ink-2" data-ui-number="true">
          {label}
        </span>
      </div>
    </div>
  );
}

export function FractionHeader({
  completed,
  total,
  label,
  detail,
}: {
  readonly completed: number;
  readonly total: number;
  readonly label: string;
  readonly detail: React.ReactNode;
}) {
  const { locale } = usePreferences();
  const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0;
  return (
    <div data-slot="fraction-header" className="space-y-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <span className="type-body-medium text-ink" data-ui-number="true">
            {formatInteger(completed, locale)} / {formatInteger(total, locale)}
          </span>
          <span className="type-caption text-ink-2">{label}</span>
        </div>
        <span className="type-caption text-ink-3" data-ui-number="true">
          {detail}
        </span>
      </div>
      <div
        role="progressbar"
        aria-valuenow={completed}
        aria-valuemin={0}
        aria-valuemax={total}
        aria-label={label}
        className="h-1 w-full rounded-full bg-well overflow-hidden"
      >
        <div
          className="h-full bg-glacier transition-[width] transition-base"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

export interface StepItem {
  readonly id: string;
  readonly label: string;
  readonly state: StatusGlyphState;
}

const CURRENT_STATES = new Set<StatusGlyphState>([
  "live",
  "awaiting-approval",
  "critical",
  "caution",
  "failed",
]);
const DONE_STATES = new Set<StatusGlyphState>(["succeeded", "final-sealed"]);

/**
 * Lifecycle strip. Every step carries a real <StatusGlyph> shape + visible label + sr-only state
 * text (never colour-only dots). Exactly ONE step is `aria-current="step"`: the first step that is
 * live, awaiting confirmation, blocked or locked. `ghosted` renders the dormant onboarding strip.
 */
export const StepStrip = React.memo(function StepStrip({
  steps,
  ariaLabel = "Execution lifecycle",
  ghosted = false,
}: {
  readonly steps: readonly StepItem[];
  readonly ariaLabel?: string;
  readonly ghosted?: boolean;
}) {
  const { t } = usePreferences();
  const currentIdx = ghosted ? -1 : steps.findIndex((s) => CURRENT_STATES.has(s.state));
  const mobileIdx = currentIdx >= 0 ? currentIdx : ghosted ? 0 : steps.length - 1;
  const mobileStep = steps[mobileIdx];

  const stateText = (state: StatusGlyphState, isCurrent: boolean): string => {
    if (ghosted) return t("step.state.pending");
    if (DONE_STATES.has(state)) return t("step.state.done");
    if (state === "critical") return t("step.state.blocked");
    if (state === "failed") return t("step.state.locked");
    if (state === "caution") return t("step.state.attention");
    if (state === "awaiting-approval") return t("step.state.awaiting");
    if (isCurrent || state === "live") return t("step.state.current");
    return t("step.state.pending");
  };

  return (
    <nav
      aria-label={ariaLabel}
      data-slot="step-strip"
      data-ghosted={ghosted ? "true" : undefined}
      className="min-w-0 max-w-full"
    >
      {/* Compact mobile strip (< 640px): bare hairline row, no box */}
      {mobileStep && (
        <div className="flex items-center gap-2 border-b border-rule pb-2 sm:hidden">
          <StatusGlyph state={ghosted ? "not-started" : mobileStep.state} size={14} decorative />
          <span className="type-body-sm text-ink truncate">
            <span data-ui-number="true">
              {formatInteger(mobileIdx + 1, "en-US")} / {formatInteger(steps.length, "en-US")}
            </span>
            <span aria-hidden="true"> · </span>
            <span className="font-medium">{mobileStep.label}</span>
            <span className="sr-only">
              {" "}
              ({stateText(mobileStep.state, mobileIdx === currentIdx)})
            </span>
          </span>
        </div>
      )}

      {/* Desktop hairline strip */}
      <ol className="hidden sm:flex flex-wrap items-center gap-x-2 gap-y-1.5 py-1">
        {steps.map((step, idx) => {
          const isCurrent = idx === currentIdx;
          const isDone = !ghosted && DONE_STATES.has(step.state);
          return (
            <li
              key={step.id}
              aria-current={isCurrent ? "step" : undefined}
              className="flex items-center gap-2 shrink-0"
            >
              <span className="inline-flex items-center gap-1.5">
                <StatusGlyph
                  state={ghosted ? "not-started" : step.state}
                  size={14}
                  decorative
                />
                <span
                  className={`type-caption whitespace-nowrap ${
                    isCurrent ? "font-medium text-ink" : isDone ? "text-ink-2" : "text-ink-3"
                  }`}
                >
                  {step.label}
                </span>
                <span className="sr-only">({stateText(step.state, isCurrent)})</span>
              </span>
              {idx < steps.length - 1 && (
                <span
                  aria-hidden="true"
                  className={`h-px w-5 shrink-0 ${isDone ? "bg-line-control" : "bg-rule"}`}
                />
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
});

export interface FigureStripItem {
  readonly id: string;
  readonly label: React.ReactNode;
  readonly value: React.ReactNode;
  readonly detail?: React.ReactNode;
  readonly testId?: string;
}

/**
 * ONE editorial figure strip: up to 4 figures on bare paper divided by 1px vertical `--rule`
 * hairlines (2 columns below `lg`). Replaces boxed SaaS KPI cards.
 */
export function FigureStrip({
  items,
  ariaLabel,
  className = "",
}: {
  readonly items: readonly FigureStripItem[];
  readonly ariaLabel?: string;
  readonly className?: string;
}) {
  return (
    <dl
      aria-label={ariaLabel}
      data-slot="figure-strip"
      className={`grid grid-cols-2 lg:grid-cols-4 border-y border-rule ${className}`.trim()}
    >
      {items.map((item, idx) => {
        const rowStartMobile = idx % 2 === 0;
        const rowStartDesktop = idx % 4 === 0;
        const divider = [
          rowStartMobile ? "" : "border-s border-rule",
          rowStartDesktop ? "lg:border-s-0" : "lg:border-s lg:border-rule",
          idx >= 2 ? "border-t border-rule lg:border-t-0" : "",
          rowStartMobile ? "ps-0" : "ps-4",
          rowStartDesktop ? "lg:ps-0" : "lg:ps-6",
        ]
          .filter(Boolean)
          .join(" ");
        return (
          <div
            key={item.id}
            data-testid={item.testId}
            className={`min-w-0 py-4 pe-4 lg:pe-6 ${divider}`}
          >
            <dt className="type-caption text-ink-2">{item.label}</dt>
            <dd className="mt-1 type-figure text-ink wrap-anywhere" data-ui-number="true">
              {item.value}
            </dd>
            {item.detail && (
              <dd className="mt-0.5 type-caption text-ink-3" data-ui-number="true">
                {item.detail}
              </dd>
            )}
          </div>
        );
      })}
    </dl>
  );
}

export interface WaterfallStep {
  readonly id: string;
  readonly label: React.ReactNode;
  /** Signed contribution in base currency (negative = deduction). */
  readonly delta: number;
  /** Pre-formatted value node (usually an <Amount signed />). */
  readonly value: React.ReactNode;
  readonly tone?: "cost" | "gain" | "incentives" | "residual";
  readonly note?: React.ReactNode;
  readonly testId?: string;
}

const WATERFALL_TONES: Record<NonNullable<WaterfallStep["tone"]>, string> = {
  cost: "firn-fill-cost border-ember-ink",
  gain: "firn-fill-gain border-lagoon-ink",
  incentives: "firn-fill-incentives border-lilac-ink",
  residual: "firn-fill-gap border-ink-3",
};

export interface WaterfallGeometry {
  readonly totals: Float64Array;
  readonly isDeductionCascade: boolean;
  readonly normLo: number;
  readonly range: number;
  readonly zeroPct: number;
}

/**
 * Single-pass `Float64Array` axis computation for `<HairlineWaterfall>` — zero intermediate span
 * objects and zero `Math.min(...points)` / `Math.max(...points)` argument spreads (safe past 150k steps).
 */
export function computeWaterfallGeometry(
  steps: readonly { readonly delta: number }[],
): WaterfallGeometry {
  const n = steps.length;
  const totals = new Float64Array(n + 1);
  let running = 0;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < n; i += 1) {
    running += steps[i]!.delta;
    totals[i + 1] = running;
    if (Number.isNaN(running)) {
      lo = Number.NaN;
      hi = Number.NaN;
    } else {
      if (running < lo) lo = running;
      if (running > hi) hi = running;
    }
  }
  // Deduction-only bridges (e.g. Review Proceeds Bridge where all running totals <= 0) flow
  // naturally left-to-right from an explicit 0 baseline instead of floating right-to-left.
  const isDeductionCascade = hi <= 0 && lo < 0;
  const normLo = isDeductionCascade ? -hi : lo;
  const normHi = isDeductionCascade ? -lo : hi;
  const range = normHi - normLo > 0 ? normHi - normLo : 1;
  const zeroPct = ((0 - normLo) / range) * 100;
  return { totals, isDeductionCascade, normLo, range, zeroPct };
}

/**
 * Signed floating waterfall on hairline rows. The running total starts at 0; every bar spans
 * [running, running + delta] on ONE shared axis covering min..max of the running totals, so
 * magnitudes are exactly proportional and the cascade reads left-to-right.
 */
export const HairlineWaterfall = React.memo(function HairlineWaterfall({
  openLabel,
  openValue,
  steps,
  closeLabel,
  closeValue,
  closeSlot,
  ariaLabel,
  testId,
}: {
  readonly openLabel: React.ReactNode;
  readonly openValue: React.ReactNode;
  readonly steps: readonly WaterfallStep[];
  readonly closeLabel: React.ReactNode;
  readonly closeValue: React.ReactNode;
  readonly closeSlot?: React.ReactNode;
  readonly ariaLabel?: string;
  readonly testId?: string;
}) {
  const { totals, isDeductionCascade, normLo, range, zeroPct } = computeWaterfallGeometry(steps);
  const pct = (v: number) => (((isDeductionCascade ? -v : v) - normLo) / range) * 100;

  return (
    <div className="viz-waterfall" data-slot="hairline-waterfall" data-testid={testId} aria-label={ariaLabel} role={ariaLabel ? "group" : undefined}>
      <div className="flex items-baseline justify-between gap-3 border-b border-rule pb-2">
        <span className="type-body-sm text-ink-2">{openLabel}</span>
        <span>{openValue}</span>
      </div>
      <ul className="divide-y divide-rule">
        {steps.map((step, idx) => {
          const from = totals[idx] ?? 0;
          const to = totals[idx + 1] ?? 0;
          const pFrom = pct(from);
          const pTo = pct(to);
          const start = Math.min(pFrom, pTo);
          const width = Math.abs(pTo - pFrom);
          const tone = step.tone ?? (step.delta < 0 ? "cost" : "gain");
          return (
            <li
              key={step.id}
              data-testid={step.testId}
              className="grid grid-cols-12 items-center gap-x-3 gap-y-0.5 py-2"
            >
              <div className="col-span-12 sm:col-span-4 min-w-0">
                <div className="type-body-sm text-ink-2">{step.label}</div>
                {step.note && <div className="type-caption text-ink-3">{step.note}</div>}
              </div>
              <div className="col-span-8 sm:col-span-5" aria-hidden="true">
                <div className="viz-waterfall-track relative h-3.5">
                  <span className="absolute inset-x-0 top-1/2 h-px bg-rule" />
                  <span
                    className="absolute inset-y-0 w-0.5 bg-line-control"
                    style={{ insetInlineStart: `${zeroPct}%` }}
                  />
                  {step.delta !== 0 && Number.isFinite(step.delta) && (
                    <span
                      className={`absolute inset-y-0 rounded-sm border ${WATERFALL_TONES[tone]}`}
                      style={{ insetInlineStart: `${start}%`, width: `${width}%`, minWidth: "2px" }}
                    />
                  )}
                </div>
              </div>
              <div className="col-span-4 sm:col-span-3 text-end whitespace-nowrap">{step.value}</div>
            </li>
          );
        })}
      </ul>
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-t border-line-control pt-2.5">
        <span className="type-body-sm font-medium text-ink">{closeLabel}</span>
        <span className="inline-flex items-baseline gap-2">
          {closeSlot}
          {closeValue}
        </span>
      </div>
    </div>
  );
});

export interface QuietToggleOption<T extends string> {
  readonly value: T;
  readonly label: string;
  readonly testId?: string;
}

/**
 * Quiet ink-weight choice toggles (`aria-pressed`). Use for parameter choices (Solo / Joint,
 * Parallel / Sequential) and separate from underline view tabs with a <ToggleDivider />.
 */
export function QuietToggleGroup<T extends string>({
  label,
  value,
  onChange,
  options,
  className = "",
}: {
  readonly label: string;
  readonly value: T;
  readonly onChange: (next: T) => void;
  readonly options: readonly QuietToggleOption<T>[];
  readonly className?: string;
}) {
  return (
    <div role="group" aria-label={label} className={`inline-flex items-center gap-3 ${className}`.trim()}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          data-testid={opt.testId}
          aria-pressed={value === opt.value}
          data-text={opt.label}
          onClick={() => onChange(opt.value)}
          className="firn-toggle type-caption whitespace-nowrap"
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export function ToggleDivider({ className = "" }: { readonly className?: string }) {
  return <Separator orientation="vertical" className={className} />;
}

export interface HairlineRow {
  readonly id: string;
  readonly term: React.ReactNode;
  readonly detail: React.ReactNode;
  /** Render the detail in Geist Mono with hard wrapping (hashes, calldata, addresses). */
  readonly mono?: boolean;
  readonly tone?: "default" | "garnet" | "saffron";
}

/**
 * Hairline-divided definition rows. `split` puts term and value on one line (value end-aligned);
 * `stack` gives long, wrapping values a 4/8 column split on wide screens.
 */
export function HairlineRows({
  rows,
  layout = "split",
  className = "",
  ariaLabel,
}: {
  readonly rows: readonly HairlineRow[];
  readonly layout?: "split" | "stack";
  readonly className?: string;
  readonly ariaLabel?: string;
}) {
  return (
    <dl
      aria-label={ariaLabel}
      className={`${layout === "stack" ? "firn-rows-container " : ""}divide-y divide-rule ${className}`.trim()}
    >
      {rows.map((row) => {
        const toneClass =
          row.tone === "garnet"
            ? "text-garnet-ink"
            : row.tone === "saffron"
              ? "text-saffron-ink"
              : "text-ink";
        // `wrap-anywhere` wraps at spaces first and only splits a single unbreakable token (raw hex)
        // when it cannot fit on its own line: identifiers are never cut mid-word.
        const valueClass = `${row.mono ? "type-code whitespace-pre-wrap wrap-anywhere" : "type-body-sm break-words"} ${toneClass} min-w-0`;
        return layout === "split" ? (
          <div key={row.id} className="flex items-baseline justify-between gap-4 py-2.5">
            <dt className="type-body-sm text-ink-2 shrink-0">{row.term}</dt>
            <dd className={`${valueClass} text-end`}>{row.detail}</dd>
          </div>
        ) : (
          <div key={row.id} className="firn-row-stack">
            <dt className="type-caption text-ink-2 min-w-0 break-words">{row.term}</dt>
            <dd className={valueClass}>{row.detail}</dd>
          </div>
        );
      })}
    </dl>
  );
}
