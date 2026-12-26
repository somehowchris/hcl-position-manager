"use client";

/**
 * Custom Inline SVG <StatusGlyph> Grammar + <GlyphSetProvider> (SPEC-10 §4.2 / SPEC-11 B6, B8).
 *
 * - Strictly custom geometric SVG (`currentColor`, 1.5px stroke, fixed square 20x20 viewBox).
 * - ZERO Unicode pictographs or emojis in web DOM.
 * - Automatic 16px -> 20px enlargement in `CVD+` mode.
 * - Regular true octagon for `critical`.
 * - Enforces IBM Carbon rule: never mix outlined & filled indicator sets within one view.
 */

import React, { createContext, useContext } from "react";
import { STATUS_GLYPH_META, type StatusGlyphState } from "@/lib/domain/glyphForState";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import type { MessageKey } from "@/lib/i18n/messages";

export type GlyphSetVariant = "outlined" | "filled";

const GlyphSetContext = createContext<GlyphSetVariant>("outlined");

export function GlyphSetProvider({
  variant = "outlined",
  children,
}: {
  readonly variant?: GlyphSetVariant;
  readonly children: React.ReactNode;
}) {
  return <GlyphSetContext.Provider value={variant}>{children}</GlyphSetContext.Provider>;
}

export interface StatusGlyphProps {
  readonly state: StatusGlyphState;
  readonly size?: 12 | 14 | 16 | 20;
  readonly decorative?: boolean;
  readonly className?: string;
}

const SHAPE_GEOMETRY: Record<StatusGlyphState, React.ReactNode> = {
  "not-started": <circle cx="10" cy="10" r="6.5" stroke="currentColor" strokeWidth="1.5" />,

  simulated: (
    // Hollow circle + crisp inner diamond: pre-broadcast locally simulated step (distinct from succeeded/live/queued)
    <>
      <circle cx="10" cy="10" r="6.8" stroke="currentColor" strokeWidth="1.5" />
      <polygon points="10,6.4 13.6,10 10,13.6 6.4,10" fill="currentColor" />
    </>
  ),

  queued: (
    <circle
      cx="10"
      cy="10"
      r="6.5"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeDasharray="2.8 2.4"
    />
  ),

  live: (
    <>
      <circle cx="10" cy="10" r="7" stroke="currentColor" strokeWidth="1.5" />
      <circle cx="10" cy="10" r="3.4" fill="var(--signal-core)" stroke="currentColor" strokeWidth="1" />
    </>
  ),

  "awaiting-approval": (
    <>
      <circle cx="10" cy="10" r="7" stroke="currentColor" strokeWidth="1.5" />
      <line x1="8" y1="6.8" x2="8" y2="13.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      <line x1="12" y1="6.8" x2="12" y2="13.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
    </>
  ),

  succeeded: (
    <>
      <circle cx="10" cy="10" r="7" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="M6.8 10.2L9.1 12.5L13.5 7.7"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </>
  ),

  "final-sealed": (
    <>
      <circle cx="10" cy="10" r="8" stroke="currentColor" strokeWidth="1.25" />
      <circle cx="10" cy="10" r="4.8" fill="currentColor" />
      <path
        d="M7.9 10.1L9.4 11.6L12.3 8.5"
        stroke="var(--surface)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </>
  ),

  caution: (
    <>
      <path
        d="M10 3L17.4 16H2.6L10 3Z"
        fill="var(--saffron-mark)"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <line x1="10" y1="7.8" x2="10" y2="11.6" stroke="var(--ink)" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="10" cy="13.8" r="0.9" fill="var(--ink)" />
    </>
  ),

  failed: (
    <>
      <rect x="3.2" y="3.2" width="13.6" height="13.6" rx="2.5" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="M7.3 7.3L12.7 12.7M12.7 7.3L7.3 12.7"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </>
  ),

  critical: (
    // True regular octagon (8 equal vertices) with exclamation mark
    <>
      <polygon
        points="7.1,2.6 12.9,2.6 17.4,7.1 17.4,12.9 12.9,17.4 7.1,17.4 2.6,12.9 2.6,7.1"
        fill="var(--garnet-wash)"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <line x1="10" y1="6.4" x2="10" y2="11" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="10" cy="13.8" r="1" fill="currentColor" />
    </>
  ),

  incomplete: (
    <>
      <circle cx="10" cy="10" r="6.8" stroke="currentColor" strokeWidth="1.5" />
      <path d="M10 3.2A6.8 6.8 0 0 0 10 16.8Z" fill="currentColor" />
    </>
  ),

  skipped: (
    <>
      <circle cx="10" cy="10" r="6.8" stroke="currentColor" strokeWidth="1.5" />
      <line x1="5.6" y1="14.4" x2="14.4" y2="5.6" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </>
  ),

  "bridge-pending": (
    <polygon
      points="10,2.8 17.2,10 10,17.2 2.8,10"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinejoin="round"
    />
  ),

  "bridge-attested": (
    <>
      <polygon
        points="10,2.8 17.2,10 10,17.2 2.8,10"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <polygon points="10,2.8 10,17.2 2.8,10" fill="currentColor" />
    </>
  ),

  "bridge-finalized": (
    <polygon
      points="10,2.8 17.2,10 10,17.2 2.8,10"
      fill="currentColor"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinejoin="round"
    />
  ),

  "atomic-bundle": (
    <>
      <path
        d="M7 3.5H4.2V16.5H7M8.5 3.5H6.2V16.5H8.5"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M13 3.5H15.8V16.5H13M11.5 3.5H13.8V16.5H11.5"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </>
  ),
};

function AdaptiveStatusGlyph({
  state,
  size,
  decorative,
  className,
  glyphVariant,
}: {
  readonly state: StatusGlyphState;
  readonly size?: 12 | 14 | 16 | 20;
  readonly decorative: boolean;
  readonly className: string;
  readonly glyphVariant: GlyphSetVariant;
}) {
  const { cvd, t } = usePreferences();
  const meta = STATUS_GLYPH_META[state];
  const resolvedSize: 12 | 14 | 16 | 20 = size ?? (cvd === "plus" ? 20 : 16);
  const ariaLabel = decorative ? undefined : t(meta.labelKey as MessageKey);
  const svgClassName = className
    ? `shrink-0 inline-block align-middle ${meta.colorClass} ${className}`.trim()
    : `shrink-0 inline-block align-middle ${meta.colorClass}`;

  return (
    <svg
      width={resolvedSize}
      height={resolvedSize}
      viewBox="0 0 20 20"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      data-status-glyph="true"
      data-state={state}
      data-shape={meta.shape}
      data-glyph-variant={glyphVariant}
      role={decorative ? undefined : "img"}
      aria-label={ariaLabel}
      aria-hidden={decorative ? "true" : undefined}
      className={svgClassName}
    >
      {SHAPE_GEOMETRY[state]}
    </svg>
  );
}

export const StatusGlyph = React.memo(function StatusGlyph({
  state,
  size,
  decorative = false,
  className = "",
}: StatusGlyphProps) {
  const glyphVariant = useContext(GlyphSetContext);
  if (decorative && size !== undefined) {
    const meta = STATUS_GLYPH_META[state];
    const svgClassName = className
      ? `shrink-0 inline-block align-middle ${meta.colorClass} ${className}`.trim()
      : `shrink-0 inline-block align-middle ${meta.colorClass}`;
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 20 20"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        data-status-glyph="true"
        data-state={state}
        data-shape={meta.shape}
        data-glyph-variant={glyphVariant}
        aria-hidden="true"
        className={svgClassName}
      >
        {SHAPE_GEOMETRY[state]}
      </svg>
    );
  }
  return (
    <AdaptiveStatusGlyph
      state={state}
      size={size}
      decorative={decorative}
      className={className}
      glyphVariant={glyphVariant}
    />
  );
});

/**
 * Carbon 3-of-4 Status Pill: always combines SVG shape + color + text label.
 */
export function StatusBadge({
  state,
  label,
  tone = "neutral",
  className = "",
}: {
  readonly state: StatusGlyphState;
  readonly label: string;
  readonly tone?: "neutral" | "signal" | "lagoon" | "saffron" | "ember" | "garnet" | "lilac";
  readonly className?: string;
}) {
  const family = state === "critical" ? "garnet" : tone === "neutral" ? "slate" : tone;

  return (
    <span
      data-slot="status-badge"
      data-tone={family}
      style={{
        backgroundColor: `var(--tone-${family}-bg)`,
        borderColor: `var(--tone-${family}-border)`,
        color: `var(--tone-${family}-fg)`,
      }}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 type-caption font-medium ${className}`.trim()}
    >
      <StatusGlyph state={state} decorative />
      <span>{label}</span>
    </span>
  );
}
