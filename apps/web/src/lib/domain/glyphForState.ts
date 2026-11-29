/**
 * Exhaustive 13-State SVG <StatusGlyph> Shape Grammar (SPEC-10 §4.2 / SPEC-11 B6, B8).
 *
 * Every status carries >= 3 of {icon, shape, color, text label} (IBM Carbon 3-of-4 rule).
 * Zero Unicode pictographs or emojis in web DOM — crisp inline SVGs ONLY.
 */

export type StatusGlyphState =
  | "not-started"
  | "simulated"
  | "queued"
  | "live"
  | "awaiting-approval"
  | "succeeded"
  | "final-sealed"
  | "caution"
  | "failed"
  | "critical"
  | "incomplete"
  | "skipped"
  | "bridge-pending"
  | "bridge-attested"
  | "bridge-finalized"
  | "atomic-bundle";

export interface StatusGlyphMeta {
  readonly shape: StatusGlyphState;
  readonly colorClass: string;
  readonly labelKey: string;
}

export const STATUS_GLYPH_META: Record<StatusGlyphState, StatusGlyphMeta> = {
  "not-started": {
    shape: "not-started",
    colorClass: "text-ink-3",
    labelKey: "status.notStarted",
  },
  simulated: {
    shape: "simulated",
    colorClass: "text-signal-ink",
    labelKey: "status.simulated",
  },
  queued: {
    shape: "queued",
    colorClass: "text-ink-2",
    labelKey: "status.queued",
  },
  live: {
    shape: "live",
    colorClass: "text-signal-ink",
    labelKey: "status.live",
  },
  "awaiting-approval": {
    shape: "awaiting-approval",
    colorClass: "text-signal-ink",
    labelKey: "status.awaitingApproval",
  },
  succeeded: {
    shape: "succeeded",
    colorClass: "text-lagoon-ink",
    labelKey: "status.succeeded",
  },
  "final-sealed": {
    shape: "final-sealed",
    colorClass: "text-lagoon-ink",
    labelKey: "status.finalSealed",
  },
  caution: {
    shape: "caution",
    colorClass: "text-saffron-ink",
    labelKey: "status.caution",
  },
  failed: {
    shape: "failed",
    colorClass: "text-ember-ink",
    labelKey: "status.failed",
  },
  critical: {
    shape: "critical",
    colorClass: "text-garnet-ink",
    labelKey: "status.critical",
  },
  incomplete: {
    shape: "incomplete",
    colorClass: "text-ink-3",
    labelKey: "status.incomplete",
  },
  skipped: {
    shape: "skipped",
    colorClass: "text-ink-3",
    labelKey: "status.skipped",
  },
  "bridge-pending": {
    shape: "bridge-pending",
    colorClass: "text-ink-2",
    labelKey: "status.bridgePending",
  },
  "bridge-attested": {
    shape: "bridge-attested",
    colorClass: "text-signal-ink",
    labelKey: "status.bridgeAttested",
  },
  "bridge-finalized": {
    shape: "bridge-finalized",
    colorClass: "text-lagoon-ink",
    labelKey: "status.bridgeFinalized",
  },
  "atomic-bundle": {
    shape: "atomic-bundle",
    colorClass: "text-ink-2",
    labelKey: "status.atomicBundle",
  },
};
