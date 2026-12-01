/**
 * Canonical "Firn & Ice" (Glacier Ledger v2) 66-Token OKLCH Design System (ADR-026 / SPEC-10 §3).
 *
 * Single TypeScript source of truth mirroring `tokens.css` 1:1 (66 sRGB-in-gamut OKLCH tokens:
 * 33 Sunlit Bone Light + 33 Alpine Basalt Dark), verified fail-closed by `scripts/verify-palette.sh`.
 */

export type ColorScheme = "light" | "dark";
export type ContrastMode = "standard" | "more";
export type CvdMode = "off" | "plus";
export type DensityMode = "calm" | "standard" | "dense";

export interface OklchTuple {
  readonly l: number;
  readonly c: number;
  readonly h: number;
}

export const GLACIER_OKLCH_TOKENS = {
  light: {
    canvas: { l: 0.952, c: 0.016, h: 76.0 },
    surface: { l: 0.99, c: 0.005, h: 76.0 },
    raised: { l: 1.0, c: 0.0, h: 0.0 },
    well: { l: 0.926, c: 0.018, h: 70.0 },
    ink: { l: 0.185, c: 0.024, h: 332.0 },
    "ink-2": { l: 0.41, c: 0.024, h: 336.0 },
    "ink-3": { l: 0.498, c: 0.02, h: 340.0 },
    "line-hair": { l: 0.855, c: 0.016, h: 62.0 },
    "line-control": { l: 0.562, c: 0.024, h: 338.0 },
    glacier: { l: 0.31, c: 0.082, h: 338.0 },
    "glacier-field": { l: 0.208, c: 0.038, h: 329.0 },
    "on-glacier": { l: 0.98, c: 0.009, h: 76.0 },
    "signal-core": { l: 0.795, c: 0.115, h: 34.0 },
    "signal-ink": { l: 0.46, c: 0.148, h: 30.0 },
    "signal-wash": { l: 0.938, c: 0.03, h: 38.0 },
    "lagoon-ink": { l: 0.45, c: 0.078, h: 180.0 },
    "lagoon-mark": { l: 0.588, c: 0.104, h: 178.0 },
    "lagoon-wash": { l: 0.942, c: 0.028, h: 178.0 },
    "ember-ink": { l: 0.475, c: 0.15, h: 36.0 },
    "ember-mark": { l: 0.6, c: 0.172, h: 36.0 },
    "ember-wash": { l: 0.942, c: 0.028, h: 40.0 },
    "saffron-ink": { l: 0.458, c: 0.095, h: 74.0 },
    "saffron-mark": { l: 0.785, c: 0.142, h: 82.0 },
    "saffron-wash": { l: 0.95, c: 0.042, h: 86.0 },
    "garnet-ink": { l: 0.435, c: 0.17, h: 10.0 },
    "garnet-mark": { l: 0.48, c: 0.19, h: 10.0 },
    "garnet-wash": { l: 0.936, c: 0.028, h: 12.0 },
    "lilac-ink": { l: 0.455, c: 0.122, h: 318.0 },
    "lilac-mark": { l: 0.595, c: 0.124, h: 320.0 },
    "lilac-wash": { l: 0.942, c: 0.026, h: 320.0 },
    "slate-mark": { l: 0.518, c: 0.032, h: 336.0 },
    "cvd-gain-mark": { l: 0.382, c: 0.064, h: 215.0 },
    "cvd-loss-mark": { l: 0.61, c: 0.142, h: 58.0 },
  },
  dark: {
    canvas: { l: 0.17, c: 0.022, h: 334.0 },
    surface: { l: 0.214, c: 0.026, h: 334.0 },
    raised: { l: 0.256, c: 0.028, h: 334.0 },
    well: { l: 0.138, c: 0.02, h: 334.0 },
    ink: { l: 0.962, c: 0.01, h: 74.0 },
    "ink-2": { l: 0.794, c: 0.018, h: 355.0 },
    "ink-3": { l: 0.668, c: 0.018, h: 352.0 },
    "line-hair": { l: 0.315, c: 0.026, h: 336.0 },
    "line-control": { l: 0.568, c: 0.026, h: 342.0 },
    glacier: { l: 0.76, c: 0.135, h: 36.0 },
    "glacier-field": { l: 0.2, c: 0.039, h: 327.0 },
    "on-glacier": { l: 0.978, c: 0.008, h: 76.0 },
    "signal-core": { l: 0.84, c: 0.115, h: 218.0 },
    "signal-ink": { l: 0.742, c: 0.095, h: 240.0 },
    "signal-wash": { l: 0.278, c: 0.05, h: 338.0 },
    "lagoon-ink": { l: 0.775, c: 0.11, h: 174.0 },
    "lagoon-mark": { l: 0.725, c: 0.11, h: 178.0 },
    "lagoon-wash": { l: 0.272, c: 0.04, h: 185.0 },
    "ember-ink": { l: 0.805, c: 0.115, h: 42.0 },
    "ember-mark": { l: 0.725, c: 0.145, h: 38.0 },
    "ember-wash": { l: 0.272, c: 0.048, h: 36.0 },
    "saffron-ink": { l: 0.862, c: 0.12, h: 85.0 },
    "saffron-mark": { l: 0.822, c: 0.14, h: 82.0 },
    "saffron-wash": { l: 0.272, c: 0.04, h: 80.0 },
    "garnet-ink": { l: 0.77, c: 0.132, h: 12.0 },
    "garnet-mark": { l: 0.63, c: 0.2, h: 10.0 },
    "garnet-wash": { l: 0.272, c: 0.072, h: 12.0 },
    "lilac-ink": { l: 0.804, c: 0.1, h: 318.0 },
    "lilac-mark": { l: 0.725, c: 0.12, h: 318.0 },
    "lilac-wash": { l: 0.272, c: 0.052, h: 318.0 },
    "slate-mark": { l: 0.632, c: 0.03, h: 338.0 },
    "cvd-gain-mark": { l: 0.605, c: 0.095, h: 200.0 },
    "cvd-loss-mark": { l: 0.862, c: 0.115, h: 75.0 },
  },
} as const satisfies Record<ColorScheme, Record<string, OklchTuple>>;

export type GlacierTokenName = keyof typeof GLACIER_OKLCH_TOKENS.light;

export const MOTION_DURATION_MS = {
  instant: 80,
  quick: 120,
  base: 200,
  deliberate: 320,
  narrative: 480,
} as const;

export const DENSITY_ROW_HEIGHT_PX: Record<DensityMode, number> = {
  calm: 56,
  standard: 44,
  dense: 36,
};
