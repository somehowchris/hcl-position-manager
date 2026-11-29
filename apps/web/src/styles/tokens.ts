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
    canvas: { l: 0.964, c: 0.013, h: 82.0 },
    surface: { l: 0.994, c: 0.004, h: 85.0 },
    raised: { l: 1.0, c: 0.0, h: 0.0 },
    well: { l: 0.94, c: 0.016, h: 82.0 },
    ink: { l: 0.19, c: 0.016, h: 262.0 },
    "ink-2": { l: 0.415, c: 0.016, h: 262.0 },
    "ink-3": { l: 0.505, c: 0.014, h: 262.0 },
    "line-hair": { l: 0.865, c: 0.014, h: 82.0 },
    "line-control": { l: 0.58, c: 0.016, h: 262.0 },
    glacier: { l: 0.435, c: 0.195, h: 264.0 },
    "glacier-field": { l: 0.42, c: 0.19, h: 264.0 },
    "on-glacier": { l: 0.985, c: 0.006, h: 85.0 },
    "signal-core": { l: 0.8, c: 0.135, h: 222.0 },
    "signal-ink": { l: 0.475, c: 0.125, h: 248.0 },
    "signal-wash": { l: 0.945, c: 0.028, h: 228.0 },
    "lagoon-ink": { l: 0.455, c: 0.08, h: 180.0 },
    "lagoon-mark": { l: 0.595, c: 0.105, h: 178.0 },
    "lagoon-wash": { l: 0.945, c: 0.028, h: 178.0 },
    "ember-ink": { l: 0.485, c: 0.145, h: 38.0 },
    "ember-mark": { l: 0.61, c: 0.155, h: 40.0 },
    "ember-wash": { l: 0.948, c: 0.024, h: 44.0 },
    "saffron-ink": { l: 0.465, c: 0.095, h: 74.0 },
    "saffron-mark": { l: 0.785, c: 0.142, h: 82.0 },
    "saffron-wash": { l: 0.955, c: 0.042, h: 86.0 },
    "garnet-ink": { l: 0.44, c: 0.172, h: 10.0 },
    "garnet-mark": { l: 0.485, c: 0.192, h: 10.0 },
    "garnet-wash": { l: 0.94, c: 0.028, h: 12.0 },
    "lilac-ink": { l: 0.465, c: 0.132, h: 300.0 },
    "lilac-mark": { l: 0.615, c: 0.122, h: 300.0 },
    "lilac-wash": { l: 0.948, c: 0.024, h: 300.0 },
    "slate-mark": { l: 0.53, c: 0.032, h: 262.0 },
    "cvd-gain-mark": { l: 0.385, c: 0.064, h: 215.0 },
    "cvd-loss-mark": { l: 0.615, c: 0.142, h: 58.0 },
  },
  dark: {
    canvas: { l: 0.158, c: 0.024, h: 262.0 },
    surface: { l: 0.2, c: 0.026, h: 262.0 },
    raised: { l: 0.24, c: 0.026, h: 262.0 },
    well: { l: 0.128, c: 0.022, h: 262.0 },
    ink: { l: 0.962, c: 0.01, h: 84.0 },
    "ink-2": { l: 0.79, c: 0.014, h: 255.0 },
    "ink-3": { l: 0.66, c: 0.014, h: 255.0 },
    "line-hair": { l: 0.3, c: 0.022, h: 262.0 },
    "line-control": { l: 0.555, c: 0.02, h: 262.0 },
    glacier: { l: 0.72, c: 0.135, h: 258.0 },
    "glacier-field": { l: 0.325, c: 0.135, h: 264.0 },
    "on-glacier": { l: 0.975, c: 0.008, h: 84.0 },
    "signal-core": { l: 0.84, c: 0.115, h: 218.0 },
    "signal-ink": { l: 0.73, c: 0.092, h: 242.0 },
    "signal-wash": { l: 0.265, c: 0.055, h: 242.0 },
    "lagoon-ink": { l: 0.77, c: 0.11, h: 174.0 },
    "lagoon-mark": { l: 0.72, c: 0.11, h: 178.0 },
    "lagoon-wash": { l: 0.265, c: 0.04, h: 185.0 },
    "ember-ink": { l: 0.8, c: 0.11, h: 45.0 },
    "ember-mark": { l: 0.72, c: 0.14, h: 42.0 },
    "ember-wash": { l: 0.265, c: 0.045, h: 40.0 },
    "saffron-ink": { l: 0.86, c: 0.12, h: 85.0 },
    "saffron-mark": { l: 0.82, c: 0.14, h: 82.0 },
    "saffron-wash": { l: 0.265, c: 0.04, h: 80.0 },
    "garnet-ink": { l: 0.76, c: 0.13, h: 10.0 },
    "garnet-mark": { l: 0.62, c: 0.2, h: 8.0 },
    "garnet-wash": { l: 0.265, c: 0.07, h: 10.0 },
    "lilac-ink": { l: 0.8, c: 0.1, h: 300.0 },
    "lilac-mark": { l: 0.72, c: 0.12, h: 300.0 },
    "lilac-wash": { l: 0.265, c: 0.05, h: 300.0 },
    "slate-mark": { l: 0.62, c: 0.03, h: 255.0 },
    "cvd-gain-mark": { l: 0.6, c: 0.095, h: 200.0 },
    "cvd-loss-mark": { l: 0.86, c: 0.115, h: 75.0 },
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
