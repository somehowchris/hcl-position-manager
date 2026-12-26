export type ColorScheme = "light" | "dark";
export type ContrastMode = "standard" | "more";
export type CvdMode = "off" | "plus";
export type DensityMode = "calm" | "standard" | "dense";

export interface OklchTuple {
  readonly l: number;
  readonly c: number;
  readonly h: number;
}

export { GLACIER_OKLCH_TOKENS, type GlacierTokenName } from "./palette.generated";

export const MOTION_DURATION_MS = {
  instant: 80,
  quick: 120,
  base: 160,
  deliberate: 240,
  narrative: 340,
  row: 360,
  hold: 720,
  release: 800,
} as const;

export const DENSITY_ROW_HEIGHT_PX: Record<DensityMode, number> = {
  calm: 48,
  standard: 40,
  dense: 32,
};
