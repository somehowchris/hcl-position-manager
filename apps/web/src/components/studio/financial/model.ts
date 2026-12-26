import { exitGapRuler, studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { fleet } from "../../../../stories/studio/shared/studioFleetFixture";
import { SWISS_APOSTROPHE, UNICODE_MINUS, type AppLocale } from "@/lib/format/amount";

export { exitGapRuler, createStudioSpies } from "../../../../stories/studio/shared/studioFixtures";
export type Candidate = { option: "A" | "B" | "C" };
export type Basis = "Solo" | "Joint";

export { fleet };
export const { review, degraded } = studioFixtures;
export const { analysis } = studioFixtures.history;
export const { series, summary } = analysis.export;
export const missing = series.find(c => c.onchain_mark_base_raw === null)!;
export const missingDate = new Date(missing.timestamp_unix_secs * 1000)
  .toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
export type Checkpoint = (typeof series)[number];
export const clean = review.tier_1_clean;
export const block = clean.certificate.block_ref;
export const valuation = clean.dual_valuation;
export const mark = BigInt(valuation.onchain_mark_base);
export const solo = BigInt(valuation.swap_realizable_base);
export const joint = BigInt(valuation.joint_realizable_base);
export const gas = BigInt(valuation.friction_breakdown.gas_cost_base);
export const impact = BigInt(valuation.friction_breakdown.slippage_base);
export const fees = BigInt(valuation.friction_breakdown.protocol_exit_fees_base);

// Keep every raw unit. The usual two places are a minimum, never a rounding boundary.
export function decimal(raw: bigint, locale: AppLocale, decimals = 6, signed = false, full = false) {
  const magnitude = raw < 0n ? -raw : raw;
  const unit = 10n ** BigInt(decimals);
  const whole = (magnitude / unit).toLocaleString("en-US").replaceAll(",", locale === "de-CH" ? SWISS_APOSTROPHE : ",");
  const sign = raw < 0n ? UNICODE_MINUS : signed && raw > 0n ? "+" : "";
  if (!decimals) return sign + whole;
  const fraction = (magnitude % unit).toString().padStart(decimals, "0");
  return sign + whole + "." + (full ? fraction : fraction.replace(/0+$/, "").padEnd(2, "0"));
}

// The only projection to CSS geometry is an integer ratio in millionths.
export function percent(part: bigint, total: bigint) {
  const units = (part * 1_000_000n) / total;
  return `${units / 10000n}.${(units % 10000n).toString().padStart(4, "0")}%`;
}

export const scaleTicks = [1, 10, 100, 1000, 10000].map(bp => ({
  bp, position: exitGapRuler(bp).percent,
}));
