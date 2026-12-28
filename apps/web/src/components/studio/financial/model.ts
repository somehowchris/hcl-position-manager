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

const ZERO_PAD_CACHE = [
  "",
  "0",
  "00",
  "000",
  "0000",
  "00000",
  "000000",
  "0000000",
  "00000000",
] as const;

function zeroPad(count: number): string {
  return ZERO_PAD_CACHE[count] ?? "0".repeat(count);
}

function groupDigits(digits: string, len: number, sep: string): string {
  if (len <= 3) return digits.length === len ? digits : digits.slice(0, len);
  if (len <= 6) return digits.slice(0, len - 3) + sep + digits.slice(len - 3, len);
  if (len <= 9) {
    return (
      digits.slice(0, len - 6) +
      sep +
      digits.slice(len - 6, len - 3) +
      sep +
      digits.slice(len - 3, len)
    );
  }
  const head = len % 3 || 3;
  let out = digits.slice(0, head);
  for (let i = head; i < len; i += 3) {
    out += sep + digits.slice(i, i + 3);
  }
  return out;
}

// Keep every raw unit. The usual two places are a minimum, never a rounding boundary.
export function decimal(raw: bigint, locale: AppLocale, decimals = 6, signed = false, full = false) {
  if (!Number.isInteger(decimals) || decimals < 0) {
    throw new RangeError("Exponent must be a non-negative integer");
  }
  if (raw === 0n) {
    if (!decimals) return "0";
    return full ? "0." + zeroPad(decimals) : "0.00";
  }
  const neg = raw < 0n;
  const magnitude = neg ? -raw : raw;
  const sign = neg ? UNICODE_MINUS : signed ? "+" : "";
  const digits = magnitude.toString(10);
  const len = digits.length;

  if (!decimals) {
    const sep = locale === "de-CH" ? SWISS_APOSTROPHE : ",";
    return sign + groupDigits(digits, len, sep);
  }

  const wholeLen = len - decimals;
  if (wholeLen <= 0) {
    const leadingZeros = -wholeLen;
    if (full) {
      return sign + "0." + zeroPad(leadingZeros) + digits;
    }
    if (decimals === 1) {
      return sign + "0." + digits + "0";
    }
    let end = len;
    const minEnd = leadingZeros < 2 ? 2 - leadingZeros : 0;
    while (end > minEnd && digits.charCodeAt(end - 1) === 48) {
      end -= 1;
    }
    return sign + "0." + zeroPad(leadingZeros) + (end === len ? digits : digits.slice(0, end));
  }

  const sep = locale === "de-CH" ? SWISS_APOSTROPHE : ",";
  const whole = groupDigits(digits, wholeLen, sep);
  if (full) {
    return sign + whole + "." + digits.slice(wholeLen);
  }
  if (decimals === 1) {
    return sign + whole + "." + digits.charAt(wholeLen) + "0";
  }
  let end = len;
  const minEnd = wholeLen + 2;
  while (end > minEnd && digits.charCodeAt(end - 1) === 48) {
    end -= 1;
  }
  return sign + whole + "." + digits.slice(wholeLen, end);
}

// The only projection to CSS geometry is an integer ratio in millionths.
export function percent(part: bigint, total: bigint) {
  const units = (part * 1_000_000n) / total;
  return `${units / 10000n}.${(units % 10000n).toString().padStart(4, "0")}%`;
}

export const scaleTicks = [1, 10, 100, 1000, 10000].map(bp => ({
  bp, position: exitGapRuler(bp).percent,
}));
