/**
 * Financial Number & Identifier Formatting (SPEC-10 §4.3 / SPEC-11 C1-C10, H3).
 *
 * - Formats directly from exact decimal strings using `Intl.NumberFormat` with U+2212 true Unicode
 *   minus and authentic Swiss apostrophe U+2019 in `de-CH`.
 * - NEVER renders signed zero ("+0.00" or "−0.00" -> strictly "0.00").
 * - Localizes block numbers in every locale (e.g. `21’402’881` in `de-CH`).
 * - Deterministic UTC & ISO-8601 date formatting (zero `Date.now()` in SSR render!).
 */

export type AppLocale = "en-US" | "de-CH" | "pseudo";

export type ValuationOutcomeKind =
  | "valued"
  | "locked"
  | "unpriced"
  | "no_executable_route"
  | "incomplete";

export const UNICODE_MINUS = "\u2212";
export const SWISS_APOSTROPHE = "\u2019";

function intlLocaleFor(locale: AppLocale): string {
  if (locale === "de-CH") return "de-CH";
  return "en-US";
}

export function scaleRawToDecimalString(rawSigned: string, decimals: number): string {
  const trimmed = rawSigned.trim();
  if (!trimmed || trimmed === "0") return "0";
  const neg = trimmed.startsWith("-");
  const digitsOnly = (neg || trimmed.startsWith("+") ? trimmed.slice(1) : trimmed).replace(
    /^0+(?=\d)/,
    "",
  );
  if (decimals <= 0) {
    return `${neg ? "-" : ""}${digitsOnly || "0"}`;
  }
  const padded = digitsOnly.padStart(decimals + 1, "0");
  const intPart = padded.slice(0, padded.length - decimals);
  const fracPart = padded.slice(padded.length - decimals).replace(/0+$/, "");
  const sign = neg && (intPart !== "0" || fracPart !== "") ? "-" : "";
  return fracPart ? `${sign}${intPart}.${fracPart}` : `${sign}${intPart}`;
}

export interface FormatDecimalOptions {
  locale: AppLocale;
  signed?: boolean;
  minimumFractionDigits?: number;
  maximumFractionDigits?: number;
  compact?: boolean;
  prefixAtLeast?: boolean;
}

function countSignificantFractionDigits(trimmed: string): number {
  const dotIdx = trimmed.indexOf(".");
  if (dotIdx < 0) return 0;
  const frac = trimmed.slice(dotIdx + 1).replace(/0+$/, "");
  return frac.length;
}

export function formatDecimalString(
  decimalStr: string,
  options: FormatDecimalOptions,
): string {
  const {
    locale,
    signed = false,
    minimumFractionDigits = 2,
    maximumFractionDigits,
    compact = false,
    prefixAtLeast = false,
  } = options;

  const trimmed = decimalStr.trim();
  const numericVal = Number(trimmed);
  if (!Number.isFinite(numericVal)) {
    return "—";
  }

  // Strictly suppress signed zero ("+0.00" / "−0.00" -> "0.00")
  const isZero = numericVal === 0;
  const normalizedZero = isZero ? 0 : numericVal;

  const sigFrac = countSignificantFractionDigits(trimmed);
  const resolvedMaxFrac =
    maximumFractionDigits !== undefined
      ? Math.max(minimumFractionDigits, maximumFractionDigits)
      : Math.min(6, Math.max(minimumFractionDigits, sigFrac));

  const absVal = Math.abs(normalizedZero);
  const smallThreshold = resolvedMaxFrac <= 4 ? 0.0001 : 10 ** -resolvedMaxFrac;
  if (absVal > 0 && absVal < smallThreshold && !compact) {
    const signPrefix = normalizedZero < 0 ? UNICODE_MINUS : signed ? "+" : "";
    const thresholdText = resolvedMaxFrac <= 4 ? "<0.0001" : `<0.${"0".repeat(resolvedMaxFrac - 1)}1`;
    return `${prefixAtLeast ? "≥ " : ""}${signPrefix}${thresholdText}`;
  }

  const nf = new Intl.NumberFormat(intlLocaleFor(locale), {
    minimumFractionDigits: compact ? 2 : minimumFractionDigits,
    maximumFractionDigits: compact ? 2 : resolvedMaxFrac,
    signDisplay: signed ? "exceptZero" : "negative",
    notation: compact ? "compact" : "standard",
  });

  const input =
    isZero
      ? 0
      : compact
        ? normalizedZero
        : (trimmed as unknown as number);

  const parts = nf.formatToParts(input);
  const formatted = parts
    .map((part) => {
      if (part.type === "minusSign") return UNICODE_MINUS;
      if (part.type === "group" && locale === "de-CH") return SWISS_APOSTROPHE;
      return part.value;
    })
    .join("");

  return prefixAtLeast ? `≥ ${formatted}` : formatted;
}

export function formatBps(
  bps: number,
  locale: AppLocale,
  options?: { signed?: boolean; decimals?: number },
): string {
  const decimals = options?.decimals ?? 1;
  const formatted = formatDecimalString(bps.toFixed(decimals), {
    locale,
    signed: options?.signed ?? false,
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
  return `${formatted} bps`;
}

export function formatPercentFromBps(
  bps: number,
  locale: AppLocale,
  options?: { signed?: boolean; decimals?: number },
): string {
  const pct = bps / 100;
  const decimals = options?.decimals ?? 2;
  const formatted = formatDecimalString(pct.toFixed(decimals), {
    locale,
    signed: options?.signed ?? true,
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
  return `${formatted}%`;
}

export function formatInteger(value: number | string, locale: AppLocale): string {
  return formatDecimalString(String(value), {
    locale,
    minimumFractionDigits: 0,
    maximumFractionDigits: 0,
  });
}

export function formatBlockPinList(
  blocks: readonly { readonly chain: string; readonly number: number }[],
  locale: AppLocale,
): string {
  return blocks
    .map((b) => `${b.chain} #${formatInteger(b.number, locale)}`)
    .join(" · ");
}

export function truncateAddress(address: string, head = 6, tail = 4): string {
  if (address.length <= head + tail + 3) return address;
  return `${address.slice(0, head + 2)}…${address.slice(-tail)}`;
}

export function formatUtcTimestamp(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  const sec = String(d.getUTCSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec} UTC`;
}

export function formatUtcIsoDate(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

export function formatUtcTimeOnly(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  const sec = String(d.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${min}:${sec} UTC`;
}

export function formatDurationMinSec(totalSeconds: number): string {
  const clamped = Math.max(0, Math.floor(totalSeconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}
