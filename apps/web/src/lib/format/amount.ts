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

// A position table repeats a handful of styles across many different values.
// Cache only the Intl configuration, never an amount or a formatted result.
const DECIMAL_STYLE_LIMIT = 32;
const decimalStyles = new Map<string, Intl.NumberFormat>();

function decimalFormatter(
  locale: AppLocale,
  minimumFractionDigits: number,
  maximumFractionDigits: number,
  signed: boolean,
  compact: boolean,
): Intl.NumberFormat {
  const language = intlLocaleFor(locale);
  const signDisplay = signed ? "exceptZero" : "negative";
  const notation = compact ? "compact" : "standard";
  const key = `${language}:${minimumFractionDigits}:${maximumFractionDigits}:${signDisplay}:${notation}`;
  const cached = decimalStyles.get(key);
  if (cached) return cached;

  const formatter = new Intl.NumberFormat(language, {
    minimumFractionDigits,
    maximumFractionDigits,
    signDisplay,
    notation,
  });
  if (decimalStyles.size >= DECIMAL_STYLE_LIMIT) {
    const oldest = decimalStyles.keys().next().value;
    if (oldest !== undefined) decimalStyles.delete(oldest);
  }
  decimalStyles.set(key, formatter);
  return formatter;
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

  const nf = decimalFormatter(
    locale,
    compact ? 2 : minimumFractionDigits,
    compact ? 2 : resolvedMaxFrac,
    signed,
    compact,
  );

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

const TWO_DIGIT: readonly string[] = Array.from({ length: 60 }, (_, i) =>
  i < 10 ? `0${i}` : String(i),
);
const UTC_ISO_DAY_CACHE_MAX = 2048;
const utcIsoDayCache = new Map<number, string>();
/** Exclusive upper bound for 4-digit UTC years (`9999-12-31T23:59:59.999Z` -> `253402300800`). */
const UTC_YEAR_10000_UNIX_SECS = 253_402_300_800;
const UTC_YEAR_10000_UNIX_MS = UTC_YEAR_10000_UNIX_SECS * 1000;

/**
 * Mirrors ECMAScript `TimeClip(ToIntegerOrInfinity(unixSecs * 1000))` for `[1970..9999]` UTC.
 * Any non-finite, negative (pre-1970), or >= year-10000 timestamp returns `null` so callers
 * fall back directly to `new Date(unixSecs * 1000)` for 100% bit-exact parity.
 */
function toFastUtcSeconds(unixSecs: number): number | null {
  if (!Number.isFinite(unixSecs) || unixSecs < 0 || unixSecs >= UTC_YEAR_10000_UNIX_SECS) {
    return null;
  }
  if (Number.isInteger(unixSecs)) {
    return unixSecs === 0 ? 0 : unixSecs;
  }
  const ms = Math.trunc(unixSecs * 1000);
  if (ms < 0 || ms >= UTC_YEAR_10000_UNIX_MS) {
    return null;
  }
  return Math.floor(ms / 1000);
}

function formatUtcIsoDay(daysSinceEpoch: number): string {
  const cached = utcIsoDayCache.get(daysSinceEpoch);
  if (cached !== undefined) return cached;
  // Howard Hinnant's proleptic Gregorian `civil_from_days` (exact parity with ECMAScript UTC Date)
  const z = daysSinceEpoch + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor(
    (doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365,
  );
  const y = yoe + era * 400;
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const day = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const month = mp + (mp < 10 ? 3 : -9);
  const year = y + (month <= 2 ? 1 : 0);
  const formatted = `${year}-${TWO_DIGIT[month]}-${TWO_DIGIT[day]}`;
  if (utcIsoDayCache.size >= UTC_ISO_DAY_CACHE_MAX) {
    const oldest = utcIsoDayCache.keys().next().value;
    if (oldest !== undefined) utcIsoDayCache.delete(oldest);
  }
  utcIsoDayCache.set(daysSinceEpoch, formatted);
  return formatted;
}

export function formatUtcTimestamp(unixSecs: number): string {
  const totalSecs = toFastUtcSeconds(unixSecs);
  if (totalSecs === null) {
    const d = new Date(unixSecs * 1000);
    const yyyy = d.getUTCFullYear();
    const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(d.getUTCDate()).padStart(2, "0");
    const hh = String(d.getUTCHours()).padStart(2, "0");
    const min = String(d.getUTCMinutes()).padStart(2, "0");
    const sec = String(d.getUTCSeconds()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec} UTC`;
  }
  const days = Math.floor(totalSecs / 86400);
  const daySecs = totalSecs - days * 86400;
  const hh = (daySecs / 3600) | 0;
  const rem = daySecs - hh * 3600;
  const min = (rem / 60) | 0;
  const sec = rem - min * 60;
  return `${formatUtcIsoDay(days)} ${TWO_DIGIT[hh]}:${TWO_DIGIT[min]}:${TWO_DIGIT[sec]} UTC`;
}

export function formatUtcIsoDate(unixSecs: number): string {
  const totalSecs = toFastUtcSeconds(unixSecs);
  if (totalSecs === null) {
    const d = new Date(unixSecs * 1000);
    const yyyy = d.getUTCFullYear();
    const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(d.getUTCDate()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd}`;
  }
  return formatUtcIsoDay(Math.floor(totalSecs / 86400));
}

export function formatUtcTimeOnly(unixSecs: number): string {
  const totalSecs = toFastUtcSeconds(unixSecs);
  if (totalSecs === null) {
    const d = new Date(unixSecs * 1000);
    const hh = String(d.getUTCHours()).padStart(2, "0");
    const min = String(d.getUTCMinutes()).padStart(2, "0");
    const sec = String(d.getUTCSeconds()).padStart(2, "0");
    return `${hh}:${min}:${sec} UTC`;
  }
  const days = Math.floor(totalSecs / 86400);
  const daySecs = totalSecs - days * 86400;
  const hh = (daySecs / 3600) | 0;
  const rem = daySecs - hh * 3600;
  const min = (rem / 60) | 0;
  const sec = rem - min * 60;
  return `${TWO_DIGIT[hh]}:${TWO_DIGIT[min]}:${TWO_DIGIT[sec]} UTC`;
}

export function formatDurationMinSec(totalSeconds: number): string {
  const clamped = Math.max(0, Math.floor(totalSeconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}
