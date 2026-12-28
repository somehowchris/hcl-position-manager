import assert from "node:assert/strict";
import test from "node:test";
import {
  SWISS_APOSTROPHE,
  UNICODE_MINUS,
  formatBps,
  formatDecimalString,
  formatInteger,
  formatPercentFromBps,
  getCachedIntlNumberFormat,
  scaleRawToDecimalString,
  type AppLocale,
  type FormatDecimalOptions,
} from "./amount";

/** Reference uncached `formatToParts` oracle matching pre-optimization semantics byte-for-byte. */
function referenceFormatDecimalString(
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
  if (!Number.isFinite(numericVal)) return "—";

  const isZero = numericVal === 0;
  const normalizedZero = isZero ? 0 : numericVal;
  const dotIdx = trimmed.indexOf(".");
  const sigFrac = dotIdx < 0 ? 0 : trimmed.slice(dotIdx + 1).replace(/0+$/, "").length;
  const resolvedMaxFrac =
    maximumFractionDigits !== undefined
      ? Math.max(minimumFractionDigits, maximumFractionDigits)
      : Math.min(6, Math.max(minimumFractionDigits, sigFrac));

  const absVal = Math.abs(normalizedZero);
  const smallThreshold = resolvedMaxFrac <= 4 ? 0.0001 : 10 ** -resolvedMaxFrac;
  if (absVal > 0 && absVal < smallThreshold && !compact) {
    const signPrefix = normalizedZero < 0 ? UNICODE_MINUS : signed ? "+" : "";
    const thresholdText =
      resolvedMaxFrac <= 4 ? "<0.0001" : `<0.${"0".repeat(resolvedMaxFrac - 1)}1`;
    return `${prefixAtLeast ? "≥ " : ""}${signPrefix}${thresholdText}`;
  }

  const nf = new Intl.NumberFormat(locale === "de-CH" ? "de-CH" : "en-US", {
    minimumFractionDigits: compact ? 2 : minimumFractionDigits,
    maximumFractionDigits: compact ? 2 : resolvedMaxFrac,
    signDisplay: signed ? "exceptZero" : "negative",
    notation: compact ? "compact" : "standard",
  });
  const input = isZero ? 0 : compact ? normalizedZero : (trimmed as unknown as number);
  const formatted = nf
    .formatToParts(input)
    .map((part) => {
      if (part.type === "minusSign") return UNICODE_MINUS;
      if (part.type === "group" && locale === "de-CH") return SWISS_APOSTROPHE;
      return part.value;
    })
    .join("");
  return prefixAtLeast ? `≥ ${formatted}` : formatted;
}

test("formatDecimalString matches reference formatToParts byte-for-byte across locales and edge cases", () => {
  const values = [
    "",
    "   ",
    "0",
    "-0",
    "+0",
    "-0.00",
    "0.000000",
    "1",
    "-1",
    "+1.5",
    "1234.56",
    "-1234.56",
    "21402881",
    "-21402881",
    "9876543210.123456",
    "-9876543210.123456",
    "340282366920938463463.374607431768211456",
    "-340282366920938463463.374607431768211456",
    "1000000000000000",
    "-1000000000000000",
    "0.999",
    "-0.001",
    "0.0007",
    "-0.0007",
    "0.0001",
    "-0.0001",
    "0.00001",
    "-0.00001",
    "0.0000001",
    "-0.0000001",
    "NaN",
    "Infinity",
    "-Infinity",
  ];
  const locales: readonly AppLocale[] = ["en-US", "de-CH", "pseudo"];

  for (const locale of locales) {
    for (const val of values) {
      for (const signed of [false, true]) {
        for (const compact of [false, true]) {
          for (const prefixAtLeast of [false, true]) {
            const opts: FormatDecimalOptions = { locale, signed, compact, prefixAtLeast };
            assert.equal(
              formatDecimalString(val, opts),
              referenceFormatDecimalString(val, opts),
              `mismatch for val=${JSON.stringify(val)} opts=${JSON.stringify(opts)}`,
            );
          }
        }
      }
      for (const [minF, maxF] of [
        [0, 0],
        [2, 2],
        [2, 4],
        [4, 6],
      ] as const) {
        const opts: FormatDecimalOptions = {
          locale,
          minimumFractionDigits: minF,
          maximumFractionDigits: maxF,
        };
        assert.equal(
          formatDecimalString(val, opts),
          referenceFormatDecimalString(val, opts),
          `mismatch for val=${JSON.stringify(val)} frac=[${minF},${maxF}] locale=${locale}`,
        );
      }
    }
  }
});

test("formatDecimalString enforces Swiss apostrophe, Unicode minus, and unsigned zero", () => {
  assert.equal(formatDecimalString("-1234567.89", { locale: "de-CH" }), `${UNICODE_MINUS}1${SWISS_APOSTROPHE}234${SWISS_APOSTROPHE}567.89`);
  assert.equal(formatDecimalString("-0.00", { locale: "en-US", signed: true }), "0.00");
  assert.equal(formatDecimalString("-0.00", { locale: "de-CH", signed: true }), "0.00");
  assert.equal(formatInteger(21402881, "de-CH"), `21${SWISS_APOSTROPHE}402${SWISS_APOSTROPHE}881`);
  assert.equal(formatBps(-12.5, "de-CH", { signed: true }), `${UNICODE_MINUS}12.5 bps`);
  assert.equal(formatPercentFromBps(250, "en-US"), "+2.50%");
});

test("getCachedIntlNumberFormat reuses cached instances and remains bounded under many permutations", () => {
  const a = getCachedIntlNumberFormat("en-US", 2, 4, "negative", "standard");
  const b = getCachedIntlNumberFormat("en-US", 2, 4, "negative", "standard");
  assert.equal(a, b, "identical options must return the same cached Intl.NumberFormat instance");

  // Exercise > 128 distinct keys to ensure eviction works without throwing.
  for (let min = 0; min <= 15; min += 1) {
    for (let max = min; max <= 15; max += 1) {
      const nf = getCachedIntlNumberFormat("en-US", min, max, "auto", "standard");
      assert.ok(typeof nf.format(12.34) === "string");
    }
  }
});

test("scaleRawToDecimalString handles signs, leading/trailing zeros, and large BigInt strings losslessly", () => {
  assert.equal(scaleRawToDecimalString("0", 6), "0");
  assert.equal(scaleRawToDecimalString("-0000", 6), "0");
  assert.equal(scaleRawToDecimalString("+0001000000", 6), "1");
  assert.equal(scaleRawToDecimalString("-0001000500", 6), "-1.0005");
  assert.equal(scaleRawToDecimalString("1", 18), "0.000000000000000001");
  assert.equal(scaleRawToDecimalString("-1", 18), "-0.000000000000000001");
  assert.equal(scaleRawToDecimalString("42", 0), "42");
  assert.equal(scaleRawToDecimalString("-0042", 0), "-42");
  assert.equal(
    scaleRawToDecimalString("340282366920938463463374607431768211456", 18),
    "340282366920938463463.374607431768211456",
  );
});
