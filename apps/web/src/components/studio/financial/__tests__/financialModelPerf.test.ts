import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { SWISS_APOSTROPHE, UNICODE_MINUS, type AppLocale } from "@/lib/format/amount";
import { decimal, fees, gas, impact, joint, mark, percent, series, solo } from "../model";

function referenceDecimal(
  raw: bigint,
  locale: AppLocale,
  decimals = 6,
  signed = false,
  full = false,
): string {
  const magnitude = raw < 0n ? -raw : raw;
  const unit = 10n ** BigInt(decimals);
  const whole = (magnitude / unit)
    .toLocaleString("en-US")
    .replaceAll(",", locale === "de-CH" ? SWISS_APOSTROPHE : ",");
  const sign = raw < 0n ? UNICODE_MINUS : signed && raw > 0n ? "+" : "";
  if (!decimals) return sign + whole;
  const fraction = (magnitude % unit).toString().padStart(decimals, "0");
  return sign + whole + "." + (full ? fraction : fraction.replace(/0+$/, "").padEnd(2, "0"));
}

function referencePercent(part: bigint, total: bigint): string {
  const units = (part * 1_000_000n) / total;
  return `${units / 10000n}.${(units % 10000n).toString().padStart(4, "0")}%`;
}

test("decimal matches BigInt.toLocaleString reference across exhaustive boundary, fixture, and uint256 values", () => {
  const fixtureRaw: bigint[] = [mark, solo, joint, gas, impact, fees];
  for (const checkpoint of series) {
    if (checkpoint.onchain_mark_base_raw !== null) {
      fixtureRaw.push(BigInt(checkpoint.onchain_mark_base_raw));
    }
    if (checkpoint.swap_realizable_base_raw !== null) {
      fixtureRaw.push(BigInt(checkpoint.swap_realizable_base_raw));
    }
    if (checkpoint.cumulative_twr_bps !== null) {
      fixtureRaw.push(BigInt(checkpoint.cumulative_twr_bps));
    }
  }

  const boundaryValues: readonly bigint[] = [
    0n,
    1n,
    -1n,
    5n,
    -5n,
    9n,
    10n,
    -10n,
    15n,
    99n,
    100n,
    105n,
    999n,
    1000n,
    -1000n,
    1001n,
    9999n,
    50_000n,
    500_000n,
    500_001n,
    999_999n,
    1_000_000n,
    -1_000_000n,
    1_000_001n,
    1_050_000n,
    999_000_000n,
    1_000_000_000n,
    999_999_999_999n,
    1_000_000_000_000n,
    9_007_199_254_740_991n,
    9_007_199_254_740_992n,
    -9_007_199_254_740_992n,
    123_456_789_012_345_678_901_234_567_890n,
    -123_456_789_012_345_678_901_234_567_890n,
    (1n << 256n) - 1n,
    -((1n << 256n) - 1n),
    ...fixtureRaw,
  ];

  const locales: readonly AppLocale[] = ["en-US", "de-CH", "pseudo"];
  const decimalsList = [0, 1, 2, 6, 8, 18] as const;

  const actualOut: string[] = [];
  const expectedOut: string[] = [];

  for (const value of boundaryValues) {
    for (const locale of locales) {
      for (const decimals of decimalsList) {
        for (const signed of [false, true]) {
          for (const full of [false, true]) {
            const actual = decimal(value, locale, decimals, signed, full);
            const expected = referenceDecimal(value, locale, decimals, signed, full);
            assert.equal(
              actual,
              expected,
              `mismatch for raw=${value} locale=${locale} decimals=${decimals} signed=${signed} full=${full}`,
            );
            actualOut.push(actual);
            expectedOut.push(expected);
          }
        }
      }
    }
  }

  const actualHash = crypto.createHash("sha256").update(actualOut.join("\n")).digest("hex");
  const expectedHash = crypto.createHash("sha256").update(expectedOut.join("\n")).digest("hex");
  assert.equal(actualHash, expectedHash);

  // Explicit locale grouping and edge-case assertions
  assert.equal(decimal(0n, "en-US", 0, true, false), "0");
  assert.equal(decimal(0n, "en-US", 6, true, false), "0.00");
  assert.equal(decimal(0n, "en-US", 6, true, true), "0.000000");
  assert.equal(decimal(0n, "en-US", 1, false, false), "0.00");
  assert.equal(decimal(0n, "en-US", 1, false, true), "0.0");
  assert.equal(decimal(5n, "en-US", 1, true, false), "+0.50");
  assert.equal(decimal(-5n, "en-US", 1, true, true), `${UNICODE_MINUS}0.5`);
  assert.equal(decimal(12_345_678_900_000n, "en-US", 6, false, false), "12,345,678.90");
  assert.equal(
    decimal(12_345_678_900_000n, "de-CH", 6, false, false),
    `12${SWISS_APOSTROPHE}345${SWISS_APOSTROPHE}678.90`,
  );
  assert.equal(decimal(10n, "en-US", 18, false, false), "0.00000000000000001");
  assert.equal(decimal(10n, "en-US", 18, false, true), "0.000000000000000010");
  assert.equal(decimal(-10n, "de-CH", 18, true, false), `${UNICODE_MINUS}0.00000000000000001`);
  assert.equal(decimal(1234n, "de-CH", -0, false, false), `1${SWISS_APOSTROPHE}234`);

  // RangeError on negative, NaN, infinite, and non-integer decimals
  assert.throws(() => decimal(100n, "en-US", -1), RangeError);
  assert.throws(() => decimal(100n, "en-US", 1.5), RangeError);
  assert.throws(() => decimal(100n, "en-US", Number.NaN), RangeError);
  assert.throws(() => decimal(100n, "en-US", Number.POSITIVE_INFINITY), RangeError);
  assert.throws(() => decimal(100n, "en-US", Number.NEGATIVE_INFINITY), RangeError);
});

test("percent matches exact BigInt division reference across zero, dust, fixture, huge, and negative values", () => {
  const parts: readonly bigint[] = [
    -5000n,
    -1n,
    0n,
    1n,
    7n,
    99n,
    123n,
    9999n,
    10_000n,
    gas,
    impact,
    fees,
    solo,
    joint,
    mark,
    123_456_789_012_345_678_901n,
  ];
  const totals: readonly bigint[] = [1n, 100n, 10_000n, mark, solo, -10_000n];

  for (const part of parts) {
    for (const total of totals) {
      assert.equal(percent(part, total), referencePercent(part, total));
    }
  }
  assert.throws(() => percent(1n, 0n), RangeError);
});
