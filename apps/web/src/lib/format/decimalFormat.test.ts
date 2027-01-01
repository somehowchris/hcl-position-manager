import assert from "node:assert/strict";
import test from "node:test";
import { formatDecimalString, type FormatDecimalOptions } from "./amount";

test("table rows reuse a formatter across amounts but never reuse a formatted value", () => {
  assert.equal(formatDecimalString("0", { locale: "en-US" }), "0.00");
  const original = Intl.NumberFormat;
  let created = 0;
  Intl.NumberFormat = new Proxy(original, {
    construct(target, args) {
      created++;
      return Reflect.construct(target, args);
    },
  });
  try {
    for (let row = 1; row <= 80; row++) {
      assert.equal(formatDecimalString(String(row), { locale: "en-US" }), `${row}.00`);
    }
    assert.equal(created, 0);
  } finally {
    Intl.NumberFormat = original;
  }
});

test("interleaved locales, signs, notation and precision stay independent across eviction", () => {
  const cases: [string, FormatDecimalOptions, string][] = [
    ["9007199254740993.25", { locale: "en-US" }, "9,007,199,254,740,993.25"],
    ["-12345", { locale: "de-CH" }, "−12’345.00"],
    ["12345", { locale: "pseudo", signed: true }, "+12,345.00"],
    ["12000", { locale: "en-US", compact: true }, "12.00K"],
    ["12000", { locale: "en-US" }, "12,000.00"],
    ["-0.0", { locale: "en-US", signed: true }, "0.00"],
    ["2.125", { locale: "en-US", maximumFractionDigits: 2 }, "2.13"],
    ["2.125", { locale: "en-US", prefixAtLeast: true }, "≥ 2.125"],
    ["2", { locale: "en-US", minimumFractionDigits: 0, maximumFractionDigits: 2 }, "2"],
    ["-0.00001", { locale: "en-US", maximumFractionDigits: 2 }, "−<0.0001"],
  ];
  for (let pass = 0; pass < 2; pass++) {
    for (const [value, options, expected] of cases) {
      assert.equal(formatDecimalString(value, options), expected);
    }
    for (const locale of ["en-US", "de-CH"] as const) {
      for (let digits = 1; digits <= 20; digits++) {
        const style = { locale, minimumFractionDigits: digits, maximumFractionDigits: digits };
        assert.equal(formatDecimalString("1", style), `1.${"0".repeat(digits)}`);
      }
    }
  }
  assert.throws(
    () => formatDecimalString("1", { locale: "en-US", minimumFractionDigits: -1 }),
    RangeError,
  );
});
