import assert from "node:assert/strict";
import test from "node:test";
import { formatUtcIsoDate, formatUtcTimeOnly, formatUtcTimestamp } from "./amount";

function referenceTimestamp(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  const sec = String(d.getUTCSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec} UTC`;
}

function referenceIsoDate(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function referenceTimeOnly(unixSecs: number): string {
  const d = new Date(unixSecs * 1000);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  const sec = String(d.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${min}:${sec} UTC`;
}

test("UTC civil date/time formatters match ECMAScript Date bit-for-bit across 1970-9999, leap centuries, negatives, floats, and non-finite inputs", () => {
  const samples: number[] = [
    // Zero, negative zero, fractional boundary floats
    0,
    -0,
    0.0001,
    0.9999999999999999,
    1.9999999999999998,
    1.9999,
    86399,
    86399.999,
    86400,
    // Pre-1970 negatives & 1900 non-leap century
    -0.0001,
    -0.5,
    -1,
    -86400,
    -86401,
    Math.floor(Date.UTC(1900, 1, 28, 23, 59, 59) / 1000),
    Math.floor(Date.UTC(1900, 2, 1, 0, 0, 0) / 1000),
    // Leap & non-leap century boundaries: 2000, 2024, 2100, 2400
    Math.floor(Date.UTC(2000, 1, 28, 23, 59, 59) / 1000),
    Math.floor(Date.UTC(2000, 1, 29, 0, 0, 0) / 1000),
    Math.floor(Date.UTC(2000, 2, 1, 0, 0, 0) / 1000),
    Math.floor(Date.UTC(2024, 1, 29, 12, 34, 56) / 1000),
    Math.floor(Date.UTC(2100, 1, 28, 23, 59, 59) / 1000),
    Math.floor(Date.UTC(2100, 2, 1, 0, 0, 0) / 1000),
    Math.floor(Date.UTC(2400, 1, 28, 23, 59, 59) / 1000),
    Math.floor(Date.UTC(2400, 1, 29, 0, 0, 0) / 1000),
    // Year 9999 -> 10000 5-digit-year boundary & rounding float edge
    253_402_300_799,
    253_402_300_799.999,
    253_402_300_799.9999,
    253_402_300_800,
    253_402_387_200,
    // Non-finite inputs
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
  ];

  // Dense yearly sweep across 1970..2400 (leap boundaries + year ends) and sparse sweep through 9999
  for (let year = 1970; year <= 2400; year += 1) {
    for (const month of [1, 11]) {
      const t = Math.floor(Date.UTC(year, month, 28, 23, 59, 59) / 1000);
      samples.push(t, t + 1, t + 86400);
    }
  }
  for (let year = 2500; year <= 9999; year += 125) {
    const t = Math.floor(Date.UTC(year, 1, 28, 23, 59, 59) / 1000);
    samples.push(t, t + 1, t + 86400);
  }

  assert.ok(samples.length > 2500, `expected >2500 test vectors, got ${samples.length}`);
  for (const ts of samples) {
    assert.equal(formatUtcIsoDate(ts), referenceIsoDate(ts), `isoDate diff for ${ts}`);
    assert.equal(formatUtcTimestamp(ts), referenceTimestamp(ts), `timestamp diff for ${ts}`);
    assert.equal(formatUtcTimeOnly(ts), referenceTimeOnly(ts), `timeOnly diff for ${ts}`);
  }
});

test("bounded UTC day cache remains exact past 2,048 distinct days eviction threshold", () => {
  const base = Math.floor(Date.UTC(2020, 0, 1, 12, 30, 45) / 1000);
  for (let day = 0; day < 2200; day += 1) {
    const ts = base + day * 86400;
    assert.equal(formatUtcIsoDate(ts), referenceIsoDate(ts));
  }
  // Re-query day 0 (evicted) and day 2199 (cached)
  assert.equal(formatUtcTimestamp(base), referenceTimestamp(base));
  assert.equal(formatUtcTimestamp(base + 2199 * 86400), referenceTimestamp(base + 2199 * 86400));
});
