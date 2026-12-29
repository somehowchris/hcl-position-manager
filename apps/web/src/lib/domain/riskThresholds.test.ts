import assert from "node:assert/strict";
import test from "node:test";
import { computeCeilBpsFromDecimals } from "./riskThresholds";

function refParseDecimalParts(raw: string): { readonly digits: bigint; readonly scale: number } | null {
  const s = raw.trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(s)) return null;
  const neg = s.startsWith("-");
  const unsigned = neg ? s.slice(1) : s;
  const dot = unsigned.indexOf(".");
  if (dot === -1) {
    const val = BigInt(unsigned);
    return { digits: neg ? -val : val, scale: 0 };
  }
  const intPart = unsigned.slice(0, dot);
  const fracPart = unsigned.slice(dot + 1);
  const val = BigInt(`${intPart}${fracPart}`);
  return { digits: neg ? -val : val, scale: fracPart.length };
}

function refComputeCeilBpsFromDecimals(
  markStr: string | null | undefined,
  exitStr: string | null | undefined,
): number | null {
  if (!markStr || !exitStr) return null;
  const m = refParseDecimalParts(markStr);
  const e = refParseDecimalParts(exitStr);
  if (!m || !e) return null;
  const scale = Math.max(m.scale, e.scale);
  const markScaled = m.digits * 10n ** BigInt(scale - m.scale);
  const exitScaled = e.digits * 10n ** BigInt(scale - e.scale);
  if (markScaled <= 0n) return null;
  const loss = markScaled - exitScaled;
  if (loss <= 0n) return 0;
  return Number((loss * 10_000n + markScaled - 1n) / markScaled);
}

test("computeCeilBpsFromDecimals matches exact BigInt reference across 60,000+ boundary, uint256, and fuzz cases", () => {
  const edgeCases: readonly [string | null | undefined, string | null | undefined][] = [
    [null, "100"],
    ["100", null],
    [undefined, "100"],
    ["", "100"],
    ["100", ""],
    ["   ", "100"],
    ["0", "0"],
    ["0.0", "0.0"],
    ["-0", "0"],
    ["-0.000", "0.0"],
    ["-100", "-200"],
    ["-100.5", "50"],
    ["100", "-50"],
    ["100", "-0.0001"],
    ["100", "100"],
    ["100", "100.000000"],
    ["100.000", "100.000001"],
    ["100.", "99"],
    [".5", "0.4"],
    ["100.a0", "99"],
    ["100.0a", "99"],
    ["+100", "99"],
    ["1e5", "99"],
    [" 100.50 ", "\t99.25\n"],
    ["\u00A0100.50\u00A0", "\uFEFF99.25"],
    ["10000", "9999"],
    ["10000", "9999.000000000000000001"],
    ["10000", "9999.999999999999999999"],
    ["999999999999999", "999999999999998"],
    ["9007199254740991", "9007199254740990"],
    ["9007199254740991", "-9007199254740991"],
    ["100000000000000", "99999999999999"],
    ["100000000000000", "1"],
    ["100000000000001", "1"],
    ["1000000000000000", "999900000000000"],
    ["1000000000000000", "999899999999999"],
    ["1000000000000000", "999900000000001"],
    ["0.0000000000000000000005", "0.0000000000000000000004"],
    ["00000000000000000000100.5000000000", "0000000000000000000099.5000000000"],
    [
      "115792089237316195423570985008687907853269984665640564039457.584007913129639935",
      "115792089237316195423570985008687907853269984665640564039456.584007913129639935",
    ],
    ["1", "0.9999"],
    ["1", "0.999899999999999999999"],
    ["1", "0.999900000000000000001"],
    ["1", "-999999999999999999999999999999"],
    ["0.000000000000000001", "0"],
    ["100.00000000000000000000000000000000000000000001", "100"],
  ];

  for (const [m, e] of edgeCases) {
    const got = computeCeilBpsFromDecimals(m, e);
    const exp = refComputeCeilBpsFromDecimals(m, e);
    assert.ok(Object.is(got, exp), `edge mismatch for (${String(m)}, ${String(e)}): got=${got} exp=${exp}`);
  }

  let seed = 0x12345678;
  const rand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const bads = ["abc", "1.2.3", "--1", "100-", "100.", ".1", "100 0", "10_0", "NaN", "Infinity", "1e2"];

  for (let i = 0; i < 60_000; i += 1) {
    let mk: string;
    let ek: string;
    const kind = i % 6;
    if (kind === 0) {
      const m = 1000 + (rand() % 1_000_000_000);
      const k = 1 + (rand() % 10000);
      const d = Math.floor((m * k) / 10000) + ((i % 3) - 1);
      mk = String(m);
      ek = String(m - d);
    } else if (kind === 1) {
      const m = BigInt(100_000_000_000_000) + BigInt(rand() % 1_000_000_000);
      const k = 1 + (rand() % 9999);
      const d = (m * BigInt(k)) / 10000n + BigInt((i % 3) - 1);
      mk = m.toString();
      ek = (m - d).toString();
    } else if (kind === 2) {
      const m = 1 + (rand() % 100_000_000);
      const e = -(rand() % 100_000_000);
      mk = `${m}.${rand() % 1000}`;
      ek = `${e}.${rand() % 100000}`;
    } else if (kind === 3) {
      const mInt = rand() % 100000;
      const eInt = rand() % 100000;
      const mDecLen = rand() % 22;
      const eDecLen = rand() % 22;
      mk = mDecLen === 0 ? String(mInt) : `${mInt}.${String(rand()).padStart(mDecLen, "0").slice(0, mDecLen)}`;
      ek = eDecLen === 0 ? String(eInt) : `${eInt}.${String(rand()).padStart(eDecLen, "0").slice(0, eDecLen)}`;
    } else if (kind === 4) {
      mk = bads[rand() % bads.length]!;
      ek = bads[rand() % bads.length]!;
    } else {
      const z1 = "0".repeat(rand() % 25);
      const z2 = "0".repeat(rand() % 25);
      mk = `0.${z1}${1 + (rand() % 99999)}`;
      ek = `0.${z2}${rand() % 99999}`;
    }

    const got = computeCeilBpsFromDecimals(mk, ek);
    const exp = refComputeCeilBpsFromDecimals(mk, ek);
    assert.ok(Object.is(got, exp), `fuzz #${i} mismatch for (${mk}, ${ek}): got=${got} exp=${exp}`);
  }
});
