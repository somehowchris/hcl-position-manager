import assert from "node:assert/strict";
import test from "node:test";
import { toChecksumAddress } from "@/lib/evm/eip1559Hash";
import {
  buildAlertChecksumMap,
  computeTtlPhase,
  createReviewClockStore,
  evaluateDigestEdit,
  isValidDigestPaste,
  normalizeAddressesEip55,
  normalizeAddressesEip55WithMap,
  parseStateDiffLines,
  toChecksumAddressCached,
} from "./reviewDeskLogic";

test("ReviewClockStore notifies subscribers strictly on value changes and computeTtlPhase fails closed at expiry", () => {
  const store = createReviewClockStore(1000);
  assert.equal(store.getSnapshot(), 1000);
  assert.equal(store.getServerSnapshot(), 1000);

  let notifications = 0;
  const unsub = store.subscribe(() => {
    notifications++;
  });

  // No-op update does not trigger listener notification
  store.setNowUnixSecs(1000);
  assert.equal(notifications, 0);

  store.setNowUnixSecs(1001);
  assert.equal(store.getSnapshot(), 1001);
  assert.equal(notifications, 1);

  unsub();
  store.setNowUnixSecs(1002);
  assert.equal(store.getSnapshot(), 1002);
  assert.equal(notifications, 1);

  // Fail-closed TTL phase transitions (fresh -> expiring_soon at <=20s -> expired at <=0s)
  assert.equal(computeTtlPhase(1000, null), "fresh");
  assert.equal(computeTtlPhase(1000, 1021), "fresh");
  assert.equal(computeTtlPhase(1000, 1020), "expiring_soon");
  assert.equal(computeTtlPhase(1019, 1020), "expiring_soon");
  assert.equal(computeTtlPhase(1020, 1020), "expired");
  assert.equal(computeTtlPhase(1025, 1020), "expired");
});

test("Review digest confirmation isolates matching and rejects malformed or trailing-newline pastes", () => {
  const expected = "bc8299";
  assert.deepEqual(evaluateDigestEdit("bc82", expected), {
    nextValue: "bc82",
    rejected: false,
    matched: false,
  });
  assert.deepEqual(evaluateDigestEdit("BC8299", expected), {
    nextValue: "BC8299",
    rejected: false,
    matched: true,
  });
  assert.deepEqual(evaluateDigestEdit("bc8299\n", expected), {
    nextValue: "",
    rejected: true,
    matched: false,
  });
  assert.deepEqual(evaluateDigestEdit("zzzzzz", expected), {
    nextValue: "",
    rejected: true,
    matched: false,
  });
  assert.equal(isValidDigestPaste("bc8299"), true);
  assert.equal(isValidDigestPaste("bc8299\n"), false);
  assert.equal(isValidDigestPaste("bc82990"), false);
});

test("EIP-55 address normalization and prebuilt alert checksum map match toChecksumAddress exactly and scale to 1,500 lines", () => {
  const rawAddr = "0x8b4e91c7d20a5f63e184c9b2d07a3f56e91c48a2";
  const expectedChecksum = toChecksumAddress(rawAddr);
  assert.equal(toChecksumAddressCached(rawAddr), expectedChecksum);
  assert.equal(toChecksumAddressCached(rawAddr.toUpperCase()), expectedChecksum);

  const truncExpected = `${expectedChecksum.slice(0, 6)}…${expectedChecksum.slice(-4)}`;
  const map = buildAlertChecksumMap([rawAddr]);
  const sample = `allowance[${rawAddr}][0x8b4e...48a2]: 0 -> 100`;
  const normalized = normalizeAddressesEip55WithMap(sample, map);
  assert.equal(normalized, `allowance[${expectedChecksum}][${truncExpected}]: 0 -> 100`);
  assert.equal(normalizeAddressesEip55(sample, [rawAddr]), normalized);

  // 1,500 unique full addresses normalized via single-pass map completes cleanly without O(L^2) Keccak blowup
  const uniqueAddrs: string[] = [];
  const lines: string[] = [];
  for (let i = 0; i < 1500; i++) {
    const addr = "0x" + (0x10000 + i).toString(16).padStart(40, "a");
    uniqueAddrs.push(addr);
    lines.push(`${addr}[allowance]: 0 -> ${i}`);
  }
  const parsed = parseStateDiffLines(lines.join("\n"), "State diff");
  assert.equal(parsed.length, 1500);
  const bulkMap = buildAlertChecksumMap(uniqueAddrs);
  assert.equal(bulkMap.size, 1500);
  const t0 = performance.now();
  for (let i = 0; i < parsed.length; i++) {
    const entry = parsed[i]!;
    const out = normalizeAddressesEip55WithMap(entry.rawTerm, bulkMap);
    assert.ok(out.startsWith(toChecksumAddress(uniqueAddrs[i]!)));
  }
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 2000, `expected linear EIP-55 normalization on 1,500 lines, took ${elapsedMs.toFixed(1)}ms`);
});
