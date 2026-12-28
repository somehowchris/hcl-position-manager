import assert from "node:assert/strict";
import test from "node:test";
import type { RiskAlertItem } from "@/lib/api/types";
import {
  buildAlertChecksumMap,
  buildTargetedAlertChecksumMap,
  collectAlertAddresses,
  normalizeAddressesEip55,
  normalizeAddressesEip55WithMap,
  parseStateDiffLines,
} from "./reviewDeskLogic";

function makeStressAlert(lineCount: number, withCollision: boolean): RiskAlertItem {
  const lines: string[] = [];
  for (let i = 0; i < lineCount; i += 1) {
    const a1 = `0x${(0x100000 + i).toString(16).padStart(40, "a")}`;
    const a2 = `0x${(0x200000 + i).toString(16).padStart(40, "b")}`;
    lines.push(`${a1}[allowance][${a2}]: 0 -> 115792089237316195423570985008687907853269984665640564039457584007913129639935`);
  }
  const addrA = "0x8b4e91c7d20a5f63e184c9b2d07a3f56e91c48a2";
  // Same 0x8b4e…48a2 prefix/suffix as addrA but different interior bytes (tests last-wins parity)
  const addrB = "0x8b4e0000000000000000000000000000000048a2";
  return {
    alert_id: "stress-1",
    severity: "critical",
    blocks_approval: true,
    summary: `Approval to 0x8b4e...48a2 (${addrA}) detected`,
    counterfactual: "Revoking 0x8b4e…48a2 avoids drain.",
    decodedCall: `approve(${addrA}, 100)`,
    stateDiff: lines.join("\n") + (withCollision ? `; ${addrB}[allowance]: 0 -> 1` : ""),
    evidence: [{ key: "spender", value: withCollision ? addrB : addrA }],
    stepRef: "stress-1",
  };
}

test("targeted alert checksum map and normalizeAddressesEip55 match eager full-map output identically", () => {
  for (const withCollision of [false, true]) {
    const alert = makeStressAlert(250, withCollision);
    const fullAddrs = collectAlertAddresses(alert);
    const eagerMap = buildAlertChecksumMap(fullAddrs);
    const targetedMap = buildTargetedAlertChecksumMap(alert);

    const fields = [
      alert.summary,
      alert.counterfactual ?? "",
      alert.decodedCall ?? "",
      ...alert.evidence.map((e) => e.value),
    ];
    for (const field of fields) {
      assert.equal(
        normalizeAddressesEip55WithMap(field, targetedMap),
        normalizeAddressesEip55WithMap(field, eagerMap),
        `targeted vs eager mismatch (collision=${withCollision})`,
      );
      assert.equal(
        normalizeAddressesEip55(field, fullAddrs),
        normalizeAddressesEip55WithMap(field, eagerMap),
        `normalizeAddressesEip55 mismatch (collision=${withCollision})`,
      );
    }

    const diffLines = parseStateDiffLines(alert.stateDiff ?? "", "State diff");
    assert.equal(diffLines.length, withCollision ? 251 : 250);
    for (let i = 0; i < diffLines.length; i += 25) {
      const entry = diffLines[i]!;
      assert.equal(
        normalizeAddressesEip55WithMap(entry.rawTerm, targetedMap),
        normalizeAddressesEip55WithMap(entry.rawTerm, eagerMap),
      );
      assert.equal(
        normalizeAddressesEip55WithMap(entry.rawDetail, targetedMap),
        normalizeAddressesEip55WithMap(entry.rawDetail, eagerMap),
      );
    }
  }
});

test("parseStateDiffLines matches regex split/replace semantics across semicolons, newlines, brackets, and blanks", () => {
  const raw =
    "\n  0xaaaa[slot][0xbbbb]: 0 -> 1 ;  key2: val2\n\n  ; plain fallback line ;  a:b: c  \n";
  const parsed = parseStateDiffLines(raw, "Diff");
  assert.deepEqual(parsed, [
    { id: "diff-0", rawTerm: "0xaaaa[slot][0xbbbb]", rawDetail: " 0 -> 1" },
    { id: "diff-1", rawTerm: "key2", rawDetail: " val2" },
    { id: "diff-2", rawTerm: "Diff 3", rawDetail: "plain fallback line" },
    { id: "diff-3", rawTerm: "a:b", rawDetail: " c" },
  ]);
});
