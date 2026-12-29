import assert from "node:assert/strict";
import test from "node:test";
import {
  EN_MESSAGES,
  getLoadedDeChCatalog,
  loadDeChCatalog,
  pseudoLocalize,
  translate,
  type MessageKey,
} from "./messages";

test("en-US and pseudo work synchronously while de-CH loads lazily with 100% key parity", async () => {
  assert.equal(translate("en-US", "nav.reviewDesk"), "Review Desk");
  assert.match(translate("pseudo", "nav.reviewDesk"), /^\[.*\]$/);
  assert.equal(getLoadedDeChCatalog(), null);

  const deCh = await loadDeChCatalog();
  assert.equal(getLoadedDeChCatalog(), deCh);
  assert.equal(translate("de-CH", "nav.reviewDesk"), "Prüfpult");
  assert.equal(translate("de-CH", "strata.titleLead"), "Positionsstruktur");
  assert.equal(translate("de-CH", "rails.titleLead"), "Ausführungsgraph");

  const enKeys = Object.keys(EN_MESSAGES).sort();
  const deKeys = Object.keys(deCh).sort();
  assert.deepEqual(deKeys, enKeys);
  for (const key of enKeys as MessageKey[]) {
    assert.ok(deCh[key].length > 0, `Empty de-CH value for ${key}`);
  }
});

test("pseudoLocalize and cached pseudo translate match reference across all keys and edge cases", () => {
  const refMap: Record<string, string> = {
    a: "å",
    e: "é",
    i: "î",
    o: "ö",
    u: "ú",
    A: "Å",
    E: "É",
    I: "Î",
    O: "Ö",
    U: "Ú",
    c: "ć",
    n: "ñ",
    s: "ś",
    y: "ý",
  };
  const refPseudo = (text: string): string => {
    const transformed = Array.from(text)
      .map((ch) => refMap[ch] ?? ch)
      .join("");
    const padLen = Math.max(3, Math.ceil(text.length * 0.3));
    const tail = "·".repeat(Math.min(padLen, 12));
    return `[${transformed} ${tail}]`;
  };

  // Exhaustive parity across every single EN_MESSAGES entry (cold + warm cache)
  for (const key of Object.keys(EN_MESSAGES) as MessageKey[]) {
    const expected = refPseudo(EN_MESSAGES[key]);
    assert.equal(pseudoLocalize(EN_MESSAGES[key]), expected, `pseudoLocalize mismatch: ${key}`);
    assert.equal(translate("pseudo", key), expected, `cold translate mismatch: ${key}`);
    assert.equal(translate("pseudo", key), expected, `warm translate mismatch: ${key}`);
  }

  // Adversarial edge cases: empty, zero-mapped chars, all-mapped chars, padding boundaries, surrogate pairs
  const adversarial = [
    "",
    "0",
    "12345.67890",
    "$99,999.00 — 0%",
    "aeiouAEIOUcnsy",
    "CNSY",
    "a".repeat(10),
    "b".repeat(11),
    "x".repeat(39),
    "x".repeat(40),
    "x".repeat(41),
    "x".repeat(200),
    "🚀 Launch vault (100% ETH) — café naïve",
    "\uD83D\uDE80a\uD83D\uDE80",
    "start_a_middle_z_end_u",
    "__proto__",
    "constructor",
    "toString",
  ];
  for (const text of adversarial) {
    assert.equal(pseudoLocalize(text), refPseudo(text), `edge mismatch: ${JSON.stringify(text)}`);
  }

  // Prototype-pollution keys do not crash or leak Object.prototype via null-prototype cache
  for (const protoKey of ["__proto__", "constructor", "toString"] as unknown as MessageKey[]) {
    const baseVal = EN_MESSAGES[protoKey];
    assert.equal(translate("pseudo", protoKey), baseVal);
  }
});
