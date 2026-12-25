import assert from "node:assert/strict";
import test from "node:test";
import {
  EN_MESSAGES,
  getLoadedDeChCatalog,
  loadDeChCatalog,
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
