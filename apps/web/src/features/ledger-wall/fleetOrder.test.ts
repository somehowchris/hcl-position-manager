import assert from "node:assert/strict";
import test from "node:test";
import { createFleetOrder, type IndexedFleetRow } from "./fleetOrder";

function entries(labels: readonly string[]): IndexedFleetRow[] {
  return labels.map((label, sourceIndex) => ({
    sourceIndex,
    row: {
      positionId: String(sourceIndex),
      label,
      chain: "Base",
      protocol: "aave_v3",
      archetype: "lending",
      strategy: "supply",
      riskBand: "nominal",
      status: "live",
      markBase: sourceIndex % 3,
      exitBase: [null, 5, 9, 5, null, 0][sourceIndex] ?? null,
      markOutcome: "valued",
      unwindOutcome: "valued",
      gapBps: 10 - sourceIndex,
      principalBase: 10,
      yieldBase: 0,
      incentivesBase: 0,
      feesBase: 0,
      debtBase: 0,
      accruedYieldBps: null,
      healthFactorBps: null,
      reasonCodes: [],
      exceptionNote: null,
    },
    hay: label.toLowerCase(),
    labelLower: label.toLowerCase(),
    chainSlug: "base",
    protocolLower: "aave_v3",
    isExc: false,
  }));
}

test("Fleet reuses equal results and restricts a cached order without comparing values again", () => {
  const indexed = entries(["A", "B", "C", "D", "E", "F"]);
  const reads = new Set<number>();
  for (const { row, sourceIndex } of indexed) {
    const value = row.exitBase;
    Object.defineProperty(row, "exitBase", {
      get() {
        reads.add(sourceIndex);
        return value;
      },
    });
  }
  const select = createFleetOrder(indexed, "exitBase", "desc", null);
  const narrow = select((entry) => entry.sourceIndex < 3);
  assert.deepEqual(reads, new Set([0, 1, 2]));
  assert.equal(select((entry) => "abc".includes(entry.hay)), narrow);

  const full = select(() => true);
  reads.clear();
  const ids = (rows: typeof full) => rows.map((row) => row.positionId);
  assert.deepEqual(ids(select(({ sourceIndex }) => sourceIndex % 2 === 0)), ["2", "0", "4"]);
  assert.deepEqual(ids(select(({ sourceIndex }) => sourceIndex % 2 === 1)), ["1", "3", "5"]);
  assert.deepEqual(select(() => false), []);
  assert.deepEqual(ids(select(() => true)), ["2", "1", "3", "5", "0", "4"]);
  assert.equal(reads.size, 0);
  assert.deepEqual(ids(narrow), ["2", "1", "0"]);
  assert.deepEqual(ids(full), ["2", "1", "3", "5", "0", "4"]);
});

test("Fleet matches stable filter-then-sort across growth, replacement, ties and missing values", () => {
  for (const collator of [null, new Intl.Collator("de-CH"), new Intl.Collator("en-US")]) {
    const indexed = entries(["z", "a", "A", "a", collator ? "Ä" : "B", "d"]);
    for (const key of ["label", "markBase", "exitBase", "gapBps", "accruedYieldBps"] as const) {
      for (const dir of ["asc", "desc"] as const) {
        const select = createFleetOrder(indexed, key, dir, collator);
        const sign = dir === "asc" ? 1 : -1;
        for (const ids of ["", "013", "034", "34", "125", "012345", "14", "", "1345"]) {
          const match = ({ row }: IndexedFleetRow) => ids.includes(row.positionId);
          const expected = indexed.filter(match).map((e) => e.row).sort((a, b) => {
            if (key === "label") {
              if (collator) return sign * collator.compare(a.label, b.label);
              const left = a.label.toLowerCase();
              const right = b.label.toLowerCase();
              if (left !== right) return left < right ? -sign : sign;
              return sign * (Number(a.label > b.label) - Number(a.label < b.label));
            }
            const x = a[key];
            const y = b[key];
            if (x === null || y === null) return Number(x === null) - Number(y === null);
            return sign * (x - y);
          });
          assert.deepEqual(select(match), expected, `${key} ${dir} ${ids}`);
        }
      }
    }
  }
});

test("Direction switches preserve stable ties across filters, growth and new matches", () => {
  for (const collator of [null, new Intl.Collator("de-CH"), new Intl.Collator("en-US")]) {
    const indexed = entries(["b", "A", "a", "A", "ba", "b", ...(collator ? ["Ä", "A\u0308", "Ä"] : [])]);
    for (const key of ["label", "exitBase", "accruedYieldBps", "gapBps", "markBase"] as const) {
      const select = createFleetOrder(indexed, key, "desc", collator);
      const frozen = select(() => true);
      const original = frozen.slice();
      for (const ids of ["012345678", "13567", "03478", "", "5", "678", "012345678"]) {
        const matches = (entry: IndexedFleetRow) => ids.includes(entry.row.positionId);
        for (const dir of ["asc", "desc", "asc"] as const) {
          const sorted = select(matches, dir);
          assert.deepEqual(sorted, createFleetOrder(indexed, key, dir, collator)(matches));
          assert.equal(select(matches, dir), sorted);
          assert.deepEqual(frozen, original);
        }
      }
    }
  }
});

test("Label toggles compare only adjacent labels once and retain both orders for filtering", () => {
  const indexed = entries(["b", "A", "a", "A", "ba", "b", "Ä", "A\u0308"]);
  const collator = new Intl.Collator("de-CH");
  const compare = collator.compare;
  let calls = 0;
  Object.defineProperty(collator, "compare", {
    value: (a: string, b: string) => {
      calls++;
      return compare(a, b);
    },
  });
  const select = createFleetOrder(indexed, "label", "desc", collator);
  const full = select(() => true);
  calls = 0;
  const reverse = select(() => true, "asc");
  assert.equal(calls, indexed.length - 1);
  calls = 0;
  assert.deepEqual(select(() => true, "desc"), full);
  assert.deepEqual(select(() => true, "asc"), reverse);
  assert.deepEqual(select((e) => e.sourceIndex < 4, "asc"), reverse.filter((r) => +r.positionId < 4));
  assert.equal(calls, 0);
});

test("A first label sort collates repeated pool names in groups and preserves the cached order", () => {
  const labels = ["Éther", "Aave", "Aave", "aave", "Äther", "WETH"];
  const indexed = entries(Array.from({ length: 4096 }, (_, i) => labels[i % labels.length]!));
  const collator = new Intl.Collator("de-CH");
  const compare = collator.compare;
  let calls = 0;
  Object.defineProperty(collator, "compare", {
    value: (x: string, y: string) => {
      calls++;
      return compare(x, y);
    },
  });
  const select = createFleetOrder(indexed, "label", "desc", collator);
  const part = (e: IndexedFleetRow) => e.sourceIndex % 5 !== 0;
  const sorted = (rows: IndexedFleetRow[], sign: number) =>
    rows.map((e) => e.row).sort((a, b) => sign * compare(a.label, b.label));
  const filtered = select(part);
  assert.ok(calls < 100, "compare representatives, not every position");
  assert.deepEqual(filtered, sorted(indexed.filter(part), -1));

  const all = select(() => true, "asc");
  assert.deepEqual(all, sorted(indexed, 1));
  assert.deepEqual(select(() => true, "desc"), sorted(indexed, -1));
  assert.deepEqual(select(part, "asc"), sorted(indexed.filter(part), 1));
  assert.deepEqual(filtered, sorted(indexed.filter(part), -1));
});

test("Large label sorts preserve interleaved collation ties and handle unique names", () => {
  const collator = new Intl.Collator("en-US");
  for (const labels of [
    Array.from({ length: 4096 }, (_, i) => ["Ä", "A\u0308", "B"][i % 3]!),
    Array.from({ length: 4096 }, (_, i) => `Éther ${(i * 2137) % 4096}`),
  ]) {
    const indexed = entries(labels);
    const select = createFleetOrder(indexed, "label", "asc", collator);
    const expected = indexed.map((e) => e.row).sort((a, b) => collator.compare(a.label, b.label));
    assert.deepEqual(select(() => true), expected);
  }
});
