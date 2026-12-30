import assert from "node:assert/strict";
import test from "node:test";
import {
  createFleetColumnOrders,
  createFleetOrder,
  fleetRowIndex,
  type IndexedFleetRow,
} from "./fleetOrder";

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

test("Fleet reuses the previous column and index only for matching rows", () => {
  const indexed = entries(["B", "A", "a", "B", "Ä", "A\u0308"]);
  const collator = new Intl.Collator("de-CH");
  const column = createFleetColumnOrders(indexed, collator);
  const all = () => true;
  const labels = column("label")(all);
  const byId = fleetRowIndex(labels);
  const exits = column("exitBase")(all);
  assert.notEqual(fleetRowIndex(exits), byId);
  assert.equal(column("label")(all), labels);
  assert.equal(fleetRowIndex(column("label")(all)), byId);
  assert.equal(column("exitBase")(all), exits);

  const subset = column("label")((e) => e.sourceIndex % 2 === 0);
  assert.deepEqual(subset, labels.filter((row) => Number(row.positionId) % 2 === 0));
  assert.notEqual(fleetRowIndex(subset), byId);
  assert.equal(fleetRowIndex(subset).has("1"), false);
  assert.equal(column("exitBase")(all), exits);
  const ascending = column("label")(all, "asc");
  assert.deepEqual(ascending, createFleetOrder(indexed, "label", "asc", collator)(all));
  assert.equal(column("exitBase")(all), exits);
  assert.deepEqual(column("label")(all), labels);
  for (const [index, row] of labels.entries()) assert.equal(byId.get(row.positionId), index);
});

test("Fleet evicts the least recently used column and isolates new snapshots", () => {
  const indexed = entries(["A", "B", "C"]);
  const column = createFleetColumnOrders(indexed, null);
  const exit = column("exitBase");
  const label = column("label");
  assert.equal(column("exitBase"), exit);
  column("markBase");
  assert.equal(column("exitBase"), exit);
  assert.notEqual(column("label"), label);

  const fresh = entries(["Z", "B", "C"]);
  const newColumn = createFleetColumnOrders(fresh, null);
  assert.notEqual(newColumn("exitBase"), exit);
  assert.equal(newColumn("label")(() => true)[0], fresh[0]!.row);
});

test("Revisiting a column resets direction and rechecks equal-sized filter replacements", () => {
  const indexed = entries(["A", "B", "C", "D", "E", "F"]);
  const column = createFleetColumnOrders(indexed, null);
  const even = (entry: IndexedFleetRow) => entry.sourceIndex % 2 === 0;
  const odd = (entry: IndexedFleetRow) => !even(entry);
  for (const key of ["label", "exitBase"] as const) {
    const first = column(key)(even, "asc");
    const firstIndex = fleetRowIndex(first);
    column("markBase")(odd);
    const next = column(key)(odd);
    assert.deepEqual(next, createFleetOrder(indexed, key, "desc", null)(odd));
    assert.deepEqual([...fleetRowIndex(next).keys()], next.map((row) => row.positionId));
    assert.equal(firstIndex.has("0"), true);
    assert.equal(fleetRowIndex(next).has("0"), false);
    // A held inspection array must not keep a superseded index cached.
    assert.notEqual(fleetRowIndex(first), firstIndex);
  }
});
