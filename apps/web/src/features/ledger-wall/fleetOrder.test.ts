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

test("Fleet narrows plain text in display order, restoring rows on expansion and command changes", () => {
  const indexed = entries(["ETH", "wETH", "wBTC", "wETH", "wET", "USDC"]);
  const select = createFleetOrder(indexed, "exitBase", "desc", null);
  let reads = 0;
  function search(text: string) {
    reads = 0;
    return select((entry) => {
      reads++;
      return entry.hay.includes(text);
    }, text);
  }
  const full = search("");
  const ids = (rows: typeof full) => rows.map((row) => row.positionId);
  const prefix = search("w");
  assert.deepEqual(ids(prefix), ["2", "1", "3", "4"]);
  const two = search("we");
  assert.equal(reads, 4);
  assert.deepEqual(ids(two), ["1", "3", "4"]);
  assert.equal(search("wet"), two);
  assert.equal(reads, 3);
  assert.deepEqual(ids(search("weth")), ["1", "3"]);
  assert.deepEqual(ids(search("weths")), []);
  assert.deepEqual(ids(search("wethst")), []);
  assert.equal(reads, 0);
  assert.deepEqual(ids(search("wet")), ["1", "3", "4"]);
  assert.equal(reads, 6);
  assert.deepEqual(ids(prefix), ["2", "1", "3", "4"]);
  assert.deepEqual(ids(search("protocol")), []);
  assert.deepEqual(select((entry) => entry.protocolLower === "aave_v3"), full);
  assert.deepEqual(ids(search("weth")), ["1", "3"]);
});
