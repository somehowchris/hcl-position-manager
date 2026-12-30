import assert from "node:assert/strict";
import test from "node:test";
import { createFleetOrder, selectExceptionPreview, type IndexedFleetRow } from "./fleetOrder";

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

test("Fleet exception preview keeps earlier ties when a late row displaces fourth place", () => {
  const indexed = entries(["A", "B", "C", "D", "E", "F"]).map((entry, i) => ({
    ...entry,
    isExc: true,
    row: { ...entry.row, gapBps: i === 5 ? 0 : null, exitBase: null, exceptionNote: "Review" },
  }));
  const { exceptionTotal, queuePreview } = selectExceptionPreview(indexed);
  assert.equal(exceptionTotal, 6);
  assert.deepEqual(queuePreview.map((row) => row.label), ["F", "A", "B", "C"]);
});

test("Fleet exception totals and cards match a stable full sort on sparse and dense snapshots", () => {
  const bands = ["critical", "elevated", "caution", "nominal", "unassessed"] as const;
  const samples = entries(Array.from({ length: 500 }, (_, i) => String(i)));
  for (const stride of [0, 17, 4, 1]) {
    const indexed = samples.map((entry, i) => {
      const isExc = stride > 0 && i % stride === 0;
      const row = Object.freeze({
        ...entry.row,
        riskBand: bands[(i * 3 + 2) % bands.length]!,
        gapBps: [null, -2, 0, 20, 20, 100][i % 6] ?? null,
        exitBase: i % 7 === 0 ? null : i % 11,
        reasonCodes: isExc && i % 3 === 0 ? ["elevated_spread"] : [],
        exceptionNote: isExc && i % 3 !== 0 ? "Review" : null,
      });
      return Object.freeze({ ...entry, row, isExc });
    });
    for (const size of [0, 1, 3, 4, 5, 25, 500]) {
      const snapshot = Object.freeze(indexed.slice(0, size));
      const expected = snapshot
        .map(({ row }) => row)
        .filter((row) => row.reasonCodes.length > 0 || row.exceptionNote !== null)
        .sort((a, b) =>
          bands.indexOf(a.riskBand) - bands.indexOf(b.riskBand) ||
          (b.gapBps ?? -1) - (a.gapBps ?? -1) ||
          (b.exitBase ?? -1) - (a.exitBase ?? -1),
        );
      const { exceptionTotal, queuePreview } = selectExceptionPreview(snapshot);
      assert.equal(exceptionTotal, expected.length);
      assert.deepEqual(queuePreview, expected.slice(0, 4));
    }
  }
});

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
