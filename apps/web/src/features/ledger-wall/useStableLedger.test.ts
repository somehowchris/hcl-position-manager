import assert from "node:assert/strict";
import test from "node:test";
import type { FleetPositionRow } from "@/lib/api/types";
import { reconcileStableRows } from "./useStableLedger";

function makeRow(id: string, exitBase: number): FleetPositionRow {
  return {
    positionId: id,
    label: `Pos ${id}`,
    chain: "Base",
    protocol: "pendle_v4",
    archetype: "yield",
    strategy: "pt",
    riskBand: "nominal",
    status: "live",
    markBase: exitBase + 10,
    exitBase,
    markOutcome: "valued",
    unwindOutcome: "valued",
    gapBps: 10,
    principalBase: exitBase - 100,
    yieldBase: 100,
    incentivesBase: 0,
    feesBase: 0,
    debtBase: 0,
    accruedYieldBps: 100,
    healthFactorBps: null,
    reasonCodes: [],
    exceptionNote: null,
  };
}

test("reconcileStableRows fast-paths unchanged order across 5,000 rows while updating values in place", () => {
  const initial: FleetPositionRow[] = [];
  const updated: FleetPositionRow[] = [];
  for (let i = 0; i < 5000; i += 1) {
    const id = `pos-${i}`;
    initial.push(makeRow(id, 100_000 - i));
    updated.push(makeRow(id, 100_000 - i + 0.5));
  }

  const sameRef = reconcileStableRows(initial, initial);
  assert.equal(sameRef.rows, initial);
  assert.equal(sameRef.pending, 0);

  const unchangedOrder = reconcileStableRows(updated, initial);
  // Zero-allocation fast path returns `updated` directly so values update in place
  assert.equal(unchangedOrder.rows, updated);
  assert.equal(unchangedOrder.pending, 0);
  assert.equal(unchangedOrder.rows[0]?.exitBase, 100_000.5);
});

test("reconcileStableRows freezes rank on reorder, updates values in place, drops vanished rows, and appends newcomers", () => {
  const frozen = [makeRow("pendle", 50_000), makeRow("aave", 40_000), makeRow("gone", 30_000)];
  // `aave` overtakes `pendle`, `gone` disappears, and `morpho` is newly opened
  const sorted = [makeRow("aave", 70_000), makeRow("pendle", 50_000), makeRow("morpho", 10_000)];

  const res = reconcileStableRows(sorted, frozen);
  assert.deepEqual(
    res.rows.map((r) => r.positionId),
    ["pendle", "aave", "morpho"],
  );
  // Financial evidence updates in place even while frozen
  assert.equal(res.rows[1]?.exitBase, 70_000);
  // `pendle` and `aave` differ from their target indices in `sorted`; `morpho` is already at index 2
  assert.equal(res.pending, 2);
});
