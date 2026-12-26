import assert from "node:assert/strict";
import test from "node:test";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import {
  buildCheckpointExitByDate,
  computeChartMinMax,
  computeMaxGapBps,
  computePeriodBars,
  reconcileExternalCsv,
} from "./historyMath";

function makeCheckpoint(idx: number, overrides: Partial<HistoricalCheckpoint> = {}): HistoricalCheckpoint {
  return {
    timestampUnixSecs: 1700000000 + idx * 86400,
    dateLabel: `2026-01-${String((idx % 28) + 1).padStart(2, "0")}`,
    chain: "Base",
    blockNumber: 50000000 + idx,
    blockHash: "0x" + idx.toString(16).padStart(64, "0"),
    onchainMarkBase: 50000 + idx * 10,
    swapRealizableBase: 49900 + idx * 10,
    exitGapBps: 20 + (idx % 120),
    twrIndex: 100 + idx * 0.05,
    mwrBps: 450,
    externalCashflowBase: 0,
    nativeYieldBase: idx * 15,
    swapFeesBase: idx * 5,
    incentivesBase: idx * 3,
    protocolFeesBase: -idx * 2,
    gasFeesBase: -idx * 1,
    borrowInterestBase: idx % 2 === 0 ? -idx * 0.5 : null,
    realizedPnlBase: idx * 3,
    unrealizedPnlBase: idx * 10,
    completeness: "complete",
    ...overrides,
  };
}

test("computePeriodBars, computeChartMinMax, and computeMaxGapBps handle 100,000 checkpoints without call-stack overflow", () => {
  const N = 100_000;
  const pts: HistoricalCheckpoint[] = [];
  for (let i = 0; i < N; i++) {
    pts.push(
      makeCheckpoint(i, {
        onchainMarkBase: 10_000 + i,
        swapRealizableBase: 9_950 + i,
        exitGapBps: i === 54_321 ? 412 : 35,
        twrIndex: 100 + i * 0.001,
        nativeYieldBase: i * 10 + (i >= 77_777 ? 500 : 0),
        swapFeesBase: i * 2,
        incentivesBase: i,
        protocolFeesBase: -i,
        gasFeesBase: -i * 0.5,
        borrowInterestBase: -i * 0.25,
      }),
    );
  }

  const period = computePeriodBars(pts);
  assert.equal(period.rows.length, N - 1);
  // At idx 77_777: dYield = 510, dSwap = 2, dInc = 1 => posSum = 513
  assert.equal(period.scale, 513);

  const valBounds = computeChartMinMax(pts, "value");
  assert.equal(valBounds.hasValued, true);
  assert.equal(valBounds.rawMin, 9_950);
  assert.equal(valBounds.rawMax, 10_000 + N - 1);

  const twrBounds = computeChartMinMax(pts, "twr");
  assert.equal(twrBounds.hasValued, true);
  assert.equal(twrBounds.rawMin, 100);
  assert.ok(Math.abs(twrBounds.rawMax - (100 + (N - 1) * 0.001)) < 1e-9);

  assert.equal(computeMaxGapBps(pts, 80), 412);
});

test("reconcileExternalCsv matches exact tolerance bands, skipped reasons, CRLF, and 2,000-row CSVs", () => {
  const startTs = Date.UTC(2021, 0, 1) / 1000;
  const pts: HistoricalCheckpoint[] = [];
  const csvLines = ["date,nav_usdc"];
  for (let i = 0; i < 2000; i++) {
    const ts = startTs + i * 86400;
    const dateLabel = new Date(ts * 1000).toISOString().slice(0, 10);
    const exit = 50_000 + i * 10;
    pts.push(makeCheckpoint(i, { timestampUnixSecs: ts, dateLabel, swapRealizableBase: exit }));
    // Every 4th row deviates by +0.5% (+50 bps -> outside 25 bps band)
    const ext = i % 4 === 0 ? exit / 1.005 : exit;
    csvLines.push(`${dateLabel},${ext.toFixed(2)}`);
  }
  csvLines.push("2099-12-31,50000.00");
  csvLines.push("2021-01-02,not-a-number");
  csvLines.push("");

  const index = buildCheckpointExitByDate(pts);
  const res = reconcileExternalCsv(csvLines.join("\r\n"), index, 25);

  assert.equal(res.rows.length, 2000);
  assert.equal(res.inBandCount, 1500);
  assert.equal(res.outBandCount, 500);
  assert.deepEqual(res.skipped, [
    { dateLabel: "2099-12-31", reason: "noCheckpoint" },
    { dateLabel: "2021-01-02", reason: "invalidValue" },
  ]);
});
