import assert from "node:assert/strict";
import test from "node:test";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import { computeHistoryChartGeometry, nearestCheckpointIndex } from "./HistoryTimelineCharts";

function makeCheckpoint(index: number): HistoricalCheckpoint {
  const ts = 1_788_220_800 + index * 86_400;
  return {
    timestampUnixSecs: ts,
    dateLabel: `2026-09-${String((index % 28) + 1).padStart(2, "0")}`,
    chain: "Base",
    blockNumber: 54_000_000 + index * 1000,
    blockHash: `0x${String(index).padStart(64, "0")}`,
    onchainMarkBase: 85_000 + index * 150,
    swapRealizableBase: 84_800 + index * 145,
    exitGapBps: 20 + (index % 15),
    externalCashflowBase: index === 3 ? 5000 : 0,
    nativeYieldBase: index * 12,
    swapFeesBase: index * 4,
    incentivesBase: index * 2,
    protocolFeesBase: -index,
    gasFeesBase: -index * 0.5,
    borrowInterestBase: 0,
    realizedPnlBase: 0,
    unrealizedPnlBase: 0,
    twrIndex: 100 + index * 0.5,
    mwrBps: 250,
    completeness: "complete",
  };
}

test("computeHistoryChartGeometry clamps responsive and degenerate widths to valid positive viewBoxes", () => {
  const pts = Array.from({ length: 12 }, (_, i) => makeCheckpoint(i));

  for (const w of [1440, 1024, 768, 390, 320]) {
    const geom = computeHistoryChartGeometry(pts, "value", null, w);
    assert.equal(geom.width, w);
    assert.ok(geom.height >= 244 && geom.height <= 324);
    assert.equal(geom.xs.length, pts.length);
    for (let i = 0; i < pts.length; i += 1) {
      assert.ok(Number.isFinite(geom.xFor(i)));
    }
  }

  for (const degenerate of [0, -100, Number.NaN, Number.POSITIVE_INFINITY]) {
    const geom = computeHistoryChartGeometry(pts, "twr", null, degenerate);
    assert.equal(geom.width, 720);
    assert.ok(Number.isFinite(geom.height) && geom.height >= 244);
  }

  const tiny = computeHistoryChartGeometry(pts, "value", null, 80);
  assert.equal(tiny.width, 220);

  const g = computeHistoryChartGeometry(pts, "value", null, 720);
  for (let i = 0; i < pts.length; i += 1) {
    assert.equal(nearestCheckpointIndex(g.xs, g.xFor(i)), i);
  }
});
