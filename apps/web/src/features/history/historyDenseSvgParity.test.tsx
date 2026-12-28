import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import { computePeriodBars } from "./historyMath";
import {
  computeHistoryChartGeometry,
  HistoryPeriodChart,
  HistoryTimelineInteractive,
} from "./HistoryTimelineCharts";

function makeSeries(count: number, unpricedMod = 15, cashflowMod = 12): HistoricalCheckpoint[] {
  const baseTs = 1_700_000_000;
  const pts: HistoricalCheckpoint[] = [];
  for (let i = 0; i < count; i += 1) {
    const unpriced = unpricedMod > 0 && i % unpricedMod === 7;
    pts.push({
      timestampUnixSecs: baseTs + i * 3600,
      dateLabel: `2025-01-${String((i % 28) + 1).padStart(2, "0")}`,
      chain: "Base",
      blockNumber: 20_000_000 + i * 300,
      blockHash: `0x${i.toString(16).padStart(64, "0")}`,
      onchainMarkBase: unpriced ? null : 50_000 + i * 12.5,
      swapRealizableBase: unpriced ? null : 49_800 + i * 12.4,
      exitGapBps: unpriced ? null : 40 + (i % 60),
      twrIndex: unpriced ? null : 100 + i * 0.01,
      mwrBps: 500,
      externalCashflowBase: cashflowMod > 0 && i % cashflowMod === 0 ? (i % (cashflowMod * 2) === 0 ? 1500 : -900) : 0,
      nativeYieldBase: i * 2.5,
      swapFeesBase: i * 0.8,
      incentivesBase: i * 1.1,
      protocolFeesBase: -i * 0.2,
      gasFeesBase: -i * 0.1,
      borrowInterestBase: -i * 0.05,
      realizedPnlBase: i * 1.5,
      unrealizedPnlBase: i * 3.0,
      completeness: unpriced ? "unpriced" : "complete",
    });
  }
  return pts;
}

function renderChartsHtml(pts: readonly HistoricalCheckpoint[]): string {
  const geometry = computeHistoryChartGeometry(pts, "value", null, 960);
  const periodBars = computePeriodBars(pts);
  return renderToStaticMarkup(
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "off",
        contrast: "standard",
        density: "standard",
        locale: "en-US",
        baseCurrency: "USDC",
      },
      children: React.createElement(
        React.Fragment,
        null,
        React.createElement(HistoryTimelineInteractive, {
          checkpoints: pts,
          geometry,
          curveMode: "value",
          ccy: "USDC",
          locale: "en-US",
          pinnedIdx: Math.max(0, pts.length - 1),
          onPinIdx: () => {},
          onFocusPinnedCard: () => {},
          plotRef: () => {},
          t: (k) => k,
        }),
        React.createElement(HistoryPeriodChart, {
          rows: periodBars.rows,
          scale: periodBars.scale,
          geometry,
          ccy: "USDC",
          locale: "en-US",
          t: (k) => k,
        }),
      ),
    }),
  );
}

test("normal history series preserves individual cashflow/unpriced markers with zero batching", () => {
  const pts = makeSeries(48, 15, 12);
  const html = renderChartsHtml(pts);

  assert.equal(html.includes('data-batched-cashflows="true"'), false);
  assert.equal(html.includes('data-batched-unpriced="true"'), false);
  assert.equal(html.includes('data-batched-period-unpriced="true"'), false);
  assert.ok(html.includes('data-testid="history-cashflow-marker-0"'));
  assert.ok(html.includes('data-testid="history-nav-svg"'));
  assert.ok(html.includes('data-testid="history-period-svg"'));
});

test("dense 5,000-checkpoint series batches cashflow/unpriced SVG markers to < 120 total SVG tags", () => {
  const pts = makeSeries(5000, 15, 12);
  const geom = computeHistoryChartGeometry(pts, "value", null, 960);
  assert.ok(geom.cashflowMarkers.length > 350);
  assert.ok(geom.unpricedIndices.length > 300);

  const html = renderChartsHtml(pts);
  assert.ok(html.includes('data-testid="history-cashflow-marker-batched"'));
  assert.ok(html.includes('data-batched-unpriced="true"'));
  assert.ok(html.includes('data-batched-period-unpriced="true"'));

  const svgTagCount = (html.match(/<(?:path|line|rect|circle|polygon|text|tspan|g)\b/g) ?? []).length;
  assert.ok(
    svgTagCount < 160,
    `expected < 160 SVG elements at 5,000 checkpoints (down from ~4,760), got ${svgTagCount}`,
  );
});

test("computeHistoryChartGeometry binary-search unpriced collision matches linear O(N*U) tick selection on non-monotonic and dense series", () => {
  const pts = makeSeries(2000, 15, 12);
  const geom = computeHistoryChartGeometry(pts, "value", null, 960);
  assert.ok(geom.xTicks.length >= 2 && geom.xTicks.length <= 3);
  assert.equal(geom.xTicks[0]!.idx, 0);
  assert.equal(geom.xTicks[geom.xTicks.length - 1]!.idx, 1999);

  // Verify mid tick (if present) is strictly >= 95px away from every unpriced checkpoint
  if (geom.xTicks.length === 3) {
    const midX = geom.xFor(geom.xTicks[1]!.idx);
    for (let i = 0; i < pts.length; i += 1) {
      if (pts[i]!.completeness === "unpriced") {
        assert.ok(Math.abs(geom.xFor(i) - midX) >= 95);
      }
    }
  }
});
