import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { FleetPositionRow } from "@/lib/api/types";
import { buildGapMapGeometry, FleetGapMap } from "./FleetGapMap";

function makeFleetRows(count: number): FleetPositionRow[] {
  const bands: readonly FleetPositionRow["riskBand"][] = [
    "nominal",
    "nominal",
    "caution",
    "elevated",
    "critical",
    "unassessed",
  ];
  return Array.from({ length: count }, (_, i) => ({
    positionId: `pos-${i}`,
    label: `Vault ${i} USDC`,
    chain: i % 2 === 0 ? "Base" : "Ethereum Mainnet",
    protocol: "aave_v3",
    archetype: "lending",
    strategy: "yield",
    riskBand: bands[i % bands.length]!,
    status: "succeeded",
    markBase: i % 29 === 0 ? null : 5_000 + (i % 500) * 350,
    exitBase: i % 29 === 0 ? null : 4_950 + (i % 500) * 345,
    markOutcome: i % 29 === 0 ? "unpriced" : "valued",
    unwindOutcome: i % 29 === 0 ? "unpriced" : "valued",
    gapBps: i % 29 === 0 ? null : 20 + (i % 340),
    principalBase: 5_000 + (i % 500) * 300,
    yieldBase: 120,
    incentivesBase: 40,
    feesBase: -10,
    debtBase: 0,
    accruedYieldBps: 300,
    healthFactorBps: 18_000,
    reasonCodes: [],
    exceptionNote: i % 20 === 0 ? "High exit friction" : null,
  }));
}

test("buildGapMapGeometry O(N) band bucketing and top-2 outlier tracking preserve exact ordering, counts, and lazy hit-grid", () => {
  const rows = makeFleetRows(2_000);
  // Inject deterministic tie on max gapBps with distinct exitBase to verify tie-breaking
  rows[10] = { ...rows[10]!, riskBand: "critical", gapBps: 450, exitBase: 90_000 };
  rows[20] = { ...rows[20]!, riskBand: "critical", gapBps: 450, exitBase: 120_000 };
  rows[30] = { ...rows[30]!, riskBand: "elevated", gapBps: 440, exitBase: 200_000 };

  const wide = buildGapMapGeometry(rows, 900);
  assert.equal(wide.labels.length, 2);
  assert.equal(wide.labels[0]!.row.positionId, "pos-20");
  assert.equal(wide.labels[1]!.row.positionId, "pos-10");

  // Narrow viewport (< 480px) caps outliers at 1
  const narrow = buildGapMapGeometry(rows, 400);
  assert.equal(narrow.labels.length, 1);
  assert.equal(narrow.labels[0]!.row.positionId, "pos-20");

  // Band buckets sum exactly to nonOutlierPoints and preserve exact draw order
  const flattened = [
    ...wide.nonOutlierPointsByBand.unassessed,
    ...wide.nonOutlierPointsByBand.nominal,
    ...wide.nonOutlierPointsByBand.caution,
    ...wide.nonOutlierPointsByBand.elevated,
    ...wide.nonOutlierPointsByBand.critical,
  ];
  assert.deepEqual(
    flattened.map((p) => p.row.positionId),
    wide.nonOutlierPoints.map((p) => p.row.positionId),
  );
  assert.equal(wide.nonOutlierPoints.length + wide.labels.length, wide.plottedCount);

  // Lazy pointById and spatialGrid match all plotted points accurately
  assert.equal(wide.pointById.size, wide.plottedCount);
  assert.equal(wide.pointById.get("pos-20")?.row.gapBps, 450);
  let gridCount = 0;
  for (const bucket of wide.spatialGrid.values()) gridCount += bucket.length;
  assert.equal(gridCount, wide.plottedCount);
});

test("FleetGapMap SSR keeps direct SVG marks <= 150 rows and canvas overlay > 150 rows", () => {
  const render = (n: number) =>
    renderToStaticMarkup(
      React.createElement(PreferencesProvider, {
        initial: {
          scheme: "light",
          cvd: "off",
          contrast: "standard",
          density: "standard",
          locale: "en-US",
          baseCurrency: "USDC",
        },
        children: React.createElement(FleetGapMap, {
          allRows: makeFleetRows(n),
          baseCurrency: "USDC",
          locale: "en-US",
          selectedPositionId: null,
          onSelectPosition: () => {},
          onLocatePosition: () => {},
          t: (k) => k,
        }),
      }),
    );

  const smallHtml = render(80);
  assert.equal(smallHtml.includes("fleet-gap-canvas"), false);
  assert.ok(smallHtml.includes('data-position-id="pos-1"'));

  const largeHtml = render(500);
  assert.ok(largeHtml.includes("fleet-gap-canvas"));
  assert.equal(largeHtml.includes('data-position-id="'), false);
});
