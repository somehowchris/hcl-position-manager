import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { FleetPositionRow } from "@/lib/api/types";
import { fleetPortfolio } from "../../../../../stories/studio/shared/studioFleetFixture";
import {
  buildExceptionIndices,
  computeScatterLayout,
  findClosestScatterMark,
  findNextOutlierMarkIndex,
  FleetScatter,
  type ScatterMark,
} from "../FleetScatter";
import { cap } from "../Portfolio";

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function naiveFindClosest(
  marks: readonly ScatterMark[],
  pointerX: number,
  pointerY: number,
  maxRadius = 22,
): number {
  if (marks.length === 0) return -1;
  const distance = (point: ScatterMark) => Math.hypot(point.x - pointerX, point.y - pointerY);
  let closest = 0;
  marks.forEach((mark, i) => {
    if (distance(mark) < distance(marks[closest]!)) closest = i;
  });
  return distance(marks[closest]!) <= maxRadius ? closest : -1;
}

function naiveNextOutlier(
  pts: readonly FleetPositionRow[],
  capValue: number,
  currentMarkBase: number,
): number {
  const exceptions = pts.filter((row) => row.gapBps !== null && row.gapBps > capValue);
  if (exceptions.length === 0) return -1;
  const target = exceptions.find((p) => p.markBase! > currentMarkBase) ?? exceptions[0]!;
  return pts.indexOf(target);
}

test("findClosestScatterMark matches naive Math.hypot scan across fixture, boundary-22px, ties, unsorted, and 5,000-point stress", () => {
  const realPoints = fleetPortfolio.fleetRows
    .filter((row) => row.markBase !== null && row.markBase > 0 && row.gapBps !== null)
    .sort((a, b) => a.markBase! - b.markBase!);

  const layout = computeScatterLayout(realPoints, 600, 334, cap);
  assert.equal(layout.isXSorted, true);

  // Exhaustive grid of pointer probes across canvas + exact mark coordinates + exact 22px boundary
  const probes: [number, number][] = [
    [-100, -100],
    [0, 0],
    [600, 334],
    [1e9, 1e9],
    [-1e9, -1e9],
    [Number.NaN, 100],
    [100, Number.NaN],
    [Number.POSITIVE_INFINITY, 100],
    [Number.NEGATIVE_INFINITY, 100],
  ];
  for (let gx = 0; gx <= 40; gx++) {
    for (let gy = 0; gy <= 20; gy++) {
      probes.push([gx * 16 - 20, gy * 18 - 15]);
    }
  }
  for (let i = 0; i < layout.marks.length; i += 7) {
    const m = layout.marks[i]!;
    probes.push([m.x, m.y]);
    probes.push([m.x + 22, m.y]);
    probes.push([m.x - 22, m.y]);
    probes.push([m.x, m.y + 22]);
    probes.push([m.x + 15.556349186104045, m.y + 15.556349186104045]); // ~22px diagonal
    probes.push([m.x + 22.0001, m.y]);
  }

  for (const [px, py] of probes) {
    const expected = naiveFindClosest(layout.marks, px, py, 22);
    const actual = findClosestScatterMark(layout.marks, px, py, 22, layout.isXSorted);
    assert.equal(actual, expected, `fixture mismatch at (${px}, ${py})`);
  }

  // Exact duplicate-x & equidistant tie-breaking (earliest index must win)
  const template = realPoints[0]!;
  const tiedMarks: ScatterMark[] = [
    { row: { ...template, positionId: "t0" }, x: 100, y: 100 },
    { row: { ...template, positionId: "t1" }, x: 100, y: 100 },
    { row: { ...template, positionId: "t2" }, x: 100, y: 120 },
    { row: { ...template, positionId: "t3" }, x: 120, y: 100 },
    { row: { ...template, positionId: "t4" }, x: 120, y: 120 },
  ];
  assert.equal(findClosestScatterMark(tiedMarks, 100, 100, 22, true), 0);
  assert.equal(findClosestScatterMark(tiedMarks, 110, 100, 22, true), 0);
  assert.equal(findClosestScatterMark(tiedMarks, 100, 110, 22, true), 0);
  assert.equal(findClosestScatterMark(tiedMarks, 110, 110, 22, true), 0);
  assert.equal(findClosestScatterMark(tiedMarks, 100, 115, 22, true), 2);
  assert.equal(findClosestScatterMark(tiedMarks, 100, 100, 0, true), 0);
  assert.equal(findClosestScatterMark(tiedMarks, 100.1, 100, 0, true), -1);
  assert.equal(findClosestScatterMark(tiedMarks, 100, 100, -1, true), -1);
  assert.equal(findClosestScatterMark(tiedMarks, 100, 100, Number.NaN, true), -1);
  assert.equal(findClosestScatterMark([], 100, 100, 22, true), -1);

  // Unsorted input sets isXSorted=false and falls back to exact scan
  const reversed = [...realPoints].reverse();
  const unsortedLayout = computeScatterLayout(reversed, 600, 334, cap);
  assert.equal(unsortedLayout.isXSorted, false);
  for (let i = 0; i < 60; i++) {
    const px = 30 + i * 10;
    const py = 50 + (i % 15) * 18;
    assert.equal(
      findClosestScatterMark(unsortedLayout.marks, px, py, 22, unsortedLayout.isXSorted),
      naiveFindClosest(unsortedLayout.marks, px, py, 22),
    );
  }

  // 5,000-point sorted stress parity with SHA-256 verification
  const rng = mulberry32(4242);
  const stressPoints: FleetPositionRow[] = [];
  for (let i = 0; i < 5000; i++) {
    stressPoints.push({
      ...template,
      positionId: `s_${i}`,
      markBase: 2000 + Math.floor(rng() * 158000),
      gapBps: Math.floor(rng() * 310),
    });
  }
  stressPoints.sort((a, b) => a.markBase! - b.markBase!);
  const stressLayout = computeScatterLayout(stressPoints, 600, 334, cap);
  assert.equal(stressLayout.isXSorted, true);

  const expectedHits: number[] = [];
  const actualHits: number[] = [];
  for (let q = 0; q < 250; q++) {
    const px = 20 + rng() * 580;
    const py = 20 + rng() * 310;
    expectedHits.push(naiveFindClosest(stressLayout.marks, px, py, 22));
    actualHits.push(findClosestScatterMark(stressLayout.marks, px, py, 22, stressLayout.isXSorted));
  }
  assert.deepEqual(actualHits, expectedHits);
  const hashExp = crypto.createHash("sha256").update(expectedHits.join(",")).digest("hex");
  const hashAct = crypto.createHash("sha256").update(actualHits.join(",")).digest("hex");
  assert.equal(hashAct, hashExp);
});

test("buildExceptionIndices and findNextOutlierMarkIndex match linear filter+find+indexOf across fixture, wrap-around, ties, and empty", () => {
  const realPoints = fleetPortfolio.fleetRows
    .filter((row) => row.markBase !== null && row.markBase > 0 && row.gapBps !== null)
    .sort((a, b) => a.markBase! - b.markBase!);

  const excIndices = buildExceptionIndices(realPoints, cap);
  assert.equal(excIndices.length, realPoints.filter((r) => r.gapBps! > cap).length);

  for (const row of realPoints) {
    assert.equal(
      findNextOutlierMarkIndex(realPoints, excIndices, row.markBase!),
      naiveNextOutlier(realPoints, cap, row.markBase!),
    );
  }
  // Below min, exact boundary, and above max wrap-around
  assert.equal(
    findNextOutlierMarkIndex(realPoints, excIndices, 0),
    naiveNextOutlier(realPoints, cap, 0),
  );
  assert.equal(
    findNextOutlierMarkIndex(realPoints, excIndices, 999_999_999),
    naiveNextOutlier(realPoints, cap, 999_999_999),
  );

  // Empty exceptions
  const noExc = buildExceptionIndices(realPoints, 10_000);
  assert.equal(noExc.length, 0);
  assert.equal(findNextOutlierMarkIndex(realPoints, noExc, 5000), -1);

  // Duplicate markBase ties among exceptions
  const template = realPoints[0]!;
  const tiedOutliers: FleetPositionRow[] = [
    { ...template, positionId: "o0", markBase: 3000, gapBps: 200 },
    { ...template, positionId: "o1", markBase: 5000, gapBps: 200 },
    { ...template, positionId: "o2", markBase: 5000, gapBps: 250 },
    { ...template, positionId: "o3", markBase: 8000, gapBps: 50 },
    { ...template, positionId: "o4", markBase: 9000, gapBps: 210 },
  ];
  const tiedExc = buildExceptionIndices(tiedOutliers, cap);
  for (const mark of [1000, 3000, 4999, 5000, 5001, 8000, 9000, 12000]) {
    assert.equal(
      findNextOutlierMarkIndex(tiedOutliers, tiedExc, mark),
      naiveNextOutlier(tiedOutliers, cap, mark),
    );
  }
});

test("FleetScatter memoized static backdrop preserves SSR markup across Options A, B, and C and locales", () => {
  for (const locale of ["en-US", "de-CH"] as const) {
    for (const option of ["A", "B", "C"] as const) {
      const html = renderToStaticMarkup(
        React.createElement(PreferencesProvider, {
          initial: {
            scheme: "light",
            cvd: "off",
            contrast: "standard",
            density: "standard",
            locale,
            baseCurrency: "USDC",
          },
          children: React.createElement(FleetScatter, { option }),
        }),
      );
      assert.ok(html.includes('role="slider"'));
      assert.ok(html.includes("● Nominal "));
      assert.ok(html.includes("Next outlier →"));
      assert.ok(html.includes(`Cap ${cap}`));
      assert.ok(!html.includes("NaN"));
    }
  }
});
