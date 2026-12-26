import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { FleetPositionRow } from "@/lib/api/types";
import { scaleRawToDecimalString } from "@/lib/format/amount";
import { num } from "./execution/Frame";
import { RailMap } from "./execution/RailMap";
import {
  buildPlanGraph,
  dependencies,
  getPlanGraph,
  labels,
  layout,
  schedules,
  type Edge,
  type Plan,
} from "./execution/topology";
import {
  buildHistoryGeometry,
  findNearestCheckpointIndex,
  HistoryChart,
  type HistoryMetric,
} from "./financial/HistoryChart";
import { series, type Checkpoint } from "./financial/model";
import {
  buildLedgerSearchIndex,
  computeFleetLedgerView,
  FleetLedger,
  type LedgerSort,
} from "./portfolio/FleetLedger";
import {
  buildFleetSearchIndex,
  filterFleetToolbar,
  FleetToolbar,
  type FleetToolbarView,
} from "./portfolio/FleetToolbar";
import { fleet, partialFleet } from "./portfolio/Portfolio";

// ---------------------------------------------------------------------------
// Reference baseline implementations (exact semantics from commit e892d2de)
// ---------------------------------------------------------------------------

function refHistoryValue(item: Checkpoint, metric: HistoryMetric): bigint | null {
  if (item.completeness !== "complete") return null;
  const raw =
    metric === "mark"
      ? item.onchain_mark_base_raw
      : metric === "exit"
        ? item.swap_realizable_base_raw
        : item.cumulative_twr_bps;
  return raw === null ? null : BigInt(raw);
}

function refHistoryLinesAndNearest(
  checkpoints: readonly Checkpoint[],
  left: number,
  width: number,
  height: number,
  base: number,
  twr: boolean,
  low: bigint,
  high: bigint,
) {
  const firstTs = checkpoints[0]?.timestamp_unix_secs ?? 0;
  const lastTs = checkpoints[checkpoints.length - 1]?.timestamp_unix_secs ?? 0;
  const timeSpan = lastTs - firstTs;
  const x = (c: Checkpoint) =>
    timeSpan === 0 ? left : left + (width * (c.timestamp_unix_secs - firstTs)) / timeSpan;
  const y = (raw: bigint) => {
    const unit = twr ? 1n : 1000000n;
    const offset = ((raw - low * unit) * BigInt(height) * 100n) / ((high - low) * unit);
    return base - Number(offset) / 100;
  };
  const lines = (metric: HistoryMetric): string[] => {
    const paths: string[] = [];
    let path = "";
    for (const item of checkpoints) {
      const raw = refHistoryValue(item, metric);
      if (raw === null) {
        if (path) paths.push(path);
        path = "";
      } else {
        path += `${path ? " L" : "M"}${x(item)} ${y(raw)}`;
      }
    }
    return path ? [...paths, path] : paths;
  };
  const nearest = (px: number): number => {
    if (checkpoints.length <= 1) return 0;
    return checkpoints.reduce(
      (best, c, i) => (Math.abs(x(c) - px) < Math.abs(x(checkpoints[best]!) - px) ? i : best),
      0,
    );
  };
  return { x, lines, nearest };
}

function refDependencies(plan: Plan): Edge[] {
  const boundary = plan.dag.async_boundaries[0];
  if (!boundary) return [...plan.dag.edges];
  const prerequisites = boundary.dependent_bundle_ids.flatMap((id) => {
    const bundle = plan.dag.atomic_bundles.find((b) => b.bundle_id === id);
    const bridge = plan.dag.nodes.find(
      (n) => n.bundle_id === boundary.source_bundle_id && n.kind === "bridge",
    );
    const to = bundle?.node_indices[0];
    if (!bridge || to === undefined) return [];
    const from = bridge.idx;
    return plan.dag.edges.some((e) => e.from === from && e.to === to)
      ? []
      : [{ from, to, kind: "schedule" as const }];
  });
  return [...plan.dag.edges, ...prerequisites];
}

function refNeighbors(edges: readonly Edge[], idx: number, upstream: boolean): string {
  const linked = edges.filter((e) => (upstream ? e.to === idx : e.from === idx));
  return (
    linked
      .map((e) => {
        const other = upstream ? e.from : e.to;
        return num(other) + " " + labels[other] + (e.kind === "schedule" ? " (schedule)" : "");
      })
      .join(", ") || "None"
  );
}

function refRelation(edges: readonly Edge[], idx: number, upstream: boolean): string {
  const names = refNeighbors(edges, idx, upstream);
  if (names === "None") return upstream ? "No prerequisites" : "No dependents";
  return (upstream ? "Requires " : "Unlocks ") + names;
}

function refToolbar(
  snapshot: readonly FleetPositionRow[],
  chain: string,
  query: string,
  view: FleetToolbarView,
) {
  const matchesQuery = (row: FleetPositionRow) =>
    query
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .every((token) => {
        if (token.startsWith("chain:")) return row.chain.toLowerCase().includes(token.slice(6));
        if (token.startsWith("protocol:")) return row.protocol.includes(token.slice(9));
        if (token.startsWith("risk:")) return row.riskBand === token.slice(5);
        if (token.startsWith("gap>")) return row.gapBps !== null && row.gapBps > Number(token.slice(4));
        return [row.label, row.protocol, row.positionId].join(" ").toLowerCase().includes(token);
      });
  const matchesView = (row: FleetPositionRow, v: FleetToolbarView) =>
    v === "Review" ? row.exceptionNote !== null : v === "No exit" ? row.exitBase === null : true;
  const found = snapshot.filter((row) => (!chain || row.chain === chain) && matchesQuery(row));
  const rows = found.filter((row) => matchesView(row, view));
  const quotes = rows.filter((row) => row.exitBase !== null);
  const micros = quotes.reduce((total, row) => total + BigInt(Math.round(row.exitBase! * 1e6)), 0n);
  return {
    rows,
    quotedCount: quotes.length,
    quotedSubtotal: quotes.length ? scaleRawToDecimalString(String(micros), 6) : null,
    viewCounts: {
      All: found.length,
      Review: found.filter((row) => matchesView(row, "Review")).length,
      "No exit": found.filter((row) => matchesView(row, "No exit")).length,
    },
  };
}

function refLedger(
  snapshot: readonly FleetPositionRow[],
  updated: boolean,
  settled: boolean,
  sort: LedgerSort,
  descending: boolean,
  filter: string,
) {
  const ordered = (items: readonly FleetPositionRow[]) =>
    [...items].sort((a, b) => {
      const x = a[sort];
      const y = b[sort];
      if (x === null || y === null) return Number(x === null) - Number(y === null);
      return descending ? y - x : x - y;
    });
  const replay = (items: readonly FleetPositionRow[], flag: boolean) =>
    items.map((row, i) => {
      if (!flag || i !== 3 || row.markBase === null || row.exitBase === null) return row;
      return { ...row, markBase: row.markBase * 2, exitBase: row.exitBase * 2 };
    });
  const live = new Map(replay(snapshot, updated).map((row) => [row.positionId, row]));
  const current = replay(snapshot, settled).filter((row) =>
    [row.label, row.positionId, row.chain, row.protocol, row.riskBand]
      .join(" ")
      .toLowerCase()
      .includes(filter.trim().toLowerCase()),
  );
  const rows = ordered(current).map((row) => live.get(row.positionId)!);
  const moves =
    settled === updated
      ? 0
      : ordered(rows).filter((row, i) => row.positionId !== rows[i]?.positionId).length;
  return { rows, moves };
}

function makeScaledFleet(base: readonly FleetPositionRow[], count: number): FleetPositionRow[] {
  const out: FleetPositionRow[] = [];
  for (let i = 0; i < count; i += 1) {
    const src = base[i % base.length]!;
    out.push({ ...src, positionId: `${src.positionId}-s${i}` });
  }
  return out;
}

function makeScaledPlan(nodeCount: number): Plan {
  const basePlan = schedules.parallel_pre_async;
  const templateNode = basePlan.dag.nodes[0]!;
  const templateBundle = basePlan.dag.atomic_bundles[0]!;
  const templateBoundary = basePlan.dag.async_boundaries[0]!;
  const bridgeIdx = Math.max(0, Math.floor(nodeCount / 2) - 1);
  const bSize = 3;
  const nodes: Plan["dag"]["nodes"] = [];
  const edges: Plan["dag"]["edges"] = [];
  const atomicBundles: Plan["dag"]["atomic_bundles"] = [];

  for (let i = 0; i < nodeCount; i += 1) {
    const bId = Math.floor(i / bSize) + 1;
    const wave = i <= bridgeIdx ? 0 : 1;
    nodes.push({
      ...templateNode,
      idx: i,
      chain: wave === 0 ? "mainnet" : "base",
      wave,
      bundle_id: bId,
      kind: i === bridgeIdx ? "bridge" : "swap",
      label: `Step ${i} -> target`,
    });
    if (i > 0) {
      edges.push({
        amount_raw: null,
        asset: null,
        base_value_raw: null,
        from: i - 1,
        to: i,
        kind: i === bridgeIdx + 1 ? "async_bridge_arrival" : "data",
      });
    }
    if (i > 2) {
      edges.push({
        amount_raw: null,
        asset: null,
        base_value_raw: null,
        from: i - 3,
        to: i,
        kind: "data",
      });
    }
  }

  const bundleCount = Math.ceil(nodeCount / bSize);
  for (let b = 1; b <= bundleCount; b += 1) {
    const start = (b - 1) * bSize;
    const idxs: number[] = [];
    for (let k = start; k < Math.min(nodeCount, start + bSize); k += 1) idxs.push(k);
    atomicBundles.push({
      ...templateBundle,
      bundle_id: b,
      wave: nodes[start]!.wave,
      chain: nodes[start]!.chain,
      node_indices: idxs,
    });
  }

  const srcBundle = nodes[bridgeIdx]?.bundle_id ?? 1;
  const depBundles: number[] = [];
  for (let b = srcBundle + 1; b <= bundleCount; b += 1) depBundles.push(b);

  return {
    ...basePlan,
    dag: {
      ...basePlan.dag,
      nodes,
      edges,
      atomic_bundles: atomicBundles,
      async_boundaries:
        nodeCount > 1
          ? [
              {
                ...templateBoundary,
                source_bundle_id: srcBundle,
                dependent_bundle_ids: depBundles,
              },
            ]
          : [],
    },
  };
}

// ---------------------------------------------------------------------------
// 1. HistoryChart parity: fixture 05, edge cases, and 1,500-point stress
// ---------------------------------------------------------------------------

test("HistoryChart geometry & binary-search nearest match reference across 200 pointer positions", () => {
  const left = 60;
  const width = 648;
  const height = 220;
  const base = 260;

  for (const twr of [false, true]) {
    const low = twr ? 0n : 40000n;
    const high = twr ? 1000n : 80000n;
    const geom = buildHistoryGeometry(series, left, width, height, base, twr, low, high);
    const ref = refHistoryLinesAndNearest(series, left, width, height, base, twr, low, high);

    assert.equal(geom.isMonotonic, true);
    assert.equal(geom.xs.length, series.length);
    for (let i = 0; i < series.length; i += 1) {
      assert.equal(geom.xs[i], ref.x(series[i]!));
    }

    const metrics: readonly HistoryMetric[] = twr ? ["twr"] : ["exit", "mark"];
    for (const metric of metrics) {
      assert.deepEqual(geom.paths[metric], ref.lines(metric));
    }

    // 200 pointer X positions spanning left out-of-bounds, exact midpoints, and right out-of-bounds
    for (let p = 0; p < 200; p += 1) {
      const px = left - 25 + ((width + 50) * p) / 199;
      assert.equal(
        findNearestCheckpointIndex(geom.xs, px, geom.isMonotonic),
        ref.nearest(px),
        `mismatch at twr=${twr} px=${px}`,
      );
    }
    // Exact midpoint tie-breaking check (earliest index must win)
    for (let i = 0; i < geom.xs.length - 1; i += 1) {
      const midPx = (geom.xs[i]! + geom.xs[i + 1]!) / 2;
      assert.equal(
        findNearestCheckpointIndex(geom.xs, midPx, geom.isMonotonic),
        ref.nearest(midPx),
      );
    }
  }
});

test("HistoryChart edge cases (empty, 1-element, duplicate timestamps, non-monotonic) & 1,500-point stress", () => {
  const empty = buildHistoryGeometry([], 60, 648, 220, 260, false, 40000n, 80000n);
  assert.equal(empty.xs.length, 0);
  assert.equal(findNearestCheckpointIndex(empty.xs, 120), 0);
  assert.deepEqual(empty.paths.mark, []);

  const single = buildHistoryGeometry([series[0]!], 60, 648, 220, 260, false, 40000n, 80000n);
  assert.equal(single.xs.length, 1);
  assert.equal(single.xs[0], 60);
  assert.equal(findNearestCheckpointIndex(single.xs, 999), 0);

  // Duplicate x-coordinates: earliest index must win ties
  const dupXs = new Float64Array([10, 50, 50, 50, 90]);
  assert.equal(findNearestCheckpointIndex(dupXs, 50, true), 1);
  assert.equal(findNearestCheckpointIndex(dupXs, 55, true), 1);
  assert.equal(findNearestCheckpointIndex(dupXs, 70, true), 1); // exact midpoint between 50 and 90 -> 1

  // Non-monotonic fallback (e.g., negative width)
  const negWidth = buildHistoryGeometry(series, 60, -648, 220, 260, false, 40000n, 80000n);
  assert.equal(negWidth.isMonotonic, false);
  const negRef = refHistoryLinesAndNearest(series, 60, -648, 220, 260, false, 40000n, 80000n);
  for (let p = 0; p < 50; p += 1) {
    const px = -600 + p * 15;
    assert.equal(findNearestCheckpointIndex(negWidth.xs, px, negWidth.isMonotonic), negRef.nearest(px));
  }

  // Stress: 1,500 checkpoints
  const stressSeries: Checkpoint[] = [];
  for (let i = 0; i < 1500; i += 1) {
    const src = series[i % series.length]!;
    stressSeries.push({
      ...src,
      timestamp_unix_secs: 1700000000 + i * 21600,
      block_number: 1000000 + i * 1000,
      block_hash: `0x${i.toString(16).padStart(64, "0")}`,
    });
  }
  const stressGeom = buildHistoryGeometry(stressSeries, 60, 648, 220, 260, false, 40000n, 80000n);
  const stressRef = refHistoryLinesAndNearest(stressSeries, 60, 648, 220, 260, false, 40000n, 80000n);
  assert.deepEqual(stressGeom.paths.mark, stressRef.lines("mark"));
  assert.deepEqual(stressGeom.paths.exit, stressRef.lines("exit"));
  for (let p = 0; p < 200; p += 1) {
    const px = 40 + (690 * p) / 199;
    assert.equal(
      findNearestCheckpointIndex(stressGeom.xs, px, stressGeom.isMonotonic),
      stressRef.nearest(px),
    );
  }
});

// ---------------------------------------------------------------------------
// 2. RailMap + topology parity: fixture 02, edge cases, and 150-node stress
// ---------------------------------------------------------------------------

test("RailMap topology graph index matches reference on both fixture 02 schedules and all selections", () => {
  for (const plan of [schedules.parallel_pre_async, schedules.sequential_source_first]) {
    const graph = getPlanGraph(plan);
    assert.equal(getPlanGraph(plan), graph, "WeakMap cache must return identical PlanGraphIndex");
    const expectedEdges = refDependencies(plan);
    assert.deepEqual(graph.edges, expectedEdges);
    assert.deepEqual(dependencies(plan), expectedEdges);

    for (const node of plan.dag.nodes) {
      assert.equal(graph.upstreamNeighbors.get(node.idx), refNeighbors(expectedEdges, node.idx, true));
      assert.equal(graph.downstreamNeighbors.get(node.idx), refNeighbors(expectedEdges, node.idx, false));
      assert.equal(graph.upstreamRelation.get(node.idx), refRelation(expectedEdges, node.idx, true));
      assert.equal(graph.downstreamRelation.get(node.idx), refRelation(expectedEdges, node.idx, false));
      assert.equal(
        graph.hasAsyncIncoming.has(node.idx),
        expectedEdges.some(
          (e) => e.to === node.idx && (e.kind === "async_bridge_arrival" || e.kind === "schedule"),
        ),
      );
      assert.equal(
        graph.bundleById.get(node.bundle_id),
        plan.dag.atomic_bundles.find((b) => b.bundle_id === node.bundle_id),
      );
    }

    // Verify adjacency parity for EVERY possible selection index
    for (const selected of plan.dag.nodes) {
      const incident = (e: Edge) => e.from === selected.idx || e.to === selected.idx;
      const adj = graph.adjacentByNode.get(selected.idx);
      for (const n of plan.dag.nodes) {
        const refNear = expectedEdges.some((e) => incident(e) && (e.from === n.idx || e.to === n.idx));
        const optNear =
          n.idx === selected.idx ? (adj?.size ?? 0) > 0 : (adj?.has(n.idx) ?? false);
        assert.equal(optNear, refNear, `adjacency mismatch selected=${selected.idx} node=${n.idx}`);
      }
    }

    // Verify layout geometry parity across variants and viewport widths
    for (const variant of ["A", "B", "C"] as const) {
      for (const size of [320, 960]) {
        const shape = layout(size, variant, 1.2, plan.dag.nodes);
        const maxY = Math.max(...Array.from(shape.centers.values(), (p) => p.y));
        assert.equal(shape.height, maxY + 76);
        for (const b of plan.dag.atomic_bundles) {
          const enc = shape.enclosure(b.node_indices);
          const pts = b.node_indices.map((idx) => shape.centers.get(idx)!);
          assert.equal(enc.left, Math.min(...pts.map((p) => p.x)) - shape.halfWidth - 12);
          assert.equal(enc.top, Math.min(...pts.map((p) => p.y)) - 24 - 14);
        }
      }
    }
  }
});

test("RailMap topology handles 1-node edge case and 150-node multi-wave stress DAG with 100% parity", () => {
  const singlePlan = makeScaledPlan(1);
  const singleGraph = buildPlanGraph(singlePlan);
  assert.deepEqual(singleGraph.edges, []);
  assert.equal(singleGraph.upstreamNeighbors.get(0), "None");
  assert.equal(singleGraph.downstreamNeighbors.get(0), "None");

  const stressPlan = makeScaledPlan(150);
  const stressGraph = buildPlanGraph(stressPlan);
  const expectedEdges = refDependencies(stressPlan);
  assert.deepEqual(stressGraph.edges, expectedEdges);

  for (const selectedIdx of [0, 1, 74, 75, 149]) {
    const incident = (e: Edge) => e.from === selectedIdx || e.to === selectedIdx;
    const adj = stressGraph.adjacentByNode.get(selectedIdx);
    for (const n of stressPlan.dag.nodes) {
      const refNear = expectedEdges.some((e) => incident(e) && (e.from === n.idx || e.to === n.idx));
      const optNear = n.idx === selectedIdx ? (adj?.size ?? 0) > 0 : (adj?.has(n.idx) ?? false);
      assert.equal(optNear, refNear);
    }
    assert.equal(stressGraph.upstreamRelation.get(selectedIdx), refRelation(expectedEdges, selectedIdx, true));
    assert.equal(stressGraph.downstreamRelation.get(selectedIdx), refRelation(expectedEdges, selectedIdx, false));
  }
});

// ---------------------------------------------------------------------------
// 3. FleetToolbar parity: fixture 04, edge cases, and 5,000-row stress
// ---------------------------------------------------------------------------

test("FleetToolbar single-pass filter & subtotal match reference on fixture 04, edge cases, and 5,000 rows", () => {
  const datasets: readonly [string, readonly FleetPositionRow[]][] = [
    ["empty", []],
    ["single-unquoted", [partialFleet[0]!]],
    ["single-quoted", [fleet[3]!]],
    ["partialFleet-500", partialFleet],
    ["stress-5000", makeScaledFleet(partialFleet, 5000)],
  ];
  const views: readonly FleetToolbarView[] = ["All", "Review", "No exit"];
  const chains = ["", "base", "mainnet", "arbitrum"];
  const queries = [
    "",
    "   ",
    "chain:base",
    "protocol:aero",
    "risk:critical",
    "risk:unassessed",
    "gap>250",
    "gap>0",
    "gap>",
    "gap>notanumber",
    "chain:base gap>20 aave",
    "zzz-no-match",
  ];

  for (const [name, rows] of datasets) {
    const idx = buildFleetSearchIndex(rows);
    for (const view of views) {
      for (const chain of chains) {
        for (const query of queries) {
          const got = filterFleetToolbar(rows, idx, chain, query, view);
          const exp = refToolbar(rows, chain, query, view);
          assert.equal(got.quotedCount, exp.quotedCount, `${name} quotedCount`);
          assert.equal(got.quotedSubtotal, exp.quotedSubtotal, `${name} quotedSubtotal`);
          assert.deepEqual(got.viewCounts, exp.viewCounts, `${name} viewCounts`);
          assert.equal(got.rows.length, exp.rows.length, `${name} rows.length`);
          for (let i = 0; i < exp.rows.length; i += 1) {
            assert.equal(got.rows[i]!.positionId, exp.rows[i]!.positionId);
          }
        }
      }
    }
  }
});

// ---------------------------------------------------------------------------
// 4. FleetLedger parity: fixture 04, edge cases, ties, duplicate IDs, 5,000 rows
// ---------------------------------------------------------------------------

test("FleetLedger index-sort & O(N) moves match reference across all combinations and edge cases", () => {
  const sorts: readonly LedgerSort[] = ["markBase", "gapBps", "exitBase"];
  const filters = ["", "   ", "base", "aero", "critical", "unassessed", "zzz-none"];

  const nullAt3 = fleet.slice(0, 8).map((r, i) => (i === 3 ? { ...r, markBase: null, exitBase: null } : r));
  const tiedKeys = fleet.slice(0, 12).map((r, i) => ({
    ...r,
    positionId: `tie-${i}`,
    markBase: i === 3 ? 100 : i < 6 ? 200 : 100,
    exitBase: i === 3 ? 100 : i < 6 ? 200 : 100,
  }));

  const datasets: readonly [string, readonly FleetPositionRow[]][] = [
    ["empty", []],
    ["single", [fleet[0]!]],
    ["three-rows", fleet.slice(0, 3)],
    ["null-at-3", nullAt3],
    ["tied-keys", tiedKeys],
    ["fleet-500", fleet],
    ["partialFleet-500", partialFleet],
  ];

  for (const [name, snapshot] of datasets) {
    const idx = buildLedgerSearchIndex(snapshot);
    for (const updated of [false, true]) {
      for (const settled of [false, true]) {
        for (const sort of sorts) {
          for (const descending of [false, true]) {
            for (const filter of filters) {
              const got = computeFleetLedgerView(snapshot, idx, updated, settled, sort, descending, filter);
              const exp = refLedger(snapshot, updated, settled, sort, descending, filter);
              assert.equal(
                got.moves,
                exp.moves,
                `${name} moves mismatch u=${updated} s=${settled} sort=${sort} desc=${descending} f=${filter}`,
              );
              assert.equal(got.rows.length, exp.rows.length);
              for (let i = 0; i < exp.rows.length; i += 1) {
                assert.equal(got.rows[i]!.positionId, exp.rows[i]!.positionId);
                assert.equal(got.rows[i]!.markBase, exp.rows[i]!.markBase);
                assert.equal(got.rows[i]!.exitBase, exp.rows[i]!.exitBase);
              }
            }
          }
        }
      }
    }
  }

  // Stress: 5,000 rows
  const stressFleet = makeScaledFleet(fleet, 5000);
  const stressIdx = buildLedgerSearchIndex(stressFleet);
  for (const sort of sorts) {
    for (const descending of [false, true]) {
      for (const filter of ["", "base", "aero"]) {
        const got = computeFleetLedgerView(stressFleet, stressIdx, true, false, sort, descending, filter);
        const exp = refLedger(stressFleet, true, false, sort, descending, filter);
        assert.equal(got.moves, exp.moves);
        assert.equal(got.rows.length, exp.rows.length);
        assert.equal(got.rows[0]?.positionId, exp.rows[0]?.positionId);
        assert.equal(got.rows[got.rows.length - 1]?.positionId, exp.rows[exp.rows.length - 1]?.positionId);
      }
    }
  }
});

// ---------------------------------------------------------------------------
// 5. React SSR render parity (without browser globals)
// ---------------------------------------------------------------------------

test("React SSR renders HistoryChart, RailMap, FleetToolbar, and FleetLedger cleanly across options A/B/C", () => {
  const renderWrapped = (node: React.ReactElement) =>
    renderToStaticMarkup(
      React.createElement(PreferencesProvider, {
        initial: {
          scheme: "light",
          cvd: "off",
          contrast: "standard",
          density: "standard",
          locale: "en-US",
          baseCurrency: "USD",
        },
        children: React.createElement(GlowProvider, { children: node }),
      }),
    );

  for (const option of ["A", "B", "C"] as const) {
    const historyHtml = renderWrapped(React.createElement(HistoryChart, { option }));
    assert.ok(historyHtml.includes('role="slider"'));
    assert.ok(historyHtml.includes('data-series="mark"'));
    assert.ok(historyHtml.includes('data-series="exit"'));
    assert.ok(!historyHtml.includes("NaN"));

    const railHtml = renderWrapped(React.createElement(RailMap, { option }));
    assert.ok(railHtml.includes("Execution route"));
    assert.ok(railHtml.includes('data-step="2"'));
    assert.ok(!railHtml.includes("NaN"));

    const inspectorHtml = renderWrapped(
      React.createElement(RailMap, { option, family: "StepInspector" }),
    );
    assert.ok(inspectorHtml.includes("Operation detail"));

    const toolbarHtml = renderWrapped(React.createElement(FleetToolbar, { option }));
    assert.ok(toolbarHtml.includes("Position queue"));
    assert.ok(toolbarHtml.includes("Quoted subtotal"));

    const ledgerHtml = renderWrapped(React.createElement(FleetLedger, { option }));
    assert.ok(ledgerHtml.includes("Position ledger"));
    assert.ok(ledgerHtml.includes('role="grid"'));
  }
});
