import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { LiveGraphDto, LiveGraphEdgeDto, LiveGraphNodeDto } from "@/features/score/lsp/types";
import type { FleetPositionRow, ProtocolModuleEntry, StrataNodeData } from "@/lib/api/types";
import { strataPortfolio, studioFixtures } from "../../../stories/studio/shared/studioFixtures";
import { fleetPortfolio } from "../../../stories/studio/shared/studioFleetFixture";
import { buildGraphLookup, DependencyGraph, formatNodeParents, orderedNodes } from "./execution/DependencyGraph";
import { computeLineStarts, lineNumberAtOffset } from "./execution/HclEditor";
import {
  buildCatalogIndex,
  filterCatalogModules,
  modules,
  ProtocolCatalog,
  type CatalogContractBinding,
} from "./execution/ProtocolCatalog";
import { Attribution, buildReconciliationPreview } from "./financial/Attribution";
import {
  buildBranchIndex,
  ClaimTree,
  computeExpandableSet,
  computeVisibleBranches,
  type ClaimBranch,
} from "./portfolio/ClaimTree";
import { computeScatterLayout, FleetScatter } from "./portfolio/FleetScatter";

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

function makeNode(id: string, line: number | null): LiveGraphNodeDto {
  return {
    id,
    label: `label_${id}`,
    kind: "deposit",
    category: "action",
    chain: "base",
    protocol: "aave_v3",
    wave: 0,
    bundle_id: 0,
    stage: "TX",
    state: "ready",
    position_id: null,
    inputs: [],
    outputs: [],
    span:
      line === null
        ? null
        : {
            start_utf16: line * 10,
            end_utf16: line * 10 + 5,
            start_byte: line * 10,
            end_byte: line * 10 + 5,
            line,
            col: 1,
            end_line: line,
            end_col: 6,
            length: 5,
          },
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

function makeEdge(id: string, from: string, to: string): LiveGraphEdgeDto {
  return {
    id,
    from,
    to,
    kind: "asset_flow",
    label: null,
    asset: null,
    amount_display: null,
  };
}

function makeGraph(
  nodes: readonly LiveGraphNodeDto[],
  edges: readonly LiveGraphEdgeDto[],
  mode: LiveGraphDto["mode"] = "solved",
): LiveGraphDto {
  return {
    mode,
    plan_id: "0xplan",
    async_strategy: "parallel_pre_async",
    chains: ["base"],
    nodes,
    edges,
    bundles: [],
    boundaries: [],
    summary: {
      node_count: nodes.length,
      edge_count: edges.length,
      position_count: 0,
      action_count: nodes.length,
      wave_count: 1,
      bundle_count: 0,
      async_boundary_count: 0,
      chains: ["base"],
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };
}

function orderedNodesNaive(graph?: LiveGraphDto): readonly LiveGraphNodeDto[] {
  if (!graph || graph.mode !== "solved") return graph?.nodes ?? [];
  const remaining = new Set(graph.nodes.map((node) => node.id));
  const result: LiveGraphNodeDto[] = [];
  while (remaining.size) {
    const next = graph.nodes.find(
      (node) =>
        remaining.has(node.id) &&
        !graph.edges.some((edge) => edge.to === node.id && remaining.has(edge.from)),
    );
    if (!next) return graph.nodes;
    result.push(next);
    remaining.delete(next.id);
  }
  return result;
}

function assertDependencyGraphParity(graph?: LiveGraphDto) {
  const expected = orderedNodesNaive(graph);
  const actual = orderedNodes(graph);
  assert.deepEqual(
    actual.map((n) => n.id),
    expected.map((n) => n.id),
  );
  assert.deepEqual(actual, expected);

  const edges = graph?.edges ?? [];
  const lookup = buildGraphLookup(actual, edges);
  for (const edge of edges) {
    assert.equal(
      lookup.indexById.get(edge.from) ?? -1,
      expected.findIndex((n) => n.id === edge.from),
    );
    assert.equal(
      lookup.indexById.get(edge.to) ?? -1,
      expected.findIndex((n) => n.id === edge.to),
    );
    assert.equal(lookup.nodeById.get(edge.from)?.label, expected.find((n) => n.id === edge.from)?.label);
    assert.equal(lookup.nodeById.get(edge.to)?.label, expected.find((n) => n.id === edge.to)?.label);
  }
  for (const node of actual) {
    const expectedParents = edges
      .filter((e) => e.to === node.id)
      .map((e) => {
        const parent = expected.find((p) => p.id === e.from);
        return parent?.span ? "L" + parent.span.line : parent?.label;
      })
      .join(", ");
    assert.equal(formatNodeParents(node.id, lookup.incomingById, lookup.nodeById), expectedParents);
  }
}

test("DependencyGraph orderedNodes and lookups match naive cubic reference across 30 random DAGs", () => {
  for (let trial = 0; trial < 30; trial++) {
    const rng = mulberry32(1000 + trial * 37);
    const v = 2 + Math.floor(rng() * 45);
    const e = Math.floor(rng() * (v * 3));
    const perm = Array.from({ length: v }, (_, i) => i);
    for (let i = v - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = perm[i]!;
      perm[i] = perm[j]!;
      perm[j] = tmp;
    }
    const nodes = perm.map((rank, i) => makeNode(`n_${rank}`, i % 5 === 0 ? null : i + 1));
    const edges: LiveGraphEdgeDto[] = [];
    for (let i = 0; i < e; i++) {
      const a = Math.floor(rng() * (v - 1));
      const b = a + 1 + Math.floor(rng() * (v - 1 - a));
      edges.push(makeEdge(`e_${i}`, `n_${a}`, `n_${b}`));
    }
    assertDependencyGraphParity(makeGraph(nodes, edges));
  }
});

test("DependencyGraph handles cycles, duplicate edges, self-loops, dangling refs, and non-solved modes", () => {
  assertDependencyGraphParity(undefined);
  assertDependencyGraphParity(makeGraph([], []));
  assertDependencyGraphParity(makeGraph([makeNode("solo", 1)], []));
  assertDependencyGraphParity(makeGraph([makeNode("solo", 1)], [makeEdge("self", "solo", "solo")]));

  const nodes = [makeNode("c", 3), makeNode("a", 1), makeNode("b", null), makeNode("d", 4)];

  // Non-solved mode preserves raw node order
  assertDependencyGraphParity(makeGraph(nodes, [makeEdge("e1", "a", "c")], "ast_fallback"));
  assertDependencyGraphParity(makeGraph(nodes, [makeEdge("e1", "a", "c")], "empty"));

  // Cyclic fallback (partial cycle with acyclic prefix)
  assertDependencyGraphParity(
    makeGraph(nodes, [makeEdge("e0", "a", "b"), makeEdge("e1", "b", "c"), makeEdge("e2", "c", "b")]),
  );

  // Self-loop on multi-node graph triggers fallback to raw graph.nodes order
  assertDependencyGraphParity(
    makeGraph(nodes, [makeEdge("e0", "a", "b"), makeEdge("self", "d", "d")]),
  );

  // Duplicate edges between the same pair
  assertDependencyGraphParity(
    makeGraph(nodes, [
      makeEdge("e0", "b", "c"),
      makeEdge("e1", "b", "c"),
      makeEdge("e2", "b", "c"),
      makeEdge("e3", "a", "b"),
      makeEdge("e4", "d", "c"),
    ]),
  );

  // Dangling edge references (missing from, missing to, both missing)
  assertDependencyGraphParity(
    makeGraph(nodes, [
      makeEdge("d0", "missing_from", "c"),
      makeEdge("d1", "a", "missing_to"),
      makeEdge("d2", "ghost_a", "ghost_b"),
      makeEdge("real", "b", "c"),
      makeEdge("d3", "missing_from_2", "c"),
    ]),
  );

  // Duplicate node IDs defensive parity
  assertDependencyGraphParity(
    makeGraph(
      [makeNode("dup", 1), makeNode("other", 2), makeNode("dup", 99)],
      [makeEdge("e0", "other", "dup")],
    ),
  );
});

test("ProtocolCatalog index and filtering preserve exact module and binding order across all filter combos", () => {
  const chainNames = new Map([
    [1, "Mainnet"],
    [8453, "Base"],
    [10, "Optimism"],
    [42161, "Arbitrum"],
  ]);
  const rawBindings = studioFixtures.score.catalog.contract_bindings;

  function naiveBindings(
    entry: ProtocolModuleEntry,
    contractBindings: readonly CatalogContractBinding[],
  ): string[] {
    const keys = entry.protocols.map((p) => p.replaceAll("_", "-"));
    const contracts = contractBindings.filter((c) => keys.includes(c.protocol));
    return [...new Set(contracts.map((c) => chainNames.get(c.chain_id) ?? String(c.chain_id)))];
  }

  function assertCatalogParity(
    entries: readonly ProtocolModuleEntry[],
    contractBindings: readonly CatalogContractBinding[],
  ) {
    const index = buildCatalogIndex(entries, contractBindings);
    for (const m of entries) {
      const expected = naiveBindings(m, contractBindings);
      assert.deepEqual(index.bindingsById.get(m.id), expected);
      assert.equal(index.bindingsLabelById.get(m.id), expected.join(", "));
    }

    const queries = ["", "aave", "  PENDLE  ", "base", "protocol", "v3", "nonexistent_xyz"];
    const kinds = ["", "protocol", "archetype", "provider", "catalog"];
    const chains = ["base", "mainnet", "optimism", "arbitrum", "999999", "BASE"];
    const compatOpts = [false, true];

    for (const query of queries) {
      for (const kind of kinds) {
        for (const chain of chains) {
          for (const compatible of compatOpts) {
            const expected = entries.filter(
              (m) =>
                (!kind || m.kind === kind) &&
                (!compatible || naiveBindings(m, contractBindings).some((n) => n.toLowerCase() === chain)) &&
                [m.id, m.path, ...m.protocols].join(" ").toLowerCase().includes(query.trim().toLowerCase()),
            );
            const actual = filterCatalogModules(entries, index, { kind, compatible, chain, query });
            assert.deepEqual(
              actual.map((m) => m.id),
              expected.map((m) => m.id),
            );
          }
        }
      }
    }
  }

  // Real repo fixture (40 modules, 197 contract bindings)
  assertCatalogParity(modules, rawBindings);

  // Synthetic multi-protocol entries where contract_bindings order differs from entry.protocols order
  const baseModule = modules[0]!;
  const syntheticModules: ProtocolModuleEntry[] = [
    { ...baseModule, id: "multi_rev", path: "protocols/multi_rev.hcl", protocols: ["alpha_one", "beta_two"] },
    { ...baseModule, id: "dup_keys", path: "protocols/dup_keys.hcl", protocols: ["alpha_one", "alpha-one", "gamma_three"] },
    { ...baseModule, id: "empty_proto", path: "protocols/empty.hcl", protocols: [] },
    { ...baseModule, id: "unknown_chain", path: "protocols/unknown.hcl", protocols: ["delta_four"] },
  ];
  const syntheticBindings: CatalogContractBinding[] = [
    { protocol: "beta-two", chain_id: 8453 },
    { protocol: "gamma-three", chain_id: 10 },
    { protocol: "alpha-one", chain_id: 1 },
    { protocol: "beta-two", chain_id: 42161 },
    { protocol: "delta-four", chain_id: 999999 },
    { protocol: "alpha-one", chain_id: 8453 },
  ];
  assertCatalogParity(syntheticModules, syntheticBindings);
});

test("ClaimTree expandableSet, visible rows, and aria-expanded state match naive reference", () => {
  function flattenTree(nodes: readonly StrataNodeData[], parents: StrataNodeData[] = []): ClaimBranch[] {
    return nodes.flatMap((node) => [{ node, parents }, ...flattenTree(node.children, [...parents, node])]);
  }

  function assertClaimTreeParity(branches: readonly ClaimBranch[], collapsed: readonly StrataNodeData[]) {
    const naiveExpandable = branches.filter(({ node }) =>
      branches.some((b) => b.parents.at(-1) === node),
    );
    const naiveVisible = branches.filter(
      ({ parents }) => !parents.some((parent) => collapsed.includes(parent)),
    );
    const naiveAriaExpanded = naiveVisible.map(({ node }) =>
      naiveExpandable.some((b) => b.node === node) ? !collapsed.includes(node) : undefined,
    );

    const expandableSet = computeExpandableSet(branches);
    const collapsedSet = new Set(collapsed);
    const visible = computeVisibleBranches(branches, collapsedSet);
    const ariaExpanded = visible.map(({ node }) =>
      expandableSet.has(node) ? !collapsedSet.has(node) : undefined,
    );

    assert.deepEqual(
      visible.map((b) => b.node.positionId),
      naiveVisible.map((b) => b.node.positionId),
    );
    assert.deepEqual(ariaExpanded, naiveAriaExpanded);

    const byNode = buildBranchIndex(branches);
    for (const branch of branches) {
      assert.equal(byNode.get(branch.node), branches.find((b) => b.node === branch.node));
    }
  }

  // 1. Real strataPortfolio layers & owned-groups
  const realLayers = flattenTree(strataPortfolio.strataTree);
  const realOwned = realLayers.filter(({ node }) => !node.isLookThroughOnly);
  const realGroups = realOwned.flatMap(({ node, parents }) => {
    const path = [node, ...parents.toReversed()];
    return path.map((layer, depth) => ({ node: layer, parents: path.slice(0, depth) }));
  });
  for (const branches of [realLayers, realGroups]) {
    assertClaimTreeParity(branches, []);
    const allExpandable = [...computeExpandableSet(branches)];
    assertClaimTreeParity(branches, allExpandable);
    for (let i = 0; i < allExpandable.length; i++) {
      assertClaimTreeParity(branches, allExpandable.slice(0, i + 1));
    }
  }

  // 2. Deep synthetic nested tree (depth 6, 400 nodes) with partial & nested collapses
  let nextId = 0;
  function makeSyntheticNode(depth: number, budget: number): StrataNodeData {
    const id = nextId++;
    const children: StrataNodeData[] = [];
    let rem = budget - 1;
    if (depth < 6 && rem > 0) {
      const fanout = Math.min(3, rem);
      const base = Math.floor(rem / fanout);
      let extra = rem % fanout;
      for (let i = 0; i < fanout; i++) {
        const take = base + (extra-- > 0 ? 1 : 0);
        if (take > 0) children.push(makeSyntheticNode(depth + 1, take));
      }
    }
    return {
      positionId: `syn_${id}`,
      label: `Claim ${id}`,
      chain: "base",
      layerKind: depth === 0 ? "root" : "vault",
      isLookThroughOnly: depth > 0,
      markBase: 1000,
      exitBase: 990,
      gapBps: 50,
      maturityDate: null,
      riskFlags: [],
      children,
    } as unknown as StrataNodeData;
  }
  const deepRoots = [makeSyntheticNode(0, 200), makeSyntheticNode(0, 200)];
  const deepBranches = flattenTree(deepRoots);
  const partialCollapsed = deepBranches
    .filter((_, idx) => idx % 7 === 0 || idx % 13 === 0)
    .map((b) => b.node);
  assertClaimTreeParity(deepBranches, []);
  assertClaimTreeParity(deepBranches, partialCollapsed);
  assertClaimTreeParity(deepBranches, [...computeExpandableSet(deepBranches)]);
});

test("Attribution buildReconciliationPreview matches live CSV/JSON parsing across null, CSV, and JSON", () => {
  const analysis = studioFixtures.history.analysis;
  const partial = analysis.export.series.filter((c) => c.completeness !== "complete");
  const partialHash = partial[0]?.block_hash;

  const expectedRows = analysis.reconciliation_csv.trimEnd().split(/\r?\n/).slice(1);
  const expectedJson = JSON.parse(analysis.reconciliation_json) as typeof analysis.export;
  const expectedCsvPreview =
    partialHash === undefined ? undefined : expectedRows.find((r) => r.includes(partialHash));
  const expectedJsonPreview =
    partialHash === undefined
      ? undefined
      : JSON.stringify(
          expectedJson.series.find((c) => c.block_hash === partialHash),
          null,
          2,
        );

  const actual = buildReconciliationPreview(
    analysis.reconciliation_csv,
    analysis.reconciliation_json,
    partialHash,
  );
  assert.equal(actual.csvCount, expectedRows.length);
  assert.equal(actual.jsonCount, expectedJson.series.length);
  assert.equal(actual.csvPreview, expectedCsvPreview);
  assert.equal(actual.jsonPreview, expectedJsonPreview);

  // Verify null / CSV / JSON format selection parity
  for (const format of [null, "CSV", "JSON"] as const) {
    const rendered =
      format === null ? null : format === "CSV" ? actual.csvPreview : actual.jsonPreview;
    const naiveRendered =
      format === null ? null : format === "CSV" ? expectedCsvPreview : expectedJsonPreview;
    assert.equal(rendered, naiveRendered);
  }

  // Verify CRLF line endings & undefined partial hash edge cases
  const crlfCsv = "col1,block_hash\r\n1,0xaaa\r\n2,0xbbb\r\n";
  const miniJson = JSON.stringify({
    ...analysis.export,
    series: [
      { ...analysis.export.series[0]!, block_hash: "0xaaa" },
      { ...analysis.export.series[0]!, block_hash: "0xbbb" },
    ],
  });
  const crlfPreview = buildReconciliationPreview(crlfCsv, miniJson, "0xbbb");
  assert.equal(crlfPreview.csvCount, 2);
  assert.equal(crlfPreview.jsonCount, 2);
  assert.equal(crlfPreview.csvPreview, "2,0xbbb");
  assert.ok(crlfPreview.jsonPreview?.includes('"block_hash": "0xbbb"'));

  const noPartial = buildReconciliationPreview(crlfCsv, miniJson, undefined);
  assert.equal(noPartial.csvCount, 2);
  assert.equal(noPartial.jsonCount, 2);
  assert.equal(noPartial.csvPreview, undefined);
  assert.equal(noPartial.jsonPreview, undefined);
});

test("FleetScatter computeScatterLayout matches naive O(A^2) alert clustering and nominal binning", () => {
  function naiveScatterLayout(
    pts: readonly FleetPositionRow[],
    width: number,
    height: number,
    capValue: number,
  ) {
    const left = 37;
    const right = width - 16;
    const floor = height - 29;
    const x = (amount: number) => left + ((right - left) * Math.log(amount / 2000)) / Math.log(160000 / 2000);
    const y = (gap: number) => floor - (gap * (floor - 40)) / 320;
    const marks = pts.map((p) => ({ row: p, x: x(p.markBase!), y: y(p.gapBps!) }));
    const bins = new Map<string, typeof marks>();
    const alerts: (typeof marks)[] = [];
    for (const mark of marks) {
      if (mark.row.exceptionNote || mark.row.gapBps! > capValue) {
        const neighbor = alerts.find(
          (group) =>
            Math.abs(group[0]!.x - mark.x) < 12 &&
            group[0]!.row.riskBand === mark.row.riskBand &&
            group[0]!.y === mark.y,
        );
        if (neighbor) neighbor.push(mark);
        else alerts.push([mark]);
        continue;
      }
      const key = Math.floor(mark.x / 12) + "/" + Math.floor(mark.y / 10);
      const bin = bins.get(key);
      if (bin) bin.push(mark);
      else bins.set(key, [mark]);
    }
    const clusters = [...bins.values()];
    const densest = Math.max(...clusters.map((g) => g.length));
    const nominal = clusters.reduce((sum, g) => sum + g.length, 0);
    const maxAlerts = Math.max(...alerts.map((g) => g.length));
    return { marks, clusters, alerts, densest, nominal, maxAlerts };
  }

  function assertScatterParity(
    pts: readonly FleetPositionRow[],
    width: number,
    height: number,
    capValue: number,
  ) {
    const expected = naiveScatterLayout(pts, width, height, capValue);
    const actual = computeScatterLayout(pts, width, height, capValue);

    assert.equal(actual.densest, expected.densest);
    assert.equal(actual.nominal, expected.nominal);
    assert.equal(actual.maxAlerts, expected.maxAlerts);
    assert.deepEqual(
      actual.marks.map((m) => [m.row.positionId, m.x, m.y]),
      expected.marks.map((m) => [m.row.positionId, m.x, m.y]),
    );
    assert.deepEqual(
      actual.clusters.map((g) => g.map((m) => m.row.positionId)),
      expected.clusters.map((g) => g.map((m) => m.row.positionId)),
    );
    assert.deepEqual(
      actual.alerts.map((g) => g.map((m) => m.row.positionId)),
      expected.alerts.map((g) => g.map((m) => m.row.positionId)),
    );
    for (let i = 0; i < actual.marks.length; i++) {
      const expectedIdx = expected.alerts.findIndex((g) => g.includes(expected.marks[i]!));
      assert.equal(actual.alertGroupByMarkIndex[i], expectedIdx);
    }
  }

  // 1. Real fleet fixture across mobile, desktop, wide, and Option C heights
  const realPoints = fleetPortfolio.fleetRows
    .filter((row) => row.markBase !== null && row.markBase > 0 && row.gapBps !== null)
    .sort((a, b) => a.markBase! - b.markBase!);
  assertScatterParity(realPoints, 390, 280, 150);
  assertScatterParity(realPoints, 600, 334, 150);
  assertScatterParity(realPoints, 600, 225, 150);
  assertScatterParity(realPoints, 1100, 334, 150);

  // 2. Adversarial unsorted tie-breaking + empty cluster/alert cases
  const template = realPoints[0]!;
  const adversarial: FleetPositionRow[] = [
    { ...template, positionId: "a0", markBase: 2000, gapBps: 200, riskBand: "critical", exceptionNote: "e" },
    { ...template, positionId: "a1", markBase: 4000, gapBps: 200, riskBand: "critical", exceptionNote: "e" },
    { ...template, positionId: "a2", markBase: 2600, gapBps: 200, riskBand: "critical", exceptionNote: "e" },
    { ...template, positionId: "a3", markBase: 3200, gapBps: 200, riskBand: "critical", exceptionNote: "e" },
    { ...template, positionId: "a4", markBase: 2600, gapBps: 200, riskBand: "elevated", exceptionNote: "e" },
    { ...template, positionId: "a5", markBase: 2600, gapBps: 201, riskBand: "critical", exceptionNote: "e" },
  ];
  assertScatterParity(adversarial, 200, 334, 150); // no nominal clusters (densest === -Infinity)
  assertScatterParity(
    [{ ...template, positionId: "nom0", markBase: 10000, gapBps: 20, riskBand: "nominal", exceptionNote: null }],
    600,
    334,
    150,
  ); // no alerts (maxAlerts === -Infinity)

  // 3. Stress workload (1,500 points, 70% alerts)
  const rng = mulberry32(999);
  const bands = ["nominal", "caution", "elevated", "critical"] as const;
  const stress: FleetPositionRow[] = [];
  for (let i = 0; i < 1500; i++) {
    const isAlert = rng() < 0.7;
    stress.push({
      ...template,
      positionId: `s_${i}`,
      markBase: 2000 + Math.floor(rng() * 150000),
      gapBps: isAlert ? 200 + Math.floor(rng() * 80) : Math.floor(rng() * 140),
      riskBand: bands[Math.floor(rng() * bands.length)]!,
      exceptionNote: isAlert ? "alert" : null,
    });
  }
  assertScatterParity(stress, 600, 334, 150);
});

test("HclEditor computeLineStarts and lineNumberAtOffset match slice/split across normal and stress inputs", () => {
  function assertSourceParity(source: string, offsets: readonly number[]) {
    const lineStarts = computeLineStarts(source);
    assert.equal(lineStarts.length, source.split("\n").length);
    for (const cursor of offsets) {
      const expected = source.slice(0, cursor).split("\n").length;
      const actual = lineNumberAtOffset(lineStarts, cursor, source.length);
      assert.equal(actual, expected, `cursor=${cursor} sourceLen=${source.length}`);
    }
  }

  const smallCases = [
    "",
    "single line without newline",
    "\n",
    "\n\n\n",
    "abc\ndef",
    "abc\ndef\n",
    "line1\r\nline2\r\nline3",
    studioFixtures.score.starter_strategy_hcl,
    studioFixtures.score.diagnostic_sample_hcl,
  ];
  for (const src of smallCases) {
    const offsets: number[] = [-src.length - 5, -10, -1, 0, src.length, src.length + 1, src.length + 100];
    for (let i = 0; i <= src.length; i += Math.max(1, Math.floor(src.length / 200))) {
      offsets.push(i);
    }
    // Check every newline boundary explicitly
    let pos = 0;
    while (true) {
      const nl = src.indexOf("\n", pos);
      if (nl === -1) break;
      if (nl > 0) offsets.push(nl - 1);
      offsets.push(nl, nl + 1);
      pos = nl + 1;
    }
    assertSourceParity(src, offsets);
  }

  // Stress 5,000-line HCL source
  const stressSource = Array.from(
    { length: 5000 },
    (_, i) => `position "pos_${i}" { chain = "base" amount = ${i + 1} }`,
  ).join("\n");
  const stressOffsets = Array.from(
    { length: 120 },
    (_, i) => Math.floor((i * (stressSource.length + 20)) / 120) - 10,
  );
  assertSourceParity(stressSource, stressOffsets);
});

test("Studio optimized components render valid SSR markup with expected ARIA and data counts", () => {
  const wrap = (child: React.ReactElement) =>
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
        children: child,
      }),
    );

  // DependencyGraph SSR (shim matchMedia cleanly and restore)
  const prevMatchMedia = globalThis.matchMedia;
  (globalThis as unknown as { matchMedia: typeof globalThis.matchMedia }).matchMedia = () =>
    ({
      matches: true,
      media: "",
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList;
  try {
    const graphHtml = wrap(
      React.createElement(DependencyGraph, {
        option: "A",
        graph: makeGraph([makeNode("b", 2), makeNode("a", 1)], [makeEdge("e1", "a", "b")]),
        stale: false,
        selected: "a",
        go: () => {},
      }),
    );
    assert.ok(graphHtml.includes("2 nodes · 1 dependencies"));
    assert.ok(graphHtml.includes("Requires L1"));
    assert.ok(graphHtml.indexOf("label_a") < graphHtml.indexOf("label_b"));
  } finally {
    (globalThis as unknown as { matchMedia: typeof globalThis.matchMedia }).matchMedia = prevMatchMedia;
  }

  // ProtocolCatalog SSR (Option B renders precomputed chain binding labels)
  const catalogHtml = wrap(
    React.createElement(ProtocolCatalog, {
      option: "B",
      chain: "base",
      source: "",
      insert: () => {},
    }),
  );
  assert.ok(catalogHtml.includes(`${modules.length} / ${modules.length}`));
  assert.ok(catalogHtml.includes("Recorded on "));

  // ClaimTree SSR (Option A layers and Option B owned groups)
  const claimLayersHtml = wrap(React.createElement(ClaimTree, { option: "A" }));
  assert.ok(claimLayersHtml.includes('role="treegrid"'));
  assert.ok(claimLayersHtml.includes('aria-expanded="true"'));
  const claimGroupsHtml = wrap(React.createElement(ClaimTree, { option: "B" }));
  assert.ok(claimGroupsHtml.includes("Owned claims"));

  // Attribution SSR (hoisted reconciliation counts)
  const attrHtml = wrap(React.createElement(Attribution, { option: "A" }));
  const expectedRec = buildReconciliationPreview(
    studioFixtures.history.analysis.reconciliation_csv,
    studioFixtures.history.analysis.reconciliation_json,
    undefined,
  );
  assert.ok(attrHtml.includes(`${expectedRec.csvCount} CSV records · ${expectedRec.jsonCount} JSON checkpoints`));

  // FleetScatter SSR (memoized spatial-bucket layout)
  const scatterHtml = wrap(React.createElement(FleetScatter, { option: "A" }));
  assert.ok(scatterHtml.includes('role="slider"'));
  assert.ok(scatterHtml.includes("● Nominal "));
});
