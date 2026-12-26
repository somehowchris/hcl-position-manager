import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { GlowProvider } from "@/components/glacier/GlowProvider";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import {
  RAIL_LANE_HEIGHT,
  RAIL_NODE_GAP_X,
  RAIL_NODE_H,
  RAIL_NODE_TOP,
  RAIL_NODE_W,
  RAIL_ORIGIN_X,
} from "@/lib/api/adapters";
import type {
  RailAsyncBoundaryData,
  RailBundleData,
  RailDagData,
  RailEdgeData,
  RailNodeData,
} from "@/lib/api/types";
import { RailMapView } from "./RailMapView";

type AsyncStrategy = RailDagData["asyncStrategy"];

interface DerivedGraphResult {
  readonly nodes: readonly RailNodeData[];
  readonly edges: readonly RailEdgeData[];
  readonly bundles: readonly RailBundleData[];
  readonly boundaries: readonly RailAsyncBoundaryData[];
  readonly worldWidth: number;
}

const ASYNC_BOUNDARY_DEP = "Async boundary";

function makeNode(
  id: string,
  stepIndex: number,
  chain: string,
  wave: number,
  col: number,
  laneIdx: number,
  kind = "swap",
  dependsOn: readonly string[] = [],
): RailNodeData {
  return {
    id,
    stepIndex,
    kind,
    label: `Step ${id}`,
    protocol: "aave_v3",
    chain,
    wave,
    bundleId: null,
    stage: "TX",
    status: "simulated",
    tokenIn: "100 USDC",
    tokenOut: "99 WETH",
    valueBase: "100.00",
    baseCurrency: "USDC",
    x: RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X),
    y: RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT,
    dependsOn,
    abiCall: null,
    bundleCalldataHash: null,
    executionTarget: null,
  };
}

function makeBoundary(id: string, label: string, x: number, y: number): RailAsyncBoundaryData {
  return {
    id,
    label,
    protocol: "across",
    status: "bridge-pending",
    scheduledEta: "2m",
    actualElapsed: "0s",
    x,
    y,
  };
}

function buildSyntheticDag(nodeCount: number, boundaryCount: number): RailDagData {
  const chains = ["Ethereum", "Arbitrum", "Base", "Optimism"];
  const nodes: RailNodeData[] = [];
  const edges: RailEdgeData[] = [];
  const bundles: RailBundleData[] = [];
  const boundaries: RailAsyncBoundaryData[] = [];

  for (let i = 0; i < nodeCount; i++) {
    const laneIdx = i % chains.length;
    const chain = chains[laneIdx] ?? "Ethereum";
    const isBridge = i > 0 && i % 10 === 2 && laneIdx === 0;
    const wave = i % 3 === 0 ? 0 : 1;
    const dependsOn = i % 5 === 0 ? [] : i > 0 ? [`n-${i - 1}`] : [];
    nodes.push(
      makeNode(
        `n-${i}`,
        i,
        chain,
        wave,
        Math.floor(i / chains.length),
        laneIdx,
        isBridge ? "bridge" : "swap",
        dependsOn,
      ),
    );
    if (i > 0 && i % 4 !== 0) {
      edges.push({
        id: `e-ord-${i}`,
        from: `n-${i - 1}`,
        to: `n-${i}`,
        kind: "order",
        live: false,
      });
    }
  }

  for (let b = 0; b < boundaryCount; b++) {
    const srcIdx = (b * 2) % Math.max(1, nodeCount);
    const dstIdx = (b * 2 + 1) % Math.max(1, nodeCount);
    const srcNode = nodes[srcIdx];
    const dstNode = nodes[dstIdx];
    edges.push({
      id: `e-bridge-${b}`,
      from: srcNode?.id ?? "n-0",
      to: dstNode?.id ?? "n-0",
      kind: "async_bridge",
      live: false,
    });
    const label =
      b % 11 === 0
        ? "UnmatchedChain → UnknownChain"
        : b % 13 === 0
          ? "NoArrowBoundary"
          : b % 17 === 0
            ? `${srcNode?.chain ?? "Ethereum"} → ${dstNode?.chain ?? "Arbitrum"} → Extra`
            : `${srcNode?.chain ?? "Ethereum"} → ${dstNode?.chain ?? "Arbitrum"}`;
    boundaries.push(makeBoundary(`ab-${b}`, label, 120 + b * 20, 100));
  }

  const bundleSize = Math.max(1, Math.min(8, Math.floor(nodeCount / 4)));
  for (let start = 0; start < nodeCount; start += bundleSize * 2) {
    const memberIds: string[] = [];
    for (let k = 0; k < bundleSize && start + k < nodeCount; k++) {
      memberIds.push(`n-${start + k}`);
    }
    memberIds.push("missing-node-id");
    bundles.push({
      id: `bundle-${start}`,
      label: `Bundle ${start}`,
      chain: chains[start % chains.length] ?? "Ethereum",
      wave: 0,
      target: "multicall3",
      x: 0,
      y: 0,
      width: 200,
      height: RAIL_NODE_H + 38,
      nodeIds: memberIds,
    });
  }
  bundles.push({
    id: "bundle-empty",
    label: "Empty",
    chain: "Ethereum",
    wave: 0,
    target: "multicall3",
    x: 0,
    y: 0,
    width: 100,
    height: RAIL_NODE_H + 38,
    nodeIds: ["nonexistent-a", "nonexistent-b"],
  });

  return {
    planId: "plan-linear-test",
    asyncStrategy: "parallel_pre_async",
    chains,
    nodes,
    edges,
    bundles,
    boundaries,
    worldWidth: 1600,
    worldHeight: chains.length * RAIL_LANE_HEIGHT,
  };
}

function deriveGraphReference(dag: RailDagData, strategy: AsyncStrategy): DerivedGraphResult {
  const firstChain = dag.chains[0];
  const bridgeEdge = dag.edges.find((e) => e.kind === "async_bridge");
  const bridgeNode =
    dag.nodes.find((n) => n.id === bridgeEdge?.from) ??
    dag.nodes.find((n) => n.kind === "bridge") ??
    null;
  const bridgeCol = bridgeNode
    ? Math.round((bridgeNode.x - RAIL_ORIGIN_X) / (RAIL_NODE_W + RAIL_NODE_GAP_X))
    : 2;

  const shiftedIds = new Set<string>();
  const updatedNodes: RailNodeData[] = dag.nodes.map((n) => {
    if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave === 0) {
      shiftedIds.add(n.id);
      return {
        ...n,
        wave: 1,
        dependsOn: n.dependsOn.length > 0 ? n.dependsOn : [ASYNC_BOUNDARY_DEP],
      };
    }
    if (
      strategy === "parallel_pre_async" &&
      n.chain !== firstChain &&
      n.wave === 1 &&
      n.dependsOn.length === 0
    ) {
      return { ...n, wave: 0 };
    }
    return n;
  });

  const derivedEdges: RailEdgeData[] = [...dag.edges];
  if (strategy === "sequential_source_first" && bridgeNode) {
    for (const shiftedId of shiftedIds) {
      const hasIncoming = derivedEdges.some((e) => e.to === shiftedId);
      if (!hasIncoming) {
        derivedEdges.push({
          id: `e-seq-${bridgeNode.id}-${shiftedId}`,
          from: bridgeNode.id,
          to: shiftedId,
          kind: "order",
          live: false,
        });
      }
    }
  }

  const laneCursors = new Map<string, number>();
  const colById = new Map<string, number>();
  const chainById = new Map<string, string>();
  for (const n of updatedNodes) chainById.set(n.id, n.chain);

  const laidOutNodes: RailNodeData[] = updatedNodes.map((n) => {
    const laneIdx = Math.max(0, dag.chains.indexOf(n.chain));
    let col = laneCursors.get(n.chain) ?? 0;
    if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave >= 1) {
      col = Math.max(col, bridgeCol);
    }
    for (const e of derivedEdges) {
      if (e.to !== n.id) continue;
      const srcCol = colById.get(e.from);
      if (srcCol === undefined) continue;
      const sameLane = chainById.get(e.from) === n.chain;
      col = Math.max(col, sameLane ? srcCol + 1 : srcCol);
    }
    colById.set(n.id, col);
    laneCursors.set(n.chain, col + 1);
    return {
      ...n,
      x: RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X),
      y: RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT,
    };
  });

  const nodeLookup = new Map<string, RailNodeData>();
  for (const n of laidOutNodes) nodeLookup.set(n.id, n);

  const derivedBundles: RailBundleData[] = dag.bundles
    .map((b) => {
      const members = b.nodeIds
        .map((id) => nodeLookup.get(id))
        .filter((n): n is RailNodeData => n !== undefined);
      if (members.length === 0) return null;
      const minX = Math.min(...members.map((m) => m.x));
      const maxX = Math.max(...members.map((m) => m.x + RAIL_NODE_W));
      const minY = Math.min(...members.map((m) => m.y));
      const wave = Math.max(...members.map((m) => m.wave));
      return {
        ...b,
        wave,
        x: minX - 16,
        y: minY - 26,
        width: maxX - minX + 32,
        height: RAIL_NODE_H + 38,
      };
    })
    .filter((b): b is RailBundleData => b !== null);

  const asyncBridgeEdges = derivedEdges.filter((e) => e.kind === "async_bridge");
  const usedEdgeIds = new Set<string>();
  const derivedBoundaries: RailAsyncBoundaryData[] = dag.boundaries.map((ab, idx) => {
    const [srcLabel = "", dstLabel = ""] = ab.label.split("→").map((s) => s.trim().toLowerCase());
    const matchedEdge =
      asyncBridgeEdges.find((e) => {
        if (usedEdgeIds.has(e.id)) return false;
        const s = nodeLookup.get(e.from);
        const d = nodeLookup.get(e.to);
        return (
          s !== undefined &&
          d !== undefined &&
          s.chain.toLowerCase() === srcLabel &&
          d.chain.toLowerCase() === dstLabel
        );
      }) ??
      asyncBridgeEdges[idx] ??
      null;
    if (matchedEdge) usedEdgeIds.add(matchedEdge.id);
    const srcNode = matchedEdge ? nodeLookup.get(matchedEdge.from) : null;
    const dstNode = matchedEdge ? nodeLookup.get(matchedEdge.to) : null;
    const midX =
      srcNode && dstNode
        ? (srcNode.x + dstNode.x) / 2 + RAIL_NODE_W / 2
        : srcNode
          ? srcNode.x + RAIL_NODE_W / 2
          : ab.x;
    const midY =
      srcNode && dstNode
        ? (srcNode.y + RAIL_NODE_H + dstNode.y) / 2
        : RAIL_LANE_HEIGHT + 4;
    return {
      ...ab,
      x: midX,
      y: midY,
    };
  });

  const maxNodeX = Math.max(...laidOutNodes.map((n) => n.x + RAIL_NODE_W));
  return {
    nodes: laidOutNodes,
    edges: derivedEdges,
    bundles: derivedBundles,
    boundaries: derivedBoundaries,
    worldWidth: maxNodeX + 40,
  };
}

function deriveGraphLinear(dag: RailDagData, strategy: AsyncStrategy): DerivedGraphResult {
  const firstChain = dag.chains[0];
  const bridgeEdge = dag.edges.find((e) => e.kind === "async_bridge");
  const bridgeNode =
    dag.nodes.find((n) => n.id === bridgeEdge?.from) ??
    dag.nodes.find((n) => n.kind === "bridge") ??
    null;
  const bridgeCol = bridgeNode
    ? Math.round((bridgeNode.x - RAIL_ORIGIN_X) / (RAIL_NODE_W + RAIL_NODE_GAP_X))
    : 2;

  const shiftedIds = new Set<string>();
  const updatedNodes: RailNodeData[] = dag.nodes.map((n) => {
    if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave === 0) {
      shiftedIds.add(n.id);
      return {
        ...n,
        wave: 1,
        dependsOn: n.dependsOn.length > 0 ? n.dependsOn : [ASYNC_BOUNDARY_DEP],
      };
    }
    if (
      strategy === "parallel_pre_async" &&
      n.chain !== firstChain &&
      n.wave === 1 &&
      n.dependsOn.length === 0
    ) {
      return { ...n, wave: 0 };
    }
    return n;
  });

  const derivedEdges: RailEdgeData[] = [...dag.edges];
  const incomingByTarget = new Map<string, RailEdgeData[]>();
  for (const e of derivedEdges) {
    const list = incomingByTarget.get(e.to);
    if (list !== undefined) {
      list.push(e);
    } else {
      incomingByTarget.set(e.to, [e]);
    }
  }
  if (strategy === "sequential_source_first" && bridgeNode) {
    for (const shiftedId of shiftedIds) {
      if (!incomingByTarget.has(shiftedId)) {
        const orderEdge: RailEdgeData = {
          id: `e-seq-${bridgeNode.id}-${shiftedId}`,
          from: bridgeNode.id,
          to: shiftedId,
          kind: "order",
          live: false,
        };
        derivedEdges.push(orderEdge);
        incomingByTarget.set(shiftedId, [orderEdge]);
      }
    }
  }

  const chainIndexByName = new Map<string, number>();
  for (let i = 0; i < dag.chains.length; i++) {
    const chain = dag.chains[i];
    if (chain !== undefined && !chainIndexByName.has(chain)) {
      chainIndexByName.set(chain, i);
    }
  }
  const laneCursors = new Map<string, number>();
  const colById = new Map<string, number>();
  const chainById = new Map<string, string>();
  for (const n of updatedNodes) chainById.set(n.id, n.chain);

  const nodeLookup = new Map<string, RailNodeData>();
  let maxNodeX = Number.NEGATIVE_INFINITY;
  const laidOutNodes: RailNodeData[] = updatedNodes.map((n) => {
    const laneIdx = chainIndexByName.get(n.chain) ?? 0;
    let col = laneCursors.get(n.chain) ?? 0;
    if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave >= 1) {
      col = Math.max(col, bridgeCol);
    }
    const incoming = incomingByTarget.get(n.id);
    if (incoming !== undefined) {
      for (const e of incoming) {
        const srcCol = colById.get(e.from);
        if (srcCol === undefined) continue;
        const sameLane = chainById.get(e.from) === n.chain;
        col = Math.max(col, sameLane ? srcCol + 1 : srcCol);
      }
    }
    colById.set(n.id, col);
    laneCursors.set(n.chain, col + 1);
    const x = RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X);
    const y = RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT;
    maxNodeX = Math.max(maxNodeX, x + RAIL_NODE_W);
    const laidOut: RailNodeData = {
      ...n,
      x,
      y,
    };
    nodeLookup.set(laidOut.id, laidOut);
    return laidOut;
  });

  const derivedBundles: RailBundleData[] = [];
  for (const b of dag.bundles) {
    let memberCount = 0;
    let minX = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let wave = Number.NEGATIVE_INFINITY;
    for (const id of b.nodeIds) {
      const member = nodeLookup.get(id);
      if (member === undefined) continue;
      memberCount += 1;
      minX = Math.min(minX, member.x);
      maxX = Math.max(maxX, member.x + RAIL_NODE_W);
      minY = Math.min(minY, member.y);
      wave = Math.max(wave, member.wave);
    }
    if (memberCount === 0) continue;
    derivedBundles.push({
      ...b,
      wave,
      x: minX - 16,
      y: minY - 26,
      width: maxX - minX + 32,
      height: RAIL_NODE_H + 38,
    });
  }

  const asyncBridgeEdges: RailEdgeData[] = [];
  const bridgeEdgesByPair = new Map<string, RailEdgeData[]>();
  for (const e of derivedEdges) {
    if (e.kind !== "async_bridge") continue;
    asyncBridgeEdges.push(e);
    const s = nodeLookup.get(e.from);
    const d = nodeLookup.get(e.to);
    if (s !== undefined && d !== undefined) {
      const pairKey = `${s.chain.toLowerCase()}\0${d.chain.toLowerCase()}`;
      const bucket = bridgeEdgesByPair.get(pairKey);
      if (bucket !== undefined) {
        bucket.push(e);
      } else {
        bridgeEdgesByPair.set(pairKey, [e]);
      }
    }
  }
  const usedEdgeIds = new Set<string>();
  const pairCursor = new Map<string, number>();
  const derivedBoundaries: RailAsyncBoundaryData[] = dag.boundaries.map((ab, idx) => {
    const arrowIdx = ab.label.indexOf("→");
    let srcLabel: string;
    let dstLabel: string;
    if (arrowIdx === -1) {
      srcLabel = ab.label.trim().toLowerCase();
      dstLabel = "";
    } else {
      srcLabel = ab.label.slice(0, arrowIdx).trim().toLowerCase();
      const secondArrowIdx = ab.label.indexOf("→", arrowIdx + 1);
      dstLabel = (
        secondArrowIdx === -1
          ? ab.label.slice(arrowIdx + 1)
          : ab.label.slice(arrowIdx + 1, secondArrowIdx)
      )
        .trim()
        .toLowerCase();
    }
    const pairKey = `${srcLabel}\0${dstLabel}`;
    const bucket = bridgeEdgesByPair.get(pairKey);
    let matchedEdge: RailEdgeData | null = null;
    if (bucket !== undefined) {
      let cursor = pairCursor.get(pairKey) ?? 0;
      while (cursor < bucket.length) {
        const candidate = bucket[cursor];
        cursor += 1;
        if (candidate !== undefined && !usedEdgeIds.has(candidate.id)) {
          matchedEdge = candidate;
          break;
        }
      }
      pairCursor.set(pairKey, cursor);
    }
    if (matchedEdge === null) {
      matchedEdge = asyncBridgeEdges[idx] ?? null;
    }
    if (matchedEdge !== null) usedEdgeIds.add(matchedEdge.id);
    const srcNode = matchedEdge ? nodeLookup.get(matchedEdge.from) : null;
    const dstNode = matchedEdge ? nodeLookup.get(matchedEdge.to) : null;
    const midX =
      srcNode && dstNode
        ? (srcNode.x + dstNode.x) / 2 + RAIL_NODE_W / 2
        : srcNode
          ? srcNode.x + RAIL_NODE_W / 2
          : ab.x;
    const midY =
      srcNode && dstNode
        ? (srcNode.y + RAIL_NODE_H + dstNode.y) / 2
        : RAIL_LANE_HEIGHT + 4;
    return {
      ...ab,
      x: midX,
      y: midY,
    };
  });

  return {
    nodes: laidOutNodes,
    edges: derivedEdges,
    bundles: derivedBundles,
    boundaries: derivedBoundaries,
    worldWidth: maxNodeX + 40,
  };
}

function sha256Json(value: unknown): string {
  return crypto.createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

test("RailMapView derivedGraph linear indexing matches quadratic reference bit-for-bit across strategies and fallback collisions", () => {
  for (const [nodeCount, boundaryCount] of [
    [40, 6],
    [500, 100],
  ] as const) {
    const dag = buildSyntheticDag(nodeCount, boundaryCount);
    for (const strategy of ["sequential_source_first", "parallel_pre_async"] as const) {
      const ref = deriveGraphReference(dag, strategy);
      const fast = deriveGraphLinear(dag, strategy);
      assert.equal(
        sha256Json(fast),
        sha256Json(ref),
        `SHA-256 mismatch for nodes=${nodeCount} boundaries=${boundaryCount} strategy=${strategy}`,
      );
    }
  }

  // Adversarial fallback-collision test: boundary 0 misses pair lookup and falls back to
  // asyncBridgeEdges[0] ("e-b0"), claiming it in `usedEdgeIds` before boundary 1 requests
  // that exact pair — cursor must skip "e-b0" and claim "e-b1"!
  const collisionDag: RailDagData = {
    planId: "collision-plan",
    asyncStrategy: "parallel_pre_async",
    chains: ["Base", "Arbitrum", "Base"], // duplicate chain name tests first-index parity
    nodes: [
      makeNode("b1", 0, "Base", 0, 0, 0, "bridge", []),
      makeNode("a1", 1, "Arbitrum", 0, 1, 1, "swap", []),
      makeNode("b2", 2, "Base", 0, 2, 0, "bridge", []),
      makeNode("a2", 3, "Arbitrum", 1, 3, 1, "swap", []),
      makeNode("orphan", 4, "UnknownChain", 0, 4, 0, "swap", []),
    ],
    edges: [
      { id: "e-b0", from: "b1", to: "a1", kind: "async_bridge", live: false },
      { id: "e-b1", from: "b2", to: "a2", kind: "async_bridge", live: false },
      { id: "e-dangling", from: "b1", to: "missing-dst", kind: "async_bridge", live: false },
    ],
    bundles: [
      {
        id: "bun-1",
        label: "B1",
        chain: "Base",
        wave: 0,
        target: "weiroll",
        x: 0,
        y: 0,
        width: 100,
        height: 100,
        nodeIds: ["b1", "a1", "missing"],
      },
    ],
    boundaries: [
      makeBoundary("ab-0", "NoMatch → Pair", 10, 20),
      makeBoundary("ab-1", "  BASE → arbitrum ", 30, 40),
      makeBoundary("ab-2", "BASE → arbitrum", 50, 60),
    ],
    worldWidth: 1200,
    worldHeight: 600,
  };

  for (const strategy of ["sequential_source_first", "parallel_pre_async"] as const) {
    assert.equal(
      sha256Json(deriveGraphLinear(collisionDag, strategy)),
      sha256Json(deriveGraphReference(collisionDag, strategy)),
      `fallback collision SHA-256 mismatch for strategy=${strategy}`,
    );
  }
});

test("RailMapView derivedGraph & contentBounds remain stack-safe at 150,000 nodes (no Math.max spread RangeError)", () => {
  const count = 150_000;
  const nodes: RailNodeData[] = [];
  for (let i = 0; i < count; i++) {
    nodes.push(makeNode(`n-${i}`, i, "Base", 0, i, 0, "swap", []));
  }
  const dag: RailDagData = {
    planId: "stack-guard-150k",
    asyncStrategy: "parallel_pre_async",
    chains: ["Base"],
    nodes,
    edges: [],
    bundles: [
      {
        id: "giant-bundle",
        label: "All 150k",
        chain: "Base",
        wave: 0,
        target: "multicall3",
        x: 0,
        y: 0,
        width: 100,
        height: 100,
        nodeIds: nodes.map((n) => n.id),
      },
    ],
    boundaries: [],
    worldWidth: 1600,
    worldHeight: RAIL_LANE_HEIGHT,
  };

  const derived = deriveGraphLinear(dag, "sequential_source_first");
  const expectedLastX = RAIL_ORIGIN_X + (count - 1) * (RAIL_NODE_W + RAIL_NODE_GAP_X);
  assert.equal(derived.worldWidth, expectedLastX + RAIL_NODE_W + 40);
  assert.equal(derived.bundles.length, 1);
  assert.equal(derived.bundles[0]?.width, expectedLastX + RAIL_NODE_W - RAIL_ORIGIN_X + 32);

  let maxRight = Number.NEGATIVE_INFINITY;
  for (const n of derived.nodes) {
    maxRight = Math.max(maxRight, n.x + RAIL_NODE_W);
  }
  assert.equal(maxRight + 24, expectedLastX + RAIL_NODE_W + 24);
});

test("RailMapView SSR renders multi-bridge graph and source keeps stack-safe linear indexing", () => {
  const dag = buildSyntheticDag(16, 4);
  const html = renderToStaticMarkup(
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "off",
        contrast: "standard",
        density: "standard",
        locale: "en-US",
        baseCurrency: "USDC",
      },
      children: React.createElement(GlowProvider, {
        children: React.createElement(RailMapView, {
          initialResult: {
            ok: true,
            source: "live",
            data: {
              status: "ready",
              passed: true,
              signable: false,
              serverUnixSecs: 1795876200,
              review: null,
              railDag: dag,
            },
          },
        }),
      }),
    }),
  );
  assert.ok(html.includes("Step n-0"), "expected rendered rail map node in SSR output");

  const candidatePaths = [
    path.resolve(process.cwd(), "apps/web/src/features/rail-map/RailMapView.tsx"),
    path.resolve(process.cwd(), "src/features/rail-map/RailMapView.tsx"),
  ];
  const srcPath = candidatePaths.find((p) => fs.existsSync(p));
  assert.ok(srcPath !== undefined, "expected RailMapView.tsx relative to repo root or apps/web");
  const src = fs.readFileSync(srcPath, "utf8");
  const start = src.indexOf("const derivedGraph = useMemo(");
  const end = src.indexOf("const fitCanvas = useCallback(");
  assert.ok(start > 0 && end > start, "expected derivedGraph..contentBounds region in RailMapView.tsx");
  const slice = src.slice(start, end);
  assert.ok(
    !slice.includes("Math.min(...") && !slice.includes("Math.max(..."),
    "derivedGraph/contentBounds must not use argument-spread Math.min/Math.max",
  );
  assert.ok(slice.includes("incomingByTarget"), "expected incomingByTarget pre-index");
  assert.ok(slice.includes("chainIndexByName"), "expected chainIndexByName pre-index");
  assert.ok(slice.includes("bridgeEdgesByPair"), "expected bridgeEdgesByPair pre-index");
  assert.ok(slice.includes("pairCursor"), "expected FIFO pairCursor");
});
