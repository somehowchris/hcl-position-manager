import assert from "node:assert/strict";
import test from "node:test";
import type {
  ApiResult,
  LatestReviewPayload,
  RailAsyncBoundaryData,
  RailBundleData,
  RailDagData,
  RailEdgeData,
  RailNodeData,
} from "@/lib/api/types";
import { railSnapshot } from "./railSnapshot";

// Include optional fields too. A new field must join the mutation test below.
const node = {
  id: "a", stepIndex: 1, label: "Swap", protocol: "swap", kind: "swap", chain: "Base",
  wave: 0, bundleId: "B1", stage: "TX", status: "simulated", tokenIn: "1 ETH", tokenOut: "1 WETH",
  explicitTokenInAssets: ["ETH"], explicitTokenOutAssets: ["WETH"], minAmountOut: "min 1 WETH",
  minAmountOutRaw: "1000000000000000000", minAmountOutAsset: "WETH", valueBase: "100",
  baseCurrency: "USDC", x: 10, y: 20, dependsOn: ["root"], abiCall: "wrap()",
  bundleCalldataHash: "hash", executionTarget: "weiroll", guardPin: "guard",
} satisfies Required<RailNodeData>;
const dag = {
  planId: "plan", asyncStrategy: "parallel_pre_async", chains: ["Base", "Ethereum"],
  nodes: [node, { ...node, id: "b", stepIndex: 2 }],
  edges: [{
    id: "edge", from: "a", to: "b", kind: "async_bridge", portLabel: "out", live: true,
  } satisfies Required<RailEdgeData>],
  bundles: [{
    id: "B1", label: "Bundle", chain: "Base", wave: 0, target: "weiroll",
    nodeIds: ["a", "b"], x: 1, y: 2, width: 300, height: 100,
  } satisfies Required<RailBundleData>],
  boundaries: [{
    id: "bridge", label: "Arrival", protocol: "across", status: "bridge-pending",
    scheduledEta: "60s", actualElapsed: "10s", x: 10, y: 20,
  } satisfies Required<RailAsyncBoundaryData>],
  worldWidth: 500, worldHeight: 300,
} satisfies Required<RailDagData>;

function live(railDag: RailDagData | null) {
  return {
    ok: true, source: "live",
    data: { railDag, serverUnixSecs: 1, review: null, status: "ready", passed: true, signable: true },
  } satisfies ApiResult<LatestReviewPayload>;
}

test("only reuse the map projection for an equal graph from the same source", () => {
  const previous = railSnapshot(null, live(dag));
  const fresh = live(structuredClone(dag));
  const blocked = { ...fresh.data, serverUnixSecs: 2, signable: false, passed: false } as const;
  assert.equal(railSnapshot(previous, { ...fresh, data: blocked }), previous);
  assert.deepEqual(previous, { ok: true, source: "live", data: dag });
  const demo = railSnapshot(previous, { ...fresh, source: "demo" });
  assert.deepEqual(demo, { ok: true, source: "demo", data: dag });
  assert.notEqual(railSnapshot(demo, fresh), demo);

  const empty = railSnapshot(previous, live(null));
  assert.deepEqual(empty, { ok: true, source: "live", data: null });
  assert.equal(railSnapshot(empty, live(null)), empty);
  assert.deepEqual(railSnapshot(empty, fresh), previous);
  const denied = { ok: false, offline: false, status: 403, code: "denied", title: "Denied", detail: "" } as const;
  assert.equal(railSnapshot(previous, denied), denied);
  assert.deepEqual(railSnapshot(denied, fresh), previous);
});

test("every graph field, including list contents and order, invalidates a same-plan snapshot", () => {
  const previous = railSnapshot(null, live(dag));
  function check(changed: RailDagData, field: string) {
    const next = railSnapshot(previous, live(changed));
    assert.ok(next?.ok && next.data === changed, field);
  }
  for (const section of ["nodes", "edges", "bundles", "boundaries"] as const) {
    const item = dag[section].at(-1)!;
    for (const [key, value] of Object.entries(item)) {
      const changed = structuredClone(dag);
      const replacement = Array.isArray(value) ? [...value.slice(0, -1), "new"] : undefined;
      Object.assign(changed[section].at(-1)!, { [key]: replacement });
      check(changed, `${section}.${key}`);
    }
  }
  for (const [key, value] of Object.entries(dag)) {
    check({ ...dag, [key]: Array.isArray(value) ? [] : undefined }, key);
  }
  check({ ...dag, nodes: dag.nodes.toReversed() }, "node order");
  check({ ...dag, chains: dag.chains.toReversed() }, "chain order");
});
