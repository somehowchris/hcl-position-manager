import type {
  ApiResult,
  LatestReviewPayload,
  RailAsyncBoundaryData,
  RailBundleData,
  RailDagData,
  RailEdgeData,
  RailNodeData,
} from "@/lib/api/types";

// Only the mounted map can reuse this projection. The review cache must receive
// the full fresh response, including its verdict, certificate and clock.
type RailSnapshot = ApiResult<RailDagData | null> | null;

export function railSnapshot(
  previous: RailSnapshot,
  fresh: ApiResult<LatestReviewPayload> | null,
): RailSnapshot {
  if (!fresh?.ok) return fresh;
  const dag = fresh.data.railDag;
  if (previous?.ok && previous.source === fresh.source && sameDag(previous.data, dag)) {
    return previous;
  }
  return { ok: true, source: fresh.source, data: dag };
}

// Compare the normalized graph in order. A stable plan ID alone says nothing
// about execution progress, inspector evidence, dependencies or layout.
function sameDag(a: RailDagData | null, b: RailDagData | null): boolean {
  if (a === b) return true;
  return a !== null && b !== null &&
    a.planId === b.planId && a.asyncStrategy === b.asyncStrategy &&
    a.worldWidth === b.worldWidth && a.worldHeight === b.worldHeight &&
    sameList(a.chains, b.chains) &&
    sameList(a.nodes, b.nodes, sameNode) &&
    sameList(a.edges, b.edges, sameEdge) &&
    sameList(a.bundles, b.bundles, sameBundle) &&
    sameList(a.boundaries, b.boundaries, sameBoundary);
}

function sameList<T>(
  a: readonly T[] | undefined,
  b: readonly T[] | undefined,
  equal: (left: T, right: T) => boolean = Object.is,
): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (!equal(a[i]!, b[i]!)) return false;
  }
  return true;
}

function sameNode(a: RailNodeData, b: RailNodeData): boolean {
  return a.id === b.id && a.stepIndex === b.stepIndex && a.label === b.label &&
    a.protocol === b.protocol && a.kind === b.kind && a.chain === b.chain &&
    a.wave === b.wave && a.bundleId === b.bundleId && a.stage === b.stage &&
    a.status === b.status && a.tokenIn === b.tokenIn && a.tokenOut === b.tokenOut &&
    sameList(a.explicitTokenInAssets, b.explicitTokenInAssets) &&
    sameList(a.explicitTokenOutAssets, b.explicitTokenOutAssets) &&
    a.minAmountOut === b.minAmountOut && a.minAmountOutRaw === b.minAmountOutRaw &&
    a.minAmountOutAsset === b.minAmountOutAsset && a.valueBase === b.valueBase &&
    a.baseCurrency === b.baseCurrency && a.x === b.x && a.y === b.y &&
    sameList(a.dependsOn, b.dependsOn) && a.abiCall === b.abiCall &&
    a.bundleCalldataHash === b.bundleCalldataHash && a.executionTarget === b.executionTarget &&
    a.guardPin === b.guardPin;
}

function sameEdge(a: RailEdgeData, b: RailEdgeData): boolean {
  return a.id === b.id && a.from === b.from && a.to === b.to &&
    a.kind === b.kind && a.portLabel === b.portLabel && a.live === b.live;
}

function sameBundle(a: RailBundleData, b: RailBundleData): boolean {
  return a.id === b.id && a.label === b.label && a.chain === b.chain &&
    a.wave === b.wave && a.target === b.target && sameList(a.nodeIds, b.nodeIds) &&
    a.x === b.x && a.y === b.y && a.width === b.width && a.height === b.height;
}

function sameBoundary(a: RailAsyncBoundaryData, b: RailAsyncBoundaryData): boolean {
  return a.id === b.id && a.label === b.label && a.protocol === b.protocol &&
    a.status === b.status && a.scheduledEta === b.scheduledEta &&
    a.actualElapsed === b.actualElapsed && a.x === b.x && a.y === b.y;
}
