/**
 * Deterministic geometric layout, bidirectional relation tracing, and last-valid-graph
 * retention for the `/score` Live Solved Dependency Graph.
 *
 * Pure TypeScript (zero DOM / React dependencies) for fast Node 24 unit testing.
 */

import type {
  HclAnalyzeResponse,
  LiveGraphBoundaryDto,
  LiveGraphBundleDto,
  LiveGraphDto,
  LiveGraphEdgeDto,
  LiveGraphNodeDto,
} from "../lsp/types";

export const NODE_WIDTH = 212;
export const NODE_HEIGHT = 76;
export const LANE_HEADER_WIDTH = 124;
export const WAVE_HEADER_HEIGHT = 34;
export const COL_GAP = 76;
export const ROW_GAP = 38;
export const WAVE_GAP = 64;
export const WAVE_GAP_WITH_BOUNDARY = 160;
export const LANE_PAD_TOP = 34;
export const LANE_PAD_BOTTOM = 46;
export const STAGE_PAD_RIGHT = 32;
export const STAGE_PAD_BOTTOM = 24;

export interface PositionedNode {
  readonly node: LiveGraphNodeDto;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly laneIndex: number;
  readonly wave: number;
}

export interface PositionedLane {
  readonly chain: string;
  readonly displayName: string;
  readonly index: number;
  readonly y: number;
  readonly height: number;
}

export interface PositionedWave {
  readonly wave: number;
  readonly x: number;
  readonly width: number;
}

export interface PositionedBundle {
  readonly bundle: LiveGraphBundleDto;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface PositionedBoundary {
  readonly boundary: LiveGraphBoundaryDto;
  readonly x: number;
  readonly y: number;
}

export interface RoutedEdge {
  readonly edge: LiveGraphEdgeDto;
  readonly path: string;
  readonly labelX: number;
  readonly labelY: number;
  readonly crossLane: boolean;
}

export interface GraphLayoutResult {
  readonly lanes: readonly PositionedLane[];
  readonly waves: readonly PositionedWave[];
  readonly nodes: readonly PositionedNode[];
  readonly bundles: readonly PositionedBundle[];
  readonly boundaries: readonly PositionedBoundary[];
  readonly edges: readonly RoutedEdge[];
  readonly worldWidth: number;
  readonly worldHeight: number;
}

export type NodeRelation = "selected" | "inbound" | "outbound" | "remote";
export type EdgeRelation = "inbound" | "outbound" | "context";

export interface RelationGraph {
  readonly nodeRelations: ReadonlyMap<string, NodeRelation>;
  readonly edgeRelations: ReadonlyMap<string, EdgeRelation>;
}

export const NODE_REL_REMOTE = 0;
export const NODE_REL_SELECTED = 1;
export const NODE_REL_INBOUND = 2;
export const NODE_REL_OUTBOUND = 3;

export const EDGE_REL_CONTEXT = 0;
export const EDGE_REL_INBOUND = 1;
export const EDGE_REL_OUTBOUND = 2;

const NODE_REL_BY_CODE: readonly NodeRelation[] = [
  "remote",
  "selected",
  "inbound",
  "outbound",
];

const EDGE_REL_BY_CODE: readonly EdgeRelation[] = [
  "context",
  "inbound",
  "outbound",
];

/**
 * Sparse O(|component|) relation index backed by CSR typed-array traversal.
 * Absent/zero entries implicitly map to `"remote"` / `"context"`.
 */
export interface SparseRelationGraph {
  readonly selectedId: string | null;
  readonly selectedIndex: number;
  /** Graph-order node relation codes: 0=remote, 1=selected, 2=inbound, 3=outbound. */
  readonly nodeRelationCodes: Uint8Array;
  /** Graph-order edge relation codes: 0=context, 1=inbound, 2=outbound. */
  readonly edgeRelationCodes: Uint8Array;
  /** Distinct graph node indices with final relation `inbound` or `outbound` (plus selected). */
  readonly activeNodeIndices: Int32Array;
  /** Distinct graph edge indices with final relation `inbound` (not overridden by `outbound`). */
  readonly inboundEdgeIndices: Int32Array;
  /** Distinct graph edge indices with final relation `outbound`. */
  readonly outboundEdgeIndices: Int32Array;
  readonly nodeIndexById: ReadonlyMap<string, number>;
  readonly edgeIndexById: ReadonlyMap<string, number>;
  readonly inboundNodes: ReadonlySet<string>;
  readonly outboundNodes: ReadonlySet<string>;
  readonly inboundEdges: ReadonlySet<string>;
  readonly outboundEdges: ReadonlySet<string>;
}

const EMPTY_STRING_SET: ReadonlySet<string> = new Set<string>();
const EMPTY_STRING_NUM_MAP: ReadonlyMap<string, number> = new Map<string, number>();
const EMPTY_U8 = new Uint8Array(0);
const EMPTY_I32 = new Int32Array(0);

const EMPTY_SPARSE_RELATIONS: SparseRelationGraph = {
  selectedId: null,
  selectedIndex: -1,
  nodeRelationCodes: EMPTY_U8,
  edgeRelationCodes: EMPTY_U8,
  activeNodeIndices: EMPTY_I32,
  inboundEdgeIndices: EMPTY_I32,
  outboundEdgeIndices: EMPTY_I32,
  nodeIndexById: EMPTY_STRING_NUM_MAP,
  edgeIndexById: EMPTY_STRING_NUM_MAP,
  inboundNodes: EMPTY_STRING_SET,
  outboundNodes: EMPTY_STRING_SET,
  inboundEdges: EMPTY_STRING_SET,
  outboundEdges: EMPTY_STRING_SET,
};

export function nodeRelationFromCode(code: number): NodeRelation {
  return NODE_REL_BY_CODE[code] ?? "remote";
}

export function edgeRelationFromCode(code: number): EdgeRelation {
  return EDGE_REL_BY_CODE[code] ?? "context";
}

export function getSparseNodeRelation(
  rel: SparseRelationGraph | null,
  nodeId: string,
): NodeRelation {
  if (!rel || rel.selectedId === null) return "remote";
  const idx = rel.nodeIndexById.get(nodeId);
  if (idx === undefined || idx >= rel.nodeRelationCodes.length) return "remote";
  return NODE_REL_BY_CODE[rel.nodeRelationCodes[idx]!] ?? "remote";
}

export function getSparseEdgeRelation(
  rel: SparseRelationGraph | null,
  edgeId: string,
): EdgeRelation {
  if (!rel || rel.selectedId === null) return "context";
  const idx = rel.edgeIndexById.get(edgeId);
  if (idx === undefined || idx >= rel.edgeRelationCodes.length) return "context";
  return EDGE_REL_BY_CODE[rel.edgeRelationCodes[idx]!] ?? "context";
}

const CHAIN_DISPLAY: Readonly<Record<string, string>> = {
  mainnet: "Ethereum Mainnet",
  ethereum: "Ethereum Mainnet",
  base: "Base",
  arbitrum: "Arbitrum One",
  optimism: "Optimism",
  unknown: "Unassigned",
};

const CHAIN_PRIORITY: Readonly<Record<string, number>> = {
  base: 0,
  mainnet: 1,
  ethereum: 1,
  arbitrum: 2,
  optimism: 3,
  unknown: 9,
};

const CATEGORY_ORDER: Readonly<Record<LiveGraphNodeDto["category"], number>> = {
  position: 0,
  read: 1,
  action: 2,
  bridge: 3,
  assert: 4,
};

export function formatChainDisplayName(chain: string): string {
  const key = chain.trim().toLowerCase();
  return CHAIN_DISPLAY[key] ?? (chain.charAt(0).toUpperCase() + chain.slice(1));
}

export function formatCategoryCode(category: LiveGraphNodeDto["category"]): string {
  switch (category) {
    case "position":
      return "POS";
    case "read":
      return "RD";
    case "bridge":
      return "BRG";
    case "assert":
      return "GRD";
    case "action":
      return "OP";
  }
}

/**
 * Computes deterministic chain swimlanes, wave columns, topological node coordinates,
 * atomic bundle corner-tick bounds, async boundary diamond positions, and SVG edge paths.
 */
export function computeGraphLayout(graph: LiveGraphDto): GraphLayoutResult {
  return prepareGraphLayout(graph).getGraphLayout();
}

/**
 * Both views navigate the same positioned nodes. Defer shapes and routing until
 * Graph is shown, then reuse them across toggles for this graph snapshot.
 */
export function prepareGraphLayout(graph: LiveGraphDto): {
  readonly nodes: readonly PositionedNode[];
  readonly getGraphLayout: () => GraphLayoutResult;
} {
  let layout: ReturnType<typeof positionGraphNodes> | GraphLayoutResult;
  if (graph.nodes.length === 0) {
    layout = {
      lanes: [],
      waves: [],
      nodes: [],
      bundles: [],
      boundaries: [],
      edges: [],
      worldWidth: 640,
      worldHeight: 200,
    };
  } else {
    layout = positionGraphNodes(graph);
  }

  return {
    nodes: layout.nodes,
    getGraphLayout() {
      // Replace the intermediate result so the routing maps can be collected.
      if (!("edges" in layout)) layout = finishGraphLayout(graph, layout);
      return layout;
    },
  };
}

function positionGraphNodes(graph: LiveGraphDto) {
  // 1. Canonical chain swimlane order
  const chainSet = new Set<string>([
    ...graph.chains,
    ...graph.nodes.map((n) => n.chain),
    ...graph.boundaries.flatMap((b) => [b.source_chain, b.dest_chain]),
  ]);
  const chains = Array.from(chainSet).sort((a, b) => {
    const pa = CHAIN_PRIORITY[a.toLowerCase()] ?? 5;
    const pb = CHAIN_PRIORITY[b.toLowerCase()] ?? 5;
    if (pa !== pb) return pa - pb;
    return a.localeCompare(b);
  });
  const chainIndexMap = new Map<string, number>(chains.map((c, idx) => [c, idx]));

  // 2. Canonical sorted wave numbers + single-pass wave indexing
  const nodesByWave = new Map<number, LiveGraphNodeDto[]>();
  const nodeWaveById = new Map<string, number>();
  for (let i = 0; i < graph.nodes.length; i++) {
    const n = graph.nodes[i]!;
    nodeWaveById.set(n.id, n.wave);
    let list = nodesByWave.get(n.wave);
    if (!list) {
      list = [];
      nodesByWave.set(n.wave, list);
    }
    list.push(n);
  }
  const waveNumbers = Array.from(nodesByWave.keys()).sort((a, b) => a - b);

  // Partition intra-wave edges once in O(E)
  const intraEdgesByWave = new Map<number, LiveGraphEdgeDto[]>();
  for (let i = 0; i < graph.edges.length; i++) {
    const e = graph.edges[i]!;
    const wf = nodeWaveById.get(e.from);
    if (wf !== undefined && wf === nodeWaveById.get(e.to)) {
      let list = intraEdgesByWave.get(wf);
      if (!list) {
        list = [];
        intraEdgesByWave.set(wf, list);
      }
      list.push(e);
    }
  }

  // 3. Assign sub-columns inside each wave respecting intra-wave directed edges:
  //    O(V+E) Kahn topological longest-path DP with exact deterministic Bellman-Ford fallback on cycles.
  const subColByNode = new Map<string, number>();
  const waveSubColCount = new Map<number, number>();

  for (let wIdx = 0; wIdx < waveNumbers.length; wIdx++) {
    const wave = waveNumbers[wIdx]!;
    const waveNodes = nodesByWave.get(wave) ?? [];
    const nCount = waveNodes.length;
    const waveEdges = intraEdgesByWave.get(wave);

    if (!waveEdges || waveEdges.length === 0) {
      for (let i = 0; i < nCount; i++) {
        subColByNode.set(waveNodes[i]!.id, 0);
      }
      waveSubColCount.set(wave, 1);
      continue;
    }

    const localIdx = new Map<string, number>();
    const outAdj: number[][] = [];
    for (let i = 0; i < nCount; i++) {
      localIdx.set(waveNodes[i]!.id, i);
      outAdj.push([]);
    }

    const eCount = waveEdges.length;
    const edgeFrom = new Int32Array(eCount);
    const edgeTo = new Int32Array(eCount);
    const inDegree = new Int32Array(nCount);
    let validEdges = 0;

    for (let i = 0; i < eCount; i++) {
      const e = waveEdges[i]!;
      const u = localIdx.get(e.from);
      const v = localIdx.get(e.to);
      if (u === undefined || v === undefined) continue;
      edgeFrom[validEdges] = u;
      edgeTo[validEdges] = v;
      validEdges++;
      outAdj[u]!.push(v);
      inDegree[v] = inDegree[v]! + 1;
    }

    const ranks = new Int32Array(nCount);
    const queue: number[] = [];
    for (let i = 0; i < nCount; i++) {
      if (inDegree[i] === 0) queue.push(i);
    }

    let head = 0;
    while (head < queue.length) {
      const u = queue[head++]!;
      const nextRank = ranks[u]! + 1;
      const neighbors = outAdj[u]!;
      for (let j = 0; j < neighbors.length; j++) {
        const v = neighbors[j]!;
        if (ranks[v]! < nextRank) ranks[v] = nextRank;
        const nextDeg = inDegree[v]! - 1;
        inDegree[v] = nextDeg;
        if (nextDeg === 0) queue.push(v);
      }
    }

    // Restart from zero: seeding a cycle with Kahn's ranks can advance it too early.
    if (head < nCount) {
      // FIFO Kahn visits nodes in nondecreasing rank. After D full passes even
      // reverse-ordered paths to its deepest resolved node (rank D) have settled.
      // Pass D + 1 propagates the final values through all their outgoing edges.
      const resolvedDepth = head === 0 ? -1 : ranks[queue[head - 1]!]!;
      ranks.fill(0);
      for (let iter = 0; iter < nCount; iter++) {
        let changed = false;
        for (let i = 0; i < validEdges; i++) {
          const u = edgeFrom[i]!;
          const v = edgeTo[i]!;
          const candidate = ranks[u]! + 1;
          if (ranks[v]! < candidate) {
            ranks[v] = candidate;
            changed = true;
          }
        }
        if (!changed) break;

        if (iter === resolvedDepth) {
          // Compact once in place. Keep the original order and full wave pass
          // count for cycles and their tails. If Int32 ranks could wrap, keep
          // inputs to the unresolved region too, since ranks there may decrease.
          const mayWrap = nCount * validEdges > 0x7fff_ffff;
          let kept = 0;
          for (let i = 0; i < validEdges; i++) {
            const u = edgeFrom[i]!;
            const v = edgeTo[i]!;
            if (inDegree[u] === 0 && (!mayWrap || inDegree[v] === 0)) continue;
            edgeFrom[kept] = u;
            edgeTo[kept] = v;
            kept++;
          }
          validEdges = kept;
        }
      }
    }

    let maxRank = 0;
    for (let i = 0; i < nCount; i++) {
      const r = ranks[i]!;
      subColByNode.set(waveNodes[i]!.id, r);
      if (r > maxRank) maxRank = r;
    }
    waveSubColCount.set(wave, maxRank + 1);
  }

  // 4. Compute wave column widths & horizontal X origins
  const positionedWaves: PositionedWave[] = [];
  const waveXMap = new Map<number, number>();
  const waveByNumber = new Map<number, PositionedWave>();
  const effectiveWaveGap = graph.boundaries.length > 0 ? WAVE_GAP_WITH_BOUNDARY : WAVE_GAP;
  let cursorX = LANE_HEADER_WIDTH + 20;

  for (const wave of waveNumbers) {
    const cols = waveSubColCount.get(wave) ?? 1;
    const width = cols * NODE_WIDTH + Math.max(0, cols - 1) * COL_GAP + 32;
    const pw: PositionedWave = { wave, x: cursorX, width };
    positionedWaves.push(pw);
    waveXMap.set(wave, cursorX);
    waveByNumber.set(wave, pw);
    cursorX += width + effectiveWaveGap;
  }

  // 5. Compute lane heights based on max vertical stack in any (chain, wave, subCol) cell
  const waveCount = waveNumbers.length;
  const waveIndexMap = new Map<number, number>();
  for (let i = 0; i < waveCount; i++) {
    waveIndexMap.set(waveNumbers[i]!, i);
  }
  interface CellBucket {
    readonly laneIndex: number;
    readonly wave: number;
    readonly subCol: number;
    readonly nodes: LiveGraphNodeDto[];
  }
  const bucketsByLaneWave = Array.from<Map<number, CellBucket> | undefined>({
    length: chains.length * waveCount,
  });
  const allBuckets: CellBucket[] = [];
  const maxRowsByLane = new Int32Array(chains.length);
  for (let i = 0; i < graph.nodes.length; i++) {
    const n = graph.nodes[i]!;
    const laneIndex = chainIndexMap.get(n.chain);
    const waveIndex = waveIndexMap.get(n.wave);
    if (laneIndex === undefined || waveIndex === undefined) continue;
    const subCol = subColByNode.get(n.id) ?? 0;
    const slot = laneIndex * waveCount + waveIndex;
    let bySubCol = bucketsByLaneWave[slot];
    if (!bySubCol) {
      bySubCol = new Map<number, CellBucket>();
      bucketsByLaneWave[slot] = bySubCol;
    }
    let bucket = bySubCol.get(subCol);
    if (!bucket) {
      bucket = { laneIndex, wave: n.wave, subCol, nodes: [] };
      bySubCol.set(subCol, bucket);
      allBuckets.push(bucket);
    }
    bucket.nodes.push(n);
    if (bucket.nodes.length > maxRowsByLane[laneIndex]!) {
      maxRowsByLane[laneIndex] = bucket.nodes.length;
    }
  }

  // Sort nodes deterministically within each cell
  for (let i = 0; i < allBuckets.length; i++) {
    const nodes = allBuckets[i]!.nodes;
    if (nodes.length > 1) {
      nodes.sort((a, b) => {
        const ca = CATEGORY_ORDER[a.category];
        const cb = CATEGORY_ORDER[b.category];
        if (ca !== cb) return ca - cb;
        return a.label.localeCompare(b.label);
      });
    }
  }

  const positionedLanes: PositionedLane[] = [];
  let cursorY = WAVE_HEADER_HEIGHT;

  for (let laneIdx = 0; laneIdx < chains.length; laneIdx++) {
    const chain = chains[laneIdx] ?? "unknown";
    const maxRows = maxRowsByLane[laneIdx]! || 1;
    const laneHeight =
      LANE_PAD_TOP + maxRows * NODE_HEIGHT + Math.max(0, maxRows - 1) * ROW_GAP + LANE_PAD_BOTTOM;
    positionedLanes.push({
      chain,
      displayName: formatChainDisplayName(chain),
      index: laneIdx,
      y: cursorY,
      height: laneHeight,
    });
    cursorY += laneHeight;
  }

  const laneMap = new Map<string, PositionedLane>(positionedLanes.map((l) => [l.chain, l]));

  // 6. Position every node cleanly inside its lane + wave + sub-column
  const positionedNodes: PositionedNode[] = [];
  const positionedNodeById = new Map<string, PositionedNode>();

  for (let bIdx = 0; bIdx < allBuckets.length; bIdx++) {
    const bucket = allBuckets[bIdx]!;
    const lane = positionedLanes[bucket.laneIndex];
    if (!lane) continue;
    const waveX = waveXMap.get(bucket.wave) ?? LANE_HEADER_WIDTH + 20;
    const x = waveX + 16 + bucket.subCol * (NODE_WIDTH + COL_GAP);
    const nodes = bucket.nodes;
    const totalStackHeight = nodes.length * NODE_HEIGHT + Math.max(0, nodes.length - 1) * ROW_GAP;
    const innerHeight = lane.height - LANE_PAD_TOP - LANE_PAD_BOTTOM;
    const startY =
      lane.y + LANE_PAD_TOP + Math.max(0, Math.floor((innerHeight - totalStackHeight) / 2));

    for (let rowIdx = 0; rowIdx < nodes.length; rowIdx++) {
      const node = nodes[rowIdx];
      if (!node) continue;
      const y = startY + rowIdx * (NODE_HEIGHT + ROW_GAP);
      const pn: PositionedNode = {
        node,
        x,
        y,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        laneIndex: bucket.laneIndex,
        wave: bucket.wave,
      };
      positionedNodes.push(pn);
      positionedNodeById.set(node.id, pn);
    }
  }

  // Deterministic visual reading order (wave -> subCol -> lane -> y) for roving tabindex
  positionedNodes.sort((a, b) => {
    if (a.wave !== b.wave) return a.wave - b.wave;
    if (a.x !== b.x) return a.x - b.x;
    if (a.laneIndex !== b.laneIndex) return a.laneIndex - b.laneIndex;
    return a.y - b.y;
  });

  return {
    lanes: positionedLanes,
    waves: positionedWaves,
    nodes: positionedNodes,
    positionedNodeById,
    laneMap,
    waveByNumber,
    effectiveWaveGap,
    worldWidth: Math.max(640, cursorX - effectiveWaveGap + STAGE_PAD_RIGHT),
    worldHeight: Math.max(190, cursorY + STAGE_PAD_BOTTOM),
  };
}

function finishGraphLayout(
  graph: LiveGraphDto,
  positions: ReturnType<typeof positionGraphNodes>,
): GraphLayoutResult {
  const {
    lanes: positionedLanes,
    waves: positionedWaves,
    nodes: positionedNodes,
    positionedNodeById,
    laneMap,
    waveByNumber,
    effectiveWaveGap,
    worldWidth,
    worldHeight,
  } = positions;

  // 7. Compute atomic bundle corner-tick brackets + per-node max bundle bottom index
  const positionedBundles: PositionedBundle[] = [];
  const maxBundleBottomByNodeId = new Map<string, number>();
  for (const bundle of graph.bundles) {
    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    let memberCount = 0;

    for (let i = 0; i < bundle.node_ids.length; i++) {
      const m = positionedNodeById.get(bundle.node_ids[i]!);
      if (!m) continue;
      memberCount++;
      if (m.x < minX) minX = m.x;
      if (m.y < minY) minY = m.y;
      const rx = m.x + m.width;
      const by = m.y + m.height;
      if (rx > maxX) maxX = rx;
      if (by > maxY) maxY = by;
    }
    if (memberCount === 0) continue;

    const pb: PositionedBundle = {
      bundle,
      x: minX - 10,
      y: minY - 20,
      width: maxX - minX + 20,
      height: maxY - minY + 30,
    };
    positionedBundles.push(pb);
    const bundleBottom = pb.y + pb.height;
    for (let i = 0; i < bundle.node_ids.length; i++) {
      const id = bundle.node_ids[i]!;
      const prev = maxBundleBottomByNodeId.get(id);
      if (prev === undefined || bundleBottom > prev) {
        maxBundleBottomByNodeId.set(id, bundleBottom);
      }
    }
  }

  // 8. Compute async bridge diamond checkpoints between waves
  const positionedBoundaries: PositionedBoundary[] = [];
  for (const boundary of graph.boundaries) {
    const fromWave = waveByNumber.get(boundary.from_wave);
    const toWave = waveByNumber.get(boundary.to_wave);
    const srcLane = laneMap.get(boundary.source_chain);
    const dstLane = laneMap.get(boundary.dest_chain);

    const x =
      fromWave && toWave
        ? Math.round((fromWave.x + fromWave.width + toWave.x) / 2)
        : fromWave
          ? fromWave.x + fromWave.width + Math.round(effectiveWaveGap / 2)
          : LANE_HEADER_WIDTH + 180;

    const srcY = srcLane ? srcLane.y + srcLane.height / 2 : WAVE_HEADER_HEIGHT + 60;
    const dstY = dstLane ? dstLane.y + dstLane.height / 2 : srcY;
    const y = Math.round((srcY + dstY) / 2);

    positionedBoundaries.push({ boundary, x, y });
  }

  // Lazy per-lane, per-y-band routing index for O(log C) same-row obstruction & RMQ maxBottom.
  // Built only when at least one intra-lane horizontal same-row edge is routed.
  interface LaneRowBand {
    readonly y: number;
    readonly xs: readonly number[];
    readonly bottoms: readonly number[] | null;
    readonly maxBottom: number;
    segTree: Float64Array | null;
  }

  interface FallbackLaneNodes {
    readonly nodes: PositionedNode[];
    maxBottom: number;
  }

  const hasUniqueNodeIds = positionedNodeById.size === positionedNodes.length;
  let bandsByLane: LaneRowBand[][] | null = null;
  let fallbackByLane: FallbackLaneNodes[] | null = null;

  const ensureBandsByLane = (): LaneRowBand[][] => {
    if (bandsByLane) return bandsByLane;
    const laneMaps = Array.from(
      { length: positionedLanes.length },
      () =>
        new Map<
          number,
          { xs: number[]; bottoms: number[]; minBottom: number; maxBottom: number }
        >(),
    );
    const hasBundles = maxBundleBottomByNodeId.size > 0;
    for (let i = 0; i < positionedNodes.length; i++) {
      const pn = positionedNodes[i]!;
      const byY = laneMaps[pn.laneIndex]!;
      const nodeBottom = pn.y + pn.height;
      const bundleBottom = hasBundles ? maxBundleBottomByNodeId.get(pn.node.id) : undefined;
      const effBottom =
        bundleBottom !== undefined && bundleBottom > nodeBottom ? bundleBottom : nodeBottom;
      let acc = byY.get(pn.y);
      if (!acc) {
        acc = { xs: [pn.x], bottoms: [effBottom], minBottom: effBottom, maxBottom: effBottom };
        byY.set(pn.y, acc);
      } else {
        acc.xs.push(pn.x);
        acc.bottoms.push(effBottom);
        if (effBottom < acc.minBottom) acc.minBottom = effBottom;
        if (effBottom > acc.maxBottom) acc.maxBottom = effBottom;
      }
    }
    bandsByLane = laneMaps.map((byY) => {
      const bands: LaneRowBand[] = [];
      for (const [y, acc] of byY) {
        const uniform = acc.minBottom === acc.maxBottom;
        bands.push({
          y,
          xs: acc.xs,
          bottoms: uniform ? null : acc.bottoms,
          maxBottom: acc.maxBottom,
          segTree: null,
        });
      }
      if (bands.length > 1) {
        bands.sort((a, b) => a.y - b.y);
      }
      return bands;
    });
    return bandsByLane;
  };

  const ensureFallbackByLane = (): FallbackLaneNodes[] => {
    if (fallbackByLane) return fallbackByLane;
    const lanes = positionedLanes.map(() => ({
      nodes: new Array<PositionedNode>(),
      maxBottom: 0,
    }));
    for (let i = 0; i < positionedNodes.length; i++) {
      const pn = positionedNodes[i]!;
      const lane = lanes[pn.laneIndex]!;
      lane.nodes.push(pn);
      lane.maxBottom = Math.max(
        lane.maxBottom,
        pn.y + pn.height,
        maxBundleBottomByNodeId.get(pn.node.id) ?? 0,
      );
    }
    fallbackByLane = lanes;
    return lanes;
  };

  const queryBandMaxBottom = (band: LaneRowBand, lo: number, hi: number): number => {
    const bottoms = band.bottoms;
    if (!bottoms) return band.maxBottom;
    if (hi - lo <= 8) {
      let best = bottoms[lo]!;
      for (let i = lo + 1; i < hi; i++) {
        const v = bottoms[i]!;
        if (v > best) best = v;
      }
      return best;
    }
    let tree = band.segTree;
    const m = bottoms.length;
    if (!tree) {
      tree = new Float64Array(m * 2);
      for (let i = 0; i < m; i++) {
        tree[m + i] = bottoms[i]!;
      }
      for (let i = m - 1; i > 0; i--) {
        const a = tree[i << 1]!;
        const b = tree[(i << 1) | 1]!;
        tree[i] = a >= b ? a : b;
      }
      band.segTree = tree;
    }
    let res = Number.NEGATIVE_INFINITY;
    let left = lo + m;
    let right = hi + m;
    while (left < right) {
      if ((left & 1) !== 0) {
        const v = tree[left++]!;
        if (v > res) res = v;
      }
      if ((right & 1) !== 0) {
        const v = tree[--right]!;
        if (v > res) res = v;
      }
      left >>>= 1;
      right >>>= 1;
    }
    return res;
  };

  // 9. Route edges (smooth Bezier within lane, crisp orthogonal drop across lanes)
  const routedEdges: RoutedEdge[] = [];
  for (const edge of graph.edges) {
    const src = positionedNodeById.get(edge.from);
    const dst = positionedNodeById.get(edge.to);
    if (!src || !dst) continue;

    const sx = src.x + src.width;
    const sy = src.y + src.height / 2;
    const tx = dst.x;
    const ty = dst.y + dst.height / 2;
    const crossLane = src.laneIndex !== dst.laneIndex;

    let path: string;
    let labelX: number;
    let labelY: number;

    if (crossLane || edge.kind === "async_bridge") {
      // Orthogonal horizontal -> vertical -> horizontal elbow with 6px chamfer
      const midX = tx > sx + 20 ? Math.round((sx + tx) / 2) : sx + 24;
      const dy = ty - sy;
      const dir = dy >= 0 ? 1 : -1;
      const r = Math.min(8, Math.abs(dy) / 2, Math.max(2, Math.abs(midX - sx) / 2));
      if (tx >= sx + 12) {
        path = `M ${sx} ${sy} L ${midX - r} ${sy} Q ${midX} ${sy} ${midX} ${sy + dir * r} L ${midX} ${ty - dir * r} Q ${midX} ${ty} ${midX + r} ${ty} L ${tx} ${ty}`;
      } else {
        // Fallback loop when target is vertically aligned or left of source
        const detourY = Math.min(src.y, dst.y) - 14;
        path = `M ${sx} ${sy} L ${sx + 16} ${sy} L ${sx + 16} ${detourY} L ${tx - 16} ${detourY} L ${tx - 16} ${ty} L ${tx} ${ty}`;
      }
      labelX = midX;
      labelY = Math.round((sy + ty) / 2) - 8;
    } else if (tx >= sx + 8) {
      // Query only the <= 3 vertical bands overlapping `[src.y - 4, src.y + height + 4]`
      // in O(log C) per edge via binary search + uniform/short-probe fast paths / bottom-up RMQ segtree.
      let hasObstruction = false;
      let maxBottom = src.y + src.height;

      if (Math.abs(src.y - dst.y) < 1) {
        const yUpper = src.y + src.height + 4;
        const yLower = src.y - 4;
        if (hasUniqueNodeIds) {
          const bands = ensureBandsByLane()[src.laneIndex];
          if (bands && bands.length > 0) {
            const bandCount = bands.length;
            const sxPlus2 = sx + 2;
            const txMinus2 = tx - 2;
            let bIdx = 0;
            if (bandCount > 8) {
              let bLo = 0;
              let bHi = bandCount;
              while (bLo < bHi) {
                const bMid = (bLo + bHi) >>> 1;
                if (bands[bMid]!.y + NODE_HEIGHT <= yLower) {
                  bLo = bMid + 1;
                } else {
                  bHi = bMid;
                }
              }
              bIdx = bLo;
            } else {
              while (bIdx < bandCount && bands[bIdx]!.y + NODE_HEIGHT <= yLower) {
                bIdx++;
              }
            }
            for (; bIdx < bandCount; bIdx++) {
              const band = bands[bIdx]!;
              if (band.y >= yUpper) break;
              const xs = band.xs;
              const xLen = xs.length;
              let lo = 0;
              let hi = xLen;
              while (lo < hi) {
                const midIdx = (lo + hi) >>> 1;
                if (xs[midIdx]! + NODE_WIDTH <= sxPlus2) {
                  lo = midIdx + 1;
                } else {
                  hi = midIdx;
                }
              }
              if (lo >= xLen || xs[lo]! >= txMinus2) continue;
              hasObstruction = true;
              const bandMaxBottom = band.maxBottom;
              if (bandMaxBottom <= maxBottom) continue;
              const bottoms = band.bottoms;
              if (!bottoms) {
                maxBottom = bandMaxBottom;
              } else {
                // Probe up to 6 entries inline: resolves short spans and frequent max-height
                // bundle brackets in O(1) without a second binary search or segtree build.
                const probeEnd = lo + 6 < xLen ? lo + 6 : xLen;
                let probeIdx = lo;
                let finished = false;
                for (; probeIdx < probeEnd; probeIdx++) {
                  if (xs[probeIdx]! >= txMinus2) {
                    finished = true;
                    break;
                  }
                  const b = bottoms[probeIdx]!;
                  if (b > maxBottom) {
                    maxBottom = b;
                    if (maxBottom >= bandMaxBottom) {
                      finished = true;
                      break;
                    }
                  }
                }
                if (!finished && probeIdx < xLen && xs[probeIdx]! < txMinus2) {
                  let uLo = probeIdx + 1;
                  let uHi = xLen;
                  while (uLo < uHi) {
                    const midIdx = (uLo + uHi) >>> 1;
                    if (xs[midIdx]! < txMinus2) {
                      uLo = midIdx + 1;
                    } else {
                      uHi = midIdx;
                    }
                  }
                  const bandMax = queryBandMaxBottom(band, probeIdx, uLo);
                  if (bandMax > maxBottom) maxBottom = bandMax;
                }
              }
            }
          }
        } else {
          const lane = ensureFallbackByLane()[src.laneIndex];
          if (lane) {
            const laneNodes = lane.nodes;
            const minCandidateX = sx + 2 - NODE_WIDTH;
            let lo = 0;
            let hi = laneNodes.length;
            while (lo < hi) {
              const midIdx = (lo + hi) >>> 1;
              if (laneNodes[midIdx]!.x <= minCandidateX) {
                lo = midIdx + 1;
              } else {
                hi = midIdx;
              }
            }
            for (let i = lo; i < laneNodes.length; i++) {
              const mid = laneNodes[i]!;
              if (mid.x >= tx - 2) break;
              if (
                mid.node.id !== src.node.id &&
                mid.node.id !== dst.node.id &&
                mid.x + mid.width > sx + 2 &&
                mid.y < yUpper &&
                mid.y + mid.height > yLower
              ) {
                hasObstruction = true;
                const nodeBottom = mid.y + mid.height;
                if (nodeBottom > maxBottom) maxBottom = nodeBottom;
                const bundleBottom = maxBundleBottomByNodeId.get(mid.node.id);
                if (bundleBottom !== undefined && bundleBottom > maxBottom) {
                  maxBottom = bundleBottom;
                }
                if (maxBottom === lane.maxBottom) break;
              }
            }
          }
        }
      }

      if (hasObstruction) {
        const bypassY = maxBottom + 14;
        const bx1 = Math.round(src.x + src.width * 0.72);
        const by1 = src.y + src.height;
        const bx2 = Math.round(dst.x + dst.width * 0.28);
        const by2 = dst.y + dst.height;
        const r = Math.min(8, Math.max(2, (bypassY - by1) / 2), Math.max(2, (bx2 - bx1) / 4));
        path = `M ${bx1} ${by1} L ${bx1} ${bypassY - r} Q ${bx1} ${bypassY} ${bx1 + r} ${bypassY} L ${bx2 - r} ${bypassY} Q ${bx2} ${bypassY} ${bx2} ${bypassY - r} L ${bx2} ${by2}`;
        labelX = Math.round((bx1 + bx2) / 2);
        labelY = bypassY + 13;
      } else {
        const dx = Math.max(24, (tx - sx) * 0.45);
        path = `M ${sx} ${sy} C ${sx + dx} ${sy}, ${tx - dx} ${ty}, ${tx} ${ty}`;
        labelX = Math.round((sx + tx) / 2);
        labelY = Math.round((sy + ty) / 2) - 7;
      }
    } else {
      // Same-column vertical edge: route cleanly from bottom of src to top of dst
      const vx1 = src.x + src.width / 2;
      const vy1 = sy < ty ? src.y + src.height : src.y;
      const vx2 = dst.x + dst.width / 2;
      const vy2 = sy < ty ? dst.y : dst.y + dst.height;
      path = `M ${vx1} ${vy1} L ${vx2} ${vy2}`;
      labelX = Math.round((vx1 + vx2) / 2) + 8;
      labelY = Math.round((vy1 + vy2) / 2);
    }

    routedEdges.push({
      edge,
      path,
      labelX,
      labelY,
      crossLane,
    });
  }

  return {
    lanes: positionedLanes,
    waves: positionedWaves,
    nodes: positionedNodes,
    bundles: positionedBundles,
    boundaries: positionedBoundaries,
    edges: routedEdges,
    worldWidth,
    worldHeight,
  };
}

interface GraphAdjacencyIndex {
  readonly knownNodeCount: number;
  readonly totalVertexCount: number;
  readonly nodeIds: readonly string[];
  readonly edgeIds: readonly string[];
  readonly nodeIndexById: ReadonlyMap<string, number>;
  readonly edgeIndexById: ReadonlyMap<string, number>;
  readonly edgeFromIdx: Int32Array;
  readonly edgeToIdx: Int32Array;
  readonly inOffsets: Int32Array;
  readonly inEdges: Int32Array;
  readonly outOffsets: Int32Array;
  readonly outEdges: Int32Array;
  readonly visitedNodeMark: Uint32Array;
  readonly visitedEdgeMark: Uint32Array;
  readonly bfsQueue: Int32Array;
  markGen: number;
}

const graphAdjacencyCache = new WeakMap<LiveGraphDto, GraphAdjacencyIndex>();

function getGraphAdjacencyIndex(graph: LiveGraphDto): GraphAdjacencyIndex {
  const cached = graphAdjacencyCache.get(graph);
  if (cached) return cached;

  const knownNodeCount = graph.nodes.length;
  const nodeIds: string[] = [];
  const nodeIndexById = new Map<string, number>();
  const allVertexIndexById = new Map<string, number>();
  for (let i = 0; i < knownNodeCount; i += 1) {
    const id = graph.nodes[i]!.id;
    nodeIds.push(id);
    nodeIndexById.set(id, i);
    allVertexIndexById.set(id, i);
  }

  let totalVertexCount = knownNodeCount;
  const edgeCount = graph.edges.length;
  const edgeIds: string[] = [];
  const edgeIndexById = new Map<string, number>();
  const edgeFromIdx = new Int32Array(edgeCount);
  const edgeToIdx = new Int32Array(edgeCount);

  for (let i = 0; i < edgeCount; i += 1) {
    const e = graph.edges[i]!;
    edgeIds.push(e.id);
    edgeIndexById.set(e.id, i);
    let u = allVertexIndexById.get(e.from);
    if (u === undefined) {
      u = totalVertexCount++;
      allVertexIndexById.set(e.from, u);
      nodeIds.push(e.from);
    }
    let v = allVertexIndexById.get(e.to);
    if (v === undefined) {
      v = totalVertexCount++;
      allVertexIndexById.set(e.to, v);
      nodeIds.push(e.to);
    }
    edgeFromIdx[i] = u;
    edgeToIdx[i] = v;
  }

  const inCounts = new Int32Array(totalVertexCount);
  const outCounts = new Int32Array(totalVertexCount);
  for (let i = 0; i < edgeCount; i += 1) {
    outCounts[edgeFromIdx[i]!] = outCounts[edgeFromIdx[i]!]! + 1;
    inCounts[edgeToIdx[i]!] = inCounts[edgeToIdx[i]!]! + 1;
  }

  const inOffsets = new Int32Array(totalVertexCount + 1);
  const outOffsets = new Int32Array(totalVertexCount + 1);
  for (let i = 0; i < totalVertexCount; i += 1) {
    inOffsets[i + 1] = inOffsets[i]! + inCounts[i]!;
    outOffsets[i + 1] = outOffsets[i]! + outCounts[i]!;
  }

  const inEdges = new Int32Array(edgeCount);
  const outEdges = new Int32Array(edgeCount);
  const inCursor = new Int32Array(inOffsets.subarray(0, totalVertexCount));
  const outCursor = new Int32Array(outOffsets.subarray(0, totalVertexCount));
  for (let i = 0; i < edgeCount; i += 1) {
    const u = edgeFromIdx[i]!;
    const v = edgeToIdx[i]!;
    const outPos = outCursor[u]!;
    outEdges[outPos] = i;
    outCursor[u] = outPos + 1;

    const inPos = inCursor[v]!;
    inEdges[inPos] = i;
    inCursor[v] = inPos + 1;
  }

  const index: GraphAdjacencyIndex = {
    knownNodeCount,
    totalVertexCount,
    nodeIds,
    edgeIds,
    nodeIndexById,
    edgeIndexById,
    edgeFromIdx,
    edgeToIdx,
    inOffsets,
    inEdges,
    outOffsets,
    outEdges,
    visitedNodeMark: new Uint32Array(totalVertexCount),
    visitedEdgeMark: new Uint32Array(edgeCount),
    bfsQueue: new Int32Array(Math.max(1, totalVertexCount)),
    markGen: 0,
  };
  graphAdjacencyCache.set(graph, index);
  return index;
}

/** O(1) cached membership check for node existence in `graph`. */
export function hasGraphNode(graph: LiveGraphDto, nodeId: string): boolean {
  return getGraphAdjacencyIndex(graph).nodeIndexById.has(nodeId);
}

/**
 * Computes sparse upstream (`inbound`), downstream (`outbound`), and `selected` relations
 * in O(|connected component|) via zero-hash CSR typed-array BFS.
 */
export function computeSparseNodeRelations(
  graph: LiveGraphDto,
  selectedNodeId: string | null,
): SparseRelationGraph {
  if (!selectedNodeId) return EMPTY_SPARSE_RELATIONS;
  const adj = getGraphAdjacencyIndex(graph);
  const selectedIndex = adj.nodeIndexById.get(selectedNodeId);
  if (selectedIndex === undefined) return EMPTY_SPARSE_RELATIONS;

  const {
    knownNodeCount,
    edgeFromIdx,
    edgeToIdx,
    inOffsets,
    inEdges,
    outOffsets,
    outEdges,
    visitedNodeMark,
    visitedEdgeMark,
    bfsQueue,
  } = adj;

  if (adj.markGen >= 0xffff_fffe) {
    visitedNodeMark.fill(0);
    visitedEdgeMark.fill(0);
    adj.markGen = 0;
  }

  const nodeRelationCodes = new Uint8Array(knownNodeCount);
  const edgeRelationCodes = new Uint8Array(edgeFromIdx.length);
  nodeRelationCodes[selectedIndex] = NODE_REL_SELECTED;

  const activeNodeBuf: number[] = [selectedIndex];
  const rawInboundEdgeBuf: number[] = [];
  const rawInboundNodeBuf: number[] = [];

  // 1. Upstream BFS (inbound)
  const inMark = ++adj.markGen;
  visitedNodeMark[selectedIndex] = inMark;
  let head = 0;
  let tail = 0;
  bfsQueue[tail++] = selectedIndex;
  while (head < tail) {
    const cur = bfsQueue[head++]!;
    const start = inOffsets[cur]!;
    const end = inOffsets[cur + 1]!;
    for (let p = start; p < end; p += 1) {
      const eIdx = inEdges[p]!;
      if (visitedEdgeMark[eIdx] !== inMark) {
        visitedEdgeMark[eIdx] = inMark;
        edgeRelationCodes[eIdx] = EDGE_REL_INBOUND;
        rawInboundEdgeBuf.push(eIdx);
      }
      const fromIdx = edgeFromIdx[eIdx]!;
      if (fromIdx !== selectedIndex && visitedNodeMark[fromIdx] !== inMark) {
        visitedNodeMark[fromIdx] = inMark;
        rawInboundNodeBuf.push(fromIdx);
        if (fromIdx < knownNodeCount) {
          nodeRelationCodes[fromIdx] = NODE_REL_INBOUND;
          activeNodeBuf.push(fromIdx);
        }
        bfsQueue[tail++] = fromIdx;
      }
    }
  }

  // 2. Downstream BFS (outbound)
  const outMark = ++adj.markGen;
  visitedNodeMark[selectedIndex] = outMark;
  const outboundEdgeBuf: number[] = [];
  const rawOutboundNodeBuf: number[] = [];
  head = 0;
  tail = 0;
  bfsQueue[tail++] = selectedIndex;
  while (head < tail) {
    const cur = bfsQueue[head++]!;
    const start = outOffsets[cur]!;
    const end = outOffsets[cur + 1]!;
    for (let p = start; p < end; p += 1) {
      const eIdx = outEdges[p]!;
      if (visitedEdgeMark[eIdx] !== outMark) {
        visitedEdgeMark[eIdx] = outMark;
        edgeRelationCodes[eIdx] = EDGE_REL_OUTBOUND;
        outboundEdgeBuf.push(eIdx);
      }
      const toIdx = edgeToIdx[eIdx]!;
      if (toIdx !== selectedIndex && visitedNodeMark[toIdx] !== outMark) {
        visitedNodeMark[toIdx] = outMark;
        rawOutboundNodeBuf.push(toIdx);
        if (toIdx < knownNodeCount && nodeRelationCodes[toIdx] === NODE_REL_REMOTE) {
          nodeRelationCodes[toIdx] = NODE_REL_OUTBOUND;
          activeNodeBuf.push(toIdx);
        }
        bfsQueue[tail++] = toIdx;
      }
    }
  }

  // Final inbound edges excluding any edge overridden by outbound precedence
  let finalInCount = 0;
  for (let i = 0; i < rawInboundEdgeBuf.length; i += 1) {
    if (edgeRelationCodes[rawInboundEdgeBuf[i]!] === EDGE_REL_INBOUND) {
      finalInCount += 1;
    }
  }
  const inboundEdgeIndices = new Int32Array(finalInCount);
  if (finalInCount === rawInboundEdgeBuf.length) {
    for (let i = 0; i < finalInCount; i += 1) {
      inboundEdgeIndices[i] = rawInboundEdgeBuf[i]!;
    }
  } else {
    let w = 0;
    for (let i = 0; i < rawInboundEdgeBuf.length; i += 1) {
      const eIdx = rawInboundEdgeBuf[i]!;
      if (edgeRelationCodes[eIdx] === EDGE_REL_INBOUND) {
        inboundEdgeIndices[w++] = eIdx;
      }
    }
  }

  const outboundEdgeIndices = Int32Array.from(outboundEdgeBuf);
  const activeNodeIndices = Int32Array.from(activeNodeBuf);

  let lazyInboundNodes: ReadonlySet<string> | null = null;
  let lazyOutboundNodes: ReadonlySet<string> | null = null;
  let lazyInboundEdges: ReadonlySet<string> | null = null;
  let lazyOutboundEdges: ReadonlySet<string> | null = null;

  return {
    selectedId: selectedNodeId,
    selectedIndex,
    nodeRelationCodes,
    edgeRelationCodes,
    activeNodeIndices,
    inboundEdgeIndices,
    outboundEdgeIndices,
    nodeIndexById: adj.nodeIndexById,
    edgeIndexById: adj.edgeIndexById,
    get inboundNodes(): ReadonlySet<string> {
      if (!lazyInboundNodes) {
        const s = new Set<string>();
        for (let i = 0; i < rawInboundNodeBuf.length; i += 1) {
          s.add(adj.nodeIds[rawInboundNodeBuf[i]!]!);
        }
        lazyInboundNodes = s;
      }
      return lazyInboundNodes;
    },
    get outboundNodes(): ReadonlySet<string> {
      if (!lazyOutboundNodes) {
        const s = new Set<string>();
        for (let i = 0; i < rawOutboundNodeBuf.length; i += 1) {
          s.add(adj.nodeIds[rawOutboundNodeBuf[i]!]!);
        }
        lazyOutboundNodes = s;
      }
      return lazyOutboundNodes;
    },
    get inboundEdges(): ReadonlySet<string> {
      if (!lazyInboundEdges) {
        const s = new Set<string>();
        for (let i = 0; i < rawInboundEdgeBuf.length; i += 1) {
          s.add(adj.edgeIds[rawInboundEdgeBuf[i]!]!);
        }
        lazyInboundEdges = s;
      }
      return lazyInboundEdges;
    },
    get outboundEdges(): ReadonlySet<string> {
      if (!lazyOutboundEdges) {
        const s = new Set<string>();
        for (let i = 0; i < outboundEdgeBuf.length; i += 1) {
          s.add(adj.edgeIds[outboundEdgeBuf[i]!]!);
        }
        lazyOutboundEdges = s;
      }
      return lazyOutboundEdges;
    },
  };
}

/**
 * Computes upstream (`inbound`), downstream (`outbound`), `selected`, and `remote`
 * relations for bidirectional caret / node highlighting.
 */
export function computeNodeRelations(
  graph: LiveGraphDto,
  selectedNodeId: string | null,
): RelationGraph {
  const sparse = computeSparseNodeRelations(graph, selectedNodeId);
  const nodeRelations = new Map<string, NodeRelation>();
  const edgeRelations = new Map<string, EdgeRelation>();

  if (sparse.selectedId === null) {
    for (let i = 0; i < graph.nodes.length; i += 1) {
      nodeRelations.set(graph.nodes[i]!.id, "remote");
    }
    for (let i = 0; i < graph.edges.length; i += 1) {
      edgeRelations.set(graph.edges[i]!.id, "context");
    }
    return { nodeRelations, edgeRelations };
  }

  const nCodes = sparse.nodeRelationCodes;
  for (let i = 0; i < graph.nodes.length; i += 1) {
    nodeRelations.set(graph.nodes[i]!.id, NODE_REL_BY_CODE[nCodes[i]!] ?? "remote");
  }
  const eCodes = sparse.edgeRelationCodes;
  for (let i = 0; i < graph.edges.length; i += 1) {
    edgeRelations.set(graph.edges[i]!.id, EDGE_REL_BY_CODE[eCodes[i]!] ?? "context");
  }

  return { nodeRelations, edgeRelations };
}

interface CursorSpanEntry {
  readonly id: string;
  readonly start: number;
  readonly end: number;
  readonly len: number;
  readonly order: number;
}

interface CursorSpanIndex {
  readonly entries: readonly CursorSpanEntry[];
  readonly prefixMaxEnd: readonly number[];
}

const cursorSpanIndexCache = new WeakMap<LiveGraphDto, CursorSpanIndex>();

function getCursorSpanIndex(graph: LiveGraphDto): CursorSpanIndex {
  const cached = cursorSpanIndexCache.get(graph);
  if (cached) return cached;

  const entries: CursorSpanEntry[] = [];
  for (let i = 0; i < graph.nodes.length; i += 1) {
    const n = graph.nodes[i]!;
    if (!n.span) continue;
    entries.push({
      id: n.id,
      start: n.span.start_utf16,
      end: n.span.end_utf16,
      len: n.span.end_utf16 - n.span.start_utf16,
      order: i,
    });
  }
  entries.sort((a, b) => a.start - b.start || a.order - b.order);

  const prefixMaxEnd: number[] = [];
  let runningMax = -1;
  for (let i = 0; i < entries.length; i += 1) {
    const end = entries[i]!.end;
    if (end > runningMax) runningMax = end;
    prefixMaxEnd.push(runningMax);
  }

  const index: CursorSpanIndex = { entries, prefixMaxEnd };
  cursorSpanIndexCache.set(graph, index);
  return index;
}

/**
 * Finds the most specific graph node whose `FileId(0)` editor span encloses `cursorUtf16`.
 */
export function findActiveNodeForCursor(
  graph: LiveGraphDto,
  cursorUtf16: number | null,
): string | null {
  if (cursorUtf16 === null || cursorUtf16 < 0) return null;
  const { entries, prefixMaxEnd } = getCursorSpanIndex(graph);
  const count = entries.length;
  if (count === 0) return null;

  let lo = 0;
  let hi = count - 1;
  let right = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (entries[mid]!.start <= cursorUtf16) {
      right = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (right < 0) return null;

  let bestId: string | null = null;
  let bestSpanLen = Number.POSITIVE_INFINITY;
  let bestOrder = Number.POSITIVE_INFINITY;

  for (let i = right; i >= 0; i -= 1) {
    if (prefixMaxEnd[i]! < cursorUtf16) break;
    const entry = entries[i]!;
    if (cursorUtf16 <= entry.end) {
      if (entry.len < bestSpanLen || (entry.len === bestSpanLen && entry.order < bestOrder)) {
        bestSpanLen = entry.len;
        bestOrder = entry.order;
        bestId = entry.id;
      }
    }
  }
  return bestId;
}

export interface StaleGraphResolution {
  readonly displayGraph: LiveGraphDto | null;
  readonly isStale: boolean;
  readonly staleErrorLine: number | null;
  readonly staleErrorCol: number | null;
}

/**
 * Implements last-valid-graph retention on mid-keystroke syntax errors:
 * - When `analysis` succeeds (0 errors) and has nodes, display it fresh (`isStale: false`).
 * - When `analysis` has error diagnostics and `lastValidGraph` has nodes, keep `lastValidGraph`
 *   dimmed (`isStale: true`) with the first error's `line:col` for `"Jump to error"`.
 * - Otherwise show `analysis.graph` directly (`isStale: false`).
 */
export function resolveDisplayGraph(
  analysis: HclAnalyzeResponse | null,
  lastValidGraph: LiveGraphDto | null,
): StaleGraphResolution {
  if (!analysis) {
    return {
      displayGraph: lastValidGraph,
      isStale: false,
      staleErrorLine: null,
      staleErrorCol: null,
    };
  }

  const firstError = analysis.diagnostics.find((d) => d.severity === "error") ?? null;

  if (!analysis.ok && firstError && lastValidGraph && lastValidGraph.nodes.length > 0) {
    return {
      displayGraph: lastValidGraph,
      isStale: true,
      staleErrorLine: firstError.span.line,
      staleErrorCol: firstError.span.col,
    };
  }

  return {
    displayGraph: analysis.graph,
    isStale: false,
    staleErrorLine: null,
    staleErrorCol: null,
  };
}
