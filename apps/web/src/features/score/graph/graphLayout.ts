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
  if (graph.nodes.length === 0) {
    return {
      lanes: [],
      waves: [],
      nodes: [],
      bundles: [],
      boundaries: [],
      edges: [],
      worldWidth: 640,
      worldHeight: 200,
    };
  }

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

  // 2. Canonical sorted wave numbers
  const waveNumbers = Array.from(new Set(graph.nodes.map((n) => n.wave))).sort((a, b) => a - b);

  // 3. Assign sub-columns inside each (wave) respecting intra-wave directed edges (O(V+E) Kahn longest-path rank)
  const subColByNode = new Map<string, number>();
  const nodesByWave = new Map<number, LiveGraphNodeDto[]>();
  for (const n of graph.nodes) {
    const list = nodesByWave.get(n.wave);
    if (list) list.push(n);
    else nodesByWave.set(n.wave, [n]);
  }

  // Group intra-wave edges once so each wave only inspects its own edges
  const intraWaveAdj = new Map<number, Map<string, string[]>>();
  const intraWaveInDeg = new Map<number, Map<string, number>>();
  const seenIntraEdge = new Set<string>();
  const nodeWaveById = new Map<string, number>(graph.nodes.map((n) => [n.id, n.wave]));
  for (const e of graph.edges) {
    if (e.from === e.to) continue;
    const fromWave = nodeWaveById.get(e.from);
    if (fromWave === undefined || fromWave !== nodeWaveById.get(e.to)) continue;
    const dedupeKey = `${e.from}\0${e.to}`;
    if (seenIntraEdge.has(dedupeKey)) continue;
    seenIntraEdge.add(dedupeKey);

    let adj = intraWaveAdj.get(fromWave);
    if (!adj) {
      adj = new Map();
      intraWaveAdj.set(fromWave, adj);
    }
    let outs = adj.get(e.from);
    if (!outs) {
      outs = [];
      adj.set(e.from, outs);
    }
    outs.push(e.to);

    let inDeg = intraWaveInDeg.get(fromWave);
    if (!inDeg) {
      inDeg = new Map();
      intraWaveInDeg.set(fromWave, inDeg);
    }
    inDeg.set(e.to, (inDeg.get(e.to) ?? 0) + 1);
  }

  for (const wave of waveNumbers) {
    const waveNodes = nodesByWave.get(wave) ?? [];
    const adj = intraWaveAdj.get(wave);
    const inDeg = intraWaveInDeg.get(wave);
    const rank = new Map<string, number>();
    const queue: string[] = [];
    for (const n of waveNodes) {
      rank.set(n.id, 0);
      if ((inDeg?.get(n.id) ?? 0) === 0) {
        queue.push(n.id);
      }
    }

    let head = 0;
    while (head < queue.length) {
      const u = queue[head++]!;
      const uRank = rank.get(u) ?? 0;
      const neighbors = adj?.get(u);
      if (!neighbors) continue;
      for (const v of neighbors) {
        const nextRank = uRank + 1;
        if (nextRank > (rank.get(v) ?? 0)) {
          rank.set(v, nextRank);
        }
        const rem = (inDeg?.get(v) ?? 1) - 1;
        inDeg?.set(v, rem);
        if (rem === 0) {
          queue.push(v);
        }
      }
    }

    // Cycle-safe fallback only for any nodes trapped in a cycle
    if (head < waveNodes.length && adj) {
      const visited = new Set(queue);
      const cyclicEdges: { from: string; to: string }[] = [];
      for (const [from, neighbors] of adj.entries()) {
        for (const to of neighbors) {
          if (!visited.has(from) || !visited.has(to)) {
            cyclicEdges.push({ from, to });
          }
        }
      }
      const remaining = waveNodes.length - head;
      for (let iter = 0; iter < remaining; iter++) {
        let changed = false;
        for (const ce of cyclicEdges) {
          const fromRank = rank.get(ce.from) ?? 0;
          const toRank = rank.get(ce.to) ?? 0;
          if (toRank < fromRank + 1) {
            rank.set(ce.to, fromRank + 1);
            changed = true;
          }
        }
        if (!changed) break;
      }
    }

    for (const n of waveNodes) {
      subColByNode.set(n.id, rank.get(n.id) ?? 0);
    }
  }

  // 4. Compute wave column widths & horizontal X origins
  const waveSubColCount = new Map<number, number>();
  for (const wave of waveNumbers) {
    const waveNodes = nodesByWave.get(wave) ?? [];
    let maxRank = 0;
    for (const n of waveNodes) {
      const r = subColByNode.get(n.id) ?? 0;
      if (r > maxRank) maxRank = r;
    }
    waveSubColCount.set(wave, maxRank + 1);
  }

  const positionedWaves: PositionedWave[] = [];
  const waveXMap = new Map<number, number>();
  const effectiveWaveGap = graph.boundaries.length > 0 ? WAVE_GAP_WITH_BOUNDARY : WAVE_GAP;
  let cursorX = LANE_HEADER_WIDTH + 20;

  for (const wave of waveNumbers) {
    const cols = waveSubColCount.get(wave) ?? 1;
    const width = cols * NODE_WIDTH + Math.max(0, cols - 1) * COL_GAP + 32;
    positionedWaves.push({ wave, x: cursorX, width });
    waveXMap.set(wave, cursorX);
    cursorX += width + effectiveWaveGap;
  }

  // 5. Compute lane heights based on max vertical stack in any (chain, wave, subCol) cell
  const cellNodes = new Map<string, LiveGraphNodeDto[]>();
  for (const n of graph.nodes) {
    const subCol = subColByNode.get(n.id) ?? 0;
    const key = `${n.chain}|${n.wave}|${subCol}`;
    const bucket = cellNodes.get(key) ?? [];
    bucket.push(n);
    cellNodes.set(key, bucket);
  }

  // Sort nodes deterministically within each cell
  for (const bucket of cellNodes.values()) {
    bucket.sort((a, b) => {
      const ca = CATEGORY_ORDER[a.category];
      const cb = CATEGORY_ORDER[b.category];
      if (ca !== cb) return ca - cb;
      return a.label.localeCompare(b.label);
    });
  }

  const positionedLanes: PositionedLane[] = [];
  let cursorY = WAVE_HEADER_HEIGHT;

  for (let laneIdx = 0; laneIdx < chains.length; laneIdx++) {
    const chain = chains[laneIdx] ?? "unknown";
    let maxRows = 1;
    for (const [key, bucket] of cellNodes.entries()) {
      if (key.startsWith(`${chain}|`)) {
        maxRows = Math.max(maxRows, bucket.length);
      }
    }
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

  for (const [key, bucket] of cellNodes.entries()) {
    const parts = key.split("|");
    const chain = parts[0] ?? "unknown";
    const wave = Number.parseInt(parts[1] ?? "0", 10);
    const subCol = Number.parseInt(parts[2] ?? "0", 10);
    const lane = laneMap.get(chain);
    const waveX = waveXMap.get(wave) ?? LANE_HEADER_WIDTH + 20;
    if (!lane) continue;

    const x = waveX + 16 + subCol * (NODE_WIDTH + COL_GAP);
    const totalStackHeight = bucket.length * NODE_HEIGHT + Math.max(0, bucket.length - 1) * ROW_GAP;
    const innerHeight = lane.height - LANE_PAD_TOP - LANE_PAD_BOTTOM;
    const startY = lane.y + LANE_PAD_TOP + Math.max(0, Math.floor((innerHeight - totalStackHeight) / 2));

    for (let rowIdx = 0; rowIdx < bucket.length; rowIdx++) {
      const node = bucket[rowIdx];
      if (!node) continue;
      const y = startY + rowIdx * (NODE_HEIGHT + ROW_GAP);
      const pn: PositionedNode = {
        node,
        x,
        y,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        laneIndex: chainIndexMap.get(chain) ?? 0,
        wave,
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

  // 7. Compute atomic bundle corner-tick brackets
  const positionedBundles: PositionedBundle[] = [];
  for (const bundle of graph.bundles) {
    const members = bundle.node_ids
      .map((id) => positionedNodeById.get(id))
      .filter((pn): pn is PositionedNode => pn !== undefined);
    if (members.length === 0) continue;

    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;

    for (const m of members) {
      minX = Math.min(minX, m.x);
      minY = Math.min(minY, m.y);
      maxX = Math.max(maxX, m.x + m.width);
      maxY = Math.max(maxY, m.y + m.height);
    }

    positionedBundles.push({
      bundle,
      x: minX - 10,
      y: minY - 20,
      width: maxX - minX + 20,
      height: maxY - minY + 30,
    });
  }

  // 8. Compute async bridge diamond checkpoints between waves
  const positionedBoundaries: PositionedBoundary[] = [];
  for (const boundary of graph.boundaries) {
    const fromWave = positionedWaves.find((w) => w.wave === boundary.from_wave);
    const toWave = positionedWaves.find((w) => w.wave === boundary.to_wave);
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

  // 9. Route edges (smooth Bezier within lane, crisp orthogonal drop across lanes)
  // Pre-index positioned nodes by horizontal row (y) and pre-index bundle bottom per node for O(log N) obstruction checks
  const nodesByRow = new Map<number, PositionedNode[]>();
  for (const pn of positionedNodes) {
    const rowKey = Math.round(pn.y);
    const rowList = nodesByRow.get(rowKey);
    if (rowList) rowList.push(pn);
    else nodesByRow.set(rowKey, [pn]);
  }
  for (const rowList of nodesByRow.values()) {
    rowList.sort((a, b) => a.x - b.x);
  }

  const bundleBottomByNodeId = new Map<string, number>();
  for (const pb of positionedBundles) {
    const bottom = pb.y + pb.height;
    for (const id of pb.bundle.node_ids) {
      const prev = bundleBottomByNodeId.get(id);
      if (prev === undefined || bottom > prev) {
        bundleBottomByNodeId.set(id, bottom);
      }
    }
  }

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
      // Detect intermediate nodes sitting on the same horizontal row between `src` and `dst` via binary search
      let maxObstructionBottom = -1;
      if (Math.abs(src.y - dst.y) < 1) {
        const rowList = nodesByRow.get(Math.round(src.y));
        if (rowList && rowList.length > 2) {
          let lo = 0;
          let hi = rowList.length;
          const minX = sx + 2 - NODE_WIDTH;
          while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if ((rowList[mid]?.x ?? Number.POSITIVE_INFINITY) <= minX) {
              lo = mid + 1;
            } else {
              hi = mid;
            }
          }
          for (let i = lo; i < rowList.length; i++) {
            const mid = rowList[i];
            if (!mid) continue;
            if (mid.x >= tx - 2) break;
            if (mid.node.id === src.node.id || mid.node.id === dst.node.id) continue;
            if (mid.x + mid.width > sx + 2) {
              const bBottom = bundleBottomByNodeId.get(mid.node.id) ?? (mid.y + mid.height);
              const candidateBottom = Math.max(src.y + src.height, mid.y + mid.height, bBottom);
              if (candidateBottom > maxObstructionBottom) {
                maxObstructionBottom = candidateBottom;
              }
            }
          }
        }
      }

      if (maxObstructionBottom >= 0) {
        const bypassY = maxObstructionBottom + 14;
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

  const worldWidth = Math.max(640, cursorX - effectiveWaveGap + STAGE_PAD_RIGHT);
  const worldHeight = Math.max(190, cursorY + STAGE_PAD_BOTTOM);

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

/**
 * Computes upstream (`inbound`), downstream (`outbound`), `selected`, and `remote`
 * relations for bidirectional caret / node highlighting.
 */
export function computeNodeRelations(
  graph: LiveGraphDto,
  selectedNodeId: string | null,
): RelationGraph {
  const nodeRelations = new Map<string, NodeRelation>();
  const edgeRelations = new Map<string, EdgeRelation>();

  if (!selectedNodeId || !graph.nodes.some((n) => n.id === selectedNodeId)) {
    for (const n of graph.nodes) nodeRelations.set(n.id, "remote");
    for (const e of graph.edges) edgeRelations.set(e.id, "context");
    return { nodeRelations, edgeRelations };
  }

  const incoming = new Map<string, LiveGraphEdgeDto[]>();
  const outgoing = new Map<string, LiveGraphEdgeDto[]>();
  for (const e of graph.edges) {
    const inList = incoming.get(e.to) ?? [];
    inList.push(e);
    incoming.set(e.to, inList);
    const outList = outgoing.get(e.from) ?? [];
    outList.push(e);
    outgoing.set(e.from, outList);
  }

  const inboundNodes = new Set<string>();
  const inboundEdges = new Set<string>();
  const inQueue: string[] = [selectedNodeId];
  let inHead = 0;
  while (inHead < inQueue.length) {
    const cur = inQueue[inHead++];
    if (!cur) continue;
    for (const e of incoming.get(cur) ?? []) {
      inboundEdges.add(e.id);
      if (!inboundNodes.has(e.from) && e.from !== selectedNodeId) {
        inboundNodes.add(e.from);
        inQueue.push(e.from);
      }
    }
  }

  const outboundNodes = new Set<string>();
  const outboundEdges = new Set<string>();
  const outQueue: string[] = [selectedNodeId];
  let outHead = 0;
  while (outHead < outQueue.length) {
    const cur = outQueue[outHead++];
    if (!cur) continue;
    for (const e of outgoing.get(cur) ?? []) {
      outboundEdges.add(e.id);
      if (!outboundNodes.has(e.to) && e.to !== selectedNodeId) {
        outboundNodes.add(e.to);
        outQueue.push(e.to);
      }
    }
  }

  for (const n of graph.nodes) {
    if (n.id === selectedNodeId) {
      nodeRelations.set(n.id, "selected");
    } else if (inboundNodes.has(n.id)) {
      nodeRelations.set(n.id, "inbound");
    } else if (outboundNodes.has(n.id)) {
      nodeRelations.set(n.id, "outbound");
    } else {
      nodeRelations.set(n.id, "remote");
    }
  }

  for (const e of graph.edges) {
    if (outboundEdges.has(e.id)) {
      edgeRelations.set(e.id, "outbound");
    } else if (inboundEdges.has(e.id)) {
      edgeRelations.set(e.id, "inbound");
    } else {
      edgeRelations.set(e.id, "context");
    }
  }

  return { nodeRelations, edgeRelations };
}

/**
 * Finds the most specific graph node whose `FileId(0)` editor span encloses `cursorUtf16`.
 */
export function findActiveNodeForCursor(
  graph: LiveGraphDto,
  cursorUtf16: number | null,
): string | null {
  if (cursorUtf16 === null || cursorUtf16 < 0) return null;
  let bestId: string | null = null;
  let bestSpanLen = Number.POSITIVE_INFINITY;

  for (const n of graph.nodes) {
    if (!n.span) continue;
    if (cursorUtf16 >= n.span.start_utf16 && cursorUtf16 <= n.span.end_utf16) {
      const len = n.span.end_utf16 - n.span.start_utf16;
      if (len < bestSpanLen) {
        bestSpanLen = len;
        bestId = n.id;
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
