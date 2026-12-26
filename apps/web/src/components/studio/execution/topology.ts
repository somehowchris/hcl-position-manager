import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import type { Option } from "./Frame";

export const schedules = studioFixtures.rail;
export type Plan = typeof schedules.parallel_pre_async;
export type Operation = Plan["dag"]["nodes"][number];
export type AtomicBundle = Plan["dag"]["atomic_bundles"][number];
export type Edge = Pick<Plan["dag"]["edges"][number], "from" | "to" | "kind">;
export const labels = ["Wrap ETH", "Merge swaps", "Across v3", "Claim AERO", "Enter Beefy", "Mint PT", "Verify guards"];

export interface PlanGraphIndex {
  readonly edges: readonly Edge[];
  readonly bundleById: ReadonlyMap<number, AtomicBundle>;
  readonly adjacentByNode: ReadonlyMap<number, ReadonlySet<number>>;
  readonly hasAsyncIncoming: ReadonlySet<number>;
  readonly upstreamNeighbors: ReadonlyMap<number, string>;
  readonly downstreamNeighbors: ReadonlyMap<number, string>;
  readonly upstreamRelation: ReadonlyMap<number, string>;
  readonly downstreamRelation: ReadonlyMap<number, string>;
}

function formatStepIndex(idx: number): string {
  return String(idx + 1).padStart(2, "0");
}

function formatNeighborList(linked: readonly Edge[], upstream: boolean): string {
  if (linked.length === 0) return "None";
  const parts: string[] = [];
  for (const edge of linked) {
    const other = upstream ? edge.from : edge.to;
    parts.push(`${formatStepIndex(other)} ${labels[other]}${edge.kind === "schedule" ? " (schedule)" : ""}`);
  }
  return parts.join(", ");
}

/**
 * Builds an O(V + E) graph index for `plan`: resolves async schedule prerequisites once,
 * maps atomic bundles by ID, indexes per-node adjacency sets, and precomputes formatted
 * upstream/downstream dependency strings so render passes stay O(1) per node.
 */
export function buildPlanGraph(plan: Plan): PlanGraphIndex {
  const bundleById = new Map<number, AtomicBundle>();
  for (const bundle of plan.dag.atomic_bundles) {
    bundleById.set(bundle.bundle_id, bundle);
  }

  const edges: Edge[] = [...plan.dag.edges];
  const boundary = plan.dag.async_boundaries[0];
  if (boundary) {
    const bridgeNode = plan.dag.nodes.find(
      (n) => n.bundle_id === boundary.source_bundle_id && n.kind === "bridge",
    );
    if (bridgeNode !== undefined) {
      const from = bridgeNode.idx;
      const existing = new Set<string>();
      for (const edge of plan.dag.edges) {
        existing.add(`${edge.from}:${edge.to}`);
      }
      for (const id of boundary.dependent_bundle_ids) {
        const bundle = bundleById.get(id);
        const to = bundle?.node_indices[0];
        if (to === undefined) continue;
        const key = `${from}:${to}`;
        if (!existing.has(key)) {
          existing.add(key);
          edges.push({ from, to, kind: "schedule" });
        }
      }
    }
  }

  const incoming = new Map<number, Edge[]>();
  const outgoing = new Map<number, Edge[]>();
  const adjacentByNode = new Map<number, Set<number>>();
  const hasAsyncIncoming = new Set<number>();

  for (const node of plan.dag.nodes) {
    incoming.set(node.idx, []);
    outgoing.set(node.idx, []);
    adjacentByNode.set(node.idx, new Set());
  }

  for (const edge of edges) {
    let outList = outgoing.get(edge.from);
    if (!outList) {
      outList = [];
      outgoing.set(edge.from, outList);
    }
    outList.push(edge);

    let inList = incoming.get(edge.to);
    if (!inList) {
      inList = [];
      incoming.set(edge.to, inList);
    }
    inList.push(edge);

    let fromAdj = adjacentByNode.get(edge.from);
    if (!fromAdj) {
      fromAdj = new Set();
      adjacentByNode.set(edge.from, fromAdj);
    }
    fromAdj.add(edge.to);

    let toAdj = adjacentByNode.get(edge.to);
    if (!toAdj) {
      toAdj = new Set();
      adjacentByNode.set(edge.to, toAdj);
    }
    toAdj.add(edge.from);

    if (edge.kind === "async_bridge_arrival" || edge.kind === "schedule") {
      hasAsyncIncoming.add(edge.to);
    }
  }

  const upstreamNeighbors = new Map<number, string>();
  const downstreamNeighbors = new Map<number, string>();
  const upstreamRelation = new Map<number, string>();
  const downstreamRelation = new Map<number, string>();

  for (const node of plan.dag.nodes) {
    const up = formatNeighborList(incoming.get(node.idx) ?? [], true);
    const down = formatNeighborList(outgoing.get(node.idx) ?? [], false);
    upstreamNeighbors.set(node.idx, up);
    downstreamNeighbors.set(node.idx, down);
    upstreamRelation.set(node.idx, up === "None" ? "No prerequisites" : "Requires " + up);
    downstreamRelation.set(node.idx, down === "None" ? "No dependents" : "Unlocks " + down);
  }

  return {
    edges,
    bundleById,
    adjacentByNode,
    hasAsyncIncoming,
    upstreamNeighbors,
    downstreamNeighbors,
    upstreamRelation,
    downstreamRelation,
  };
}

const planGraphCache = new WeakMap<Plan, PlanGraphIndex>();

export function getPlanGraph(plan: Plan): PlanGraphIndex {
  let cached = planGraphCache.get(plan);
  if (!cached) {
    cached = buildPlanGraph(plan);
    planGraphCache.set(plan, cached);
  }
  return cached;
}

// The sequential preview moves the independent claim behind the asynchronous
// boundary. It is a scheduling prerequisite, never an extra token transfer.
export function dependencies(plan: Plan): Edge[] {
  return [...getPlanGraph(plan).edges];
}

export type Point = { x: number; y: number };
export const halfHeight = 24;

// Fixture 02 has two three-operation runs and one independent claim. Keep
// port coordinates and HTML hit boxes in the same CSS-pixel coordinate space.
export function layout(size: number, variant: Option, zoom: number, nodes: Operation[]) {
  const vertical = size < 800 || nodes.length < 7;
  const columns = variant === "C" && !vertical;
  const width = Math.floor(size * Math.max(1, zoom));
  const halfWidth = Math.floor(Math.min(86, vertical ? (size - 88) / 2 : size * 0.091) * zoom);
  const centers = new Map<number, Point>();
  let maxY = Number.NEGATIVE_INFINITY;
  const put = (idx: number, x: number, y: number) => {
    const py = Math.round(y * zoom);
    if (py > maxY) maxY = py;
    centers.set(idx, { x: Math.round(width * x), y: py });
  };
  if (vertical) {
    let y = 78;
    nodes.forEach((n, i) => {
      if (i && nodes[i - 1]?.bundle_id !== n.bundle_id) y += 54;
      put(n.idx, 0.5, y);
      y += 88;
    });
  } else if (columns) {
    for (let i = 0; i < 3; i++) {
      put(i, 0.15, 106 + i * 114);
      put(i + 4, 0.85, 184 + i * 114);
    }
    put(3, 0.5, 106);
  } else {
    const rise = variant === "A" ? 30 : 0;
    for (let i = 0; i < 3; i++) {
      put(i, 0.13 + i * 0.245, 128 - (i === 1 ? rise : 0));
      put(i + 4, 0.38 + i * 0.245, 340 + (i === 1 ? rise : 0));
    }
    put(3, 0.13, 340);
  }

  function route(edge: Edge) {
    const a = centers.get(edge.from)!;
    const b = centers.get(edge.to)!;
    const bottom = a.y + halfHeight;
    const top = b.y - halfHeight;
    const left = b.x - halfWidth;
    const right = a.x + halfWidth;
    if (vertical && edge.from === 2 && edge.to === 4) {
      const bypass = a.x - halfWidth - 30;
      return `M${a.x - halfWidth},${a.y} H${bypass} V${b.y} H${left}`;
    }
    if (vertical && edge.from === 2 && edge.to === 3) {
      const bypass = right + 30;
      return `M${right},${a.y} H${bypass} V${b.y} H${b.x + halfWidth}`;
    }
    if (a.x === b.x) return `M${a.x},${bottom} V${top}`;
    if (columns) {
      const via = Math.round(width * (edge.to === 3 ? 0.315 : 0.685));
      if (edge.to === 4) return `M${a.x},${bottom} v20 H${via} V${b.y} H${left}`;
      return `M${right},${a.y} H${via} V${b.y} H${left}`;
    }
    if (edge.from === 2) {
      const mid = Math.round((edge.to === 3 ? 194 : 224) * zoom);
      const output = edge.to === 3 ? a.x - 18 : a.x;
      return `M${output},${bottom} V${mid} H${b.x} V${top}`;
    }
    const via = Math.round((right + left) / 2);
    return a.y === b.y ? `M${right},${a.y} H${left}` : `M${right},${a.y} H${via} V${b.y} H${left}`;
  }

  function enclosure(indices: number[]) {
    let minX = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxEncY = Number.NEGATIVE_INFINITY;
    for (const i of indices) {
      const p = centers.get(i)!;
      if (p.x < minX) minX = p.x;
      if (p.x > maxX) maxX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.y > maxEncY) maxEncY = p.y;
    }
    return {
      left: minX - halfWidth - 12,
      top: minY - halfHeight - 14,
      width: maxX - minX + 2 * halfWidth + 24,
      height: maxEncY - minY + 2 * halfHeight + 28,
    };
  }

  const height = maxY + 76;
  return { centers, width, height, halfWidth, route, enclosure, vertical };
}
