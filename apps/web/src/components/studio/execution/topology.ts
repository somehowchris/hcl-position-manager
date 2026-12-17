import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import type { Option } from "./Frame";

export const schedules = studioFixtures.rail;
export type Plan = typeof schedules.parallel_pre_async;
export type Operation = Plan["dag"]["nodes"][number];
export type Edge = Pick<Plan["dag"]["edges"][number], "from" | "to" | "kind">;
export const labels = ["Wrap ETH", "Merge swaps", "Across v3", "Claim AERO", "Enter Beefy", "Mint PT", "Verify guards"];

// The sequential preview moves the independent claim behind the asynchronous
// boundary. It is a scheduling prerequisite, never an extra token transfer.
export function dependencies(plan: Plan): Edge[] {
  const boundary = plan.dag.async_boundaries[0]!;
  const prerequisites = boundary.dependent_bundle_ids.flatMap((id) => {
    const bundle = plan.dag.atomic_bundles.find((b) => b.bundle_id === id)!;
    const from = plan.dag.nodes.find((n) => n.bundle_id === boundary.source_bundle_id && n.kind === "bridge")!.idx;
    const to = bundle.node_indices[0]!;
    return plan.dag.edges.some((e) => e.from === from && e.to === to) ? [] : [{ from, to, kind: "schedule" }];
  });
  return [...plan.dag.edges, ...prerequisites];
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
  const put = (idx: number, x: number, y: number) =>
    centers.set(idx, { x: Math.round(width * x), y: Math.round(y * zoom) });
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
    const points = indices.map((i) => centers.get(i)!);
    const xs = points.map((p) => p.x);
    const ys = points.map((p) => p.y);
    return {
      left: Math.min(...xs) - halfWidth - 12,
      top: Math.min(...ys) - halfHeight - 14,
      width: Math.max(...xs) - Math.min(...xs) + 2 * halfWidth + 24,
      height: Math.max(...ys) - Math.min(...ys) + 2 * halfHeight + 28,
    };
  }

  const height = Math.max(...Array.from(centers.values(), (p) => p.y)) + 76;
  return { centers, width, height, halfWidth, route, enclosure, vertical };
}
