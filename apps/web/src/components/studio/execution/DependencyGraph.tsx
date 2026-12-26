import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { LiveGraphDto, LiveGraphEdgeDto, LiveGraphNodeDto } from "@/features/score/lsp/types";
import { Flag, type Candidate } from "./Frame";

type Props = Candidate & {
  graph?: LiveGraphDto;
  stale: boolean;
  selected?: string;
  go: (line: number, col: number) => void;
};

const EMPTY_EDGES: readonly LiveGraphEdgeDto[] = [];

// Visit prerequisites before their consumers. This keeps short edges on
// the inside track and lets longer connections bypass the intervening rows.
// Uses Kahn's algorithm with a binary min-heap over original node indices so
// tie-breaking matches linear scan order in O((V + E) log V).
export function orderedNodes(graph?: LiveGraphDto): readonly LiveGraphNodeDto[] {
  if (!graph || graph.mode !== "solved") return graph?.nodes ?? [];
  const nodes = graph.nodes;
  const n = nodes.length;
  if (n <= 1) return nodes;

  const idToIndex = new Map<string, number>();
  for (let i = 0; i < n; i++) {
    const id = nodes[i]!.id;
    if (!idToIndex.has(id)) idToIndex.set(id, i);
  }
  const uniqueCount = idToIndex.size;

  const edges = graph.edges;
  const edgeCount = edges.length;
  const inDegree = new Int32Array(n);
  const head = new Int32Array(n);
  head.fill(-1);
  const edgeTo = new Int32Array(edgeCount);
  const edgeNext = new Int32Array(edgeCount);
  let edgeWrite = 0;

  for (let i = 0; i < edgeCount; i++) {
    const edge = edges[i]!;
    const fromIdx = idToIndex.get(edge.from);
    const toIdx = idToIndex.get(edge.to);
    if (fromIdx === undefined || toIdx === undefined) continue;
    inDegree[toIdx] = inDegree[toIdx]! + 1;
    edgeTo[edgeWrite] = toIdx;
    edgeNext[edgeWrite] = head[fromIdx]!;
    head[fromIdx] = edgeWrite;
    edgeWrite++;
  }

  // Insertion order of idToIndex is strictly ascending, so appending
  // zero-indegree indices directly forms a valid min-heap in O(V).
  const heap = new Int32Array(uniqueCount);
  let heapSize = 0;
  for (const idx of idToIndex.values()) {
    if (inDegree[idx] === 0) {
      heap[heapSize++] = idx;
    }
  }

  const result: LiveGraphNodeDto[] = [];
  while (heapSize > 0) {
    const idx = heap[0]!;
    heapSize--;
    if (heapSize > 0) {
      const last = heap[heapSize]!;
      let pos = 0;
      const half = heapSize >> 1;
      while (pos < half) {
        let child = (pos << 1) + 1;
        const right = child + 1;
        if (right < heapSize && heap[right]! < heap[child]!) child = right;
        if (last <= heap[child]!) break;
        heap[pos] = heap[child]!;
        pos = child;
      }
      heap[pos] = last;
    }

    result.push(nodes[idx]!);

    for (let e = head[idx]!; e !== -1; e = edgeNext[e]!) {
      const toIdx = edgeTo[e]!;
      const nextDeg = inDegree[toIdx]! - 1;
      inDegree[toIdx] = nextDeg;
      if (nextDeg === 0) {
        let pos = heapSize++;
        while (pos > 0) {
          const parent = (pos - 1) >> 1;
          const parentVal = heap[parent]!;
          if (parentVal <= toIdx) break;
          heap[pos] = parentVal;
          pos = parent;
        }
        heap[pos] = toIdx;
      }
    }
  }

  return result.length === uniqueCount ? result : nodes;
}

export type GraphLookup = {
  readonly indexById: ReadonlyMap<string, number>;
  readonly nodeById: ReadonlyMap<string, LiveGraphNodeDto>;
  readonly incomingById: ReadonlyMap<string, readonly LiveGraphEdgeDto[]>;
};

export function buildGraphLookup(
  nodes: readonly LiveGraphNodeDto[],
  edges: readonly LiveGraphEdgeDto[],
): GraphLookup {
  const indexById = new Map<string, number>();
  const nodeById = new Map<string, LiveGraphNodeDto>();
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i]!;
    if (!indexById.has(node.id)) {
      indexById.set(node.id, i);
      nodeById.set(node.id, node);
    }
  }
  const incomingById = new Map<string, LiveGraphEdgeDto[]>();
  for (let i = 0; i < edges.length; i++) {
    const edge = edges[i]!;
    const list = incomingById.get(edge.to);
    if (list) list.push(edge);
    else incomingById.set(edge.to, [edge]);
  }
  return { indexById, nodeById, incomingById };
}

export function formatNodeParents(
  nodeId: string,
  incomingById: ReadonlyMap<string, readonly LiveGraphEdgeDto[]>,
  nodeById: ReadonlyMap<string, LiveGraphNodeDto>,
): string {
  const incoming = incomingById.get(nodeId);
  if (!incoming || incoming.length === 0) return "";
  let out = "";
  for (let i = 0; i < incoming.length; i++) {
    if (i > 0) out += ", ";
    const parent = nodeById.get(incoming[i]!.from);
    const text = parent?.span ? "L" + parent.span.line : parent?.label;
    if (text !== undefined) out += text;
  }
  return out;
}

export function DependencyGraph({ option, graph, stale, selected, go }: Props) {
  const marker = useId();
  const [visual, setVisual] = useState(option !== "C");
  const [open, setOpen] = useState(true);
  const nodes = useMemo(() => orderedNodes(graph), [graph]);
  const edges = graph?.edges ?? EMPTY_EDGES;
  const { indexById, nodeById, incomingById } = useMemo(() => buildGraphLookup(nodes, edges), [nodes, edges]);
  const [wide, setWide] = useState(() => matchMedia("(min-width: 48rem)").matches);
  useEffect(() => {
    const query = matchMedia("(min-width: 48rem)");
    const resize = () => setWide(query.matches);
    query.addEventListener("change", resize);
    return () => query.removeEventListener("change", resize);
  }, []);
  const horizontal = option === "B" && wide;
  // Work in CSS pixels so the same arrowhead lands on a wrapped row on
  // phones and on the column center in the expanded desktop graph.
  const list = useRef<HTMLOListElement>(null);
  const [ports, setPorts] = useState<number[]>([]);
  useLayoutEffect(() => {
    const root = list.current;
    if (!root || !visual) return;
    const items = Array.from(root.children);
    const measure = () => {
      const origin = root.getBoundingClientRect();
      setPorts(
        items.map((item) => {
          const box = item.getBoundingClientRect();
          return horizontal ? box.left - origin.left + box.width / 2 : box.top - origin.top + box.height / 2;
        }),
      );
    };
    const observer = new ResizeObserver(measure);
    items.forEach((item) => observer.observe(item));
    measure();
    return () => observer.disconnect();
  }, [horizontal, nodes, open, visual]);
  const track = (x: number, y: number) => (horizontal ? [y, x] : [x, y]);
  return (
    <section tabIndex={-1} className="ex-paper ex-pad ex-stack ex-graph">
      <div className="ex-line">
        <h2>Dependencies</h2>
        {stale && <Flag tone="caution">Stale graph</Flag>}
        {option === "B" && (
          <button aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Collapse" : "Expand"} graph
          </button>
        )}
        {option === "C" && (
          <button aria-pressed={visual} onClick={() => setVisual(!visual)}>
            Visual map
          </button>
        )}
      </div>
      {open && (
        <>
          <p className="ex-note">
            {stale
              ? "Recheck source to update line links."
              : graph
                ? nodes.length + " nodes · " + edges.length + " dependencies"
                : "Reading source…"}
          </p>
          {stale && <strong className="ex-stale-list">{visual ? "Map" : "List"} out of date · Links paused</strong>}
          <div className="ex-links" data-horizontal={horizontal} data-visual={visual} data-stale={stale}>
            {visual && (
              <svg aria-hidden="true" className="ex-arcs">
                <defs>
                  <marker
                    id={marker + "-port"}
                    markerUnits="userSpaceOnUse"
                    markerWidth="6"
                    markerHeight="6"
                    refX="3"
                    refY="3"
                  >
                    <circle cx="3" cy="3" r="3" fill="context-stroke" />
                  </marker>
                  <marker
                    id={marker}
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="4"
                    orient="auto"
                    markerUnits="userSpaceOnUse"
                  >
                    <path d="M1 1L7 4 1 7Z" fill="context-stroke" />
                  </marker>
                </defs>
                {edges.map((e) => {
                  const active = !stale && (selected === e.to || selected === e.from);
                  const fromIdx = indexById.get(e.from) ?? -1;
                  const toIdx = indexById.get(e.to) ?? -1;
                  const distance = Math.abs(toIdx - fromIdx);
                  const x = Math.max(6, 42 - 12 * distance);
                  const portOffset = Math.max(-15, 18 - 10 * distance);
                  const start = (ports[fromIdx] ?? 0) + portOffset;
                  const y = (ports[toIdx] ?? 0) - portOffset;
                  return (
                    <path
                      key={e.id}
                      d={`M${track(56, start)} L${track(x, start)} L${track(x, y)} L${track(56, y)}`}
                      stroke={active ? "var(--brand)" : "var(--line-control)"}
                      strokeWidth={active ? 2 : 1}
                      vectorEffect="non-scaling-stroke"
                      fill="none"
                      markerStart={`url(#${marker}-port)`}
                      markerEnd={`url(#${marker})`}
                    />
                  );
                })}
              </svg>
            )}
            <ol ref={list}>
              {nodes.map((n) => {
                const span = n.span;
                const parents = formatNodeParents(n.id, incomingById, nodeById);
                return (
                  <li key={n.id}>
                    <button
                      disabled={stale || !span}
                      data-source-line={span?.line}
                      aria-pressed={!stale && selected === n.id}
                      onClick={() => span && go(span.line, span.col)}
                    >
                      <strong>{n.label}</strong>
                      <span>
                        {span ? "Line " + span.line : "Generated"} · {n.chain}
                      </span>
                      <span className={visual ? "sr-only" : "ex-requires"}>
                        {parents ? "Requires " + parents : "No prerequisites"}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </div>
          {visual && edges.length > 0 && (
            <details>
              <summary>Read dependencies</summary>
              {edges.map((e) => (
                <p className="ex-strip" key={e.id}>
                  {nodeById.get(e.from)?.label} → {nodeById.get(e.to)?.label} · {e.kind}
                </p>
              ))}
            </details>
          )}
        </>
      )}
    </section>
  );
}
