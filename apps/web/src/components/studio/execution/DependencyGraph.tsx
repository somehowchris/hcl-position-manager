import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { LiveGraphDto } from "@/features/score/lsp/types";
import { Flag, type Candidate } from "./Frame";

type Props = Candidate & {
  graph?: LiveGraphDto;
  stale: boolean;
  selected?: string;
  go: (line: number, col: number) => void;
};

// Visit prerequisites before their consumers. This keeps short edges on
// the inside track and lets longer connections bypass the intervening rows.
function orderedNodes(graph?: LiveGraphDto) {
  if (!graph || graph.mode !== "solved") return graph?.nodes ?? [];
  const remaining = new Set(graph.nodes.map((node) => node.id));
  const result = [];
  while (remaining.size) {
    const next = graph.nodes.find(
      (node) => remaining.has(node.id) && !graph.edges.some((edge) => edge.to === node.id && remaining.has(edge.from)),
    );
    if (!next) return graph.nodes;
    result.push(next);
    remaining.delete(next.id);
  }
  return result;
}

export function DependencyGraph({ option, graph, stale, selected, go }: Props) {
  const marker = useId();
  const [visual, setVisual] = useState(option !== "C");
  const [open, setOpen] = useState(true);
  const nodes = useMemo(() => orderedNodes(graph), [graph]);
  const edges = graph?.edges ?? [];
  const connections = (id: string) => edges.filter((e) => e.to === id);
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
  const index = (id: string) => nodes.findIndex((n) => n.id === id);
  const at = (id: string) => ports[index(id)] ?? 0;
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
                  const distance = Math.abs(index(e.to) - index(e.from));
                  const x = Math.max(6, 42 - 12 * distance);
                  const portOffset = Math.max(-15, 18 - 10 * distance);
                  const start = at(e.from) + portOffset;
                  const y = at(e.to) - portOffset;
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
                const parents = connections(n.id)
                  .map((e) => {
                    const parent = nodes.find((p) => p.id === e.from);
                    return parent?.span ? "L" + parent.span.line : parent?.label;
                  })
                  .join(", ");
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
                  {nodes.find((n) => n.id === e.from)?.label} → {nodes.find((n) => n.id === e.to)?.label} · {e.kind}
                </p>
              ))}
            </details>
          )}
        </>
      )}
    </section>
  );
}
