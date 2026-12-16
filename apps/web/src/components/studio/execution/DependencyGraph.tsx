import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { LiveGraphDto } from "@/features/score/lsp/types";
import { Flag, type Candidate } from "./Frame";

type Props = Candidate & {
  graph?: LiveGraphDto;
  stale: boolean;
  selected?: string;
  go: (line: number, col: number) => void;
};

export function DependencyGraph({ option, graph, stale, selected, go }: Props) {
  const marker = useId();
  const [visual, setVisual] = useState(option !== "C");
  const [open, setOpen] = useState(true);
  const nodes = graph?.nodes ?? [];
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
  }, [horizontal, nodes.length, open, visual]);
  const at = (id: string) => ports[nodes.findIndex((n) => n.id === id)] ?? 0;
  const track = (x: number, y: number) => (horizontal ? [y, x] : [x, y]);
  return (
    <section className="ex-paper ex-pad ex-stack ex-graph">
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
          <div className="ex-links" data-horizontal={horizontal} data-visual={visual}>
            {visual && (
              <svg aria-hidden="true" className="ex-arcs">
                <defs>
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
                {edges.map((e, i) => {
                  const active = selected === e.to || selected === e.from;
                  const y = at(e.to) + 6;
                  const x = 6 + (i % 5) * 8;
                  return (
                    <path
                      key={e.id}
                      d={`M${track(56, at(e.from) - 6)} L${track(x, at(e.from) - 6)} L${track(x, y)} L${track(56, y)}`}
                      stroke={active ? "var(--brand)" : "var(--line-control)"}
                      strokeWidth={active ? 2 : 1}
                      vectorEffect="non-scaling-stroke"
                      fill="none"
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
                  .map((e) => nodes.find((p) => p.id === e.from)?.label)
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
                      <span className={visual ? "sr-only" : ""}>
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
                  {e.from} → {e.to} · {e.kind}
                </p>
              ))}
            </details>
          )}
        </>
      )}
    </section>
  );
}
