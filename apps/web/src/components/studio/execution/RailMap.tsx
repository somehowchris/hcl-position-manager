import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { scaleRawToDecimalString } from "@/lib/format/amount";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { Flag, Frame, Icon, num, type Candidate, type Option } from "./Frame";
import { getPlanGraph, labels, layout, schedules, type Edge, type Operation, type Plan, type PlanGraphIndex } from "./topology";
import "./rail.css";

type Selection = { plan: Plan; selected: number; choose: (idx: number) => void };
type Surface = Selection & { option: Option; nodes: Operation[]; graph: PlanGraphIndex; zoom: number; live: boolean };
type Display = "Map" | "Steps";
type Schedule = "parallel_pre_async" | "sequential_source_first";

function MapCanvas({ option, plan, selected, choose, nodes, graph, zoom, live }: Surface) {
  const port = useId();
  const arrow = useId();
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const host = ref.current!;
    const observer = new ResizeObserver(() => setWidth(host.clientWidth));
    observer.observe(host);
    setWidth(host.clientWidth);
    return () => observer.disconnect();
  }, []);
  const shape = useMemo(() => layout(Math.max(270, width), option, zoom, nodes), [width, option, zoom, nodes]);
  const routedEdges = useMemo(
    () =>
      graph.edges
        .filter((e) => shape.centers.has(e.from) && shape.centers.has(e.to))
        .map((e) => ({ edge: e, d: shape.route(e) })),
    [graph.edges, shape],
  );
  const selectedAdjacent = graph.adjacentByNode.get(selected);
  const incident = (e: Edge) => e.from === selected || e.to === selected;
  const { isGlowing } = useGlowClaim(port, "live-node", live && shape.centers.has(2));
  return (
    <div ref={ref} className="ex-pan" data-zoomed={zoom > 1} role="region" tabIndex={-1} aria-label="Execution map">
      <div className="ex-map" data-shape={option} style={{ width: shape.width, height: shape.height }}>
        {option === "B" &&
          !shape.vertical &&
          ["Mainnet", "Base"].map((chain, i) => (
            <div key={chain} className="ex-lane" style={{ top: (i ? 234 : 8) * zoom }}>
              {chain}
            </div>
          ))}
        {plan.dag.atomic_bundles.map(
          (b) =>
            shape.centers.has(b.node_indices[0]!) && (
              <div
                key={b.bundle_id}
                data-bundle={b.bundle_id}
                className="ex-brackets"
                style={shape.enclosure(b.node_indices)}
              >
                <span className="ex-bundle-name">
                  <strong>Atomic {num(b.bundle_id - 1)}</strong> · W{b.wave}
                  {option !== "B" || shape.vertical ? " · " + b.chain : ""}
                </span>
              </div>
            ),
        )}
        <svg width={shape.width} height={shape.height} aria-hidden="true" className="ex-wires">
          <defs>
            <marker id={port} markerUnits="userSpaceOnUse" markerWidth="6" markerHeight="6" refX="3" refY="3">
              <circle cx="3" cy="3" r="3" fill="context-stroke" />
            </marker>
            <marker
              id={arrow}
              markerUnits="userSpaceOnUse"
              markerWidth="16"
              markerHeight="12"
              refX="13"
              refY="6"
              orient="auto"
            >
              <path d="M1 1L9 6 1 11Z" fill="context-stroke" />
              <circle cx="13" cy="6" r="3" fill="context-stroke" />
            </marker>
          </defs>
          {routedEdges.map(({ edge: e, d }) => (
            <path
              key={e.from + "-" + e.to}
              data-edge={e.from + "-" + e.to}
              d={d}
              stroke={incident(e) ? "var(--brand)" : "var(--line-control)"}
              strokeDasharray={e.kind === "schedule" || e.kind === "async_bridge_arrival" ? "5 4" : undefined}
              strokeWidth={incident(e) ? 2 : 1}
              fill="none"
              markerStart={`url(#${port})`}
              markerEnd={`url(#${arrow})`}
            />
          ))}
        </svg>
        {nodes.map((n) => {
          const point = shape.centers.get(n.idx)!;
          const near = n.idx === selected ? (selectedAdjacent?.size ?? 0) > 0 : (selectedAdjacent?.has(n.idx) ?? false);
          return (
            <button
              key={n.idx}
              className="ex-node"
              data-step={n.idx}
              style={{ left: point.x, top: point.y, width: shape.halfWidth * 2 }}
              data-muted={option === "C" && !near && n.idx !== selected}
              data-glow={isGlowing && n.idx === 2}
              onClick={() => choose(n.idx)}
              aria-pressed={selected === n.idx}
              tabIndex={selected === n.idx ? 0 : -1}
            >
              <span>{num(n.idx)}</span>
              {labels[n.idx]}
            </button>
          );
        })}
      </div>
    </div>
  );
}

function relationLabel(graph: PlanGraphIndex, idx: number, upstream: boolean): string {
  return (upstream ? graph.upstreamRelation.get(idx) : graph.downstreamRelation.get(idx)) ??
    (upstream ? "No prerequisites" : "No dependents");
}

function neighborsLabel(graph: PlanGraphIndex, idx: number, upstream: boolean): string {
  return (upstream ? graph.upstreamNeighbors.get(idx) : graph.downstreamNeighbors.get(idx)) ?? "None";
}

function Steps({ nodes, graph, selected, choose, live, option, compact }: Surface & { compact: boolean }) {
  return (
    <ol aria-label="Ordered steps" className="ex-steps" data-design={option}>
      {nodes.map((n, index) => (
        <li key={n.idx}>
          {option === "B" && nodes[index - 1]?.chain !== n.chain && (
            <h3 className="ex-step-lane">
              {n.chain === "base" ? "Base" : "Mainnet"}
              {n.chain === "base" && n.wave === 0 && " · Parallel claim"}
            </h3>
          )}
          <button
            data-step={n.idx}
            aria-label={compact ? `${num(n.idx)} ${labels[n.idx]} · ${n.chain} · Wave ${n.wave}` : undefined}
            tabIndex={n.idx === selected ? 0 : -1}
            aria-pressed={selected === n.idx}
            onClick={() => choose(n.idx)}
          >
            <span className="ex-mono">{num(n.idx)}</span>
            <span>
              <strong>
                {labels[n.idx]}
                {live && n.idx === 2 && " · Executing"}
              </strong>
              <br />
              {n.chain} · Wave {n.wave} · Atomic {num(n.bundle_id - 1)}
            </span>
            <span>
              {graph.hasAsyncIncoming.has(n.idx) && (
                <strong className="ex-finality">
                  <Icon name="pending" /> Base finality required
                </strong>
              )}
              {relationLabel(graph, n.idx, true)}
              {option === "C" && (
                <>
                  <br />
                  {relationLabel(graph, n.idx, false)}
                </>
              )}
            </span>
          </button>
        </li>
      ))}
    </ol>
  );
}

// The offline fixture contains a display call, not ABI-encoded calldata.
// Only expand its flat, named fields and keep unfamiliar calls intact.
function DecodedCall({ node, methodFirst = false }: { node: Operation; methodFirst?: boolean }) {
  const fields = /^([\w.]+)(?:\{(.+)\})?\((.*)\)$/.exec(node.abi_call);
  const amounts = [
    ...node.token_in.map((token) => ({ label: "Input", token })),
    ...node.token_out.map((token) => ({ label: "Expected output", token })),
  ];
  const method = (
    <div>
      <dt>Method</dt>
      <dd><code>{fields?.[1] ?? (node.abi_call || "Unavailable")}</code></dd>
    </div>
  );
  return (
    <section className="ex-call">
      <h3>Decoded call</h3>
      <dl className="ex-ledger">
        {methodFirst && method}
        {amounts.map(({ label, token }) => (
          <div key={label + token.asset}>
            <dt>{label}</dt>
            <dd>
              <bdi dir="ltr">{token.display}</bdi>
            </dd>
          </div>
        ))}
        {!methodFirst && method}
        {fields
          ?.slice(2)
          .filter(Boolean)
          .flatMap((group) => group.split(", "))
          .map((field) => {
            const [key, value] = field.split(": ");
            return (
              <div key={field}>
                <dt>{key}</dt>
                <dd>
                  <code>{value}</code>
                </dd>
              </div>
            );
          })}
      </dl>
    </section>
  );
}

function Evidence({ plan, selected, choose, option, panel }: Selection & Candidate & { panel?: React.Ref<HTMLElement> }) {
  const graph = useMemo(() => getPlanGraph(plan), [plan]);
  const node = plan.dag.nodes[selected]!;
  const bundle = graph.bundleById.get(node.bundle_id)!;
  const boundary = plan.dag.async_boundaries[0]!;
  const passed =
    node.wave === 0 &&
    plan.simulations.some(
      (sim) => sim.bundle_id === bundle.bundle_id && sim.execution_id === bundle.execution_id && sim.passed,
    );
  return (
    <aside ref={panel} tabIndex={option === "A" ? -1 : undefined} aria-label="Operation evidence" className="ex-paper ex-evidence" data-inspector={option}>
      <header className="ex-field">
        <span className="ex-cap">
          Step {num(selected)} / {num(plan.dag.nodes.length - 1)} · {node.chain} · Wave {bundle.wave}
        </span>
        <h2>{node.label.replaceAll("->", "→")}</h2>
        <div className="ex-group ex-bridge-state">
          <Flag tone="caution">Bridge pending · Base finality</Flag>
          {passed && (
            <span className="ex-group">
              <Icon name="check" /> Wave 0 preview passed
            </span>
          )}
        </div>
      </header>
      <div className="ex-pad">
        {option === "B" && (
          <div className="ex-index" aria-label="Dependency grid" role="group">
            {plan.dag.nodes.map((n) => (
              <button key={n.idx} aria-pressed={selected === n.idx} onClick={() => choose(n.idx)}>
                <strong>
                  {num(n.idx)} {labels[n.idx]}
                </strong>
                <span>{relationLabel(graph, n.idx, true)}</span>
              </button>
            ))}
          </div>
        )}
        {option === "A" && (
          <dl className="ex-ledger ex-step-facts">
            <div><dt>Bundle target</dt><dd>{bundle.target}</dd></div>
            <div>
              <dt>Gas · whole plan</dt>
              <dd><bdi dir="ltr">{scaleRawToDecimalString(plan.dual_valuation_preview.friction_breakdown.gas_cost_base, 6)} USDC</bdi></dd>
            </div>
            <div><dt>Terminal guards</dt><dd>{plan.dag.nodes.at(-1)?.abi_call.split("(")[0]}</dd></div>
          </dl>
        )}
        {option === "A" && <DecodedCall node={node} methodFirst />}
        <dl className="ex-ledger ex-route-context">
          <div>
            <dt>Requires</dt>
            <dd>{neighborsLabel(graph, selected, true)}</dd>
          </div>
          <div>
            <dt>Unlocks</dt>
            <dd>{neighborsLabel(graph, selected, false)}</dd>
          </div>
          <div>
            <dt>
              Atomic {num(bundle.bundle_id - 1)} · Wave {node.wave}
            </dt>
            <dd>{node.wave ? "Awaiting settlement and new simulation" : option === "A" ? node.chain : bundle.target}</dd>
          </div>
        </dl>
        {option !== "A" && <DecodedCall node={node} />}
        <details>
          <summary>Bridge timing and terminal guards</summary>
          <p>
            {boundary.bridge_protocol} · {boundary.status} · P50 {boundary.expected_arrival_p50_secs}s / P95{" "}
            {boundary.expected_arrival_p95_secs}s
          </p>
          <p>Planned checks</p>
          <code>{plan.dag.nodes.at(-1)?.abi_call}</code>
        </details>
        <details>
          <summary>Calldata and execution ID</summary>
          <p>Raw calldata unavailable. Bundle hash</p>
          <code>{bundle.calldata_hash}</code>
          <p>Execution ID</p>
          <code>{bundle.execution_id}</code>
        </details>
      </div>
    </aside>
  );
}

type Tools = Candidate & {
  display: Display;
  switchView: (view: Display) => void;
  zoom: number;
  scale: (value: number) => void;
  chain: string;
  filter: (value: string) => void;
  reset: () => void;
  plan: Plan;
  selected: number;
  live: boolean;
};

export function RailToolbar({
  option,
  display,
  switchView,
  zoom,
  scale,
  chain,
  filter,
  reset,
  plan,
  selected,
  live,
}: Tools) {
  const steps = display === "Steps";
  const controls = (
    <div className="ex-group ex-viewport">
      <button onClick={() => scale(1)}>
        <Icon name="fit" />
        Fit
      </button>
      <button aria-label="Zoom out" disabled={zoom <= 0.9} onClick={() => scale(zoom - 0.1)}>
        <Icon name="minus" />
      </button>
      <span className="ex-mono">{Math.round(100 * zoom)}%</span>
      <button aria-label="Zoom in" disabled={zoom >= 1.5} onClick={() => scale(zoom + 0.1)}>
        <Icon name="plus" />
      </button>
      <button aria-label="Reset viewport" onClick={reset}>
        <Icon name="reset" />
      </button>
    </div>
  );
  return (
    <div className="ex-tools" data-tools={option} data-steps={steps}>
      <div className="ex-line ex-strip">
        <div className="ex-group">
          {(["Map", "Steps"] as const).map((mode) => (
            <button key={mode} aria-pressed={mode === display} onClick={() => switchView(mode)}>
              <Icon name={mode === "Map" ? "map" : "steps"} />
              {mode}
            </button>
          ))}
          <select aria-label="Filter chain" value={chain} onChange={(e) => filter(e.target.value)}>
            <option value="">All chains</option>
            <option value="mainnet">Mainnet</option>
            <option value="base">Base</option>
          </select>
        </div>
        {!steps && option !== "B" && controls}
        {steps && <span className="ex-note">Map shows connections</span>}
      </div>
      <div className="ex-line ex-schedule">
        <div className="ex-group">
          <Flag tone="caution">Wave 1 pending</Flag>
          <strong>
            {plan.wave_count} waves · {plan.dag.atomic_bundles.length} bundles ·{" "}
            {plan.async_strategy === "parallel_pre_async" ? "Parallel" : "Source first"}
          </strong>
        </div>
        <span role="status">
          {chain ? (chain === "base" ? "Base only" : "Mainnet only") : "All chains"} · Step {num(selected)} ·{" "}
          {labels[selected]}
          {live && " · Across v3 executing on Mainnet"}
        </span>
      </div>
      <div className="ex-line ex-guidance">
        <p>Wait for finality on Base, then simulate again before approval.</p>
        <p className="ex-note">
          <kbd>← →</kbd> Select step
          {!steps && (
            <>
              {" "}
              &nbsp; <kbd>+ −</kbd> Zoom &nbsp; <kbd>F</kbd> Fit &nbsp; <kbd>0</kbd> Reset
            </>
          )}
        </p>
      </div>
      {option === "B" && !steps && controls}
    </div>
  );
}

type RailProps = Candidate & { family?: "RailMap" | "RailToolbar" | "StepInspector" };
export function RailMap({ option, family = "RailMap" }: RailProps) {
  const [schedule, setSchedule] = useState<Schedule>("parallel_pre_async");
  const plan = schedules[schedule];
  const [chain, setChain] = useState("");
  const [live, setLive] = useState(false);
  const [display, setDisplay] = useState<Display>(() =>
    typeof window !== "undefined" && window.matchMedia("(width < 48rem)").matches ? "Steps" : "Map",
  );
  const [zoom, setZoom] = useState(1);
  const [selected, setSelected] = useState(2);
  const [showSheet, setShowSheet] = useState(family === "StepInspector" && option === "C");
  const canvas = useRef<HTMLDivElement>(null);
  const back = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLElement>(null);
  const inspector = family === "StepInspector" ? option : null;
  const [compact, setCompact] = useState(
    () => inspector === "A" && typeof window !== "undefined" && window.matchMedia("(width < 48rem)").matches,
  );
  useEffect(() => {
    if (inspector !== "A") return;
    const mobile = window.matchMedia("(width < 48rem)");
    const switchToSteps = () => {
      setCompact(mobile.matches);
      if (mobile.matches) setDisplay("Steps");
    };
    mobile.addEventListener("change", switchToSteps);
    return () => mobile.removeEventListener("change", switchToSteps);
  }, [inspector]);
  const graph = useMemo(() => getPlanGraph(plan), [plan]);
  const nodes = useMemo(() => (chain ? plan.dag.nodes.filter((n) => n.chain === chain) : plan.dag.nodes), [plan, chain]);
  function filter(value: string) {
    setChain(value);
    if (value && plan.dag.nodes[selected]?.chain !== value)
      setSelected(plan.dag.nodes.find((n) => n.chain === value)!.idx);
  }
  function reveal(idx: number, focus: boolean) {
    const target = canvas.current?.querySelector<HTMLElement>(`[data-step="${idx}"]`);
    if (focus) target?.focus({ preventScroll: true });
    if (focus) target?.scrollIntoView({ block: "nearest", inline: "nearest" });
    else if (target) {
      // Keep the selection visible inside the canvas without scrolling the page past the gate.
      const pan = target.closest(".ex-pan");
      if (!pan) return;
      const bounds = pan.getBoundingClientRect();
      const node = target.getBoundingClientRect();
      if (node.left < bounds.left || node.right > bounds.right)
        pan.scrollLeft += node.left - bounds.left - (bounds.width - node.width) / 2;
      if (node.top < bounds.top || node.bottom > bounds.bottom)
        pan.scrollTop += node.top - bounds.top - (bounds.height - node.height) / 2;
    }
  }
  useEffect(() => {
    if (display === "Map" && !showSheet) reveal(selected, false);
  }, [display, selected, zoom, showSheet, chain]);
  function scale(value: number) {
    setZoom(Math.max(0.9, Math.min(1.5, Math.round(value * 10) / 10)));
    if (value === 1) reveal(selected, false);
  }
  function reset() {
    setChain("");
    scale(1);
    reveal(selected, false);
  }
  function navigate(event: KeyboardEvent<HTMLDivElement>) {
    if (event.target instanceof HTMLSelectElement || event.metaKey || event.ctrlKey || event.altKey) return;
    const key = event.key;
    if (["ArrowLeft", "ArrowRight", "ArrowDown", "ArrowUp", "Home", "End"].includes(key)) {
      event.preventDefault();
      const i = nodes.findIndex((n) => n.idx === selected);
      const next =
        key === "Home" ? 0 : key === "End" ? nodes.length - 1 : i + (["ArrowLeft", "ArrowUp"].includes(key) ? -1 : 1);
      const index = nodes[next]?.idx ?? selected;
      setSelected(index);
      reveal(index, true);
    } else if (display === "Map") {
      if (key === "+" || key === "=") scale(zoom + 0.1);
      if (key === "-") scale(zoom - 0.1);
      if (key === "f") scale(1);
      if (key === "0") reset();
    }
  }
  const selection = {
    plan,
    selected,
    choose: (idx: number) => {
      setSelected(idx);
      setChain("");
    },
  };
  const surface: Surface = {
    plan,
    selected,
    choose: (idx) => {
      setSelected(idx);
      if (compact) {
        requestAnimationFrame(() => {
          panel.current?.focus({ preventScroll: true });
          panel.current?.scrollIntoView({ block: "start" });
        });
      }
    },
    nodes,
    graph,
    zoom,
    live,
    option: family === "RailMap" ? option : "A",
  };
  return (
    <Frame
      section="map"
      title={inspector ? "Operation detail" : "Execution route"}
      context={
        <label className="ex-label">
          Schedule
          <select value={schedule} onChange={(e) => setSchedule(e.target.value as Schedule)}>
            <option value="parallel_pre_async">Parallel preview</option>
            <option value="sequential_source_first">Source first</option>
          </select>
        </label>
      }
    >
      {showSheet ? (
        <section aria-label="Selected operation" className="ex-sheet">
          <div className="ex-line ex-strip">
            <button
              ref={back}
              className="ex-primary"
              onClick={() => {
                setShowSheet(false);
                setDisplay("Map");
                requestAnimationFrame(() => reveal(selected, true));
              }}
            >
              Return to Map
            </button>
            <div className="ex-group">
              {[-1, 1].map((offset) => {
                const adjacent = plan.dag.nodes[selected + offset];
                const label = offset < 0 ? "Previous step" : "Next step";
                return (
                  <button
                    key={offset}
                    aria-label={label}
                    aria-disabled={!adjacent}
                    onClick={() => adjacent && selection.choose(adjacent.idx)}
                  >
                    {label}
                    {adjacent && ` · ${num(adjacent.idx)} ${labels[adjacent.idx]}`}
                  </button>
                );
              })}
            </div>
          </div>
          <Evidence {...selection} option="C" />
        </section>
      ) : (
        <>
          <div onKeyDown={navigate} className={inspector === "A" ? "ex-inspector" : undefined}>
            <RailToolbar
              option={family === "RailToolbar" ? option : "A"}
              display={display}
              switchView={setDisplay}
              zoom={zoom}
              scale={scale}
              chain={chain}
              filter={filter}
              reset={reset}
              plan={plan}
              selected={selected}
              live={live}
            />
            <div className={inspector === "A" ? "ex-split" : ""}>
              <div ref={canvas}>
                {display === "Map" ? <MapCanvas {...surface} /> : <Steps {...surface} compact={compact} />}
                <div className="ex-line ex-strip">
                  <div>
                    <span className="ex-cap">
                      Step {num(selected)} · {plan.dag.nodes[selected]?.chain}
                    </span>
                    <h2>{labels[selected]}</h2>
                    <p>
                      {relationLabel(graph, selected, true)} · {relationLabel(graph, selected, false)}
                    </p>
                  </div>
                  {inspector === "C" ? (
                    <button
                      className="ex-primary"
                      onClick={() => {
                        setShowSheet(true);
                        requestAnimationFrame(() => back.current?.focus());
                      }}
                    >
                      Inspect step
                    </button>
                  ) : (
                    <button onClick={() => reveal(selected, true)}>Reveal selected</button>
                  )}
                </div>
              </div>
              {inspector && inspector !== "C" && <Evidence {...selection} option={inspector} panel={panel} />}
            </div>
          </div>
          <div className="ex-line ex-strip">
            <span className="ex-note">Fixture 02 · Across v3 · Mainnet → Base</span>
            <button aria-pressed={live} onClick={() => setLive(!live)}>
              {live ? "Stop execution replay" : "Replay live bridge"}
            </button>
          </div>
          {live && <p className="ex-live">● Replay · Across v3 executing on Mainnet</p>}
          <details>
            <summary>
              Dependencies · {plan.wave_count} waves · {plan.dag.atomic_bundles.length} atomic bundles
            </summary>
            <p>
              Arrows follow execution order. Dashed lines require bridge settlement. Use arrow keys to move between
              operations.
            </p>
            <ol>
              {plan.dag.nodes.map((n) => (
                <li key={n.idx} className="ex-strip">
                  <strong>
                    {num(n.idx)} {labels[n.idx]}
                  </strong>{" "}
                  · {n.chain} · Wave {n.wave} · Atomic {n.bundle_id}
                  <p>
                    {relationLabel(graph, n.idx, true)} · {relationLabel(graph, n.idx, false)}
                  </p>
                </li>
              ))}
            </ol>
          </details>
        </>
      )}
    </Frame>
  );
}
