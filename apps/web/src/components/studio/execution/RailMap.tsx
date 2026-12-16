import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { Flag, Frame, Icon, num, type Candidate, type Option } from "./Frame";
import { dependencies, labels, layout, schedules, type Edge, type Operation, type Plan } from "./topology";
import "./rail.css";

type Selection = { plan: Plan; selected: number; choose: (idx: number) => void };
type Surface = Selection & { option: Option; nodes: Operation[]; edges: Edge[]; zoom: number; live: boolean };
type Display = "Map" | "Steps";
type Schedule = "parallel_pre_async" | "sequential_source_first";

function MapCanvas({ option, plan, selected, choose, nodes, edges, zoom, live }: Surface) {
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
  const shape = layout(Math.max(270, width), option, zoom, nodes);
  const incident = (e: Edge) => e.from === selected || e.to === selected;
  const { isGlowing } = useGlowClaim(port, "live-node", live && shape.centers.has(2));
  return (
    <div ref={ref} className="ex-pan" role="region" tabIndex={0} aria-label="Execution map">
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
          {edges
            .filter((e) => shape.centers.has(e.from) && shape.centers.has(e.to))
            .map((e) => (
              <path
                key={e.to}
                data-edge={e.from + "-" + e.to}
                d={shape.route(e)}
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
          const near = edges.some((e) => incident(e) && (e.from === n.idx || e.to === n.idx));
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

function neighbors(edges: Edge[], idx: number, upstream: boolean) {
  const linked = edges.filter((e) => (upstream ? e.to === idx : e.from === idx));
  return (
    linked
      .map((e) => {
        const other = upstream ? e.from : e.to;
        return num(other) + " " + labels[other] + (e.kind === "schedule" ? " (schedule)" : "");
      })
      .join(", ") || "None"
  );
}

function relation(edges: Edge[], idx: number, upstream: boolean) {
  const names = neighbors(edges, idx, upstream);
  if (names === "None") return upstream ? "No prerequisites" : "No dependents";
  return (upstream ? "Requires " : "Unlocks ") + names;
}

function Steps({ nodes, edges, selected, choose, live, option }: Surface) {
  return (
    <ol aria-label="Ordered steps" className="ex-steps" data-design={option}>
      {nodes.map((n) => (
        <li key={n.idx}>
          <button data-step={n.idx} aria-pressed={selected === n.idx} onClick={() => choose(n.idx)}>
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
              {relation(edges, n.idx, true)}
              {option === "C" && (
                <>
                  <br />
                  {relation(edges, n.idx, false)}
                </>
              )}
            </span>
          </button>
        </li>
      ))}
    </ol>
  );
}

function Evidence({ plan, selected, choose, option }: Selection & Candidate) {
  const node = plan.dag.nodes[selected]!;
  const bundle = plan.dag.atomic_bundles.find((b) => b.bundle_id === node.bundle_id)!;
  const boundary = plan.dag.async_boundaries[0]!;
  const edges = dependencies(plan);
  return (
    <aside aria-label="Operation evidence" className="ex-paper ex-evidence" data-inspector={option}>
      <header className="ex-field">
        <span className="ex-cap">
          Step {num(selected)} / {num(plan.dag.nodes.length - 1)} · {node.chain} · Wave {bundle.wave}
        </span>
        <h2>{node.label.replaceAll("->", "→")}</h2>
      </header>
      <div className="ex-pad">
        {option === "B" && (
          <div className="ex-index" aria-label="Dependency grid" role="group">
            {plan.dag.nodes.map((n) => (
              <button key={n.idx} aria-pressed={selected === n.idx} onClick={() => choose(n.idx)}>
                <strong>
                  {num(n.idx)} {labels[n.idx]}
                </strong>
                <span>{relation(edges, n.idx, true)}</span>
              </button>
            ))}
          </div>
        )}
        <dl className="ex-ledger">
          <div>
            <dt>Requires</dt>
            <dd>{neighbors(edges, selected, true)}</dd>
          </div>
          <div>
            <dt>Unlocks</dt>
            <dd>{neighbors(edges, selected, false)}</dd>
          </div>
          <div>
            <dt>
              Atomic {num(bundle.bundle_id - 1)} · {bundle.target}
            </dt>
            <dd>{node.wave ? "Awaiting settlement and new simulation" : "Wave 0 preview passed"}</dd>
          </div>
          <div>
            <dt>Bridge · {boundary.bridge_protocol}</dt>
            <dd>
              {boundary.status} · P50 {boundary.expected_arrival_p50_secs}s / P95 {boundary.expected_arrival_p95_secs}s
            </dd>
          </div>
          <div>
            <dt>Terminal guard checks · planned</dt>
            <dd>
              <code>{plan.dag.nodes.at(-1)?.abi_call}</code>
            </dd>
          </div>
          <div>
            <dt>Decoded call</dt>
            <dd>
              <code>{node.abi_call || "Unavailable"}</code>
            </dd>
          </div>
        </dl>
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
};

export function RailToolbar({ option, display, switchView, zoom, scale, chain, filter, reset, plan }: Tools) {
  const steps = display === "Steps";
  const controls = (
    <div className="ex-group ex-viewport">
      <button disabled={steps} onClick={() => scale(1)}>
        <Icon name="fit" />
        Fit
      </button>
      <button aria-label="Zoom out" disabled={steps || zoom <= 0.9} onClick={() => scale(zoom - 0.1)}>
        <Icon name="minus" />
      </button>
      <span className="ex-mono">{Math.round(100 * zoom)}%</span>
      <button aria-label="Zoom in" disabled={steps || zoom >= 1.5} onClick={() => scale(zoom + 0.1)}>
        <Icon name="plus" />
      </button>
      <button aria-label="Reset viewport" onClick={reset}>
        <Icon name="reset" />
      </button>
    </div>
  );
  return (
    <div className="ex-tools" data-tools={option}>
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
        {option === "B" ? (
          <strong>
            {plan.wave_count} waves · {plan.dag.atomic_bundles.length} bundles ·{" "}
            {plan.async_strategy === "parallel_pre_async" ? "Parallel" : "Source first"}
          </strong>
        ) : (
          controls
        )}
        {option === "C" && (
          <div className="ex-note">
            <kbd>← →</kbd> Select &nbsp; <kbd>+ −</kbd> Zoom &nbsp; <kbd>F</kbd> Fit &nbsp; <kbd>0</kbd> Reset
          </div>
        )}
      </div>
      {option === "B" && !steps && controls}
      {steps && <p className="ex-note">Choose Map to fit or zoom.</p>}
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
    window.matchMedia("(width < 48rem)").matches ? "Steps" : "Map",
  );
  const [zoom, setZoom] = useState(1);
  const [selected, setSelected] = useState(2);
  const [showSheet, setShowSheet] = useState(family === "StepInspector" && option === "C");
  const canvas = useRef<HTMLDivElement>(null);
  const previous = useRef<HTMLButtonElement>(null);
  const inspector = family === "StepInspector" ? option : null;
  const nodes = plan.dag.nodes.filter((n) => !chain || n.chain === chain);
  const edges = dependencies(plan);
  function filter(value: string) {
    setChain(value);
    if (value && plan.dag.nodes[selected]?.chain !== value)
      setSelected(plan.dag.nodes.find((n) => n.chain === value)!.idx);
  }
  function reveal(idx: number, focus: boolean) {
    const target = canvas.current?.querySelector<HTMLElement>(`[data-step="${idx}"]`);
    if (focus) target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
  useEffect(() => {
    if (showSheet) previous.current?.focus();
    else if (display === "Map") reveal(selected, false);
  }, [display, selected, zoom, showSheet]);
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
    choose: setSelected,
    nodes,
    edges,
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
              <button ref={previous} disabled={selected === 0} onClick={() => selection.choose(selected - 1)}>
                Previous step
              </button>
              <button disabled={selected === plan.dag.nodes.length - 1} onClick={() => selection.choose(selected + 1)}>
                Next step
              </button>
            </div>
          </div>
          <Evidence {...selection} option="C" />
        </section>
      ) : (
        <>
          <div onKeyDown={navigate}>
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
            />
            <div className={inspector === "A" ? "ex-split" : ""}>
              <div ref={canvas}>
                {display === "Map" ? <MapCanvas {...surface} /> : <Steps {...surface} />}
                <div className="ex-line ex-strip">
                  <div aria-live="polite">
                    <span className="ex-cap">
                      Step {num(selected)} · {plan.dag.nodes[selected]?.chain}
                    </span>
                    <h2>{labels[selected]}</h2>
                    <p>
                      {relation(edges, selected, true)} · {relation(edges, selected, false)}
                    </p>
                  </div>
                  {inspector === "C" ? (
                    <button className="ex-primary" onClick={() => setShowSheet(true)}>
                      Inspect step
                    </button>
                  ) : (
                    <button onClick={() => reveal(selected, true)}>Reveal selected</button>
                  )}
                </div>
              </div>
              {inspector && inspector !== "C" && <Evidence {...selection} option={inspector} />}
            </div>
          </div>
          <div className="ex-line ex-strip">
            <div className="ex-group">
              <Flag tone="caution">Wave 1 pending</Flag>
              <span>Wait for finality on Base, then simulate again before approval.</span>
            </div>
            <button aria-pressed={live} onClick={() => setLive(!live)}>
              {live ? "Stop execution replay" : "Replay live bridge"}
            </button>
          </div>
          {live && (
            <p role="status" className="ex-live">
              ● Replay · Across v3 executing on Mainnet
            </p>
          )}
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
                    {relation(edges, n.idx, true)} · {relation(edges, n.idx, false)}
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
