import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { Flag, Frame, Icon, num, type Candidate } from "./Frame";
import { labels, schedules } from "./topology";
import "./trace.css";

const plan = schedules.parallel_pre_async;
const bundles = plan.dag.atomic_bundles.filter((b) => b.wave === 0);
type Bundle = (typeof bundles)[number];
const steps = ["Compile", "Plan", "Simulate"] as const;
const tabs = ["Trace", "Economics", "Guards"] as const;
type Tab = (typeof tabs)[number];
type Result = { planId: string; executionId: string; passed: boolean; revision: number };

function recorded(bundle: Bundle, revision: number): Result {
  const receipt = plan.simulations.find((s) => s.bundle_id === bundle.bundle_id);
  return { planId: plan.plan_id, executionId: receipt?.execution_id ?? "", passed: receipt?.passed === true, revision };
}

function matches(receipt: Result | undefined, bundle: Bundle, revision: number) {
  return (
    !!receipt?.passed &&
    receipt.revision === revision &&
    !!receipt.planId &&
    receipt.planId === plan.plan_id &&
    !!receipt.executionId &&
    receipt.executionId === bundle.execution_id
  );
}

function Identity({ receipt }: { receipt: Result }) {
  return (
    <dl className="ex-ledger">
      <div>
        <dt>Plan ID</dt>
        <dd>
          <code>{receipt.planId}</code>
        </dd>
      </div>
      <div>
        <dt>Execution ID</dt>
        <dd>
          <code>{receipt.executionId}</code>
        </dd>
      </div>
    </dl>
  );
}

function Trace({ bundle, ready }: { bundle: Bundle; ready: boolean }) {
  return (
    <>
      <h2>Execution order</h2>
      <p className="ex-note">Equal intervals show dependencies. The Base claim runs in parallel.</p>
      <ol className="ex-waterfall">
        {plan.dag.nodes.map((n) => {
          const offset = n.idx === 3 ? 0 : n.idx > 3 ? n.idx - 1 : n.idx;
          return (
            <li key={n.idx} data-current={n.bundle_id === bundle.bundle_id}>
              <span className="ex-mono">{num(n.idx)}</span>
              <strong>{labels[n.idx]}</strong>
              <span>
                {n.chain} · W{n.wave}
              </span>
              <div aria-hidden="true">
                <span style={{ gridColumn: offset + 1 }} />
              </div>
              <span>
                {n.wave ? "Pending fill" : ready && n.bundle_id === bundle.bundle_id ? "Preview passed" : "Scheduled"}
              </span>
            </li>
          );
        })}
      </ol>
    </>
  );
}

function Economics() {
  const valuation = plan.dual_valuation_preview;
  const amount = (raw: string) => {
    const units = BigInt(raw);
    return (
      <bdi dir="ltr">
        {units / 1000000n}.{(units % 1000000n).toString().padStart(6, "0")} USDC
      </bdi>
    );
  };
  return (
    <div>
      <h2>Plan economics</h2>
      <dl className="ex-ledger">
        <div>
          <dt>Accounting mark</dt>
          <dd>{amount(valuation.onchain_mark_base)}</dd>
        </div>
        <div>
          <dt>Solo exit</dt>
          <dd>{amount(valuation.swap_realizable_base)}</dd>
        </div>
        <div>
          <dt>Exit gap · {valuation.inefficiency_gap_bps} bp</dt>
          <dd>{amount(valuation.inefficiency_gap_base)}</dd>
        </div>
      </dl>
    </div>
  );
}

function Guards() {
  return (
    <div className="ex-stack">
      <h2>Guard checks</h2>
      <Flag tone="caution">Wave 1 awaiting a fresh simulation</Flag>
      <code>{plan.dag.nodes.at(-1)?.abi_call}</code>
      <p>These checks are planned. Verify the delivered balance after the bridge settles.</p>
    </div>
  );
}

function EvidenceTabs({ bundle, ready }: { bundle: Bundle; ready: boolean }) {
  const id = useId();
  const [tab, setTab] = useState<Tab>("Trace");
  const ref = useRef<HTMLDivElement>(null);
  function move(event: KeyboardEvent) {
    const i = tabs.indexOf(tab);
    const index = ({ ArrowRight: (i + 1) % 3, ArrowLeft: (i + 2) % 3, Home: 0, End: 2 } as Record<string, number>)[
      event.key
    ];
    if (index === undefined) return;
    event.preventDefault();
    setTab(tabs[index]!);
    ref.current?.querySelectorAll("button")[index]?.focus();
  }
  return (
    <>
      <div className="ex-group" ref={ref} role="tablist" aria-label="Simulation evidence" onKeyDown={move}>
        {tabs.map((t) => (
          <button
            key={t}
            id={id + t}
            role="tab"
            aria-controls={id}
            aria-selected={tab === t}
            tabIndex={tab === t ? 0 : -1}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </div>
      <div id={id} tabIndex={0} role="tabpanel" aria-labelledby={id + tab} className="ex-stack">
        {tab === "Trace" ? <Trace bundle={bundle} ready={ready} /> : tab === "Economics" ? <Economics /> : <Guards />}
      </div>
    </>
  );
}

export function SimulationTrace({ option }: Candidate) {
  // Fixture 02 supplies both the scheduled bundle and its per-bundle simulation.
  // A fixture 01 receipt would describe an unrelated plan, even on the same chain.
  const [bundle, setBundle] = useState(bundles[0]!);
  const [stage, setStage] = useState(3);
  const [receipt, setReceipt] = useState<Result | undefined>(() => recorded(bundle, 0));
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState(false);
  const revision = useRef(0);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const ready = stage === 3 && matches(receipt, bundle, revision.current);
  function change(nextStage: number) {
    revision.current++;
    window.clearTimeout(timer.current);
    setBusy(false);
    setStage(nextStage);
    setReceipt(undefined);
    setReview(false);
  }
  function run(index: number) {
    change(index + 1);
    if (index !== 2) return;
    const at = revision.current;
    setBusy(true);
    timer.current = window.setTimeout(() => {
      if (revision.current !== at) return;
      setReceipt(recorded(bundle, at));
      setBusy(false);
    }, 400);
  }
  const action = (
    <button
      className={ready ? "ex-primary" : ""}
      disabled={!ready}
      onClick={() => {
        if (matches(receipt, bundle, revision.current)) setReview(true);
      }}
    >
      Open in Review <Icon name="next" />
    </button>
  );
  const notice = busy
    ? "Simulating…"
    : ready
      ? "Wave 0 preview passed"
      : receipt
        ? "Rejected · plan or execution ID mismatch. Simulate again."
        : stage === 0
          ? "Stale simulation · Compile for the selected chain."
          : stage === 1
            ? "Compiled · Plan the two waves."
            : "Plan generated · Simulate the selected bundle.";
  const workflow = (
    <div className="ex-workflow ex-line">
      <div className="ex-group">
        {steps.map((step, i) => (
          <button
            key={step}
            disabled={i > stage || (i === 2 && busy)}
            className={stage === i || (i === 2 && !ready && !busy && stage === 3) ? "ex-primary" : ""}
            onClick={() => run(i)}
          >
            {i < stage && (i < 2 || ready) ? <Icon name="check" /> : <span aria-hidden="true">{num(i)}</span>} {step}
          </button>
        ))}
      </div>
      {(option !== "C" || stage < 2) && action}
    </div>
  );
  return (
    <Frame
      section="score"
      title={review ? "Review preview" : "Simulation trace"}
      context={
        <label className="ex-label">
          Wave 0 bundle
          <select
            value={bundle.bundle_id}
            onChange={(e) => {
              change(0);
              setBundle(bundles.find((b) => b.bundle_id === Number(e.target.value))!);
            }}
          >
            {bundles.map((b) => (
              <option key={b.bundle_id} value={b.bundle_id}>
                {b.chain} · Atomic {b.bundle_id}
              </option>
            ))}
          </select>
        </label>
      }
    >
      {review && ready && receipt ? (
        <div className="ex-stack ex-review">
          <div className="ex-field">
            <span className="ex-cap">
              {bundle.chain} · {bundle.target}
            </span>
            <h2>Atomic bundle {bundle.bundle_id}</h2>
          </div>
          <Identity receipt={receipt} />
          <p>This replay cannot issue an approval or export. Wave 1 still needs a canonical fill and new simulation.</p>
          <div>
            <button onClick={() => setReview(false)}>Return to trace</button>
          </div>
        </div>
      ) : (
        <div className="ex-trace" data-design={option}>
          {workflow}
          <div className="ex-line ex-strip">
            <div role="status">
              <Flag tone={busy ? "pending" : ready ? "check" : receipt ? "error" : "caution"}>{notice}</Flag>
            </div>
            <span>
              Fixture 02 · 2 chains · {plan.wave_count} waves · {plan.dag.atomic_bundles.length} bundles
            </span>
          </div>
          {stage > 0 && (
            <details>
              <summary>Compiled program</summary>
              <code>{plan.program_id}</code>
            </details>
          )}
          {stage > 1 && (
            <div className={option === "C" ? "ex-compact" : "ex-split"}>
              <div className="ex-stack ex-paper ex-pad">
                {option === "B" ? (
                  <EvidenceTabs bundle={bundle} ready={ready} />
                ) : (
                  <>
                    {option === "A" ? (
                      <Trace bundle={bundle} ready={ready} />
                    ) : (
                      <>
                        <h2>Completed checks</h2>
                        <ol>
                          {steps.map((step, i) => (
                            <li key={step} className="ex-line ex-strip">
                              <strong>{step}</strong>
                              <span>
                                {
                                  [
                                    plan.program_id.slice(0, 12) + "…",
                                    "Parallel · 2 waves",
                                    ready ? bundle.chain + " · Atomic " + bundle.bundle_id : "No matching result",
                                  ][i]
                                }
                              </span>
                            </li>
                          ))}
                        </ol>
                        <details>
                          <summary>Trace</summary>
                          <Trace bundle={bundle} ready={ready} />
                        </details>
                      </>
                    )}
                    <details>
                      <summary>Economics</summary>
                      <Economics />
                    </details>
                    <details>
                      <summary>Guards</summary>
                      <Guards />
                    </details>
                  </>
                )}
              </div>
              <section className="ex-stack ex-pad">
                <h2>Review binding</h2>
                {receipt && !ready && <p>Rejected receipt · Discard this result and run a new simulation.</p>}
                {receipt && <Identity receipt={receipt} />}
                <p>Review needs a matching plan and execution. Wave 1 remains pending.</p>
                {option === "C" && action}
                {receipt && (
                  <details>
                    <summary>Replay an unrelated result</summary>
                    <div className="ex-group">
                      <button
                        onClick={() => setReceipt({ ...receipt, planId: schedules.sequential_source_first.plan_id })}
                      >
                        Different plan
                      </button>
                      <button
                        onClick={() =>
                          setReceipt({ ...receipt, executionId: bundles.find((b) => b !== bundle)!.execution_id })
                        }
                      >
                        Different execution
                      </button>
                    </div>
                  </details>
                )}
              </section>
            </div>
          )}
        </div>
      )}
    </Frame>
  );
}
