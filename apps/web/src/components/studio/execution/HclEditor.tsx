import { useEffect, useMemo, useRef, useState } from "react";
import { HclCodeMirror } from "@/features/score/HclCodeMirror";
import type { HclAnalyzeResponse, LiveGraphNodeDto, LspEngineMode } from "@/features/score/lsp/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { StudioClient } from "./StudioClient";
import { Flag, Frame, type Candidate } from "./Frame";
import { Workflow, Identity, useReviewPreview, type Binding } from "./Workflow";
import { ProtocolCatalog } from "./ProtocolCatalog";
import { Diagnostics, ApprovalExample, repair } from "./Diagnostics";
import { DependencyGraph } from "./DependencyGraph";
import "./score.css";

const emptyDiagnostics = [] as const;
const { score } = studioFixtures;
type Family = "HclEditor" | "DependencyGraph" | "ProtocolCatalog" | "Diagnostics";
const titles = {
  HclEditor: "Score",
  Diagnostics: "Source diagnostics",
  DependencyGraph: "Strategy dependencies",
  ProtocolCatalog: "Protocol library",
};

export function computeLineStarts(source: string): number[] {
  const starts = [0];
  let pos = 0;
  while (true) {
    const nl = source.indexOf("\n", pos);
    if (nl === -1) break;
    starts.push(nl + 1);
    pos = nl + 1;
  }
  return starts;
}

export function lineNumberAtOffset(
  lineStarts: readonly number[],
  cursor: number,
  sourceLength?: number,
): number {
  const offset =
    cursor < 0 && sourceLength !== undefined ? Math.max(0, sourceLength + cursor) : cursor;
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineStarts[mid]! <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function areBundleNodesReady(
  nodeIds: readonly string[],
  nodes: readonly LiveGraphNodeDto[],
): boolean {
  const targetCount = nodeIds.length;
  if (targetCount === 0) return true;
  const nodeCount = nodes.length;
  if (nodeCount === 0) return false;
  if (targetCount === 1) {
    const target = nodeIds[0]!;
    for (let i = 0; i < nodeCount; i += 1) {
      const node = nodes[i]!;
      if (node.id === target && node.state === "ready") return true;
    }
    return false;
  }
  const readyIds = new Set<string>();
  for (let i = 0; i < nodeCount; i += 1) {
    const node = nodes[i]!;
    if (node.state === "ready") readyIds.add(node.id);
  }
  for (let i = 0; i < targetCount; i += 1) {
    if (!readyIds.has(nodeIds[i]!)) return false;
  }
  return true;
}

export interface NodeSpanIndex {
  readonly nodes: readonly LiveGraphNodeDto[];
  readonly starts: Float64Array;
  readonly ends: Float64Array;
  readonly isDisjoint: boolean;
  readonly orders: Uint32Array | null;
  readonly prefixMaxEnd: Float64Array | null;
  readonly prefixMinOrder: Uint32Array | null;
}

const EMPTY_FLOAT64 = new Float64Array(0);
const EMPTY_NODE_SPAN_INDEX: NodeSpanIndex = {
  nodes: [],
  starts: EMPTY_FLOAT64,
  ends: EMPTY_FLOAT64,
  isDisjoint: true,
  orders: null,
  prefixMaxEnd: null,
  prefixMinOrder: null,
};

export function buildNodeSpanIndex(
  nodes: readonly LiveGraphNodeDto[] | undefined,
): NodeSpanIndex {
  if (!nodes || nodes.length === 0) return EMPTY_NODE_SPAN_INDEX;

  const validNodes: LiveGraphNodeDto[] = [];
  const validOrders: number[] = [];
  let isSorted = true;
  let isDisjoint = true;
  let prevStart = Number.NEGATIVE_INFINITY;
  let prevEnd = Number.NEGATIVE_INFINITY;

  for (let i = 0; i < nodes.length; i += 1) {
    const node = nodes[i]!;
    const span = node.span;
    if (!span || !(span.start_utf16 < span.end_utf16)) continue;
    const start = span.start_utf16;
    const end = span.end_utf16;
    if (start < prevStart) {
      isSorted = false;
      isDisjoint = false;
    } else if (start < prevEnd) {
      isDisjoint = false;
    }
    prevStart = start;
    if (end > prevEnd) prevEnd = end;
    validNodes.push(node);
    validOrders.push(i);
  }

  const count = validNodes.length;
  if (count === 0) return EMPTY_NODE_SPAN_INDEX;

  if (!isSorted) {
    const perm: number[] = [];
    for (let i = 0; i < count; i += 1) perm.push(i);
    perm.sort((a, b) => {
      const sa = validNodes[a]!.span!.start_utf16;
      const sb = validNodes[b]!.span!.start_utf16;
      return sa !== sb ? sa - sb : validOrders[a]! - validOrders[b]!;
    });

    const sortedNodes: LiveGraphNodeDto[] = [];
    const starts = new Float64Array(count);
    const ends = new Float64Array(count);
    const orders = new Uint32Array(count);
    let sortedDisjoint = true;
    let runningEnd = Number.NEGATIVE_INFINITY;
    for (let i = 0; i < count; i += 1) {
      const idx = perm[i]!;
      const node = validNodes[idx]!;
      const span = node.span!;
      sortedNodes.push(node);
      starts[i] = span.start_utf16;
      ends[i] = span.end_utf16;
      orders[i] = validOrders[idx]!;
      if (span.start_utf16 < runningEnd) sortedDisjoint = false;
      if (span.end_utf16 > runningEnd) runningEnd = span.end_utf16;
    }

    if (sortedDisjoint) {
      return {
        nodes: sortedNodes,
        starts,
        ends,
        isDisjoint: true,
        orders: null,
        prefixMaxEnd: null,
        prefixMinOrder: null,
      };
    }

    const prefixMaxEnd = new Float64Array(count);
    const prefixMinOrder = new Uint32Array(count);
    let maxEnd = Number.NEGATIVE_INFINITY;
    let minOrder = 0xffffffff;
    for (let i = 0; i < count; i += 1) {
      const end = ends[i]!;
      if (end > maxEnd) maxEnd = end;
      prefixMaxEnd[i] = maxEnd;
      const order = orders[i]!;
      if (order < minOrder) minOrder = order;
      prefixMinOrder[i] = minOrder;
    }
    return {
      nodes: sortedNodes,
      starts,
      ends,
      isDisjoint: false,
      orders,
      prefixMaxEnd,
      prefixMinOrder,
    };
  }

  const starts = new Float64Array(count);
  const ends = new Float64Array(count);
  for (let i = 0; i < count; i += 1) {
    const span = validNodes[i]!.span!;
    starts[i] = span.start_utf16;
    ends[i] = span.end_utf16;
  }

  if (isDisjoint) {
    return {
      nodes: validNodes,
      starts,
      ends,
      isDisjoint: true,
      orders: null,
      prefixMaxEnd: null,
      prefixMinOrder: null,
    };
  }

  const orders = new Uint32Array(count);
  const prefixMaxEnd = new Float64Array(count);
  const prefixMinOrder = new Uint32Array(count);
  let maxEnd = Number.NEGATIVE_INFINITY;
  let minOrder = 0xffffffff;
  for (let i = 0; i < count; i += 1) {
    const end = ends[i]!;
    if (end > maxEnd) maxEnd = end;
    prefixMaxEnd[i] = maxEnd;
    const order = validOrders[i]!;
    orders[i] = order;
    if (order < minOrder) minOrder = order;
    prefixMinOrder[i] = minOrder;
  }
  return {
    nodes: validNodes,
    starts,
    ends,
    isDisjoint: false,
    orders,
    prefixMaxEnd,
    prefixMinOrder,
  };
}

export function findNodeAtCursor(
  index: NodeSpanIndex,
  cursor: number,
): LiveGraphNodeDto | undefined {
  const count = index.nodes.length;
  if (count === 0 || Number.isNaN(cursor)) return undefined;

  const { starts, ends } = index;
  let lo = 0;
  let hi = count - 1;
  let right = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid]! <= cursor) {
      right = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (right < 0) return undefined;

  if (index.isDisjoint) {
    return cursor < ends[right]! ? index.nodes[right] : undefined;
  }

  const prefixMaxEnd = index.prefixMaxEnd!;
  if (prefixMaxEnd[right]! <= cursor) return undefined;

  const orders = index.orders!;
  const prefixMinOrder = index.prefixMinOrder!;
  let bestIdx = -1;
  let bestOrder = Number.POSITIVE_INFINITY;

  for (let i = right; i >= 0; i -= 1) {
    if (prefixMaxEnd[i]! <= cursor) break;
    if (bestOrder <= prefixMinOrder[i]!) break;
    if (cursor < ends[i]!) {
      const order = orders[i]!;
      if (order < bestOrder) {
        bestOrder = order;
        bestIdx = i;
      }
    }
  }

  return bestIdx >= 0 ? index.nodes[bestIdx] : undefined;
}

export function HclEditor({ option, family = "HclEditor" }: Candidate & { family?: Family }) {
  const problems = family === "Diagnostics";
  const library = family === "ProtocolCatalog";
  const graph = family === "DependencyGraph";
  const scoreView = family === "HclEditor";
  const full = scoreView && option === "C";
  const original = problems ? score.diagnostic_sample_hcl : score.starter_strategy_hcl;
  const [source, setSource] = useState(original);
  const [chain, setChain] = useState(score.valid_compile.positions[0]!.chain);
  const [mode, setMode] = useState<LspEngineMode>("initializing");
  const [client, setClient] = useState<StudioClient>();
  const [analysis, setAnalysis] = useState<HclAnalyzeResponse>();
  const [snapshot, setSnapshot] = useState<HclAnalyzeResponse>();
  const [stale, setStale] = useState(false);
  const [undo, setUndo] = useState<string>();
  const [cursor, setCursor] = useState(0);
  const [jump, setJump] = useState<{ line: number; col: number; nonce: number }>();
  const revision = useRef(0);
  const editorRef = useRef<HTMLElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const [pane, setPane] = useState<"library" | "diagnostics" | null>(null);
  const [wrapped, setWrapped] = useState(false);
  const [stage, setStage] = useState(0);
  const [plan, setPlan] = useState<Binding>();
  const [receipt, setReceipt] = useState<Binding>();
  const [superseded, setSuperseded] = useState<string>();
  const { review, setReview, trigger, closeReview } = useReviewPreview();
  const [checking, setChecking] = useState(false);
  const attempt = useRef(0);
  const dirty = revision.current > 0;
  const initialError = problems && source === original;
  const first = analysis?.diagnostics[0];
  const count = initialError ? score.diagnostic_compile.diagnostics.diagnostics.length : analysis?.diagnostics.length;
  const line = initialError ? repair.span.start_line : first?.span.line;
  const solved = mode === "wasm" && snapshot?.ok && snapshot.graph.mode === "solved" && !stale;
  const bundle = solved ? snapshot.graph.bundles.find((b) => b.chain === chain) : undefined;
  const ready = !!(
    solved &&
    plan &&
    receipt &&
    plan.revision === revision.current &&
    receipt.revision === plan.revision &&
    receipt.planId === plan.planId &&
    plan.planId === snapshot.graph.plan_id &&
    receipt.executionId === plan.executionId
  );
  useEffect(() => {
    const lsp = new StudioClient(setMode);
    setClient(lsp);
    // CodeMirror already exposes a keyboard-scrollable contenteditable. Keep
    // its named scroll region programmatically reachable without a second stop.
    const scroller = editorRef.current?.querySelector<HTMLElement>(".cm-scroller");
    const content = scroller?.querySelector<HTMLElement>(".cm-content");
    if (scroller && content) {
      content.tabIndex = 0;
      scroller.tabIndex = -1;
    }
    return () => lsp.dispose();
  }, []);
  function invalidate() {
    if (ready && receipt) setSuperseded(receipt.executionId);
    revision.current++;
    client?.invalidate();
    setChecking(false);
    setStale(true);
    setReview(false);
    setStage(0);
    setPlan(undefined);
    setReceipt(undefined);
  }
  function edit(next: string, remember = false) {
    invalidate();
    setUndo(remember ? source : undefined);
    setSource(next);
    setAnalysis(undefined);
    setJump(undefined);
    // Analyze quick fixes and imports immediately. They can be applied while
    // the editor is off-screen, where CodeMirror defers background linting.
    if (remember && client) {
      const version = revision.current;
      void client.check({ source: next, version }).then((result) => {
        if (revision.current === version) setAnalysis(result);
      });
    }
  }
  function go(target: number, col = 1) {
    setJump((prev) => ({ line: target, col, nonce: (prev?.nonce ?? 0) + 1 }));
  }
  async function recheck(compile = false) {
    if (!client || checking) return;
    const prior = revision.current;
    setChecking(true);
    setReview(false);
    setStage(0);
    setPlan(undefined);
    setReceipt(undefined);
    const result = await client.check({ source, version: prior });
    if (prior !== revision.current) return;
    setChecking(false);
    setAnalysis(result);
    setStale(!result.ok);
    if (result.ok) {
      setSnapshot(result);
      if (compile && result.program_id && result.graph.mode === "solved") setStage(1);
    }
  }
  async function simulate(expected: Binding) {
    if (!client || checking) return;
    setChecking(true);
    setReceipt(undefined);
    const result = await client.check({ source, version: expected.revision });
    if (revision.current !== expected.revision) return;
    setChecking(false);
    const current = result.graph.bundles.find((item) => item.chain === chain);
    if (
      !result.ok ||
      result.graph.mode !== "solved" ||
      !current ||
      !result.graph.plan_id ||
      result.program_id !== snapshot?.program_id ||
      !areBundleNodesReady(current.node_ids, result.graph.nodes)
    ) {
      setAnalysis(result);
      setStale(true);
      setStage(0);
      setPlan(undefined);
      return;
    }
    setReceipt({
      planId: result.graph.plan_id,
      executionId: previewId(current.bundle_id),
      revision: expected.revision,
    });
    setStage(3);
  }
  function previewId(bundleId: number) {
    return `preview-${chain}-bundle-${bundleId}-r${revision.current}-run${attempt.current}`;
  }
  function run(index: number) {
    if (!solved || checking || !bundle || !snapshot.graph.plan_id) return;
    if (index === 0) return void recheck(true);
    setReview(false);
    if (index === 1 && stage >= 1) {
      // Fixture 07 has no simulation receipt. Bind a synthetic rehearsal to
      // the actual WASM plan, never to a different fixture's execution.
      attempt.current++;
      setPlan({
        planId: snapshot.graph.plan_id,
        executionId: previewId(bundle.bundle_id),
        revision: revision.current,
      });
      setReceipt(undefined);
      setStage(2);
    } else if (index === 2 && plan?.revision === revision.current && plan.planId === snapshot.graph.plan_id) {
      void simulate(plan);
    }
  }
  function showResult() {
    if (full) setPane("diagnostics");
    requestAnimationFrame(() => {
      const target = resultRef.current?.querySelector<HTMLElement>(".ex-problems, .ex-graph");
      target?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: "start" });
    });
  }
  const lineStarts = useMemo(() => computeLineStarts(source), [source]);
  const currentLine = lineNumberAtOffset(lineStarts, cursor, source.length);
  const totalLines = lineStarts.length;
  const nodeSpanIndex = useMemo(() => buildNodeSpanIndex(snapshot?.graph.nodes), [snapshot?.graph.nodes]);
  const selected = findNodeAtCursor(nodeSpanIndex, cursor);
  const focus = initialError ? (jump?.line ?? repair.span.start_line) : !stale ? selected?.span?.line : null;
  const editor = (
    <section ref={editorRef} className="ex-code" data-night={scoreView && option === "B"} data-wrap={wrapped}>
      <div className="ex-line ex-file">
        <strong className="ex-mono">{problems ? "broken_nft_to_pendle" : "glacier_4layer_score"}.hcl</strong>
        <button className="ex-link" aria-pressed={wrapped} onClick={() => setWrapped(!wrapped)}>
          Wrap lines
        </button>
      </div>
      <HclCodeMirror
        value={source}
        onChange={edit}
        recordExternalEdit
        regionAriaLabel="Source viewport"
        diagnostics={emptyDiagnostics}
        jumpTo={jump}
        focusLine={focus}
        lspClient={client}
        onCompileShortcut={() => void recheck(scoreView)}
        onSimulateShortcut={() => run(2)}
        onCursorOffsetChange={setCursor}
        onAnalysisResult={(result) => {
          setAnalysis(result);
          if (!stale) setSnapshot(result);
        }}
      />
      <div className="ex-line ex-file">
        <span data-engine={mode}>
          {mode === "wasm" ? "WASM worker" : mode === "fallback" ? "Local fallback" : "Starting analyzer"}
        </span>
        <span>{dirty ? "Unsaved edits" : "Fixture 07"}</span>
        <span>
          Ln {currentLine} / {totalLines}
        </span>
      </div>
    </section>
  );
  const catalog = (
    <ProtocolCatalog
      option={library ? option : "A"}
      chain={chain}
      source={source}
      insert={(snippet) => {
        edit(snippet + "\n\n" + source, true);
        go(1);
      }}
    />
  );
  const diagnostic = (
    <Diagnostics
      option={problems ? option : "A"}
      source={source}
      analysis={analysis}
      go={go}
      fix={(next) => {
        edit(next, true);
        requestAnimationFrame(() => resultRef.current?.querySelector<HTMLElement>(".ex-problems")?.focus());
      }}
    />
  );
  const dependencies = (
    <DependencyGraph
      option={graph ? option : "A"}
      graph={snapshot?.graph}
      stale={stale}
      selected={selected?.id}
      go={go}
    />
  );
  const side = library ? (
    catalog
  ) : graph ? (
    dependencies
  ) : problems ? (
    diagnostic
  ) : (
    <div className="ex-stack">
      {diagnostic}
      {dependencies}
    </div>
  );
  const below = (graph && option === "B") || (problems && option === "B") || (library && option !== "A");
  function guidance() {
    if (checking) return "Checking source…";
    if (mode === "fallback") return "Local outline only. Restore the WASM worker to compile.";
    if (analysis && !analysis.ok) return "Repair source errors before compiling.";
    if (stale) return "Recheck source, then compile again.";
    if (!solved) return "Reading source…";
    if (!bundle || !snapshot?.graph.plan_id) return "Select a chain with a planned operation.";
    if (ready) return "Plan and execution IDs match. Review this local preview.";
    if (stage === 3) return "Plan or execution ID mismatch. Simulate again.";
    if (stage === 2) return "Plan ready. Simulate the selected bundle.";
    if (stage === 1) return "Compiled. Plan this strategy.";
    return "Compile this strategy to build a plan.";
  }
  return (
    <Frame
      section="score"
      title={titles[family]}
      context={
        <>
          <label className="ex-label">
            Chain
            <select
              value={chain}
              onChange={(e) => {
                invalidate();
                setChain(e.target.value);
              }}
            >
              <option value="base">Base</option>
              <option value="mainnet">Mainnet</option>
            </select>
          </label>
          <button
            className={stale && !count ? "ex-primary" : ""}
            aria-disabled={checking}
            onClick={() => void recheck()}
          >
            Recheck source
          </button>
        </>
      }
    >
      {scoreView && !(review && ready) && (
        <Workflow
          trigger={trigger}
          stage={!bundle || !snapshot?.graph.plan_id ? -1 : ready ? 3 : Math.min(stage, 2)}
          busy={checking}
          run={run}
          ready={ready}
          review={() => {
            if (ready) setReview(true);
          }}
        >
          <strong>{guidance()}</strong>
          {superseded && !ready && (
            <p>
              Invalidated run · <code>{superseded}</code>
            </p>
          )}
          {plan && (
            <p>
              Synthetic simulation · Draft {plan.revision} · {chain}
            </p>
          )}
        </Workflow>
      )}
      {review && ready && receipt && (
        <section className="ex-review ex-paper ex-pad ex-stack">
          <h2>Review preview · {chain}</h2>
          <p>Synthetic execution for draft {receipt.revision}. No transaction was simulated on-chain or approved.</p>
          <Identity receipt={receipt} />
          <button autoFocus className="ex-primary" onClick={closeReview}>
            Return to Score
          </button>
        </section>
      )}
      {plan && !review && (
        <details>
          <summary>Plan ID and preview execution ID</summary>
          <Identity receipt={plan} />
        </details>
      )}
      <div className="ex-line ex-strip ex-source-status">
        <div role="status" className="ex-group">
          {stale && <Flag tone="caution">Stale graph</Flag>}
          {dirty && !ready && <Flag tone="caution">Stale simulation · Draft {revision.current} · Review locked</Flag>}
          {library && !dirty && <span className="ex-note">Insert at line 1</span>}
          {graph && !stale && snapshot && (
            <button className="ex-link" onClick={showResult}>
              {snapshot.graph.nodes.length} nodes · {snapshot.graph.edges.length} dependencies
            </button>
          )}
          {count && line ? (
            <button className="ex-link" onClick={problems || scoreView ? showResult : () => go(line, first?.span.col)}>
              {count} {count === 1 ? "issue" : "issues"} · line {line}
            </button>
          ) : scoreView ? (
            <button className="ex-link" onClick={showResult}>
              Jump to result
            </button>
          ) : null}
          {undo !== undefined && (
            <button
              onClick={() => {
                edit(undo);
                go(1);
              }}
            >
              Undo
            </button>
          )}
        </div>
        <div className="ex-group">
          {full &&
            (["library", "diagnostics"] as const).map((p) => (
              <button key={p} aria-expanded={p === pane} onClick={() => setPane(p === pane ? null : p)}>
                {p === "library" ? "Library" : "Diagnostics"}
              </button>
            ))}
          {(library || problems || graph) && (
            <button
              className="ex-link"
              onClick={() => editorRef.current?.querySelector<HTMLElement>(".cm-content")?.focus()}
            >
              Jump to editor
            </button>
          )}
        </div>
      </div>
      <div ref={resultRef} className={"ex-score " + (full || below ? "ex-stack" : library ? "ex-library" : "ex-split")}>
        {!scoreView && side}
        {full && pane === "library" && catalog}
        {full && pane === "diagnostics" && diagnostic}
        {editor}
        {scoreView && !full && side}
      </div>
      {problems && <ApprovalExample />}
    </Frame>
  );
}
