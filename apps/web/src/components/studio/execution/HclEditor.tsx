import { useEffect, useRef, useState } from "react";
import { HclCodeMirror } from "@/features/score/HclCodeMirror";
import { StudioClient } from "./StudioClient";
import type { HclAnalyzeResponse, LspEngineMode } from "@/features/score/lsp/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { Flag, Frame, type Candidate } from "./Frame";
import { ProtocolCatalog } from "./ProtocolCatalog";
import { Diagnostics, repair } from "./Diagnostics";
import { DependencyGraph } from "./DependencyGraph";
import "./score.css";

const emptyDiagnostics = [] as const;
const { score } = studioFixtures;
type Family = "HclEditor" | "DependencyGraph" | "ProtocolCatalog" | "Diagnostics";
const titles = {
  HclEditor: "Strategy source",
  Diagnostics: "Source diagnostics",
  DependencyGraph: "Strategy dependencies",
  ProtocolCatalog: "Protocol library",
};
export function HclEditor({ option, family = "HclEditor" }: Candidate & { family?: Family }) {
  const problems = family === "Diagnostics";
  const library = family === "ProtocolCatalog";
  const graph = family === "DependencyGraph";
  const full = family === "HclEditor" && option === "C";
  const original = problems ? score.diagnostic_sample_hcl : score.starter_strategy_hcl;
  const [source, setSource] = useState(original);
  const [chain, setChain] = useState(score.valid_compile.positions[0]!.chain);
  const [mode, setMode] = useState<LspEngineMode>("initializing");
  const [client, setClient] = useState<StudioClient>();
  const [analysis, setAnalysis] = useState<HclAnalyzeResponse>();
  const [snapshot, setSnapshot] = useState<HclAnalyzeResponse>();
  const [dirty, setDirty] = useState(false);
  const [stale, setStale] = useState(false);
  const [undo, setUndo] = useState<string>();
  const [cursor, setCursor] = useState(0);
  const [jump, setJump] = useState<{ line: number; col: number; nonce: number }>();
  const revision = useRef(0);
  const [pane, setPane] = useState<"library" | "diagnostics" | null>(null);
  useEffect(() => {
    const lsp = new StudioClient(setMode);
    setClient(lsp);
    return () => lsp.dispose();
  }, []);
  function edit(next: string, remember = false) {
    revision.current++;
    client?.invalidate();
    setUndo(remember ? source : undefined);
    setSource(next);
    setAnalysis(undefined);
    setStale(true);
    setDirty(true);
    setJump(undefined);
  }
  function go(line: number, col = 1) {
    setJump((prev) => ({ line, col, nonce: (prev?.nonce ?? 0) + 1 }));
  }
  async function recheck() {
    if (!client) return;
    const prior = revision.current;
    const result = await client.analyze({ source, version: prior });
    if (prior !== revision.current || !result) return;
    setAnalysis(result);
    if (result.ok) {
      setSnapshot(result);
      setStale(false);
    }
  }
  const selected = snapshot?.graph.nodes.find(
    (n) => n.span && cursor >= n.span.start_utf16 && cursor < n.span.end_utf16,
  );
  const focus =
    problems && source === original ? (jump?.line ?? repair.span.start_line) : !stale ? selected?.span?.line : null;
  const editor = (
    <section className="ex-code" data-night={family === "HclEditor" && option === "B"}>
      <div className="ex-line ex-file">
        <strong className="ex-mono">{problems ? "broken_nft_to_pendle" : "glacier_4layer_score"}.hcl</strong>
        <span>{dirty ? "Unsaved edits" : "Fixture 07"}</span>
      </div>
      <HclCodeMirror
        value={source}
        onChange={edit}
        recordExternalEdit
        diagnostics={emptyDiagnostics}
        jumpTo={jump}
        focusLine={focus}
        lspClient={client}
        onCompileShortcut={recheck}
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
        <span>
          Ln {source.slice(0, cursor).split("\n").length} / {source.split("\n").length}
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
        go(repair.span.start_line, repair.span.start_col);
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
      {dependencies}
      {diagnostic}
    </div>
  );
  const below = (graph && option === "B") || (problems && option === "B") || (library && option !== "A");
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
                revision.current++;
                client?.invalidate();
                setChain(e.target.value);
                setStale(true);
                setDirty(true);
              }}
            >
              <option value="base">Base</option>
              <option value="mainnet">Mainnet</option>
            </select>
          </label>
          <button className="ex-primary" onClick={recheck}>
            Recheck source
          </button>
        </>
      }
    >
      <div className="ex-line ex-strip">
        <div role="status" className="ex-group">
          {stale ? (
            <Flag tone="caution">Stale graph</Flag>
          ) : analysis && !analysis.ok ? (
            <Flag tone="error">Source errors</Flag>
          ) : (
            <Flag tone="pending">{mode === "fallback" ? "Local outline" : "Source graph"}</Flag>
          )}
          {dirty ? (
            <Flag tone="caution">Stale simulation · Review locked</Flag>
          ) : (
            <span className="ex-note">{problems ? "Resolve errors before planning." : "Simulation preview only"}</span>
          )}
        </div>
        <div className="ex-group">
          {undo !== undefined && <button onClick={() => edit(undo)}>Undo</button>}
          {full &&
            (["library", "diagnostics"] as const).map((p) => (
              <button key={p} aria-expanded={p === pane} onClick={() => setPane(p === pane ? null : p)}>
                {p === "library" ? "Library" : "Diagnostics"}
              </button>
            ))}
        </div>
      </div>
      <div className={"ex-score " + (full || below ? "ex-stack" : library ? "ex-library" : "ex-split")}>
        {library && side}
        {full && pane === "library" && catalog}
        {full && pane === "diagnostics" && diagnostic}
        {editor}
        {!full && !library && side}
      </div>
    </Frame>
  );
}
