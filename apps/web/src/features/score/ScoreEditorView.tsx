"use client";

/**
 * Route 6 (`/score`): Strategy Score — CodeMirror 6 HCL Editor & Live Protocol Catalog
 * (ADR-026 / SPEC-10 §6.5).
 *
 * - Strictly live protocol catalog from `GET /api/hpm/v1/protocols` (SSR-first, honest 503 offline state).
 * - Builds the starter strategy from loaded SHA-256 module hashes (zero hardcoded digests or
 *   wallet addresses: `owner` is left for the operator to fill in).
 * - Source, results and verified protocol modules share a single work surface.
 * - Line-wrapping Geist Mono CodeMirror 6 editor with inline `miette` highlights.
 * - `/score?step=<id>` deep links (from the Review Desk HazardSlab) highlight the referenced
 *   line. When the step belongs to the reviewed plan rather than the starter template, a quiet
 *   informational banner asks the operator to paste or load their strategy; the step resolves
 *   (and highlights) as soon as that source contains it.
 * - Live Compile -> Plan DAG -> Simulate REVM; simulation unlocks "Open in Review Desk".
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { Kbd } from "@/components/affectui/kbd-tooltip-clean";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { DemoModeBanner, OfflineStateCard } from "@/components/glacier/BrandArt";
import { HairlineRows, type HairlineRow } from "@/components/glacier/Surfaces";
import type { HclCodeMirrorProps } from "@/features/score/HclCodeMirror";
import { LiveDependencyGraph } from "@/features/score/graph/LiveDependencyGraph";
import { findActiveNodeForCursor, resolveDisplayGraph } from "@/features/score/graph/graphLayout";
import { analyzeFallback } from "@/features/score/lsp/fallbackAnalyzer";
import type {
  DefinitionLocationDto,
  HclAnalyzeResponse,
  LiveGraphDto,
  LiveGraphNodeDto,
  LspEngineMode,
} from "@/features/score/lsp/types";
import { createHclLspClient, type HclLspWorkerClient } from "@/features/score/lsp/workerClient";
import { formatModuleImportSnippet } from "@/lib/api/adapters";
import {
  compileHclSource,
  fetchProtocolCatalog,
  planHclSource,
  simulateHclSource,
} from "@/lib/api/client";
import type { ApiResult, HclDiagnosticItem, ProtocolModuleEntry } from "@/lib/api/types";
import { formatBps, formatInteger } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import "./score-workspace.css";

export interface ScoreEditorViewProps {
  readonly initialResult: ApiResult<readonly ProtocolModuleEntry[]>;
}

function ScoreEditorLoadingFallback() {
  return (
    <div
      role="region"
      tabIndex={0}
      aria-label="HCL strategy code editor"
      aria-busy="true"
      data-testid="score-codemirror-loading"
      className="glacier-cm-host h-96 w-full overflow-hidden rounded-xl border border-rule bg-sheet sm:h-136"
    >
      <pre className="type-code m-0 h-full w-full overflow-hidden p-3 text-ink-3 select-none">
        {"# Loading HCL editor…"}
      </pre>
    </div>
  );
}

const HclCodeMirror = dynamic<HclCodeMirrorProps>(
  () => import("@/features/score/HclCodeMirror").then((mod) => mod.HclCodeMirror),
  {
    ssr: false,
    loading: () => <ScoreEditorLoadingFallback />,
  },
);

const KIND_ORDER: Record<ProtocolModuleEntry["kind"], number> = {
  archetype: 0,
  protocol: 1,
  catalog: 2,
  provider: 3,
};

const KIND_LABEL: Record<"all" | ProtocolModuleEntry["kind"], MessageKey> = {
  all: "score.kind.all",
  protocol: "score.kind.protocol",
  archetype: "score.kind.archetype",
  catalog: "score.kind.catalog",
  provider: "score.kind.provider",
};

const SCORE_DRAFT_KEY = "hpm.score.source.v1";
const EMPTY_DIAGNOSTICS: readonly HclDiagnosticItem[] = [];
const SIMULATION_ID = /^0x[0-9a-f]{64}$/i;
const RESULT_TABS = ["diagnostics", "stages", "effects", "trace"] as const;
type ResultTab = (typeof RESULT_TABS)[number];
const TAB_LABEL: Record<ResultTab, MessageKey> = {
  diagnostics: "score.tabDiagnostics",
  stages: "score.tabStages",
  effects: "score.tabEffects",
  trace: "score.tabTrace",
};
let tabDraft: string | null = null;
let draftPersistTimer: ReturnType<typeof setTimeout> | null = null;
let pendingDraftGetter: (() => string) | null = null;

function readDraft(): string | null {
  try {
    return tabDraft ?? window.sessionStorage.getItem(SCORE_DRAFT_KEY);
  } catch {
    return tabDraft;
  }
}

function flushDraftToStorage(): void {
  if (draftPersistTimer !== null) {
    clearTimeout(draftPersistTimer);
    draftPersistTimer = null;
  }
  if (pendingDraftGetter !== null) {
    tabDraft = pendingDraftGetter();
    pendingDraftGetter = null;
  }
  if (tabDraft === null) return;
  try {
    window.sessionStorage.setItem(SCORE_DRAFT_KEY, tabDraft);
  } catch {
    // The in-memory draft still survives route changes when session storage is unavailable.
  }
}

function rememberDraft(source: string): void {
  pendingDraftGetter = null;
  tabDraft = source;
  if (draftPersistTimer !== null) {
    clearTimeout(draftPersistTimer);
  }
  draftPersistTimer = setTimeout(() => {
    draftPersistTimer = null;
    try {
      if (tabDraft !== null) {
        window.sessionStorage.setItem(SCORE_DRAFT_KEY, tabDraft);
      }
    } catch {
      // The in-memory draft still survives route changes when session storage is unavailable.
    }
  }, 150);
}

function rememberDraftLazy(getSource: () => string): void {
  pendingDraftGetter = getSource;
  if (draftPersistTimer !== null) {
    clearTimeout(draftPersistTimer);
  }
  draftPersistTimer = setTimeout(() => {
    draftPersistTimer = null;
    flushDraftToStorage();
  }, 150);
}

function clearDraft(): void {
  pendingDraftGetter = null;
  tabDraft = null;
  if (draftPersistTimer !== null) {
    clearTimeout(draftPersistTimer);
    draftPersistTimer = null;
  }
  try {
    window.sessionStorage.removeItem(SCORE_DRAFT_KEY);
  } catch {
    // Best-effort clear when session storage is unavailable.
  }
}

function sortCanonically(list: readonly ProtocolModuleEntry[]): readonly ProtocolModuleEntry[] {
  return [...list].sort((a, b) => {
    const kd = KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
    if (kd !== 0) return kd;
    return a.id.localeCompare(b.id);
  });
}

function buildStarterHcl(modules: readonly ProtocolModuleEntry[]): string {
  const wethMod = modules.find((m) => m.path === "protocols/weth/protocol.hcl");
  const clmMod = modules.find((m) => m.path === "protocols/beefy_clm/protocol.hcl");
  const wethSha = wethMod?.sha256 ?? "";
  const clmSha = clmMod?.sha256 ?? "";

  const lines = [
    `workspace "glacier_base_strategy" {`,
    `  schema_version  = "1.0.0"`,
    `  default_backend = "multicall3"`,
    `  async_strategy  = "parallel_pre_async"`,
    `  base_currency   = asset.usdc_base`,
    `  # owner         = "0x…"  # set your EIP-55 operator address before signing`,
    `}`,
    ``,
  ];

  if (wethMod) {
    lines.push(
      `module "weth" {`,
      `  source  = "${wethMod.path}"`,
      `  version = "${wethMod.version}"`,
      `  sha256  = "sha256:${wethSha}"`,
      `}`,
      ``,
    );
  }

  if (clmMod) {
    lines.push(
      `module "beefy_clm" {`,
      `  source  = "${clmMod.path}"`,
      `  version = "${clmMod.version}"`,
      `  sha256  = "sha256:${clmSha}"`,
      `}`,
      ``,
    );
  }

  lines.push(
    `asset "eth_base" {`,
    `  chain    = "base"`,
    `  native   = true`,
    `  decimals = 18`,
    `}`,
    ``,
    `asset "weth_base" {`,
    `  chain    = "base"`,
    `  address  = "0x4200000000000000000000000000000000000006"`,
    `  decimals = 18`,
    `}`,
    ``,
    `asset "usdc_base" {`,
    `  chain    = "base"`,
    `  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"`,
    `  decimals = 6`,
    `}`,
    ``,
    `position "eth_root" {`,
    `  chain            = "base"`,
    `  receipt_standard = "native"`,
    `  receipt_asset    = asset.eth_base`,
    `  base_currency    = asset.usdc_base`,
    `  layer_kind       = "funding_root"`,
    `}`,
  );

  if (wethMod) {
    lines.push(
      ``,
      `use "weth_pos" {`,
      `  template = "weth.position"`,
      `  params = {`,
      `    parent        = position.eth_root`,
      `    chain         = "base"`,
      `    wrapped_asset = asset.weth_base`,
      `    base_currency = asset.usdc_base`,
      `  }`,
      `}`,
      ``,
      `# Wrap 1.0 WETH on Base (1000000000000000000 wei)`,
      `use "wrap_eth" {`,
      `  template = "weth.wrap_base"`,
      `  params = {`,
      `    amount = 1000000000000000000`,
      `  }`,
      `}`,
    );
  }

  return lines.join("\n");
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Resolves a Review Desk step reference to a 1-based source line, or `null` when the reference
 * cannot be located honestly (e.g. a DAG node index with no source span in this file).
 */
function findFocusLine(source: string, stepId: string): number | null {
  const id = stepId.trim();
  if (!id || /^n-\d+$/.test(id)) return null;
  const declaration = new RegExp(`^\\s*(?:action|use|position)\\s+"${escapeRegExp(id)}"\\s*\\{`);
  const matches = source.split("\n").flatMap((line, index) => (declaration.test(line) ? [index + 1] : []));
  return matches.length === 1 ? (matches[0] ?? null) : null;
}

type StatusBanner =
  | { readonly kind: "ready" }
  | { readonly kind: "modified" }
  | { readonly kind: "offline" }
  | { readonly kind: "error"; readonly title: string; readonly detail: string }
  | {
      readonly kind: "compile";
      readonly ok: boolean;
      readonly diagnostics: number;
    }
  | { readonly kind: "plan"; readonly waves: number; readonly bundles: number }
  | { readonly kind: "sim"; readonly passed: boolean }
  | { readonly kind: "inserted"; readonly id: string; readonly path: string };

type CompileState = "uncompiled" | "clean" | "diagnostics" | "stale";
type CheckAction = "compile" | "plan" | "simulate";
const CHECK_ACTIONS = ["compile", "plan", "simulate"] as const;
const BUSY_LABEL: Record<CheckAction, MessageKey> = {
  compile: "score.compiling",
  plan: "score.planning",
  simulate: "score.simulating",
};

export function ScoreEditorView({ initialResult }: ScoreEditorViewProps) {
  const { locale, t } = usePreferences();
  const [catalogResult, setCatalogResult] =
    useState<ApiResult<readonly ProtocolModuleEntry[]>>(initialResult);

  const initialModules = useMemo(
    () => (initialResult.ok ? sortCanonically(initialResult.data) : []),
    [initialResult],
  );

  const [externalDoc, setExternalDoc] = useState<{ readonly text: string; readonly version: number }>(
    () => ({ text: buildStarterHcl(initialModules), version: 0 }),
  );
  const [isDirtyDraft, setIsDirtyDraft] = useState(false);
  const [compileState, setCompileState] = useState<CompileState>("uncompiled");
  const [planStale, setPlanStale] = useState(false);
  const [simStale, setSimStale] = useState(false);
  const [diagnostics, setDiagnostics] = useState<readonly HclDiagnosticItem[]>(EMPTY_DIAGNOSTICS);
  const [catalogSearch, setCatalogSearch] = useState("");
  const [catalogKind, setCatalogKind] = useState<"all" | ProtocolModuleEntry["kind"]>(
    "all",
  );
  const [activeTab, setActiveTab] = useState<ResultTab>("diagnostics");
  const [statusBanner, setStatusBanner] = useState<StatusBanner>(
    initialResult.ok ? { kind: "ready" } : { kind: "offline" },
  );
  const [lastCompileMeta, setLastCompileMeta] = useState<{
    programId: string;
    positions: number;
    calls: number;
  } | null>(null);
  const [lastPlanMeta, setLastPlanMeta] = useState<{
    planId: string;
    waves: number;
    bundles: number;
  } | null>(null);
  const [lastSimMeta, setLastSimMeta] = useState<{
    planId: string;
    executionId: string;
    passed: boolean;
    blocksApproval: boolean;
    gasUsed: number;
    spreadBps: number | null;
    simulationMode: string;
  } | null>(null);
  const [busyAction, setBusyAction] = useState<CheckAction | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [focusLine, setFocusLine] = useState<number | null>(null);
  const [jumpTarget, setJumpTarget] = useState<{ line: number; col: number; nonce: number } | null>(null);
  const [lspClient, setLspClient] = useState<HclLspWorkerClient | null>(null);
  const [lspMode, setLspMode] = useState<LspEngineMode>("initializing");
  const [liveAnalysis, setLiveAnalysis] = useState<HclAnalyzeResponse | null>(null);
  const [lastValidGraph, setLastValidGraph] = useState<LiveGraphDto | null>(null);
  const [cursorOffset, setCursorOffset] = useState<number | null>(null);
  const [externalDefHint, setExternalDefHint] = useState<DefinitionLocationDto | null>(null);
  const jumpToDiagnostic = useCallback((line: number, col: number) => {
    setJumpTarget((prev) => ({ line, col, nonce: (prev?.nonce ?? 0) + 1 }));
  }, []);
  const focus = useMemo(
    () => (focusId ? { id: focusId, line: focusLine } : null),
    [focusId, focusLine],
  );
  /** Monotonic source revision + AbortController so in-flight responses for older HCL NEVER overwrite "Modified" (Astra hold #6). */
  const sourceRevisionRef = useRef(0);
  const activeRequestRef = useRef<AbortController | null>(null);
  const hasDraftRef = useRef(false);
  const tabListRef = useRef<HTMLDivElement | null>(null);
  const latestDocGetterRef = useRef<() => string>(() => externalDoc.text);
  const focusIdRef = useRef<string | null>(focusId);
  focusIdRef.current = focusId;
  const starterHclRef = useRef<string>(externalDoc.text);
  const getLatestSource = useCallback(() => latestDocGetterRef.current(), []);

  useEffect(() => {
    const flush = () => flushDraftToStorage();
    window.addEventListener("pagehide", flush);
    window.addEventListener("beforeunload", flush);
    return () => {
      window.removeEventListener("pagehide", flush);
      window.removeEventListener("beforeunload", flush);
      flushDraftToStorage();
      activeRequestRef.current?.abort();
    };
  }, []);

  // Lazy browser-only Rust WASM / fallback HCL LSP client (strictly SSR-safe; never mutates compileState).
  useEffect(() => {
    const client = createHclLspClient();
    const unsub = client.subscribeMode(setLspMode);
    setLspMode(client.getMode());
    setLspClient(client);
    return () => {
      unsub();
      client.dispose();
      setLspClient(null);
    };
  }, []);

  const handleAnalysisResult = useCallback((res: HclAnalyzeResponse) => {
    setLiveAnalysis(res);
    if (res.ok && res.graph.nodes.length > 0) {
      setLastValidGraph(res.graph);
    }
  }, []);

  const handleSelectGraphNode = useCallback(
    (node: LiveGraphNodeDto) => {
      if (node.span) {
        jumpToDiagnostic(node.span.line, node.span.col);
      }
    },
    [jumpToDiagnostic],
  );

  const handleDefinitionResolved = useCallback((def: DefinitionLocationDto) => {
    if (!def.target_span && def.external_module_path) {
      setExternalDefHint(def);
    } else {
      setExternalDefHint(null);
    }
  }, []);

  const invalidateChecks = useCallback(() => {
    sourceRevisionRef.current += 1;
    activeRequestRef.current?.abort();
    activeRequestRef.current = null;
    setBusyAction((prev) => (prev === null ? prev : null));
    setDiagnostics((prev) => (prev.length === 0 ? prev : EMPTY_DIAGNOSTICS));
    setLastCompileMeta((prev) => (prev === null ? prev : null));
    setCompileState((prev) => (prev === "uncompiled" ? "uncompiled" : "stale"));
    setPlanStale(true);
    setSimStale(true);
  }, []);

  const applyExternalSource = useCallback((next: string, markDraft: boolean) => {
    latestDocGetterRef.current = () => next;
    setExternalDoc((prev) => ({ text: next, version: prev.version + 1 }));
    setIsDirtyDraft(next !== starterHclRef.current);
    if (focusIdRef.current !== null) {
      setFocusLine(findFocusLine(next, focusIdRef.current));
    }
    if (markDraft) {
      hasDraftRef.current = true;
      rememberDraft(next);
    }
  }, []);

  // The source is the only state that persists. Checks stay bound to the revision that ran them.
  const updateDraft = useCallback((next: string) => {
    invalidateChecks();
    applyExternalSource(next, true);
  }, [invalidateChecks, applyExternalSource]);

  const handleEditorEdit = useCallback((getValue: () => string, docLength: number) => {
    latestDocGetterRef.current = getValue;
    invalidateChecks();
    hasDraftRef.current = true;
    rememberDraftLazy(getValue);
    setStatusBanner((prev) => (prev.kind === "modified" ? prev : { kind: "modified" }));
    const starter = starterHclRef.current;
    if (docLength !== starter.length) {
      setIsDirtyDraft((prev) => (prev ? prev : true));
    } else {
      const dirty = getValue() !== starter;
      setIsDirtyDraft((prev) => (prev === dirty ? prev : dirty));
    }
    const activeFocusId = focusIdRef.current;
    if (activeFocusId !== null) {
      const nextLine = findFocusLine(getValue(), activeFocusId);
      setFocusLine((prev) => (prev === nextLine ? prev : nextLine));
    }
  }, [invalidateChecks]);

  // `/score?step=<id>` deep link (read client-side to avoid a Suspense/CSR bailout).
  useEffect(() => {
    const draft = readDraft();
    let effectiveSource = latestDocGetterRef.current();
    if (draft !== null) {
      effectiveSource = draft;
      applyExternalSource(draft, true);
      setStatusBanner({ kind: "modified" });
    }
    // Restore source before resolving a step, so starter line numbers cannot mask the draft.
    const step = new URLSearchParams(window.location.search).get("step");
    focusIdRef.current = step;
    setFocusId(step);
    setFocusLine(step ? findFocusLine(effectiveSource, step) : null);
  }, [applyExternalSource]);

  const refreshCatalog = useCallback(async () => {
    const fresh = await fetchProtocolCatalog();
    setCatalogResult(fresh);
    if (fresh.ok) {
      const sorted = sortCanonically(fresh.data);
      const nextStarter = buildStarterHcl(sorted);
      starterHclRef.current = nextStarter;
      if (!hasDraftRef.current) {
        invalidateChecks();
        applyExternalSource(nextStarter, false);
        setStatusBanner({ kind: "ready" });
      }
    }
  }, [invalidateChecks, applyExternalSource]);

  // Only refresh client-side if SSR failed or was mocked (preserves CLS = 0.0000!)
  useEffect(() => {
    if (initialResult.ok && initialResult.source === "live") return undefined;
    let mounted = true;
    void fetchProtocolCatalog().then((fresh) => {
      if (!mounted) return;
      setCatalogResult(fresh);
      if (fresh.ok) {
        const sorted = sortCanonically(fresh.data);
        const nextStarter = buildStarterHcl(sorted);
        starterHclRef.current = nextStarter;
        if (!hasDraftRef.current) {
          invalidateChecks();
          applyExternalSource(nextStarter, false);
          setStatusBanner({ kind: "ready" });
        }
      }
    });
    return () => {
      mounted = false;
    };
  }, [initialResult, invalidateChecks, applyExternalSource]);

  const modules = useMemo(
    () => (catalogResult.ok ? sortCanonically(catalogResult.data) : []),
    [catalogResult],
  );

  useEffect(() => {
    lspClient?.setCatalogModules(modules);
  }, [lspClient, modules]);

  const initialPreviewGraph = useMemo(
    () =>
      initialModules.length > 0
        ? analyzeFallback({ version: 0, source: buildStarterHcl(initialModules) }, initialModules).graph
        : null,
    [initialModules],
  );

  const { displayGraph, isStale: isGraphStale, staleErrorLine, staleErrorCol } = useMemo(
    () => resolveDisplayGraph(liveAnalysis, lastValidGraph ?? initialPreviewGraph),
    [liveAnalysis, lastValidGraph, initialPreviewGraph],
  );

  const activeGraphNodeId = useMemo(() => {
    if (!displayGraph) return null;
    return findActiveNodeForCursor(displayGraph, cursorOffset) ?? liveAnalysis?.active_node_id ?? null;
  }, [displayGraph, cursorOffset, liveAnalysis]);

  const starterHcl = useMemo(() => buildStarterHcl(modules), [modules]);
  starterHclRef.current = starterHcl;

  const handleResetDraft = useCallback(() => {
    clearDraft();
    hasDraftRef.current = false;
    invalidateChecks();
    setCompileState("uncompiled");
    setDiagnostics(EMPTY_DIAGNOSTICS);
    setLastCompileMeta(null);
    setLastPlanMeta(null);
    setLastSimMeta(null);
    setExternalDefHint(null);
    applyExternalSource(starterHcl, false);
    setStatusBanner({ kind: "ready" });
  }, [invalidateChecks, starterHcl, applyExternalSource]);

  const isDemo = catalogResult.ok && catalogResult.source === "demo";

  const filteredModules = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    return modules.filter((m) => {
      if (catalogKind !== "all" && m.kind !== catalogKind) return false;
      if (!q) return true;
      return (
        m.id.toLowerCase().includes(q) ||
        m.path.toLowerCase().includes(q) ||
        m.protocols.some((p) => p.toLowerCase().includes(q))
      );
    });
  }, [modules, catalogSearch, catalogKind]);

  const handleCompile = useCallback(async () => {
    const reqRevision = sourceRevisionRef.current;
    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;
    setBusyAction("compile");
    setDiagnostics(EMPTY_DIAGNOSTICS);
    setCompileState("uncompiled");
    setLastCompileMeta(null);
    setPlanStale(true);
    setSimStale(true);
    const res = await compileHclSource(getLatestSource(), controller.signal);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setDiagnostics(res.data.diagnostics);
      setCompileState(res.data.ok && !res.data.diagnostics.some(d => d.severity === "error") ? "clean" : "diagnostics");
      setLastCompileMeta({
        programId: res.data.programId,
        positions: res.data.positionsCount,
        calls: res.data.contractCallsCount,
      });
      setStatusBanner({
        kind: "compile",
        ok: res.data.ok,
        diagnostics: res.data.diagnostics.length,
      });
      setActiveTab("diagnostics");
    }
    setBusyAction(null);
  }, [getLatestSource]);

  const handlePlan = useCallback(async () => {
    const reqRevision = sourceRevisionRef.current;
    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;
    setBusyAction("plan");
    setPlanStale(true);
    // Replanning invalidates any prior simulation & Review Desk handoff immediately.
    setSimStale(true);
    const res = await planHclSource(getLatestSource(), controller.signal);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setPlanStale(false);
      setSimStale(true);
      setLastSimMeta(null);
      setLastPlanMeta({
        planId: res.data.planId,
        waves: res.data.waves,
        bundles: res.data.bundles,
      });
      setStatusBanner({ kind: "plan", waves: res.data.waves, bundles: res.data.bundles });
      setActiveTab("stages");
    }
    setBusyAction(null);
  }, [getLatestSource]);

  const handleSimulate = useCallback(async () => {
    const reqRevision = sourceRevisionRef.current;
    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;
    setBusyAction("simulate");
    setSimStale(true);
    const activePlanId =
      lastPlanMeta && !planStale && SIMULATION_ID.test(lastPlanMeta.planId)
        ? lastPlanMeta.planId
        : null;
    const res = await simulateHclSource(getLatestSource(), "base", controller.signal, activePlanId);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setSimStale(false);
      setLastSimMeta({
        planId: res.data.planId,
        executionId: res.data.executionId,
        passed: res.data.passed,
        blocksApproval: res.data.blocksApproval,
        gasUsed: res.data.gasUsed,
        spreadBps: res.data.spreadBps,
        simulationMode: res.data.simulationMode,
      });
      if (lastPlanMeta && !planStale && SIMULATION_ID.test(res.data.planId)) {
        setLastPlanMeta((prev) => (prev ? { ...prev, planId: res.data.planId } : prev));
      }
      setStatusBanner({ kind: "sim", passed: res.data.passed });
      setActiveTab("trace");
    }
    setBusyAction(null);
  }, [getLatestSource, lastPlanMeta, planStale]);

  const handleCompileShortcut = useCallback(() => {
    if (!busyAction) void handleCompile();
  }, [busyAction, handleCompile]);

  const handleSimulateShortcut = useCallback(() => {
    if (!busyAction) void handleSimulate();
  }, [busyAction, handleSimulate]);

  const handleInsertModule = useCallback(
    (mod: ProtocolModuleEntry) => {
      if (mod.kind === "provider") return;
      const snippet = formatModuleImportSnippet(mod);
      updateDraft(`${snippet}\n\n${getLatestSource()}`);
      setStatusBanner({ kind: "inserted", id: mod.id, path: mod.path });
    },
    [getLatestSource, updateDraft],
  );

  const handleCopyModule = useCallback(async (mod: ProtocolModuleEntry) => {
    const snippet = formatModuleImportSnippet(mod);
    try {
      await navigator.clipboard.writeText(snippet);
    } catch {
      // Ignore clipboard error
    }
    setCopiedId(mod.id);
    setTimeout(() => setCopiedId(null), 1500);
  }, []);

  if (!catalogResult.ok) {
    return (
      <div key="score-offline" className="workbench-content workbench-route-content space-y-6">
        <OfflineStateCard
          onRetry={refreshCatalog}
          status={catalogResult.status}
          title={catalogResult.title}
          detail={catalogResult.detail}
        />
      </div>
    );
  }

  const bannerText = (() => {
    if (busyAction) return t(BUSY_LABEL[busyAction]);
    switch (statusBanner.kind) {
      case "ready":
        return `${t("score.statusReady")} · ${t("score.statusNotCompiled")}`;
      case "modified":
        return t("score.statusModified");
      case "offline":
        return t("score.statusOffline");
      case "error":
        return `${statusBanner.title}: ${statusBanner.detail}`;
      case "compile":
        return statusBanner.diagnostics > 0
          ? `${t("score.compileDiagnostics")} (${formatInteger(statusBanner.diagnostics, locale)})`
          : t(statusBanner.ok ? "score.compilePassed" : "score.compileDiagnostics");
      case "plan":
        return `${t("score.planDone")}: ${formatInteger(statusBanner.waves, locale)} ${t("score.waves")} · ${formatInteger(statusBanner.bundles, locale)} ${t("score.bundles")}.`;
      case "sim":
        return t(statusBanner.passed ? "score.simPassed" : "score.simBlocked");
      case "inserted":
        return `${t("score.inserted")} "${statusBanner.id}" (${statusBanner.path}) — ${t("score.statusModified")}`;
    }
  })();

  const bannerGlyph =
    busyAction ? "live" : statusBanner.kind === "sim" && lastSimMeta?.blocksApproval && !simStale
      ? "critical" : statusBanner.kind === "ready"
      ? "queued"
      : statusBanner.kind === "modified" || statusBanner.kind === "inserted"
        ? "caution"
        : (statusBanner.kind === "sim" && !statusBanner.passed) ||
            (statusBanner.kind === "compile" && !statusBanner.ok)
          ? "failed"
          : (statusBanner.kind === "compile" && diagnostics.length > 0) ||
              statusBanner.kind === "error" || statusBanner.kind === "offline"
            ? "caution"
            : "succeeded";

  const reviewHref =
    lastSimMeta &&
    !simStale &&
    busyAction !== "simulate" &&
    (!lastPlanMeta || planStale || lastSimMeta.planId === lastPlanMeta.planId) &&
    SIMULATION_ID.test(lastSimMeta.planId) &&
    SIMULATION_ID.test(lastSimMeta.executionId)
      ? `/?${new URLSearchParams({ plan: lastSimMeta.planId, execution: lastSimMeta.executionId })}`
      : null;
  const primaryCheck = reviewHref ? null : busyAction ?? (
    lastPlanMeta && !planStale ? "simulate" : compileState === "clean" ? "plan" : "compile"
  );
  const runCheck: Record<CheckAction, () => Promise<void>> = {
    compile: handleCompile,
    plan: handlePlan,
    simulate: handleSimulate,
  };

  function navigateResults(event: React.KeyboardEvent<HTMLDivElement>): void {
    const index = RESULT_TABS.indexOf(activeTab);
    let nextIndex: number;
    switch (event.key) {
      case "ArrowRight": nextIndex = (index + 1) % RESULT_TABS.length; break;
      case "ArrowLeft": nextIndex = (index + RESULT_TABS.length - 1) % RESULT_TABS.length; break;
      case "Home": nextIndex = 0; break;
      case "End": nextIndex = RESULT_TABS.length - 1; break;
      default: return;
    }
    const next = RESULT_TABS[nextIndex];
    if (!next) return;
    event.preventDefault();
    setActiveTab(next);
    tabListRef.current?.querySelector<HTMLButtonElement>(`#score-result-${next}`)?.focus();
  }

  const stageRows: HairlineRow[] = [
    ...(lastCompileMeta
      ? [
          {
            id: "program",
            term: t("score.programId"),
            detail: `${lastCompileMeta.programId.slice(0, 18)}…`,
            mono: true,
          },
          {
            id: "positions",
            term: t("score.compiledPositions"),
            detail: <span data-ui-number="true">{formatInteger(lastCompileMeta.positions, locale)}</span>,
          },
          {
            id: "calls",
            term: t("score.contractCalls"),
            detail: <span data-ui-number="true">{formatInteger(lastCompileMeta.calls, locale)}</span>,
          },
        ]
      : []),
    ...(lastPlanMeta
      ? [
          {
            id: "plan",
            term: t("score.planId"),
            detail: `${lastPlanMeta.planId.slice(0, 18)}…`,
            mono: true,
          },
          {
            id: "waves",
            term: t("score.wavesBundles"),
            detail: (
              <span data-ui-number="true">
                {formatInteger(lastPlanMeta.waves, locale)} / {formatInteger(lastPlanMeta.bundles, locale)}
              </span>
            ),
          },
        ]
      : []),
  ];

  return (
    <div key="score-live" className="score-workbench">
      <header className="operate-hero-band score-heading">
        <div className="workbench-content operate-hero-inner score-heading-inner">
          <div className="min-w-0">
            <h1 className="type-page-title">{t("score.titleLead")}</h1>
            <p className="operate-hero-subtitle type-body-sm">{t("score.titleContext")}</p>
          </div>
          <div
            className="operate-glass-tray score-actions"
            role="group"
            aria-label={t("score.actionsLabel")}
            data-ui-actions="score-actions"
          >
            {CHECK_ACTIONS.map((action) => (
              <button
                key={action}
                type="button"
                data-testid={`score-${action}-btn`}
                data-variant={primaryCheck === action ? "primary" : undefined}
                aria-disabled={busyAction !== null}
                onClick={() => {
                  if (!busyAction) void runCheck[action]();
                }}
                className={primaryCheck === action ? "score-action operate-poppy-btn" : "score-action operate-glass-btn"}
              >
                {t(`score.${action}`)}
              </button>
            ))}
            {reviewHref && (
              <Link
                href={reviewHref}
                data-testid="score-open-review-link"
                data-variant="primary"
                className="score-action operate-poppy-btn"
              >
                {t("score.openReviewDesk")}
              </Link>
            )}
          </div>
        </div>
      </header>

      <div className="workbench-content workbench-route-content score-body space-y-4">
        {isDemo && <DemoModeBanner />}

        <div className="score-sheet">
          <div className="score-toolbar">
            <div role="status" data-state={bannerGlyph} data-testid="score-status-banner" className="score-status type-body-sm">
              <StatusGlyph state={bannerGlyph} size={16} decorative />
              <span>{bannerText}</span>
            </div>
          </div>

        {/* Review Desk deep link: saffron notice when the step is highlighted; a quiet informational
            banner when the step lives in the reviewed plan's strategy, not in this source yet. */}
        {focus && (
          <div
            role="status"
            data-testid="score-focus-notice"
            data-focus-state={focus.line !== null ? "found" : "reviewing"}
            className={`score-focus-notice ${
              focus.line !== null ? "border-saffron-mark" : "border-rule"
            }`}
          >
            <p
              className={`flex items-start gap-2 type-body-sm min-w-0 ${
                focus.line !== null ? "text-saffron-ink" : "text-ink-2"
              }`}
            >
              <StatusGlyph
                state={focus.line !== null ? "caution" : "queued"}
                size={16}
                decorative
                className="mt-0.5"
              />
              {focus.line !== null ? (
                <span className="min-w-0">
                  {t("score.focusLead")} <code className="type-hash text-ink">{focus.id}</code>{" "}
                  {t("score.focusFound")}{" "}
                  <span className="font-medium text-ink" data-ui-number="true">
                    {formatInteger(focus.line, locale)}
                  </span>
                  .
                </span>
              ) : (
                <span className="min-w-0">
                  {t("score.focusReviewingLead")} <code className="type-hash text-ink">{focus.id}</code>{" "}
                  {t("score.focusReviewingTail")}
                </span>
              )}
            </p>
            <button
              type="button"
              onClick={() => setFocusId(null)}
              className="firn-ghost-btn score-inline-action type-caption shrink-0"
            >
              {t("score.focusDismiss")}
            </button>
          </div>
        )}

        <div className="score-layout">
          <section aria-labelledby="score-source-title" className="score-source">
            <div className="score-source-header">
              <div className="flex items-center gap-2 min-w-0">
                <h2 id="score-source-title" className="score-source-label type-hash">strategy.hcl</h2>
                <span className="operate-eyebrow-pill type-hash">HCL v1.0</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <span className="score-shortcut-hints hidden sm:inline-flex items-center gap-2 type-caption" aria-label={t("score.shortcutsLabel")}>
                  <span className="inline-flex items-center gap-1">
                    <Kbd>⌘↵</Kbd> {t("score.compile")}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1">
                    <Kbd>⇧⌘↵</Kbd> {t("score.simulate")}
                  </span>
                </span>
                {isDirtyDraft && (
                  <button
                    type="button"
                    data-testid="score-reset-draft-btn"
                    onClick={handleResetDraft}
                    className="firn-ghost-btn score-reset-btn type-caption"
                  >
                    {t("score.resetDraft")}
                  </button>
                )}
              </div>
            </div>
            <HclCodeMirror
              value={externalDoc.text}
              externalVersion={externalDoc.version}
              diagnostics={compileState === "stale" ? EMPTY_DIAGNOSTICS : diagnostics}
              onEdit={handleEditorEdit}
              recordExternalEdit={statusBanner.kind === "inserted"}
              focusLine={focus?.line ?? null}
              jumpTo={jumpTarget}
              onCompileShortcut={handleCompileShortcut}
              onSimulateShortcut={handleSimulateShortcut}
              lspClient={lspClient}
              onAnalysisResult={handleAnalysisResult}
              onCursorOffsetChange={setCursorOffset}
              onDefinitionResolved={handleDefinitionResolved}
              contentAriaLabel={t("score.editorAria")}
              regionAriaLabel={t("score.editorRegion")}
            />
            {externalDefHint && externalDefHint.external_module_path && (
              <div
                role="status"
                data-testid="score-external-def-notice"
                className="score-external-def-notice type-caption"
              >
                <span>
                  {t("score.lsp.externalDefLead")}{" "}
                  <code className="type-hash text-ink">{externalDefHint.external_module_path}</code>
                  {externalDefHint.external_line !== null && (
                    <>
                      {" "}
                      ({t("score.lineLabel")}{" "}
                      <span data-ui-number="true">
                        {formatInteger(externalDefHint.external_line, locale)}
                      </span>
                      )
                    </>
                  )}
                </span>
                <button
                  type="button"
                  onClick={() => setExternalDefHint(null)}
                  className="firn-ghost-btn score-reset-btn type-caption"
                >
                  {t("score.focusDismiss")}
                </button>
              </div>
            )}
          </section>

          <section aria-labelledby="score-results-title" className="score-results">
            <h2 id="score-results-title" className="score-section-title">{t("score.resultsTitle")}</h2>
            {(() => {
              const compileStepState: StatusGlyphState =
                busyAction === "compile"
                  ? "live"
                  : compileState === "clean"
                    ? "succeeded"
                    : compileState === "diagnostics"
                      ? "failed"
                      : compileState === "stale"
                        ? "caution"
                        : "queued";
              const planStepState: StatusGlyphState =
                busyAction === "plan"
                  ? "live"
                  : lastPlanMeta
                    ? planStale
                      ? "caution"
                      : "succeeded"
                    : "queued";
              const simStepState: StatusGlyphState =
                busyAction === "simulate"
                  ? "live"
                  : lastSimMeta
                    ? simStale
                      ? "caution"
                      : lastSimMeta.passed
                        ? "succeeded"
                        : "failed"
                    : "queued";
              const reviewStepState: StatusGlyphState = reviewHref ? "awaiting-approval" : "not-started";
              const pipelineSteps: readonly { id: string; label: string; state: StatusGlyphState }[] = [
                { id: "compile", label: t("score.compile"), state: compileStepState },
                { id: "plan", label: t("score.plan"), state: planStepState },
                { id: "simulate", label: t("score.simulate"), state: simStepState },
                { id: "review", label: t("score.pipelineReview"), state: reviewStepState },
              ];
              return (
                <ol className="score-pipeline" aria-label={t("score.pipelineAria")}>
                  {pipelineSteps.map((step, idx) => (
                    <li
                      key={step.id}
                      className="score-pipeline-step"
                      data-active={step.state === "succeeded" || step.state === "live" || step.state === "awaiting-approval" ? "true" : undefined}
                    >
                      <StatusGlyph state={step.state} size={14} decorative />
                      <span className="tabular-nums text-ink-3" aria-hidden="true">{idx + 1}.</span>
                      <span className="truncate">{step.label}</span>
                    </li>
                  ))}
                </ol>
              );
            })()}
            <div
              role="tablist"
              aria-label={t("score.inspectorAria")}
              ref={tabListRef}
              onKeyDown={navigateResults}
              className="score-result-tabs"
            >
              {RESULT_TABS.map((tab) => (
                <button
                  key={tab}
                  id={`score-result-${tab}`}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab}
                  aria-controls={`score-panel-${tab}`}
                  tabIndex={activeTab === tab ? 0 : -1}
                  onClick={() => setActiveTab(tab)}
                  className="score-tab firn-tab type-caption"
                >
                  {t(TAB_LABEL[tab])}
                </button>
              ))}
            </div>

            {RESULT_TABS.filter((tab) => tab !== activeTab).map((tab) => (
              <div key={tab} id={`score-panel-${tab}`} role="tabpanel" aria-labelledby={`score-result-${tab}`} hidden />
            ))}
            <div id={`score-panel-${activeTab}`} role="tabpanel" aria-labelledby={`score-result-${activeTab}`} tabIndex={0} className="score-result-panel">
              {activeTab === "diagnostics" && (
                <div data-testid="score-diagnostics-panel" className="space-y-2.5">
                  {compileState === "uncompiled" ? (
                    <p className="flex items-center gap-2 type-body-sm text-ink-2">
                      <StatusGlyph state="queued" size={16} decorative />
                      <span>{t("score.notYetCompiledBody")}</span>
                    </p>
                  ) : compileState === "stale" ? (
                    <p className="flex items-center gap-2 type-body-sm font-medium text-saffron-ink">
                      <StatusGlyph state="caution" size={16} decorative />
                      <span>{t("score.statusModified")}</span>
                    </p>
                  ) : compileState === "clean" && diagnostics.length === 0 ? (
                    <p className="flex items-center gap-2 type-body-sm font-medium text-ink">
                      <StatusGlyph state="succeeded" size={16} decorative />
                      <span>{t("score.noErrors")}</span>
                    </p>
                  ) : diagnostics.length === 0 ? (
                    <p className="flex items-center gap-2 type-body-sm font-medium text-ember-ink">
                      <StatusGlyph state="failed" size={16} decorative />
                      <span>{t("score.compileFailedNoDiag")}</span>
                    </p>
                  ) : (
                    <ScoreDiagnosticsList
                      diagnostics={diagnostics}
                      jumpToLineLabel={t("score.jumpToLine")}
                      lineLabel={t("score.lineLabel")}
                      onJumpToDiagnostic={jumpToDiagnostic}
                    />
                  )}
                </div>
              )}

              {activeTab === "stages" &&
                (stageRows.length > 0 ? (
                  <div className="space-y-2.5">
                    {(compileState === "stale" || planStale) && (
                      <p className="flex items-center gap-2 type-caption font-medium text-saffron-ink">
                        <StatusGlyph state="caution" size={14} decorative />
                        <span>{t("score.staleResultsNote")}</span>
                      </p>
                    )}
                    <HairlineRows rows={stageRows} />
                  </div>
                ) : (
                  <p className="type-body-sm text-ink-2">{t("score.stagesEmpty")}</p>
                ))}

              {activeTab === "effects" && (
                <HairlineRows
                  layout="stack"
                  rows={[
                    { id: "approval", term: t("score.approvalPolicy"), detail: t("score.approvalPolicyBody") },
                    { id: "custody", term: t("score.custody"), detail: t("fin.zeroCustodyNote") },
                  ]}
                />
              )}

              {activeTab === "trace" && (
                <div className="space-y-3" data-testid="revm-trace-waterfall">
                  {lastSimMeta ? (
                    <>
                      {simStale && (
                        <p className="flex items-center gap-2 type-caption font-medium text-saffron-ink">
                          <StatusGlyph state="caution" size={14} decorative />
                          <span>{t("score.staleResultsNote")}</span>
                        </p>
                      )}
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="type-body-sm font-medium text-ink">{t("score.revmSim")}</span>
                        <span className="type-hash text-ink" data-ui-number="true">
                          {formatInteger(lastSimMeta.gasUsed, locale)} {t("score.gas")}
                        </span>
                      </div>
                      <HairlineRows
                        rows={[
                          {
                            id: "status",
                            term: t("score.statusLabel"),
                            detail: lastSimMeta.passed ? t("score.simPassed") : t("status.failed"),
                          },
                          {
                            id: "mode",
                            term: t("score.mode"),
                            detail: humanizeIdentifier(lastSimMeta.simulationMode),
                          },
                          ...(lastSimMeta.spreadBps !== null
                            ? [
                                {
                                  id: "spread",
                                  term: t("score.exitSpread"),
                                  detail: (
                                    <span data-ui-number="true">
                                      {formatBps(lastSimMeta.spreadBps, locale, { decimals: 0 })}
                                    </span>
                                  ),
                                },
                              ]
                            : []),
                        ]}
                      />
                    </>
                  ) : (
                    <p className="type-body-sm text-ink-2">{t("score.traceEmpty")}</p>
                  )}
                </div>
              )}
            </div>
          </section>

          <ScoreCatalogDrawer
            modulesCount={modules.length}
            filteredModules={filteredModules}
            catalogSearch={catalogSearch}
            catalogKind={catalogKind}
            copiedId={copiedId}
            locale={locale}
            t={t}
            onSearchChange={setCatalogSearch}
            onKindChange={setCatalogKind}
            onInsertModule={handleInsertModule}
            onCopyModule={handleCopyModule}
          />

          <LiveDependencyGraph
            graph={displayGraph}
            engineMode={lspMode}
            activeNodeId={activeGraphNodeId}
            isStale={isGraphStale}
            staleErrorLine={staleErrorLine}
            staleErrorCol={staleErrorCol}
            onSelectNode={handleSelectGraphNode}
            onJumpToError={jumpToDiagnostic}
          />
        </div>
        </div>
      </div>
    </div>
  );
}

const SCORE_DIAG_VIRTUAL_THRESHOLD = 40;
const SCORE_DIAG_ROW_ESTIMATE_PX = 86;
const SCORE_DIAG_VIEWPORT_PX = 352;
const SCORE_CATALOG_VIRTUAL_THRESHOLD = 40;
const SCORE_CATALOG_ROW_ESTIMATE_PX = 76;
const SCORE_CATALOG_VIEWPORT_PX = 288;
const SCORE_LIST_OVERSCAN = 4;

type ScoreLocale = Parameters<typeof formatInteger>[1];

export interface ScoreDiagnosticsListProps {
  readonly diagnostics: readonly HclDiagnosticItem[];
  readonly jumpToLineLabel: string;
  readonly lineLabel: string;
  readonly onJumpToDiagnostic: (line: number, col: number) => void;
}

export const ScoreDiagnosticsList = React.memo(function ScoreDiagnosticsList({
  diagnostics,
  jumpToLineLabel,
  lineLabel,
  onJumpToDiagnostic,
}: ScoreDiagnosticsListProps) {
  const virtualize = diagnostics.length > SCORE_DIAG_VIRTUAL_THRESHOLD;
  const [scrollTop, setScrollTop] = useState(0);

  const handleScroll = useCallback((ev: React.UIEvent<HTMLUListElement>) => {
    setScrollTop(ev.currentTarget.scrollTop);
  }, []);

  const slice = useMemo(() => {
    if (!virtualize) {
      return { start: 0, end: diagnostics.length, topPad: 0, bottomPad: 0 };
    }
    const visibleCount = Math.ceil(SCORE_DIAG_VIEWPORT_PX / SCORE_DIAG_ROW_ESTIMATE_PX) + 1;
    const maxStart = Math.max(0, diagnostics.length - visibleCount);
    const visibleStart = Math.floor(scrollTop / SCORE_DIAG_ROW_ESTIMATE_PX);
    const start = Math.min(maxStart, Math.max(0, visibleStart - SCORE_LIST_OVERSCAN));
    const end = Math.min(diagnostics.length, start + visibleCount + SCORE_LIST_OVERSCAN * 2);
    return {
      start,
      end,
      topPad: start * SCORE_DIAG_ROW_ESTIMATE_PX,
      bottomPad: Math.max(0, (diagnostics.length - end) * SCORE_DIAG_ROW_ESTIMATE_PX),
    };
  }, [diagnostics.length, scrollTop, virtualize]);

  const rendered = virtualize ? diagnostics.slice(slice.start, slice.end) : diagnostics;

  return (
    <ul
      onScroll={virtualize ? handleScroll : undefined}
      className="divide-y divide-rule"
      style={
        virtualize
          ? {
              maxHeight: "22rem",
              overflowY: "auto",
            }
          : undefined
      }
    >
      {virtualize && slice.topPad > 0 && (
        <li
          aria-hidden="true"
          role="presentation"
          data-virtual-spacer="top"
          style={{ height: `${slice.topPad}px`, borderTopWidth: 0 }}
        />
      )}
      {rendered.map((d, offset) => (
        <li
          key={d.id}
          className="py-3 space-y-1"
          aria-setsize={virtualize ? diagnostics.length : undefined}
          aria-posinset={virtualize ? slice.start + offset + 1 : undefined}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className={`inline-flex items-center gap-1.5 type-hash font-medium ${
                d.severity === "error" ? "text-ember-ink" : "text-saffron-ink"
              }`}
            >
              <StatusGlyph
                state={d.severity === "error" ? "failed" : "caution"}
                size={14}
                decorative
              />
              {d.code}
            </span>
            <button
              type="button"
              onClick={() => onJumpToDiagnostic(d.line, d.col)}
              aria-label={`${jumpToLineLabel} ${d.line}:${d.col}`}
              className="score-diag-jump type-hash"
              data-ui-number="true"
            >
              {lineLabel} {d.line}:{d.col}
            </button>
          </div>
          <p className="type-body-sm font-medium text-ink">{d.message}</p>
          <p className="type-caption text-ink-2">{d.help}</p>
        </li>
      ))}
      {virtualize && slice.bottomPad > 0 && (
        <li
          aria-hidden="true"
          role="presentation"
          data-virtual-spacer="bottom"
          style={{ height: `${slice.bottomPad}px`, borderTopWidth: 0 }}
        />
      )}
    </ul>
  );
});

export interface ScoreCatalogDrawerProps {
  readonly modulesCount: number;
  readonly filteredModules: readonly ProtocolModuleEntry[];
  readonly catalogSearch: string;
  readonly catalogKind: "all" | ProtocolModuleEntry["kind"];
  readonly copiedId: string | null;
  readonly locale: ScoreLocale;
  readonly t: (key: MessageKey) => string;
  readonly onSearchChange: (value: string) => void;
  readonly onKindChange: (kind: "all" | ProtocolModuleEntry["kind"]) => void;
  readonly onInsertModule: (mod: ProtocolModuleEntry) => void;
  readonly onCopyModule: (mod: ProtocolModuleEntry) => Promise<void>;
  /** Optional initial open state (defaults to `false`, matching SSR). */
  readonly initialOpen?: boolean;
}

export const ScoreCatalogDrawer = React.memo(function ScoreCatalogDrawer({
  modulesCount,
  filteredModules,
  catalogSearch,
  catalogKind,
  copiedId,
  locale,
  t,
  onSearchChange,
  onKindChange,
  onInsertModule,
  onCopyModule,
  initialOpen = false,
}: ScoreCatalogDrawerProps) {
  const detailsRef = useRef<HTMLDetailsElement | null>(null);
  const listRef = useRef<HTMLUListElement | null>(null);
  const [isOpen, setIsOpen] = useState(initialOpen);
  const [scrollTop, setScrollTop] = useState(0);
  const virtualize = isOpen && filteredModules.length > SCORE_CATALOG_VIRTUAL_THRESHOLD;

  // Sync if the native `<details>` was opened before hydration (zero SSR mismatch)
  useEffect(() => {
    const el = detailsRef.current;
    if (el && el.open) {
      setIsOpen(true);
    }
  }, []);

  const resetListScroll = useCallback(() => {
    setScrollTop(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
  }, []);

  const handleToggle = useCallback((ev: React.SyntheticEvent<HTMLDetailsElement>) => {
    const open = ev.currentTarget.open;
    setIsOpen(open);
    if (!open) resetListScroll();
  }, [resetListScroll]);

  const handleListScroll = useCallback((ev: React.UIEvent<HTMLUListElement>) => {
    setScrollTop(ev.currentTarget.scrollTop);
  }, []);

  const slice = useMemo(() => {
    if (!isOpen) return { start: 0, end: 0, topPad: 0, bottomPad: 0 };
    if (!virtualize) {
      return { start: 0, end: filteredModules.length, topPad: 0, bottomPad: 0 };
    }
    const visibleCount = Math.ceil(SCORE_CATALOG_VIEWPORT_PX / SCORE_CATALOG_ROW_ESTIMATE_PX) + 1;
    const maxStart = Math.max(0, filteredModules.length - visibleCount);
    const visibleStart = Math.floor(scrollTop / SCORE_CATALOG_ROW_ESTIMATE_PX);
    const start = Math.min(maxStart, Math.max(0, visibleStart - SCORE_LIST_OVERSCAN));
    const end = Math.min(filteredModules.length, start + visibleCount + SCORE_LIST_OVERSCAN * 2);
    return {
      start,
      end,
      topPad: start * SCORE_CATALOG_ROW_ESTIMATE_PX,
      bottomPad: Math.max(0, (filteredModules.length - end) * SCORE_CATALOG_ROW_ESTIMATE_PX),
    };
  }, [filteredModules.length, isOpen, scrollTop, virtualize]);

  const renderedModules = isOpen
    ? virtualize
      ? filteredModules.slice(slice.start, slice.end)
      : filteredModules
    : [];

  return (
    <aside aria-label={t("score.catalogTitle")} className="score-catalog">
      <details
        ref={detailsRef}
        open={initialOpen || undefined}
        data-testid="adr025-catalog-drawer"
        className="group"
        onToggle={handleToggle}
      >
        <summary className="score-catalog-summary">
          <span>{t("score.catalogTitle")}</span>
          <span className="flex items-center gap-2 type-caption text-ink-3" data-ui-number="true">
            {formatInteger(filteredModules.length, locale)} / {formatInteger(modulesCount, locale)}
            <svg
              aria-hidden="true"
              width="14"
              height="14"
              viewBox="0 0 16 16"
              className="group-open:rotate-180"
              fill="none"
            >
              <path
                d="m4 6 4 4 4-4"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
        </summary>
        <div className="score-catalog-body">
          <input
            type="search"
            aria-label={t("score.catalogSearch")}
            data-testid="catalog-search-input"
            value={catalogSearch}
            onChange={(ev) => {
              onSearchChange(ev.target.value);
              resetListScroll();
            }}
            placeholder={t("score.catalogSearch")}
            className="score-catalog-search type-caption"
          />

          <div role="group" aria-label={t("score.filterLabel")} className="score-catalog-filters">
            {(["all", "protocol", "archetype", "catalog", "provider"] as const).map((k) => (
              <button
                key={k}
                type="button"
                aria-pressed={catalogKind === k}
                onClick={() => {
                  onKindChange(k);
                  resetListScroll();
                }}
                className="score-tab firn-tab type-caption"
              >
                {t(KIND_LABEL[k])}
              </button>
            ))}
          </div>

          <ul
            ref={listRef}
            tabIndex={0}
            aria-label={t("score.catalogListAria")}
            onScroll={virtualize ? handleListScroll : undefined}
            className="score-catalog-list divide-y divide-rule"
          >
            {virtualize && slice.topPad > 0 && (
              <li
                aria-hidden="true"
                role="presentation"
                data-virtual-spacer="top"
                style={{ height: `${slice.topPad}px`, borderTopWidth: 0 }}
              />
            )}
            {renderedModules.map((mod, offset) => {
              const isProviderV2 = mod.kind === "provider";
              const v2HintId = `score-v2-hint-${mod.id}`;
              return (
                <li
                  key={mod.id}
                  className="score-module"
                  aria-setsize={virtualize ? filteredModules.length : undefined}
                  aria-posinset={virtualize ? slice.start + offset + 1 : undefined}
                >
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="min-w-0 truncate type-body-sm font-medium text-ink" title={mod.id}>
                      {mod.id}
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      {isProviderV2 && (
                        <span
                          data-testid={`module-v2-badge-${mod.id}`}
                          className="rounded bg-saffron-wash px-2 py-0.5 type-caption font-medium text-saffron-ink"
                        >
                          {t("score.schemaV2Badge")}
                        </span>
                      )}
                      <span className="type-caption text-ink-3">{t(KIND_LABEL[mod.kind])}</span>
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="min-w-0 truncate type-caption text-ink-3"
                      title={[
                        `sha256:${mod.sha256}`,
                        ...mod.protocols.map((p) => humanizeIdentifier(p)),
                      ].join(" · ")}
                    >
                      <span className="type-hash">sha256:{mod.sha256.slice(0, 8)}…</span>
                      {mod.protocols.length > 0 && (
                        <span className="text-ink-2">
                          {" · "}
                          {mod.protocols
                            .slice(0, 2)
                            .map((p) => humanizeIdentifier(p))
                            .join(", ")}
                          {mod.protocols.length > 2 ? ` +${mod.protocols.length - 2}` : ""}
                        </span>
                      )}
                    </span>
                    <span className="flex shrink-0 items-center gap-0.5">
                      <button
                        type="button"
                        data-testid={`insert-module-${mod.id}`}
                        disabled={isProviderV2}
                        aria-describedby={isProviderV2 ? v2HintId : undefined}
                        title={isProviderV2 ? t("score.v2InsertDisabledHint") : undefined}
                        onClick={() => onInsertModule(mod)}
                        className="firn-ghost-btn score-inline-action type-caption text-ink disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {t("score.insertModule")}
                      </button>
                      <button
                        type="button"
                        onClick={() => onCopyModule(mod)}
                        className="firn-ghost-btn score-inline-action type-caption"
                      >
                        {copiedId === mod.id ? t("fin.copied") : t("score.copySnippet")}
                      </button>
                    </span>
                  </div>
                  {isProviderV2 && (
                    <p id={v2HintId} className="type-caption text-ink-2">
                      {t("score.v2InsertDisabledHint")}
                    </p>
                  )}
                </li>
              );
            })}
            {virtualize && slice.bottomPad > 0 && (
              <li
                aria-hidden="true"
                role="presentation"
                data-virtual-spacer="bottom"
                style={{ height: `${slice.bottomPad}px`, borderTopWidth: 0 }}
              />
            )}
          </ul>
        </div>
      </details>
    </aside>
  );
});
