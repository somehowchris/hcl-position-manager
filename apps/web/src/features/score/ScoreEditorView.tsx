"use client";

/**
 * Route 6 (`/score`): Strategy Score — CodeMirror 6 HCL Editor & Live Protocol Catalog
 * (ADR-026 / SPEC-10 §6.5).
 *
 * - Strictly live protocol catalog from `GET /api/hpm/v1/protocols` (SSR-first, honest 503 offline state).
 * - Builds the starter strategy from loaded SHA-256 module hashes (zero hardcoded digests or
 *   wallet addresses: `owner` is left for the operator to fill in).
 * - Open editorial layout: catalog and editor sit on paper; the inspector is the only elevated card.
 * - Line-wrapping Geist Mono CodeMirror 6 editor with inline `miette` highlights.
 * - `/score?step=<id>` deep links (from the Review Desk HazardSlab) highlight the referenced
 *   line. When the step belongs to the reviewed plan rather than the starter template, a quiet
 *   informational banner asks the operator to paste or load their strategy; the step resolves
 *   (and highlights) as soon as that source contains it.
 * - Live Compile -> Plan DAG -> Simulate REVM; simulation unlocks "Open in Review Desk".
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { DemoModeBanner, OfflineStateCard } from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  HairlineRows,
  PageHeader,
  type HairlineRow,
} from "@/components/glacier/Surfaces";
import { HclCodeMirror } from "@/features/score/HclCodeMirror";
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

export interface ScoreEditorViewProps {
  readonly initialResult: ApiResult<readonly ProtocolModuleEntry[]>;
}

const KIND_ORDER: Record<ProtocolModuleEntry["kind"], number> = {
  archetype: 0,
  protocol: 1,
  catalog: 2,
};

const KIND_LABEL: Record<"all" | ProtocolModuleEntry["kind"], MessageKey> = {
  all: "score.kind.all",
  protocol: "score.kind.protocol",
  archetype: "score.kind.archetype",
  catalog: "score.kind.catalog",
};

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
  const lines = source.split("\n");
  const id = stepId.trim();
  if (!id) return null;
  const isCode = (line: string) => !line.trimStart().startsWith("#") && !line.trimStart().startsWith("//");
  const stripped = id.replace(/^(?:hazard_|alert_|step_|call_|action_|use_)/i, "");
  const candidates = Array.from(new Set([id, stripped])).filter((c) => c.length >= 3 && !/^n-\d+$/.test(c));

  // 1. A block declared with that name: `use "x" {`, `action "x"`, `position "x"`, `module "x"`.
  for (const c of candidates) {
    const decl = new RegExp(`^\\s*[a-z_]+\\s+"${escapeRegExp(c)}"`, "i");
    const idx = lines.findIndex((l) => decl.test(l));
    if (idx >= 0) return idx + 1;
  }
  // 2. Any reference to it (`"x"` literal or `.x` traversal).
  for (const c of candidates) {
    const ref = new RegExp(`"${escapeRegExp(c)}"|\\.${escapeRegExp(c)}\\b`);
    const idx = lines.findIndex((l) => isCode(l) && ref.test(l));
    if (idx >= 0) return idx + 1;
  }
  // 3. Alert-kind heuristics: point at the call that produced the anomaly.
  const lower = id.toLowerCase();
  const heuristics: readonly (readonly [RegExp, RegExp])[] = [
    [/approv|allowance/, /\bapprove\b|allowance/i],
    [/codehash|untrusted_code|delegatecall/, /delegatecall|codehash/i],
    [/drain|net_value|slippage|min_out/, /min_out|min_balance|slippage/i],
    [/bridge/, /\bbridge\b|across/i],
  ];
  for (const [kindRe, lineRe] of heuristics) {
    if (!kindRe.test(lower)) continue;
    const idx = lines.findIndex((l) => isCode(l) && lineRe.test(l));
    if (idx >= 0) return idx + 1;
  }
  return null;
}

type StatusBanner =
  | { readonly kind: "ready"; readonly modules: number }
  | { readonly kind: "modified" }
  | { readonly kind: "offline" }
  | { readonly kind: "error"; readonly title: string; readonly detail: string }
  | {
      readonly kind: "compile";
      readonly ok: boolean;
      readonly diagnostics: number;
      readonly programId: string;
    }
  | { readonly kind: "plan"; readonly waves: number; readonly bundles: number }
  | { readonly kind: "sim"; readonly passed: boolean; readonly gas: number }
  | { readonly kind: "inserted"; readonly id: string; readonly path: string };

type CompileState = "uncompiled" | "clean" | "diagnostics" | "stale";

export function ScoreEditorView({ initialResult }: ScoreEditorViewProps) {
  const { locale, t } = usePreferences();
  const [catalogResult, setCatalogResult] =
    useState<ApiResult<readonly ProtocolModuleEntry[]>>(initialResult);

  const initialModules = useMemo(
    () => (initialResult.ok ? sortCanonically(initialResult.data) : []),
    [initialResult],
  );

  const [hclSource, setHclSource] = useState(() => buildStarterHcl(initialModules));
  const [compileState, setCompileState] = useState<CompileState>("uncompiled");
  const [planStale, setPlanStale] = useState(false);
  const [simStale, setSimStale] = useState(false);
  const [diagnostics, setDiagnostics] = useState<readonly HclDiagnosticItem[]>([]);
  const [catalogSearch, setCatalogSearch] = useState("");
  const [catalogKind, setCatalogKind] = useState<"all" | "protocol" | "archetype" | "catalog">(
    "all",
  );
  const [activeTab, setActiveTab] = useState<"diagnostics" | "stages" | "effects" | "trace">(
    "diagnostics",
  );
  const [statusBanner, setStatusBanner] = useState<StatusBanner>(
    initialResult.ok ? { kind: "ready", modules: initialModules.length } : { kind: "offline" },
  );
  const [lastCompileMeta, setLastCompileMeta] = useState<{
    programId: string;
    positions: number;
    actions: number;
    calls: number;
  } | null>(null);
  const [lastPlanMeta, setLastPlanMeta] = useState<{
    planId: string;
    waves: number;
    bundles: number;
  } | null>(null);
  const [lastSimMeta, setLastSimMeta] = useState<{
    passed: boolean;
    gasUsed: number;
    spreadBps: number | null;
    approvalDigest: string;
    simulationMode: string;
  } | null>(null);
  const [busyAction, setBusyAction] = useState<"compile" | "plan" | "simulate" | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ readonly id: string; readonly line: number | null } | null>(
    null,
  );
  /** Monotonic source revision + AbortController so in-flight responses for older HCL NEVER overwrite "Modified" (Astra hold #6). */
  const sourceRevisionRef = useRef(0);
  const activeRequestRef = useRef<AbortController | null>(null);

  useEffect(
    () => () => {
      activeRequestRef.current?.abort();
    },
    [],
  );

  // Immediately invalidate in-flight compile/plan/sim requests and mark prior results stale on ANY source edit.
  const handleSourceChange = useCallback(
    (next: string) => {
      sourceRevisionRef.current += 1;
      activeRequestRef.current?.abort();
      activeRequestRef.current = null;
      setBusyAction(null);
      setHclSource(next);
      setCompileState((prev) => (prev === "uncompiled" ? "uncompiled" : "stale"));
      if (lastPlanMeta) setPlanStale(true);
      if (lastSimMeta) setSimStale(true);
      setStatusBanner({ kind: "modified" });
    },
    [lastPlanMeta, lastSimMeta],
  );

  // `/score?step=<id>` deep link (read client-side to avoid a Suspense/CSR bailout).
  useEffect(() => {
    const stepId = new URLSearchParams(window.location.search).get("step");
    if (!stepId) return;
    setFocus({ id: stepId, line: findFocusLine(hclSource, stepId) });
    // Resolve against the source present on arrival; the effect below handles pasted sources.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // An unresolved step resolves once the operator pastes / loads the reviewed strategy. A resolved
  // marker never moves on later edits.
  useEffect(() => {
    if (!focus || focus.line !== null) return;
    const line = findFocusLine(hclSource, focus.id);
    if (line !== null) setFocus({ id: focus.id, line });
  }, [hclSource, focus]);

  const refreshCatalog = useCallback(async () => {
    const fresh = await fetchProtocolCatalog();
    setCatalogResult(fresh);
    if (fresh.ok) {
      const sorted = sortCanonically(fresh.data);
      setHclSource((prev) => (prev.includes("sha256:") ? prev : buildStarterHcl(sorted)));
      setStatusBanner({ kind: "ready", modules: sorted.length });
    }
  }, []);

  // Only refresh client-side if SSR failed or was mocked (preserves CLS = 0.0000!)
  useEffect(() => {
    if (initialResult.ok && initialResult.source === "live") return undefined;
    let mounted = true;
    void fetchProtocolCatalog().then((fresh) => {
      if (!mounted) return;
      setCatalogResult(fresh);
      if (fresh.ok) {
        const sorted = sortCanonically(fresh.data);
        setHclSource((prev) => (prev.includes("sha256:") ? prev : buildStarterHcl(sorted)));
        setStatusBanner({ kind: "ready", modules: sorted.length });
      }
    });
    return () => {
      mounted = false;
    };
  }, [initialResult]);

  const modules = useMemo(
    () => (catalogResult.ok ? sortCanonically(catalogResult.data) : []),
    [catalogResult],
  );
  const isDemo = catalogResult.ok && catalogResult.source === "demo";

  const totalProtocols = useMemo(() => {
    const unique = new Set<string>();
    for (const m of modules) {
      for (const p of m.protocols) unique.add(p);
    }
    return unique.size;
  }, [modules]);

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
    const res = await compileHclSource(hclSource, controller.signal);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setDiagnostics(res.data.diagnostics);
      setCompileState(res.data.ok && res.data.diagnostics.length === 0 ? "clean" : "diagnostics");
      setLastCompileMeta({
        programId: res.data.programId,
        positions: res.data.positionsCount,
        actions: res.data.actionsCount,
        calls: res.data.contractCallsCount,
      });
      setStatusBanner({
        kind: "compile",
        ok: res.data.ok,
        diagnostics: res.data.diagnostics.length,
        programId: res.data.programId,
      });
      setActiveTab("diagnostics");
    }
    setBusyAction(null);
  }, [hclSource]);

  const handlePlan = useCallback(async () => {
    const reqRevision = sourceRevisionRef.current;
    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;
    setBusyAction("plan");
    const res = await planHclSource(hclSource, controller.signal);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setPlanStale(false);
      setLastPlanMeta({
        planId: res.data.planId,
        waves: res.data.waves,
        bundles: res.data.bundles,
      });
      setStatusBanner({ kind: "plan", waves: res.data.waves, bundles: res.data.bundles });
      setActiveTab("stages");
    }
    setBusyAction(null);
  }, [hclSource]);

  const handleSimulate = useCallback(async () => {
    const reqRevision = sourceRevisionRef.current;
    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;
    setBusyAction("simulate");
    const res = await simulateHclSource(hclSource, "base", controller.signal);
    if (reqRevision !== sourceRevisionRef.current || controller.signal.aborted) return;
    if (!res.ok) {
      setStatusBanner({ kind: "error", title: res.title, detail: res.detail });
    } else {
      setSimStale(false);
      setLastSimMeta({
        passed: res.data.passed,
        gasUsed: res.data.gasUsed,
        spreadBps: res.data.spreadBps,
        approvalDigest: res.data.approvalDigest,
        simulationMode: res.data.simulationMode,
      });
      setStatusBanner({ kind: "sim", passed: res.data.passed, gas: res.data.gasUsed });
      setActiveTab("trace");
    }
    setBusyAction(null);
  }, [hclSource]);

  const handleInsertModule = useCallback(
    (mod: ProtocolModuleEntry) => {
      sourceRevisionRef.current += 1;
      activeRequestRef.current?.abort();
      activeRequestRef.current = null;
      setBusyAction(null);
      const snippet = formatModuleImportSnippet(mod);
      setHclSource((prev) => `${snippet}\n\n${prev}`);
      setCompileState((prev) => (prev === "uncompiled" ? "uncompiled" : "stale"));
      if (lastPlanMeta) setPlanStale(true);
      if (lastSimMeta) setSimStale(true);
      setStatusBanner({ kind: "inserted", id: mod.id, path: mod.path });
    },
    [lastPlanMeta, lastSimMeta],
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
      <div key="score-offline" className="space-y-6">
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
    switch (statusBanner.kind) {
      case "ready":
        return `${t("score.statusReady")} · ${formatInteger(statusBanner.modules, locale)} ${t("score.statusModulesLoaded")} · ${t("score.statusNotCompiled")}`;
      case "modified":
        return t("score.statusModified");
      case "offline":
        return t("score.statusOffline");
      case "error":
        return `${statusBanner.title}: ${statusBanner.detail}`;
      case "compile":
        return `${statusBanner.ok ? t("score.compilePassed") : t("score.compileDiagnostics")} (${formatInteger(statusBanner.diagnostics, locale)} ${t("score.diagnosticsCount")}) · ${statusBanner.programId.slice(0, 14)}…`;
      case "plan":
        return `${t("score.planDone")}: ${formatInteger(statusBanner.waves, locale)} ${t("score.waves")} · ${formatInteger(statusBanner.bundles, locale)} ${t("score.bundles")}.`;
      case "sim":
        return statusBanner.passed
          ? `${t("score.simPassed")} (${formatInteger(statusBanner.gas, locale)} ${t("score.gas")}).`
          : t("score.simBlocked");
      case "inserted":
        return `${t("score.inserted")} "${statusBanner.id}" (${statusBanner.path}) — ${t("score.statusModified")}`;
    }
  })();

  const bannerGlyph =
    statusBanner.kind === "ready"
      ? "queued"
      : statusBanner.kind === "modified" || statusBanner.kind === "inserted"
        ? "caution"
        : diagnostics.some((d) => d.severity === "error")
          ? "failed"
          : diagnostics.length > 0 || statusBanner.kind === "error" || statusBanner.kind === "offline"
            ? "caution"
            : "succeeded";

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
    <div key="score-live" className="space-y-5">
      {isDemo && <DemoModeBanner />}

      <PageHeader
        title={t("score.titleLead")}
        subtitle={t("score.titleContext")}
        rightSlot={
          <div className="flex flex-wrap items-center gap-2" data-ui-actions="score-actions">
            <button
              type="button"
              data-testid="score-compile-btn"
              disabled={busyAction !== null}
              onClick={handleCompile}
              className="firn-ghost-btn type-body-sm min-h-10"
            >
              {busyAction === "compile" ? t("score.compiling") : t("score.compile")}
            </button>
            <button
              type="button"
              data-testid="score-plan-btn"
              disabled={busyAction !== null}
              onClick={handlePlan}
              className="firn-ghost-btn type-body-sm min-h-10"
            >
              {busyAction === "plan" ? t("score.planning") : t("score.plan")}
            </button>
            <button
              type="button"
              data-testid="score-simulate-btn"
              data-variant="primary"
              disabled={busyAction !== null}
              onClick={handleSimulate}
              className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-10"
            >
              {busyAction === "simulate" ? t("score.simulating") : t("score.simulate")}
            </button>
          </div>
        }
      />

      {/* Honest neutral status row (never a warning triangle when there are 0 diagnostics) */}
      <div
        data-testid="score-status-banner"
        className="flex flex-wrap items-center justify-between gap-3 border-y border-rule py-2.5"
      >
        <div role="status" className="flex items-center gap-2.5 min-w-0">
          <StatusGlyph state={bannerGlyph} size={16} decorative />
          <span className="type-body-sm text-ink min-w-0 truncate">{bannerText}</span>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {lastSimMeta && (
            <Link
              href="/"
              data-testid="score-open-review-link"
              className="type-caption font-medium text-glacier hover:underline underline-offset-4"
            >
              {t("score.openReviewDesk")} →
            </Link>
          )}
          <span className="type-caption text-ink-3" data-ui-number="true">
            {formatInteger(modules.length, locale)} {t("score.modulesCount")} ·{" "}
            {formatInteger(totalProtocols, locale)} {t("score.protocolsCount")}
          </span>
        </div>
      </div>

      {/* Review Desk deep link: saffron notice when the step is highlighted; a quiet informational
          banner when the step lives in the reviewed plan's strategy, not in this source yet. */}
      {focus && (
        <div
          role="status"
          data-testid="score-focus-notice"
          data-focus-state={focus.line !== null ? "found" : "reviewing"}
          className={`flex flex-wrap items-start justify-between gap-3 border-b pb-2.5 ${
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
            onClick={() => setFocus(null)}
            className="firn-ghost-btn type-caption min-h-8 shrink-0"
          >
            {t("score.focusDismiss")}
          </button>
        </div>
      )}

      {/* Catalog (3) + editor (5) on open paper; inspector (4) is the single elevated card */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        <aside aria-label={t("score.catalogTitle")} className="xl:col-span-3 min-w-0">
          <EditorialSheet data-testid="adr025-catalog-drawer" className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="type-body-medium text-ink">{t("score.catalogTitle")}</h2>
              <span className="type-caption text-ink-3" data-ui-number="true">
                {filteredModules.length} / {modules.length}
              </span>
            </div>

            <input
              type="search"
              aria-label={t("score.catalogSearch")}
              data-testid="catalog-search-input"
              value={catalogSearch}
              onChange={(ev) => setCatalogSearch(ev.target.value)}
              placeholder={t("score.catalogSearch")}
              className="w-full rounded-lg border border-line-control bg-sheet px-3 py-1.5 type-caption text-ink placeholder:text-ink-3 min-h-9"
            />

            {/* One-line underline filter tabs (never wrap) */}
            <div
              role="group"
              aria-label={t("score.filterLabel")}
              className="flex flex-nowrap items-center gap-3 overflow-x-auto border-b border-rule whitespace-nowrap"
            >
              {(["all", "protocol", "archetype", "catalog"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={catalogKind === k}
                  onClick={() => setCatalogKind(k)}
                  className="firn-tab type-caption shrink-0 whitespace-nowrap"
                >
                  {t(KIND_LABEL[k])}
                </button>
              ))}
            </div>

            <ul
              tabIndex={0}
              aria-label={t("score.catalogListAria")}
              style={{ contain: "layout paint" }}
              className="h-112 overflow-y-auto divide-y divide-rule pe-1"
            >
              {filteredModules.map((mod) => (
                <li key={mod.id} className="py-1 space-y-0.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="min-w-0 truncate type-body-sm font-medium text-ink" title={mod.id}>
                      {mod.id}
                    </span>
                    <span className="shrink-0 type-caption text-ink-3">{t(KIND_LABEL[mod.kind])}</span>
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
                          {mod.protocols.slice(0, 2).map((p) => humanizeIdentifier(p)).join(", ")}
                          {mod.protocols.length > 2 ? ` +${mod.protocols.length - 2}` : ""}
                        </span>
                      )}
                    </span>
                    <span className="flex shrink-0 items-center gap-0.5">
                      <button
                        type="button"
                        data-testid={`insert-module-${mod.id}`}
                        onClick={() => handleInsertModule(mod)}
                        className="firn-ghost-btn type-caption px-2 py-1 min-h-8 text-ink"
                      >
                        {t("score.insertModule")}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleCopyModule(mod)}
                        className="firn-ghost-btn type-caption px-2 py-1 min-h-8"
                      >
                        {copiedId === mod.id ? t("fin.copied") : t("score.copySnippet")}
                      </button>
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          </EditorialSheet>
        </aside>

        {/* Editor gets the room (9 of 12 columns); inspector sits beneath it */}
        <div className="xl:col-span-9 min-w-0 space-y-8">
        <section aria-label={t("score.editorFile")} className="min-w-0 space-y-2 border-t border-rule pt-6">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="type-body-medium text-ink">{t("score.editorFile")}</h2>
            <span className="type-hash text-ink-3">strategy.hcl</span>
          </div>
          <HclCodeMirror
            value={hclSource}
            diagnostics={diagnostics}
            onChange={handleSourceChange}
            focusLine={focus?.line ?? null}
            contentAriaLabel={t("score.editorAria")}
            regionAriaLabel={t("score.editorRegion")}
          />
        </section>

        {/* The ONE elevated card on this view: inspector tabs */}
        <section aria-label={t("score.inspectorAria")} className="min-w-0">
          <EditorialSheet elevated className="p-4 sm:p-5 space-y-4">
            <div
              role="tablist"
              aria-label={t("score.inspectorAria")}
              className="flex flex-nowrap items-center gap-4 overflow-x-auto border-b border-rule whitespace-nowrap"
            >
              {(
                [
                  { id: "diagnostics", label: t("score.tabDiagnostics") },
                  { id: "stages", label: t("score.tabStages") },
                  { id: "effects", label: t("score.tabEffects") },
                  { id: "trace", label: t("score.tabTrace") },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className="firn-tab type-caption shrink-0"
                >
                  {tab.label}
                </button>
              ))}
            </div>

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
                ) : diagnostics.length === 0 ? (
                  <p className="flex items-center gap-2 type-body-sm font-medium text-ink">
                    <StatusGlyph state="succeeded" size={16} decorative />
                    <span>{t("score.noErrors")}</span>
                  </p>
                ) : (
                  <ul className="divide-y divide-rule">
                    {diagnostics.map((d) => (
                      <li key={d.id} className="py-3 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`inline-flex items-center gap-1.5 type-hash font-medium ${
                              d.severity === "error" ? "text-ember-ink" : "text-saffron-ink"
                            }`}
                          >
                            <StatusGlyph state={d.severity === "error" ? "failed" : "caution"} size={14} decorative />
                            {d.code}
                          </span>
                          <span className="type-hash text-ink-2" data-ui-number="true">
                            {t("score.lineLabel")} {d.line}:{d.col}
                          </span>
                        </div>
                        <p className="type-body-sm font-medium text-ink">{d.message}</p>
                        <p className="type-caption text-ink-2">{d.help}</p>
                      </li>
                    ))}
                  </ul>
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
                          detail: lastSimMeta.passed ? t("status.finalSealed") : t("status.failed"),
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
                    <Link href="/" className="firn-pill-cta w-full px-4 py-2.5 type-body-sm min-h-10">
                      {t("score.openReviewDesk")}
                    </Link>
                  </>
                ) : (
                  <p className="type-body-sm text-ink-2">{t("score.traceEmpty")}</p>
                )}
              </div>
            )}
          </EditorialSheet>
        </section>
        </div>
      </div>
    </div>
  );
}
