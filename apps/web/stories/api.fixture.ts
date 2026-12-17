import review from "../../../fixtures/ui/01-review-desk-dual-valuation.json";
import rail from "../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
import portfolio from "../../../fixtures/ui/03-strata-4layer-nested.json";
import history from "../../../fixtures/ui/05-historical-analytics-reconcile.json";
import score from "../../../fixtures/ui/07-score-editor-catalog.json";
import {
  normalizeAnalyzeResponse,
  normalizeLatestReviewResponse,
  normalizePortfolioResponse,
  type HistoryResponse,
} from "@/lib/api/adapters";
import type { ApiResult, LatestReviewPayload, PortfolioData, ProtocolModuleEntry } from "@/lib/api/types";
import {
  historyDateUnix,
  type CompileApiResult,
  type HistoryQuery,
  type PlanApiResult,
  type SimulateApiResult,
  type VerifiedUnsignedExecution,
} from "../src/lib/api/client";

export { historyDateUnix };

export const portfolioResult: ApiResult<PortfolioData> = {
  ok: true,
  source: "demo",
  data: normalizePortfolioResponse(portfolio),
};

export const railResult: ApiResult<LatestReviewPayload> = {
  ok: true,
  source: "demo",
  data: normalizeLatestReviewResponse({
    schema_version: "1.0.0",
    status: "ready",
    passed: true,
    signable: true,
    server_unix_secs: review.frozen_unix_secs,
    plan: rail.parallel_pre_async,
    simulation: review.tier_1_clean,
    recorded_at_unix_ms: review.frozen_unix_secs * 1000,
  }),
};

export const historyAddress = history.analysis.address;
export const historyRange = {
  fromDate: new Date(history.analysis.export.from_unix_secs * 1000).toISOString().slice(0, 10),
  toDate: new Date(history.analysis.export.to_unix_secs * 1000).toISOString().slice(0, 10),
};

export async function fetchPortfolioPositions(): Promise<ApiResult<PortfolioData>> {
  return portfolioResult;
}

export async function fetchLatestReview(): Promise<ApiResult<LatestReviewPayload>> {
  return railResult;
}

export async function requestUnsignedExecution(): Promise<ApiResult<VerifiedUnsignedExecution>> {
  return {
    ok: false,
    offline: false,
    status: 403,
    code: "STORY_FIXTURE_EXPORT_DISABLED",
    title: "Fixture export disabled",
    detail: "Storybook replays a preview without a live simulation certificate.",
  };
}

export const scoreResult: ApiResult<readonly ProtocolModuleEntry[]> = {
  ok: true,
  source: "demo",
  data: score.catalog.modules.map((entry) => ({
    id: entry.id,
    path: entry.path,
    version: entry.version,
    kind:
      entry.kind === "archetype" || entry.kind === "catalog" || entry.kind === "provider"
        ? entry.kind
        : "protocol",
    sha256: entry.sha256,
    dependsOn: entry.depends_on,
    protocols: entry.protocols,
    importSnippet: entry.import_snippet,
  })),
};

export async function fetchProtocolCatalog(): Promise<ApiResult<readonly ProtocolModuleEntry[]>> {
  return scoreResult;
}

export async function compileHclSource(): Promise<ApiResult<CompileApiResult>> {
  const compiled = score.valid_compile;
  return {
    ok: true,
    source: "demo",
    data: {
      ok: compiled.success,
      diagnostics: [],
      programId: compiled.program_id,
      positionsCount: compiled.positions.length,
      actionsCount: compiled.actions.length,
      contractCallsCount: compiled.contract_calls.length,
      summary: "Example compile",
    },
  };
}

export async function planHclSource(): Promise<ApiResult<PlanApiResult>> {
  const planned = rail.parallel_pre_async;
  return {
    ok: true,
    source: "demo",
    data: {
      planId: planned.plan_id,
      waves: planned.wave_count,
      bundles: planned.dag.atomic_bundles.length,
      summary: "Example plan",
    },
  };
}

export async function simulateHclSource(
  _hcl?: string,
  _chain?: "base" | "mainnet",
  _signal?: AbortSignal,
  planId?: string | null,
): Promise<ApiResult<SimulateApiResult>> {
  const simulation = review.tier_1_clean;
  return {
    ok: true,
    source: "demo",
    data: {
      passed: simulation.report.success,
      blocksApproval: false,
      planId: planId ?? simulation.plan_id,
      executionId: simulation.execution_id,
      approvalDigest: simulation.approval_digest,
      gasUsed: simulation.report.gas_breakdown.tx_gas_used,
      spreadBps: simulation.dual_valuation.inefficiency_gap_bps,
      simulationMode: simulation.simulation_mode,
      summary: "Example simulation",
    },
  };
}

export async function analyzeWalletHistory(query: HistoryQuery): Promise<ApiResult<HistoryResponse>> {
  if (
    query.address.toLowerCase() === historyAddress.toLowerCase() &&
    query.chain === "Base" &&
    query.costBasisMethod === "fifo" &&
    query.fromDate === historyRange.fromDate &&
    query.toDate === historyRange.toDate
  ) {
    const data = normalizeAnalyzeResponse({
      ...history.analysis,
      export: {
        ...history.analysis.export,
        from_unix_secs: historyDateUnix(query.fromDate, "start"),
        to_unix_secs: historyDateUnix(query.toDate, "end"),
      },
    });
    if (data) return { ok: true, source: "demo", data };
  }
  return {
    ok: false,
    offline: false,
    status: 404,
    code: "STORY_FIXTURE_MISSING",
    title: "No example for this query",
    detail: "Use the example Base wallet, FIFO, and the original dates to replay the history fixture.",
  };
}
