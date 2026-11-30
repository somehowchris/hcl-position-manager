import review from "../../../fixtures/ui/01-review-desk-dual-valuation.json";
import rail from "../../../fixtures/ui/02-rail-map-multiwave-fc07.json";
import portfolio from "../../../fixtures/ui/03-strata-4layer-nested.json";
import history from "../../../fixtures/ui/05-historical-analytics-reconcile.json";
import {
  normalizeAnalyzeResponse,
  normalizeLatestReviewResponse,
  normalizePortfolioResponse,
  type HistoryResponse,
} from "@/lib/api/adapters";
import type { ApiResult, LatestReviewPayload, PortfolioData } from "@/lib/api/types";
import { historyDateUnix, type HistoryQuery } from "../src/lib/api/client";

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
