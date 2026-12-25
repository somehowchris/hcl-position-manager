import assert from "node:assert/strict";
import test from "node:test";
import type { ApiResult, LatestReviewPayload, PortfolioData } from "./types";
import {
  fetchPortfolioCached,
  getCachedLatestReviewEntry,
  getCachedPortfolio,
  hydrateLatestReviewCache,
  hydratePortfolioCache,
  invalidateLatestReviewCache,
  invalidatePortfolioCache,
  resetWorkbenchCache,
  subscribePortfolioInvalidation,
  subscribeReviewInvalidation,
} from "./workbenchCache";

const SAMPLE_PORTFOLIO: PortfolioData = {
  owner: "0x0000000000000000000000000000000000000001",
  baseCurrency: "USDC",
  completeness: "complete",
  blockRefs: [],
  valuation: { markBase: "100.00", exitBase: "99.50", gapBps: 50, unvaluedCount: 0 },
  strataTree: [],
  fleetRows: [],
};

const SAMPLE_REVIEW: LatestReviewPayload = {
  status: "ready",
  passed: true,
  signable: true,
  serverUnixSecs: 1_795_876_200,
  review: null,
  railDag: null,
};

function withBrowserWindow(fn: () => void | Promise<void>): Promise<void> {
  const prev = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = {};
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      resetWorkbenchCache();
      if (prev === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = prev;
      }
    });
}

test("workbenchCache never caches on SSR (typeof window === undefined)", () => {
  resetWorkbenchCache();
  hydratePortfolioCache({ ok: true, source: "live", data: SAMPLE_PORTFOLIO });
  assert.equal(getCachedPortfolio(), null);
});

test("workbenchCache caches live snapshots only, notifies subscribers, and rejects stale in-flight writes", async () => {
  await withBrowserWindow(async () => {
    resetWorkbenchCache();

    // Demo & offline error results are never cached
    hydratePortfolioCache({ ok: true, source: "demo", data: SAMPLE_PORTFOLIO });
    assert.equal(getCachedPortfolio(), null);
    hydratePortfolioCache({
      ok: false,
      offline: true,
      status: 503,
      code: "HPM-API-OFFLINE",
      title: "Offline",
      detail: "Offline",
    });
    assert.equal(getCachedPortfolio(), null);

    // Live snapshot caches & invalidates cleanly
    const livePortfolio: ApiResult<PortfolioData> = {
      ok: true,
      source: "live",
      data: SAMPLE_PORTFOLIO,
    };
    hydratePortfolioCache(livePortfolio);
    assert.equal(getCachedPortfolio(), livePortfolio);

    let portfolioInvalidations = 0;
    const unsubPortfolio = subscribePortfolioInvalidation(() => {
      portfolioInvalidations += 1;
    });
    invalidatePortfolioCache();
    assert.equal(getCachedPortfolio(), null);
    assert.equal(portfolioInvalidations, 1);
    unsubPortfolio();

    // In-flight fetch started before invalidation must NEVER poison the cache
    let resolveFetch!: (res: ApiResult<PortfolioData>) => void;
    const inflight = fetchPortfolioCached(
      () =>
        new Promise<ApiResult<PortfolioData>>((resolve) => {
          resolveFetch = resolve;
        }),
    );
    invalidatePortfolioCache();
    resolveFetch(livePortfolio);
    await inflight;
    assert.equal(getCachedPortfolio(), null);

    // Review clock anchor is preserved when an unclocked hydration matches the same snapshot
    const liveReview: ApiResult<LatestReviewPayload> = {
      ok: true,
      source: "live",
      data: SAMPLE_REVIEW,
    };
    const anchor = { start: { wall: 1000, monotonic: 10 }, serverMs: 1_795_876_200_000, key: null };
    hydrateLatestReviewCache(liveReview, anchor);
    hydrateLatestReviewCache(liveReview, null);
    assert.deepEqual(getCachedLatestReviewEntry()?.clockAnchor, anchor);

    let reviewInvalidations = 0;
    const unsubReview = subscribeReviewInvalidation(() => {
      reviewInvalidations += 1;
    });
    invalidateLatestReviewCache();
    assert.equal(getCachedLatestReviewEntry(), null);
    assert.equal(reviewInvalidations, 1);
    unsubReview();
  });
});
