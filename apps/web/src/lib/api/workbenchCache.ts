"use client";

/**
 * Tab-Scoped, SSE-Invalidated Client Workbench Cache.
 *
 * Eliminates redundant `/v1/positions` (5,000-position payloads), `/v1/review/latest`,
 * and `/v1/protocols` refetches and multi-MB RSC Flight re-serializations on client-side
 * `<Link>` tab switches (`/fleet` <-> `/positions`, `/` <-> `/rails`, `/score`).
 *
 * Safety & freshness invariants:
 * - Strictly browser-only (`typeof window !== "undefined"`): NEVER holds state on SSR.
 * - Caches ONLY live responses (`result.ok && result.source === "live"`), never demo/errors.
 * - Immediately evicts all cached slots and bypasses warm-cache skipping whenever SSE
 *   disconnects (`onWorkbenchDisconnect`), and recovers cleanly once SSE reconnects
 *   (`onWorkbenchReconnect`).
 * - Protects against stale Next.js Back/Forward router cache SSR props via `reconcileInitial*`:
 *   once a slot has been seeded or invalidated in this browser tab, a restored SSR `initialResult`
 *   NEVER overwrites a newer cached snapshot and NEVER resurrects a pre-invalidation snapshot.
 * - Tracks monotonic per-slot generations so an in-flight response started before an
 *   invalidation can NEVER overwrite fresher state.
 * - Preserves `ReviewDeskView`'s fail-closed client clock anchor (`ClockSample` + monotonic
 *   `serverMs`) separately from SSR hydration so certificate expiry is NEVER delayed by
 *   SSR transit time.
 */

import {
  hasWorkbenchSseDisconnected,
  onWorkbenchDisconnect,
  onWorkbenchEvent,
  onWorkbenchReconnect,
  type WorkbenchSseTopic,
} from "@/lib/api/sse-store";
import type {
  ApiResult,
  InitialPortfolio,
  LatestReviewPayload,
  PortfolioData,
  ProtocolModuleEntry,
} from "@/lib/api/types";
import type { ClockSample } from "@/lib/domain/certificate";

export type LiveApiResult<T> = Extract<ApiResult<T>, { readonly ok: true }> & {
  readonly source: "live";
};

export interface ReviewClockAnchor {
  readonly start: ClockSample;
  readonly serverMs: number;
  readonly key: string | null;
}

export interface CachedReviewEntry {
  readonly result: LiveApiResult<LatestReviewPayload>;
  readonly clockAnchor: ReviewClockAnchor | null;
}

export interface ReconciledInitialState<T> {
  readonly result: ApiResult<T> | null;
  readonly shouldFetch: boolean;
}

export interface ReconciledReviewInitialState {
  readonly result: ApiResult<LatestReviewPayload> | null;
  readonly clockAnchor: ReviewClockAnchor | null;
  readonly shouldFetch: boolean;
}

const PORTFOLIO_INVALIDATION_TOPICS: readonly WorkbenchSseTopic[] = [
  "portfolio.updated",
  "block_head",
  "stream.resync_required",
  "snapshot.pinned",
];

const REVIEW_INVALIDATION_TOPICS: readonly WorkbenchSseTopic[] = [
  "simulation.completed",
  "review.updated",
  "plan.created",
  "boundary.resim_ready",
  "block_head",
  "stream.resync_required",
];

function isBrowser(): boolean {
  return typeof window !== "undefined";
}

function isLiveResult<T>(result: ApiResult<T> | null | undefined): result is LiveApiResult<T> {
  return result !== null && result !== undefined && result.ok && result.source === "live";
}

// An evicted snapshot is never a cache hit. Reuse it only if it is still
// alive and a fresh proxy read confirms the same session and response.
let validator: { tag: string; result: WeakRef<ApiResult<PortfolioData>> } | undefined;

export function rememberPortfolioValidator(result: ApiResult<PortfolioData>, tag?: string | null) {
  if (
    isBrowser() && typeof WeakRef !== "undefined" && isLiveResult(result) &&
    tag && /^W\/"hpm-positions-[a-zA-Z0-9_-]{43}"$/.test(tag)
  ) {
    validator = { tag, result: new WeakRef(result) };
  }
}

export const getPortfolioValidator = () => validator;

class WorkbenchCacheStore {
  private portfolio: LiveApiResult<PortfolioData> | null = null;
  private portfolioVersion = 0;
  private portfolioHasSeeded = false;
  private portfolioInflight: {
    readonly version: number;
    readonly promise: Promise<ApiResult<PortfolioData>>;
  } | null = null;
  private readonly portfolioInvalidationListeners = new Set<() => void>();

  private latestReview: CachedReviewEntry | null = null;
  private reviewVersion = 0;
  private reviewHasSeeded = false;
  private readonly reviewInvalidationListeners = new Set<() => void>();

  private protocolCatalog: LiveApiResult<readonly ProtocolModuleEntry[]> | null = null;
  private catalogVersion = 0;
  private catalogHasSeeded = false;
  private catalogInflight: {
    readonly version: number;
    readonly promise: Promise<ApiResult<readonly ProtocolModuleEntry[]>>;
  } | null = null;

  private sseWired = false;
  private sseDegraded = false;
  private sseUnsubs: Array<() => void> = [];

  private ensureSseWired(): void {
    if (this.sseWired || !isBrowser()) return;
    this.sseWired = true;
    this.sseDegraded = hasWorkbenchSseDisconnected();

    for (const topic of PORTFOLIO_INVALIDATION_TOPICS) {
      this.sseUnsubs.push(
        onWorkbenchEvent(topic, () => {
          this.invalidatePortfolio();
        }),
      );
    }
    for (const topic of REVIEW_INVALIDATION_TOPICS) {
      this.sseUnsubs.push(
        onWorkbenchEvent(topic, () => {
          this.invalidateLatestReview();
        }),
      );
    }
    this.sseUnsubs.push(
      onWorkbenchEvent("stream.resync_required", () => {
        this.invalidateProtocolCatalog();
      }),
    );
    this.sseUnsubs.push(
      onWorkbenchDisconnect(() => {
        this.handleSseDisconnect();
      }),
    );
    this.sseUnsubs.push(
      onWorkbenchReconnect(() => {
        this.handleSseReconnect();
      }),
    );
  }

  private evictAllWithoutNotify(): void {
    this.portfolioVersion += 1;
    this.portfolio = null;
    this.portfolioInflight = null;

    this.reviewVersion += 1;
    this.latestReview = null;

    this.catalogVersion += 1;
    this.protocolCatalog = null;
    this.catalogInflight = null;
  }

  private handleSseDisconnect(): void {
    if (!isBrowser()) return;
    this.sseDegraded = true;
    this.evictAllWithoutNotify();
  }

  private handleSseReconnect(): void {
    if (!isBrowser()) return;
    this.sseDegraded = false;
    this.evictAllWithoutNotify();
    // Always notify every active subscriber on reconnect (even if the slot had not yet seeded
    // before the outage) so mounted views immediately drop stale local state and refetch live.
    for (const listener of this.portfolioInvalidationListeners) {
      listener();
    }
    for (const listener of this.reviewInvalidationListeners) {
      listener();
    }
  }

  public isSseDegraded(): boolean {
    if (!isBrowser()) return false;
    this.ensureSseWired();
    return this.sseDegraded;
  }

  // ---------------------------------------------------------------------------
  // Portfolio (`/fleet` <-> `/positions`)
  // ---------------------------------------------------------------------------

  public getPortfolio(): LiveApiResult<PortfolioData> | null {
    if (!isBrowser()) return null;
    this.ensureSseWired();
    return this.sseDegraded ? null : this.portfolio;
  }

  public getPortfolioVersion(): number {
    return this.portfolioVersion;
  }

  public reconcileInitialPortfolio(
    initialResult: InitialPortfolio | null,
  ): ReconciledInitialState<PortfolioData> {
    if (!isBrowser()) {
      return { result: initialResult, shouldFetch: !isLiveResult(initialResult) };
    }
    this.ensureSseWired();

    const untouched = this.portfolioVersion === 0 && !this.portfolioHasSeeded;
    if (this.sseDegraded) {
      return untouched && initialResult !== null
        ? { result: initialResult, shouldFetch: true }
        : { result: null, shouldFetch: true };
    }

    if (this.portfolio !== null) {
      // Never downgrade a newer browser-observed snapshot to a restored SSR prop.
      return { result: this.portfolio, shouldFetch: false };
    }

    if (!untouched) {
      // Slot was previously seeded/invalidated in this tab; reject stale restored SSR props.
      return { result: null, shouldFetch: true };
    }

    if (initialResult !== null) {
      const { positionsTag } = initialResult;
      if (isLiveResult(initialResult)) {
        this.portfolio = initialResult;
        this.portfolioHasSeeded = true;
        rememberPortfolioValidator(initialResult, positionsTag);
        return { result: initialResult, shouldFetch: false };
      }
      return { result: initialResult, shouldFetch: true };
    }

    return { result: null, shouldFetch: true };
  }

  public hydratePortfolio(
    result: ApiResult<PortfolioData> | null | undefined,
    expectedVersion?: number,
  ): void {
    if (!isBrowser()) return;
    this.ensureSseWired();
    if (expectedVersion !== undefined && expectedVersion !== this.portfolioVersion) {
      return;
    }
    if (!isLiveResult(result)) return;
    this.portfolioHasSeeded = true;
    if (!this.sseDegraded) {
      this.portfolio = result;
    }
  }

  public invalidatePortfolio(): void {
    if (!isBrowser()) return;
    this.portfolioVersion += 1;
    this.portfolio = null;
    this.portfolioInflight = null;
    for (const listener of this.portfolioInvalidationListeners) {
      listener();
    }
  }

  public subscribePortfolioInvalidation(listener: () => void): () => void {
    if (!isBrowser()) return () => {};
    this.ensureSseWired();
    this.portfolioInvalidationListeners.add(listener);
    return () => {
      this.portfolioInvalidationListeners.delete(listener);
    };
  }

  public fetchPortfolioDeduped(
    fetcher: () => Promise<ApiResult<PortfolioData>>,
  ): Promise<ApiResult<PortfolioData>> {
    if (!isBrowser()) return fetcher();
    this.ensureSseWired();
    const version = this.portfolioVersion;
    if (this.portfolioInflight && this.portfolioInflight.version === version) {
      return this.portfolioInflight.promise;
    }
    const promise = fetcher().then((fresh) => {
      if (this.portfolioInflight?.promise === promise) {
        this.portfolioInflight = null;
      }
      if (this.portfolioVersion === version && isLiveResult(fresh)) {
        this.portfolioHasSeeded = true;
        if (!this.sseDegraded) {
          this.portfolio = fresh;
        }
      }
      return fresh;
    });
    this.portfolioInflight = { version, promise };
    return promise;
  }

  // ---------------------------------------------------------------------------
  // Latest Review (`/` <-> `/rails`)
  // ---------------------------------------------------------------------------

  public getLatestReviewEntry(): CachedReviewEntry | null {
    if (!isBrowser()) return null;
    this.ensureSseWired();
    return this.sseDegraded ? null : this.latestReview;
  }

  public getLatestReview(): LiveApiResult<LatestReviewPayload> | null {
    return this.getLatestReviewEntry()?.result ?? null;
  }

  public getReviewVersion(): number {
    return this.reviewVersion;
  }

  public reconcileInitialLatestReview(
    initialResult: ApiResult<LatestReviewPayload> | null,
    mode: "full" | "desk-preview" = "full",
  ): ReconciledReviewInitialState {
    if (!isBrowser()) {
      return {
        result: initialResult,
        clockAnchor: null,
        shouldFetch: !isLiveResult(initialResult),
      };
    }
    this.ensureSseWired();

    const untouched = this.reviewVersion === 0 && !this.reviewHasSeeded;
    if (this.sseDegraded) {
      return untouched && initialResult !== null
        ? { result: initialResult, clockAnchor: null, shouldFetch: true }
        : { result: null, clockAnchor: null, shouldFetch: true };
    }

    if (this.latestReview !== null) {
      return {
        result: this.latestReview.result,
        clockAnchor: this.latestReview.clockAnchor,
        shouldFetch: false,
      };
    }

    if (!untouched) {
      return { result: null, clockAnchor: null, shouldFetch: true };
    }

    if (initialResult !== null) {
      if (isLiveResult(initialResult)) {
        // A desk preview has no Rail Map. Allow the first render to display
        // it but never offer it to another route, even before effects run.
        if (mode === "desk-preview") {
          return { result: initialResult, clockAnchor: null, shouldFetch: true };
        }
        this.latestReview = { result: initialResult, clockAnchor: null };
        this.reviewHasSeeded = true;
        return { result: initialResult, clockAnchor: null, shouldFetch: false };
      }
      return { result: initialResult, clockAnchor: null, shouldFetch: true };
    }

    return { result: null, clockAnchor: null, shouldFetch: true };
  }

  public hydrateLatestReview(
    result: ApiResult<LatestReviewPayload> | null | undefined,
    clockAnchor: ReviewClockAnchor | null = null,
    expectedVersion?: number,
  ): void {
    if (!isBrowser()) return;
    this.ensureSseWired();
    if (expectedVersion !== undefined && expectedVersion !== this.reviewVersion) {
      return;
    }
    if (!isLiveResult(result)) return;

    this.reviewHasSeeded = true;
    if (this.sseDegraded) return;

    // Never downgrade an already client-clock-anchored entry for the same snapshot to null.
    const existing = this.latestReview;
    const preserveExistingAnchor =
      clockAnchor === null &&
      existing !== null &&
      existing.clockAnchor !== null &&
      existing.result.data.serverUnixSecs === result.data.serverUnixSecs &&
      existing.result.data.review?.executionId === result.data.review?.executionId &&
      existing.result.data.review?.planId === result.data.review?.planId;

    this.latestReview = {
      result,
      clockAnchor: preserveExistingAnchor ? existing.clockAnchor : clockAnchor,
    };
  }

  public evictLatestReview(): number {
    if (!isBrowser()) return this.reviewVersion;
    this.ensureSseWired();
    this.reviewVersion += 1;
    this.latestReview = null;
    return this.reviewVersion;
  }

  /**
   * Forces a live network fetch for the latest review, unconditionally bypassing and evicting
   * any cached snapshot BEFORE hitting the network. Returns the post-eviction generation
   * `version` so callers can pass it to `hydrateLatestReviewCache` without risking stale
   * overwrites if SSE disconnects or invalidates mid-flight.
   */
  public async fetchLatestReviewFresh(
    fetcher: () => Promise<ApiResult<LatestReviewPayload>>,
  ): Promise<{ readonly result: ApiResult<LatestReviewPayload>; readonly version: number }> {
    const version = this.evictLatestReview();
    const result = await fetcher();
    return { result, version };
  }

  public invalidateLatestReview(): void {
    if (!isBrowser()) return;
    this.reviewVersion += 1;
    this.latestReview = null;
    for (const listener of this.reviewInvalidationListeners) {
      listener();
    }
  }

  public subscribeReviewInvalidation(listener: () => void): () => void {
    if (!isBrowser()) return () => {};
    this.ensureSseWired();
    this.reviewInvalidationListeners.add(listener);
    return () => {
      this.reviewInvalidationListeners.delete(listener);
    };
  }

  // ---------------------------------------------------------------------------
  // Protocol Catalog (`/score`)
  // ---------------------------------------------------------------------------

  public getProtocolCatalog(): LiveApiResult<readonly ProtocolModuleEntry[]> | null {
    if (!isBrowser()) return null;
    this.ensureSseWired();
    return this.sseDegraded ? null : this.protocolCatalog;
  }

  public reconcileInitialProtocolCatalog(
    initialResult: ApiResult<readonly ProtocolModuleEntry[]> | null,
  ): ReconciledInitialState<readonly ProtocolModuleEntry[]> {
    if (!isBrowser()) {
      return { result: initialResult, shouldFetch: !isLiveResult(initialResult) };
    }
    this.ensureSseWired();

    const untouched = this.catalogVersion === 0 && !this.catalogHasSeeded;
    if (this.sseDegraded) {
      return untouched && initialResult !== null
        ? { result: initialResult, shouldFetch: true }
        : { result: null, shouldFetch: true };
    }

    if (this.protocolCatalog !== null) {
      return { result: this.protocolCatalog, shouldFetch: false };
    }

    if (!untouched) {
      return { result: null, shouldFetch: true };
    }

    if (initialResult !== null) {
      if (isLiveResult(initialResult)) {
        this.protocolCatalog = initialResult;
        this.catalogHasSeeded = true;
        return { result: initialResult, shouldFetch: false };
      }
      return { result: initialResult, shouldFetch: true };
    }

    return { result: null, shouldFetch: true };
  }

  public hydrateProtocolCatalog(
    result: ApiResult<readonly ProtocolModuleEntry[]> | null | undefined,
    expectedVersion?: number,
  ): void {
    if (!isBrowser()) return;
    this.ensureSseWired();
    if (expectedVersion !== undefined && expectedVersion !== this.catalogVersion) {
      return;
    }
    if (!isLiveResult(result)) return;
    this.catalogHasSeeded = true;
    if (!this.sseDegraded) {
      this.protocolCatalog = result;
    }
  }

  public invalidateProtocolCatalog(): void {
    if (!isBrowser()) return;
    this.catalogVersion += 1;
    this.protocolCatalog = null;
    this.catalogInflight = null;
  }

  public fetchProtocolCatalogDeduped(
    fetcher: () => Promise<ApiResult<readonly ProtocolModuleEntry[]>>,
  ): Promise<ApiResult<readonly ProtocolModuleEntry[]>> {
    if (!isBrowser()) return fetcher();
    this.ensureSseWired();
    const version = this.catalogVersion;
    if (this.catalogInflight && this.catalogInflight.version === version) {
      return this.catalogInflight.promise;
    }
    const promise = fetcher().then((fresh) => {
      if (this.catalogInflight?.promise === promise) {
        this.catalogInflight = null;
      }
      if (this.catalogVersion === version && isLiveResult(fresh)) {
        this.catalogHasSeeded = true;
        if (!this.sseDegraded) {
          this.protocolCatalog = fresh;
        }
      }
      return fresh;
    });
    this.catalogInflight = { version, promise };
    return promise;
  }

  public reset(): void {
    for (const unsub of this.sseUnsubs) {
      unsub();
    }
    this.sseUnsubs = [];
    this.portfolio = null;
    this.portfolioVersion = 0;
    validator = undefined;
    this.portfolioHasSeeded = false;
    this.portfolioInflight = null;
    this.portfolioInvalidationListeners.clear();
    this.latestReview = null;
    this.reviewVersion = 0;
    this.reviewHasSeeded = false;
    this.reviewInvalidationListeners.clear();
    this.protocolCatalog = null;
    this.catalogVersion = 0;
    this.catalogHasSeeded = false;
    this.catalogInflight = null;
    this.sseWired = false;
    this.sseDegraded = false;
  }
}

const workbenchCache = new WorkbenchCacheStore();

export const isWorkbenchCacheSseDegraded = () => workbenchCache.isSseDegraded();

export const getCachedPortfolio = () => workbenchCache.getPortfolio();
export const getPortfolioCacheVersion = () => workbenchCache.getPortfolioVersion();
export const reconcileInitialPortfolio = (initialResult: InitialPortfolio | null) =>
  workbenchCache.reconcileInitialPortfolio(initialResult);
export const hydratePortfolioCache = (
  result: ApiResult<PortfolioData> | null | undefined,
  expectedVersion?: number,
) => workbenchCache.hydratePortfolio(result, expectedVersion);
export const invalidatePortfolioCache = () => workbenchCache.invalidatePortfolio();
export const subscribePortfolioInvalidation = (listener: () => void) =>
  workbenchCache.subscribePortfolioInvalidation(listener);
export const fetchPortfolioCached = (fetcher: () => Promise<ApiResult<PortfolioData>>) =>
  workbenchCache.fetchPortfolioDeduped(fetcher);

export const getCachedLatestReviewEntry = () => workbenchCache.getLatestReviewEntry();
export const getCachedLatestReview = () => workbenchCache.getLatestReview();
export const getReviewCacheVersion = () => workbenchCache.getReviewVersion();
export const reconcileInitialLatestReview = (
  initialResult: ApiResult<LatestReviewPayload> | null,
  mode: "full" | "desk-preview" = "full",
) => workbenchCache.reconcileInitialLatestReview(initialResult, mode);
export const hydrateLatestReviewCache = (
  result: ApiResult<LatestReviewPayload> | null | undefined,
  clockAnchor: ReviewClockAnchor | null = null,
  expectedVersion?: number,
) => workbenchCache.hydrateLatestReview(result, clockAnchor, expectedVersion);
export const evictLatestReviewCache = () => workbenchCache.evictLatestReview();
export const fetchLatestReviewFresh = (fetcher: () => Promise<ApiResult<LatestReviewPayload>>) =>
  workbenchCache.fetchLatestReviewFresh(fetcher);
export const invalidateLatestReviewCache = () => workbenchCache.invalidateLatestReview();
export const subscribeReviewInvalidation = (listener: () => void) =>
  workbenchCache.subscribeReviewInvalidation(listener);

export const getCachedProtocolCatalog = () => workbenchCache.getProtocolCatalog();
export const reconcileInitialProtocolCatalog = (
  initialResult: ApiResult<readonly ProtocolModuleEntry[]> | null,
) => workbenchCache.reconcileInitialProtocolCatalog(initialResult);
export const hydrateProtocolCatalogCache = (
  result: ApiResult<readonly ProtocolModuleEntry[]> | null | undefined,
  expectedVersion?: number,
) => workbenchCache.hydrateProtocolCatalog(result, expectedVersion);
export const invalidateProtocolCatalogCache = () => workbenchCache.invalidateProtocolCatalog();
export const fetchProtocolCatalogCached = (
  fetcher: () => Promise<ApiResult<readonly ProtocolModuleEntry[]>>,
) => workbenchCache.fetchProtocolCatalogDeduped(fetcher);

export const resetWorkbenchCache = () => workbenchCache.reset();
