import assert from "node:assert/strict";
import test from "node:test";
import {
  SSE_INITIAL_RECONNECT_MS,
  flushPendingWorkbenchSse,
  onWorkbenchEvent,
  resetWorkbenchSseForTest,
  subscribeWorkbenchSse,
} from "./sse-store";
import type { ApiResult, LatestReviewPayload, PortfolioData, ProtocolModuleEntry } from "./types";
import { createInvalidationRefresh } from "./useInvalidationRefresh";
import {
  evictLatestReviewCache,
  fetchLatestReviewFresh,
  fetchPortfolioCached,
  fetchProtocolCatalogCached,
  getCachedLatestReviewEntry,
  getCachedPortfolio,
  getCachedProtocolCatalog,
  getPortfolioCacheVersion,
  hydrateLatestReviewCache,
  hydratePortfolioCache,
  invalidateLatestReviewCache,
  invalidatePortfolioCache,
  invalidateProtocolCatalogCache,
  isWorkbenchCacheSseDegraded,
  reconcileInitialLatestReview,
  reconcileInitialPortfolio,
  reconcileInitialProtocolCatalog,
  resetWorkbenchCache,
  subscribePortfolioInvalidation,
  subscribeReviewInvalidation,
} from "./workbenchCache";

function makePortfolio(markBase: string): PortfolioData {
  return {
    owner: "0x0000000000000000000000000000000000000001",
    baseCurrency: "USDC",
    completeness: "complete",
    blockRefs: [],
    valuation: { markBase, exitBase: markBase, gapBps: 50, unvaluedCount: 0 },
    strataTree: [],
    fleetRows: [],
  };
}

function makeReview(serverUnixSecs: number): LatestReviewPayload {
  return {
    status: "ready",
    passed: true,
    signable: true,
    serverUnixSecs,
    review: null,
    railDag: null,
  };
}

function makeCatalog(version: string): readonly ProtocolModuleEntry[] {
  return [
    {
      id: "weth",
      kind: "protocol",
      path: "protocols/weth/protocol.hcl",
      version,
      sha256: "a".repeat(64),
      dependsOn: [],
      protocols: ["weth"],
    },
  ];
}

class MockEventSource {
  public static instances: MockEventSource[] = [];
  public readonly url: string;
  public closed = false;
  public onopen: (() => void) | null = null;
  public onerror: (() => void) | null = null;
  public onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  private readonly listeners = new Map<string, Set<(ev: Event) => void>>();

  public constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  public addEventListener(topic: string, listener: (ev: Event) => void): void {
    const set = this.listeners.get(topic) ?? new Set<(ev: Event) => void>();
    this.listeners.set(topic, set);
    set.add(listener);
  }

  public close(): void {
    this.closed = true;
  }

  public emitOpen(): void {
    this.onopen?.();
  }

  public emitMessage(data: string, lastEventId = "", topic = "message"): void {
    const event = new MessageEvent(topic, { data, lastEventId });
    if (topic === "message") this.onmessage?.(event);
    else this.listeners.get(topic)?.forEach((listener) => listener(event));
  }

  public emitError(): void {
    this.onerror?.();
  }
}

function withBrowserWindow(fn: () => void | Promise<void>): Promise<void> {
  const g = globalThis as { window?: unknown; EventSource?: unknown };
  const prevWindow = g.window;
  const prevEventSource = g.EventSource;
  MockEventSource.instances = [];
  g.window = {};
  g.EventSource = MockEventSource;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      resetWorkbenchCache();
      resetWorkbenchSseForTest();
      MockEventSource.instances = [];
      if (prevWindow === undefined) {
        delete g.window;
      } else {
        g.window = prevWindow;
      }
      if (prevEventSource === undefined) {
        delete g.EventSource;
      } else {
        g.EventSource = prevEventSource;
      }
    });
}

test("workbenchCache never caches on SSR (typeof window === undefined)", () => {
  resetWorkbenchCache();
  const sample: ApiResult<PortfolioData> = {
    ok: true,
    source: "live",
    data: makePortfolio("100.00"),
  };
  hydratePortfolioCache(sample);
  assert.equal(getCachedPortfolio(), null);
  assert.deepEqual(reconcileInitialPortfolio(sample), { result: sample, shouldFetch: false });
});

test("a sleeping tab replaces the shared portfolio promise before a late success can refill it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  await withBrowserWindow(async () => {
    const reads: Array<{ signal: AbortSignal; finish: (value: ApiResult<PortfolioData>) => void }> = [];
    const applied: Array<string | null> = [];
    const scheduler = createInvalidationRefresh(
      getPortfolioCacheVersion,
      async (signal, canDisplay) => {
        const fresh = await fetchPortfolioCached(() =>
          new Promise((finish) => reads.push({ signal, finish })),
        );
        if (canDisplay(fresh) && fresh.ok) applied.push(fresh.data.valuation.markBase);
      },
      { invalidate: invalidatePortfolioCache },
    );
    const unsubscribe = subscribePortfolioInvalidation(scheduler.invalidate);
    const first = scheduler.refresh();
    scheduler.visibilityChanged(true);
    // Wall time advances while animation frames and the monotonic clock pause.
    t.mock.timers.setTime(Date.now() + 120_000);
    scheduler.visibilityChanged(false);
    assert.equal(reads.length, 2);
    assert.equal(reads[0]!.signal.aborted, true);
    reads[1]!.finish({ ok: true, source: "live", data: makePortfolio("200") });
    await new Promise<void>((done) => setImmediate(done));
    reads[0]!.finish({ ok: true, source: "live", data: makePortfolio("100") });
    await first;
    assert.deepEqual(applied, ["200"]);
    assert.equal(getCachedPortfolio()?.data.valuation.markBase, "200");
    unsubscribe();
    scheduler.reset();
  });
});

test("foregrounding consumes a frozen SSE frame once before reading the new generation", async (t) => {
  await withBrowserWindow(async () => {
    const browser = globalThis as { requestAnimationFrame?: typeof requestAnimationFrame };
    const original = browser.requestAnimationFrame;
    const frames: FrameRequestCallback[] = [];
    browser.requestAnimationFrame = (callback) => frames.push(callback);
    t.after(() => {
      if (original) browser.requestAnimationFrame = original;
      else delete browser.requestAnimationFrame;
    });
    const stop = subscribeWorkbenchSse(() => {});
    const stream = MockEventSource.instances[0]!;
    stream.emitOpen();
    const versions: number[] = [];
    const scheduler = createInvalidationRefresh(
      getPortfolioCacheVersion,
      async (_signal, _canDisplay, version) => { versions.push(version); },
      { invalidate: invalidatePortfolioCache },
    );
    const unsubscribe = subscribePortfolioInvalidation(scheduler.invalidate);
    scheduler.visibilityChanged(true);
    stream.emitMessage('{"event":"portfolio.updated"}');
    assert.equal(frames.length, 1);
    assert.deepEqual(versions, []);
    scheduler.visibilityChanged(false);
    assert.deepEqual(versions, [1]);
    // The delayed callback belongs to the batch drained on resume.
    stream.emitMessage('{"event":"portfolio.updated"}');
    frames[0]!(0);
    assert.equal(getPortfolioCacheVersion(), 1);
    frames[1]!(0);
    assert.equal(getPortfolioCacheVersion(), 2);
    unsubscribe();
    scheduler.reset();
    stop();
  });
});

test("workbenchCache caches live snapshots only, notifies subscribers, and rejects stale in-flight writes", async () => {
  await withBrowserWindow(async () => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();

    const samplePortfolio = makePortfolio("100.00");
    // Demo & offline error results are never cached
    hydratePortfolioCache({ ok: true, source: "demo", data: samplePortfolio });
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
      data: samplePortfolio,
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
      data: makeReview(1_795_876_200),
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

test("two reconnects before the first frame replay from each received ID and publish once", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const stop = subscribeWorkbenchSse(() => {});
    let updates = 0;
    const unsubscribe = onWorkbenchEvent("portfolio.updated", () => { updates++; });
    const first = MockEventSource.instances[0]!;
    first.emitOpen();
    first.emitMessage("{}", "0", "heartbeat");
    first.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    const second = MockEventSource.instances[1]!;
    assert.equal(second.url, "/api/hpm/v1/events?last_event_id=0");
    second.emitOpen();
    second.emitMessage('{"seq":9007199254740993}', "9007199254740993", "portfolio.updated");
    first.emitMessage("{}", "42", "heartbeat");
    second.emitError();
    t.mock.timers.tick(2 * SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances[2]!.url, "/api/hpm/v1/events?last_event_id=9007199254740993");
    assert.equal(updates, 0);
    flushPendingWorkbenchSse();
    flushPendingWorkbenchSse();
    assert.equal(updates, 1);
    unsubscribe();
    stop();
  });
});

test("a warm reconnect keeps the queued sequence through unnumbered and malformed events", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const stop = subscribeWorkbenchSse(() => {});
    const stream = MockEventSource.instances[0]!;
    stream.emitOpen();
    stream.emitMessage('{"seq":500}');
    flushPendingWorkbenchSse();
    stream.emitMessage('{"seq":548}');
    stream.emitMessage("{}");
    stream.emitMessage("invalid", "999");
    stream.emitMessage('{"seq":9007199254740993}');
    stream.emitMessage("{}", "18446744073709551616");
    stream.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances[1]!.url, "/api/hpm/v1/events?last_event_id=548");
    stop();
  });
});

test("teardown invalidates the old cache and starts the next subscription without a cursor", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const stop = subscribeWorkbenchSse(() => {});
    const old = MockEventSource.instances[0]!;
    old.emitOpen();
    old.emitMessage("{}", "50");
    flushPendingWorkbenchSse();
    hydratePortfolioCache({ ok: true, source: "live", data: makePortfolio("100") });
    old.emitMessage("{}", "51", "portfolio.updated");
    stop();
    assert.equal(getCachedPortfolio(), null);
    const restart = subscribeWorkbenchSse(() => {});
    const current = MockEventSource.instances[1]!;
    assert.equal(current.url, "/api/hpm/v1/events");
    const unsubscribe = onWorkbenchEvent("portfolio.updated", () => assert.fail("obsolete event"));
    current.emitOpen();
    old.emitMessage("{}", "52", "portfolio.updated");
    current.emitMessage("{}");
    flushPendingWorkbenchSse();
    current.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances[2]!.url, "/api/hpm/v1/events");
    unsubscribe();
    restart();
  });
});

test("a lower heartbeat after server restart releases a stream pinned to the old cursor", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const stop = subscribeWorkbenchSse(() => {});
    const first = MockEventSource.instances[0]!;
    first.emitOpen();
    first.emitMessage("{}", "548", "portfolio.updated");
    first.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    const resumed = MockEventSource.instances[1]!;
    assert.equal(resumed.url, "/api/hpm/v1/events?last_event_id=548");
    resumed.emitOpen();
    resumed.emitMessage("{}", "0", "heartbeat");
    assert.equal(resumed.closed, true);
    t.mock.timers.tick(2 * SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances[2]!.url, "/api/hpm/v1/events?last_event_id=0");
    const unsubscribe = onWorkbenchEvent("portfolio.updated", () => assert.fail("pre-restart batch"));
    flushPendingWorkbenchSse();
    unsubscribe();
    stop();
  });
});

test("Finding 1: SSE onerror invalidates warm snapshots, bypasses cache while disconnected, and reconnects with exponential backoff", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();

    const unsubSse = subscribeWorkbenchSse(() => {});
    assert.equal(MockEventSource.instances.length, 1);
    MockEventSource.instances[0]!.emitOpen();

    const p1: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("100.00") };
    const r1: ApiResult<LatestReviewPayload> = { ok: true, source: "live", data: makeReview(1000) };
    const c1: ApiResult<readonly ProtocolModuleEntry[]> = {
      ok: true,
      source: "live",
      data: makeCatalog("1.0.0"),
    };

    assert.deepEqual(reconcileInitialPortfolio(p1), { result: p1, shouldFetch: false });
    hydrateLatestReviewCache(r1, { start: { wall: 10, monotonic: 1 }, serverMs: 1_000_000, key: null });
    assert.deepEqual(reconcileInitialProtocolCatalog(c1), { result: c1, shouldFetch: false });
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    assert.equal(getCachedPortfolio(), p1);
    assert.equal(getCachedLatestReviewEntry()?.result, r1);
    assert.equal(getCachedProtocolCatalog(), c1);

    let portfolioReconnectNotifies = 0;
    let reviewReconnectNotifies = 0;
    const unsubP = subscribePortfolioInvalidation(() => {
      portfolioReconnectNotifies += 1;
    });
    const unsubR = subscribeReviewInvalidation(() => {
      reviewReconnectNotifies += 1;
    });

    // Transient SSE error closes EventSource, evicts ALL warm snapshots, and enters degraded mode.
    MockEventSource.instances[0]!.emitError();
    assert.equal(MockEventSource.instances[0]!.closed, true);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    assert.equal(getCachedPortfolio(), null);
    assert.equal(getCachedLatestReviewEntry(), null);
    assert.equal(getCachedProtocolCatalog(), null);
    // Disconnect itself must not trigger an immediate refetch storm while backend is down.
    assert.equal(portfolioReconnectNotifies, 0);
    assert.equal(reviewReconnectNotifies, 0);

    // While disconnected, client navigations bypass cache and even freshly fetched data stays uncached.
    assert.deepEqual(reconcileInitialPortfolio(null), { result: null, shouldFetch: true });
    assert.deepEqual(reconcileInitialPortfolio(p1), { result: null, shouldFetch: true });
    const p2: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("200.00") };
    const fetchedWhileDown = await fetchPortfolioCached(async () => p2);
    assert.equal(fetchedWhileDown, p2);
    assert.equal(getCachedPortfolio(), null);
    assert.deepEqual(reconcileInitialPortfolio(null), { result: null, shouldFetch: true });

    // First reconnect attempt fires after initial 1s backoff.
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS - 1);
    assert.equal(MockEventSource.instances.length, 1);
    t.mock.timers.tick(1);
    assert.equal(MockEventSource.instances.length, 2);

    // Second failure doubles backoff to 2s.
    MockEventSource.instances[1]!.emitError();
    assert.equal(MockEventSource.instances[1]!.closed, true);
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances.length, 2);
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances.length, 3);

    // Recovery: EventSource opens -> clears degraded mode and notifies active views to refresh.
    MockEventSource.instances[2]!.emitOpen();
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    assert.equal(portfolioReconnectNotifies, 1);
    assert.equal(reviewReconnectNotifies, 1);

    // Warm caching resumes cleanly once SSE is healthy again.
    const p3: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("300.00") };
    await fetchPortfolioCached(async () => p3);
    assert.equal(getCachedPortfolio(), p3);
    assert.deepEqual(reconcileInitialPortfolio(null), { result: p3, shouldFetch: false });

    unsubP();
    unsubR();
    unsubSse();
    assert.equal(MockEventSource.instances[2]!.closed, true);
  });
});

test("Finding 2A: restored SSR props on Back navigation never overwrite a newer browser-cached snapshot", async () => {
  await withBrowserWindow(async () => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();

    // Portfolio: cold SSR v1 -> SSE invalidation + fetch v2 -> Back restores old SSR v1
    const p1: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("100.00") };
    const p2: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("250.00") };
    assert.deepEqual(reconcileInitialPortfolio(p1), { result: p1, shouldFetch: false });
    invalidatePortfolioCache();
    await fetchPortfolioCached(async () => p2);
    assert.deepEqual(reconcileInitialPortfolio(p1), { result: p2, shouldFetch: false });
    assert.equal(getCachedPortfolio(), p2);

    // Review: cold SSR r1 -> SSE invalidation + clocked fetch r2 -> Back restores old SSR r1
    const r1: ApiResult<LatestReviewPayload> = { ok: true, source: "live", data: makeReview(1000) };
    const r2: ApiResult<LatestReviewPayload> = { ok: true, source: "live", data: makeReview(2000) };
    const anchor2 = { start: { wall: 2000, monotonic: 20 }, serverMs: 2_000_000, key: "k2" };
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: r1,
      clockAnchor: null,
      shouldFetch: false,
    });
    invalidateLatestReviewCache();
    hydrateLatestReviewCache(r2, anchor2);
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: r2,
      clockAnchor: anchor2,
      shouldFetch: false,
    });
    assert.equal(getCachedLatestReviewEntry()?.result, r2);

    // Protocol catalog: cold SSR c1 -> invalidation + fetch c2 -> Back restores old SSR c1
    const c1: ApiResult<readonly ProtocolModuleEntry[]> = {
      ok: true,
      source: "live",
      data: makeCatalog("1.0.0"),
    };
    const c2: ApiResult<readonly ProtocolModuleEntry[]> = {
      ok: true,
      source: "live",
      data: makeCatalog("2.0.0"),
    };
    assert.deepEqual(reconcileInitialProtocolCatalog(c1), { result: c1, shouldFetch: false });
    invalidateProtocolCatalogCache();
    await fetchProtocolCatalogCached(async () => c2);
    assert.deepEqual(reconcileInitialProtocolCatalog(c1), { result: c2, shouldFetch: false });
    assert.equal(getCachedProtocolCatalog(), c2);
  });
});

test("Finding 2B: restored SSR props after invalidation (empty slot, version > 0) are rejected and force a fresh fetch", async () => {
  await withBrowserWindow(async () => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();

    // Portfolio: cold SSR p1 -> invalidated while on another route -> Back restores p1
    const p1: ApiResult<PortfolioData> = { ok: true, source: "live", data: makePortfolio("100.00") };
    assert.deepEqual(reconcileInitialPortfolio(p1), { result: p1, shouldFetch: false });
    invalidatePortfolioCache();
    assert.deepEqual(reconcileInitialPortfolio(p1), { result: null, shouldFetch: true });
    assert.equal(getCachedPortfolio(), null);

    // Review: cold SSR r1 -> invalidated by new simulation -> Back restores r1
    const r1: ApiResult<LatestReviewPayload> = { ok: true, source: "live", data: makeReview(1000) };
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: r1,
      clockAnchor: null,
      shouldFetch: false,
    });
    invalidateLatestReviewCache();
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: null,
      clockAnchor: null,
      shouldFetch: true,
    });
    assert.equal(getCachedLatestReviewEntry(), null);

    // Catalog: cold SSR c1 -> invalidated by stream.resync_required -> Back restores c1
    const c1: ApiResult<readonly ProtocolModuleEntry[]> = {
      ok: true,
      source: "live",
      data: makeCatalog("1.0.0"),
    };
    assert.deepEqual(reconcileInitialProtocolCatalog(c1), { result: c1, shouldFetch: false });
    invalidateProtocolCatalogCache();
    assert.deepEqual(reconcileInitialProtocolCatalog(c1), { result: null, shouldFetch: true });
    assert.equal(getCachedProtocolCatalog(), null);
  });
});

test("Review Desk explicit force refresh and SSE reconnect always bypass nav cache so export can never unlock on stale data", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();

    const unsubSse = subscribeWorkbenchSse(() => {});
    MockEventSource.instances[0]!.emitOpen();

    // 1. Seed a warm, clock-anchored live review snapshot (would normally allow instant synced mount).
    const r1: ApiResult<LatestReviewPayload> = { ok: true, source: "live", data: makeReview(1000) };
    const anchor1 = { start: { wall: 1000, monotonic: 10 }, serverMs: 1_000_000, key: "k1" };
    hydrateLatestReviewCache(r1, anchor1);
    assert.equal(getCachedLatestReviewEntry()?.result, r1);
    assert.equal(getCachedLatestReviewEntry()?.clockAnchor, anchor1);

    // 2. Explicit force refresh MUST bypass the warm cached snapshot and evict it BEFORE network returns.
    let networkCalls = 0;
    let resolveForce!: (res: ApiResult<LatestReviewPayload>) => void;
    const forcePromise = fetchLatestReviewFresh(() => {
      networkCalls += 1;
      return new Promise<ApiResult<LatestReviewPayload>>((resolve) => {
        resolveForce = resolve;
      });
    });

    assert.equal(networkCalls, 1, "explicit force refresh must always invoke live network fetcher");
    assert.equal(
      getCachedLatestReviewEntry(),
      null,
      "cache must be evicted immediately while explicit force refresh is in flight",
    );
    // Any concurrent Review Desk mount while force refresh is in flight MUST stay unsynced/locked.
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: null,
      clockAnchor: null,
      shouldFetch: true,
    });

    // If SSE invalidates mid-flight during the explicit refresh, hydrating with the returned
    // version MUST be rejected so stale in-flight data cannot poison the cache.
    invalidateLatestReviewCache();
    const staleMidFlight: ApiResult<LatestReviewPayload> = {
      ok: true,
      source: "live",
      data: makeReview(1500),
    };
    resolveForce(staleMidFlight);
    const { result: forcedRes, version: forcedVer } = await forcePromise;
    assert.equal(forcedRes, staleMidFlight);
    hydrateLatestReviewCache(forcedRes, anchor1, forcedVer);
    assert.equal(
      getCachedLatestReviewEntry(),
      null,
      "mid-flight invalidation must reject stale hydration from earlier force refresh",
    );

    // 3. A clean force refresh returning 503 offline leaves cache empty (fail-closed, never retains prior live review).
    hydrateLatestReviewCache(r1, anchor1);
    const offlineErr: ApiResult<LatestReviewPayload> = {
      ok: false,
      offline: true,
      status: 503,
      code: "HPM-API-OFFLINE",
      title: "Offline",
      detail: "Offline",
    };
    const offlineForce = await fetchLatestReviewFresh(async () => offlineErr);
    assert.equal(offlineForce.result, offlineErr);
    hydrateLatestReviewCache(offlineForce.result, null, offlineForce.version);
    assert.equal(getCachedLatestReviewEntry(), null);

    // 4. Explicit eviction drops warm snapshot immediately.
    hydrateLatestReviewCache(r1, anchor1);
    evictLatestReviewCache();
    assert.equal(getCachedLatestReviewEntry(), null);

    // 5. SSE disconnect + reconnect notifies Review Desk even if the view mounted while unseeded/offline
    //    and guarantees reconcileInitialLatestReview never serves a cached snapshot before fresh refetch.
    unsubSse();
    resetWorkbenchCache();
    resetWorkbenchSseForTest();
    MockEventSource.instances = [];
    const unsubSse2 = subscribeWorkbenchSse(() => {});
    assert.equal(MockEventSource.instances.length, 1);
    MockEventSource.instances[0]!.emitError();
    assert.equal(isWorkbenchCacheSseDegraded(), true);

    let reviewReconnects = 0;
    const unsubReview = subscribeReviewInvalidation(() => {
      reviewReconnects += 1;
    });

    // View mounted during outage (slot unseeded) -> SSE reconnects -> MUST still notify view to refetch!
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(MockEventSource.instances.length, 2);
    MockEventSource.instances[1]!.emitOpen();
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    assert.equal(
      reviewReconnects,
      1,
      "SSE reconnect must notify mounted Review Desk even when slot was never seeded prior to disconnect",
    );
    assert.equal(getCachedLatestReviewEntry(), null);
    assert.deepEqual(reconcileInitialLatestReview(r1), {
      result: null,
      clockAnchor: null,
      shouldFetch: true,
    });

    unsubReview();
    unsubSse2();
  });
});
