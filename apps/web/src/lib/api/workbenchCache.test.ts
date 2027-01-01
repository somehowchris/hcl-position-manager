import assert from "node:assert/strict";
import test from "node:test";
import { fetchPortfolioPositions } from "./client";
import {
  SSE_INITIAL_RECONNECT_MS,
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

test("evicted positions require fresh proof of an identical live response", async (t) => {
  await withBrowserWindow(async () => {
    const tag = `W/"hpm-positions-${"a".repeat(43)}"`;
    const headers = { "x-hpm-source": "live", etag: tag };
    const requests: Headers[] = [];
    let response = Response.json({ owner: "original" }, { headers });
    t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
      requests.push(new Headers(init.headers));
      return response;
    });
    const first = await fetchPortfolioCached(fetchPortfolioPositions);
    assert.equal(first.ok, true);
    assert.equal(requests[0]?.get("if-none-match"), null);
    invalidatePortfolioCache();
    assert.equal(getCachedPortfolio(), null);
    response = new Response(null, { status: 304, headers });
    assert.equal(await fetchPortfolioCached(fetchPortfolioPositions), first);
    assert.equal(requests[1]?.get("if-none-match"), tag);
    for (const invalid of [{ ...headers, etag: '"other"' }, { ...headers, "x-hpm-source": "demo" }, {}]) {
      response = new Response(null, { status: 304, headers: invalid });
      assert.equal((await fetchPortfolioPositions()).ok, false);
    }
    response = Response.json({ owner: "new" }, { headers });
    const changed = await fetchPortfolioPositions();
    assert.equal(changed.ok && changed.data.owner, "new");
    response = Response.json({ owner: "preview", source: "demo" }, { headers });
    const demo = await fetchPortfolioPositions();
    assert.equal(demo.ok && demo.source, "demo");
    response = new Response(null, { status: 503, headers });
    assert.equal((await fetchPortfolioPositions()).ok, false);
  });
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
    stream.onmessage?.(new MessageEvent("message", { data: '{"event":"portfolio.updated"}' }));
    assert.equal(frames.length, 1);
    assert.deepEqual(versions, []);
    scheduler.visibilityChanged(false);
    assert.deepEqual(versions, [1]);
    frames[0]!(0);
    assert.equal(getPortfolioCacheVersion(), 1);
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

function backgroundTabs(
  request: (name: string, options: { ifAvailable: boolean }, use: (lock: object | null) => Promise<void> | void) => Promise<void>,
  nextHopProtocol = "http/1.1",
) {
  const document = Object.assign(new EventTarget(), { hidden: false });
  Object.assign(globalThis, {
    window: {
      document,
      navigator: { locks: { request } },
      performance: { getEntriesByType: () => [{ nextHopProtocol }] },
    },
  });
  return (hidden: boolean) => {
    document.hidden = hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  };
}

function countedWindows(slot = 2) {
  const attempts: string[] = [];
  const active = new Set<string>();
  const channels = new Set<Channel>();
  const messages: unknown[] = [];
  const reservations: unknown[] = [];
  let marker = "";
  let visible = 2;
  let hidden = 3;
  let checks = 0;
  class Channel {
    onmessage?: () => void;
    constructor() { channels.add(this); }
    postMessage(value: unknown) { messages.push(value); }
    close() { channels.delete(this); }
  }
  const hide = backgroundTabs(async (name, options, use) => {
    if (!options.ifAvailable) {
      marker = name;
      reservations.push(options);
    } else {
      attempts.push(name);
      if (!name.endsWith(`-${slot}`)) return use(null);
    }
    active.add(name);
    try {
      return await use({});
    } finally {
      active.delete(name);
    }
  });
  Object.assign(window, { BroadcastChannel: Channel });
  Object.assign(window.navigator.locks, { query: async () => {
    checks++;
    if (visible < 0) throw new Error("denied");
    return { held: [
      ...Array.from({ length: visible }, () => ({ name: marker })),
      ...Array.from({ length: hidden }, (_, i) => ({ name: `hpm-background-events-${2 - i}` })),
      { name: "another-lock" },
    ] };
  } });
  return {
    hide, active, channels, messages, reservations, attempts,
    checks: () => checks,
    change(count: number, background = 3) {
      visible = count;
      hidden = background;
      for (const channel of channels) channel.onmessage?.();
    },
  };
}

test("the third hidden HTTP/1.1 stream yields only when all six slots are in use", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const tabs = countedWindows();
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":17}' }));
    assert.deepEqual(tabs.messages, [null]);
    assert.deepEqual(tabs.reservations, [{ mode: "shared" }]);
    assert.equal(tabs.active.size, 1);
    assert.equal(tabs.channels.size, 0);
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.channels.size, 1);
    t.mock.timers.tick(60_000);
    assert.equal(tabs.checks(), 1);
    assert.deepEqual(tabs.messages, [null, null]);
    assert.equal(streams[0]!.closed, false);
    tabs.change(3, 2);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(streams[0]!.closed, false);
    tabs.change(-1);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(streams[0]!.closed, false);
    tabs.change(3);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.active.size, 0);
    assert.equal(tabs.channels.size, 0);
    assert.equal(streams[0]!.closed, true);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    tabs.hide(false);
    assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=17");
    assert.deepEqual(tabs.messages, [null, null, null]);
    stop();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.active.size, 0);
  });
});

test("four or five visible HTTP/1.1 windows displace only lower-priority streams", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const slot of [0, 1]) {
    await withBrowserWindow(async () => {
      const tabs = countedWindows(slot);
      const stop = subscribeWorkbenchSse(() => {});
      const streams = MockEventSource.instances;
      streams[0]!.emitOpen();
      streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":18}' }));
      tabs.hide(true);
      await new Promise<void>((resolve) => setImmediate(resolve));
      // Higher slots are still held when the windows count concurrently.
      tabs.change(4 - slot);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(streams[0]!.closed, false);
      streams[0]!.emitError();
      tabs.change(5 - slot);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(tabs.active.size, 0);
      assert.equal(tabs.channels.size, 0);
      assert.equal(tabs.attempts.length, slot + 1);
      t.mock.timers.tick(60_000);
      assert.equal(streams.length, 1);
      tabs.hide(false);
      assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=18");
      streams[1]!.emitOpen();
      assert.equal(isWorkbenchCacheSseDegraded(), false);
      stop();
    });
  }
});

test("a burst of window changes rechecks transient pressure before parking", async () => {
  for (const slot of [0, 1, 2]) {
    await withBrowserWindow(async () => {
      const tabs = countedWindows(slot);
      const stop = subscribeWorkbenchSse(() => {});
      const streams = MockEventSource.instances;
      streams[0]!.emitOpen();
      streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":42}' }));
      tabs.hide(true);
      await new Promise<void>((resolve) => setImmediate(resolve));
      const initial = tabs.checks();

      // The first query sampled a full pool. A window leaves before
      // its answer arrives, so the stream can stay connected.
      tabs.change(5 - slot);
      for (let i = 0; i < 59; i++) tabs.change(4 - slot);
      assert.equal(tabs.checks(), initial + 1);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(tabs.checks(), initial + 2);
      assert.equal(streams[0]!.closed, false);
      assert.equal(tabs.channels.size, 1);

      tabs.change(4 - slot);
      tabs.change(5 - slot);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(tabs.checks(), initial + 4);
      assert.equal(streams[0]!.closed, true);
      assert.equal(tabs.channels.size, 0);
      tabs.hide(false);
      assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=42");
      stop();
    });
  }
});

test("a confirmed full pool yields even if notifications keep arriving", async () => {
  await withBrowserWindow(async () => {
    const tabs = countedWindows(0);
    const stop = subscribeWorkbenchSse(() => {});
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    const initial = tabs.checks();
    const query = window.navigator.locks.query.bind(window.navigator.locks);
    Object.assign(window.navigator.locks, { query: async () => {
      const result = await query();
      if (tabs.checks() < initial + 5) tabs.change(5);
      return result;
    } });
    tabs.change(5);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.checks(), initial + 2);
    assert.equal(MockEventSource.instances[0]!.closed, true);
    assert.equal(tabs.active.size, 0);
    assert.equal(tabs.channels.size, 0);
    stop();
  });
});

test("a late window count cannot park a returned stream or leak a watcher after cleanup", async () => {
  await withBrowserWindow(async () => {
    const tabs = countedWindows();
    const stop = subscribeWorkbenchSse(() => {});
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    tabs.change(3);
    tabs.hide(false);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(MockEventSource.instances.length, 1);
    assert.equal(MockEventSource.instances[0]!.closed, false);
    assert.equal(tabs.channels.size, 0);
    tabs.change(2);
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.channels.size, 1);
    stop();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.channels.size, 0);
    assert.equal(tabs.active.size, 0);
  });
});

test("denied notifications keep an available hidden slot until return", async () => {
  await withBrowserWindow(async () => {
    const tabs = countedWindows();
    Object.assign(window, {
      BroadcastChannel: class {
        constructor() { throw new Error("denied"); }
      },
    });
    const stop = subscribeWorkbenchSse(() => {});
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.active.size, 1);
    assert.equal(MockEventSource.instances[0]!.closed, false);
    tabs.hide(false);
    stop();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.active.size, 0);
  });
});

test("a silent handoff without messaging rechecks a near-full pool once", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const tabs = countedWindows(0);
    Object.assign(window, { BroadcastChannel: undefined });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":42}' }));
    tabs.change(4);
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.checks(), 1);
    assert.equal(streams[0]!.closed, false);
    // Another window registers after this one hid. No SSE event follows.
    tabs.change(5);
    t.mock.timers.tick(250);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.checks(), 2);
    assert.equal(tabs.active.size, 0);
    assert.equal(streams[0]!.closed, true);
    tabs.hide(false);
    assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=42");
    stop();
  });
});

test("silent handoff checks do not poll, survive cleanup or park a returned window", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
    const tabs = countedWindows(0);
    Object.assign(window, { BroadcastChannel: undefined });
    const stop = subscribeWorkbenchSse(() => {});
    tabs.change(4);
    tabs.hide(true);
    await settle();
    t.mock.timers.tick(250);
    await settle();
    assert.equal(tabs.checks(), 2);
    t.mock.timers.tick(60_000);
    await settle();
    assert.equal(tabs.checks(), 2);
    tabs.hide(false);
    tabs.hide(true);
    await settle();
    tabs.change(5);
    t.mock.timers.tick(250);
    tabs.hide(false);
    await settle();
    assert.equal(tabs.checks(), 4);
    assert.equal(MockEventSource.instances.length, 1);
    assert.equal(MockEventSource.instances[0]!.closed, false);
    tabs.change(4);
    tabs.hide(true);
    await settle();
    stop();
    t.mock.timers.tick(60_000);
    await settle();
    assert.equal(tabs.checks(), 5);
    assert.equal(tabs.active.size, 0);
  });
});

test("without a channel, hidden events recheck locks and preserve the last buffered cursor", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const tabs = countedWindows(1);
    Object.assign(window, { BroadcastChannel: undefined });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    assert.equal(tabs.reservations.length, 1);
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    t.mock.timers.tick(60_000);
    streams[0]!.onmessage?.(new MessageEvent("message", { data: "invalid" }));
    assert.equal(tabs.checks(), 1);
    assert.equal(streams[0]!.closed, false);

    // The first count has already sampled the old occupancy. A burst
    // before its promise settles needs just one follow-up count.
    const update = (seq: number) => streams[0]!.onmessage?.(new MessageEvent("message", {
      data: JSON.stringify({ seq, topic: "portfolio.updated" }),
    }));
    update(1);
    tabs.change(4);
    for (let seq = 2; seq <= 100; seq++) update(seq);
    assert.equal(tabs.checks(), 2);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.checks(), 3);
    assert.equal(streams[0]!.closed, true);
    assert.equal(tabs.active.size, 0);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    tabs.hide(false);
    assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=100");
    streams[1]!.emitOpen();
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    streams[1]!.onmessage?.(new MessageEvent("message", { data: '{"seq":101}' }));
    assert.equal(tabs.checks(), 3);
    stop();
  });
});

test("a failed channel post cannot let late event counts park a returned window", async () => {
  await withBrowserWindow(async () => {
    const tabs = countedWindows(0);
    Object.assign(window, {
      BroadcastChannel: class {
        postMessage() { throw new Error("denied"); }
        close() {}
      },
    });
    const stop = subscribeWorkbenchSse(() => {});
    const stream = MockEventSource.instances[0]!;
    tabs.hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    const update = () => stream.onmessage?.(new MessageEvent("message", { data: '{"seq":2}' }));
    tabs.change(-1);
    update();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(stream.closed, false);
    tabs.change(5);
    update();
    update();
    tabs.hide(false);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(stream.closed, false);
    assert.equal(tabs.checks(), 3);
    assert.equal(MockEventSource.instances.length, 1);
    stop();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tabs.active.size, 0);
  });
});

test("a fourth hidden HTTP/1.1 stream yields its socket and resumes from the last buffered event", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const tried = new Set<string>();
    const hide = backgroundTabs(async (name, options, use) => {
      assert.equal(options.ifAvailable, true);
      tried.add(name);
      await use(null);
    });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    hydratePortfolioCache({ ok: true, source: "live", data: makePortfolio("10") });
    streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":17}' }));
    hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(tried.size, 3);
    assert.equal(streams[0]!.closed, true);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    assert.equal(getCachedPortfolio(), null);
    streams[0]!.emitOpen();
    streams[0]!.emitError();
    t.mock.timers.tick(60_000);
    assert.equal(streams.length, 1);
    hide(false);
    hide(false);
    assert.equal(streams.length, 2);
    assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=17");
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    streams[1]!.emitOpen();
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    stop();
    hide(true);
    hide(false);
    assert.equal(streams.length, 2);
  });
});

test("a tab opened in the background cancels a pending network retry when it yields", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(async () => {
    const hide = backgroundTabs(async (_name, _options, use) => use(null));
    hide(true);
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitError();
    await new Promise<void>((resolve) => setImmediate(resolve));
    t.mock.timers.tick(60_000);
    assert.equal(streams.length, 1);
    hide(false);
    assert.equal(streams.length, 2);
    streams[1]!.emitError();
    t.mock.timers.tick(2 * SSE_INITIAL_RECONNECT_MS);
    assert.equal(streams.length, 3);
    stop();
  });
});

test("an available background slot keeps the stream and releases on return or cleanup", async () => {
  await withBrowserWindow(async () => {
    let held = 0;
    const hide = backgroundTabs(async (_name, _options, use) => {
      held++;
      await use({});
      held--;
    });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    const stopSecond = subscribeWorkbenchSse(() => {});
    hide(true);
    hide(true);
    stopSecond();
    assert.equal(held, 1);
    hide(false);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(held, 0);
    assert.equal(streams.length, 1);
    assert.equal(streams[0]!.closed, false);
    hide(true);
    stop();
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(held, 0);
    assert.equal(streams[0]!.closed, true);
  });
});

test("rapid return, denied locks, and multiplexed streams leave the visible connection intact", async () => {
  await withBrowserWindow(async () => {
    let calls = 0;
    const hide = backgroundTabs(async (_name, _options, use) => {
      if (++calls === 1) await use(null);
      else throw new Error("denied");
    });
    const stop = subscribeWorkbenchSse(() => {});
    hide(true);
    hide(false);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(calls, 1);
    hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(calls, 2);
    assert.equal(MockEventSource.instances[0]!.closed, false);
    stop();
    const hideH2 = backgroundTabs(async () => { calls++; }, "h2");
    const stopH2 = subscribeWorkbenchSse(() => {});
    hideH2(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(calls, 2);
    assert.equal(MockEventSource.instances[1]!.closed, false);
    stopH2();
  });
});

test("unlocked streams verify occupancy before counting higher-priority peers", async () => {
  await withBrowserWindow(async () => {
    const hide = backgroundTabs(async () => { throw new Error("denied"); });
    Object.assign(window.navigator.locks, { query: async () => { throw new Error("denied"); } });
    const channels: Channel[] = [];
    class Channel {
      closed = false;
      messages: unknown[] = [];
      onmessage?: (event: { data: unknown }) => void;
      constructor() { channels.push(this); }
      postMessage(value: unknown) { this.messages.push(value); }
      close() { this.closed = true; }
      receive(data: unknown) { this.onmessage?.({ data }); }
    }
    Object.assign(window, { BroadcastChannel: Channel });
    const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitOpen();
    streams[0]!.onmessage?.(new MessageEvent("message", { data: '{"seq":19}' }));
    await settle();
    const visible = channels[0]!;
    visible.receive({ probe: "a", round: 1 });
    const reply = visible.messages[1] as { peer: string };
    assert.equal(typeof reply.peer, "string");
    assert.deepEqual(visible.messages[0], { probe: `all-${reply.peer}`, round: 0 });
    assert.deepEqual(reply, { reply: "a", round: 1, peer: reply.peer });
    for (const peer of ["a", "b", "c", "d", "d"]) {
      visible.receive({ reply: `all-${reply.peer}`, round: 0, peer });
    }
    assert.equal(visible.messages.length, 2);
    for (const peer of ["e", "f"]) visible.receive({ reply: `all-${reply.peer}`, round: 0, peer });
    assert.deepEqual(visible.messages.slice(2), [null]);
    assert.equal(streams[0]!.closed, false);
    hide(true);
    await settle();
    assert.equal(visible.closed, true);
    const hidden = channels[1]!;
    const occupancy = hidden.messages[0] as { probe: string };
    // Older hidden windows answer probes that sort above their numeric IDs.
    assert.ok(occupancy.probe[0]! > "9");
    hidden.receive({ probe: "all-1", round: 0 });
    assert.equal(hidden.messages.length, 2);
    for (const peer of ["a", "b", "c", "d", "e"]) {
      hidden.receive({ reply: occupancy.probe, round: 0, peer });
    }
    assert.equal(streams[0]!.closed, false);
    assert.equal(hidden.messages[2], null);
    const { probe } = hidden.messages[3] as { probe: string };
    assert.deepEqual(hidden.messages[1], { reply: "all-1", round: 0, peer: probe });
    assert.deepEqual(hidden.messages[3], { probe, round: 1 });
    hidden.receive({ reply: occupancy.probe, round: 0, peer: "late" });
    assert.equal(hidden.messages.length, 4);
    hidden.receive(null);
    const round = 2;
    assert.deepEqual(hidden.messages[4], { probe, round });
    // Only a lower-ranked hidden peer should receive an answer.
    hidden.receive({ probe: "!", round: 3 });
    assert.equal(hidden.messages.length, 5);
    hidden.receive({ probe: "~", round: 3 });
    assert.deepEqual(hidden.messages.at(-1), { reply: "~", round: 3, peer: probe });
    hidden.receive({ reply: probe, round: 1, peer: "old" });
    hidden.receive({ reply: "other", round, peer: "wrong" });
    for (const peer of ["a", "b", "c", "d", "d"]) hidden.receive({ reply: probe, round, peer });
    assert.equal(streams[0]!.closed, false);
    hidden.receive({ reply: probe, round, peer: "e" });
    assert.equal(hidden.closed, true);
    assert.equal(streams[0]!.closed, true);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    hide(false);
    await settle();
    assert.equal(streams[1]!.url, "/api/hpm/v1/events?last_event_id=19");
    streams[1]!.emitOpen();
    hidden.receive({ reply: probe, round, peer: "late" });
    assert.equal(streams[1]!.closed, false);
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    stop();
    assert.ok(channels.every((channel) => channel.closed));
  });
});

test("missing locks and denied messaging preserve a quiet hidden connection", async () => {
  await withBrowserWindow(async () => {
    const hide = backgroundTabs(async () => {});
    Object.assign(window.navigator, { locks: undefined });
    Object.assign(window, {
      BroadcastChannel: class {
        constructor() { throw new Error("denied"); }
      },
    });
    const stop = subscribeWorkbenchSse(() => {});
    hide(true);
    await new Promise<void>((resolve) => setImmediate(resolve));
    hide(false);
    assert.equal(MockEventSource.instances.length, 1);
    assert.equal(MockEventSource.instances[0]!.closed, false);
    stop();
  });
});

test("browser online retries a disconnected stream once, keeping the cache offline until open", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const browser = Object.assign(new EventTarget(), { navigator: { onLine: false } });
    Object.assign(globalThis, { window: browser });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    let refreshes = 0;
    const unsubscribe = subscribePortfolioInvalidation(() => { refreshes += 1; });
    streams[0]!.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS / 2);
    browser.navigator.onLine = true;
    browser.dispatchEvent(new Event("online"));
    browser.dispatchEvent(new Event("online"));
    assert.equal(streams.length, 2);
    assert.equal(isWorkbenchCacheSseDegraded(), true);
    assert.equal(refreshes, 0);
    // Crossing the scheduled retry while the new connection is pending
    // must not start a second stream.
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS);
    assert.equal(streams.length, 2);
    streams[1]!.emitOpen();
    assert.equal(isWorkbenchCacheSseDegraded(), false);
    assert.equal(refreshes, 1);
    browser.dispatchEvent(new Event("online"));
    t.mock.timers.tick(2 * SSE_INITIAL_RECONNECT_MS);
    assert.equal(streams.length, 2);
    unsubscribe();
    stop();
  });
});

test("a failed online hint preserves the retry deadline and ordinary backoff", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withBrowserWindow(() => {
    const browser = Object.assign(new EventTarget(), { navigator: { onLine: false } });
    Object.assign(globalThis, { window: browser });
    const stop = subscribeWorkbenchSse(() => {});
    const streams = MockEventSource.instances;
    streams[0]!.emitError();
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS / 2);
    browser.navigator.onLine = true;
    browser.dispatchEvent(new Event("online"));
    assert.equal(streams.length, 2);
    streams[1]!.emitError();
    browser.dispatchEvent(new Event("online"));
    t.mock.timers.tick(SSE_INITIAL_RECONNECT_MS / 2 - 1);
    assert.equal(streams.length, 2);
    t.mock.timers.tick(1);
    assert.equal(streams.length, 3);
    streams[2]!.emitError();
    browser.dispatchEvent(new Event("online"));
    t.mock.timers.tick(2 * SSE_INITIAL_RECONNECT_MS - 1);
    assert.equal(streams.length, 3);
    t.mock.timers.tick(1);
    assert.equal(streams.length, 4);
    browser.navigator.onLine = false;
    streams[3]!.emitError();
    stop();
    browser.navigator.onLine = true;
    browser.dispatchEvent(new Event("online"));
    t.mock.timers.tick(4 * SSE_INITIAL_RECONNECT_MS);
    assert.equal(streams.length, 4);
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

test("desk preview never seeds the shared Rail Map, even on repeated hydration", async () => {
  await withBrowserWindow(() => {
    const preview: ApiResult<LatestReviewPayload> = {
      ok: true,
      source: "live",
      data: makeReview(10),
    };
    const fresh: ApiResult<LatestReviewPayload> = {
      ok: true,
      source: "live",
      data: makeReview(12),
    };
    for (let render = 0; render < 2; render++) {
      assert.deepEqual(reconcileInitialLatestReview(preview, "desk-preview"), {
        result: preview,
        clockAnchor: null,
        shouldFetch: true,
      });
      assert.equal(getCachedLatestReviewEntry(), null);
      assert.equal(reconcileInitialLatestReview(null).shouldFetch, true);
    }
    hydrateLatestReviewCache(fresh);
    assert.equal(reconcileInitialLatestReview(preview, "desk-preview").result, fresh);
    assert.equal(reconcileInitialLatestReview(null).result, fresh);
    invalidateLatestReviewCache();
    assert.equal(reconcileInitialLatestReview(preview, "desk-preview").result, null);
  });
});
