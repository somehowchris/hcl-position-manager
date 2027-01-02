import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import {
  allowWorkbenchSseRelease,
  onWorkbenchDisconnect,
  onWorkbenchEvent,
  onWorkbenchReconnect,
  resetWorkbenchSseForTest,
  subscribeWorkbenchSse,
} from "./sse-store";
import { createInvalidationRefresh } from "./useInvalidationRefresh";
import {
  fetchPortfolioCached,
  getCachedPortfolio,
  getPortfolioCacheVersion,
  invalidatePortfolioCache,
  resetWorkbenchCache,
  subscribePortfolioInvalidation,
} from "./workbenchCache";
import type { ApiResult, PortfolioData } from "./types";

class FakeEventSource {
  static all: FakeEventSource[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string; lastEventId: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;

  constructor(readonly url: string) {
    FakeEventSource.all.push(this);
  }
  addEventListener(): void {}
  close(): void {
    this.closed = true;
  }
  send(event: string, seq: number): void {
    this.onmessage?.({ data: JSON.stringify({ event, seq }), lastEventId: String(seq) });
  }
}

/** One fake tab: the topbar's subscription and a log of what the rest of the app is told. */
function openTab(
  t: TestContext,
  { hidden = false, mayRelease = true, beforeStore = () => {} }: {
    hidden?: boolean;
    /** `null`: the shell has said nothing. */
    mayRelease?: boolean | null;
    beforeStore?: () => void;
  } = {},
) {
  const page = Object.assign(new EventTarget(), { hidden });
  const windowEvents = new EventTarget();
  const frames: (() => void)[] = [];
  const g = globalThis as Record<string, unknown>;
  const stubs: Record<string, unknown> = {
    window: globalThis,
    document: page,
    EventSource: FakeEventSource,
    requestAnimationFrame: (cb: () => void) => frames.push(cb),
    addEventListener: windowEvents.addEventListener.bind(windowEvents),
    removeEventListener: windowEvents.removeEventListener.bind(windowEvents),
  };
  const previous = Object.keys(stubs).map((key) => [key, g[key]] as const);
  Object.assign(g, stubs);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  let asleep = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(Date, "now", () => now + asleep);
  FakeEventSource.all = [];
  t.after(() => {
    resetWorkbenchCache();
    resetWorkbenchSseForTest();
    for (const [key, value] of previous) {
      if (value === undefined) delete g[key];
      else g[key] = value;
    }
  });

  const told: string[] = [];
  beforeStore();
  onWorkbenchReconnect(() => told.push("reconnect"));
  onWorkbenchDisconnect(() => told.push("disconnect"));
  onWorkbenchEvent("portfolio.updated", () => told.push("event"));
  if (mayRelease !== null) allowWorkbenchSseRelease(mayRelease);
  const unsubscribe = subscribeWorkbenchSse(() => {});
  const stream = () => FakeEventSource.all.at(-1)!;
  const wait = (ms: number) => {
    now += ms;
    t.mock.timers.tick(ms);
  };
  return {
    told,
    /** What was told since the last call. */
    news: () => told.splice(0),
    unsubscribe,
    streams: FakeEventSource.all,
    stream,
    openStreams: () => FakeEventSource.all.filter((es) => !es.closed).length,
    wait,
    /** Time passes, but no timer fires. */
    freeze: (ms: number) => { now += ms; },
    /** The machine sleeps: only the wall clock moves on. */
    sleep: (ms: number) => { asleep += ms; },
    restore: (persisted: boolean) => windowEvents.dispatchEvent(Object.assign(new Event("pageshow"), { persisted })),
    goOnline: () => windowEvents.dispatchEvent(new Event("online")),
    paint: () => { for (const cb of frames.splice(0)) cb(); },
    /** Open the stream and keep it for as long as the grace for hidden tabs requires. */
    settle: () => {
      stream().onopen?.();
      wait(5_000);
    },
    setHidden: (value: boolean) => {
      page.hidden = value;
      page.dispatchEvent(new Event("visibilitychange"));
    },
  };
}

// Must stay first: it needs the store as the module created it.
test("only a page that was said to be display-only releases its stream", (t) => {
  const tab = openTab(t, { mayRelease: null });
  tab.setHidden(true);
  assert.equal(tab.openStreams(), 1);
});

test("a glance at another tab keeps the stream and refetches nothing", (t) => {
  const tab = openTab(t);
  tab.settle();
  for (let i = 0; i < 20; i++) {
    tab.setHidden(true);
    tab.wait(4_999);
    tab.setHidden(false);
    tab.wait(1);
  }
  tab.wait(60_000);
  assert.equal(tab.streams.length, 1);
  assert.equal(tab.openStreams(), 1);
  assert.deepEqual(tab.news(), []);
});

test("events received during such a glance are delivered, as before", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.setHidden(true);
  tab.stream().send("portfolio.updated", 7);
  tab.wait(1_000);
  tab.setHidden(false);
  tab.paint();
  assert.deepEqual(tab.news(), ["event"]);
});

test("a tab hidden for longer gives up its connection and refetches once when shown", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.stream().send("heartbeat", 41);
  tab.paint();
  tab.setHidden(true);
  tab.wait(5_000);
  assert.equal(tab.openStreams(), 0);
  assert.deepEqual(tab.news(), ["disconnect"]);
  tab.wait(600_000);
  assert.equal(tab.streams.length, 1, "a hidden tab must not reconnect");

  tab.setHidden(false);
  assert.equal(tab.openStreams(), 1);
  assert.equal(tab.stream().url, "/api/hpm/v1/events", "an old cursor could make the server withhold events");
  assert.deepEqual(tab.news(), [], "a refetch before the stream is open could miss events");
  tab.stream().onopen?.();
  assert.deepEqual(tab.news(), ["reconnect"]);
  tab.wait(60_000);
  assert.deepEqual(tab.news(), []);
});

test("flipping through tabs leaves no stream behind in the ones just passed", (t) => {
  const tab = openTab(t);
  for (let i = 0; i < 10; i++) {
    tab.stream().onopen?.();
    tab.wait(200);
    tab.setHidden(true);
    assert.equal(tab.openStreams(), 0);
    tab.setHidden(false);
    assert.equal(tab.openStreams(), 1);
  }
  assert.equal(tab.streams.length, 11, "one connection attempt per visit");
});

test("a tab opened in the background connects when it is first shown and then refetches", (t) => {
  const tab = openTab(t, { hidden: true });
  tab.wait(60_000);
  assert.equal(tab.streams.length, 0);
  tab.news();
  tab.setHidden(false);
  tab.stream().onopen?.();
  assert.deepEqual(tab.news(), ["reconnect"]);
});

test("a return whose stream fails is an ordinary outage with the usual backoff", (t) => {
  const tab = openTab(t, { hidden: true });
  tab.news();
  tab.setHidden(false);
  tab.stream().onerror?.();
  assert.deepEqual(tab.news(), ["disconnect"], "nobody may be told of a reconnect that did not happen");
  tab.wait(1_000);
  assert.equal(tab.streams.length, 2);
  tab.stream().onopen?.();
  assert.deepEqual(tab.news(), ["reconnect"]);
});

for (const pause of ["freeze", "sleep"] as const) {
  test(`a return after the grace counts as one even if the timer never fired (${pause})`, (t) => {
    const tab = openTab(t);
    tab.settle();
    tab.setHidden(true);
    tab[pause](5_000);
    assert.equal(tab.openStreams(), 1);
    tab.setHidden(false);
    assert.equal(tab.streams.length, 2);
    assert.equal(tab.openStreams(), 1);
    assert.deepEqual(tab.news(), ["disconnect"]);
    tab.stream().onopen?.();
    tab.wait(60_000);
    assert.deepEqual(tab.news(), ["reconnect"]);
  });
}

for (const order of ["pageshow first", "visibility first"] as const) {
  test(`a page restored from the back/forward cache reconnects once, however short the visit (${order})`, (t) => {
    const tab = openTab(t);
    tab.settle();
    tab.setHidden(true);
    tab.freeze(100);
    if (order === "pageshow first") tab.restore(true);
    tab.setHidden(false);
    if (order === "visibility first") tab.restore(true);
    assert.equal(tab.streams.length, 2);
    assert.equal(tab.openStreams(), 1);
    tab.stream().onopen?.();
    assert.deepEqual(tab.news(), ["disconnect", "reconnect"]);
  });
}

test("an ordinary pageshow changes nothing", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.restore(false);
  assert.equal(tab.streams.length, 1);
  assert.deepEqual(tab.news(), []);
});

test("a page that may not release its stream keeps it, whatever happens to the tab", (t) => {
  const tab = openTab(t, { mayRelease: false });
  tab.setHidden(true);
  tab.setHidden(false);
  tab.settle();
  tab.setHidden(true);
  tab.wait(600_000);
  tab.setHidden(false);
  tab.restore(true);
  assert.equal(tab.streams.length, 1);
  assert.equal(tab.openStreams(), 1);
  assert.deepEqual(tab.news(), []);
});

test("such a page connects in a background tab and retries an outage there", (t) => {
  const tab = openTab(t, { hidden: true, mayRelease: false });
  assert.equal(tab.openStreams(), 1);
  tab.stream().onerror?.();
  tab.wait(1_000);
  assert.equal(tab.streams.length, 2);
});

test("a navigation to Review that finishes in a hidden tab takes the stream back at once", (t) => {
  const tab = openTab(t);
  tab.setHidden(true);
  assert.equal(tab.openStreams(), 0);
  tab.news();
  allowWorkbenchSseRelease(false);
  assert.equal(tab.openStreams(), 1);
  tab.stream().onopen?.();
  assert.deepEqual(tab.news(), ["reconnect"]);
});

test("a navigation to Review during the grace keeps the stream for good", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.setHidden(true);
  allowWorkbenchSseRelease(false);
  tab.wait(600_000);
  tab.setHidden(false);
  assert.equal(tab.streams.length, 1);
  assert.equal(tab.openStreams(), 1);
  assert.deepEqual(tab.news(), []);
});

test("a navigation away from Review that finishes in a hidden tab releases the stream", (t) => {
  const tab = openTab(t, { mayRelease: false });
  tab.settle();
  tab.setHidden(true);
  allowWorkbenchSseRelease(true);
  assert.equal(tab.openStreams(), 0);
});

test("a tab hidden during an outage stops retrying, and tries at once when shown", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.stream().onerror?.();
  tab.setHidden(true);
  tab.wait(600_000);
  assert.equal(tab.streams.length, 1);
  tab.setHidden(false);
  assert.equal(tab.streams.length, 2);
});

test("coming back online reconnects a tab on screen, but not one that gave its stream up", (t) => {
  Object.defineProperty(navigator, "onLine", { configurable: true, value: false });
  t.after(() => { delete (navigator as { onLine?: boolean }).onLine; });
  const tab = openTab(t);
  tab.settle();
  tab.stream().onerror?.();
  tab.goOnline();
  assert.equal(tab.streams.length, 2);
  tab.stream().onerror?.();
  tab.setHidden(true);
  tab.goOnline();
  tab.wait(60_000);
  assert.equal(tab.streams.length, 2);
  tab.setHidden(false);
  assert.equal(tab.streams.length, 3);
});

test("a stream lost during the grace is retried only until the grace ends", (t) => {
  const tab = openTab(t);
  tab.settle();
  tab.setHidden(true);
  tab.stream().onerror?.();
  tab.wait(1_000);
  assert.equal(tab.streams.length, 2);
  tab.wait(600_000);
  assert.equal(tab.openStreams(), 0);
  assert.equal(tab.streams.length, 2);
});

for (const end of ["hide", "unsubscribe"] as const) {
  test(`${end} during a return cancels what was pending`, (t) => {
    const tab = openTab(t, { hidden: true });
    tab.setHidden(false);
    if (end === "hide") tab.setHidden(true);
    else tab.unsubscribe();
    tab.news();
    tab.wait(600_000);
    assert.equal(tab.openStreams(), 0);
    assert.deepEqual(tab.news(), []);
  });
}

test("without a listener the store ignores visibility, and the next one starts afresh", (t) => {
  const tab = openTab(t);
  tab.unsubscribe();
  tab.setHidden(true);
  tab.setHidden(false);
  assert.equal(tab.streams.length, 1);
  subscribeWorkbenchSse(() => {});
  assert.equal(tab.streams.length, 2);
});

/** The document calls listeners in mount order, so the store can hear of a change first or last. */
for (const first of ["store", "view"] as const) {
  test(`Rails and Positions read nothing while hidden and end up fresh (${first} listens first)`, async (t) => {
    const reads: { signal: AbortSignal; version: number; finish: () => void }[] = [];
    const scheduler = createInvalidationRefresh(
      getPortfolioCacheVersion,
      async (signal, _canDisplay, version) => {
        await fetchPortfolioCached(() => new Promise<ApiResult<PortfolioData>>((resolve) => {
          const data = { baseCurrency: `read ${reads.length}` } as PortfolioData;
          reads.push({ signal, version, finish: () => resolve({ ok: true, source: "live", data }) });
        }));
      },
      { invalidate: invalidatePortfolioCache },
    );
    const onVisibility = () => scheduler.visibilityChanged(document.hidden);
    const mountView = () => {
      subscribePortfolioInvalidation(scheduler.invalidate);
      onWorkbenchDisconnect(() => scheduler.connectionChanged("offline"));
      onWorkbenchReconnect(() => scheduler.connectionChanged("online"));
      document.addEventListener("visibilitychange", onVisibility);
    };
    const tab = openTab(t, { beforeStore: first === "view" ? mountView : undefined });
    if (first === "store") mountView();
    tab.stream().onopen?.();

    tab.setHidden(true);
    tab.wait(60_000);
    assert.equal(reads.length, 0);

    tab.setHidden(false);
    tab.wait(20);
    tab.stream().onopen?.();
    tab.wait(100);
    const open = reads.filter((read) => !read.signal.aborted);
    assert.equal(open.length, 1);
    assert.ok(reads.length <= 2);
    for (const read of reads) read.finish();
    await new Promise<void>((done) => setImmediate(done));
    assert.equal(open[0]!.version, getPortfolioCacheVersion());
    assert.equal(getCachedPortfolio()?.data.baseCurrency, `read ${reads.indexOf(open[0]!)}`);
    scheduler.reset();
  });
}
