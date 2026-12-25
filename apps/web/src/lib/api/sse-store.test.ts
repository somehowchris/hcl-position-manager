import assert from "node:assert/strict";
import test from "node:test";
import {
  GlacierSseStore,
  MAX_RECENT_EVENTS,
  RECONNECT_MAX_DELAY_MS,
  computeReconnectDelayMs,
  normalizeSseEventPayload,
  type EventSourceLike,
} from "./sse-store";

class FakeEventSource implements EventSourceLike {
  public readonly url: string;
  public closed = false;
  public onopen: ((ev: Event) => unknown) | null = null;
  public onmessage: ((ev: MessageEvent<string>) => unknown) | null = null;
  public onerror: ((ev: Event) => unknown) | null = null;
  private readonly listeners = new Map<string, Array<(ev: Event) => void>>();

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (ev: Event) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  emitOpen(): void {
    this.onopen?.({} as Event);
  }

  emitError(): void {
    this.onerror?.({} as Event);
  }

  emitNamed(topic: string, data: string, lastEventId = ""): void {
    const ev = { data, lastEventId } as MessageEvent<string>;
    for (const cb of this.listeners.get(topic) ?? []) {
      cb(ev);
    }
  }

  emitDefaultMessage(data: string, lastEventId = ""): void {
    this.onmessage?.({ data, lastEventId } as MessageEvent<string>);
  }

  close(): void {
    this.closed = true;
  }
}

test("normalizeSseEventPayload supports both hpm-api StreamEventEnvelope and legacy flat fields", () => {
  // Canonical hpm-api StreamEventEnvelope wire shape
  const canonical = normalizeSseEventPayload(
    JSON.stringify({
      schema_version: "1.0.0",
      seq: 42,
      event: "portfolio.updated",
      timestamp_unix_ms: 1795876200999,
      data: {
        chain: "Base",
        block_number: 54218400,
        summary: "Pinned Base #54,218,400",
      },
    }),
    "42",
    "portfolio.updated",
    1,
    1700000000,
  );
  assert.deepEqual(canonical, {
    id: "42",
    topic: "portfolio.updated",
    timestampUnixSecs: 1795876200,
    summary: "Pinned Base #54,218,400",
    blockNumber: 54218400,
    chain: "Base",
  });

  // Legacy flat wire shape
  const legacy = normalizeSseEventPayload(
    JSON.stringify({
      id: "legacy-9",
      event_type: "snapshot.pinned",
      timestamp_unix_secs: 1795876111,
      block_number: 21402881,
      chain: "Ethereum Mainnet",
      message: "Legacy snapshot pinned",
    }),
    "",
    undefined,
    2,
    1700000000,
  );
  assert.deepEqual(legacy, {
    id: "legacy-9",
    topic: "snapshot.pinned",
    timestampUnixSecs: 1795876111,
    summary: "Legacy snapshot pinned",
    blockNumber: 21402881,
    chain: "Ethereum Mainnet",
  });

  // Non-JSON keepalive comments return null
  assert.equal(normalizeSseEventPayload(": keepalive", "", undefined, 3, 1700000000), null);
});

test("GlacierSseStore caps background-tab burst to MAX_RECENT_EVENTS while preserving count, block, and coalesced topics", () => {
  const sources: FakeEventSource[] = [];
  const rafQueue: Array<{ id: number; cb: () => void; canceled: boolean }> = [];
  let nextRafId = 1;

  const store = new GlacierSseStore({
    createEventSource: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    scheduleRaf: (cb) => {
      const entry = { id: nextRafId++, cb, canceled: false };
      rafQueue.push(entry);
      return entry.id;
    },
    cancelRaf: (id) => {
      const entry = rafQueue.find((r) => r.id === id);
      if (entry) entry.canceled = true;
    },
  });

  let portfolioHits = 0;
  let simHits = 0;
  const unsubPortfolio = store.onTopic("portfolio.updated", () => {
    portfolioHits += 1;
  });
  const unsubSim = store.onTopic("simulation.completed", () => {
    simHits += 1;
  });
  const unsubStore = store.subscribe(() => undefined);

  assert.equal(sources.length, 1);
  const es = sources[0]!;
  es.emitOpen();

  // Burst 5,000 events while RAF is paused (background tab)
  for (let i = 1; i <= 5_000; i += 1) {
    const topic = i === 100 ? "simulation.completed" : "portfolio.updated";
    es.emitNamed(
      topic,
      JSON.stringify({
        schema_version: "1.0.0",
        seq: i,
        event: topic,
        timestamp_unix_ms: 1795876200000 + i * 1000,
        data:
          i === 4990
            ? { chain: "Base", block_number: 54218499, summary: "Block pinned" }
            : { summary: `Event #${i}` },
      }),
      String(i),
    );
  }

  // Only one RAF callback should be scheduled for the entire burst
  assert.equal(rafQueue.length, 1);
  rafQueue[0]!.cb();

  const snap = store.getSnapshot();
  assert.equal(snap.connected, true);
  assert.equal(snap.mode, "live");
  assert.equal(snap.eventCount, 5_000);
  assert.equal(snap.lastEventId, "5000");
  // Block/chain from event #4990 preserved even though trailing events omitted them
  assert.equal(snap.latestBlock, 54218499);
  assert.equal(snap.latestChain, "Base");
  assert.equal(snap.recentEvents.length, MAX_RECENT_EVENTS);
  assert.equal(snap.recentEvents[0]?.id, "5000");
  assert.equal(snap.recentEvents[MAX_RECENT_EVENTS - 1]?.id, String(5_000 - MAX_RECENT_EVENTS + 1));
  // Coalesced topic callbacks fire once each per frame, even for evicted event #100
  assert.equal(portfolioHits, 1);
  assert.equal(simHits, 1);

  unsubPortfolio();
  unsubSim();
  unsubStore();
});

test("GlacierSseStore reconnects with bounded exponential backoff, resets on open, pauses while hidden, and tears down cleanly", () => {
  const sources: FakeEventSource[] = [];
  const timers: Array<{ id: number; delay: number; cb: () => void; cleared: boolean; fired: boolean }> = [];
  let nextTimerId = 1;
  let hidden = false;

  const store = new GlacierSseStore({
    createEventSource: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    setTimer: (cb, delay) => {
      const entry = { id: nextTimerId++, delay, cb, cleared: false, fired: false };
      timers.push(entry);
      return entry.id as unknown as ReturnType<typeof setTimeout>;
    },
    clearTimer: (id) => {
      const entry = timers.find((t) => t.id === (id as unknown as number));
      if (entry) entry.cleared = true;
    },
    // Midpoint random -> deterministic exact exponential sequence 1s, 2s, 4s, 8s, 16s, 30s
    random: () => 0.5,
    isDocumentHidden: () => hidden,
  });

  const unsub = store.subscribe(() => undefined);
  assert.equal(sources.length, 1);
  assert.equal(sources[0]!.url, "/api/hpm/v1/events");

  // Open and deliver a numeric cursor event
  sources[0]!.emitOpen();
  assert.equal(store.getSnapshot().connected, true);
  sources[0]!.emitNamed(
    "heartbeat",
    JSON.stringify({ seq: 77, event: "heartbeat", timestamp_unix_ms: 1795876200000 }),
    "77",
  );

  // Trigger repeated disconnects without onopen to verify 1s -> 2s -> 4s -> 8s -> 16s -> 30s -> 30s
  const expectedDelays = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000];
  for (let i = 0; i < expectedDelays.length; i += 1) {
    const current: FakeEventSource = sources[sources.length - 1]!;
    current.emitError();
    assert.equal(current.closed, true);
    assert.equal(store.getSnapshot().connected, false);
    assert.equal(store.getSnapshot().mode, "offline");

    const pending = timers[timers.length - 1]!;
    assert.equal(pending.cleared, false);
    assert.equal(pending.delay, expectedDelays[i]);

    pending.fired = true;
    pending.cb();
    assert.equal(sources.length, i + 2);
    assert.equal(sources[sources.length - 1]!.url, "/api/hpm/v1/events?last_event_id=77");
  }

  // Successful open resets backoff back to 1s
  const recovered: FakeEventSource = sources[sources.length - 1]!;
  recovered.emitOpen();
  assert.equal(store.getSnapshot().connected, true);
  assert.equal(store.getSnapshot().mode, "live");

  recovered.emitError();
  const afterResetTimer = timers[timers.length - 1]!;
  assert.equal(afterResetTimer.delay, 1_000, "backoff must reset to 1s after onopen");

  // Unsubscribing while a reconnect timer is pending MUST cancel the timer cleanly
  unsub();
  assert.equal(afterResetTimer.cleared, true, "teardown must clear pending reconnect timer");
  const activeTimers = timers.filter((t) => !t.cleared && !t.fired);
  assert.equal(activeTimers.length, 0);

  // Hidden tab pauses reconnect scheduling until visible again
  hidden = true;
  const unsub2 = store.subscribe(() => undefined);
  const hiddenEs = sources[sources.length - 1]!;
  hiddenEs.emitError();
  assert.equal(
    timers.filter((t) => !t.cleared && !t.fired).length,
    0,
    "must not schedule reconnect timer while document is hidden",
  );
  unsub2();
});

test("computeReconnectDelayMs stays bounded within jitter range and <= RECONNECT_MAX_DELAY_MS", () => {
  for (let attempt = 0; attempt <= 12; attempt += 1) {
    const low = computeReconnectDelayMs(attempt, () => 0);
    const high = computeReconnectDelayMs(attempt, () => 1);
    assert.ok(low >= 1 && low <= RECONNECT_MAX_DELAY_MS);
    assert.ok(high >= low && high <= RECONNECT_MAX_DELAY_MS);
  }
});
