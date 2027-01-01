import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import type { ApiResult, DataSourceKind } from "./types";
import { createInvalidationRefresh } from "./useInvalidationRefresh";

function setup(t: TestContext, owner: "view" | "cache" = "view", quietMs?: number) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  let version = 0;
  const applied: string[] = [];
  const reads: {
    version: number;
    signal: AbortSignal;
    finish: (payload: string | null | 401 | 403, source?: DataSourceKind) => Promise<void>;
  }[] = [];
  const scheduler = createInvalidationRefresh(
    () => version,
    async (signal, canDisplay, version) => {
      // Deliberately ignore abort so obsolete responses can arrive out of order.
      const result = await new Promise<ApiResult<string>>((resolve) => {
        reads.push({
          version,
          signal,
          async finish(payload, source = "live") {
            resolve(typeof payload === "string"
              ? { ok: true, source, data: payload }
              : { ok: false, status: payload ?? 503, offline: payload === null, code: "", title: "", detail: "" });
            await new Promise<void>((done) => setImmediate(done));
          },
        });
      });
      if (canDisplay(result)) applied.push(result.ok ? result.data : String(result.status));
    },
    owner === "cache" ? { invalidate: () => { version++; }, quietMs } : owner,
  );
  return {
    ...scheduler,
    reads,
    applied,
    evict() {
      version++;
    },
    event() {
      version++;
      scheduler.invalidate();
    },
    disconnect() {
      version++;
      scheduler.connectionChanged("offline");
    },
    reconnect() {
      version++;
      scheduler.invalidate(); // The cache notifies before the view's reconnect listener.
      scheduler.connectionChanged("online");
    },
    tick(ms: number) {
      now += ms;
      t.mock.timers.tick(ms);
    },
    elapseWithoutRunningTimers(ms: number) {
      now += ms;
    },
  };
}

test("a longer portfolio quiet period applies to bursts after the first event", async (t) => {
  const s = setup(t, "cache", 220);
  s.mount(true);
  await s.reads[0]!.finish("initial");
  s.tick(100);
  s.event();
  s.tick(0);
  assert.equal(s.reads.length, 2);

  s.tick(100);
  s.event();
  assert.equal(s.reads[1]!.signal.aborted, true);
  s.tick(100);
  s.event();
  s.tick(219);
  assert.equal(s.reads.length, 2);
  s.tick(1);
  assert.equal(s.reads.length, 3);
  await s.reads[2]!.finish("latest");
  await s.reads[1]!.finish("superseded");
  assert.deepEqual(s.applied, ["initial", "latest"]);
});

test("paired topics across 24 frames supersede a stalled read with one fresh trailing read", async (t) => {
  const s = setup(t);
  for (let frame = 0; frame < 24; frame++) {
    s.event();
    s.event();
    s.tick(16);
  }
  assert.deepEqual(s.reads.map((r) => r.version), [2]);
  assert.equal(s.reads[0]!.signal.aborted, true);
  s.tick(75);
  assert.deepEqual(s.reads.map((r) => r.version), [2, 48]);
  await s.reads[1]!.finish("latest");
  await s.reads[0]!.finish("stale");
  assert.deepEqual(s.applied, ["latest"]);
});

test("a fast response cannot satisfy a later event, even during a continuous burst", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  await s.reads[0]!.finish("first");
  for (let i = 0; i < 15; i++) {
    s.event();
    s.tick(50);
  }
  assert.deepEqual(s.reads.map((r) => r.version), [1, 16]);
  s.event();
  await s.reads[1]!.finish(null);
  assert.deepEqual(s.applied, ["first"]);
  s.tick(75);
  await s.reads[2]!.finish("latest");
  assert.deepEqual(s.applied, ["first", "latest"]);
});

test("manual retry replaces queued work and supersedes even a same-version read", async (t) => {
  const s = setup(t);
  s.event();
  const previous = s.refresh();
  const retry = s.refresh();
  assert.equal(s.reads[0]!.signal.aborted, true);
  s.tick(1000);
  assert.equal(s.reads.length, 2);
  await s.reads[0]!.finish("stale");
  await previous;
  await s.reads[1]!.finish("retry");
  await retry;
  assert.deepEqual(s.applied, ["retry"]);
});

test("disconnect replaces an interrupted load once without waiting for reconnect", async (t) => {
  const s = setup(t);
  const mount = s.refresh();
  s.disconnect();
  await s.reads[0]!.finish("stale");
  await mount;
  s.tick(75);
  await s.reads[1]!.finish("while down");
  s.disconnect();
  s.tick(1000);
  assert.equal(s.reads.length, 2);
  s.reconnect();
  s.tick(0);
  await s.reads[2]!.finish("reconnected");
  assert.deepEqual(s.applied, ["while down", "reconnected"]);
});

test("stream loss checks an idle snapshot once, then waits for reconnect", async (t) => {
  const s = setup(t);
  s.mount(false);
  s.disconnect();
  s.tick(0);
  await s.reads[0]!.finish(null);
  s.disconnect();
  s.visibilityChanged(true);
  s.elapseWithoutRunningTimers(900);
  s.visibilityChanged(false);
  s.tick(1000);
  assert.equal(s.reads.length, 1);
  s.reconnect();
  s.tick(0);
  await s.reads[1]!.finish("restored");
  assert.deepEqual(s.applied, ["503", "restored"]);
});

test("a session rejection or repeated offline replies displace stale data during a burst", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  s.tick(100);
  s.event();
  await s.reads[0]!.finish(403); // Superseded, even if the transport ignored abort.
  for (const reply of [null, null, 401] as const) {
    s.tick(0);
    s.tick(100);
    s.event();
    await s.reads.at(-1)!.finish(reply);
  }
  assert.deepEqual(s.applied, ["503", "401"]);
  s.tick(0);
  await s.reads.at(-1)!.finish("new session");
  assert.deepEqual(s.applied, ["503", "401", "new session"]);
});

test("cleanup drops timers and detaches from a shared read across StrictMode effect replay", async (t) => {
  const s = setup(t, "cache");
  const mount = s.refresh();
  s.reset();
  assert.equal(s.reads[0]!.signal.aborted, false);
  const replay = s.refresh();
  await s.reads[0]!.finish("detached");
  await mount;
  s.event();
  s.reset();
  s.tick(1000);
  await s.reads[1]!.finish("unmounted");
  await replay;
  assert.equal(s.reads.length, 2);
  assert.deepEqual(s.applied, []);
});

test("a warm mount catches eviction before subscription, including StrictMode replay", async (t) => {
  const s = setup(t);
  s.mount(false);
  s.visibilityChanged(true);
  s.elapseWithoutRunningTimers(60_000);
  s.visibilityChanged(false);
  s.tick(1000);
  assert.equal(s.reads.length, 0);
  s.reset();
  s.evict();
  s.mount(false);
  s.reset();
  s.mount(false);
  s.tick(0);
  assert.deepEqual(s.reads.map((r) => r.version), [1]);
  s.reset();
  assert.equal(s.reads[0]!.signal.aborted, true);
  await s.reads[0]!.finish("detached");
  assert.deepEqual(s.applied, []);
});

test("leaving Positions aborts a discarded cache fill and drops its queued successor", async (t) => {
  const s = setup(t, "cache");
  s.event();
  s.tick(0);
  s.tick(100);
  s.event();
  s.tick(0);
  s.tick(100);
  s.event();
  s.reset();
  assert.equal(s.reads[1]!.signal.aborted, true);
  await s.reads[1]!.finish("discarded");
  s.tick(1000);
  assert.equal(s.reads.length, 2);
  assert.deepEqual(s.applied, []);
});

test("catch-up waits two observed intervals, ignoring paired topics and retaining backoff", async (t) => {
  const s = setup(t);
  for (let frame = 0; frame < 11; frame++) {
    s.event();
    s.event();
    s.tick(0);
    s.tick(100);
  }
  s.tick(99);
  assert.equal(s.reads.length, 2);
  s.tick(1);
  assert.equal(s.reads[1]!.signal.aborted, true);
  assert.equal(s.reads[2]!.version, 22);
  s.event();
  s.tick(800);
  assert.equal(s.reads[2]!.signal.aborted, false);
  await s.reads[2]!.finish("progress");
  s.tick(0);
  await s.reads[3]!.finish("latest");
  assert.deepEqual(s.applied, ["progress", "latest"]);
});

test("interim completion preserves an observed gap, but resync discards the interrupted read", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  for (const gap of [100, 300, 100, 100, 100, 100, 100]) {
    s.tick(gap);
    s.event();
    s.tick(0);
  }
  await s.reads[1]!.finish("progress");
  s.tick(0);
  s.tick(100);
  s.event();
  s.tick(300); // A familiar pause, even after the previous response.
  assert.equal(s.reads[2]!.signal.aborted, false);
  s.event();
  s.connectionChanged("resync");
  assert.equal(s.reads[2]!.signal.aborted, true);
  s.tick(0);
  await s.reads[2]!.finish("pre-resync");
  await s.reads[3]!.finish("resynced");
  assert.deepEqual(s.applied, ["progress", "resynced"]);
});

test("a delayed timer cannot let a late interim snapshot appear after the stream stops", async (t) => {
  const s = setup(t);
  for (let frame = 0; frame < 20; frame++) {
    s.event();
    s.tick(0);
    s.tick(50);
  }
  s.elapseWithoutRunningTimers(75);
  await s.reads[1]!.finish("stale");
  assert.deepEqual(s.applied, []);
  s.tick(0);
  await s.reads[2]!.finish("current");
  assert.deepEqual(s.applied, ["current"]);
});

test("returning to a throttled tab drains overdue work once without waiting for the timer", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  s.event();
  s.elapseWithoutRunningTimers(60_000);
  s.visibilityChanged(false);
  assert.deepEqual(s.reads.map((r) => r.version), [1, 2]);
  s.visibilityChanged(false);
  s.tick(60_000);
  assert.equal(s.reads.length, 2);
  await s.reads[1]!.finish("current");
  await s.reads[0]!.finish("abandoned");
  assert.deepEqual(s.applied, ["current"]);
});

test("restoring a parked stream waits for replay then reads the latest generation once", async (t) => {
  const s = setup(t);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.tick(40);
  s.reconnect();
  s.tick(8);
  assert.equal(s.reads.length, 0);
  s.event();
  s.event();
  s.tick(0);
  await s.reads[0]!.finish("fresh");
  s.tick(100);
  assert.deepEqual(s.reads.map((r) => r.version), [4]);
  assert.deepEqual(s.applied, ["fresh"]);
});

test("an idle parked reconnect refreshes after one frame, without a portfolio event", async (t) => {
  const s = setup(t, "cache", 220);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.reconnect();
  s.tick(16);
  assert.deepEqual(s.reads.map((r) => r.version), [2]);
  await s.reads[0]!.finish("idle");
  s.tick(100);
  assert.equal(s.reads.length, 1);
  assert.deepEqual(s.applied, ["idle"]);
});

test("the first replay after an idle reconnect supersedes the read without a quiet period", async (t) => {
  const s = setup(t, "cache", 220);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.reconnect();
  s.tick(30);
  s.event();
  s.event();
  s.tick(0);
  assert.deepEqual(s.reads.map((r) => r.version), [2, 4]);
  assert.equal(s.reads[0]!.signal.aborted, true);
  await s.reads[1]!.finish("latest");
  await s.reads[0]!.finish("superseded");
  s.tick(300);
  assert.equal(s.reads.length, 2);
  assert.deepEqual(s.applied, ["latest"]);
});

test("a late stream open cannot move the original parked deadline", (t) => {
  const s = setup(t);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.tick(74);
  s.reconnect();
  s.tick(1);
  assert.deepEqual(s.reads.map((r) => r.version), [2]);
  s.tick(100);
  assert.equal(s.reads.length, 1);
});

test("hiding again cancels the idle reconnect read until the next return", (t) => {
  const s = setup(t);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.reconnect();
  s.visibilityChanged(true);
  s.tick(100);
  assert.equal(s.reads.length, 0);
  s.visibilityChanged(false);
  assert.deepEqual(s.reads.map((r) => r.version), [2]);
});

test("only the first replay can bypass burst pacing after a slow parked reconnect", async (t) => {
  const s = setup(t, "cache", 220);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.tick(75);
  await s.reads[0]!.finish("while down");
  s.tick(225);
  s.reconnect();
  s.tick(0);
  s.tick(10);
  s.event();
  s.tick(0);
  assert.deepEqual(s.reads.map((r) => r.version), [1, 2, 3]);
  assert.equal(s.reads[1]!.signal.aborted, true);
  await s.reads[2]!.finish("replayed");
  await s.reads[1]!.finish("stale");
  s.event();
  s.tick(219);
  assert.equal(s.reads.length, 3);
  s.tick(1);
  await s.reads[3]!.finish("latest");
  assert.deepEqual(s.applied, ["while down", "replayed", "latest"]);
});

test("a slow parked stream still gets a foreground read and supersedes it on reconnect", async (t) => {
  const s = setup(t);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.tick(75);
  assert.equal(s.reads.length, 1);
  s.reconnect();
  s.tick(0);
  assert.equal(s.reads[0]!.signal.aborted, true);
  await s.reads[0]!.finish("obsolete");
  await s.reads[1]!.finish("current");
  assert.deepEqual(s.applied, ["current"]);
});

test("returning to background, manual refresh and cleanup cancel parked resume work", async (t) => {
  const s = setup(t);
  s.visibilityChanged(true);
  s.disconnect();
  s.visibilityChanged(false, true);
  s.visibilityChanged(true);
  s.tick(100);
  assert.equal(s.reads.length, 0);
  s.visibilityChanged(false, true);
  const pending = s.refresh();
  await s.reads[0]!.finish("manual");
  await pending;
  s.tick(100);
  s.visibilityChanged(true);
  s.event();
  s.visibilityChanged(false, true);
  s.reset();
  s.tick(100);
  assert.equal(s.reads.length, 1);
  assert.deepEqual(s.applied, ["manual"]);
});

test("a hidden disconnect and reconnect coalesce into a single foreground read", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  s.visibilityChanged(true);
  s.disconnect();
  s.reconnect();
  s.event();
  s.tick(60_000);
  assert.equal(s.reads[0]!.signal.aborted, true);
  assert.equal(s.reads.length, 1);
  s.visibilityChanged(false);
  assert.equal(s.reads[1]!.version, 4);
  await s.reads[0]!.finish("pre-disconnect");
  await s.reads[1]!.finish("reconnected");
  assert.deepEqual(s.applied, ["reconnected"]);
});

test("a short switch preserves a valid read, but a late hidden success is discarded", async (t) => {
  const s = setup(t);
  s.mount(true);
  s.visibilityChanged(true);
  s.tick(100);
  s.visibilityChanged(false);
  assert.equal(s.reads[0]!.signal.aborted, false);
  await s.reads[0]!.finish("valid");
  s.event();
  s.tick(0);
  s.visibilityChanged(true);
  s.elapseWithoutRunningTimers(60_000);
  await s.reads[1]!.finish("expired");
  assert.deepEqual(s.applied, ["valid"]);
  s.visibilityChanged(false);
  await s.reads[2]!.finish("fresh");
  assert.deepEqual(s.applied, ["valid", "fresh"]);
});

test("a pre-hide response cannot supply interim progress after a foreground event", async (t) => {
  const s = setup(t, "cache");
  s.mount(true);
  await s.reads[0]!.finish("valid");
  s.tick(100);
  s.event();
  s.tick(0);
  s.tick(100);
  s.event();
  s.tick(0);
  s.visibilityChanged(true);
  s.elapseWithoutRunningTimers(900);
  s.visibilityChanged(false);
  assert.equal(s.reads[2]!.signal.aborted, false);
  assert.equal(s.reads.length, 3);
  s.event();
  await s.reads[2]!.finish("pre-hide");
  assert.deepEqual(s.applied, ["valid"]);
  s.tick(0);
  await s.reads[3]!.finish("current");
  await s.reads[1]!.finish("late");
  s.tick(1000);
  assert.equal(s.reads.length, 4);
  assert.deepEqual(s.applied, ["valid", "current"]);
});

test("a later event cannot bridge a silent review eviction during a sustained burst", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(100);
  s.event();
  s.tick(0);
  for (let i = 0; i < 8; ++i) {
    s.tick(100);
    s.event();
  }
  s.evict();
  s.event();
  await s.reads[1]!.finish("old session");
  s.tick(0);
  assert.equal(s.reads[2]!.version, 12);
  await s.reads[2]!.finish("current");
  assert.deepEqual(s.applied, ["current"]);
});

test("each silent eviction around resume gets one fresh read without a later event", async (t) => {
  const s = setup(t);
  s.mount(true);
  s.visibilityChanged(true);
  s.evict();
  s.visibilityChanged(false);
  s.visibilityChanged(false);
  assert.deepEqual(s.reads.map((r) => r.version), [0, 1]);
  await s.reads[0]!.finish("before resume");
  s.evict();
  await s.reads[1]!.finish("after resume");
  s.tick(0);
  await s.reads[2]!.finish("current");
  s.tick(1000);
  assert.deepEqual(s.reads.map((r) => r.version), [0, 1, 2]);
  assert.deepEqual(s.applied, ["current"]);
});

test("slow reads progress during sustained invalidations, then catch up to the final generation", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(100);
  s.event(); // Cancel the original read once.
  s.tick(100);
  for (let i = 0; i < 9; i++) {
    s.event();
    s.tick(100);
  }
  assert.equal(s.reads.length, 2);
  assert.equal(s.reads[1]!.signal.aborted, false);
  await s.reads[1]!.finish("progress");
  assert.deepEqual(s.applied, ["progress"]);
  s.tick(0);
  assert.equal(s.reads[2]!.version, 11);
  s.event();
  await s.reads[2]!.finish(null); // A dropped interim response must not flash offline.
  s.tick(0);
  s.event();
  await s.reads[3]!.finish("demo", "demo");
  assert.deepEqual(s.applied, ["progress"]);
  s.tick(0);
  assert.equal(s.reads[4]!.version, 13);
  await s.reads[4]!.finish("final");
  await s.reads[0]!.finish("late");
  assert.deepEqual(s.applied, ["progress", "final"]);
});

test("a quiet stream replaces a hung follow-up, backing off if replacements are also slow", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(100);
  s.event();
  s.tick(100);
  s.event();
  s.tick(750);
  assert.equal(s.reads[1]!.signal.aborted, true);
  s.event();
  s.tick(900);
  assert.equal(s.reads[2]!.signal.aborted, false);
  await s.reads[2]!.finish("progress");
  s.tick(0);
  await s.reads[3]!.finish("final");
  await s.reads[1]!.finish("obsolete");
  assert.deepEqual(s.applied, ["progress", "final"]);
});

test("disconnect and reconnect supersede even a protected read without losing the next event", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(100);
  s.event();
  s.tick(800);
  s.event();
  s.disconnect();
  s.tick(0);
  assert.equal(s.reads[1]!.signal.aborted, true);
  s.reconnect();
  s.event(); // Another topic delivered before the reconnect read starts.
  s.tick(0);
  assert.equal(s.reads[2]!.signal.aborted, true);
  assert.equal(s.reads[3]!.version, 6);
  await s.reads[2]!.finish(null);
  await s.reads[3]!.finish("fresh");
  await s.reads[1]!.finish("late");
  s.tick(1000);
  assert.equal(s.reads.length, 4);
  assert.deepEqual(s.applied, ["fresh"]);
});

test("a short burst never displays an invalidated follow-up and retry preempts the pending read", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(100);
  s.event();
  s.tick(100);
  s.event();
  await s.reads[1]!.finish("outdated");
  assert.deepEqual(s.applied, []);
  const retry = s.refresh();
  await s.reads[2]!.finish("retry");
  await retry;
  s.tick(1000);
  assert.deepEqual(s.applied, ["retry"]);
  assert.equal(s.reads.length, 3);
});

test("continuous events cannot postpone recovery from a hung follow-up past the deadline", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  s.tick(100);
  s.event();
  s.tick(0);
  for (let i = 0; i < 100; i++) {
    s.event();
    s.tick(100);
  }
  assert.equal(s.reads[1]!.signal.aborted, true);
  assert.equal(s.reads.length, 3);
  assert.equal(s.reads[2]!.version, 102);
  await s.reads[2]!.finish("recovered");
  await s.reads[1]!.finish("late");
  assert.deepEqual(s.applied, ["recovered"]);
});
