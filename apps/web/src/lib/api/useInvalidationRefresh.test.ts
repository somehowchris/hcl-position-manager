import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { createInvalidationRefresh } from "./useInvalidationRefresh";

function setup(t: TestContext) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  let version = 0;
  const applied: string[] = [];
  const reads: { version: number; signal: AbortSignal; finish: (payload: string) => void }[] = [];
  const scheduler = createInvalidationRefresh(
    () => version,
    async (signal, isCurrent, version) => {
      // Deliberately ignore abort so obsolete responses can arrive out of order.
      const data = await new Promise<string>((finish) => reads.push({ version, signal, finish }));
      if (isCurrent()) applied.push(data);
    },
  );
  return {
    ...scheduler,
    reads,
    applied,
    event() {
      version++;
      scheduler.invalidate();
    },
    disconnect() {
      version++;
      scheduler.disconnect();
    },
    tick(ms: number) {
      now += ms;
      t.mock.timers.tick(ms);
    },
  };
}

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
  s.reads[1]!.finish("latest");
  await Promise.resolve();
  s.reads[0]!.finish("stale");
  await Promise.resolve();
  assert.deepEqual(s.applied, ["latest"]);
});

test("a fast response cannot satisfy a later event, even during a continuous burst", async (t) => {
  const s = setup(t);
  s.event();
  s.tick(0);
  s.reads[0]!.finish("first");
  await Promise.resolve();
  for (let i = 0; i < 15; i++) {
    s.event();
    s.tick(50);
  }
  assert.deepEqual(s.reads.map((r) => r.version), [1, 16]);
  s.event();
  s.reads[1]!.finish("offline");
  await Promise.resolve();
  assert.deepEqual(s.applied, ["first"]);
  s.tick(75);
  s.reads[2]!.finish("latest");
  await Promise.resolve();
  assert.deepEqual(s.applied, ["first", "latest"]);
});

test("manual retry replaces queued work and supersedes even a same-version read", async (t) => {
  const s = setup(t);
  s.event();
  const previous = s.refresh();
  const retry = s.refresh();
  s.tick(1000);
  assert.equal(s.reads.length, 2);
  s.reads[0]!.finish("stale");
  await previous;
  s.reads[1]!.finish("retry");
  await retry;
  assert.deepEqual(s.applied, ["retry"]);
});

test("disconnect replaces an interrupted load once without waiting for reconnect", async (t) => {
  const s = setup(t);
  const mount = s.refresh();
  s.disconnect();
  s.reads[0]!.finish("stale");
  await mount;
  s.tick(75);
  s.reads[1]!.finish("while down");
  await Promise.resolve();
  await Promise.resolve();
  s.disconnect();
  s.tick(1000);
  assert.equal(s.reads.length, 2);
  s.event(); // reconnect
  s.tick(0);
  s.reads[2]!.finish("reconnected");
  await Promise.resolve();
  assert.deepEqual(s.applied, ["while down", "reconnected"]);
});

test("cleanup drops timers and detaches from a shared read across StrictMode effect replay", async (t) => {
  const s = setup(t);
  const mount = s.refresh();
  s.reset();
  assert.equal(s.reads[0]!.signal.aborted, false);
  const replay = s.refresh();
  s.reads[0]!.finish("detached");
  await mount;
  s.event();
  s.reset();
  s.tick(1000);
  s.reads[1]!.finish("unmounted");
  await replay;
  assert.equal(s.reads.length, 2);
  assert.deepEqual(s.applied, []);
});
