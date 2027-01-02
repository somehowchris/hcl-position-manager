import assert from "node:assert/strict";
import test from "node:test";
import { ANALYZE_MAX_WAIT_MS, ANALYZE_PROXY_DEADLINE_MS, ANALYZE_WAIT_LIMIT_CODE, waitForAnalysis } from "./analyzeWait";
import type { ApiResult } from "./types";

type Answer = { readonly afterMs: number; readonly result: ApiResult<string> };

const failure = (code: string, extra = {}) =>
  ({ ok: false, offline: false, status: 504, code, title: "", detail: "", ...extra }) as const;
const RUNNING: Answer = { afterMs: 30_000, result: failure("HPM-E6002", { stillRunning: true }) };
const DONE: Answer = { afterMs: 5_000, result: { ok: true, source: "live", data: "done" } };
const lost = (afterMs: number): Answer => ({ afterMs, result: failure("HPM-API-OFFLINE") });
const silent: Answer = {
  afterMs: ANALYZE_PROXY_DEADLINE_MS,
  result: failure("HPM-API-OFFLINE", { fromProxy: true }),
};

/** Plays `answers` (the last one forever) on a fake clock. */
async function play(t: test.TestContext, answers: readonly Answer[], abortAfterMs = Infinity) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"] });
  const controller = new AbortController();
  let asked = 0;
  let outcome: ApiResult<string> | undefined;
  const ask = () => {
    const answer = answers[Math.min(asked, answers.length - 1)]!;
    asked += 1;
    return new Promise<ApiResult<string>>((resolve) => {
      setTimeout(() => resolve(answer.result), answer.afterMs);
    });
  };
  void waitForAnalysis(ask, controller.signal).then((result) => { outcome = result; });
  let now = 0;
  for (; !outcome && now < 2 * 3_600_000; now += 500) {
    if (now >= abortAfterMs) controller.abort();
    t.mock.timers.tick(500);
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.ok(outcome);
  return { asked, outcome, seconds: Math.round(now / 1_000) };
}

test("joins a running analysis without a pause until it is done", async (t) => {
  const { asked, outcome, seconds } = await play(t, [RUNNING, RUNNING, DONE]);
  assert.deepEqual([asked, outcome.ok, seconds], [3, true, 65]);
});

test("a quick failure of the first request is final", async (t) => {
  assert.deepEqual((await play(t, [lost(500)])).asked, 1);
});

test("two lost connections are survived in a whole wait, a third one is not", async (t) => {
  const survived = await play(t, [RUNNING, lost(5_000), RUNNING, lost(5_000), DONE]);
  assert.deepEqual([survived.asked, survived.outcome.ok], [5, true]);
  t.mock.timers.reset();
  const ended = await play(t, [RUNNING, lost(5_000), RUNNING, lost(5_000), RUNNING, lost(5_000), DONE]);
  assert.deepEqual([ended.asked, ended.outcome.ok], [6, false]);
});

test("an API that stays silent until the proxy gives up is reported at once", async (t) => {
  assert.deepEqual((await play(t, [silent])).asked, 1);
});

test("an early still-running answer cannot turn into a busy loop", async (t) => {
  const early = { ...RUNNING, afterMs: 0 };
  const { asked, seconds } = await play(t, [early, early, early, DONE]);
  assert.ok(asked === 4 && seconds >= 8, `${asked} requests in ${seconds} s`);
});

test("the wait ends before the API's own limit, and an abort ends it during a pause", async (t) => {
  const { outcome, seconds } = await play(t, [RUNNING]);
  assert.ok(!outcome.ok && outcome.code === ANALYZE_WAIT_LIMIT_CODE);
  assert.ok(seconds * 1_000 >= ANALYZE_MAX_WAIT_MS && seconds < 3_600, `${seconds} s`);
  t.mock.timers.reset();
  const aborted = await play(t, [RUNNING, lost(1_000), DONE], 31_500);
  assert.equal(aborted.asked, 2);
});
