/**
 * Waiting for a wallet analysis that takes longer than one request.
 *
 * `hpm-api` answers `504` after 30 s and says with `X-HPM-Analyze-Job: running` that the analysis
 * goes on without the request. The identical request then joins it. Every other failure is final:
 * asking again would start a second analysis.
 */

import type { ApiResult } from "./types";

/** Longer than the API's own 30 s, so that its answer arrives. Shorter than the ingress' 60 s. */
export const ANALYZE_PROXY_DEADLINE_MS = 40_000;
/** The API ends an analysis after 1 h. Stop just before, or asking again could start a new one. */
export const ANALYZE_MAX_WAIT_MS = 59 * 60_000;
export const ANALYZE_WAIT_LIMIT_CODE = "HPM-ANALYZE-WAIT-LIMIT";
/** One entry per lost connection that a whole wait survives: about 4 s if the API is down. */
const RECONNECT_DELAYS_MS = [1_000, 3_000];
/** An answer that comes back faster than this never waited for an analysis. */
const MIN_WAIT_MS = 1_000;

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done);
    if (signal.aborted) done();
  });
}

/** Repeats `ask` until the analysis has an outcome, `signal` aborts, or the wait gets too long. */
export async function waitForAnalysis<T>(
  ask: () => Promise<ApiResult<T>>,
  signal: AbortSignal,
): Promise<ApiResult<T>> {
  const startedAt = Date.now();
  let reconnects = 0;
  for (;;) {
    const askedAt = Date.now();
    const result = await ask();
    if (result.ok || signal.aborted) return result;

    const now = Date.now();
    let delay = 0;
    if (result.stillRunning) {
      // Usually no timer here: a hidden tab may run those only once a minute.
      if (now - askedAt < MIN_WAIT_MS) delay = MIN_WAIT_MS;
    } else {
      // A lost connection does not end the analysis. But if the first request fails at once, or
      // the API says nothing until the proxy gives up, there is nothing to wait for.
      const lost = result.code === "HPM-API-OFFLINE" && now - startedAt >= MIN_WAIT_MS &&
        !(result.fromProxy && now - askedAt >= ANALYZE_PROXY_DEADLINE_MS);
      const reconnectDelay = RECONNECT_DELAYS_MS[reconnects];
      if (!lost || reconnectDelay === undefined) return result;
      reconnects += 1;
      delay = reconnectDelay;
    }
    if (now - startedAt >= ANALYZE_MAX_WAIT_MS) {
      return {
        ok: false,
        offline: false,
        status: 504,
        code: ANALYZE_WAIT_LIMIT_CODE,
        title: "No result after an hour",
        detail: "The API ends an analysis after one hour. Choose a shorter window.",
      };
    }
    if (delay > 0) await pause(delay, signal);
    if (signal.aborted) return result;
  }
}
