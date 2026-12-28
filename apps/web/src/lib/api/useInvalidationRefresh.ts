"use client";

import { useEffect, useMemo } from "react";
import { onWorkbenchDisconnect } from "./sse-store";

const QUIET_MS = 75;
const MAX_WAIT_MS = 750;

type Read = (signal: AbortSignal, isCurrent: () => boolean, version: number) => Promise<void>;

/** Per mounted view. Cache eviction and generation changes stay synchronous. */
export function createInvalidationRefresh(getVersion: () => number, read: Read) {
  let current: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastStart = -Infinity;
  let due = 0;
  let pendingVersion = 0;

  function reset() {
    clearTimeout(timer);
    timer = undefined;
    lastStart = -Infinity;
    // A same-generation portfolio read can be shared with Fleet or a StrictMode
    // remount. Detach this consumer without aborting a still-valid cache fill.
    current = null;
  }

  async function refresh() {
    clearTimeout(timer);
    timer = undefined;
    lastStart = performance.now();
    const request = new AbortController();
    current = request;
    const version = getVersion();
    try {
      await read(request.signal, () => current === request && version === getVersion(), version);
    } finally {
      if (current === request) current = null;
    }
  }

  function invalidate() {
    // Only cancel after the cache has discarded this generation. Never wait
    // behind a stalled response, even if the transport ignores cancellation.
    current?.abort();
    current = null;
    pendingVersion = getVersion();
    const now = performance.now();
    // Fold topics in one SSE frame into a single task. Once due, keep that
    // task and update only the version, even if more notifications arrive.
    if (timer !== undefined && due <= now) return;
    due = timer === undefined && now - lastStart >= QUIET_MS
      ? now
      : Math.min(now + QUIET_MS, lastStart + MAX_WAIT_MS);
    clearTimeout(timer);
    timer = setTimeout(() => {
      timer = undefined;
      if (pendingVersion === getVersion()) void refresh();
    }, due - now);
  }

  function disconnect() {
    // The cache silently evicts on disconnect. Replace an interrupted load
    // even if SSE never recovers, without polling an idle view.
    if (current || timer !== undefined) invalidate();
  }

  return { refresh, invalidate, disconnect, reset };
}

export function useInvalidationRefresh(
  shouldFetch: boolean,
  subscribe: (invalidate: () => void) => () => void,
  getVersion: () => number,
  read: Read,
) {
  const scheduler = useMemo(() => createInvalidationRefresh(getVersion, read), [getVersion, read]);
  useEffect(() => {
    const unsubscribe = subscribe(scheduler.invalidate);
    const unsubscribeDisconnect = onWorkbenchDisconnect(scheduler.disconnect);
    if (shouldFetch) void scheduler.refresh();
    return () => {
      unsubscribe();
      unsubscribeDisconnect();
      scheduler.reset();
    };
  }, [scheduler, shouldFetch, subscribe]);
  return scheduler.refresh;
}
