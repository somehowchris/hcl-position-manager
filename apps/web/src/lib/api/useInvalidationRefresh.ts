"use client";

import { useEffect, useMemo } from "react";
import { onWorkbenchDisconnect, onWorkbenchReconnect } from "./sse-store";
import type { ApiResult } from "./types";

const QUIET_MS = 75;
const MAX_WAIT_MS = 750;
const MAX_GRACE_MS = 10_000; // the proxy's non-streaming deadline

export type CanDisplay = (result: ApiResult<unknown>) => boolean;
type Read = (signal: AbortSignal, canDisplay: CanDisplay, version: number) => Promise<void>;

interface ActiveRead {
  readonly controller: AbortController;
  pending: { version: number; sustained: boolean } | null;
}

/** Per mounted view. Cache eviction and generation changes stay synchronous. */
export function createInvalidationRefresh(getVersion: () => number, read: Read) {
  let current: ActiveRead | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastStart = -Infinity;
  let due = 0;
  let interruptedAt: number | null = null;
  let grace = MAX_WAIT_MS;

  function reset() {
    clearTimeout(timer);
    timer = undefined;
    lastStart = -Infinity;
    interruptedAt = null;
    grace = MAX_WAIT_MS;
    // A same-generation portfolio read can be shared with Fleet or a StrictMode
    // remount. Detach this consumer without aborting a still-valid cache fill.
    current = null;
  }

  async function start() {
    clearTimeout(timer);
    timer = undefined;
    lastStart = performance.now();
    const request: ActiveRead = { controller: new AbortController(), pending: null };
    current = request;
    const version = getVersion();
    const canDisplay: CanDisplay = (result) => {
      if (current !== request) return false;
      const latest = getVersion();
      if (version === latest) return true;
      // During sustained traffic, allow the newest completed live snapshot
      // in this read-only view while another read is owed. Never use this
      // exception to hydrate a cache, advance a clock, or display an error.
      return request.pending?.version === latest && request.pending.sustained &&
        result.ok && result.source === "live";
    };
    try {
      await read(request.controller.signal, canDisplay, version);
    } finally {
      if (current === request) {
        current = null;
        grace = MAX_WAIT_MS;
        if (request.pending) schedule(performance.now());
        else interruptedAt = null;
      }
    }
  }

  function schedule(at: number) {
    clearTimeout(timer);
    due = at;
    timer = setTimeout(() => {
      if (current) {
        // A follow-up stalled through the quiet period or deadline. Back off
        // repeated replacements so even a slow periodic feed makes progress.
        current.controller.abort();
        grace = Math.min(grace * 2, MAX_GRACE_MS);
      }
      void start();
    }, Math.max(0, at - performance.now()));
  }

  function invalidate() {
    const now = performance.now();
    if (current && interruptedAt !== null) {
      // After one cancellation, let the follow-up finish. Any number of
      // invalidations during it require just one fresh read on settlement.
      current.pending = { version: getVersion(), sustained: now - interruptedAt >= MAX_WAIT_MS };
      if (timer === undefined || due > now) {
        schedule(Math.min(now + grace, lastStart + MAX_GRACE_MS));
      }
      return;
    }
    if (current) {
      interruptedAt = now;
      current.controller.abort();
      current = null;
    }
    // Fold topics in one SSE frame into a single task. Once due, keep that
    // task and sample the newest generation when the read actually starts.
    if (timer !== undefined && due <= now) return;
    schedule(timer === undefined && now - lastStart >= QUIET_MS
      ? now
      : Math.min(now + QUIET_MS, lastStart + MAX_WAIT_MS));
  }

  function connectionChanged() {
    // The cache evicts on either transition. Never carry interim results or
    // a delayed replacement across a disconnect or reconnect.
    if (!current && timer === undefined) return;
    current?.controller.abort();
    reset();
    invalidate();
  }

  function refresh() {
    reset();
    return start();
  }

  return { refresh, invalidate, connectionChanged, reset };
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
    const unsubscribeDisconnect = onWorkbenchDisconnect(scheduler.connectionChanged);
    const unsubscribeReconnect = onWorkbenchReconnect(scheduler.connectionChanged);
    if (shouldFetch) void scheduler.refresh();
    return () => {
      unsubscribe();
      unsubscribeDisconnect();
      unsubscribeReconnect();
      scheduler.reset();
    };
  }, [scheduler, shouldFetch, subscribe]);
  return scheduler.refresh;
}
