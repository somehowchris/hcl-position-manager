"use client";

import { useEffect, useMemo } from "react";
import { awaitingPortfolioHeaders } from "./portfolioRequest";
import { clockSample, elapsedMs, type ClockSample } from "@/lib/domain/certificate";
import {
  flushPendingWorkbenchSse,
  hasWorkbenchSseDisconnected,
  onWorkbenchDisconnect,
  onWorkbenchEvent,
  onWorkbenchReconnect,
} from "./sse-store";
import type { ApiResult } from "./types";

const QUIET_MS = 75;
const MAX_WAIT_MS = 750;
const MAX_GRACE_MS = 10_000; // the proxy's non-streaming deadline

export type CanDisplay = (result: ApiResult<unknown>) => boolean;
type Read = (signal: AbortSignal, canDisplay: CanDisplay, version: number) => Promise<void>;
type ReadOwner = "view" | { invalidate: () => void; quietMs?: number };

interface ActiveRead {
  readonly version: number;
  readonly controller: AbortController;
  pending: { sustained: boolean; longestGap: number } | null;
}

/** Per mounted view. Cache eviction and generation changes stay synchronous. */
export function createInvalidationRefresh(getVersion: () => number, read: Read, owner: ReadOwner) {
  const initialVersion = getVersion();
  let observedVersion = initialVersion;
  let current: ActiveRead | null = null;
  let hidden: { since: ClockSample; retry: boolean } | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastStart = -Infinity;
  let lastEvent = -Infinity;
  let due = 0;
  let burst: { interruptedAt: number; previousGap: number; lastReadOffline: boolean } | null = null;
  let streamDown = hasWorkbenchSseDisconnected();
  let grace = MAX_WAIT_MS;

  function reset(invalidated = false) {
    if (!invalidated) hidden = null;
    clearTimeout(timer);
    timer = undefined;
    lastStart = -Infinity;
    lastEvent = -Infinity;
    burst = null;
    grace = MAX_WAIT_MS;
    // Fleet or a StrictMode remount can still use a valid portfolio fill.
    // A private Rails read or a discarded generation has no such consumer.
    const detached = current;
    current = null;
    if (detached && (invalidated || owner === "view" || detached.pending)) {
      detached.controller.abort();
    }
  }

  async function start() {
    clearTimeout(timer);
    timer = undefined;
    lastStart = performance.now();
    const version = getVersion();
    observedVersion = version;
    const request: ActiveRead = { version, controller: new AbortController(), pending: null };
    current = request;
    let offline = false;
    const canDisplay: CanDisplay = (result) => {
      if (current !== request || request.controller.signal.aborted) return false;
      if (hidden) {
        checkHiddenWork();
        if (current !== request) return false;
      }
      const latest = getVersion();
      if (version === latest) return true;
      if (!burst || !request.pending || observedVersion !== latest || performance.now() >= due) return false;
      // Don't leave an old snapshot on screen indefinitely if the session is
      // rejected or the API stays offline. Tolerate one dropped interim read.
      if (!result.ok) {
        offline = result.offline;
        return result.status === 401 || result.status === 403 || (burst.lastReadOffline && offline);
      }
      // Interim progress is display-only. Cache and clock writes still
      // require the generation captured at the start of this read.
      return request.pending.sustained && result.source === "live";
    };
    try {
      await read(request.controller.signal, canDisplay, version);
    } finally {
      if (current === request) {
        current = null;
        grace = MAX_WAIT_MS;
        if (getVersion() !== observedVersion) {
          connectionChanged("resync");
        } else if (request.pending && burst) {
          burst.previousGap = request.pending.longestGap;
          burst.lastReadOffline = offline;
          schedule(performance.now());
        } else {
          burst = null;
        }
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
    // Each notification advances the slot once. A skipped generation (e.g.
    // a forced review eviction) breaks continuity for interim results.
    const version = getVersion();
    if (burst && version !== observedVersion + 1) reset(true);
    observedVersion = version;
    if (hidden) {
      hidden.retry = true;
      reset(true);
      return;
    }
    const now = performance.now();
    // A longer burst window should not delay the first notification after mount.
    const quietMs = owner === "view" || lastEvent === -Infinity ? QUIET_MS : owner.quietMs ?? QUIET_MS;
    const gap = now - lastEvent;
    lastEvent = now;
    if (current && burst) {
      const longestGap = Math.max(current.pending?.longestGap ?? 0, gap);
      const sustained = now - burst.interruptedAt >= MAX_WAIT_MS;
      current.pending = { sustained, longestGap };
      if (timer === undefined || due > now) {
        // Cover recurring pauses across a response boundary. Keep just one
        // previous read so an isolated pause doesn't slow the entire burst.
        const interval = Math.max(longestGap, burst.previousGap);
        const wait = sustained && grace === MAX_WAIT_MS
          ? Math.min(grace, Math.max(QUIET_MS, 2 * interval))
          : grace;
        schedule(Math.min(now + wait, lastStart + MAX_GRACE_MS));
      }
      return;
    }
    if (current) {
      burst = { interruptedAt: now, previousGap: 0, lastReadOffline: false };
      current.controller.abort();
      current = null;
    }
    // Fold topics in one SSE frame into a single task. Once due, keep that
    // task and sample the newest generation when the read actually starts.
    if (timer !== undefined && due <= now) return;
    schedule(timer === undefined && now - lastStart >= quietMs
      ? now
      : Math.min(now + quietMs, lastStart + MAX_WAIT_MS));
  }

  function connectionChanged(state: "offline" | "online" | "resync") {
    // Check even an idle snapshot once on stream loss. Failed reconnect
    // attempts must not turn into a second polling loop.
    if (state === "offline" && streamDown && !current && timer === undefined) {
      // The cache evicts on every failed reconnect. Account for that on resume.
      observedVersion = getVersion();
      return;
    }
    if (state !== "resync") streamDown = state === "offline";
    reset(true);
    invalidate();
  }

  function refresh() {
    // Retry should not rejoin a stalled automatic portfolio read. Evict
    // its generation so even a late success cannot refill the shared cache.
    // Keep deduplication for recent reads and ordinary remounts.
    if (
      owner !== "view" &&
      current && current.version === getVersion() &&
      performance.now() - lastStart >= MAX_WAIT_MS &&
      awaitingPortfolioHeaders(current.controller.signal)
    ) {
      // An update already queued for the next frame would immediately
      // cancel Retry. Let that batch evict the stalled read if it can.
      const version = current.version;
      flushPendingWorkbenchSse();
      if (getVersion() === version) owner.invalidate();
    }
    reset();
    return start();
  }

  function checkHiddenWork() {
    // A queued SSE frame may have invalidated this read, even if the browser
    // delivers the fetch completion before the visibility event.
    flushPendingWorkbenchSse();
    if (getVersion() !== observedVersion) invalidate();
    if (!hidden || elapsedMs(hidden.since, clockSample()) < MAX_GRACE_MS) return;
    if (streamDown) hidden.retry = true;
    if (!current) return;
    const expiredVersion = current.version;
    invalidate();
    // Detach the shared promise before retrying. A transport can ignore abort
    // and the portfolio cache resolves before the view's display guard.
    if (owner !== "view" && expiredVersion === getVersion()) owner.invalidate();
  }

  function visibilityChanged(isHidden: boolean) {
    if (isHidden) {
      hidden ??= { since: clockSample(), retry: false };
      // Keep a clean read, but time away cannot qualify it as burst progress.
      burst = null;
      if (timer !== undefined) invalidate();
      return;
    }
    if (hidden) checkHiddenWork();
    const retry = hidden?.retry;
    hidden = null;
    // Don't wait for a throttled timer to fire after the page is visible.
    if (retry || (timer !== undefined && performance.now() >= due)) {
      reset(true);
      void start();
    }
  }

  function mount(shouldFetch: boolean) {
    // Navigation can invalidate a warm snapshot between render and subscribe.
    if (shouldFetch && !hidden) void refresh();
    else if (shouldFetch || getVersion() !== initialVersion) invalidate();
  }

  return { mount, refresh, invalidate, connectionChanged, visibilityChanged, reset };
}

export function useInvalidationRefresh(
  shouldFetch: boolean,
  subscribe: (invalidate: () => void) => () => void,
  getVersion: () => number,
  read: Read,
  owner: ReadOwner,
) {
  const scheduler = useMemo(
    () => createInvalidationRefresh(getVersion, read, owner),
    [getVersion, read, owner],
  );
  useEffect(() => {
    const unsubscribe = subscribe(scheduler.invalidate);
    const unsubscribeDisconnect = onWorkbenchDisconnect(() => scheduler.connectionChanged("offline"));
    const unsubscribeReconnect = onWorkbenchReconnect(() => scheduler.connectionChanged("online"));
    const unsubscribeResync = onWorkbenchEvent("stream.resync_required", () =>
      scheduler.connectionChanged("resync"),
    );
    const onVisibility = () => scheduler.visibilityChanged(document.hidden);
    document.addEventListener("visibilitychange", onVisibility);
    onVisibility();
    scheduler.mount(shouldFetch);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      unsubscribe();
      unsubscribeDisconnect();
      unsubscribeReconnect();
      unsubscribeResync();
      scheduler.reset();
    };
  }, [scheduler, shouldFetch, subscribe]);
  return scheduler.refresh;
}
