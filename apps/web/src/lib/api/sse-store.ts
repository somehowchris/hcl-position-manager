"use client";

/**
 * Single Tab-Scoped SSE Store (SPEC-09 §4.5 / SPEC-10 §5.4).
 *
 * - Maintains ONE shared `EventSource` per browser tab targeting `/api/hpm/v1/events`.
 * - Subscribes to BOTH default `onmessage` AND all named Rust `hpm-api` SSE event types.
 * - Tracks monotonic `Last-Event-ID` cursor and coalesces bursts with `requestAnimationFrame`.
 * - Strictly honest offline state: never fabricates fake blocks when `hpm-api` returns `503`.
 * - On disconnect (`onerror`), immediately notifies disconnect listeners (so client caches evict
 *   and bypass warm entries while disconnected) and schedules bounded exponential-backoff
 *   reconnects (`1s -> 2s -> 4s -> ... -> 30s`), cancelling timers cleanly on unmount.
 * - Gives the connection up while the tab is hidden, but only on pages that allow it
 *   (`allowWorkbenchSseRelease`): browsers allow 6 HTTP/1.1 connections per origin across ALL tabs,
 *   so streams in hidden tabs starve every other request. To the rest of the app this is an
 *   ordinary disconnect, and showing the tab again an ordinary reconnect.
 */

import { useSyncExternalStore } from "react";
import type { SseTelemetryEvent } from "@/lib/api/types";
import { clockSample, elapsedMs, type ClockSample } from "@/lib/domain/certificate";

const NAMED_SSE_TOPICS = [
  "heartbeat",
  "plan.created",
  "simulation.completed",
  "review.updated",
  "portfolio.updated",
  "block_head",
  "indexer.progress",
  "history.backfill_progress",
  "bridge.arrival_poll",
  "boundary.resim_ready",
  "stream.resync_required",
  "snapshot.pinned",
] as const;

export type WorkbenchSseTopic = (typeof NAMED_SSE_TOPICS)[number];

export const SSE_INITIAL_RECONNECT_MS = 1_000;
export const SSE_MAX_RECONNECT_MS = 30_000;
const SSE_STABLE_OPEN_MS = 5_000;
/**
 * A glance at another tab costs no reconnect and no refetch. Only a stream that was open for
 * `SSE_STABLE_OPEN_MS` gets this grace, so flipping through tabs leaves no row of streams behind.
 */
export const SSE_HIDDEN_GRACE_MS = 5_000;

export interface SseStoreSnapshot {
  readonly connected: boolean;
  readonly mode: "live" | "offline";
  readonly lastEventId: string | null;
  readonly latestBlock: number | null;
  readonly latestChain: string | null;
  readonly eventCount: number;
  readonly recentEvents: readonly SseTelemetryEvent[];
}

const INITIAL_SNAPSHOT: SseStoreSnapshot = {
  connected: false,
  mode: "offline",
  lastEventId: null,
  latestBlock: null,
  latestChain: null,
  eventCount: 0,
  recentEvents: [],
};

class GlacierSseStore {
  private snapshot: SseStoreSnapshot = INITIAL_SNAPSHOT;
  private topicListeners = new Map<string, Set<() => void>>();
  private disconnectListeners = new Set<() => void>();
  private reconnectListeners = new Set<() => void>();
  private listeners = new Set<() => void>();
  private eventSource: EventSource | null = null;
  private pendingEvents: SseTelemetryEvent[] = [];
  private rafScheduled = false;
  private started = false;
  private hadDisconnect = false;
  private reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stableOpenTimer: ReturnType<typeof setTimeout> | null = null;
  private openedAt: ClockSample | null = null;
  private mayRelease = false;
  /** The stream was given up. Showing the tab takes it back. */
  private released = false;
  private grace: { since: ClockSample; timer: ReturnType<typeof setTimeout> } | null = null;

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (typeof window !== "undefined" && !this.started) {
      this.start();
    }
    return () => {
      this.listeners.delete(listener);
      if (this.listeners.size === 0) {
        this.stop();
      }
    };
  };

  public getSnapshot = (): SseStoreSnapshot => this.snapshot;

  public getServerSnapshot = (): SseStoreSnapshot => INITIAL_SNAPSHOT;

  public hasDisconnected = (): boolean => this.hadDisconnect;

  // Reuse the shell stream. A burst should trigger at most one query per
  // topic per frame and never open an extra connection for a view.
  public onTopic = (topic: WorkbenchSseTopic, callback: () => void) => {
    const listeners = this.topicListeners.get(topic) ?? new Set<() => void>();
    this.topicListeners.set(topic, listeners);
    listeners.add(callback);
    return () => {
      listeners.delete(callback);
    };
  };

  public onDisconnect = (callback: () => void) => {
    this.disconnectListeners.add(callback);
    return () => {
      this.disconnectListeners.delete(callback);
    };
  };

  public onReconnect = (callback: () => void) => {
    this.reconnectListeners.add(callback);
    return () => {
      this.reconnectListeners.delete(callback);
    };
  };

  private readonly retryOnOnline = (): void => {
    if (this.reconnectTimer !== null && !this.eventSource) this.connect();
  };

  private clearTimers(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
      window.removeEventListener?.("online", this.retryOnOnline);
    }
    this.clearStableTimer();
  }

  private clearStableTimer(): void {
    if (this.stableOpenTimer !== null) {
      clearTimeout(this.stableOpenTimer);
      this.stableOpenTimer = null;
    }
    this.openedAt = null;
  }

  private closeStream(): void {
    this.clearTimers();
    this.endGrace();
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
  }

  private start(): void {
    this.started = true;
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", this.handleVisibilityChange);
      window.addEventListener("pageshow", this.handlePageShow);
      if (document.hidden && this.mayRelease) this.release();
    }
    if (!this.released) this.connect();
  }

  private stop(): void {
    this.closeStream();
    if (this.started && typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", this.handleVisibilityChange);
      window.removeEventListener("pageshow", this.handlePageShow);
    }
    this.started = false;
    this.released = false;
  }

  /**
   * Whether the page on screen may give its stream up while the tab is hidden. Not allowed unless
   * said so: a page that exports, approves or signs must keep hearing of newer evidence.
   */
  public allowRelease = (allowed: boolean): void => {
    this.mayRelease = allowed;
    if (!this.started || typeof document === "undefined" || !document.hidden) return;
    // A navigation can finish after the tab was hidden.
    if (allowed) {
      if (!this.released) this.release();
    } else {
      this.endGrace();
      if (this.released) this.reclaim();
    }
  };

  private endGrace(): void {
    if (this.grace !== null) clearTimeout(this.grace.timer);
    this.grace = null;
  }

  private handleVisibilityChange = (): void => {
    if (document.hidden) {
      if (!this.mayRelease || this.released || this.grace !== null) return;
      const now = clockSample();
      if (this.openedAt !== null && elapsedMs(this.openedAt, now) >= SSE_STABLE_OPEN_MS) {
        this.grace = { since: now, timer: setTimeout(this.release, SSE_HIDDEN_GRACE_MS) };
      } else {
        this.release();
      }
      return;
    }
    // Browsers delay and freeze timers in hidden tabs, so ask the clock whether the grace is over.
    if (this.grace !== null && elapsedMs(this.grace.since, clockSample()) >= SSE_HIDDEN_GRACE_MS) {
      this.release();
    }
    this.endGrace();
    if (this.released) this.reclaim();
  };

  /** A page restored from the back/forward cache cannot trust the stream it was frozen with. */
  private handlePageShow = (event: PageTransitionEvent): void => {
    if (!event.persisted || !this.mayRelease) return;
    if (this.openedAt !== null) this.release();
    if (this.released && !document.hidden) this.reclaim();
  };

  private release = (): void => {
    if (typeof EventSource === "undefined") return;
    this.closeStream();
    this.released = true;
    // The reconnect refetches everything. Replaying missed events on top would only repeat that.
    this.pendingEvents = [];
    this.snapshot = { ...this.snapshot, lastEventId: null };
    this.markDisconnected();
  };

  private reclaim(): void {
    this.released = false;
    this.connect();
  }

  public resetForTest = (): void => {
    this.stop();
    this.snapshot = INITIAL_SNAPSHOT;
    this.pendingEvents = [];
    this.rafScheduled = false;
    this.hadDisconnect = false;
    this.mayRelease = false;
    this.listeners.clear();
    this.topicListeners.clear();
    this.disconnectListeners.clear();
    this.reconnectListeners.clear();
  };

  private emit(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer !== null || this.listeners.size === 0 || typeof window === "undefined") {
      return;
    }
    const delay = this.reconnectDelayMs;
    this.reconnectDelayMs = Math.min(SSE_MAX_RECONNECT_MS, this.reconnectDelayMs * 2);
    // Going online is a hint, not proof the API is back. Try once while
    // preserving the scheduled retry in case the hint arrives too early.
    if (window.navigator?.onLine === false) {
      window.addEventListener("online", this.retryOnOnline, { once: true });
    }
    this.reconnectTimer = setTimeout(() => {
      this.clearTimers();
      if (this.listeners.size === 0 || this.eventSource) return;
      this.connect();
    }, delay);
  }

  private markDisconnected(): void {
    this.hadDisconnect = true;
    this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
    this.emit();
    for (const listener of this.disconnectListeners) {
      listener();
    }
  }

  private handleDisconnect(): void {
    this.clearStableTimer();
    this.markDisconnected();
    this.scheduleReconnect();
  }

  private scheduleFlush(): void {
    if (this.rafScheduled || typeof requestAnimationFrame === "undefined") return;
    this.rafScheduled = true;
    requestAnimationFrame(this.flushPending);
  }

  // A hidden tab can suspend animation frames. Drain the same batch on
  // foregrounding, before a view starts its replacement read.
  public flushPending = (): void => {
    this.rafScheduled = false;
    if (this.pendingEvents.length === 0) return;
    const batch = this.pendingEvents.splice(0, this.pendingEvents.length);
    const last = batch[batch.length - 1]!;
    const merged = [...batch.reverse(), ...this.snapshot.recentEvents].slice(0, 24);
    this.snapshot = {
      ...this.snapshot,
      connected: !this.hadDisconnect,
      mode: this.hadDisconnect ? "offline" : "live",
      lastEventId: last.id,
      latestBlock: last.blockNumber ?? this.snapshot.latestBlock,
      latestChain: last.chain ?? this.snapshot.latestChain,
      eventCount: this.snapshot.eventCount + batch.length,
      recentEvents: merged,
    };
    this.emit();
    for (const topic of new Set(batch.map((event) => event.topic))) {
      this.topicListeners.get(topic)?.forEach((listener) => listener());
    }
  };

  private handleIncoming(ev: MessageEvent<string>, explicitTopic?: string): void {
    try {
      const message = JSON.parse(ev.data) as { data?: { reason?: string } };
      // The daemon reset the cursor and will stream from the new head.
      // Retire any queued or displayed telemetry from the old session.
      if (
        explicitTopic === "stream.resync_required" &&
        message?.data?.reason === "last_event_id_ahead_of_head"
      ) {
        this.pendingEvents = [];
        this.snapshot = INITIAL_SNAPSHOT;
      }
      const parsed = message as Partial<SseTelemetryEvent> & {
        event?: string;
        event_type?: string;
        message?: string;
        detail?: string;
        block?: number;
        block_number?: number;
        timestamp_unix_secs?: number;
        seq?: number;
      };
      const eventId =
        ev.lastEventId ||
        parsed.id ||
        (parsed.seq !== undefined ? String(parsed.seq) : `sse-${this.snapshot.eventCount + 1}`);
      const topic =
        explicitTopic ?? parsed.topic ?? parsed.event ?? parsed.event_type ?? "telemetry";
      this.pendingEvents.push({
        id: eventId,
        topic,
        timestampUnixSecs:
          parsed.timestampUnixSecs ??
          parsed.timestamp_unix_secs ??
          Math.floor(Date.now() / 1000),
        summary: parsed.summary ?? parsed.message ?? parsed.detail ?? `Live event: ${topic}`,
        blockNumber: parsed.blockNumber ?? parsed.block_number ?? parsed.block,
        chain: parsed.chain,
      });
      this.scheduleFlush();
    } catch {
      // Ignore non-JSON keepalive comments
    }
  }

  private connect(): void {
    if (typeof EventSource === "undefined") return;

    try {
      const qs = this.snapshot.lastEventId
        ? `?last_event_id=${encodeURIComponent(this.snapshot.lastEventId)}`
        : "";
      const es = new EventSource(`/api/hpm/v1/events${qs}`);
      this.eventSource = es;

      es.onopen = () => {
        if (this.eventSource !== es) return;
        this.clearTimers();
        const reconnected = this.hadDisconnect;
        this.hadDisconnect = false;
        this.openedAt = clockSample();
        this.stableOpenTimer = setTimeout(() => {
          this.stableOpenTimer = null;
          if (this.eventSource === es) {
            this.reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
          }
        }, SSE_STABLE_OPEN_MS);
        this.snapshot = { ...this.snapshot, connected: true, mode: "live" };
        this.emit();
        if (reconnected) {
          for (const listener of this.reconnectListeners) {
            listener();
          }
        }
      };

      es.onmessage = (ev: MessageEvent<string>) => {
        if (this.eventSource !== es) return;
        this.handleIncoming(ev);
      };

      for (const topic of NAMED_SSE_TOPICS) {
        es.addEventListener(topic, (ev: Event) => {
          if (this.eventSource !== es) return;
          this.handleIncoming(ev as MessageEvent<string>, topic);
        });
      }

      es.onerror = () => {
        if (this.eventSource !== es) return;
        es.close();
        this.eventSource = null;
        this.handleDisconnect();
      };
    } catch {
      this.eventSource = null;
      this.handleDisconnect();
    }
  }
}

const singletonStore = new GlacierSseStore();
export const subscribeWorkbenchSse = singletonStore.subscribe;
export const flushPendingWorkbenchSse = singletonStore.flushPending;
export const onWorkbenchEvent = singletonStore.onTopic;
export const onWorkbenchDisconnect = singletonStore.onDisconnect;
export const onWorkbenchReconnect = singletonStore.onReconnect;
export const allowWorkbenchSseRelease = singletonStore.allowRelease;
export const hasWorkbenchSseDisconnected = singletonStore.hasDisconnected;
export const resetWorkbenchSseForTest = singletonStore.resetForTest;

export function useSseStore(): SseStoreSnapshot {
  return useSyncExternalStore(
    singletonStore.subscribe,
    singletonStore.getSnapshot,
    singletonStore.getServerSnapshot,
  );
}
