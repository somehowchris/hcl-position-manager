"use client";

/**
 * Single Tab-Scoped SSE Store (SPEC-09 §4.5 / SPEC-10 §5.4).
 *
 * - Maintains ONE shared `EventSource` per browser tab targeting `/api/hpm/v1/events`.
 * - Subscribes to BOTH default `onmessage` AND all named Rust `hpm-api` SSE event types.
 * - Tracks the replay cursor on receipt and coalesces UI updates with `requestAnimationFrame`.
 * - Strictly honest offline state: never fabricates fake blocks when `hpm-api` returns `503`.
 * - On disconnect (`onerror`), immediately notifies disconnect listeners (so client caches evict
 *   and bypass warm entries while disconnected) and schedules bounded exponential-backoff
 *   reconnects (`1s -> 2s -> 4s -> ... -> 30s`), cancelling timers cleanly on unmount.
 */

import { useSyncExternalStore } from "react";
import type { SseTelemetryEvent } from "@/lib/api/types";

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

// EventsQuery.last_event_id is a u64. The native SSE ID is lossless even
// when the JSON sequence is too large to represent as a JavaScript number.
function replaySequence(id: unknown): bigint | null {
  if (typeof id === "number") return Number.isSafeInteger(id) && id >= 0 ? BigInt(id) : null;
  if (typeof id !== "string" || !/^\d{1,20}$/.test(id)) return null;
  const seq = BigInt(id);
  return seq <= 0xffff_ffff_ffff_ffffn ? seq : null;
}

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
  private replayCursor: bigint | null = null;
  private pendingEvents: SseTelemetryEvent[] = [];
  private pendingFrame: number | null = null;
  private started = false;
  private hadDisconnect = false;
  private reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stableOpenTimer: ReturnType<typeof setTimeout> | null = null;

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (typeof window !== "undefined" && !this.started) {
      this.connect();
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

  private clearTimers(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.stableOpenTimer !== null) {
      clearTimeout(this.stableOpenTimer);
      this.stableOpenTimer = null;
    }
  }

  private stop(): void {
    this.clearTimers();
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.started = false;
    this.reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
    this.replayCursor = null;
    // Deliver outstanding invalidations to the tab cache before retiring the subscription.
    this.flushPending();
    this.snapshot = INITIAL_SNAPSHOT;
  }

  public resetForTest = (): void => {
    this.stop();
    this.hadDisconnect = false;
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
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.listeners.size === 0) return;
      this.connect();
    }, delay);
  }

  private handleDisconnect(): void {
    this.clearTimers();
    this.eventSource?.close();
    this.eventSource = null;
    this.hadDisconnect = true;
    this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
    this.emit();
    for (const listener of this.disconnectListeners) {
      listener();
    }
    this.scheduleReconnect();
  }

  private scheduleFlush(): void {
    if (this.pendingFrame !== null || typeof requestAnimationFrame === "undefined") return;
    const frame = requestAnimationFrame(() => {
      if (this.pendingFrame === frame) this.flushPending();
    });
    this.pendingFrame = frame;
  }

  // A hidden tab can suspend animation frames. Drain the same batch on
  // foregrounding, before a view starts its replacement read.
  public flushPending = (): void => {
    this.pendingFrame = null;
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
      const parsed = JSON.parse(ev.data) as Partial<SseTelemetryEvent> & {
        event?: string;
        event_type?: string;
        message?: string;
        detail?: string;
        block?: number;
        block_number?: number;
        timestamp_unix_secs?: number;
        seq?: number;
      };
      const id = ev.lastEventId || (parsed.id ?? parsed.seq);
      const topic =
        explicitTopic ?? parsed.topic ?? parsed.event ?? parsed.event_type ?? "telemetry";
      // A hidden tab can reconnect repeatedly before the next frame.
      const previous = this.replayCursor;
      const seq = replaySequence(id);
      this.replayCursor = seq ?? previous;
      // After an API restart the old cursor filters out live events on
      // this connection. Reopen from the new head using normal backoff.
      if (topic === "heartbeat" && seq !== null && previous !== null && seq < previous) {
        this.pendingEvents = [];
        this.pendingFrame = null;
        this.snapshot = INITIAL_SNAPSHOT;
        this.handleDisconnect();
        return;
      }
      this.pendingEvents.push({
        id: id !== undefined ? String(id) : `sse-${this.snapshot.eventCount + 1}`,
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
    this.started = true;
    this.clearTimers();
    if (typeof EventSource === "undefined") return;

    try {
      const qs = this.replayCursor === null ? "" : `?last_event_id=${this.replayCursor}`;
      const es = new EventSource(`/api/hpm/v1/events${qs}`);
      this.eventSource = es;

      es.onopen = () => {
        if (this.eventSource !== es) return;
        const reconnected = this.hadDisconnect;
        this.hadDisconnect = false;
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
        this.handleDisconnect();
      };
    } catch {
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
export const hasWorkbenchSseDisconnected = singletonStore.hasDisconnected;
export const resetWorkbenchSseForTest = singletonStore.resetForTest;

export function useSseStore(): SseStoreSnapshot {
  return useSyncExternalStore(
    singletonStore.subscribe,
    singletonStore.getSnapshot,
    singletonStore.getServerSnapshot,
  );
}
