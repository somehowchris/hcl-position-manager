"use client";

/**
 * Single Tab-Scoped SSE Store (SPEC-09 §4.5 / SPEC-10 §5.4).
 *
 * - Maintains ONE shared `EventSource` per browser tab targeting `/api/hpm/v1/events`.
 * - Subscribes to BOTH default `onmessage` AND all named Rust `hpm-api` SSE event types.
 * - Tracks monotonic `Last-Event-ID` cursor and coalesces bursts with `requestAnimationFrame`.
 * - Strictly honest offline state: never fabricates fake blocks when `hpm-api` returns `503`.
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
  private reconnectListeners = new Set<() => void>();
  private listeners = new Set<() => void>();
  private eventSource: EventSource | null = null;
  private pendingEvents: SseTelemetryEvent[] = [];
  private rafScheduled = false;
  private started = false;
  private hadDisconnect = false;

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (typeof window !== "undefined" && !this.started) {
      this.connect();
    }
    return () => {
      this.listeners.delete(listener);
      if (this.listeners.size === 0 && this.eventSource) {
        this.eventSource.close();
        this.eventSource = null;
        this.started = false;
      }
    };
  };

  public getSnapshot = (): SseStoreSnapshot => this.snapshot;

  public getServerSnapshot = (): SseStoreSnapshot => INITIAL_SNAPSHOT;

  // Reuse the shell stream. A burst should trigger at most one query per
  // topic per frame and never open an extra connection for a view.
  public onTopic = (topic: WorkbenchSseTopic, callback: () => void) => {
    const listeners = this.topicListeners.get(topic) ?? new Set<() => void>();
    this.topicListeners.set(topic, listeners);
    listeners.add(callback);
    return () => { listeners.delete(callback); };
  };

  public onReconnect = (callback: () => void) => {
    this.reconnectListeners.add(callback);
    return () => {
      this.reconnectListeners.delete(callback);
    };
  };

  private emit(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private scheduleFlush(): void {
    if (this.rafScheduled || typeof requestAnimationFrame === "undefined") return;
    this.rafScheduled = true;
    requestAnimationFrame(() => {
      this.rafScheduled = false;
      if (this.pendingEvents.length === 0) return;
      const batch = this.pendingEvents.splice(0, this.pendingEvents.length);
      const last = batch[batch.length - 1]!;
      const merged = [...batch.reverse(), ...this.snapshot.recentEvents].slice(0, 24);
      this.snapshot = {
        ...this.snapshot,
        connected: true,
        mode: "live",
        lastEventId: last.id,
        latestBlock: last.blockNumber ?? this.snapshot.latestBlock,
        latestChain: last.chain ?? this.snapshot.latestChain,
        eventCount: this.snapshot.eventCount + batch.length,
        recentEvents: merged,
      };
      this.emit();
      for (const topic of new Set(batch.map(event => event.topic))) {
        this.topicListeners.get(topic)?.forEach(listener => listener());
      }
    });
  }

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
    this.started = true;
    if (typeof EventSource === "undefined") return;

    try {
      const qs = this.snapshot.lastEventId
        ? `?last_event_id=${encodeURIComponent(this.snapshot.lastEventId)}`
        : "";
      const es = new EventSource(`/api/hpm/v1/events${qs}`);
      this.eventSource = es;

      es.onopen = () => {
        const reconnected = this.hadDisconnect;
        this.hadDisconnect = false;
        this.snapshot = { ...this.snapshot, connected: true, mode: "live" };
        this.emit();
        if (reconnected) {
          for (const listener of this.reconnectListeners) {
            listener();
          }
        }
      };

      es.onmessage = (ev: MessageEvent<string>) => {
        this.handleIncoming(ev);
      };

      for (const topic of NAMED_SSE_TOPICS) {
        es.addEventListener(topic, (ev: Event) => {
          this.handleIncoming(ev as MessageEvent<string>, topic);
        });
      }

      es.onerror = () => {
        es.close();
        this.eventSource = null;
        this.hadDisconnect = true;
        this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
        this.emit();
      };
    } catch {
      this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
      this.emit();
    }
  }
}

const singletonStore = new GlacierSseStore();
export const onWorkbenchEvent = singletonStore.onTopic;
export const onWorkbenchReconnect = singletonStore.onReconnect;

export function useSseStore(): SseStoreSnapshot {
  return useSyncExternalStore(
    singletonStore.subscribe,
    singletonStore.getSnapshot,
    singletonStore.getServerSnapshot,
  );
}
