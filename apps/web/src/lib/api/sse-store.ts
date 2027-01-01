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
const STREAM_HANDOFF_MS = 250;
const HTTP1_STREAM_LIMIT = 5; // Leave one connection free for reads.
const FOREGROUND_STREAMS = "hpm-foreground-events";
const BACKGROUND_SLOTS = Array.from({ length: 3 }, (_, slot) => `hpm-background-events-${slot}`);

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
  private foreground: AbortController | null = null;
  private background: AbortController | null = null;
  private checkSlotOnEvent: (() => void) | null = null;
  private parked = false;
  private hadDisconnect = false;
  private reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stableOpenTimer: ReturnType<typeof setTimeout> | null = null;

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (typeof window !== "undefined" && !this.started) {
      this.connect();
      const navigation = window.performance?.getEntriesByType?.("navigation")[0] as
        | PerformanceNavigationTiming
        | undefined;
      if (navigation?.nextHopProtocol === "http/1.1") {
        window.document.addEventListener("visibilitychange", this.visibilityChanged);
        this.visibilityChanged();
      }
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

  public isParked = (): boolean => this.parked;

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
  }

  private readonly visibilityChanged = (): void => {
    if (window.document.hidden) {
      this.foreground?.abort();
      this.foreground = null;
      if (!this.background) {
        this.background = new AbortController();
        void this.reserveBackgroundStream(this.background.signal);
      }
      return;
    }
    this.background?.abort();
    this.background = null;
    if (this.parked && !this.eventSource) this.connect();
    if (!this.foreground) {
      this.foreground = new AbortController();
      void this.markForeground(this.foreground.signal);
    }
  };

  // Count visible windows with shared locks. Only hidden streams
  // listen for changes. A notification carries no data and only prompts
  // a fresh count, so a delayed message cannot park a visible window.
  private async markForeground(signal: AbortSignal): Promise<void> {
    try {
      const locks = window.navigator.locks;
      if (!locks?.query) return this.countUnlockedStreams(signal, false);
      await locks.request(FOREGROUND_STREAMS, { mode: "shared" }, () => {
        if (signal.aborted) return;
        return this.holdStreamSlot(signal);
      });
    } catch {
      this.countUnlockedStreams(signal, false);
    }
  }

  private holdStreamSlot(signal: AbortSignal, slot?: number): Promise<void> {
    return new Promise<void>((resolve) => {
      let channel: BroadcastChannel | undefined;
      let handoff: ReturnType<typeof setTimeout> | undefined;
      let pending = false;
      const release = () => {
        pending = false;
        if (handoff !== undefined) clearTimeout(handoff);
        channel?.close();
        if (slot !== undefined) this.checkSlotOnEvent = null;
        resolve();
      };
      signal.addEventListener("abort", release, { once: true });
      try {
        if (!window.navigator.locks.query) return;
        if (window.BroadcastChannel) {
          channel = new window.BroadcastChannel(FOREGROUND_STREAMS);
          channel.postMessage(null);
        }
      } catch {
        channel?.close();
        channel = undefined;
      }
      if (slot === undefined) {
        channel?.close();
        return;
      }
      // Visible streams and occupied lower slots take precedence. All
      // watchers can decide independently, even if a lower slot is vacant.
      const lowerSlots = BACKGROUND_SLOTS.slice(0, slot);
      const check = async (confirming: boolean) => {
        try {
          const { held } = await window.navigator.locks.query();
          if (signal.aborted || !held) return;
          const ahead = held.filter(({ name }) =>
            name === FOREGROUND_STREAMS || (name && lowerSlots.includes(name)),
          );
          if (ahead.length >= HTTP1_STREAM_LIMIT) {
            // A newer window notification can supersede a full count.
            // Confirm it once so continuous notifications cannot block a GET.
            if (channel && pending && !confirming) return true;
            release();
          } else if (!channel && handoff === undefined && ahead.length === HTTP1_STREAM_LIMIT - 1) {
            // The returning window may register just after this one hides.
            // A quiet stream can send only comments. Keep the timer handle
            // after it fires so each reservation gets at most one extra count.
            handoff = setTimeout(() => this.checkSlotOnEvent?.(), STREAM_HANDOFF_MS);
          }
        } catch {
          // Keep this slot if the count is unavailable.
        }
      };
      // Share one in-flight query and one pending check across a burst.
      let running = false;
      const recheck = async () => {
        if (running) {
          pending = true;
          return;
        }
        running = true;
        let confirming = false;
        do {
          pending = false;
          confirming = (await check(confirming)) === true;
        } while (pending && !signal.aborted);
        running = false;
      };
      if (channel) channel.onmessage = recheck;
      else this.checkSlotOnEvent = recheck;
      void recheck();
    });
  }

  // Six HTTP/1.1 streams can block a foreground GET. Keep at most three
  // background streams and yield slots as more windows become visible.
  private async reserveBackgroundStream(signal: AbortSignal): Promise<void> {
    try {
      const locks = window.navigator.locks;
      if (!locks) return this.countUnlockedStreams(signal, true);
      for (const [slot, name] of BACKGROUND_SLOTS.entries()) {
        if (signal.aborted) return;
        const reserved = await locks.request(name, { ifAvailable: true }, async (lock) => {
          if (!lock || signal.aborted) return false;
          await this.holdStreamSlot(signal, slot);
          return true;
        });
        if (reserved) break;
      }
    } catch {
      return this.countUnlockedStreams(signal, true);
    }
    this.parkBackgroundStream(signal);
  }

  // Without Web Locks, the joining or switching window checks occupancy
  // first (round zero). Only when five other streams answer do we ask
  // hidden windows to count higher-priority peers in fresh rounds.
  // Visible windows take priority, then smaller random IDs.
  private countUnlockedStreams(signal: AbortSignal, hidden: boolean): void {
    if (signal.aborted || !window.BroadcastChannel) return;
    let channel: BroadcastChannel;
    let id: string;
    try {
      id = crypto.getRandomValues(new Uint32Array(2)).join("-");
      channel = new window.BroadcastChannel("hpm-unlocked-events");
    } catch {
      return;
    }
    const send = (message: unknown) => {
      try {
        channel.postMessage(message);
      } catch {
        // Keep the ordinary per-tab stream if messaging is denied too.
        channel.close();
      }
    };
    signal.addEventListener("abort", () => channel.close(), { once: true });
    const peers = new Set<string>();
    // The prefix sorts after every numeric ID, so hidden windows still
    // running the previous client also answer the occupancy probe.
    let probe = `all-${id}`;
    let round = 0;
    const countPriority = () => {
      if (!hidden) return;
      peers.clear();
      probe = id;
      send({ probe, round: ++round });
    };
    channel.onmessage = ({ data }) => {
      if (signal.aborted) return;
      if (data === null) {
        countPriority();
      } else if (typeof data?.probe === "string" && Number.isSafeInteger(data.round)) {
        if (!hidden || id < data.probe) {
          send({ reply: data.probe, round: data.round, peer: id });
        }
      } else if (
        data?.reply === probe && data.round === round && typeof data.peer === "string"
      ) {
        if (peers.size >= HTTP1_STREAM_LIMIT) return;
        peers.add(data.peer);
        if (peers.size < HTTP1_STREAM_LIMIT) return;
        if (round === 0) {
          // Occupancy alone never parks a stream. Include this window
          // in the priority check since it won't receive its own message.
          send(null);
          countPriority();
        } else if (hidden && window.document.hidden) {
          channel.close();
          this.parkBackgroundStream(signal);
        }
      }
    };
    send({ probe, round });
  }

  private parkBackgroundStream(signal: AbortSignal): void {
    if (signal.aborted) return;
    this.clearTimers();
    this.eventSource?.close();
    this.eventSource = null;
    this.flushPending();
    this.handleDisconnect(true);
  }

  private stop(): void {
    if (typeof window !== "undefined") {
      window.document?.removeEventListener("visibilitychange", this.visibilityChanged);
    }
    this.background?.abort();
    this.background = null;
    this.foreground?.abort();
    this.foreground = null;
    this.parked = false;
    this.clearTimers();
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.started = false;
    this.reconnectDelayMs = SSE_INITIAL_RECONNECT_MS;
  }

  public resetForTest = (): void => {
    this.stop();
    this.snapshot = INITIAL_SNAPSHOT;
    this.pendingEvents = [];
    this.rafScheduled = false;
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

  private handleDisconnect(parked = false): void {
    this.parked = parked;
    this.clearStableTimer();
    this.hadDisconnect = true;
    this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
    this.emit();
    for (const listener of this.disconnectListeners) {
      listener();
    }
    if (!this.parked) this.scheduleReconnect();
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
      this.checkSlotOnEvent?.();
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
        if (this.eventSource !== es) return;
        this.clearTimers();
        const reconnected = this.hadDisconnect;
        this.hadDisconnect = false;
        this.parked = false;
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
export const isWorkbenchSseParked = singletonStore.isParked;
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
