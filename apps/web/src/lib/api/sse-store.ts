"use client";

/**
 * Single Tab-Scoped SSE Store (SPEC-09 §4.5 / SPEC-10 §5.4).
 *
 * - Maintains ONE shared `EventSource` per browser tab targeting `/api/hpm/v1/events`.
 * - Subscribes to BOTH default `onmessage` AND all named Rust `hpm-api` SSE event types.
 * - Normalizes BOTH `hpm-api` `StreamEventEnvelope` (`timestamp_unix_ms`, nested `data.*`)
 *   AND legacy top-level telemetry fields.
 * - O(1) bounded background-tab ring buffer (`MAX_RECENT_EVENTS = 24`) + coalesced topic set
 *   so arbitrarily long bursts while `requestAnimationFrame` is paused retain constant memory.
 * - Bounded exponential-backoff reconnect with jitter (`1s -> 2s -> 4s -> ... -> 30s`, reset
 *   on `onopen`, paused when `document.hidden`, immediate reconnect on `online` /
 *   `visibilitychange`, passing numeric `last_event_id`) with clean timer & listener teardown
 *   when `listeners.size === 0`.
 * - Strictly honest offline state: never fabricates fake blocks when `hpm-api` returns `503`.
 */

import { useSyncExternalStore } from "react";
import type { SseTelemetryEvent } from "@/lib/api/types";

export const MAX_RECENT_EVENTS = 24;
export const RECONNECT_BASE_DELAY_MS = 1_000;
export const RECONNECT_MAX_DELAY_MS = 30_000;
export const RECONNECT_JITTER_RATIO = 0.2;

const NUMERIC_EVENT_ID_RE = /^\d+$/;

const NAMED_SSE_TOPICS = [
  "heartbeat",
  "plan.created",
  "simulation.completed",
  "execution.unsigned_ready",
  "portfolio.updated",
  "indexer.progress",
  "history.backfill_progress",
  "bridge.arrival_poll",
  "boundary.resim_ready",
  "stream.resync_required",
  "snapshot.pinned",
] as const;

export type NamedSseTopic = (typeof NAMED_SSE_TOPICS)[number];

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

interface RawWireEnvelope {
  readonly id?: unknown;
  readonly seq?: unknown;
  readonly topic?: unknown;
  readonly event?: unknown;
  readonly event_type?: unknown;
  readonly summary?: unknown;
  readonly message?: unknown;
  readonly detail?: unknown;
  readonly block?: unknown;
  readonly blockNumber?: unknown;
  readonly block_number?: unknown;
  readonly chain?: unknown;
  readonly timestampUnixSecs?: unknown;
  readonly timestamp_unix_secs?: unknown;
  readonly timestamp_unix_ms?: unknown;
  readonly data?: unknown;
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return typeof val === "object" && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function firstNonEmptyString(...values: readonly unknown[]): string | undefined {
  for (const val of values) {
    if (typeof val === "string" && val.length > 0) return val;
  }
  return undefined;
}

function firstFiniteNumber(...values: readonly unknown[]): number | undefined {
  for (const val of values) {
    if (typeof val === "number" && Number.isFinite(val)) return val;
  }
  return undefined;
}

function resolveTimestampUnixSecs(
  parsed: RawWireEnvelope,
  data: Record<string, unknown> | null,
  nowUnixSecs: number,
): number {
  const secs = firstFiniteNumber(
    parsed.timestampUnixSecs,
    parsed.timestamp_unix_secs,
    data?.timestampUnixSecs,
    data?.timestamp_unix_secs,
  );
  if (secs !== undefined) return Math.floor(secs);

  const ms = firstFiniteNumber(parsed.timestamp_unix_ms, data?.timestamp_unix_ms);
  if (ms !== undefined) return Math.floor(ms / 1000);

  return nowUnixSecs;
}

/**
 * Parses and normalizes an incoming SSE `data` JSON frame into an `SseTelemetryEvent`.
 * Supports BOTH canonical `hpm-api` `StreamEventEnvelope` (`timestamp_unix_ms`, nested
 * `data.block_number` / `data.chain` / `data.summary`) AND legacy flat envelopes.
 */
export function normalizeSseEventPayload(
  rawData: string,
  lastEventId: string,
  explicitTopic: string | undefined,
  fallbackSeq: number,
  nowUnixSecs: number = Math.floor(Date.now() / 1000),
): SseTelemetryEvent | null {
  let raw: unknown;
  try {
    raw = JSON.parse(rawData);
  } catch {
    return null;
  }
  const rec = asRecord(raw);
  if (!rec) return null;

  const parsed = rec as RawWireEnvelope;
  const data = asRecord(parsed.data);

  const seqNum = firstFiniteNumber(parsed.seq);
  const id =
    firstNonEmptyString(lastEventId, parsed.id) ??
    (seqNum !== undefined ? String(seqNum) : `sse-${fallbackSeq}`);
  const topic =
    firstNonEmptyString(explicitTopic, parsed.topic, parsed.event, parsed.event_type) ??
    "telemetry";
  const timestampUnixSecs = resolveTimestampUnixSecs(parsed, data, nowUnixSecs);
  const summary =
    firstNonEmptyString(
      parsed.summary,
      parsed.message,
      parsed.detail,
      data?.summary,
      data?.message,
      data?.detail,
    ) ?? `Live event: ${topic}`;
  const blockNumber = firstFiniteNumber(
    parsed.blockNumber,
    parsed.block_number,
    parsed.block,
    data?.blockNumber,
    data?.block_number,
    data?.block,
    data?.pinned_block_number,
  );
  const chain = firstNonEmptyString(parsed.chain, data?.chain);

  return {
    id,
    topic,
    timestampUnixSecs,
    summary,
    blockNumber,
    chain,
  };
}

/** Computes bounded exponential backoff with symmetric jitter (`1s -> 2s -> ... -> 30s`). */
export function computeReconnectDelayMs(
  attempt: number,
  randomFn: () => number = Math.random,
): number {
  const safeAttempt = Math.max(0, Math.min(attempt, 10));
  const exponential = Math.min(
    RECONNECT_MAX_DELAY_MS,
    RECONNECT_BASE_DELAY_MS * 2 ** safeAttempt,
  );
  const jitter = 1 - RECONNECT_JITTER_RATIO + randomFn() * (RECONNECT_JITTER_RATIO * 2);
  return Math.max(1, Math.min(RECONNECT_MAX_DELAY_MS, Math.round(exponential * jitter)));
}

export interface EventSourceLike {
  onopen: ((ev: Event) => unknown) | null;
  onmessage: ((ev: MessageEvent<string>) => unknown) | null;
  onerror: ((ev: Event) => unknown) | null;
  addEventListener(type: string, listener: (ev: Event) => void): void;
  close(): void;
}

export interface GlacierSseStoreOptions {
  readonly createEventSource?: (url: string) => EventSourceLike;
  readonly scheduleRaf?: (cb: () => void) => number;
  readonly cancelRaf?: (id: number) => void;
  readonly setTimer?: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  readonly clearTimer?: (id: ReturnType<typeof setTimeout>) => void;
  readonly random?: () => number;
  readonly nowUnixSecs?: () => number;
  readonly isDocumentHidden?: () => boolean;
}

export class GlacierSseStore {
  private snapshot: SseStoreSnapshot = INITIAL_SNAPSHOT;
  private topicListeners = new Map<string, Set<() => void>>();
  private listeners = new Set<() => void>();
  private eventSource: EventSourceLike | null = null;

  // Fixed-size O(1) ring buffer holding at most MAX_RECENT_EVENTS pending events while RAF is paused.
  private pendingRing: (SseTelemetryEvent | undefined)[] = Array.from<
    SseTelemetryEvent | undefined
  >({ length: MAX_RECENT_EVENTS });
  private pendingHead = 0;
  private pendingBuffered = 0;
  private pendingCount = 0;
  private pendingLastEventId: string | null = null;
  private pendingLatestBlock: number | null = null;
  private pendingLatestChain: string | null = null;
  private pendingTopics = new Set<string>();

  private rafId: number | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempts = 0;
  private pausedWhileHidden = false;
  private lifecycleAttached = false;
  private started = false;

  private readonly createEventSourceFn: ((url: string) => EventSourceLike) | undefined;
  private readonly scheduleRafFn: ((cb: () => void) => number) | undefined;
  private readonly cancelRafFn: ((id: number) => void) | undefined;
  private readonly setTimerFn:
    | ((cb: () => void, ms: number) => ReturnType<typeof setTimeout>)
    | undefined;
  private readonly clearTimerFn: ((id: ReturnType<typeof setTimeout>) => void) | undefined;
  private readonly randomFn: () => number;
  private readonly nowUnixSecsFn: () => number;
  private readonly isDocumentHiddenFn: (() => boolean) | undefined;

  constructor(options: GlacierSseStoreOptions = {}) {
    this.createEventSourceFn = options.createEventSource;
    this.scheduleRafFn = options.scheduleRaf;
    this.cancelRafFn = options.cancelRaf;
    this.setTimerFn = options.setTimer;
    this.clearTimerFn = options.clearTimer;
    this.randomFn = options.random ?? Math.random;
    this.nowUnixSecsFn = options.nowUnixSecs ?? (() => Math.floor(Date.now() / 1000));
    this.isDocumentHiddenFn = options.isDocumentHidden;
  }

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (this.canConnect() && !this.started) {
      this.started = true;
      this.attachLifecycleListeners();
      this.connect();
    }
    return () => {
      this.listeners.delete(listener);
      if (this.listeners.size === 0) {
        this.teardown();
      }
    };
  };

  public getSnapshot = (): SseStoreSnapshot => this.snapshot;

  public getServerSnapshot = (): SseStoreSnapshot => INITIAL_SNAPSHOT;

  // Reuse the shell stream. A burst should trigger at most one query per
  // topic per frame and never open an extra connection for a view.
  public onTopic = (topic: NamedSseTopic, callback: () => void): (() => void) => {
    const listeners = this.topicListeners.get(topic) ?? new Set<() => void>();
    this.topicListeners.set(topic, listeners);
    listeners.add(callback);
    return () => {
      listeners.delete(callback);
    };
  };

  private canConnect(): boolean {
    return this.createEventSourceFn !== undefined || typeof window !== "undefined";
  }

  private isHidden(): boolean {
    if (this.isDocumentHiddenFn) return this.isDocumentHiddenFn();
    return typeof document !== "undefined" && document.hidden === true;
  }

  private emit(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      if (this.clearTimerFn) {
        this.clearTimerFn(this.reconnectTimer);
      } else {
        clearTimeout(this.reconnectTimer);
      }
      this.reconnectTimer = null;
    }
  }

  private cancelPendingRaf(): void {
    if (this.rafId !== null) {
      if (this.cancelRafFn) {
        this.cancelRafFn(this.rafId);
      } else if (typeof cancelAnimationFrame !== "undefined") {
        cancelAnimationFrame(this.rafId);
      }
      this.rafId = null;
    }
  }

  private clearPendingBuffer(): void {
    for (let i = 0; i < MAX_RECENT_EVENTS; i += 1) {
      this.pendingRing[i] = undefined;
    }
    this.pendingHead = 0;
    this.pendingBuffered = 0;
    this.pendingCount = 0;
    this.pendingLastEventId = null;
    this.pendingLatestBlock = null;
    this.pendingLatestChain = null;
    this.pendingTopics.clear();
  }

  private handleVisibilityChange = (): void => {
    if (this.isHidden()) {
      if (this.reconnectTimer !== null) {
        this.clearReconnectTimer();
        this.pausedWhileHidden = true;
      }
      return;
    }

    const shouldReconnect =
      this.listeners.size > 0 &&
      this.started &&
      this.eventSource === null &&
      (this.pausedWhileHidden || this.reconnectTimer !== null);
    this.pausedWhileHidden = false;
    if (shouldReconnect) {
      this.clearReconnectTimer();
      this.reconnectAttempts = 0;
      this.connect();
    }
  };

  private handleOnline = (): void => {
    if (
      this.listeners.size > 0 &&
      this.started &&
      this.eventSource === null &&
      !this.isHidden()
    ) {
      this.pausedWhileHidden = false;
      this.clearReconnectTimer();
      this.reconnectAttempts = 0;
      this.connect();
    }
  };

  private attachLifecycleListeners(): void {
    if (this.lifecycleAttached) return;
    this.lifecycleAttached = true;
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", this.handleVisibilityChange);
    }
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("online", this.handleOnline);
    }
  }

  private detachLifecycleListeners(): void {
    if (!this.lifecycleAttached) return;
    this.lifecycleAttached = false;
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", this.handleVisibilityChange);
    }
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("online", this.handleOnline);
    }
  }

  private teardown(): void {
    this.clearReconnectTimer();
    this.cancelPendingRaf();
    this.detachLifecycleListeners();
    if (this.eventSource) {
      const es = this.eventSource;
      this.eventSource = null;
      es.close();
    }
    this.clearPendingBuffer();
    this.started = false;
    this.reconnectAttempts = 0;
    this.pausedWhileHidden = false;
  }

  private scheduleReconnect(): void {
    if (this.listeners.size === 0 || !this.started || this.eventSource !== null) return;
    if (this.isHidden()) {
      this.pausedWhileHidden = true;
      return;
    }
    this.clearReconnectTimer();
    const delayMs = computeReconnectDelayMs(this.reconnectAttempts, this.randomFn);
    this.reconnectAttempts += 1;
    const onFire = () => {
      this.reconnectTimer = null;
      if (this.listeners.size === 0 || !this.started || this.eventSource !== null) return;
      if (this.isHidden()) {
        this.pausedWhileHidden = true;
        return;
      }
      this.connect();
    };
    this.reconnectTimer = this.setTimerFn
      ? this.setTimerFn(onFire, delayMs)
      : setTimeout(onFire, delayMs);
  }

  private flushPending = (): void => {
    this.rafId = null;
    if (this.pendingCount === 0) return;

    const newestFirst: SseTelemetryEvent[] = [];
    for (let i = 0; i < this.pendingBuffered; i += 1) {
      const idx = (this.pendingHead - 1 - i + MAX_RECENT_EVENTS) % MAX_RECENT_EVENTS;
      const item = this.pendingRing[idx];
      if (item !== undefined) {
        newestFirst.push(item);
      }
      this.pendingRing[idx] = undefined;
    }

    const totalCount = this.pendingCount;
    const lastId = this.pendingLastEventId ?? this.snapshot.lastEventId;
    const latestBlock = this.pendingLatestBlock ?? this.snapshot.latestBlock;
    const latestChain = this.pendingLatestChain ?? this.snapshot.latestChain;
    const topics = Array.from(this.pendingTopics);

    this.pendingHead = 0;
    this.pendingBuffered = 0;
    this.pendingCount = 0;
    this.pendingLastEventId = null;
    this.pendingLatestBlock = null;
    this.pendingLatestChain = null;
    this.pendingTopics.clear();

    const merged =
      newestFirst.length >= MAX_RECENT_EVENTS
        ? newestFirst
        : [...newestFirst, ...this.snapshot.recentEvents].slice(0, MAX_RECENT_EVENTS);

    this.snapshot = {
      ...this.snapshot,
      connected: true,
      mode: "live",
      lastEventId: lastId,
      latestBlock,
      latestChain,
      eventCount: this.snapshot.eventCount + totalCount,
      recentEvents: merged,
    };
    this.emit();
    for (const topic of topics) {
      this.topicListeners.get(topic)?.forEach((listener) => listener());
    }
  };

  private scheduleFlush(): void {
    if (this.rafId !== null) return;
    if (this.scheduleRafFn) {
      this.rafId = this.scheduleRafFn(this.flushPending);
      return;
    }
    if (typeof requestAnimationFrame === "undefined") return;
    this.rafId = requestAnimationFrame(this.flushPending);
  }

  private enqueuePending(event: SseTelemetryEvent): void {
    this.pendingRing[this.pendingHead] = event;
    this.pendingHead = (this.pendingHead + 1) % MAX_RECENT_EVENTS;
    if (this.pendingBuffered < MAX_RECENT_EVENTS) {
      this.pendingBuffered += 1;
    }
    this.pendingCount += 1;
    this.pendingLastEventId = event.id;
    if (event.blockNumber !== undefined) {
      this.pendingLatestBlock = event.blockNumber;
    }
    if (event.chain !== undefined) {
      this.pendingLatestChain = event.chain;
    }
    this.pendingTopics.add(event.topic);
  }

  private handleIncoming(ev: MessageEvent<string>, explicitTopic?: string): void {
    const normalized = normalizeSseEventPayload(
      ev.data,
      ev.lastEventId ?? "",
      explicitTopic,
      this.snapshot.eventCount + this.pendingCount + 1,
      this.nowUnixSecsFn(),
    );
    if (!normalized) {
      // Ignore non-JSON keepalive comments
      return;
    }
    this.enqueuePending(normalized);
    this.scheduleFlush();
  }

  private buildStreamUrl(): string {
    const cursor = this.pendingLastEventId ?? this.snapshot.lastEventId;
    if (cursor && NUMERIC_EVENT_ID_RE.test(cursor)) {
      return `/api/hpm/v1/events?last_event_id=${encodeURIComponent(cursor)}`;
    }
    return "/api/hpm/v1/events";
  }

  private connect(): void {
    if (this.listeners.size === 0 || !this.started) return;
    if (this.eventSource !== null) return;

    const createEs =
      this.createEventSourceFn ??
      (typeof EventSource !== "undefined" ? (url: string) => new EventSource(url) : undefined);
    if (!createEs) return;

    try {
      const es = createEs(this.buildStreamUrl());
      this.eventSource = es;

      es.onopen = () => {
        if (this.eventSource !== es) return;
        this.clearReconnectTimer();
        this.reconnectAttempts = 0;
        this.pausedWhileHidden = false;
        if (!this.snapshot.connected || this.snapshot.mode !== "live") {
          this.snapshot = { ...this.snapshot, connected: true, mode: "live" };
          this.emit();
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
        this.eventSource = null;
        es.close();
        if (this.snapshot.connected || this.snapshot.mode !== "offline") {
          this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
          this.emit();
        }
        this.scheduleReconnect();
      };
    } catch {
      this.eventSource = null;
      if (this.snapshot.connected || this.snapshot.mode !== "offline") {
        this.snapshot = { ...this.snapshot, connected: false, mode: "offline" };
        this.emit();
      }
      this.scheduleReconnect();
    }
  }
}

const singletonStore = new GlacierSseStore();
export const onWorkbenchEvent = singletonStore.onTopic;

export function useSseStore(): SseStoreSnapshot {
  return useSyncExternalStore(
    singletonStore.subscribe,
    singletonStore.getSnapshot,
    singletonStore.getServerSnapshot,
  );
}
