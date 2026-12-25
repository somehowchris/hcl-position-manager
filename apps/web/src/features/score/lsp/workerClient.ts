/**
 * Lazy browser-only client for the Rust WASM HCL Language Intelligence Web Worker.
 *
 * - 100% SSR & Storybook safe (checks `typeof window` and `typeof Worker`).
 * - Monotonic `docVersion` coalescing discards stale `analyze` responses.
 * - Non-blocking Slow-3G resilience: serves immediate `<2 ms` pure-TS fallback analysis
 *   while WASM continues downloading/initializing asynchronously in the background with a
 *   generous timeout (60 s) and retryable health check, then smoothly upgrades to `"wasm"`
 *   when ready (never killing in-flight downloads after 8 s).
 * - Reference-counted module-level singleton worker pool inside `createHclLspClient()` keeps
 *   the warm WASM worker alive across `/score` mount/unmount navigations (and React StrictMode
 *   double-mounts); `dispose()` releases only the caller's handle/listeners.
 * - Zero `console.*` errors, zero unsolicited backend HTTP calls.
 */

import type { ProtocolModuleEntry } from "@/lib/api/types";
import {
  analyzeFallback,
  completeFallback,
  definitionFallback,
  hoverFallback,
} from "./fallbackAnalyzer";
import type {
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCompletionsResponse,
  HclCursorRequest,
  HclDefinitionResponse,
  HclHoverResponse,
  InitCatalogResponse,
  LspEngineMode,
  LspWorkerRequestType,
  LspWorkerResponse,
} from "./types";

interface PendingRequest {
  readonly ownerId: number | null;
  readonly resolve: (value: unknown) => void;
  readonly reject: (reason: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export type WorkerInitState = "idle" | "initializing" | "ready" | "failed";

export interface HclLspWorkerLike {
  onmessage: ((event: MessageEvent<LspWorkerResponse>) => void) | null;
  onerror: ((event: { preventDefault?: () => void }) => void) | null;
  onmessageerror: (() => void) | null;
  postMessage(message: unknown): void;
  terminate(): void;
}

export interface HclLspClientOptions {
  /** Use the shared module-level singleton worker pool (default `false` for direct construction, `true` in `createHclLspClient()`). */
  readonly shared?: boolean;
  /** Eagerly start background WASM initialization when attached (default `false` for direct construction, `true` in `createHclLspClient()`). */
  readonly eagerWarmup?: boolean;
  /** Custom worker factory for deterministic unit tests. */
  readonly workerFactory?: () => HclLspWorkerLike;
  /** Custom network constraint detector (defaults to `navigator.connection` heuristic). */
  readonly isConstrainedNetwork?: () => boolean;
  /** Generous background WASM init timeout before allowing retryable fallback (default 60_000 ms). */
  readonly initTimeoutMs?: number;
  /** Maximum initial passive mount grace wait on fast networks before serving fallback without killing init (default 1_500 ms). */
  readonly fastInitGraceMs?: number;
  /** Per-RPC timeout after WASM is warm (default 5_000 ms). */
  readonly rpcTimeoutMs?: number;
  /** Cooldown before retrying a failed WASM init on health check / new mount (default 30_000 ms). */
  readonly retryCooldownMs?: number;
  /** Idle retention window after last handle disposes before terminating warm worker (default 300_000 ms). */
  readonly idleDisposeMs?: number;
  /** Maximum background init attempts before staying in fallback until explicit reset (default 3). */
  readonly maxInitAttempts?: number;
}

const WORKER_SCRIPT_URL = "/wasm/hcl-worker.js";
const BACKGROUND_INIT_TIMEOUT_MS = 60_000;
const FAST_INIT_GRACE_MS = 1_500;
const RPC_TIMEOUT_MS = 5_000;
const RETRY_COOLDOWN_MS = 30_000;
const IDLE_DISPOSE_MS = 5 * 60_000;
const MAX_INIT_ATTEMPTS = 3;

interface NetworkInformationLike {
  readonly effectiveType?: string;
  readonly saveData?: boolean;
  readonly rtt?: number;
  readonly downlink?: number;
}

function defaultIsConstrainedNetwork(): boolean {
  if (typeof navigator === "undefined") return false;
  const nav = navigator as Navigator & { readonly connection?: NetworkInformationLike };
  const conn = nav.connection;
  if (!conn) return false;
  if (conn.saveData === true) return true;
  if (
    conn.effectiveType === "slow-2g" ||
    conn.effectiveType === "2g" ||
    conn.effectiveType === "3g"
  ) {
    return true;
  }
  if (typeof conn.rtt === "number" && conn.rtt >= 300) return true;
  if (typeof conn.downlink === "number" && conn.downlink > 0 && conn.downlink <= 1.5) return true;
  return false;
}

function unrefTimer(timer: ReturnType<typeof setTimeout>): void {
  const maybeNodeTimer = timer as unknown as { unref?: () => void };
  maybeNodeTimer.unref?.();
}

interface PoolConfig {
  readonly workerFactory?: () => HclLspWorkerLike;
  readonly isConstrainedNetwork: () => boolean;
  readonly initTimeoutMs: number;
  readonly fastInitGraceMs: number;
  readonly rpcTimeoutMs: number;
  readonly retryCooldownMs: number;
  readonly idleDisposeMs: number;
  readonly maxInitAttempts: number;
}

class SharedWasmWorkerPool {
  private worker: HclLspWorkerLike | null = null;
  private mode: LspEngineMode = "initializing";
  private initState: WorkerInitState = "idle";
  private initPromise: Promise<LspEngineMode> | null = null;
  private initStartedAt = 0;
  private initExceededFastGrace = false;
  private initMeta: InitCatalogResponse | null = null;
  private lastInitFailureAt = 0;
  private initAttempts = 0;
  private workerCreations = 0;
  private nextRequestId = 1;
  private refCount = 0;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private graceTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly pending = new Map<number, PendingRequest>();
  private readonly modeListeners = new Set<(mode: LspEngineMode) => void>();
  private readonly graceResolvers = new Set<() => void>();
  private readonly config: PoolConfig;

  constructor(config: PoolConfig) {
    this.config = config;
  }

  public getMode(): LspEngineMode {
    return this.mode;
  }

  public getInitState(): WorkerInitState {
    return this.initState;
  }

  public getInitMeta(): InitCatalogResponse | null {
    return this.initMeta;
  }

  public isWasmReady(): boolean {
    return this.initState === "ready" && this.worker !== null;
  }

  public getStats(): {
    readonly refCount: number;
    readonly workerCreations: number;
    readonly hasWorker: boolean;
    readonly mode: LspEngineMode;
    readonly initState: WorkerInitState;
  } {
    return {
      refCount: this.refCount,
      workerCreations: this.workerCreations,
      hasWorker: this.worker !== null,
      mode: this.mode,
      initState: this.initState,
    };
  }

  public acquire(eagerWarmup: boolean): void {
    this.refCount += 1;
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (eagerWarmup) {
      this.ensureBackgroundInit();
    }
  }

  public release(ownerId: number, terminateImmediately: boolean): void {
    this.cancelOwnerRequests(ownerId);
    this.refCount = Math.max(0, this.refCount - 1);
    if (this.refCount === 0) {
      if (terminateImmediately) {
        this.shutdownNow();
      } else {
        this.scheduleIdleDispose();
      }
    }
  }

  public subscribeMode(listener: (mode: LspEngineMode) => void): () => void {
    this.modeListeners.add(listener);
    return () => {
      this.modeListeners.delete(listener);
    };
  }

  private setMode(next: LspEngineMode): void {
    if (this.mode === next) return;
    this.mode = next;
    for (const listener of this.modeListeners) {
      listener(next);
    }
  }

  private clearGraceTimer(): void {
    if (this.graceTimer !== null) {
      clearTimeout(this.graceTimer);
      this.graceTimer = null;
    }
  }

  private notifyGraceWaiters(): void {
    if (this.graceResolvers.size === 0) return;
    const resolvers = Array.from(this.graceResolvers);
    this.graceResolvers.clear();
    for (const resolve of resolvers) {
      resolve();
    }
  }

  private canSpawnWorker(): boolean {
    if (this.config.workerFactory) return true;
    return typeof window !== "undefined" && typeof Worker !== "undefined";
  }

  private canRetryInit(now: number): boolean {
    if (this.initState !== "failed") return false;
    if (this.initAttempts >= this.config.maxInitAttempts) return false;
    return now - this.lastInitFailureAt >= this.config.retryCooldownMs;
  }

  private terminateWorkerAndRejectPending(reason: string): void {
    if (this.worker) {
      try {
        this.worker.terminate();
      } catch {
        // Ignore termination failures
      }
      this.worker = null;
    }
    for (const [id, req] of this.pending.entries()) {
      clearTimeout(req.timer);
      req.reject(new Error(reason));
      this.pending.delete(id);
    }
  }

  private handleWorkerFailure(reason: string): void {
    this.clearGraceTimer();
    this.initPromise = null;
    this.initMeta = null;
    this.initState = "failed";
    this.lastInitFailureAt = Date.now();
    this.terminateWorkerAndRejectPending(reason);
    this.setMode("fallback");
    this.notifyGraceWaiters();
  }

  private scheduleIdleDispose(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.config.idleDisposeMs <= 0) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (this.refCount === 0) {
        this.shutdownNow();
      }
    }, this.config.idleDisposeMs);
    unrefTimer(this.idleTimer);
  }

  public shutdownNow(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    this.clearGraceTimer();
    this.initPromise = null;
    this.initState = "idle";
    this.initExceededFastGrace = false;
    this.initStartedAt = 0;
    this.initMeta = null;
    this.mode = "initializing";
    this.terminateWorkerAndRejectPending("LSP worker pool shut down");
    this.modeListeners.clear();
    this.notifyGraceWaiters();
  }

  public cancelOwnerRequests(ownerId: number): void {
    for (const [id, req] of this.pending.entries()) {
      if (req.ownerId === ownerId) {
        clearTimeout(req.timer);
        req.reject(new Error("LSP client disposed"));
        this.pending.delete(id);
      }
    }
  }

  public sendRaw<T>(
    ownerId: number | null,
    type: LspWorkerRequestType,
    payload: unknown,
    timeoutMs: number,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (!this.worker) {
        reject(new Error("Worker unavailable"));
        return;
      }
      const id = this.nextRequestId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`WASM worker timed out on ${type}`));
      }, timeoutMs);
      unrefTimer(timer);

      this.pending.set(id, {
        ownerId,
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      try {
        this.worker.postMessage({ id, type, payload });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /**
   * Starts (or returns the in-flight) asynchronous background WASM initialization.
   * Never blocks callers that choose not to await the returned promise.
   */
  public ensureBackgroundInit(): Promise<LspEngineMode> {
    if (this.initState === "ready" && this.worker !== null) {
      return Promise.resolve("wasm");
    }
    if (this.initState === "initializing" && this.initPromise !== null) {
      return this.initPromise;
    }
    if (!this.canSpawnWorker()) {
      this.initState = "failed";
      this.setMode("fallback");
      return Promise.resolve("fallback");
    }

    const now = Date.now();
    if (this.initState === "failed" && !this.canRetryInit(now)) {
      return Promise.resolve("fallback");
    }

    const isRetry = this.initAttempts > 0;
    this.initAttempts += 1;
    this.initState = "initializing";
    this.initStartedAt = now;

    const constrained = this.config.isConstrainedNetwork();
    // On Slow 3G / constrained networks or retries, serve immediate fallback right away while
    // keeping WASM downloading quietly in the background (never stuck in "initializing").
    if (constrained || isRetry || this.config.fastInitGraceMs <= 0) {
      this.initExceededFastGrace = true;
      this.setMode("fallback");
    } else {
      this.initExceededFastGrace = false;
      this.setMode("initializing");
      this.clearGraceTimer();
      this.graceTimer = setTimeout(() => {
        this.graceTimer = null;
        if (this.initState === "initializing") {
          this.initExceededFastGrace = true;
          // Transition visible status to fallback so UI never stalls in "initializing",
          // while intentionally keeping the in-flight WASM worker alive!
          this.setMode("fallback");
          this.notifyGraceWaiters();
        }
      }, this.config.fastInitGraceMs);
      unrefTimer(this.graceTimer);
    }

    const promise = (async (): Promise<LspEngineMode> => {
      try {
        const worker = this.config.workerFactory
          ? this.config.workerFactory()
          : (new Worker(WORKER_SCRIPT_URL, { type: "module" }) as unknown as HclLspWorkerLike);
        this.worker = worker;
        this.workerCreations += 1;

        worker.onmessage = (event: MessageEvent<LspWorkerResponse>) => {
          const msg = event.data;
          if (!msg || typeof msg.id !== "number") return;
          const entry = this.pending.get(msg.id);
          if (!entry) return;
          clearTimeout(entry.timer);
          this.pending.delete(msg.id);
          if (msg.ok) {
            entry.resolve(msg.data);
          } else {
            entry.reject(new Error(msg.error ?? "WASM worker error"));
          }
        };

        worker.onerror = (ev) => {
          ev.preventDefault?.();
          if (this.worker === worker) {
            this.handleWorkerFailure("Worker runtime error");
          }
        };

        worker.onmessageerror = () => {
          if (this.worker === worker) {
            this.handleWorkerFailure("Worker message deserialization error");
          }
        };

        const initRes = await this.sendRaw<InitCatalogResponse>(
          null,
          "init",
          undefined,
          this.config.initTimeoutMs,
        );
        // Check if this worker was replaced/shut down while init was in flight
        if (this.worker !== worker) {
          return this.mode === "wasm" ? "wasm" : "fallback";
        }
        if (!initRes || !initRes.ok) {
          this.handleWorkerFailure(initRes?.error ?? "WASM init returned ok=false");
          return "fallback";
        }
        this.clearGraceTimer();
        this.initMeta = initRes;
        this.initState = "ready";
        this.initPromise = null;
        this.setMode("wasm");
        this.notifyGraceWaiters();
        return "wasm";
      } catch (err) {
        if (this.initState === "initializing") {
          this.handleWorkerFailure(err instanceof Error ? err.message : "WASM worker init failed");
        }
        return "fallback";
      }
    })();

    this.initPromise = promise;
    return promise;
  }

  /**
   * Waits at most the remaining initial fast-boot grace window for cold WASM on fast networks.
   * Returns immediately (0 ms) on Slow 3G, once fast grace has elapsed, when WASM is ready, or on failure.
   */
  public waitForInitialFastGrace(registerCancel: (cancel: () => void) => () => void): Promise<void> {
    if (this.initState !== "initializing" || this.initExceededFastGrace) {
      return Promise.resolve();
    }
    const elapsed = Date.now() - this.initStartedAt;
    if (elapsed >= this.config.fastInitGraceMs) {
      this.initExceededFastGrace = true;
      this.clearGraceTimer();
      this.setMode("fallback");
      this.notifyGraceWaiters();
      return Promise.resolve();
    }

    return new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        this.graceResolvers.delete(done);
        unregister();
        resolve();
      };
      const unregister = registerCancel(done);
      this.graceResolvers.add(done);
    });
  }

  public reportRpcFailure(reason: string): void {
    if (this.initState === "ready") {
      this.handleWorkerFailure(reason);
    }
  }

  public getRpcTimeoutMs(): number {
    return this.config.rpcTimeoutMs;
  }
}

let sharedPool: SharedWasmWorkerPool | null = null;
let sharedPoolOverrides: Partial<PoolConfig> | null = null;
let nextClientOwnerId = 1;

function allocateClientOwnerId(): number {
  const id = nextClientOwnerId;
  nextClientOwnerId = id + 1;
  return id;
}

function getOrCreateSharedPool(): SharedWasmWorkerPool {
  if (sharedPool === null) {
    sharedPool = new SharedWasmWorkerPool({
      workerFactory: sharedPoolOverrides?.workerFactory,
      isConstrainedNetwork: sharedPoolOverrides?.isConstrainedNetwork ?? defaultIsConstrainedNetwork,
      initTimeoutMs: sharedPoolOverrides?.initTimeoutMs ?? BACKGROUND_INIT_TIMEOUT_MS,
      fastInitGraceMs: sharedPoolOverrides?.fastInitGraceMs ?? FAST_INIT_GRACE_MS,
      rpcTimeoutMs: sharedPoolOverrides?.rpcTimeoutMs ?? RPC_TIMEOUT_MS,
      retryCooldownMs: sharedPoolOverrides?.retryCooldownMs ?? RETRY_COOLDOWN_MS,
      idleDisposeMs: sharedPoolOverrides?.idleDisposeMs ?? IDLE_DISPOSE_MS,
      maxInitAttempts: sharedPoolOverrides?.maxInitAttempts ?? MAX_INIT_ATTEMPTS,
    });
  }
  return sharedPool;
}

/**
 * Resets the module-level singleton worker pool for isolated unit tests.
 * Optionally installs test overrides for subsequent `createHclLspClient()` calls.
 */
export function resetSharedHclLspPoolForTests(overrides?: Partial<PoolConfig>): void {
  if (sharedPool !== null) {
    sharedPool.shutdownNow();
    sharedPool = null;
  }
  sharedPoolOverrides = overrides ?? null;
}

/**
 * Inspects reference-counted singleton pool stats for unit tests and diagnostics.
 */
export function getSharedHclLspPoolStatsForTests(): {
  readonly refCount: number;
  readonly workerCreations: number;
  readonly hasWorker: boolean;
  readonly mode: LspEngineMode;
  readonly initState: WorkerInitState;
} {
  if (sharedPool === null) {
    return {
      refCount: 0,
      workerCreations: 0,
      hasWorker: false,
      mode: "initializing",
      initState: "idle",
    };
  }
  return sharedPool.getStats();
}

export class HclLspWorkerClient {
  private readonly ownerId = allocateClientOwnerId();
  private readonly pool: SharedWasmWorkerPool;
  private readonly isShared: boolean;
  private latestAnalyzeVersion = 0;
  private initialAnalyzeSource: string | null = null;
  private lastFallbackAnalyzeReq: HclAnalyzeRequest | null = null;
  private disposed = false;
  private catalogModules: readonly ProtocolModuleEntry[] = [];
  private readonly modeListeners = new Set<(mode: LspEngineMode) => void>();
  private readonly analysisUpgradeListeners = new Set<(result: HclAnalyzeResponse) => void>();
  private readonly activeWaiters = new Set<() => void>();
  private readonly unsubPool: () => void;

  constructor(options?: HclLspClientOptions) {
    this.isShared = options?.shared === true;
    if (this.isShared) {
      this.pool = getOrCreateSharedPool();
    } else {
      this.pool = new SharedWasmWorkerPool({
        workerFactory: options?.workerFactory,
        isConstrainedNetwork: options?.isConstrainedNetwork ?? defaultIsConstrainedNetwork,
        initTimeoutMs: options?.initTimeoutMs ?? BACKGROUND_INIT_TIMEOUT_MS,
        fastInitGraceMs: options?.fastInitGraceMs ?? FAST_INIT_GRACE_MS,
        rpcTimeoutMs: options?.rpcTimeoutMs ?? RPC_TIMEOUT_MS,
        retryCooldownMs: options?.retryCooldownMs ?? RETRY_COOLDOWN_MS,
        idleDisposeMs: options?.idleDisposeMs ?? 0,
        maxInitAttempts: options?.maxInitAttempts ?? MAX_INIT_ATTEMPTS,
      });
    }

    this.unsubPool = this.pool.subscribeMode((nextMode) => {
      if (this.disposed) return;
      for (const listener of this.modeListeners) {
        listener(nextMode);
      }
      if (
        nextMode === "wasm" &&
        this.analysisUpgradeListeners.size > 0 &&
        this.lastFallbackAnalyzeReq !== null
      ) {
        void this.refreshPendingAnalysis().then((upgraded) => {
          if (!upgraded || this.disposed) return;
          for (const listener of this.analysisUpgradeListeners) {
            listener(upgraded);
          }
        });
      }
    });

    this.pool.acquire(options?.eagerWarmup === true);
  }

  public getMode(): LspEngineMode {
    if (this.disposed) return "fallback";
    return this.pool.getMode();
  }

  public getInitMeta(): InitCatalogResponse | null {
    return this.pool.getInitMeta();
  }

  public isWasmInitializing(): boolean {
    return !this.disposed && this.pool.getInitState() === "initializing";
  }

  /**
   * Returns `true` when the latest `analyze()` response served on this client came from the
   * pure-TS fallback analyzer and has not yet been re-analyzed by the Rust WASM engine.
   */
  public hasPendingWasmRefresh(): boolean {
    return !this.disposed && this.lastFallbackAnalyzeReq !== null;
  }

  /**
   * Subscribes to automatic background WASM re-analysis results when the engine upgrades from
   * fallback to `"wasm"` on an untouched document.
   */
  public subscribeWasmUpgradeAnalysis(listener: (result: HclAnalyzeResponse) => void): () => void {
    if (this.disposed) {
      return () => {};
    }
    this.analysisUpgradeListeners.add(listener);
    return () => {
      this.analysisUpgradeListeners.delete(listener);
    };
  }

  /**
   * Re-runs the most recent fallback-analyzed document against the warm WASM worker, preserving
   * monotonic `version` coalescing so stale results cannot overwrite newer edits.
   */
  public async refreshPendingAnalysis(): Promise<HclAnalyzeResponse | null> {
    if (this.disposed || !this.pool.isWasmReady() || this.lastFallbackAnalyzeReq === null) {
      return null;
    }
    const pendingReq = this.lastFallbackAnalyzeReq;
    const targetVersion = Math.max(this.latestAnalyzeVersion, pendingReq.version);
    return this.analyze({ ...pendingReq, version: targetVersion });
  }

  public setCatalogModules(modules: readonly ProtocolModuleEntry[]): void {
    this.catalogModules = modules;
  }

  public subscribeMode(listener: (mode: LspEngineMode) => void): () => void {
    if (this.disposed) {
      return () => {};
    }
    this.modeListeners.add(listener);
    return () => {
      this.modeListeners.delete(listener);
    };
  }

  private registerWaiter(cancel: () => void): () => void {
    this.activeWaiters.add(cancel);
    return () => {
      this.activeWaiters.delete(cancel);
    };
  }

  private wakeWaiters(): void {
    if (this.activeWaiters.size === 0) return;
    const waiters = Array.from(this.activeWaiters);
    this.activeWaiters.clear();
    for (const cancel of waiters) {
      cancel();
    }
  }

  /**
   * Starts background WASM initialization if not already running and resolves when
   * initialization completes (`"wasm"` on success, `"fallback"` on failure/SSR).
   */
  public ensureReady(): Promise<LspEngineMode> {
    if (this.disposed) return Promise.resolve("fallback");
    return this.pool.ensureBackgroundInit();
  }

  public async analyze(req: HclAnalyzeRequest): Promise<HclAnalyzeResponse | null> {
    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    this.latestAnalyzeVersion = req.version;
    const isInitialPassiveSource =
      this.initialAnalyzeSource === null || this.initialAnalyzeSource === req.source;
    if (this.initialAnalyzeSource === null) {
      this.initialAnalyzeSource = req.source;
    } else if (!isInitialPassiveSource) {
      // User started editing interactively: wake any initial mount grace wait immediately.
      this.wakeWaiters();
    }

    // Kick off background WASM init without blocking interactive callers.
    if (!this.pool.isWasmReady()) {
      void this.pool.ensureBackgroundInit();
    }

    // On fast networks during passive initial mount only, wait up to the short fast-boot grace
    // window so localhost/broadband upgrades seamlessly to the solved WASM DAG. Interactive edits
    // and constrained/Slow-3G networks skip this wait completely and serve immediate <2 ms fallback.
    if (isInitialPassiveSource && this.pool.getInitState() === "initializing") {
      await this.pool.waitForInitialFastGrace((cancel) => this.registerWaiter(cancel));
      if (this.disposed || req.version < this.latestAnalyzeVersion) {
        return null;
      }
    }

    if (this.pool.isWasmReady()) {
      try {
        const res = await this.pool.sendRaw<HclAnalyzeResponse>(
          this.ownerId,
          "analyze",
          req,
          this.pool.getRpcTimeoutMs(),
        );
        if (this.disposed || req.version < this.latestAnalyzeVersion) {
          return null;
        }
        this.lastFallbackAnalyzeReq = null;
        return res;
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM analyze call failed");
        }
      }
    }

    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    this.lastFallbackAnalyzeReq = req;
    return analyzeFallback(req, this.catalogModules);
  }

  public async complete(req: HclCursorRequest): Promise<HclCompletionsResponse> {
    if (!this.disposed && !this.pool.isWasmReady()) {
      void this.pool.ensureBackgroundInit();
    }
    if (!this.disposed && this.pool.isWasmReady()) {
      try {
        return await this.pool.sendRaw<HclCompletionsResponse>(
          this.ownerId,
          "complete",
          req,
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM complete call failed");
        }
      }
    }
    return completeFallback(req, this.catalogModules);
  }

  public async hover(req: HclCursorRequest): Promise<HclHoverResponse> {
    if (!this.disposed && !this.pool.isWasmReady()) {
      void this.pool.ensureBackgroundInit();
    }
    if (!this.disposed && this.pool.isWasmReady()) {
      try {
        return await this.pool.sendRaw<HclHoverResponse>(
          this.ownerId,
          "hover",
          req,
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM hover call failed");
        }
      }
    }
    return hoverFallback(req, this.catalogModules);
  }

  public async definition(req: HclCursorRequest): Promise<HclDefinitionResponse> {
    if (!this.disposed && !this.pool.isWasmReady()) {
      void this.pool.ensureBackgroundInit();
    }
    if (!this.disposed && this.pool.isWasmReady()) {
      try {
        return await this.pool.sendRaw<HclDefinitionResponse>(
          this.ownerId,
          "definition",
          req,
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM definition call failed");
        }
      }
    }
    return definitionFallback(req);
  }

  public dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.lastFallbackAnalyzeReq = null;
    this.wakeWaiters();
    this.unsubPool();
    this.modeListeners.clear();
    this.analysisUpgradeListeners.clear();
    // Shared clients keep the warm singleton worker alive across `/score` mount/unmount cycles;
    // isolated direct instances terminate immediately when released.
    this.pool.release(this.ownerId, !this.isShared);
  }
}

export function createHclLspClient(): HclLspWorkerClient {
  return new HclLspWorkerClient({ shared: true, eagerWarmup: true });
}
