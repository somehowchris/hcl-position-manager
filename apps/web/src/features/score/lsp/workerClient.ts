/**
 * Lazy browser-only client for the Rust WASM HCL Language Intelligence Web Worker.
 *
 * - 100% SSR & Storybook safe (checks `typeof window` and `typeof Worker`).
 * - Monotonic `docVersion` coalescing discards stale `analyze` responses.
 * - Cursor-only `DOC_CACHE` fast path sends ~60 B scalar cursor queries and reuses cached
 *   `graph` / `diagnostics` object references (zero multi-MiB `postMessage` structured clone
 *   and zero downstream React graph re-renders on caret moves).
 * - A clean V2 analysis can cover plain text appended to an existing EOF line comment.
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
import { sameGraphValue } from "./graphEquality";
import type {
  HclAnalyzeIncrementalFullResponse,
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCompletionsResponse,
  HclCursorRequest,
  HclDefinitionResponse,
  HclHoverResponse,
  HclWorkerAnalyzeWireResponse,
  HclWorkerCursorRequest,
  HclWorkerCursorWireResponse,
  InitCatalogResponse,
  LiveGraphDto,
  LspEngineMode,
  LspWorkerRequestType,
  LspWorkerResponse,
} from "./types";

type FallbackAnalyzerModule = typeof import("./fallbackAnalyzer");
let fallbackModulePromise: Promise<FallbackAnalyzerModule> | null = null;

function loadFallbackAnalyzer(): Promise<FallbackAnalyzerModule> {
  if (!fallbackModulePromise) {
    fallbackModulePromise = import("./fallbackAnalyzer");
  }
  return fallbackModulePromise;
}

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
// Keep in sync with MAX_WASM_SOURCE_BYTES in hpm-wasm/src/analyzer.rs.
const MAX_WASM_SOURCE_BYTES = 2 * 1024 * 1024;

interface TrailingComment {
  readonly source: string;
  readonly remainingBytes: number;
}

function eligibleTrailingComment(
  req: HclAnalyzeRequest,
  full: HclAnalyzeIncrementalFullResponse,
): TrailingComment | null {
  // Only a clean, fully parsed V2 document establishes this invariant. Its program
  // digest covers desired state and providers, and no node spans the EOF comment.
  const { source } = req;
  if (
    full.unchanged !== false ||
    !full.doc_version ||
    full.doc_version !== (full.doc_version >>> 0) ||
    full.version !== req.version ||
    !full.ok ||
    full.diagnostics.length !== 0 ||
    full.schema_generation !== "v2" ||
    full.graph.mode !== "solved" ||
    !full.program_id ||
    full.active_node_id !== null ||
    req.cursor_utf16 !== source.length ||
    req.input_bindings !== undefined
  ) {
    return null;
  }

  // In a successful parse this line cannot close a string, template, block
  // comment (e.g. "# */") or heredoc (the delimiter must be an identifier).
  const newline = source.lastIndexOf("\n");
  if (newline < 0 || !/^#[\w .,-]*$/.test(source.slice(newline + 1))) return null;
  // The incremental WASM string bridge replaces lone surrogates, unlike JSON lookups.
  if (!source.isWellFormed?.() || source.includes("\ufeff")) return null;
  const remainingBytes = MAX_WASM_SOURCE_BYTES - new TextEncoder().encode(source).length;
  return remainingBytes > 0 ? { source, remainingBytes } : null;
}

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

function canonicalBindingsKey(bindings?: Readonly<Record<string, string>>): string {
  if (!bindings) return "";
  const keys = Object.keys(bindings);
  if (keys.length === 0) return "";
  keys.sort();
  return JSON.stringify(keys.map((k) => [k, bindings[k] ?? ""]));
}

// intel.rs resolves these literal assignments from the current line and the
// catalog. Template, registry, member and namespace queries need the full file.
const STATIC_VALUE = /^[ \t]*(?:chain|source_chain|dest_chain|backend|default_backend|async_strategy|receipt_standard|layer_kind|schema_version|mode|source|protocol)[ \t]*=[ \t]*"[a-zA-Z0-9_./-]*$/;
const INTEGER_VALUE = /^[ \t]*[a-zA-Z_][a-zA-Z0-9_]*[ \t]*=[ \t]*[0-9]+$/;

function completionPrefix(req: HclCursorRequest): HclCursorRequest {
  // Match MAX_WASM_SOURCE_BYTES in hpm-wasm/src/analyzer.rs.
  const maxBytes = 2 * 1024 * 1024;
  const { source, cursor_utf16: cursor } = req;
  if (
    source.length < 4096 ||
    source.length > maxBytes ||
    req.path !== undefined ||
    !Number.isSafeInteger(cursor) ||
    cursor <= 0 ||
    cursor > source.length
  ) return req;
  const start = source.lastIndexOf("\n", cursor - 1) + 1;
  if (start === 0 || cursor - start > 512) return req;
  const line = source.slice(start, cursor);
  if (!STATIC_VALUE.test(line) && !INTEGER_VALUE.test(line)) return req;

  // Preserve the JSON decoder and WASM byte limit for malformed or large inputs.
  if (!source.isWellFormed?.()) return req;
  // Each non-ASCII UTF-16 unit adds at most two bytes. Bound the scan on
  // Unicode-heavy files and send the full source when the size is uncertain.
  if (source.length * 3 > maxBytes) {
    const nonAscii = /[\u0080-\uffff]/g;
    let remaining = Math.min(512, (maxBytes - source.length) / 2);
    while (nonAscii.test(source)) {
      remaining -= 1;
      if (remaining < 0) return req;
    }
  }
  return { source: line, cursor_utf16: line.length };
}

function isDeltaHit(
  res: HclWorkerAnalyzeWireResponse | HclWorkerCursorWireResponse,
): res is {
  readonly unchanged: true;
  readonly version: number;
  readonly doc_version: number;
  readonly active_node_id: string | null;
} {
  return "unchanged" in res && res.unchanged === true;
}

function normalizeFullAnalyzeResponse(
  wire: HclAnalyzeIncrementalFullResponse,
  previousGraph?: LiveGraphDto,
): HclAnalyzeResponse {
  const graph = wire.graph;
  const reuseGraph =
    previousGraph &&
    previousGraph.mode === graph.mode &&
    previousGraph.plan_id === graph.plan_id &&
    previousGraph.nodes.length === graph.nodes.length &&
    previousGraph.edges.length === graph.edges.length &&
    // Late insertions can shift only the final declaration without changing the plan.
    previousGraph.nodes.at(-1)?.span?.end_utf16 === graph.nodes.at(-1)?.span?.end_utf16 &&
    sameGraphValue(previousGraph, graph);
  return {
    schema_version: wire.schema_version,
    version: wire.version,
    ok: wire.ok,
    program_id: wire.program_id,
    schema_generation: wire.schema_generation,
    diagnostics: wire.diagnostics,
    graph: reuseGraph ? previousGraph : graph,
    active_node_id: wire.active_node_id,
  };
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
  private pendingUpgradeNotify = false;
  private lastAnalyzeSource: string | null = null;
  private lastAnalyzePath: string | undefined = undefined;
  private lastAnalyzeBindingsKey = "";
  private lastDocVersion = 0;
  private lastFullResponse: HclAnalyzeResponse | null = null;
  private comment: TrailingComment | null = null;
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
      if (nextMode === "fallback") {
        // Underlying worker failed or restarted; drop local DOC_CACHE cursor tracking so a
        // later recovery worker never receives a stale `doc_version`.
        this.pendingUpgradeNotify = false;
        this.clearAnalyzeCache();
      }
      for (const listener of this.modeListeners) {
        listener(nextMode);
      }
      if (
        nextMode === "wasm" &&
        this.analysisUpgradeListeners.size > 0 &&
        this.lastFallbackAnalyzeReq !== null
      ) {
        this.pendingUpgradeNotify = true;
        void this.refreshPendingAnalysis();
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
   * pure-TS fallback analyzer and has not yet been superseded by a newer edit or WASM re-analysis.
   */
  public hasPendingWasmRefresh(): boolean {
    return (
      !this.disposed &&
      this.lastFallbackAnalyzeReq !== null &&
      this.lastFallbackAnalyzeReq.version === this.latestAnalyzeVersion
    );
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
   * monotonic `version` coalescing so stale fallback snapshots can never overwrite newer edits
   * or trigger duplicate in-flight WASM RPCs.
   */
  public async refreshPendingAnalysis(): Promise<HclAnalyzeResponse | null> {
    if (
      this.disposed ||
      !this.pool.isWasmReady() ||
      this.lastFallbackAnalyzeReq === null ||
      this.lastFallbackAnalyzeReq.version !== this.latestAnalyzeVersion
    ) {
      return null;
    }
    const pendingReq = this.lastFallbackAnalyzeReq;
    return this.analyze(pendingReq);
  }

  public setCatalogModules(modules: readonly ProtocolModuleEntry[]): void {
    this.catalogModules = modules;
    this.comment = null;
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

  private notifyUpgradeIfPending(result: HclAnalyzeResponse): HclAnalyzeResponse {
    if (this.pendingUpgradeNotify && !this.disposed) {
      this.pendingUpgradeNotify = false;
      for (const listener of this.analysisUpgradeListeners) {
        listener(result);
      }
    }
    return result;
  }

  private clearAnalyzeCache(): void {
    this.lastAnalyzeSource = null;
    this.lastAnalyzePath = undefined;
    this.lastAnalyzeBindingsKey = "";
    this.lastDocVersion = 0;
    this.lastFullResponse = null;
    this.comment = null;
  }

  private applyCursorDelta(
    version: number,
    activeNodeId: string | null,
  ): HclAnalyzeResponse | null {
    this.comment = null;
    const cached = this.lastFullResponse;
    if (!cached) return null;
    if (cached.version === version && cached.active_node_id === activeNodeId) {
      return cached;
    }
    // Preserve cached `graph` and `diagnostics` object identity so React skips graph re-layout.
    const merged: HclAnalyzeResponse = {
      schema_version: cached.schema_version,
      version,
      ok: cached.ok,
      program_id: cached.program_id,
      schema_generation: cached.schema_generation,
      diagnostics: cached.diagnostics,
      graph: cached.graph,
      active_node_id: activeNodeId,
    };
    this.lastFullResponse = merged;
    return merged;
  }

  /** A replacement editor may share this worker with its predecessor. */
  public nextAnalyzeVersion(): number {
    return this.latestAnalyzeVersion + 1;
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
      // Clear pending fallback state before dispatching so concurrent mode/upgrade listeners
      // cannot trigger duplicate WASM RPC storms while this request is in flight. If the RPC
      // fails, the fallback path below re-records `this.lastFallbackAnalyzeReq = req`.
      this.lastFallbackAnalyzeReq = null;
      try {
        const bindingsKey = canonicalBindingsKey(req.input_bindings);
        const matchesContext =
          this.lastDocVersion > 0 &&
          req.path === this.lastAnalyzePath &&
          bindingsKey === this.lastAnalyzeBindingsKey;

        const comment = this.comment;
        const added = comment ? req.source.length - comment.source.length : 0;
        if (
          comment &&
          matchesContext &&
          this.lastFullResponse &&
          req.input_bindings === undefined &&
          req.cursor_utf16 === req.source.length &&
          req.version === (req.version >>> 0) &&
          added > 0 &&
          added <= comment.remainingBytes &&
          req.source.startsWith(comment.source) &&
          /^[\w .,-]+$/.test(req.source.slice(comment.source.length))
        ) {
          // Each added ASCII unit is one byte. Keep the actual worker source and
          // doc_version paired: cursor RPCs must never target a synthetic document.
          this.comment = { source: req.source, remainingBytes: comment.remainingBytes - added };
          return this.notifyUpgradeIfPending({ ...this.lastFullResponse, version: req.version });
        }

        // Retire the shortcut before any analysis RPC, even one whose reply becomes stale.
        this.comment = null;

        // Cursor-only fast path: send scalar doc_version + cursor_utf16 (~60 B, zero source copy).
        if (matchesContext && this.lastFullResponse && req.source === this.lastAnalyzeSource) {
          const cursorReq: HclWorkerCursorRequest = {
            doc_version: this.lastDocVersion,
            version: req.version,
            cursor_utf16: req.cursor_utf16,
          };
          const delta = await this.pool.sendRaw<HclWorkerCursorWireResponse>(
            this.ownerId,
            "cursor",
            cursorReq,
            this.pool.getRpcTimeoutMs(),
          );
          if (this.disposed || req.version < this.latestAnalyzeVersion) {
            return null;
          }
          if (isDeltaHit(delta) && delta.doc_version === this.lastDocVersion) {
            const merged = this.applyCursorDelta(delta.version, delta.active_node_id);
            if (merged) return this.notifyUpgradeIfPending(merged);
          }
          // Worker/WASM cache was invalidated; reset docVersion and re-analyze cleanly below.
          this.lastDocVersion = 0;
        }

        const payload = { ...req, client_doc_version: this.lastDocVersion };
        let wireRes = await this.pool.sendRaw<HclWorkerAnalyzeWireResponse>(
          this.ownerId,
          "analyze",
          payload,
          this.pool.getRpcTimeoutMs(),
        );
        if (this.disposed || payload.version < this.latestAnalyzeVersion) {
          return null;
        }

        if (isDeltaHit(wireRes)) {
          if (
            this.lastFullResponse &&
            this.lastDocVersion > 0 &&
            wireRes.doc_version === this.lastDocVersion
          ) {
            const merged = this.applyCursorDelta(wireRes.version, wireRes.active_node_id);
            return merged ? this.notifyUpgradeIfPending(merged) : null;
          }
          // Unexpected delta without matching local full response: request full payload once.
          this.clearAnalyzeCache();
          wireRes = await this.pool.sendRaw<HclWorkerAnalyzeWireResponse>(
            this.ownerId,
            "analyze",
            { ...payload, client_doc_version: 0 },
            this.pool.getRpcTimeoutMs(),
          );
          if (this.disposed || payload.version < this.latestAnalyzeVersion || isDeltaHit(wireRes)) {
            return null;
          }
        }

        const normalized = normalizeFullAnalyzeResponse(wireRes, this.lastFullResponse?.graph);
        this.lastAnalyzeSource = payload.source;
        this.lastAnalyzePath = payload.path;
        this.lastAnalyzeBindingsKey = bindingsKey;
        this.lastDocVersion = typeof wireRes.doc_version === "number" ? wireRes.doc_version : 0;
        this.lastFullResponse = normalized;
        this.comment = eligibleTrailingComment(payload, wireRes);
        return this.notifyUpgradeIfPending(normalized);
      } catch {
        this.clearAnalyzeCache();
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM analyze call failed");
        }
      }
    }

    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    this.lastFallbackAnalyzeReq = req;
    const { analyzeFallback } = await loadFallbackAnalyzer();
    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    const fallbackResult = analyzeFallback(req, this.catalogModules);
    if (
      this.pool.isWasmReady() &&
      this.analysisUpgradeListeners.size > 0 &&
      this.lastFallbackAnalyzeReq === req &&
      !this.pendingUpgradeNotify
    ) {
      this.pendingUpgradeNotify = true;
      void this.refreshPendingAnalysis();
    }
    return fallbackResult;
  }

  private lookupRequest(req: HclCursorRequest): HclCursorRequest {
    // Lookups on earlier lines have identical tokens, spans and symbols. Query the
    // worker's actual parsed snapshot there to avoid reparsing it on every hover.
    // Unconfirmed edits and positions on the final line always use the supplied text.
    const parsed = this.lastAnalyzeSource;
    if (
      this.comment &&
      parsed !== null &&
      req.source.length > parsed.length &&
      req.source === this.comment.source &&
      req.path === this.lastAnalyzePath &&
      Number.isInteger(req.cursor_utf16) &&
      req.cursor_utf16 >= 0 &&
      req.cursor_utf16 < parsed.lastIndexOf("\n")
    ) {
      return { ...req, source: parsed };
    }
    return req;
  }

  public async complete(req: HclCursorRequest): Promise<HclCompletionsResponse> {
    if (!this.disposed && !this.pool.isWasmReady()) {
      void this.pool.ensureBackgroundInit();
    }
    if (!this.disposed && this.pool.isWasmReady()) {
      const query = req.source === this.lastAnalyzeSource ? req : completionPrefix(req);
      if (query !== req) return this.completeLiteral(query, req);
      try {
        return await this.pool.sendRaw<HclCompletionsResponse>(
          this.ownerId,
          "complete",
          this.lookupRequest(req),
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM complete call failed");
        }
      }
    }
    const { completeFallback } = await loadFallbackAnalyzer();
    return completeFallback(req, this.catalogModules);
  }

  private async completeLiteral(
    query: HclCursorRequest,
    full: HclCursorRequest,
  ): Promise<HclCompletionsResponse> {
    try {
      const result = await this.pool.sendRaw<HclCompletionsResponse>(
        this.ownerId,
        "complete",
        query,
        this.pool.getRpcTimeoutMs(),
      );
      return {
        items: result.items,
        replace_from_utf16: full.cursor_utf16 - query.cursor_utf16 + result.replace_from_utf16,
      };
    } catch {
      if (!this.disposed) {
        this.pool.reportRpcFailure("WASM complete call failed");
      }
      const { completeFallback } = await loadFallbackAnalyzer();
      return completeFallback(full, this.catalogModules);
    }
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
          this.lookupRequest(req),
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM hover call failed");
        }
      }
    }
    const { hoverFallback } = await loadFallbackAnalyzer();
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
          this.lookupRequest(req),
          this.pool.getRpcTimeoutMs(),
        );
      } catch {
        if (!this.disposed) {
          this.pool.reportRpcFailure("WASM definition call failed");
        }
      }
    }
    const { definitionFallback } = await loadFallbackAnalyzer();
    return definitionFallback(req);
  }

  public dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.lastFallbackAnalyzeReq = null;
    this.pendingUpgradeNotify = false;
    this.clearAnalyzeCache();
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
