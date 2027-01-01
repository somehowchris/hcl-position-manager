/**
 * Lazy browser-only client for the Rust WASM HCL Language Intelligence Web Worker.
 *
 * - 100% SSR & Storybook safe (checks `typeof window` and `typeof Worker`).
 * - Monotonic `docVersion` coalescing discards stale `analyze` responses.
 * - Cursor-only `DOC_CACHE` fast path sends ~60 B scalar cursor queries and reuses cached
 *   `graph` / `diagnostics` object references (zero multi-MiB `postMessage` structured clone
 *   and zero downstream React graph re-renders on caret moves).
 * - A clean V2 analysis can cover plain text appended to an existing EOF line comment.
 * - Clean silent degradation to pure-TS `fallbackAnalyzer.ts` when Worker or WASM fails
 *   (zero `console.*` errors, zero unsolicited backend HTTP calls).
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
  readonly resolve: (value: unknown) => void;
  readonly reject: (reason: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

const WORKER_SCRIPT_URL = "/wasm/hcl-worker.js";
const INIT_TIMEOUT_MS = 8_000;
const RPC_TIMEOUT_MS = 5_000;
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

export class HclLspWorkerClient {
  private worker: Worker | null = null;
  private mode: LspEngineMode = "initializing";
  private initPromise: Promise<LspEngineMode> | null = null;
  private nextRequestId = 1;
  private latestAnalyzeVersion = 0;
  private disposed = false;
  private navigationEligible = true;
  private catalogModules: readonly ProtocolModuleEntry[] = [];
  private initMeta: InitCatalogResponse | null = null;
  private lastAnalyzeSource: string | null = null;
  private lastAnalyzePath: string | undefined = undefined;
  private lastAnalyzeBindingsKey = "";
  private lastDocVersion = 0;
  private lastFullResponse: HclAnalyzeResponse | null = null;
  private comment: TrailingComment | null = null;
  private readonly pending = new Map<number, PendingRequest>();
  private readonly modeListeners = new Set<(mode: LspEngineMode) => void>();

  public getMode(): LspEngineMode {
    return this.mode;
  }

  public getInitMeta(): InitCatalogResponse | null {
    return this.initMeta;
  }

  public setCatalogModules(modules: readonly ProtocolModuleEntry[]): void {
    this.catalogModules = modules;
    this.comment = null;
  }

  public subscribeMode(listener: (mode: LspEngineMode) => void): () => void {
    this.modeListeners.add(listener);
    return () => {
      this.modeListeners.delete(listener);
    };
  }

  private clearAnalyzeCache(): void {
    this.lastAnalyzeSource = null;
    this.lastAnalyzePath = undefined;
    this.lastAnalyzeBindingsKey = "";
    this.lastDocVersion = 0;
    this.lastFullResponse = null;
    this.comment = null;
  }

  private setMode(next: LspEngineMode): void {
    if (this.mode === next) return;
    this.mode = next;
    for (const listener of this.modeListeners) {
      listener(next);
    }
  }

  private failToFallback(reason: string): void {
    this.clearAnalyzeCache();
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
    this.setMode("fallback");
  }

  private sendRaw<T>(
    type: LspWorkerRequestType,
    payload: HclCursorRequest | HclWorkerCursorRequest | (HclAnalyzeRequest & { client_doc_version: number }) | undefined,
    timeoutMs: number,
  ): Promise<T> {
    // Reset must not make an edited worker eligible again. WASM memory cannot shrink.
    if (payload && "source" in payload && (
      payload.source.length > 8 * 1024 ||
      (this.lastAnalyzeSource !== null && payload.source !== this.lastAnalyzeSource) ||
      payload.path !== undefined ||
      ("input_bindings" in payload && payload.input_bindings !== undefined)
    )) {
      this.navigationEligible = false;
    }
    return new Promise<T>((resolve, reject) => {
      if (!this.worker || this.disposed) {
        reject(new Error("Worker unavailable"));
        return;
      }
      const id = this.nextRequestId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`WASM worker timed out on ${type}`));
      }, timeoutMs);

      this.pending.set(id, {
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

  private attachWorker(worker: Worker): void {
    this.worker = worker;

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
      this.failToFallback("Worker runtime error");
    };

    worker.onmessageerror = () => {
      this.failToFallback("Worker message deserialization error");
    };
  }

  public ensureReady(): Promise<LspEngineMode> {
    if (this.disposed) return Promise.resolve("fallback");
    if (this.mode === "wasm" || this.mode === "fallback") {
      return Promise.resolve(this.mode);
    }
    if (this.initPromise) return this.initPromise;

    if (typeof window === "undefined" || typeof Worker === "undefined") {
      this.setMode("fallback");
      return Promise.resolve("fallback");
    }

    this.initPromise = (async () => {
      try {
        const worker = new Worker(WORKER_SCRIPT_URL, { type: "module" });
        this.attachWorker(worker);

        const initRes = await this.sendRaw<InitCatalogResponse>("init", undefined, INIT_TIMEOUT_MS);
        if (this.disposed) return "fallback";
        if (!initRes || !initRes.ok) {
          this.failToFallback(initRes?.error ?? "WASM init returned ok=false");
          return "fallback";
        }
        this.initMeta = initRes;
        this.setMode("wasm");
        return "wasm";
      } catch (err) {
        this.failToFallback(err instanceof Error ? err.message : "WASM worker init failed");
        return "fallback";
      }
    })();

    return this.initPromise;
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

  public async analyze(req: HclAnalyzeRequest): Promise<HclAnalyzeResponse | null> {
    if (req.version < this.latestAnalyzeVersion) {
      return null;
    }
    this.latestAnalyzeVersion = req.version;

    const activeMode = await this.ensureReady();
    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }

    if (activeMode === "wasm") {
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
          return { ...this.lastFullResponse, version: req.version };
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
          const delta = await this.sendRaw<HclWorkerCursorWireResponse>(
            "cursor",
            cursorReq,
            RPC_TIMEOUT_MS,
          );
          if (this.disposed || req.version < this.latestAnalyzeVersion) {
            return null;
          }
          if (isDeltaHit(delta) && delta.doc_version === this.lastDocVersion) {
            const merged = this.applyCursorDelta(delta.version, delta.active_node_id);
            if (merged) return merged;
          }
          // Worker/WASM cache was invalidated; reset docVersion and re-analyze cleanly below.
          this.lastDocVersion = 0;
        }

        const payload = { ...req, client_doc_version: this.lastDocVersion };
        let wireRes = await this.sendRaw<HclWorkerAnalyzeWireResponse>(
          "analyze",
          payload,
          RPC_TIMEOUT_MS,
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
            return this.applyCursorDelta(wireRes.version, wireRes.active_node_id);
          }
          // Unexpected delta without matching local full response: request full payload once.
          this.clearAnalyzeCache();
          wireRes = await this.sendRaw<HclWorkerAnalyzeWireResponse>(
            "analyze",
            { ...payload, client_doc_version: 0 },
            RPC_TIMEOUT_MS,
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
        return normalized;
      } catch {
        this.failToFallback("WASM analyze call failed");
      }
    }

    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    const { analyzeFallback } = await loadFallbackAnalyzer();
    if (this.disposed || req.version < this.latestAnalyzeVersion) {
      return null;
    }
    return analyzeFallback(req, this.catalogModules);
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
    const activeMode = await this.ensureReady();
    if (activeMode === "wasm") {
      const query = req.source === this.lastAnalyzeSource ? req : completionPrefix(req);
      if (query !== req) return this.completeLiteral(query, req);
      try {
        return await this.sendRaw<HclCompletionsResponse>(
          "complete",
          this.lookupRequest(req),
          RPC_TIMEOUT_MS,
        );
      } catch {
        this.failToFallback("WASM complete call failed");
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
      const result = await this.sendRaw<HclCompletionsResponse>("complete", query, RPC_TIMEOUT_MS);
      return {
        items: result.items,
        replace_from_utf16: full.cursor_utf16 - query.cursor_utf16 + result.replace_from_utf16,
      };
    } catch {
      this.failToFallback("WASM complete call failed");
      const { completeFallback } = await loadFallbackAnalyzer();
      return completeFallback(full, this.catalogModules);
    }
  }

  public async hover(req: HclCursorRequest): Promise<HclHoverResponse> {
    const activeMode = await this.ensureReady();
    if (activeMode === "wasm") {
      try {
        return await this.sendRaw<HclHoverResponse>("hover", this.lookupRequest(req), RPC_TIMEOUT_MS);
      } catch {
        this.failToFallback("WASM hover call failed");
      }
    }
    const { hoverFallback } = await loadFallbackAnalyzer();
    return hoverFallback(req, this.catalogModules);
  }

  public async definition(req: HclCursorRequest): Promise<HclDefinitionResponse> {
    const activeMode = await this.ensureReady();
    if (activeMode === "wasm") {
      try {
        return await this.sendRaw<HclDefinitionResponse>(
          "definition",
          this.lookupRequest(req),
          RPC_TIMEOUT_MS,
        );
      } catch {
        this.failToFallback("WASM definition call failed");
      }
    }
    const { definitionFallback } = await loadFallbackAnalyzer();
    return definitionFallback(req);
  }

  public detachForNavigation(starter: string | null): HclLspWorkerClient | null {
    if (
      !starter || !this.worker || !this.navigationEligible || this.mode !== "wasm" ||
      this.pending.size || this.modeListeners.size || !this.lastFullResponse?.ok ||
      this.lastAnalyzeSource !== starter
    ) return null;
    // Transfer only the idle worker. An old editor may still have calls awaiting
    // ensureReady() before their RPC is registered in pending.
    const next = new HclLspWorkerClient();
    next.attachWorker(this.worker);
    this.worker = null;
    next.mode = "wasm";
    next.initMeta = this.initMeta;
    next.nextRequestId = this.nextRequestId;
    return next;
  }

  public dispose(): void {
    this.disposed = true;
    this.clearAnalyzeCache();
    for (const [, req] of this.pending.entries()) {
      clearTimeout(req.timer);
      req.reject(new Error("LSP client disposed"));
    }
    this.pending.clear();
    if (this.worker) {
      try {
        this.worker.terminate();
      } catch {
        // Ignore termination failures
      }
      this.worker = null;
    }
    this.modeListeners.clear();
  }
}

export function createHclLspClient(): HclLspWorkerClient {
  return new HclLspWorkerClient();
}

// Allow a brief detour from an unedited starter within this page. Only the initialized
// worker stays warm. CodeMirror must request a full analysis even for unchanged text.
const IDLE_TIMEOUT_MS = 3_000;

function canKeepWorker(): boolean {
  if (typeof window === "undefined" || window.document.visibilityState !== "visible") return false;
  // Keep the ordinary teardown on constrained devices and when RAM is unknown.
  const nav = window.navigator;
  return "deviceMemory" in nav && typeof nav.deviceMemory === "number" && nav.deviceMemory >= 8;
}

let paused: {
  client: HclLspWorkerClient;
  expires: number;
  timer: ReturnType<typeof setTimeout>;
} | null = null;

function takePausedClient() {
  if (!paused) return null;
  const { client, timer, expires } = paused;
  paused = null;
  clearTimeout(timer);
  window.removeEventListener("pagehide", discardPausedClient);
  window.document.removeEventListener("visibilitychange", discardPausedClient);
  return { client, expires };
}

function discardPausedClient() {
  takePausedClient()?.client.dispose();
}

export function acquireScoreClient(): HclLspWorkerClient {
  const idle = takePausedClient();
  // Timers can be throttled in background tabs.
  if (idle && canKeepWorker() && Date.now() < idle.expires && idle.client.getMode() === "wasm") {
    return idle.client;
  }
  idle?.client.dispose();
  return createHclLspClient();
}

export function releaseScoreClient(client: HclLspWorkerClient, starter: string | null): void {
  const next = canKeepWorker() ? client.detachForNavigation(starter) : null;
  client.dispose();
  if (!next) return;
  discardPausedClient();
  paused = {
    client: next,
    expires: Date.now() + IDLE_TIMEOUT_MS,
    timer: setTimeout(discardPausedClient, IDLE_TIMEOUT_MS),
  };
  window.addEventListener("pagehide", discardPausedClient);
  window.document.addEventListener("visibilitychange", discardPausedClient);
}
