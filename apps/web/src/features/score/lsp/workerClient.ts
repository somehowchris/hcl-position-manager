/**
 * Lazy browser-only client for the Rust WASM HCL Language Intelligence Web Worker.
 *
 * - 100% SSR & Storybook safe (checks `typeof window` and `typeof Worker`).
 * - Monotonic `docVersion` coalescing discards stale `analyze` responses.
 * - Clean silent degradation to pure-TS `fallbackAnalyzer.ts` when Worker or WASM fails
 *   (zero `console.*` errors, zero unsolicited backend HTTP calls).
 */

import type { ProtocolModuleEntry } from "@/lib/api/types";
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

export class HclLspWorkerClient {
  private worker: Worker | null = null;
  private mode: LspEngineMode = "initializing";
  private initPromise: Promise<LspEngineMode> | null = null;
  private nextRequestId = 1;
  private latestAnalyzeVersion = 0;
  private disposed = false;
  private catalogModules: readonly ProtocolModuleEntry[] = [];
  private initMeta: InitCatalogResponse | null = null;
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

  private failToFallback(reason: string): void {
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

  private sendRaw<T>(type: LspWorkerRequestType, payload: unknown, timeoutMs: number): Promise<T> {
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
        const res = await this.sendRaw<HclAnalyzeResponse>("analyze", req, RPC_TIMEOUT_MS);
        if (this.disposed || req.version < this.latestAnalyzeVersion) {
          return null;
        }
        return res;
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

  public async complete(req: HclCursorRequest): Promise<HclCompletionsResponse> {
    const activeMode = await this.ensureReady();
    if (activeMode === "wasm") {
      try {
        return await this.sendRaw<HclCompletionsResponse>("complete", req, RPC_TIMEOUT_MS);
      } catch {
        this.failToFallback("WASM complete call failed");
      }
    }
    const { completeFallback } = await loadFallbackAnalyzer();
    return completeFallback(req, this.catalogModules);
  }

  public async hover(req: HclCursorRequest): Promise<HclHoverResponse> {
    const activeMode = await this.ensureReady();
    if (activeMode === "wasm") {
      try {
        return await this.sendRaw<HclHoverResponse>("hover", req, RPC_TIMEOUT_MS);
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
        return await this.sendRaw<HclDefinitionResponse>("definition", req, RPC_TIMEOUT_MS);
      } catch {
        this.failToFallback("WASM definition call failed");
      }
    }
    const { definitionFallback } = await loadFallbackAnalyzer();
    return definitionFallback(req);
  }

  public dispose(): void {
    this.disposed = true;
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
