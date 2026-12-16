import { HclLspWorkerClient } from "@/features/score/lsp/workerClient";
import type {
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCursorRequest,
  HclDefinitionResponse,
  HclCompletionsResponse,
  HclHoverResponse,
  LspEngineMode,
  LspWorkerRequestType,
} from "@/features/score/lsp/types";
import {
  analyzeFallback,
  completeFallback,
  definitionFallback,
  hoverFallback,
} from "@/features/score/lsp/fallbackAnalyzer";
import { modules } from "./ProtocolCatalog";

export class StudioClient extends HclLspWorkerClient {
  private engine?: Worker;
  private version = 0;
  private readonly active = new Set<() => void>();

  constructor(private readonly change: (mode: LspEngineMode) => void) {
    super();
    try {
      this.engine = new Worker(new URL("./analyzer.worker.ts", import.meta.url), { type: "module" });
      this.engine.onerror = (event) => {
        event.preventDefault();
        this.stop();
      };
    } catch {
      change("fallback");
    }
  }

  private stop() {
    this.engine?.terminate();
    this.engine = undefined;
    for (const cancel of this.active) cancel();
  }

  invalidate() {
    this.version++;
  }

  override dispose() {
    this.invalidate();
    this.stop();
    super.dispose();
  }

  private async request<T>(
    type: LspWorkerRequestType,
    payload: HclAnalyzeRequest | HclCursorRequest,
    fallback: () => T,
  ): Promise<T> {
    const engine = this.engine;
    if (engine) {
      const result = await new Promise<T | null>((resolve) => {
        const { port1, port2 } = new MessageChannel();
        const finish = (value: T | null) => {
          clearTimeout(timer);
          port1.close();
          this.active.delete(cancel);
          resolve(value);
        };
        const cancel = () => finish(null);
        const timer = setTimeout(cancel, 5000);
        this.active.add(cancel);
        port1.onmessage = (event) => finish(event.data);
        engine.postMessage({ type, payload }, [port2]);
      });
      if (result) {
        this.change("wasm");
        return result;
      }
      this.stop();
    }
    this.change("fallback");
    return fallback();
  }

  // The editor also starts debounced lint requests. An explicit check is
  // guarded by the draft revision, independent of the lint request sequence.
  check(req: HclAnalyzeRequest) {
    return this.request<HclAnalyzeResponse>("analyze", req, () => analyzeFallback(req, modules));
  }

  override async analyze(req: HclAnalyzeRequest) {
    const version = ++this.version;
    const result = await this.check(req);
    return version === this.version ? result : null;
  }
  override complete(req: HclCursorRequest) {
    return this.request<HclCompletionsResponse>("complete", req, () => completeFallback(req, modules));
  }
  override hover(req: HclCursorRequest) {
    return this.request<HclHoverResponse>("hover", req, () => hoverFallback(req, modules));
  }
  override definition(req: HclCursorRequest) {
    return this.request<HclDefinitionResponse>("definition", req, () => definitionFallback(req));
  }
}
