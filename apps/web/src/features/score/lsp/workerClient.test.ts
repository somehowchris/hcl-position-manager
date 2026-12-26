import assert from "node:assert/strict";
import test from "node:test";
import { performance } from "node:perf_hooks";
import type {
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCompletionsResponse,
  HclDefinitionResponse,
  HclHoverResponse,
  InitCatalogResponse,
  LspEngineMode,
  LspWorkerRequest,
  LspWorkerResponse,
} from "./types";
import {
  HclLspWorkerClient,
  createHclLspClient,
  getSharedHclLspPoolStatsForTests,
  resetSharedHclLspPoolForTests,
  type HclLspWorkerLike,
} from "./workerClient";

const SAMPLE_HCL = `workspace "glacier" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}

position "root" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}`;

function makeSolvedResponse(req: HclAnalyzeRequest): HclAnalyzeResponse {
  return {
    schema_version: "1.0.0",
    version: req.version,
    ok: true,
    program_id: "0x" + "1".repeat(64),
    schema_generation: "v1",
    diagnostics: [],
    graph: {
      mode: "solved",
      plan_id: "0x" + "2".repeat(64),
      async_strategy: "parallel_pre_async",
      chains: ["base"],
      nodes: [],
      edges: [],
      bundles: [],
      boundaries: [],
      summary: {
        node_count: 0,
        edge_count: 0,
        position_count: 0,
        action_count: 0,
        wave_count: 0,
        bundle_count: 0,
        async_boundary_count: 0,
        chains: ["base"],
        pooled_reads: 0,
        coalesced_approvals: 0,
        netted_flows: 0,
        merged_swaps: 0,
        eliminated_bridges: 0,
      },
    },
    active_node_id: null,
  };
}

class MockLspWorker implements HclLspWorkerLike {
  public onmessage: ((event: MessageEvent<LspWorkerResponse>) => void) | null = null;
  public onerror: ((event: { preventDefault?: () => void }) => void) | null = null;
  public onmessageerror: (() => void) | null = null;
  public terminated = false;
  public readonly received: LspWorkerRequest[] = [];
  private initRequestId: number | null = null;
  private readonly autoResolveInitMs: number | null;
  private readonly failInitWith: string | null;
  private readonly deferRpcTypes: ReadonlySet<string>;
  private readonly pendingRpcs = new Map<number, LspWorkerRequest>();

  constructor(opts?: {
    autoResolveInitMs?: number | null;
    failInitWith?: string | null;
    deferRpcTypes?: readonly string[];
  }) {
    this.autoResolveInitMs = opts?.autoResolveInitMs ?? null;
    this.failInitWith = opts?.failInitWith ?? null;
    this.deferRpcTypes = new Set(opts?.deferRpcTypes ?? []);
  }

  private emit(msg: LspWorkerResponse): void {
    if (this.terminated) return;
    this.onmessage?.({ data: msg } as MessageEvent<LspWorkerResponse>);
  }

  public postMessage(raw: unknown): void {
    if (this.terminated) return;
    const req = raw as LspWorkerRequest;
    this.received.push(req);

    if (req.type === "init") {
      this.initRequestId = req.id;
      if (this.autoResolveInitMs !== null) {
        const t = setTimeout(() => {
          if (this.failInitWith) {
            this.rejectInit(this.failInitWith);
          } else {
            this.resolveInit();
          }
        }, this.autoResolveInitMs);
        t.unref?.();
      }
      return;
    }

    if (this.deferRpcTypes.has(req.type)) {
      this.pendingRpcs.set(req.id, req);
      return;
    }

    queueMicrotask(() => this.replyRpc(req));
  }

  public resolvePendingRpc(id: number): void {
    const req = this.pendingRpcs.get(id);
    if (!req) return;
    this.pendingRpcs.delete(id);
    this.replyRpc(req);
  }

  private replyRpc(req: LspWorkerRequest): void {
    if (req.type === "analyze") {
      this.emit({ id: req.id, ok: true, data: makeSolvedResponse(req.payload as HclAnalyzeRequest) });
    } else if (req.type === "complete") {
      const data: HclCompletionsResponse = {
        items: [
          {
            label: "wasm_completion",
            insert_text: "wasm_completion",
            kind: "asset",
            detail: "wasm",
            documentation: null,
            replace_span: null,
            boost: 50,
          },
        ],
        replace_from_utf16: 0,
      };
      this.emit({ id: req.id, ok: true, data });
    } else if (req.type === "hover") {
      const data: HclHoverResponse = {
        hover: {
          title: "wasm_hover",
          kind: "asset",
          signature: "asset",
          summary: "from wasm",
          facts: [],
          span: {
            start_utf16: 0,
            end_utf16: 5,
            start_byte: 0,
            end_byte: 5,
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 6,
            length: 5,
          },
        },
      };
      this.emit({ id: req.id, ok: true, data });
    } else if (req.type === "definition") {
      const data: HclDefinitionResponse = {
        definition: {
          target_span: null,
          external_module_path: "protocols/weth/protocol.hcl",
          external_line: 1,
          symbol_name: "weth.wrap_base",
          symbol_kind: "template",
        },
      };
      this.emit({ id: req.id, ok: true, data });
    }
  }

  public resolveInit(): void {
    if (this.initRequestId === null) return;
    const id = this.initRequestId;
    this.initRequestId = null;
    const meta: InitCatalogResponse = {
      ok: true,
      modules_loaded: 12,
      contracts_loaded: 29,
      templates_indexed: 44,
    };
    this.emit({ id, ok: true, data: meta });
  }

  public rejectInit(error: string): void {
    if (this.initRequestId === null) return;
    const id = this.initRequestId;
    this.initRequestId = null;
    this.emit({ id, ok: false, error });
  }

  public terminate(): void {
    this.terminated = true;
  }
}

test("Slow-3G constrained network serves immediate fallback without blocking or killing WASM, then upgrades cleanly to wasm", async () => {
  const worker = new MockLspWorker();
  const modeHistory: LspEngineMode[] = [];
  const client = new HclLspWorkerClient({
    workerFactory: () => worker,
    isConstrainedNetwork: () => true,
    fastInitGraceMs: 1_500,
    initTimeoutMs: 60_000,
  });
  client.subscribeMode((m) => modeHistory.push(m));

  // Kick off analysis while Slow-3G worker download is still in flight
  const t0 = performance.now();
  const res1 = await client.analyze({ version: 1, source: SAMPLE_HCL, cursor_utf16: 10 });
  const complete1 = await client.complete({
    source: `${SAMPLE_HCL}\naction "x" {\n  asset = asset.`,
    cursor_utf16: SAMPLE_HCL.length + 31,
  });
  const hover1 = await client.hover({
    source: SAMPLE_HCL,
    cursor_utf16: SAMPLE_HCL.indexOf("asset.usdc_base") + 7,
  });
  const def1 = await client.definition({
    source: SAMPLE_HCL,
    cursor_utf16: SAMPLE_HCL.indexOf("asset.usdc_base") + 7,
  });
  const elapsedMs = performance.now() - t0;

  // All 4 LSP calls returned immediately via fallback (never blocked for 8s or 1.5s!)
  assert.ok(elapsedMs < 50, `expected immediate non-blocking fallback, took ${elapsedMs.toFixed(2)}ms`);
  assert.ok(res1);
  assert.equal(res1.graph.mode, "ast_fallback");
  assert.ok(complete1.items.some((i) => i.label === "usdc_base"));
  assert.equal(hover1.hover?.title, "asset.usdc_base");
  assert.equal(def1.definition?.symbol_kind, "asset");

  // UI is NOT stuck in "initializing", AND the in-flight WASM worker is STILL ALIVE!
  assert.equal(client.getMode(), "fallback");
  assert.equal(client.isWasmInitializing(), true);
  assert.equal(worker.terminated, false);

  // Now Slow-3G WASM download finishes asynchronously in the background
  worker.resolveInit();
  await client.ensureReady();

  assert.equal(client.getMode(), "wasm");
  assert.equal(client.getInitMeta()?.modules_loaded, 12);
  assert.deepEqual(modeHistory, ["fallback", "wasm"]);

  // Subsequent calls smoothly upgrade to WASM
  const res2 = await client.analyze({ version: 2, source: SAMPLE_HCL, cursor_utf16: 10 });
  const complete2 = await client.complete({ source: SAMPLE_HCL, cursor_utf16: 10 });
  const hover2 = await client.hover({ source: SAMPLE_HCL, cursor_utf16: 10 });
  assert.equal(res2?.graph.mode, "solved");
  assert.equal(complete2.items[0]?.label, "wasm_completion");
  assert.equal(hover2.hover?.title, "wasm_hover");

  client.dispose();
});

test("un-labeled slow WASM download transitions past fast grace without killing worker, and upgrades to wasm when download completes", async () => {
  const worker = new MockLspWorker();
  const modes: LspEngineMode[] = [];
  const client = new HclLspWorkerClient({
    workerFactory: () => worker,
    isConstrainedNetwork: () => false,
    fastInitGraceMs: 35,
    initTimeoutMs: 10_000,
  });
  client.subscribeMode((m) => modes.push(m));

  // Complete/hover never wait even during fast grace
  const tHover = performance.now();
  const hov = await client.hover({
    source: SAMPLE_HCL,
    cursor_utf16: SAMPLE_HCL.indexOf("asset.usdc_base") + 7,
  });
  assert.ok(performance.now() - tHover < 25);
  assert.equal(hov.hover?.title, "asset.usdc_base");

  // Initial passive analyze waits at most fastInitGraceMs (~35ms), then serves fallback WITHOUT terminating worker
  const t0 = performance.now();
  const res1 = await client.analyze({ version: 1, source: SAMPLE_HCL });
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 250, `expected fast grace fallback, took ${elapsed.toFixed(1)}ms`);
  assert.equal(res1?.graph.mode, "ast_fallback");
  assert.equal(client.getMode(), "fallback");
  assert.equal(worker.terminated, false);
  assert.equal(client.isWasmInitializing(), true);

  // Subsequent analyze calls while still downloading are instant (<15ms)
  const t2 = performance.now();
  const res2 = await client.analyze({ version: 2, source: `${SAMPLE_HCL}\n# edit` });
  assert.ok(performance.now() - t2 < 25);
  assert.equal(res2?.graph.mode, "ast_fallback");

  // Worker finishes downloading later -> upgrades to wasm!
  worker.resolveInit();
  await client.ensureReady();
  assert.equal(client.getMode(), "wasm");
  assert.deepEqual(modes, ["fallback", "wasm"]);

  const res3 = await client.analyze({ version: 3, source: `${SAMPLE_HCL}\n# edit 2` });
  assert.equal(res3?.graph.mode, "solved");

  client.dispose();
});

test("fast-network cold boot resolves initial passive analyze directly on wasm when init completes within grace", async () => {
  const worker = new MockLspWorker({ autoResolveInitMs: 15 });
  const client = new HclLspWorkerClient({
    workerFactory: () => worker,
    isConstrainedNetwork: () => false,
    fastInitGraceMs: 500,
    initTimeoutMs: 10_000,
  });

  const res = await client.analyze({ version: 1, source: SAMPLE_HCL });
  assert.equal(client.getMode(), "wasm");
  assert.equal(res?.graph.mode, "solved");
  client.dispose();
});

test("interactive edit during fast-grace window bypasses grace immediately and coalesces stale version", async () => {
  const worker = new MockLspWorker();
  const client = new HclLspWorkerClient({
    workerFactory: () => worker,
    isConstrainedNetwork: () => false,
    fastInitGraceMs: 2_000,
    initTimeoutMs: 10_000,
  });

  // Start passive mount analyze (will enter fast grace)
  const p1 = client.analyze({ version: 1, source: SAMPLE_HCL });
  // Immediately type an edit
  const tEdit = performance.now();
  const res2 = await client.analyze({ version: 2, source: `${SAMPLE_HCL}\n# user typed` });
  const editLatency = performance.now() - tEdit;
  const res1 = await p1;

  assert.ok(editLatency < 50, `interactive edit should bypass grace, took ${editLatency.toFixed(1)}ms`);
  assert.equal(res1, null, "superseded passive analyze should coalesce to null");
  assert.equal(res2?.graph.mode, "ast_fallback");
  assert.equal(worker.terminated, false);

  client.dispose();
});

test("createHclLspClient reuses reference-counted singleton warm worker across /score mount/unmount cycles", async () => {
  const workers: MockLspWorker[] = [];
  resetSharedHclLspPoolForTests({
    workerFactory: () => {
      const w = new MockLspWorker({ deferRpcTypes: ["complete"] });
      workers.push(w);
      return w;
    },
    isConstrainedNetwork: () => false,
    fastInitGraceMs: 500,
    idleDisposeMs: 60_000,
  });

  try {
    // First /score mount
    const c1 = createHclLspClient();
    const c1Modes: LspEngineMode[] = [];
    c1.subscribeMode((m) => c1Modes.push(m));

    assert.equal(getSharedHclLspPoolStatsForTests().refCount, 1);
    assert.equal(getSharedHclLspPoolStatsForTests().workerCreations, 1);
    assert.equal(workers.length, 1);

    workers[0]!.resolveInit();
    await c1.ensureReady();
    assert.equal(c1.getMode(), "wasm");
    assert.deepEqual(c1Modes, ["wasm"]);

    // Start an in-flight RPC on c1, then unmount /score (c1.dispose())
    const inflightComplete = c1.complete({ source: SAMPLE_HCL, cursor_utf16: 5 });
    c1.dispose();

    // c1's in-flight call resolves cleanly via fallback without killing the shared warm worker!
    const cancelledComp = await inflightComplete;
    assert.ok(Array.isArray(cancelledComp.items));
    assert.equal(getSharedHclLspPoolStatsForTests().refCount, 0);
    assert.equal(getSharedHclLspPoolStatsForTests().mode, "wasm");
    assert.equal(workers[0]!.terminated, false);

    // Re-enter /score: c2 attaches to the ALREADY WARM worker with 0 cold boots!
    const c2 = createHclLspClient();
    assert.equal(getSharedHclLspPoolStatsForTests().refCount, 1);
    assert.equal(getSharedHclLspPoolStatsForTests().workerCreations, 1);
    assert.equal(workers.length, 1);
    assert.equal(c2.getMode(), "wasm");
    assert.equal(c2.getInitMeta()?.contracts_loaded, 29);

    const res2 = await c2.analyze({ version: 1, source: SAMPLE_HCL });
    assert.equal(res2?.graph.mode, "solved");

    c2.dispose();
  } finally {
    resetSharedHclLspPoolForTests();
  }
});

test("transient init failure degrades to fallback during cooldown and recovers cleanly on retryable health check", async () => {
  let attempt = 0;
  const workers: MockLspWorker[] = [];
  const client = new HclLspWorkerClient({
    workerFactory: () => {
      attempt += 1;
      const w = new MockLspWorker({
        autoResolveInitMs: 5,
        failInitWith: attempt === 1 ? "503 transient wasm fetch failure" : null,
      });
      workers.push(w);
      return w;
    },
    isConstrainedNetwork: () => false,
    fastInitGraceMs: 200,
    retryCooldownMs: 40,
    maxInitAttempts: 3,
  });

  const modes: LspEngineMode[] = [];
  client.subscribeMode((m) => modes.push(m));

  // Attempt 1 fails -> degrades to fallback
  const mode1 = await client.ensureReady();
  assert.equal(mode1, "fallback");
  assert.equal(client.getMode(), "fallback");
  assert.equal(workers.length, 1);
  assert.equal(workers[0]!.terminated, true);

  // During cooldown, analyze serves fallback without spamming retries
  const resDuringCooldown = await client.analyze({ version: 1, source: SAMPLE_HCL });
  assert.equal(resDuringCooldown?.graph.mode, "ast_fallback");
  assert.equal(workers.length, 1);

  // After cooldown elapses, retryable health check spawns attempt 2 and upgrades smoothly to wasm
  await new Promise((resolve) => setTimeout(resolve, 55));
  const mode2 = await client.ensureReady();
  assert.equal(mode2, "wasm");
  assert.equal(client.getMode(), "wasm");
  assert.equal(workers.length, 2);
  // Mode never flickered back to "initializing" during background retry
  assert.deepEqual(modes, ["fallback", "wasm"]);

  const resAfterRecovery = await client.analyze({ version: 2, source: SAMPLE_HCL });
  assert.equal(resAfterRecovery?.graph.mode, "solved");

  client.dispose();
});

test("SSR / Node environment without Worker degrades silently and direct construction does not eagerly spawn workers", async () => {
  resetSharedHclLspPoolForTests();
  const direct = new HclLspWorkerClient();
  // Direct construction (used by subclasses like StudioClient) stays idle until invoked
  assert.equal(direct.getMode(), "initializing");
  const mode = await direct.ensureReady();
  assert.equal(mode, "fallback");
  const res = await direct.analyze({ version: 1, source: SAMPLE_HCL });
  assert.equal(res?.graph.mode, "ast_fallback");
  direct.dispose();

  const shared = createHclLspClient();
  assert.equal(shared.getMode(), "fallback");
  const sharedRes = await shared.analyze({ version: 1, source: SAMPLE_HCL });
  assert.equal(sharedRes?.graph.mode, "ast_fallback");
  shared.dispose();
  resetSharedHclLspPoolForTests();
});

test("untouched document automatically refreshes from fallback to solved WASM once background init finishes (Slow-3G & post-grace)", async () => {
  // Case A: Slow-3G constrained network — untouched doc served fallback immediately, then auto-upgrades
  {
    const worker = new MockLspWorker();
    const client = new HclLspWorkerClient({
      workerFactory: () => worker,
      isConstrainedNetwork: () => true,
      fastInitGraceMs: 1_500,
      initTimeoutMs: 60_000,
    });

    const upgradedResults: HclAnalyzeResponse[] = [];
    const upgradedReady = new Promise<HclAnalyzeResponse>((resolve) => {
      client.subscribeWasmUpgradeAnalysis((res) => {
        upgradedResults.push(res);
        resolve(res);
      });
    });

    const initial = await client.analyze({ version: 1, source: SAMPLE_HCL, cursor_utf16: 12 });
    assert.equal(initial?.graph.mode, "ast_fallback");
    assert.equal(client.hasPendingWasmRefresh(), true);

    // Background WASM finishes with ZERO further user edits
    worker.resolveInit();
    const upgraded = await upgradedReady;

    assert.equal(upgraded.graph.mode, "solved");
    assert.equal(upgraded.version, 1);
    assert.equal(upgradedResults.length, 1);
    assert.equal(client.hasPendingWasmRefresh(), false);
    client.dispose();
  }

  // Case B: Un-labeled slow download exceeding fast grace — untouched doc auto-upgrades via refreshPendingAnalysis
  {
    const worker = new MockLspWorker();
    const client = new HclLspWorkerClient({
      workerFactory: () => worker,
      isConstrainedNetwork: () => false,
      fastInitGraceMs: 30,
      initTimeoutMs: 10_000,
    });

    const initial = await client.analyze({ version: 1, source: SAMPLE_HCL });
    assert.equal(initial?.graph.mode, "ast_fallback");
    assert.equal(client.hasPendingWasmRefresh(), true);

    // Simulate a mode subscriber (like cm6Extensions) driving the refresh when mode becomes "wasm"
    const refreshed = new Promise<HclAnalyzeResponse | null>((resolve) => {
      client.subscribeMode((mode) => {
        if (mode === "wasm" && client.hasPendingWasmRefresh()) {
          void client.refreshPendingAnalysis().then(resolve);
        }
      });
    });

    worker.resolveInit();
    const res = await refreshed;
    assert.equal(res?.graph.mode, "solved");
    assert.equal(client.hasPendingWasmRefresh(), false);
    client.dispose();
  }
});
