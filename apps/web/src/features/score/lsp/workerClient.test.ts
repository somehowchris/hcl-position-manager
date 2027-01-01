import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { performance } from "node:perf_hooks";
import { gunzipSync } from "node:zlib";
import { EditorState, type Extension, type StateEffect } from "@codemirror/state";
import type { EditorView, ViewPlugin, ViewUpdate } from "@codemirror/view";
import { createHclLspExtensions, refreshServerDiagnosticsEffect } from "./cm6Extensions";
import type {
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  HclCompletionsResponse,
  HclDefinitionResponse,
  HclHoverResponse,
  InitCatalogResponse,
  LiveGraphDto,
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

function makeFullResponseWithNode(
  version: number,
  activeNodeId: string | null,
): HclAnalyzeResponse {
  return {
    schema_version: "1.0.0",
    version,
    ok: true,
    program_id: "0x1234",
    schema_generation: "v1",
    diagnostics: [],
    graph: {
      mode: "solved",
      plan_id: "0xabcd",
      async_strategy: "parallel_pre_async",
      chains: ["base"],
      nodes: [
        {
          id: "pos:pos_a",
          label: "pos_a",
          kind: "position",
          category: "position",
          chain: "base",
          protocol: null,
          wave: 0,
          bundle_id: null,
          stage: "CONST",
          state: "ready",
          position_id: "pos_a",
          inputs: [],
          outputs: [],
          span: {
            start_utf16: 0,
            end_utf16: 15,
            start_byte: 0,
            end_byte: 15,
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 16,
            length: 15,
          },
          diagnostic_severity: null,
          diagnostic_count: 0,
        },
      ],
      edges: [],
      bundles: [],
      boundaries: [],
      summary: {
        node_count: 1,
        edge_count: 0,
        position_count: 1,
        action_count: 0,
        wave_count: 1,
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
    active_node_id: activeNodeId,
  };
}

function withMockBrowserWorker(
  handler: (req: LspWorkerRequest) => LspWorkerResponse | Promise<LspWorkerResponse>,
  fn: (sent: LspWorkerRequest[]) => Promise<void>,
): Promise<void> {
  const sent: LspWorkerRequest[] = [];
  const prevWindow = globalThis.window;
  const prevWorker = globalThis.Worker;

  class MockWorker {
    public onmessage: ((ev: MessageEvent<LspWorkerResponse>) => void) | null = null;
    public onerror: ((ev: Event) => void) | null = null;
    public onmessageerror: (() => void) | null = null;
    public postMessage(req: LspWorkerRequest): void {
      sent.push(req);
      void Promise.resolve(handler(req)).then((reply) => {
        this.onmessage?.({ data: reply } as MessageEvent<LspWorkerResponse>);
      });
    }
    public terminate(): void {}
  }

  Object.defineProperty(globalThis, "window", { value: {}, configurable: true, writable: true });
  Object.defineProperty(globalThis, "Worker", {
    value: MockWorker,
    configurable: true,
    writable: true,
  });

  return fn(sent).finally(() => {
    Object.defineProperty(globalThis, "window", {
      value: prevWindow,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "Worker", {
      value: prevWorker,
      configurable: true,
      writable: true,
    });
  });
}

test("uncached literal suggestions use a line prefix and return absolute UTF-16 offsets", async () => {
  const before = "# € 🏔\r\n".repeat(800);
  const items = [{ label: "base", replace_span: null }];
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { source } = payload as { source: string };
      return { id, ok: true, data: { items, replace_from_utf16: source.length - 1 } };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      await client.ensureReady();
      for (const line of ['  chain = "b', '\tsource = "protocols/w', "  amount = 1"]) {
        const cursor = before.length + line.length;
        const reply = await client.complete({ source: before + line + 'ase"\n}', cursor_utf16: cursor });
        assert.deepEqual(sent.at(-1)?.payload, { source: line, cursor_utf16: line.length });
        assert.deepEqual(reply, { items, replace_from_utf16: cursor - 1 });
      }
      client.dispose();
    },
  );
});

test("context-sensitive, cached and potentially oversized completions retain the full request", async () => {
  const before = "# notes\n".repeat(1024);
  const cached = before + '  chain = "a';
  await withMockBrowserWorker(
    ({ id, type }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      if (type === "analyze") return { id, ok: true, data: makeFullResponseWithNode(1, null) };
      return { id, ok: true, data: { items: [], replace_from_utf16: 0 } };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      await client.analyze({ version: 1, source: cached });
      for (const source of [
        cached,
        '  chain = "b',
        before + '  template = "a',
        before + '  registry_ref = "a',
        before + '  chain = "token::ap',
        before + '  source = "escaped\\"',
        before + "  position = asset.a",
        before + "  amount = token::balance",
        before + "  amount = var.b2",
        before + '\ud800\n  chain = "b',
        "€".repeat(700_000) + '\n  chain = "b',
        " ".repeat(2 * 1024 * 1024) + '\n  chain = "b',
      ]) {
        const req = { source, cursor_utf16: source.length };
        assert.equal((await client.complete(req)).replace_from_utf16, 0);
        assert.equal(sent.at(-1)?.payload, req);
      }
      client.dispose();
    },
  );
});

test("a short completion failure retries the original document in fallback mode", async () => {
  const before = "# notes\n".repeat(1024);
  const line = '  chain = "b';
  const source = before + line + 'ase"';
  await withMockBrowserWorker(
    ({ id, type }) => type === "init"
      ? { id, ok: true, data: { ok: true } }
      : { id, ok: false, error: "worker unavailable" },
    async (sent) => {
      const client = new HclLspWorkerClient();
      await client.ensureReady();
      const reply = await client.complete({ source, cursor_utf16: before.length + line.length });
      assert.equal(client.getMode(), "fallback");
      assert.deepEqual(sent.at(-1)?.payload, { source: line, cursor_utf16: line.length });
      assert.equal(reply.replace_from_utf16, before.length + line.length - 1);
      assert.ok(reply.items.some(({ label }) => label === "base"));
      client.dispose();
    },
  );
});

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

test("HclLspWorkerClient uses compact cursor RPC on DOC_CACHE hit and preserves graph/diagnostics object identity", async () => {
  let activeDocVersion = 1;
  let lastSource = "";

  await withMockBrowserWorker(
    (req) => {
      if (req.type === "init") {
        return {
          id: req.id,
          ok: true,
          data: { ok: true, modules_loaded: 40, contracts_loaded: 191, templates_indexed: 103 },
        };
      }
      if (req.type === "cursor") {
        const p = req.payload as { doc_version: number; version: number; cursor_utf16?: number };
        if (p.doc_version === activeDocVersion) {
          return {
            id: req.id,
            ok: true,
            data: {
              unchanged: true,
              version: p.version,
              doc_version: activeDocVersion,
              active_node_id: p.cursor_utf16 === 5 ? "pos:pos_a" : "pos:pos_b",
            },
          };
        }
        return {
          id: req.id,
          ok: true,
          data: { unchanged: false, version: p.version, doc_version: 0, active_node_id: null },
        };
      }
      if (req.type === "analyze") {
        const p = req.payload as { source: string; version: number; cursor_utf16?: number };
        if (p.source !== lastSource) {
          lastSource = p.source;
          activeDocVersion += 1;
        }
        return {
          id: req.id,
          ok: true,
          data: {
            ...makeFullResponseWithNode(p.version, p.cursor_utf16 === 5 ? "pos:pos_a" : null),
            unchanged: false,
            doc_version: activeDocVersion,
          },
        };
      }
      return { id: req.id, ok: false, error: "unexpected" };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      const source = 'position "pos_a" {}';

      // 1. First analyze sends full source and stores doc_version.
      const res1 = await client.analyze({ version: 1, source, cursor_utf16: 5 });
      assert.ok(res1);
      assert.equal(res1.active_node_id, "pos:pos_a");
      assert.equal(sent[1]?.type, "analyze");

      // 2. Cursor-only move on identical source sends compact "cursor" RPC with zero source payload
      //    and preserves exact === object references for graph & diagnostics!
      const res2 = await client.analyze({ version: 2, source, cursor_utf16: 12 });
      assert.ok(res2);
      assert.equal(res2.active_node_id, "pos:pos_b");
      assert.equal(res2.version, 2);
      assert.equal(
        res2.graph,
        res1.graph,
        "graph object reference must be preserved (zero React re-layout)",
      );
      assert.equal(
        res2.diagnostics,
        res1.diagnostics,
        "diagnostics array reference must be preserved",
      );
      assert.equal(sent[2]?.type, "cursor");
      const cursorPayload = sent[2]?.payload as Record<string, unknown> | undefined;
      assert.ok(cursorPayload);
      assert.equal("source" in cursorPayload, false);

      // 3. Simulated cache invalidation on worker causes cursor miss -> transparent full analyze retry.
      activeDocVersion += 10;
      const res3 = await client.analyze({ version: 3, source, cursor_utf16: 5 });
      assert.ok(res3);
      assert.equal(res3.active_node_id, "pos:pos_a");
      assert.equal(sent[3]?.type, "cursor");
      assert.equal(sent[4]?.type, "analyze");

      // 4. Editing source bypasses cursor fast path and sends full analyze directly.
      const edited = 'position "pos_b" {}';
      const res4 = await client.analyze({ version: 4, source: edited, cursor_utf16: 5 });
      assert.ok(res4);
      assert.equal(sent[5]?.type, "analyze");

      client.dispose();
    },
  );
});

test("a full edit can reuse the graph while replacing diagnostics, validity and cursor state", async () => {
  const first = makeFullResponseWithNode(1, "pos:pos_a");
  const edited = {
    ...makeFullResponseWithNode(2, null),
    ok: false,
    program_id: null,
    diagnostics: [
      {
        id: "E1002:1:1:0",
        code: "E1002",
        hpm_code: "HPM-E1002",
        severity: "error",
        span: first.graph.nodes[0]!.span!,
        message: "Invalid input",
        help: null,
        quick_fixes: [],
      },
    ],
  } satisfies HclAnalyzeResponse;
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { version } = payload as { version: number };
      const data =
        type === "cursor"
          ? { unchanged: true, version, doc_version: 12, active_node_id: "pos:pos_a" }
          : { ...(version === 1 ? first : edited), doc_version: 10 + version };
      return { id, ok: true, data };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      const source = 'position "pos_a" {}';
      const before = await client.analyze({ version: 1, source });
      const after = await client.analyze({ version: 2, source: source + " !" });
      assert.ok(after);
      assert.deepEqual(after, edited);
      assert.equal(after.graph, before?.graph);
      assert.equal(after.diagnostics, edited.diagnostics);

      const cursor = await client.analyze({ version: 3, source: source + " !", cursor_utf16: 4 });
      assert.ok(cursor);
      assert.equal(sent[3]?.type, "cursor");
      assert.deepEqual(cursor, { ...edited, version: 3, active_node_id: "pos:pos_a" });
      assert.equal(cursor.graph, before?.graph);
      client.dispose();
    },
  );
});

test("same plan and counts cannot hide a changed graph field", async () => {
  const { graph: initial } = makeFullResponseWithNode(1, null);
  const node = initial.nodes[0]!;
  const edge = {
    id: "e:0",
    from: node.id,
    to: node.id,
    kind: "asset_flow",
    label: null,
    asset: "ETH",
    amount_display: "1 ETH",
  } as const;
  const graph = { ...initial, edges: [edge], summary: { ...initial.summary, edge_count: 1 } };
  const changes: LiveGraphDto[] = [
    { ...graph, nodes: [{ ...node, span: { ...node.span!, start_byte: 1 } }] },
    { ...graph, nodes: [{ ...node, diagnostic_severity: "warning", diagnostic_count: 1 }] },
    { ...graph, nodes: [{ ...node, inputs: ["1 ETH"] }] },
    { ...graph, edges: [{ ...edge, amount_display: "2 ETH" }] },
    { ...graph, summary: { ...graph.summary, pooled_reads: 1 } },
    { ...graph, async_strategy: "sequential_source_first" },
  ];
  const graphs = changes.flatMap((changed) => [graph, changed]);
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { version } = payload as { version: number };
      return {
        id,
        ok: true,
        data: { ...makeFullResponseWithNode(version, null), graph: graphs[version - 1] },
      };
    },
    async () => {
      const client = new HclLspWorkerClient();
      for (const [i, expected] of graphs.entries()) {
        const result = await client.analyze({ version: i + 1, source: `# edit ${i}` });
        assert.equal(result?.graph, expected);
      }
      client.dispose();
    },
  );
});

test("a late full response cannot replace the last accepted graph", async () => {
  const slow = Promise.withResolvers<LspWorkerResponse>();
  const sent = Promise.withResolvers<number>();
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { version } = payload as { version: number };
      if (version === 1) {
        sent.resolve(id);
        return slow.promise;
      }
      return { id, ok: true, data: makeFullResponseWithNode(version, null) };
    },
    async () => {
      const client = new HclLspWorkerClient();
      const older = client.analyze({ version: 1, source: "old" });
      const id = await sent.promise;
      const current = await client.analyze({ version: 2, source: "current" });
      const stale = makeFullResponseWithNode(1, "pos:pos_a");
      slow.resolve({ id, ok: true, data: { ...stale, graph: { ...stale.graph, plan_id: "old" } } });
      assert.equal(await older, null);
      const edited = await client.analyze({ version: 3, source: "current # edit" });
      assert.ok(current);
      assert.equal(edited?.graph, current.graph);
      client.dispose();
    },
  );
});

test("trailing comment edits match independent full WASM analyses, including IDs, spans and cursor queries", async () => {
  const assets = new URL("../../../../public/wasm/", import.meta.url);
  const binary = readFileSync(new URL("hpm_wasm_bg.wasm", assets));
  const catalog = gunzipSync(readFileSync(new URL("hpm-catalog.gz.bin", assets)));
  const worker = await import(new URL("hpm_wasm.js", assets).href);
  worker.initSync({ module: binary });
  assert.ok(JSON.parse(worker.init_catalog_bytes(catalog)).ok);
  // Replay only after clearing DOC_CACHE so the oracle never warms the client's worker.
  const replay: (() => void)[] = [];
  const example = readFileSync(
    new URL("../../../../../../examples/desired-state/01-weth-wrap-v2.hcl", import.meta.url),
    "utf8",
  );

  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const p = payload as HclAnalyzeRequest & { client_doc_version: number; doc_version: number };
      let raw: string;
      if (type === "analyze") {
        raw = worker.analyze_incremental(
          p.source, p.cursor_utf16, p.client_doc_version, p.version, p.path,
          JSON.stringify(p.input_bindings),
        );
      } else if (type === "cursor") {
        raw = worker.active_node_at_cursor(p.doc_version, p.version, p.cursor_utf16);
      } else {
        raw = worker[type](JSON.stringify(payload));
      }
      return { id, ok: true, data: JSON.parse(raw) };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      await client.ensureReady();
      let version = 0;
      const check = async (
        source: string,
        expected: "analyze" | "cursor" | "local",
        options: Partial<HclAnalyzeRequest> = {},
      ) => {
        const req = { source, version: ++version, cursor_utf16: source.length, ...options };
        const before = sent.length;
        const result = await client.analyze(req);
        replay.push(() => assert.deepEqual(result, JSON.parse(worker.analyze(JSON.stringify(req)))));
        assert.deepEqual(sent.slice(before).map((r) => r.type), expected === "local" ? [] : [expected]);
        assert.ok(result);
        return result;
      };

      const base = "# 😀\r\n" + example.replaceAll("\n", "\r\n") + "# editing ";
      const initial = await check(base, "analyze");
      const edited = base + "some words, 1.2-3";
      for (let n = base.length + 1; n <= edited.length; n++) {
        const result = await check(edited.slice(0, n), "local");
        assert.equal(result.graph, initial.graph);
        assert.equal(result.diagnostics, initial.diagnostics);
      }

      const offset = edited.lastIndexOf("asset.weth") + 7;
      for (const op of ["definition", "hover", "complete"] as const) {
        for (const cursor_utf16 of [0, offset, edited.lastIndexOf("#") + 1, edited.length]) {
          const request = { source: edited, cursor_utf16 };
          const result = await client[op](request);
          replay.push(() => assert.deepEqual(result, JSON.parse(worker[op](JSON.stringify(request)))));
          const source = cursor_utf16 <= offset ? base : edited;
          assert.deepEqual(sent.at(-1)?.payload, { source, cursor_utf16 });
        }
        for (const request of [
          { source: edited.replace("weth", "xxxx"), cursor_utf16: offset },
          { source: edited, cursor_utf16: offset, path: "other.hcl" },
        ]) {
          await client[op](request);
          assert.deepEqual(sent.at(-1)?.payload, request);
        }
      }
      await check(edited, "analyze", { cursor_utf16: offset });
      await check(edited, "cursor");
      const changed = await check(edited.replace('units("2.5"', 'units("3.5"'), "analyze");
      assert.notEqual(changed.program_id, initial.program_id);
      await check(base, "analyze");
      const changedPrefix = base.replace('units("2.5"', 'units("3.5"') + "x";
      assert.notEqual((await check(changedPrefix, "analyze")).program_id, initial.program_id);
      await check(base, "analyze");
      await check(base + "x", "analyze", { cursor_utf16: offset });
      await check(base + "xy", "analyze");

      for (const suffix of ["\n", "\r", "\r\n", "\u2028", "\u2029", "\ufeff", "😀", "a\ninvalid {"]) {
        await check(base, "analyze");
        await check(base + suffix, "analyze");
      }
      const closed = example + "/* multiline\n# */";
      assert.ok((await check(closed, "analyze")).ok);
      assert.equal((await check(closed + "x", "analyze")).ok, false);
      for (const prefix of ['x = <<END\n', 'x = "open\n', "/* unclosed\n", "position {\n"]) {
        const broken = example + prefix + "# editing";
        assert.ok((await check(broken, "analyze")).diagnostics.length);
        await check(broken + "x", "analyze");
      }

      await check(base, "analyze");
      await check(base + "a", "analyze", { path: "draft.hcl" });
      await check(base + "ab", "analyze", { path: "draft.hcl", input_bindings: { x: "1" } });
      await check(base + "abc", "analyze", { path: "draft.hcl", input_bindings: { x: "2" } });
      await check(base + "abcd", "analyze", { path: "draft.hcl" });
      await check(base + "abcde", "local", { path: "draft.hcl" });
      await check(base + "abcdef", "analyze");

      const padded = base + " ".repeat(2 * 1024 * 1024 - Buffer.byteLength(base) - 2);
      await check(padded, "analyze");
      await check(padded + "x", "local");
      await check(padded + "xy", "local");
      assert.equal((await check(padded + "xyz", "analyze")).ok, false);
      client.dispose();
    },
  );
  assert.ok(JSON.parse(worker.init_catalog_bytes(catalog)).ok);
  for (const compare of replay) compare();
});

test("only a current, clean full V2 reply can start a comment burst", async () => {
  const slow = Promise.withResolvers<LspWorkerResponse>();
  const started = Promise.withResolvers<number>();
  const full = {
    ...makeFullResponseWithNode(1, null),
    schema_generation: "v2",
    unchanged: false,
    doc_version: 1,
  };
  const invalid = [
    { ok: false },
    { diagnostics: [{ severity: "warning" }] },
    { program_id: null },
    { schema_generation: "v1" },
    { unchanged: undefined },
    { doc_version: 0 },
    { doc_version: undefined },
    { version: 0 },
    { active_node_id: "pos:pos_a" },
  ];
  let override: object = {};
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { source, version } = payload as HclAnalyzeRequest;
      if (source === "slow") {
        started.resolve(id);
        return slow.promise;
      }
      return { id, ok: true, data: { ...full, version, doc_version: id, ...override } };
    },
    async (sent) => {
      let client = new HclLspWorkerClient();
      let version = 0;
      const analyze = (source: string) =>
        client.analyze({ source, version: ++version, cursor_utf16: source.length });
      for (const fields of invalid) {
        const source = "ok\n# invalid";
        override = fields;
        await analyze(source);
        override = {};
        const before = sent.length;
        await analyze(source + "x");
        assert.equal(sent[before]?.type, "analyze", JSON.stringify(fields));
      }
      for (const source of ["\ufeffok\n# note", "# \ud800\n# note", "ok\n// note", "ok # note"]) {
        await analyze(source);
        const before = sent.length;
        await analyze(source + "x");
        assert.equal(sent[before]?.type, "analyze");
      }

      const base = "ok\n# editing ";
      await analyze(base);
      const pending = analyze("slow");
      const id = await started.promise;
      const before = sent.length;
      const current = await analyze(base + "a");
      assert.equal(sent[before]?.type, "analyze");
      slow.resolve({ id, ok: true, data: { ...full, version: version - 1 } });
      assert.equal(await pending, null);
      const warm = await analyze(base + "ab");
      assert.equal(warm?.graph, current?.graph);
      assert.equal(sent.length, before + 1);

      client.setCatalogModules([]);
      await analyze(base + "abc");
      assert.equal(sent.length, before + 2);
      client.dispose();
      assert.equal(await analyze(base + "abcd"), null);
      client = new HclLspWorkerClient();
      await analyze(base + "abcde");
      assert.deepEqual(sent.slice(-2).map((r) => r.type), ["init", "analyze"]);
      client.dispose();
    },
  );
});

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

test("Slow-3G fallback upgrade harmonizes with compact cursor RPC and resets DOC_CACHE after worker failure", async () => {
  const state: {
    activeDocVersion: number;
    lastSource: string;
    attempt: number;
    currentWorker: HclLspWorkerLike | null;
    pendingInitId: number | null;
  } = {
    activeDocVersion: 0,
    lastSource: "",
    attempt: 0,
    currentWorker: null,
    pendingInitId: null,
  };
  const sent: LspWorkerRequest[] = [];

  const makeWorker = (): HclLspWorkerLike => {
    state.attempt += 1;
    const workerAttempt = state.attempt;
    let terminated = false;
    const w: HclLspWorkerLike = {
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage(raw: unknown) {
        if (terminated) return;
        const req = raw as LspWorkerRequest;
        sent.push(req);
        if (req.type === "init") {
          state.pendingInitId = req.id;
          return;
        }
        queueMicrotask(() => {
          if (terminated) return;
          if (req.type === "cursor") {
            const p = req.payload as { doc_version: number; version: number; cursor_utf16?: number };
            if (workerAttempt === 1 && p.doc_version === state.activeDocVersion) {
              w.onmessage?.({
                data: {
                  id: req.id,
                  ok: true,
                  data: {
                    unchanged: true,
                    version: p.version,
                    doc_version: state.activeDocVersion,
                    active_node_id: p.cursor_utf16 === 12 ? "pos:pos_b" : "pos:pos_a",
                  },
                },
              } as MessageEvent<LspWorkerResponse>);
              return;
            }
            w.onmessage?.({
              data: {
                id: req.id,
                ok: true,
                data: { unchanged: false, version: p.version, doc_version: 0, active_node_id: null },
              },
            } as MessageEvent<LspWorkerResponse>);
            return;
          }
          if (req.type === "analyze") {
            const p = req.payload as { source: string; version: number; cursor_utf16?: number };
            if (p.source !== state.lastSource || workerAttempt > 1) {
              state.lastSource = p.source;
              state.activeDocVersion += 1;
            }
            w.onmessage?.({
              data: {
                id: req.id,
                ok: true,
                data: {
                  ...makeFullResponseWithNode(p.version, p.cursor_utf16 === 5 ? "pos:pos_a" : null),
                  unchanged: false,
                  doc_version: state.activeDocVersion,
                },
              },
            } as MessageEvent<LspWorkerResponse>);
          }
        });
      },
      terminate() {
        terminated = true;
      },
    };
    state.currentWorker = w;
    return w;
  };

  const client = new HclLspWorkerClient({
    workerFactory: makeWorker,
    isConstrainedNetwork: () => true,
    fastInitGraceMs: 1_500,
    retryCooldownMs: 10,
  });

  const upgradedPromise = new Promise<HclAnalyzeResponse>((resolve) => {
    client.subscribeWasmUpgradeAnalysis(resolve);
  });

  // 1. Slow-3G initial analyze serves fallback immediately
  const initial = await client.analyze({ version: 1, source: SAMPLE_HCL, cursor_utf16: 5 });
  assert.equal(initial?.graph.mode, "ast_fallback");

  // 2. Background WASM finishes -> auto-upgrades untouched doc and seeds DOC_CACHE
  assert.ok(state.pendingInitId !== null && state.currentWorker !== null);
  state.currentWorker.onmessage?.({
    data: {
      id: state.pendingInitId,
      ok: true,
      data: { ok: true, modules_loaded: 12, contracts_loaded: 29, templates_indexed: 44 },
    },
  } as MessageEvent<LspWorkerResponse>);
  const upgraded = await upgradedPromise;
  assert.equal(upgraded.graph.mode, "solved");
  assert.equal(upgraded.active_node_id, "pos:pos_a");

  // 3. Next cursor move uses compact "cursor" RPC and preserves === graph/diagnostics identity
  const moved = await client.analyze({ version: 2, source: SAMPLE_HCL, cursor_utf16: 12 });
  assert.ok(moved);
  assert.equal(moved.active_node_id, "pos:pos_b");
  assert.equal(moved.graph, upgraded.graph);
  assert.equal(moved.diagnostics, upgraded.diagnostics);
  assert.equal(sent[sent.length - 1]?.type, "cursor");

  // 4. Worker runtime crash triggers fallback and clears client DOC_CACHE so recovery never sends stale doc_version
  state.currentWorker.onerror?.({});
  assert.equal(client.getMode(), "fallback");
  await new Promise((resolve) => setTimeout(resolve, 20));
  const recoveryReady = client.ensureReady();
  assert.ok(state.pendingInitId !== null && state.currentWorker !== null);
  state.currentWorker.onmessage?.({
    data: {
      id: state.pendingInitId,
      ok: true,
      data: { ok: true, modules_loaded: 12, contracts_loaded: 29, templates_indexed: 44 },
    },
  } as MessageEvent<LspWorkerResponse>);
  assert.equal(await recoveryReady, "wasm");

  const sentBeforeRecoveryAnalyze = sent.length;
  const afterCrash = await client.analyze({ version: 3, source: SAMPLE_HCL, cursor_utf16: 5 });
  assert.equal(afterCrash?.graph.mode, "solved");
  // Must go directly to full "analyze" (never stale "cursor" RPC!) with client_doc_version === 0
  assert.equal(sent[sentBeforeRecoveryAnalyze]?.type, "analyze");
  assert.equal(
    (
      sent[sentBeforeRecoveryAnalyze]?.payload as
        | { readonly client_doc_version?: number }
        | undefined
    )?.client_doc_version,
    0,
  );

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

test("WASM upgrade refresh avoids duplicate RPC storms and never resurrects stale fallback source after a newer edit", async () => {
  // Case A: Duplicate concurrent refreshPendingAnalysis() calls dispatch only a single WASM analyze RPC
  {
    const worker = new MockLspWorker({ deferRpcTypes: ["analyze"] });
    const client = new HclLspWorkerClient({
      workerFactory: () => worker,
      isConstrainedNetwork: () => true,
      fastInitGraceMs: 1_500,
      initTimeoutMs: 60_000,
    });

    const initial = await client.analyze({ version: 1, source: SAMPLE_HCL });
    assert.equal(initial?.graph.mode, "ast_fallback");
    assert.equal(client.hasPendingWasmRefresh(), true);

    worker.resolveInit();
    await client.ensureReady();

    const firstRefresh = client.refreshPendingAnalysis();
    // While first WASM refresh is in flight, pending flag is cleared and a second refresh is a no-op
    assert.equal(client.hasPendingWasmRefresh(), false);
    const secondRefresh = await client.refreshPendingAnalysis();
    assert.equal(secondRefresh, null);

    const analyzeReqs = worker.received.filter((r) => r.type === "analyze");
    assert.equal(analyzeReqs.length, 1);

    worker.resolvePendingRpc(analyzeReqs[0]!.id);
    const resolved = await firstRefresh;
    assert.equal(resolved?.graph.mode, "solved");
    assert.equal(resolved?.version, 1);
    client.dispose();
  }

  // Case B: A newer edit (v2) arriving when WASM is ready supersedes pending fallback (v1)
  // so refreshPendingAnalysis() cannot resurrect stale v1 source over v2
  {
    const worker = new MockLspWorker({ deferRpcTypes: ["analyze"] });
    const client = new HclLspWorkerClient({
      workerFactory: () => worker,
      isConstrainedNetwork: () => true,
      fastInitGraceMs: 1_500,
      initTimeoutMs: 60_000,
    });

    const v1Fallback = await client.analyze({ version: 1, source: SAMPLE_HCL });
    assert.equal(v1Fallback?.graph.mode, "ast_fallback");
    assert.equal(client.hasPendingWasmRefresh(), true);

    worker.resolveInit();
    await client.ensureReady();

    const editedSource = `${SAMPLE_HCL}\n# edited v2`;
    const v2Promise = client.analyze({ version: 2, source: editedSource });

    // Pending v1 refresh is immediately cleared; calling refreshPendingAnalysis() must NOT re-send v1
    assert.equal(client.hasPendingWasmRefresh(), false);
    assert.equal(await client.refreshPendingAnalysis(), null);

    const analyzeReqs = worker.received.filter((r) => r.type === "analyze");
    assert.equal(analyzeReqs.length, 1);
    assert.equal((analyzeReqs[0]!.payload as HclAnalyzeRequest).version, 2);
    assert.equal((analyzeReqs[0]!.payload as HclAnalyzeRequest).source, editedSource);

    worker.resolvePendingRpc(analyzeReqs[0]!.id);
    const v2Result = await v2Promise;
    assert.equal(v2Result?.graph.mode, "solved");
    assert.equal(v2Result?.version, 2);
    client.dispose();
  }
});

test("createHclLspExtensions automatically dispatches refreshServerDiagnosticsEffect and re-analyzes an untouched document when delayed WASM becomes ready", async () => {
  type LinterSourceFn = (view: EditorView) => Promise<unknown>;
  type LinterConfigLike = { readonly needsRefresh?: (update: ViewUpdate) => boolean };
  type PluginSpecLike = { readonly create: (view: EditorView) => { destroy(): void } };

  const extractLspWiring = (exts: readonly Extension[]) => {
    const analysisPlugin = exts[3] as ViewPlugin<never> & {
      readonly create: (view: EditorView) => { lint: LinterSourceFn; destroy(): void };
    };
    const liveLinterExt = exts[4] as readonly unknown[];
    const lintFacetValue = (liveLinterExt[0] as { readonly value: { readonly source: LinterSourceFn; readonly config: LinterConfigLike } }).value;
    const cleanupPlugin = exts[exts.length - 1] as ViewPlugin<never> & PluginSpecLike;
    return {
      analysisPlugin,
      lintSource: lintFacetValue.source,
      needsRefresh: lintFacetValue.config.needsRefresh!,
      cleanupPlugin,
    };
  };

  // Run both: (A) normal /score wiring (only cm6Extensions subscribed) AND
  // (B) simultaneous subscribeWasmUpgradeAnalysis + cm6Extensions wiring (proving no microtask race!).
  for (const alsoSubscribeUpgrade of [false, true]) {
    const worker = new MockLspWorker();
    const client = new HclLspWorkerClient({
      workerFactory: () => worker,
      isConstrainedNetwork: () => true,
      fastInitGraceMs: 1_500,
      initTimeoutMs: 60_000,
    });

    const upgradeCallbacks: HclAnalyzeResponse[] = [];
    if (alsoSubscribeUpgrade) {
      client.subscribeWasmUpgradeAnalysis((res) => upgradeCallbacks.push(res));
    }

    const analysisResults: HclAnalyzeResponse[] = [];
    const exts = createHclLspExtensions({
      client,
      getServerDiagnostics: () => [],
      onAnalysisResult: (res) => analysisResults.push(res),
    });
    const { analysisPlugin, lintSource, needsRefresh, cleanupPlugin } = extractLspWiring(exts);

    let state = EditorState.create({ doc: SAMPLE_HCL });
    const dispatchedEffects: StateEffect<unknown>[] = [];
    let lintRuns = 0;
    let resolveSolvedLint!: () => void;
    const solvedLintDone = new Promise<void>((resolve) => {
      resolveSolvedLint = resolve;
    });

    const runLint = async () => {
      lintRuns += 1;
      await lintSource(fakeView);
      if (analysisResults[analysisResults.length - 1]?.graph.mode === "solved") {
        resolveSolvedLint();
      }
    };

    let analysisInstance: { lint: LinterSourceFn; destroy(): void } | null = null;
    const fakeView = {
      get state() {
        return state;
      },
      dispatch(spec: { readonly effects?: StateEffect<unknown> | readonly StateEffect<unknown>[] }) {
        const effList = spec.effects
          ? Array.isArray(spec.effects)
            ? spec.effects
            : [spec.effects]
          : [];
        const tr = state.update({ effects: effList });
        state = tr.state;
        dispatchedEffects.push(...effList);
        const fakeUpdate = { transactions: [tr] } as unknown as ViewUpdate;
        if (needsRefresh(fakeUpdate)) {
          void runLint();
        }
      },
      plugin(vp: unknown) {
        return vp === analysisPlugin ? analysisInstance : null;
      },
    } as unknown as EditorView;

    analysisInstance = analysisPlugin.create(fakeView);
    const pluginInstance = cleanupPlugin.create(fakeView);

    // 1. Initial mount lint runs on Slow-3G -> returns immediate fallback analysis
    await runLint();
    assert.equal(lintRuns, 1);
    assert.equal(analysisResults.length, 1);
    assert.equal(analysisResults[0]?.graph.mode, "ast_fallback");
    assert.equal(dispatchedEffects.length, 0);

    // 2. Background WASM finishes with ZERO user edits -> cm6Extensions refreshes untouched doc!
    worker.resolveInit();
    await solvedLintDone;

    assert.equal(
      dispatchedEffects.some((eff) => eff.is(refreshServerDiagnosticsEffect)),
      true,
      "must dispatch refreshServerDiagnosticsEffect on WASM upgrade",
    );
    assert.equal(lintRuns, 2, "must run exactly one automatic WASM re-analysis");
    assert.equal(analysisResults.length, 2);
    assert.equal(analysisResults[1]?.graph.mode, "solved");

    // 3. No redundant loop or extra refresh after WASM already analyzed the document
    await new Promise((resolve) => setTimeout(resolve, 15));
    assert.equal(lintRuns, 2);
    assert.equal(analysisResults.length, 2);
    if (alsoSubscribeUpgrade) {
      assert.equal(upgradeCallbacks.length, 1);
      assert.equal(upgradeCallbacks[0]?.graph.mode, "solved");
    }

    analysisInstance.destroy();
    pluginInstance.destroy();
    client.dispose();
  }
});
