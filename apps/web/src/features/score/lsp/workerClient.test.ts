import assert from "node:assert/strict";
import test from "node:test";
import type { HclAnalyzeResponse, LiveGraphDto, LspWorkerRequest, LspWorkerResponse } from "./types";
import { HclLspWorkerClient } from "./workerClient";

function makeFullResponse(version: number, activeNodeId: string | null): HclAnalyzeResponse {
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
            ...makeFullResponse(p.version, p.cursor_utf16 === 5 ? "pos:pos_a" : null),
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
      assert.equal(res2.graph, res1.graph, "graph object reference must be preserved (zero React re-layout)");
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
  const first = makeFullResponse(1, "pos:pos_a");
  const edited = {
    ...makeFullResponse(2, null),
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
      assert.deepEqual(after, edited);
      assert.equal(after.graph, before?.graph);
      assert.equal(after.diagnostics, edited.diagnostics);

      const cursor = await client.analyze({ version: 3, source: source + " !", cursor_utf16: 4 });
      assert.equal(sent[3]?.type, "cursor");
      assert.deepEqual(cursor, { ...edited, version: 3, active_node_id: "pos:pos_a" });
      assert.equal(cursor.graph, before?.graph);
      client.dispose();
    },
  );
});

test("same plan and counts cannot hide a changed graph field", async () => {
  const { graph: initial } = makeFullResponse(1, null);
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
      return { id, ok: true, data: { ...makeFullResponse(version, null), graph: graphs[version - 1] } };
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
      return { id, ok: true, data: makeFullResponse(version, null) };
    },
    async () => {
      const client = new HclLspWorkerClient();
      const older = client.analyze({ version: 1, source: "old" });
      const id = await sent.promise;
      const current = await client.analyze({ version: 2, source: "current" });
      const stale = makeFullResponse(1, "pos:pos_a");
      slow.resolve({ id, ok: true, data: { ...stale, graph: { ...stale.graph, plan_id: "old" } } });
      assert.equal(await older, null);
      const edited = await client.analyze({ version: 3, source: "current # edit" });
      assert.ok(current);
      assert.equal(edited?.graph, current.graph);
      client.dispose();
    },
  );
});

test("correcting a typo can restore the exact solved document without reusing the worker's draft version", async () => {
  const source = 'position "pos_a" {}';
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const p = payload as { source: string; version: number };
      const data = {
        ...makeFullResponse(p.version, null),
        ok: p.source === source,
        unchanged: false,
        doc_version: 10 + p.version,
      };
      return { id, ok: true, data };
    },
    async (sent) => {
      const client = new HclLspWorkerClient();
      const original = await client.analyze({ version: 1, source }, { reuseSolved: true });
      assert.ok(original);
      assert.equal(client.canRestoreAnalysis(source), false);
      const typo = await client.analyze({ version: 2, source: source + "!" }, { reuseSolved: true });
      assert.equal(typo?.ok, false);
      assert.equal(client.canRestoreAnalysis(source), true);
      assert.equal(client.canRestoreAnalysis(source.replace("a", "b")), false);

      const restored = await client.analyze({ version: 3, source, cursor_utf16: 15 }, { reuseSolved: true });
      assert.deepEqual(restored, { ...original, version: 3, active_node_id: "pos:pos_a" });
      assert.equal(restored.graph, original.graph);
      assert.equal(await client.analyze({ version: 2, source }, { reuseSolved: true }), null);
      const outside = await client.analyze({ version: 4, source, cursor_utf16: 16 }, { reuseSolved: true });
      assert.deepEqual(outside, { ...original, version: 4 });
      assert.deepEqual(sent.map((req) => req.type), ["init", "analyze", "analyze"]);

      await client.analyze({ version: 5, source: source + "?" }, { reuseSolved: true });
      assert.equal(sent[3]?.type, "analyze");
      assert.equal((sent[3]!.payload as { client_doc_version: number }).client_doc_version, 0);
      client.dispose();
      assert.equal(client.canRestoreAnalysis(source), false);
    },
  );
});

test("a different source, path, bindings or catalog still requires analysis", async () => {
  const source = 'position "pos_a" {}';
  for (const change of [
    { source: source.replace("pos_a", "pos_b") },
    { source, path: "other.hcl" },
    { source, input_bindings: { budget: "10" } },
    { source, cursor_utf16: -1 },
    { source },
  ]) {
    await withMockBrowserWorker(
      ({ id, type, payload }) => {
        if (type === "init") return { id, ok: true, data: { ok: true } };
        const { version } = payload as { version: number };
        const data = {
          ...makeFullResponse(version, null),
          ok: version !== 2,
          unchanged: false,
          doc_version: version,
        };
        return { id, ok: true, data };
      },
      async (sent) => {
        const client = new HclLspWorkerClient();
        await client.analyze({ version: 1, source }, { reuseSolved: true });
        await client.analyze({ version: 2, source: source + "!" }, { reuseSolved: true });
        if (Object.keys(change).length === 1 && change.source === source) client.setCatalogModules([]);
        await client.analyze({ version: 3, ...change }, { reuseSolved: true });
        assert.equal(sent[3]?.type, "analyze");
        client.dispose();
      },
    );
  }
});
