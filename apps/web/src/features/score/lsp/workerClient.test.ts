import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import type {
  HclAnalyzeRequest,
  HclAnalyzeResponse,
  LiveGraphDto,
  LspWorkerRequest,
  LspWorkerResponse,
} from "./types";
import { acquireScoreClient, HclLspWorkerClient, releaseScoreClient } from "./workerClient";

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
  fn: (sent: LspWorkerRequest[], terminated: () => number) => Promise<void>,
): Promise<void> {
  const sent: LspWorkerRequest[] = [];
  let terminations = 0;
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
    public terminate(): void {
      terminations += 1;
    }
  }

  const browser = Object.assign(new EventTarget(), {
    document: Object.assign(new EventTarget(), { visibilityState: "visible" }),
    navigator: { deviceMemory: 8 },
  });
  Object.defineProperty(globalThis, "window", { value: browser, configurable: true, writable: true });
  Object.defineProperty(globalThis, "Worker", {
    value: MockWorker,
    configurable: true,
    writable: true,
  });

  return fn(sent, () => terminations).finally(() => {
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
      if (type === "analyze") return { id, ok: true, data: makeFullResponse(1, null) };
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
      const reply = await client.complete({ source, cursor_utf16: before.length + line.length });
      assert.equal(client.getMode(), "fallback");
      assert.deepEqual(sent.at(-1)?.payload, { source: line, cursor_utf16: line.length });
      assert.equal(reply.replace_from_utf16, before.length + line.length - 1);
      assert.ok(reply.items.some(({ label }) => label === "base"));
      client.dispose();
    },
  );
});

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
    ...makeFullResponse(1, null),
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

test("a short Score detour reuses the idle worker but rechecks changed drafts", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  await withMockBrowserWorker(
    ({ id, type, payload }) => {
      if (type === "init") return { id, ok: true, data: { ok: true } };
      const { version } = payload as HclAnalyzeRequest;
      return { id, ok: true, data: { ...makeFullResponse(version, null), doc_version: version } };
    },
    async (sent, terminated) => {
      const first = acquireScoreClient();
      await first.analyze({ version: 1, source: "before" });
      // This request has yielded to ensureReady but has no pending RPC yet.
      const stale = first.analyze({ version: 2, source: "stale" });
      releaseScoreClient(first, "before");
      assert.equal(await stale, null);
      t.mock.timers.tick(2_000);
      const next = acquireScoreClient();
      assert.notEqual(next, first);
      assert.equal(await first.analyze({ version: 3, source: "late" }), null);
      const version = next.nextAnalyzeVersion();
      assert.equal(version, 1);
      window.document.dispatchEvent(new Event("visibilitychange"));
      t.mock.timers.tick(5_000);
      assert.equal(terminated(), 0);
      await next.analyze({ version, source: "after" });
      assert.deepEqual(sent.map(({ type }) => type), ["init", "analyze", "analyze"]);
      assert.deepEqual(sent.at(-1)?.payload, {
        version, source: "after", client_doc_version: 0,
      });
      releaseScoreClient(next, "after");
      t.mock.timers.tick(3_000);
      assert.equal(terminated(), 1);
      assert.equal(await next.ensureReady(), "fallback");
      const fresh = acquireScoreClient();
      assert.notEqual(fresh, next);
      fresh.dispose();
    },
  );
});

test("leaving the page or having processed a large draft retires the worker", async () => {
  await withMockBrowserWorker(
    ({ id, type }) => ({
      id, ok: true, data: type === "init" ? { ok: true } : makeFullResponse(1, null),
    }),
    async (_, terminated) => {
      const client = acquireScoreClient();
      await client.analyze({ version: 1, source: "small" });
      releaseScoreClient(client, "small");
      window.dispatchEvent(new Event("pagehide"));
      assert.equal(terminated(), 1);
      assert.equal(await client.ensureReady(), "fallback");
      const dirty = acquireScoreClient();
      await dirty.analyze({ version: 1, source: "before" });
      releaseScoreClient(dirty, "unverified edits");
      assert.equal(await dirty.ensureReady(), "fallback");
      const draft = acquireScoreClient();
      await draft.analyze({ version: 1, source: "operator draft" });
      releaseScoreClient(draft, null);
      assert.equal(await draft.ensureReady(), "fallback");
      const large = acquireScoreClient();
      await large.analyze({ version: 1, source: "#".repeat(8193) });
      await large.analyze({ version: 2, source: "reset" });
      releaseScoreClient(large, "reset");
      assert.equal(await large.ensureReady(), "fallback");
      const reset = acquireScoreClient();
      await reset.analyze({ version: 1, source: "small draft" });
      await reset.analyze({ version: 2, source: "reset" });
      releaseScoreClient(reset, "reset");
      assert.equal(terminated(), 5);
    },
  );
});

test("only a visible Score tab with enough reported memory retains an idle worker", async () => {
  await withMockBrowserWorker(
    ({ id, type }) => ({
      id, ok: true, data: type === "init" ? { ok: true } : makeFullResponse(1, null),
    }),
    async (_, terminated) => {
      const leave = async () => {
        const client = acquireScoreClient();
        await client.analyze({ version: 1, source: "starter" });
        releaseScoreClient(client, "starter");
      };
      await leave();
      assert.equal(terminated(), 0);
      Object.defineProperty(window.document, "visibilityState", { value: "hidden" });
      window.document.dispatchEvent(new Event("visibilitychange"));
      assert.equal(terminated(), 1);
      await leave();
      assert.equal(terminated(), 2);

      Object.defineProperty(window.document, "visibilityState", { value: "visible" });
      Object.defineProperty(window.navigator, "deviceMemory", { value: 4 });
      await leave();
      assert.equal(terminated(), 3);
      Reflect.deleteProperty(window.navigator, "deviceMemory");
      await leave();
      assert.equal(terminated(), 4);
    },
  );
});

test("Score does not carry input bindings or path context across navigation", async () => {
  await withMockBrowserWorker(
    ({ id, type }) => ({
      id, ok: true, data: type === "init" ? { ok: true } : makeFullResponse(1, null),
    }),
    async (_, terminated) => {
      for (const context of [{ path: "draft.hcl" }, { input_bindings: { value: "1" } }]) {
        const client = acquireScoreClient();
        await client.analyze({ version: 1, source: "starter", ...context });
        releaseScoreClient(client, "starter");
      }
      assert.equal(terminated(), 2);
    },
  );
});
