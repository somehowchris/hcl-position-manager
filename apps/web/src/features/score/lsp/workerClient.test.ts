import assert from "node:assert/strict";
import test from "node:test";
import type { HclAnalyzeResponse, LspWorkerRequest, LspWorkerResponse } from "./types";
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
  handler: (req: LspWorkerRequest) => LspWorkerResponse,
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
      const reply = handler(req);
      queueMicrotask(() => {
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
