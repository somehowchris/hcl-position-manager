import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { compileHclSource } from "./client";
import { mintSignedSessionCookie } from "./session";
import { NextRequest } from "next/server";
import { normalizePortfolioResponse } from "./adapters";
import {
  loadCachedDemoLatestReview,
  loadCachedDemoPortfolio,
  loadCachedDemoProtocolCatalog,
  readDemoJson,
} from "./server";
import { GET as proxyGET, POST as proxyPOST } from "../../app/api/hpm/[...path]/route";

function withEnvAndCwd<T>(
  envPatch: Record<string, string | undefined>,
  cwd: string | null,
  fn: () => Promise<T> | T,
): Promise<T> {
  const prevEnv: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(envPatch)) {
    prevEnv[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const prevCwd = process.cwd();
  if (cwd) process.chdir(cwd);
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      if (cwd) process.chdir(prevCwd);
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });
}

test("server.ts caches immutable normalized demo snapshots with byte-exact parity against fresh parse", async () => {
  await withEnvAndCwd({ HPM_DEMO: "1" }, null, () => {
    const fleetPath = path.resolve(process.cwd(), "../../fixtures/ui/04-ledger-wall-fleet-500.json");
    const freshExpected = normalizePortfolioResponse(
      JSON.parse(fs.readFileSync(fleetPath, "utf8")) as Record<string, unknown>,
    );

    const first = loadCachedDemoPortfolio("04-ledger-wall-fleet-500.json");
    const second = loadCachedDemoPortfolio("04-ledger-wall-fleet-500.json");
    assert.ok(first, "expected cached fleet-500 portfolio");
    assert.equal(first, second, "unchanged fixture must return the cached reference");
    assert.ok(Object.isFrozen(first), "cached portfolio must be deeply frozen");
    assert.ok(Object.isFrozen(first.fleetRows), "cached fleetRows array must be frozen");
    assert.ok(Object.isFrozen(first.strataTree), "cached strataTree array must be frozen");
    assert.equal(first.fleetRows.length, freshExpected.fleetRows.length);
    assert.ok(first.fleetRows.length >= 500);
    assert.equal(JSON.stringify(first), JSON.stringify(freshExpected));

    const rev1 = loadCachedDemoLatestReview();
    const rev2 = loadCachedDemoLatestReview();
    assert.ok(rev1, "expected cached latest review");
    assert.equal(rev1, rev2, "unchanged review fixtures must return cached reference");
    assert.ok(Object.isFrozen(rev1), "cached latest review must be frozen");

    const cat1 = loadCachedDemoProtocolCatalog();
    const cat2 = loadCachedDemoProtocolCatalog();
    assert.ok(cat1 && cat1.length > 0, "expected cached protocol catalog");
    assert.equal(cat1, cat2, "unchanged catalog fixture must return cached reference");
    assert.ok(Object.isFrozen(cat1), "cached catalog array must be frozen");
  });
});

test("server.ts and route.ts immediately invalidate demo fixture caches on mtimeMs/size change, corruption, and deletion", async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hpm-demo-cache-test-"));
  const fixturesDir = path.join(tmpRoot, "fixtures", "ui");
  fs.mkdirSync(fixturesDir, { recursive: true });

  const writeFixture = (name: string, payload: unknown, mtimeSecs: number) => {
    const full = path.join(fixturesDir, name);
    fs.writeFileSync(full, JSON.stringify(payload), "utf8");
    fs.utimesSync(full, mtimeSecs, mtimeSecs);
    return full;
  };

  const prevFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new Error("offline");
  }) as typeof fetch;

  try {
    await withEnvAndCwd(
      { HPM_DEMO: "1", HPM_API_INTERNAL_URL: "http://127.0.0.1:1" },
      tmpRoot,
      async () => {
        // 1. Initial write -> populate both SSR and Proxy caches
        const posPath = writeFixture(
          "03-strata-4layer-nested.json",
          {
            portfolio: {
              owner: "0x0000000000000000000000000000000000000001",
              base_currency: "USDC",
              positions: [{ position_id: "pos-v1", protocol: "aave_v3", chain: "base" }],
            },
          },
          1_700_000_001,
        );

        const ssr1 = loadCachedDemoPortfolio("03-strata-4layer-nested.json");
        const ssr1Hit = loadCachedDemoPortfolio("03-strata-4layer-nested.json");
        assert.equal(ssr1, ssr1Hit);
        assert.equal(ssr1?.fleetRows[0]?.positionId, "pos-v1");

        const req1 = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions");
        const res1 = await proxyGET(req1, { params: Promise.resolve({ path: ["v1", "positions"] }) });
        assert.equal(res1.status, 200);
        assert.equal(res1.headers.get("content-type"), "application/json");
        assert.equal(res1.headers.get("x-hpm-source"), "demo");
        const body1 = (await res1.json()) as {
          source: string;
          signable: boolean;
          positions: { position_id: string }[];
        };
        assert.equal(body1.source, "demo");
        assert.equal(body1.signable, false);
        assert.equal(body1.positions[0]?.position_id, "pos-v1");

        // Repeat read on cached UTF-8 bytes to verify buffer is never detached or corrupted.
        const req1b = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions");
        const res1b = await proxyGET(req1b, { params: Promise.resolve({ path: ["v1", "positions"] }) });
        assert.equal(await res1b.text(), JSON.stringify(body1));

        // 2. Same byte-length edit with bumped mtimeMs -> MUST invalidate immediately!
        writeFixture(
          "03-strata-4layer-nested.json",
          {
            portfolio: {
              owner: "0x0000000000000000000000000000000000000001",
              base_currency: "USDC",
              positions: [{ position_id: "pos-v2", protocol: "aave_v3", chain: "base" }],
            },
          },
          1_700_000_002,
        );

        const ssr2 = loadCachedDemoPortfolio("03-strata-4layer-nested.json");
        assert.notEqual(ssr2, ssr1, "mtimeMs change must invalidate SSR cache");
        assert.equal(ssr2?.fleetRows[0]?.positionId, "pos-v2");

        const req2 = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions");
        const res2 = await proxyGET(req2, { params: Promise.resolve({ path: ["v1", "positions"] }) });
        assert.equal(res2.status, 200);
        const body2 = (await res2.json()) as { positions: { position_id: string }[] };
        assert.equal(body2.positions[0]?.position_id, "pos-v2");

        // 3. Invalid JSON on disk -> MUST fail closed (null / 503) without serving stale cache!
        fs.writeFileSync(posPath, "{broken-json", "utf8");
        fs.utimesSync(posPath, 1_700_000_003, 1_700_000_003);
        assert.equal(readDemoJson("03-strata-4layer-nested.json"), null);
        assert.equal(loadCachedDemoPortfolio("03-strata-4layer-nested.json"), null);
        const req3 = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions");
        const res3 = await proxyGET(req3, { params: Promise.resolve({ path: ["v1", "positions"] }) });
        assert.equal(res3.status, 503);
        assert.equal(res3.headers.get("x-hpm-source"), "offline");

        // 4. Restore valid file then delete -> MUST evict and return 503 / null!
        writeFixture(
          "03-strata-4layer-nested.json",
          {
            portfolio: {
              owner: "0x0000000000000000000000000000000000000001",
              base_currency: "USDC",
              positions: [{ position_id: "pos-v4", protocol: "aave_v3", chain: "base" }],
            },
          },
          1_700_000_004,
        );
        assert.equal(loadCachedDemoPortfolio("03-strata-4layer-nested.json")?.fleetRows[0]?.positionId, "pos-v4");
        fs.unlinkSync(posPath);
        assert.equal(loadCachedDemoPortfolio("03-strata-4layer-nested.json"), null);
        const req4 = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions");
        const res4 = await proxyGET(req4, { params: Promise.resolve({ path: ["v1", "positions"] }) });
        assert.equal(res4.status, 503);

        // 5. Demo execute guard remains strictly 403 signable: false.
        const execReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/execute", {
          method: "POST",
          headers: { origin: "http://127.0.0.1:3000" },
        });
        const execRes = await proxyPOST(execReq, { params: Promise.resolve({ path: ["v1", "execute"] }) });
        assert.equal(execRes.status, 403);
        assert.equal(execRes.headers.get("x-hpm-source"), "demo");
        const execBody = (await execRes.json()) as { code: string; signable: boolean };
        assert.equal(execBody.code, "HPM-DEMO-SIGNING-DISABLED");
        assert.equal(execBody.signable, false);
      },
    );
  } finally {
    globalThis.fetch = prevFetch;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("route.ts demo fallback preserves exact headers, status, and body across all 4 demo endpoints", async () => {
  const prevFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new Error("offline");
  }) as typeof fetch;

  try {
    await withEnvAndCwd(
      { HPM_DEMO: "1", HPM_API_INTERNAL_URL: "http://127.0.0.1:1" },
      null,
      async () => {
        for (const segs of [
          ["v1", "review", "latest"],
          ["v1", "positions"],
          ["v1", "protocols"],
          ["v1", "analyze"],
        ] as const) {
          const url = `http://127.0.0.1:3000/api/hpm/${segs.join("/")}`;
          const r1 = await proxyGET(new NextRequest(url), { params: Promise.resolve({ path: [...segs] }) });
          const r2 = await proxyGET(new NextRequest(url), { params: Promise.resolve({ path: [...segs] }) });
          assert.equal(r1.status, 200);
          assert.equal(r2.status, 200);
          assert.equal(r1.headers.get("content-type"), "application/json");
          assert.equal(r2.headers.get("content-type"), "application/json");
          assert.equal(r1.headers.get("x-hpm-source"), "demo");
          assert.equal(r2.headers.get("x-hpm-source"), "demo");
          const t1 = await r1.text();
          const t2 = await r2.text();
          assert.equal(t1, t2, `cached response for /${segs.join("/")} must be byte-identical`);
          const parsed = JSON.parse(t1) as { source: string; signable: boolean };
          assert.equal(parsed.source, "demo");
          assert.equal(parsed.signable, false);
        }
      },
    );
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("disconnects stop buffered report reads and leave writes and streams alone", async () => {
  const previousFetch = globalThis.fetch;
  try {
    await withEnvAndCwd({ HPM_DEMO: "0" }, null, async () => {
      for (const [method, route, expected] of [
        ["GET", "positions", true],
        ["GET", "protocols", true],
        ["GET", "review/latest", true],
        ["POST", "analyze", true],
        ["POST", "execute", false],
        ["POST", "simulate", false],
        ["POST", "plan", false],
        ["POST", "compile", false],
        ["POST", "positions", false],
        ["GET", "events", false],
        ["GET", "other", false],
      ] as const) {
        const client = new AbortController();
        const request = new NextRequest(`http://127.0.0.1:3000/api/hpm/v1/${route}`, {
          method,
          signal: client.signal,
          headers: { "X-HPM-Session": "caller-test-session" },
          body: method === "POST" ? "{}" : undefined,
        });
        let upstream: AbortSignal | null | undefined;
        globalThis.fetch = async (_input, init) => {
          upstream = init?.signal;
          return new Response(new ReadableStream({
            pull(controller) {
              client.abort();
              controller.close();
            },
          }, { highWaterMark: 0 }));
        };
        const handler = method === "POST" ? proxyPOST : proxyGET;
        const response = await handler(request, { params: Promise.resolve({ path: ["v1", ...route.split("/")] }) });
        await response.arrayBuffer();
        assert.equal(upstream?.aborted, expected, `${method} /v1/${route}`);
      }
    });
  } finally {
    globalThis.fetch = previousFetch;
  }
});

test("Score's compact compile reply preserves counts and diagnostics and falls back to full JSON", async () => {
  const previousFetch = globalThis.fetch;
  try {
    const secret = "local-compile-test";
    const cookie = await mintSignedSessionCookie(secret);
    const env = { HPM_DEMO: "0", HPM_SESSION_TOKEN: secret, HPM_SESSION_COOKIE_SECRET: secret };
    await withEnvAndCwd(env, null, async () => {
      const data = {
        schema_version: "1.0.0",
        success: true,
        program_id: `0x${"a".repeat(64)}`,
        diagnostics: { diagnostics: [{ severity: "warning", message: "Check the limit" }] },
        positions: [{ id: "p" }],
        actions: [{}, {}, {}],
        contract_calls: [{}, { label: "x".repeat(20_000) }],
      };
      const full = JSON.stringify(data);
      let payload = full;
      let optIn = false;
      let reply: Response | undefined;
      globalThis.fetch = async (input, init) => {
        if (input !== "/api/hpm/v1/compile") {
          return new Response(payload, { headers: { "Content-Type": "application/json" } });
        }
        const headers = new Headers(init?.headers);
        headers.set("cookie", `hpm_sid=${cookie.cookieValue}`);
        if (!optIn) headers.delete("x-hpm-compile-summary");
        const request = new NextRequest(`http://127.0.0.1:3000${input}`, { method: "POST", headers, body: "{}" });
        const response = await proxyPOST(request, { params: Promise.resolve({ path: ["v1", "compile"] }) });
        reply = response.clone();
        return response;
      };
      const check = async () => {
        const result = await compileHclSource("draft");
        assert.ok(reply);
        return { result, bytes: await reply.text(), summary: reply.headers.get("x-hpm-compile-summary") };
      };
      const ordinary = await check();
      assert.equal(ordinary.bytes, full);
      optIn = true;
      const compact = await check();
      assert.equal(compact.summary, "1");
      assert.ok(compact.bytes.length < 1_000);
      assert.deepEqual(compact.result, ordinary.result);
      assert.ok(compact.result.ok && compact.result.data.ok);
      assert.equal(compact.result.data.diagnostics[0]?.message, "Check the limit");
      for (payload of [
        JSON.stringify({ ...data, success: false }),
        JSON.stringify({ ...data, source: "demo" }),
        JSON.stringify({ ...data, positions: null }),
        JSON.stringify({ ...data, diagnostics: { diagnostics: [{ message: "y".repeat(5_000) }] } }),
        JSON.stringify({ ...data, contract_calls: [] }),
        full.slice(0, -1),
      ]) {
        const fallback = await check();
        assert.equal(fallback.summary, null);
        assert.equal(fallback.bytes, payload);
      }
    });
  } finally {
    globalThis.fetch = previousFetch;
  }
});
