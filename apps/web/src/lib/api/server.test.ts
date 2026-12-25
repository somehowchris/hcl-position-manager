import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { NextRequest } from "next/server";
import { normalizePortfolioResponse } from "./adapters";
import {
  loadCachedDemoLatestReview,
  loadCachedDemoPortfolio,
  loadCachedDemoProtocolCatalog,
  loadInitialLatestReview,
  loadInitialPortfolio,
  loadInitialProtocolCatalog,
  readDemoJson,
  resetSsrCircuitBreaker,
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

async function withEnv(
  vars: Record<string, string | undefined>,
  fn: () => Promise<void>,
): Promise<void> {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(vars)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetSsrCircuitBreaker();
  }
}

test("server SSR loaders return live data cleanly when local hpm-api is responsive", async () => {
  const server = http.createServer((req, res) => {
    if (req.url === "/v1/protocols") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          modules: [
            {
              id: "protocol_aave_v3",
              kind: "protocol",
              path: "protocols/aave-v3",
              version: "1.0.0",
              sha256: "abc123",
              depends_on: [],
              protocols: ["aave_v3"],
            },
          ],
        }),
      );
      return;
    }
    if (req.url === "/v1/positions") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          owner: "0x0000000000000000000000000000000000000001",
          base_currency: "USDC",
          completeness: "complete",
          block_refs: [],
          positions: [],
        }),
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ code: "HTTP-404", title: "Not found", detail: "Missing" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;

  try {
    await withEnv(
      {
        HPM_API_INTERNAL_URL: `http://127.0.0.1:${port}`,
        HPM_DEMO: undefined,
        HPM_SESSION_TOKEN: undefined,
      },
      async () => {
        resetSsrCircuitBreaker();
        const cat = await loadInitialProtocolCatalog();
        assert.equal(cat.ok, true);
        if (cat.ok) {
          assert.equal(cat.source, "live");
          assert.equal(cat.data.length, 1);
          assert.equal(cat.data[0]?.id, "protocol_aave_v3");
        }
        const portRes = await loadInitialPortfolio();
        assert.equal(portRes.ok, true);
      },
    );
  } finally {
    server.close();
  }
});

test("server SSR circuit breaker fast-fails repeat navigations against a hanging backend and recovers after cooldown", async () => {
  const sockets: net.Socket[] = [];
  let hangMode = true;

  const server = net.createServer((socket) => {
    sockets.push(socket);
    if (!hangMode) {
      socket.once("data", () => {
        const body = JSON.stringify({ modules: [] });
        socket.end(
          `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        );
      });
    }
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;

  try {
    await withEnv(
      {
        HPM_API_INTERNAL_URL: `http://127.0.0.1:${port}`,
        HPM_SSR_TIMEOUT_MS: "120",
        HPM_SSR_BREAKER_COOLDOWN_MS: "250",
        HPM_DEMO: undefined,
        HPM_SESSION_TOKEN: undefined,
      },
      async () => {
        resetSsrCircuitBreaker();

        // 1st navigation hits timeout budget (~120ms) and trips the circuit breaker
        const t1 = performance.now();
        const r1 = await loadInitialLatestReview();
        const d1 = performance.now() - t1;
        assert.equal(r1.ok, false);
        if (!r1.ok) assert.equal(r1.offline, true);
        assert.ok(d1 >= 100 && d1 < 1000, `expected bounded first timeout (~120ms), got ${d1}ms`);

        // Subsequent navigations during cooldown fast-fail immediately (< 15ms total!)
        const t2 = performance.now();
        const r2 = await loadInitialPortfolio();
        const r3 = await loadInitialProtocolCatalog();
        const d2 = performance.now() - t2;
        assert.equal(r2.ok, false);
        assert.equal(r3.ok, false);
        assert.ok(d2 < 15, `expected circuit-breaker fast-fail (<15ms), got ${d2}ms`);

        // Wait for cooldown to expire, un-hang backend, verify half-open probe closes circuit!
        hangMode = false;
        await new Promise((resolve) => setTimeout(resolve, 280));
        const recovered = await loadInitialProtocolCatalog();
        assert.equal(recovered.ok, true, "half-open probe must recover live SSR after cooldown");
      },
    );
  } finally {
    for (const s of sockets) s.destroy();
    server.close();
  }
});
