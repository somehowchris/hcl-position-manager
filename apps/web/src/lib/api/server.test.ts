import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { performance } from "node:perf_hooks";
import test from "node:test";
import {
  loadInitialLatestReview,
  loadInitialPortfolio,
  loadInitialProtocolCatalog,
  resetSsrCircuitBreaker,
} from "./server";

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
