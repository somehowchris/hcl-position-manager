import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import test from "node:test";
import zlib from "node:zlib";
import { NextRequest } from "next/server";
import { GET, POST } from "@/app/api/hpm/[...path]/route";

async function withMockUpstream(
  handler: http.RequestListener,
  fn: (baseUrl: string) => Promise<void>,
  extraEnv: Record<string, string | undefined> = {},
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const prev: Record<string, string | undefined> = {
    HPM_API_INTERNAL_URL: process.env.HPM_API_INTERNAL_URL,
  };
  process.env.HPM_API_INTERNAL_URL = baseUrl;
  for (const [k, v] of Object.entries(extraEnv)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn(baseUrl);
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    server.close();
  }
}

test("proxy forwards If-None-Match and returns 304 Not Modified + ETag with zero body bytes", async () => {
  const etag = '"positions-sha256-42"';
  const payload = JSON.stringify({
    positions: Array.from({ length: 120 }, (_, i) => ({
      id: `pos-${i}`,
      label: `Position ${i}`,
    })),
  });

  await withMockUpstream(
    (req, res) => {
      if (req.headers["if-none-match"] === etag) {
        res.writeHead(304, { ETag: etag, "Cache-Control": "private, no-cache" });
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        ETag: etag,
      });
      res.end(payload);
    },
    async () => {
      const firstReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions", {
        method: "GET",
        headers: { "Accept-Encoding": "br, gzip" },
      });
      const firstRes = await GET(firstReq, {
        params: Promise.resolve({ path: ["v1", "positions"] }),
      });
      assert.equal(firstRes.status, 200);
      assert.equal(firstRes.headers.get("etag"), etag);
      assert.equal(firstRes.headers.get("cache-control"), "private, no-cache");
      assert.equal(firstRes.headers.get("content-encoding"), null);
      assert.equal(await firstRes.text(), payload);

      const secondReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/positions", {
        method: "GET",
        headers: { "If-None-Match": etag, "Accept-Encoding": "br, gzip" },
      });
      const secondRes = await GET(secondReq, {
        params: Promise.resolve({ path: ["v1", "positions"] }),
      });
      assert.equal(secondRes.status, 304);
      assert.equal(secondRes.headers.get("etag"), etag);
      assert.equal(secondRes.headers.get("content-encoding"), null);
      assert.equal((await secondRes.arrayBuffer()).byteLength, 0);
    },
  );
});

test("proxy negotiates upstream Accept-Encoding cleanly without corrupting Content-Encoding framing", async () => {
  const payload = Buffer.from(JSON.stringify({ items: "a".repeat(8192) }), "utf8");
  const upstreamBr = zlib.brotliCompressSync(payload);
  const upstreamGz = zlib.gzipSync(payload);
  const seenAcceptEncoding: string[] = [];

  await withMockUpstream(
    (req, res) => {
      const ae = String(req.headers["accept-encoding"] ?? "");
      seenAcceptEncoding.push(ae);
      if (ae.includes("br")) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Encoding": "br",
          Vary: "Accept-Encoding",
          "Content-Length": String(upstreamBr.byteLength),
        });
        res.end(upstreamBr);
        return;
      }
      if (ae.includes("gzip")) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
          Vary: "Accept-Encoding",
          "Content-Length": String(upstreamGz.byteLength),
        });
        res.end(upstreamGz);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(payload);
    },
    async () => {
      // 1. Client accepts br + gzip -> proxy advertises br, gzip upstream, decodes without stale Content-Encoding
      const brReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/protocols", {
        method: "GET",
        headers: { "Accept-Encoding": "gzip, br" },
      });
      const brRes = await GET(brReq, {
        params: Promise.resolve({ path: ["v1", "protocols"] }),
      });
      assert.equal(brRes.status, 200);
      assert.equal(seenAcceptEncoding[0], "br, gzip");
      assert.equal(brRes.headers.get("content-encoding"), null);
      assert.equal(brRes.headers.get("content-length"), null);
      assert.deepEqual(Buffer.from(await brRes.arrayBuffer()), payload);

      // 2. Client disables br (br;q=0) and accepts gzip -> upstream receives only gzip
      const gzReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/protocols", {
        method: "GET",
        headers: { "Accept-Encoding": "br;q=0, gzip;q=1" },
      });
      const gzRes = await GET(gzReq, {
        params: Promise.resolve({ path: ["v1", "protocols"] }),
      });
      assert.equal(gzRes.status, 200);
      assert.equal(seenAcceptEncoding[1], "gzip");
      assert.equal(gzRes.headers.get("content-encoding"), null);
      assert.deepEqual(Buffer.from(await gzRes.arrayBuffer()), payload);

      // 3. Client sends identity -> upstream receives identity
      const idReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/protocols", {
        method: "GET",
        headers: { "Accept-Encoding": "identity" },
      });
      const idRes = await GET(idReq, {
        params: Promise.resolve({ path: ["v1", "protocols"] }),
      });
      assert.equal(idRes.status, 200);
      assert.equal(seenAcceptEncoding[2], "identity");
      assert.deepEqual(Buffer.from(await idRes.arrayBuffer()), payload);
    },
  );
});

test("proxy preserves X-Hpm-Source verbatim on unary and SSE and enforces session/origin guards", async () => {
  await withMockUpstream(
    (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const mockSource = url.searchParams.get("mock_source");
      const headers: Record<string, string> = {};
      if (mockSource === "demo") headers["X-Hpm-Source"] = "demo";
      else if (mockSource === "offline") headers["X-Hpm-Source"] = "offline";
      else if (mockSource === "empty") headers["X-Hpm-Source"] = "";

      if (url.pathname === "/v1/events") {
        assert.equal(req.headers["accept-encoding"], "identity");
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", ...headers });
        res.end('id: 1\nevent: heartbeat\ndata: {"seq":1,"event":"heartbeat"}\n\n');
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", ...headers });
      res.end(JSON.stringify({ ok: true }));
    },
    async () => {
      for (const [query, expected] of [
        ["demo", "demo"],
        ["offline", "offline"],
        ["empty", ""],
        ["omitted", "live"],
      ] as const) {
        const execReq = new NextRequest(
          `http://127.0.0.1:3000/api/hpm/v1/execute?mock_source=${query}`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-HPM-Session": "caller-test-session",
            },
            body: JSON.stringify({ execution_id: "0x01" }),
          },
        );
        const execRes = await POST(execReq, {
          params: Promise.resolve({ path: ["v1", "execute"] }),
        });
        assert.equal(execRes.status, 200);
        assert.equal(execRes.headers.get("x-hpm-source"), expected);

        const sseReq = new NextRequest(
          `http://127.0.0.1:3000/api/hpm/v1/events?mock_source=${query}`,
          {
            method: "GET",
            headers: {
              Accept: "text/event-stream",
              "X-HPM-Session": "caller-test-session",
              "Accept-Encoding": "br, gzip",
            },
          },
        );
        const sseRes = await GET(sseReq, {
          params: Promise.resolve({ path: ["v1", "events"] }),
        });
        assert.equal(sseRes.status, 200);
        assert.equal(sseRes.headers.get("x-hpm-source"), expected);
        assert.ok((await sseRes.text()).includes("heartbeat"));
      }

      // Cross-origin POST rejected with 403
      const xOriginReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/compile", {
        method: "POST",
        headers: {
          Origin: "https://evil.example",
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      const xOriginRes = await POST(xOriginReq, {
        params: Promise.resolve({ path: ["v1", "compile"] }),
      });
      assert.equal(xOriginRes.status, 403);

      // Unauthenticated protected GET rejected with 401
      const unauthReq = new NextRequest("http://127.0.0.1:3000/api/hpm/v1/review/latest", {
        method: "GET",
      });
      const unauthRes = await GET(unauthReq, {
        params: Promise.resolve({ path: ["v1", "review", "latest"] }),
      });
      assert.equal(unauthRes.status, 401);
    },
  );
});
