import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { NextRequest } from "next/server";
import { POST } from "./route";

function makeStream(chunks: readonly Uint8Array[]): ReadableStream<Uint8Array> {
  let idx = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (idx < chunks.length) {
        controller.enqueue(chunks[idx++]!);
      } else {
        controller.close();
      }
    },
  });
}

function makeProxyRequest(
  chunks: readonly Uint8Array[] | null,
  extraHeaders: Record<string, string> = {},
): NextRequest {
  const headers = new Headers({
    "content-type": "application/json",
    "x-hpm-session": "test-root:0123456789abcdef0123456789abcdef",
    host: "127.0.0.1:3000",
    origin: "http://127.0.0.1:3000",
    ...extraHeaders,
  });
  return new NextRequest("http://127.0.0.1:3000/api/hpm/v1/compile", {
    method: "POST",
    headers,
    body: chunks === null ? null : makeStream(chunks),
    duplex: "half",
  });
}

const routeContext = { params: Promise.resolve({ path: ["v1", "compile"] }) };

test("readBoundedBody preserves exact byte parity across empty, pooled, single-chunk 2 MiB, and multi-chunk bodies", async () => {
  const origFetch = globalThis.fetch;
  let capturedBytes: Uint8Array | null = null;
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    capturedBytes = init?.body instanceof Uint8Array ? init.body : null;
    return new Response('{"ok":true}', {
      status: 200,
      headers: { "content-type": "application/json", "x-hpm-source": "live" },
    });
  }) as typeof fetch;

  try {
    // 1. Empty body
    const rEmpty = await POST(makeProxyRequest([], { "content-length": "0" }), routeContext);
    assert.equal(rEmpty.status, 200);
    assert.ok(capturedBytes !== null);
    assert.equal((capturedBytes as Uint8Array).byteLength, 0);

    // 2. Pooled small slab slice (byteOffset > 0): copies out of slab without retaining pool
    const slab = new ArrayBuffer(8192);
    const pooled = new Uint8Array(slab, 512, 2048);
    for (let i = 0; i < pooled.length; i += 1) pooled[i] = (i * 31) & 0xff;
    const expectedPooledSha = createHash("sha256").update(pooled).digest("hex");
    const rPooled = await POST(makeProxyRequest([pooled], { "content-length": "2048" }), routeContext);
    assert.equal(rPooled.status, 200);
    assert.equal((capturedBytes as Uint8Array).byteLength, 2048);
    assert.equal((capturedBytes as Uint8Array).buffer.byteLength, 2048);
    assert.equal(createHash("sha256").update(capturedBytes as Uint8Array).digest("hex"), expectedPooledSha);

    // 3. Single-chunk unpooled 2 MiB max payload (zero-copy owned ArrayBuffer)
    const maxBytes = new Uint8Array(new ArrayBuffer(2 * 1024 * 1024));
    maxBytes[0] = 0x7b;
    maxBytes[maxBytes.length - 1] = 0x7d;
    const expectedMaxSha = createHash("sha256").update(maxBytes).digest("hex");
    const rMax = await POST(
      makeProxyRequest([maxBytes], { "content-length": String(maxBytes.byteLength) }),
      routeContext,
    );
    assert.equal(rMax.status, 200);
    assert.equal((capturedBytes as Uint8Array).byteLength, maxBytes.byteLength);
    assert.equal(createHash("sha256").update(capturedBytes as Uint8Array).digest("hex"), expectedMaxSha);

    // 4. Multi-chunk assembly (with empty intermediate chunk)
    const c1 = new Uint8Array([1, 2, 3, 4]);
    const cEmpty = new Uint8Array(0);
    const c2 = new Uint8Array([5, 6, 7]);
    const rMulti = await POST(makeProxyRequest([c1, cEmpty, c2], { "content-length": "7" }), routeContext);
    assert.equal(rMulti.status, 200);
    assert.deepEqual(Array.from(capturedBytes as Uint8Array), [1, 2, 3, 4, 5, 6, 7]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("readBoundedBody fails closed on invalid Content-Length (400), oversized declared/streamed bodies (413), and cross-origin (403)", async () => {
  const origFetch = globalThis.fetch;
  let fetchCalled = 0;
  globalThis.fetch = (async () => {
    fetchCalled += 1;
    return new Response('{"ok":true}', { status: 200 });
  }) as typeof fetch;

  try {
    for (const badCl of ["", "-1", "12.5", "abc"]) {
      const res = await POST(makeProxyRequest([new Uint8Array([123, 125])], { "content-length": badCl }), routeContext);
      assert.equal(res.status, 400, `expected 400 for content-length=${JSON.stringify(badCl)}`);
    }

    const rDeclaredTooLarge = await POST(
      makeProxyRequest([new Uint8Array([123, 125])], { "content-length": String(2 * 1024 * 1024 + 1) }),
      routeContext,
    );
    assert.equal(rDeclaredTooLarge.status, 413);

    // Lying Content-Length (claims 100 bytes, actually streams > 2 MiB)
    const c1m = new Uint8Array(new ArrayBuffer(1024 * 1024));
    const c1mPlus = new Uint8Array(new ArrayBuffer(1024 * 1024 + 1));
    const rStreamTooLarge = await POST(makeProxyRequest([c1m, c1mPlus], { "content-length": "100" }), routeContext);
    assert.equal(rStreamTooLarge.status, 413);

    // Cross-origin mutation refused before body read
    const rCrossOrigin = await POST(
      makeProxyRequest([new Uint8Array([123, 125])], { origin: "https://evil.example" }),
      routeContext,
    );
    assert.equal(rCrossOrigin.status, 403);

    assert.equal(fetchCalled, 0, "fail-closed rejections must never forward upstream");
  } finally {
    globalThis.fetch = origFetch;
  }
});
