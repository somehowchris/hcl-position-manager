import assert from "node:assert/strict";
import http, { type IncomingMessage } from "node:http";
import net, { type AddressInfo } from "node:net";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import {
  MAX_CONCURRENT_GZIP,
  MIN_GZIP_BYTES,
  acceptsGzip,
  enableProxyCompression,
  gzipResponse,
  isDirectLoopbackClient,
} from "./proxy-compression";

const LARGE = Buffer.from(JSON.stringify(Array.from({ length: 200_000 }, (_, i) => ({ id: i, label: `pos ${i * 7919}` }))));
const REMOTE = { "Accept-Encoding": "gzip", "X-Forwarded-For": "203.0.113.7" };

interface Reply {
  readonly encoding: string | undefined;
  readonly body: Buffer;
}

interface Harness {
  readonly get: (headers?: Record<string, string>, route?: string) => Promise<Reply>;
  /** Drops the connection as soon as the server has started on the response. */
  readonly getAndDisconnect: () => Promise<void>;
}

/** A plain Node server that answers like the proxy route: gzip when allowed, else the same bytes. */
async function withServer(
  body: Buffer,
  fn: (harness: Harness) => Promise<void>,
  beforeGzip: (response: http.ServerResponse) => void = () => undefined,
): Promise<void> {
  process.env.HPM_WEB_GZIP = "1";
  enableProxyCompression();
  let onStarted: () => void = () => undefined;
  let running = 0;
  const server = http.createServer((req, res) => {
    beforeGzip(res);
    running += 1;
    const exact = body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer;
    const pending = gzipResponse(new Headers(req.headers as Record<string, string>), exact, {});
    onStarted();
    void pending.then(async (gzipped) => {
      running -= 1;
      res.end(gzipped ? Buffer.from(await gzipped.arrayBuffer()) : body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const open = (headers: Record<string, string>, route: string) =>
    http.get({ host: "127.0.0.1", port, path: route, headers, agent: false });
  try {
    await fn({
      get: (headers = REMOTE, route = "/api/hpm/v1/positions") =>
        new Promise((resolve, reject) => {
          open(headers, route)
            .on("error", reject)
            .on("response", (res) => {
              const chunks: Buffer[] = [];
              res.on("data", (chunk: Buffer) => chunks.push(chunk));
              res.on("end", () => resolve({ encoding: res.headers["content-encoding"], body: Buffer.concat(chunks) }));
            });
        }),
      getAndDisconnect: async () => {
        const started = new Promise<void>((resolve) => (onStarted = resolve));
        const req = open(REMOTE, "/api/hpm/v1/positions").on("error", () => undefined);
        await started;
        req.destroy();
        while (running > 0) await new Promise((resolve) => setTimeout(resolve, 5));
      },
    });
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

/** Every slot is free exactly when this many simultaneous requests are all gzipped. */
async function assertAllSlotsFree(harness: Harness): Promise<void> {
  const replies = await Promise.all(Array.from({ length: MAX_CONCURRENT_GZIP }, () => harness.get()));
  assert.deepEqual(replies.map((reply) => reply.encoding), Array(MAX_CONCURRENT_GZIP).fill("gzip"));
}

function requestFrom(remoteAddress: string, headers: Record<string, string> = {}): IncomingMessage {
  return { socket: { remoteAddress }, headers } as unknown as IncomingMessage;
}

test("Accept-Encoding is read with quality values and wildcards", () => {
  for (const value of ["gzip", "br, GZIP;q=0.5", "x-gzip", "*", "deflate, *;q=0.1", "gzip, *;q=0"]) {
    assert.equal(acceptsGzip(value), true, value);
  }
  for (const value of [undefined, "", "identity", "br, zstd", "gzip;q=0", "gzip; q=0.000, *", "*;q=0"]) {
    assert.equal(acceptsGzip(value), false, String(value));
  }
});

test("loopback is judged by the socket, and a local reverse proxy is not a direct client", () => {
  for (const address of ["127.0.0.1", "127.8.0.1", "::1", "::ffff:127.0.0.1"]) {
    assert.equal(isDirectLoopbackClient(requestFrom(address)), true, address);
  }
  for (const address of ["10.0.0.7", "192.168.127.1", "::ffff:10.0.0.7", "2001:db8::1", ""]) {
    assert.equal(isDirectLoopbackClient(requestFrom(address)), false, address);
  }
  for (const name of ["x-forwarded-for", "forwarded", "via"]) {
    assert.equal(isDirectLoopbackClient(requestFrom("127.0.0.1", { [name]: "x" })), false, name);
  }
});

test("a body is gzipped from the cutoff on, and a forged ticket is worthless", async () => {
  await withServer(LARGE.subarray(0, MIN_GZIP_BYTES), async ({ get }) => {
    const reply = await get();
    assert.equal(reply.encoding, "gzip");
    assert.ok(gunzipSync(reply.body).equals(LARGE.subarray(0, MIN_GZIP_BYTES)));
    const forged = { "X-Hpm-Gzip-Ticket": "00000000-0000-4000-8000-000000000000" };
    assert.equal((await get({ ...REMOTE, ...forged })).encoding, "gzip");
    assert.equal((await get({ "Accept-Encoding": "gzip", ...forged })).encoding, undefined);
    assert.equal((await get(REMOTE, "/api/runtime-config")).encoding, undefined);
  });
  await withServer(LARGE.subarray(0, MIN_GZIP_BYTES - 1), async ({ get }) => {
    assert.equal((await get()).encoding, undefined);
  });
});

test("bodies above the concurrency limit go out plain, and finished ones free their slot", async () => {
  await withServer(LARGE, async (harness) => {
    const replies = await Promise.all(Array.from({ length: 6 }, () => harness.get()));
    const gzipped = replies.filter((reply) => reply.encoding === "gzip");
    assert.ok(gzipped.length >= 1 && gzipped.length < replies.length, `${gzipped.length} of 6 gzipped`);
    for (const { encoding, body } of replies) {
      assert.ok((encoding === "gzip" ? gunzipSync(body) : body).equals(LARGE));
    }
    await assertAllSlotsFree(harness);
  });
});

test("exactly two of several bodies that are ready together are gzipped", async () => {
  process.env.HPM_WEB_GZIP = "1";
  enableProxyCompression();
  const ready: Headers[] = [];
  const server = http.createServer((req) => ready.push(new Headers(req.headers as Record<string, string>)));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const clients = Array.from({ length: 5 }, () =>
    http.get({ host: "127.0.0.1", port, path: "/api/hpm/v1/positions", headers: REMOTE, agent: false })
      .on("error", () => undefined));
  try {
    while (ready.length < clients.length) await new Promise((resolve) => setTimeout(resolve, 5));
    const body = new Uint8Array(LARGE).buffer;
    const first = await Promise.all(ready.slice(0, 3).map((headers) => gzipResponse(headers, body, {})));
    assert.deepEqual(first.map((response) => response !== null), [true, true, false]);
    const second = await Promise.all(ready.slice(3).map((headers) => gzipResponse(headers, body, {})));
    assert.deepEqual(second.map((response) => response !== null), [true, true]);
    assert.equal(await gzipResponse(ready[0]!, body, {}), null, "a ticket works once");
  } finally {
    for (const client of clients) client.destroy();
    server.closeAllConnections();
    server.close();
  }
});

test("a dropped connection leaves no ticket behind, not even for a queued request", async () => {
  process.env.HPM_WEB_GZIP = "1";
  enableProxyCompression();
  const { responses } = (globalThis as unknown as Record<symbol, { responses: Map<string, unknown> }>)[
    Symbol.for("hpm.proxyCompression")
  ]!;
  const until = async (size: number) => {
    for (let i = 0; i < 200 && responses.size !== size; i += 1) await new Promise((resolve) => setTimeout(resolve, 5));
    assert.equal(responses.size, size);
  };
  await until(0);
  const server = http.createServer(() => undefined);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const client = net.connect((server.address() as AddressInfo).port, "127.0.0.1");
  try {
    const request = "GET /api/hpm/v1/positions HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nVia: x\r\n\r\n";
    client.write(request + request);
    await until(2);
    client.destroy();
    await until(0);
  } finally {
    client.destroy();
    server.closeAllConnections();
    server.close();
  }
});

test("a failed gzip falls back to the plain body and frees its slot", async () => {
  let failing = true;
  await withServer(
    LARGE,
    async (harness) => {
      for (let i = 0; i <= MAX_CONCURRENT_GZIP; i += 1) {
        const reply = await harness.get();
        assert.equal(reply.encoding, undefined);
        assert.ok(reply.body.equals(LARGE));
      }
      failing = false;
      await assertAllSlotsFree(harness);
    },
    (response) => {
      if (!failing) return;
      response.setHeader = () => {
        throw new Error("injected failure");
      };
    },
  );
});

test("a client that disconnects during gzip frees its slot", async () => {
  await withServer(LARGE, async (harness) => {
    for (let i = 0; i <= MAX_CONCURRENT_GZIP; i += 1) await harness.getAndDisconnect();
    await assertAllSlotsFree(harness);
  });
});
