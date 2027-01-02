import { spawn, type ChildProcess } from "node:child_process";
import http, { type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import zlib from "node:zlib";
import { expect, test } from "@playwright/test";
import { mintSignedSessionCookie } from "../src/lib/api/session";

/**
 * Next strips and adds encoding headers after the route handler has returned, so only the wire of a
 * real `next start` shows the result. This spec runs its own servers against its own upstream.
 */

const WEB_DIR = path.resolve(__dirname, "..");
const PAYLOAD = Buffer.from(
  JSON.stringify({ positions: Array.from({ length: 4_000 }, (_, i) => ({ id: `pos-${i}`, label: `Zürich ${i}` })) }),
);
/** A loopback client only gets gzip when a local reverse proxy announces a remote one. */
const REMOTE = { "Accept-Encoding": "gzip, deflate, br", "X-Forwarded-For": "203.0.113.7" };
const TEST_TOKEN = "local-cookie-test";
const SESSION = { "X-HPM-Session": "caller-test-session" };

let upstream: http.Server;
let upstreamRequests: IncomingHttpHeaders[] = [];
const servers: ChildProcess[] = [];
/** `live` and `demo` (HPM_DEMO=1, no backend) opt in to gzip, `off` leaves HPM_WEB_GZIP unset. */
const ports = { live: 0, off: 0, demo: 0 };

interface WireResponse {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
  readonly chunkTimes: readonly number[];
}

interface WireOptions {
  readonly headers?: Record<string, string>;
  readonly method?: string;
  readonly server?: keyof typeof ports;
}

/** Plain `node:http`, so nothing decodes the body or hides headers. */
function wire(route: string, { headers = REMOTE, method = "GET", server = "live" }: WireOptions = {}): Promise<WireResponse> {
  return new Promise((resolve, reject) => {
    const options = { host: "127.0.0.1", port: ports[server], path: `/api/hpm${route}`, method, headers };
    const req = http.request(options, (res) => {
      const chunks: Buffer[] = [];
      const chunkTimes: number[] = [];
      res.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
        chunkTimes.push(Date.now());
      });
      res.on("error", reject);
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks), chunkTimes }),
      );
    });
    req.on("error", reject);
    req.end(method === "POST" ? "{}" : undefined);
  });
}

const JSON_TYPE = { "Content-Type": "application/json" };

const upstreamHandler: http.RequestListener = (req, res) => {
  upstreamRequests.push(req.headers);
  const url = new URL(req.url ?? "/", "http://upstream");
  if (url.pathname === "/v1/events") {
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    let sent = 0;
    const timer = setInterval(() => {
      res.write(`id: ${sent}\nevent: heartbeat\ndata: ${"x".repeat(2_000)}\n\n`);
      sent += 1;
      if (sent === 3) {
        clearInterval(timer);
        res.end();
      }
    }, 400);
    return;
  }
  switch (url.searchParams.get("case")) {
    case "problem":
      res.writeHead(422, { "Content-Type": "application/problem+json", "Retry-After": "7" });
      res.end(PAYLOAD);
      return;
    case "gzipped":
      res.writeHead(200, { ...JSON_TYPE, "Content-Encoding": "gzip" });
      res.end(zlib.gzipSync(PAYLOAD));
      return;
    case "no-transform":
      res.writeHead(200, { ...JSON_TYPE, "Cache-Control": "private, No-Transform" });
      res.end(PAYLOAD);
      return;
    case "redirect":
      res.writeHead(307, { Location: "/v1/review/latest" });
      res.end();
      return;
    case "slow":
      // After the proxy's 10 s limit for other calls.
      setTimeout(() => {
        res.writeHead(504, { ...JSON_TYPE, "X-HPM-Analyze-Job": "running" });
        res.end('{"code":"HPM-E6002"}');
      }, 11_000).unref();
      return;
    case "small":
      res.writeHead(200, JSON_TYPE);
      res.end('{"ok":true}');
      return;
    case "truncated":
      res.writeHead(200, { ...JSON_TYPE, "Content-Length": PAYLOAD.length });
      res.write(PAYLOAD.subarray(0, PAYLOAD.length / 2));
      setTimeout(() => res.destroy(), 50);
      return;
    default:
      res.writeHead(200, JSON_TYPE);
      res.end(PAYLOAD);
  }
};

async function freePort(): Promise<number> {
  const probe = http.createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

/** Only what Node needs is inherited: a stray HPM_* variable in the shell would change the results. */
async function startWeb(name: keyof typeof ports, env: Record<string, string>): Promise<void> {
  ports[name] = await freePort();
  const nextBin = path.join(WEB_DIR, "node_modules", "next", "dist", "bin", "next");
  servers.push(
    spawn(process.execPath, [nextBin, "start", "-H", "127.0.0.1", "-p", String(ports[name])], {
      cwd: WEB_DIR,
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", NODE_ENV: "production", ...env },
      stdio: "ignore",
    }),
  );
  await expect
    .poll(() => wire("/v1/unknown", { server: name }).then((res) => res.status, () => 0), { timeout: 30_000 })
    .toBeGreaterThan(0);
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  upstream = http.createServer(upstreamHandler);
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  const live = { HPM_API_INTERNAL_URL: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}` };
  await Promise.all([
    startWeb("live", { ...live, HPM_WEB_GZIP: "1", HPM_SESSION_TOKEN: TEST_TOKEN }),
    startWeb("off", live),
    startWeb("demo", { HPM_DEMO: "1", HPM_WEB_GZIP: "1", HPM_API_INTERNAL_URL: "http://127.0.0.1:1" }),
  ]);
});

test.beforeEach(() => {
  upstreamRequests = [];
});

test.afterAll(async () => {
  for (const server of servers) server.kill();
  upstream?.closeAllConnections();
  upstream?.close();
});

test("JSON is gzipped once, and decodes to the exact upstream bytes", async () => {
  for (const route of ["/v1/positions", "/v1/positions?case=gzipped"]) {
    const res = await wire(route);
    expect(res.status).toBe(200);
    expect(res.headers["content-encoding"]).toBe("gzip");
    expect(res.headers["content-type"]).toBe("application/json");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["content-length"]).toBeUndefined();
    expect(res.headers.vary).toContain("Accept-Encoding");
    expect(res.body.length).toBeLessThan(PAYLOAD.length / 4);
    expect(zlib.gunzipSync(res.body).equals(PAYLOAD)).toBe(true);
    expect(JSON.stringify(res.headers)).not.toContain("ticket");
  }
  expect(upstreamRequests).toHaveLength(2);
  expect(JSON.stringify(upstreamRequests)).not.toContain("ticket");
});

test("only the same workbench session can revalidate a complete live positions body", async () => {
  const cookie = async () => `hpm_sid=${(await mintSignedSessionCookie(TEST_TOKEN)).cookieValue}`;
  const headers = { ...REMOTE, Cookie: await cookie(), "X-HPM-Positions-Validator": "1" };
  const first = await wire("/v1/positions", { headers });
  expect(first.status).toBe(200);
  expect(zlib.gunzipSync(first.body).equals(PAYLOAD)).toBe(true);
  const tag = first.headers.etag!;
  expect(tag).toMatch(/^W\/"hpm-positions-[A-Za-z0-9_-]{43}"$/);
  const conditional = { ...headers, "If-None-Match": tag };
  const same = await wire("/v1/positions", { headers: conditional });
  expect(same.status).toBe(304);
  expect(same.body.length).toBe(0);
  expect(same.headers.etag).toBe(tag);
  expect(same.headers["x-hpm-source"]).toBe("live");
  expect(same.headers["cache-control"]).toBe("no-store");
  expect(same.headers["content-encoding"]).toBeUndefined();
  expect(upstreamRequests).toHaveLength(2);
  expect(upstreamRequests[1]?.["if-none-match"]).toBeUndefined();
  expect(upstreamRequests[1]?.["x-hpm-positions-validator"]).toBeUndefined();

  for (const request of [
    { ...conditional, Cookie: await cookie() },
    { ...conditional, Cookie: "" },
    { ...conditional, ...SESSION },
    { ...conditional, "If-None-Match": '"wrong"' },
  ]) {
    const full = await wire("/v1/positions", { headers: request });
    expect(full.status).toBe(200);
    expect(zlib.gunzipSync(full.body).equals(PAYLOAD)).toBe(true);
  }
  for (const route of ["/v1/positions?chain=base", "/v1/protocols", "/v1/review/latest"]) {
    const other = await wire(route, { headers: conditional });
    expect(other.status).toBe(200);
    expect(other.headers.etag).toBeUndefined();
  }
});

test("only an analysis may take longer than 10 s, and its running job is passed on", async () => {
  const ask = (route: string) => wire(`${route}?case=slow`, { headers: SESSION, method: "POST" });
  const [analyze, plan] = await Promise.all([ask("/v1/analyze"), ask("/v1/plan")]);
  expect(analyze.status).toBe(504);
  expect(analyze.headers["x-hpm-analyze-job"]).toBe("running");
  expect(analyze.headers["x-hpm-source"]).toBe("live");
  expect(plan.status).toBe(503);
  expect(JSON.parse(plan.body.toString())).toMatchObject({ code: "HPM-API-OFFLINE" });
});

test("problem+json keeps its status, type and headers when gzipped", async () => {
  const res = await wire("/v1/positions?case=problem");
  expect(res.status).toBe(422);
  expect(res.headers["content-type"]).toBe("application/problem+json");
  expect(res.headers["retry-after"]).toBe("7");
  expect(res.headers["content-encoding"]).toBe("gzip");
  expect(zlib.gunzipSync(res.body).equals(PAYLOAD)).toBe(true);
});

test("the body stays plain for clients that cannot use gzip, on this machine, or with gzip off", async () => {
  for (const [label, options] of [
    ["identity", { headers: { ...REMOTE, "Accept-Encoding": "identity" } }],
    ["gzip;q=0", { headers: { ...REMOTE, "Accept-Encoding": "gzip;q=0" } }],
    ["direct loopback", { headers: { "Accept-Encoding": "gzip" } }],
    ["HPM_WEB_GZIP not set", { server: "off" }],
  ] as const) {
    const res = await wire("/v1/positions", options);
    expect(res.status, label).toBe(200);
    expect(res.headers["content-encoding"], label).toBeUndefined();
    expect(res.body.equals(PAYLOAD), label).toBe(true);
  }
  const small = await wire("/v1/positions?case=small");
  expect(small.headers["content-encoding"]).toBeUndefined();
  expect(small.body.toString("utf8")).toBe('{"ok":true}');
});

test("approval routes, redirects and an upstream no-transform are never gzipped", async () => {
  for (const [route, method] of [
    ["/v1/review/latest", "GET"],
    ["/v1/plan", "POST"],
    ["/v1/simulate", "POST"],
    ["/v1/execute", "POST"],
    ["/v1/a-route-added-later", "GET"],
    ["/v1/positions?case=redirect", "GET"],
    ["/v1/positions?case=no-transform", "GET"],
  ] as const) {
    const res = await wire(route, { headers: { ...REMOTE, ...SESSION }, method });
    expect(res.status, route).toBe(200);
    expect(res.headers["content-encoding"], route).toBeUndefined();
    expect(res.headers["cache-control"], route).toBe("no-store, no-transform");
    expect(res.body.equals(PAYLOAD), route).toBe(true);
  }
});

test("responses the proxy builds itself are never gzipped", async () => {
  const review = await wire("/v1/review/latest", { server: "demo" });
  expect(review.status).toBe(200);
  expect(review.headers["x-hpm-source"]).toBe("demo");
  expect(review.body.toString("utf8")).toContain("approval_digest");
  expect(review.headers["content-encoding"]).toBeUndefined();

  for (const [status, route, options] of [
    [401, "/v1/review/latest", {}],
    [401, "/v1/events", {}],
    [401, "/v1/events", { server: "demo" }],
    [403, "/v1/compile", { method: "POST", headers: { ...REMOTE, Origin: "https://evil.example" } }],
    [403, "/v1/execute", { method: "POST", server: "demo" }],
    [503, "/v1/events", { headers: { ...REMOTE, ...SESSION }, server: "demo" }],
  ] as const) {
    const res = await wire(route, options);
    expect(res.status, route).toBe(status);
    expect(res.headers["content-type"], route).toContain("application/problem+json");
    expect(res.headers["content-encoding"], `${status} ${route}`).toBeUndefined();
    expect(JSON.parse(res.body.toString("utf8"))).toMatchObject({ status, signable: false });
  }
});

test("a truncated upstream body becomes a 503 problem, not a short success", async () => {
  const res = await wire("/v1/positions?case=truncated");
  expect(res.status).toBe(503);
  expect(res.headers["content-type"]).toContain("application/problem+json");
  expect(res.headers["content-encoding"]).toBeUndefined();
  expect(JSON.parse(res.body.toString("utf8"))).toMatchObject({ code: "HPM-API-OFFLINE", signable: false });
});

test("SSE is never compressed or buffered, and each event arrives as it is sent", async () => {
  const res = await wire("/v1/events", { headers: { ...REMOTE, ...SESSION } });
  expect(res.status).toBe(200);
  expect(res.headers["content-type"]).toContain("text/event-stream");
  expect(res.headers["content-encoding"]).toBeUndefined();
  expect(res.headers["cache-control"]).toBe("no-cache, no-transform");
  expect(res.headers["x-accel-buffering"]).toBe("no");
  expect(res.body.toString("utf8").match(/event: heartbeat/g)).toHaveLength(3);
  const first = res.chunkTimes[0] ?? 0;
  const last = res.chunkTimes.at(-1) ?? 0;
  expect(last - first).toBeGreaterThan(500);
});
