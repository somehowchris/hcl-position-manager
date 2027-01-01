import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { NextRequest } from "next/server";
import { GET } from "../../app/api/hpm/[...path]/route";
import { normalizePortfolioResponse } from "./adapters";
import { fetchPortfolioPositions } from "./client";
import { BLOCK_BASE, BLOCK_HEADER, BLOCK_SIZE, BLOCK_TYPE, MAX_BYTES, restoreBlocks } from "./portfolioBlocks";
import { mintSignedSessionCookie } from "./session";

const json = { "Content-Type": "application/json" };
const path = "/api/hpm/v1/positions";
const url = "http://127.0.0.1:3000" + path;
const snapshot = (health: number, fill = "a") => JSON.stringify({
  owner: "user",
  block_refs: [{ chain: "base", number: health }],
  positions: [
    { position_id: "first", health_factor_bps: health },
    { position_id: "middle", label: fill.repeat(5 * BLOCK_SIZE) },
    { position_id: "last", health_factor_bps: health },
  ],
});

async function setup(t: TestContext) {
  const original = globalThis.fetch;
  const browser = globalThis as { window?: unknown };
  const window = browser.window;
  const env = process.env;
  t.after(() => {
    globalThis.fetch = original;
    if (window === undefined) delete browser.window;
    else browser.window = window;
    process.env = env;
  });
  browser.window = {};
  const token = "local-portfolio-test";
  process.env = { ...env, HPM_API_INTERNAL_URL: "http://127.0.0.1:8787", HPM_DEMO: "0",
    HPM_SESSION_TOKEN: token, HPM_SESSION_COOKIE_SECRET: token };
  const mint = async () => "hpm_sid=" + (await mintSignedSessionCookie(token)).cookieValue;
  const cookie = await mint();
  const get = (headers: HeadersInit, suffix = "") => GET(
    new NextRequest(url + suffix, { headers: { cookie, ...Object.fromEntries(new Headers(headers)) } }),
    { params: Promise.resolve({ path: ["v1", "positions"] }) },
  );
  const initial = snapshot(15000);
  globalThis.fetch = async () => new Response(initial, { headers: json });
  const accept = { "X-HPM-Positions-Validator": "1", [BLOCK_HEADER]: "1" };
  const full = await get(accept);
  const etag = full.headers.get("etag");
  const tags = full.headers.get(BLOCK_HEADER);
  assert.ok(tags && etag);
  assert.match(tags, /^[A-Za-z0-9_-]{43}(?:\.[A-Za-z0-9_-]{43})+$/);
  assert.doesNotMatch(JSON.stringify([...full.headers]), /local-portfolio-test|health_factor_bps|hpm_sid/);
  assert.equal(await full.clone().text(), initial);
  const conditional = { ...accept, "If-None-Match": etag, [BLOCK_HEADER]: tags };
  return { get, initial, full, conditional, mint };
}

test("sparse live updates reassemble the current first and last blocks before normalization", async (t) => {
  const { get, full, initial, conditional } = await setup(t);
  globalThis.fetch = async () => full;
  const first = await fetchPortfolioPositions();
  assert.ok(first.ok);
  let latest = initial;
  const reads: Response[] = [];
  let upstream = 0;
  globalThis.fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    if (input !== path) {
      upstream++;
      assert.equal(headers.has(BLOCK_HEADER), false);
      return new Response(latest, { headers: json });
    }
    const result = await get(headers);
    reads.push(result.clone());
    return result;
  };
  assert.equal(await fetchPortfolioPositions(), first);
  assert.equal(reads[0]?.status, 304);
  for (const health of [14000, 12500]) {
    latest = snapshot(health);
    const current = await fetchPortfolioPositions();
    assert.ok(current.ok);
    assert.deepEqual(current.data, normalizePortfolioResponse(JSON.parse(latest)));
    const response = reads.at(-1)!;
    assert.equal(response.headers.get("content-type"), BLOCK_TYPE);
    assert.equal((await response.arrayBuffer()).byteLength, BLOCK_SIZE + latest.length % BLOCK_SIZE);
  }
  assert.equal(reads[1]?.headers.get(BLOCK_BASE), conditional["If-None-Match"]);
  assert.equal(upstream, 3);
  assert.deepEqual(first.data, normalizePortfolioResponse(JSON.parse(initial)));
});

test("a full body is required across callers, endpoints, length changes and dense changes", async (t) => {
  const { get, conditional, mint } = await setup(t);
  const fresh = snapshot(13000);
  globalThis.fetch = async () => new Response(fresh, { headers: json });
  for (const response of [
    await get({ ...conditional, cookie: await mint() }),
    await get({ ...conditional, "X-HPM-Session": "caller" }),
    await get({ ...conditional, [BLOCK_HEADER]: "invalid" }),
    await get({ ...conditional, [BLOCK_HEADER]: conditional[BLOCK_HEADER].split(".").reverse().join(".") }),
    await get({ ...conditional, "If-None-Match": `W/"hpm-positions-${"a".repeat(43)}"` }),
    await get({ ...conditional, "Cache-Control": "no-transform" }),
    await get(conditional, "?chain=base"),
  ]) {
    assert.equal(await response.text(), fresh);
  }
  process.env.HPM_API_INTERNAL_URL = "http://127.0.0.1:18787";
  assert.equal(await (await get(conditional)).text(), fresh);
  process.env.HPM_API_INTERNAL_URL = "http://127.0.0.1:8787";
  for (const body of [fresh + " ", snapshot(13000, "b"), "{}", fresh + " ".repeat(MAX_BYTES)]) {
    globalThis.fetch = async () => new Response(body, { headers: json });
    assert.equal(await (await get(conditional)).text(), body);
  }
  for (const response of [
    new Response(fresh, { status: 422, headers: json }),
    new Response(fresh, { headers: { ...json, "X-HPM-Source": "demo" } }),
    new Response(fresh, { headers: { ...json, "Cache-Control": "private, no-transform" } }),
    Object.defineProperty(new Response(fresh, { headers: json }), "redirected", { value: true }),
  ]) {
    globalThis.fetch = async () => response;
    const actual = await get(conditional);
    assert.equal(actual.status, response.status);
    assert.equal(actual.headers.has(BLOCK_HEADER), false);
    assert.equal(await actual.text(), fresh);
  }
});

test("compact updates reject missing, unrelated or malformed bases and incomplete bodies", async (t) => {
  const { get, full, conditional } = await setup(t);
  globalThis.fetch = async () => new Response(snapshot(11000), { headers: json });
  const response = await get(conditional);
  const bytes = await response.arrayBuffer();
  const headers = response.headers;
  globalThis.fetch = async () => full;
  const original = await fetchPortfolioPositions();
  assert.ok(original.ok);
  for (const [key, value] of [
    [BLOCK_HEADER, "bad"], [BLOCK_BASE, "wrong"], ["X-HPM-Source", "demo"], ["etag", ""],
  ] as const) {
    const invalid = new Headers(headers);
    invalid.set(key, value);
    globalThis.fetch = async () => new Response(bytes, { headers: invalid });
    assert.equal((await fetchPortfolioPositions()).ok, false);
  }
  for (const body of [bytes.slice(1), new Uint8Array(bytes.byteLength + 1)]) {
    globalThis.fetch = async () => new Response(body, { headers });
    assert.equal((await fetchPortfolioPositions()).ok, false);
  }
  delete (globalThis as { window?: unknown }).window;
  globalThis.fetch = async () => new Response(bytes, { headers });
  assert.equal((await fetchPortfolioPositions()).ok, false);
});

test("a changed block ending inside UTF-8 reconstructs the exact upstream bytes", async (t) => {
  const { get } = await setup(t);
  const old = snapshot(15000);
  const body = (health: number) => snapshot(health).slice(0, BLOCK_SIZE - 1) + "€" + old.slice(BLOCK_SIZE);
  const before = body(15000);
  const after = body(13000);
  globalThis.fetch = async () => new Response(before, { headers: json });
  const full = await get({ "X-HPM-Positions-Validator": "1", [BLOCK_HEADER]: "1" });
  const tags = full.headers.get(BLOCK_HEADER)!;
  globalThis.fetch = async () => new Response(after, { headers: json });
  const delta = await get({
    "X-HPM-Positions-Validator": "1",
    "If-None-Match": full.headers.get("etag")!,
    [BLOCK_HEADER]: tags,
  });
  const changed = new Uint8Array(await delta.arrayBuffer());
  assert.equal(changed.length, BLOCK_SIZE);
  const bytes = restoreBlocks(
    new Uint8Array(await full.arrayBuffer()), tags.split("."),
    delta.headers.get(BLOCK_HEADER)!.split("."), changed,
  );
  assert.deepEqual(bytes, new TextEncoder().encode(after));
});

test("a stalled upstream body times out before any validator or changed blocks are sent", async (t) => {
  const { get, conditional } = await setup(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const reading = Promise.withResolvers<void>();
  globalThis.fetch = async (_, init) => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(snapshot(13000)));
      init?.signal?.addEventListener("abort", () => controller.error(new Error("timeout")));
      reading.resolve();
    },
  }), { headers: json });
  const pending = get(conditional);
  await reading.promise;
  t.mock.timers.tick(10_000);
  const response = await pending;
  assert.equal(response.status, 503);
  assert.equal(response.headers.has("etag"), false);
  assert.equal(response.headers.has(BLOCK_HEADER), false);
});

test("a superseded read cannot replace the newer block base", async (t) => {
  const { get, full, conditional } = await setup(t);
  globalThis.fetch = async () => full;
  const first = await fetchPortfolioPositions();
  assert.ok(first.ok);
  const slow = Promise.withResolvers<Response>();
  globalThis.fetch = () => slow.promise;
  const pending = fetchPortfolioPositions();
  globalThis.fetch = async () => new Response(snapshot(13000), { headers: json });
  const latest = await get(conditional);
  globalThis.fetch = async () => latest;
  const current = await fetchPortfolioPositions();
  assert.ok(current.ok);
  globalThis.fetch = async () => new Response(snapshot(14000), { headers: json });
  slow.resolve(await get(conditional));
  assert.ok((await pending).ok);
  globalThis.fetch = async (input, init) => input === path
    ? get(new Headers(init?.headers))
    : new Response(snapshot(13000), { headers: json });
  assert.equal(await fetchPortfolioPositions(), current);
});
