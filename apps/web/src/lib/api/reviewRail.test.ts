import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test, { type TestContext } from "node:test";
import { NextRequest } from "next/server";
import { GET } from "../../app/api/hpm/[...path]/route";
import { normalizeLatestReviewResponse } from "./adapters";
import { fetchLatestReview } from "./client";
import { RAIL_HEADER, RAIL_REUSED_TYPE } from "./reviewRail";
import { mintSignedSessionCookie } from "./session";

const { frozen_unix_secs: now, tier_1_clean: simulation } = JSON.parse(
  readFileSync("../../fixtures/ui/01-review-desk-dual-valuation.json", "utf8"),
);
const latest = {
  schema_version: "1.0.0",
  status: "ready",
  passed: true,
  signable: true,
  server_unix_secs: now,
  plan: {
    plan_id: simulation.plan_id,
    dag: { nodes: [{ kind: "assert", label: "label", abi_call: "a".repeat(65536) }] },
  },
  simulation,
};
const full = JSON.stringify(latest);
const json = { "Content-Type": "application/json" };

async function setup(t: TestContext) {
  const previous = globalThis.fetch;
  const saved = process.env;
  const browser = globalThis as { window?: unknown };
  const oldWindow = browser.window;
  t.after(() => {
    globalThis.fetch = previous;
    process.env = saved;
    if (oldWindow === undefined) delete browser.window;
    else browser.window = oldWindow;
  });
  const token = "local-cookie-test";
  process.env = {
    ...saved,
    HPM_SESSION_TOKEN: token,
    HPM_SESSION_COOKIE_SECRET: token,
    HPM_API_INTERNAL_URL: "http://127.0.0.1:8787",
    HPM_DEMO: "0",
  };
  browser.window = {};
  const cookie = async () => "hpm_sid=" + (await mintSignedSessionCookie(token)).cookieValue;
  const firstCookie = await cookie();
  const url = "http://127.0.0.1:3000/api/hpm/v1/review/latest";
  const get = (tag?: string, extra: Record<string, string> = {}, suffix = "") => GET(
    new NextRequest(url + suffix, {
      headers: { cookie: firstCookie, ...(tag ? { [RAIL_HEADER]: tag } : {}), ...extra },
    }),
    { params: Promise.resolve({ path: ["v1", "review", "latest"] }) },
  );
  globalThis.fetch = async () => new Response(full, { headers: json });
  const first = await get("1");
  const tag = first.headers.get(RAIL_HEADER);
  assert.ok(tag);
  assert.equal(await first.clone().text(), full);
  return { get, cookie, first, tag };
}

test("Review always reads the current clock, verdict and evidence even on a graph hit", async (t) => {
  const { get, first, tag } = await setup(t);
  globalThis.fetch = async () => first;
  const initial = await fetchLatestReview();
  assert.ok(initial.ok && initial.data.railDag && initial.data.signable);

  for (const change of [
    { server_unix_secs: now + 1 },
    { guard_verified_onchain: false },
    { passed: false, status: "blocked" },
    { server_unix_secs: now + 120, status: "expired", signable: false },
  ]) {
    const updated = { ...latest, ...change };
    globalThis.fetch = async (_input, options) => {
      assert.equal(new Headers(options?.headers).has(RAIL_HEADER), false);
      assert.equal(options?.cache, "no-store");
      return Response.json(updated);
    };
    const next = await get(tag);
    assert.equal(next.headers.get("content-type"), RAIL_REUSED_TYPE);
    assert.equal(next.headers.get("cache-control"), "no-store, no-transform");
    assert.equal(next.headers.get("vary"), RAIL_HEADER);
    assert.deepEqual(await next.clone().json(), { ...updated, plan: { plan_id: simulation.plan_id } });
    globalThis.fetch = async (_request, options) => {
      assert.equal(new Headers(options?.headers).get(RAIL_HEADER), tag);
      return next;
    };
    const fresh = await fetchLatestReview();
    assert.ok(fresh.ok);
    assert.equal(fresh.data.railDag, initial.data.railDag);
    assert.deepEqual(fresh.data, normalizeLatestReviewResponse(updated));
  }
});

test("Review tags are scoped to session, upstream, full plan and simulation", async (t) => {
  const { get, cookie, tag } = await setup(t);
  const otherSession = await get(tag, { cookie: await cookie() });
  assert.notEqual(otherSession.headers.get(RAIL_HEADER), tag);
  assert.equal(await otherSession.text(), full);
  process.env.HPM_API_INTERNAL_URL = "http://127.0.0.1:18787";
  const otherApi = await get(tag);
  assert.notEqual(otherApi.headers.get(RAIL_HEADER), tag);
  assert.equal(await otherApi.text(), full);
  const otherTag = otherApi.headers.get(RAIL_HEADER);
  assert.ok(otherTag);
  for (const changed of [
    full.replace(':"label"', ':"changed"'),
    JSON.stringify({ ...latest, plan: { ...latest.plan, base_currency: "ETH" } }),
    JSON.stringify({ ...latest, simulation: { ...simulation, guard_pin_receipts: [] } }),
    JSON.stringify({ ...latest, simulation: { ...simulation, certificate: null } }),
  ]) {
    globalThis.fetch = async () => new Response(changed, { headers: json });
    const response = await get(otherTag);
    assert.notEqual(response.headers.get(RAIL_HEADER), otherTag);
    assert.equal(await response.text(), changed);
  }
});

test("Server-side reads never offer or consume browser graph validators", async (t) => {
  const { get, first, tag } = await setup(t);
  const hit = await get(tag);
  globalThis.fetch = async () => first.clone();
  const browserResult = await fetchLatestReview();
  assert.ok(browserResult.ok && browserResult.data.railDag);
  delete (globalThis as { window?: unknown }).window;
  globalThis.fetch = async (_request, init) => {
    assert.equal(new Headers(init?.headers).has(RAIL_HEADER), false);
    return first;
  };
  const serverResult = await fetchLatestReview();
  assert.ok(serverResult.ok);
  assert.notEqual(serverResult.data.railDag, browserResult.data.railDag);
  globalThis.fetch = async () => hit;
  assert.equal((await fetchLatestReview()).ok, false);
});

test("Unnegotiated, unsupported and failed reviews pass through unchanged", async (t) => {
  const { get, tag } = await setup(t);
  assert.equal(await (await get()).text(), full);
  assert.equal(await (await get(tag, { "X-HPM-Session": "caller" })).text(), full);
  assert.equal(await (await get(tag, {}, "?format=json")).text(), full);
  assert.equal(await (await get(tag, { "Cache-Control": "no-transform" })).text(), full);
  process.env.HPM_DEMO = "1";
  assert.equal(await (await get(tag)).text(), full);
  process.env.HPM_DEMO = "0";
  for (const upstream of [
    new Response(full, { status: 422, headers: json }),
    new Response(full, { headers: { ...json, "X-HPM-Source": "demo" } }),
    new Response(full, { headers: { ...json, "Cache-Control": "private, no-transform" } }),
    new Response(new TextEncoder().encode(full)),
    Object.defineProperty(new Response(full, { headers: json }), "redirected", { value: true }),
  ]) {
    globalThis.fetch = async () => upstream;
    const response = await get(tag);
    assert.equal(response.status, upstream.status);
    assert.equal(response.headers.has(RAIL_HEADER), false);
    assert.equal(await response.text(), full);
  }
  for (const body of [
    JSON.stringify({ ...latest, source: "demo" }),
    JSON.stringify({ ...latest, schema_version: "2.0.0" }),
    JSON.stringify({ ...latest, plan: null }),
    full.slice(0, -1),
    full.replace(String(now), "9007199254740993"),
    full.replace("a".repeat(65536), "small"),
    full.replace("a".repeat(65536), "a".repeat(4 * 1024 * 1024)),
  ]) {
    globalThis.fetch = async () => new Response(body, { headers: json });
    const response = await get(tag);
    assert.equal(response.headers.has(RAIL_HEADER), false);
    assert.equal(await response.text(), body);
  }
});

test("Concurrent reads use their own graph and late full responses cannot replace a newer tag", async (t) => {
  const { get, first, tag } = await setup(t);
  const hit = await get(tag);
  const changed = full.replace(':"label"', ':"changed"');
  globalThis.fetch = async () => new Response(changed, { headers: json });
  const second = await get(tag);
  const secondTag = second.headers.get(RAIL_HEADER);
  assert.ok(secondTag && secondTag !== tag);
  const secondHit = await get(secondTag);
  globalThis.fetch = async () => first.clone();
  const initial = await fetchLatestReview();
  assert.ok(initial.ok && initial.data.railDag);

  const slowHit = Promise.withResolvers<Response>();
  const slowFull = Promise.withResolvers<Response>();
  globalThis.fetch = () => slowHit.promise;
  const olderHit = fetchLatestReview();
  globalThis.fetch = () => slowFull.promise;
  const olderFull = fetchLatestReview();
  globalThis.fetch = async () => second;
  const newer = await fetchLatestReview();
  assert.ok(newer.ok && newer.data.railDag);
  assert.notDeepEqual(newer.data.railDag, initial.data.railDag);
  slowHit.resolve(hit);
  slowFull.resolve(first);
  const older = await olderHit;
  await olderFull;
  assert.ok(older.ok);
  assert.equal(older.data.railDag, initial.data.railDag);
  globalThis.fetch = async () => secondHit;
  const last = await fetchLatestReview();
  assert.ok(last.ok);
  assert.equal(last.data.railDag, newer.data.railDag);
});

test("Invalid compact responses cannot authorize a review", async (t) => {
  const { get, first, tag } = await setup(t);
  const hit = await get(tag);
  const compact = await hit.json();
  globalThis.fetch = async () => first;
  const initial = await fetchLatestReview();
  assert.ok(initial.ok && initial.data.railDag);
  for (const response of [
    Response.json(compact, { headers: { "Content-Type": RAIL_REUSED_TYPE, "X-HPM-Source": "live" } }),
    Response.json(compact, { headers: { ...Object.fromEntries(hit.headers), [RAIL_HEADER.toLowerCase()]: "bad" } }),
    Response.json({ ...compact, source: "offline" }, { headers: hit.headers }),
    Response.json(latest, { headers: hit.headers }),
    Response.json({ ...compact, simulation: null }, { headers: hit.headers }),
  ]) {
    globalThis.fetch = async () => response;
    assert.equal((await fetchLatestReview()).ok, false);
  }
});
