import assert from "node:assert/strict";
import test from "node:test";
import { NextRequest } from "next/server";
import { POST } from "../../app/api/hpm/[...path]/route";
import { planHclSource } from "./client";
import { mintSignedSessionCookie } from "./session";
import { SCORE_PLAN_ACCEPT, SCORE_PLAN_TYPE, scorePlanSummary } from "./scorePlan";

const id = `0x${"f".repeat(64)}`;
const plan = {
  schema_version: "1.0.0",
  plan_id: id,
  wave_count: 2,
  dag: { nodes: [{ label: "a".repeat(16384) }], atomic_bundles: [{}, {}, {}] },
};
const full = JSON.stringify(plan);

test("Score sees the same plan from the proxy summary and the ordinary JSON response", async () => {
  const previous = globalThis.fetch;
  const saved = process.env;
  const token = "local-cookie-test";
  process.env = { ...saved, HPM_SESSION_TOKEN: token, HPM_SESSION_COOKIE_SECRET: token, HPM_DEMO: "0" };
  try {
    const cookie = `hpm_sid=${(await mintSignedSessionCookie(token)).cookieValue}`;
    const url = "http://127.0.0.1:3000/api/hpm/v1/plan";
    const post = (headers: Record<string, string>, suffix = "") => POST(
      new NextRequest(url + suffix, { method: "POST", headers: { cookie, ...headers }, body: "{}" }),
      { params: Promise.resolve({ path: ["v1", "plan"] }) },
    );
    const accept = SCORE_PLAN_ACCEPT;
    const json = { "Content-Type": "application/json" };
    globalThis.fetch = async (_input, init) => {
      assert.equal(new Headers(init?.headers).get("accept"), "application/json");
      return new Response(full, { headers: json });
    };
    const summary = await post({ accept });
    assert.equal(summary.headers.get("content-type"), SCORE_PLAN_TYPE);
    assert.equal(summary.headers.get("content-encoding"), null);
    assert.equal(summary.headers.get("vary"), "Accept");
    assert.equal(summary.headers.get("cache-control"), "no-store, no-transform");
    assert.equal(summary.headers.get("x-hpm-source"), "live");
    assert.deepEqual(await summary.clone().json(), { plan_id: id, wave_count: 2, atomic_bundle_count: 3 });
    const ordinary = await post({});
    assert.equal(await ordinary.clone().text(), full);
    assert.equal(await (await post({ accept: "application/json" })).text(), full);
    assert.equal(await (await post({ accept: SCORE_PLAN_TYPE })).text(), full);
    assert.equal(await (await post({ accept, "X-HPM-Session": "caller" })).text(), full);
    assert.equal(await (await post({ accept }, "?format=json")).text(), full);
    assert.equal(await (await post({ accept, "Cache-Control": "no-transform" })).text(), full);
    process.env.HPM_DEMO = "1";
    assert.equal(await (await post({ accept })).text(), full);
    process.env.HPM_DEMO = "0";
    for (const init of [
      { status: 422, headers: json },
      { status: 206, headers: json },
      { headers: { "Content-Type": "application/problem+json" } },
      { headers: { ...json, "Cache-Control": "private, No-Transform" } },
      { headers: { ...json, "X-HPM-Source": "demo" } },
      { headers: { ...json, "X-HPM-Source": "" } },
    ]) {
      globalThis.fetch = async () => new Response(full, init);
      const passthrough = await post({ accept });
      assert.equal(passthrough.status, init.status ?? 200);
      assert.equal(await passthrough.text(), full);
    }
    globalThis.fetch = async () => new Response(new TextEncoder().encode(full));
    assert.equal(await (await post({ accept })).text(), full);
    globalThis.fetch = async () =>
      Object.defineProperty(new Response(full, { headers: json }), "redirected", { value: true });
    assert.equal(await (await post({ accept })).text(), full);
    const truncated = full.slice(0, -1);
    globalThis.fetch = async () => new Response(truncated, { headers: json });
    assert.equal(await (await post({ accept })).text(), truncated);
    const problem = { code: "HPM-E0001", title: "Invalid HCL", detail: "Missing source" };
    globalThis.fetch = async () => Response.json(problem, {
      status: 422,
      headers: { "Content-Type": "application/problem+json", "X-Request-Id": "example" },
    });
    const failed = await post({ accept });
    assert.equal(failed.status, 422);
    assert.equal(failed.headers.get("content-type"), "application/problem+json");
    assert.equal(failed.headers.get("x-request-id"), "example");
    assert.deepEqual(await failed.clone().json(), problem);
    globalThis.fetch = async () => failed;
    assert.deepEqual(await planHclSource("test"), { ok: false, offline: false, status: 422, ...problem });
    for (const response of [ordinary, summary]) {
      globalThis.fetch = async (_input, init) => {
        assert.equal(new Headers(init?.headers).get("accept"), accept);
        return response;
      };
      const result = await planHclSource("test");
      assert.ok(result.ok);
      assert.equal(result.source, "live");
      assert.equal(result.data.planId, id);
      assert.equal(result.data.waves, 2);
      assert.equal(result.data.bundles, 3);
    }
  } finally {
    globalThis.fetch = previous;
    process.env = saved;
  }
});

test("Score rejects malformed replies and only uses a supplied count for a live summary", async () => {
  const previous = globalThis.fetch;
  const summary = { plan_id: id, wave_count: 2, atomic_bundle_count: 3 };
  const headers = { "Content-Type": `${SCORE_PLAN_TYPE}; charset=utf-8`, "X-HPM-Source": "live" };
  try {
    globalThis.fetch = async () => Response.json(summary, { headers });
    const result = await planHclSource("test");
    assert.ok(result.ok);
    assert.equal(result.data.bundles, 3);
    for (const body of [
      null, {}, { ...summary, plan_id: 42 }, { ...summary, plan_id: "invalid" },
      { ...summary, wave_count: null }, { ...summary, wave_count: -1 },
      { ...summary, wave_count: 65536 }, { ...summary, wave_count: 0.5 },
      { ...summary, source: "demo" },
      ...[undefined, null, "3", -1, 0.5, 2 ** 53].map(atomic_bundle_count => ({ ...summary, atomic_bundle_count })),
    ]) {
      globalThis.fetch = async () => Response.json(body, { headers });
      const invalid = await planHclSource("test");
      assert.ok(!invalid.ok);
      assert.equal(invalid.status, 502);
    }
    for (const reply of [
      Response.json(summary),
      Response.json(summary, { headers, status: 206 }),
      Response.json(summary, { headers: { "Content-Type": SCORE_PLAN_TYPE } }),
      Response.json(summary, { headers: { ...headers, "X-HPM-Source": "offline" } }),
      Response.json({ ...plan, dag: { atomic_bundles: { length: 3 } } }),
      new Response("{", { headers }),
    ]) {
      globalThis.fetch = async () => reply;
      const invalid = await planHclSource("test");
      assert.ok(!invalid.ok);
      assert.equal(invalid.status, 502);
    }
    globalThis.fetch = async () => Response.json({ ...plan, source: "demo", atomic_bundle_count: 99 });
    const ordinary = await planHclSource("test");
    assert.ok(ordinary.ok);
    assert.equal(ordinary.source, "demo");
    assert.equal(ordinary.data.bundles, 3);
  } finally {
    globalThis.fetch = previous;
  }
});

test("unrecognized plans and out-of-budget bodies pass through", () => {
  for (const patch of [
    { schema_version: "2.0.0" }, { plan_id: "invalid" }, { source: "demo" },
    { wave_count: -1 }, { wave_count: 0.5 }, { wave_count: 65536 },
    { dag: { ...plan.dag, atomic_bundles: null } },
  ]) {
    assert.equal(scorePlanSummary(new TextEncoder().encode(JSON.stringify({ ...plan, ...patch })).buffer), null);
  }
  assert.equal(scorePlanSummary(new TextEncoder().encode(full.slice(0, -1)).buffer), null);
  const invalidUtf8 = new TextEncoder().encode(full);
  invalidUtf8[full.indexOf("aaaa")] = 0xff;
  assert.equal(scorePlanSummary(invalidUtf8.buffer), null);
  for (const length of [10, 8 * 1024 * 1024]) {
    const dag = { ...plan.dag, nodes: ["a".repeat(length)] };
    assert.equal(scorePlanSummary(new TextEncoder().encode(JSON.stringify({ ...plan, dag })).buffer), null);
  }
});
