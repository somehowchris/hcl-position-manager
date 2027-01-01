import assert from "node:assert/strict";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { NextRequest } from "next/server";
import { POST } from "../../app/api/hpm/[...path]/route";
import { GET as config } from "../../app/api/runtime-config/route";
import { planHclSource } from "./client";
import { mintSignedSessionCookie } from "./session";

const origin = "http://127.0.0.1:3000";
const url = "/api/hpm/v1/plan";
const context = { params: Promise.resolve({ path: ["v1", "plan"] }) };
const mediaType = "application/vnd.hpm.plan+gzip";

test("Plan negotiates one exact upload and preserves upstream errors without a second POST", async () => {
  const previous = globalThis.fetch;
  const saved = process.env;
  const secret = "local-plan-test";
  process.env = { ...saved, HPM_SESSION_TOKEN: secret, HPM_SESSION_COOKIE_SECRET: secret, HPM_DEMO: "0" };
  try {
    const cookie = await mintSignedSessionCookie(secret);
    const source = '# Grüezi "🌲"\n'.repeat(5000);
    const plain = JSON.stringify({ path: "strategy.hcl", source });
    for (const support of ["gzip", "old", "drop", "small"]) {
      const calls: string[] = [];
      let decoded: string | undefined;
      let session: string | null = null;
      let type: string | null = null;
      let content: string | null = null;
      globalThis.fetch = async (input, init) => {
        const headers = new Headers(init?.headers);
        if (input === "/api/runtime-config") {
          calls.push(init?.method ?? "");
          if (support === "drop") throw new Error("dropped probe");
          return support === "old" ? new Response(null) : config();
        }
        if (input === url) {
          calls.push(init?.method ?? "");
          type = headers.get("content-type");
          headers.set("cookie", "hpm_sid=" + cookie.cookieValue);
          return POST(new NextRequest(origin + url, { method: "POST", headers, body: init?.body }), context);
        }
        calls.push("upstream");
        session = headers.get("x-hpm-session");
        content = headers.get("content-type");
        decoded = await new Response(init?.body).text();
        return Response.json({ code: "BAD_PLAN", detail: "Needs a workspace" }, { status: 422 });
      };
      const small = support === "small";
      const result = await planHclSource(small ? "x" : source);
      assert.deepEqual(calls, small ? ["POST", "upstream"] : ["HEAD", "POST", "upstream"]);
      assert.equal(type, support === "gzip" ? mediaType : "application/json");
      assert.equal(session, secret + ":" + cookie.sid);
      assert.equal(content, "application/json");
      assert.equal(decoded, small ? '{"path":"strategy.hcl","source":"x"}' : plain);
      assert.ok(!result.ok);
      assert.equal(result.status, 422);
      assert.equal(result.detail, "Needs a workspace");
    }

    const controller = new AbortController();
    let posts = 0;
    globalThis.fetch = async (_, init) => {
      if (init?.method === "POST") posts++;
      controller.abort();
      return config();
    };
    assert.equal((await planHclSource(source, controller.signal)).ok, false);
    assert.equal(posts, 0);
  } finally {
    process.env = saved;
    globalThis.fetch = previous;
  }
});

test("Plan limits wire and decoded bytes and rejects malformed or unauthorized compressed bodies", async () => {
  const previous = globalThis.fetch;
  const saved = process.env;
  const secret = "local-plan-test";
  process.env = { ...saved, HPM_SESSION_TOKEN: secret, HPM_SESSION_COOKIE_SECRET: secret, HPM_DEMO: "0" };
  try {
    const cookie = await mintSignedSessionCookie(secret);
    const headers = { cookie: "hpm_sid=" + cookie.cookieValue, "content-type": mediaType };
    const send = (body: BodyInit, extra = {}, path = "plan") =>
      POST(new NextRequest(origin + "/api/hpm/v1/" + path, {
        method: "POST", headers: { ...headers, ...extra }, body,
      }), { params: Promise.resolve({ path: ["v1", path] }) });
    const max = 2 * 1024 * 1024;
    const exact = gzipSync(" ".repeat(max - 2) + "{}");
    const forwarded: number[] = [];
    globalThis.fetch = async (_, init) => {
      forwarded.push((await new Response(init?.body).arrayBuffer()).byteLength);
      return Response.json({});
    };
    assert.equal((await send(exact, { cookie: "" })).status, 401);
    assert.equal((await send(exact, { origin: "https://foreign.invalid" })).status, 403);
    assert.equal((await send(exact, { "x-hpm-session": "other" })).status, 400);
    assert.equal((await send(exact, {}, "simulate")).status, 400);
    assert.equal((await send(exact, { "content-encoding": "gzip" })).status, 400);
    assert.equal((await send(exact, { "content-length": String(max + 1) })).status, 413);
    assert.equal((await send(new Uint8Array(max + 1))).status, 413);
    assert.equal((await send(gzipSync(" ".repeat(max + 1)))).status, 413);
    assert.equal((await send(exact.subarray(0, -1))).status, 400);
    assert.equal((await send("invalid")).status, 400);
    assert.equal((await send(exact)).status, 200);
    assert.deepEqual(forwarded, [max]);
  } finally {
    process.env = saved;
    globalThis.fetch = previous;
  }
});
