import assert from "node:assert/strict";
import test from "node:test";
import { NextRequest } from "next/server";
import { GET } from "../../app/api/hpm/[...path]/route";
import { fetchPortfolioPositions } from "./client";
import { mintSignedSessionCookie } from "./session";

test("a sparse live refresh reuses only authenticated bytes of this browser's result", async (t) => {
  const secret = "test-positions-blocks";
  const env = { ...process.env };
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  t.after(() => {
    process.env = env;
    if (oldWindow) Object.defineProperty(globalThis, "window", oldWindow);
    else Reflect.deleteProperty(globalThis, "window");
  });
  process.env.HPM_SESSION_TOKEN = secret;
  process.env.HPM_SESSION_COOKIE_SECRET = secret;
  process.env.HPM_DEMO = "0";
  Object.defineProperty(globalThis, "window", { configurable: true, value: {} });

  let { cookieValue } = await mintSignedSessionCookie(secret);
  let owner = "before";
  let label = "📄".repeat(50_000);
  let mode = "ordinary";
  const sizes: number[] = [];
  const replies: number[] = [];
  let upstreamReads = 0;
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit): Promise<Response> => {
    if (url !== "/api/hpm/v1/positions") {
      upstreamReads++;
      return Response.json({ owner, positions: [{ label }] }, {
        headers: mode === "plain" ? { "Cache-Control": "no-transform" } : {},
      });
    }
    const headers = new Headers(init.headers);
    headers.set("Cookie", "hpm_sid=" + cookieValue);
    if (mode === "legacy") headers.delete("X-HPM-Positions-Blocks");
    const req = new NextRequest("http://localhost" + url, { headers });
    const res = await GET(req, { params: Promise.resolve({ path: ["v1", "positions"] }) });
    replies.push(res.status);
    const bytes = await res.arrayBuffer();
    sizes.push(bytes.byteLength);
    if (res.status === 304) return new Response(null, res);
    if (mode === "truncated") return new Response(bytes.slice(0, -1), res);
    if (mode === "mismatch") {
      const tokens = res.headers.get("X-HPM-Positions-Blocks")!.split(".");
      tokens[2] = "x".repeat(43);
      res.headers.set("X-HPM-Positions-Blocks", tokens.join("."));
    }
    return new Response(bytes, res);
  });

  const first = await fetchPortfolioPositions();
  assert.ok(first.ok);
  owner = "second";
  const next = await fetchPortfolioPositions();
  assert.ok(next.ok);
  assert.equal(next.data.owner, owner);
  assert.equal(next.data.strataTree[0]?.label, label);
  assert.ok(sizes[0]! > 200_000);
  assert.ok(sizes[1]! < 17_000);
  assert.equal(await fetchPortfolioPositions(), next);
  assert.equal(replies[2], 304);
  // Crossing a block boundary in either direction should reuse the prefix.
  for (const length of [45_000, 50_000]) {
    label = "📄".repeat(length);
    const resized = await fetchPortfolioPositions();
    assert.ok(resized.ok);
    assert.equal(resized.data.strataTree[0]?.label, label);
    assert.ok(sizes.at(-1)! < 40_000);
  }
  owner = "third!";
  for (mode of ["truncated", "mismatch"]) {
    assert.equal((await fetchPortfolioPositions()).ok, false);
  }
  mode = "ordinary";
  ({ cookieValue } = await mintSignedSessionCookie(secret));
  const other = await fetchPortfolioPositions();
  assert.ok(other.ok);
  assert.equal(other.data.owner, owner);
  assert.equal(sizes.at(-1), sizes[0]);
  owner = "fourth";
  for (mode of ["legacy", "plain"]) {
    assert.ok((await fetchPortfolioPositions()).ok);
    assert.equal(sizes.at(-1), sizes[0]);
  }
  assert.equal(upstreamReads, 10);
});
