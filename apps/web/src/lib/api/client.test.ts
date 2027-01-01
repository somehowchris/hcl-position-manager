import assert from "node:assert/strict";
import test from "node:test";
import { fetchPortfolioPositions } from "./client";

test("a gateway page cancels the unread tail and keeps the HTTP status", async (t) => {
  const encoder = new TextEncoder();
  let pulls = 0;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls += 1;
      if (pulls === 1) controller.enqueue(encoder.encode("\r\n  "));
      else if (pulls === 2) controller.enqueue(encoder.encode("<!doctype html>"));
      else controller.close();
    },
    cancel() {
      cancelled = true;
    },
  }, { highWaterMark: 0 });
  t.mock.method(globalThis, "fetch", async () =>
    new Response(body, { status: 502, headers: { "Content-Type": "text/html" } }),
  );
  assert.deepEqual(await fetchPortfolioPositions(), {
    ok: false, offline: false, status: 502, code: "HTTP-502",
    title: "Request failed (502)", detail: "Server returned HTTP 502.",
  });
  assert.equal(pulls, 2);
  assert.equal(cancelled, true);
});

test("a mislabeled problem still requires complete JSON, including split UTF-8", async (t) => {
  const problem = { code: "HPM-API-OFFLINE", title: "Wartung", detail: "Später 📄" };
  const data = new TextEncoder().encode("\uFEFF \t\r\n" + JSON.stringify(problem));
  let truncated = false;
  t.mock.method(globalThis, "fetch", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const byte of truncated ? data.subarray(0, -1) : data) {
          controller.enqueue(Uint8Array.of(byte));
        }
        controller.close();
      },
    });
    return new Response(body, { status: 502, headers: { "Content-Type": "text/html" } });
  });
  assert.deepEqual(await fetchPortfolioPositions(), {
    ok: false, offline: true, status: 502, ...problem,
  });
  truncated = true;
  assert.deepEqual(await fetchPortfolioPositions(), {
    ok: false, offline: false, status: 502, code: "HTTP-502",
    title: "Request failed (502)", detail: "Server returned HTTP 502.",
  });
});
