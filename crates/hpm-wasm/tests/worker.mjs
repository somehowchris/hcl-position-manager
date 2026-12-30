// Run with node --test crates/hpm-wasm/tests/worker.mjs after scripts/build-wasm.sh.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { gunzipSync } from "node:zlib";

test("Score worker only skips JSON for the exact analyzed source and live WASM version", async (t) => {
  let catalog;
  t.mock.method(globalThis, "fetch", async (url) => {
    if (url.pathname.endsWith("/hpm-catalog.gz.bin")) catalog = url;
    return new Response(await readFile(url));
  });
  let reply;
  globalThis.self = { postMessage: (message) => { reply = message; } };
  t.after(() => { delete globalThis.self; });
  await import("../../../apps/web/public/wasm/hcl-worker.js");

  async function send(type, payload) {
    reply = undefined;
    await self.onmessage({ data: structuredClone({ id: 1, type, payload }) });
    return reply;
  }

  assert.equal((await send("init")).ok, true);
  // Import the same module instance, including any version query on the worker's assets.
  const wrapper = new URL("./hpm_wasm.js", catalog);
  wrapper.search = catalog.search;
  const wasm = await import(wrapper.href);
  const source = '# Zürich 🦀\r\nasset "usdc" {\n decimals = 6\n}\n' +
    'position "p" {\n receipt_asset = asset.usdc\n}\n';
  const edit = source.replaceAll("usdc", "usdt");
  const cursor_utf16 = source.lastIndexOf("usdc") + 1;
  const stringify = t.mock.method(JSON, "stringify");
  async function check(text, hit) {
    const request = { source: text, cursor_utf16 };
    const expected = JSON.parse(wasm.definition(JSON.stringify(request)));
    if (text.isWellFormed()) assert.ok(expected.definition);
    const before = stringify.mock.callCount();
    const result = await send("definition", request);
    assert.equal(stringify.mock.callCount() - before, hit ? 0 : 1);
    assert.equal(result.ok, true);
    assert.deepEqual(result.data, expected);
  }

  assert.equal((await send("analyze", { source })).ok, true);
  await check(source, true);
  await check(edit, false);
  await check(source, true);
  // A failed bindings serialization must never attach the pending edit to the last version.
  assert.equal((await send("analyze", { source: edit, input_bindings: { x: 1n } })).ok, false);
  await check(edit, false);
  await check(source, false);
  await send("analyze", { source: edit });
  await check(edit, true);

  // Reinitializing WASM behind the worker invalidates its token.
  assert.equal(JSON.parse(wasm.init_catalog_bytes(gunzipSync(await readFile(catalog)))).ok, true);
  await check(edit, false);

  const unpaired = source + "\ud800";
  await send("analyze", { source: unpaired });
  await check(unpaired, false);
});
