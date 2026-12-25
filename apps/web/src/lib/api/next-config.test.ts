import assert from "node:assert/strict";
import test from "node:test";
import nextConfig from "../../../next.config";

test("next.config.ts serves unversioned /wasm/:path* with must-revalidate and never immutable", async () => {
  assert.equal(typeof nextConfig.headers, "function", "expected nextConfig.headers() to be defined");
  const rules = await nextConfig.headers!();

  const wasmRule = rules.find((rule) => rule.source === "/wasm/:path*");
  assert.ok(wasmRule, "expected a header rule for /wasm/:path*");
  const wasmCacheControl = wasmRule.headers.find(
    (h) => h.key.toLowerCase() === "cache-control",
  )?.value;
  assert.ok(wasmCacheControl, "expected Cache-Control header on /wasm/:path*");
  assert.ok(
    !wasmCacheControl.toLowerCase().includes("immutable"),
    `unversioned /wasm/:path* must NEVER emit immutable, got: ${wasmCacheControl}`,
  );
  assert.ok(
    wasmCacheControl.includes("max-age=0") && wasmCacheControl.includes("must-revalidate"),
    `expected conditional revalidation on /wasm/:path*, got: ${wasmCacheControl}`,
  );

  const fontsRule = rules.find((rule) => rule.source === "/fonts/:path*");
  assert.ok(fontsRule, "expected a header rule for /fonts/:path*");
  const fontsCacheControl = fontsRule.headers.find(
    (h) => h.key.toLowerCase() === "cache-control",
  )?.value;
  assert.equal(fontsCacheControl, "public, max-age=31536000, immutable");
});
