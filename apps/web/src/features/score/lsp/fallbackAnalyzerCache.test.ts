import assert from "node:assert/strict";
import test from "node:test";
import type { ProtocolModuleEntry } from "@/lib/api/types";
import { analyzeFallback, completeFallback, definitionFallback, hoverFallback } from "./fallbackAnalyzer";
import { spanFromUtf16 } from "./utf16";

const TEST_CATALOG: readonly ProtocolModuleEntry[] = [
  {
    id: "weth",
    kind: "protocol",
    path: "protocols/weth/protocol.hcl",
    version: "1.0.0",
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    dependsOn: [],
    protocols: ["weth"],
  },
  {
    id: "aave_v3",
    kind: "protocol",
    path: "protocols/aave_v3/protocol.hcl",
    version: "1.2.0",
    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    dependsOn: [],
    protocols: ["aave_v3"],
  },
];

const BASE_DOC = `workspace "cache_parity" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}

asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}

use "wrap_step" {
  template = "weth.wrap_base"
  params = {
    
  }
}
`;

test("completeFallback covers all 6 completion branches and definitionFallback covers asset, template, and non-dot cursors", () => {
  // 1. Namespace member completion (`asset.`)
  const memberSource = `${BASE_DOC}\nposition "p1" {\n  receipt_asset = asset.w`;
  const memberRes = completeFallback(
    { source: memberSource, cursor_utf16: memberSource.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    memberRes.items.map((i) => i.label),
    ["weth_base"],
  );
  assert.equal(memberRes.replace_from_utf16, memberSource.length - 1);

  // 2a. Quoted `template = "..."` boosts imported module templates
  const tplSource = `${BASE_DOC}\nuse "u2" {\n  template = "weth.`;
  const tplRes = completeFallback(
    { source: tplSource, cursor_utf16: tplSource.length },
    TEST_CATALOG,
  );
  assert.ok(tplRes.items.some((i) => i.label === "weth.wrap_base" && i.boost === 30));

  // 2b. Quoted `source = "..."` short-circuits directly to catalogModules
  const srcSource = `${BASE_DOC}\nmodule "aave" {\n  source = "protocols/aave`;
  const srcRes = completeFallback(
    { source: srcSource, cursor_utf16: srcSource.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    srcRes.items.map((i) => i.label),
    ["protocols/aave_v3/protocol.hcl"],
  );

  // 2c. Quoted enum attribute (`chain = "..."`)
  const enumSource = `${BASE_DOC}\nasset "arb_tok" {\n  chain = "ar`;
  const enumRes = completeFallback(
    { source: enumSource, cursor_utf16: enumSource.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    enumRes.items.map((i) => i.label),
    ["arbitrum"],
  );

  // 3. Inside `params = { ... }` of a `use` block (multi-line block body)
  const paramsPos = BASE_DOC.indexOf("params = {\n    ") + "params = {\n    ".length;
  const paramsRes = completeFallback({ source: BASE_DOC, cursor_utf16: paramsPos }, TEST_CATALOG);
  assert.ok(paramsRes.items.some((i) => i.label === "amount" && i.kind === "param"));

  // 4a. Value position after `=` returns namespaces + builtins (cold RHS short-circuit)
  const rhsSource = `${BASE_DOC}\nlocals {\n  x = a`;
  const rhsRes = completeFallback(
    { source: rhsSource, cursor_utf16: rhsSource.length },
    TEST_CATALOG,
  );
  assert.ok(rhsRes.items.some((i) => i.label === "asset" && i.insert_text === "asset."));
  assert.ok(rhsRes.items.some((i) => i.label === "action" && i.insert_text === "action."));

  // 4b. Completed quoted literal / closing delimiter after `=` returns empty list
  const closedRhs = `${BASE_DOC}\nasset "a" {\n  chain = "base"`;
  assert.deepEqual(
    completeFallback({ source: closedRhs, cursor_utf16: closedRhs.length }, TEST_CATALOG).items,
    [],
  );

  // 5. Inside block body -> remaining allowed attributes only
  const bodySource = `${BASE_DOC}\nasset "x" {\n  chain = "base"\n  dec`;
  const bodyRes = completeFallback(
    { source: bodySource, cursor_utf16: bodySource.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    bodyRes.items.map((i) => i.label),
    ["decimals"],
  );

  // 6. Top-level -> block snippets
  const topSource = `${BASE_DOC}\npos`;
  const topRes = completeFallback(
    { source: topSource, cursor_utf16: topSource.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    topRes.items.map((i) => i.label),
    ["position"],
  );

  // 7. Definition: declared asset reference
  const assetRefPos = BASE_DOC.indexOf("asset.usdc_base") + 7;
  const assetDef = definitionFallback({ source: BASE_DOC, cursor_utf16: assetRefPos });
  assert.equal(assetDef.definition?.symbol_name, "asset.usdc_base");
  assert.equal(assetDef.definition?.symbol_kind, "asset");
  assert.equal(assetDef.definition?.target_span?.line, 13);

  // 8. Definition: template prefix inside quoted string jumps to `module "weth"`
  const tplDefPos = BASE_DOC.indexOf("weth.wrap_base") + 6;
  const tplDef = definitionFallback({ source: BASE_DOC, cursor_utf16: tplDefPos });
  assert.equal(tplDef.definition?.symbol_kind, "template");
  assert.equal(tplDef.definition?.external_module_path, "protocols/weth/protocol.hcl");
  assert.equal(tplDef.definition?.target_span?.line, 7);

  // 9. Definition: non-dot cursor short-circuits to null
  const nonDotPos = BASE_DOC.indexOf("decimals = 6") + 2;
  assert.equal(definitionFallback({ source: BASE_DOC, cursor_utf16: nonDotPos }).definition, null);
});

test("exact-string document cache invalidates immediately on any edit and preserves first-declaration semantics", () => {
  // Populate cache with BASE_DOC
  const initialRefPos = BASE_DOC.indexOf("asset.usdc_base") + 7;
  assert.equal(
    definitionFallback({ source: BASE_DOC, cursor_utf16: initialRefPos }).definition?.target_span
      ?.line,
    13,
  );

  // Single edit renaming `usdc_base` -> `usdc_renamed` must NEVER return stale cached result
  const mutated = BASE_DOC.replace('asset "usdc_base"', 'asset "usdc_renamed"');
  const mutatedRefPos = mutated.indexOf("asset.usdc_base") + 7;
  assert.equal(definitionFallback({ source: mutated, cursor_utf16: mutatedRefPos }).definition, null);

  // Adding a new asset must immediately appear in `asset.` completion
  const withNewAsset = `${BASE_DOC}\nasset "dai_base" {\n  chain = "base"\n  decimals = 18\n}\nposition "p" {\n  receipt_asset = asset.d`;
  const compNew = completeFallback(
    { source: withNewAsset, cursor_utf16: withNewAsset.length },
    TEST_CATALOG,
  );
  assert.deepEqual(
    compNew.items.map((i) => i.label),
    ["dai_base"],
  );

  // Duplicate block names must resolve to the FIRST declaration (exact `blocks.find` parity)
  const dupDoc = `asset "dup" {\n  chain = "base"\n  decimals = 6\n}\nasset "dup" {\n  chain = "mainnet"\n  decimals = 18\n}\nposition "p" {\n  receipt_asset = asset.dup\n}`;
  const dupDef = definitionFallback({
    source: dupDoc,
    cursor_utf16: dupDoc.indexOf("asset.dup") + 7,
  });
  assert.equal(dupDef.definition?.target_span?.line, 1);

  // Comments & strings with `=` match RHS completion behavior identically
  const commentRhs = `# note: a = m`;
  const commentRes = completeFallback(
    { source: commentRhs, cursor_utf16: commentRhs.length },
    TEST_CATALOG,
  );
  assert.ok(commentRes.items.some((i) => i.label === "module"));
});

test("hoverFallback follows the first declaration across equal-length edits and undo", () => {
  const source = `asset "dup" { decimals = 6 }
asset "dup" { decimals = 18 }
position "p" { receipt_asset = asset.dup }`;
  const cursor_utf16 = source.indexOf("asset.dup") + 7;
  const hover = (text: string) => hoverFallback({ source: text, cursor_utf16 }).hover;
  const first = hover(source);
  assert.deepEqual(first?.facts, [{ key: "decimals", value: "6" }]);
  assert.deepEqual(hover(source), first);

  const renamed = source.replace('"dup"', '"usd"');
  assert.deepEqual(hover(renamed)?.facts, [{ key: "decimals", value: "18" }]);
  assert.equal(hover(renamed.replace('"dup"', '"eth"')), null);
  assert.deepEqual(hover(source), first);
});

test("hoverFallback spans cover the hovered reference after Unicode and CRLF", () => {
  const source = '# 🧊…\r\nvariable "fee" {}\r\nlocals { x = var.fee + var.fee }';
  for (const start of [source.indexOf("var.fee"), source.lastIndexOf("var.fee")]) {
    const { hover } = hoverFallback({ source, cursor_utf16: start + 5 });
    assert.equal(hover?.kind, "variable");
    assert.equal(hover?.title, "var.fee");
    assert.deepEqual(hover?.span, spanFromUtf16(source, start, start + "var.fee".length));
  }
});

test("hoverFallback retains empty labels and numeric block header context", () => {
  const source = `asset "" { decimals = 6 }
use "1500000" { template = "usdc.supply" }
position "p" { receipt_asset = asset. }`;
  const at = (text: string) => hoverFallback({ source, cursor_utf16: source.indexOf(text) }).hover;
  assert.deepEqual(at("asset.")?.facts, [{ key: "decimals", value: "6" }]);
  assert.equal(at("1500000")?.title, "1.5 (6 dec)");
});

test("hoverFallback resolves quoted names before tokens and skips plain attributes and decimals", () => {
  const at = (text: string) =>
    hoverFallback({ source: BASE_DOC, cursor_utf16: BASE_DOC.indexOf(text) }, TEST_CATALOG).hover;
  assert.equal(at("weth.wrap_base")?.kind, "template");
  assert.equal(at("protocols/weth")?.kind, "module");
  assert.equal(at("base_currency"), null);
  assert.equal(at("1.0.0"), null);
});

test("late parameter completion keeps document offsets and checks the entire earlier text", () => {
  const prefix = `# ${"x".repeat(13_000)} 🧊\r\nasset "token" {}\n# ${"y".repeat(4200)}\n`;
  const draft = prefix + 'use "add" {\n  template = "weth.wrap_base"\n  params = {\n    a';
  analyzeFallback({ source: draft, version: 1 });
  const edited = draft + "m";
  const complete = (source: string) => completeFallback({ source, cursor_utf16: source.length });
  const result = complete(edited);
  assert.equal(result.replace_from_utf16, edited.length - 2);
  assert.deepEqual(result.items.map((item) => item.label), ["amount"]);
  const changed = edited.replace("asset", "/*set");
  assert.deepEqual(complete(changed).items, []);
  assert.deepEqual(complete(edited), result);
});

test("late block completion still reads subsequent attributes across comments", () => {
  const prefix = `# ${"x".repeat(13_000)}\nasset "token" {}\n/* ${"}".repeat(4200)} */\n`;
  const draft = prefix + 'asset "second" {\n  de';
  analyzeFallback({ source: draft, version: 1 });
  const source = draft + "c\n  decimals = 18\n}";
  const result = completeFallback({ source, cursor_utf16: draft.length + 1 });
  assert.deepEqual(result.items, []);
});

test("global suggestions after local completion still see earlier declarations", () => {
  const prefix = `# ${"x".repeat(13_000)}\nasset "token" {}\n# ${"x".repeat(4200)}\n`;
  const draft = prefix + 'asset "next" {\n  de';
  analyzeFallback({ source: draft, version: 1 });
  const source = draft + "c\n}\nlocals { x = asset.to }";
  const attribute = completeFallback({ source, cursor_utf16: draft.length + 1 });
  assert.deepEqual(attribute.items.map((item) => item.label), ["decimals"]);
  analyzeFallback({ source, version: 2 });
  const member = completeFallback({ source, cursor_utf16: source.indexOf("asset.to") + 8 });
  assert.deepEqual(member.items.map((item) => item.label), ["token"]);
});
