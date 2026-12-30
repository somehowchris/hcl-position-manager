import assert from "node:assert/strict";
import test from "node:test";
import type { ProtocolModuleEntry } from "@/lib/api/types";
import {
  analyzeFallback,
  completeFallback,
  definitionFallback,
  formatBigIntScaled,
  hoverFallback,
} from "./fallbackAnalyzer";

const SAMPLE_CATALOG: readonly ProtocolModuleEntry[] = [
  {
    id: "weth",
    kind: "protocol",
    path: "protocols/weth/protocol.hcl",
    version: "1.0.0",
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    dependsOn: [],
    protocols: ["weth"],
  },
];

const STARTER_HCL = `workspace "glacier_base_strategy" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  # owner         = "0x…"  # set your EIP-55 operator address before signing
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}

asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}

position "eth_root" {
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

use "weth_pos" {
  template = "weth.position"
  params = {
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }
}

use "wrap_eth" {
  template = "weth.wrap_base"
  params = {
    amount = 1000000000000000000
  }
}`;

test("analyzeFallback validates clean starter HCL with 0 diagnostics and builds AST dependency graph", () => {
  const cursor = STARTER_HCL.indexOf('use "wrap_eth"') + 5;
  const res = analyzeFallback(
    { version: 1, source: STARTER_HCL, cursor_utf16: cursor },
    SAMPLE_CATALOG,
  );
  assert.equal(res.ok, true);
  assert.equal(res.diagnostics.length, 0);
  assert.equal(res.graph.mode, "ast_fallback");
  assert.equal(res.graph.nodes.length, 3);
  assert.ok(res.graph.edges.some((e) => e.kind === "position_parent"));
  assert.equal(res.active_node_id, "ast:use:wrap_eth");
  assert.equal(res.graph.bundles.length, 1);
  assert.equal(res.graph.bundles[0]?.target, "multicall3");
});

test("analyzeFallback emits Levenshtein quick-fix for attribute typos, sha256 pin mismatch, and unclosed braces", () => {
  const broken = STARTER_HCL.replace('chain    = "base"', 'chian    = "base"').replace(
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  );
  const res = analyzeFallback({ version: 2, source: broken }, SAMPLE_CATALOG);
  assert.equal(res.ok, false);

  const typoDiag = res.diagnostics.find((d) => d.code === "E1002");
  assert.ok(typoDiag, "expected E1002 unknown attribute diagnostic");
  assert.equal(typoDiag.quick_fixes[0]?.edits[0]?.replacement, "chain");

  const shaDiag = res.diagnostics.find((d) => d.code === "E2011");
  assert.ok(shaDiag, "expected E2011 sha256 pin mismatch diagnostic");
  assert.equal(
    shaDiag.quick_fixes[0]?.edits[0]?.replacement,
    '"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
  );

  const unclosed = analyzeFallback({ version: 3, source: 'asset "x" {\n  chain = "base"\n' });
  assert.equal(unclosed.ok, false);
  assert.ok(unclosed.diagnostics.some((d) => d.code === "E0001"));
});

test("repeated unresolved references keep their spans, namespace and current declarations", () => {
  for (const asset of ["reserve1", "reserve2", "unrelated"]) {
    const source = [
      `asset "${asset}" {}`,
      'position "reserve3" {}',
      "locals {",
      "  a = [asset.reserve, asset.reserve]",
      "  b = [position.reserve, position.reserve]",
      "  c = asset.reserve",
      "}",
    ].join("\n");
    const { diagnostics } = analyzeFallback({ version: 1, source });
    const expectedAsset = asset === "unrelated" ? undefined : asset;
    assert.deepEqual(
      diagnostics.map((d) => d.quick_fixes[0]?.edits[0]?.replacement),
      [expectedAsset, expectedAsset, "reserve3", "reserve3", expectedAsset],
    );
    assert.deepEqual(
      diagnostics.map((d) => d.span.start_utf16),
      Array.from(source.matchAll(/\.reserve/g), (match) => match.index + 1),
    );
    for (const d of diagnostics) {
      assert.equal(d.code, "E2001");
      if (d.quick_fixes.length) assert.deepEqual(d.quick_fixes[0]?.edits[0]?.span, d.span);
    }
  }
});

test("asset hints match full UTF-16 edit distance and keep declaration order on ties", () => {
  // Independent reference with no trimming, band or row reuse.
  function distance(a: string, b: string): number {
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const next = [i];
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        next.push(Math.min(prev[j]! + 1, next[j - 1]! + 1, prev[j - 1]! + cost));
      }
      prev = next;
    }
    return prev[b.length]!;
  }

  const atLimit = "a".repeat(64);
  const cases: [string, string[]][] = [
    ["vault_collaterl_01_base", ["vault_collateral_00_base", "vault_collateral_01_base"]],
    ["asset_x", ["asset_zyz", "asset_z", "asset_z", "asset_a"]],
    ["asset_x", ["asset_a", "asset_z"]],
    ["abcde", ["ab😀de", "abéde"]], // The astral character costs two code units.
    ["abcde", ["a😀😀de", "abcdéfg", "abc"]],
    ["abcdef", ["xyzxyz", "zabcde", "bcdefg"]],
    ["abcdef", ["xyzabc", "def", "abcdefghi"]],
    ["abcdef", ["abcdexyzw", "xyzwabcdef"]],
    [atLimit, [atLimit + "b", "b" + "a".repeat(62) + "c"]],
    [atLimit + "b", [atLimit]],
    ["z".repeat(4096), ["z".repeat(4095)]],
  ];
  for (const [target, names] of cases) {
    const expected = names
      .filter((name) => target.length <= 64 && name.length <= 64)
      .map((name) => ({ name, edits: distance(target, name) }))
      .filter(({ edits }) => edits <= 3)
      .sort((a, b) => a.edits - b.edits)[0]?.name;
    const source = [
      "# 🧊",
      `locals { x = asset.${target} }`,
      ...names.map((name) => `asset "${name}" {}`),
    ].join("\r\n");
    const { diagnostics } = analyzeFallback({ version: 1, source });
    assert.equal(diagnostics.length, 1);
    const [diag] = diagnostics;
    assert.ok(diag && diag.code === "E2001" && diag.severity === "error");
    assert.equal(source.slice(diag.span.start_utf16, diag.span.end_utf16), target);
    assert.equal(
      diag.help,
      expected
        ? `Did you mean \`asset.${expected}\`?`
        : `Declare \`asset "${target}" { ... }\` before referencing it.`,
    );
    assert.deepEqual(
      diag.quick_fixes.flatMap((fix) => fix.edits),
      expected ? [{ span: diag.span, replacement: expected }] : [],
    );
  }
});

test("batches of unresolved references keep declaration order, edit limits and spans", () => {
  // Exercise the index before probing ties across different buckets and lengths.
  const padding = Array.from({ length: 128 }, (_, i) => "vault_" + String(i).padStart(3, "0"));
  const declarations = [
    ...padding, "prefix", "yabc", "abcx", "ydefg", "defx", "ébc", "tx_3456",
    "w".repeat(64), "z".repeat(65),
  ];
  const cases: [string, string | undefined][] = [
    ...padding.slice(0, 20).map((name): [string, string] => [name + "x", name]),
    ["abc", "yabc"], // Earlier suffix match beats the prefix match "abcx".
    ["defg", "ydefg"], // Length four is searched first and finds "defx".
    ["prefixx", "prefix"],
    ["pprefix", "prefix"],
    ["refix", "prefix"],
    ["prefi", "prefix"],
    ["xbc", "ébc"],
    ["tx_34", "tx_3456"],
    ["tx_3", "tx_3456"],
    ["tx_3456vvvv", undefined],
    ["w".repeat(63) + "x", "w".repeat(64)],
    ["w".repeat(65), undefined],
    ["z".repeat(64), undefined],
  ];
  for (const ns of ["asset", "position"]) {
    const source = [
      ...declarations.map((name) => `${ns} "${name}" {}`),
      `locals { x = [${ns}.prefix, ${cases.map(([name]) => ns + "." + name).join(", ")}] }`,
    ].join("\n");
    const { diagnostics } = analyzeFallback({ version: 1, source });
    assert.equal(diagnostics.length, cases.length);
    for (const [i, [target, expected]] of cases.entries()) {
      const diag = diagnostics[i]!;
      assert.equal(diag.code, "E2001");
      assert.equal(source.slice(diag.span.start_utf16, diag.span.end_utf16), target);
      assert.deepEqual(
        diag.quick_fixes.flatMap((fix) => fix.edits),
        expected ? [{ span: diag.span, replacement: expected }] : [],
      );
    }
  }
});

test("reference diagnostics keep line comments across references and reset on LF", () => {
  const source = [
    'asset "token" {}',
    'position "root" {}',
    "locals {",
    "  a = [asset.token, asset.a1, position.p1] # asset.skip position.skip",
    "  b = asset.a2 // asset.skip position.skip",
    '  c = "https://example/asset.skip" + asset.skip',
    "  d = [position.p2, asset.a3]",
    "}",
    'locals { e = asset.a4 } locals { f = position.p3 }',
  ].join("\r\n");
  const { diagnostics } = analyzeFallback({ source, version: 1 });
  assert.deepEqual(
    diagnostics.map(({ span }) => source.slice(span.start_utf16, span.end_utf16)),
    ["a1", "p1", "a2", "p2", "a3", "a4", "p3"],
  );
});

test("completeFallback returns asset members, templates, params, enums, and Stage-0 builtins", () => {
  const assetCursorSource = `${STARTER_HCL}\nposition "p" {\n  receipt_asset = asset.`;
  const assetComp = completeFallback({
    source: assetCursorSource,
    cursor_utf16: assetCursorSource.length,
  });
  assert.ok(assetComp.items.some((i) => i.label === "weth_base" && i.kind === "asset"));
  assert.ok(assetComp.items.some((i) => i.label === "usdc_base" && i.kind === "asset"));

  const tplSource = `${STARTER_HCL}\nuse "x" {\n  template = "weth.`;
  const tplComp = completeFallback({
    source: tplSource,
    cursor_utf16: tplSource.length,
  });
  assert.ok(tplComp.items.some((i) => i.label === "weth.wrap_base" && i.kind === "template"));

  const paramsSource = `${STARTER_HCL}\nuse "x" {\n  template = "weth.position"\n  params = {\n    pa`;
  const paramsComp = completeFallback({
    source: paramsSource,
    cursor_utf16: paramsSource.length,
  });
  assert.ok(paramsComp.items.some((i) => i.label === "parent" && i.kind === "param"));

  const fnSource = `locals {\n  x = mul_div_`;
  const fnComp = completeFallback({ source: fnSource, cursor_utf16: fnSource.length });
  assert.ok(fnComp.items.some((i) => i.label === "mul_div_down" && i.kind === "function"));

  // Completed quoted string after `=` must NOT return spurious completions
  const closedQuoteSource = 'workspace "g" {\n  default_backend = "multicall3"';
  const closedComp = completeFallback({
    source: closedQuoteSource,
    cursor_utf16: closedQuoteSource.length,
  });
  assert.equal(closedComp.items.length, 0);
});

test("hoverFallback & definitionFallback resolve assets, templates, builtins, and BigInt wei scaling", () => {
  assert.equal(formatBigIntScaled("1000000000000000000", 18), "1.0");
  assert.equal(formatBigIntScaled("1500000", 6), "1.5");

  const weiIdx = STARTER_HCL.indexOf("1000000000000000000") + 4;
  const weiHover = hoverFallback({ source: STARTER_HCL, cursor_utf16: weiIdx }, SAMPLE_CATALOG);
  assert.ok(weiHover.hover);
  assert.ok(weiHover.hover.facts.some((f) => f.value === "1.0"));

  const refIdx = STARTER_HCL.indexOf("asset.weth_base") + 8;
  const assetHover = hoverFallback({ source: STARTER_HCL, cursor_utf16: refIdx }, SAMPLE_CATALOG);
  assert.equal(assetHover.hover?.title, "asset.weth_base");

  const def = definitionFallback({ source: STARTER_HCL, cursor_utf16: refIdx });
  assert.ok(def.definition?.target_span);
  assert.equal(def.definition.symbol_kind, "asset");
  const declLine = STARTER_HCL.split("\n").findIndex((l) => l.includes('asset "weth_base"')) + 1;
  assert.equal(def.definition.target_span.line, declLine);
});

test("fallback badges count diagnostic starts through the block end without changing report order", () => {
  const source = [
    "# 🧊",
    'asset "a" { chain = "bad" }',
    'position "one" {',
    "  receipt_asset = asset.ax",
    '  chain = "bad"',
    '}position "two" {}]',
    'position "three" {}',
  ].join("\r\n");
  const { diagnostics, graph } = analyzeFallback({ source, version: 1 });
  assert.deepEqual(diagnostics.map((d) => d.code), ["E0001", "E1004", "E1004", "E2001"]);
  assert.equal(diagnostics[0]?.span.start_utf16, graph.nodes[1]?.span?.end_utf16);
  assert.deepEqual(
    graph.nodes.map((n) => [n.label, n.diagnostic_count, n.diagnostic_severity, n.state]),
    [
      ["one", 2, "error", "failed"],
      ["two", 1, "error", "failed"],
      ["three", 0, null, "ready"],
    ],
  );
});

test("analyzeFallback creates cross-chain async boundary and wave 1 for bridge actions", () => {
  const multiChain = `${STARTER_HCL}

action "bridge_to_arb" {
  chain      = "base"
  dest_chain = "arbitrum"
  protocol   = "stargate"
  amount     = 500000000000000000
}

action "arb_supply" {
  chain    = "arbitrum"
  protocol = "aave_v3"
  amount   = 500000000000000000
}`;

  const res = analyzeFallback({ version: 4, source: multiChain }, SAMPLE_CATALOG);
  assert.ok(res.graph.chains.includes("base"));
  assert.ok(res.graph.chains.includes("arbitrum"));
  assert.equal(res.graph.boundaries.length, 1);
  assert.equal(res.graph.summary.wave_count, 2);
  assert.ok(res.graph.edges.some((e) => e.kind === "async_bridge"));
  const arbNode = res.graph.nodes.find((n) => n.label === "arb_supply");
  assert.equal(arbNode?.wave, 1);
});
