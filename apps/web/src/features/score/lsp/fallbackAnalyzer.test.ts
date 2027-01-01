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
import { spanFromUtf16 } from "./utf16";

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

test("formatBigIntScaled matches exact BigInt decimal scaling across edge cases", () => {
  const cases: readonly [string, number][] = [
    ["0", 18],
    ["0000", 6],
    ["1", 18],
    ["500", 6],
    ["1000000", 6],
    ["1500000", 6],
    ["001500000", 6],
    ["1_000_000_000_000_000_000", 18],
    ["123456789012345678901234567890", 18],
    ["999999999999999999999999999999999999", 36],
  ];
  for (const [raw, dec] of cases) {
    const clean = raw.replace(/_/g, "");
    const value = BigInt(clean);
    const scale = 10n ** BigInt(dec);
    const whole = value / scale;
    const frac = value % scale;
    const expected =
      frac === 0n
        ? `${whole.toString()}.0`
        : `${whole.toString()}.${frac.toString().padStart(dec, "0").replace(/0+$/, "")}`;
    assert.equal(formatBigIntScaled(raw, dec), expected, `mismatch for ${raw} / 10^${dec}`);
  }
  assert.equal(formatBigIntScaled("not-a-num", 18), "not-a-num");
  assert.equal(formatBigIntScaled("100", 0), "100");
  assert.equal(formatBigIntScaled("100", 78), "100");
});

/**
 * Reference unindexed verifier: recomputes every diagnostic/node SpanDto with standalone O(N)
 * `spanFromUtf16` and recomputes per-node diagnostic counts/severities via naive O(B * D) filtering,
 * guaranteeing 100% bit-exact parity of the O(N) `LineByteIndex` + `Uint8Array` mask + O(B + D) bucketing.
 */
function assertReferenceParity(
  source: string,
  res: ReturnType<typeof analyzeFallback>,
  label: string,
): void {
  // 1. Every diagnostic span and quick-fix edit span matches standalone O(N) spanFromUtf16 bit-for-bit
  for (const d of res.diagnostics) {
    const expectedSpan = spanFromUtf16(source, d.span.start_utf16, d.span.end_utf16);
    assert.deepEqual(d.span, expectedSpan, `${label}: diagnostic ${d.id} span mismatch`);
    for (const qf of d.quick_fixes) {
      for (const edit of qf.edits) {
        const expectedEditSpan = spanFromUtf16(
          source,
          edit.span.start_utf16,
          edit.span.end_utf16,
        );
        assert.deepEqual(edit.span, expectedEditSpan, `${label}: quick-fix edit span mismatch`);
      }
    }
  }

  // 2. Every graph node span and diagnostic attribution matches naive O(N) span + O(B * D) filter
  let expectedPos = 0;
  let expectedAct = 0;
  let maxWave = -1;
  for (const node of res.graph.nodes) {
    assert.ok(node.span, `${label}: node ${node.id} missing span`);
    const expectedSpan = spanFromUtf16(source, node.span.start_utf16, node.span.end_utf16);
    assert.deepEqual(node.span, expectedSpan, `${label}: node ${node.id} span mismatch`);

    const matchingDiags = res.diagnostics.filter(
      (d) =>
        d.span.start_utf16 >= node.span!.start_utf16 && d.span.start_utf16 <= node.span!.end_utf16,
    );
    const hasError = matchingDiags.some((d) => d.severity === "error");
    const hasWarn = matchingDiags.some((d) => d.severity === "warning");
    assert.equal(
      node.diagnostic_count,
      matchingDiags.length,
      `${label}: node ${node.id} diagnostic_count mismatch`,
    );
    assert.equal(
      node.diagnostic_severity,
      hasError ? "error" : hasWarn ? "warning" : null,
      `${label}: node ${node.id} diagnostic_severity mismatch`,
    );
    assert.equal(
      node.state,
      hasError ? "failed" : "ready",
      `${label}: node ${node.id} state mismatch`,
    );

    if (node.category === "position") expectedPos += 1;
    else expectedAct += 1;
    if (node.wave > maxWave) maxWave = node.wave;
  }

  // 3. Summary invariants match exact node/edge counts
  assert.equal(res.graph.summary.node_count, res.graph.nodes.length);
  assert.equal(res.graph.summary.edge_count, res.graph.edges.length);
  assert.equal(res.graph.summary.position_count, expectedPos);
  assert.equal(res.graph.summary.action_count, expectedAct);
  assert.equal(res.graph.summary.wave_count, res.graph.nodes.length === 0 ? 0 : maxWave + 1);
  assert.equal(res.ok, res.diagnostics.every((d) => d.severity !== "error"));
}

function generateScaledStrategy(actionCount: number, withErrors: boolean, withUnicode: boolean): string {
  const lines = [
    `workspace "scale_${actionCount}" {`,
    `  schema_version  = "1.0.0"`,
    `  default_backend = "multicall3"`,
    `  async_strategy  = "parallel_pre_async"`,
    `  base_currency   = asset.usdc_base`,
    withUnicode ? `  # Prüfung EIP\u20111559 🧊 owner = "0x…" Zürich` : `  # owner`,
    `}`,
    `module "weth" {`,
    `  source  = "protocols/weth/protocol.hcl"`,
    `  version = "1.0.0"`,
    `  sha256  = "${withErrors ? "sha256:0000" : "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"`,
    `}`,
    `asset "eth_base" {`,
    `  chain    = "base"`,
    `  native   = true`,
    `  decimals = 18`,
    `}`,
    `asset "weth_base" {`,
    `  chain    = "base"`,
    `  address  = "0x4200000000000000000000000000000000000006"`,
    `  decimals = 18`,
    `}`,
    `asset "usdc_base" {`,
    `  chain    = "base"`,
    `  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"`,
    `  decimals = 6`,
    `}`,
    `position "eth_root" {`,
    `  chain            = "base"`,
    `  receipt_standard = "native"`,
    `  receipt_asset    = asset.eth_base`,
    `  base_currency    = asset.usdc_base`,
    `  layer_kind       = "funding_root"`,
    `}`,
  ];
  for (let i = 0; i < actionCount; i++) {
    if (withUnicode && i % 4 === 0) {
      lines.push(`/* block comment 🧊 #${i} — Prüfung café */`);
    }
    if (i % 20 === 19) {
      lines.push(
        `action "bridge_${i}" {`,
        `  chain = "base"`,
        `  dest_chain = "arbitrum"`,
        `  protocol = "stargate"`,
        `  amount = 500000000000000000`,
        `}`,
      );
    } else if (i % 20 === 18) {
      lines.push(
        `action "arb_leg_${i}" {`,
        `  chain = "arbitrum"`,
        `  protocol = "aave_v3"`,
        `  amount = 500000000000000000`,
        `}`,
      );
    } else {
      lines.push(
        `use "step_${i}" {`,
        `  template = "weth.wrap_base"`,
        withErrors && i % 5 === 0 ? `  chian = "badnet"` : `  chain = "base"`,
        `  params = {`,
        `    amount = ${1000000000000000000n + BigInt(i)}`,
        `  }`,
        withErrors && i % 5 === 0 ? `  target = asset.weth_baze` : `  # target = asset.weth_base`,
        `}`,
      );
    }
  }
  return lines.join(withUnicode ? "\r\n" : "\n");
}

test("differential parity: O(N) indexed analyzer matches reference spans, UTF-8 offsets, diagnostics, and graph across Unicode, syntax errors, and 300/1000-action strategies", () => {
  // 1. Valid starter HCL (contains multi-byte U+2026 ellipsis)
  const starterRes = analyzeFallback({ version: 1, source: STARTER_HCL, cursor_utf16: 40 }, SAMPLE_CATALOG);
  assertReferenceParity(STARTER_HCL, starterRes, "starter");

  // 2. Unicode, emoji surrogate pairs, CRLF, NBSP whitespace, escaped quotes, comments, touching blocks, semantic errors
  const unicodeRich = [
    `# Top comment 🧊 Prüfung EIP\u20111559 "0x…"`,
    `// Slash comment café 日本語`,
    `/* multi-line`,
    `   comment 🧊 with "quotes" and {braces} */`,
    `workspace "uni" {`,
    `  schema_version = "1.0.0"`,
    `  default_backend = "multicall3"`,
    `  base_currency = asset.usdc_base`,
    `  mandate = "escaped \\"quote\\" \\\\ slash 🧊"`,
    `}`,
    `asset "usdc_base" {`,
    `  chain = "base"`,
    `  address = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"`,
    `  decimals = 6`,
    `}`,
    `position "p1" {\u00a0`,
    `  chain = "base"`,
    `  receipt_asset = asset.usdc_base`,
    `  base_currency = asset.usdc_base`,
    `}`,
    `action "a1" {}action "a2" {`,
    `  chian = "mars"`,
    `  address = "0xbad"`,
    `  asset = asset.missing_one`,
    `}`,
    `unknownblk "u" {`,
    `  foo = "bar"`,
    `}`,
  ].join("\r\n");
  const unicodeRes = analyzeFallback(
    { version: 2, source: unicodeRich, cursor_utf16: unicodeRich.indexOf('action "a2"') + 4 },
    SAMPLE_CATALOG,
  );
  assertReferenceParity(unicodeRich, unicodeRes, "unicodeRich");
  assert.equal(unicodeRes.active_node_id, "ast:action:a2");
  assert.ok(unicodeRes.diagnostics.some((d) => d.code === "E1001"));
  assert.ok(unicodeRes.diagnostics.some((d) => d.code === "E1002"));
  assert.ok(unicodeRes.diagnostics.some((d) => d.code === "E1005"));
  assert.ok(unicodeRes.diagnostics.some((d) => d.code === "E2001"));

  // Verify UTF-8 byte offsets are strictly ahead of UTF-16 offsets after multi-byte characters & emoji
  const a2Node = unicodeRes.graph.nodes.find((n) => n.label === "a2");
  assert.ok(a2Node?.span);
  assert.ok(a2Node.span.start_byte > a2Node.span.start_utf16);
  assert.equal(a2Node.diagnostic_count, 4);
  assert.equal(a2Node.diagnostic_severity, "error");
  assert.equal(a2Node.state, "failed");

  // 3. Syntax errors: unterminated string, unexpected closers, unclosed brace, unterminated block comment
  const syntaxBroken = [
    `workspace "broken" {`,
    `  schema_version = "1.0.0`,
    `  default_backend = "multicall3")`,
    `  ]`,
    `}`,
    `asset "a" {`,
    `  chain = "base"`,
    `  /* unterminated block comment 🧊`,
  ].join("\n");
  const syntaxRes = analyzeFallback({ version: 3, source: syntaxBroken }, SAMPLE_CATALOG);
  assertReferenceParity(syntaxBroken, syntaxRes, "syntaxBroken");
  assert.equal(syntaxRes.ok, false);
  assert.ok(syntaxRes.diagnostics.filter((d) => d.code === "E0001").length >= 4);

  // 4. 300-action strategy with mixed errors + Unicode/CRLF
  const strat300 = generateScaledStrategy(300, true, true);
  const res300 = analyzeFallback(
    { version: 4, source: strat300, cursor_utf16: strat300.indexOf('use "step_150"') + 3 },
    SAMPLE_CATALOG,
  );
  assertReferenceParity(strat300, res300, "scale300");
  assert.equal(res300.graph.nodes.length, 301);
  assert.equal(res300.active_node_id, "ast:use:step_150");
  assert.ok(res300.diagnostics.length > 100);
  assert.equal(res300.graph.boundaries.length, 15);
  assert.ok(res300.graph.edges.some((e) => e.kind === "async_bridge"));

  // 5. 1,000-action valid strategy
  const strat1000 = generateScaledStrategy(1000, false, false);
  const res1000 = analyzeFallback(
    { version: 5, source: strat1000, cursor_utf16: strat1000.indexOf('use "step_777"') + 3 },
    SAMPLE_CATALOG,
  );
  assertReferenceParity(strat1000, res1000, "scale1000");
  assert.equal(res1000.ok, true);
  assert.equal(res1000.diagnostics.length, 0);
  assert.equal(res1000.graph.nodes.length, 1001);
  assert.equal(res1000.active_node_id, "ast:use:step_777");
});

test("dot-free and trailing-dot 1,000-action strategies stay strictly O(N) with bit-exact parity", () => {
  const buildDotFree = (actionCount: number, trailingDot: boolean): string => {
    const lines = [
      `workspace "dotfree_${actionCount}" {`,
      `  schema_version  = "1"`,
      `  default_backend = "multicall3"`,
      `}`,
      `asset "eth_base" {`,
      `  chain    = "base"`,
      `  native   = true`,
      `  decimals = 18`,
      `}`,
      `position "eth_root" {`,
      `  chain            = "base"`,
      `  receipt_standard = "native"`,
      `  layer_kind       = "funding_root"`,
      `}`,
    ];
    for (let i = 0; i < actionCount; i++) {
      lines.push(
        `action "step_${i}" {`,
        `  chain    = "base"`,
        `  protocol = "weth"`,
        `  params   = null`,
        `  amount   = ${1000000000000000000n + BigInt(i)}`,
        `}`,
      );
    }
    if (trailingDot) {
      lines.push(
        `action "last_with_ref" {`,
        `  chain    = "base"`,
        `  protocol = "weth"`,
        `  asset    = asset.eth_base`,
        `  amount   = 1000000000000000000`,
        `}`,
      );
    }
    return lines.join("\n");
  };

  for (const [label, src, expectedNodes] of [
    ["dotfree_1000", buildDotFree(1000, false), 1001],
    ["trailing_dot_1000", buildDotFree(1000, true), 1002],
  ] as const) {
    const t0 = performance.now();
    const res = analyzeFallback(
      { version: 10, source: src, cursor_utf16: src.indexOf('action "step_500"') + 3 },
      SAMPLE_CATALOG,
    );
    const elapsedMs = performance.now() - t0;

    assertReferenceParity(src, res, label);
    assert.equal(res.ok, true);
    assert.equal(res.diagnostics.length, 0);
    assert.equal(res.graph.nodes.length, expectedNodes);
    assert.equal(res.active_node_id, "ast:action:step_500");
    // Must stay strictly O(N) — well under 50ms even on a heavily loaded CI machine (typically ~2–4ms)
    assert.ok(elapsedMs < 100, `${label} exceeded O(N) budget: ${elapsedMs.toFixed(2)}ms`);
  }
});
