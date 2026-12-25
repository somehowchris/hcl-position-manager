import assert from "node:assert/strict";
import test from "node:test";
import { Text } from "@codemirror/state";
import {
  buildMonochromeDecorationsForWindows,
  computeBufferedLineWindows,
  MONOCHROME_VIEWPORT_BUFFER_LINES,
} from "./HclCodeMirror";

function buildLargeSampleHcl(numActions: number): string {
  const lines = [
    `workspace "perf_strategy" {`,
    `  schema_version  = "1.0.0"`,
    `  default_backend = "weiroll"`,
    `  async_strategy  = "parallel_pre_async"`,
    `  base_currency   = asset.usdc_base`,
    `  # leading comment with "quoted string" and 12345`,
    `}`,
    `asset "usdc_base" {`,
    `  chain    = "base"`,
    `  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"`,
    `  decimals = 6`,
    `}`,
  ];
  for (let i = 0; i < numActions; i++) {
    lines.push(
      `action "op_${i}" {`,
      `  chain      = "base"`,
      `  kind       = "deposit"`,
      `  protocol   = "aave_v3"`,
      `  asset      = asset.usdc_base`,
      `  amount     = units("${100 + i}.00", asset.usdc_base)`,
      `  // inline comment ${i}`,
      `}`,
    );
  }
  return lines.join("\n");
}

function collectRangesInSpan(
  decoSet: ReturnType<typeof buildMonochromeDecorationsForWindows>,
  from: number,
  to: number,
): Array<{ from: number; to: number; style: string }> {
  const out: Array<{ from: number; to: number; style: string }> = [];
  decoSet.between(from, to, (start, end, value) => {
    const spec = value.spec as { attributes?: { style?: string } };
    out.push({ from: start, to: end, style: spec.attributes?.style ?? "" });
  });
  return out;
}

test("computeBufferedLineWindows expands visibleRanges by ±20 lines and merges overlaps", () => {
  const doc = Text.of(buildLargeSampleHcl(180).split("\n"));
  assert.ok(doc.lines >= 1400);

  const line50 = doc.line(50);
  const line75 = doc.line(75);
  const line90 = doc.line(90);
  const line105 = doc.line(105);

  const merged = computeBufferedLineWindows(
    doc,
    [
      { from: line50.from, to: line75.to },
      { from: line90.from, to: line105.to },
    ],
    MONOCHROME_VIEWPORT_BUFFER_LINES,
  );
  assert.deepEqual(merged, [{ fromLine: 30, toLine: 125 }]);

  const clampedStart = computeBufferedLineWindows(
    doc,
    [{ from: doc.line(1).from, to: doc.line(25).to }],
    MONOCHROME_VIEWPORT_BUFFER_LINES,
  );
  assert.deepEqual(clampedStart, [{ fromLine: 1, toLine: 45 }]);
});

test("viewport-scoped monochrome decorations match full-doc syntax highlighting identically with >15x fewer decorations", () => {
  const doc = Text.of(buildLargeSampleHcl(180).split("\n"));
  const fullDecos = buildMonochromeDecorationsForWindows(doc, [
    { fromLine: 1, toLine: doc.lines },
  ]);

  // Simulate a 29-line visible viewport around lines 600..629
  const visStart = doc.line(600);
  const visEnd = doc.line(629);
  const windows = computeBufferedLineWindows(doc, [{ from: visStart.from, to: visEnd.to }]);
  const viewportDecos = buildMonochromeDecorationsForWindows(doc, windows);

  // Exact token-for-token visual parity across every visible line
  const fullVisible = collectRangesInSpan(fullDecos, visStart.from, visEnd.to);
  const scopedVisible = collectRangesInSpan(viewportDecos, visStart.from, visEnd.to);
  assert.ok(fullVisible.length > 30);
  assert.deepEqual(scopedVisible, fullVisible);

  // Massive reduction in total DecorationSet allocations vs full-document scan
  assert.ok(fullDecos.size >= 1800, `expected >=1800 full-doc decos, got ${fullDecos.size}`);
  assert.ok(
    viewportDecos.size <= 150,
    `expected <=150 viewport-scoped decos, got ${viewportDecos.size}`,
  );
  assert.ok(
    fullDecos.size / viewportDecos.size >= 15,
    `expected >=15x deco reduction, got ${(fullDecos.size / viewportDecos.size).toFixed(1)}x`,
  );
});
