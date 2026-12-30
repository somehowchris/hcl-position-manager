import assert from "node:assert/strict";
import test from "node:test";
import { Text } from "@codemirror/state";
import { Decoration } from "@codemirror/view";
import type { HclDiagnosticItem } from "@/lib/api/types";
import {
  buildDiagnosticDecorationsForWindows,
  buildMonochromeDecorationsForWindows,
  computeBufferedLineWindows,
  indexDiagnosticsForViewport,
  MONOCHROME_VIEWPORT_BUFFER_LINES,
  needsDiagnosticWindowRebuild,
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

test("an unfinished escaped value keeps token boundaries until the quote is restored", () => {
  const metadata = JSON.stringify(Array.from({ length: 128 }, () => ({ asset: "position", amount: 12 })));
  const closed = `  output "x" { value = ${JSON.stringify(metadata)}`;
  const open = closed.slice(0, -1);

  const tokens = (line: string) => {
    const doc = Text.of(["# before", line]);
    const decos = buildMonochromeDecorationsForWindows(doc, [{ fromLine: 2, toLine: 2 }]);
    return collectRangesInSpan(decos, 0, doc.length).map(({ from, to }) => doc.sliceString(from, to));
  };

  assert.deepEqual(tokens(open), [
    "output",
    '"x"',
    ...Array.from({ length: 128 }, () => ["asset", "position", "12"]).flat(),
  ]);
  assert.deepEqual(tokens(closed + " # done"), ["output", '"x"', JSON.stringify(metadata), "# done"]);
  assert.deepEqual(tokens(String.raw`"open \"true\" // 1.5`), ["true", "1.5"]);
  assert.deepEqual(tokens('"open \\\u2028 "closed" 7'), ['"closed"', "7"]);
});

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

function buildReferenceDiagnostics(
  doc: Text,
  diagnostics: readonly HclDiagnosticItem[],
): ReturnType<typeof buildDiagnosticDecorationsForWindows> {
  const decos: { from: number; to: number; deco: Decoration }[] = [];
  for (const d of diagnostics) {
    const safeLine = Math.min(Math.max(1, d.line), doc.lines);
    const line = doc.line(safeLine);
    const from = Math.min(line.from + Math.max(0, d.col - 1), line.to);
    const to = Math.min(Math.max(from + 1, from + d.length), line.to);
    if (from < to) {
      const underline =
        d.severity === "error"
          ? "text-decoration: underline wavy var(--ember-ink); background: var(--ember-wash);"
          : "text-decoration: underline dotted var(--saffron-ink); background: var(--saffron-wash);";
      decos.push({
        from,
        to,
        deco: Decoration.mark({ attributes: { style: underline } }),
      });
    }
  }
  return Decoration.set(decos.map((x) => x.deco.range(x.from, x.to)), true);
}

test("viewport-scoped diagnostic decorations match full-document reference across unsorted, duplicate, and out-of-bounds diagnostics", () => {
  const doc = Text.of(buildLargeSampleHcl(180).split("\n"));
  const diagnostics: HclDiagnosticItem[] = [];
  for (let i = 0; i < 600; i++) {
    const line = ((i * 313) % doc.lines) + 1;
    diagnostics.push({
      id: `diag-${i}`,
      code: i % 3 === 0 ? "E1001" : "W2001",
      severity: i % 3 === 0 ? "error" : "warning",
      message: `Diagnostic ${i}`,
      help: "Check block syntax",
      line,
      col: (i % 24) + 1,
      length: (i % 9) + 1,
    });
  }
  // Edge cases: out-of-bounds lines (<1 and >doc.lines), zero/negative cols, duplicate spans, overflow col
  diagnostics.push(
    { id: "e-low", code: "E_LOW", severity: "error", message: "low line", help: "", line: 0, col: 12, length: 4 },
    { id: "w-neg", code: "W_NEG", severity: "warning", message: "neg line", help: "", line: -5, col: 1, length: 6 },
    { id: "e-high", code: "E_HIGH", severity: "error", message: "high line", help: "", line: doc.lines + 50, col: 1, length: 5 },
    { id: "w-col0", code: "W_COL0", severity: "warning", message: "col 0", help: "", line: 610, col: 0, length: 5 },
    { id: "e-col1", code: "E_COL1", severity: "error", message: "col 1", help: "", line: 610, col: 1, length: 3 },
    { id: "e-over", code: "E_OVER", severity: "error", message: "col past eol", help: "", line: 610, col: 999, length: 4 },
    { id: "w-len0", code: "W_LEN0", severity: "warning", message: "len 0", help: "", line: 611, col: 3, length: 0 },
  );

  const refFull = buildReferenceDiagnostics(doc, diagnostics);
  const indexed = indexDiagnosticsForViewport(diagnostics);

  // Full document window matches reference decoration-for-decoration
  const allWindow = buildDiagnosticDecorationsForWindows(doc, indexed, [
    { fromLine: 1, toLine: doc.lines },
  ]);
  assert.deepEqual(
    collectRangesInSpan(allWindow, 0, doc.length),
    collectRangesInSpan(refFull, 0, doc.length),
  );

  // Top, middle, and bottom viewport slices all match reference identically
  for (const [startLine, endLine] of [
    [1, 30],
    [600, 630],
    [doc.lines - 25, doc.lines],
  ] as const) {
    const visStart = doc.line(startLine);
    const visEnd = doc.line(endLine);
    const windows = computeBufferedLineWindows(doc, [{ from: visStart.from, to: visEnd.to }]);
    const scoped = buildDiagnosticDecorationsForWindows(doc, indexed, windows);
    assert.deepEqual(
      collectRangesInSpan(scoped, visStart.from, visEnd.to),
      collectRangesInSpan(refFull, visStart.from, visEnd.to),
    );
    assert.ok(
      refFull.size / Math.max(1, scoped.size) >= 10,
      `expected >=10x diagnostic deco reduction for lines ${startLine}..${endLine}, got ${(refFull.size / Math.max(1, scoped.size)).toFixed(1)}x`,
    );
  }
});

test("spanning wrapped-line diagnostics, folded disjoint visibleRanges, viewport scroll, resize (geometryChanged), and doc edits stay 100% synchronized", () => {
  const lines = buildLargeSampleHcl(120).split("\n");
  // Make line 50 a long wrapped line so visibleRanges can start/end mid-line inside a diagnostic span.
  lines[49] = `  memo = "${"a".repeat(240)}"`;
  const doc = Text.of(lines);
  const longLine = doc.line(50);

  const diagnostics: HclDiagnosticItem[] = [
    // Starts before visibleRanges[0].from and extends inside/past the visible slice of line 50
    {
      id: "span-prefix-to-mid",
      code: "E_SPAN_1",
      severity: "error",
      message: "Long wrapped diagnostic spanning into viewport",
      help: "",
      line: 50,
      col: 1,
      length: 180,
    },
    // Starts inside visible slice and extends past visibleRanges[0].to (and past EOL to test clamping)
    {
      id: "span-mid-to-eol",
      code: "W_SPAN_2",
      severity: "warning",
      message: "Long diagnostic extending past viewport end",
      help: "",
      line: 50,
      col: 100,
      length: 500,
    },
    // Diagnostics across folded disjoint regions
    { id: "before-fold", code: "E_FOLD_1", severity: "error", message: "before fold", help: "", line: 20, col: 3, length: 6 },
    { id: "inside-fold", code: "W_FOLD_HIDDEN", severity: "warning", message: "inside fold", help: "", line: 250, col: 3, length: 6 },
    { id: "after-fold", code: "E_FOLD_2", severity: "error", message: "after fold", help: "", line: 520, col: 3, length: 8 },
    // Diagnostic near EOF that becomes out-of-bounds after a doc truncation edit
    { id: "near-eof", code: "E_EOF", severity: "error", message: "eof", help: "", line: doc.lines, col: 1, length: 4 },
  ];

  const indexed = indexDiagnosticsForViewport(diagnostics);
  const refFull = buildReferenceDiagnostics(doc, diagnostics);

  // 1. Mid-line partial viewport slice (simulating wrapped line partially above/below viewport)
  const partialRange = [{ from: longLine.from + 60, to: longLine.from + 140 }];
  const partialWindows = computeBufferedLineWindows(doc, partialRange, 0);
  const partialDecos = buildDiagnosticDecorationsForWindows(doc, indexed, partialWindows);
  assert.deepEqual(
    collectRangesInSpan(partialDecos, longLine.from, longLine.to),
    collectRangesInSpan(refFull, longLine.from, longLine.to),
  );
  assert.equal(collectRangesInSpan(partialDecos, longLine.from, longLine.to).length, 2);

  // 2. Folded document producing two disjoint visibleRanges (lines 15..30 and 510..530)
  const foldedRanges = [
    { from: doc.line(15).from, to: doc.line(30).to },
    { from: doc.line(510).from, to: doc.line(530).to },
  ];
  const foldedWindows = computeBufferedLineWindows(doc, foldedRanges);
  assert.equal(foldedWindows.length, 2);
  const foldedDecos = buildDiagnosticDecorationsForWindows(doc, indexed, foldedWindows);
  for (const r of foldedRanges) {
    assert.deepEqual(
      collectRangesInSpan(foldedDecos, r.from, r.to),
      collectRangesInSpan(refFull, r.from, r.to),
    );
  }

  // 3. Scroll within ±20 buffer -> no rebuild; scroll past buffer -> rebuild; resize (geometryChanged) -> rebuild
  const initialRanges = [{ from: doc.line(100).from, to: doc.line(120).to }];
  const builtWindows = computeBufferedLineWindows(doc, initialRanges); // [80..140]
  assert.equal(
    needsDiagnosticWindowRebuild(
      { docChanged: false, viewportChanged: false, geometryChanged: false },
      doc,
      initialRanges,
      builtWindows,
    ),
    false,
  );
  // Small scroll still inside [80..140]
  assert.equal(
    needsDiagnosticWindowRebuild(
      { docChanged: false, viewportChanged: true, geometryChanged: false },
      doc,
      [{ from: doc.line(110).from, to: doc.line(135).to }],
      builtWindows,
    ),
    false,
  );
  // Larger scroll beyond buffer [80..140]
  const scrolledRanges = [{ from: doc.line(505).from, to: doc.line(535).to }];
  assert.equal(
    needsDiagnosticWindowRebuild(
      { docChanged: false, viewportChanged: true, geometryChanged: false },
      doc,
      scrolledRanges,
      builtWindows,
    ),
    true,
  );
  const scrolledDecos = buildDiagnosticDecorationsForWindows(
    doc,
    indexed,
    computeBufferedLineWindows(doc, scrolledRanges),
  );
  assert.deepEqual(
    collectRangesInSpan(scrolledDecos, scrolledRanges[0]!.from, scrolledRanges[0]!.to),
    collectRangesInSpan(refFull, scrolledRanges[0]!.from, scrolledRanges[0]!.to),
  );

  // Editor resize (geometryChanged without viewportChanged) expands visibleRanges beyond [80..140]
  const resizedRanges = [{ from: doc.line(100).from, to: doc.line(165).to }];
  assert.equal(
    needsDiagnosticWindowRebuild(
      { docChanged: false, viewportChanged: false, geometryChanged: true },
      doc,
      resizedRanges,
      builtWindows,
    ),
    true,
  );

  // 4. Document edit (docChanged) that shrinks the document so `near-eof` clamps to the new final line
  assert.equal(
    needsDiagnosticWindowRebuild(
      { docChanged: true, viewportChanged: false, geometryChanged: false },
      doc,
      initialRanges,
      builtWindows,
    ),
    true,
  );
  const shrunkDoc = Text.of(lines.slice(0, 60));
  const shrunkRef = buildReferenceDiagnostics(shrunkDoc, diagnostics);
  const shrunkRanges = [{ from: shrunkDoc.line(45).from, to: shrunkDoc.line(60).to }];
  const shrunkDecos = buildDiagnosticDecorationsForWindows(
    shrunkDoc,
    indexed,
    computeBufferedLineWindows(shrunkDoc, shrunkRanges),
  );
  assert.deepEqual(
    collectRangesInSpan(shrunkDecos, shrunkRanges[0]!.from, shrunkRanges[0]!.to),
    collectRangesInSpan(shrunkRef, shrunkRanges[0]!.from, shrunkRanges[0]!.to),
  );
});
