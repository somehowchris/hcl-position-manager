import assert from "node:assert/strict";
import test from "node:test";
import { EditorState, Text } from "@codemirror/state";
import type { HclDiagnosticItem } from "@/lib/api/types";
import { buildLineStarts, lineColFromStarts, toCmDiagnostics } from "./cm6Extensions";
import type { IntelDiagnosticDto } from "./types";
import { lineColToUtf16Offset, spanFromUtf16 } from "./utf16";

const serverDiag: HclDiagnosticItem = {
  id: "srv",
  code: "E1001",
  severity: "error",
  message: "diag",
  help: "",
  line: 1,
  col: 1,
  length: 1,
};

test("Text and string indexes match lineColToUtf16Offset across 1,500+ edge-case tuples", () => {
  const docs: readonly string[] = [
    "",
    "\n",
    "\r\n",
    "\r",
    "\n\n\n",
    "\r\n\r\n\r\n",
    "single-line",
    "single-line\r",
    "single-line\n",
    "single-line\r\n",
    "line1\nline2\nline3",
    "line1\r\nline2\r\nline3",
    "a\r\nb\rc\n\r\nd\n",
    '# Prüfung EIP\u20111559 🧊\nasset "weth" {\n  # owner = "0x…"\r\n  chain = "base"\r\n}\n',
    'workspace "g" {\n\t\n  # 𝄞🚀é\n  chain = "arbitrum"\n}',
  ];

  const lines: readonly number[] = [
    Number.NaN,
    Number.NEGATIVE_INFINITY,
    -10,
    -0,
    0,
    0.5,
    1,
    1.0001,
    1.5,
    2,
    2.5,
    3,
    4,
    5,
    6,
    99,
    Number.POSITIVE_INFINITY,
  ];

  const cols: readonly number[] = [
    Number.NaN,
    Number.NEGATIVE_INFINITY,
    -5,
    -0,
    0,
    0.5,
    1,
    1.5,
    2,
    4,
    8,
    25,
    999,
    Number.POSITIVE_INFINITY,
  ];

  let checked = 0;
  for (const doc of docs) {
    const starts = buildLineStarts(doc);
    const text = Text.of(doc.split("\n")); // Preserve literal CRLF for parity with the string.
    for (const line of lines) {
      for (const col of cols) {
        const expected = lineColToUtf16Offset(doc, line, col);
        const [diag] = toCmDiagnostics(text, [], [{ ...serverDiag, line, col }]);
        assert.equal(diag?.from, expected);
        assert.equal(diag?.to, Math.min(expected + 1, doc.length));
        const actual = lineColFromStarts(doc, starts, line, col);
        if (Number.isNaN(expected)) {
          assert.ok(
            Number.isNaN(actual),
            `expected NaN for doc=${JSON.stringify(doc)} line=${String(line)} col=${String(col)}, got ${String(actual)}`,
          );
        } else {
          assert.equal(
            actual,
            expected,
            `mismatch for doc=${JSON.stringify(doc)} line=${String(line)} col=${String(col)}`,
          );
        }
        checked += 1;
      }
    }
  }

  assert.ok(checked >= 1_500, `expected >= 1,500 checked edge-case tuples, got ${checked}`);
});

test("server diagnostics use each immutable Text line index without flattening it", (t) => {
  const state = EditorState.create({ doc: "a\r\nbb\r\n" + "🧊\n".repeat(10_000) + "end" });
  const edited = state.update({ changes: { from: 0, to: 4, insert: "aa\nb" } }).state;
  const second = { ...serverDiag, line: 2 };
  const last = { ...serverDiag, line: state.doc.lines };

  for (const [doc, secondStart] of [[state.doc, 2], [edited.doc, 3]] as const) {
    const flatten = t.mock.method(doc, "toString");
    const lookup = t.mock.method(doc, "line");
    const out = toCmDiagnostics(doc, [], [last, second, last]);
    assert.deepEqual(out.map((d) => d.from), [doc.length - 3, secondStart]);
    assert.equal(lookup.mock.callCount(), 2);
    assert.equal(flatten.mock.callCount(), 0);
  }
});

test("toCmDiagnostics produces identical spans, severities, and dedup for 0, 1, and many server diagnostics", () => {
  const docText = [
    'workspace "glacier" {',
    '  # Prüfung "0x…" 🧊',
    '  asset "weth" {',
    '    chain = "base"',
    "  }",
    '  position "vault" {',
    '    target = "aave_v3"',
    "  }",
    "}",
  ].join("\r\n");

  // 0 server diagnostics
  assert.deepEqual(toCmDiagnostics(docText, [], []), []);

  // 1 server diagnostic (keeps single-diag direct lineColToUtf16Offset path)
  const oneDiag: readonly HclDiagnosticItem[] = [
    {
      id: "srv-1",
      code: "E1001",
      severity: "error",
      message: "single diag",
      line: 4,
      col: 5,
      length: 5,
      help: "check chain",
    },
  ];
  const oneOut = toCmDiagnostics(docText, [], oneDiag);
  assert.equal(oneOut.length, 1);
  const oneFirst = oneOut[0];
  assert.ok(oneFirst !== undefined);
  assert.equal(oneFirst.from, lineColToUtf16Offset(docText, 4, 5));
  assert.equal(oneFirst.to, oneFirst.from + 5);
  assert.equal(oneFirst.message, "HPM-E1001: single diag");

  // Multiple server diagnostics mixed with overlapping live diagnostics & HPM- prefixes
  const liveSpanStart = lineColToUtf16Offset(docText, 4, 5);
  const liveDiags: readonly IntelDiagnosticDto[] = [
    {
      id: "live-1",
      code: "E1001",
      hpm_code: "HPM-E1001",
      severity: "error",
      message: "live duplicate",
      help: null,
      span: spanFromUtf16(docText, liveSpanStart, liveSpanStart + 5),
      quick_fixes: [],
    },
  ];

  const manyServerDiags: readonly HclDiagnosticItem[] = [
    // Duplicate of liveDiag (with HPM- prefix) -> must be skipped
    {
      id: "srv-dup-live",
      code: "HPM-E1001",
      severity: "error",
      message: "server dup of live",
      line: 4,
      col: 5,
      length: 5,
      help: "",
    },
    // Unicode line with ellipsis & astral emoji
    {
      id: "srv-unicode",
      code: "E2002",
      severity: "warning",
      message: "comment unicode",
      line: 2,
      col: 15,
      length: 4,
      help: "check comment",
    },
    // Duplicate of previous server diag -> must be skipped
    {
      id: "srv-dup-srv",
      code: "HPM-E2002",
      severity: "warning",
      message: "dup server",
      line: 2,
      col: 15,
      length: 4,
      help: "",
    },
    // Out-of-bounds line/col & zero length -> must clamp safely
    {
      id: "srv-oob",
      code: "HPM-E3001",
      severity: "warning",
      message: "oob clamped",
      line: 999,
      col: 999,
      length: 0,
      help: "",
    },
    // Negative line/col & oversized length -> must clamp to [0, docText.length]
    {
      id: "srv-neg",
      code: "E3002",
      severity: "error",
      message: "neg clamped",
      line: -3,
      col: -2,
      length: 100_000,
      help: "wide span",
    },
  ];

  const multiOut = toCmDiagnostics(docText, liveDiags, manyServerDiags);
  assert.equal(multiOut.length, 4);
  const doc = Text.of(docText.split("\n"));
  const textOut = toCmDiagnostics(doc, liveDiags, manyServerDiags);
  const summary = (d: (typeof multiOut)[number]) => [d.from, d.to, d.severity, d.message];
  assert.deepEqual(textOut.map(summary), multiOut.map(summary));
  const byteOnly = liveDiags.map((d) => ({
    ...d,
    span: { ...d.span, start_utf16: Number.NaN, end_utf16: Number.NaN },
  }));
  assert.deepEqual(toCmDiagnostics(doc, byteOnly, manyServerDiags).map(summary), multiOut.map(summary));

  const expectedServer = [
    {
      code: "HPM-E2002",
      severity: "warning",
      message: "HPM-E2002: comment unicode",
      line: 2,
      col: 15,
      length: 4,
    },
    {
      code: "HPM-E3001",
      severity: "warning",
      message: "HPM-E3001: oob clamped",
      line: 999,
      col: 999,
      length: 0,
    },
    {
      code: "HPM-E3002",
      severity: "error",
      message: "HPM-E3002: neg clamped",
      line: -3,
      col: -2,
      length: 100_000,
    },
  ] as const;

  for (let i = 0; i < expectedServer.length; i++) {
    const item = expectedServer[i];
    const actual = multiOut[i + 1];
    assert.ok(item !== undefined && actual !== undefined);
    const expectedFrom = lineColToUtf16Offset(docText, item.line, item.col);
    const expectedTo = Math.min(
      docText.length,
      Math.max(expectedFrom, expectedFrom + Math.max(1, item.length)),
    );
    assert.equal(actual.from, expectedFrom);
    assert.equal(actual.to, expectedTo);
    assert.equal(actual.severity, item.severity);
    assert.equal(actual.message, item.message);
  }
});
