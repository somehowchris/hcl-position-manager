import assert from "node:assert/strict";
import test from "node:test";
import { EditorState, Text } from "@codemirror/state";
import { getCachedDocText, hasHoverOrDefCandidateAt } from "./cm6Extensions";

test("getCachedDocText caches per immutable CM6 Text identity and updates on every document edit", () => {
  const state1 = EditorState.create({
    doc: 'workspace "s" {\n  base_currency = asset.usdc_base\n}\n',
  });
  const first = getCachedDocText(state1.doc);
  const second = getCachedDocText(state1.doc);
  assert.equal(first, second);
  assert.equal(first, state1.doc.toString());

  // Applying a CM6 transaction yields a new immutable Text instance -> fresh string immediately
  const tr = state1.update({
    changes: { from: 0, to: 0, insert: "# edited\n" },
  });
  const edited = getCachedDocText(tr.state.doc);
  assert.notEqual(edited, first);
  assert.equal(edited, tr.state.doc.toString());
  assert.ok(edited.startsWith("# edited\n"));
});

test("hasHoverOrDefCandidateAt never mistakes `#` or `//` inside quoted strings for comments", () => {
  const doc = Text.of([
    '  url = "https://rpc.example.com/v1#anchor"',
    '  hex = "#color"',
    '  escaped = "a \\" // still-string # still-string" # trailing comment',
    "  # full-line hash comment with asset.usdc_base",
    "  // full-line slash comment with 1000000000000000000",
    "  ratio = amount_a / amount_b",
  ]);

  // Inside "https://..." BEFORE and AFTER `//` and `#`
  const line1 = doc.line(1);
  assert.equal(hasHoverOrDefCandidateAt(doc, line1.from + line1.text.indexOf('"https')), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line1.from + line1.text.indexOf("rpc")), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line1.from + line1.text.indexOf("anchor")), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line1.from + line1.text.lastIndexOf('"') + 1), true);

  // Inside "#color"
  const line2 = doc.line(2);
  assert.equal(hasHoverOrDefCandidateAt(doc, line2.from + line2.text.indexOf("#color")), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line2.from + line2.text.indexOf("color") + 2), true);

  // Inside escaped-quote string with `//` and `#`, vs trailing comment outside the string
  const line3 = doc.line(3);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + line3.text.indexOf("still-string")), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + line3.text.indexOf("# still-string") + 4), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + line3.text.indexOf("trailing")), false);

  // Real line comments `#` and `//` outside strings MUST return false
  const line4 = doc.line(4);
  assert.equal(hasHoverOrDefCandidateAt(doc, line4.from + line4.text.indexOf("asset.usdc_base")), false);
  const line5 = doc.line(5);
  assert.equal(hasHoverOrDefCandidateAt(doc, line5.from + line5.text.indexOf("1000000")), false);

  // Single `/` division operator is NOT a `//` comment
  const line6 = doc.line(6);
  assert.equal(hasHoverOrDefCandidateAt(doc, line6.from + line6.text.indexOf("amount_b")), true);
});

test("hasHoverOrDefCandidateAt skips whitespace/braces while preserving exact token start/end boundaries", () => {
  const doc = Text.of([
    "    ",
    "}",
    "  base_currency = asset.usdc_base#inline-comment",
    "  amount = 1000000000000000000",
  ]);

  // Pure whitespace & closing brace -> false
  assert.equal(hasHoverOrDefCandidateAt(doc, doc.line(1).from + 2), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, doc.line(2).from), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, doc.line(2).to), false);

  // Leading indentation & `=` operator with spaces -> false
  const line3 = doc.line(3);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + 1), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + line3.text.indexOf("=")), false);

  // Exact start & end boundaries of `asset.usdc_base` (even immediately before `#inline-comment`!)
  const tokStart = line3.from + line3.text.indexOf("asset.usdc_base");
  const tokEnd = tokStart + "asset.usdc_base".length;
  assert.equal(hasHoverOrDefCandidateAt(doc, tokStart), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, tokEnd), true);
  // One char into `#inline-comment` -> false
  assert.equal(hasHoverOrDefCandidateAt(doc, tokEnd + 1), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, line3.from + line3.text.indexOf("inline")), false);

  // Wei literal boundaries & out-of-range offsets
  const line4 = doc.line(4);
  const weiStart = line4.from + line4.text.indexOf("1000000");
  assert.equal(hasHoverOrDefCandidateAt(doc, weiStart), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, line4.to), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, -1), false);
  assert.equal(hasHoverOrDefCandidateAt(doc, doc.length + 1), false);
});

test("hasHoverOrDefCandidateAt treats `:` as a token char matching Rust intel.rs::is_token_char (e.g. token::approve)", () => {
  const doc = Text.of([
    "  call = token::approve(spender, amount)",
    "  # comment token::approve(spender, amount)",
  ]);

  const line1 = doc.line(1);
  const colonsIdx = line1.from + line1.text.indexOf("::");
  // Before first `:`, between the two `::` (interior boundary!), and right after second `:`
  assert.equal(hasHoverOrDefCandidateAt(doc, colonsIdx), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, colonsIdx + 1), true);
  assert.equal(hasHoverOrDefCandidateAt(doc, colonsIdx + 2), true);

  // Inside `# comment`, `token::approve` still stays filtered out
  const line2 = doc.line(2);
  const commentColons = line2.from + line2.text.indexOf("::");
  assert.equal(hasHoverOrDefCandidateAt(doc, commentColons + 1), false);
});
