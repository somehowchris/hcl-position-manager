import assert from "node:assert/strict";
import test from "node:test";
import { autocompletion, completionStatus } from "@codemirror/autocomplete";
import { EditorState } from "@codemirror/state";
import { memberCompletionTiming } from "./cm6MemberCompletion";
import type { LspEngineMode } from "./types";

function typeDot(
  doc: string,
  userEvent = "input.type",
  mode: LspEngineMode = "wasm",
  at = doc.length,
) {
  const members = memberCompletionTiming({ getMode: () => mode });
  const state = EditorState.create({
    doc,
    selection: { anchor: at },
    extensions: [autocompletion({ override: [() => null] }), members.extension],
  });
  const tr = state.update({
    changes: { from: at, insert: "." },
    selection: { anchor: at + 1 },
    userEvent,
  });
  return { members, tr };
}

test("a dot on a direct reference prompts completion and the next edit restores typing delay", () => {
  for (const line of ["  wrapped_asset = asset", "parent=position"]) {
    const { tr, members } = typeDot(line);
    assert.equal(tr.reconfigured, true);
    assert.equal(completionStatus(tr.state), "pending");
    assert.equal(tr.newDoc.toString(), line + ".");
    assert.ok(members.validFor(tr.state, true) instanceof RegExp);

    const from = tr.newDoc.length;
    const next = tr.state.update({
      changes: { from, insert: "w" },
      selection: { anchor: from + 1 },
      userEvent: "input.type",
    });
    assert.equal(next.reconfigured, true);
    assert.ok(members.validFor(next.state, false) instanceof RegExp);
    assert.equal(next.state.update({ changes: { from, insert: "x" } }).reconfigured, false);
  }
});

test("rapid continuation needs fresh worker prefix matches before fuzzy filtering", (t) => {
  t.mock.method(Date, "now", () => 1000);
  const { tr, members } = typeDot("  wrapped_asset = asset");
  const valid = members.validFor(tr.state, false);
  assert.ok(typeof valid === "function");
  assert.equal(valid("w"), false);
  t.mock.method(Date, "now", () => 1100);
  assert.equal(valid("w"), true);
  assert.equal(valid("w "), false);
});

test("regular input, comments, mid-token dots and guarded documents keep the debounce", () => {
  for (const line of [
    "x = 1", 'x = "asset', "# x = asset", "// x = position", "x = myasset",
    "x = other.asset", "asset", "asset = position.x", " ".repeat(32_768) + "x = asset",
  ]) {
    assert.equal(typeDot(line).tr.reconfigured, false);
  }
  assert.equal(typeDot("x = assetx", "input.type", "wasm", 9).tr.reconfigured, false);
  for (const event of ["input.paste", "input.type.compose", "input.complete", "undo"]) {
    assert.equal(typeDot("x = asset", event).tr.reconfigured, false);
  }
  for (const mode of ["initializing", "fallback"] as const) {
    assert.equal(typeDot("x = asset", "input.type", mode).tr.reconfigured, false);
  }
});
