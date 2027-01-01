import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { checkAssignmentComment } from "./cm6AssignmentComment";
import { HclLspWorkerClient } from "./workerClient";

function checks(line: string, userEvent = "input.type", scenario = "ready"): number {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "offline" ? "fallback" : "wasm";
  const extension = checkAssignmentComment({
    client,
    getServerDiagnostics: () => scenario === "server"
      ? [{ id: "s", code: "E1001", severity: "error", line: 1, col: 1, length: 1, message: "error", help: "" }]
      : [],
  });
  const prefix = '# 🚀\nworkspace "w" {\n' + (scenario === "large" ? " ".repeat(32_768) : "");
  const from = prefix.length + line.indexOf("|");
  const deleting = userEvent.startsWith("delete.");
  const doc = prefix + line.replace("|", "") + "\n}";
  const state = EditorState.create({
    doc,
    selection: { anchor: from + (userEvent === "delete.backward" ? 1 : 0) },
    extensions: [extension],
  });
  const edit = { from, to: from + Number(deleting), insert: deleting ? "" : "#" };
  const tr = state.update({
    changes: scenario === "multiple" ? [{ from: 0, to: 1, insert: "!" }, edit] : edit,
    userEvent,
  });
  let calls = 0;
  const update = {
    docChanged: tr.docChanged,
    transactions: [tr],
    view: {
      composing: scenario === "composing",
      plugin: () => ({ force: () => { calls++; } }),
    },
  } as unknown as ViewUpdate;
  for (const listener of tr.state.facet(EditorView.updateListener)) listener(update);
  return calls;
}

test("commenting or restoring a populated assignment flushes the pending lint once", () => {
  assert.equal(checks("|    amount = 1000000000000000000"), 1);
  assert.equal(checks('  |# owner = "0x…"  # set before signing', "delete.backward"), 1);
  assert.equal(checks('\t|#chain="base"', "delete.forward"), 1);
});

test("ordinary comments, non-assignment edits and typing in a string stay debounced", () => {
  for (const line of ["  |", "| # chain = 1", "| note", "  |amount =", "|x == y", '  value = "|chain=1"']) {
    assert.equal(checks(line), 0);
  }
  assert.equal(checks("  |amount = 1", "delete.forward"), 0);
});

test("composition, non-typing edits, compound edits and guarded views stay debounced", () => {
  for (const event of ["undo", "input.type.compose", "input.paste"]) {
    assert.equal(checks("  |amount = 1", event), 0);
  }
  for (const scenario of ["large", "server", "offline", "composing", "multiple"]) {
    assert.equal(checks("  |amount = 1", "input.type", scenario), 0);
  }
});
