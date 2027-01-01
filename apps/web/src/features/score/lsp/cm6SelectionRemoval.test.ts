import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { createHclLspExtensions } from "./cm6Extensions";
import { HclLspWorkerClient } from "./workerClient";

function immediateChecks(userEvent: string, scenario = "ready") {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "offline" ? "fallback" : "wasm";
  const prefix = scenario === "large" ? "x".repeat(32_769) : "asset.usdc_base";
  const state = EditorState.create({
    doc: prefix + "_old",
    selection: { anchor: prefix.length, head: scenario === "empty" ? prefix.length : prefix.length + 4 },
    extensions: createHclLspExtensions({
      client,
      getServerDiagnostics: () => scenario === "server"
        ? [{ id: "s", code: "E1001", severity: "error", line: 1, col: 1, length: 1, message: "server", help: "" }]
        : [],
    }),
  });
  const changes = scenario === "unchanged" ? [] : { from: prefix.length, to: state.doc.length };
  const tr = state.update({ userEvent, changes });
  const checked: string[] = [];
  const update = {
    view: { plugin: () => ({ force: () => checked.push(tr.state.doc.toString()), canRestore: () => false }) },
    state: tr.state,
    transactions: [tr],
    docChanged: tr.docChanged,
  } as unknown as ViewUpdate;
  for (const listener of tr.state.facet(EditorView.updateListener)) listener(update);
  return checked;
}

test("removing a selection checks the resulting small draft once on the worker", () => {
  for (const event of ["delete.selection", "delete.cut"]) {
    assert.deepEqual(immediateChecks(event), ["asset.usdc_base"]);
    for (const scenario of ["empty", "unchanged", "large", "offline", "server"]) {
      assert.deepEqual(immediateChecks(event, scenario), [], scenario);
    }
  }
});

test("ordinary deletion, typing and undo keep coalescing", () => {
  for (const event of ["delete.backward", "delete.forward", "input.type", "input.type.compose", "undo"]) {
    assert.deepEqual(immediateChecks(event), [], event);
  }
});
