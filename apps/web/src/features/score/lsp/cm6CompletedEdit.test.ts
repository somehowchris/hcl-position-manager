import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { createHclLspExtensions } from "./cm6Extensions";
import { HclLspWorkerClient } from "./workerClient";

function immediateChecks(userEvent: string, scenario = "ready") {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "offline" ? "fallback" : "wasm";
  const state = EditorState.create({
    extensions: createHclLspExtensions({
      client,
      getServerDiagnostics: () => scenario === "server"
        ? [{ id: "s", code: "E1001", severity: "error", line: 1, col: 1, length: 1, message: "server", help: "" }]
        : [],
    }),
  });
  const insert = scenario === "large" ? "x".repeat(32_769) : "eth_base";
  const tr = state.update({ userEvent, changes: scenario === "unchanged" ? [] : { from: 0, insert } });
  const checked: string[] = [];
  const update = {
    view: { plugin: () => ({ force: () => checked.push(tr.state.doc.toString()) }) },
    state: tr.state,
    transactions: [tr],
    docChanged: tr.docChanged,
  } as unknown as ViewUpdate;
  for (const listener of tr.state.facet(EditorView.updateListener)) listener(update);
  return checked;
}

test("a paste or accepted suggestion immediately checks the changed draft on the worker", () => {
  for (const event of ["input.paste", "input.complete"]) {
    assert.deepEqual(immediateChecks(event), ["eth_base"]);
    for (const scenario of ["large", "offline", "server", "unchanged"]) {
      assert.deepEqual(immediateChecks(event, scenario), [], scenario);
    }
  }
});

test("typing, deletion and undo still coalesce", () => {
  for (const event of ["input.type", "input.type.compose", "delete.backward", "undo"]) {
    assert.deepEqual(immediateChecks(event), [], event);
  }
});
