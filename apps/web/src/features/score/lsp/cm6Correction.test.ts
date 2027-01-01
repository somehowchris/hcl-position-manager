import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { createHclLiveLinter, createHclLspExtensions } from "./cm6Extensions";
import { analyzeFallback } from "./fallbackAnalyzer";
import { HclLspWorkerClient } from "./workerClient";

async function corrections(before: string, insert: string, event = "input.type", scenario = "ready") {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "offline" ? "fallback" : "wasm";
  client.analyze = async (req) => analyzeFallback(req);
  const options = {
    client,
    getServerDiagnostics: () => scenario === "server"
      ? [{ id: "s", code: "E1001", severity: "error" as const, line: 1, col: 1, length: 1, message: "server", help: "" }]
      : [],
  };
  const prefix = (scenario === "large" ? " ".repeat(32_768) : "") + '# 🚀\nasset "x" {\n  ';
  const doc = prefix + before + ' = "base"\n}';
  const end = prefix.length + before.length;
  const view = {
    state: EditorState.create({
      doc,
      selection: { anchor: end },
      extensions: createHclLspExtensions(options),
    }),
  };
  const linter = createHclLiveLinter(options);
  const diagnostics = await linter.lint(view);
  assert.match(diagnostics[0]!.message, /E1002/);
  assert.ok(diagnostics[0]!.actions?.length);
  if (scenario === "stale") {
    view.state = view.state.update({ changes: { from: doc.length, insert: " " } }).state;
  }

  const change = { from: end - (before.length > 4 ? 1 : 0), to: end, insert };
  const tr = view.state.update({
    changes: scenario === "extra" ? [change, { from: doc.length, insert: " " }] : change,
    userEvent: event,
  });
  let checked = 0;
  const update = {
    view: {
      composing: scenario === "composing",
      plugin: () => ({ ...linter, force: () => { checked++; } }),
    },
    state: tr.state,
    docChanged: tr.docChanged,
    transactions: [tr],
  } as unknown as ViewUpdate;
  for (const listener of tr.state.facet(EditorView.updateListener)) listener(update);
  return checked;
}

test("a manual correction matching the live suggestion checks the small draft immediately", async () => {
  assert.equal(await corrections("chai", "n"), 1);
  assert.equal(await corrections("chaim", "n"), 1);
  assert.equal(await corrections("chainn", "", "delete.backward"), 1);
  assert.equal(await corrections("chainn", "", "delete.forward"), 1);
});

test("unrelated edits, stale suggestions and composition retain the typing delay", async () => {
  assert.equal(await corrections("chai", "x"), 0);
  assert.equal(await corrections("chai", "n", "undo"), 0);
  assert.equal(await corrections("chai", "n", "input.type.compose"), 0);
  for (const scenario of ["offline", "server", "large", "composing", "stale", "extra"]) {
    assert.equal(await corrections("chai", "n", "input.type", scenario), 0, scenario);
  }
});
