import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { createHclLiveLinter, createHclLspExtensions } from "./cm6Extensions";
import { analyzeFallback } from "./fallbackAnalyzer";
import { HclLspWorkerClient } from "./workerClient";

async function checkTyping(insert: string, scenario = "ready") {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "offline" ? "fallback" : "wasm";
  client.analyze = async (req) => analyzeFallback(req);
  const options = {
    client,
    getServerDiagnostics: () => scenario === "server"
      ? [{ id: "s", code: "E1001", severity: "error" as const, line: 1, col: 1, length: 1, message: "server", help: "" }]
      : [],
  };
  const prefix = scenario === "large" ? " ".repeat(32_768) : "";
  const doc = prefix + (scenario === "valid" ? 'asset "x" {}' : 'asset "x" {\n');
  const suffixes: Record<string, string> = {
    array: "  values = [1",
    expression: "  amount = (1",
    string: '  chain = "base',
    escaped: '  chain = "base\\',
    comment: "  # comment",
    slashes: "  // comment",
  };
  const suffix = suffixes[scenario] ?? "";
  const view = {
    state: EditorState.create({
      doc: doc + suffix,
      selection: { anchor: doc.length + suffix.length },
      extensions: createHclLspExtensions(options),
    }),
  };
  const linter = createHclLiveLinter(options);
  const diagnostics = await linter.lint(view);
  if (scenario !== "valid") assert.match(diagnostics[0]!.message, /E0001/);
  if (scenario === "stale") {
    view.state = view.state.update({ changes: { from: 0, insert: " " } }).state;
  }
  const from = view.state.selection.main.head;
  const tr = view.state.update({
    changes: { from, insert },
    selection: { anchor: from + insert.length },
    userEvent: scenario === "ime" ? "input.type.compose" : "input.type",
  });
  let checks = 0;
  const update = {
    view: {
      composing: scenario === "composing",
      plugin: () => ({ ...linter, force: () => { checks += 1; } }),
    },
    state: tr.state,
    docChanged: tr.docChanged,
    transactions: [tr],
  } as unknown as ViewUpdate;
  for (const listener of tr.state.facet(EditorView.updateListener)) listener(update);
  return checks;
}

test("a typed delimiter checks a small document with a current syntax error", async () => {
  assert.equal(await checkTyping("}"), 1);
  assert.equal(await checkTyping("]", "array"), 1);
  assert.equal(await checkTyping(")", "expression"), 1);
  assert.equal(await checkTyping('"', "string"), 1);
});

test("typing keeps its delay outside a current syntax repair", async () => {
  const scenarios = ["valid", "stale", "large", "ime", "composing", "offline", "server", "string", "comment", "slashes"];
  for (const scenario of scenarios) {
    assert.equal(await checkTyping("}", scenario), 0, scenario);
  }
  assert.equal(await checkTyping('"', "escaped"), 0);
  for (const text of ["x", "{}", "{", '"', "\n"]) assert.equal(await checkTyping(text), 0, text);
});
