import assert from "node:assert/strict";
import test from "node:test";
import { EditorState, type TransactionSpec } from "@codemirror/state";
import type { EditorView } from "@codemirror/view";
import { createHclLiveLinter } from "./cm6Extensions";
import { analyzeFallback } from "./fallbackAnalyzer";
import type { HclAnalyzeRequest } from "./types";
import { HclLspWorkerClient } from "./workerClient";

function delayedLinter() {
  const gate = Promise.withResolvers<void>();
  const requests: HclAnalyzeRequest[] = [];
  const published: number[] = [];
  const client = new HclLspWorkerClient();
  client.analyze = async (request) => {
    requests.push(request);
    await gate.promise;
    return analyzeFallback(request);
  };
  const linter = createHclLiveLinter({
    client,
    getServerDiagnostics: () => [],
    onAnalysisResult: (result) => published.push(result.version),
  });
  const view = { state: EditorState.create({ doc: 'asset "x" {\n' }) };
  return { linter, view, requests, published, release: gate.resolve };
}

test("live lint runs only the newest queued refresh and publishes its diagnostics", async () => {
  const { linter, view, requests, published, release } = delayedLinter();
  const first = linter.lint(view);
  view.state = view.state.update({ changes: { from: 0, insert: "# edit\n" } }).state;
  const pending = linter.lint(view);
  // A server refresh can supersede a queued lint without changing the document.
  view.state = view.state.update({ selection: { anchor: 8 } }).state;
  const latest = linter.lint(view);
  assert.equal(requests.length, 1);
  release();

  assert.deepEqual(await first, []);
  assert.deepEqual(await pending, []);
  assert.ok((await latest).some((d) => d.message.includes("E0001")));
  assert.equal(requests.length, 2);
  assert.equal(requests[1]?.source, view.state.doc.toString());
  assert.equal(requests[1]?.cursor_utf16, 8);
  assert.deepEqual(published, [requests[1]?.version]);
});

test("an edit invalidates live lint before the next debounced run starts", async () => {
  const { linter, view, published, release } = delayedLinter();
  const first = linter.lint(view);
  view.state = view.state.update({ changes: { from: view.state.doc.length, insert: "}" } }).state;
  release();

  assert.deepEqual(await first, []);
  assert.deepEqual(published, []);
});

test("an edit also invalidates a waiting request before it reaches the worker", async () => {
  const { linter, view, requests, published, release } = delayedLinter();
  const first = linter.lint(view);
  const pending = linter.lint(view);
  view.state = view.state.update({ changes: { from: view.state.doc.length, insert: "}" } }).state;
  release();

  assert.deepEqual(await first, []);
  assert.deepEqual(await pending, []);
  assert.equal(requests.length, 1);
  assert.deepEqual(published, []);
});

test("disposing live lint cancels queued work", async () => {
  const { linter, view, requests, published, release } = delayedLinter();
  const first = linter.lint(view);
  const pending = linter.lint(view);
  linter.dispose();
  release();

  assert.deepEqual(await first, []);
  assert.deepEqual(await pending, []);
  assert.deepEqual(await linter.lint(view), []);
  assert.equal(requests.length, 1);
  assert.deepEqual(published, []);
});

test("disposing an editor with a single in-flight lint silences its callback", async () => {
  const { linter, view, published, release } = delayedLinter();
  const first = linter.lint(view);
  linter.dispose();
  release();

  assert.deepEqual(await first, []);
  assert.deepEqual(published, []);
});

test("disposing releases same-document lint calls before the next editor publishes", async () => {
  const { linter, view, release, published } = delayedLinter();
  // CodeMirror still applies results when a reconfigured view has the same document.
  const visible: string[] = [];
  const first = linter.lint(view).then(() => visible.push("old"));
  const waiting = linter.lint(view).then(() => visible.push("queued"));
  linter.dispose();
  const next = createHclLiveLinter({
    client: new HclLspWorkerClient(),
    getServerDiagnostics: () => [],
  });
  const diagnostics = await next.lint(view);
  assert.ok(diagnostics.some((item) => item.message.includes("E0001")));
  visible.push("new");
  release();
  await Promise.all([first, waiting]);
  assert.equal(visible.at(-1), "new");
  assert.deepEqual(published, []);
});

test("a replacement editor continues the worker's revision sequence", async () => {
  const client = new HclLspWorkerClient();
  const view = { state: EditorState.create({ doc: 'asset "x" {\n' }) };
  const published: number[] = [];
  const mount = () => createHclLiveLinter({
    client,
    getServerDiagnostics: () => [],
    onAnalysisResult: (result) => published.push(result.version),
  });
  const first = mount();
  await first.lint(view);
  await first.lint(view);
  first.dispose();
  const diagnostics = await mount().lint(view);
  assert.ok(diagnostics.some((item) => item.message.includes("E0001")));
  assert.deepEqual(published, [1, 2, 3]);
});

test("a failed analysis releases the newest queued server refresh", async () => {
  const client = new HclLspWorkerClient();
  const calls: HclAnalyzeRequest[] = [];
  client.analyze = async (request) => {
    calls.push(request);
    if (calls.length === 1) throw new Error("analysis failed");
    return analyzeFallback(request);
  };
  const published: number[] = [];
  const linter = createHclLiveLinter({
    client,
    getServerDiagnostics: () => [],
    onAnalysisResult: (result) => published.push(result.version),
  });
  const view = { state: EditorState.create({ doc: 'asset "x" {\n' }) };
  const first = linter.lint(view);
  const pending = linter.lint(view);
  const latest = linter.lint(view);
  await assert.rejects(first, /analysis failed/);
  assert.deepEqual(await pending, []);
  assert.ok((await latest).some((item) => item.message.includes("E0001")));
  assert.equal(calls.length, 2);
  assert.deepEqual(published, [calls[1]?.version]);
});

test("Quick Fix checks small drafts immediately on a live worker without server diagnostics", async () => {
  for (const scenario of ["worker", "fallback", "server", "disposed", "large"]) {
    const padding = scenario === "large" ? "\n#" + "x".repeat(32_768) : "";
    const source = 'asset "a" {\n  chian = "base"\n}' + padding;
    const corrected = source.replace("chian", "chain");
    const client = new HclLspWorkerClient();
    client.getMode = () => scenario === "fallback" ? "fallback" : "wasm";
    client.analyze = async (request) => analyzeFallback(request);
    const checked: string[] = [];
    const view = {
      state: EditorState.create({ doc: source }),
      dispatch(spec: TransactionSpec) {
        this.state = this.state.update(spec).state;
      },
      focus() {},
      plugin: () => ({ force: () => checked.push(view.state.doc.toString()) }),
    };
    const linter = createHclLiveLinter({
      client,
      getServerDiagnostics: () => scenario === "server"
        ? [{ id: "s", code: "E1001", severity: "error", line: 1, col: 1, length: 1, message: "server", help: "" }]
        : [],
    });
    const [diagnostic] = await linter.lint(view);
    const action = diagnostic?.actions?.[0];
    assert.ok(diagnostic && action);
    if (scenario === "disposed") linter.dispose();
    action.apply(view as unknown as EditorView, diagnostic.from, diagnostic.to);
    assert.equal(view.state.doc.toString(), corrected);
    assert.deepEqual(checked, scenario === "worker" ? [corrected] : []);
    linter.dispose();
  }
});
