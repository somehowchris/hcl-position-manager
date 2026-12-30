import assert from "node:assert/strict";
import test from "node:test";
import { EditorState } from "@codemirror/state";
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
