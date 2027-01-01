import assert from "node:assert/strict";
import test from "node:test";
import { insertNewlineAndIndent } from "@codemirror/commands";
import { EditorState, type Transaction } from "@codemirror/state";
import { EditorView, type ViewUpdate } from "@codemirror/view";
import { createHclLiveLinter, createHclLspExtensions } from "./cm6Extensions";
import { HclLspWorkerClient } from "./workerClient";

function editor(scenario = "ready") {
  const client = new HclLspWorkerClient();
  client.getMode = () => scenario === "fallback" ? "fallback" : "wasm";
  const options = {
    client,
    getServerDiagnostics: () => scenario === "server"
      ? [{ id: "s", code: "E1001", severity: "error" as const, line: 1, col: 1, length: 1, message: "server", help: "" }]
      : [],
  };
  const doc = 'asset "a" {\n  chain = "base"\n}' + (scenario === "large" ? " ".repeat(32_768) : "");
  let checks = 0;
  const plugin = { ...createHclLiveLinter(options), force: () => { checks++; } };
  const view = {
    state: EditorState.create({
      doc,
      selection: { anchor: doc.indexOf("\n}") },
      extensions: createHclLspExtensions(options),
    }),
    composing: scenario === "composing",
    hasFocus: true,
    plugin: () => plugin,
  };
  function notify(tr?: Transaction) {
    const startState = view.state;
    view.state = tr?.state ?? startState;
    const update = {
      view,
      startState,
      state: view.state,
      transactions: tr ? [tr] : [],
      docChanged: !!tr?.docChanged,
      selectionSet: !!tr?.selection,
      focusChanged: !tr,
    } as unknown as ViewUpdate;
    for (const listener of view.state.facet(EditorView.updateListener)) listener(update);
  }
  return {
    type(userEvent = "input.type") {
      notify(view.state.update(view.state.replaceSelection("x"), { userEvent }));
    },
    enter: () => insertNewlineAndIndent({ state: view.state, dispatch: notify }),
    move(anchor: number, userEvent?: string) {
      notify(view.state.update({ selection: { anchor }, userEvent }));
    },
    blur() {
      view.hasFocus = false;
      notify();
    },
    checks: () => checks,
  };
}

test("leaving a line flushes pending typing once, including Enter with indentation", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const e = editor();
  e.type();
  e.type();
  e.move(16, "select");
  assert.equal(e.checks(), 0);
  e.enter();
  t.mock.timers.tick(50);
  assert.equal(e.checks(), 1);
  for (const event of ["select", "select.pointer"]) {
    const edited = editor();
    edited.type();
    edited.move(0, event);
    assert.equal(edited.checks(), 1);
  }
  const blurred = editor();
  blurred.type();
  blurred.blur();
  assert.equal(blurred.checks(), 1);
});

test("a repeated Enter or immediate next edit cancels the early check", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const repeat of [true, false]) {
    const e = editor();
    e.type();
    e.enter();
    t.mock.timers.tick(20);
    if (repeat) e.enter();
    else e.type();
    t.mock.timers.tick(50);
    assert.equal(e.checks(), 0);
  }
});

test("navigation without typing, replacement edits and guarded drafts stay debounced", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const clean = editor();
  clean.move(0, "select");
  clean.enter();
  t.mock.timers.tick(50);
  clean.blur();
  assert.equal(clean.checks(), 0);
  const replaced = editor();
  replaced.type();
  replaced.move(0);
  replaced.type("undo");
  replaced.enter();
  t.mock.timers.tick(50);
  assert.equal(replaced.checks(), 0);
  for (const scenario of ["fallback", "server", "large", "composing"]) {
    const e = editor(scenario);
    e.type();
    e.move(0, "select");
    e.type();
    e.enter();
    t.mock.timers.tick(50);
    e.type();
    e.blur();
    assert.equal(e.checks(), 0, scenario);
  }
});
