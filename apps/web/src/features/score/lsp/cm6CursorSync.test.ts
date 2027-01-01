import assert from "node:assert/strict";
import test from "node:test";
import { EditorSelection, EditorState } from "@codemirror/state";
import { createHclCursorSync } from "./cm6Extensions";

function cursorSync() {
  const offsets: number[] = [];
  const sync = createHclCursorSync((offset) => offsets.push(offset));
  const state = EditorState.create({ doc: 'position "root" {}' });
  function move(head: number, anchor = head) {
    sync.update({
      selectionSet: true,
      docChanged: false,
      state: state.update({ selection: { anchor, head } }).state,
    });
  }
  return { ...sync, move, state, offsets };
}

test("an isolated caret move highlights once and a burst also publishes its final offset", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { move, offsets } = cursorSync();
  move(2);
  assert.deepEqual(offsets, [2]);
  t.mock.timers.tick(80);
  assert.deepEqual(offsets, [2]);

  move(3);
  move(4);
  t.mock.timers.tick(60);
  move(5);
  t.mock.timers.tick(79);
  assert.deepEqual(offsets, [2, 3]);
  t.mock.timers.tick(1);
  assert.deepEqual(offsets, [2, 3, 5]);
});

test("typing, range selections and multiple cursors retain the trailing delay", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { move, update, offsets, state } = cursorSync();
  const edited = state.update({ changes: { from: 0, insert: "#" }, selection: { anchor: 1 } });
  update({ state: edited.state, docChanged: true, selectionSet: true });
  move(2);
  assert.deepEqual(offsets, []);
  t.mock.timers.tick(80);
  assert.deepEqual(offsets, [2]);

  move(4, 2);
  assert.deepEqual(offsets, [2]);
  t.mock.timers.tick(80);
  const multi = EditorState.create({
    doc: state.doc,
    extensions: [EditorState.allowMultipleSelections.of(true)],
    selection: EditorSelection.create([EditorSelection.cursor(1), EditorSelection.cursor(3)]),
  });
  update({ state: multi, selectionSet: true, docChanged: false });
  assert.deepEqual(offsets, [2, 4]);
  t.mock.timers.tick(80);
  assert.deepEqual(offsets, [2, 4, 1]);
});

test("unrelated updates leave the timer alone and disposal cancels it", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { move, update, dispose, offsets, state } = cursorSync();
  move(1, 0);
  t.mock.timers.tick(60);
  update({ state, selectionSet: false, docChanged: false });
  t.mock.timers.tick(20);
  assert.deepEqual(offsets, [1]);
  move(2);
  move(3);
  dispose();
  t.mock.timers.tick(80);
  assert.deepEqual(offsets, [1, 2]);
});
