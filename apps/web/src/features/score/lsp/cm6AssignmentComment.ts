import { forceLinting } from "@codemirror/lint";
import { Transaction } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import type { HclLspExtensionOptions } from "./cm6Extensions";

// Adding or removing a leading # can disable or restore a whole assignment
// in one keystroke. This is only a scheduling hint. The worker still parses
// the full document, including any surrounding heredoc or block comment.
function togglesAssignment(tr: Transaction): boolean {
  const event = tr.annotation(Transaction.userEvent);
  const adding = event === "input.type";
  if (!adding && event !== "delete.backward" && event !== "delete.forward") return false;
  const before = tr.startState.doc;
  if (
    tr.startState.selection.ranges.length !== 1 ||
    !tr.startState.selection.main.empty ||
    before.length > 32_768 ||
    tr.newDoc.length > 32_768 ||
    tr.newDoc.length !== before.length + (adding ? 1 : -1)
  ) return false;

  let toggled = false;
  let count = 0;
  tr.changes.iterChangedRanges((from, to, start, end) => {
    count++;
    if (count !== 1 || to - from + end - start !== 1) return;
    const doc = adding ? tr.newDoc : before;
    const at = adding ? start : from;
    if (doc.sliceString(at, at + 1) !== "#") return;
    const line = doc.lineAt(at);
    const offset = at - line.from;
    toggled = /^[ \t]*$/.test(line.text.slice(0, offset)) &&
      /^#[ \t]*[A-Za-z_][A-Za-z_0-9-]*[ \t]*=[ \t]*[^ \t=]/.test(line.text.slice(offset));
  });
  return count === 1 && toggled;
}

export function checkAssignmentComment({ client, getServerDiagnostics }: HclLspExtensionOptions) {
  return EditorView.updateListener.of(({ docChanged, transactions, view }) => {
    if (
      docChanged &&
      transactions.length === 1 &&
      !view.composing &&
      togglesAssignment(transactions[0]!) &&
      client.getMode() === "wasm" &&
      getServerDiagnostics().length === 0
    ) {
      forceLinting(view);
    }
  });
}
