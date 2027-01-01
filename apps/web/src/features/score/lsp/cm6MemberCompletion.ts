import { autocompletion, completionStatus } from "@codemirror/autocomplete";
import { Compartment, EditorState, Transaction, type Extension } from "@codemirror/state";
import type { HclLspWorkerClient } from "./workerClient";

const WORD = /^[a-zA-Z0-9_.-]*$/;
const TYPING_DELAY = 100;

function isMemberTrigger(tr: Transaction): boolean {
  if (
    !tr.docChanged ||
    tr.annotation(Transaction.userEvent) !== "input.type" ||
    tr.newDoc.length > 32_768 ||
    tr.newSelection.ranges.length !== 1 ||
    !tr.newSelection.main.empty
  ) return false;
  const pos = tr.newSelection.main.head;
  if (pos === 0 || tr.newDoc.sliceString(pos - 1, pos) !== ".") return false;
  const line = tr.newDoc.lineAt(pos);
  if (
    pos !== line.to ||
    !/^[ \t]*[A-Za-z_][\w-]*[ \t]*=[ \t]*(?:asset|position)\.$/.test(line.text)
  ) return false;

  let changes = 0;
  let insertedDot = false;
  tr.changes.iterChanges((_from, _to, start, end) => {
    changes++;
    insertedDot = start === pos - 1 && end === pos;
  });
  return changes === 1 && insertedDot && completionStatus(tr.startState) !== "active";
}

/** Ask the existing source for members as soon as a reference starts. */
export function memberCompletionTiming(client: Pick<HclLspWorkerClient, "getMode">) {
  const timing = new Compartment();
  const normal: Extension = [];
  // Preserve the usual window before Enter and arrow keys act on the popup.
  const prompt = autocompletion({ activateOnTypingDelay: 0, interactionDelay: TYPING_DELAY + 75 });
  const extension = [
    timing.of(normal),
    EditorState.transactionExtender.of((tr) => {
      const current = timing.get(tr.startState);
      if (!tr.docChanged && !tr.selection) {
        // After Escape or an empty list, Ctrl-Space at the same cursor must
        // get its own normal keyboard interaction delay.
        if (current !== prompt || completionStatus(tr.startState) !== null) return null;
      }
      const next = isMemberTrigger(tr) && client.getMode() === "wasm" ? prompt : normal;
      return current === next ? null : { effects: timing.reconfigure(next) };
    }),
  ];

  function validFor(state: EditorState, explicit: boolean) {
    if (explicit || timing.get(state) !== prompt) return WORD;
    // If the user keeps typing immediately, request the new prefix as usual.
    // The worker's prefix match is narrower than CodeMirror's fuzzy filter.
    const ready = Date.now() + TYPING_DELAY;
    return (text: string) => Date.now() >= ready && WORD.test(text);
  }

  return { extension, validFor };
}
