"use client";

/**
 * CodeMirror 6 HCL Editor with Strict Geist Mono Typography & Monochrome-by-Weight Syntax
 * (ADR-026 / SPEC-10 §6.5).
 *
 * - Enforces `var(--font-mono)` on `.cm-scroller`, `.cm-content`, and `.cm-gutters`.
 * - Responsive editing surface with a keyboard-accessible scroll region.
 * - `EditorView.lineWrapping`: SHA-256 pins and addresses wrap instead of silently clipping.
 * - Inline `miette`-style error/warning underlines.
 * - Optional `focusLine`: ice `cm-focus-target` line decoration (`var(--focus-line-wash)`), scrolled into view
 *   (used by `/score?step=<id>` deep links from the Review Desk HazardSlab).
 */

import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Annotation, Compartment, EditorState, Prec, Transaction } from "@codemirror/state";
import {
  Decoration,
  type DecorationSet,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  ViewPlugin,
  type ViewUpdate,
} from "@codemirror/view";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { forceLinting } from "@codemirror/lint";
import type { HclDiagnosticItem } from "@/lib/api/types";
import {
  createHclLspExtensions,
  glacierLspTheme,
  refreshServerDiagnosticsEffect,
} from "@/features/score/lsp/cm6Extensions";
import type { DefinitionLocationDto, HclAnalyzeResponse } from "@/features/score/lsp/types";
import type { HclLspWorkerClient } from "@/features/score/lsp/workerClient";

const externalValue = Annotation.define<boolean>();

const HCL_KEYWORDS = new Set([
  "workspace",
  "module",
  "provider",
  "strategy",
  "recipe",
  "intent",
  "guard",
  "return_allocation",
  "for_each",
  "invariants",
  "locals",
  "variable",
  "output",
  "target",
  "account",
  "venue",
  "asset",
  "protocol",
  "contract",
  "template",
  "policy",
  "position",
  "action",
  "read",
  "use",
  "discovery",
  "true",
  "false",
  "null",
]);

function findCommentStart(text: string): number {
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "#") {
      return i;
    } else if (ch === "/" && text[i + 1] === "/") {
      return i;
    }
  }
  return text.length;
}

function buildMonochromeDecorations(view: EditorView): DecorationSet {
  const ranges: { from: number; to: number; deco: Decoration }[] = [];
  const doc = view.state.doc;

  for (let lineNo = 1; lineNo <= doc.lines; lineNo++) {
    const line = doc.line(lineNo);
    const text = line.text;
    const commentStart = findCommentStart(text);
    const codePart = text.slice(0, commentStart);

    const tokenRe = /"(?:\\.|[^"\\])*"|\b[a-zA-Z_][a-zA-Z0-9_]*\b|\b\d+(?:\.\d+)?\b/g;
    let match: RegExpExecArray | null = tokenRe.exec(codePart);
    while (match !== null) {
      const tok = match[0];
      const from = line.from + match.index;
      const to = from + tok.length;

      if (tok.startsWith('"')) {
        ranges.push({
          from,
          to,
          deco: Decoration.mark({
            attributes: {
              style: "color: var(--ink-2);",
            },
          }),
        });
      } else if (HCL_KEYWORDS.has(tok)) {
        ranges.push({
          from,
          to,
          deco: Decoration.mark({
            attributes: { style: "color: var(--hcl-keyword); font-weight: 500;" },
          }),
        });
      } else if (/^\d/.test(tok)) {
        ranges.push({
          from,
          to,
          deco: Decoration.mark({
            attributes: { style: "color: var(--ink); font-variant-numeric: tabular-nums;" },
          }),
        });
      }
      match = tokenRe.exec(codePart);
    }

    if (commentStart < text.length) {
      ranges.push({
        from: line.from + commentStart,
        to: line.to,
        deco: Decoration.mark({ attributes: { style: "color: var(--ink-2);" } }),
      });
    }
  }

  return Decoration.set(ranges.map((r) => r.deco.range(r.from, r.to)), true);
}

const monochromeHclPlugin = ViewPlugin.fromClass(
  class {
    decorations: DecorationSet;
    constructor(view: EditorView) {
      this.decorations = buildMonochromeDecorations(view);
    }
    update(update: ViewUpdate) {
      if (update.docChanged || update.viewportChanged) {
        this.decorations = buildMonochromeDecorations(update.view);
      }
    }
  },
  { decorations: (v) => v.decorations },
);

function buildDiagnosticPlugin(diagnostics: readonly HclDiagnosticItem[]) {
  return ViewPlugin.fromClass(
    class {
      decorations: DecorationSet;
      constructor(view: EditorView) {
        this.decorations = this.compute(view);
      }
      update(update: ViewUpdate) {
        if (update.docChanged) {
          this.decorations = this.compute(update.view);
        }
      }
      compute(view: EditorView): DecorationSet {
        const decos: { from: number; to: number; deco: Decoration }[] = [];
        for (const d of diagnostics) {
          const safeLine = Math.min(Math.max(1, d.line), view.state.doc.lines);
          const line = view.state.doc.line(safeLine);
          const from = Math.min(line.from + Math.max(0, d.col - 1), line.to);
          const to = Math.min(Math.max(from + 1, from + d.length), line.to);
          if (from < to) {
            const underline =
              d.severity === "error"
                ? "text-decoration: underline wavy var(--ember-ink); background: var(--ember-wash);"
                : "text-decoration: underline dotted var(--saffron-ink); background: var(--saffron-wash);";
            decos.push({
              from,
              to,
              deco: Decoration.mark({ attributes: { style: underline } }),
            });
          }
        }
        return Decoration.set(decos.map((x) => x.deco.range(x.from, x.to)), true);
      }
    },
    { decorations: (v) => v.decorations },
  );
}

const glacierTheme = EditorView.theme({
  "&": {
    backgroundColor: "var(--sheet)",
    color: "var(--ink)",
    fontFamily: "var(--font-mono)",
    fontSize: ".8125rem",
  },
  ".cm-scroller": {
    fontFamily: "var(--font-mono)",
    lineHeight: "1.25rem",
  },
  ".cm-content": {
    caretColor: "var(--signal-ink)",
    fontFamily: "var(--font-mono)",
  },
  ".cm-activeLine": {
    backgroundColor: "var(--signal-wash)",
  },
  ".cm-activeLineGutter": {
    backgroundColor: "var(--signal-wash)",
    color: "var(--ink)",
  },
  ".cm-gutters": {
    backgroundColor: "var(--well)",
    color: "var(--ink-2)",
    borderInlineEnd: "1px solid var(--rule)",
    fontFamily: "var(--font-mono)",
  },
});

function buildFocusLinePlugin(focusLine: number | null) {
  return ViewPlugin.fromClass(
    class {
      decorations: DecorationSet;
      constructor(view: EditorView) {
        this.decorations = this.compute(view);
      }
      update(update: ViewUpdate) {
        if (update.docChanged) {
          this.decorations = this.compute(update.view);
        }
      }
      compute(view: EditorView): DecorationSet {
        if (focusLine === null || focusLine < 1 || focusLine > view.state.doc.lines) {
          return Decoration.none;
        }
        const line = view.state.doc.line(focusLine);
        return Decoration.set([Decoration.line({ class: "cm-focus-target" }).range(line.from)]);
      }
    },
    { decorations: (v) => v.decorations },
  );
}

export interface HclCodeMirrorProps {
  readonly value: string;
  readonly diagnostics: readonly HclDiagnosticItem[];
  readonly onChange: (next: string) => void;
  readonly recordExternalEdit?: boolean;
  /** 1-based line to highlight and scroll into view, or `null`. */
  readonly focusLine?: number | null;
  /** Imperative jump target (e.g. clicking a diagnostic `line:col` badge). */
  readonly jumpTo?: { readonly line: number; readonly col: number; readonly nonce: number } | null;
  /** Invoked on `Mod-Enter` (⌘↵ / Ctrl+↵). */
  readonly onCompileShortcut?: () => void;
  /** Invoked on `Mod-Shift-Enter` (⇧⌘↵ / Ctrl+Shift+↵). */
  readonly onSimulateShortcut?: () => void;
  /** Optional browser-only Rust WASM / fallback LSP client. Omitting preserves standalone Storybook mode. */
  readonly lspClient?: HclLspWorkerClient | null;
  /** Invoked whenever live WASM / fallback analysis returns a fresh diagnostics + DAG snapshot. */
  readonly onAnalysisResult?: (result: HclAnalyzeResponse) => void;
  /** Debounced UTF-16 caret offset for bidirectional Editor <-> Live Graph highlighting. */
  readonly onCursorOffsetChange?: (offset: number) => void;
  /** Invoked when F12 or Mod-Click resolves a symbol definition (local or external module). */
  readonly onDefinitionResolved?: (def: DefinitionLocationDto) => void;
  readonly contentAriaLabel?: string;
  readonly regionAriaLabel?: string;
}

export function HclCodeMirror({
  value,
  diagnostics,
  onChange,
  recordExternalEdit = false,
  focusLine = null,
  jumpTo = null,
  onCompileShortcut,
  onSimulateShortcut,
  lspClient = null,
  onAnalysisResult,
  onCursorOffsetChange,
  onDefinitionResolved,
  contentAriaLabel = "HCL strategy source editor",
  regionAriaLabel = "HCL strategy code editor",
}: HclCodeMirrorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const [diagnosticConfig] = useState(() => new Compartment());
  const [lspConfig] = useState(() => new Compartment());
  const [focusConfig] = useState(() => new Compartment());
  const [labelConfig] = useState(() => new Compartment());
  const initialValue = useRef(value);
  const diagnosticsRef = useRef(diagnostics);
  diagnosticsRef.current = diagnostics;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onCompileRef = useRef(onCompileShortcut);
  onCompileRef.current = onCompileShortcut;
  const onSimulateRef = useRef(onSimulateShortcut);
  onSimulateRef.current = onSimulateShortcut;
  const onAnalysisRef = useRef(onAnalysisResult);
  onAnalysisRef.current = onAnalysisResult;
  const onCursorOffsetRef = useRef(onCursorOffsetChange);
  onCursorOffsetRef.current = onCursorOffsetChange;
  const onDefResolvedRef = useRef(onDefinitionResolved);
  onDefResolvedRef.current = onDefinitionResolved;

  useLayoutEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const state = EditorState.create({
      doc: initialValue.current,
      extensions: [
        glacierTheme,
        glacierLspTheme,
        lineNumbers(),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        history(),
        Prec.high(
          keymap.of([
            {
              key: "Mod-Enter",
              run: () => {
                onCompileRef.current?.();
                return true;
              },
            },
            {
              key: "Mod-Shift-Enter",
              run: () => {
                onSimulateRef.current?.();
                return true;
              },
            },
          ]),
        ),
        lspConfig.of([]),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        EditorView.lineWrapping,
        monochromeHclPlugin,
        diagnosticConfig.of([]),
        focusConfig.of([]),
        labelConfig.of([]),
        EditorView.updateListener.of((update) => {
          if (update.transactions.some((tx) => tx.docChanged && !tx.annotation(externalValue))) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: host });
    view.scrollDOM.setAttribute("tabindex", "0");
    view.scrollDOM.setAttribute("role", "region");
    viewRef.current = view;
    // CodeMirror starts with estimated line heights. Paint line numbers only
    // after it has measured the actual wrapped lines in the reserved gutter.
    view.requestMeasure({
      read: () => undefined,
      write: () => view.dom.dataset.measured = "true",
    });

    return () => {
      view.destroy();
      viewRef.current = null;
    };
  }, [diagnosticConfig, focusConfig, labelConfig, lspConfig]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (!lspClient) {
      view.dispatch({ effects: lspConfig.reconfigure([]) });
      return;
    }
    const extensions = createHclLspExtensions({
      client: lspClient,
      getServerDiagnostics: () => diagnosticsRef.current,
      onAnalysisResult: (res) => onAnalysisRef.current?.(res),
      onCursorOffsetChange: (offset) => onCursorOffsetRef.current?.(offset),
      onDefinitionResolved: (def) => onDefResolvedRef.current?.(def),
    });
    view.dispatch({ effects: lspConfig.reconfigure(extensions) });
    forceLinting(view);
  }, [lspClient, lspConfig]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      const changes = recordExternalEdit && value.endsWith(current)
        ? { from: 0, insert: value.slice(0, value.length - current.length) }
        : { from: 0, to: current.length, insert: value };
      view.dispatch({
        changes,
        annotations: [externalValue.of(true), Transaction.addToHistory.of(recordExternalEdit)],
      });
    }
  }, [value, recordExternalEdit]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (lspClient) {
      view.dispatch({
        effects: [
          diagnosticConfig.reconfigure([]),
          refreshServerDiagnosticsEffect.of(null),
        ],
      });
    } else {
      view.dispatch({ effects: diagnosticConfig.reconfigure(buildDiagnosticPlugin(diagnostics)) });
    }
  }, [diagnosticConfig, diagnostics, lspClient]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({ effects: focusConfig.reconfigure(buildFocusLinePlugin(focusLine)) });
    if (focusLine !== null && focusLine >= 1 && focusLine <= view.state.doc.lines && !view.hasFocus) {
      const target = view.state.doc.line(focusLine);
      view.dispatch({ effects: EditorView.scrollIntoView(target.from, { y: "center" }) });
    }
  }, [focusConfig, focusLine]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view || !jumpTo) return;
    const safeLine = Math.min(Math.max(1, jumpTo.line), view.state.doc.lines);
    const targetLine = view.state.doc.line(safeLine);
    const pos = Math.min(targetLine.from + Math.max(0, jumpTo.col - 1), targetLine.to);
    view.dispatch({
      selection: { anchor: pos },
      effects: EditorView.scrollIntoView(pos, { y: "center" }),
    });
    view.focus();
  }, [jumpTo]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.scrollDOM.setAttribute("aria-label", regionAriaLabel);
    view.dispatch({ effects: labelConfig.reconfigure(EditorView.contentAttributes.of({ "aria-label": contentAriaLabel })) });
  }, [labelConfig, contentAriaLabel, regionAriaLabel]);

  return (
    <div
      ref={hostRef}
      data-testid="score-codemirror-editor"
      className="glacier-cm-host h-96 w-full overflow-hidden rounded-xl border border-rule bg-sheet sm:h-136"
    />
  );
}
