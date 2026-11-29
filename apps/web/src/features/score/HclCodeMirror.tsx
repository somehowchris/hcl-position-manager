"use client";

/**
 * CodeMirror 6 HCL Editor with Strict Geist Mono Typography & Monochrome-by-Weight Syntax
 * (ADR-026 / SPEC-10 §6.5).
 *
 * - Enforces `var(--font-mono)` on `.cm-scroller`, `.cm-content`, and `.cm-gutters`.
 * - Tall viewport-filling container (`h-136` = 544px) with keyboard-accessible scroll region.
 * - `EditorView.lineWrapping`: SHA-256 pins and addresses wrap instead of silently clipping.
 * - Inline `miette`-style error/warning underlines.
 * - Optional `focusLine`: saffron `cm-focus-target` line decoration, scrolled into view
 *   (used by `/score?step=<id>` deep links from the Review Desk HazardSlab).
 */

import React, { useEffect, useRef } from "react";
import { EditorState } from "@codemirror/state";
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
import type { HclDiagnosticItem } from "@/lib/api/types";

const HCL_KEYWORDS = new Set([
  "workspace",
  "module",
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
]);

function buildMonochromeDecorations(view: EditorView): DecorationSet {
  const ranges: { from: number; to: number; deco: Decoration }[] = [];
  const doc = view.state.doc;

  for (let lineNo = 1; lineNo <= doc.lines; lineNo++) {
    const line = doc.line(lineNo);
    const text = line.text;
    const trimmed = text.trimStart();

    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      ranges.push({
        from: line.from,
        to: line.to,
        deco: Decoration.mark({ attributes: { style: "color: var(--ink-3);" } }),
      });
      continue;
    }

    const tokenRe = /"[^"]*"|\b[a-zA-Z_][a-zA-Z0-9_]*\b|\b\d+(?:\.\d+)?\b/g;
    let match: RegExpExecArray | null = tokenRe.exec(text);
    while (match !== null) {
      const tok = match[0];
      const from = line.from + match.index;
      const to = from + tok.length;

      if (tok.startsWith('"')) {
        ranges.push({
          from,
          to,
          deco: Decoration.mark({ attributes: { style: "color: var(--lagoon-ink);" } }),
        });
      } else if (HCL_KEYWORDS.has(tok)) {
        ranges.push({
          from,
          to,
          deco: Decoration.mark({
            attributes: { style: "color: var(--glacier); font-weight: 500;" },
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
      match = tokenRe.exec(text);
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
    fontSize: "13px",
  },
  ".cm-scroller": {
    fontFamily: "var(--font-mono)",
    lineHeight: "1.55",
  },
  ".cm-content": {
    caretColor: "var(--glacier)",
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
    backgroundColor: "var(--paper)",
    color: "var(--ink-3)",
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
  /** 1-based line to highlight and scroll into view, or `null`. */
  readonly focusLine?: number | null;
  readonly contentAriaLabel?: string;
  readonly regionAriaLabel?: string;
}

export function HclCodeMirror({
  value,
  diagnostics,
  onChange,
  focusLine = null,
  contentAriaLabel = "HCL strategy source editor",
  regionAriaLabel = "HCL strategy code editor",
}: HclCodeMirrorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const state = EditorState.create({
      doc: value,
      extensions: [
        glacierTheme,
        lineNumbers(),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        history(),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        EditorView.lineWrapping,
        monochromeHclPlugin,
        buildDiagnosticPlugin(diagnostics),
        buildFocusLinePlugin(focusLine),
        EditorView.contentAttributes.of({
          "aria-label": contentAriaLabel,
        }),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: host });
    view.scrollDOM.setAttribute("tabindex", "0");
    view.scrollDOM.setAttribute("role", "region");
    view.scrollDOM.setAttribute("aria-label", regionAriaLabel);
    viewRef.current = view;

    if (focusLine !== null && focusLine >= 1 && focusLine <= view.state.doc.lines) {
      const target = view.state.doc.line(focusLine);
      view.dispatch({ effects: EditorView.scrollIntoView(target.from, { y: "center" }) });
    }

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Rebuild cleanly when diagnostics or the focus target change so decorations stay exact
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [diagnostics, focusLine, contentAriaLabel, regionAriaLabel]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  return (
    <div
      ref={hostRef}
      data-testid="score-codemirror-editor"
      className="glacier-cm-host h-136 w-full overflow-hidden rounded-xl border border-rule bg-sheet"
    />
  );
}
