/**
 * CodeMirror 6 LSP Extensions for `/score`:
 * - Live `@codemirror/lint` (`linter` 150ms + `lintGutter` 250ms, `autoPanel: false`)
 * - Pure OKLCH theme overrides eliminating ALL CM6 default hex SVG squiggles & markers
 * - `@codemirror/autocomplete` (`activateOnTyping`, monochrome kind badges, ZERO `Tab` trap)
 * - `hoverTooltip` (300ms) with resolved symbol metadata & BigInt wei decimal scaling
 * - Go-to-Definition (`F12` + `Mod-Click`) with `.cm-def-flash`
 * - Debounced caret -> graph cursor sync (`~80ms`)
 */

import {
  acceptCompletion,
  autocompletion,
  closeCompletion,
  moveCompletionSelection,
  startCompletion,
  type Completion,
  type CompletionContext,
  type CompletionResult,
} from "@codemirror/autocomplete";
import {
  forceLinting,
  lintGutter,
  linter,
  type Action as LintAction,
  type Diagnostic as CmDiagnostic,
} from "@codemirror/lint";
import { StateEffect, StateField, Transaction, type Extension } from "@codemirror/state";
import {
  Decoration,
  EditorView,
  hoverTooltip,
  keymap,
  tooltips,
  ViewPlugin,
  type DecorationSet,
  type Tooltip,
} from "@codemirror/view";
import type { HclDiagnosticItem } from "@/lib/api/types";
import type {
  CompletionKind,
  DefinitionLocationDto,
  HclAnalyzeResponse,
  IntelDiagnosticDto,
} from "./types";
import { clampSpanToDoc, lineColToUtf16Offset } from "./utf16";
import type { HclLspWorkerClient } from "./workerClient";

const SVG_NS = "http://www.w3.org/2000/svg";

const COMPLETION_KIND_BADGE: Record<CompletionKind, string> = {
  block: "BLK",
  attribute: "ATTR",
  value: "VAL",
  function: "FN",
  asset: "AST",
  position: "POS",
  module: "MOD",
  contract: "CTR",
  method: "MTD",
  template: "TPL",
  param: "PRM",
  variable: "VAR",
  local: "LOC",
  action: "ACT",
};

function createSeverityGlyphSvg(severity: "error" | "warning" | "info"): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", `cm-hpm-diag-glyph cm-hpm-diag-glyph-${severity}`);

  if (severity === "error") {
    const rect = document.createElementNS(SVG_NS, "rect");
    rect.setAttribute("x", "3.2");
    rect.setAttribute("y", "3.2");
    rect.setAttribute("width", "13.6");
    rect.setAttribute("height", "13.6");
    rect.setAttribute("rx", "2.5");
    rect.setAttribute("stroke", "currentColor");
    rect.setAttribute("stroke-width", "1.6");
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", "M7.3 7.3L12.7 12.7M12.7 7.3L7.3 12.7");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "1.6");
    path.setAttribute("stroke-linecap", "round");
    svg.append(rect, path);
  } else if (severity === "warning") {
    const tri = document.createElementNS(SVG_NS, "path");
    tri.setAttribute("d", "M10 3L17.4 16H2.6L10 3Z");
    tri.setAttribute("stroke", "currentColor");
    tri.setAttribute("stroke-width", "1.6");
    tri.setAttribute("stroke-linejoin", "round");
    const stem = document.createElementNS(SVG_NS, "line");
    stem.setAttribute("x1", "10");
    stem.setAttribute("y1", "7.8");
    stem.setAttribute("x2", "10");
    stem.setAttribute("y2", "11.6");
    stem.setAttribute("stroke", "currentColor");
    stem.setAttribute("stroke-width", "1.6");
    stem.setAttribute("stroke-linecap", "round");
    const dot = document.createElementNS(SVG_NS, "circle");
    dot.setAttribute("cx", "10");
    dot.setAttribute("cy", "13.8");
    dot.setAttribute("r", "1");
    dot.setAttribute("fill", "currentColor");
    svg.append(tri, stem, dot);
  } else {
    const circle = document.createElementNS(SVG_NS, "circle");
    circle.setAttribute("cx", "10");
    circle.setAttribute("cy", "10");
    circle.setAttribute("r", "6.5");
    circle.setAttribute("stroke", "currentColor");
    circle.setAttribute("stroke-width", "1.5");
    circle.setAttribute("stroke-dasharray", "2.8 2.4");
    svg.append(circle);
  }

  return svg;
}

function buildDiagnosticDom(diag: {
  readonly code: string;
  readonly severity: "error" | "warning" | "info";
  readonly message: string;
  readonly help: string | null;
}): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = `cm-hpm-diag cm-hpm-diag-${diag.severity}`;

  const head = document.createElement("div");
  head.className = "cm-hpm-diag-head";
  head.append(createSeverityGlyphSvg(diag.severity));

  const codeEl = document.createElement("span");
  codeEl.className = "cm-hpm-diag-code";
  codeEl.textContent = diag.code;
  head.append(codeEl);

  const msgEl = document.createElement("div");
  msgEl.className = "cm-hpm-diag-msg";
  msgEl.textContent = diag.message;

  wrap.append(head, msgEl);

  if (diag.help && diag.help.trim().length > 0) {
    const helpEl = document.createElement("div");
    helpEl.className = "cm-hpm-diag-help";
    helpEl.textContent = diag.help;
    wrap.append(helpEl);
  }

  return wrap;
}

export function buildLineStarts(source: string): number[] {
  const starts = [0];
  let pos = 0;
  while (true) {
    const nl = source.indexOf("\n", pos);
    if (nl === -1) break;
    starts.push(nl + 1);
    pos = nl + 1;
  }
  return starts;
}

// Match the string scanner even for fractional, non-finite or missing wire values.
function diagnosticLineNumber(line: number, lines: number): number {
  const target = Math.ceil(line);
  return Number.isNaN(target) ? 1 : Math.max(1, Math.min(target, lines));
}

export function lineColFromStarts(
  source: string,
  lineStarts: readonly number[],
  line: number,
  col: number,
): number {
  const targetCol = Math.max(1, col);
  const lineIndex = diagnosticLineNumber(line, lineStarts.length) - 1;
  const lineStart = lineStarts[lineIndex] ?? 0;
  const nextLineStart = lineStarts[lineIndex + 1];
  let lineEnd = source.length;
  if (nextLineStart !== undefined) {
    const nlIdx = nextLineStart - 1;
    lineEnd = nlIdx > lineStart && source.charCodeAt(nlIdx - 1) === 0x0d ? nlIdx - 1 : nlIdx;
  }
  return Math.min(lineStart + (targetCol - 1), lineEnd);
}

export function toCmDiagnostics(
  doc: string | CmDocLike,
  liveDiags: readonly IntelDiagnosticDto[],
  serverDiags: readonly HclDiagnosticItem[],
): CmDiagnostic[] {
  const docLength = doc.length;
  const result: CmDiagnostic[] = [];
  const seen = new Set<string>();

  let docText: string | undefined;
  for (const d of liveDiags) {
    const dedupeKey = `${d.code}:${d.span.line}:${d.span.col}`;
    seen.add(dedupeKey);
    docText ??= typeof doc === "string" ? doc : getCachedDocText(doc);
    const { from, to } = clampSpanToDoc(d.span, docLength, docText);
    const actions: LintAction[] = d.quick_fixes
      .filter((qf) => qf.edits.length > 0)
      .map((qf) => ({
        name: qf.title,
        apply: (view: EditorView) => {
          const currentLen = view.state.doc.length;
          const currentText = getCachedDocText(view.state.doc);
          const changes = qf.edits.map((edit) => {
            const clamped = clampSpanToDoc(edit.span, currentLen, currentText);
            // Zero-width insertions use exact start_utf16 when start_utf16 === end_utf16
            const isInsert = edit.span.start_utf16 === edit.span.end_utf16;
            return {
              from: clamped.from,
              to: isInsert ? clamped.from : clamped.to,
              insert: edit.replacement,
            };
          });
          view.dispatch({ changes });
          view.focus();
        },
      }));

    result.push({
      from,
      to,
      severity: d.severity,
      message: `${d.hpm_code}: ${d.message}`,
      renderMessage: () =>
        buildDiagnosticDom({
          code: d.hpm_code,
          severity: d.severity,
          message: d.message,
          help: d.help,
        }),
      actions: actions.length > 0 ? actions : undefined,
    });
  }

  let lineStarts: number[] | null = null;
  for (const sd of serverDiags) {
    const normalizedCode = sd.code.replace(/^HPM-/, "");
    const dedupeKey = `${normalizedCode}:${sd.line}:${sd.col}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    let from: number;
    if (typeof doc !== "string") {
      const line = doc.line(diagnosticLineNumber(sd.line, doc.lines));
      // Text.of can retain a CR before the LF separator. A final lone CR is content.
      const end = line.to < docLength && line.text.endsWith("\r") ? line.to - 1 : line.to;
      from = Math.min(line.from + (Math.max(1, sd.col) - 1), end);
    } else if (serverDiags.length > 1) {
      lineStarts ??= buildLineStarts(doc);
      from = lineColFromStarts(doc, lineStarts, sd.line, sd.col);
    } else {
      from = lineColToUtf16Offset(doc, sd.line, sd.col);
    }
    const to = Math.min(docLength, Math.max(from, from + Math.max(1, sd.length)));
    const hpmCode = sd.code.startsWith("HPM-") ? sd.code : `HPM-${sd.code}`;

    result.push({
      from,
      to,
      severity: sd.severity,
      message: `${hpmCode}: ${sd.message}`,
      renderMessage: () =>
        buildDiagnosticDom({
          code: hpmCode,
          severity: sd.severity,
          message: sd.message,
          help: sd.help || null,
        }),
    });
  }

  return result;
}

// Temporary Go-to-Definition line flash decoration
const setDefFlashEffect = StateEffect.define<number | null>();

/** Dispatched when explicit server `Compile` diagnostics change so live lint merges immediately. */
export const refreshServerDiagnosticsEffect = StateEffect.define<null>();

const defFlashField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(value, tr) {
    let next = value.map(tr.changes);
    for (const effect of tr.effects) {
      if (effect.is(setDefFlashEffect)) {
        if (effect.value === null) {
          next = Decoration.none;
        } else {
          const line = tr.state.doc.lineAt(Math.max(0, Math.min(effect.value, tr.state.doc.length)));
          next = Decoration.set([Decoration.line({ class: "cm-def-flash" }).range(line.from)]);
        }
      }
    }
    return next;
  },
  provide: (field) => EditorView.decorations.from(field),
});

/**
 * Pure OKLCH CodeMirror 6 theme overriding all CM6 default hex SVG squiggles,
 * gutter markers, diagnostic borders, and autocomplete selection backgrounds.
 */
export const glacierLspTheme: Extension = EditorView.theme({
  ".cm-lintRange": {
    backgroundImage: "none",
    paddingBottom: "0",
  },
  ".cm-lintRange-error": {
    backgroundImage: "none",
    backgroundColor: "var(--ember-wash)",
    textDecoration: "underline wavy var(--ember-ink)",
    textUnderlineOffset: "3px",
    textDecorationThickness: "1.25px",
  },
  ".cm-lintRange-warning": {
    backgroundImage: "none",
    backgroundColor: "var(--saffron-wash)",
    textDecoration: "underline dotted var(--saffron-ink)",
    textUnderlineOffset: "3px",
    textDecorationThickness: "1.25px",
  },
  ".cm-lintRange-info": {
    backgroundImage: "none",
    textDecoration: "underline dotted var(--ink-3)",
    textUnderlineOffset: "3px",
  },
  ".cm-lintRange-hint": {
    backgroundImage: "none",
    textDecoration: "underline dotted var(--ink-3)",
    textUnderlineOffset: "3px",
  },
  ".cm-lintRange-active": {
    backgroundColor: "var(--viz-selection)",
  },
  ".cm-lintPoint:after": {
    borderBottomColor: "var(--ember-ink)",
  },
  ".cm-lintPoint-warning:after": {
    borderBottomColor: "var(--saffron-ink)",
  },
  ".cm-lintPoint-info:after": {
    borderBottomColor: "var(--ink-2)",
  },
  ".cm-lintPoint-hint:after": {
    borderBottomColor: "var(--ink-2)",
  },
  ".cm-gutter-lint": {
    width: "1.45rem",
  },
  ".cm-gutter-lint .cm-gutterElement": {
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    padding: "0 2px",
  },
  ".cm-lint-marker": {
    width: "13px",
    height: "13px",
    display: "inline-block",
    verticalAlign: "middle",
  },
  ".cm-lint-marker-error": {
    content: "none",
    backgroundColor: "var(--ember-ink)",
    maskImage:
      'url(\'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><rect x="3" y="3" width="14" height="14" rx="2.5" fill="none" stroke="black" stroke-width="2"/><path d="M7.2 7.2L12.8 12.8M12.8 7.2L7.2 12.8" stroke="black" stroke-width="2" stroke-linecap="round"/></svg>\')',
    maskRepeat: "no-repeat",
    maskPosition: "center",
    maskSize: "contain",
  },
  ".cm-lint-marker-warning": {
    content: "none",
    backgroundColor: "var(--saffron-ink)",
    maskImage:
      'url(\'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="M10 3L17.4 16H2.6L10 3Z" fill="none" stroke="black" stroke-width="2" stroke-linejoin="round"/><line x1="10" y1="7.8" x2="10" y2="11.6" stroke="black" stroke-width="2" stroke-linecap="round"/><circle cx="10" cy="14" r="1.1" fill="black"/></svg>\')',
    maskRepeat: "no-repeat",
    maskPosition: "center",
    maskSize: "contain",
  },
  ".cm-lint-marker-info": {
    content: "none",
    backgroundColor: "var(--ink-2)",
    maskImage:
      'url(\'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><circle cx="10" cy="10" r="6.5" fill="none" stroke="black" stroke-width="2" stroke-dasharray="3 2.4"/></svg>\')',
    maskRepeat: "no-repeat",
    maskPosition: "center",
    maskSize: "contain",
  },
  ".cm-tooltip": {
    backgroundColor: "var(--raised)",
    color: "var(--ink)",
    border: "1px solid var(--line-control)",
    borderRadius: "0.5rem",
    boxShadow: "var(--shadow-e3)",
    fontFamily: "var(--font-sans)",
    fontSize: "0.8125rem",
    zIndex: "40",
  },
  ".cm-tooltip-lint": {
    padding: "0",
    margin: "0",
    maxWidth: "26rem",
  },
  ".cm-diagnostic": {
    padding: "0.55rem 0.7rem",
    marginLeft: "0",
    borderLeft: "0",
    borderBottom: "1px solid var(--rule)",
  },
  ".cm-diagnostic:last-child": {
    borderBottom: "0",
  },
  ".cm-diagnostic-error": {
    borderLeft: "0",
  },
  ".cm-diagnostic-warning": {
    borderLeft: "0",
  },
  ".cm-diagnostic-info": {
    borderLeft: "0",
  },
  ".cm-diagnostic-hint": {
    borderLeft: "0",
  },
  ".cm-diagnosticAction": {
    display: "inline-flex",
    alignItems: "center",
    marginTop: "0.45rem",
    marginLeft: "0",
    marginRight: "0.4rem",
    padding: "0.2rem 0.6rem",
    minHeight: "1.75rem",
    borderRadius: "9999px",
    border: "1px solid var(--line-control)",
    backgroundColor: "var(--well)",
    color: "var(--ink)",
    fontFamily: "var(--font-sans)",
    fontSize: "0.75rem",
    fontWeight: "500",
    cursor: "pointer",
  },
  ".cm-diagnosticAction:hover": {
    backgroundColor: "var(--viz-selection)",
  },
  ".cm-tooltip-autocomplete": {
    overflow: "hidden",
    maxWidth: "min(34rem, calc(100vw - 2rem))",
  },
  ".cm-tooltip-autocomplete > ul": {
    fontFamily: "var(--font-mono)",
    fontSize: "0.78rem",
    maxHeight: "15rem",
    minWidth: "15rem",
    maxWidth: "min(34rem, calc(100vw - 2rem))",
    overflowX: "hidden",
    padding: "0.2rem 0",
  },
  ".cm-tooltip-autocomplete > ul > li": {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    minWidth: "0",
    maxWidth: "100%",
    overflow: "hidden",
    padding: "0.3rem 0.65rem",
    color: "var(--ink)",
  },
  ".cm-tooltip-autocomplete ul li[aria-selected]": {
    backgroundColor: "var(--viz-selection)",
    color: "var(--ink)",
  },
  ".cm-completionLabel": {
    flexShrink: "0",
    whiteSpace: "nowrap",
  },
  ".cm-completionDetail": {
    flex: "1 1 auto",
    minWidth: "0",
    maxWidth: "18rem",
    marginLeft: "0.75rem",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
    textAlign: "right",
    fontStyle: "normal",
    color: "var(--ink-3)",
    fontSize: "0.72rem",
  },
  ".cm-completionMatchedText": {
    textDecoration: "none",
    fontWeight: "600",
    color: "var(--glacier)",
  },
  ".cm-completionInfo": {
    backgroundColor: "var(--raised)",
    color: "var(--ink-2)",
    border: "1px solid var(--line-control)",
    borderRadius: "0.5rem",
    padding: "0.55rem 0.7rem",
    fontFamily: "var(--font-sans)",
    fontSize: "0.78rem",
    lineHeight: "1.4",
    boxShadow: "var(--shadow-e3)",
    maxWidth: "22rem",
  },
});

type CmDocLike = EditorView["state"]["doc"];

const docTextCache = new WeakMap<CmDocLike, string>();

/**
 * Returns the full UTF-16 string for an immutable CodeMirror 6 `Text` rope,
 * cached per `Text` object identity (`WeakMap`) so lint, hover and definition
 * queries can share one string while the document is in use.
 */
export function getCachedDocText(doc: CmDocLike): string {
  const cached = docTextCache.get(doc);
  if (cached !== undefined) return cached;
  const text = doc.toString();
  docTextCache.set(doc, text);
  return text;
}

function isLspTokenCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code === 46 || // .
    code === 58 // : (matches crates/hpm-hcl/src/intel.rs::is_token_char for `token::approve(...)`)
  );
}

/**
 * O(lineLen) pre-filter rejecting whitespace, non-token punctuation outside
 * quoted strings, and `#` / `//` line comments before flattening the CM6 rope
 * or posting a full-document message to the LSP worker.
 *
 * Tracks unescaped double-quoted strings so `#` and `//` inside string literals
 * (e.g. `"https://..."`, `"#color"`, `"a \" // b"`) are never mistaken for comments.
 */
export function hasHoverOrDefCandidateAt(doc: CmDocLike, pos: number): boolean {
  if (pos < 0 || pos > doc.length) return false;
  const line = doc.lineAt(pos);
  const text = line.text;
  const rel = pos - line.from;
  let inString = false;
  for (let i = 0; i < rel; i += 1) {
    const ch = text.charCodeAt(i);
    if (inString) {
      if (ch === 92 && i + 1 < rel) {
        i += 1;
      } else if (ch === 34) {
        inString = false;
      }
      continue;
    }
    if (ch === 34) {
      inString = true;
    } else if (ch === 35 || (ch === 47 && i + 1 < text.length && text.charCodeAt(i + 1) === 47)) {
      return false;
    }
  }
  if (inString) return true;
  if (rel < text.length) {
    const cur = text.charCodeAt(rel);
    if (cur === 34 || isLspTokenCharCode(cur)) return true;
  }
  if (rel > 0) {
    const prev = text.charCodeAt(rel - 1);
    if (prev === 34 || isLspTokenCharCode(prev)) return true;
  }
  return false;
}

export interface HclLspExtensionOptions {
  readonly client: HclLspWorkerClient;
  readonly getServerDiagnostics: () => readonly HclDiagnosticItem[];
  readonly onAnalysisResult?: (result: HclAnalyzeResponse) => void;
  readonly onCursorOffsetChange?: (offset: number) => void;
  readonly onDefinitionResolved?: (def: DefinitionLocationDto) => void;
}

/** Keep at most one analysis in flight for this editor, leaving the worker free for cursor queries. */
export function createHclLiveLinter(options: HclLspExtensionOptions) {
  const { client, getServerDiagnostics, onAnalysisResult } = options;
  let docVersion = 0;
  let running: ReturnType<typeof client.analyze> | undefined;
  let disposed = false;
  const pending = new Set<() => void>();

  function lint(view: Pick<EditorView, "state">): Promise<CmDiagnostic[]> {
    return new Promise((resolve, reject) => {
      const cancel = () => resolve([]);
      pending.add(cancel);
      analyze(view).then(resolve, reject).finally(() => pending.delete(cancel));
    });
  }

  async function analyze(view: Pick<EditorView, "state">) {
    if (disposed) return [];
    docVersion += 1;
    const version = docVersion;
    const { doc, selection } = view.state;
    // A server refresh can replace a request for the same doc. An edit can also
    // invalidate it before CodeMirror starts the next debounced lint.
    const stale = () => disposed || version !== docVersion || view.state.doc !== doc;

    if (running) {
      // The original caller handles its error. Only the newest waiter flattens its doc.
      await running.catch(() => null);
      if (stale()) return [];
    }
    running = client.analyze({
      version: Math.max(version, client.nextAnalyzeVersion()),
      source: getCachedDocText(doc),
      cursor_utf16: selection.main.head,
    });
    try {
      const result = await running;
      if (stale()) return [];
      if (result) onAnalysisResult?.(result);
      return toCmDiagnostics(doc, result?.diagnostics ?? [], getServerDiagnostics());
    } finally {
      running = undefined;
    }
  }

  return {
    lint,
    dispose() {
      disposed = true;
      // CodeMirror accepts late answers for the same document, even after reconfiguration.
      // Settle outstanding lint calls now, before a replacement can publish diagnostics.
      for (const cancel of pending) cancel();
      pending.clear();
    },
  };
}

export function createHclLspExtensions(options: HclLspExtensionOptions): Extension[] {
  const { client, onCursorOffsetChange, onDefinitionResolved } = options;
  const analysis = ViewPlugin.define(() => {
    const { lint, dispose } = createHclLiveLinter(options);
    return { lint, destroy: dispose };
  });
  let flashTimer: ReturnType<typeof setTimeout> | null = null;
  let cursorTimer: ReturnType<typeof setTimeout> | null = null;

  const triggerDefinition = async (view: EditorView, pos: number): Promise<boolean> => {
    if (!hasHoverOrDefCandidateAt(view.state.doc, pos)) return false;
    const source = getCachedDocText(view.state.doc);
    const res = await client.definition({ source, cursor_utf16: pos });
    const def = res.definition;
    if (!def) return false;
    onDefinitionResolved?.(def);
    if (def.target_span) {
      const { from } = clampSpanToDoc(def.target_span, view.state.doc.length, source);
      view.dispatch({
        selection: { anchor: from },
        effects: [
          EditorView.scrollIntoView(from, { y: "center" }),
          setDefFlashEffect.of(from),
        ],
      });
      view.focus();
      if (flashTimer) clearTimeout(flashTimer);
      flashTimer = setTimeout(() => {
        try {
          view.dispatch({ effects: setDefFlashEffect.of(null) });
        } catch {
          // Editor may have been unmounted
        }
      }, 900);
      return true;
    }
    return false;
  };

  // 1. Live Linter (150ms debounce, autoPanel: false)
  const pendingLine = new WeakMap<EditorView, "typing" | ReturnType<typeof setTimeout>>();

  function cancelLineCheck(view: EditorView) {
    const pending = pendingLine.get(view);
    pendingLine.delete(view);
    if (pending === "typing") return true;
    if (pending !== undefined) clearTimeout(pending);
    return false;
  }

  const liveLinter = linter((view) => {
    cancelLineCheck(view);
    return view.plugin(analysis)?.lint(view) ?? [];
  }, {
    delay: 150,
    autoPanel: false,
    needsRefresh: (update) =>
      update.transactions.some((tr) =>
        tr.effects.some((eff) => eff.is(refreshServerDiagnosticsEffect)),
      ),
  });

  function checkLine(view: EditorView) {
    if (!view.composing && client.getMode() === "wasm" && options.getServerDiagnostics().length === 0) {
      forceLinting(view);
    }
  }

  // Keep the normal debounce while typing. Once the user leaves a line,
  // ask CodeMirror to run its pending check on the current document.
  const finishLine = EditorView.updateListener.of((update) => {
    const { view, state, docChanged, transactions } = update;
    if (docChanged) {
      const wasTyping = cancelLineCheck(view);
      if (transactions.length !== 1 || view.composing || state.doc.length > 32_768) return;
      const tr = transactions[0]!;
      const event = tr.annotation(Transaction.userEvent);
      if (event === "input.type" || event === "delete.backward" || event === "delete.forward") {
        pendingLine.set(view, "typing");
        return;
      }
      if (wasTyping && event === "input" && state.doc.lines > tr.startState.doc.lines) {
        // A repeated Enter or a fast next character cancels this check.
        pendingLine.set(view, setTimeout(() => {
          pendingLine.delete(view);
          checkLine(view);
        }, 32));
      }
      return;
    }
    if (!pendingLine.has(view)) return;
    const leftEditor = update.focusChanged && !view.hasFocus;
    const leftLine = update.selectionSet &&
      transactions.some((tr) => tr.isUserEvent("select")) &&
      state.doc.lineAt(state.selection.main.head).number !==
        state.doc.lineAt(update.startState.selection.main.head).number;
    if (leftEditor || leftLine) checkLine(view);
  });

  // 2. Autocomplete (no Tab binding! Never auto-triggers after closing quotes or delimiters.)
  const completionSource = async (context: CompletionContext): Promise<CompletionResult | null> => {
    const pos = context.pos;

    if (!context.explicit) {
      const line = context.state.doc.lineAt(pos);
      const lineBefore = line.text.slice(0, pos - line.from);
      let unescapedQuotes = 0;
      let inString = false;
      for (let i = 0; i < lineBefore.length; i++) {
        const ch = lineBefore[i];
        if (inString) {
          if (ch === "\\" && i + 1 < lineBefore.length) {
            i += 1;
            continue;
          }
          if (ch === '"') {
            inString = false;
            unescapedQuotes += 1;
          }
          continue;
        }
        if (ch === '"') {
          inString = true;
          unescapedQuotes += 1;
        } else if (ch === "#" || (ch === "/" && lineBefore[i + 1] === "/")) {
          // Typing inside a comment should never trigger background autocomplete RPCs.
          return null;
        }
      }
      const trimmedBefore = lineBefore.trimEnd();
      const lastCh = trimmedBefore[trimmedBefore.length - 1] ?? "";
      if (
        (lastCh === '"' && unescapedQuotes % 2 === 0) ||
        lastCh === ")" ||
        lastCh === "]" ||
        lastCh === "}"
      ) {
        return null;
      }
    }

    const before = context.matchBefore(/[a-zA-Z0-9_."]+$/);
    if (!context.explicit && (!before || before.from === before.to)) {
      return null;
    }

    const source = getCachedDocText(context.state.doc);
    const res = await client.complete({ source, cursor_utf16: pos });
    if (context.aborted || res.items.length === 0) return null;

    const from = Math.max(0, Math.min(res.replace_from_utf16, pos));
    const optionsList: Completion[] = res.items.map((item) => ({
      label: item.label,
      apply: item.insert_text,
      type: item.kind,
      detail: item.detail,
      info: item.documentation ?? undefined,
      boost: item.boost,
    }));

    return {
      from,
      options: optionsList,
      validFor: /^[a-zA-Z0-9_.-]*$/,
    };
  };

  const completionExt = autocompletion({
    override: [completionSource],
    activateOnTyping: true,
    icons: false,
    closeOnBlur: true,
    maxRenderedOptions: 40,
    defaultKeymap: false,
    addToOptions: [
      {
        position: 20,
        render: (completion: Completion) => {
          const badge = document.createElement("span");
          const kind = (completion.type ?? "value") as CompletionKind;
          badge.className = "cm-hpm-kind-tag";
          badge.textContent = COMPLETION_KIND_BADGE[kind] ?? "SYM";
          return badge;
        },
      },
    ],
  });

  // Explicit completion keymap strictly WITHOUT Tab (preserves gate4 keyboard Tab escape)
  const safeCompletionKeymap = keymap.of([
    { key: "Ctrl-Space", run: startCompletion },
    { key: "Escape", run: closeCompletion },
    { key: "ArrowDown", run: moveCompletionSelection(true) },
    { key: "ArrowUp", run: moveCompletionSelection(false) },
    { key: "PageDown", run: moveCompletionSelection(true, "page") },
    { key: "PageUp", run: moveCompletionSelection(false, "page") },
    { key: "Enter", run: acceptCompletion },
    {
      key: "F12",
      run: (view) => {
        void triggerDefinition(view, view.state.selection.main.head);
        return true;
      },
    },
  ]);

  // 3. Hover Tooltip (300ms)
  const hoverExt = hoverTooltip(
    async (view, pos): Promise<Tooltip | null> => {
      if (!hasHoverOrDefCandidateAt(view.state.doc, pos)) return null;
      const source = getCachedDocText(view.state.doc);
      const res = await client.hover({ source, cursor_utf16: pos });
      const info = res.hover;
      if (!info) return null;
      const { from, to } = clampSpanToDoc(info.span, view.state.doc.length, source);

      return {
        pos: from,
        end: to,
        above: true,
        create: () => {
          const dom = document.createElement("div");
          dom.className = "cm-hpm-hover";

          const header = document.createElement("div");
          header.className = "cm-hpm-hover-head";

          const kindTag = document.createElement("span");
          kindTag.className = "cm-hpm-kind-tag";
          kindTag.textContent = info.kind.toUpperCase().slice(0, 6);

          const title = document.createElement("span");
          title.className = "cm-hpm-hover-title";
          title.textContent = info.title;

          header.append(kindTag, title);
          dom.append(header);

          if (info.signature) {
            const sig = document.createElement("code");
            sig.className = "cm-hpm-hover-sig";
            sig.textContent = info.signature;
            dom.append(sig);
          }

          if (info.summary) {
            const summary = document.createElement("p");
            summary.className = "cm-hpm-hover-summary";
            summary.textContent = info.summary;
            dom.append(summary);
          }

          if (info.facts.length > 0) {
            const dl = document.createElement("dl");
            dl.className = "cm-hpm-hover-facts";
            for (const fact of info.facts) {
              const dt = document.createElement("dt");
              dt.textContent = fact.key;
              const dd = document.createElement("dd");
              dd.textContent = fact.value;
              dl.append(dt, dd);
            }
            dom.append(dl);
          }

          return { dom };
        },
      };
    },
    { hoverTime: 300 },
  );

  // 4. Mod-Click Go-to-Definition handler
  const modClickDefExt = EditorView.domEventHandlers({
    mousedown: (event, view) => {
      if (!(event.metaKey || event.ctrlKey) || event.button !== 0) return false;
      const pos = view.posAtCoords({ x: event.clientX, y: event.clientY });
      if (pos === null) return false;
      event.preventDefault();
      void triggerDefinition(view, pos);
      return true;
    },
  });

  // 5. Debounced caret -> graph cursor sync (~80ms)
  const cursorSyncExt = EditorView.updateListener.of((update) => {
    if (!onCursorOffsetChange) return;
    if (update.selectionSet || update.docChanged) {
      const head = update.state.selection.main.head;
      if (cursorTimer) clearTimeout(cursorTimer);
      cursorTimer = setTimeout(() => {
        onCursorOffsetChange(head);
      }, 80);
    }
  });

  const timerCleanupPlugin = ViewPlugin.fromClass(
    class {
      constructor(private readonly view: EditorView) {}

      destroy() {
        cancelLineCheck(this.view);
        if (flashTimer) {
          clearTimeout(flashTimer);
          flashTimer = null;
        }
        if (cursorTimer) {
          clearTimeout(cursorTimer);
          cursorTimer = null;
        }
      }
    },
  );

  return [
    glacierLspTheme,
    tooltips({ position: "fixed" }),
    defFlashField,
    analysis,
    finishLine,
    liveLinter,
    lintGutter({ hoverTime: 250 }),
    completionExt,
    safeCompletionKeymap,
    hoverExt,
    modClickDefExt,
    cursorSyncExt,
    timerCleanupPlugin,
  ];
}
