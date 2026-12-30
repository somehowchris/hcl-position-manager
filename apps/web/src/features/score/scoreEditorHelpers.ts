/**
 * Pure TypeScript search & source-focus helpers for Route 6 (`/score`).
 *
 * Zero React / DOM dependencies so Node unit tests verify exact parity and
 * adversarial edge cases directly.
 */

import type { ViewUpdate } from "@codemirror/view";
import type { ProtocolModuleEntry } from "@/lib/api/types";

const UNICODE_WS_RE = /\s/;

function isLineWs(code: number): boolean {
  if (code <= 32) {
    return code === 32 || code === 9 || code === 13 || code === 11 || code === 12;
  }
  if (code < 128) return false;
  return UNICODE_WS_RE.test(String.fromCharCode(code));
}

function isSyntheticDagStepId(id: string): boolean {
  if (id.length < 3 || id.charCodeAt(0) !== 110 /* 'n' */ || id.charCodeAt(1) !== 45 /* '-' */) {
    return false;
  }
  for (let i = 2; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}

/**
 * Resolves a Review Desk step reference to a 1-based source line, or `null` when the reference
 * cannot be located honestly (e.g. a DAG node index with no source span in this file, or an
 * ambiguous duplicate declaration).
 *
 * Zero-split, zero-RegExp-compilation single-pass scan over `source` using `indexOf` on the
 * literal `"<id>"` token; preserves exact `^\s*(?:action|use|position)\s+"<id>"\s*\{` parity.
 */
export function findFocusLine(source: string, stepId: string): number | null {
  const id = stepId.trim();
  if (!id || isSyntheticDagStepId(id) || id.includes("\n")) return null;

  const needle = `"${id}"`;
  const needleLen = needle.length;
  const srcLen = source.length;
  let matchedLineStart = -1;
  let searchPos = 0;

  while (searchPos < srcLen) {
    const idx = source.indexOf(needle, searchPos);
    if (idx === -1) break;
    searchPos = idx + needleLen;

    // Shortest valid prefix is `use ` (4 chars); also keeps `idx - 1 >= 0` for `lastIndexOf`.
    if (idx < 4) continue;

    // Verify trailing `\s*\{` on the same line (never crossing `\n`).
    let after = idx + needleLen;
    while (after < srcLen) {
      const c = source.charCodeAt(after);
      if (c === 10 /* '\n' */ || !isLineWs(c)) break;
      after += 1;
    }
    if (after >= srcLen || source.charCodeAt(after) !== 123 /* '{' */) continue;

    // Verify `^\s*(?:action|use|position)\s+` between line start and `idx`.
    const lineStart = source.lastIndexOf("\n", idx - 1) + 1;
    let p = lineStart;
    while (p < idx && isLineWs(source.charCodeAt(p))) p += 1;

    let kwLen = 0;
    const first = source.charCodeAt(p);
    if (first === 97 /* 'a' */ && idx - p > 6 && source.startsWith("action", p)) {
      kwLen = 6;
    } else if (first === 117 /* 'u' */ && idx - p > 3 && source.startsWith("use", p)) {
      kwLen = 3;
    } else if (first === 112 /* 'p' */ && idx - p > 8 && source.startsWith("position", p)) {
      kwLen = 8;
    } else {
      continue;
    }

    p += kwLen;
    if (p >= idx || !isLineWs(source.charCodeAt(p))) continue;
    p += 1;
    while (p < idx && isLineWs(source.charCodeAt(p))) p += 1;
    if (p !== idx) continue;

    if (matchedLineStart !== -1) {
      // More than one matching declaration -> ambiguous, matches baseline `matches.length === 1`.
      return null;
    }
    matchedLineStart = lineStart;
  }

  if (matchedLineStart === -1) return null;

  let lineNo = 1;
  let nlPos = 0;
  while (nlPos < matchedLineStart) {
    const next = source.indexOf("\n", nlPos);
    if (next === -1 || next >= matchedLineStart) break;
    lineNo += 1;
    nlPos = next + 1;
  }
  return lineNo;
}

/**
 * Returns the updated line, null for no unique match, or undefined to request
 * a full scan. A declaration only matches within a single line.
 */
export function updatedFocusLine(
  update: Pick<ViewUpdate, "startState" | "state" | "changes">,
  stepId: string,
  previous: number | null,
): number | null | undefined {
  const before = update.startState.doc;
  const after = update.state.doc;
  if (before.lines !== after.lines) return undefined;
  let line: number | null | undefined = previous;
  update.changes.iterChangedRanges((fromA, toA, fromB, toB) => {
    if (line === undefined) return;
    const oldLine = before.lineAt(fromA);
    const newLine = after.lineAt(fromB);
    if (toA > oldLine.to || toB > newLine.to) {
      line = undefined;
    } else if (findFocusLine(oldLine.text, stepId) !== findFocusLine(newLine.text, stepId)) {
      // One match gained or lost changes a unique match into two or zero.
      // With prior ambiguity or a second change, only a full scan can decide.
      line = line === null ? undefined : null;
    }
  });
  return line;
}

export interface IndexedProtocolModule {
  readonly module: ProtocolModuleEntry;
  readonly idLower: string;
  readonly pathLower: string;
  readonly protocolsLower: readonly string[];
  readonly haystack: string;
}

export interface ProtocolModuleSearchIndex {
  readonly modules: readonly ProtocolModuleEntry[];
  readonly entries: readonly IndexedProtocolModule[];
}

/**
 * Pre-lowercases module metadata once per catalog load so catalog search keystrokes perform
 * zero per-module `.toLowerCase()` string allocations.
 */
export function buildProtocolModuleSearchIndex(
  modules: readonly ProtocolModuleEntry[],
): ProtocolModuleSearchIndex {
  const entries: IndexedProtocolModule[] = Array.from({ length: modules.length });
  for (let i = 0; i < modules.length; i += 1) {
    const mod = modules[i]!;
    const idLower = mod.id.toLowerCase();
    const pathLower = mod.path.toLowerCase();
    const protocolsLower = mod.protocols.map((p) => p.toLowerCase());
    const haystack =
      protocolsLower.length > 0
        ? `${idLower}\0${pathLower}\0${protocolsLower.join("\0")}`
        : `${idLower}\0${pathLower}`;
    entries[i] = {
      module: mod,
      idLower,
      pathLower,
      protocolsLower,
      haystack,
    };
  }
  return { modules, entries };
}

export function filterProtocolModules(
  index: ProtocolModuleSearchIndex,
  catalogSearch: string,
  catalogKind: "all" | ProtocolModuleEntry["kind"],
): readonly ProtocolModuleEntry[] {
  const q = catalogSearch.trim().toLowerCase();
  if (catalogKind === "all" && q.length === 0) {
    return index.modules;
  }

  const out: ProtocolModuleEntry[] = [];
  const entries = index.entries;
  const useHaystack = q.length > 0 && !q.includes("\0");

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    if (catalogKind !== "all" && entry.module.kind !== catalogKind) continue;
    if (q.length === 0) {
      out.push(entry.module);
    } else if (useHaystack) {
      if (entry.haystack.includes(q)) {
        out.push(entry.module);
      }
    } else if (
      entry.idLower.includes(q) ||
      entry.pathLower.includes(q) ||
      entry.protocolsLower.some((p) => p.includes(q))
    ) {
      out.push(entry.module);
    }
  }
  return out;
}
