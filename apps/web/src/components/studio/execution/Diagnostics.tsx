import { useMemo } from "react";
import type { HclAnalyzeResponse } from "@/features/score/lsp/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { Flag, type Candidate } from "./Frame";

type DiagnosticListItem = {
  readonly code: string;
  readonly hpm_code: string;
  readonly line: number;
  readonly col: number;
  readonly message: string;
};

const { score, hazard } = studioFixtures;
const problems = score.diagnostic_compile.diagnostics.diagnostics;
const ORIGINAL_DIAGNOSTIC_ITEMS: readonly DiagnosticListItem[] = problems.map((p) => ({
  code: p.code,
  hpm_code: p.hpm_code,
  line: p.primary_span.start_line,
  col: p.primary_span.start_col,
  message: p.message,
}));
const problem = problems.find((d) => d.code === "E3013")!;
export const repair = problem.remediations[0]!.edits[0]!;
const blocked = hazard.simulation.report.risk_alerts.find((a) => a.blocks_approval)!;

/**
 * Slices `[startLineIdx, endLineIdxExclusive)` (0-based line indices) out of `source` via
 * O(endLineIdxExclusive) `indexOf("\n")` scanning — byte-identical to
 * `source.split("\n").slice(startLineIdx, endLineIdxExclusive).join("\n")` without allocating an
 * array of every line in the file.
 */
export function sliceSourceLineWindow(
  source: string,
  startLineIdx: number,
  endLineIdxExclusive: number,
): string {
  if (startLineIdx < 0 || endLineIdxExclusive < 0) {
    return source.split("\n").slice(startLineIdx, endLineIdxExclusive).join("\n");
  }
  if (endLineIdxExclusive <= startLineIdx) return "";
  let lineIdx = 0;
  let pos = 0;
  while (lineIdx < startLineIdx) {
    const nl = source.indexOf("\n", pos);
    if (nl === -1) return "";
    pos = nl + 1;
    lineIdx += 1;
  }
  const windowStart = pos;
  while (lineIdx < endLineIdxExclusive) {
    const nl = source.indexOf("\n", pos);
    if (nl === -1) {
      return source.slice(windowStart);
    }
    if (lineIdx + 1 === endLineIdxExclusive) {
      return source.slice(windowStart, nl);
    }
    pos = nl + 1;
    lineIdx += 1;
  }
  return "";
}

/** Single-pass O(N) grouping of diagnostics by `code`, preserving first-seen code order. */
export function groupDiagnosticsByCode<T extends { readonly code: string }>(
  items: readonly T[],
): readonly (readonly [string, readonly T[]])[] {
  const byCode = new Map<string, T[]>();
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i]!;
    let list = byCode.get(item.code);
    if (!list) {
      list = [];
      byCode.set(item.code, list);
    }
    list.push(item);
  }
  const out: (readonly [string, readonly T[]])[] = [];
  for (const entry of byCode) {
    out.push(entry);
  }
  return out;
}

const EMPTY_GROUPED_ENTRIES: readonly (readonly [string, readonly DiagnosticListItem[]])[] = [];

type Props = Candidate & {
  source: string;
  analysis?: HclAnalyzeResponse;
  go: (line: number, col: number) => void;
  fix: (next: string) => void;
};
export function Diagnostics({ option, source, analysis, go, fix }: Props) {
  const original = source === score.diagnostic_sample_hcl;
  const { start, end, start_line: line, start_col: col } = repair.span;
  const items = useMemo<readonly DiagnosticListItem[]>(
    () =>
      original
        ? ORIGINAL_DIAGNOSTIC_ITEMS
        : (analysis?.diagnostics ?? []).map((p) => ({
            code: p.code,
            hpm_code: p.hpm_code,
            line: p.span.line,
            col: p.span.col,
            message: p.message,
          })),
    [original, analysis],
  );
  const groupedEntries = useMemo(
    () => (option === "B" ? groupDiagnosticsByCode(items) : EMPTY_GROUPED_ENTRIES),
    [option, items],
  );
  const previewWindow = useMemo(
    () => (original && option === "C" ? sliceSourceLineWindow(source, line - 2, line + 1) : ""),
    [original, option, source, line],
  );
  return (
    <section tabIndex={-1} className="ex-problems ex-paper ex-pad ex-stack" data-design={option}>
      <div className="ex-line">
        <h2>{items.length && option !== "B" ? "Next repair" : "Diagnostics"}</h2>
        {items.length > 0 && (
          <Flag tone="error">
            {items.length} {items.length === 1 ? "issue" : "issues"}
          </Flag>
        )}
      </div>
      {original && (
        <div className="ex-stack">
          <div className="ex-line">
            <strong>{problem.hpm_code}</strong>
            <button onClick={() => go(line, col)}>
              Line {line} · Column {col}
            </button>
          </div>
          <p>
            The USDC address has an invalid EIP-55 checksum. Correct the letter case and recheck the dependent
            positions.
          </p>
          {option === "C" && <pre>{previewWindow}</pre>}
          <code>{repair.replacement}</code>
          <button
            className="ex-primary"
            onClick={() => fix(source.slice(0, start) + repair.replacement + source.slice(end))}
          >
            Quick fix · Apply checksum
          </button>
        </div>
      )}
      {!original && items[0] && (
        <div>
          <button onClick={() => go(items[0]!.line, items[0]!.col)}>
            {items[0].hpm_code} · Line {items[0].line} · Column {items[0].col}
          </button>
          <p>
            {items[0].code === "E3023"
              ? "Pendle needs a fungible share. Wrap the ERC-721 position before using it as the parent."
              : items[0].message}
          </p>
        </div>
      )}
      {!original && !items.length && (
        <p>
          {!analysis
            ? "Checking source…"
            : analysis.ok
              ? "No issues reported by this analyzer."
              : "Recheck source before planning."}
        </p>
      )}
      {items.length > 0 &&
        (option === "B" ? (
          <div className="ex-problem-grid">
            {groupedEntries.map(([code, codeItems]) => (
              <div key={code}>
                <h3>{code}</h3>
                {codeItems.map((p) => (
                  <button key={p.line + "-" + p.col} onClick={() => go(p.line, p.col)}>
                    Line {p.line} · {p.message}
                  </button>
                ))}
              </div>
            ))}
          </div>
        ) : (
          <details>
            <summary>All issues ({items.length})</summary>
            {items.map((p, i) => (
              <button key={i} onClick={() => go(p.line, p.col)}>
                Line {p.line} · {p.hpm_code} · {p.message}
              </button>
            ))}
          </details>
        ))}
    </section>
  );
}

export function ApprovalExample() {
  return (
    <details className="ex-example">
      <summary>
        <Flag tone="block">Approval evidence · Separate example 06</Flag>
      </summary>
      <p>Do not sign. {blocked.summary}</p>
      <p>Remove the unlimited allowance and re-simulate.</p>
    </details>
  );
}
