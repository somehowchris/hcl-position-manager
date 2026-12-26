import type { HclAnalyzeResponse } from "@/features/score/lsp/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { Flag, type Candidate } from "./Frame";

const { score, hazard } = studioFixtures;
const problems = score.diagnostic_compile.diagnostics.diagnostics;
const problem = problems.find((d) => d.code === "E3013")!;
export const repair = problem.remediations[0]!.edits[0]!;
const blocked = hazard.simulation.report.risk_alerts.find((a) => a.blocks_approval)!;

type Props = Candidate & {
  source: string;
  analysis?: HclAnalyzeResponse;
  go: (line: number, col: number) => void;
  fix: (next: string) => void;
};
export function Diagnostics({ option, source, analysis, go, fix }: Props) {
  const original = source === score.diagnostic_sample_hcl;
  const { start, end, start_line: line, start_col: col } = repair.span;
  const items = original
    ? problems.map((p) => ({ ...p, line: p.primary_span.start_line, col: p.primary_span.start_col }))
    : (analysis?.diagnostics ?? []).map((p) => ({ ...p, line: p.span.line, col: p.span.col }));
  const groups = Array.from(new Set(items.map((p) => p.code)));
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
          {option === "C" && (
            <pre>
              {source
                .split("\n")
                .slice(line - 2, line + 1)
                .join("\n")}
            </pre>
          )}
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
            {groups.map((code) => (
              <div key={code}>
                <h3>{code}</h3>
                {items
                  .filter((p) => p.code === code)
                  .map((p) => (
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
