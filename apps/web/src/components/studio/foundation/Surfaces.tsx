import { formatUtcTimestamp } from "@/lib/format/amount";
import { Block, Ledger, Paper, type Specimen } from "./shared";
import "./print.css";

export function Surfaces({ option, sample }: Specimen) {
  return (
    <Paper context="Review">
      <div className="fd-frame fd-surfaces" data-option={option}>
        <h1 className="studio-type-page">Exit statement</h1>
        <div className="fd-planes">
          <section>
            <div className="fd-copy">
              <h2 className="studio-type-section">Valuation</h2>
              <p className="fd-muted">The Solo exit after costs.</p>
            </div>
            <Ledger sample={sample} />
          </section>
          <section>
            <div className="fd-copy">
              <h2 className="studio-type-section">Evidence</h2>
              <p className="fd-muted">One pinned block for both values.</p>
            </div>
            <div className="fd-copy">
              <Block sample={sample} />
              <p className="studio-type-hash fd-muted">{formatUtcTimestamp(sample.observed)}</p>
              <details>
                <summary className="studio-type-control">Cost breakdown</summary>
                <Ledger sample={sample} costs />
              </details>
            </div>
          </section>
        </div>
      </div>
    </Paper>
  );
}
