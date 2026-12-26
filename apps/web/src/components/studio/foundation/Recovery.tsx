import { useRef, useState } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { Landscape } from "./BrandArt";
import { Action, Block, Icon, Ledger, Lock, Paper, type Specimen } from "./shared";
import "./entry.css";

function Command() {
  const text = useRef<HTMLElement>(null);
  const [message, setMessage] = useState("");
  return (
    <div className="fd-copy">
      <div className="fd-split fd-command">
        <code ref={text}>hpm serve</code>
        <Action kind="secondary" onClick={() => {
          // Select the real command for manual copying. Never write to a reviewer's clipboard.
          if (!text.current) return;
          const range = document.createRange();
          range.selectNodeContents(text.current);
          const selection = window.getSelection();
          selection?.removeAllRanges();
          selection?.addRange(range);
          setMessage("Use Ctrl+C, ⌘C or your device’s Copy action.");
        }}><Icon name="copy" />Select to copy</Action>
      </div>
      {message && <p role="status">{message}</p>}
    </div>
  );
}

export function Recovery({ option, sample }: Specimen) {
  const [status, setStatus] = useState(503);
  const [tries, retry] = useState(0);
  const offline = status === 503;
  return (
    <Paper context="Recovery" tools={
      <label className="fd-row studio-type-label">
        Scenario
        <select value={status} onChange={(e) => { setStatus(Number(e.target.value)); retry(0); }}>
          <option value="503">HTTP 503</option>
          <option value="401">HTTP 401</option>
        </select>
      </label>
    }>
      <div className="fd-recovery" data-option={option}>
        {option === "A" && offline && <div className="studio-field"><Landscape option="B" /></div>}
        <div className="fd-frame fd-repair">
          <section className="fd-stack">
            <div className="fd-copy" role="status">
              <span className="fd-row studio-type-code"><StatusGlyph state="failed" decorative />HTTP {status} · {offline ? "Offline" : "Service reachable"}</span>
              <h1 className="studio-type-page">
                {offline ? "Local service unavailable" : "Session authentication required"}
              </h1>
              <p className="fd-muted">
                {offline ? "Start the HPM backend in a local terminal, then retry the connection." :
                  "Renew the session in the local terminals for the API and web app. Restart both with the same fresh HPM_SESSION_TOKEN, then retry."}
              </p>
            </div>
            {offline && <Command />}
            {option !== "C" && (
              <div className="fd-copy fd-observation">
                <div className="fd-split"><strong>Last snapshot · Read only</strong><Block sample={sample} /></div>
                <p className="studio-type-code">{formatUtcTimestamp(sample.observed)}</p>
                <p className="fd-muted">Current values are unknown. Refresh after reconnecting.</p>
              </div>
            )}
            <div className="fd-split">
              <Action onClick={() => retry((n) => n + 1)}><Icon name="retry" />Retry {offline ? "connection" : "session"}</Action>
              <Lock />
            </div>
            <p role="status">{tries > 0 && `Demo retry ${tries} · HTTP ${status} · ${offline ? "Service still unavailable." : "Session still required."}`}</p>
          </section>
          {option === "C" && (
            <aside className="fd-stack">
              <h2 className="studio-type-section">Last snapshot · Read only</h2>
              <div className="fd-copy"><Block sample={sample} /><p className="studio-type-hash">{formatUtcTimestamp(sample.observed)}</p></div>
              <Ledger sample={sample} />
              <p className="fd-muted">Current values are unknown. Refresh after reconnecting.</p>
            </aside>
          )}
        </div>
      </div>
    </Paper>
  );
}
