import { useState } from "react";
import type { ProtocolModuleEntry } from "@/lib/api/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import type { Candidate } from "./Frame";

const catalog = studioFixtures.score.catalog;
export const modules: ProtocolModuleEntry[] = catalog.modules.map((m) => ({
  ...m,
  kind: m.kind === "provider" || m.kind === "catalog" || m.kind === "archetype" ? m.kind : "protocol",
  dependsOn: m.depends_on,
  importSnippet: m.import_snippet,
}));
const names = new Map([
  [1, "Mainnet"],
  [8453, "Base"],
  [10, "Optimism"],
  [42161, "Arbitrum"],
]);
function bindings(entry: ProtocolModuleEntry) {
  const keys = entry.protocols.map((p) => p.replaceAll("_", "-"));
  const contracts = catalog.contract_bindings.filter((c) => keys.includes(c.protocol));
  return [...new Set(contracts.map((c) => names.get(c.chain_id) ?? String(c.chain_id)))];
}

type Props = Candidate & { chain: string; source: string; insert: (snippet: string) => void };
export function ProtocolCatalog({ option, chain, source, insert }: Props) {
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [compatible, setCompatible] = useState(false);
  const [choice, setChoice] = useState<string>(
    () => modules.find((m) => m.kind === "protocol" && bindings(m).some((n) => n.toLowerCase() === chain))?.id ?? "",
  );
  const matches = (m: ProtocolModuleEntry) => bindings(m).some((n) => n.toLowerCase() === chain);
  const shown = modules.filter(
    (m) =>
      (!kind || m.kind === kind) &&
      (!compatible || matches(m)) &&
      [m.id, m.path, ...m.protocols].join(" ").toLowerCase().includes(query.trim().toLowerCase()),
  );
  const current = shown.find((m) => m.id === choice) ?? shown[0];
  const snippet = current?.importSnippet;
  const duplicate =
    current && (source.includes(current.path) || source.includes(snippet?.split("{")[0]?.trim() ?? current.path));
  const reason =
    current?.kind === "provider"
      ? "Provider requires schema v2."
      : duplicate
        ? "Module already present."
        : !snippet
          ? "No import available."
          : undefined;
  const preview = current && (
    <div className="ex-stack ex-snippet">
      <h3>
        {current.id} · v{current.version}
      </h3>
      <p>Recorded chains · {bindings(current).join(", ") || "No exact binding"}</p>
      {option === "A" ? (
        <details>
          <summary>Import snippet</summary>
          <pre>{snippet}</pre>
        </details>
      ) : (
        <pre>{snippet}</pre>
      )}
      {reason && <p>{reason}</p>}
      <button
        className="ex-primary"
        disabled={!!reason}
        onClick={() => {
          if (snippet && !reason) insert(snippet);
        }}
      >
        Insert module
      </button>
    </div>
  );
  return (
    <section className="ex-catalog ex-paper ex-stack" data-design={option}>
      <div className="ex-line">
        <h2>{option === "C" ? "Insert at line 1" : "Modules"}</h2>
        <span className="ex-mono">
          {shown.length} / {modules.length}
        </span>
      </div>
      <div className="ex-group">
        <input
          aria-label="Search modules"
          placeholder="Search modules"
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select aria-label="Module type" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All types</option>
          {["protocol", "archetype", "provider", "catalog"].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <label className="ex-label">
          <input type="checkbox" checked={compatible} onChange={(e) => setCompatible(e.target.checked)} />
          {chain} bindings
        </label>
      </div>
      {!current && <p role="status">No matching modules. Clear the filters or try another name.</p>}
      <div className="ex-choices">
        <ul aria-label="Catalog results">
          {shown.map((m) => (
            <li key={m.id}>
              <button aria-pressed={m.id === current?.id} onClick={() => setChoice(m.id)}>
                <span>{m.id}</span>
                {option === "B" && (
                  <>
                    <span>v{m.version}</span>
                    <span>{bindings(m).join(", ") || "No exact binding"}</span>
                  </>
                )}
              </button>
            </li>
          ))}
        </ul>
        {preview}
      </div>
    </section>
  );
}
