import { useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type { ProtocolModuleEntry } from "@/lib/api/types";
import { studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { Flag, type Candidate } from "./Frame";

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

export type CatalogContractBinding = {
  readonly protocol: string;
  readonly chain_id: number;
};

export type CatalogIndex = {
  readonly bindingsById: ReadonlyMap<string, readonly string[]>;
  readonly bindingsLabelById: ReadonlyMap<string, string>;
  readonly chainsLowerById: ReadonlyMap<string, ReadonlySet<string>>;
  readonly haystackById: ReadonlyMap<string, string>;
};

// Precompute binding lists (preserving exact contract_bindings order via sorted
// index lists), lowercase chain sets, and search haystacks once from static data.
export function buildCatalogIndex(
  entries: readonly ProtocolModuleEntry[],
  contractBindings: readonly CatalogContractBinding[],
): CatalogIndex {
  const indicesByProtocol = new Map<string, number[]>();
  for (let i = 0; i < contractBindings.length; i++) {
    const protocol = contractBindings[i]!.protocol;
    const list = indicesByProtocol.get(protocol);
    if (list) list.push(i);
    else indicesByProtocol.set(protocol, [i]);
  }

  const bindingsById = new Map<string, readonly string[]>();
  const bindingsLabelById = new Map<string, string>();
  const chainsLowerById = new Map<string, ReadonlySet<string>>();
  const haystackById = new Map<string, string>();

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    let matchedIndices: number[] | undefined;
    if (entry.protocols.length === 1) {
      matchedIndices = indicesByProtocol.get(entry.protocols[0]!.replaceAll("_", "-"));
    } else if (entry.protocols.length > 1) {
      const seenKeys = new Set<string>();
      const collected: number[] = [];
      for (let j = 0; j < entry.protocols.length; j++) {
        const key = entry.protocols[j]!.replaceAll("_", "-");
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        const list = indicesByProtocol.get(key);
        if (!list) continue;
        for (let k = 0; k < list.length; k++) collected.push(list[k]!);
      }
      if (collected.length > 1) collected.sort((a, b) => a - b);
      matchedIndices = collected;
    }

    const chainSet = new Set<string>();
    const lowerSet = new Set<string>();
    if (matchedIndices) {
      for (let j = 0; j < matchedIndices.length; j++) {
        const chainId = contractBindings[matchedIndices[j]!]!.chain_id;
        const label = names.get(chainId) ?? String(chainId);
        if (!chainSet.has(label)) {
          chainSet.add(label);
          lowerSet.add(label.toLowerCase());
        }
      }
    }

    const labels = [...chainSet];
    bindingsById.set(entry.id, labels);
    bindingsLabelById.set(entry.id, labels.join(", "));
    chainsLowerById.set(entry.id, lowerSet);
    haystackById.set(entry.id, [entry.id, entry.path, ...entry.protocols].join(" ").toLowerCase());
  }

  return { bindingsById, bindingsLabelById, chainsLowerById, haystackById };
}

export function filterCatalogModules(
  entries: readonly ProtocolModuleEntry[],
  index: CatalogIndex,
  opts: { kind: string; compatible: boolean; chain: string; query: string },
): ProtocolModuleEntry[] {
  const normalizedQuery = opts.query.trim().toLowerCase();
  const { kind, compatible, chain } = opts;
  const result: ProtocolModuleEntry[] = [];
  for (let i = 0; i < entries.length; i++) {
    const m = entries[i]!;
    if (kind && m.kind !== kind) continue;
    if (compatible && !(index.chainsLowerById.get(m.id)?.has(chain) ?? false)) continue;
    if (normalizedQuery && !(index.haystackById.get(m.id) ?? "").includes(normalizedQuery)) continue;
    result.push(m);
  }
  return result;
}

const catalogIndex = buildCatalogIndex(modules, catalog.contract_bindings);

type Props = Candidate & { chain: string; source: string; insert: (snippet: string) => void };
export function ProtocolCatalog({ option, chain, source, insert }: Props) {
  const draftId = useId();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [compatible, setCompatible] = useState(false);
  const [choice, setChoice] = useState<string>(
    () =>
      modules.find((m) => m.kind === "protocol" && (catalogIndex.chainsLowerById.get(m.id)?.has(chain) ?? false))
        ?.id ?? "",
  );
  const matches = (m: ProtocolModuleEntry) => catalogIndex.chainsLowerById.get(m.id)?.has(chain) ?? false;
  const shown = useMemo(
    () => filterCatalogModules(modules, catalogIndex, { kind, compatible, chain, query }),
    [kind, compatible, chain, query],
  );
  const current = shown.find((m) => m.id === choice) ?? shown[0];
  const list = useRef<HTMLUListElement>(null);
  function move(event: KeyboardEvent) {
    const index = shown.indexOf(current!);
    const next = (
      { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: shown.length - 1 } as Record<string, number>
    )[event.key];
    if (next === undefined) return;
    event.preventDefault();
    if (!shown[next]) return;
    setChoice(shown[next].id);
    list.current?.querySelectorAll("button")[next]?.focus();
  }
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
      {matches(current) ? (
        <p>Line 1 · Recorded on {catalogIndex.bindingsLabelById.get(current.id) ?? ""}</p>
      ) : (
        <Flag tone="caution">Line 1 · No exact binding for {chain}. Verify the chain before planning.</Flag>
      )}
      <details key={current.id}>
        <summary>
          Import snippet · {current.sha256.slice(0, 8)}…{current.sha256.slice(-6)}
        </summary>
        <pre>{snippet}</pre>
      </details>
      {reason && <p>{reason}</p>}
      {option === "B" && (
        <div className="ex-draft" id={draftId}>
          <strong>Draft only — no execution binding</strong>
          <span>Review locked until compiled &amp; simulated</span>
        </div>
      )}
      <button
        aria-describedby={option === "B" ? draftId : undefined}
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
      {current && <p className="ex-note">↑ ↓ Select module · Home / End jump to first / last</p>}
      <div className="ex-choices">
        <ul aria-label="Catalog results" ref={list} onKeyDown={move}>
          {shown.map((m) => (
            <li key={m.id}>
              <button
                tabIndex={m.id === current?.id ? 0 : -1}
                aria-pressed={m.id === current?.id}
                onClick={() => setChoice(m.id)}
              >
                <span>{option === "B" ? m.id.split("_").map((part, i) => (
                  <span key={i}>{i > 0 && <>_<wbr /></>}{part}</span>
                )) : m.id}</span>
                {option === "B" && (
                  <>
                    <span>v{m.version}</span>
                    <span>{catalogIndex.bindingsLabelById.get(m.id) || "No exact binding"}</span>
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
