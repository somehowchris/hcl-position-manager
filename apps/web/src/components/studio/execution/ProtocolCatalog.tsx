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
const KNOWN_CHAIN_LABELS = ["Mainnet", "Base", "Optimism", "Arbitrum"] as const;
const KNOWN_CHAIN_LOWERS = ["mainnet", "base", "optimism", "arbitrum"] as const;
const EMPTY_BINDING_LABELS: readonly string[] = [];
const EMPTY_CHAIN_LOWER_SET: ReadonlySet<string> = new Set();

type OrderedKnownTuple = {
  readonly labels: readonly string[];
  readonly labelStr: string;
  readonly lowerSet: ReadonlySet<string>;
};

// Bounded cache (at most 64 non-empty ordered subsets of the 4 known chains) keyed by
// `(len << 8) | packed2BitSequence`, preserving exact Set iteration order with zero allocs.
const ORDERED_KNOWN_CACHE: (OrderedKnownTuple | undefined)[] = Array.from({ length: 1280 });

function getOrderedKnownTuple(orderKey: number): OrderedKnownTuple {
  let cached = ORDERED_KNOWN_CACHE[orderKey];
  if (cached !== undefined) return cached;
  const len = orderKey >>> 8;
  const labels: string[] = [];
  const lowerSet = new Set<string>();
  let labelStr = "";
  for (let i = 0; i < len; i++) {
    const shift = (len - 1 - i) * 2;
    const bit = (orderKey >>> shift) & 3;
    const label = KNOWN_CHAIN_LABELS[bit]!;
    labels.push(label);
    lowerSet.add(KNOWN_CHAIN_LOWERS[bit]!);
    labelStr = i === 0 ? label : labelStr + ", " + label;
  }
  cached = { labels, labelStr, lowerSet };
  ORDERED_KNOWN_CACHE[orderKey] = cached;
  return cached;
}

function knownChainBit(chainId: number): number {
  if (chainId === 1) return 0;
  if (chainId === 8453) return 1;
  if (chainId === 10) return 2;
  if (chainId === 42161) return 3;
  return -1;
}

type ProtoChainSummary = {
  knownMask: number;
  knownLen: number;
  knownOrderSeq: number;
  k0: number;
  k1: number;
  k2: number;
  k3: number;
  // Populated lazily only when a protocol has at least one unknown chain ID.
  allLabels: string[] | null;
  allFirstIdx: number[] | null;
  allLabelStr: string;
  allLowerSet: Set<string> | null;
  seenLabels: Set<string> | null;
};

function promoteSummaryToGeneral(summary: ProtoChainSummary): void {
  const len = summary.knownLen;
  const labels: string[] = [];
  const firstIdx: number[] = [];
  const lowerSet = new Set<string>();
  const seenLabels = new Set<string>();
  let labelStr = "";
  const seq = summary.knownOrderSeq;
  for (let i = 0; i < len; i++) {
    const shift = (len - 1 - i) * 2;
    const bit = (seq >>> shift) & 3;
    const lbl = KNOWN_CHAIN_LABELS[bit]!;
    labels.push(lbl);
    firstIdx.push(bit === 0 ? summary.k0 : bit === 1 ? summary.k1 : bit === 2 ? summary.k2 : summary.k3);
    seenLabels.add(lbl);
    lowerSet.add(KNOWN_CHAIN_LOWERS[bit]!);
    labelStr = i === 0 ? lbl : labelStr + ", " + lbl;
  }
  summary.allLabels = labels;
  summary.allFirstIdx = firstIdx;
  summary.allLabelStr = labelStr;
  summary.allLowerSet = lowerSet;
  summary.seenLabels = seenLabels;
}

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

// Precompute binding lists (preserving exact contract_bindings order via first-seen
// per-protocol chain summaries), lowercase chain sets, and search haystacks in O(B + M * P)
// instead of collecting and O(B log B)-sorting every raw contract binding per module.
export function buildCatalogIndex(
  entries: readonly ProtocolModuleEntry[],
  contractBindings: readonly CatalogContractBinding[],
): CatalogIndex {
  const summaryByProtocol = new Map<string, ProtoChainSummary>();

  for (let i = 0; i < contractBindings.length; i++) {
    const binding = contractBindings[i]!;
    const protocol = binding.protocol;
    const chainId = binding.chain_id;
    const bit = knownChainBit(chainId);

    let summary = summaryByProtocol.get(protocol);
    if (summary === undefined) {
      if (bit >= 0) {
        summary = {
          knownMask: 1 << bit,
          knownLen: 1,
          knownOrderSeq: bit,
          k0: bit === 0 ? i : -1,
          k1: bit === 1 ? i : -1,
          k2: bit === 2 ? i : -1,
          k3: bit === 3 ? i : -1,
          allLabels: null,
          allFirstIdx: null,
          allLabelStr: "",
          allLowerSet: null,
          seenLabels: null,
        };
      } else {
        const lbl = String(chainId);
        summary = {
          knownMask: 0,
          knownLen: 0,
          knownOrderSeq: 0,
          k0: -1,
          k1: -1,
          k2: -1,
          k3: -1,
          allLabels: [lbl],
          allFirstIdx: [i],
          allLabelStr: lbl,
          allLowerSet: new Set([lbl.toLowerCase()]),
          seenLabels: new Set([lbl]),
        };
      }
      summaryByProtocol.set(protocol, summary);
      continue;
    }

    if (bit >= 0) {
      const bitFlag = 1 << bit;
      if ((summary.knownMask & bitFlag) === 0) {
        summary.knownMask |= bitFlag;
        summary.knownLen += 1;
        summary.knownOrderSeq = (summary.knownOrderSeq << 2) | bit;
        if (bit === 0) summary.k0 = i;
        else if (bit === 1) summary.k1 = i;
        else if (bit === 2) summary.k2 = i;
        else summary.k3 = i;
        if (summary.allLabels !== null) {
          const lbl = KNOWN_CHAIN_LABELS[bit]!;
          summary.allLabels.push(lbl);
          summary.allFirstIdx!.push(i);
          summary.seenLabels!.add(lbl);
          summary.allLowerSet!.add(KNOWN_CHAIN_LOWERS[bit]!);
          summary.allLabelStr += ", " + lbl;
        }
      }
    } else {
      const lbl = String(chainId);
      if (summary.allLabels === null) {
        promoteSummaryToGeneral(summary);
      }
      if (!summary.seenLabels!.has(lbl)) {
        summary.seenLabels!.add(lbl);
        summary.allLabels!.push(lbl);
        summary.allFirstIdx!.push(i);
        summary.allLowerSet!.add(lbl.toLowerCase());
        summary.allLabelStr = summary.allLabelStr ? summary.allLabelStr + ", " + lbl : lbl;
      }
    }
  }

  const bindingsById = new Map<string, readonly string[]>();
  const bindingsLabelById = new Map<string, string>();
  const chainsLowerById = new Map<string, ReadonlySet<string>>();
  const haystackById = new Map<string, string>();

  const tmpIdx = new Int32Array(4);
  const tmpBit = new Int32Array(4);

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const protos = entry.protocols;
    const pLen = protos.length;

    if (pLen === 0) {
      bindingsById.set(entry.id, EMPTY_BINDING_LABELS);
      bindingsLabelById.set(entry.id, "");
      chainsLowerById.set(entry.id, EMPTY_CHAIN_LOWER_SET);
    } else if (pLen === 1) {
      const p0 = protos[0]!;
      const summary = summaryByProtocol.get(p0.includes("_") ? p0.replaceAll("_", "-") : p0);
      if (summary === undefined) {
        bindingsById.set(entry.id, EMPTY_BINDING_LABELS);
        bindingsLabelById.set(entry.id, "");
        chainsLowerById.set(entry.id, EMPTY_CHAIN_LOWER_SET);
      } else if (summary.allLabels === null) {
        const tuple = getOrderedKnownTuple((summary.knownLen << 8) | summary.knownOrderSeq);
        bindingsById.set(entry.id, tuple.labels);
        bindingsLabelById.set(entry.id, tuple.labelStr);
        chainsLowerById.set(entry.id, tuple.lowerSet);
      } else {
        bindingsById.set(entry.id, summary.allLabels);
        bindingsLabelById.set(entry.id, summary.allLabelStr);
        chainsLowerById.set(entry.id, summary.allLowerSet!);
      }
    } else {
      let mask = 0;
      let k0 = 0x7fffffff;
      let k1 = 0x7fffffff;
      let k2 = 0x7fffffff;
      let k3 = 0x7fffffff;
      let hasUnknown = false;
      let distinctCount = 0;
      let firstSummary: ProtoChainSummary | undefined;

      for (let j = 0; j < pLen; j++) {
        const pj = protos[j]!;
        const summary = summaryByProtocol.get(pj.includes("_") ? pj.replaceAll("_", "-") : pj);
        if (summary === undefined) continue;
        if (distinctCount === 0) {
          firstSummary = summary;
          distinctCount = 1;
        } else if (distinctCount === 1 && summary === firstSummary) {
          continue;
        } else {
          distinctCount += 1;
        }
        if (summary.allLabels !== null) {
          hasUnknown = true;
          continue;
        }
        mask |= summary.knownMask;
        if (summary.k0 !== -1 && summary.k0 < k0) k0 = summary.k0;
        if (summary.k1 !== -1 && summary.k1 < k1) k1 = summary.k1;
        if (summary.k2 !== -1 && summary.k2 < k2) k2 = summary.k2;
        if (summary.k3 !== -1 && summary.k3 < k3) k3 = summary.k3;
      }

      if (distinctCount === 0) {
        bindingsById.set(entry.id, EMPTY_BINDING_LABELS);
        bindingsLabelById.set(entry.id, "");
        chainsLowerById.set(entry.id, EMPTY_CHAIN_LOWER_SET);
      } else if (distinctCount === 1) {
        const s0 = firstSummary!;
        if (s0.allLabels === null) {
          const tuple = getOrderedKnownTuple((s0.knownLen << 8) | s0.knownOrderSeq);
          bindingsById.set(entry.id, tuple.labels);
          bindingsLabelById.set(entry.id, tuple.labelStr);
          chainsLowerById.set(entry.id, tuple.lowerSet);
        } else {
          bindingsById.set(entry.id, s0.allLabels);
          bindingsLabelById.set(entry.id, s0.allLabelStr);
          chainsLowerById.set(entry.id, s0.allLowerSet!);
        }
      } else if (!hasUnknown) {
        let n = 0;
        if ((mask & 1) !== 0) {
          tmpIdx[n] = k0;
          tmpBit[n] = 0;
          n += 1;
        }
        if ((mask & 2) !== 0) {
          tmpIdx[n] = k1;
          tmpBit[n] = 1;
          n += 1;
        }
        if ((mask & 4) !== 0) {
          tmpIdx[n] = k2;
          tmpBit[n] = 2;
          n += 1;
        }
        if ((mask & 8) !== 0) {
          tmpIdx[n] = k3;
          tmpBit[n] = 3;
          n += 1;
        }
        for (let a = 1; a < n; a++) {
          const iv = tmpIdx[a]!;
          const bv = tmpBit[a]!;
          let b = a - 1;
          while (b >= 0 && tmpIdx[b]! > iv) {
            tmpIdx[b + 1] = tmpIdx[b]!;
            tmpBit[b + 1] = tmpBit[b]!;
            b -= 1;
          }
          tmpIdx[b + 1] = iv;
          tmpBit[b + 1] = bv;
        }
        let seq = 0;
        for (let a = 0; a < n; a++) {
          seq = (seq << 2) | tmpBit[a]!;
        }
        const tuple = getOrderedKnownTuple((n << 8) | seq);
        bindingsById.set(entry.id, tuple.labels);
        bindingsLabelById.set(entry.id, tuple.labelStr);
        chainsLowerById.set(entry.id, tuple.lowerSet);
      } else {
        const minIdxByLabel = new Map<string, number>();
        for (let j = 0; j < pLen; j++) {
          const pj = protos[j]!;
          const summary = summaryByProtocol.get(pj.includes("_") ? pj.replaceAll("_", "-") : pj);
          if (summary === undefined) continue;
          if (summary.allLabels === null) {
            const len = summary.knownLen;
            const seq = summary.knownOrderSeq;
            for (let k = 0; k < len; k++) {
              const bit = (seq >>> ((len - 1 - k) * 2)) & 3;
              const lbl = KNOWN_CHAIN_LABELS[bit]!;
              const idx = bit === 0 ? summary.k0 : bit === 1 ? summary.k1 : bit === 2 ? summary.k2 : summary.k3;
              const prev = minIdxByLabel.get(lbl);
              if (prev === undefined || idx < prev) minIdxByLabel.set(lbl, idx);
            }
          } else {
            const allLabels = summary.allLabels;
            const allFirstIdx = summary.allFirstIdx!;
            for (let k = 0; k < allLabels.length; k++) {
              const lbl = allLabels[k]!;
              const idx = allFirstIdx[k]!;
              const prev = minIdxByLabel.get(lbl);
              if (prev === undefined || idx < prev) minIdxByLabel.set(lbl, idx);
            }
          }
        }
        const pairs: [number, string][] = [];
        for (const [lbl, idx] of minIdxByLabel) {
          pairs.push([idx, lbl]);
        }
        if (pairs.length > 1) pairs.sort((a, b) => a[0] - b[0]);
        const labels: string[] = [];
        const lowerSet = new Set<string>();
        for (let k = 0; k < pairs.length; k++) {
          const lbl = pairs[k]![1];
          labels.push(lbl);
          lowerSet.add(lbl.toLowerCase());
        }
        bindingsById.set(entry.id, labels);
        bindingsLabelById.set(entry.id, labels.join(", "));
        chainsLowerById.set(entry.id, lowerSet);
      }
    }

    let haystack = entry.id + " " + entry.path;
    for (let j = 0; j < pLen; j++) {
      haystack += " " + protos[j]!;
    }
    haystackById.set(entry.id, haystack.toLowerCase());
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
