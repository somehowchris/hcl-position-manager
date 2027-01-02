import { useEffect, useLayoutEffect, useId, useMemo, useRef, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Option, type Specimen } from "./shared";
import { DemoScore } from "./DemoScore";
import "./shell.css";

export const destinations = ["Fleet", "Strata", "History", "Score", "Rail", "Review"] as const;
export type Destination = (typeof destinations)[number];

export interface PaletteCommand {
  readonly label: string;
  readonly destination: Destination;
  readonly group: string;
  readonly shortcut: string;
  readonly detail?: "export" | "costs";
}

export interface PaletteGroupedSection<T extends PaletteCommand = PaletteCommand> {
  readonly group: string;
  readonly entries: readonly { readonly item: T; readonly index: number; readonly isRecent: boolean }[];
}

export function orderPaletteCommands<T extends PaletteCommand>(
  allCommands: readonly T[],
  option: Option,
  recentRankMap: ReadonlyMap<Destination, number>,
): readonly T[] {
  const len = allCommands.length;
  if (option === "A") {
    return allCommands.slice();
  }
  if (option === "C") {
    const out = allCommands.slice();
    for (let i = 0, j = len - 1; i < j; i += 1, j -= 1) {
      const tmp = out[i]!;
      out[i] = out[j]!;
      out[j] = tmp;
    }
    return out;
  }

  // Option B: stable rank ordering by recency in O(N + K) via 2-pass counting scatter
  // instead of O(N log N) comparison sorting with repeated Map lookups.
  const k = recentRankMap.size;
  if (len <= 1 || k === 0) {
    return allCommands.slice();
  }

  // Fast path for the common k <= 3 unique dense ranks (0..k-1): zero Map lookups in N-loop.
  if (k <= 3) {
    let d0: Destination | null = null;
    let d1: Destination | null = null;
    let d2: Destination | null = null;
    let uniqueDense = true;
    for (const [dest, rank] of recentRankMap) {
      if (rank === 0 && d0 === null) d0 = dest;
      else if (rank === 1 && k > 1 && d1 === null) d1 = dest;
      else if (rank === 2 && k > 2 && d2 === null) d2 = dest;
      else {
        uniqueDense = false;
        break;
      }
    }
    if (uniqueDense) {
      let c0 = 0;
      let c1 = 0;
      let c2 = 0;
      for (let i = 0; i < len; i += 1) {
        const item = allCommands[i]!;
        if (!item.detail) {
          const dest = item.destination;
          if (dest === d0) c0 += 1;
          else if (dest === d1) c1 += 1;
          else if (dest === d2) c2 += 1;
        }
      }
      if (c0 === 0 && c1 === 0 && c2 === 0) {
        return allCommands.slice();
      }
      const out = allCommands.slice();
      let p0 = 0;
      let p1 = c0;
      let p2 = c0 + c1;
      let p3 = c0 + c1 + c2;
      for (let i = 0; i < len; i += 1) {
        const item = allCommands[i]!;
        if (item.detail) {
          out[p3++] = item;
        } else {
          const dest = item.destination;
          if (dest === d0) out[p0++] = item;
          else if (dest === d1) out[p1++] = item;
          else if (dest === d2) out[p2++] = item;
          else out[p3++] = item;
        }
      }
      return out;
    }
  }

  // General O(N + K) stable counting scatter for any integer ranks in [0, k] (incl. duplicates).
  let isBoundedInt = true;
  for (const rank of recentRankMap.values()) {
    if (!Number.isInteger(rank) || rank < 0 || rank > k) {
      isBoundedInt = false;
      break;
    }
  }
  if (isBoundedInt) {
    const offsets = new Int32Array(k + 1);
    for (let i = 0; i < len; i += 1) {
      const item = allCommands[i]!;
      const r = item.detail ? k : (recentRankMap.get(item.destination) ?? k);
      offsets[r] = offsets[r]! + 1;
    }
    let acc = 0;
    for (let b = 0; b <= k; b += 1) {
      const count = offsets[b]!;
      offsets[b] = acc;
      acc += count;
    }
    const out = allCommands.slice();
    for (let i = 0; i < len; i += 1) {
      const item = allCommands[i]!;
      const r = item.detail ? k : (recentRankMap.get(item.destination) ?? k);
      const pos = offsets[r]!;
      offsets[r] = pos + 1;
      out[pos] = item;
    }
    return out;
  }

  // Fallback for arbitrary (negative, fractional, sparse, or non-finite) rank maps.
  const ordered = allCommands.slice();
  ordered.sort((a, b) => {
    const ra = a.detail ? k : (recentRankMap.get(a.destination) ?? k);
    const rb = b.detail ? k : (recentRankMap.get(b.destination) ?? k);
    return ra - rb;
  });
  return ordered;
}

export function filterPaletteCommands<T extends PaletteCommand>(
  ordered: readonly T[],
  query: string,
): readonly T[] {
  const normalized = query.toLowerCase().trim();
  if (normalized.length === 0) return ordered;
  return ordered.filter((c) => c.label.toLowerCase().includes(normalized));
}

export function groupPaletteCommands<T extends PaletteCommand>(
  results: readonly T[],
  recentRankMap: ReadonlyMap<Destination, number>,
): readonly PaletteGroupedSection<T>[] {
  const byGroup = new Map<string, { readonly item: T; readonly index: number; readonly isRecent: boolean }[]>();
  for (let i = 0; i < results.length; i += 1) {
    const item = results[i]!;
    const isRecent = !item.detail && recentRankMap.has(item.destination);
    let bucket = byGroup.get(item.group);
    if (!bucket) {
      bucket = [];
      byGroup.set(item.group, bucket);
    }
    bucket.push({ item, index: i, isRecent });
  }
  const sections: PaletteGroupedSection<T>[] = [];
  for (const [group, entries] of byGroup) {
    sections.push({ group, entries });
  }
  return sections;
}

const commands: PaletteCommand[] = [
  ...destinations.map((destination, i) => ({
    label: destination === "Score" ? "Open Score · Strategy editor" : destination === "Rail" ? "Open Rail map" : `Open ${destination}`,
    destination, group: "Destinations", shortcut: String(i + 1),
  })),
  { label: "Check export lock", destination: "Review", group: "Plan actions", shortcut: "7", detail: "export" },
  { label: "Inspect exit costs", destination: "Review", group: "Plan actions", shortcut: "8", detail: "costs" },
];

export function Launcher({ option, go, restoreOnCancel }: {
  option: Option;
  go: (destination: Destination, detail?: PaletteCommand["detail"]) => void;
  restoreOnCancel?: boolean;
}) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [recent, setRecent] = useState<Destination[]>(["Review", "History"]);
  const shortcutLabel = typeof navigator !== "undefined" && /Mac|iPad|iPhone/.test(navigator.platform) ? "⌘ K" : "Ctrl K";

  const recentRankMap = useMemo(() => {
    const map = new Map<Destination, number>();
    for (let i = 0; i < recent.length; i += 1) {
      map.set(recent[i]!, i);
    }
    return map;
  }, [recent]);

  const ordered = useMemo(
    () => orderPaletteCommands(commands, option, recentRankMap),
    [option, recentRankMap],
  );
  const results = useMemo(
    () => filterPaletteCommands(ordered, query),
    [ordered, query],
  );
  const groupedSections = useMemo(
    () => groupPaletteCommands(results, recentRankMap),
    [results, recentRankMap],
  );

  function open() {
    setCursor(0);
    setQuery("");
    if (dialog.current) {
      dialog.current.returnValue = "";
      dialog.current.showModal();
    }
  }
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
      event.preventDefault();
      if (dialog.current?.open) dialog.current.close();
      else if (!document.querySelector("dialog[open]")) open();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);
  useEffect(() => {
    document.getElementById(`${id}-item-${cursor}`)?.scrollIntoView({ block: "nearest" });
  }, [id, cursor, query]);

  function choose(item: PaletteCommand) {
    setRecent((prev) => [item.destination, ...prev.filter((d) => d !== item.destination)].slice(0, 3));
    dialog.current?.close("navigate");
    go(item.destination, item.detail);
  }
  return (
    <>
      <Action id={`${id}-launcher`} className="fd-launcher" kind="secondary" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k" onClick={open}>
        <Icon name="search" />Commands <kbd>{shortcutLabel}</kbd>
      </Action>
      <dialog ref={dialog} className={`fd-overlay studio-e2 fd-search${option === "C" ? " fd-sheet" : ""}`}
        data-option={option} aria-label="Command palette" onClose={event => {
          const cancelled = event.currentTarget.returnValue !== "navigate";
          if (!event.currentTarget.open && (document.activeElement === document.body || (restoreOnCancel && cancelled))) {
            document.getElementById(`${id}-launcher`)?.focus();
          }
        }} onKeyDown={(event) => {
          if (option === "C" && event.altKey) {
            const item = results.find((c) => c.shortcut === event.key);
            if (item) { event.preventDefault(); choose(item); }
          }
        }}>
        <div className="fd-split fd-search-context"><h2 className="studio-type-title">Commands</h2><Lock /></div>
        <div className="fd-search-bar">
          <Icon name="search" />
          <input role="combobox" value={query} autoComplete="off" spellCheck={false} aria-autocomplete="list"
            aria-expanded="true" aria-controls={id} aria-label="Search commands" placeholder="Search"
            aria-activedescendant={results[cursor] ? `${id}-item-${cursor}` : undefined}
            onChange={(e) => { setQuery(e.target.value); setCursor(0); }}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing || !results.length) return;
              if (event.key === "ArrowDown" || event.key === "ArrowUp") {
                event.preventDefault();
                setCursor((cursor + (event.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
              }
              if (event.key === "Enter" && results[cursor]) {
                event.preventDefault();
                choose(results[cursor]);
              }
            }} />
          <Action kind="quiet" aria-label="Close commands" onClick={() => dialog.current?.close()}><Icon name="close" /></Action>
        </div>
        <div id={id} role="listbox" aria-label="Matching commands">
          {groupedSections.map(({ group, entries }) => (
            <div key={group} role="group" aria-label={group}>
              <div className="studio-type-label fd-muted" aria-hidden="true">{group}</div>
              {entries.map(({ item, index, isRecent }) => (
                <div role="option" id={`${id}-item-${index}`} key={item.label}
                  aria-selected={index === cursor} className="fd-row"
                  onMouseMove={() => setCursor((prev) => (prev === index ? prev : index))}
                  onMouseDown={(e) => e.preventDefault()} onClick={() => choose(item)}>
                  <Icon name={item.destination} />{item.label}
                  {option === "B" && isRecent && <span className="studio-type-label">Recent</span>}
                  {option === "C" && <kbd>Alt {item.shortcut}</kbd>}
                </div>
              ))}
            </div>
          ))}
        </div>
        {!results.length && <p className="fd-empty">No matches. Try “Review” or “Fleet”.</p>}
        <div className="fd-split studio-type-label fd-search-foot">
          <span role="status">{results.length} {results.length === 1 ? "result" : "results"}</span>
          <span>↑ ↓ Move · Enter Open · Esc Close</span>
        </div>
      </dialog>
    </>
  );
}

export function CommandPalette({ option, sample }: Specimen) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [route, setRoute] = useState<Pick<PaletteCommand, "destination" | "detail">>();
  const { destination: location = "Fleet", detail } = route ?? {};
  function go(destination: Destination, detail?: PaletteCommand["detail"]) {
    setRoute({ destination, detail });
  }
  useLayoutEffect(() => {
    if (route) heading.current?.focus();
  }, [route]);
  return (
    <Paper context="Workspace" tools={<Launcher option={option} go={go} restoreOnCancel />}>
      <div className="fd-frame fd-command-page fd-stack">
        <div className="fd-split">
          <h1 ref={heading} tabIndex={-1} className="studio-type-page">{location}</h1>
          <Block sample={sample} />
        </div>
        {location === "Score" ? <DemoScore sample={sample} review={() => go("Review")} /> : (
          <>
            {detail === "export" && <p>Export requires a verified plan outside this demo.</p>}
            {detail === "costs" && <h2 className="studio-type-section">Exit costs</h2>}
            <Ledger sample={sample} costs={detail === "costs"} />
          </>
        )}
        <Lock />
      </div>
    </Paper>
  );
}
