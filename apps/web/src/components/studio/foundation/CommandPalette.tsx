import { useEffect, useLayoutEffect, useId, useRef, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Option, type Specimen } from "./shared";
import { DemoScore } from "./DemoScore";
import "./shell.css";

export const destinations = ["Fleet", "Strata", "History", "Score", "Rail", "Review"] as const;
export type Destination = (typeof destinations)[number];

interface Command {
  label: string;
  destination: Destination;
  group: string;
  shortcut: string;
  detail?: "export" | "costs";
}

const commands: Command[] = [
  ...destinations.map((destination, i) => ({
    label: destination === "Score" ? "Open Score · Strategy editor" : destination === "Rail" ? "Open Rail map" : `Open ${destination}`,
    destination, group: "Destinations", shortcut: String(i + 1),
  })),
  { label: "Check export lock", destination: "Review", group: "Plan actions", shortcut: "7", detail: "export" },
  { label: "Inspect exit costs", destination: "Review", group: "Plan actions", shortcut: "8", detail: "costs" },
];

export function Launcher({ option, go, restoreOnCancel }: {
  option: Option;
  go: (destination: Destination, detail?: Command["detail"]) => void;
  restoreOnCancel?: boolean;
}) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [recent, setRecent] = useState<Destination[]>(["Review", "History"]);
  const shortcutLabel = /Mac|iPad|iPhone/.test(navigator.platform) ? "⌘ K" : "Ctrl K";
  const ordered = [...commands];
  function recentRank(item: Command) {
    const rank = recent.indexOf(item.destination);
    return item.detail || rank === -1 ? recent.length : rank;
  }
  if (option === "B") ordered.sort((a, b) => recentRank(a) - recentRank(b));
  if (option === "C") ordered.reverse();
  const results = ordered.filter((c) => c.label.toLowerCase().includes(query.toLowerCase().trim()));
  const groups = [...new Set(results.map((c) => c.group))];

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

  function choose(item: Command) {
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
          {groups.map((group) => (
            <div key={group} role="group" aria-label={group}>
              <div className="studio-type-label fd-muted" aria-hidden="true">{group}</div>
              {results.map((item, i) => item.group === group && (
                <div role="option" id={`${id}-item-${i}`} key={item.label}
                  aria-selected={i === cursor} className="fd-row" onMouseMove={() => setCursor(i)}
                  onMouseDown={(e) => e.preventDefault()} onClick={() => choose(item)}>
                  <Icon name={item.destination} />{item.label}
                  {option === "B" && recentRank(item) < recent.length && <span className="studio-type-label">Recent</span>}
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
  const [route, setRoute] = useState<Pick<Command, "destination" | "detail">>();
  const { destination: location = "Fleet", detail } = route ?? {};
  function go(destination: Destination, detail?: Command["detail"]) {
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
