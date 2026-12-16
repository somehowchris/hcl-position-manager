import { useEffect, useId, useRef, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Option, type Specimen } from "./shared";
import "./shell.css";

export const destinations = ["Fleet", "Strata", "History", "Score", "Rail", "Review"] as const;
export type Destination = (typeof destinations)[number];

interface Command {
  label: string;
  destination: Destination;
  group: string;
  shortcut: string;
}

const commands: Command[] = [
  ...destinations.map((destination, i) => ({
    label: destination === "Rail" ? "Rail map" : destination,
    destination, group: "Destinations", shortcut: String(i + 1),
  })),
  { label: "Review unsigned export", destination: "Review", group: "Plan", shortcut: "7" },
  { label: "Review execution details", destination: "Review", group: "Plan", shortcut: "8" },
];

export function Launcher({ option, go }: { option: Option; go: (destination: Destination) => void }) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [recent, setRecent] = useState<Destination[]>(["Review", "History"]);
  const ordered = commands.map((item) => {
    if (option === "B" && item.group === "Destinations" && recent.includes(item.destination)) {
      return { ...item, group: "Recent destinations" };
    }
    return item;
  });
  if (option === "B") {
    const rank = (c: Command) => c.group === "Recent destinations" ? recent.indexOf(c.destination) : recent.length;
    ordered.sort((a, b) => rank(a) - rank(b));
  }
  if (option === "C") ordered.reverse();
  const results = ordered.filter((c) => c.label.toLowerCase().includes(query.toLowerCase().trim()));
  const groups = [...new Set(results.map((c) => c.group))];

  function open() {
    setCursor(0);
    setQuery("");
    dialog.current?.showModal();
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
    dialog.current?.close();
    go(item.destination);
  }
  return (
    <>
      <Action kind="secondary" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k" onClick={open}>
        <Icon name="search" />Commands <kbd>⌘ K</kbd>
      </Action>
      <dialog ref={dialog} className={`fd-overlay studio-e2 fd-search${option === "C" ? " fd-sheet" : ""}`}
        data-option={option} aria-label="Command palette" onKeyDown={(event) => {
          if (option === "C" && event.altKey) {
            const item = results.find((c) => c.shortcut === event.key);
            if (item) { event.preventDefault(); choose(item); }
          }
        }}>
        {option === "C" && <div className="fd-split fd-search-context"><h2 className="studio-type-section">Plan commands</h2><Lock /></div>}
        <div className="fd-search-bar">
          <Icon name="search" />
          <input role="combobox" value={query} autoComplete="off" spellCheck={false} aria-autocomplete="list"
            aria-expanded="true" aria-controls={id} aria-label="Search commands" placeholder="Search commands"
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
  const [location, go] = useState<Destination>("Fleet");
  return (
    <Paper context="Workspace" tools={<Launcher option={option} go={go} />}>
      <div className="fd-frame fd-narrow fd-stack">
        <div className="fd-split">
          <h1 className="studio-type-page" aria-live="polite">{location}</h1>
          <Block sample={sample} />
        </div>
        <Ledger sample={sample} />
        <div className="fd-split"><Lock /><p className="fd-muted">Open commands with ⌘ K or Ctrl K.</p></div>
      </div>
    </Paper>
  );
}
