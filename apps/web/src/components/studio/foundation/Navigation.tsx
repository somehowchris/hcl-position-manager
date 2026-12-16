import { useId, useRef, useState } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Action, Block, Brand, Icon, Ledger, Lock, type Specimen } from "./shared";
import { destinations, Launcher, type Destination } from "./CommandPalette";
import "./shell.css";

const descriptions: Record<Destination, string> = {
  Fleet: "Inspect the positions behind your exit.",
  Strata: "Follow the underlying claims for each position.",
  History: "Compare the last recorded valuation.",
  Score: "Check the strategy before you simulate.",
  Rail: "Trace the order of the planned steps.",
  Review: "Check the plan and costs. Export is locked in this demo.",
};

export function Navigation({ option, sample }: Specimen) {
  const workspace = useId();
  const drawer = useRef<HTMLDialogElement>(null);
  const [location, setLocation] = useState<Destination>("Fleet");
  const [width, setWidth] = useState(224);
  const [inverted, invert] = useState(true);
  const [costs, setCosts] = useState(false);
  function go(page: Destination) {
    drawer.current?.close();
    setLocation(page);
    setCosts(false);
  }
  function links(items: readonly Destination[]) {
    return items.map((item) => (
      <button key={item} type="button" aria-current={location === item ? "page" : undefined} onClick={() => go(item)}>
        {option !== "A" && <Icon name={item} />}{item}
      </button>
    ));
  }
  const nav = (
    <nav aria-label="Workspaces">
      {option === "B" ? (
        <>
          <h2 className="studio-type-label">Portfolio</h2>
          {links(destinations.slice(0, 3))}
          <h2 className="studio-type-label">Execution</h2>
          {links(destinations.slice(3))}
          <label className="fd-copy studio-type-label">
            Sidebar width · {width}px
            <input type="range" min={192} max={320} step={8} value={width} onChange={(e) => setWidth(e.target.valueAsNumber)} />
          </label>
        </>
      ) : links(destinations)}
    </nav>
  );

  return (
    <div className="fd fd-shell" data-option={option}
      style={{ gridTemplateColumns: `${option === "B" ? width : 100}px minmax(0, 1fr)` }}>
      <a href={`#${workspace}`} className="fd-skip">Skip to workspace</a>
      <header className={`fd-chrome${option === "A" && inverted ? " studio-field" : ""}`}>
        <Brand />
        {option === "C" && <span className="fd-mobile-location studio-type-title">{location}</span>}
        {nav}
        {option === "A" && <Action kind="secondary" aria-pressed={inverted} onClick={() => invert(!inverted)}>
          {inverted ? "Paper header" : "Cobalt header"}
        </Action>}
        <Action className="fd-menu" kind="secondary" aria-haspopup="dialog" onClick={() => drawer.current?.showModal()}>
          <Icon name="menu" />Menu
        </Action>
      </header>
      <dialog ref={drawer} className="fd-overlay studio-e2 fd-sheet" aria-label="Navigation">
        <div className="fd-split"><Brand /><Action kind="quiet" onClick={() => drawer.current?.close()}>Close <Icon name="close" /></Action></div>
        {nav}
      </dialog>
      <div className="fd-desk">
        <div className="fd-split fd-location">
          <div className="fd-row">
            <span className="fd-row"><StatusGlyph state="simulated" decorative />Connected · Demo</span>
            <Block sample={sample} />
          </div>
          <Launcher option={option} go={go} />
        </div>
        {option === "C" && (
          <div className="fd-mobile-rail" role="group" aria-label="Quick destinations">
            {links(["Strata", "Score", "Rail"])}
          </div>
        )}
        <main className="fd-stack" id={workspace} tabIndex={-1}>
          <div className="fd-split">
            <h1 className="studio-type-page" aria-live="polite">{location}</h1>
            {location === "Review" ? (
              <Action onClick={() => setCosts(!costs)}>{costs ? "Show valuation" : "Inspect costs"} <Icon name="down" /></Action>
            ) : <Action onClick={() => go("Review")}>Open Review <Icon name="arrow" /></Action>}
          </div>
          <p className="fd-muted">{descriptions[location]}</p>
          <Ledger sample={sample} costs={costs} />
        </main>
        <footer className="fd-split fd-muted studio-type-label">
          <Lock />Signing stays in your wallet.
        </footer>
      </div>
    </div>
  );
}
