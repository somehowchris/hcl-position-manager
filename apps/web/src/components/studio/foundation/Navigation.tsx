import { useId, useLayoutEffect, useRef, useState } from "react";
import { Action, Block, Brand, Icon, Ledger, Lock, type Specimen } from "./shared";
import { destinations, Launcher, type Destination } from "./CommandPalette";
import { DemoScore } from "./DemoScore";
import "./shell.css";

const descriptions = {
  Fleet: "Inspect the positions behind your exit.",
  Strata: "Follow the underlying claims for each position.",
  History: "Compare the last recorded valuation.",
  Rail: "Trace the order of the planned steps.",
  Review: "Check the recorded plan and costs. Export is locked in this demo.",
};

export function Navigation({ option, sample, back }: Specimen & { back?: () => void }) {
  const workspace = useId();
  const main = useRef<HTMLElement>(null);
  const drawer = useRef<HTMLDialogElement>(null);
  const [location, setLocation] = useState<Destination>(back ? "Score" : "Fleet");
  const [width, setWidth] = useState(224);
  const [inverted, invert] = useState(true);
  const [costs, setCosts] = useState(false);
  const fromSetup = Boolean(back);
  useLayoutEffect(() => {
    if (fromSetup) main.current?.focus();
  }, [fromSetup]);

  function go(page: Destination, detail?: "export" | "costs") {
    drawer.current?.close();
    setLocation(page);
    setCosts(detail === "costs");
    main.current?.focus();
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
      style={{ gridTemplateColumns: `${option === "B" ? width : 112}px minmax(0, 1fr)` }}>
      <a href={`#${workspace}`} target="_self" className="fd-skip"
        onFocus={(event) => {
          // A stacked comparison can also scroll outside this document.
          window.frameElement?.scrollIntoView({ block: "nearest" });
          event.currentTarget.scrollIntoView({ block: "nearest" });
        }}
        onClick={(event) => {
          // Embedded stories may have a parent base target. Keep focus in this document.
          event.preventDefault();
          main.current?.focus();
        }}>Skip to workspace</a>
      <header className={`fd-chrome${option === "A" && inverted ? " studio-field" : ""}`}>
        <Brand />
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
            <strong className="fd-row"><Icon name="lock" />Recorded demo</strong>
            <Block sample={sample} />
          </div>
          <Launcher option={option} go={go} />
        </div>
        <main className="fd-stack" ref={main} id={workspace} tabIndex={-1}>
          <div className="fd-split">
            <h1 className="studio-type-page" aria-live="polite">{location}</h1>
            {location === "Review" ? (
              <Action onClick={() => setCosts(!costs)}>{costs ? "Show valuation" : "Inspect costs"} <Icon name="down" /></Action>
            ) : location !== "Score" && <Action onClick={() => go("Review")}>Open Review <Icon name="arrow" /></Action>}
          </div>
          {location === "Score" ? <DemoScore sample={sample} review={() => go("Review")} /> : (
            <>
              <p className="fd-muted">{descriptions[location]}</p>
              <Ledger sample={sample} costs={costs} />
            </>
          )}
          {option === "C" && (
            <div className="fd-mobile-rail" role="group" aria-label="Quick destinations">
              {links(["Score", "Review"])}
            </div>
          )}
        </main>
        <footer className="fd-split fd-muted studio-type-label">
          <Lock />Signing stays in your wallet.
          {back && <Action kind="link" onClick={back}>Back to setup</Action>}
        </footer>
      </div>
    </div>
  );
}
