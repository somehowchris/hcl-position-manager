import { useEffect, useState } from "react";
import { heartbeats, STUDIO_NOW_MS } from "../../../../stories/studio/shared/studioFixtures";
import { type Candidate, Page } from "./Portfolio";
import "./heartbeat.css";

const checks = [599, 600, 86400] as const;
type Silence = typeof checks[number];
const lastSeen = new Date(STUDIO_NOW_MS - heartbeats[599].silence_secs * 1000).toISOString();
const levels = {
  599: { name: "Nominal", icon: "○", note: "Heartbeat received within 10 minutes. Position risk is assessed separately." },
  600: { name: "Degraded", icon: "△", note: "Ten minutes without a heartbeat. New incidents may go undetected." },
  86400: { name: "Critical blind spot", icon: "◆", note: "No heartbeat for 24 hours. Check positions directly until monitoring resumes." },
};

export function Heartbeat({ option }: Candidate) {
  const [elapsed, setElapsed] = useState<Silence>(599);
  const [recovery, setRecovery] = useState(false);
  const [offline, setOffline] = useState(() => !navigator.onLine);
  useEffect(() => {
    const disconnect = () => setOffline(true);
    const reconnect = () => setOffline(false);
    window.addEventListener("offline", disconnect);
    window.addEventListener("online", reconnect);
    setOffline(!navigator.onLine);
    return () => {
      window.removeEventListener("offline", disconnect);
      window.removeEventListener("online", reconnect);
    };
  }, []);
  const heartbeat = heartbeats[elapsed];
  const level = levels[elapsed];
  const watching = heartbeat.status === "Healthy";
  const state = watching ? "Heartbeat received" : heartbeat.label;
  const when = <span className="pf-observed">Last observation · <time dateTime={lastSeen}>{lastSeen.slice(0, 10)} · {lastSeen.slice(11, 19)} UTC</time></span>;
  const age = <strong className="pf-age">{elapsed.toLocaleString("en-US")} s {offline ? "at last check" : "since observation"}
    <span>{offline && watching ? "Reconnect to verify coverage" : watching ? "600 s (10 min) threshold · 1 s left" : elapsed === 600 ? "10 minutes without coverage" : "24 hours without coverage"}</span>
  </strong>;
  const badge = <span className="pf-badge"><span aria-hidden="true">{level.icon}</span>{level.name}</span>;
  const reconnect = <button aria-expanded={recovery} onClick={() => setRecovery(!recovery)}>
    {recovery ? "Close recovery" : "Restore monitoring"}
  </button>;
  return <Page section="Sentinel" title="Monitoring" narrow>
    <div className="pf-between pf-clock">
      <h2 className="studio-type-title">Silence replay</h2>
      <div className="pf-tools">
        {checks.map(secs => <button key={secs} aria-pressed={elapsed === secs} disabled={secs < elapsed}
          onClick={() => setElapsed(secs)}>{secs.toLocaleString("en-US")} s</button>)}
        <button className="pf-link" onClick={() => { setElapsed(599); setRecovery(false); }}>Restart</button>
      </div>
    </div>
    <div role="status" aria-atomic="true" className="sr-only">{watching ? "" : level.name + ". " + state + ". " + level.note}</div>
    <div className="pf-heartbeat" data-option={option} data-elapsed={elapsed}>
      {offline && <div className="pf-offline" role="alert">
        <strong>Client offline — telemetry unverified</strong> (last observation may be stale)
      </div>}
      {offline && watching ? null : option === "A" ? <div className="pf-signal pf-between">
        <div>{badge}<h2 className="studio-type-section">{state}</h2><p>{level.note}</p></div>
        {!watching && reconnect}
      </div> : option === "B" ? <div className="pf-inline">
        <div className="pf-between">{when}{badge}</div>
        <div className="pf-between"><h2 className="studio-type-title">{state}</h2>{!watching && reconnect}</div>
        <p>{level.note}</p>
      </div> : <div className="pf-incident">
        <div className="pf-between">{badge}<span>Base · Sentinel</span></div>
        <h2 className="studio-type-figure">{state}</h2>
        <p>{level.note}</p>
        {!watching && reconnect}
      </div>}
      <div className="pf-between pf-foot">
        {option !== "B" || (offline && watching) ? when : <span>Base · Sentinel</span>}
        {age}
      </div>
      {recovery && <section className="pf-inset pf-plane">
        <h2 className="studio-type-title">Reconnect your node</h2>
        <p>Check the local node and alert service. Restart the disconnected service and verify a fresh heartbeat. Monitoring remains unavailable until one arrives.</p>
      </section>}
    </div>
  </Page>;
}
