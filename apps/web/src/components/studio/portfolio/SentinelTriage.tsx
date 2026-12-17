import { useEffect, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatDecimalString, formatInteger } from "@/lib/format/amount";
import { sentinelTriage, type WhoMustAct } from "../../../../stories/studio/shared/studioFixtures";
import type { Candidate } from "./Portfolio";
import "./portfolio.css";
import "./sentinel.css";

const response = {
  GuardianHandled: ["The Guardian completed the exit.", "Receipt recorded. Check the confirmed exit against the pinned block."],
  GuardianInFlight: ["An exit was sent. Avoid a duplicate.", "Confirmation pending. Wait for the Guardian receipt before taking another action."],
  UserActionRequired: ["No automatic exit is in progress.", "Check the affected pool and exit route in your wallet. This preview cannot submit a transaction."],
  MultiSigCoSignNeeded: ["The exit needs more signatures.", "One of two signatures collected. Verify the proposed exit with the second signer."],
};

export function SentinelTriage({ option }: Candidate) {
  const { locale } = usePreferences();
  const [who, setWho] = useState<WhoMustAct>("UserActionRequired");
  const [privacy, setPrivacy] = useState(false);
  const [seen, acknowledge] = useState(false);
  const [paused, setPaused] = useState(false);
  const [review, setReview] = useState(false);
  const details = useRef<HTMLDetailsElement>(null);
  const evidence = useRef<HTMLHeadingElement>(null);
  const top = useRef<HTMLHeadingElement>(null);
  const incident = sentinelTriage[who];
  const protectedExit = who === "GuardianHandled";
  const time = new Date(incident.observed_at_unix_ms).toISOString().slice(11, 16);
  const [help, detail] = response[who];
  useEffect(() => {
    if (!paused) return;
    const timer = window.setTimeout(() => setPaused(false), 3600000);
    return () => window.clearTimeout(timer);
  }, [paused]);
  const situation = <section className="pf-situation" key="situation">
    <div className="pf-between">
      <span className="pf-kicker">Sentinel / {incident.chain_label} · Demo</span>
      <time>{time} UTC</time>
    </div>
    {option === "A" && <h1 ref={top} tabIndex={-1}>{incident.plain_verdict}</h1>}
    <div className={"pf-incident-state" + (protectedExit ? " pf-protected" : "")}>
      <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7">
        {protectedExit ? <><circle cx="10" cy="10" r="8" /><path d="m6 10 3 3 5-6"/></> :
          <path strokeLinejoin="round" d="M10 2 19 18H1Z M10 7v5m0 1.5V15"/>}
      </svg>
      {protectedExit ? "Exit confirmed" : "Risk active"}{seen && " · Acknowledged"}
    </div>
    {option !== "A" && <h1 ref={top} tabIndex={-1}>{incident.plain_verdict}</h1>}
  </section>;
  const exposure = <section key="exposure" className="pf-exposure">
    <div className="pf-between">
      <span>{protectedExit ? "At risk before exit" : "Amount at risk"}</span>
      <button className="pf-link" aria-pressed={privacy} onClick={() => setPrivacy(!privacy)}>
        {privacy ? "Show amount" : "Hide amount"}
      </button>
    </div>
    <div className="pf-impact">
      {privacy ? <><span aria-hidden="true">••••</span><span className="sr-only">Amount hidden</span></> :
        <bdi dir="ltr">{formatDecimalString(incident.at_risk_display.split(" ")[0]!.replaceAll(",", ""), { locale })}</bdi>}
      <span> USDC</span>
    </div>
  </section>;
  const responsibility = <section key="responsibility" className="pf-response">
    <h2>{incident.outcome_label}</h2>
    <p>{help}</p>
  </section>;
  const order = option === "A" ? [situation, responsibility, exposure] :
    option === "B" ? [exposure, situation, responsibility] : [responsibility, situation, exposure];

  return <main className="pf pf-sentinel studio-type-body" data-option={option} data-responsibility={who}>
    <div className="pf-decision">
      <article>
        {order}
        <div className="pf-next">
          <button className="pf-action" onClick={() => {
            if (details.current) details.current.open = true;
            setReview(true);
            requestAnimationFrame(() => {
              evidence.current?.focus({ preventScroll: true });
              evidence.current?.scrollIntoView({ block: "start" });
            });
          }}>{incident.action}<span aria-hidden="true">→</span></button>
        </div>
      </article>
    </div>
    <details className="pf-incident-details pf-plane" ref={details}>
      <summary>Incident details</summary>
      <section className="pf-trace">
        <h2 ref={evidence} tabIndex={-1} className="studio-type-section">{review ? incident.action : "Incident response"}</h2>
        {review && <p>{detail}</p>}
        <details>
          <summary>Trace and model evidence</summary>
          <dl className="pf-pairs">
            <div><dt>Observed block</dt><dd>{incident.chain_label} #{formatInteger(incident.block_number, locale)}</dd></div>
            <div><dt>Replay frame</dt><dd>3 · Reserve drain</dd></div>
            <div><dt>Model estimate</dt><dd>9,450 bp</dd></div>
            <div><dt>Loss avoided / cost</dt><dd>1,420 / 48 bp</dd></div>
          </dl>
        </details>
        <div className="pf-management">
          <button onClick={() => acknowledge(true)}>{seen ? "Acknowledged" : "Acknowledge alert"}</button>
          <p>{protectedExit ? "The exit is confirmed." : "Risk active. Acknowledging only stops repeat alerts."}</p>
        </div>
        <div className="pf-management">
          <button aria-pressed={paused} onClick={() => setPaused(!paused)}>
            {paused ? "Resume automation" : "Pause automation"}
          </button>
          <p>Applies to future actions for 1 position only. Resumes automatically after 1 hour. Does not cancel sent transactions.</p>
          {paused && <p role="status">Demo pause until 04:14 UTC.</p>}
        </div>
      </section>
    </details>
    <label className="pf-scenarios">Demo incident
      <select value={who} onChange={event => {
        setWho(event.target.value as WhoMustAct);
        acknowledge(false);
        setReview(false);
        if (details.current) details.current.open = false;
        setPaused(false);
        window.scrollTo(0, 0);
        top.current?.focus({ preventScroll: true });
      }}>
        {Object.values(sentinelTriage).map(state => <option key={state.who_must_act} value={state.who_must_act}>{state.outcome_label}</option>)}
      </select>
    </label>
  </main>;
}
