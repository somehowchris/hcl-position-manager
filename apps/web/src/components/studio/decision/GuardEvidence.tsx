import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Money, useReview, type Guard } from "./Review";

function GuardRow({ guard }: { guard: Guard }) {
  const { option } = useReview();
  const passed = guard.result === "Passed";
  const { floor } = guard;
  const heading = (
    <span className="d-between">
      <span>{guard.label} <span className="d-note">· {guard.operation}</span></span>
      <span className={"d-row " + (passed ? "d-pass" : "d-issue")}>
        <StatusGlyph state={passed ? "succeeded" : guard.result === "Unchecked" ? "incomplete" : "failed"} decorative />
        {guard.result}
      </span>
    </span>
  );
  if (option === "A" && passed) return (
    <details className="d-check d-compact">
      <summary>{heading}</summary>
      <p>{guard.detail}</p>
      <code>{guard.evidence}</code>
    </details>
  );
  return (
    <div className="d-check">
      {heading}
      {floor ? <>
        <p>Shortfall <strong><Money raw={floor.shortfall} /></strong></p>
        <dl className="d-floor">
          <div><dt>Expected floor</dt><dd><Money raw={floor.expected} /></dd></div>
          <div><dt>Observed</dt><dd><Money raw={floor.actual} /></dd></div>
        </dl>
      </> : <p>{guard.detail}</p>}
      <details>
        <summary>{floor ? "Guard payload" : guard.label + " evidence"}</summary>
        <code>{guard.evidence}</code>
      </details>
    </div>
  );
}

export function GuardEvidence() {
  const { option, guards } = useReview();
  const passed = guards.filter((item) => item.result === "Passed");
  const exceptions = guards.filter((item) => item.result !== "Passed");
  const rows = (items: Guard[]) => items.map((guard) => <GuardRow key={guard.label} guard={guard} />);
  return (
    <section className={"d-guards d-guards-" + option} aria-label="Guard evidence">
      <div className="d-between">
        <h2 className="studio-type-section">{exceptions.length ? "Export blocked" : "Guard evidence"}</h2>
        <span className={exceptions.length ? "d-issue" : "d-pass"}>{passed.length} of {guards.length} passed</span>
      </div>
      {rows(exceptions)}
      {exceptions.length > 0 && <p className="d-recovery">Repair the failed checks and simulate the plan again.</p>}
      {passed.length > 0 && <div className="d-passed">{rows(passed)}</div>}
    </section>
  );
}
