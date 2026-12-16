import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { useReview, type Guard } from "./Review";

function GuardRow({ guard }: { guard: Guard }) {
  const passed = guard.result === "Passed";
  return (
    <details className="d-check" open={!passed}>
      <summary>
        <span className="d-between">
          <span>{guard.label}</span>
          <span className={"d-row " + (passed ? "d-pass" : "d-issue")}>
            <StatusGlyph state={passed ? "succeeded" : guard.result === "Unchecked" ? "incomplete" : "failed"} decorative />
            {guard.result}
          </span>
        </span>
      </summary>
      <p>{guard.detail}</p>
      <code>{guard.evidence}</code>
    </details>
  );
}

export function GuardEvidence() {
  const { option, guards } = useReview();
  const passed = guards.filter((item) => item.result === "Passed");
  const exceptions = guards.filter((item) => item.result !== "Passed");
  const operations = [...new Set(guards.map((item) => item.operation))];
  const rows = (items: Guard[]) => items.map((guard) => <GuardRow key={guard.label} guard={guard} />);
  return (
    <section className={"d-guards d-guards-" + option} aria-label="Guard evidence">
      <div className="d-between">
        <h2 className="studio-type-section">{exceptions.length ? "Guard evidence blocks export" : "Guard evidence"}</h2>
        <span className={exceptions.length ? "d-issue" : "d-pass"}>{passed.length} of {guards.length} passed</span>
      </div>
      {option === "A" && rows(guards)}
      {option === "B" && <>
        {exceptions.length > 0 && rows(exceptions)}
        {passed.length > 0 && <details open={!exceptions.length}>
          <summary>Passed checks · {passed.length}</summary>
          {rows(passed)}
        </details>}
      </>}
      {option === "C" && operations.map((operation) => (
        <div key={operation} className="d-operation">
          <h3 className="studio-type-code">{operation}</h3>
          <div>{rows(guards.filter((item) => item.operation === operation))}</div>
        </div>
      ))}
    </section>
  );
}
