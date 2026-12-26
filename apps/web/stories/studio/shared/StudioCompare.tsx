import { useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";

type Option = "A" | "B" | "C";

interface StudioCompareProps {
  /** CSF family ID or the Compare story's context.id. Siblings export OptionA/B/C. */
  storyId: string;
  order?: readonly [Option, Option, Option];
  blinded?: boolean;
  allowReveal?: boolean;
}

/** Compare: { render: (_, { id }) => <StudioCompare storyId={id} /> } */
export function StudioCompare({
  storyId, order = ["A", "B", "C"], blinded = true, allowReveal = true,
}: StudioCompareProps) {
  const { scheme, contrast, cvd, density, locale } = usePreferences();
  const [hidden, setHidden] = useState(blinded);
  const family = storyId.split("--")[0];
  const globals = `scheme:${scheme};contrast:${contrast};cvd:${cvd};density:${density};locale:${locale}`;
  return (
    <main className="studio-compare">
      <header className="studio-field">
        <h1 className="studio-type-section">Compare candidates</h1>
        {allowReveal && (
          <button type="button" className="studio-type-control" onClick={() => setHidden(!hidden)}>
            {hidden ? "Show identities" : "Hide identities"}
          </button>
        )}
      </header>
      <div className="studio-frames">
        {order.map((option, index) => {
          const label = hidden ? `Candidate ${index + 1}` : `Option ${option}`;
          const id = `${family}--option-${option.toLowerCase()}`;
          return (
            <section key={id}>
              <h2 className="studio-type-title">{label}</h2>
              <iframe title={label} src={`./iframe.html?id=${encodeURIComponent(id)}&viewMode=story&globals=${globals}`} />
            </section>
          );
        })}
      </div>
    </main>
  );
}
