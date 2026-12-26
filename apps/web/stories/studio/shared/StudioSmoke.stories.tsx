import { useRef } from "react";
import { createPortal } from "react-dom";
import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { useSseStore } from "@/lib/api/sse-store";
import { formatDecimalString, scaleRawToDecimalString } from "@/lib/format/amount";
import { StudioCompare } from "./StudioCompare";
import { STUDIO_NOW, studioFixtures } from "./studioFixtures";
import { fleetPortfolio } from "./studioFleetFixture";

const meta = {
  title: "Studio/Shared/Studio Smoke",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

const tones = ["Cobalt", "Signal", "Lagoon", "Saffron", "Ember", "Garnet", "Slate", "Lilac"];
const valuation = studioFixtures.review.tier_1_clean.dual_valuation;
const amounts = [
  ["Accounting mark", valuation.onchain_mark_base, "mark"],
  ["Solo exit", valuation.swap_realizable_base, "exit"],
  ["Exit costs", valuation.inefficiency_gap_base, "cost"],
] as const;

function Ramp() {
  const { locale } = usePreferences();
  const { eventCount } = useSseStore();
  const details = useRef<HTMLDialogElement>(null);
  const { isGlowing } = useGlowClaim("studio-details", "active-selection", true);
  return (
    <main className="studio-smoke">
      <header className="studio-field">
        <div>
          <h1 className="studio-type-verdict">HPM <em className="studio-type-editorial">Studio</em></h1>
          <p className="studio-type-body">Swiss × Panelo × Lonser</p>
        </div>
        <button type="button" className="studio-type-control" aria-haspopup="dialog"
          data-glow={isGlowing} onClick={() => details.current?.showModal()}>
          Fixture details
        </button>
      </header>
      <section>
        <h2 className="studio-type-section">Tonal families</h2>
        <ul className="studio-type-control">
          {tones.map((name) => {
            const token = `--tone-${name.toLowerCase()}`;
            return (
              <li key={name} style={{
                background: `var(${token}-bg)`, borderColor: `var(${token}-border)`, color: `var(${token}-fg)`,
              }}>
                <span aria-hidden="true" style={{ background: `var(${token}-solid)` }} />
                {name}
              </li>
            );
          })}
        </ul>
      </section>
      <section>
        <h2 className="studio-type-section">Example valuation in USDC</h2>
        <dl>
          {amounts.map(([label, raw, mark]) => (
            <div key={label}>
              <dt className="studio-type-body">
                <span aria-hidden="true" data-mark={mark} className={mark === "mark" ? "firn-fill-firn" : undefined} />
                {label}
              </dt>
              <dd className="studio-type-figure">
                <bdi dir="ltr" data-ui-number>{formatDecimalString(scaleRawToDecimalString(raw, 6), { locale })}</bdi>
              </dd>
            </div>
          ))}
        </dl>
      </section>
      {createPortal(
        <dialog className="studio-e2 studio-details" ref={details} aria-labelledby="fixture-title">
          <h2 className="studio-type-title" id="fixture-title">Fixture details</h2>
          <p className="studio-type-body">{fleetPortfolio.fleetRows.length} positions · {eventCount} recorded events</p>
          <p className="studio-type-code">{STUDIO_NOW}</p>
          <button type="button" className="studio-type-control" onClick={() => details.current?.close()}>Close</button>
        </dialog>,
        document.body,
      )}
    </main>
  );
}

// Identical specimens isolate the harness itself from any Stage 1 design choices.
export const OptionA: Story = { render: () => <Ramp /> };
export const OptionB: Story = { render: () => <Ramp /> };
export const OptionC: Story = { render: () => <Ramp /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "C", "A"]} />,
};
