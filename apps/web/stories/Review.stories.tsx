import { useState } from "react";
import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import {
  EditorialSheet,
  HairlineWaterfall,
  HazardSlab,
  QuietToggleGroup,
  VerdictHeroBand,
} from "@/components/glacier/Surfaces";
import { StatusBadge } from "@/components/glacier/StatusGlyph";
import { ReviewDeskView } from "@/features/review-desk/ReviewDeskView";
import { railResult } from "./api.fixture";

const meta = {
  title: "Workbench/Review",
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const Verdicts: Story = {
  render: () => (
    <div className="space-y-6">
      <VerdictHeroBand
        tone="glacier"
        layout="panorama"
        headline="Ready to export."
        summary="The simulation passed. Review the amounts and linked evidence before exporting an unsigned payload."
        metaSlot={<StatusBadge state="simulated" label="Simulated" tone="lagoon" />}
      />
      <VerdictHeroBand
        tone="caution"
        headline="Review required."
        summary="The estimated exit falls outside the preferred routing band. Check the sources of the difference before you continue."
        metaSlot={<StatusBadge state="caution" label="Caution" tone="saffron" />}
      />
      <HazardSlab
        title="Export blocked."
        summary="An approval would grant a spender broader access than the strategy permits."
        counterfactualLabel="If approved"
        counterfactualDetail="The spender could transfer more than the required position balance."
      />
    </div>
  ),
};

export const ReviewWorkspace: Story = {
  render: () => <ReviewDeskView initialResult={railResult} />,
  play: async ({ canvas }) => {
    await expect(canvas.getByRole("heading", { name: "Preview only. Not certified." })).toBeVisible();
    await expect(canvas.getByTestId("review-decision")).toBeVisible();
    await expect(canvas.getByTestId("download-unsigned-btn")).toBeDisabled();
  },
};

const routingOptions = [
  { value: "solo", label: "Solo" },
  { value: "joint", label: "Joint" },
] as const;

function ValuationComparison() {
  const [mode, setMode] = useState<"solo" | "joint">("solo");
  const slippage = mode === "solo" ? 74 : 22;
  const gas = 6;
  const exit = (12000 - slippage - gas).toFixed(2);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="type-verdict">Review exit economics</h1>
        <QuietToggleGroup label="Routing strategy" value={mode} onChange={setMode} options={routingOptions} />
      </div>
      <EditorialSheet className="pt-4 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="type-title">Realizable exit</h2>
          <Amount
            value={exit}
            denom="USDC"
            className="type-figure"
            data-testid="story-valuation-exit"
            provenance={{
              source: "Local simulation fixture",
              block: "Base #23,800,000",
              method: "Selected route after slippage and gas",
              freshness: "Fixed example",
            }}
          />
        </div>
        <HairlineWaterfall
          ariaLabel="Proceeds bridge"
          openLabel="Accounting mark"
          openValue={<Amount value="12000.00" denom="USDC" />}
          steps={[
            { id: "slippage", label: "Estimated slippage", delta: -slippage, value: <Amount value={String(-slippage)} denom="USDC" signed /> },
            { id: "gas", label: "Network fees", delta: -gas, value: <Amount value={String(-gas)} denom="USDC" signed /> },
          ]}
          closeLabel="Net exit value"
          closeValue={<Amount value={exit} denom="USDC" />}
        />
      </EditorialSheet>
    </div>
  );
}

export const ValuationAndProvenance: Story = {
  render: () => <ValuationComparison />,
  play: async ({ canvas, userEvent }) => {
    const exit = canvas.getByTestId("story-valuation-exit");
    await expect(exit).toHaveTextContent(/11[,’']920[.,]00/);
    await userEvent.click(canvas.getByRole("button", { name: "Joint" }));
    await expect(canvas.getByRole("button", { name: "Joint" })).toHaveAttribute("aria-pressed", "true");
    await expect(exit).toHaveTextContent(/11[,’']972[.,]00/);
    await userEvent.click(exit);
    await expect(canvas.getByRole("dialog")).toHaveTextContent("Base #23,800,000");
    await userEvent.keyboard("{Escape}");
    await expect(canvas.queryByRole("dialog")).not.toBeInTheDocument();
  },
};
