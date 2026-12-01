import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { LedgerWallView } from "@/features/ledger-wall/LedgerWallView";
import { StrataView } from "@/features/strata/StrataView";
import { portfolioResult } from "./api.fixture";

const meta = { title: "Workbench/Portfolio" } satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const Fleet: Story = {
  render: () => <LedgerWallView initialResult={portfolioResult} />,
  play: async ({ canvas }) => {
    await expect(canvas.getByTestId("fleet-virtual-list")).toBeVisible();
  },
};

export const Strata: Story = {
  render: () => <StrataView initialResult={portfolioResult} />,
  play: async ({ canvas }) => {
    await expect(canvas.getByRole("treegrid")).toBeVisible();
  },
};
