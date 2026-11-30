import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { HistoricalAnalyticsView } from "@/features/history/HistoricalAnalyticsView";
import { historyAddress, historyRange } from "./api.fixture";

const meta = {
  title: "Workbench/History",
  component: HistoricalAnalyticsView,
  args: { initialRange: historyRange },
} satisfies Meta<typeof HistoricalAnalyticsView>;

export default meta;
type Story = StoryObj<typeof meta>;

export const CheckpointsAndAttribution: Story = {
  play: async ({ canvas, userEvent }) => {
    await userEvent.type(canvas.getByTestId("history-address-input"), historyAddress);
    await userEvent.click(canvas.getByTestId("history-run-btn"));
    await expect(await canvas.findByTestId("history-nav-svg")).toBeVisible();
  },
};
