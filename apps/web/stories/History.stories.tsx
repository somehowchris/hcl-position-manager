import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect, fn } from "storybook/test";
import { HistoricalAnalyticsView } from "@/features/history/HistoricalAnalyticsView";
import { HistoryWait } from "@/features/history/HistoryWait";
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

const cancelWait = fn();

export const WaitingForAnalysis: Story = {
  render: () => (
    <div className="history-workbench">
      <HistoryWait startedAt={Date.now() - 83_000} onCancel={cancelWait} />
    </div>
  ),
  play: async ({ canvas, userEvent }) => {
    await expect(await canvas.findByTestId("history-wait", undefined, { timeout: 3_000 })).toBeVisible();
    await expect(canvas.getByRole("timer")).toHaveTextContent(/^1:2\d$/);
    await userEvent.click(canvas.getByTestId("history-cancel-btn"));
    await expect(cancelWait).toHaveBeenCalled();
  },
};
