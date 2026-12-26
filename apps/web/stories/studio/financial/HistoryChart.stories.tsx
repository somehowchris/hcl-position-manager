import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { HistoryChart } from "@/components/studio/financial/HistoryChart";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/HistoryChart",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <HistoryChart option="A" /> };
export const OptionB: Story = { render: () => <HistoryChart option="B" /> };
export const OptionC: Story = { render: () => <HistoryChart option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
