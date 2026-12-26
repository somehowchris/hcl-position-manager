import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { HistoryQuery } from "@/components/studio/financial/HistoryQuery";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/HistoryQuery",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <HistoryQuery option="A" /> };
export const OptionB: Story = { render: () => <HistoryQuery option="B" /> };
export const OptionC: Story = { render: () => <HistoryQuery option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
