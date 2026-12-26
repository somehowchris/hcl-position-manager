import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { ExitGap } from "@/components/studio/financial/Valuation";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/ExitGap",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <ExitGap option="A" /> };
export const OptionB: Story = { render: () => <ExitGap option="B" /> };
export const OptionC: Story = { render: () => <ExitGap option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
