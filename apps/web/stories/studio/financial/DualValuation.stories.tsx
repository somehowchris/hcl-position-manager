import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { DualValuation } from "@/components/studio/financial/Valuation";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/DualValuation",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <DualValuation option="A" /> };
export const OptionB: Story = { render: () => <DualValuation option="B" /> };
export const OptionC: Story = { render: () => <DualValuation option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
