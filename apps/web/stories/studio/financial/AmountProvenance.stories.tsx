import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { AmountProvenance } from "@/components/studio/financial/Evidence";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/AmountProvenance",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <AmountProvenance option="A" /> };
export const OptionB: Story = { render: () => <AmountProvenance option="B" /> };
export const OptionC: Story = { render: () => <AmountProvenance option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
