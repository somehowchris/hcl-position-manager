import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { OpWithdrawal } from "@/components/studio/execution/OpWithdrawal";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/OpWithdrawal",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <OpWithdrawal option="A" /> };
export const OptionB: Story = { render: () => <OpWithdrawal option="B" /> };
export const OptionC: Story = { render: () => <OpWithdrawal option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
