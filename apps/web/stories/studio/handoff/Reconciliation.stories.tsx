import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Reconciliation } from "@/components/studio/handoff/Reconciliation";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/Reconciliation",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Reconciliation option="A" /> };
export const OptionB: Story = { render: () => <Reconciliation option="B" /> };
export const OptionC: Story = { render: () => <Reconciliation option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "A", "B"]} />,
};
