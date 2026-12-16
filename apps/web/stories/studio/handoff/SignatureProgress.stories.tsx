import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { SignatureProgress } from "@/components/studio/handoff/SignatureProgress";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/SignatureProgress",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <SignatureProgress option="A" /> };
export const OptionB: Story = { render: () => <SignatureProgress option="B" /> };
export const OptionC: Story = { render: () => <SignatureProgress option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "A", "C"]} />,
};
