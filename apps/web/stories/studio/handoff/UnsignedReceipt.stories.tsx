import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { UnsignedReceipt } from "@/components/studio/handoff/UnsignedReceipt";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/UnsignedReceipt",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <UnsignedReceipt option="A" /> };
export const OptionB: Story = { render: () => <UnsignedReceipt option="B" /> };
export const OptionC: Story = { render: () => <UnsignedReceipt option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "B", "C"]} />,
};
