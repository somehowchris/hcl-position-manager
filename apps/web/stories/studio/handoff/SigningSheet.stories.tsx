import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { SigningSheet } from "@/components/studio/handoff/SigningSheet";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/SigningSheet",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <SigningSheet option="A" /> };
export const OptionB: Story = { render: () => <SigningSheet option="B" /> };
export const OptionC: Story = { render: () => <SigningSheet option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "A", "B"]} />,
};
