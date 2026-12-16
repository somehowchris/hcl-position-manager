import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { CoSignerBrief } from "@/components/studio/handoff/CoSignerBrief";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/CoSignerBrief",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <CoSignerBrief option="A" /> };
export const OptionB: Story = { render: () => <CoSignerBrief option="B" /> };
export const OptionC: Story = { render: () => <CoSignerBrief option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "B", "A"]} />,
};
