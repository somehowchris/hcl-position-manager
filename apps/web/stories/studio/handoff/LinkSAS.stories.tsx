import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { LinkSAS } from "@/components/studio/handoff/LinkSAS";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/LinkSAS",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <LinkSAS option="A" /> };
export const OptionB: Story = { render: () => <LinkSAS option="B" /> };
export const OptionC: Story = { render: () => <LinkSAS option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "C", "B"]} />,
};
