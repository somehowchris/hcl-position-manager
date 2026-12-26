import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { RailMap } from "@/components/studio/execution/RailMap";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/RailMap",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <RailMap option="A" /> };
export const OptionB: Story = { render: () => <RailMap option="B" /> };
export const OptionC: Story = { render: () => <RailMap option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
