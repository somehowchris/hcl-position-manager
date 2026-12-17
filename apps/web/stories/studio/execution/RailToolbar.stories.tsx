import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { RailMap } from "@/components/studio/execution/RailMap";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/RailToolbar",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <RailMap family="RailToolbar" option="A" /> };
export const OptionB: Story = { render: () => <RailMap family="RailToolbar" option="B" /> };
export const OptionC: Story = { render: () => <RailMap family="RailToolbar" option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
