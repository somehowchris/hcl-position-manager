import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { HclEditor } from "@/components/studio/execution/HclEditor";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/Diagnostics",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <HclEditor family="Diagnostics" option="A" /> };
export const OptionB: Story = { render: () => <HclEditor family="Diagnostics" option="B" /> };
export const OptionC: Story = { render: () => <HclEditor family="Diagnostics" option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
