import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { HclEditor } from "@/components/studio/execution/HclEditor";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/HclEditor",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <HclEditor option="A" /> };
export const OptionB: Story = { render: () => <HclEditor option="B" /> };
export const OptionC: Story = { render: () => <HclEditor option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
