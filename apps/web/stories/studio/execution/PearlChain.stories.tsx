import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { PearlChain } from "@/components/studio/execution/PearlChain";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/PearlChain",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <PearlChain option="A" /> };
export const OptionB: Story = { render: () => <PearlChain option="B" /> };
export const OptionC: Story = { render: () => <PearlChain option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
