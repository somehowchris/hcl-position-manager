import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { SimulationTrace } from "@/components/studio/execution/SimulationTrace";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Execution/SimulationTrace",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;

export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <SimulationTrace option="A" /> };
export const OptionB: Story = { render: () => <SimulationTrace option="B" /> };
export const OptionC: Story = { render: () => <SimulationTrace option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
