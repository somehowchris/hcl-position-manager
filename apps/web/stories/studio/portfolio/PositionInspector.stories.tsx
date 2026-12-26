import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { PositionInspector } from "@/components/studio/portfolio/PositionInspector";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Position Inspector",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <PositionInspector option="A" /> };
export const OptionB: Story = { render: () => <PositionInspector option="B" /> };
export const OptionC: Story = { render: () => <PositionInspector option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
