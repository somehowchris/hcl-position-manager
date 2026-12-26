import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { FigureStrip } from "@/components/studio/financial/Evidence";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/FigureStrip",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <FigureStrip option="A" /> };
export const OptionB: Story = { render: () => <FigureStrip option="B" /> };
export const OptionC: Story = { render: () => <FigureStrip option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
