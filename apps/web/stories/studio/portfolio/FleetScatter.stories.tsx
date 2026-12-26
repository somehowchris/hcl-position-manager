import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { FleetScatter } from "@/components/studio/portfolio/FleetScatter";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Fleet Scatter",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <FleetScatter option="A" /> };
export const OptionB: Story = { render: () => <FleetScatter option="B" /> };
export const OptionC: Story = { render: () => <FleetScatter option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
