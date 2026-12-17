import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { FleetToolbar } from "@/components/studio/portfolio/FleetToolbar";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Fleet Toolbar",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <FleetToolbar option="A" /> };
export const OptionB: Story = { render: () => <FleetToolbar option="B" /> };
export const OptionC: Story = { render: () => <FleetToolbar option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
