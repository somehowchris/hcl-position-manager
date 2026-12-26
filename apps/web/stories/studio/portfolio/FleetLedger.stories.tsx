import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { FleetLedger } from "@/components/studio/portfolio/FleetLedger";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Fleet Ledger",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <FleetLedger option="A" /> };
export const OptionB: Story = { render: () => <FleetLedger option="B" /> };
export const OptionC: Story = { render: () => <FleetLedger option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
