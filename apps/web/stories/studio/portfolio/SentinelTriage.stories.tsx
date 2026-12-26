import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { SentinelTriage } from "@/components/studio/portfolio/SentinelTriage";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Sentinel Triage",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <SentinelTriage option="A" /> };
export const OptionB: Story = { render: () => <SentinelTriage option="B" /> };
export const OptionC: Story = { render: () => <SentinelTriage option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
