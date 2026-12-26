import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Heartbeat } from "@/components/studio/portfolio/Heartbeat";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Heartbeat",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Heartbeat option="A" /> };
export const OptionB: Story = { render: () => <Heartbeat option="B" /> };
export const OptionC: Story = { render: () => <Heartbeat option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
