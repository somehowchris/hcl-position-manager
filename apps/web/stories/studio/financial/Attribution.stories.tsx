import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Attribution } from "@/components/studio/financial/Attribution";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/Attribution",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Attribution option="A" /> };
export const OptionB: Story = { render: () => <Attribution option="B" /> };
export const OptionC: Story = { render: () => <Attribution option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
