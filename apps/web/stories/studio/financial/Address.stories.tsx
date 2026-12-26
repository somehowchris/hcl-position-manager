import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Address } from "@/components/studio/financial/Evidence";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/Address",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Address option="A" /> };
export const OptionB: Story = { render: () => <Address option="B" /> };
export const OptionC: Story = { render: () => <Address option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
