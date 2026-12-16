import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { AssetFlow } from "@/components/studio/financial/AssetFlow";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/AssetFlow",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <AssetFlow option="A" /> };
export const OptionB: Story = { render: () => <AssetFlow option="B" /> };
export const OptionC: Story = { render: () => <AssetFlow option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
