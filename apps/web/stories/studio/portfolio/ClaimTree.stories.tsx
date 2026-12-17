import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { ClaimTree } from "@/components/studio/portfolio/ClaimTree";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Claim Tree",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <ClaimTree option="A" /> };
export const OptionB: Story = { render: () => <ClaimTree option="B" /> };
export const OptionC: Story = { render: () => <ClaimTree option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
