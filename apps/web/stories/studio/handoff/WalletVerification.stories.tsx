import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { WalletVerification } from "@/components/studio/handoff/WalletVerification";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Handoff/WalletVerification",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <WalletVerification option="A" /> };
export const OptionB: Story = { render: () => <WalletVerification option="B" /> };
export const OptionC: Story = { render: () => <WalletVerification option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "C", "A"]} />,
};
