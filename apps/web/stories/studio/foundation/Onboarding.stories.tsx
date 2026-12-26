import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Onboarding } from "@/components/studio/foundation/Onboarding";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Onboarding",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Onboarding option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Onboarding option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Onboarding option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "B", "A"]} />,
};
