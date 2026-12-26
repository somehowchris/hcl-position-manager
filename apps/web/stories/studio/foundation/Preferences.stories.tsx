import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Preferences } from "@/components/studio/foundation/Preferences";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Preferences",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Preferences option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Preferences option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Preferences option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "A", "B"]} />,
};
