import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { CommandPalette } from "@/components/studio/foundation/CommandPalette";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/CommandPalette",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <CommandPalette option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <CommandPalette option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <CommandPalette option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "A", "C"]} />,
};
