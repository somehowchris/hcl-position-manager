import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Navigation } from "@/components/studio/foundation/Navigation";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Navigation",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Navigation option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Navigation option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Navigation option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "C", "A"]} />,
};
