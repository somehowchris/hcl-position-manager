import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Typography } from "@/components/studio/foundation/Typography";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Typography",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Typography option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Typography option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Typography option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "C", "A"]} />,
};
