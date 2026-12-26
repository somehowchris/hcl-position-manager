import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Surfaces } from "@/components/studio/foundation/Surfaces";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Surfaces",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Surfaces option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Surfaces option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Surfaces option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "C", "B"]} />,
};
