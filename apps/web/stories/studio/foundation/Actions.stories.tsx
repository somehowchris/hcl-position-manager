import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Actions } from "@/components/studio/foundation/Actions";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Actions",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Actions option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Actions option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Actions option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["B", "A", "C"]} />,
};
