import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Recovery } from "@/components/studio/foundation/Recovery";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Recovery",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Recovery option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Recovery option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Recovery option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "B", "C"]} />,
};
