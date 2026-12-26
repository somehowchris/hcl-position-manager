import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { Status } from "@/components/studio/foundation/Status";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/Status",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <Status option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <Status option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <Status option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "B", "C"]} />,
};
