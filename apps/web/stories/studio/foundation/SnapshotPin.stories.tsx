import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { SnapshotPin } from "@/components/studio/foundation/SnapshotPin";
import { StudioCompare } from "../shared/StudioCompare";
import { sample } from "./sample";

const meta = {
  title: "Studio/Foundation/SnapshotPin",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <SnapshotPin option="A" sample={sample} /> };
export const OptionB: Story = { render: () => <SnapshotPin option="B" sample={sample} /> };
export const OptionC: Story = { render: () => <SnapshotPin option="C" sample={sample} /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "C", "B"]} />,
};
