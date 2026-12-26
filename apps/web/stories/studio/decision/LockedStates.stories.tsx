import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { StudioCompare } from "../shared/StudioCompare";
import { DecisionStudio } from "./DecisionStudio";

const meta = {
  title: "Studio/Decision/LockedStates",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <DecisionStudio family="LockedStates" option="A" /> };
export const OptionB: Story = { render: () => <DecisionStudio family="LockedStates" option="B" /> };
export const OptionC: Story = { render: () => <DecisionStudio family="LockedStates" option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "A", "B"]} />,
};
