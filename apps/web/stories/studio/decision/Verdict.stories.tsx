import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { StudioCompare } from "../shared/StudioCompare";
import { DecisionStudio } from "./DecisionStudio";

const meta = {
  title: "Studio/Decision/Verdict",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <DecisionStudio family="Verdict" option="A" /> };
export const OptionB: Story = { render: () => <DecisionStudio family="Verdict" option="B" /> };
export const OptionC: Story = { render: () => <DecisionStudio family="Verdict" option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["C", "A", "B"]} />,
};
