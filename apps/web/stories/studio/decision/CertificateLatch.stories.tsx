import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { StudioCompare } from "../shared/StudioCompare";
import { DecisionStudio } from "./DecisionStudio";

const meta = {
  title: "Studio/Decision/CertificateLatch",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <DecisionStudio family="CertificateLatch" option="A" /> };
export const OptionB: Story = { render: () => <DecisionStudio family="CertificateLatch" option="B" /> };
export const OptionC: Story = { render: () => <DecisionStudio family="CertificateLatch" option="C" /> };
export const Compare: Story = {
  render: (_, { id }) => <StudioCompare storyId={id} order={["A", "C", "B"]} />,
};
