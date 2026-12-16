import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { ProceedsBridge } from "@/components/studio/financial/Bridge";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Financial/ProceedsBridge",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <ProceedsBridge option="A" /> };
export const OptionB: Story = { render: () => <ProceedsBridge option="B" /> };
export const OptionC: Story = { render: () => <ProceedsBridge option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
