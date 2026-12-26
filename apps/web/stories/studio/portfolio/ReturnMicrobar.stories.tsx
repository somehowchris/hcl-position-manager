import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { ReturnMicrobar } from "@/components/studio/portfolio/ReturnMicrobar";
import { StudioCompare } from "../shared/StudioCompare";

const meta = {
  title: "Studio/Portfolio/Return Microbar",
  parameters: { studio: true, layout: "fullscreen" },
} satisfies Meta;
export default meta;
type Story = StoryObj<typeof meta>;

export const OptionA: Story = { render: () => <ReturnMicrobar option="A" /> };
export const OptionB: Story = { render: () => <ReturnMicrobar option="B" /> };
export const OptionC: Story = { render: () => <ReturnMicrobar option="C" /> };
export const Compare: Story = { render: (_, { id }) => <StudioCompare storyId={id} /> };
