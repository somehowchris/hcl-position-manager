import { useState } from "react";
import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { HclCodeMirror } from "@/features/score/HclCodeMirror";
import type { HclDiagnosticItem } from "@/lib/api/types";

const initialSource = 'position "base_vault" {\n  target = "unsupported://vault"\n}\n';
const exampleDiagnostics: readonly HclDiagnosticItem[] = [
  {
    id: "example-target",
    code: "HCL013",
    severity: "error",
    line: 2,
    col: 12,
    length: 21,
    message: "This fixture does not resolve a protocol target.",
    help: "Edit the source to clear the previous diagnostic.",
  },
];
const noDiagnostics: readonly HclDiagnosticItem[] = [];

function EditorDiagnostic() {
  const [source, setSource] = useState(initialSource);
  const current = source === initialSource;

  return (
    <div className="space-y-5">
      <h1 className="type-verdict">Strategy source</h1>
      <p role="status" className="type-body text-ink-2">
        {current ? "One diagnostic at line 2" : "Source changed. Recheck the strategy."}
      </p>
      <HclCodeMirror
        value={source}
        diagnostics={current ? exampleDiagnostics : noDiagnostics}
        onChange={setSource}
        focusLine={current ? 2 : null}
      />
    </div>
  );
}

const meta = {
  title: "Workbench/Score",
  component: EditorDiagnostic,
} satisfies Meta<typeof EditorDiagnostic>;

export default meta;
type Story = StoryObj<typeof meta>;

export const EditDiagnostic: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.getByLabelText("HCL strategy source editor")).toBeVisible();
    await expect(canvas.getByRole("status")).toHaveTextContent("One diagnostic at line 2");
  },
};
