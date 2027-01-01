import { useState } from "react";
import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { HclCodeMirror } from "@/features/score/HclCodeMirror";
import "@/features/score/graph/score-graph.css";
import "@/features/score/score-workspace.css";
import { ScoreEditorView } from "@/features/score/ScoreEditorView";
import type { HclDiagnosticItem } from "@/lib/api/types";
import { scoreResult } from "./api.fixture";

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

export const Workspace: Story = {
  render: () => <ScoreEditorView initialResult={scoreResult} />,
  play: async ({ canvas, userEvent }) => {
    const compile = canvas.getByTestId("score-compile-btn");
    const plan = canvas.getByTestId("score-plan-btn");
    const simulate = canvas.getByTestId("score-simulate-btn");
    await expect(await canvas.findByRole("textbox")).toBeVisible();
    await expect(compile).toHaveAttribute("data-variant", "primary");
    await userEvent.click(compile);
    await expect(plan).toHaveAttribute("data-variant", "primary");
    await userEvent.click(plan);
    await expect(simulate).toHaveAttribute("data-variant", "primary");
    await userEvent.click(simulate);
    const review = canvas.getByTestId("score-open-review-link");
    await expect(review).toHaveAttribute("data-variant", "primary");
    await expect(canvas.getByTestId("revm-trace-waterfall")).toHaveTextContent("Live fork");
  },
};
