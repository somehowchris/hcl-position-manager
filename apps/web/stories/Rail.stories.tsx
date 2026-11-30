import { useState } from "react";
import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect } from "storybook/test";
import { StatusBadge } from "@/components/glacier/StatusGlyph";
import { EditorialSheet, StepStrip } from "@/components/glacier/Surfaces";
import { RailMapView } from "@/features/rail-map/RailMapView";
import { useRailViewport } from "@/lib/rail-viewport/useRailViewport";
import { railResult } from "./api.fixture";

const steps = [
  { id: "simulate", label: "Simulate", state: "succeeded" },
  { id: "review", label: "Review", state: "awaiting-approval" },
  { id: "export", label: "Export", state: "not-started" },
] as const;

const nodes = [
  { id: "withdraw", label: "Withdraw collateral", x: 24, detail: "Release the approved share amount before the dependent swap." },
  { id: "swap", label: "Swap to USDC", x: 249, detail: "Consume only the amount made available by the withdrawal." },
  { id: "settle", label: "Check settlement", x: 474, detail: "Check the final token balance against the simulated result." },
] as const;

function ExecutionStages() {
  const viewport = useRailViewport();
  const [selected, setSelected] = useState<(typeof nodes)[number]>(nodes[0]);
  const nodeWidth = 176;

  return (
    <div className="space-y-6">
      <h1 className="type-verdict">Execution stages</h1>
      <StepStrip steps={steps} />
      <div className="flex flex-wrap items-center gap-3" role="group" aria-label="Rail zoom controls">
        <button type="button" className="firn-ghost-btn min-h-9 type-caption" onClick={viewport.zoomOut}>Zoom out</button>
        <output aria-label="Rail zoom" className="type-caption tabular-nums">{viewport.zoomPercent}%</output>
        <button type="button" className="firn-ghost-btn min-h-9 type-caption" onClick={viewport.zoomIn}>Zoom in</button>
        <button type="button" className="firn-ghost-btn min-h-9 type-caption" onClick={viewport.reset}>Reset map</button>
      </div>
      <div
        ref={viewport.containerRef}
        {...viewport.bindContainer}
        role="region"
        aria-label="Execution stage map"
        tabIndex={0}
        className="viz-stage viz-route-stage relative min-h-64"
      >
        <div
          className="relative h-40 w-168 origin-top-left"
          style={{ transform: viewport.transform }}
        >
          <span className="absolute start-6 top-1 type-caption text-ink-2">Base</span>
          <svg className="absolute inset-0 pointer-events-none" viewBox="0 0 672 160" aria-hidden="true">
            <path d="M 200 78 H 249 M 425 78 H 474" fill="none" stroke="var(--viz-plum)" strokeWidth="2" />
          </svg>
          {nodes.map((node) => (
            <button
              key={node.id}
              type="button"
              aria-pressed={selected.id === node.id}
              onClick={() => setSelected(node)}
              onFocus={() => viewport.revealBounds({ minX: node.x, minY: 52, maxX: node.x + nodeWidth, maxY: 104 })}
              className="viz-route-node absolute top-13 min-h-13 rounded-full border border-line-control bg-sheet px-4 py-2 type-body-sm"
              style={{ left: node.x, width: nodeWidth }}
            >
              {node.label}
            </button>
          ))}
        </div>
      </div>
      <EditorialSheet aria-label="Stage details" className="pt-4 space-y-2">
        <StatusBadge state="simulated" label="Simulated stage" tone="lagoon" />
        <h2 className="type-title">{selected.label}</h2>
        <p className="type-body text-ink-2">{selected.detail}</p>
      </EditorialSheet>
    </div>
  );
}

const meta = {
  title: "Workbench/Rail",
  component: ExecutionStages,
} satisfies Meta<typeof ExecutionStages>;

export default meta;
type Story = StoryObj<typeof meta>;

export const InspectAndZoom: Story = {
  play: async ({ canvas, userEvent }) => {
    const swap = canvas.getByRole("button", { name: "Swap to USDC" });
    swap.focus();
    await userEvent.keyboard("{Enter}");
    await expect(swap).toHaveAttribute("aria-pressed", "true");
    await expect(canvas.getByRole("heading", { name: "Swap to USDC" })).toBeVisible();
  },
};

export const ExecutionPlan: Story = {
  render: () => <RailMapView initialResult={railResult} />,
};
