import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { expect, fn } from "storybook/test";
import { EmptyStateCard, OfflineStateCard } from "@/components/glacier/BrandArt";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import { FigureStrip, PageHeader } from "@/components/glacier/Surfaces";
import { StatusBadge } from "@/components/glacier/StatusGlyph";

const meta = {
  title: "Workbench/Recovery and valuation states",
  component: OfflineStateCard,
} satisfies Meta<typeof OfflineStateCard>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Offline: Story = {
  args: { onRetry: fn() },
  render: (args) => <OfflineStateCard status={503} onRetry={args.onRetry} />,
  play: async ({ canvas, userEvent, args }) => {
    await expect(canvas.getByRole("status")).toHaveTextContent("HTTP 503");
    await userEvent.click(canvas.getByTestId("retry-backend-btn"));
    await expect(args.onRetry).toHaveBeenCalledTimes(1);
    await expect(canvas.getByTestId("retry-backend-btn")).toBeEnabled();
  },
};

export const Empty: Story = {
  render: () => (
    <EmptyStateCard
      title="No reviewed plan yet."
      detail="Run a strategy simulation to see its valuation, routes, and approval evidence."
      actionLabel="Open Score"
    />
  ),
  play: async ({ canvas }) => {
    await expect(canvas.getByRole("link", { name: "Open Score" })).toHaveAttribute("href", "/score");
  },
};

export const PortfolioValues: Story = {
  render: () => (
    <div className="space-y-6">
      <PageHeader title="Portfolio values" subtitle="Coverage conditions stay visible alongside priced amounts." />
      <FigureStrip
        ariaLabel="Valuation outcomes"
        items={[
          { id: "mark", label: "Accounting mark", value: <Amount value="60378.21" denom="USDC" />, detail: "Pinned on Base" },
          { id: "scoped", label: "Partial coverage", value: <Amount value="41000" denom="USDC" outcome="incomplete" />, detail: "One market omitted" },
          { id: "unpriced", label: "Missing reference price", value: <Amount value={null} outcome="unpriced" />, detail: "Supply unchanged" },
          { id: "unavailable", label: "Exit route", value: <Amount value={null} outcome="no_executable_route" />, detail: "No executable route" },
        ]}
      />
      <div className="flex flex-wrap gap-3">
        <StatusBadge state="simulated" label="Simulated" tone="lagoon" />
        <StatusBadge state="awaiting-approval" label="Awaiting confirmation" tone="signal" />
        <StatusBadge state="caution" label="Price caution" tone="saffron" />
        <StatusBadge state="critical" label="Blocked" tone="garnet" />
      </div>
    </div>
  ),
};
