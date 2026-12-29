import { StrataView } from "@/features/strata/StrataView";
import { prepareStrataPageSsrProps } from "@/lib/api/portfolioSsrSlice";
import { loadInitialPortfolio } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function PositionsPage() {
  const { initialResult, initialCompactPortfolio } = prepareStrataPageSsrProps(
    await loadInitialPortfolio(),
  );
  return (
    <StrataView
      initialResult={initialResult}
      initialCompactPortfolio={initialCompactPortfolio}
    />
  );
}
