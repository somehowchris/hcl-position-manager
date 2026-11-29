import { StrataView } from "@/features/strata/StrataView";
import { loadInitialPortfolio } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function PositionsPage() {
  const initialResult = await loadInitialPortfolio();
  return <StrataView initialResult={initialResult} />;
}
