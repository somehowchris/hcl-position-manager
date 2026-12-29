import { LedgerWallView } from "@/features/ledger-wall/LedgerWallView";
import { stripStrataForFleetSsr } from "@/lib/api/portfolioSsrSlice";
import { loadInitialPortfolio } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function FleetPage() {
  const initialResult = stripStrataForFleetSsr(await loadInitialPortfolio());
  return <LedgerWallView initialResult={initialResult} />;
}
