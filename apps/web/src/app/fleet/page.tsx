import { LedgerWallView } from "@/features/ledger-wall/LedgerWallView";
import { loadInitialPortfolio } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function FleetPage() {
  const initialResult = await loadInitialPortfolio();
  return <LedgerWallView initialResult={initialResult} />;
}
