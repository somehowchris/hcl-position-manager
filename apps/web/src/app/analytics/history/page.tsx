import { HistoricalAnalyticsView } from "@/features/history/HistoricalAnalyticsView";

export const dynamic = "force-dynamic";

export default function HistoricalAnalyticsPage() {
  const todayUtc = new Date();
  todayUtc.setUTCHours(0, 0, 0, 0);
  const dayMs = 86_400_000;
  const toDate = new Date(todayUtc.getTime() - dayMs).toISOString().slice(0, 10);
  const fromDate = new Date(todayUtc.getTime() - 30 * dayMs).toISOString().slice(0, 10);

  return <HistoricalAnalyticsView initialRange={{ fromDate, toDate }} />;
}
