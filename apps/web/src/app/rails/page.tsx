import { RailMapView } from "@/features/rail-map/RailMapView";
import { loadInitialLatestReview } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function RailMapPage() {
  const initialResult = await loadInitialLatestReview();
  return <RailMapView initialResult={initialResult} />;
}
