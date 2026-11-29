import { ReviewDeskView } from "@/features/review-desk/ReviewDeskView";
import { loadInitialLatestReview } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function ReviewDeskPage() {
  const initialResult = await loadInitialLatestReview();
  return <ReviewDeskView initialResult={initialResult} />;
}
