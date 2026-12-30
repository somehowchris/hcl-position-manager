import { ReviewDeskView } from "@/features/review-desk/ReviewDeskView";
import { loadInitialLatestReview } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function ReviewDeskPage({
  searchParams,
}: {
  readonly searchParams: Promise<{ plan?: string | string[]; execution?: string | string[] }>;
}) {
  const [{ plan, execution }, initialResult] = await Promise.all([
    searchParams,
    // The desk needs an immediate preview. Its fresh clock read fills the
    // shared cache with the complete graph after hydration.
    loadInitialLatestReview("desk-preview"),
  ]);
  const expectedReview = plan === undefined && execution === undefined ? undefined : {
    planId: typeof plan === "string" ? plan : "",
    executionId: typeof execution === "string" ? execution : "",
  };

  return (
    <ReviewDeskView
      key={expectedReview ? JSON.stringify(expectedReview) : "latest"}
      initialResult={initialResult}
      expectedReview={expectedReview}
    />
  );
}
