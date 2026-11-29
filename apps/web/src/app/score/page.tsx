import { ScoreEditorView } from "@/features/score/ScoreEditorView";
import { loadInitialProtocolCatalog } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function ScorePage() {
  const initialResult = await loadInitialProtocolCatalog();
  return <ScoreEditorView initialResult={initialResult} />;
}
