import { ScoreEditorView } from "@/features/score/ScoreEditorView";
import { analyzeFallback } from "@/features/score/lsp/fallbackAnalyzer";
import { buildStarterHcl } from "@/features/score/starterHcl";
import { loadInitialProtocolCatalog } from "@/lib/api/server";

export const dynamic = "force-dynamic";

export default async function ScorePage() {
  const initialResult = await loadInitialProtocolCatalog();
  const initialPreviewGraph =
    initialResult?.ok && initialResult.data.length > 0
      ? analyzeFallback(
          { version: 0, source: buildStarterHcl(initialResult.data) },
          initialResult.data,
        ).graph
      : null;
  return (
    <ScoreEditorView
      initialResult={initialResult}
      initialPreviewGraph={initialPreviewGraph}
    />
  );
}
