import { findActiveNodeForCursor } from "../graph/graphLayout";
import type { HclAnalyzeIncrementalFullResponse, HclAnalyzeRequest, HclAnalyzeResponse } from "./types";

interface SolvedDraft {
  readonly source: string;
  readonly response: HclAnalyzeResponse;
}

// Keep one additional small solved draft to navigate between two valid
// strategies. A large or unsuccessful analysis breaks the pair.
export class SolvedDraftHistory {
  private current: SolvedDraft | null = null;
  private previous: SolvedDraft | null = null;
  private pending: SolvedDraft | null = null;

  public clear(): void {
    this.current = null;
    this.previous = null;
    this.pending = null;
  }

  public record(
    req: HclAnalyzeRequest,
    wire: HclAnalyzeIncrementalFullResponse,
    response: HclAnalyzeResponse,
  ): void {
    if (
      req.source.length > 32_768 ||
      req.path !== undefined ||
      req.input_bindings !== undefined ||
      wire.version !== req.version ||
      wire.unchanged !== false ||
      !wire.doc_version ||
      wire.doc_version !== (wire.doc_version >>> 0) ||
      !response.ok ||
      !response.program_id ||
      response.diagnostics.length > 0 ||
      response.graph.mode !== "solved" ||
      response.graph.nodes.length > 256 ||
      response.graph.edges.length > 512
    ) {
      this.clear();
      return;
    }
    this.pending = null;
    if (this.current?.source !== req.source) this.previous = this.current;
    this.current = { source: req.source, response };
  }

  public prepare(source: string): boolean {
    this.pending = this.previous?.source === source ? this.previous : null;
    return this.pending !== null;
  }

  public take(req: HclAnalyzeRequest): HclAnalyzeResponse | null {
    // Recheck after any queued lint. Never reuse a different request or
    // return the old revision and selection to the new editor state.
    const draft = this.pending;
    this.pending = null;
    if (
      !draft ||
      draft.source !== req.source ||
      req.path !== undefined ||
      req.input_bindings !== undefined ||
      req.version !== (req.version >>> 0) ||
      (req.cursor_utf16 !== undefined && req.cursor_utf16 !== (req.cursor_utf16 >>> 0))
    ) return null;

    this.previous = this.current;
    this.current = draft;
    return {
      ...draft.response,
      version: req.version,
      active_node_id: findActiveNodeForCursor(draft.response.graph, req.cursor_utf16 ?? null),
    };
  }
}
