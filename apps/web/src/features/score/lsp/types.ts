/**
 * Frozen JSON Wire Contract between `crates/hpm-wasm` and `/score` CodeMirror 6 + Live DAG UI.
 * Matches `#779` §3 and `#780` §2-§3 1:1.
 */

export interface CatalogBundle {
  readonly manifest_json: string;
  readonly abis: Readonly<Record<string, string>>;
  readonly modules: Readonly<Record<string, string>>;
}

export interface InitCatalogResponse {
  readonly ok: boolean;
  readonly modules_loaded: number;
  readonly contracts_loaded: number;
  readonly templates_indexed: number;
  readonly error?: string;
}

export interface SpanDto {
  /** Inclusive CodeMirror 6 UTF-16 doc offset. */
  readonly start_utf16: number;
  /** Exclusive CodeMirror 6 UTF-16 doc offset. */
  readonly end_utf16: number;
  /** Inclusive UTF-8 byte offset. */
  readonly start_byte: number;
  /** Exclusive UTF-8 byte offset. */
  readonly end_byte: number;
  /** 1-based start line. */
  readonly line: number;
  /** 1-based start UTF-16 column. */
  readonly col: number;
  /** 1-based end line. */
  readonly end_line: number;
  /** 1-based end UTF-16 column. */
  readonly end_col: number;
  /** `end_utf16 - start_utf16` (min 1 for point spans). */
  readonly length: number;
}

export interface QuickFixEditDto {
  readonly span: SpanDto;
  readonly replacement: string;
}

export interface QuickFixDto {
  readonly title: string;
  readonly applicability: "machine_applicable" | "maybe_incorrect";
  readonly edits: readonly QuickFixEditDto[];
}

export interface IntelDiagnosticDto {
  /** Deterministic id: `${code}:${line}:${col}:${idx}`. */
  readonly id: string;
  /** E.g. `"E1002"`, `"E3013"`, `"W2005"`. */
  readonly code: string;
  /** E.g. `"HPM-E1002"`. */
  readonly hpm_code: string;
  readonly severity: "error" | "warning" | "info";
  readonly span: SpanDto;
  readonly message: string;
  readonly help: string | null;
  readonly quick_fixes: readonly QuickFixDto[];
}

export interface HclAnalyzeRequest {
  /** Monotonic doc revision echoed in response. */
  readonly version: number;
  readonly path?: string;
  readonly source: string;
  /** Optional caret offset to compute `active_node_id`. */
  readonly cursor_utf16?: number;
  readonly input_bindings?: Readonly<Record<string, string>>;
}

export interface HclCursorRequest {
  readonly source: string;
  readonly cursor_utf16: number;
  readonly path?: string;
}

export type CompletionKind =
  | "block"
  | "attribute"
  | "value"
  | "function"
  | "asset"
  | "position"
  | "module"
  | "contract"
  | "method"
  | "template"
  | "param"
  | "variable"
  | "local"
  | "action";

export interface CompletionItemDto {
  readonly label: string;
  readonly insert_text: string;
  readonly kind: CompletionKind;
  readonly detail: string;
  readonly documentation: string | null;
  readonly replace_span: SpanDto | null;
  readonly boost: number;
}

export interface HclCompletionsResponse {
  readonly items: readonly CompletionItemDto[];
  readonly replace_from_utf16: number;
}

export interface HoverFactDto {
  readonly key: string;
  readonly value: string;
}

export interface HoverInfoDto {
  readonly title: string;
  readonly kind: string;
  readonly signature: string | null;
  readonly summary: string;
  readonly facts: readonly HoverFactDto[];
  readonly span: SpanDto;
}

export interface HclHoverResponse {
  readonly hover: HoverInfoDto | null;
}

export interface DefinitionLocationDto {
  /** In-document span (`FileId 0`). */
  readonly target_span: SpanDto | null;
  /** E.g. `"protocols/weth/protocol.hcl"`. */
  readonly external_module_path: string | null;
  /** 1-based line inside external module. */
  readonly external_line: number | null;
  readonly symbol_name: string;
  readonly symbol_kind: string;
}

export interface HclDefinitionResponse {
  readonly definition: DefinitionLocationDto | null;
}

export interface LiveGraphNodeDto {
  readonly id: string;
  readonly label: string;
  readonly kind: string;
  readonly category: "position" | "action" | "read" | "assert" | "bridge";
  readonly chain: string;
  readonly protocol: string | null;
  readonly wave: number;
  readonly bundle_id: number | null;
  readonly stage: "CONST" | "SNAP" | "TX" | "RCPT";
  readonly state: "ready" | "optimized_away" | "blocked" | "failed" | "partial";
  readonly position_id: string | null;
  readonly inputs: readonly string[];
  readonly outputs: readonly string[];
  readonly span: SpanDto | null;
  readonly diagnostic_severity: "error" | "warning" | null;
  readonly diagnostic_count: number;
}

export type LiveGraphEdgeKind =
  | "data_flow"
  | "asset_flow"
  | "position_parent"
  | "async_bridge"
  | "guard"
  | "order";

export interface LiveGraphEdgeDto {
  readonly id: string;
  readonly from: string;
  readonly to: string;
  readonly kind: LiveGraphEdgeKind;
  readonly label: string | null;
  readonly asset: string | null;
  readonly amount_display: string | null;
}

export interface LiveGraphBundleDto {
  readonly bundle_id: number;
  readonly wave: number;
  readonly chain: string;
  readonly target: string;
  readonly node_ids: readonly string[];
  readonly required_boundaries: readonly number[];
}

export interface LiveGraphBoundaryDto {
  readonly boundary_id: number;
  readonly from_wave: number;
  readonly to_wave: number;
  readonly source_chain: string;
  readonly dest_chain: string;
  readonly bridge_protocol: string;
  readonly source_bundle_id: number;
  readonly dependent_bundle_ids: readonly number[];
  readonly eta_p50_secs: number;
  readonly eta_p95_secs: number;
}

export interface LiveGraphSummaryDto {
  readonly node_count: number;
  readonly edge_count: number;
  readonly position_count: number;
  readonly action_count: number;
  readonly wave_count: number;
  readonly bundle_count: number;
  readonly async_boundary_count: number;
  readonly chains: readonly string[];
  readonly pooled_reads: number;
  readonly coalesced_approvals: number;
  readonly netted_flows: number;
  readonly merged_swaps: number;
  readonly eliminated_bridges: number;
}

export interface LiveGraphDto {
  readonly mode: "solved" | "ast_fallback" | "empty";
  readonly plan_id: string | null;
  readonly async_strategy: "parallel_pre_async" | "sequential_source_first";
  readonly chains: readonly string[];
  readonly nodes: readonly LiveGraphNodeDto[];
  readonly edges: readonly LiveGraphEdgeDto[];
  readonly bundles: readonly LiveGraphBundleDto[];
  readonly boundaries: readonly LiveGraphBoundaryDto[];
  readonly summary: LiveGraphSummaryDto;
}

export interface HclAnalyzeResponse {
  readonly schema_version: string;
  readonly version: number;
  readonly ok: boolean;
  readonly program_id: string | null;
  readonly schema_generation: "v1" | "v2";
  readonly diagnostics: readonly IntelDiagnosticDto[];
  readonly graph: LiveGraphDto;
  readonly active_node_id: string | null;
}

/** Compact cursor-only delta emitted on `DOC_CACHE` hit (~75 B vs multi-MiB full response). */
export interface HclAnalyzeDeltaResponse {
  readonly unchanged: true;
  readonly version: number;
  readonly doc_version: number;
  readonly active_node_id: string | null;
}

/** Delta miss returned by `active_node_at_cursor` when `DOC_CACHE` was invalidated or mismatched. */
export interface HclAnalyzeDeltaMissResponse {
  readonly unchanged: false;
  readonly version: number;
  readonly doc_version: number;
  readonly active_node_id: null;
}

/** Full incremental analyze payload tagged with its assigned `doc_version`. */
export interface HclAnalyzeIncrementalFullResponse extends HclAnalyzeResponse {
  readonly unchanged?: false;
  readonly doc_version?: number;
}

export type HclWorkerAnalyzeWireResponse =
  | HclAnalyzeDeltaResponse
  | HclAnalyzeIncrementalFullResponse;

export type HclWorkerCursorWireResponse =
  | HclAnalyzeDeltaResponse
  | HclAnalyzeDeltaMissResponse;

export interface HclWorkerCursorRequest {
  readonly doc_version: number;
  readonly version: number;
  readonly cursor_utf16?: number;
}

export type LspEngineMode = "initializing" | "wasm" | "fallback";

export type LspWorkerRequestType =
  | "init"
  | "analyze"
  | "cursor"
  | "complete"
  | "hover"
  | "definition";

export interface LspWorkerRequest {
  readonly id: number;
  readonly type: LspWorkerRequestType;
  readonly payload?: unknown;
}

export interface LspWorkerResponse<T = unknown> {
  readonly id: number;
  readonly ok: boolean;
  readonly data?: T;
  readonly error?: string;
}
