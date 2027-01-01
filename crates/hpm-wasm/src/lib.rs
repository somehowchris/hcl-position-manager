#![doc = include_str!("../README.md")]

//! Thin `wasm-bindgen` entrypoint exposing the sans-IO HCL Language Intelligence & Live Solved DAG
//! engine via JSON-in / JSON-out functions (`init_catalog`, `analyze`, `analyze_incremental`,
//! `active_node_at_cursor`, `complete`, `hover`, `definition`).

pub mod analyzer;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use hpm_hcl::intel::{
    AsyncStrategyDto, GraphModeDto, HclCompletionsResponse, HclDefinitionResponse,
    HclHoverResponse, LiveGraphDto, LiveGraphSummaryDto,
};
use wasm_bindgen::prelude::wasm_bindgen;

use crate::analyzer::{
    CachedDoc, HclAnalyzeDeltaResponse, HclAnalyzeRequest, HclAnalyzeResponse, HclCursorRequest,
    InitCatalogResponse, LoadedCatalog, RetainCache, SchemaGenerationDto, analyze_hcl_internal,
    complete_hcl_with_cache, definition_hcl_with_cache, hover_hcl_with_cache,
};

thread_local! {
    static CATALOG: RefCell<Option<Arc<LoadedCatalog>>> = const { RefCell::new(None) };
    static DOC_CACHE: RefCell<Option<CachedDoc>> = const { RefCell::new(None) };
    static NEXT_DOC_VERSION: Cell<u32> = const { Cell::new(1) };
}

fn current_catalog() -> Option<Arc<LoadedCatalog>> {
    CATALOG.with(|cell| cell.borrow().as_ref().map(Arc::clone))
}

/// Allocates the next non-zero monotonic document version (`0` is reserved as "uncached").
fn next_doc_version() -> u32 {
    NEXT_DOC_VERSION.with(|cell| {
        let current = cell.get();
        let next = current.wrapping_add(1);
        cell.set(if next == 0 { 1 } else { next });
        if current == 0 { 1 } else { current }
    })
}

/// Initializes the in-memory contract registry and protocol module catalog from raw UTF-8 bytes
/// of either a zero-escape `HPMCAT1` framed payload or a JSON-encoded [`analyzer::CatalogBundle`].
///
/// Accepts a JS `Uint8Array` directly without UTF-8 -> UTF-16 -> UTF-8 string transcoding across
/// the WASM boundary.
#[wasm_bindgen]
pub fn init_catalog_bytes(catalog_bytes: &[u8]) -> String {
    let Ok(catalog_str) = core::str::from_utf8(catalog_bytes) else {
        return String::from(
            r#"{"ok":false,"modules_loaded":0,"contracts_loaded":0,"templates_indexed":0,"error":"catalog payload is not valid UTF-8"}"#,
        );
    };
    init_catalog(catalog_str)
}

/// Initializes the in-memory contract registry and protocol module catalog from either a
/// zero-escape `HPMCAT1` framed UTF-8 payload or a JSON-encoded [`analyzer::CatalogBundle`].
#[wasm_bindgen]
pub fn init_catalog(catalog_json: &str) -> String {
    let response = match LoadedCatalog::from_bundle_json(catalog_json) {
        Ok(loaded) => {
            let summary = loaded.init_summary();
            let shared = Arc::new(loaded);
            CATALOG.with(|cell| {
                *cell.borrow_mut() = Some(shared);
            });
            DOC_CACHE.with(|cell| {
                *cell.borrow_mut() = None;
            });
            // Advance doc version so stale client_doc_version tokens can never match post-init.
            let _ = next_doc_version();
            summary
        }
        Err(err) => InitCatalogResponse {
            ok: false,
            modules_loaded: 0,
            contracts_loaded: 0,
            templates_indexed: 0,
            error: Some(err),
        },
    };
    encode_json_or_fallback(
        &response,
        r#"{"ok":false,"modules_loaded":0,"contracts_loaded":0,"templates_indexed":0,"error":"serialization failed"}"#,
    )
}

const ANALYZE_FALLBACK_JSON: &str = r#"{"schema_version":"1.0.0","version":0,"ok":false,"program_id":null,"schema_generation":"v1","diagnostics":[],"graph":{"mode":"empty","plan_id":null,"async_strategy":"parallel_pre_async","chains":[],"nodes":[],"edges":[],"bundles":[],"boundaries":[],"summary":{"node_count":0,"edge_count":0,"position_count":0,"action_count":0,"wave_count":0,"bundle_count":0,"async_boundary_count":0,"chains":[],"pooled_reads":0,"coalesced_approvals":0,"netted_flows":0,"merged_swaps":0,"eliminated_bridges":0}},"active_node_id":null}"#;

const ANALYZE_INCREMENTAL_FALLBACK_JSON: &str = r#"{"unchanged":false,"doc_version":0,"schema_version":"1.0.0","version":0,"ok":false,"program_id":null,"schema_generation":"v1","diagnostics":[],"graph":{"mode":"empty","plan_id":null,"async_strategy":"parallel_pre_async","chains":[],"nodes":[],"edges":[],"bundles":[],"boundaries":[],"summary":{"node_count":0,"edge_count":0,"position_count":0,"action_count":0,"wave_count":0,"bundle_count":0,"async_boundary_count":0,"chains":[],"pooled_reads":0,"coalesced_approvals":0,"netted_flows":0,"merged_swaps":0,"eliminated_bridges":0}},"active_node_id":null}"#;

const DELTA_MISS_FALLBACK_JSON: &str =
    r#"{"unchanged":false,"version":0,"doc_version":0,"active_node_id":null}"#;

fn malformed_analyze_response(version: u64) -> HclAnalyzeResponse {
    HclAnalyzeResponse {
        schema_version: String::from(hpm_domain::SCHEMA_VERSION),
        version,
        ok: false,
        program_id: None,
        schema_generation: SchemaGenerationDto::V1,
        diagnostics: Vec::new(),
        graph: LiveGraphDto {
            mode: GraphModeDto::Empty,
            plan_id: None,
            async_strategy: AsyncStrategyDto::ParallelPreAsync,
            chains: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            bundles: Vec::new(),
            boundaries: Vec::new(),
            summary: LiveGraphSummaryDto::default(),
        },
        active_node_id: None,
    }
}

/// Compiles HCL source, emits `FileId(0)`-remapped UTF-16 diagnostics with quick-fixes, solves the
/// 5-pass execution DAG (or falls back to AST structure), and computes `active_node_id`.
///
/// Always returns the full [`HclAnalyzeResponse`] JSON envelope for full backward compatibility.
#[wasm_bindgen]
pub fn analyze(req_json: &str) -> String {
    let Ok(req) = serde_json::from_str::<HclAnalyzeRequest>(req_json) else {
        return encode_json_or_fallback(&malformed_analyze_response(0), ANALYZE_FALLBACK_JSON);
    };

    let cached_hit = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let doc = slot.as_mut()?;
        if !doc.matches_base_analyze_key(
            req.source.as_str(),
            &req.input_bindings,
            req.path.as_deref(),
        ) {
            return None;
        }
        if doc.refresh_fallback_graph_for_cursor(req.cursor_utf16) {
            doc.set_doc_version(next_doc_version());
        }
        let resp = doc.refresh_response_for_cursor(req.version, req.cursor_utf16)?;
        Some(encode_json_or_fallback(resp, ANALYZE_FALLBACK_JSON))
    });
    if let Some(json) = cached_hit {
        return json;
    }

    let catalog = current_catalog();
    let (resp, cached) = analyze_hcl_internal(catalog.as_deref(), &req, RetainCache::Populate);
    let encoded = encode_json_or_fallback(&resp, ANALYZE_FALLBACK_JSON);
    if let Some(mut doc) = cached {
        let doc_version = next_doc_version();
        doc.store_response_with_key(doc_version, req.source, req.path, req.input_bindings, resp);
        DOC_CACHE.with(|cell| {
            *cell.borrow_mut() = Some(doc);
        });
    }
    encoded
}

/// Incremental analysis entrypoint eliminating multi-MiB JSON serialization on cursor-only
/// `DOC_CACHE` hits.
///
/// - When `client_doc_version != 0`, matches `DOC_CACHE`'s assigned `doc_version`, AND `source`,
///   `path`, and `input_bindings` match byte-for-byte, updates only `active_node_id` and returns a
///   compact `~75 B` [`HclAnalyzeDeltaResponse`] (`{"unchanged":true,"version":...,"doc_version":v,"active_node_id":...}`).
/// - When `source`/`path`/`input_bindings` match `DOC_CACHE` but `client_doc_version` is `0` or
///   stale, reuses the cached compilation without recompiling and emits the full response tagged
///   with `"unchanged":false,"doc_version":v`.
/// - On any edit or cache miss, runs full compilation, assigns a fresh `doc_version`, and returns
///   the full response tagged with `"unchanged":false,"doc_version":v`.
#[wasm_bindgen]
#[expect(
    clippy::needless_pass_by_value,
    reason = "wasm-bindgen JS FFI exports require owned Option<String> arguments"
)]
pub fn analyze_incremental(
    source: &str,
    cursor_utf16: Option<usize>,
    client_doc_version: u32,
    version: Option<u32>,
    path: Option<String>,
    input_bindings_json: Option<String>,
) -> String {
    let req_version = u64::from(version.unwrap_or(0));
    let input_bindings: BTreeMap<String, String> = match input_bindings_json.as_deref() {
        None | Some("" | "{}") => BTreeMap::new(),
        Some(raw) => match serde_json::from_str(raw) {
            Ok(map) => map,
            Err(_) => {
                return encode_incremental_full_response(
                    0,
                    &malformed_analyze_response(req_version),
                );
            }
        },
    };

    let cached_hit = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let doc = slot.as_mut()?;
        if !doc.matches_base_analyze_key(source, &input_bindings, path.as_deref()) {
            return None;
        }
        let fallback_rebuilt = doc.refresh_fallback_graph_for_cursor(cursor_utf16);
        let doc_version = if fallback_rebuilt {
            let refreshed = next_doc_version();
            doc.set_doc_version(refreshed);
            refreshed
        } else {
            doc.doc_version()
        };
        if !fallback_rebuilt && client_doc_version != 0 && doc_version == client_doc_version {
            let delta = doc.refresh_cursor_delta(req_version, cursor_utf16)?;
            return Some(encode_json_or_fallback(&delta, DELTA_MISS_FALLBACK_JSON));
        }
        let resp = doc.refresh_response_for_cursor(req_version, cursor_utf16)?;
        Some(encode_incremental_full_response(doc_version, resp))
    });
    if let Some(json) = cached_hit {
        return json;
    }

    let req = HclAnalyzeRequest {
        version: req_version,
        path,
        source: String::from(source),
        cursor_utf16,
        input_bindings,
    };
    let catalog = current_catalog();
    let (resp, cached) = analyze_hcl_internal(catalog.as_deref(), &req, RetainCache::Populate);
    let doc_version = next_doc_version();
    let encoded = encode_incremental_full_response(doc_version, &resp);
    if let Some(mut doc) = cached {
        doc.store_response_with_key(doc_version, req.source, req.path, req.input_bindings, resp);
        DOC_CACHE.with(|cell| {
            *cell.borrow_mut() = Some(doc);
        });
    }
    encoded
}

/// Ultra-fast cursor-only query that resolves `active_node_id` directly from `DOC_CACHE` using
/// only scalar arguments (zero HCL source copy across WASM linear memory).
///
/// Returns `{"unchanged":true,"version":...,"doc_version":v,"active_node_id":...}` iff
/// `client_doc_version != 0` and matches the currently cached document; otherwise returns
/// `{"unchanged":false,"version":...,"doc_version":0,"active_node_id":null}` so the caller falls
/// back to [`analyze_incremental`] with the full source.
#[wasm_bindgen]
pub fn active_node_at_cursor(
    client_doc_version: u32,
    version: u32,
    cursor_utf16: Option<usize>,
) -> String {
    let req_version = u64::from(version);
    if client_doc_version != 0 {
        let hit = DOC_CACHE.with(|cell| {
            let mut slot = cell.borrow_mut();
            let doc = slot.as_mut()?;
            if doc.doc_version() != client_doc_version || !doc.matches_recovery_cursor(cursor_utf16)
            {
                return None;
            }
            let delta = doc.refresh_cursor_delta(req_version, cursor_utf16)?;
            Some(encode_json_or_fallback(&delta, DELTA_MISS_FALLBACK_JSON))
        });
        if let Some(json) = hit {
            return json;
        }
    }
    let miss = HclAnalyzeDeltaResponse {
        unchanged: false,
        version: req_version,
        doc_version: 0,
        active_node_id: None,
    };
    encode_json_or_fallback(&miss, DELTA_MISS_FALLBACK_JSON)
}

/// Computes instant context-aware HCL completions for a JSON-encoded [`analyzer::HclCursorRequest`].
#[wasm_bindgen]
pub fn complete(req_json: &str) -> String {
    let Ok(req) = serde_json::from_str::<HclCursorRequest>(req_json) else {
        return String::from(r#"{"items":[],"replace_from_utf16":0}"#);
    };
    let catalog = current_catalog();
    let resp: HclCompletionsResponse = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        complete_hcl_with_cache(catalog.as_deref(), &req, slot.as_mut())
    });
    encode_json_or_fallback(&resp, r#"{"items":[],"replace_from_utf16":0}"#)
}

/// Computes instant hover metadata for a JSON-encoded [`analyzer::HclCursorRequest`].
#[wasm_bindgen]
pub fn hover(req_json: &str) -> String {
    let Ok(req) = serde_json::from_str::<HclCursorRequest>(req_json) else {
        return String::from(r#"{"hover":null}"#);
    };
    let catalog = current_catalog();
    let resp: HclHoverResponse = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        hover_hcl_with_cache(catalog.as_deref(), &req, slot.as_mut())
    });
    encode_json_or_fallback(&resp, r#"{"hover":null}"#)
}

/// Resolves go-to-definition for a JSON-encoded [`analyzer::HclCursorRequest`].
#[wasm_bindgen]
pub fn definition(req_json: &str) -> String {
    let Ok(req) = serde_json::from_str::<HclCursorRequest>(req_json) else {
        return String::from(r#"{"definition":null}"#);
    };
    let catalog = current_catalog();
    let resp: HclDefinitionResponse = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        definition_hcl_with_cache(catalog.as_deref(), &req, slot.as_mut())
    });
    encode_json_or_fallback(&resp, r#"{"definition":null}"#)
}

fn encode_json_or_fallback<T: serde::Serialize>(value: &T, fallback: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| String::from(fallback))
}

fn encode_incremental_full_response(doc_version: u32, resp: &HclAnalyzeResponse) -> String {
    let body = encode_json_or_fallback(resp, ANALYZE_FALLBACK_JSON);
    let Some(tail) = body.strip_prefix('{') else {
        return String::from(ANALYZE_INCREMENTAL_FALLBACK_JSON);
    };
    let mut out = String::with_capacity(body.len().saturating_add(48));
    let _ = write!(out, r#"{{"unchanged":false,"doc_version":{doc_version},"#);
    out.push_str(tail);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_entrypoints_fail_closed_on_malformed_json_without_panicking() {
        let init_err: InitCatalogResponse =
            serde_json::from_str(&init_catalog("{not valid")).unwrap();
        assert!(!init_err.ok);
        assert!(init_err.error.is_some());

        let init_bytes_err: InitCatalogResponse =
            serde_json::from_str(&init_catalog_bytes(&[0xff, 0xfe])).unwrap();
        assert!(!init_bytes_err.ok);
        assert!(init_bytes_err.error.is_some());

        let analyze_err: HclAnalyzeResponse = serde_json::from_str(&analyze("bad json")).unwrap();
        assert!(!analyze_err.ok);
        assert_eq!(analyze_err.graph.mode, GraphModeDto::Empty);

        let inc_err: serde_json::Value = serde_json::from_str(&analyze_incremental(
            "",
            None,
            0,
            Some(1),
            None,
            Some("{not valid".to_owned()),
        ))
        .unwrap();
        assert_eq!(
            inc_err
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            inc_err.get("ok").and_then(serde_json::Value::as_bool),
            Some(false)
        );

        let cursor_miss: HclAnalyzeDeltaResponse =
            serde_json::from_str(&active_node_at_cursor(0, 1, Some(0))).unwrap();
        assert!(!cursor_miss.unchanged);
        assert_eq!(cursor_miss.doc_version, 0);

        let comp_err: HclCompletionsResponse = serde_json::from_str(&complete("bad")).unwrap();
        assert_eq!(comp_err.items.len(), 0);

        let hover_err: HclHoverResponse = serde_json::from_str(&hover("bad")).unwrap();
        assert!(hover_err.hover.is_none());

        let def_err: HclDefinitionResponse = serde_json::from_str(&definition("bad")).unwrap();
        assert!(def_err.definition.is_none());
    }

    fn assert_cached_matches_fresh(
        version: u64,
        src: &str,
        cursor_utf16: Option<usize>,
    ) -> HclAnalyzeResponse {
        use std::collections::BTreeMap;

        use crate::analyzer::analyze_hcl;

        let req_json = serde_json::json!({
            "version": version,
            "path": "strategy.hcl",
            "source": src,
            "cursor_utf16": cursor_utf16,
            "input_bindings": {}
        })
        .to_string();
        let cached: HclAnalyzeResponse = serde_json::from_str(&analyze(&req_json)).unwrap();
        let fresh = analyze_hcl(
            None,
            &HclAnalyzeRequest {
                version,
                path: Some("strategy.hcl".to_owned()),
                source: src.to_owned(),
                cursor_utf16,
                input_bindings: BTreeMap::new(),
            },
        );
        assert_eq!(
            cached, fresh,
            "cached analyze at cursor={cursor_utf16:?} must match fresh analyze identically"
        );
        cached
    }

    #[test]
    fn analyze_doc_cache_invalidates_fallback_graph_when_recovery_cursor_changes() {
        use hpm_hcl::intel::Utf16Mapper;

        // Clear thread-local state so this test is self-contained.
        DOC_CACHE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        CATALOG.with(|cell| {
            *cell.borrow_mut() = None;
        });

        let src = "workspace \"demo\" {\n  schema_version = \"1.0.0\"\n}\n\nasset \"weth_base\" {\n  chain    = \"base\"\n  address  = \"0x4200000000000000000000000000000000000006\"\n  decimals = 18\n}\n\nposition \"typing\" {\n  chain         = \"base\"\n  receipt_asset = asset.";
        let mapper = Utf16Mapper::new(src);
        let after_dot_u16 = mapper.byte_to_utf16(src.len());

        // 1. Analyze without cursor: `receipt_asset = asset.` is not blanked so `pos:typing` is absent.
        let resp_none = assert_cached_matches_fresh(1, src, None);
        assert!(!resp_none.ok);
        assert!(
            !resp_none.graph.nodes.iter().any(|n| n.id == "pos:typing"),
            "cursor-less syntax-error analyze must not recover unblanked incomplete line"
        );

        // Even if `complete` updates `CachedDoc.recovered` for `after_dot_u16`, the cached
        // fallback graph in `last_response` is still stale and must be invalidated on `analyze`.
        let comp_req = serde_json::json!({
            "source": src,
            "cursor_utf16": after_dot_u16
        })
        .to_string();
        let completions: HclCompletionsResponse =
            serde_json::from_str(&complete(&comp_req)).unwrap();
        assert!(completions.items.iter().any(|i| i.label == "weth_base"));

        // 2. Analyze the exact same buffer with cursor after the dot: cache must invalidate and
        // rebuild the fallback graph identically to a fresh uncached `analyze_hcl`.
        let resp_dot = assert_cached_matches_fresh(2, src, Some(after_dot_u16));
        assert!(
            resp_dot.graph.nodes.iter().any(|n| n.id == "pos:typing"),
            "moving cursor onto incomplete line must recover pos:typing in fallback graph; got {:?}",
            resp_dot
                .graph
                .nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>()
        );

        // 3. Moving cursor within the SAME incomplete line hits cache and stays bit-exact.
        let _ = assert_cached_matches_fresh(3, src, Some(after_dot_u16.saturating_sub(1)));

        // 4. Moving cursor back onto a complete line must also invalidate and match fresh analyze.
        let _ = assert_cached_matches_fresh(4, src, Some(0));
    }

    #[test]
    fn active_node_at_cursor_invalidates_when_recovery_cursor_changes() {
        use hpm_hcl::intel::Utf16Mapper;

        DOC_CACHE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        CATALOG.with(|cell| {
            *cell.borrow_mut() = None;
        });

        let src = "workspace \"demo\" {\n  schema_version = \"1.0.0\"\n}\n\nasset \"weth_base\" {\n  chain    = \"base\"\n  address  = \"0x4200000000000000000000000000000000000006\"\n  decimals = 18\n}\n\nposition \"typing\" {\n  chain         = \"base\"\n  receipt_asset = asset.";
        let mapper = Utf16Mapper::new(src);
        let after_dot_u16 = mapper.byte_to_utf16(src.len());

        // 1. Seed DOC_CACHE without cursor (pos:typing absent from fallback graph).
        let r1: serde_json::Value = serde_json::from_str(&analyze_incremental(
            src,
            None,
            0,
            Some(1),
            Some(String::from("strategy.hcl")),
            None,
        ))
        .unwrap();
        assert_eq!(
            r1.get("unchanged").and_then(serde_json::Value::as_bool),
            Some(false)
        );
        let v1 = u32::try_from(
            r1.get("doc_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap(),
        )
        .unwrap();
        assert!(v1 > 0);

        // 2. Scalar cursor query moving onto incomplete line must MISS so caller re-analyzes.
        let miss: HclAnalyzeDeltaResponse =
            serde_json::from_str(&active_node_at_cursor(v1, 2, Some(after_dot_u16))).unwrap();
        assert!(!miss.unchanged);
        assert_eq!(miss.doc_version, 0);

        // 3. Incremental analyze with the OLD `v1` at the incomplete line refreshes the cached
        // fallback graph in place without returning a stale `unchanged: true` delta, assigns a
        // fresh `doc_version > v1`, and matches fresh uncached `analyze_hcl` bit-for-bit.
        let r2_raw = analyze_incremental(
            src,
            Some(after_dot_u16),
            v1,
            Some(2),
            Some(String::from("strategy.hcl")),
            None,
        );
        let r2: serde_json::Value = serde_json::from_str(&r2_raw).unwrap();
        assert_eq!(
            r2.get("unchanged").and_then(serde_json::Value::as_bool),
            Some(false)
        );
        let v2 = u32::try_from(
            r2.get("doc_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap(),
        )
        .unwrap();
        assert!(v2 > v1);
        let r2_resp: HclAnalyzeResponse = serde_json::from_str(&r2_raw).unwrap();
        let fresh_r2 = analyzer::analyze_hcl(
            None,
            &HclAnalyzeRequest {
                version: 2,
                path: Some(String::from("strategy.hcl")),
                source: String::from(src),
                cursor_utf16: Some(after_dot_u16),
                input_bindings: BTreeMap::new(),
            },
        );
        assert_eq!(r2_resp, fresh_r2);
        assert!(
            r2_resp.graph.nodes.iter().any(|n| n.id == "pos:typing"),
            "full incremental analyze at incomplete line must recover pos:typing"
        );

        // 4. Scalar cursor move within the SAME incomplete line still hits compact delta fast path.
        let hit: HclAnalyzeDeltaResponse = serde_json::from_str(&active_node_at_cursor(
            v2,
            3,
            Some(after_dot_u16.saturating_sub(1)),
        ))
        .unwrap();
        assert!(hit.unchanged);
        assert_eq!(hit.doc_version, v2);

        // 5. Scalar cursor move back to a complete line misses so stale recovery graph isn't reused.
        let miss_back: HclAnalyzeDeltaResponse =
            serde_json::from_str(&active_node_at_cursor(v2, 4, Some(0))).unwrap();
        assert!(!miss_back.unchanged);
        assert_eq!(miss_back.doc_version, 0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end incremental DOC_CACHE lifecycle test covering miss, delta hit, scalar hit, stale version, edit, path, and binding invalidation"
    )]
    fn analyze_incremental_cursor_hit_miss_stale_version_edit_and_catalog_reload() {
        let sample = r#"workspace "demo" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}

position "pos_a" {
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

position "pos_b" {
  parent           = position.pos_a
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "vault"
}
"#;
        let first_cursor = sample.find("position \"pos_a\"").unwrap() + 10;
        let second_cursor = sample.find("position \"pos_b\"").unwrap() + 10;

        // 1. Cold incremental miss (`client_doc_version = 0`) returns full payload + doc_version.
        let full_raw = analyze_incremental(
            sample,
            Some(first_cursor),
            0,
            Some(1),
            Some("strategy.hcl".to_owned()),
            None,
        );
        let full_val: serde_json::Value = serde_json::from_str(&full_raw).unwrap();
        assert_eq!(
            full_val
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        let doc_v1 = u32::try_from(
            full_val
                .get("doc_version")
                .and_then(serde_json::Value::as_u64)
                .expect("doc_version present"),
        )
        .unwrap();
        assert_ne!(doc_v1, 0);
        assert_eq!(
            full_val
                .get("active_node_id")
                .and_then(serde_json::Value::as_str),
            Some("pos:pos_a")
        );

        // Parity with legacy `analyze()` entrypoint.
        let legacy_raw = analyze(
            &serde_json::json!({
                "version": 1,
                "path": "strategy.hcl",
                "source": sample,
                "cursor_utf16": first_cursor,
            })
            .to_string(),
        );
        let legacy_resp: HclAnalyzeResponse = serde_json::from_str(&legacy_raw).unwrap();
        let inc_resp: HclAnalyzeResponse = serde_json::from_str(&full_raw).unwrap();
        assert_eq!(inc_resp, legacy_resp);

        // 2. Cursor-only hit with matching `doc_version` returns tiny ~75 B delta!
        let delta_raw = analyze_incremental(
            sample,
            Some(second_cursor),
            doc_v1,
            Some(2),
            Some("strategy.hcl".to_owned()),
            None,
        );
        assert!(
            delta_raw.len() < 128,
            "expected compact delta (<128 B), got {} B: {delta_raw}",
            delta_raw.len()
        );
        let delta: HclAnalyzeDeltaResponse = serde_json::from_str(&delta_raw).unwrap();
        assert!(delta.unchanged);
        assert_eq!(delta.version, 2);
        assert_eq!(delta.doc_version, doc_v1);
        assert_eq!(delta.active_node_id.as_deref(), Some("pos:pos_b"));

        // 3. Zero-copy scalar `active_node_at_cursor` returns identical delta.
        let scalar_raw = active_node_at_cursor(doc_v1, 3, Some(first_cursor));
        let scalar: HclAnalyzeDeltaResponse = serde_json::from_str(&scalar_raw).unwrap();
        assert!(scalar.unchanged);
        assert_eq!(scalar.version, 3);
        assert_eq!(scalar.doc_version, doc_v1);
        assert_eq!(scalar.active_node_id.as_deref(), Some("pos:pos_a"));

        // 4. Stale `client_doc_version` returns full response with current `doc_version` (no delta!).
        let stale_raw = analyze_incremental(
            sample,
            Some(second_cursor),
            doc_v1.wrapping_add(42),
            Some(4),
            Some("strategy.hcl".to_owned()),
            None,
        );
        let stale_val: serde_json::Value = serde_json::from_str(&stale_raw).unwrap();
        assert_eq!(
            stale_val
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            stale_val
                .get("doc_version")
                .and_then(serde_json::Value::as_u64),
            Some(u64::from(doc_v1))
        );
        assert_eq!(
            stale_val
                .get("active_node_id")
                .and_then(serde_json::Value::as_str),
            Some("pos:pos_b")
        );

        // 5. Any edit (even with the old `client_doc_version`!) invalidates cache and assigns new doc_version.
        let edited = sample.replace("pos_b", "pos_c");
        let edited_cursor = edited.find("position \"pos_c\"").unwrap() + 10;
        let edited_raw = analyze_incremental(
            &edited,
            Some(edited_cursor),
            doc_v1,
            Some(5),
            Some("strategy.hcl".to_owned()),
            None,
        );
        let edited_val: serde_json::Value = serde_json::from_str(&edited_raw).unwrap();
        assert_eq!(
            edited_val
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        let doc_v2 = u32::try_from(
            edited_val
                .get("doc_version")
                .and_then(serde_json::Value::as_u64)
                .expect("doc_version after edit"),
        )
        .unwrap();
        assert_ne!(doc_v2, doc_v1);
        assert_eq!(
            edited_val
                .get("active_node_id")
                .and_then(serde_json::Value::as_str),
            Some("pos:pos_c")
        );

        // Old `doc_v1` must now miss in `active_node_at_cursor`.
        let old_cursor: HclAnalyzeDeltaResponse =
            serde_json::from_str(&active_node_at_cursor(doc_v1, 6, Some(first_cursor))).unwrap();
        assert!(!old_cursor.unchanged);
        assert_eq!(old_cursor.doc_version, 0);

        // 6. Changing `input_bindings` or `path` invalidates cache even on identical `source`.
        let rebound_raw = analyze_incremental(
            &edited,
            Some(edited_cursor),
            doc_v2,
            Some(7),
            Some("other.hcl".to_owned()),
            None,
        );
        let rebound_val: serde_json::Value = serde_json::from_str(&rebound_raw).unwrap();
        assert_eq!(
            rebound_val
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        let doc_v3 = u32::try_from(
            rebound_val
                .get("doc_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap(),
        )
        .unwrap();
        assert_ne!(doc_v3, doc_v2);

        let bindings_raw = analyze_incremental(
            &edited,
            Some(edited_cursor),
            doc_v3,
            Some(8),
            Some("other.hcl".to_owned()),
            Some(r#"{"foo":"bar"}"#.to_owned()),
        );
        let bindings_val: serde_json::Value = serde_json::from_str(&bindings_raw).unwrap();
        assert_eq!(
            bindings_val
                .get("unchanged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }
}
