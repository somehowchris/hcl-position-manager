#![doc = include_str!("../README.md")]

//! Thin `wasm-bindgen` entrypoint exposing the sans-IO HCL Language Intelligence & Live Solved DAG
//! engine via five JSON-in / JSON-out functions (`init_catalog`, `analyze`, `complete`, `hover`,
//! `definition`).

pub mod analyzer;

use std::cell::RefCell;
use std::sync::Arc;

use hpm_hcl::intel::{
    AsyncStrategyDto, GraphModeDto, HclCompletionsResponse, HclDefinitionResponse,
    HclHoverResponse, LiveGraphDto, LiveGraphSummaryDto,
};
use hpm_hcl::{blake3_hash_bytes, blake3_hash_str_map};
use wasm_bindgen::prelude::wasm_bindgen;

use crate::analyzer::{
    CachedDoc, HclAnalyzeRequest, HclAnalyzeResponse, HclCursorRequest, InitCatalogResponse,
    LoadedCatalog, RetainCache, SchemaGenerationDto, analyze_hcl_internal, complete_hcl_with_cache,
    definition_hcl_with_cache, hover_hcl_with_cache,
};

thread_local! {
    static CATALOG: RefCell<Option<Arc<LoadedCatalog>>> = const { RefCell::new(None) };
    static DOC_CACHE: RefCell<Option<CachedDoc>> = const { RefCell::new(None) };
}

fn current_catalog() -> Option<Arc<LoadedCatalog>> {
    CATALOG.with(|cell| cell.borrow().as_ref().map(Arc::clone))
}

/// Initializes and cryptographically verifies the in-memory contract registry and protocol module
/// catalog from a JSON-encoded [`analyzer::CatalogBundle`].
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

/// Compiles HCL source, emits `FileId(0)`-remapped UTF-16 diagnostics with quick-fixes, solves the
/// 5-pass execution DAG (or falls back to AST structure), and computes `active_node_id`.
#[wasm_bindgen]
pub fn analyze(req_json: &str) -> String {
    let Ok(req) = serde_json::from_str::<HclAnalyzeRequest>(req_json) else {
        let empty = HclAnalyzeResponse {
            schema_version: String::from(hpm_domain::SCHEMA_VERSION),
            version: 0,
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
        };
        return encode_json_or_fallback(&empty, ANALYZE_FALLBACK_JSON);
    };

    let source_hash = blake3_hash_bytes(req.source.as_bytes());
    let bindings_hash = blake3_hash_str_map(&req.input_bindings);
    let cached_hit = DOC_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let doc = slot.as_mut()?;
        if !doc.matches_analyze_key(
            req.source.as_str(),
            source_hash,
            bindings_hash,
            req.path.as_deref(),
            req.cursor_utf16,
        ) {
            return None;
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
        doc.store_response(resp);
        DOC_CACHE.with(|cell| {
            *cell.borrow_mut() = Some(doc);
        });
    }
    encoded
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_entrypoints_fail_closed_on_malformed_json_without_panicking() {
        let init_err: InitCatalogResponse =
            serde_json::from_str(&init_catalog("{not valid")).unwrap();
        assert!(!init_err.ok);
        assert!(init_err.error.is_some());

        let analyze_err: HclAnalyzeResponse = serde_json::from_str(&analyze("bad json")).unwrap();
        assert!(!analyze_err.ok);
        assert_eq!(analyze_err.graph.mode, GraphModeDto::Empty);

        let comp_err: HclCompletionsResponse = serde_json::from_str(&complete("bad")).unwrap();
        assert_eq!(comp_err.items.len(), 0);

        let hover_err: HclHoverResponse = serde_json::from_str(&hover("bad")).unwrap();
        assert!(hover_err.hover.is_none());

        let def_err: HclDefinitionResponse = serde_json::from_str(&definition("bad")).unwrap();
        assert!(def_err.definition.is_none());
    }

    #[test]
    fn analyze_doc_cache_invalidates_fallback_graph_when_recovery_cursor_changes() {
        use std::collections::BTreeMap;

        use hpm_hcl::intel::Utf16Mapper;

        use crate::analyzer::analyze_hcl;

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
        let req_none = serde_json::json!({
            "version": 1,
            "path": "strategy.hcl",
            "source": src,
            "cursor_utf16": null,
            "input_bindings": {}
        })
        .to_string();
        let resp_none: HclAnalyzeResponse = serde_json::from_str(&analyze(&req_none)).unwrap();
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
        let req_dot = serde_json::json!({
            "version": 2,
            "path": "strategy.hcl",
            "source": src,
            "cursor_utf16": after_dot_u16,
            "input_bindings": {}
        })
        .to_string();
        let resp_dot: HclAnalyzeResponse = serde_json::from_str(&analyze(&req_dot)).unwrap();
        let fresh_dot = analyze_hcl(
            None,
            &HclAnalyzeRequest {
                version: 2,
                path: Some("strategy.hcl".to_owned()),
                source: src.to_owned(),
                cursor_utf16: Some(after_dot_u16),
                input_bindings: BTreeMap::new(),
            },
        );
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
        assert_eq!(
            resp_dot, fresh_dot,
            "cached analyze after cursor recovery transition must match fresh analyze identically"
        );

        // 3. Moving cursor back onto a complete line must also match a fresh analyze identically.
        let req_line1 = serde_json::json!({
            "version": 3,
            "path": "strategy.hcl",
            "source": src,
            "cursor_utf16": 0,
            "input_bindings": {}
        })
        .to_string();
        let resp_line1: HclAnalyzeResponse = serde_json::from_str(&analyze(&req_line1)).unwrap();
        let fresh_line1 = analyze_hcl(
            None,
            &HclAnalyzeRequest {
                version: 3,
                path: Some("strategy.hcl".to_owned()),
                source: src.to_owned(),
                cursor_utf16: Some(0),
                input_bindings: BTreeMap::new(),
            },
        );
        assert_eq!(resp_line1, fresh_line1);
    }
}
