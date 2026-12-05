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
            source_hash,
            req.source.len(),
            bindings_hash,
            req.path.as_deref(),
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
}
