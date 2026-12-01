//! Compiled, zero-`dyn`, integration-tested Rust SDK examples for HCL Position Manager (`hpm`).
//!
//! Each module demonstrates one of HPM's 6 static-dispatch extension points and is embedded
//! directly into the hosted Vocs documentation via `// [!include ~/...]` region anchors.

pub mod ex01_compile_hcl;
pub mod ex02_plan_arena;
pub mod ex03_offline_routing;
pub mod ex04_local_revm_sim;
pub mod ex05_external_signing;
pub mod ex06_embed_axum_api;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        ex01_compile_hcl, ex02_plan_arena, ex03_offline_routing, ex04_local_revm_sim,
        ex05_external_signing, ex06_embed_axum_api,
    };

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
    }

    #[test]
    fn sdk_ex01_compile_hcl_passes() {
        let count = ex01_compile_hcl::compile_with_workspace_registries(&repo_root());
        assert!(count.is_ok(), "ex01 failed: {count:?}");
        let n = count.unwrap_or(0);
        assert!(
            n >= 37,
            "expected >=37 ADR-025/v2 protocol modules, got {n}"
        );
    }

    #[test]
    fn sdk_ex02_plan_arena_passes() {
        let summary = ex02_plan_arena::plan_static_action_graph();
        assert!(summary.is_ok(), "ex02 failed: {summary:?}");
    }

    #[test]
    fn sdk_ex03_offline_routing_passes() {
        let summary = ex03_offline_routing::verify_offline_pool_routing_setup();
        assert!(summary.is_ok(), "ex03 failed: {summary:?}");
    }

    #[test]
    fn sdk_ex04_local_revm_sim_passes() {
        let summary = ex04_local_revm_sim::build_fail_closed_offline_simulator();
        assert!(summary.is_ok(), "ex04 failed: {summary:?}");
    }

    #[test]
    fn sdk_ex05_external_signing_passes() {
        let hash_hex = ex05_external_signing::export_and_verify_external_eip1559();
        assert!(hash_hex.is_ok(), "ex05 failed: {hash_hex:?}");
    }

    #[test]
    fn sdk_ex06_embed_axum_api_passes() {
        let path_count = ex06_embed_axum_api::build_embedded_router(&repo_root());
        assert!(path_count.is_ok(), "ex06 failed: {path_count:?}");
        assert!(
            path_count.unwrap_or(0) >= 15,
            "expected OpenAPI paths to be registered"
        );
    }
}
