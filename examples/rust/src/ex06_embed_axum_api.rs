//! SDK Example 06: Embed `hpm-api`'s hardened Axum router & `OpenAPI` 3.1 spec inside a host service.

use std::path::Path;

// #region embed_axum_api
use std::sync::Arc;

use axum::{Router, routing::get};
use hpm_api::{ApiConfig, ApiState, build_openapi, build_router, default_base_usdc};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use hpm_runtime::{HpmRuntime, RuntimeConfig};

/// Mounts `hpm-api`'s full HTTP/SSE/WebSocket router inside a custom host Axum `Router` and
/// returns the count of registered `OpenAPI` 3.1 endpoints.
///
/// # Errors
///
/// Returns an error string if workspace registries cannot be loaded.
pub fn build_embedded_router(workspace_root: &Path) -> Result<usize, String> {
    let contracts = Arc::new(
        ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
            .map_err(|e| format!("contract registry failed: {e}"))?,
    );
    let protocols = ProtocolModuleRegistry::load_from_workspace(workspace_root)
        .map_err(|e| format!("protocol registry failed: {e}"))?;

    let rt_cfg = RuntimeConfig::strict_defaults(default_base_usdc())
        .map_err(|e| format!("runtime config failed: {e}"))?;
    let runtime = HpmRuntime::new(rt_cfg, contracts);
    let state = ApiState::new(ApiConfig::default(), runtime, protocols);

    let host_router: Router = Router::new()
        .route("/custom/ping", get(|| async { "pong" }))
        .merge(build_router(state));

    let _ = host_router;
    Ok(build_openapi().paths.paths.len())
}
// #endregion embed_axum_api
