//! `hpm serve` — Runs the `hpm-api` Axum + utoipa `OpenAPI` 3.1 HTTP/SSE/WebSocket server
//! (`SPEC-09 §4`).
//!
//! Enforces strict RPC-only endpoint validation on `--rpc-mainnet` / `--rpc-base` and ZERO key
//! custody (`INV-CLI-06`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use clap::Args;
use hpm_api::{ApiConfig, ApiState, default_allowed_origins};
use hpm_bridge::CrossChainSagaStore;
use hpm_domain::Chain;
use hpm_indexer::IndexerStore;
use hpm_runtime::{HpmRuntime, RuntimeConfig};

use crate::error::CliError;
use crate::output::{TerminalStyle, glyphs, write_stdout_line};
use crate::rpc_bridge::connect_multi_chain_rpc;
use crate::workspace::{WorkspaceRegistries, resolve_base_currency};

/// Arguments for `hpm serve`.
#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Socket address to bind (`127.0.0.1:8787` locally, `0.0.0.0:8787` inside Kubernetes).
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub bind: SocketAddr,
    /// Optional Ethereum Mainnet JSON-RPC endpoint (strictly RPC-only).
    #[arg(long)]
    pub rpc_mainnet: Option<String>,
    /// Optional Base Mainnet JSON-RPC endpoint (strictly RPC-only).
    #[arg(long)]
    pub rpc_base: Option<String>,
    /// Additional allowed CORS origins (localhost origins permitted by default).
    #[arg(long = "cors-origin")]
    pub cors_origins: Vec<String>,
}

/// Executes `hpm serve`, binding the `hpm-api` Axum HTTP/SSE/WebSocket server until `Ctrl+C`.
///
/// # Errors
///
/// Returns [`CliError`] if RPC URLs violate `INV-CLI-04`, workspace registries fail to load,
/// durable stores fail to open, or binding/serving the TCP listener fails.
pub async fn run(
    args: &ServeArgs,
    workspace_root: Option<&Path>,
    data_dir: &Path,
    erpc_base_url: &str,
    base_currency_raw: &str,
    style: TerminalStyle,
) -> Result<(), CliError> {
    // 1. Validate & connect strictly RPC-only multi-chain ErpcClient (relays stay alive until exit).
    let managed_rpc = connect_multi_chain_rpc(
        args.rpc_mainnet.as_deref(),
        args.rpc_base.as_deref(),
        erpc_base_url,
    )
    .await?;

    // 2. Load verified workspace contract & ADR-025 protocol registries.
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let contract_count = regs.contracts.iter_contracts().count();

    // 3. Configure runtime with zero-custody strict defaults + chain-appropriate base denomination
    //    (per-request endpoints in `hpm-api` always select chain-specific canonical USDC when
    //    `base_currency` is omitted, never forcing Base USDC onto Mainnet requests).
    let default_chain =
        default_runtime_chain_for_serve(args.rpc_mainnet.as_deref(), args.rpc_base.as_deref());
    let resolved_base = resolve_base_currency(base_currency_raw, default_chain)?;
    let rt_cfg = RuntimeConfig::strict_defaults(resolved_base.asset_id)?;
    let mut runtime =
        HpmRuntime::new(rt_cfg, Arc::clone(&regs.contracts)).with_erpc(managed_rpc.client());

    let indexer_dir = data_dir.join("indexer");
    if let Ok(store) = IndexerStore::open(&indexer_dir) {
        runtime = runtime.with_indexer_store(Arc::new(store));
    }
    let saga_path = data_dir.join("sagas.redb");
    if let Some(parent) = saga_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(saga_store) = CrossChainSagaStore::open(&saga_path) {
        runtime = runtime.with_saga_store(Arc::new(saga_store));
    }

    // 4. Build hardened ApiConfig (strict CORS allowlist; honors `HPM_SESSION_TOKEN` env var or
    //    auto-generates a 32-byte cryptographic session token via `ApiConfig::default()`).
    let mut allowed_origins = default_allowed_origins();
    for extra in &args.cors_origins {
        let trimmed = extra.trim();
        if !trimmed.is_empty() && !allowed_origins.iter().any(|o| o == trimmed) {
            allowed_origins.push(String::from(trimmed));
        }
    }
    let api_cfg = ApiConfig {
        bind_addr: args.bind,
        allowed_origins,
        ..ApiConfig::default()
    };
    let auth_source =
        if std::env::var(hpm_api::HPM_SESSION_TOKEN_ENV).is_ok_and(|v| !v.trim().is_empty()) {
            "X-HPM-Session (HPM_SESSION_TOKEN)"
        } else {
            "X-HPM-Session (ephemeral startup secret)"
        };

    let state = ApiState::new(api_cfg, runtime, regs.protocols);

    write_stdout_line(&format!(
        "{} hpm-api listening on http://{} (schema v{} · {} protocol modules · {} verified contracts · auth: {auth_source} · OpenAPI /v1/openapi.json · Ctrl+C to stop)",
        style.signal(glyphs::LIVE),
        args.bind,
        hpm_api::API_SCHEMA_VERSION,
        state.protocol_modules().len(),
        contract_count,
    ))?;

    hpm_api::serve(state)
        .await
        .map_err(|e| CliError::io("serve hpm-api HTTP/SSE/WS listener", e))?;

    // Explicitly retain managed RPC relay guards until server exits gracefully.
    drop(managed_rpc);
    Ok(())
}

const fn default_runtime_chain_for_serve(
    rpc_mainnet: Option<&str>,
    rpc_base: Option<&str>,
) -> Chain {
    if rpc_mainnet.is_some() && rpc_base.is_none() {
        Chain::EthereumMainnet
    } else {
        Chain::Base
    }
}

#[cfg(test)]
mod tests {
    use hpm_domain::{AssetId, Chain};

    use super::default_runtime_chain_for_serve;
    use crate::workspace::{BASE_USDC, MAINNET_USDC, resolve_base_currency};

    #[test]
    fn serve_runtime_default_chain_selects_chain_appropriate_usdc() -> Result<(), String> {
        let eth_chain = default_runtime_chain_for_serve(Some("http://127.0.0.1:8545"), None);
        if eth_chain != Chain::EthereumMainnet {
            return Err(format!("expected EthereumMainnet, got {eth_chain:?}"));
        }
        let eth_base = resolve_base_currency("USDC", eth_chain)
            .map_err(|e| format!("resolve mainnet USDC: {e}"))?;
        if eth_base.asset_id != AssetId::erc20(Chain::EthereumMainnet, MAINNET_USDC) {
            return Err(format!(
                "mainnet-only serve must default to Mainnet USDC, got {:?}",
                eth_base.asset_id
            ));
        }

        let base_chain = default_runtime_chain_for_serve(None, Some("http://127.0.0.1:8546"));
        if base_chain != Chain::Base {
            return Err(format!("expected Base, got {base_chain:?}"));
        }
        let base_usdc = resolve_base_currency("USDC", base_chain)
            .map_err(|e| format!("resolve base USDC: {e}"))?;
        if base_usdc.asset_id != AssetId::erc20(Chain::Base, BASE_USDC) {
            return Err(format!(
                "base serve must default to Base USDC, got {:?}",
                base_usdc.asset_id
            ));
        }
        Ok(())
    }
}
