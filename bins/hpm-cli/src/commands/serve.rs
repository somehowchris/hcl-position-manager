//! `hpm serve` — Runs the `hpm-api` Axum + utoipa `OpenAPI` 3.1 HTTP/SSE/WebSocket server
//! (`SPEC-09 §4`).
//!
//! Enforces strict RPC-only endpoint validation on `--rpc-mainnet` / `--rpc-base` and ZERO key
//! custody (`INV-CLI-06`).

use std::collections::HashSet;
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
use crate::rpc_bridge::{connect_multi_chain_rpc, validate_rpc_url_not_banned};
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

// Probe without listening. The later real bind remains authoritative, including
// when a competing process starts while we recover the durable stores.
fn probe_address(addr: SocketAddr) -> std::io::Result<()> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    // Match the default set by Mio for TcpListener::bind on Unix.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)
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
    // 1. Validate strictly RPC-only URL syntax & `INV-CLI-04` banned-vendor deny-list BEFORE any
    //    socket bind, relay spawn, or workspace registry I/O (preserves exit-5 `INV-CLI-04`
    //    precedence over `--base-currency` usage errors).
    let _ = validate_rpc_url_not_banned(erpc_base_url)?;
    if let Some(raw) = args.rpc_mainnet.as_deref() {
        let _ = validate_rpc_url_not_banned(raw)?;
    }
    if let Some(raw) = args.rpc_base.as_deref() {
        let _ = validate_rpc_url_not_banned(raw)?;
    }

    // 2. Fail fast on `--base-currency` and runtime defaults BEFORE spawning loopback RPC relays,
    //    initializing TLS clients, or loading/SHA-256-verifying workspace registries.
    //    (Per-request endpoints in `hpm-api` always select chain-specific canonical USDC when
    //    `base_currency` is omitted, never forcing Base USDC onto Mainnet requests.)
    let default_chain =
        default_runtime_chain_for_serve(args.rpc_mainnet.as_deref(), args.rpc_base.as_deref());
    let resolved_base = resolve_base_currency(base_currency_raw, default_chain)?;
    let rt_cfg = RuntimeConfig::strict_defaults(resolved_base.asset_id)?;

    // 3. Connect strictly RPC-only multi-chain ErpcClient (relays stay alive until exit).
    let managed_rpc = connect_multi_chain_rpc(
        args.rpc_mainnet.as_deref(),
        args.rpc_base.as_deref(),
        erpc_base_url,
    )
    .await?;

    // 4. Load verified workspace contract & ADR-025 protocol registries.
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let contract_count = regs.contracts.iter_contracts().count();

    // Port zero asks for an ephemeral address. Defer all other errors to the
    // existing listener to preserve startup behavior.
    if args.bind.port() != 0
        && let Err(error) = probe_address(args.bind)
        && error.kind() == std::io::ErrorKind::AddrInUse
    {
        return Err(CliError::io("serve hpm-api HTTP/SSE/WS listener", error));
    }

    // 5. Wire runtime with zero-custody strict defaults and durable stores.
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
    let api_cfg = ApiConfig {
        bind_addr: args.bind,
        allowed_origins: allowed_origins(&args.cors_origins),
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

fn allowed_origins(extras: &[String]) -> Vec<String> {
    let defaults = default_allowed_origins();
    if extras.is_empty() {
        return defaults;
    }

    // Keep the first occurrence in command-line order without scanning all earlier flags.
    let mut seen = HashSet::new();
    defaults
        .iter()
        .map(String::as_str)
        .chain(extras.iter().map(|raw| raw.trim()))
        .filter(|origin| !origin.is_empty() && seen.insert(*origin))
        .map(String::from)
        .collect()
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
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use hpm_domain::{AssetId, Chain};

    use super::{ServeArgs, default_runtime_chain_for_serve, run};
    use crate::error::CliError;
    use crate::output::{CliTheme, ColorMode, TerminalStyle};
    use crate::workspace::{BASE_USDC, MAINNET_USDC, resolve_base_currency};

    #[test]
    fn cors_defaults_precede_distinct_trimmed_origins_in_flag_order() {
        let mut expected = hpm_api::default_allowed_origins();
        assert_eq!(super::allowed_origins(&[]), expected);
        let extras = [
            "  https://z.example  ",
            " http://localhost:3000 ",
            "  ",
            "https://a.example",
            "https://z.example",
            "https://A.example",
            "\thttps://a.example\n",
        ]
        .map(String::from);
        expected.extend(
            [
                "https://z.example",
                "https://a.example",
                "https://A.example",
            ]
            .map(String::from),
        );
        assert_eq!(super::allowed_origins(&extras), expected);
    }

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

    #[tokio::test]
    async fn serve_fails_fast_on_invalid_base_currency_without_loading_workspace()
    -> Result<(), String> {
        let empty_root = tempfile::TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
        let data_dir = empty_root.path().join("data");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        // 1. Default eRPC + invalid base currency fails with Usage before reading workspace manifests
        //    or creating durable stores.
        let args = ServeArgs {
            bind,
            rpc_mainnet: None,
            rpc_base: None,
            cors_origins: Vec::new(),
        };
        let err = run(
            &args,
            Some(empty_root.path()),
            &data_dir,
            "http://127.0.0.1:4000",
            "BOGUS",
            style,
        )
        .await
        .err()
        .ok_or_else(|| String::from("expected Usage error for BOGUS base currency"))?;
        if !matches!(err, CliError::Usage { ref detail } if detail.contains("unsupported base currency"))
        {
            return Err(format!(
                "expected CliError::Usage mentioning unsupported base currency, got {err:?}"
            ));
        }
        if data_dir.exists() {
            return Err(String::from(
                "fail-fast invalid --base-currency must not create data_dir or redb files",
            ));
        }

        // 2. Public RPC + invalid base currency fails fast with Usage without spawning relays or
        //    loading workspace manifests.
        let pub_args = ServeArgs {
            bind,
            rpc_mainnet: Some(String::from("https://ethereum-rpc.publicnode.com")),
            rpc_base: None,
            cors_origins: Vec::new(),
        };
        let pub_err = run(
            &pub_args,
            Some(empty_root.path()),
            &data_dir,
            "http://127.0.0.1:4000",
            "BOGUS",
            style,
        )
        .await
        .err()
        .ok_or_else(|| String::from("expected Usage error for public RPC + BOGUS base currency"))?;
        if !matches!(pub_err, CliError::Usage { ref detail } if detail.contains("unsupported base currency"))
        {
            return Err(format!(
                "expected CliError::Usage mentioning unsupported base currency, got {pub_err:?}"
            ));
        }

        // 3. INV-CLI-04 banned RPC vendor still takes precedence (exit 5 RpcOrIndex) even when
        //    --base-currency is also invalid.
        let banned_args = ServeArgs {
            bind,
            rpc_mainnet: Some(String::from("https://etherscan.example/api")),
            rpc_base: None,
            cors_origins: Vec::new(),
        };
        let banned_err = run(
            &banned_args,
            Some(empty_root.path()),
            &data_dir,
            "http://127.0.0.1:4000",
            "BOGUS",
            style,
        )
        .await
        .err()
        .ok_or_else(|| String::from("expected RpcOrIndex error for banned vendor"))?;
        if !matches!(banned_err, CliError::RpcOrIndex { ref detail } if detail.contains("INV-CLI-04"))
        {
            return Err(format!(
                "expected INV-CLI-04 RpcOrIndex precedence, got {banned_err:?}"
            ));
        }
        Ok(())
    }
}
