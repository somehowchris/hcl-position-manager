//! HTTP, SSE, and WebSocket route handlers organized by domain boundary.

pub mod portfolio;
pub mod strategy;
pub mod streaming;
pub mod system;

use std::str::FromStr as _;

use alloy_primitives::{Address, B256};
use axum::extract::Extension;
use hpm_domain::{AssetId, Chain, DiagCode};

use crate::error::ApiError;
use crate::telemetry::TraceContext;

/// Extracts the active W3C trace ID from request extensions.
#[must_use]
pub fn extract_trace_id(ext: Option<&Extension<TraceContext>>) -> String {
    ext.map_or_else(
        || String::from("00000000000000000000000000000000"),
        |Extension(ctx)| String::from(ctx.trace_id.as_ref()),
    )
}

/// Parses a `0x`-prefixed 32-byte hex digest into [`B256`].
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] when `raw` is not valid 32-byte hex.
pub fn parse_b256_hex(
    raw: &str,
    field: &str,
    instance: &str,
    trace_id: &str,
) -> Result<B256, ApiError> {
    B256::from_str(raw.trim()).map_err(|_| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid 32-Byte Hex Digest",
        detail: format!("field `{field}` must be a 0x-prefixed 32-byte hex string"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })
}

/// Parses an EVM address (`0x`-prefixed 20-byte hex, accepting EIP-55 or standard hex).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] when `raw` is not a valid 20-byte EVM address.
pub fn parse_evm_address(
    raw: &str,
    field: &str,
    instance: &str,
    trace_id: &str,
) -> Result<Address, ApiError> {
    Address::from_str(raw.trim()).map_err(|_| ApiError::BadRequest {
        diag_code: DiagCode::E3013,
        title: "Invalid EVM Address",
        detail: format!("field `{field}` is not a valid 20-byte 0x-prefixed EVM address"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })
}

/// Returns the canonical USDC [`AssetId`] for the requested EVM [`Chain`] (`M8`).
#[must_use]
pub const fn canonical_usdc_for_chain(chain: Chain) -> AssetId {
    match chain {
        Chain::EthereumMainnet => AssetId::erc20(
            Chain::EthereumMainnet,
            alloy_primitives::address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        ),
        Chain::Base => AssetId::erc20(
            Chain::Base,
            alloy_primitives::address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        ),
        Chain::Optimism => AssetId::erc20(
            Chain::Optimism,
            alloy_primitives::address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
        ),
        Chain::ArbitrumOne => AssetId::erc20(
            Chain::ArbitrumOne,
            alloy_primitives::address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
        ),
    }
}

/// Parses a base-currency descriptor (`"<chain_id>:<EIP-55>"`, `"USDC"`, `"ETH"`, or `"WETH"`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if the descriptor cannot be mapped to an [`AssetId`].
pub fn parse_base_currency(
    raw: &str,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<AssetId, ApiError> {
    let trimmed = raw.trim();
    if let Ok(parsed) = AssetId::parse(trimmed) {
        if parsed.chain != chain {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Base Currency Chain Mismatch",
                detail: format!(
                    "base_currency `{trimmed}` belongs to chain `{}` which disagrees with request chain `{}`",
                    parsed.chain.slug(),
                    chain.slug()
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            });
        }
        return Ok(parsed);
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "ETH" | "NATIVE" => Ok(AssetId::native(chain)),
        "USDC" => Ok(canonical_usdc_for_chain(chain)),
        "WETH" => Ok(match chain {
            Chain::EthereumMainnet => AssetId::erc20(
                Chain::EthereumMainnet,
                alloy_primitives::address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            ),
            Chain::Base | Chain::Optimism => AssetId::erc20(
                chain,
                alloy_primitives::address!("0x4200000000000000000000000000000000000006"),
            ),
            Chain::ArbitrumOne => AssetId::erc20(
                Chain::ArbitrumOne,
                alloy_primitives::address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"),
            ),
        }),
        _ => Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Base Currency",
            detail: format!(
                "base_currency `{trimmed}` must be `USDC`, `ETH`, `WETH`, or canonical `<chain_id>:<EIP-55>`"
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        }),
    }
}
