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
    B256::from_str(raw.trim()).map_err(|_| invalid_b256_hex(field, instance, trace_id))
}

#[cold]
#[inline(never)]
fn invalid_b256_hex(field: &str, instance: &str, trace_id: &str) -> ApiError {
    const PREFIX: &str = "field `";
    const SUFFIX: &str = "` must be a 0x-prefixed 32-byte hex string";
    let mut detail = String::with_capacity(
        PREFIX
            .len()
            .saturating_add(field.len())
            .saturating_add(SUFFIX.len()),
    );
    detail.push_str(PREFIX);
    detail.push_str(field);
    detail.push_str(SUFFIX);
    ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid 32-Byte Hex Digest",
        detail,
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    }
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
    Address::from_str(raw.trim()).map_err(|_| invalid_evm_address(field, instance, trace_id))
}

#[cold]
#[inline(never)]
fn invalid_evm_address(field: &str, instance: &str, trace_id: &str) -> ApiError {
    const PREFIX: &str = "field `";
    const SUFFIX: &str = "` is not a valid 20-byte 0x-prefixed EVM address";
    let mut detail = String::with_capacity(
        PREFIX
            .len()
            .saturating_add(field.len())
            .saturating_add(SUFFIX.len()),
    );
    detail.push_str(PREFIX);
    detail.push_str(field);
    detail.push_str(SUFFIX);
    ApiError::BadRequest {
        diag_code: DiagCode::E3013,
        title: "Invalid EVM Address",
        detail,
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    }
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

/// Returns the canonical WETH [`AssetId`] for the requested EVM [`Chain`].
#[must_use]
const fn canonical_weth_for_chain(chain: Chain) -> AssetId {
    match chain {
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
    }
}

/// Zero-allocation SWAR ASCII case-insensitive lookup for shorthand base-currency symbols.
///
/// Every ASCII uppercase letter `A..=Z` (`0x41..=0x5A`) has bit 5 (`0x20`) clear, and setting
/// bit 5 produces its exact lowercase counterpart `a..=z` (`0x61..=0x7A`), so masking with `0xDF`
/// is an exact bijective match on ASCII letters with zero false positives across all `0x00..=0xFF`.
#[inline]
const fn parse_base_currency_symbol(trimmed: &str, chain: Chain) -> Option<AssetId> {
    const UPPER_MASK_U32: u32 = 0xDFDF_DFDF;
    const UPPER_MASK_U16: u16 = 0xDFDF;
    const USDC_LE: u32 = u32::from_le_bytes(*b"USDC");
    const WETH_LE: u32 = u32::from_le_bytes(*b"WETH");
    const NATI_LE: u32 = u32::from_le_bytes(*b"NATI");
    const VE_LE: u16 = u16::from_le_bytes(*b"VE");
    const ET_LE: u16 = u16::from_le_bytes(*b"ET");

    match *trimmed.as_bytes() {
        [b0, b1, b2]
            if (u16::from_le_bytes([b0, b1]) & UPPER_MASK_U16) == ET_LE && (b2 & 0xDF) == b'H' =>
        {
            Some(AssetId::native(chain))
        }
        [b0, b1, b2, b3] => {
            let word = u32::from_le_bytes([b0, b1, b2, b3]) & UPPER_MASK_U32;
            if word == USDC_LE {
                Some(canonical_usdc_for_chain(chain))
            } else if word == WETH_LE {
                Some(canonical_weth_for_chain(chain))
            } else {
                None
            }
        }
        [b0, b1, b2, b3, b4, b5]
            if (u32::from_le_bytes([b0, b1, b2, b3]) & UPPER_MASK_U32) == NATI_LE
                && (u16::from_le_bytes([b4, b5]) & UPPER_MASK_U16) == VE_LE =>
        {
            Some(AssetId::native(chain))
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn base_currency_chain_mismatch(
    trimmed: &str,
    parsed_chain: Chain,
    request_chain: Chain,
    instance: &str,
    trace_id: &str,
) -> ApiError {
    const P1: &str = "base_currency `";
    const P2: &str = "` belongs to chain `";
    const P3: &str = "` which disagrees with request chain `";
    const P4: &str = "`";
    let parsed_slug = parsed_chain.slug();
    let request_slug = request_chain.slug();
    let mut detail = String::with_capacity(
        P1.len()
            .saturating_add(trimmed.len())
            .saturating_add(P2.len())
            .saturating_add(parsed_slug.len())
            .saturating_add(P3.len())
            .saturating_add(request_slug.len())
            .saturating_add(P4.len()),
    );
    detail.push_str(P1);
    detail.push_str(trimmed);
    detail.push_str(P2);
    detail.push_str(parsed_slug);
    detail.push_str(P3);
    detail.push_str(request_slug);
    detail.push_str(P4);
    ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Base Currency Chain Mismatch",
        detail,
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    }
}

#[cold]
#[inline(never)]
fn invalid_base_currency(trimmed: &str, instance: &str, trace_id: &str) -> ApiError {
    const PREFIX: &str = "base_currency `";
    const SUFFIX: &str = "` must be `USDC`, `ETH`, `WETH`, or canonical `<chain_id>:<EIP-55>`";
    let mut detail = String::with_capacity(
        PREFIX
            .len()
            .saturating_add(trimmed.len())
            .saturating_add(SUFFIX.len()),
    );
    detail.push_str(PREFIX);
    detail.push_str(trimmed);
    detail.push_str(SUFFIX);
    ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid Base Currency",
        detail,
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    }
}

/// Fast-path trim: strips common ASCII whitespace without invoking Unicode tables, returning
/// immediately when boundary bytes are printable non-space ASCII (`0x21..=0x7E`), and falling
/// back to `str::trim` for any non-ASCII or control boundary byte (100% Unicode parity).
#[inline]
fn trim_fast(mut raw: &str) -> &str {
    loop {
        let bytes = raw.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return raw;
        };
        if first > b' ' && first < 0x7F && last > b' ' && last < 0x7F {
            return raw;
        }
        if let Some(rest) = raw.strip_prefix(' ') {
            raw = rest;
        } else if let Some(rest) = raw.strip_suffix(' ') {
            raw = rest;
        } else {
            return raw.trim();
        }
    }
}

/// Parses a base-currency descriptor (`"<chain_id>:<EIP-55>"`, `"USDC"`, `"ETH"`, or `"WETH"`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if the descriptor cannot be mapped to an [`AssetId`].
#[inline]
pub fn parse_base_currency(
    raw: &str,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<AssetId, ApiError> {
    let trimmed = trim_fast(raw);
    if let Some(asset) = parse_base_currency_symbol(trimmed, chain) {
        return Ok(asset);
    }
    // Canonical `AssetId` strings always contain `:` (`<chain_id>:<address|native>`).
    // Checking before `AssetId::parse` avoids its owned error allocation on unknown symbols.
    if trimmed.as_bytes().contains(&b':')
        && let Ok(parsed) = AssetId::parse(trimmed)
    {
        if parsed.chain != chain {
            return Err(base_currency_chain_mismatch(
                trimmed,
                parsed.chain,
                chain,
                instance,
                trace_id,
            ));
        }
        return Ok(parsed);
    }
    Err(invalid_base_currency(trimmed, instance, trace_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_base_currency_resolves_all_symbols_case_insensitively() {
        let chains = [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::Optimism,
            Chain::ArbitrumOne,
        ];
        for chain in chains {
            for sym in ["ETH", "eth", " Eth ", "NATIVE", "native", "NaTiVe"] {
                let asset = parse_base_currency(sym, chain, "/v1/analyze", "t1");
                assert_eq!(asset.ok(), Some(AssetId::native(chain)));
            }
            let nbsp_usdc = format!("{}usdc{}", char::from(0xA0u8), '\t');
            for sym in ["USDC", "usdc", " UsDc ", nbsp_usdc.as_str(), "\tUSDC\n"] {
                let asset = parse_base_currency(sym, chain, "/v1/analyze", "t1");
                assert_eq!(asset.ok(), Some(canonical_usdc_for_chain(chain)));
            }
            for sym in ["WETH", "weth", " wEtH "] {
                let asset = parse_base_currency(sym, chain, "/v1/analyze", "t1");
                assert_eq!(asset.ok(), Some(canonical_weth_for_chain(chain)));
            }
        }
        // Exhaustively verify SWAR bit-5 masking never accepts non-letter bytes near target codes.
        let ctrl_sdc = String::from_utf8(vec![0x15, b'S', b'D', b'C']).unwrap_or_default();
        for bad in [
            "U$DC",
            "5SDC",
            ctrl_sdc.as_str(),
            "_SDC",
            "ET(",
            "NATI6E",
            "WET(",
            "USDc!",
        ] {
            assert!(
                parse_base_currency(bad, Chain::Base, "/v1/analyze", "t1").is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn parse_base_currency_handles_canonical_asset_ids_mismatches_and_errors() {
        let base_usdc = "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
        let ok = parse_base_currency(base_usdc, Chain::Base, "/v1/analyze", "trace-ok");
        assert_eq!(ok.ok(), Some(canonical_usdc_for_chain(Chain::Base)));

        let ok_native = parse_base_currency("10:native", Chain::Optimism, "/v1/analyze", "t");
        assert_eq!(ok_native.ok(), Some(AssetId::native(Chain::Optimism)));

        let mismatch = parse_base_currency(base_usdc, Chain::EthereumMainnet, "/v1/analyze", "t2");
        assert!(matches!(
            mismatch,
            Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Base Currency Chain Mismatch",
                ref detail,
                ref instance,
                ref trace_id,
            }) if detail
                == "base_currency `8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` belongs to chain `base` which disagrees with request chain `mainnet`"
                && instance == "/v1/analyze"
                && trace_id == "t2"
        ));

        for bad in ["", "DAI", "   ", "8453:0xnothex", "999999:native"] {
            let trimmed = bad.trim();
            let err = parse_base_currency(bad, Chain::Base, "/v1/analyze", "t3");
            let expected_detail = format!(
                "base_currency `{trimmed}` must be `USDC`, `ETH`, `WETH`, or canonical `<chain_id>:<EIP-55>`"
            );
            assert!(matches!(
                err,
                Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    title: "Invalid Base Currency",
                    ref detail,
                    ..
                }) if detail == &expected_detail
            ));
        }
    }

    #[test]
    fn parse_b256_and_evm_address_error_messages_match_canonical_format() {
        let bad_b256 = parse_b256_hex("0x1234", "saga_id", "/v1/sagas", "tr-b");
        assert!(matches!(
            bad_b256,
            Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Invalid 32-Byte Hex Digest",
                ref detail,
                ref instance,
                ref trace_id,
            }) if detail == "field `saga_id` must be a 0x-prefixed 32-byte hex string"
                && instance == "/v1/sagas"
                && trace_id == "tr-b"
        ));

        let bad_addr = parse_evm_address("0xdead", "owner", "/v1/portfolio", "tr-a");
        assert!(matches!(
            bad_addr,
            Err(ApiError::BadRequest {
                diag_code: DiagCode::E3013,
                title: "Invalid EVM Address",
                ref detail,
                ref instance,
                ref trace_id,
            }) if detail == "field `owner` is not a valid 20-byte 0x-prefixed EVM address"
                && instance == "/v1/portfolio"
                && trace_id == "tr-a"
        ));
    }
}
