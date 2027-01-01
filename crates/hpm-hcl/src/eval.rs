//! Pure typed Stage-0 evaluator and checked decimal/integer math engine (`SPEC-01 §4`).
//!
//! Zero `rhai`, zero floating-point amounts, `hpm-kernel` checked arithmetic, and compile-time
//! bounded comprehensions & template expansion limits.

use core::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher as _;
use std::io::Write as _;
use std::sync::Arc;

use alloy_primitives::{Address, B256, I256, U256, U512};
use bytes::Bytes;
use hpm_domain::{
    AssetId, Availability, AvailabilityProvenance, Bps, Chain, DependencyKind, DiagCode,
    Diagnostic, DiagnosticEnvelope, DiagnosticLabel, EffectSet, Quantity, ReceiptStandard,
    SourceSpan, Stage, Sym,
};
use hpm_execution_ir::{ActionGraph, IrNode, IrOp, IrType, NodeId, ValueId};
use hpm_kernel::{Rounding, apply_bps_u256, checked_mul_div_u256};
use smallvec::SmallVec;

use crate::ast::{
    AstArena, BinaryOpKind, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind, TraversalOpNode,
    UnaryOpKind,
};
use crate::schema::parse_checked_address;

/// Maximum template instantiation nesting depth (`SPEC-01 §2.2`, `HCL-002`).
pub const MAX_TEMPLATE_DEPTH: usize = 16;

/// Maximum total AST/IR nodes emitted during template expansion (`SPEC-01 §2.2`, `HCL-002`).
pub const MAX_EXPANDED_NODES: usize = 65_536;

/// Maximum collection items iterated in a pure `for` comprehension (`SPEC-01 §4.2`, `E2013`).
pub const MAX_COMPREHENSION_ITEMS: usize = 4_096;

/// Minimum Uniswap v3 / Slipstream CLMM tick (`int24`).
pub const MIN_CLMM_TICK: i64 = -887_272;

/// Maximum Uniswap v3 / Slipstream CLMM tick (`int24`).
pub const MAX_CLMM_TICK: i64 = 887_272;

/// Machine-readable specification of a pure Stage-0 HCL builtin function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinSpec {
    /// Builtin function identifier (e.g., `"units"`, `"mul_div_down"`).
    pub name: &'static str,
    /// Parameter signature rendered in documentation and JSON schemas.
    pub signature: &'static str,
    /// Output type description.
    pub return_type: &'static str,
    /// Evaluation stage (`"Stage 0 (Const)"`).
    pub stage: &'static str,
    /// Concise semantic summary.
    pub summary: &'static str,
}

/// Exhaustive registry of all 19 pure Stage-0 HCL builtin functions.
pub const BUILTIN_SPECS: &[BuiltinSpec] = &[
    BuiltinSpec {
        name: "units",
        signature: "units(decimal_str: string, asset: AssetRef)",
        return_type: "Quantity<AssetId>",
        stage: "Stage 0 (Const)",
        summary: "Scales an exact decimal string to smallest integer units using asset decimals (zero floats, rejects excess precision).",
    },
    BuiltinSpec {
        name: "raw",
        signature: "raw(value: string | uint | Quantity, asset?: AssetRef)",
        return_type: "Uint256 | Quantity<AssetId>",
        stage: "Stage 0 (Const)",
        summary: "Parses an exact decimal or 0x-hex integer into a U256 (or asset-tagged Quantity when asset is provided), or extracts the raw smallest-unit U256 from a 1-arg Quantity<AssetId>.",
    },
    BuiltinSpec {
        name: "bps",
        signature: "bps(value: uint)",
        return_type: "Bps",
        stage: "Stage 0 (Const)",
        summary: "Constructs a validated basis-point quantity in `0..=10_000`.",
    },
    BuiltinSpec {
        name: "add",
        signature: "add(a: Uint256 | Quantity, b: Uint256 | Quantity)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Checked 256-bit addition enforcing identical AssetId across Quantity operands.",
    },
    BuiltinSpec {
        name: "sub",
        signature: "sub(a: Uint256 | Quantity, b: Uint256 | Quantity)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Checked 256-bit subtraction failing closed on underflow or mismatched AssetId.",
    },
    BuiltinSpec {
        name: "mul_div_down",
        signature: "mul_div_down(a: Uint256 | Quantity, b: Uint256, denom: Uint256)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Full-precision 512-bit intermediate `floor(a * b / denom)` backed by `hpm-kernel`.",
    },
    BuiltinSpec {
        name: "mul_div_up",
        signature: "mul_div_up(a: Uint256 | Quantity, b: Uint256, denom: Uint256)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Full-precision 512-bit intermediate `ceil(a * b / denom)` backed by `hpm-kernel`.",
    },
    BuiltinSpec {
        name: "apply_bps_down",
        signature: "apply_bps_down(amount: Uint256 | Quantity, rate: Bps)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Applies a basis-point multiplier rounded down (`floor(amount * bps / 10_000)`).",
    },
    BuiltinSpec {
        name: "apply_bps_up",
        signature: "apply_bps_up(amount: Uint256 | Quantity, rate: Bps)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Applies a basis-point multiplier rounded up (`ceil(amount * bps / 10_000)`).",
    },
    BuiltinSpec {
        name: "min",
        signature: "min(a: Uint256 | Quantity, b: Uint256 | Quantity)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Returns the smaller operand while enforcing identical AssetId on Quantity values.",
    },
    BuiltinSpec {
        name: "max",
        signature: "max(a: Uint256 | Quantity, b: Uint256 | Quantity)",
        return_type: "Uint256 | Quantity",
        stage: "Stage 0 (Const)",
        summary: "Returns the larger operand while enforcing identical AssetId on Quantity values.",
    },
    BuiltinSpec {
        name: "address",
        signature: "address(hex_str: string)",
        return_type: "Address",
        stage: "Stage 0 (Const)",
        summary: "Parses and validates a 0x-prefixed 40-hex EIP-55 checksummed EVM address.",
    },
    BuiltinSpec {
        name: "bytes",
        signature: "bytes(hex_str: string)",
        return_type: "Bytes",
        stage: "Stage 0 (Const)",
        summary: "Parses an even-length 0x-prefixed hex byte string.",
    },
    BuiltinSpec {
        name: "bytes32",
        signature: "bytes32(hex_str: string)",
        return_type: "Bytes32",
        stage: "Stage 0 (Const)",
        summary: "Parses a fixed 32-byte 0x-prefixed hex word (codehash, pool id, or salt).",
    },
    BuiltinSpec {
        name: "tick",
        signature: "tick(value: int)",
        return_type: "Tick",
        stage: "Stage 0 (Const)",
        summary: "Validates a Uniswap v3 / Slipstream CLMM tick within `-887_272..=887_272`.",
    },
    BuiltinSpec {
        name: "isqrt",
        signature: "isqrt(value: Uint256)",
        return_type: "Uint256",
        stage: "Stage 0 (Const)",
        summary: "Exact integer floor square root of a 256-bit unsigned integer.",
    },
    BuiltinSpec {
        name: "compound_apy_bps",
        signature: "compound_apy_bps(principal, gross_apr_bps, swap_fee_bps, gas_cost_per_harvest, compounds_per_year)",
        return_type: "Uint256",
        stage: "Stage 0 (Const)",
        summary: "Integer-exact net effective APY in basis points after swap fee and per-harvest gas drag.",
    },
    BuiltinSpec {
        name: "optimal_compound_cadence",
        signature: "optimal_compound_cadence(principal, gross_apr_bps, swap_fee_bps, gas_cost_per_harvest)",
        return_type: "Map",
        stage: "Stage 0 (Const)",
        summary: "Computes net-yield-maximizing annual compounding cadence and break-even interval in integer math.",
    },
    BuiltinSpec {
        name: "plan_compound_sweep",
        signature: "plan_compound_sweep(reward_pool, marginal_deposit_gas, max_fee_drag_bps, max_recipients, strategy_mode, legs)",
        return_type: "Map",
        stage: "Stage 0 (Const)",
        summary: "Allocates claimed reward proceeds across target legs using exact integer sweep modes.",
    },
];

/// Concrete error for exact decimal-string -> `U256` scaling (`E0103`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecimalParseError {
    /// Empty numeric string.
    #[error("decimal amount string cannot be empty")]
    Empty,
    /// Negative sign where unsigned token quantity is required.
    #[error("unsigned token amount cannot be negative: `{0}`")]
    Negative(String),
    /// Invalid character or malformed decimal syntax (e.g., multiple dots, scientific notation).
    #[error("invalid exact decimal literal `{0}`")]
    InvalidSyntax(String),
    /// Fractional precision exceeds the token's declared `decimals` (silent truncation forbidden!).
    #[error(
        "decimal literal `{raw}` has {actual_places} fractional digits, exceeding token decimals ({max_decimals})"
    )]
    ExcessPrecision {
        /// Original raw literal.
        raw: String,
        /// Fractional digits present in the literal.
        actual_places: usize,
        /// Declared token decimal precision.
        max_decimals: u8,
    },
    /// Scaled integer exceeds `U256::MAX`.
    #[error("scaled amount `{0}` overflows U256")]
    Overflow(String),
}

const POW10_U128: [u128; 39] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000_000,
];

const POW10_U64: [u64; 20] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
];

const POW10_19_U64: u64 = 10_000_000_000_000_000_000;
const POW10_19_U128: u128 = 10_000_000_000_000_000_000;

/// Single-byte ASCII hex nibble lookup (`0..=15`, or `0xFF` for non-hex bytes).
const HEX_NIBBLE_LUT: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Parses `<= 19` ASCII decimal bytes into `u64` (cannot overflow since `10^19 - 1 < u64::MAX`),
/// returning `None` if any byte is not `'0'..='9'`.
#[inline]
fn parse_dec_u64_chunk(bytes: &[u8]) -> Option<u64> {
    let mut acc = 0u64;
    for &b in bytes {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.wrapping_mul(10).wrapping_add(u64::from(d));
    }
    Some(acc)
}

/// Parses `<= 16` ASCII hex bytes into `u64`, returning `None` on any non-hex byte.
#[inline]
fn parse_hex_u64_chunk(bytes: &[u8]) -> Option<u64> {
    let mut acc = 0u64;
    for &b in bytes {
        let nib = HEX_NIBBLE_LUT.get(usize::from(b)).copied().unwrap_or(0xFF);
        if nib == 0xFF {
            return None;
        }
        acc = (acc << 4) | u64::from(nib);
    }
    Some(acc)
}

#[cold]
#[inline(never)]
fn parse_decimal_u256_wide(
    trimmed: &str,
    int_part: &str,
    frac_part: &str,
    decimals: u8,
) -> Result<U256, DecimalParseError> {
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
    }
    let max_decimals = usize::from(decimals);
    if frac_part.len() > max_decimals {
        return Err(DecimalParseError::ExcessPrecision {
            raw: trimmed.to_owned(),
            actual_places: frac_part.len(),
            max_decimals: decimals,
        });
    }

    let pad_zeros = max_decimals.saturating_sub(frac_part.len());
    let mut acc = U256::ZERO;
    let mut chunk_val = 0u64;
    let mut chunk_len = 0usize;
    for b in int_part.bytes().chain(frac_part.bytes()) {
        chunk_val = chunk_val
            .saturating_mul(10)
            .saturating_add(u64::from(b.wrapping_sub(b'0')));
        chunk_len = chunk_len.saturating_add(1);
        if chunk_len == 19 {
            let mult = U256::from(POW10_19_U64);
            acc = acc
                .checked_mul(mult)
                .and_then(|v| v.checked_add(U256::from(chunk_val)))
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
            chunk_val = 0;
            chunk_len = 0;
        }
    }
    if chunk_len > 0 {
        let mult = U256::from(
            POW10_U64
                .get(chunk_len)
                .copied()
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?,
        );
        acc = acc
            .checked_mul(mult)
            .and_then(|v| v.checked_add(U256::from(chunk_val)))
            .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
    }

    let mut rem_zeros = pad_zeros;
    while rem_zeros > 0 {
        let step = rem_zeros.min(19);
        let mult = U256::from(
            POW10_U64
                .get(step)
                .copied()
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?,
        );
        acc = acc
            .checked_mul(mult)
            .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
        rem_zeros = rem_zeros.saturating_sub(step);
    }

    Ok(acc)
}

/// Parses an exact base-10 decimal string (e.g. `"10.5"`, `"0.000001"`, `"1000"`) into smallest
/// `U256` token units using `decimals` with **ZERO floating point** and **ZERO silent truncation**.
///
/// # Errors
///
/// Returns [`DecimalParseError`] on empty input, negative signs, malformed syntax, fractional
/// digits exceeding `decimals`, or 256-bit overflow.
pub fn parse_decimal_to_u256(raw: &str, decimals: u8) -> Result<U256, DecimalParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DecimalParseError::Empty);
    }
    if trimmed.starts_with('-') {
        return Err(DecimalParseError::Negative(trimmed.to_owned()));
    }
    let unsigned = trimmed.strip_prefix('+').unwrap_or(trimmed);

    let (int_part, frac_part) = match unsigned.split_once('.') {
        Some((i, f)) => {
            if i.is_empty() || f.is_empty() || f.contains('.') {
                return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
            }
            (i, f)
        }
        None => (unsigned, ""),
    };

    if int_part.is_empty() {
        return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
    }

    let max_decimals = usize::from(decimals);
    let total_digits = int_part.len().saturating_add(max_decimals);
    if frac_part.len() <= max_decimals && total_digits <= 19 {
        // Single-pass `u64` fast path: `total_digits <= 19` guarantees both `int_part + frac_part`
        // and the padded value fit strictly under `10^19 < u64::MAX`.
        let mut acc = 0u64;
        for b in int_part.bytes().chain(frac_part.bytes()) {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
            }
            acc = acc.wrapping_mul(10).wrapping_add(u64::from(d));
        }
        let pad_zeros = max_decimals.saturating_sub(frac_part.len());
        if pad_zeros > 0 {
            let factor = POW10_U64
                .get(pad_zeros)
                .copied()
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
            acc = acc
                .checked_mul(factor)
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
        }
        return Ok(U256::from(acc));
    }

    if frac_part.len() <= max_decimals && total_digits <= 38 {
        // Single-pass 19-digit chunked `u128` fast path: `total_digits <= 38` guarantees exact fit
        // in `u128` (`10^38 - 1 < 3.4e38 = u128::MAX`) with at most one `u128` multiply.
        let mut acc_u128 = 0u128;
        let mut chunk_val = 0u64;
        let mut chunk_len = 0usize;
        for b in int_part.bytes().chain(frac_part.bytes()) {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
            }
            chunk_val = chunk_val.wrapping_mul(10).wrapping_add(u64::from(d));
            chunk_len = chunk_len.saturating_add(1);
            if chunk_len == 19 {
                acc_u128 = acc_u128
                    .wrapping_mul(POW10_19_U128)
                    .wrapping_add(u128::from(chunk_val));
                chunk_val = 0;
                chunk_len = 0;
            }
        }
        if chunk_len > 0 {
            let factor = u128::from(POW10_U64.get(chunk_len).copied().unwrap_or(1));
            acc_u128 = acc_u128
                .wrapping_mul(factor)
                .wrapping_add(u128::from(chunk_val));
        }
        let pad_zeros = max_decimals.saturating_sub(frac_part.len());
        if pad_zeros > 0 {
            let factor = POW10_U128
                .get(pad_zeros)
                .copied()
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
            acc_u128 = acc_u128
                .checked_mul(factor)
                .ok_or_else(|| DecimalParseError::Overflow(trimmed.to_owned()))?;
        }
        return Ok(U256::from(acc_u128));
    }

    parse_decimal_u256_wide(trimmed, int_part, frac_part, decimals)
}

/// Parses an exact unsigned 256-bit integer from base-10 decimal or `0x`-prefixed hex string.
///
/// # Errors
///
/// Returns [`DecimalParseError`] on empty input, non-integer syntax, or overflow beyond `U256::MAX`.
pub fn parse_raw_u256(raw: &str) -> Result<U256, DecimalParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DecimalParseError::Empty);
    }
    if trimmed.starts_with('-') {
        return Err(DecimalParseError::Negative(trimmed.to_owned()));
    }
    if let Some(hex_digits) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let bytes = hex_digits.as_bytes();
        if bytes.is_empty() {
            return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
        }
        let first_nz = bytes.iter().position(|&b| b != b'0').unwrap_or(bytes.len());
        let sig = bytes.get(first_nz..).unwrap_or(&[]);
        if sig.len() > 64 {
            if !sig.iter().all(u8::is_ascii_hexdigit) {
                return Err(DecimalParseError::InvalidSyntax(trimmed.to_owned()));
            }
            return Err(DecimalParseError::Overflow(trimmed.to_owned()));
        }
        if sig.len() <= 16 {
            let lo = parse_hex_u64_chunk(sig)
                .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
            return Ok(U256::from(lo));
        }
        let mut limbs = [0u64; 4];
        for (limb_idx, chunk) in sig.rchunks(16).enumerate() {
            let val = parse_hex_u64_chunk(chunk)
                .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
            if let Some(slot) = limbs.get_mut(limb_idx) {
                *slot = val;
            }
        }
        return Ok(U256::from_limbs(limbs));
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() <= 19 {
        let val = parse_dec_u64_chunk(bytes)
            .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
        return Ok(U256::from(val));
    }
    if bytes.len() <= 38 {
        let split = bytes.len().saturating_sub(19);
        let (hi_bytes, lo_bytes) = bytes.split_at(split);
        let hi_val = parse_dec_u64_chunk(hi_bytes)
            .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
        let lo_val = parse_dec_u64_chunk(lo_bytes)
            .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
        return Ok(U256::from(
            u128::from(hi_val)
                .wrapping_mul(POW10_19_U128)
                .wrapping_add(u128::from(lo_val)),
        ));
    }

    let mut acc = U256::ZERO;
    let mut overflowed = false;
    for chunk in bytes.chunks(19) {
        let chunk_val = parse_dec_u64_chunk(chunk)
            .ok_or_else(|| DecimalParseError::InvalidSyntax(trimmed.to_owned()))?;
        if !overflowed {
            let mult = U256::from(POW10_U64.get(chunk.len()).copied().unwrap_or(POW10_19_U64));
            if let Some(next) = acc
                .checked_mul(mult)
                .and_then(|v| v.checked_add(U256::from(chunk_val)))
            {
                acc = next;
            } else {
                overflowed = true;
            }
        }
    }
    if overflowed {
        return Err(DecimalParseError::Overflow(trimmed.to_owned()));
    }
    Ok(acc)
}

/// Declared asset metadata registered from `asset "<name>" { ... }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetDef {
    /// HCL identifier label (e.g., `"weth_mainnet"`).
    pub name: String,
    /// Canonical typed `(Chain, Native | Erc20(Address))` identifier.
    pub asset_id: AssetId,
    /// Decimal precision (`0..=77`).
    pub decimals: u8,
    /// Optional display symbol.
    pub symbol: Option<String>,
    /// Receipt standard of this asset (defaults to `Native` or `Erc20Fungible`).
    pub receipt_standard: ReceiptStandard,
    /// Declaration source span.
    pub span: SourceSpan,
}

/// Pure compile-time constant value (zero `dyn`, zero `f64`, compact variants).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-0 pure constant value ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstValue {
    /// Null literal.
    Null,
    /// Boolean literal.
    Bool(bool),
    /// Exact unsigned 256-bit integer.
    Uint256(U256),
    /// Exact signed 256-bit integer.
    Int256(I256),
    /// Validated basis points (`0..=10_000`).
    Bps(Bps),
    /// Validated CLMM tick index (`int24`).
    Tick(i32),
    /// EIP-55 validated EVM address.
    Address(Address),
    /// UTF-8 string value.
    String(String),
    /// Arbitrary byte vector.
    Bytes(Bytes),
    /// Fixed 32-byte word.
    Bytes32(B256),
    /// Declared asset handle (`asset.<name>`).
    AssetRef {
        /// Canonical asset identifier.
        asset_id: AssetId,
        /// Declared decimals.
        decimals: u8,
        /// Receipt standard.
        standard: ReceiptStandard,
    },
    /// Typed smallest-unit token quantity (`Quantity<AssetId>`).
    Quantity(Quantity<AssetId>),
    /// Declared position handle (`position.<name>`).
    PositionRef {
        /// Position identifier string.
        name: String,
        /// Receipt asset of the position.
        receipt_asset: AssetId,
        /// Receipt standard of the position (`Erc20Fungible` vs `Erc721Nft`).
        receipt_standard: ReceiptStandard,
    },
    /// Pure homogeneous or heterogeneous list.
    List(Vec<Self>),
    /// Pure ordered key-value map.
    Map(Vec<(ConstMapKey, Self)>),
}

/// Key in a pure evaluated [`ConstValue::Map`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL evaluated map-key ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstMapKey {
    /// String / identifier key.
    String(String),
    /// Typed asset key (`(asset.weth_base) = ...` or `(position.p.receipt) = ...`).
    Asset {
        /// Canonical asset identifier.
        asset_id: AssetId,
        /// Associated receipt standard.
        standard: ReceiptStandard,
        /// Optional source position label if projected from `position.<id>.receipt`.
        source_position: Option<String>,
    },
}

/// Evaluation payload distinguishing concrete Stage-0 constants from unbound parameter holes and
/// symbolic Stage-2/Stage-3 SSA references (which carry NO concrete value!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-0/2/3 expression evaluation payload"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalPayload {
    /// Concrete compile-time constant.
    Const(ConstValue),
    /// Unbound `input`/`var` parameter lowered to `IrOp::ParamHole`.
    ParamHole {
        /// Parameter name.
        name: String,
        /// Backing SSA value ID.
        value_id: ValueId,
    },
    /// Symbolic Stage-2 (`Snapshot`) or Stage-3 (`InTx` / `AfterReceipt`) value carrying ONLY an
    /// SSA `ValueId` — structurally preventing concrete value injection (`HCL-004`).
    Symbolic {
        /// Backing SSA value ID.
        value_id: ValueId,
        /// Optional receipt standard (tracks ERC-721 NFT vs ERC-20 shares across outputs).
        receipt_standard: Option<ReceiptStandard>,
        /// Optional producing block/action span for rich multi-label diagnostics.
        producer_span: Option<SourceSpan>,
    },
}

/// Fully typed evaluated expression annotated with `(IrType, Stage, Availability, EffectSet)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedValue {
    /// Concrete or symbolic evaluation payload.
    pub payload: EvalPayload,
    /// Semantic SSA type.
    pub ty: IrType,
    /// Optional canonical Solidity ABI type signature (e.g. `"uint8"`, `"uint256[2]"`,
    /// `"(address,uint8)"`) preserved across symbolic ABI outputs and SSA wiring.
    pub abi_type: Option<String>,
    /// Coarse stage (`Const < Snapshot < Transaction`).
    pub stage: Stage,
    /// Primary closed availability epoch (`Const | Snapshot | InTx | AfterReceipt`).
    pub availability: Availability,
    /// Full order-independent union of required `SnapshotId`s, `BatchId`, and `BoundaryId`s.
    pub provenance: AvailabilityProvenance,
    /// Accumulated pure/read/write effect bitset.
    pub effects: EffectSet,
    /// Expression source span.
    pub span: SourceSpan,
}

impl TypedValue {
    /// Constructs a Stage-0 `Const` [`TypedValue`].
    #[must_use]
    pub const fn constant(value: ConstValue, ty: IrType, span: SourceSpan) -> Self {
        Self {
            payload: EvalPayload::Const(value),
            ty,
            abi_type: None,
            stage: Stage::Const,
            availability: Availability::Const,
            provenance: AvailabilityProvenance::const_empty(),
            effects: EffectSet::from_bits(EffectSet::PURE),
            span,
        }
    }

    /// Borrows the underlying [`ConstValue`] iff this value is Stage-0 concrete constant.
    #[must_use]
    pub const fn as_const(&self) -> Option<&ConstValue> {
        match &self.payload {
            EvalPayload::Const(v) => Some(v),
            EvalPayload::ParamHole { .. } | EvalPayload::Symbolic { .. } => None,
        }
    }

    /// Returns the SSA [`ValueId`] if backed by a symbolic or param-hole node.
    #[must_use]
    pub const fn value_id(&self) -> Option<ValueId> {
        match &self.payload {
            EvalPayload::ParamHole { value_id, .. } | EvalPayload::Symbolic { value_id, .. } => {
                Some(*value_id)
            }
            EvalPayload::Const(_) => None,
        }
    }
}

/// Output slot metadata exposed by a previously compiled action (`swap.s1.outputs.amount_out`,
/// `deposit.d1.outputs.receipt_shares`, `bridge.b1.outputs.dest_amount`, etc.).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionOutputSlot {
    /// Backing SSA [`ValueId`].
    pub value_id: ValueId,
    /// Semantic type.
    pub ty: IrType,
    /// Optional canonical Solidity ABI type signature retained from ABI resolution.
    pub abi_type: Option<String>,
    /// Coarse stage.
    pub stage: Stage,
    /// Primary closed availability (`InTx(BatchId)` for direct returns, `AfterReceipt(BoundaryId)`
    /// for event logs, balance deltas, and bridge deliveries).
    pub availability: Availability,
    /// Full order-independent union of required `SnapshotId`s, `BatchId`, and `BoundaryId`s.
    pub provenance: AvailabilityProvenance,
    /// Optional receipt standard (distinguishing `Erc721Nft` from `Erc20Fungible`).
    pub receipt_standard: Option<ReceiptStandard>,
    /// Producer declaration span for multi-label diagnostics.
    pub producer_span: SourceSpan,
}

/// Evaluation environment shared across Stage-0 pure evaluation and Stage-1 typechecking.
#[derive(Debug, Default)]
pub struct EvalEnv {
    /// Declared assets (`asset.<name>`).
    pub assets: BTreeMap<String, AssetDef>,
    /// Declared inputs/vars (`input.<name>` / `var.<name>`).
    pub inputs: BTreeMap<String, TypedValue>,
    /// Evaluated locals (`local.<name>`).
    pub locals: BTreeMap<String, TypedValue>,
    /// Declared positions (`position.<name>` -> `(receipt_asset, receipt_standard, span)`).
    pub positions: BTreeMap<String, (AssetId, ReceiptStandard, SourceSpan)>,
    /// Declared reads (`read.<name>` -> `ActionOutputSlot`).
    pub reads: BTreeMap<String, ActionOutputSlot>,
    /// Declared action outputs keyed by `(action_verb, action_name, output_name)` plus
    /// `("action", action_name, output_name)`.
    pub action_outputs: BTreeMap<(String, String, String), ActionOutputSlot>,
    /// Lexically scoped loop / template bindings (shadowing only within comprehension/template).
    pub bindings: BTreeMap<String, TypedValue>,
}

/// Compiler-owned zero-allocation action-output index keyed by `action_name -> (verb, output_name -> slot)`.
pub(crate) type ActionOutputIndex =
    BTreeMap<String, (&'static str, BTreeMap<String, ActionOutputSlot>)>;

/// Minimum `ConstValue::Map` length at which an auxiliary `O(1)` lookup index is built.
const MAP_INDEX_THRESHOLD: usize = 16;

/// Sentinel slot value marking an empty bucket in [`StringMapIndex`].
const EMPTY_MAP_SLOT: u32 = u32::MAX;

/// Flat open-addressed `O(1)` lookup index over a `ConstValue::Map`'s string keys.
///
/// Stores only `u32` entry indices into the underlying `Vec<(ConstMapKey, ConstValue)>`,
/// making zero string copies and preserving exact insertion-order & first-key-wins duplicate
/// semantics with a single `Vec<u32>` allocation per large map.
#[derive(Debug)]
struct StringMapIndex {
    slots: Vec<u32>,
    mask: u64,
}

impl StringMapIndex {
    fn build(entries: &[(ConstMapKey, ConstValue)], hasher: &RandomState) -> Option<Self> {
        let string_count = entries
            .iter()
            .filter(|(k, _)| matches!(k, ConstMapKey::String(_)))
            .count();
        if string_count == 0 {
            return Some(Self {
                slots: Vec::new(),
                mask: 0,
            });
        }
        let entries_len_u32 = u32::try_from(entries.len()).ok()?;
        if entries_len_u32 == EMPTY_MAP_SLOT {
            return None;
        }
        let cap = string_count.checked_mul(2)?.checked_next_power_of_two()?;
        let mask_usize = cap.saturating_sub(1);
        let mask = u64::try_from(mask_usize).ok()?;
        let mut slots = vec![EMPTY_MAP_SLOT; cap];

        for (idx, (key, _)) in entries.iter().enumerate() {
            let ConstMapKey::String(key_str) = key else {
                continue;
            };
            let idx_u32 = u32::try_from(idx).ok()?;
            let h = hasher.hash_one(key_str.as_str());
            let mut pos = usize::try_from(h & mask).ok()?;
            for _ in 0..cap {
                let &slot = slots.get(pos)?;
                if slot == EMPTY_MAP_SLOT {
                    if let Some(cell) = slots.get_mut(pos) {
                        *cell = idx_u32;
                    }
                    break;
                }
                if let Some((ConstMapKey::String(existing), _)) =
                    usize::try_from(slot).ok().and_then(|i| entries.get(i))
                    && existing == key_str
                {
                    // Preserve exact first-occurrence-wins duplicate-key semantics.
                    break;
                }
                pos = pos.wrapping_add(1) & mask_usize;
            }
        }

        Some(Self { slots, mask })
    }

    fn get_index(
        &self,
        entries: &[(ConstMapKey, ConstValue)],
        name: &str,
        hasher: &RandomState,
    ) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let cap = self.slots.len();
        let mask_usize = cap.saturating_sub(1);
        let h = hasher.hash_one(name);
        let mut pos = usize::try_from(h & self.mask).ok()?;
        for _ in 0..cap {
            let &slot = self.slots.get(pos)?;
            if slot == EMPTY_MAP_SLOT {
                return None;
            }
            if let Some(entry_idx) = usize::try_from(slot).ok()
                && let Some((ConstMapKey::String(existing), _)) = entries.get(entry_idx)
                && existing == name
            {
                return Some(entry_idx);
            }
            pos = pos.wrapping_add(1) & mask_usize;
        }
        None
    }
}

/// Result of probing an already-cached [`StringMapIndex`] inside [`ConstMapIndexCache`].
enum MapCacheProbe {
    Hit(usize),
    MissingKey,
    NotIndexed,
}

#[derive(Debug, Default)]
struct MapCacheInner {
    row_index: Option<Box<RowIndex>>,
    hasher: RandomState,
    maps: HashMap<(usize, usize), StringMapIndex>,
    guarded_rows: Option<Box<GuardedRows>>,
}

/// Lazy indices for large borrowed maps and lists of records (`len() >= 16`).
///
/// Keyed by the pinned heap buffer identity `(entries.as_ptr().addr(), entries.len())`. Soundness
/// (zero ABA / zero stale entries) is guaranteed by attaching each cache exclusively to bindings
/// whose backing `Vec` buffers remain immovably live for the cache's lifetime (and calling
/// [`Self::clear`] on any environment overwrite).
///
/// Construction is `const` and zero-cost (no `RandomState` initialization or heap allocation) until
/// a large map or list is actually looked up.
#[derive(Debug, Default)]
pub(crate) struct ConstMapIndexCache {
    inner: RefCell<Option<MapCacheInner>>,
    sweep: RefCell<Option<Box<CachedSweep>>>,
}

impl ConstMapIndexCache {
    /// Creates an empty cache with zero upfront heap allocations or RNG work.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            inner: RefCell::new(None),
            sweep: RefCell::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn indexed_map_count(&self) -> usize {
        self.inner
            .borrow()
            .as_ref()
            .map_or(0, |inner| inner.maps.len())
    }

    /// Invalidates all cached map indices (defensive hook on environment overwrite).
    pub(crate) fn clear(&self) {
        if let Ok(mut sweep) = self.sweep.try_borrow_mut() {
            *sweep = None;
        }
        if let Ok(mut guard) = self.inner.try_borrow_mut()
            && let Some(inner) = guard.as_mut()
        {
            inner.row_index = None;
            inner.maps.clear();
            inner.guarded_rows = None;
        }
    }

    fn probe_existing(
        &self,
        key: (usize, usize),
        entries: &[(ConstMapKey, ConstValue)],
        name: &str,
    ) -> MapCacheProbe {
        let Ok(guard) = self.inner.try_borrow() else {
            return MapCacheProbe::NotIndexed;
        };
        let Some(inner) = guard.as_ref() else {
            return MapCacheProbe::NotIndexed;
        };
        let Some(index) = inner.maps.get(&key) else {
            return MapCacheProbe::NotIndexed;
        };
        index
            .get_index(entries, name, &inner.hasher)
            .map_or(MapCacheProbe::MissingKey, MapCacheProbe::Hit)
    }

    fn lookup<'v>(
        &self,
        entries: &'v [(ConstMapKey, ConstValue)],
        name: &str,
    ) -> Option<&'v ConstValue> {
        let key = (entries.as_ptr().addr(), entries.len());
        match self.probe_existing(key, entries, name) {
            MapCacheProbe::Hit(idx) => return entries.get(idx).map(|(_, v)| v),
            MapCacheProbe::MissingKey => return None,
            MapCacheProbe::NotIndexed => {}
        }
        let Ok(mut guard) = self.inner.try_borrow_mut() else {
            return map_entry(entries, name);
        };
        let inner = guard.get_or_insert_with(MapCacheInner::default);
        let Some(built) = StringMapIndex::build(entries, &inner.hasher) else {
            return map_entry(entries, name);
        };
        let found_idx = built.get_index(entries, name, &inner.hasher);
        inner.maps.insert(key, built);
        drop(guard);
        found_idx.and_then(|i| entries.get(i).map(|(_, v)| v))
    }
}

/// Lifetime-scoped caching origin for a borrowed binding or constant container.
#[derive(Clone, Copy)]
enum BindingOrigin<'a> {
    /// Pinned for at least the lifetime of `cache` — safe to index lazily in `cache`.
    Cached(&'a ConstMapIndexCache),
    /// One-shot / ephemeral value — always uses direct linear scan.
    Uncached,
}

/// Borrowed lexical binding value, avoiding owned `TypedValue` materialization for loop items.
#[derive(Clone, Copy)]
enum BoundValue<'a> {
    Typed(&'a TypedValue),
    Const(&'a ConstValue),
}

impl<'a> BoundValue<'a> {
    const fn as_const(self) -> Option<&'a ConstValue> {
        match self {
            Self::Typed(tv) => tv.as_const(),
            Self::Const(c) => Some(c),
        }
    }

    fn into_typed_value(self, span: SourceSpan) -> TypedValue {
        match self {
            Self::Typed(tv) => {
                let mut out = tv.clone();
                out.span = span;
                out
            }
            Self::Const(c) => constant_at(c, span),
        }
    }
}

/// Borrowed lexical binding overlay stacked on top of [`EvalEnv`] with zero heap allocations.
#[derive(Clone, Copy)]
enum ScopeOverlay<'a> {
    None,
    Map {
        bindings: &'a BTreeMap<String, TypedValue>,
        indexes: &'a ConstMapIndexCache,
        parent: &'a Self,
    },
    Loop {
        val_var: &'a str,
        val: &'a ConstValue,
        val_origin: BindingOrigin<'a>,
        key_var: Option<&'a str>,
        key: Option<&'a ConstValue>,
        parent: &'a Self,
    },
}

/// Stack-allocated evaluation scope borrowing an [`EvalEnv`] plus optional compiler overlays.
#[derive(Clone, Copy)]
pub(crate) struct EvalScope<'a> {
    env: &'a EvalEnv,
    action_output_index: Option<&'a ActionOutputIndex>,
    env_map_cache: Option<&'a ConstMapIndexCache>,
    call_map_cache: Option<&'a ConstMapIndexCache>,
    base_overlay: Option<&'a BTreeMap<String, TypedValue>>,
    active_prefix: Option<&'a str>,
    active_module_ns: Option<&'a str>,
    workspace_owner: Option<Address>,
    compiler_locals: Option<&'a BTreeMap<String, Arc<TypedValue>>>,
    overlay: ScopeOverlay<'a>,
    budget: Option<&'a core::cell::Cell<usize>>,
}

impl<'a> EvalScope<'a> {
    /// Creates a root scope borrowing `env` with no extra lexical overlays.
    #[must_use]
    pub(crate) const fn from_env(env: &'a EvalEnv) -> Self {
        Self {
            env,
            action_output_index: None,
            env_map_cache: None,
            call_map_cache: None,
            base_overlay: None,
            active_prefix: None,
            active_module_ns: None,
            workspace_owner: None,
            compiler_locals: None,
            overlay: ScopeOverlay::None,
            budget: None,
        }
    }

    /// Creates a scope borrowing `env`, the compiler's fast `action_output_index`, and the active
    /// template/module parameter overlay without adding private fields to [`EvalEnv`].
    #[must_use]
    pub(crate) const fn with_context(
        env: &'a EvalEnv,
        action_output_index: &'a ActionOutputIndex,
        base_overlay: Option<&'a BTreeMap<String, TypedValue>>,
        active_prefix: Option<&'a str>,
        active_module_ns: Option<&'a str>,
    ) -> Self {
        Self {
            env,
            action_output_index: Some(action_output_index),
            env_map_cache: None,
            call_map_cache: None,
            base_overlay,
            active_prefix,
            active_module_ns,
            workspace_owner: None,
            compiler_locals: None,
            overlay: ScopeOverlay::None,
            budget: None,
        }
    }

    /// Attaches a compiler-owned [`ConstMapIndexCache`] for `env.locals` and `env.inputs`.
    #[must_use]
    pub(crate) const fn with_map_cache(mut self, cache: &'a ConstMapIndexCache) -> Self {
        self.env_map_cache = Some(cache);
        self
    }

    /// Attaches the compiled `workspace.owner` address (when declared) for Stage-0 evaluation.
    #[must_use]
    pub(crate) const fn with_workspace_owner(mut self, owner: Option<Address>) -> Self {
        self.workspace_owner = owner;
        self
    }

    /// V1 keeps shared local values in compiler state. Other evaluators use
    /// the ordinary public environment, including V2 and standalone calls.
    #[must_use]
    pub(crate) const fn with_compiler_locals(
        mut self,
        locals: &'a BTreeMap<String, Arc<TypedValue>>,
    ) -> Self {
        self.compiler_locals = Some(locals);
        self
    }

    fn lookup_local(&self, name: &str) -> Option<&'a TypedValue> {
        self.compiler_locals.map_or_else(
            || self.lookup_scoped(&self.env.locals, name).map(|(_, v)| v),
            |locals| self.lookup_scoped(locals, name).map(|(_, v)| v.as_ref()),
        )
    }

    /// An entire local declaration of the form `alias = local.source`
    /// needs just one step of its fresh evaluation budget and has no SSA
    /// effects. A read always uses its own source span. Share only a resolved
    /// constant collection, leaving projections and failed lookups to evaluation.
    pub(crate) fn collection_alias(&self, arena: &AstArena, id: ExprId) -> Option<Arc<TypedValue>> {
        let ExprKind::Traversal { root, ops } = arena.get_expr(id)?.kind else {
            return None;
        };
        let ExprKind::Var(sym) = arena.get_expr(root)?.kind else {
            return None;
        };
        if !matches!(arena.resolve(sym)?, "local" | "locals") {
            return None;
        }
        let [
            TraversalOpNode {
                kind: TraversalOpKind::GetAttr(field),
                ..
            },
        ] = arena.traversal_ops(ops)
        else {
            return None;
        };
        let (_, value) = self.lookup_scoped(self.compiler_locals?, arena.resolve(*field)?)?;
        if value.stage != Stage::Const
            || !matches!(value.as_const()?, ConstValue::List(_) | ConstValue::Map(_))
        {
            return None;
        }
        Some(Arc::clone(value))
    }

    /// Attaches call-scoped budget and map caches for the duration of a top-level evaluation.
    #[must_use]
    const fn with_call_state(
        &self,
        budget: &'a core::cell::Cell<usize>,
        env_map_cache: &'a ConstMapIndexCache,
        call_map_cache: &'a ConstMapIndexCache,
    ) -> Self {
        Self {
            env: self.env,
            action_output_index: self.action_output_index,
            env_map_cache: Some(env_map_cache),
            call_map_cache: Some(call_map_cache),
            base_overlay: self.base_overlay,
            active_prefix: self.active_prefix,
            active_module_ns: self.active_module_ns,
            workspace_owner: self.workspace_owner,
            compiler_locals: self.compiler_locals,
            overlay: self.overlay,
            budget: Some(budget),
        }
    }

    /// Borrows the underlying [`EvalEnv`].
    #[must_use]
    pub(crate) const fn env(&self) -> &'a EvalEnv {
        self.env
    }

    const fn env_origin(&self) -> BindingOrigin<'a> {
        match self.env_map_cache {
            Some(cache) => BindingOrigin::Cached(cache),
            None => BindingOrigin::Uncached,
        }
    }

    const fn call_origin(&self) -> BindingOrigin<'a> {
        match self.call_map_cache {
            Some(cache) => BindingOrigin::Cached(cache),
            None => BindingOrigin::Uncached,
        }
    }

    /// Pushes a borrowed parameter binding map onto this scope without cloning [`EvalEnv`].
    /// Each expansion owns a fresh cache that lives only as long as its frozen parameters.
    /// Descendants can reuse the index of a parent map even when they bind other arguments.
    #[must_use]
    pub(crate) const fn with_map(
        &'a self,
        bindings: &'a BTreeMap<String, TypedValue>,
        indexes: &'a ConstMapIndexCache,
    ) -> Self {
        Self {
            env: self.env,
            action_output_index: self.action_output_index,
            env_map_cache: self.env_map_cache,
            call_map_cache: self.call_map_cache,
            base_overlay: self.base_overlay,
            active_prefix: self.active_prefix,
            active_module_ns: self.active_module_ns,
            workspace_owner: self.workspace_owner,
            compiler_locals: self.compiler_locals,
            overlay: ScopeOverlay::Map {
                bindings,
                indexes,
                parent: &self.overlay,
            },
            budget: self.budget,
        }
    }

    /// Pushes a borrowed `for`-comprehension iteration binding onto this scope.
    #[must_use]
    const fn with_loop(
        &'a self,
        val_var: &'a str,
        val: &'a ConstValue,
        val_origin: BindingOrigin<'a>,
        key_var: Option<&'a str>,
        key: Option<&'a ConstValue>,
    ) -> Self {
        Self {
            env: self.env,
            action_output_index: self.action_output_index,
            env_map_cache: self.env_map_cache,
            call_map_cache: self.call_map_cache,
            base_overlay: self.base_overlay,
            active_prefix: self.active_prefix,
            active_module_ns: self.active_module_ns,
            workspace_owner: self.workspace_owner,
            compiler_locals: self.compiler_locals,
            overlay: ScopeOverlay::Loop {
                val_var,
                val,
                val_origin,
                key_var,
                key,
                parent: &self.overlay,
            },
            budget: self.budget,
        }
    }
}

/// Stack-buffered `"{prefix}_{raw}"` key avoiding heap allocation for identifiers up to 128 bytes.
pub(crate) enum ScopedKey {
    Stack { buf: [u8; 128], len: u8 },
    Heap(String),
}

impl ScopedKey {
    /// Formats `"{prefix}_{raw}"` on the stack when `<= 128` bytes, falling back to a `String`.
    pub(crate) fn join_underscore(prefix: &str, raw: &str) -> Self {
        let total = prefix.len().saturating_add(1).saturating_add(raw.len());
        if let Ok(len_u8) = u8::try_from(total)
            && total <= 128
        {
            let mut buf = [0u8; 128];
            if let Some(p_dst) = buf.get_mut(..prefix.len()) {
                p_dst.copy_from_slice(prefix.as_bytes());
            }
            if let Some(sep) = buf.get_mut(prefix.len()) {
                *sep = b'_';
            }
            let raw_start = prefix.len().saturating_add(1);
            if let Some(r_dst) = buf.get_mut(raw_start..total) {
                r_dst.copy_from_slice(raw.as_bytes());
            }
            Self::Stack { buf, len: len_u8 }
        } else {
            let mut s = String::with_capacity(total);
            s.push_str(prefix);
            s.push('_');
            s.push_str(raw);
            Self::Heap(s)
        }
    }

    /// Borrows the formatted UTF-8 key slice.
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Stack { buf, len } => buf
                .get(..usize::from(*len))
                .and_then(|bytes| core::str::from_utf8(bytes).ok())
                .unwrap_or(""),
            Self::Heap(s) => s.as_str(),
        }
    }
}

impl<'a> EvalScope<'a> {
    pub(crate) fn lookup_scoped<'m, V>(
        &self,
        map: &'m BTreeMap<String, V>,
        raw: &str,
    ) -> Option<(&'m str, &'m V)> {
        if let Some(p) = self.active_prefix {
            let key = ScopedKey::join_underscore(p, raw);
            if let Some((k, v)) = map.get_key_value(key.as_str()) {
                return Some((k.as_str(), v));
            }
        }
        if let Some(ns) = self.active_module_ns {
            let key = ScopedKey::join_underscore(ns, raw);
            if let Some((k, v)) = map.get_key_value(key.as_str()) {
                return Some((k.as_str(), v));
            }
        }
        map.get_key_value(raw).map(|(k, v)| (k.as_str(), v))
    }

    fn lookup_binding(&self, name: &str) -> Option<(BoundValue<'a>, BindingOrigin<'a>)> {
        let mut cur = &self.overlay;
        loop {
            match cur {
                ScopeOverlay::None => break,
                ScopeOverlay::Map {
                    bindings,
                    indexes,
                    parent,
                } => {
                    if let Some(v) = bindings.get(name) {
                        return Some((BoundValue::Typed(v), BindingOrigin::Cached(indexes)));
                    }
                    cur = parent;
                }
                ScopeOverlay::Loop {
                    val_var,
                    val,
                    val_origin,
                    key_var,
                    key,
                    parent,
                } => {
                    if *key_var == Some(name)
                        && let Some(kv) = key
                    {
                        return Some((BoundValue::Const(kv), BindingOrigin::Uncached));
                    }
                    if *val_var == name {
                        return Some((BoundValue::Const(val), *val_origin));
                    }
                    cur = parent;
                }
            }
        }
        if let Some(active) = self.base_overlay
            && let Some(v) = active.get(name)
        {
            return Some((BoundValue::Typed(v), self.call_origin()));
        }
        self.env
            .bindings
            .get(name)
            .map(|v| (BoundValue::Typed(v), self.call_origin()))
    }
}

/// Optional SSA IR lowering sink used when evaluating expressions that may contain symbolic
/// `Stage::Const` (`ParamHole`) or `Stage::Snapshot` operands, ensuring checked arithmetic,
/// comparisons, and conditionals lower into real [`IrOp::CheckedMath`] SSA nodes.
pub(crate) struct SsaEvalSink<'g> {
    pub(crate) graph: &'g mut ActionGraph,
    pub(crate) default_chain: Chain,
}

/// Evaluates an AST expression node in Stage-0-only context against a borrowed [`EvalScope`].
pub(crate) fn eval_expr_in_scope(
    arena: &AstArena,
    expr_id: ExprId,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if scope.budget.is_some() && scope.env_map_cache.is_some() && scope.call_map_cache.is_some() {
        eval_expr_inner(arena, expr_id, scope, None, diagnostics)
    } else {
        let local_budget = core::cell::Cell::new(MAX_EXPANDED_NODES);
        let local_env_cache = ConstMapIndexCache::new();
        let local_call_cache = ConstMapIndexCache::new();
        let scoped = scope.with_call_state(
            scope.budget.unwrap_or(&local_budget),
            scope.env_map_cache.unwrap_or(&local_env_cache),
            scope.call_map_cache.unwrap_or(&local_call_cache),
        );
        eval_expr_inner(arena, expr_id, scoped, None, diagnostics)
    }
}

/// Evaluates an AST expression node with an active SSA sink and borrowed [`EvalScope`] so symbolic
/// `Stage::Const`/`Snapshot` operations emit deterministic [`IrOp::CheckedMath`] nodes instead of
/// erasing operations.
pub(crate) fn eval_expr_ssa_in_scope(
    arena: &AstArena,
    expr_id: ExprId,
    scope: EvalScope<'_>,
    sink: &mut SsaEvalSink<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if scope.budget.is_some() && scope.env_map_cache.is_some() && scope.call_map_cache.is_some() {
        eval_expr_inner(arena, expr_id, scope, Some(sink), diagnostics)
    } else {
        let local_budget = core::cell::Cell::new(MAX_EXPANDED_NODES);
        let local_env_cache = ConstMapIndexCache::new();
        let local_call_cache = ConstMapIndexCache::new();
        let scoped = scope.with_call_state(
            scope.budget.unwrap_or(&local_budget),
            scope.env_map_cache.unwrap_or(&local_env_cache),
            scope.call_map_cache.unwrap_or(&local_call_cache),
        );
        eval_expr_inner(arena, expr_id, scoped, Some(sink), diagnostics)
    }
}

/// Consumes one step from the shared evaluation budget, emitting `E2013` on exhaustion.
fn charge_eval_step(
    scope: EvalScope<'_>,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let Some(budget) = scope.budget else {
        return true;
    };
    let remaining = budget.get();
    if remaining == 0 {
        // Only emit one E2013 per budget exhaustion to avoid flooding diagnostics.
        if !diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2013)
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2013,
                    format!(
                        "expression evaluation exceeded compile-time step budget ({MAX_EXPANDED_NODES})"
                    ),
                )
                .with_span(span),
            );
        }
        return false;
    }
    budget.set(remaining.saturating_sub(1));
    true
}

fn eval_expr_inner(
    arena: &AstArena,
    expr_id: ExprId,
    scope: EvalScope<'_>,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let node = arena.get_expr(expr_id)?;
    let span = node.span;
    if !charge_eval_step(scope, span, diagnostics) {
        return None;
    }

    match node.kind {
        ExprKind::Null => Some(TypedValue::constant(ConstValue::Null, IrType::Bool, span)),
        ExprKind::Bool(b) => Some(TypedValue::constant(
            ConstValue::Bool(b),
            IrType::Bool,
            span,
        )),
        ExprKind::Int { value, .. } => Some(TypedValue::constant(
            ConstValue::Uint256(U256::from(value)),
            IrType::Uint256,
            span,
        )),
        ExprKind::Float { raw } => reject_float_literal(arena, raw, span, diagnostics),
        ExprKind::String(sym) | ExprKind::TemplateString(sym) => Some(TypedValue::constant(
            ConstValue::String(arena.resolve(sym)?.to_owned()),
            IrType::Bytes,
            span,
        )),
        ExprKind::TemplateParts(range) => {
            eval_template_parts(arena, range, span, scope, diagnostics)
        }
        ExprKind::Var(sym) => eval_var(arena, sym, span, scope, diagnostics),
        ExprKind::Array(range) => eval_array(arena, range, span, scope, sink, diagnostics),
        ExprKind::Object(range) => eval_object(arena, range, span, scope, sink, diagnostics),
        ExprKind::Traversal { root, ops } => {
            eval_traversal(arena, root, ops, span, scope, diagnostics)
        }
        ExprKind::FuncCall {
            ns,
            name,
            name_span,
            args,
        } => eval_func_call(
            arena,
            &FuncCallArgs {
                ns,
                name_sym: name,
                name_span,
                args_range: args,
                span,
            },
            scope,
            sink,
            diagnostics,
        ),
        ExprKind::Conditional {
            cond: cond_id,
            then_expr: then_id,
            else_expr: else_id,
        } => {
            let args = CondExprArgs {
                cond_id,
                then_id,
                else_id,
                span,
            };
            eval_conditional(arena, &args, scope, sink, diagnostics)
        }
        ExprKind::Unary { op, expr } => eval_unary(arena, op, expr, span, scope, sink, diagnostics),
        ExprKind::Binary {
            op,
            lhs: lhs_id,
            rhs: rhs_id,
        } => {
            let args = BinExprArgs {
                op,
                lhs_id,
                rhs_id,
                span,
            };
            eval_binary(arena, &args, scope, sink, diagnostics)
        }
        ExprKind::ForExpr {
            key_var,
            value_var,
            collection,
            key_expr,
            value_expr,
            cond,
        } => eval_for_expr(
            arena,
            &ForExprArgs {
                key_var,
                value_var,
                collection,
                key_expr,
                value_expr,
                cond,
                span,
            },
            scope,
            diagnostics,
        ),
    }
}

fn reject_float_literal(
    arena: &AstArena,
    raw: Sym,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let lexeme = arena.resolve(raw).unwrap_or("<float>");
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E0104,
            format!("floating-point literal `{lexeme}` is forbidden in HPM expressions"),
        )
        .with_span(span)
        .with_label(DiagnosticLabel {
            span,
            message: "IEEE-754 floating-point literals are prohibited".to_owned(),
            is_primary: true,
        })
        .with_help(format!(
            "use an exact decimal string via `units(\"{lexeme}\", asset.<name>)` or integer `bps(...)`"
        )),
    );
    None
}

struct CondExprArgs {
    cond_id: ExprId,
    then_id: ExprId,
    else_id: ExprId,
    span: SourceSpan,
}

struct BinExprArgs {
    op: BinaryOpKind,
    lhs_id: ExprId,
    rhs_id: ExprId,
    span: SourceSpan,
}

struct ForExprArgs {
    key_var: Option<Sym>,
    value_var: Sym,
    collection: ExprId,
    key_expr: Option<ExprId>,
    value_expr: ExprId,
    cond: Option<ExprId>,
    span: SourceSpan,
}

fn eval_var(
    arena: &AstArena,
    sym: Sym,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let name = arena.resolve(sym)?;
    if let Some((bound, _)) = scope.lookup_binding(name) {
        return Some(bound.into_typed_value(span));
    }
    emit_unresolved_var_diag(name, span, diagnostics);
    None
}

fn emit_unresolved_var_diag(name: &str, span: SourceSpan, diagnostics: &mut DiagnosticEnvelope) {
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2002,
            format!("unresolved identifier `{name}`"),
        )
        .with_span(span)
        .with_label(DiagnosticLabel {
            span,
            message: format!("`{name}` is not defined in this scope"),
            is_primary: true,
        })
        .with_help("qualify references via `input.<name>`, `var.<name>`, `local.<name>`, `asset.<name>`, `position.<name>`, or `read.<name>.value`"),
    );
}

fn eval_array(
    arena: &AstArena,
    range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let exprs = arena.expr_list(range);
    let mut items = Vec::with_capacity(exprs.len());
    let mut stage = Stage::Const;
    let mut effects = EffectSet::from_bits(EffectSet::PURE);
    for &id in exprs {
        let val = eval_expr_inner(arena, id, scope, sink.as_deref_mut(), diagnostics)?;
        stage = stage.join(val.stage);
        effects = effects.union(val.effects);
        let val_span = val.span;
        if let EvalPayload::Const(c) = val.payload {
            items.push(c);
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    "list elements must be compile-time constants in pure expressions",
                )
                .with_span(val_span),
            );
            return None;
        }
    }
    Some(TypedValue {
        payload: EvalPayload::Const(ConstValue::List(items)),
        ty: IrType::Bytes,
        abi_type: None,
        stage,
        availability: Availability::Const,
        provenance: AvailabilityProvenance::const_empty(),
        effects,
        span,
    })
}

fn eval_object(
    arena: &AstArena,
    range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let entries = arena.object_entries(range);
    let mut out_entries = Vec::with_capacity(entries.len());
    let mut stage = Stage::Const;
    let mut effects = EffectSet::from_bits(EffectSet::PURE);

    for entry in entries {
        let key = match entry.key {
            ObjectKeyKind::Ident(sym) => {
                ConstMapKey::String(arena.resolve(sym).unwrap_or("").to_owned())
            }
            ObjectKeyKind::Expr(ke) => {
                let k_val = eval_expr_inner(arena, ke, scope, sink.as_deref_mut(), diagnostics)?;
                match k_val.payload {
                    EvalPayload::Const(ConstValue::String(s)) => ConstMapKey::String(s),
                    EvalPayload::Const(ConstValue::AssetRef {
                        asset_id, standard, ..
                    }) => ConstMapKey::Asset {
                        asset_id,
                        standard,
                        source_position: None,
                    },
                    EvalPayload::Const(ConstValue::PositionRef {
                        name,
                        receipt_asset,
                        receipt_standard,
                    }) => ConstMapKey::Asset {
                        asset_id: receipt_asset,
                        standard: receipt_standard,
                        source_position: Some(name),
                    },
                    _ => {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagCode::E3004,
                                "object key expression must evaluate to a string or asset reference",
                            )
                            .with_span(entry.key_span),
                        );
                        return None;
                    }
                }
            }
        };
        let val = eval_expr_inner(arena, entry.value, scope, sink.as_deref_mut(), diagnostics)?;
        stage = stage.join(val.stage);
        effects = effects.union(val.effects);
        let val_span = val.span;
        let EvalPayload::Const(c) = val.payload else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    "object literal values must be compile-time constants in pure expressions",
                )
                .with_span(val_span),
            );
            return None;
        };
        out_entries.push((key, c));
    }

    Some(TypedValue {
        payload: EvalPayload::Const(ConstValue::Map(out_entries)),
        ty: IrType::Bytes,
        abi_type: None,
        stage,
        availability: Availability::Const,
        provenance: AvailabilityProvenance::const_empty(),
        effects,
        span,
    })
}

/// Compact borrowed evaluation outcome (zero `TypedValue` boxing, zero large enum variants).
enum BorrowedTarget<'a> {
    /// Direct unprojected binding reference (preserves full `TypedValue` metadata if materialized).
    Binding {
        base: BoundValue<'a>,
        origin: BindingOrigin<'a>,
        span: SourceSpan,
    },
    /// Projected constant sub-value inside a borrowed binding.
    Projected {
        value: &'a ConstValue,
        origin: BindingOrigin<'a>,
        span: SourceSpan,
    },
    /// Expression is not backed by a borrowable scope container; caller evaluates owned value.
    NeedsOwned,
}

impl<'a> BorrowedTarget<'a> {
    const fn borrowed_const(&self) -> Option<(&'a ConstValue, BindingOrigin<'a>, SourceSpan)> {
        match self {
            Self::Binding {
                base, origin, span, ..
            } => match base.as_const() {
                Some(c) => Some((c, *origin, *span)),
                None => None,
            },
            Self::Projected {
                value,
                origin,
                span,
            } => Some((*value, *origin, *span)),
            Self::NeedsOwned => None,
        }
    }
}

/// Returns `true` when `(root, parts)` names a non-binding built-in dotted target (`workspace`,
/// `asset`, `position`, `read`, or action outputs) rather than a borrowable binding container.
fn is_non_binding_dotted(root: &str, parts: &[&str]) -> bool {
    matches!(
        (root, parts),
        ("workspace", ["owner"])
            | ("asset", [_])
            | ("position", [_] | [_, "receipt"])
            | ("read", [_, "value"] | [_])
            | (
                "deposit"
                    | "update"
                    | "withdraw"
                    | "swap"
                    | "claim"
                    | "borrow"
                    | "repay"
                    | "bridge"
                    | "call"
                    | "action",
                [_, "outputs", _],
            )
    )
}

/// Attempts to evaluate `expr_id` as a borrowed container reference without cloning.
///
/// Returns `Ok(BorrowedTarget::NeedsOwned)` without consuming budget or evaluating sub-expressions
/// when `expr_id` is not backed by a borrowable scope binding.
fn try_eval_expr_borrowed<'a>(
    arena: &'a AstArena,
    expr_id: ExprId,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BorrowedTarget<'a>> {
    let node = arena.get_expr(expr_id)?;
    let span = node.span;
    match node.kind {
        ExprKind::Var(sym) => {
            if !charge_eval_step(scope, span, diagnostics) {
                return None;
            }
            let name = arena.resolve(sym)?;
            if let Some((base, origin)) = scope.lookup_binding(name) {
                return Some(BorrowedTarget::Binding { base, origin, span });
            }
            emit_unresolved_var_diag(name, span, diagnostics);
            None
        }
        ExprKind::Traversal { root, ops } => {
            if !can_borrow_traversal_root(arena, root, ops) {
                return Some(BorrowedTarget::NeedsOwned);
            }
            if !charge_eval_step(scope, span, diagnostics) {
                return None;
            }
            try_eval_traversal_borrowed(arena, root, ops, span, scope, diagnostics)
        }
        _ => Some(BorrowedTarget::NeedsOwned),
    }
}

/// Conservative side-effect-free check that a traversal's root is a borrowable variable binding
/// (not a non-binding builtin ref or computed expression).
fn can_borrow_traversal_root(
    arena: &AstArena,
    root: ExprId,
    ops_range: crate::ast::RangeSlice,
) -> bool {
    let Some(root_node) = arena.get_expr(root) else {
        return false;
    };
    let ExprKind::Var(root_sym) = root_node.kind else {
        return false;
    };
    let Some(root_name) = arena.resolve(root_sym) else {
        return false;
    };
    let ops = arena.traversal_ops(ops_range);
    let mut owned_path: SmallVec<[std::borrow::Cow<'_, str>; 4]> = SmallVec::new();
    for op in ops {
        match op.kind {
            TraversalOpKind::GetAttr(sym) => {
                if let Some(s) = arena.resolve(sym) {
                    owned_path.push(std::borrow::Cow::Borrowed(s));
                }
            }
            TraversalOpKind::LegacyIndex(pos) => owned_path.push(legacy_index_name(pos)),
            TraversalOpKind::Index(_) => break,
            TraversalOpKind::Splat => return false,
        }
    }
    if owned_path.is_empty() {
        return true;
    }
    let path: SmallVec<[&str; 4]> = owned_path.iter().map(std::borrow::Cow::as_ref).collect();
    !is_non_binding_dotted(root_name, &path)
}

fn filter_field(arena: &AstArena, expr: ExprId) -> Option<(&str, &str)> {
    let ExprKind::Traversal { root, ops } = arena.get_expr(expr)?.kind else {
        return None;
    };
    let ExprKind::Var(name) = arena.get_expr(root)?.kind else {
        return None;
    };
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let TraversalOpKind::GetAttr(attr) = step.kind else {
        return None;
    };
    Some((arena.resolve(name)?, arena.resolve(attr)?))
}

/// Select a row of `[for t in local.targets : t if t.enabled][i]`.
/// A literal index and a single-field predicate allow a read-only scan.
/// Check every row so an invalid later predicate still rejects the expression.
fn project_filtered_list(
    arena: &AstArena,
    kind: ExprKind,
    ops: &[TraversalOpNode],
    span: SourceSpan,
    scope: EvalScope<'_>,
) -> Option<TypedValue> {
    let ExprKind::ForExpr {
        key_var: None,
        value_var,
        collection,
        key_expr: None,
        value_expr,
        cond: Some(predicate),
    } = kind
    else {
        return None;
    };
    if !matches!(arena.get_expr(value_expr)?.kind, ExprKind::Var(var) if var == value_var) {
        return None;
    }
    let (first, rest) = ops.split_first()?;
    let TraversalOpKind::Index(idx) = first.kind else {
        return None;
    };
    let ExprKind::Int { value, .. } = arena.get_expr(idx)?.kind else {
        return None;
    };
    let index = usize::try_from(value).ok()?;
    let field = match rest {
        [] => None,
        [step] => match step.kind {
            TraversalOpKind::GetAttr(sym) => Some(arena.resolve(sym)?),
            _ => return None,
        },
        _ => return None,
    };

    let (var, flag) = filter_field(arena, predicate)?;
    if var != arena.resolve(value_var)?
        || matches!(var, "local" | "locals" | "input" | "param" | "var")
        || is_non_binding_dotted(var, &[flag])
    {
        return None;
    }
    let ("local" | "locals", name) = filter_field(arena, collection)? else {
        return None;
    };
    let DottedTarget::Binding { base, .. } = resolve_dotted_target(
        "local",
        &[name],
        span,
        scope,
        &mut DiagnosticEnvelope::new(),
    )?
    else {
        return None;
    };
    let ConstValue::List(rows) = base.as_const()? else {
        return None;
    };
    if rows.len() > MAX_COMPREHENSION_ITEMS || index >= rows.len() {
        return None;
    }
    let mut count = 0_usize;
    let mut selected = None;
    for row in rows {
        let ConstValue::Map(entries) = row else {
            return None;
        };
        let ConstValue::Bool(enabled) = map_entry(entries, flag)? else {
            return None;
        };
        if *enabled {
            if count == index {
                selected = Some(row);
            }
            count = count.checked_add(1)?;
        }
    }
    let mut found = selected?;
    if let Some(key) = field {
        found = lookup_const(found, &Key::Field(key), span, BindingOrigin::Uncached).ok()?;
    }
    // Index, comprehension and collection, then a loop step and predicate per
    // row plus one body per match. Leave failures to the usual evaluator.
    let budget = scope.budget?;
    let cost = rows
        .len()
        .checked_mul(2)?
        .checked_add(count)?
        .checked_add(3)?;
    budget.set(budget.get().checked_sub(cost)?);
    Some(constant_at(found, span))
}

fn eval_traversal<'a>(
    arena: &'a AstArena,
    root: ExprId,
    ops_range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    match try_eval_traversal_borrowed(arena, root, ops_range, span, scope, diagnostics)? {
        BorrowedTarget::Binding { base, .. } => Some(base.into_typed_value(span)),
        BorrowedTarget::Projected { value, .. } => Some(constant_at(value, span)),
        BorrowedTarget::NeedsOwned => {
            eval_traversal_owned(arena, root, ops_range, span, scope, diagnostics)
        }
    }
}

fn try_eval_pure_dotted_borrowed<'a>(
    arena: &'a AstArena,
    root_name: &str,
    ops: &[TraversalOpNode],
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BorrowedTarget<'a>> {
    let mut path: SmallVec<[&str; 4]> = SmallVec::with_capacity(ops.len());
    for op in ops {
        if let TraversalOpKind::GetAttr(sym) = op.kind {
            path.push(arena.resolve(sym)?);
        }
    }
    match resolve_dotted_target(root_name, &path, span, scope, diagnostics)? {
        DottedTarget::Binding {
            base,
            origin,
            fields,
        } => {
            if fields.is_empty() {
                Some(BorrowedTarget::Binding { base, origin, span })
            } else {
                let found =
                    walk_fields_and_projection(base, fields, &[], span, origin, diagnostics)?;
                Some(BorrowedTarget::Projected {
                    value: found,
                    origin,
                    span,
                })
            }
        }
        DottedTarget::NonBinding => Some(BorrowedTarget::NeedsOwned),
    }
}

enum IndexedFastPath<'a> {
    Matched(BorrowedTarget<'a>),
    Failed,
    Fallthrough,
}

fn try_eval_indexed_fast_path<'a>(
    arena: &'a AstArena,
    root_name: &str,
    root_span: SourceSpan,
    ops: &[TraversalOpNode],
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> IndexedFastPath<'a> {
    // 1-op `x[k]`: avoids `SmallVec<[Step]>`, `Cow`, and `projection`.
    if let [
        TraversalOpNode {
            kind: TraversalOpKind::Index(key_expr),
            ..
        },
    ] = ops
    {
        let Some(key) = projection_key(arena, Step::Index(*key_expr), scope, diagnostics) else {
            return IndexedFastPath::Failed;
        };
        if !charge_eval_step(scope, root_span, diagnostics) {
            return IndexedFastPath::Failed;
        }
        let Some((base, origin)) = scope.lookup_binding(root_name) else {
            emit_unresolved_var_diag(root_name, root_span, diagnostics);
            return IndexedFastPath::Failed;
        };
        let Some(found) = walk_fields_and_projection(base, &[], &[key], span, origin, diagnostics)
        else {
            return IndexedFastPath::Failed;
        };
        return IndexedFastPath::Matched(BorrowedTarget::Projected {
            value: found,
            origin,
            span,
        });
    }

    // 2-op `root.field[k]` (e.g. `local.m[k]`, `local.xs[i]`, `var.m[k]`): avoids `SmallVec`,
    // `Cow`, and `projection` setup on the hottest lookup shape.
    if let [
        TraversalOpNode {
            kind: TraversalOpKind::GetAttr(field_sym),
            ..
        },
        TraversalOpNode {
            kind: TraversalOpKind::Index(key_expr),
            ..
        },
    ] = ops
    {
        let Some(field_name) = arena.resolve(*field_sym) else {
            return IndexedFastPath::Failed;
        };
        let path = [field_name];
        if is_non_binding_dotted(root_name, &path) {
            return IndexedFastPath::Matched(BorrowedTarget::NeedsOwned);
        }
        let Some(key) = projection_key(arena, Step::Index(*key_expr), scope, diagnostics) else {
            return IndexedFastPath::Failed;
        };
        let Some(target) = resolve_dotted_target(root_name, &path, span, scope, diagnostics) else {
            return IndexedFastPath::Failed;
        };
        return match target {
            DottedTarget::Binding {
                base,
                origin,
                fields,
            } => {
                let Some(found) =
                    walk_fields_and_projection(base, fields, &[key], span, origin, diagnostics)
                else {
                    return IndexedFastPath::Failed;
                };
                IndexedFastPath::Matched(BorrowedTarget::Projected {
                    value: found,
                    origin,
                    span,
                })
            }
            DottedTarget::NonBinding => IndexedFastPath::Matched(BorrowedTarget::NeedsOwned),
        };
    }

    IndexedFastPath::Fallthrough
}

fn try_eval_traversal_borrowed<'a>(
    arena: &'a AstArena,
    root: ExprId,
    ops_range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BorrowedTarget<'a>> {
    let root_node = arena.get_expr(root)?;
    let ExprKind::Var(root_sym) = root_node.kind else {
        return Some(BorrowedTarget::NeedsOwned);
    };
    let root_name = arena.resolve(root_sym)?;
    let ops = arena.traversal_ops(ops_range);

    if !ops.is_empty()
        && ops
            .iter()
            .all(|op| matches!(op.kind, TraversalOpKind::GetAttr(_)))
    {
        return try_eval_pure_dotted_borrowed(arena, root_name, ops, span, scope, diagnostics);
    }

    match try_eval_indexed_fast_path(
        arena,
        root_name,
        root_node.span,
        ops,
        span,
        scope,
        diagnostics,
    ) {
        IndexedFastPath::Matched(target) => return Some(target),
        IndexedFastPath::Failed => return None,
        IndexedFastPath::Fallthrough => {}
    }

    let steps = ops
        .iter()
        .map(|op| traversal_step(arena, op, diagnostics))
        .collect::<Option<SmallVec<[Step<'_>; 4]>>>()?;
    let owned_path: SmallVec<[std::borrow::Cow<'_, str>; 4]> =
        steps.iter().copied().map_while(Step::path_name).collect();
    let path: SmallVec<[&str; 4]> = owned_path.iter().map(std::borrow::Cow::as_ref).collect();
    if !path.is_empty() && is_non_binding_dotted(root_name, &path) {
        return Some(BorrowedTarget::NeedsOwned);
    }
    let projection = steps
        .get(path.len()..)
        .unwrap_or_default()
        .iter()
        .map(|&step| projection_key(arena, step, scope, diagnostics))
        .collect::<Option<SmallVec<[Key<'_>; 4]>>>()?;

    if path.is_empty() {
        if !charge_eval_step(scope, root_node.span, diagnostics) {
            return None;
        }
        let Some((base, origin)) = scope.lookup_binding(root_name) else {
            emit_unresolved_var_diag(root_name, root_node.span, diagnostics);
            return None;
        };
        if projection.is_empty() {
            return Some(BorrowedTarget::Binding { base, origin, span });
        }
        let found = walk_fields_and_projection(base, &[], &projection, span, origin, diagnostics)?;
        return Some(BorrowedTarget::Projected {
            value: found,
            origin,
            span,
        });
    }

    match resolve_dotted_target(root_name, &path, span, scope, diagnostics)? {
        DottedTarget::Binding {
            base,
            origin,
            fields,
        } => {
            if fields.is_empty() && projection.is_empty() {
                Some(BorrowedTarget::Binding { base, origin, span })
            } else {
                let found = walk_fields_and_projection(
                    base,
                    fields,
                    &projection,
                    span,
                    origin,
                    diagnostics,
                )?;
                Some(BorrowedTarget::Projected {
                    value: found,
                    origin,
                    span,
                })
            }
        }
        DottedTarget::NonBinding => Some(BorrowedTarget::NeedsOwned),
    }
}

/// A single dotted access, with no index expressions to evaluate.
fn single_field(arena: &AstArena, expr: ExprId) -> Option<(&str, &str)> {
    let ExprKind::Traversal { root, ops } = arena.get_expr(expr)?.kind else {
        return None;
    };
    let ExprKind::Var(receiver) = arena.get_expr(root)?.kind else {
        return None;
    };
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let TraversalOpKind::GetAttr(field) = step.kind else {
        return None;
    };
    Some((arena.resolve(receiver)?, arena.resolve(field)?))
}

/// Project `{ for r in local.rows : r.id => r }[key]` without copying the table.
/// Validate every row, including rows after the first match. Any unsupported
/// shape, failed lookup or insufficient budget replays the ordinary evaluator.
fn project_row_map(
    arena: &AstArena,
    kind: ExprKind,
    projection: &[Key<'_>],
    span: SourceSpan,
    scope: EvalScope<'_>,
) -> Option<TypedValue> {
    let ExprKind::ForExpr {
        key_var: None,
        value_var,
        collection,
        key_expr: Some(key),
        value_expr,
        cond: None,
    } = kind
    else {
        return None;
    };
    let (first, rest) = projection.split_first()?;
    let name = match first {
        Key::StringRef(s) => *s,
        Key::Borrowed(ConstValue::String(s)) | Key::Value(ConstValue::String(s)) => s.as_str(),
        _ => return None,
    };
    let ("local" | "locals", table) = single_field(arena, collection)? else {
        return None;
    };
    let (_, local) = scope.lookup_scoped(&scope.env.locals, table)?;
    let ConstValue::List(rows) = local.as_const()? else {
        return None;
    };
    if rows.len() > MAX_COMPREHENSION_ITEMS {
        return None;
    }
    let var = arena.resolve(value_var)?;
    if matches!(var, "local" | "locals" | "input" | "param" | "var") {
        return None;
    }
    let field = |expr| {
        let (receiver, field) = single_field(arena, expr)?;
        (receiver == var && !is_non_binding_dotted(var, &[field])).then_some(field)
    };
    let key_field = field(key)?;
    let value_field = match arena.get_expr(value_expr)?.kind {
        ExprKind::Var(sym) if arena.resolve(sym)? == var => None,
        _ => Some(field(value_expr)?),
    };

    // Charge the comprehension and collection, then the loop, body and key
    // per row. Commit only on success so fallback retains the original spans.
    let budget = scope.budget?;
    let cost = rows.len().checked_mul(3)?.checked_add(2)?;
    let remaining = budget.get().checked_sub(cost)?;
    let mut selected = None;
    for row in rows {
        let ConstValue::Map(entries) = row else {
            return None;
        };
        let value = match value_field {
            Some(field) => map_entry(entries, field)?,
            None => row,
        };
        let ConstValue::String(id) = map_entry(entries, key_field)? else {
            return None;
        };
        if selected.is_none() && id == name {
            selected = Some(value);
        }
    }
    let found = walk_const_ref(selected?, rest, span, BindingOrigin::Uncached).ok()?;
    budget.set(remaining);
    Some(constant_at(found, span))
}

fn eval_traversal_owned<'a>(
    arena: &'a AstArena,
    root: ExprId,
    ops_range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let root_node = arena.get_expr(root)?;
    let ops = arena.traversal_ops(ops_range);

    if let ExprKind::ForExpr { cond: Some(_), .. } = root_node.kind
        && let Some(value) = project_filtered_list(arena, root_node.kind, ops, span, scope)
    {
        return Some(value);
    }

    if let ExprKind::Var(root_sym) = root_node.kind
        && !ops.is_empty()
        && ops
            .iter()
            .all(|op| matches!(op.kind, TraversalOpKind::GetAttr(_)))
    {
        let root_name = arena.resolve(root_sym)?;
        let mut path: SmallVec<[&str; 4]> = SmallVec::with_capacity(ops.len());
        for op in ops {
            if let TraversalOpKind::GetAttr(sym) = op.kind {
                path.push(arena.resolve(sym)?);
            }
        }
        let mut value = resolve_dotted_reference(root_name, &path, span, scope, diagnostics)?;
        value.span = span;
        return Some(value);
    }

    let steps = ops
        .iter()
        .map(|op| traversal_step(arena, op, diagnostics))
        .collect::<Option<SmallVec<[Step<'_>; 4]>>>()?;
    let owned_path: SmallVec<[std::borrow::Cow<'_, str>; 4]> =
        steps.iter().copied().map_while(Step::path_name).collect();
    let path: SmallVec<[&str; 4]> = owned_path.iter().map(std::borrow::Cow::as_ref).collect();
    let projection = steps
        .get(path.len()..)
        .unwrap_or_default()
        .iter()
        .map(|&step| projection_key(arena, step, scope, diagnostics))
        .collect::<Option<SmallVec<[Key<'_>; 4]>>>()?;
    if !path.is_empty()
        && let ExprKind::FuncCall {
            ns: None,
            name,
            args,
            ..
        } = root_node.kind
        && arena.resolve(name) == Some("plan_compound_sweep")
    {
        // Projection keys are evaluated before the root. Charge the call
        // itself here, just as eval_expr_in_scope would.
        if !charge_eval_step(scope, root_node.span, diagnostics) {
            return None;
        }
        return eval_builtin_plan_compound_sweep(
            arena,
            arena.expr_list(args),
            root_node.span,
            scope,
            diagnostics,
            Some(SweepProjection {
                path: &path,
                keys: &projection,
                span,
            }),
        );
    }

    if path.is_empty()
        && let Some(value) = project_row_map(arena, root_node.kind, &projection, span, scope)
    {
        return Some(value);
    }
    if path.is_empty() {
        let base = eval_expr_in_scope(arena, root, scope, diagnostics)?;
        let mut value = project_const(base, &projection, span, diagnostics)?;
        value.span = span;
        return Some(value);
    }
    if let ExprKind::Var(root_sym) = root_node.kind {
        let root_name = arena.resolve(root_sym)?;
        let base = resolve_dotted_reference(root_name, &path, span, scope, diagnostics)?;
        let mut value = project_const(base, &projection, span, diagnostics)?;
        value.span = span;
        return Some(value);
    }

    let value = eval_expr_in_scope(arena, root, scope, diagnostics)?;
    let found = walk_fields_and_projection(
        BoundValue::Typed(&value),
        &path,
        &projection,
        span,
        BindingOrigin::Uncached,
        diagnostics,
    )?;
    Some(constant_at(found, span))
}

/// Evaluates an interpolated string/heredoc template in Stage 0 without adding literal quotes.
fn eval_template_parts(
    arena: &AstArena,
    range: crate::ast::RangeSlice,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let mut out = String::new();
    for &part_id in arena.expr_list(range) {
        let val = eval_expr_in_scope(arena, part_id, scope, diagnostics)?;
        let Some(const_val) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    "string template interpolation must evaluate to a Stage-0 compile-time constant",
                )
                .with_span(val.span),
            );
            return None;
        };
        match const_val {
            ConstValue::String(s) => out.push_str(s),
            ConstValue::Uint256(u) => {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{u}"));
            }
            ConstValue::Int256(i) => {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{i}"));
            }
            ConstValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            ConstValue::Address(a) => {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{a}"));
            }
            ConstValue::Bps(b) => {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}", b.raw()));
            }
            _ => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        "string template interpolation requires a string, integer, bool, address, or bps value",
                    )
                    .with_span(val.span),
                );
                return None;
            }
        }
    }
    Some(TypedValue::constant(
        ConstValue::String(out),
        IrType::Bytes,
        span,
    ))
}

/// One traversal operator after the root of a reference.
#[derive(Clone, Copy, Debug)]
enum Step<'a> {
    /// `.field`
    Field(&'a str),
    /// The legacy `.i`.
    Position(u64),
    /// `[key]`
    Index(ExprId),
}

impl<'a> Step<'a> {
    /// The name an attribute-path step contributes (the legacy `.i` as its decimal text); `None`
    /// for an `[index]`, which ends the path.
    fn path_name(self) -> Option<std::borrow::Cow<'a, str>> {
        match self {
            Self::Field(name) => Some(std::borrow::Cow::Borrowed(name)),
            Self::Position(position) => Some(legacy_index_name(position)),
            Self::Index(_) => None,
        }
    }
}

/// The name a legacy `.i` tuple projection looks up (supports any index `0..=u64::MAX`,
/// including 5+-output ABI tuples like `slot0().4` / `.5` / `.6`).
fn legacy_index_name(position: u64) -> std::borrow::Cow<'static, str> {
    match position {
        0 => std::borrow::Cow::Borrowed("0"),
        1 => std::borrow::Cow::Borrowed("1"),
        2 => std::borrow::Cow::Borrowed("2"),
        3 => std::borrow::Cow::Borrowed("3"),
        other => std::borrow::Cow::Owned(other.to_string()),
    }
}

/// Classifies one traversal operator; a splat (`[*]`, `.*`) is `E3004`.
fn traversal_step<'a>(
    arena: &'a AstArena,
    op: &TraversalOpNode,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Step<'a>> {
    match op.kind {
        TraversalOpKind::GetAttr(sym) => arena.resolve(sym).map(Step::Field),
        TraversalOpKind::LegacyIndex(position) => Some(Step::Position(position)),
        TraversalOpKind::Index(key) => Some(Step::Index(key)),
        TraversalOpKind::Splat => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "splat traversal (`[*]`, `.*`) is not supported in static references",
                )
                .with_span(op.span),
            );
            None
        }
    }
}

/// The key of one projection step after the first `[index]`.
#[derive(Debug)]
enum Key<'a> {
    /// `.field`: an object entry by name.
    Field(&'a str),
    /// The legacy `.i`: a list position.
    Position(u64),
    /// `[key]`: literal string key borrowed directly from `AstArena`.
    StringRef(&'a str),
    /// `[key]`: literal `u64` integer position borrowed directly from `AstArena`.
    Uint(u64),
    /// `[key]`: constant value borrowed from scope without cloning.
    Borrowed(&'a ConstValue),
    /// `[key]`: evaluated owned constant string key or integer position.
    Value(ConstValue),
}

/// The key a projection step looks up; an `[index]` must be a compile-time constant (`E3004`).
fn projection_key<'a>(
    arena: &'a AstArena,
    step: Step<'a>,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Key<'a>> {
    let key_expr = match step {
        Step::Field(name) => return Some(Key::Field(name)),
        Step::Position(position) => return Some(Key::Position(position)),
        Step::Index(key_expr) => key_expr,
    };
    let key_node = arena.get_expr(key_expr)?;
    match key_node.kind {
        ExprKind::String(sym) | ExprKind::TemplateString(sym) => {
            if !charge_eval_step(scope, key_node.span, diagnostics) {
                return None;
            }
            return Some(Key::StringRef(arena.resolve(sym)?));
        }
        ExprKind::Int { value, .. } => {
            if !charge_eval_step(scope, key_node.span, diagnostics) {
                return None;
            }
            return Some(Key::Uint(value));
        }
        _ => {}
    }
    match try_eval_expr_borrowed(arena, key_expr, scope, diagnostics)? {
        BorrowedTarget::Binding { base, span, .. } => {
            if let Some(value) = base.as_const() {
                return Some(Key::Borrowed(value));
            }
            diagnostics.push(index_refused(
                "an index must be a compile-time constant string or integer",
                span,
            ));
            None
        }
        BorrowedTarget::Projected { value, .. } => Some(Key::Borrowed(value)),
        BorrowedTarget::NeedsOwned => {
            let key = eval_expr_in_scope(arena, key_expr, scope, diagnostics)?;
            if let EvalPayload::Const(value) = key.payload {
                return Some(Key::Value(value));
            }
            diagnostics.push(index_refused(
                "an index must be a compile-time constant string or integer",
                key.span,
            ));
            None
        }
    }
}

/// Walks borrowed `fields` (attribute path) followed by `projection` keys on `base`, preserving
/// exact non-constant error diagnostics and returning a direct reference to the leaf constant.
fn walk_fields_and_projection<'v>(
    base: BoundValue<'v>,
    fields: &[&str],
    projection: &[Key<'_>],
    span: SourceSpan,
    origin: BindingOrigin<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<&'v ConstValue> {
    let Some(mut current) = base.as_const() else {
        if fields.is_empty() {
            diagnostics.push(index_refused(
                "cannot index a value that is not a compile-time constant",
                span,
            ));
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "cannot project field `.{}` on non-constant expression",
                        fields.join(".")
                    ),
                )
                .with_span(span),
            );
        }
        return None;
    };

    for &field in fields {
        match lookup_const(current, &Key::Field(field), span, origin) {
            Ok(next) => current = next,
            Err(diagnostic) => {
                diagnostics.push(diagnostic);
                return None;
            }
        }
    }
    match walk_const_ref(current, projection, span, origin) {
        Ok(found) => Some(found),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

/// `base` projected through `keys`, walking the constant by reference and copying only the value
/// found.
fn project_const(
    base: TypedValue,
    keys: &[Key<'_>],
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if keys.is_empty() {
        return Some(base);
    }
    let Some(value) = base.as_const() else {
        diagnostics.push(index_refused(
            "cannot index a value that is not a compile-time constant",
            span,
        ));
        return None;
    };
    match walk_const_ref(value, keys, span, BindingOrigin::Uncached) {
        Ok(found) => Some(constant_at(found, span)),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

/// A copy of `value` as a typed constant at `span`.
fn constant_at(value: &ConstValue, span: SourceSpan) -> TypedValue {
    let copied = copy_const_value(value);
    let ty = infer_const_type(&copied);
    TypedValue::constant(copied, ty, span)
}

/// Follows `keys` from `value`: an object entry by name or string key, a list element by
/// position; `E2002` for a missing entry and `E3004` for every other failed step.
fn walk_const_ref<'v>(
    value: &'v ConstValue,
    keys: &[Key<'_>],
    span: SourceSpan,
    origin: BindingOrigin<'_>,
) -> Result<&'v ConstValue, Diagnostic> {
    keys.iter().try_fold(value, |current, key| {
        lookup_const(current, key, span, origin)
    })
}

fn lookup_const<'v>(
    value: &'v ConstValue,
    key: &Key<'_>,
    span: SourceSpan,
    origin: BindingOrigin<'_>,
) -> Result<&'v ConstValue, Diagnostic> {
    match (value, key) {
        (ConstValue::Map(entries), Key::Field(name)) => lookup_map_entry(entries, name, origin)
            .ok_or_else(|| unresolved_diag("field", name, span)),
        (ConstValue::Map(entries), Key::StringRef(name)) => lookup_map_entry(entries, name, origin)
            .ok_or_else(|| unresolved_diag("key", name, span)),
        (
            ConstValue::Map(entries),
            Key::Borrowed(ConstValue::String(name)) | Key::Value(ConstValue::String(name)),
        ) => lookup_map_entry(entries, name, origin)
            .ok_or_else(|| unresolved_diag("key", name, span)),
        (ConstValue::Map(_), _) => Err(index_refused("an object is indexed by a string key", span)),
        (_, Key::Field(name)) => Err(index_refused(
            format!("cannot access field `.{name}` on non-object constant value"),
            span,
        )),
        (ConstValue::List(items), Key::Position(position) | Key::Uint(position)) => {
            list_element(items, U256::from(*position), span)
        }
        (
            ConstValue::List(items),
            Key::Borrowed(ConstValue::Uint256(position))
            | Key::Value(ConstValue::Uint256(position)),
        ) => list_element(items, *position, span),
        (
            ConstValue::List(_),
            Key::Borrowed(ConstValue::Int256(position)) | Key::Value(ConstValue::Int256(position)),
        ) if position.is_negative() => Err(index_refused(
            format!("index {position} is negative; a list position is 0 or more"),
            span,
        )),
        (
            ConstValue::List(items),
            Key::Borrowed(ConstValue::Int256(position)) | Key::Value(ConstValue::Int256(position)),
        ) => list_element(items, position.into_raw(), span),
        (ConstValue::List(_), _) => Err(index_refused(
            "a list is indexed by an integer position",
            span,
        )),
        (_, _) => Err(index_refused(
            "only a constant list or object can be indexed",
            span,
        )),
    }
}

fn lookup_map_entry<'v>(
    entries: &'v [(ConstMapKey, ConstValue)],
    name: &str,
    origin: BindingOrigin<'_>,
) -> Option<&'v ConstValue> {
    if entries.len() < MAP_INDEX_THRESHOLD {
        return map_entry(entries, name);
    }
    match origin {
        BindingOrigin::Cached(cache) => cache.lookup(entries, name),
        BindingOrigin::Uncached => map_entry(entries, name),
    }
}

fn map_entry<'v>(entries: &'v [(ConstMapKey, ConstValue)], name: &str) -> Option<&'v ConstValue> {
    entries.iter().find_map(|(key, value)| {
        matches!(key, ConstMapKey::String(entry) if entry == name).then_some(value)
    })
}

fn list_element(
    items: &[ConstValue],
    position: U256,
    span: SourceSpan,
) -> Result<&ConstValue, Diagnostic> {
    usize::try_from(position)
        .ok()
        .and_then(|position| items.get(position))
        .ok_or_else(|| {
            index_refused(
                format!(
                    "index {position} is out of range for a list of {} elements",
                    items.len()
                ),
                span,
            )
        })
}

/// `E3004`: a traversal step that cannot be taken.
fn index_refused(message: impl Into<String>, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(DiagCode::E3004, message).with_span(span)
}

fn copy_const_value(val: &ConstValue) -> ConstValue {
    match val {
        ConstValue::Null => ConstValue::Null,
        ConstValue::Bool(b) => ConstValue::Bool(*b),
        ConstValue::Uint256(u) => ConstValue::Uint256(*u),
        ConstValue::Int256(i) => ConstValue::Int256(*i),
        ConstValue::Bps(b) => ConstValue::Bps(*b),
        ConstValue::Tick(t) => ConstValue::Tick(*t),
        ConstValue::Address(a) => ConstValue::Address(*a),
        ConstValue::String(s) => ConstValue::String(String::from(s.as_str())),
        ConstValue::Bytes(b) => ConstValue::Bytes(Bytes::copy_from_slice(b.as_ref())),
        ConstValue::Bytes32(b) => ConstValue::Bytes32(*b),
        ConstValue::AssetRef {
            asset_id,
            decimals,
            standard,
        } => ConstValue::AssetRef {
            asset_id: *asset_id,
            decimals: *decimals,
            standard: *standard,
        },
        ConstValue::Quantity(q) => ConstValue::Quantity(*q),
        ConstValue::PositionRef {
            name,
            receipt_asset,
            receipt_standard,
        } => ConstValue::PositionRef {
            name: String::from(name.as_str()),
            receipt_asset: *receipt_asset,
            receipt_standard: *receipt_standard,
        },
        ConstValue::List(items) => ConstValue::List(items.iter().map(copy_const_value).collect()),
        ConstValue::Map(entries) => ConstValue::Map(
            entries
                .iter()
                .map(|(k, v)| {
                    let copied_key = match k {
                        ConstMapKey::String(s) => ConstMapKey::String(String::from(s.as_str())),
                        ConstMapKey::Asset {
                            asset_id,
                            standard,
                            source_position,
                        } => ConstMapKey::Asset {
                            asset_id: *asset_id,
                            standard: *standard,
                            source_position: source_position.as_deref().map(String::from),
                        },
                    };
                    (copied_key, copy_const_value(v))
                })
                .collect(),
        ),
    }
}

fn project_const_map_fields(
    base: BoundValue<'_>,
    fields: &[&str],
    span: SourceSpan,
    origin: BindingOrigin<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if fields.is_empty() {
        return match base {
            BoundValue::Typed(tv) => tv
                .as_const()
                .map(|c| TypedValue::constant(copy_const_value(c), tv.ty, span)),
            BoundValue::Const(c) => Some(constant_at(c, span)),
        };
    }

    let found = walk_fields_and_projection(base, fields, &[], span, origin, diagnostics)?;
    Some(constant_at(found, span))
}

fn resolve_action_output_ref(
    verb: &str,
    action_name: &str,
    out_name: &str,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let env = scope.env;
    let slot = scope
        .action_output_index
        .and_then(|index| scope.lookup_scoped(index, action_name).map(|(_, v)| v))
        .and_then(|(recorded_verb, outputs)| {
            (verb == "action" || *recorded_verb == verb)
                .then(|| outputs.get(out_name))
                .flatten()
        })
        .or_else(|| {
            if env.action_outputs.is_empty() {
                return None;
            }
            let mut key = (
                String::from(verb),
                String::from(action_name),
                String::from(out_name),
            );
            if let Some(found) = env.action_outputs.get(&key) {
                return Some(found);
            }
            if verb != "action" {
                key.0.clear();
                key.0.push_str("action");
                return env.action_outputs.get(&key);
            }
            None
        });
    let Some(slot) = slot else {
        diagnostics.push(unresolved_diag(
            verb,
            &format!("{action_name}.outputs.{out_name}"),
            span,
        ));
        return None;
    };
    Some(TypedValue {
        payload: EvalPayload::Symbolic {
            value_id: slot.value_id,
            receipt_standard: slot.receipt_standard,
            producer_span: Some(slot.producer_span),
        },
        ty: slot.ty,
        abi_type: slot.abi_type.clone(),
        stage: slot.stage,
        availability: slot.availability,
        provenance: slot.provenance.clone(),
        effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
        span,
    })
}

#[derive(Clone, Copy)]
enum PositionProjection {
    Handle,
    Receipt,
}

fn resolve_position_projection(
    name: &str,
    proj: PositionProjection,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let Some((resolved_name, &(receipt_asset, receipt_standard, _))) =
        scope.lookup_scoped(&scope.env.positions, name)
    else {
        diagnostics.push(unresolved_diag("position", name, span));
        return None;
    };
    let ty = match proj {
        PositionProjection::Receipt if receipt_standard == ReceiptStandard::Erc721Nft => {
            match receipt_asset.kind {
                hpm_domain::AssetKind::Erc20(collection) => IrType::ReceiptNft {
                    chain: receipt_asset.chain,
                    collection,
                },
                hpm_domain::AssetKind::Native => IrType::Quantity {
                    asset: receipt_asset,
                },
            }
        }
        PositionProjection::Handle | PositionProjection::Receipt => IrType::Shares {
            vault: receipt_asset,
        },
    };
    Some(TypedValue::constant(
        ConstValue::PositionRef {
            name: resolved_name.into(),
            receipt_asset,
            receipt_standard,
        },
        ty,
        span,
    ))
}

fn resolve_workspace_owner(
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let Some(addr) = scope.workspace_owner else {
        diagnostics.push(unresolved_diag(
            "workspace attribute",
            "workspace.owner",
            span,
        ));
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Address(addr),
        IrType::Address,
        span,
    ))
}

fn resolve_asset_ref(
    name: &str,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let Some((_, def)) = scope.lookup_scoped(&scope.env.assets, name) else {
        diagnostics.push(unresolved_diag("asset", name, span));
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::AssetRef {
            asset_id: def.asset_id,
            decimals: def.decimals,
            standard: def.receipt_standard,
        },
        IrType::Quantity {
            asset: def.asset_id,
        },
        span,
    ))
}

enum DottedTarget<'a, 'p> {
    Binding {
        base: BoundValue<'a>,
        origin: BindingOrigin<'a>,
        fields: &'p [&'p str],
    },
    NonBinding,
}

/// Resolves a dotted `root.parts...` reference to a borrowed binding target (`local`,
/// `input`/`var`/`param`, or lexical binding) without cloning the underlying container.
fn resolve_dotted_target<'a, 'p>(
    root: &str,
    parts: &'p [&'p str],
    span: SourceSpan,
    scope: EvalScope<'a>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<DottedTarget<'a, 'p>> {
    if is_non_binding_dotted(root, parts) {
        return Some(DottedTarget::NonBinding);
    }
    let env = scope.env;
    match (root, parts) {
        ("input" | "var" | "param", [name, rest @ ..]) => {
            if let Some((bound, origin)) = scope.lookup_binding(name) {
                return Some(DottedTarget::Binding {
                    base: bound,
                    origin,
                    fields: rest,
                });
            }
            let Some((_, val)) = scope.lookup_scoped(&env.inputs, name) else {
                diagnostics.push(unresolved_diag(root, name, span));
                return None;
            };
            Some(DottedTarget::Binding {
                base: BoundValue::Typed(val),
                origin: scope.env_origin(),
                fields: rest,
            })
        }
        ("local" | "locals", [name, rest @ ..]) => {
            let Some(val) = scope.lookup_local(name) else {
                diagnostics.push(unresolved_diag("local", name, span));
                return None;
            };
            Some(DottedTarget::Binding {
                base: BoundValue::Typed(val),
                origin: scope.env_origin(),
                fields: rest,
            })
        }
        (bound_name, rest) if !rest.is_empty() => {
            if let Some((bound, origin)) = scope.lookup_binding(bound_name) {
                return Some(DottedTarget::Binding {
                    base: bound,
                    origin,
                    fields: rest,
                });
            }
            let full = format!("{bound_name}.{}", rest.join("."));
            diagnostics.push(unresolved_diag("reference", &full, span));
            None
        }
        _ => Some(DottedTarget::NonBinding),
    }
}

fn resolve_dotted_reference(
    root: &str,
    parts: &[&str],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let env = scope.env;
    match (root, parts) {
        ("workspace", ["owner"]) => resolve_workspace_owner(span, scope, diagnostics),
        ("asset", [name]) => resolve_asset_ref(name, span, scope, diagnostics),
        ("input" | "var" | "param", [name, rest @ ..]) => {
            if let Some((bound, origin)) = scope.lookup_binding(name) {
                if !rest.is_empty() {
                    return project_const_map_fields(bound, rest, span, origin, diagnostics);
                }
                return Some(bound.into_typed_value(span));
            }
            let Some((_, val)) = scope.lookup_scoped(&env.inputs, name) else {
                diagnostics.push(unresolved_diag(root, name, span));
                return None;
            };
            if !rest.is_empty() {
                return project_const_map_fields(
                    BoundValue::Typed(val),
                    rest,
                    span,
                    scope.env_origin(),
                    diagnostics,
                );
            }
            Some(BoundValue::Typed(val).into_typed_value(span))
        }
        ("local" | "locals", [name, rest @ ..]) => {
            let Some(val) = scope.lookup_local(name) else {
                diagnostics.push(unresolved_diag("local", name, span));
                return None;
            };
            if !rest.is_empty() {
                return project_const_map_fields(
                    BoundValue::Typed(val),
                    rest,
                    span,
                    scope.env_origin(),
                    diagnostics,
                );
            }
            Some(BoundValue::Typed(val).into_typed_value(span))
        }
        ("position", [name]) => {
            resolve_position_projection(name, PositionProjection::Handle, span, scope, diagnostics)
        }
        ("position", [name, "receipt"]) => {
            resolve_position_projection(name, PositionProjection::Receipt, span, scope, diagnostics)
        }
        ("read", [name, "value"] | [name]) => {
            let Some((_, slot)) = scope.lookup_scoped(&env.reads, name) else {
                diagnostics.push(unresolved_diag("read", name, span));
                return None;
            };
            Some(TypedValue {
                payload: EvalPayload::Symbolic {
                    value_id: slot.value_id,
                    receipt_standard: slot.receipt_standard,
                    producer_span: Some(slot.producer_span),
                },
                ty: slot.ty,
                abi_type: slot.abi_type.clone(),
                stage: slot.stage,
                availability: slot.availability,
                provenance: slot.provenance.clone(),
                effects: EffectSet::from_bits(EffectSet::CHAIN_READ),
                span,
            })
        }
        (
            verb @ ("deposit" | "update" | "withdraw" | "swap" | "claim" | "borrow" | "repay"
            | "bridge" | "call" | "action"),
            [action_name, "outputs", out_name],
        ) => resolve_action_output_ref(verb, action_name, out_name, span, scope, diagnostics),
        (bound_name, rest) if !rest.is_empty() => {
            if let Some((bound, origin)) = scope.lookup_binding(bound_name) {
                return project_const_map_fields(bound, rest, span, origin, diagnostics);
            }
            let full = format!("{bound_name}.{}", rest.join("."));
            diagnostics.push(unresolved_diag("reference", &full, span));
            None
        }
        _ => {
            let full = if parts.is_empty() {
                root.to_owned()
            } else {
                format!("{root}.{}", parts.join("."))
            };
            diagnostics.push(unresolved_diag("reference", &full, span));
            None
        }
    }
}

struct FuncCallArgs {
    ns: Option<Sym>,
    name_sym: Sym,
    name_span: SourceSpan,
    args_range: crate::ast::RangeSlice,
    span: SourceSpan,
}

fn unresolved_diag(kind: &str, name: &str, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(DiagCode::E2002, format!("unresolved {kind} `{name}`"))
        .with_span(span)
        .with_label(DiagnosticLabel {
            span,
            message: format!("no {kind} named `{name}` declared"),
            is_primary: true,
        })
}

fn reject_namespaced_pure_call(
    arena: &AstArena,
    ns_sym: Sym,
    fc: &FuncCallArgs,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let ns_str = arena.resolve(ns_sym).unwrap_or("");
    if crate::parser::is_refused_namespace(ns_str) {
        return;
    }
    let fn_str = arena.resolve(fc.name_sym).unwrap_or("");
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!("namespaced contract call `{ns_str}::{fn_str}(...)` is only valid inside `read.call` or `call.call`"),
        )
        .with_span(fc.span)
        .with_label(DiagnosticLabel {
            span: fc.name_span,
            message: "contract calls cannot appear inside pure expressions".to_owned(),
            is_primary: true,
        }),
    );
}

fn eval_func_call(
    arena: &AstArena,
    fc: &FuncCallArgs,
    scope: EvalScope<'_>,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let span = fc.span;
    let name_span = fc.name_span;
    if let Some(ns_sym) = fc.ns {
        reject_namespaced_pure_call(arena, ns_sym, fc, diagnostics);
        return None;
    }

    let name = arena.resolve(fc.name_sym)?;
    let arg_ids = arena.expr_list(fc.args_range);

    match name {
        "units" => eval_builtin_units(arena, arg_ids, span, scope, diagnostics),
        "raw" => eval_builtin_raw(arena, arg_ids, span, scope, sink, diagnostics),
        "bps" => eval_builtin_bps(arena, arg_ids, span, scope, diagnostics),
        "add" => eval_builtin_add_sub(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            AddSubOp::Add,
        ),
        "sub" => eval_builtin_add_sub(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            AddSubOp::Sub,
        ),
        "mul_div_down" => eval_builtin_mul_div(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            Rounding::Down,
        ),
        "mul_div_up" => {
            eval_builtin_mul_div(arena, arg_ids, span, scope, sink, diagnostics, Rounding::Up)
        }
        "apply_bps_down" => eval_builtin_apply_bps(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            Rounding::Down,
        ),
        "apply_bps_up" => {
            eval_builtin_apply_bps(arena, arg_ids, span, scope, sink, diagnostics, Rounding::Up)
        }
        "min" => eval_builtin_min_max(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            MinMaxOp::Min,
        ),
        "max" => eval_builtin_min_max(
            arena,
            arg_ids,
            span,
            scope,
            sink,
            diagnostics,
            MinMaxOp::Max,
        ),
        "address" => eval_builtin_address(arena, arg_ids, span, scope, diagnostics),
        "bytes" => eval_builtin_bytes(arena, arg_ids, span, scope, diagnostics),
        "bytes32" => eval_builtin_bytes32(arena, arg_ids, span, scope, diagnostics),
        "tick" => eval_builtin_tick(arena, arg_ids, span, scope, diagnostics),
        "isqrt" => eval_builtin_isqrt(arena, arg_ids, span, scope, diagnostics),
        "compound_apy_bps" => {
            eval_builtin_compound_apy_bps(arena, arg_ids, span, scope, diagnostics)
        }
        "optimal_compound_cadence" => {
            eval_builtin_optimal_compound_cadence(arena, arg_ids, span, scope, diagnostics)
        }
        "plan_compound_sweep" => {
            eval_builtin_plan_compound_sweep(arena, arg_ids, span, scope, diagnostics, None)
        }
        other => {
            emit_unknown_builtin_diag(other, name_span, diagnostics);
            None
        }
    }
}

fn emit_unknown_builtin_diag(
    other: &str,
    name_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2002,
            format!("unknown builtin function `{other}`"),
        )
        .with_span(name_span)
        .with_label(DiagnosticLabel {
            span: name_span,
            message: "not a supported pure HPM builtin".to_owned(),
            is_primary: true,
        })
        .with_help("supported builtins: units, raw, bps, add, sub, mul_div_down, mul_div_up, apply_bps_down, apply_bps_up, min, max, address, bytes, bytes32, tick, isqrt, compound_apy_bps, optimal_compound_cadence, plan_compound_sweep"),
    );
}

#[derive(Clone, Copy)]
enum AddSubOp {
    Add,
    Sub,
}

#[derive(Clone, Copy)]
enum MinMaxOp {
    Min,
    Max,
}

fn require_arity(
    name: &str,
    expected: usize,
    actual: usize,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if actual == expected {
        return true;
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!("builtin `{name}` expects {expected} argument(s), got {actual}"),
        )
        .with_span(span),
    );
    false
}

fn eval_builtin_units(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("units", 2, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let a1 = eval_expr_in_scope(arena, *arg_ids.get(1)?, scope, diagnostics)?;

    let Some(ConstValue::String(decimal_str)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E0103,
                "first argument to `units(...)` must be a quoted decimal string (e.g. `\"10.5\"`)",
            )
            .with_span(a0.span),
        );
        return None;
    };
    let Some(ConstValue::AssetRef {
        asset_id, decimals, ..
    }) = a1.as_const()
    else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "second argument to `units(...)` must be a declared `asset.<name>` reference",
            )
            .with_span(a1.span),
        );
        return None;
    };

    match parse_decimal_to_u256(decimal_str, *decimals) {
        Ok(raw) => Some(TypedValue::constant(
            ConstValue::Quantity(Quantity::new(*asset_id, raw)),
            IrType::Quantity { asset: *asset_id },
            span,
        )),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E0103,
                    format!("invalid `units(...)` literal: {err}"),
                )
                .with_span(a0.span)
                .with_label(DiagnosticLabel {
                    span: a0.span,
                    message: err.to_string(),
                    is_primary: true,
                }),
            );
            None
        }
    }
}

fn eval_symbolic_raw(
    a0: TypedValue,
    target_asset: Option<AssetId>,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let valid_sym = match a0.ty {
        IrType::Uint256 => true,
        IrType::Quantity { .. } => target_asset.is_none(),
        _ => false,
    };
    if !valid_sym {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "first argument to `raw(...)` must be `Uint256` or literal (or 1-arg `Quantity<Asset>`), got `{:?}`",
                    a0.ty
                ),
            )
            .with_span(a0.span),
        );
        return None;
    }
    match target_asset {
        Some(asset) => emit_checked_math_ssa(
            "raw",
            &[&a0],
            IrType::Quantity { asset },
            span,
            sink,
            diagnostics,
        ),
        None if a0.ty == IrType::Uint256 => Some(a0),
        None => emit_checked_math_ssa("raw", &[&a0], IrType::Uint256, span, sink, diagnostics),
    }
}

fn eval_builtin_raw(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !matches!(arg_ids.len(), 1 | 2) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "builtin `raw` expects 1 or 2 argument(s), got {}",
                    arg_ids.len()
                ),
            )
            .with_span(span),
        );
        return None;
    }
    let a0 = eval_expr_inner(
        arena,
        *arg_ids.first()?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let target_asset = if let Some(&asset_expr) = arg_ids.get(1) {
        let a1 = eval_expr_inner(arena, asset_expr, scope, sink.as_deref_mut(), diagnostics)?;
        let Some(ConstValue::AssetRef { asset_id, .. }) = a1.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "second argument to `raw(...)` must be a declared `asset.<name>` reference",
                )
                .with_span(a1.span),
            );
            return None;
        };
        Some(*asset_id)
    } else {
        None
    };

    if a0.as_const().is_none() {
        return eval_symbolic_raw(a0, target_asset, span, sink, diagnostics);
    }

    let raw_u256 = match a0.as_const() {
        Some(ConstValue::String(s)) => match parse_raw_u256(s) {
            Ok(v) => v,
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E0103,
                        format!("invalid `raw(...)` literal: {err}"),
                    )
                    .with_span(a0.span),
                );
                return None;
            }
        },
        Some(ConstValue::Uint256(v)) => *v,
        Some(ConstValue::Quantity(q)) if target_asset.is_none() => q.raw(),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E0103,
                    "first argument to `raw(...)` must be a quoted integer/hex string, u64/uint256 integer, or 1-arg `Quantity<Asset>`",
                )
                .with_span(a0.span),
            );
            return None;
        }
    };

    Some(target_asset.map_or_else(
        || TypedValue::constant(ConstValue::Uint256(raw_u256), IrType::Uint256, span),
        |asset| {
            TypedValue::constant(
                ConstValue::Quantity(Quantity::new(asset, raw_u256)),
                IrType::Quantity { asset },
                span,
            )
        },
    ))
}

fn eval_builtin_bps(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("bps", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let Some(ConstValue::Uint256(v)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E0103,
                "`bps(...)` expects an integer literal in `0..=10000`",
            )
            .with_span(a0.span),
        );
        return None;
    };
    let raw_u32 = u32::try_from(*v).ok();
    let Some(bps) = raw_u32.and_then(|n| Bps::new(n).ok()) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("basis points value `{v}` exceeds maximum 10000 (100%)"),
            )
            .with_span(a0.span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Bps(bps),
        IrType::Bps,
        span,
    ))
}

fn check_host_math_stage(
    op_name: &str,
    val: &TypedValue,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if val.stage == Stage::Transaction {
        let mut diag = Diagnostic::new(
            DiagCode::E4002,
            format!("host checked math `{op_name}` cannot operate on Stage::Transaction value"),
        )
        .with_span(span)
        .with_label(DiagnosticLabel {
            span: val.span,
            message: "this operand is only known during onchain transaction execution".to_owned(),
            is_primary: true,
        })
        .with_help("compute static amounts from Stage::Const / Stage::Snapshot inputs or use an onchain contract math helper");
        if let EvalPayload::Symbolic {
            producer_span: Some(ps),
            ..
        } = val.payload
        {
            diag = diag.with_label(DiagnosticLabel {
                span: ps,
                message: "Transaction-stage value produced here".to_owned(),
                is_primary: false,
            });
        }
        diagnostics.push(diag);
        return false;
    }
    true
}

pub(crate) fn join_provenance(
    a: &AvailabilityProvenance,
    b: &AvailabilityProvenance,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AvailabilityProvenance> {
    match a.join(b) {
        Ok(joined) => Some(joined),
        Err(err) => {
            diagnostics.push(Diagnostic::new(DiagCode::E4007, err.to_string()).with_span(span));
            None
        }
    }
}

pub(crate) const fn dep_kind_for_provenance(prov: &AvailabilityProvenance) -> DependencyKind {
    if prov.has_boundaries() {
        DependencyKind::AsyncBridgeArrival
    } else if prov.in_tx_batch.is_some() {
        DependencyKind::RuntimeBinding
    } else if prov.has_snapshots() {
        DependencyKind::SnapshotGuard
    } else {
        DependencyKind::TokenFlow
    }
}

const fn infer_chain_from_type(ty: IrType) -> Option<Chain> {
    match ty {
        IrType::Quantity { asset } | IrType::Debt { asset } => Some(asset.chain),
        IrType::Shares { vault } => Some(vault.chain),
        IrType::BaseValue { denom } => Some(denom.chain),
        IrType::ReceiptNft { chain, .. } => Some(chain),
        _ => None,
    }
}

pub(crate) fn materialize_value_in_graph(
    graph: &mut ActionGraph,
    val: &TypedValue,
    default_chain: Chain,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ValueId> {
    if let Some(vid) = val.value_id() {
        return Some(vid);
    }
    let const_val = val.as_const()?;
    let canonical_bytes = encode_const_canonical(const_val);
    let chain = infer_chain_from_type(val.ty).unwrap_or(default_chain);
    let Ok(nid) = graph.push_node(IrNode {
        id: NodeId(0),
        label: "const".to_owned(),
        chain,
        op: IrOp::ConstLiteral { canonical_bytes },
        inputs: SmallVec::new(),
        outputs: SmallVec::new(),
        stage: Stage::Const,
        availability: Availability::Const,
        provenance: AvailabilityProvenance::const_empty(),
        execution_target: None,
        batch_id: None,
        produced_boundary: None,
        effects: EffectSet::from_bits(EffectSet::PURE),
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        source_span: Some(val.span),
    }) else {
        diagnostics.push(Diagnostic::new(
            DiagCode::E0001,
            "IR arena capacity exceeded",
        ));
        return None;
    };
    graph
        .push_value_with_provenance(
            nid,
            val.ty,
            Stage::Const,
            AvailabilityProvenance::const_empty(),
        )
        .ok()
}

fn emit_checked_math_ssa(
    op_name: &str,
    operands: &[&TypedValue],
    out_ty: IrType,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let mut joined_stage = Stage::Const;
    let mut joined_prov = AvailabilityProvenance::const_empty();
    let mut joined_effects = EffectSet::from_bits(EffectSet::PURE);
    for op_val in operands {
        if !check_host_math_stage(op_name, op_val, span, diagnostics) {
            return None;
        }
        joined_stage = joined_stage.join(op_val.stage);
        joined_prov = join_provenance(&joined_prov, &op_val.provenance, span, diagnostics)?;
        joined_effects = joined_effects.union(op_val.effects);
    }
    let joined_avail = joined_prov.primary_availability();

    let Some(sink) = sink else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E4002,
                format!("symbolic `{op_name}` cannot be evaluated in a Stage-0-only context"),
            )
            .with_span(span),
        );
        return None;
    };

    let mut inputs: SmallVec<[ValueId; 4]> = SmallVec::new();
    let mut edge_deps: SmallVec<[(NodeId, DependencyKind); 4]> = SmallVec::new();
    for op_val in operands {
        let vid = materialize_value_in_graph(sink.graph, op_val, sink.default_chain, diagnostics)?;
        if let Some(v) = sink.graph.get_value(vid) {
            edge_deps.push((v.producer, dep_kind_for_provenance(&v.provenance)));
        }
        inputs.push(vid);
    }

    let node_chain = infer_chain_from_type(out_ty)
        .or_else(|| operands.iter().find_map(|v| infer_chain_from_type(v.ty)))
        .unwrap_or(sink.default_chain);

    let Ok(nid) = sink.graph.push_node(IrNode {
        id: NodeId(0),
        label: format!("math.{op_name}"),
        chain: node_chain,
        op: IrOp::CheckedMath {
            builtin: op_name.to_owned(),
        },
        inputs,
        outputs: SmallVec::new(),
        stage: joined_stage,
        availability: joined_avail,
        provenance: joined_prov.clone(),
        execution_target: None,
        batch_id: joined_prov.in_tx_batch,
        produced_boundary: None,
        effects: joined_effects,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        source_span: Some(span),
    }) else {
        diagnostics.push(Diagnostic::new(
            DiagCode::E0001,
            "IR arena capacity exceeded",
        ));
        return None;
    };

    for (producer, dep_kind) in edge_deps {
        let _ = sink.graph.push_edge(producer, nid, dep_kind);
    }

    let Ok(out_vid) =
        sink.graph
            .push_value_with_provenance(nid, out_ty, joined_stage, joined_prov.clone())
    else {
        diagnostics.push(Diagnostic::new(
            DiagCode::E0001,
            "IR arena capacity exceeded",
        ));
        return None;
    };

    let preserved_abi_type = if op_name == "select"
        && let (Some(then_op), Some(else_op)) = (operands.get(1), operands.get(2))
        && then_op.abi_type == else_op.abi_type
    {
        then_op.abi_type.clone()
    } else {
        None
    };
    if let Some(ref sig) = preserved_abi_type {
        let _ = sink.graph.set_value_abi_type(out_vid, sig.as_str());
    }

    Some(TypedValue {
        payload: EvalPayload::Symbolic {
            value_id: out_vid,
            receipt_standard: None,
            producer_span: Some(span),
        },
        ty: out_ty,
        abi_type: preserved_abi_type,
        stage: joined_stage,
        availability: joined_avail,
        provenance: joined_prov,
        effects: joined_effects,
        span,
    })
}

/// Returns `true` when `val` is a compile-time `asset.<name>` or `position.<name>` descriptor
/// handle rather than a numeric amount.
#[must_use]
pub(crate) const fn is_descriptor_ref(val: &TypedValue) -> bool {
    matches!(
        val.as_const(),
        Some(ConstValue::AssetRef { .. } | ConstValue::PositionRef { .. })
    )
}

/// Returns `true` when `val` is the compile-time `null` literal.
#[must_use]
pub(crate) const fn is_null_const(val: &TypedValue) -> bool {
    matches!(val.as_const(), Some(ConstValue::Null))
}

fn check_symbolic_numeric_pair(
    op_name: &str,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if is_descriptor_ref(lhs) || is_descriptor_ref(rhs) {
        let bad_span = if is_descriptor_ref(lhs) {
            lhs.span
        } else {
            rhs.span
        };
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "descriptor reference (`asset.*` / `position.*`) cannot be used as a numeric operand in `{op_name}`"
                ),
            )
            .with_span(bad_span),
        );
        return false;
    }
    if let (IrType::Quantity { asset: exp }, IrType::Quantity { asset: act }) = (lhs.ty, rhs.ty)
        && exp != act
    {
        diagnostics.push(asset_mismatch_diag(exp, act, lhs.span, rhs.span));
        return false;
    }
    let numeric_ok = matches!(
        lhs.ty,
        IrType::Quantity { .. } | IrType::Uint256 | IrType::Shares { .. } | IrType::Int256
    );
    if lhs.ty != rhs.ty || !numeric_ok {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "incompatible operand types in `{op_name}`: {:?} vs {:?}",
                    lhs.ty, rhs.ty
                ),
            )
            .with_span(span),
        );
        return false;
    }
    true
}

fn eval_const_add_sub(
    op: AddSubOp,
    op_name: &str,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    match (lhs.as_const(), rhs.as_const()) {
        (Some(ConstValue::Quantity(a)), Some(ConstValue::Quantity(b))) => {
            if a.asset() != b.asset() {
                diagnostics.push(asset_mismatch_diag(
                    a.asset(),
                    b.asset(),
                    lhs.span,
                    rhs.span,
                ));
                return None;
            }
            let res = match op {
                AddSubOp::Add => a.checked_add(*b),
                AddSubOp::Sub => a.checked_sub(*b),
            };
            let Ok(q) = res else {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3004, format!("checked `{op_name}` failed"))
                        .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Quantity(q),
                IrType::Quantity { asset: q.asset() },
                span,
            ))
        }
        (Some(ConstValue::Uint256(a)), Some(ConstValue::Uint256(b))) => {
            let res = match op {
                AddSubOp::Add => a.checked_add(*b),
                AddSubOp::Sub => a.checked_sub(*b),
            };
            let Some(v) = res else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("checked `{op_name}` overflowed/underflowed U256"),
                    )
                    .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Uint256(v),
                IrType::Uint256,
                span,
            ))
        }
        (Some(ConstValue::Int256(a)), Some(ConstValue::Int256(b))) => {
            let res = match op {
                AddSubOp::Add => a.checked_add(*b),
                AddSubOp::Sub => a.checked_sub(*b),
            };
            let Some(v) = res else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("checked `{op_name}` overflowed/underflowed I256"),
                    )
                    .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Int256(v),
                IrType::Int256,
                span,
            ))
        }
        _ => {
            if check_symbolic_numeric_pair(op_name, lhs, rhs, span, diagnostics) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("unsupported constant operands in `{op_name}`"),
                    )
                    .with_span(span),
                );
            }
            None
        }
    }
}

fn eval_builtin_add_sub(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
    op: AddSubOp,
) -> Option<TypedValue> {
    let op_name = match op {
        AddSubOp::Add => "add",
        AddSubOp::Sub => "sub",
    };
    if !require_arity(op_name, 2, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let lhs = eval_expr_inner(
        arena,
        *arg_ids.first()?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let rhs = eval_expr_inner(
        arena,
        *arg_ids.get(1)?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    if !check_host_math_stage(op_name, &lhs, span, diagnostics)
        || !check_host_math_stage(op_name, &rhs, span, diagnostics)
    {
        return None;
    }
    if lhs.as_const().is_some() && rhs.as_const().is_some() {
        return eval_const_add_sub(op, op_name, &lhs, &rhs, span, diagnostics);
    }
    if !check_symbolic_numeric_pair(op_name, &lhs, &rhs, span, diagnostics) {
        return None;
    }
    emit_checked_math_ssa(op_name, &[&lhs, &rhs], lhs.ty, span, sink, diagnostics)
}

fn eval_mul_div_const_value(
    a: &TypedValue,
    num: &TypedValue,
    den: &TypedValue,
    rounding: Rounding,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let op_name = match rounding {
        Rounding::Down => "mul_div_down",
        Rounding::Up => "mul_div_up",
    };
    let run_kernel =
        |raw: U256, num_u: U256, den_u: U256, diags: &mut DiagnosticEnvelope| -> Option<U256> {
            match checked_mul_div_u256(
                *raw.as_limbs(),
                *num_u.as_limbs(),
                *den_u.as_limbs(),
                rounding,
            ) {
                Ok(limbs) => Some(U256::from_limbs(limbs)),
                Err(err) => {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            format!("`{op_name}` kernel math failed: {err}"),
                        )
                        .with_span(span),
                    );
                    None
                }
            }
        };

    if matches!(den.as_const(), Some(ConstValue::Uint256(d)) if d.is_zero()) {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, format!("`{op_name}` division by zero"))
                .with_span(den.span),
        );
        return None;
    }

    match (a.as_const(), num.as_const(), den.as_const()) {
        (
            Some(ConstValue::Quantity(q)),
            Some(ConstValue::Uint256(num_u)),
            Some(ConstValue::Uint256(den_u)),
        ) => {
            let raw = run_kernel(q.raw(), *num_u, *den_u, diagnostics)?;
            Some(TypedValue::constant(
                ConstValue::Quantity(Quantity::new(q.asset(), raw)),
                IrType::Quantity { asset: q.asset() },
                span,
            ))
        }
        (
            Some(ConstValue::Uint256(v)),
            Some(ConstValue::Uint256(num_u)),
            Some(ConstValue::Uint256(den_u)),
        ) => {
            let raw = run_kernel(*v, *num_u, *den_u, diagnostics)?;
            Some(TypedValue::constant(
                ConstValue::Uint256(raw),
                IrType::Uint256,
                span,
            ))
        }
        _ if a.as_const().is_none() || num.as_const().is_none() || den.as_const().is_none() => {
            if is_descriptor_ref(a)
                || !matches!(
                    a.ty,
                    IrType::Quantity { .. } | IrType::Uint256 | IrType::Shares { .. }
                )
            {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "`{op_name}` first argument must be a `Quantity<Asset>` or `Uint256`"
                        ),
                    )
                    .with_span(a.span),
                );
                return None;
            }
            emit_checked_math_ssa(op_name, &[a, num, den], a.ty, span, sink, diagnostics)
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`{op_name}` first argument must be a `Quantity<Asset>` or `Uint256`"),
                )
                .with_span(a.span),
            );
            None
        }
    }
}

fn eval_builtin_mul_div(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
    rounding: Rounding,
) -> Option<TypedValue> {
    let op_name = match rounding {
        Rounding::Down => "mul_div_down",
        Rounding::Up => "mul_div_up",
    };
    if !require_arity(op_name, 3, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a = eval_expr_inner(
        arena,
        *arg_ids.first()?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let num = eval_expr_inner(
        arena,
        *arg_ids.get(1)?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let den = eval_expr_inner(
        arena,
        *arg_ids.get(2)?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;

    if !check_host_math_stage(op_name, &a, span, diagnostics)
        || !check_host_math_stage(op_name, &num, span, diagnostics)
        || !check_host_math_stage(op_name, &den, span, diagnostics)
    {
        return None;
    }

    if num.ty != IrType::Uint256 {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`{op_name}` numerator must be a U256 integer"),
            )
            .with_span(num.span),
        );
        return None;
    }
    if den.ty != IrType::Uint256 {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`{op_name}` denominator must be a U256 integer"),
            )
            .with_span(den.span),
        );
        return None;
    }

    eval_mul_div_const_value(&a, &num, &den, rounding, span, sink, diagnostics)
}

fn eval_apply_bps_kernel(
    op_name: &str,
    raw: U256,
    bps_raw: u32,
    rounding: Rounding,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<U256> {
    match apply_bps_u256(*raw.as_limbs(), bps_raw, rounding) {
        Ok(limbs) => Some(U256::from_limbs(limbs)),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, format!("`{op_name}` failed: {err}"))
                    .with_span(span),
            );
            None
        }
    }
}

fn eval_builtin_apply_bps(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
    rounding: Rounding,
) -> Option<TypedValue> {
    let op_name = match rounding {
        Rounding::Down => "apply_bps_down",
        Rounding::Up => "apply_bps_up",
    };
    if !require_arity(op_name, 2, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let amount = eval_expr_inner(
        arena,
        *arg_ids.first()?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let bps_val = eval_expr_inner(
        arena,
        *arg_ids.get(1)?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    if !check_host_math_stage(op_name, &amount, span, diagnostics)
        || !check_host_math_stage(op_name, &bps_val, span, diagnostics)
    {
        return None;
    }

    if bps_val.ty != IrType::Bps {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("second argument to `{op_name}` must be a typed `bps(...)` value"),
            )
            .with_span(bps_val.span),
        );
        return None;
    }

    match (amount.as_const(), bps_val.as_const()) {
        (Some(ConstValue::Quantity(q)), Some(ConstValue::Bps(bps))) => {
            let scaled =
                eval_apply_bps_kernel(op_name, q.raw(), bps.raw(), rounding, span, diagnostics)?;
            Some(TypedValue::constant(
                ConstValue::Quantity(Quantity::new(q.asset(), scaled)),
                IrType::Quantity { asset: q.asset() },
                span,
            ))
        }
        (Some(ConstValue::Uint256(v)), Some(ConstValue::Bps(bps))) => {
            let scaled =
                eval_apply_bps_kernel(op_name, *v, bps.raw(), rounding, span, diagnostics)?;
            Some(TypedValue::constant(
                ConstValue::Uint256(scaled),
                IrType::Uint256,
                span,
            ))
        }
        _ if amount.as_const().is_none() || bps_val.as_const().is_none() => {
            if is_descriptor_ref(&amount)
                || !matches!(
                    amount.ty,
                    IrType::Quantity { .. } | IrType::Uint256 | IrType::Shares { .. }
                )
            {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "first argument to `{op_name}` must be a `Quantity<Asset>` or `Uint256`"
                        ),
                    )
                    .with_span(amount.span),
                );
                return None;
            }
            emit_checked_math_ssa(
                op_name,
                &[&amount, &bps_val],
                amount.ty,
                span,
                sink,
                diagnostics,
            )
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "first argument to `{op_name}` must be a `Quantity<Asset>` or `Uint256`"
                    ),
                )
                .with_span(amount.span),
            );
            None
        }
    }
}

fn eval_builtin_min_max(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
    op: MinMaxOp,
) -> Option<TypedValue> {
    let op_name = match op {
        MinMaxOp::Min => "min",
        MinMaxOp::Max => "max",
    };
    if !require_arity(op_name, 2, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let lhs = eval_expr_inner(
        arena,
        *arg_ids.first()?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    let rhs = eval_expr_inner(
        arena,
        *arg_ids.get(1)?,
        scope,
        sink.as_deref_mut(),
        diagnostics,
    )?;
    if !check_host_math_stage(op_name, &lhs, span, diagnostics)
        || !check_host_math_stage(op_name, &rhs, span, diagnostics)
    {
        return None;
    }
    match (lhs.as_const(), rhs.as_const()) {
        (Some(ConstValue::Quantity(a)), Some(ConstValue::Quantity(b))) => {
            if a.asset() != b.asset() {
                diagnostics.push(asset_mismatch_diag(
                    a.asset(),
                    b.asset(),
                    lhs.span,
                    rhs.span,
                ));
                return None;
            }
            let raw = match op {
                MinMaxOp::Min => a.raw().min(b.raw()),
                MinMaxOp::Max => a.raw().max(b.raw()),
            };
            Some(TypedValue::constant(
                ConstValue::Quantity(Quantity::new(a.asset(), raw)),
                IrType::Quantity { asset: a.asset() },
                span,
            ))
        }
        (Some(ConstValue::Uint256(a)), Some(ConstValue::Uint256(b))) => {
            let v = match op {
                MinMaxOp::Min => (*a).min(*b),
                MinMaxOp::Max => (*a).max(*b),
            };
            Some(TypedValue::constant(
                ConstValue::Uint256(v),
                IrType::Uint256,
                span,
            ))
        }
        (Some(ConstValue::Int256(a)), Some(ConstValue::Int256(b))) => {
            let v = match op {
                MinMaxOp::Min => (*a).min(*b),
                MinMaxOp::Max => (*a).max(*b),
            };
            Some(TypedValue::constant(
                ConstValue::Int256(v),
                IrType::Int256,
                span,
            ))
        }
        _ if lhs.as_const().is_none() || rhs.as_const().is_none() => {
            if !check_symbolic_numeric_pair(op_name, &lhs, &rhs, span, diagnostics) {
                return None;
            }
            emit_checked_math_ssa(op_name, &[&lhs, &rhs], lhs.ty, span, sink, diagnostics)
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`{op_name}` requires two matching `Quantity<Asset>` or `Uint256` operands"
                    ),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn eval_builtin_address(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("address", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let Some(ConstValue::String(s)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`address(...)` expects a quoted EIP-55 string",
            )
            .with_span(a0.span),
        );
        return None;
    };
    let addr = parse_checked_address(s, a0.span, diagnostics)?;
    Some(TypedValue::constant(
        ConstValue::Address(addr),
        IrType::Address,
        span,
    ))
}

fn eval_builtin_bytes(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("bytes", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let Some(ConstValue::String(s)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`bytes(...)` expects a `0x`-prefixed hex string",
            )
            .with_span(a0.span),
        );
        return None;
    };
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    let Ok(raw) = hex::decode(stripped) else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, format!("invalid hex in `bytes(\"{s}\")`"))
                .with_span(a0.span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Bytes(Bytes::from(raw)),
        IrType::Bytes,
        span,
    ))
}

fn eval_builtin_bytes32(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("bytes32", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let Some(ConstValue::String(s)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`bytes32(...)` expects a 32-byte `0x`-prefixed hex string",
            )
            .with_span(a0.span),
        );
        return None;
    };
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    let mut buf = [0u8; 32];
    if hex::decode_to_slice(stripped, &mut buf).is_err() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("invalid 32-byte hex in `bytes32(\"{s}\")`"),
            )
            .with_span(a0.span),
        );
        return None;
    }
    Some(TypedValue::constant(
        ConstValue::Bytes32(B256::from(buf)),
        IrType::Bytes32,
        span,
    ))
}

fn eval_builtin_tick(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("tick", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let tick_i64 = match a0.as_const() {
        Some(ConstValue::Uint256(u)) => i64::try_from(*u).ok(),
        Some(ConstValue::Int256(i)) => i64::try_from(*i).ok(),
        _ => None,
    };
    let Some(t) = tick_i64 else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`tick(...)` expects a signed integer in [-887272, 887272]",
            )
            .with_span(a0.span),
        );
        return None;
    };
    if !(MIN_CLMM_TICK..=MAX_CLMM_TICK).contains(&t) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("CLMM tick `{t}` out of bounds [{MIN_CLMM_TICK}, {MAX_CLMM_TICK}]"),
            )
            .with_span(a0.span),
        );
        return None;
    }
    let tick_i32 = i32::try_from(t).ok()?;
    Some(TypedValue::constant(
        ConstValue::Tick(tick_i32),
        IrType::Tick,
        span,
    ))
}

/// Basis-point denominator (`100% = 10_000 bps`).
const COMPOUND_BPS_SCALE: u64 = 10_000;

/// Fixed-point WAD unit (`1e18`).
const COMPOUND_WAD: u128 = 1_000_000_000_000_000_000;

/// Scaling factor converting basis points (`10_000 = 1.0`) to WAD (`1e18 = 1.0`).
const COMPOUND_BPS_TO_WAD: u128 = 100_000_000_000_000;

/// Maximum discrete compounding frequency per year (hourly: `365 * 24 = 8_760`).
pub const MAX_COMPOUNDS_PER_YEAR: u64 = 8_760;

/// Seconds in a 365-day year (`31_536_000`).
const SECS_PER_YEAR: u64 = 31_536_000;

/// Hours in a 365-day year (`8_760`).
const HOURS_PER_YEAR: u64 = 8_760;

/// Concrete checked-math error for pure `U256` auto-compounding builtins (`#448`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CompoundMathError {
    /// Swap fee exceeds `10_000` bps (`100%`).
    #[error("swap_fee_bps ({0}) exceeds maximum 10000 (100%)")]
    SwapFeeExceedsBpsCap(U256),
    /// Fixed-point WAD exponentiation or checked multiplication overflowed `U256`.
    #[error("compounding fixed-point arithmetic overflowed U256")]
    Overflow,
}

/// Exact deterministic output of [`optimal_compound_cadence`] (zero floats).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptimalCompoundResult {
    /// Optimal discrete compounding frequency per year (`0..=8_760`).
    pub optimal_compounds_per_year: U256,
    /// Optimal harvest interval in seconds (`31_536_000 / n*`, or `0` when `n* == 0`).
    pub optimal_interval_secs: U256,
    /// Optimal harvest interval in whole hours (`8_760 / n*`, or `0` when `n* == 0`).
    pub optimal_interval_hours: U256,
    /// Minimum accrued reward threshold (raw principal units) before harvesting
    /// (`ceil(principal * net_apr_bps / (10_000 * n*))`, or `0` when `n* == 0`).
    pub min_harvest_reward: U256,
    /// Input gross APR in integer bps.
    pub gross_apr_bps: U256,
    /// Net APR after proportional swap fee in integer bps.
    pub net_apr_bps: U256,
    /// Achieved net APY at `optimal_compounds_per_year` after swap & gas friction in integer bps.
    pub optimal_net_apy_bps: U256,
    /// Uncompounded baseline net APR (`compounds_per_year == 0`) in integer bps.
    pub uncompounded_net_apr_bps: U256,
    /// Net APY uplift over uncompounded baseline (`optimal_net_apy_bps - uncompounded_net_apr_bps`).
    pub compounding_uplift_bps: U256,
    /// Annualized harvest gas drag at `optimal_compounds_per_year` in integer bps.
    pub annual_gas_drag_bps: U256,
    /// `true` iff `n* >= 1 && optimal_net_apy_bps > uncompounded_net_apr_bps`.
    pub should_compound: bool,
}

/// Fixed-point WAD unit (`1e18`) as `u64`.
const COMPOUND_WAD_U64: u64 = 1_000_000_000_000_000_000;

/// Scaling factor converting basis points (`10_000 = 1.0`) to WAD (`1e18 = 1.0`) as `u64`.
const COMPOUND_BPS_TO_WAD_U64: u64 = 100_000_000_000_000;

/// Zero-instruction `(lo, hi)` limb split for `u128` (zero `as` casts).
#[expect(
    clippy::inline_always,
    reason = "zero-instruction 128-bit register pair extraction"
)]
#[inline(always)]
fn split_u128(v: u128) -> (u64, u64) {
    let lo = u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(v >> 64).unwrap_or(0);
    (lo, hi)
}

/// Reassembles `(lo, hi)` limbs into a `u128`.
#[expect(
    clippy::inline_always,
    reason = "zero-instruction 128-bit register pair assembly"
)]
#[inline(always)]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    (u128::from(hi) << 64) | u128::from(lo)
}

/// Converts a `U256` to `u128` iff its high two 64-bit limbs are zero.
#[inline]
fn u256_as_u128(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l2 | l3) != 0 {
        return None;
    }
    Some(u128_from_limbs(l0, l1))
}

/// Converts a `U256` to `u64` iff its top three 64-bit limbs are zero.
#[inline]
const fn u256_as_u64(v: U256) -> Option<u64> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l1 | l2 | l3) != 0 {
        return None;
    }
    Some(l0)
}

/// Exact widening `u128 * u128 -> (hi: u128, lo: u128)`.
#[inline]
fn wide_mul_u128(a: u128, b: u128) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let (b0, b1) = split_u128(b);
    let p00 = u128::from(a0) * u128::from(b0);
    let p01 = u128::from(a0) * u128::from(b1);
    let p10 = u128::from(a1) * u128::from(b0);
    let p11 = u128::from(a1) * u128::from(b1);
    let (p00_lo, p00_hi) = split_u128(p00);
    let (p01_lo, p01_hi) = split_u128(p01);
    let (p10_lo, p10_hi) = split_u128(p10);
    let mid = u128::from(p00_hi) + u128::from(p01_lo) + u128::from(p10_lo);
    let (mid_lo, mid_hi) = split_u128(mid);
    let lo = u128_from_limbs(p00_lo, mid_lo);
    let hi = p11 + u128::from(p01_hi) + u128::from(p10_hi) + u128::from(mid_hi);
    (hi, lo)
}

/// Exact widening `u128 * u64 -> (hi: u64, lo: u128)`.
#[inline]
fn wide_mul_u128_u64(a: u128, b: u64) -> (u64, u128) {
    let (a0, a1) = split_u128(a);
    let b128 = u128::from(b);
    let p0 = u128::from(a0) * b128;
    let p1 = u128::from(a1) * b128;
    let (p0_lo, p0_hi) = split_u128(p0);
    let mid = p1 + u128::from(p0_hi);
    let (mid_lo, mid_hi) = split_u128(mid);
    (mid_hi, u128_from_limbs(p0_lo, mid_lo))
}

/// Moller & Granlund (2011) Algorithm 3 lookup table for division-free `reciprocal_2by1`.
const RECIP_2BY1_TABLE: [u16; 256] = [
    2045, 2037, 2029, 2021, 2013, 2005, 1998, 1990, 1983, 1975, 1968, 1960, 1953, 1946, 1938, 1931,
    1924, 1917, 1910, 1903, 1896, 1889, 1883, 1876, 1869, 1863, 1856, 1849, 1843, 1836, 1830, 1824,
    1817, 1811, 1805, 1799, 1792, 1786, 1780, 1774, 1768, 1762, 1756, 1750, 1745, 1739, 1733, 1727,
    1722, 1716, 1710, 1705, 1699, 1694, 1688, 1683, 1677, 1672, 1667, 1661, 1656, 1651, 1646, 1641,
    1636, 1630, 1625, 1620, 1615, 1610, 1605, 1600, 1596, 1591, 1586, 1581, 1576, 1572, 1567, 1562,
    1558, 1553, 1548, 1544, 1539, 1535, 1530, 1526, 1521, 1517, 1513, 1508, 1504, 1500, 1495, 1491,
    1487, 1483, 1478, 1474, 1470, 1466, 1462, 1458, 1454, 1450, 1446, 1442, 1438, 1434, 1430, 1426,
    1422, 1418, 1414, 1411, 1407, 1403, 1399, 1396, 1392, 1388, 1384, 1381, 1377, 1374, 1370, 1366,
    1363, 1359, 1356, 1352, 1349, 1345, 1342, 1338, 1335, 1332, 1328, 1325, 1322, 1318, 1315, 1312,
    1308, 1305, 1302, 1299, 1295, 1292, 1289, 1286, 1283, 1280, 1276, 1273, 1270, 1267, 1264, 1261,
    1258, 1255, 1252, 1249, 1246, 1243, 1240, 1237, 1234, 1231, 1228, 1226, 1223, 1220, 1217, 1214,
    1211, 1209, 1206, 1203, 1200, 1197, 1195, 1192, 1189, 1187, 1184, 1181, 1179, 1176, 1173, 1171,
    1168, 1165, 1163, 1160, 1158, 1155, 1153, 1150, 1148, 1145, 1143, 1140, 1138, 1135, 1133, 1130,
    1128, 1125, 1123, 1121, 1118, 1116, 1113, 1111, 1109, 1106, 1104, 1102, 1099, 1097, 1095, 1092,
    1090, 1088, 1086, 1083, 1081, 1079, 1077, 1074, 1072, 1070, 1068, 1066, 1064, 1061, 1059, 1057,
    1055, 1053, 1051, 1049, 1047, 1044, 1042, 1040, 1038, 1036, 1034, 1032, 1030, 1028, 1026, 1024,
];

/// Moller & Granlund (2011) Algorithm 3: exact `floor((2^128 - 1) / d) - 2^64` for `d >= 2^63`.
#[inline]
fn reciprocal_2by1(d: u64) -> u64 {
    let d0 = d & 1;
    let idx = usize::from((d >> 55).to_le_bytes()[0]);
    let d40 = (d >> 24).wrapping_add(1);
    let d63 = (d >> 1).wrapping_add(d0);
    let v0 = u64::from(RECIP_2BY1_TABLE.get(idx).copied().unwrap_or(1024));
    let v1 = (v0 << 11)
        .wrapping_sub((v0.wrapping_mul(v0).wrapping_mul(d40)) >> 40)
        .wrapping_sub(1);
    let e1 = (1u64 << 60).wrapping_sub(v1.wrapping_mul(d40));
    let (v2_corr, _) = split_u128(u128::from(v1).wrapping_mul(u128::from(e1)) >> 47);
    let v2 = (v1 << 13).wrapping_add(v2_corr);
    let e = 0u64
        .wrapping_sub(v2.wrapping_mul(d63))
        .wrapping_add((v2 >> 1).wrapping_mul(d0));
    let (_, hi_e) = split_u128(u128::from(v2).wrapping_mul(u128::from(e)));
    let v3 = (v2 << 31).wrapping_add(hi_e >> 1);
    let (_, hi_d) = split_u128((u128::from(v3) + 1).wrapping_mul(u128::from(d)));
    v3.wrapping_sub(hi_d.wrapping_add(d))
}

/// Moller & Granlund (2011) Algorithm 4: exact `(u1 * 2^64 + u0) / d` for `u1 < d`, `d >= 2^63`.
#[expect(
    clippy::inline_always,
    reason = "2-by-1 normalized division primitive inlined into hot WAD and sweep loops"
)]
#[inline(always)]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let q = u128::from(v)
        .wrapping_mul(u128::from(u1))
        .wrapping_add(u128_from_limbs(u0, u1));
    let (q0, q1_raw) = split_u128(q);
    let mut q1 = q1_raw.wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d);
    }
    if r >= d {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d);
    }
    (q1, r)
}

/// Moller & Granlund (2011) Algorithm 6: exact `floor((2^192 - 1) / (d1*2^64 + d0)) - 2^64`
/// for `d1 >= 2^63`.
#[inline]
fn reciprocal_3by2(d1: u64, d0: u64) -> u64 {
    let mut v = reciprocal_2by1(d1);
    let mut p = d1.wrapping_mul(v);
    p = p.wrapping_add(d0);
    if p < d0 {
        v = v.wrapping_sub(1);
        if p >= d1 {
            v = v.wrapping_sub(1);
            p = p.wrapping_sub(d1);
        }
        p = p.wrapping_sub(d1);
    }
    let (t0, t1) = split_u128(u128::from(v).wrapping_mul(u128::from(d0)));
    p = p.wrapping_add(t1);
    if p < t1 {
        v = v.wrapping_sub(1);
        if p > d1 || (p == d1 && t0 >= d0) {
            v = v.wrapping_sub(1);
        }
    }
    v
}

/// Moller & Granlund (2011) Algorithm 5: exact `(u2*2^128 + u1*2^64 + u0) / (d1*2^64 + d0)`
/// for `(u2, u1) < (d1, d0)` and `d1 >= 2^63`.
#[inline]
fn udiv_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, recip: u64) -> (u64, u128) {
    let div = u128_from_limbs(d0, d1);
    if u2 == d1 {
        let u_lo = u128_from_limbs(u0, u1);
        let sub = u128::from(d0) << 64;
        let (s_lo, s_carry) = u_lo.overflowing_add(div);
        let (r0, borrow) = s_lo.overflowing_sub(sub);
        if s_carry == borrow {
            return (u64::MAX, r0);
        }
        return (u64::MAX - 1, r0.wrapping_add(div));
    }
    let est = u128::from(recip)
        .wrapping_mul(u128::from(u2))
        .wrapping_add(u128_from_limbs(u1, u2));
    let (q0, q1_raw) = split_u128(est);
    let r1_init = u1.wrapping_sub(q1_raw.wrapping_mul(d1));
    let prod_lo = u128::from(d0).wrapping_mul(u128::from(q1_raw));
    let mut rem = u128_from_limbs(u0, r1_init)
        .wrapping_sub(prod_lo)
        .wrapping_sub(div);
    let mut q1 = q1_raw.wrapping_add(1);
    let (_, r1_new) = split_u128(rem);
    if r1_new >= q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(div);
    }
    if rem >= div {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(div);
    }
    (q1, rem)
}

/// Precomputed invariant 64-bit divisor reciprocal (zero hardware `div` per quotient limb).
#[derive(Clone, Copy, Debug)]
struct Recip64 {
    d: u64,
    dn: u64,
    v: u64,
    shift: u32,
}

impl Recip64 {
    #[inline]
    fn new(d: u64) -> Self {
        let shift = d.leading_zeros();
        let dn = d << shift;
        let v = reciprocal_2by1(dn);
        Self { d, dn, v, shift }
    }

    #[inline]
    fn div_rem_u192_to_u128(self, hi_u64: u64, lo: u128) -> (u128, u64) {
        let s = self.shift;
        let (l0, l1) = split_u128(lo);
        let (u2, u1, u0) = if s == 0 {
            (hi_u64, l1, l0)
        } else {
            let rs = 64 - s;
            ((hi_u64 << s) | (l1 >> rs), (l1 << s) | (l0 >> rs), l0 << s)
        };
        let (q1, r1) = udiv_2by1_norm(u2, u1, self.dn, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.dn, self.v);
        (u128_from_limbs(q0, q1), r0 >> s)
    }

    #[inline]
    fn div_rem_u256(self, n: U256) -> (U256, u64) {
        let [a0, a1, a2, a3] = *n.as_limbs();
        let s = self.shift;
        let (u4, u3, u2, u1, u0) = if s == 0 {
            (0u64, a3, a2, a1, a0)
        } else {
            let rs = 64 - s;
            (
                a3 >> rs,
                (a3 << s) | (a2 >> rs),
                (a2 << s) | (a1 >> rs),
                (a1 << s) | (a0 >> rs),
                a0 << s,
            )
        };
        let (q3, r3) = udiv_2by1_norm(u4, u3, self.dn, self.v);
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.dn, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.dn, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.dn, self.v);
        (U256::from_limbs([q0, q1, q2, q3]), r0 >> s)
    }
}

/// Precomputed invariant 128-bit divisor reciprocal (`d > u64::MAX`, zero hardware `div`).
#[derive(Clone, Copy, Debug)]
struct Recip128 {
    d: u128,
    dn_hi: u64,
    dn_lo: u64,
    v: u64,
    shift: u32,
}

impl Recip128 {
    /// Constructs a reciprocal for any `d > u64::MAX` (`shift < 64`).
    #[inline]
    fn new(d: u128) -> Self {
        let shift = d.leading_zeros();
        let dn = d << shift;
        let (dn_lo, dn_hi) = split_u128(dn);
        let v = reciprocal_3by2(dn_hi, dn_lo);
        Self {
            d,
            dn_hi,
            dn_lo,
            v,
            shift,
        }
    }

    /// Exact `(hi * 2^128 + lo) / d` when `hi < d` and `d > u64::MAX`.
    #[inline]
    fn div_rem_u256_to_u128(self, hi: u128, lo: u128) -> Option<(u128, u128)> {
        if hi >= self.d {
            return None;
        }
        let s = self.shift;
        let (hi_n, lo_n) = if s == 0 {
            (hi, lo)
        } else {
            ((hi << s) | (lo >> (128 - s)), lo << s)
        };
        let (h0, h1) = split_u128(hi_n);
        let (l0, l1) = split_u128(lo_n);
        let (q1, rem1) = udiv_3by2_norm(h1, h0, l1, self.dn_hi, self.dn_lo, self.v);
        let (r1_lo, r1_hi) = split_u128(rem1);
        let (q0, rem0) = udiv_3by2_norm(r1_hi, r1_lo, l0, self.dn_hi, self.dn_lo, self.v);
        Some((u128_from_limbs(q0, q1), rem0 >> s))
    }

    #[inline]
    fn div_rem_u256(self, n: U256) -> (U256, u128) {
        let [a0, a1, a2, a3] = *n.as_limbs();
        let hi = u128_from_limbs(a2, a3);
        let lo = u128_from_limbs(a0, a1);
        if let Some((q, rem)) = self.div_rem_u256_to_u128(hi, lo) {
            return (U256::from(q), rem);
        }
        let s = self.shift;
        let (u4, u3, u2, u1, u0) = if s == 0 {
            (0u64, a3, a2, a1, a0)
        } else {
            let rs = 64 - s;
            (
                a3 >> rs,
                (a3 << s) | (a2 >> rs),
                (a2 << s) | (a1 >> rs),
                (a1 << s) | (a0 >> rs),
                a0 << s,
            )
        };
        let (q2, r2) = udiv_3by2_norm(0, u4, u3, self.dn_hi, self.dn_lo, self.v);
        let (r2_lo, r2_hi) = split_u128(r2);
        let (q1, r1) = udiv_3by2_norm(r2_hi, r2_lo, u2, self.dn_hi, self.dn_lo, self.v);
        let (r1_lo, r1_hi) = split_u128(r1);
        let (q0_hi, r0_hi) = udiv_3by2_norm(r1_hi, r1_lo, u1, self.dn_hi, self.dn_lo, self.v);
        let (r0_lo, r0_hi_limb) = split_u128(r0_hi);
        let (q0, rem) = udiv_3by2_norm(r0_hi_limb, r0_lo, u0, self.dn_hi, self.dn_lo, self.v);
        (U256::from_limbs([q0, q0_hi, q1, q2]), rem >> s)
    }
}

/// Unified invariant 64/128-bit divisor reciprocal.
#[derive(Clone, Copy, Debug)]
enum FastRecip {
    U64(Recip64),
    U128(Recip128),
}

impl FastRecip {
    #[inline]
    fn new(d: u128) -> Self {
        u64::try_from(d).map_or_else(
            |_| Self::U128(Recip128::new(d)),
            |d64| Self::U64(Recip64::new(d64)),
        )
    }

    #[inline]
    fn div_rem_u256_pair(self, hi: u128, lo: u128) -> (U256, u128) {
        match self {
            Self::U64(r) => {
                if hi < u128::from(r.d) {
                    let (hi_u64, _) = split_u128(hi);
                    let (q, rem) = r.div_rem_u192_to_u128(hi_u64, lo);
                    return (U256::from(q), u128::from(rem));
                }
                let (l0, l1) = split_u128(lo);
                let (h0, h1) = split_u128(hi);
                let (q, rem) = r.div_rem_u256(U256::from_limbs([l0, l1, h0, h1]));
                (q, u128::from(rem))
            }
            Self::U128(r) => {
                if let Some((q, rem)) = r.div_rem_u256_to_u128(hi, lo) {
                    return (U256::from(q), rem);
                }
                let (l0, l1) = split_u128(lo);
                let (h0, h1) = split_u128(hi);
                r.div_rem_u256(U256::from_limbs([l0, l1, h0, h1]))
            }
        }
    }

    #[inline]
    fn mul_div_u128_down(self, a: u128, b: u128) -> Option<u128> {
        let (hi, lo) = wide_mul_u128(a, b);
        match self {
            Self::U64(r) => {
                if hi >= u128::from(r.d) {
                    return None;
                }
                let (hi_u64, _) = split_u128(hi);
                let (q, _) = r.div_rem_u192_to_u128(hi_u64, lo);
                Some(q)
            }
            Self::U128(r) => r.div_rem_u256_to_u128(hi, lo).map(|(q, _)| q),
        }
    }
}

/// Compile-time normalized reciprocal for `COMPOUND_WAD = 10^18`.
const RECIP_WAD: Recip64 = Recip64 {
    d: COMPOUND_WAD_U64,
    dn: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
    shift: 4,
};

/// Compile-time normalized reciprocal for `COMPOUND_BPS_TO_WAD = 10^14`.
const RECIP_BPS_TO_WAD: Recip64 = Recip64 {
    d: COMPOUND_BPS_TO_WAD_U64,
    dn: 0xb5e6_20f4_8000_0000,
    v: 0x6849_b86a_12b9_b01e,
    shift: 17,
};

/// Exact `floor(a * b / 10^18)` returning `Some(q)` iff the quotient fits in `u64`.
#[expect(
    clippy::inline_always,
    reason = "hot branchless WAD multiply primitive inlined into ILP wad_pow loops"
)]
#[inline(always)]
fn mul_wad_down_u64(a: u64, b: u64) -> Option<u64> {
    let prod = u128::from(a) * u128::from(b);
    let (p0, p1) = split_u128(prod);
    if p1 >= COMPOUND_WAD_U64 {
        return None;
    }
    let u1 = (p1 << RECIP_WAD.shift) | (p0 >> (64 - RECIP_WAD.shift));
    let u0 = p0 << RECIP_WAD.shift;
    let (q, _) = udiv_2by1_norm(u1, u0, RECIP_WAD.dn, RECIP_WAD.v);
    Some(q)
}

/// Exact `floor(a * b / 10^18)` returning `Some(q)` iff the quotient fits in `u128`.
#[inline]
fn mul_wad_down_u128(a: u128, b: u128) -> Option<u128> {
    let (hi, lo) = wide_mul_u128(a, b);
    if hi >= COMPOUND_WAD {
        return None;
    }
    let (hi_u64, _) = split_u128(hi);
    let (q, _) = RECIP_WAD.div_rem_u192_to_u128(hi_u64, lo);
    Some(q)
}

/// Exact `floor(v / 10^14)` without hardware `div`.
#[inline]
fn div_u256_by_bps_to_wad(v: U256) -> U256 {
    if let Some(v128) = u256_as_u128(v) {
        return U256::from(v128 / COMPOUND_BPS_TO_WAD);
    }
    RECIP_BPS_TO_WAD.div_rem_u256(v).0
}

/// Exact `U256` floor square root $\lfloor \sqrt{n} \rfloor$ via deterministic 64-bit seeded
/// Newton-Raphson (zero floats, zero overflow even at `U256::MAX`).
#[must_use]
pub fn u256_isqrt(n: U256) -> U256 {
    let [l0, l1, l2, l3] = *n.as_limbs();
    if (l2 | l3) == 0 {
        return U256::from(u128_from_limbs(l0, l1).isqrt());
    }
    let n_lo = u128_from_limbs(l0, l1);
    let n_hi = u128_from_limbs(l2, l3);
    // `(2^128 - 1)^2 = (2^128 - 2) * 2^128 + 1`: any `n` at or above this threshold has floor root `u128::MAX`.
    if n_hi == u128::MAX || (n_hi == u128::MAX - 1 && n_lo >= 1) {
        return U256::from(u128::MAX);
    }
    let bits = 256u32.saturating_sub(n_hi.leading_zeros());
    let k = (bits.saturating_sub(1)) >> 1;
    let s = k.saturating_sub(63);
    let shift = s << 1;
    let top = if shift == 128 {
        n_hi
    } else {
        (n_hi << (128u32.saturating_sub(shift))) | (n_lo >> shift)
    };
    let r_hi = top.isqrt();
    let mut x = if s == 64 {
        let r_plus = r_hi.saturating_add(1);
        if r_plus >= (1u128 << 64) {
            u128::MAX
        } else {
            r_plus << 64
        }
    } else {
        (r_hi + 1) << s
    };
    // Proven invariant for `n < u128::MAX^2`: `x > floor(sqrt(n))` and `n_hi < x`, so one Newton
    // step converges to within `{r, r + 1}` (at most one decrement).
    if let Some((q, _)) = Recip128::new(x).div_rem_u256_to_u128(n_hi, n_lo) {
        x = (x >> 1).saturating_add(q >> 1).saturating_add((x & q) & 1);
    }
    loop {
        let (sq_hi, sq_lo) = wide_mul_u128(x, x);
        if sq_hi < n_hi || (sq_hi == n_hi && sq_lo <= n_lo) {
            return U256::from(x);
        }
        x = x.saturating_sub(1);
    }
}

fn mul_div_u256(
    a: U256,
    b: U256,
    den: U256,
    rounding: Rounding,
) -> Result<U256, CompoundMathError> {
    checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *den.as_limbs(), rounding)
        .map(U256::from_limbs)
        .map_err(|_| CompoundMathError::Overflow)
}

#[cold]
#[inline(never)]
fn wad_pow_u256_cold(
    mut acc: U256,
    mut base_wad: U256,
    mut exp: u64,
) -> Result<U256, CompoundMathError> {
    let wad = U256::from(COMPOUND_WAD);
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul_div_u256(acc, base_wad, wad, Rounding::Down)?;
        }
        exp >>= 1;
        if exp > 0 {
            base_wad = mul_div_u256(base_wad, base_wad, wad, Rounding::Down)?;
        }
    }
    Ok(acc)
}

#[inline]
fn wad_pow_u128_from(
    mut acc: u128,
    mut base_wad: u128,
    mut exp: u64,
) -> Result<U256, CompoundMathError> {
    while exp > 0 {
        if (exp & 1) == 1 {
            let Some(next_acc) = mul_wad_down_u128(acc, base_wad) else {
                return wad_pow_u256_cold(U256::from(acc), U256::from(base_wad), exp);
            };
            acc = next_acc;
        }
        exp >>= 1;
        if exp > 0 {
            let Some(next_base) = mul_wad_down_u128(base_wad, base_wad) else {
                let wad = U256::from(COMPOUND_WAD);
                let base_sq = mul_div_u256(
                    U256::from(base_wad),
                    U256::from(base_wad),
                    wad,
                    Rounding::Down,
                )?;
                return wad_pow_u256_cold(U256::from(acc), base_sq, exp);
            };
            base_wad = next_base;
        }
    }
    Ok(U256::from(acc))
}

#[inline]
fn wad_pow_u64(mut base_wad: u64, mut exp: u64) -> Result<U256, CompoundMathError> {
    let mut acc = COMPOUND_WAD_U64;
    while exp > 0 {
        // Branchless odd-bit factor (`cmov`) eliminates ~50/50 branch mispredictions across
        // varying `n` while keeping `acc * WAD_U64` strictly within `u64` quotient bounds.
        let factor = if (exp & 1) != 0 {
            base_wad
        } else {
            COMPOUND_WAD_U64
        };
        let Some(next_acc) = mul_wad_down_u64(acc, factor) else {
            return wad_pow_u128_from(u128::from(acc), u128::from(base_wad), exp);
        };
        acc = next_acc;
        exp >>= 1;
        if exp > 0 {
            let Some(next_base) = mul_wad_down_u64(base_wad, base_wad) else {
                let acc128 = u128::from(acc);
                let b128 = u128::from(base_wad);
                let Some(base_sq) = mul_wad_down_u128(b128, b128) else {
                    let wad = U256::from(COMPOUND_WAD);
                    let base_sq_u256 =
                        mul_div_u256(U256::from(b128), U256::from(b128), wad, Rounding::Down)?;
                    return wad_pow_u256_cold(U256::from(acc128), base_sq_u256, exp);
                };
                return wad_pow_u128_from(acc128, base_sq, exp);
            };
            base_wad = next_base;
        }
    }
    Ok(U256::from(acc))
}

/// 2-lane ILP branchless `wad_pow_u64` returning `Some([q0, q1])` when both lanes stay in `u64`.
/// Interleaves two independent squaring/multiply chains to hide multiplier latency.
#[inline]
fn wad_pow_u64_2x(bases: [u64; 2], exps: [u64; 2]) -> Option<[u64; 2]> {
    let [mut b0, mut b1] = bases;
    let [mut e0, mut e1] = exps;
    let mut a0 = COMPOUND_WAD_U64;
    let mut a1 = COMPOUND_WAD_U64;
    while (e0 | e1) != 0 {
        let f0 = if (e0 & 1) != 0 { b0 } else { COMPOUND_WAD_U64 };
        let f1 = if (e1 & 1) != 0 { b1 } else { COMPOUND_WAD_U64 };
        a0 = mul_wad_down_u64(a0, f0)?;
        a1 = mul_wad_down_u64(a1, f1)?;
        e0 >>= 1;
        e1 >>= 1;
        if (e0 | e1) != 0 {
            let s0 = if e0 != 0 { b0 } else { COMPOUND_WAD_U64 };
            let s1 = if e1 != 0 { b1 } else { COMPOUND_WAD_U64 };
            b0 = mul_wad_down_u64(b0, s0)?;
            b1 = mul_wad_down_u64(b1, s1)?;
        }
    }
    Some([a0, a1])
}

/// 4-lane ILP branchless `wad_pow_u64` returning `Some([q0, q1, q2, q3])` when all 4 lanes stay
/// in `u64`, saturating x86-64 multiplier throughput across consecutive candidate evaluations.
#[inline]
fn wad_pow_u64_4x(bases: [u64; 4], exps: [u64; 4]) -> Option<[u64; 4]> {
    let [mut b0, mut b1, mut b2, mut b3] = bases;
    let [mut e0, mut e1, mut e2, mut e3] = exps;
    let mut a0 = COMPOUND_WAD_U64;
    let mut a1 = COMPOUND_WAD_U64;
    let mut a2 = COMPOUND_WAD_U64;
    let mut a3 = COMPOUND_WAD_U64;
    while (e0 | e1 | e2 | e3) != 0 {
        let f0 = if (e0 & 1) != 0 { b0 } else { COMPOUND_WAD_U64 };
        let f1 = if (e1 & 1) != 0 { b1 } else { COMPOUND_WAD_U64 };
        let f2 = if (e2 & 1) != 0 { b2 } else { COMPOUND_WAD_U64 };
        let f3 = if (e3 & 1) != 0 { b3 } else { COMPOUND_WAD_U64 };
        a0 = mul_wad_down_u64(a0, f0)?;
        a1 = mul_wad_down_u64(a1, f1)?;
        a2 = mul_wad_down_u64(a2, f2)?;
        a3 = mul_wad_down_u64(a3, f3)?;
        e0 >>= 1;
        e1 >>= 1;
        e2 >>= 1;
        e3 >>= 1;
        if (e0 | e1 | e2 | e3) != 0 {
            let s0 = if e0 != 0 { b0 } else { COMPOUND_WAD_U64 };
            let s1 = if e1 != 0 { b1 } else { COMPOUND_WAD_U64 };
            let s2 = if e2 != 0 { b2 } else { COMPOUND_WAD_U64 };
            let s3 = if e3 != 0 { b3 } else { COMPOUND_WAD_U64 };
            b0 = mul_wad_down_u64(b0, s0)?;
            b1 = mul_wad_down_u64(b1, s1)?;
            b2 = mul_wad_down_u64(b2, s2)?;
            b3 = mul_wad_down_u64(b3, s3)?;
        }
    }
    Some([a0, a1, a2, a3])
}

fn wad_pow(base_wad: U256, exp: u64) -> Result<U256, CompoundMathError> {
    if let Some(b64) = u256_as_u64(base_wad) {
        return wad_pow_u64(b64, exp);
    }
    if let Some(b128) = u256_as_u128(base_wad) {
        return wad_pow_u128_from(COMPOUND_WAD, b128, exp);
    }
    wad_pow_u256_cold(U256::from(COMPOUND_WAD), base_wad, exp)
}

fn compute_net_apr_bps(gross_apr_bps: U256, swap_fee_bps: U256) -> Result<U256, CompoundMathError> {
    let bps_cap = U256::from(COMPOUND_BPS_SCALE);
    if swap_fee_bps > bps_cap {
        return Err(CompoundMathError::SwapFeeExceedsBpsCap(swap_fee_bps));
    }
    let keep_bps = COMPOUND_BPS_SCALE.saturating_sub(u256_as_u64(swap_fee_bps).unwrap_or(0));
    if let Some(gross128) = u256_as_u128(gross_apr_bps) {
        let keep128 = u128::from(keep_bps);
        let scale128 = u128::from(COMPOUND_BPS_SCALE);
        let net128 = gross128.checked_mul(keep128).map_or_else(
            || {
                let q = gross128 / scale128;
                let r = gross128 % scale128;
                q * keep128 + (r * keep128) / scale128
            },
            |prod| prod / scale128,
        );
        return Ok(U256::from(net128));
    }
    mul_div_u256(gross_apr_bps, U256::from(keep_bps), bps_cap, Rounding::Down)
}

/// Exact signed 512-bit WAD value used for plateau-free unimodal search (`eval.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SignedWad {
    non_negative: bool,
    magnitude: U512,
}

impl SignedWad {
    fn from_diff(lhs: U512, rhs: U512) -> Self {
        if lhs >= rhs {
            Self {
                non_negative: true,
                magnitude: lhs.saturating_sub(rhs),
            }
        } else {
            Self {
                non_negative: false,
                magnitude: rhs.saturating_sub(lhs),
            }
        }
    }

    #[inline]
    fn from_diff_u256(lhs: U256, rhs: U256) -> Self {
        if lhs >= rhs {
            Self {
                non_negative: true,
                magnitude: U512::from(lhs.saturating_sub(rhs)),
            }
        } else {
            Self {
                non_negative: false,
                magnitude: U512::from(rhs.saturating_sub(lhs)),
            }
        }
    }
}

impl Ord for SignedWad {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        match (self.non_negative, other.non_negative) {
            (true, true) => self.magnitude.cmp(&other.magnitude),
            (false, false) => other.magnitude.cmp(&self.magnitude),
            (true, false) => core::cmp::Ordering::Greater,
            (false, true) => core::cmp::Ordering::Less,
        }
    }
}

impl PartialOrd for SignedWad {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn gross_yield_wad_only(net_apr_bps: U256, n: u64) -> Result<U256, CompoundMathError> {
    let bps_to_wad = U256::from(COMPOUND_BPS_TO_WAD);
    let wad = U256::from(COMPOUND_WAD);
    if n == 0 {
        return net_apr_bps
            .checked_mul(bps_to_wad)
            .ok_or(CompoundMathError::Overflow);
    }
    if let Some(apr128) = u256_as_u128(net_apr_bps)
        && let Some(apr_wad) = apr128.checked_mul(COMPOUND_BPS_TO_WAD)
    {
        let step = apr_wad / u128::from(n);
        if let Some(base128) = COMPOUND_WAD.checked_add(step) {
            let compounded = if let Ok(base64) = u64::try_from(base128) {
                wad_pow_u64(base64, n)?
            } else {
                wad_pow_u128_from(COMPOUND_WAD, base128, n)?
            };
            return Ok(compounded.saturating_sub(wad));
        }
    }
    let step_wad = mul_div_u256(net_apr_bps, bps_to_wad, U256::from(n), Rounding::Down)?;
    let base_wad = wad
        .checked_add(step_wad)
        .ok_or(CompoundMathError::Overflow)?;
    let compounded_wad = wad_pow(base_wad, n)?;
    Ok(compounded_wad.saturating_sub(wad))
}

const fn u512_to_u256(val: U512) -> Option<U256> {
    let [l0, l1, l2, l3, h0, h1, h2, h3] = *val.as_limbs();
    if (h0 | h1 | h2 | h3) != 0 {
        return None;
    }
    Some(U256::from_limbs([l0, l1, l2, l3]))
}

#[inline]
fn wide_div_ceil_u512(num: U512, den: U512) -> U512 {
    let (q, r) = num.div_rem(den);
    if r.is_zero() {
        q
    } else {
        q.saturating_add(U512::from(1u64))
    }
}

/// Precomputed invariant context hoisted across all inflection, ternary, and candidate evaluations
/// in [`optimal_compound_cadence`].
enum GasDragModel {
    Zero,
    PrincipalZero,
    FastRecip {
        gas_u128: u128,
        principal_recip: FastRecip,
    },
    Wide {
        principal: U256,
        gas_cost: U256,
    },
}

enum NetAprWadPrecomp {
    U64(u64),
    U128(u128),
    U256(U256),
}

/// Maximum `net_apr_bps` (`290%`) for which `(1 + r/n)^n * 1e18 < u64::MAX` (`e^2.914 < 18.446`).
const MAX_U64_COMPOUND_NET_APR_BPS: u64 = 29_000;

struct CompoundSearchCtx {
    principal: U256,
    gas_cost: U256,
    net_apr_wad: NetAprWadPrecomp,
    fits_u64_compounded: bool,
    gas_drag: GasDragModel,
}

impl CompoundSearchCtx {
    fn new(principal: U256, net_apr_bps: U256, net_apr_wad_u256: U256, gas_cost: U256) -> Self {
        let fits_u64_compounded =
            u256_as_u64(net_apr_bps).is_some_and(|bps| bps <= MAX_U64_COMPOUND_NET_APR_BPS);
        let net_apr_wad = u256_as_u64(net_apr_wad_u256).map_or_else(
            || {
                u256_as_u128(net_apr_wad_u256).map_or(
                    NetAprWadPrecomp::U256(net_apr_wad_u256),
                    NetAprWadPrecomp::U128,
                )
            },
            NetAprWadPrecomp::U64,
        );
        let gas_drag = if gas_cost.is_zero() {
            GasDragModel::Zero
        } else if principal.is_zero() {
            GasDragModel::PrincipalZero
        } else if let (Some(p128), Some(g128)) = (u256_as_u128(principal), u256_as_u128(gas_cost)) {
            GasDragModel::FastRecip {
                gas_u128: g128,
                principal_recip: FastRecip::new(p128),
            }
        } else {
            GasDragModel::Wide {
                principal,
                gas_cost,
            }
        };
        Self {
            principal,
            gas_cost,
            net_apr_wad,
            fits_u64_compounded,
            gas_drag,
        }
    }

    #[inline]
    fn gross_yield_wad(&self, n: u64) -> Result<U256, CompoundMathError> {
        let wad = U256::from(COMPOUND_WAD);
        match self.net_apr_wad {
            NetAprWadPrecomp::U64(apr_w64) => {
                let step = apr_w64 / n;
                let compounded = if let Some(base64) = COMPOUND_WAD_U64.checked_add(step) {
                    wad_pow_u64(base64, n)?
                } else {
                    wad_pow_u128_from(COMPOUND_WAD, COMPOUND_WAD + u128::from(step), n)?
                };
                Ok(compounded.saturating_sub(wad))
            }
            NetAprWadPrecomp::U128(apr_w128) => {
                let step = apr_w128 / u128::from(n);
                let compounded = if let Some(base128) = COMPOUND_WAD.checked_add(step) {
                    if let Ok(base64) = u64::try_from(base128) {
                        wad_pow_u64(base64, n)?
                    } else {
                        wad_pow_u128_from(COMPOUND_WAD, base128, n)?
                    }
                } else {
                    let base_u256 = wad
                        .checked_add(U256::from(step))
                        .ok_or(CompoundMathError::Overflow)?;
                    wad_pow(base_u256, n)?
                };
                Ok(compounded.saturating_sub(wad))
            }
            NetAprWadPrecomp::U256(apr_w256) => {
                let step = apr_w256 / U256::from(n);
                let base_wad = wad.checked_add(step).ok_or(CompoundMathError::Overflow)?;
                let compounded = wad_pow(base_wad, n)?;
                Ok(compounded.saturating_sub(wad))
            }
        }
    }

    /// Exact `ceil(gas_cost * n * WAD / principal)` for `1 <= n <= MAX_COMPOUNDS_PER_YEAR`.
    /// Returns `Ok(U256)` on the fast path (`gas, principal <= u128::MAX` guarantees `drag < 2^201`)
    /// and `Err(U512)` on the wide fallback.
    #[inline]
    fn eval_drag_wad(&self, n: u64) -> Result<U256, U512> {
        match self.gas_drag {
            GasDragModel::Zero => Ok(U256::ZERO),
            GasDragModel::PrincipalZero => Err(U512::MAX),
            GasDragModel::FastRecip {
                gas_u128,
                principal_recip,
            } => {
                let n_wad = u128::from(n) * COMPOUND_WAD;
                let (hi, lo) = u64::try_from(gas_u128).map_or_else(
                    |_| wide_mul_u128(gas_u128, n_wad),
                    |g64| {
                        let (h64, l128) = wide_mul_u128_u64(n_wad, g64);
                        (u128::from(h64), l128)
                    },
                );
                let (q, rem) = principal_recip.div_rem_u256_pair(hi, lo);
                Ok(if rem == 0 {
                    q
                } else {
                    q.saturating_add(U256::from(1u64))
                })
            }
            GasDragModel::Wide {
                principal,
                gas_cost,
            } => {
                let n_wad = U512::from(u128::from(n) * COMPOUND_WAD);
                let drag = wide_div_ceil_u512(U512::from(gas_cost) * n_wad, U512::from(principal));
                u512_to_u256(drag).ok_or(drag)
            }
        }
    }

    #[inline]
    fn base_wad_u64(&self, n: u64) -> Option<u64> {
        if !self.fits_u64_compounded {
            return None;
        }
        match self.net_apr_wad {
            NetAprWadPrecomp::U64(apr_w64) => COMPOUND_WAD_U64.checked_add(apr_w64 / n),
            NetAprWadPrecomp::U128(apr_w128) => {
                let step = u64::try_from(apr_w128 / u128::from(n)).ok()?;
                COMPOUND_WAD_U64.checked_add(step)
            }
            NetAprWadPrecomp::U256(_) => None,
        }
    }

    #[inline]
    fn eval_signed_wad_pair(
        &self,
        n0: u64,
        n1: u64,
    ) -> Result<(SignedWad, SignedWad), CompoundMathError> {
        if let (Some(b0), Some(b1)) = (self.base_wad_u64(n0), self.base_wad_u64(n1))
            && let Some([c0, c1]) = wad_pow_u64_2x([b0, b1], [n0, n1])
        {
            let g0 = U256::from(c0.saturating_sub(COMPOUND_WAD_U64));
            let g1 = U256::from(c1.saturating_sub(COMPOUND_WAD_U64));
            let s0 = match self.eval_drag_wad(n0) {
                Ok(d) => SignedWad::from_diff_u256(g0, d),
                Err(d512) => SignedWad::from_diff(U512::from(g0), d512),
            };
            let s1 = match self.eval_drag_wad(n1) {
                Ok(d) => SignedWad::from_diff_u256(g1, d),
                Err(d512) => SignedWad::from_diff(U512::from(g1), d512),
            };
            return Ok((s0, s1));
        }
        Ok((self.eval_signed_wad(n0)?, self.eval_signed_wad(n1)?))
    }

    #[inline]
    fn eval_net_wad_4x(&self, ns: [u64; 4]) -> Result<[U256; 4], CompoundMathError> {
        if let (Some(b0), Some(b1), Some(b2), Some(b3)) = (
            self.base_wad_u64(ns[0]),
            self.base_wad_u64(ns[1]),
            self.base_wad_u64(ns[2]),
            self.base_wad_u64(ns[3]),
        ) && let Some([c0, c1, c2, c3]) = wad_pow_u64_4x([b0, b1, b2, b3], ns)
        {
            let sub_drag = |c: u64, n: u64| -> U256 {
                let g = U256::from(c.saturating_sub(COMPOUND_WAD_U64));
                match self.eval_drag_wad(n) {
                    Ok(d) => g.saturating_sub(d),
                    Err(d512) => {
                        let g512 = U512::from(g);
                        if g512 >= d512 {
                            u512_to_u256(g512.saturating_sub(d512)).unwrap_or(U256::MAX)
                        } else {
                            U256::ZERO
                        }
                    }
                }
            };
            return Ok([
                sub_drag(c0, ns[0]),
                sub_drag(c1, ns[1]),
                sub_drag(c2, ns[2]),
                sub_drag(c3, ns[3]),
            ]);
        }
        Ok([
            self.eval_net_wad(ns[0])?,
            self.eval_net_wad(ns[1])?,
            self.eval_net_wad(ns[2])?,
            self.eval_net_wad(ns[3])?,
        ])
    }

    #[inline]
    fn eval_signed_wad(&self, n: u64) -> Result<SignedWad, CompoundMathError> {
        let gross = self.gross_yield_wad(n)?;
        match self.eval_drag_wad(n) {
            Ok(drag_u256) => Ok(SignedWad::from_diff_u256(gross, drag_u256)),
            Err(drag_512) => Ok(SignedWad::from_diff(U512::from(gross), drag_512)),
        }
    }

    #[inline]
    fn eval_net_wad(&self, n: u64) -> Result<U256, CompoundMathError> {
        let gross = self.gross_yield_wad(n)?;
        match self.eval_drag_wad(n) {
            Ok(drag_u256) => Ok(gross.saturating_sub(drag_u256)),
            Err(drag_512) => {
                let gross_512 = U512::from(gross);
                if gross_512 >= drag_512 {
                    Ok(u512_to_u256(gross_512.saturating_sub(drag_512)).unwrap_or(U256::MAX))
                } else {
                    Ok(U256::ZERO)
                }
            }
        }
    }

    fn eval_gas_drag_bps(&self, n: u64) -> U256 {
        if n == 0 || self.gas_cost.is_zero() {
            return U256::ZERO;
        }
        if self.principal.is_zero() {
            return U256::MAX;
        }
        let n_bps = n.saturating_mul(COMPOUND_BPS_SCALE);
        if let GasDragModel::FastRecip {
            gas_u128,
            principal_recip,
        } = self.gas_drag
        {
            let (hi_u64, lo) = wide_mul_u128_u64(gas_u128, n_bps);
            let (q, rem) = principal_recip.div_rem_u256_pair(u128::from(hi_u64), lo);
            return if rem == 0 {
                q
            } else {
                q.checked_add(U256::from(1u64)).unwrap_or(U256::MAX)
            };
        }
        mul_div_u256(
            self.gas_cost,
            U256::from(n_bps),
            self.principal,
            Rounding::Up,
        )
        .unwrap_or(U256::MAX)
    }
}

/// Evaluates exact discrete net APY in integer bps for a fixed compounding count
/// `n <= MAX_COMPOUNDS_PER_YEAR` using full 512-bit wide multiply-divide (`Rounding::Up`)
/// so large `n * gas_cost` intermediates NEVER prematurely overflow `U256`.
fn eval_discrete_compound_net_bps(
    principal: U256,
    net_apr_bps: U256,
    gas_cost_per_harvest: U256,
    n: u64,
) -> Result<U256, CompoundMathError> {
    if n == 0 {
        let _ = gross_yield_wad_only(net_apr_bps, 0)?;
        return Ok(net_apr_bps);
    }

    let gross_yield_wad = gross_yield_wad_only(net_apr_bps, n)?;
    let net_wad = if gas_cost_per_harvest.is_zero() {
        gross_yield_wad
    } else if principal.is_zero() {
        // Non-zero harvest gas on zero principal wipes out all yield cleanly (zero panic!).
        U256::ZERO
    } else if let (Some(p128), Some(g128)) =
        (u256_as_u128(principal), u256_as_u128(gas_cost_per_harvest))
    {
        let n_wad = u128::from(n) * COMPOUND_WAD;
        let drag_u256 = g128.checked_mul(n_wad).map_or_else(
            || {
                let (hi, lo) = wide_mul_u128(g128, n_wad);
                let (q, rem) = FastRecip::new(p128).div_rem_u256_pair(hi, lo);
                if rem == 0 {
                    q
                } else {
                    q.saturating_add(U256::from(1u64))
                }
            },
            |prod| U256::from(prod.div_ceil(p128)),
        );
        gross_yield_wad.saturating_sub(drag_u256)
    } else {
        let n_wad = U512::from(u128::from(n) * COMPOUND_WAD);
        let drag_wad_512 = wide_div_ceil_u512(
            U512::from(gas_cost_per_harvest) * n_wad,
            U512::from(principal),
        );
        let gross_512 = U512::from(gross_yield_wad);
        if gross_512 >= drag_wad_512 {
            u512_to_u256(gross_512.saturating_sub(drag_wad_512)).unwrap_or(U256::MAX)
        } else {
            U256::ZERO
        }
    };

    Ok(div_u256_by_bps_to_wad(net_wad))
}

/// Computes exact discrete net APY in integer bps after proportional swap friction and fixed
/// per-harvest gas drag using zero-float `U256` WAD (`1e18`) exponentiation-by-squaring (`#448`).
///
/// # Errors
///
/// Returns [`CompoundMathError::SwapFeeExceedsBpsCap`] if `swap_fee_bps > 10_000`, or
/// [`CompoundMathError::Overflow`] if the gross APR overflows 256-bit WAD exponentiation.
pub fn compound_apy_bps(
    principal: U256,
    gross_apr_bps: U256,
    swap_fee_bps: U256,
    gas_cost_per_harvest: U256,
    compounds_per_year: U256,
) -> Result<U256, CompoundMathError> {
    let net_apr_bps = compute_net_apr_bps(gross_apr_bps, swap_fee_bps)?;
    let clamped_n = u64::try_from(compounds_per_year)
        .unwrap_or(MAX_COMPOUNDS_PER_YEAR)
        .min(MAX_COMPOUNDS_PER_YEAR);
    eval_discrete_compound_net_bps(principal, net_apr_bps, gas_cost_per_harvest, clamped_n)
}

/// Locates the exact discrete inflection point `n_infl` where `g(n) = (1 + r/n)^n - 1` transitions
/// from convex to strictly concave. Since `(1 + u) * ln(1 + u) - u < u^2 / 2` for all `u > 0`,
/// `g''(n) < 0` is mathematically guaranteed for all `n >= ceil(r^2 / 4)`.
fn find_compound_inflection_point(
    net_apr_bps: U256,
    ctx: &CompoundSearchCtx,
) -> Result<u64, CompoundMathError> {
    // `r^2 / 4 = net_apr_bps^2 / (4 * 10_000^2) = net_apr_bps^2 / 400_000_000`.
    let concave_upper = u256_as_u64(net_apr_bps).map_or_else(
        || {
            let upper_u256 = mul_div_u256(
                net_apr_bps,
                net_apr_bps,
                U256::from(400_000_000u64),
                Rounding::Up,
            )
            .unwrap_or_else(|_| U256::from(MAX_COMPOUNDS_PER_YEAR));
            u64::try_from(upper_u256)
                .unwrap_or(MAX_COMPOUNDS_PER_YEAR)
                .clamp(1, MAX_COMPOUNDS_PER_YEAR)
        },
        |apr64| {
            let sq = u128::from(apr64) * u128::from(apr64);
            u64::try_from(sq.div_ceil(400_000_000))
                .unwrap_or(MAX_COMPOUNDS_PER_YEAR)
                .clamp(1, MAX_COMPOUNDS_PER_YEAR)
        },
    );
    if concave_upper <= 1 {
        return Ok(1);
    }

    let mut lo = 2u64;
    let mut hi = concave_upper;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let g_prev = ctx.gross_yield_wad(mid.saturating_sub(1))?;
        let g_mid = ctx.gross_yield_wad(mid)?;
        let g_next = ctx.gross_yield_wad(mid.saturating_add(1))?;
        if g_next.saturating_sub(g_mid) > g_mid.saturating_sub(g_prev) {
            lo = mid.saturating_add(1);
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

/// Unimodal ternary search over the strictly concave interval `[n_infl..=MAX_COMPOUNDS_PER_YEAR]`
/// using exact unclamped `SignedWad`, returning a narrow bracket `[lo, hi]` (width `<= 24`)
/// containing the global discrete optimum.
fn search_concave_compound_bracket(
    ctx: &CompoundSearchCtx,
    n_infl: u64,
) -> Result<(u64, u64), CompoundMathError> {
    let mut lo = n_infl.clamp(1, MAX_COMPOUNDS_PER_YEAR);
    let mut hi = MAX_COMPOUNDS_PER_YEAR;
    while hi.saturating_sub(lo) > 24 {
        let third = hi.saturating_sub(lo) / 3;
        let mid1 = lo.saturating_add(third);
        let mid2 = hi.saturating_sub(third);
        let (e1, e2) = ctx.eval_signed_wad_pair(mid1, mid2)?;
        if e1 < e2 {
            lo = mid1;
        } else {
            hi = mid2;
        }
    }
    Ok((lo, hi))
}

/// Evaluates sorted deduplicated candidate cadences in 4-way ILP batches, returning the smallest
/// cadence achieving the strictly maximum net WAD APY over `base_net_wad`.
fn scan_compound_candidates(
    ctx: &CompoundSearchCtx,
    candidates: &[u64],
    base_net_wad: U256,
) -> Result<(u64, U256), CompoundMathError> {
    let mut best_n: u64 = 0;
    let mut best_wad: U256 = base_net_wad;

    let (chunks, remainder) = candidates.as_chunks::<4>();
    for &chunk in chunks {
        let vals = ctx.eval_net_wad_4x(chunk)?;
        for (cand, net_wad) in chunk.into_iter().zip(vals) {
            // Strictly greater WAD net APY wins; equal WAD prefers smaller `n` (less gas churn).
            if net_wad > best_wad {
                best_n = cand;
                best_wad = net_wad;
            }
        }
    }
    for &cand in remainder {
        let net_wad = ctx.eval_net_wad(cand)?;
        // Strictly greater WAD net APY wins; equal WAD prefers smaller `n` (less gas churn).
        if net_wad > best_wad {
            best_n = cand;
            best_wad = net_wad;
        }
    }
    Ok((best_n, best_wad))
}

/// Computes the exact discrete optimal auto-compounding cadence maximizing net APY after swap
/// fees and fixed per-harvest gas costs (zero floats, deterministic `U256` WAD math; `#448`).
///
/// Guarantees the true global integer optimum across `[1..=MAX_COMPOUNDS_PER_YEAR]` by splitting at
/// the exact discrete inflection point `n_infl` (convex prefix `[1..=n_infl]` can only peak at its
/// endpoints; concave suffix `[n_infl..=8_760]` is unimodal in exact signed WAD) and exhaustively
/// scanning the narrowed peak neighborhood to eliminate any WAD floor rounding ties.
///
/// # Errors
///
/// Returns [`CompoundMathError::SwapFeeExceedsBpsCap`] if `swap_fee_bps > 10_000`, or
/// [`CompoundMathError::Overflow`] if the gross APR overflows 256-bit WAD exponentiation.
pub fn optimal_compound_cadence(
    principal: U256,
    gross_apr_bps: U256,
    swap_fee_bps: U256,
    gas_cost_per_harvest: U256,
) -> Result<OptimalCompoundResult, CompoundMathError> {
    let net_apr_bps = compute_net_apr_bps(gross_apr_bps, swap_fee_bps)?;
    let base_net_wad = net_apr_bps
        .checked_mul(U256::from(COMPOUND_BPS_TO_WAD))
        .ok_or(CompoundMathError::Overflow)?;
    let uncompounded_net_apr_bps = net_apr_bps;

    if principal.is_zero() || net_apr_bps.is_zero() {
        return Ok(OptimalCompoundResult {
            optimal_compounds_per_year: U256::ZERO,
            optimal_interval_secs: U256::ZERO,
            optimal_interval_hours: U256::ZERO,
            min_harvest_reward: U256::ZERO,
            gross_apr_bps,
            net_apr_bps,
            optimal_net_apy_bps: uncompounded_net_apr_bps,
            uncompounded_net_apr_bps,
            compounding_uplift_bps: U256::ZERO,
            annual_gas_drag_bps: U256::ZERO,
            should_compound: false,
        });
    }

    let ctx = CompoundSearchCtx::new(principal, net_apr_bps, base_net_wad, gas_cost_per_harvest);
    let n_infl = find_compound_inflection_point(net_apr_bps, &ctx)?;
    let (win_lo, win_hi) = search_concave_compound_bracket(&ctx, n_infl)?;

    let mut candidates: SmallVec<[u64; 64]> = SmallVec::new();
    candidates.push(1);
    for c in n_infl.saturating_sub(4).max(1)..=n_infl.saturating_add(4).min(MAX_COMPOUNDS_PER_YEAR)
    {
        candidates.push(c);
    }
    for c in win_lo.saturating_sub(8).max(1)..=win_hi.saturating_add(8).min(MAX_COMPOUNDS_PER_YEAR)
    {
        candidates.push(c);
    }
    candidates.push(MAX_COMPOUNDS_PER_YEAR);
    candidates.sort_unstable();
    candidates.dedup();

    let (best_n, best_wad) = scan_compound_candidates(&ctx, &candidates, base_net_wad)?;

    let best_bps = if best_n == 0 {
        uncompounded_net_apr_bps
    } else {
        div_u256_by_bps_to_wad(best_wad)
    };
    // Only recommend compounding when it produces a strictly positive integer-bps uplift over
    // uncompounded net APR (`should_compound = n* >= 1 && optimal_net_apy_bps > uncompounded_net_apr_bps`).
    let should_compound = best_n >= 1 && best_bps > uncompounded_net_apr_bps;
    let final_n = if should_compound { best_n } else { 0 };
    let final_apy_bps = if should_compound {
        best_bps
    } else {
        uncompounded_net_apr_bps
    };
    let final_gas_drag_bps = if should_compound {
        ctx.eval_gas_drag_bps(final_n)
    } else {
        U256::ZERO
    };
    let optimal_interval_secs = U256::from(SECS_PER_YEAR.checked_div(final_n).unwrap_or(0));
    let optimal_interval_hours = U256::from(HOURS_PER_YEAR.checked_div(final_n).unwrap_or(0));
    let min_harvest_reward = if final_n == 0 {
        U256::ZERO
    } else {
        let denom_u64 = COMPOUND_BPS_SCALE.saturating_mul(final_n);
        if let (Some(p128), Some(apr128)) = (u256_as_u128(principal), u256_as_u128(net_apr_bps)) {
            if let Some(prod) = p128.checked_mul(apr128) {
                U256::from(prod.div_ceil(u128::from(denom_u64)))
            } else {
                let (hi, lo) = wide_mul_u128(p128, apr128);
                let (q, rem) = FastRecip::new(u128::from(denom_u64)).div_rem_u256_pair(hi, lo);
                if rem == 0 {
                    q
                } else {
                    q.checked_add(U256::from(1u64))
                        .ok_or(CompoundMathError::Overflow)?
                }
            }
        } else {
            mul_div_u256(principal, net_apr_bps, U256::from(denom_u64), Rounding::Up)?
        }
    };

    Ok(OptimalCompoundResult {
        optimal_compounds_per_year: U256::from(final_n),
        optimal_interval_secs,
        optimal_interval_hours,
        min_harvest_reward,
        gross_apr_bps,
        net_apr_bps,
        optimal_net_apy_bps: final_apy_bps,
        uncompounded_net_apr_bps,
        compounding_uplift_bps: final_apy_bps.saturating_sub(uncompounded_net_apr_bps),
        annual_gas_drag_bps: final_gas_drag_bps,
        should_compound,
    })
}

fn extract_uint_or_quantity_raw(
    builtin_name: &str,
    arg_label: &str,
    val: &TypedValue,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(U256, Option<AssetId>)> {
    match val.as_const() {
        Some(ConstValue::Uint256(u)) => Some((*u, None)),
        Some(ConstValue::Quantity(q)) => Some((q.raw(), Some(q.asset()))),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`{builtin_name}` argument `{arg_label}` must be a compile-time `Uint256` or `Quantity<Asset>`"
                    ),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn extract_uint_or_bps_raw(
    builtin_name: &str,
    arg_label: &str,
    val: &TypedValue,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<U256> {
    match val.as_const() {
        Some(ConstValue::Uint256(u)) => Some(*u),
        Some(ConstValue::Bps(b)) => Some(U256::from(b.raw())),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`{builtin_name}` argument `{arg_label}` must be a compile-time `Uint256` or `Bps`"
                    ),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn eval_builtin_isqrt(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("isqrt", 1, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let Some(ConstValue::Uint256(n)) = a0.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`isqrt(...)` expects a compile-time unsigned `Uint256` integer",
            )
            .with_span(a0.span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Uint256(u256_isqrt(*n)),
        IrType::Uint256,
        span,
    ))
}

fn eval_builtin_compound_apy_bps(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity("compound_apy_bps", 5, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let a1 = eval_expr_in_scope(arena, *arg_ids.get(1)?, scope, diagnostics)?;
    let a2 = eval_expr_in_scope(arena, *arg_ids.get(2)?, scope, diagnostics)?;
    let a3 = eval_expr_in_scope(arena, *arg_ids.get(3)?, scope, diagnostics)?;
    let a4 = eval_expr_in_scope(arena, *arg_ids.get(4)?, scope, diagnostics)?;

    let (principal, principal_asset) =
        extract_uint_or_quantity_raw("compound_apy_bps", "principal", &a0, diagnostics)?;
    let gross_apr_bps =
        extract_uint_or_bps_raw("compound_apy_bps", "gross_apr_bps", &a1, diagnostics)?;
    let swap_fee_bps =
        extract_uint_or_bps_raw("compound_apy_bps", "swap_fee_bps", &a2, diagnostics)?;
    let (gas_cost, gas_asset) =
        extract_uint_or_quantity_raw("compound_apy_bps", "gas_cost_per_harvest", &a3, diagnostics)?;
    if let (Some(p_asset), Some(g_asset)) = (principal_asset, gas_asset)
        && p_asset != g_asset
    {
        diagnostics.push(asset_mismatch_diag(p_asset, g_asset, a0.span, a3.span));
        return None;
    }
    let Some(ConstValue::Uint256(compounds_per_year)) = a4.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`compound_apy_bps` argument `compounds_per_year` must be a compile-time `Uint256`",
            )
            .with_span(a4.span),
        );
        return None;
    };

    match compound_apy_bps(
        principal,
        gross_apr_bps,
        swap_fee_bps,
        gas_cost,
        *compounds_per_year,
    ) {
        Ok(apy) => Some(TypedValue::constant(
            ConstValue::Uint256(apy),
            IrType::Uint256,
            span,
        )),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, format!("`compound_apy_bps` failed: {err}"))
                    .with_span(span),
            );
            None
        }
    }
}

fn wrap_denom(val: U256, denom_asset: Option<AssetId>) -> ConstValue {
    denom_asset.map_or(ConstValue::Uint256(val), |asset| {
        ConstValue::Quantity(Quantity::new(asset, val))
    })
}

fn eval_builtin_optimal_compound_cadence(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if !require_arity(
        "optimal_compound_cadence",
        4,
        arg_ids.len(),
        span,
        diagnostics,
    ) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let a1 = eval_expr_in_scope(arena, *arg_ids.get(1)?, scope, diagnostics)?;
    let a2 = eval_expr_in_scope(arena, *arg_ids.get(2)?, scope, diagnostics)?;
    let a3 = eval_expr_in_scope(arena, *arg_ids.get(3)?, scope, diagnostics)?;

    let (principal, principal_asset) =
        extract_uint_or_quantity_raw("optimal_compound_cadence", "principal", &a0, diagnostics)?;
    let gross_apr_bps = extract_uint_or_bps_raw(
        "optimal_compound_cadence",
        "gross_apr_bps",
        &a1,
        diagnostics,
    )?;
    let swap_fee_bps =
        extract_uint_or_bps_raw("optimal_compound_cadence", "swap_fee_bps", &a2, diagnostics)?;
    let (gas_cost, gas_asset) = extract_uint_or_quantity_raw(
        "optimal_compound_cadence",
        "gas_cost_per_harvest",
        &a3,
        diagnostics,
    )?;
    if let (Some(p_asset), Some(g_asset)) = (principal_asset, gas_asset)
        && p_asset != g_asset
    {
        diagnostics.push(asset_mismatch_diag(p_asset, g_asset, a0.span, a3.span));
        return None;
    }
    let denom_asset = principal_asset.or(gas_asset);

    let opt = match optimal_compound_cadence(principal, gross_apr_bps, swap_fee_bps, gas_cost) {
        Ok(res) => res,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`optimal_compound_cadence` failed: {err}"),
                )
                .with_span(span),
            );
            return None;
        }
    };

    let entries = vec![
        (
            ConstMapKey::String(String::from("optimal_compounds_per_year")),
            ConstValue::Uint256(opt.optimal_compounds_per_year),
        ),
        (
            ConstMapKey::String(String::from("optimal_interval_secs")),
            ConstValue::Uint256(opt.optimal_interval_secs),
        ),
        (
            ConstMapKey::String(String::from("optimal_interval_hours")),
            ConstValue::Uint256(opt.optimal_interval_hours),
        ),
        (
            ConstMapKey::String(String::from("min_harvest_reward")),
            wrap_denom(opt.min_harvest_reward, denom_asset),
        ),
        (
            ConstMapKey::String(String::from("gross_apr_bps")),
            ConstValue::Uint256(opt.gross_apr_bps),
        ),
        (
            ConstMapKey::String(String::from("net_apr_bps")),
            ConstValue::Uint256(opt.net_apr_bps),
        ),
        (
            ConstMapKey::String(String::from("optimal_net_apy_bps")),
            ConstValue::Uint256(opt.optimal_net_apy_bps),
        ),
        (
            ConstMapKey::String(String::from("uncompounded_net_apr_bps")),
            ConstValue::Uint256(opt.uncompounded_net_apr_bps),
        ),
        (
            ConstMapKey::String(String::from("compounding_uplift_bps")),
            ConstValue::Uint256(opt.compounding_uplift_bps),
        ),
        (
            ConstMapKey::String(String::from("annual_gas_drag_bps")),
            ConstValue::Uint256(opt.annual_gas_drag_bps),
        ),
        (
            ConstMapKey::String(String::from("should_compound")),
            ConstValue::Bool(opt.should_compound),
        ),
    ];

    Some(TypedValue::constant(
        ConstValue::Map(entries),
        IrType::Bytes,
        span,
    ))
}

/// Strategy mode controlling cross-protocol reward sweep allocation (`#451`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-mode cross-protocol compound sweep policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompoundSweepMode {
    /// Route rewards strictly into the most underweight leg(s) relative to post-harvest targets to
    /// reduce portfolio drift organically without forced sells.
    UnderweightRebalance,
    /// Allocate pro-rata by `target_weight_bps`, pruning sub-dust legs `< min_economic_leg` and
    /// re-normalizing across qualifying legs.
    Proportional,
    /// Route rewards greedily to the highest `net_apy_bps` leg(s) within `max_weight_bps` caps.
    HighestApy,
    /// Allocate pro-rata by each leg's current balance share (`current_value`) subject to dust &
    /// recipient caps.
    PerPosition,
}

impl CompoundSweepMode {
    /// Parses a canonical HCL strategy mode string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "underweight_rebalance" => Some(Self::UnderweightRebalance),
            "proportional" => Some(Self::Proportional),
            "highest_apy" => Some(Self::HighestApy),
            "per_position" => Some(Self::PerPosition),
            _ => None,
        }
    }
}

/// Single portfolio sleeve input to [`plan_compound_sweep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompoundSweepLeg {
    /// Stable unique leg identifier (e.g. `"morpho_usdc"`).
    pub id: String,
    /// Current sleeve value in raw principal units.
    pub current_value: U256,
    /// Target portfolio weight in integer bps (`0..=10_000`).
    pub target_weight_bps: U256,
    /// Concentration cap in integer bps (`0..=10_000`).
    pub max_weight_bps: U256,
    /// Expected net APY of this sleeve in integer bps.
    pub net_apy_bps: U256,
}

/// Exact deterministic output of [`plan_compound_sweep`] (zero floats, exact conservation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompoundSweepPlan {
    /// `true` iff at least one leg meets `min_economic_leg` and receives a non-zero allocation.
    pub execute: bool,
    /// Sum of all leg allocations (`total_allocated + unallocated_dust == reward_pool`).
    pub total_allocated: U256,
    /// Unallocated dust deferred to a future harvest.
    pub unallocated_dust: U256,
    /// Minimum economic leg size `ceil(marginal_deposit_gas * 10_000 / max_fee_drag_bps)`.
    pub min_economic_leg: U256,
    /// Count of legs receiving a non-zero allocation (`<= max_recipients`).
    pub selected_count: U256,
    /// Count of legs skipped due to dust, cap, or recipient limit (`legs.len() - selected_count`).
    pub skipped_dust_count: U256,
    /// Maximum absolute weight drift across all legs before applying the sweep (in integer bps).
    pub max_drift_before_bps: U256,
    /// Maximum absolute weight drift across all legs after applying the sweep (in integer bps).
    pub max_drift_after_bps: U256,
    /// Exact per-leg raw allocations preserving input leg order `(leg_id, amount_raw)`.
    pub allocations: Vec<(String, U256)>,
}

/// Concrete checked error for [`plan_compound_sweep`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CompoundSweepError {
    /// `max_fee_drag_bps` must be in `1..=10_000`.
    #[error("max_fee_drag_bps ({0}) must be in 1..=10000")]
    InvalidMaxFeeDragBps(U256),
    /// A leg's `target_weight_bps` or `max_weight_bps` exceeded `10_000`.
    #[error("leg `{0}` weight bps ({1}) exceeds maximum 10000")]
    WeightExceedsBpsCap(String, U256),
    /// Arithmetic overflow in `U256` checked math.
    #[error("compound sweep arithmetic overflowed U256")]
    Overflow,
}

/// Exact `floor(val * bps / 10_000)` with a division-free `u128` fast path for `bps <= 10_000`.
#[inline]
fn mul_div_bps_down_fast(val: U256, bps: U256) -> Result<U256, CompoundSweepError> {
    if let (Some(v128), Some(b64)) = (u256_as_u128(val), u256_as_u64(bps))
        && b64 <= COMPOUND_BPS_SCALE
    {
        let b128 = u128::from(b64);
        let scale128 = u128::from(COMPOUND_BPS_SCALE);
        let res = v128.checked_mul(b128).map_or_else(
            || {
                let q = v128 / scale128;
                let r = v128 % scale128;
                q * b128 + (r * b128) / scale128
            },
            |prod| prod / scale128,
        );
        return Ok(U256::from(res));
    }
    let bps_scale = U256::from(COMPOUND_BPS_SCALE);
    checked_mul_div_u256(
        *val.as_limbs(),
        *bps.as_limbs(),
        *bps_scale.as_limbs(),
        Rounding::Down,
    )
    .map(U256::from_limbs)
    .map_err(|_| CompoundSweepError::Overflow)
}

#[cfg(test)]
fn compute_max_drift_bps(
    values: &[U256],
    legs: &[CompoundSweepLeg],
) -> Result<U256, CompoundSweepError> {
    let mut total = U256::ZERO;
    for &v in values {
        total = total.checked_add(v).ok_or(CompoundSweepError::Overflow)?;
    }
    if total.is_zero() {
        return Ok(U256::ZERO);
    }
    let bps_scale = U256::from(COMPOUND_BPS_SCALE);
    let mut max_drift = U256::ZERO;
    for (&val, leg) in values.iter().zip(legs.iter()) {
        let actual_bps = checked_mul_div_u256(
            *val.as_limbs(),
            *bps_scale.as_limbs(),
            *total.as_limbs(),
            Rounding::Down,
        )
        .map(U256::from_limbs)
        .map_err(|_| CompoundSweepError::Overflow)?;
        let drift = actual_bps.abs_diff(leg.target_weight_bps);
        if drift > max_drift {
            max_drift = drift;
        }
    }
    Ok(max_drift)
}

fn compute_max_drift_bps_iter<'a>(
    legs: &'a [CompoundSweepLeg],
    allocs: Option<&'a [U256]>,
) -> Result<(U256, U256), CompoundSweepError> {
    let mut total = U256::ZERO;
    if let Some(alloc_slice) = allocs {
        for (leg, &amt) in legs.iter().zip(alloc_slice.iter()) {
            let v = leg
                .current_value
                .checked_add(amt)
                .ok_or(CompoundSweepError::Overflow)?;
            total = total.checked_add(v).ok_or(CompoundSweepError::Overflow)?;
        }
    } else {
        for leg in legs {
            total = total
                .checked_add(leg.current_value)
                .ok_or(CompoundSweepError::Overflow)?;
        }
    }
    if total.is_zero() {
        return Ok((U256::ZERO, U256::ZERO));
    }
    let mut max_drift = U256::ZERO;
    if let Some(total128) = u256_as_u128(total) {
        let total_recip = FastRecip::new(total128);
        let scale128 = u128::from(COMPOUND_BPS_SCALE);
        for (idx, leg) in legs.iter().enumerate() {
            let amt = allocs
                .and_then(|s| s.get(idx).copied())
                .unwrap_or(U256::ZERO);
            let val = leg.current_value.saturating_add(amt);
            let val128 = u256_as_u128(val).unwrap_or(0);
            let actual_bps = U256::from(
                total_recip
                    .mul_div_u128_down(val128, scale128)
                    .unwrap_or(u128::MAX),
            );
            let drift = actual_bps.abs_diff(leg.target_weight_bps);
            if drift > max_drift {
                max_drift = drift;
            }
        }
        return Ok((total, max_drift));
    }
    let bps_scale = U256::from(COMPOUND_BPS_SCALE);
    for (idx, leg) in legs.iter().enumerate() {
        let amt = allocs
            .and_then(|s| s.get(idx).copied())
            .unwrap_or(U256::ZERO);
        let val = leg.current_value.saturating_add(amt);
        let actual_bps = checked_mul_div_u256(
            *val.as_limbs(),
            *bps_scale.as_limbs(),
            *total.as_limbs(),
            Rounding::Down,
        )
        .map(U256::from_limbs)
        .map_err(|_| CompoundSweepError::Overflow)?;
        let drift = actual_bps.abs_diff(leg.target_weight_bps);
        if drift > max_drift {
            max_drift = drift;
        }
    }
    Ok((total, max_drift))
}

/// Evaluates the monotone post-sweep allocation operator for leg `leg` bounded above by `u_i` at
/// candidate post-sweep portfolio total `t`: `a_i(t) = min(u_i, floor(t * w_i / 10_000) - c_i)`.
fn eval_leg_cap_alloc(
    t: U256,
    leg: &CompoundSweepLeg,
    upper_bound: U256,
) -> Result<U256, CompoundSweepError> {
    if upper_bound.is_zero() || leg.max_weight_bps.is_zero() {
        return Ok(U256::ZERO);
    }
    let max_post = mul_div_bps_down_fast(t, leg.max_weight_bps)?;
    Ok(max_post.saturating_sub(leg.current_value).min(upper_bound))
}

/// Exact `(q, r)` decomposition of `t = 10_000 * q + r` (`0 <= r < 10_000`), using native `u128`
/// arithmetic whenever `t <= u128::MAX` and exact `U256` division otherwise.
#[derive(Clone, Copy)]
enum BpsDivRem {
    U128 { q: u128, r: u128 },
    U256 { q: U256, r: u64 },
}

impl BpsDivRem {
    fn new(t: U256) -> Self {
        u128::try_from(t).map_or_else(
            |_| {
                let (q, rem) = t.div_rem(U256::from(COMPOUND_BPS_SCALE));
                Self::U256 {
                    q,
                    r: u64::try_from(rem).unwrap_or(0),
                }
            },
            |t_128| {
                let scale = u128::from(COMPOUND_BPS_SCALE);
                Self::U128 {
                    q: t_128 / scale,
                    r: t_128 % scale,
                }
            },
        )
    }
}

/// Computes `floor(t * cap_bps / 10_000)` exactly from `BpsDivRem::new(t)` with zero `U512`
/// divisions for any `cap_bps <= 10_000`.
fn mul_bps_down_fast(div_rem: BpsDivRem, cap_bps: u64) -> Result<U256, CompoundSweepError> {
    match div_rem {
        BpsDivRem::U128 { q, r } => {
            let w = u128::from(cap_bps);
            let scale = u128::from(COMPOUND_BPS_SCALE);
            let hi = q.checked_mul(w).ok_or(CompoundSweepError::Overflow)?;
            let lo = r.checked_mul(w).ok_or(CompoundSweepError::Overflow)? / scale;
            hi.checked_add(lo)
                .map(U256::from)
                .ok_or(CompoundSweepError::Overflow)
        }
        BpsDivRem::U256 { q, r } => {
            let hi = q
                .checked_mul(U256::from(cap_bps))
                .ok_or(CompoundSweepError::Overflow)?;
            let lo =
                r.checked_mul(cap_bps).ok_or(CompoundSweepError::Overflow)? / COMPOUND_BPS_SCALE;
            hi.checked_add(U256::from(lo))
                .ok_or(CompoundSweepError::Overflow)
        }
    }
}

/// Computes `floor(t * w_a_sum / 10_000)` in `U512` using a `u128` fast-path and exact `U512`
/// fallback when `t > u128::MAX` or the intermediate product overflows `u128`.
fn mul_bps_sum_down_wide(t: U256, w_a_sum: u128) -> U512 {
    if w_a_sum == 0 {
        return U512::ZERO;
    }
    if let Ok(t_128) = u128::try_from(t) {
        let scale = u128::from(COMPOUND_BPS_SCALE);
        let q = t_128 / scale;
        let r = t_128 % scale;
        if let Some(hi) = q.checked_mul(w_a_sum)
            && let Some(rem_prod) = r.checked_mul(w_a_sum)
            && let Some(total) = hi.checked_add(rem_prod / scale)
        {
            return U512::from(total);
        }
    }
    (U512::from(t) * U512::from(w_a_sum)) / U512::from(COMPOUND_BPS_SCALE)
}

/// Computes `floor(base_const * 10_000 / denom)` clamped above by `t`, for `1 <= denom <= 10_000`.
fn compute_linear_intercept_bound(base_const: U256, denom: u128, t: U256) -> U256 {
    if denom == 0 {
        return t;
    }
    if let Ok(b_128) = u128::try_from(base_const)
        && let Some(num) = b_128.checked_mul(u128::from(COMPOUND_BPS_SCALE))
        && let Some(quot) = num.checked_div(denom)
    {
        return U256::from(quot).min(t);
    }
    let t_lin_512 = (U512::from(base_const) * U512::from(COMPOUND_BPS_SCALE)) / U512::from(denom);
    if t_lin_512 >= U512::from(t) {
        t
    } else {
        u512_to_u256(t_lin_512).unwrap_or(t)
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let rem = a % b;
        a = b;
        b = rem;
    }
    a
}

/// Returns `p = 10_000 / gcd(10_000, w)` such that `(t * w) % 10_000 == 0` iff `t % p == 0`.
/// Defensively handles `w == 0` and `w >= 10_000`; every return value divides `10_000` (`1..=10_000`).
fn bps_exact_period(w: u64) -> u64 {
    let w_mod = w % COMPOUND_BPS_SCALE;
    if w_mod == 0 {
        return 1;
    }
    let g = gcd_u64(COMPOUND_BPS_SCALE, w_mod);
    COMPOUND_BPS_SCALE
        .checked_div(g)
        .unwrap_or(COMPOUND_BPS_SCALE)
}

/// Updates `acc = lcm(acc, p)` for divisors of `10_000`; guaranteed `1 <= result <= 10_000`.
fn lcm_bps_divisor(acc: u64, p: u64) -> u64 {
    if acc <= 1 {
        return p.clamp(1, COMPOUND_BPS_SCALE);
    }
    if p <= 1 {
        return acc.min(COMPOUND_BPS_SCALE);
    }
    let g = gcd_u64(acc, p);
    acc.checked_div(g)
        .and_then(|q| q.checked_mul(p))
        .unwrap_or(COMPOUND_BPS_SCALE)
        .clamp(1, COMPOUND_BPS_SCALE)
}

#[derive(Clone, Copy)]
enum CapBreakpoint {
    AtOrAboveStart,
    BelowStart(U256),
}

/// Computes `bp = floor(((current_value + delta) * 10_000 - 1) / cap_bps)` relative to `t_start`,
/// using a `u128` fast-path and exact `U512` fallback when any operand or intermediate exceeds
/// `u128::MAX`. `t <= bp` iff `floor(t * cap_bps / 10_000) < current_value + delta`.
fn compute_cap_breakpoint(
    current_value: U256,
    delta: U256,
    cap_bps: u64,
    t_start: U256,
) -> CapBreakpoint {
    if cap_bps == 0 {
        return CapBreakpoint::AtOrAboveStart;
    }
    if let (Ok(c_128), Ok(d_128)) = (u128::try_from(current_value), u128::try_from(delta))
        && let Some(threshold) = c_128.checked_add(d_128)
        && let Some(scaled) = threshold.checked_mul(u128::from(COMPOUND_BPS_SCALE))
        && let Some(num) = scaled.checked_sub(1)
        && let Some(bp_128) = num.checked_div(u128::from(cap_bps))
    {
        let bp = U256::from(bp_128);
        return if bp >= t_start {
            CapBreakpoint::AtOrAboveStart
        } else {
            CapBreakpoint::BelowStart(bp)
        };
    }
    let threshold_512 = U512::from(current_value) + U512::from(delta);
    let num_512 = (threshold_512 * U512::from(COMPOUND_BPS_SCALE)).saturating_sub(U512::from(1u64));
    let bp_512 = num_512 / U512::from(cap_bps);
    if bp_512 >= U512::from(t_start) {
        CapBreakpoint::AtOrAboveStart
    } else {
        u512_to_u256(bp_512).map_or(CapBreakpoint::AtOrAboveStart, CapBreakpoint::BelowStart)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CapLegState {
    SaturatedU,
    LinearA,
    ZeroZ,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CapEventKind {
    // Ordered so at identical breakpoints `AToZ` shrinks `sum_a_current` before `UToA` adds to it.
    AToZ,
    UToZ,
    UToA,
}

impl CapEventKind {
    const fn tie_rank(self) -> u8 {
        match self {
            Self::AToZ => 0,
            Self::UToZ => 1,
            Self::UToA => 2,
        }
    }
}

#[derive(Clone, Copy)]
struct CapEvent {
    bp: U256,
    leg_slot: usize,
    kind: CapEventKind,
}

struct ActiveCapLeg {
    orig_idx: usize,
    current_value: U256,
    upper_bound: U256,
    cap_bps: u64,
    state: CapLegState,
    a_pos: usize,
}

struct CapSweepState {
    active: Vec<ActiveCapLeg>,
    a_list: Vec<usize>,
    sum_u_alloc: U256,
    sum_a_current: U256,
    w_a_sum: u128,
}

impl CapSweepState {
    fn add_to_linear(&mut self, leg_slot: usize) -> Result<(), CompoundSweepError> {
        let Some(leg) = self.active.get_mut(leg_slot) else {
            return Ok(());
        };
        leg.state = CapLegState::LinearA;
        leg.a_pos = self.a_list.len();
        self.a_list.push(leg_slot);
        self.sum_a_current = self
            .sum_a_current
            .checked_add(leg.current_value)
            .ok_or(CompoundSweepError::Overflow)?;
        self.w_a_sum = self.w_a_sum.saturating_add(u128::from(leg.cap_bps));
        Ok(())
    }

    fn remove_from_linear(&mut self, leg_slot: usize) {
        let Some(leg) = self.active.get_mut(leg_slot) else {
            return;
        };
        let pos = leg.a_pos;
        let cur_val = leg.current_value;
        let cap_bps = leg.cap_bps;
        leg.state = CapLegState::ZeroZ;
        leg.a_pos = usize::MAX;
        self.sum_a_current = self.sum_a_current.saturating_sub(cur_val);
        self.w_a_sum = self.w_a_sum.saturating_sub(u128::from(cap_bps));
        if let Some(last_slot) = self.a_list.pop()
            && pos < self.a_list.len()
        {
            if let Some(slot) = self.a_list.get_mut(pos) {
                *slot = last_slot;
            }
            if let Some(moved) = self.active.get_mut(last_slot) {
                moved.a_pos = pos;
            }
        }
    }

    fn apply_event(&mut self, ev: CapEvent) -> Result<(), CompoundSweepError> {
        match ev.kind {
            CapEventKind::UToA => {
                if let Some(leg) = self.active.get(ev.leg_slot) {
                    self.sum_u_alloc = self.sum_u_alloc.saturating_sub(leg.upper_bound);
                }
                self.add_to_linear(ev.leg_slot)?;
            }
            CapEventKind::UToZ => {
                if let Some(leg) = self.active.get_mut(ev.leg_slot) {
                    self.sum_u_alloc = self.sum_u_alloc.saturating_sub(leg.upper_bound);
                    leg.state = CapLegState::ZeroZ;
                }
            }
            CapEventKind::AToZ => {
                self.remove_from_linear(ev.leg_slot);
            }
        }
        Ok(())
    }

    fn slope_one_period_lcm(&self) -> u64 {
        let mut period_lcm: u64 = 1;
        for &slot in &self.a_list {
            if let Some(leg) = self.active.get(slot) {
                period_lcm = lcm_bps_divisor(period_lcm, bps_exact_period(leg.cap_bps));
                if period_lcm == COMPOUND_BPS_SCALE {
                    break;
                }
            }
        }
        // Every per-leg period `10_000 / gcd(10_000, w_i)` divides `10_000`, so their LCM divides
        // `10_000` and always satisfies `1 <= period_lcm <= 10_000`.
        debug_assert!(
            (1..=COMPOUND_BPS_SCALE).contains(&period_lcm),
            "slope-1 period LCM must divide 10_000"
        );
        period_lcm
    }

    fn eval_exact_s(&self, t: U256, pos_const: U256) -> Result<U256, CompoundSweepError> {
        let div_rem = BpsDivRem::new(t);
        let mut s_t = pos_const;
        for &slot in &self.a_list {
            if let Some(leg) = self.active.get(slot) {
                let max_post = mul_bps_down_fast(div_rem, leg.cap_bps)?;
                let a_i = max_post
                    .saturating_sub(leg.current_value)
                    .min(leg.upper_bound);
                s_t = s_t.checked_add(a_i).ok_or(CompoundSweepError::Overflow)?;
            }
        }
        Ok(s_t)
    }
}

/// Fallback Knaster-Tarski solver used only if a direct caller supplies synthetic `max_weight_bps >
/// 10_000` (which `plan_compound_sweep` rejects up front). Preserves `eval_leg_cap_alloc` parity.
fn solve_greatest_cap_fixed_point_over_bps_fallback(
    allocs: &mut [U256],
    legs: &[CompoundSweepLeg],
    total_current: U256,
    min_economic_leg: U256,
) -> Result<(), CompoundSweepError> {
    loop {
        let mut total_u = U256::ZERO;
        for amt in allocs.iter_mut() {
            if !amt.is_zero() && *amt < min_economic_leg {
                *amt = U256::ZERO;
            }
            total_u = total_u
                .checked_add(*amt)
                .ok_or(CompoundSweepError::Overflow)?;
        }
        if total_u.is_zero() {
            return Ok(());
        }
        let upper_bounds = Vec::from(&*allocs);
        let mut t = total_current
            .checked_add(total_u)
            .ok_or(CompoundSweepError::Overflow)?;
        let mut a_vals = vec![U256::ZERO; allocs.len()];
        loop {
            let mut s_t = total_current;
            for ((leg, &u_i), slot) in legs.iter().zip(upper_bounds.iter()).zip(a_vals.iter_mut()) {
                let a_i = eval_leg_cap_alloc(t, leg, u_i)?;
                *slot = a_i;
                s_t = s_t.checked_add(a_i).ok_or(CompoundSweepError::Overflow)?;
            }
            if s_t >= t {
                allocs.copy_from_slice(&a_vals);
                break;
            }
            t = s_t;
        }
        let mut dropped_any = false;
        for amt in allocs.iter_mut() {
            if !amt.is_zero() && *amt < min_economic_leg {
                *amt = U256::ZERO;
                dropped_any = true;
            }
        }
        if !dropped_any {
            return Ok(());
        }
    }
}

/// Solves the exact Knaster-Tarski greatest fixed point of the monotone thresholded cap operator
/// `S_b(T) = total_current + sum_i b_i(T)` where `b_i(T) = a_i(T)` if `a_i(T) >= floor` else `0`
/// (`floor = max(1, min_economic_leg)`), in `O(K log K)` over the `K` funded legs (`#458`, `#465`).
#[expect(
    clippy::too_many_lines,
    reason = "single-pass monotonic event sweep with O(K) fast-path, O(1) sandwich bounds, and exact O(1) slope-1 modulo jump"
)]
fn solve_greatest_cap_fixed_point_with_floor(
    allocs: &mut [U256],
    legs: &[CompoundSweepLeg],
    total_current: U256,
    min_economic_leg: U256,
) -> Result<(), CompoundSweepError> {
    let bps_scale_u256 = U256::from(COMPOUND_BPS_SCALE);
    let mut total_u = U256::ZERO;
    let mut funded_count = 0usize;
    let mut has_over_bps = false;

    for (leg, amt) in legs.iter().zip(allocs.iter_mut()) {
        if !amt.is_zero() && *amt < min_economic_leg {
            *amt = U256::ZERO;
        }
        if !amt.is_zero() {
            total_u = total_u
                .checked_add(*amt)
                .ok_or(CompoundSweepError::Overflow)?;
            funded_count = funded_count.saturating_add(1);
            if leg.max_weight_bps > bps_scale_u256 {
                has_over_bps = true;
            }
        }
    }
    if total_u.is_zero() {
        return Ok(());
    }
    if has_over_bps {
        return solve_greatest_cap_fixed_point_over_bps_fallback(
            allocs,
            legs,
            total_current,
            min_economic_leg,
        );
    }

    let t_start = total_current
        .checked_add(total_u)
        .ok_or(CompoundSweepError::Overflow)?;

    // O(K) zero-allocation fast-path: since `a_i(t_start) <= u_i` and every funded leg already
    // satisfies `u_i >= min_economic_leg`, `t_start` is a fixed point iff every funded leg is
    // saturated (`a_i(t_start) == u_i`).
    let init_div = BpsDivRem::new(t_start);
    let mut all_saturated = true;
    for (leg, &u_i) in legs.iter().zip(allocs.iter()) {
        if u_i.is_zero() {
            continue;
        }
        let cap_bps = u64::try_from(leg.max_weight_bps).unwrap_or(COMPOUND_BPS_SCALE);
        if cap_bps == 0 {
            all_saturated = false;
            break;
        }
        let max_post = mul_bps_down_fast(init_div, cap_bps)?;
        let a_i = max_post.saturating_sub(leg.current_value).min(u_i);
        if a_i < u_i {
            all_saturated = false;
            break;
        }
    }
    if all_saturated {
        return Ok(());
    }

    let floor = min_economic_leg.max(U256::from(1u64));
    let mut sweep = CapSweepState {
        active: Vec::with_capacity(funded_count),
        a_list: Vec::with_capacity(funded_count),
        sum_u_alloc: U256::ZERO,
        sum_a_current: U256::ZERO,
        w_a_sum: 0,
    };
    let mut events: Vec<CapEvent> = Vec::with_capacity(funded_count.saturating_mul(2));

    for (orig_idx, (leg, amt)) in legs.iter().zip(allocs.iter_mut()).enumerate() {
        let u_i = *amt;
        if u_i.is_zero() {
            continue;
        }
        let cap_bps = u64::try_from(leg.max_weight_bps).unwrap_or(COMPOUND_BPS_SCALE);
        if cap_bps == 0 {
            *amt = U256::ZERO;
            continue;
        }
        let bp_z = compute_cap_breakpoint(leg.current_value, floor, cap_bps, t_start);
        let CapBreakpoint::BelowStart(z_bp) = bp_z else {
            // Already below `floor` at `t_start`; monotone so it stays 0 for all `t <= t_start`.
            *amt = U256::ZERO;
            continue;
        };
        let bp_u = compute_cap_breakpoint(leg.current_value, u_i, cap_bps, t_start);
        let leg_slot = sweep.active.len();
        match bp_u {
            CapBreakpoint::AtOrAboveStart => {
                sweep.active.push(ActiveCapLeg {
                    orig_idx,
                    current_value: leg.current_value,
                    upper_bound: u_i,
                    cap_bps,
                    state: CapLegState::LinearA,
                    a_pos: usize::MAX,
                });
                sweep.add_to_linear(leg_slot)?;
                if z_bp >= total_current {
                    events.push(CapEvent {
                        bp: z_bp,
                        leg_slot,
                        kind: CapEventKind::AToZ,
                    });
                }
            }
            CapBreakpoint::BelowStart(u_bp) => {
                sweep.active.push(ActiveCapLeg {
                    orig_idx,
                    current_value: leg.current_value,
                    upper_bound: u_i,
                    cap_bps,
                    state: CapLegState::SaturatedU,
                    a_pos: usize::MAX,
                });
                sweep.sum_u_alloc = sweep
                    .sum_u_alloc
                    .checked_add(u_i)
                    .ok_or(CompoundSweepError::Overflow)?;
                if u_bp == z_bp {
                    if u_bp >= total_current {
                        events.push(CapEvent {
                            bp: u_bp,
                            leg_slot,
                            kind: CapEventKind::UToZ,
                        });
                    }
                } else {
                    if u_bp >= total_current {
                        events.push(CapEvent {
                            bp: u_bp,
                            leg_slot,
                            kind: CapEventKind::UToA,
                        });
                    }
                    if z_bp >= total_current {
                        events.push(CapEvent {
                            bp: z_bp,
                            leg_slot,
                            kind: CapEventKind::AToZ,
                        });
                    }
                }
            }
        }
    }

    if sweep.active.is_empty() {
        return Ok(());
    }

    // Descending by breakpoint; ties process `AToZ` before `UToA` to keep `sum_a_current` minimal.
    events.sort_unstable_by(|a, b| {
        b.bp.cmp(&a.bp)
            .then_with(|| a.kind.tie_rank().cmp(&b.kind.tie_rank()))
    });

    let bps_scale_128 = u128::from(COMPOUND_BPS_SCALE);
    let mut ev_idx = 0usize;
    let mut t = t_start;

    loop {
        while let Some(&ev) = events.get(ev_idx)
            && ev.bp >= t
        {
            sweep.apply_event(ev)?;
            ev_idx = ev_idx.saturating_add(1);
        }

        // At `t == total_current`, non-negativity of `b_i` guarantees `S_b(t) >= t`.
        if t == total_current {
            break;
        }

        let next_bp = events.get(ev_idx).map_or(total_current, |ev| ev.bp);
        let pos_const = total_current
            .checked_add(sweep.sum_u_alloc)
            .ok_or(CompoundSweepError::Overflow)?;
        let lin_upper = mul_bps_sum_down_wide(t, sweep.w_a_sum);
        let s_upper_512 =
            (U512::from(pos_const) + lin_upper).saturating_sub(U512::from(sweep.sum_a_current));
        let floor_slack = sweep.a_list.len().saturating_sub(1);
        let s_lower_512 = s_upper_512.saturating_sub(U512::from(floor_slack));
        let t_512 = U512::from(t);

        if s_lower_512 >= t_512 {
            break;
        }

        if s_upper_512 < t_512 {
            let s_upper = u512_to_u256(s_upper_512).unwrap_or(t);
            match sweep.w_a_sum.cmp(&bps_scale_128) {
                std::cmp::Ordering::Less => {
                    if pos_const < sweep.sum_a_current {
                        t = s_upper.min(next_bp);
                    } else {
                        let base_const = pos_const.saturating_sub(sweep.sum_a_current);
                        let denom = bps_scale_128.saturating_sub(sweep.w_a_sum);
                        let t_lin = compute_linear_intercept_bound(base_const, denom, t);
                        t = s_upper.min(next_bp.max(t_lin));
                    }
                }
                std::cmp::Ordering::Equal => {
                    t = s_upper.min(next_bp);
                }
                std::cmp::Ordering::Greater => {
                    t = s_upper;
                }
            }
            continue;
        }

        // Exact O(1) slope-1 modulo jump: when `w_a_sum == 10_000` and `pos_const == sum_a_current`
        // (`base_const == 0`), for every `x` in the constant-regime interval `(next_bp, t]`,
        // `S_b(x) = sum_{i in A} floor(x * w_i / 10_000) == x` iff `10_000 | (x * w_i)` for every
        // `i in A`, i.e., iff `L | x` where `L = lcm_i(10_000 / gcd(10_000, w_i))`. Hence no fixed
        // point can exist in `(max(next_bp, t - t % L), t]`, and clamping at `next_bp` guarantees
        // we never jump past a regime-changing breakpoint inside `(t - t % L, t)`.
        if sweep.w_a_sum == bps_scale_128 && pos_const == sweep.sum_a_current {
            let period_lcm = sweep.slope_one_period_lcm();
            let rem = u128::try_from(t).map_or_else(
                |_| {
                    let (_, r_u256) = t.div_rem(U256::from(period_lcm));
                    u64::try_from(r_u256).unwrap_or(0)
                },
                |t_128| u64::try_from(t_128 % u128::from(period_lcm)).unwrap_or(0),
            );
            if rem == 0 {
                break;
            }
            let t_mod = t.saturating_sub(U256::from(rem));
            t = t_mod.max(next_bp);
            continue;
        }

        let s_t = sweep.eval_exact_s(t, pos_const)?;
        if s_t >= t {
            break;
        }
        if sweep.w_a_sum < bps_scale_128 {
            if pos_const < sweep.sum_a_current {
                t = s_t.min(next_bp);
            } else {
                let base_const = pos_const.saturating_sub(sweep.sum_a_current);
                let denom = bps_scale_128.saturating_sub(sweep.w_a_sum);
                let t_lin = compute_linear_intercept_bound(base_const, denom, t);
                t = s_t.min(next_bp.max(t_lin));
            }
        } else {
            t = s_t;
        }
    }

    let final_div = BpsDivRem::new(t);
    for leg in &sweep.active {
        let val = match leg.state {
            CapLegState::SaturatedU => leg.upper_bound,
            CapLegState::ZeroZ => U256::ZERO,
            CapLegState::LinearA => {
                let max_post = mul_bps_down_fast(final_div, leg.cap_bps)?;
                max_post
                    .saturating_sub(leg.current_value)
                    .min(leg.upper_bound)
            }
        };
        if let Some(slot) = allocs.get_mut(leg.orig_idx) {
            *slot = val;
        }
    }
    Ok(())
}

/// Enforces every funded leg's `max_weight_bps` concentration cap against the **actual**
/// post-sweep portfolio total (`total_current + sum(allocs)`) via exact breakpoint-clamped
/// Knaster-Tarski greatest fixed-point iteration while preserving the `min_economic_leg` floor
/// (`#458`, `#465`).
fn enforce_exact_post_sweep_caps(
    allocs: &mut [U256],
    legs: &[CompoundSweepLeg],
    total_current: U256,
    min_economic_leg: U256,
) -> Result<(), CompoundSweepError> {
    solve_greatest_cap_fixed_point_with_floor(allocs, legs, total_current, min_economic_leg)
}

/// Test-only brute-force Knaster-Tarski reference matching the original fixed-point spec.
#[cfg(test)]
fn solve_greatest_cap_fixed_point_ref(
    allocs: &mut [U256],
    legs: &[CompoundSweepLeg],
    total_current: U256,
) -> Result<(), CompoundSweepError> {
    let upper_bounds = Vec::from(&*allocs);
    let mut total_u = U256::ZERO;
    for &u_i in &upper_bounds {
        total_u = total_u
            .checked_add(u_i)
            .ok_or(CompoundSweepError::Overflow)?;
    }
    if total_u.is_zero() {
        return Ok(());
    }
    let mut t = total_current
        .checked_add(total_u)
        .ok_or(CompoundSweepError::Overflow)?;
    let mut a_vals = vec![U256::ZERO; allocs.len()];
    loop {
        let mut s_t = total_current;
        for ((leg, &u_i), slot) in legs.iter().zip(upper_bounds.iter()).zip(a_vals.iter_mut()) {
            let a_i = eval_leg_cap_alloc(t, leg, u_i)?;
            *slot = a_i;
            s_t = s_t.checked_add(a_i).ok_or(CompoundSweepError::Overflow)?;
        }
        if s_t >= t {
            allocs.copy_from_slice(&a_vals);
            return Ok(());
        }
        t = s_t;
    }
}

#[cfg(test)]
fn enforce_exact_post_sweep_caps_ref(
    allocs: &mut [U256],
    legs: &[CompoundSweepLeg],
    total_current: U256,
    min_economic_leg: U256,
) -> Result<(), CompoundSweepError> {
    loop {
        for amt in allocs.iter_mut() {
            if !amt.is_zero() && *amt < min_economic_leg {
                *amt = U256::ZERO;
            }
        }
        solve_greatest_cap_fixed_point_ref(allocs, legs, total_current)?;
        let mut dropped_any = false;
        for amt in allocs.iter_mut() {
            if !amt.is_zero() && *amt < min_economic_leg {
                *amt = U256::ZERO;
                dropped_any = true;
            }
        }
        if !dropped_any {
            return Ok(());
        }
    }
}

#[cfg(test)]
fn make_cap_test_leg(i: usize, cur: U256, tgt: u64, cap: u64, apy: u64) -> CompoundSweepLeg {
    CompoundSweepLeg {
        id: format!("leg_{i}"),
        current_value: cur,
        target_weight_bps: U256::from(tgt),
        max_weight_bps: U256::from(cap),
        net_apy_bps: U256::from(apy),
    }
}

#[test]
fn knaster_tarski_slope_one_trap_5001_4999_matches_reference() {
    let legs = vec![
        make_cap_test_leg(0, U256::from(100_000u64), 5000, 5001, 900),
        make_cap_test_leg(1, U256::from(100_000u64), 5000, 4999, 800),
    ];
    let mut got = vec![U256::from(5_001u64), U256::from(4_998u64)];
    let mut want = got.clone();
    let total_current = U256::from(200_000u64);

    assert_eq!(
        enforce_exact_post_sweep_caps(&mut got, &legs, total_current, U256::ZERO),
        Ok(()),
        "fast solver must succeed on slope-1 [5001, 4999]"
    );
    assert_eq!(
        enforce_exact_post_sweep_caps_ref(&mut want, &legs, total_current, U256::ZERO),
        Ok(()),
        "reference solver must succeed on slope-1 [5001, 4999]"
    );

    assert_eq!(got, want, "slope-1 [5001, 4999] must match reference");
    assert_eq!(
        got,
        vec![U256::from(40u64), U256::ZERO],
        "greatest fixed point at T=200_040 leaves leg 0 at 40 and leg 1 at 0"
    );
}

#[test]
fn knaster_tarski_slope_one_event_breakpoint_strictly_inside_modulo_jump_interval() {
    // At T = 209_999, both legs are in A with w_a_sum = 10_000, base_const = 0, L = 10_000,
    // so T - T % L = 200_000. Leg 1 enters Z at bp = floor((102_501 * 10_000 - 1) / 4999) =
    // 205_043, which lies strictly inside (200_000, 209_999), and the true greatest fixed point
    // is T* = 205_041 > 200_000.
    let legs = vec![
        make_cap_test_leg(0, U256::from(97_500u64), 5000, 5001, 900),
        make_cap_test_leg(1, U256::from(102_500u64), 5000, 4999, 800),
    ];
    let mut got = vec![U256::from(7_520u64), U256::from(2_479u64)];
    let mut want = got.clone();
    let total_current = U256::from(200_000u64);

    assert_eq!(
        enforce_exact_post_sweep_caps(&mut got, &legs, total_current, U256::ZERO),
        Ok(()),
        "fast solver must succeed on interior breakpoint slope-1 case"
    );
    assert_eq!(
        enforce_exact_post_sweep_caps_ref(&mut want, &legs, total_current, U256::ZERO),
        Ok(()),
        "reference solver must succeed on interior breakpoint slope-1 case"
    );

    assert_eq!(
        got, want,
        "slope-1 jump must stop at interior breakpoint and find T* = 205_041"
    );
    let post_total = total_current
        + got.first().copied().unwrap_or(U256::ZERO)
        + got.get(1).copied().unwrap_or(U256::ZERO);
    assert_eq!(
        post_total,
        U256::from(205_041u64),
        "post total must equal T* = 205_041 strictly above T - T % L = 200_000"
    );
}

#[test]
fn knaster_tarski_u256_above_u128_max_fallback_exact_parity() {
    let big_base = U256::from(1u64) << 140usize;
    let big_delta = U256::from(1u64) << 132usize;
    // Slope-1 trap above u128::MAX
    let legs_slope1 = vec![
        make_cap_test_leg(0, big_base, 5000, 5001, 900),
        make_cap_test_leg(1, big_base, 5000, 4999, 800),
    ];
    let total_cur = big_base + big_base;
    let mut got_s1 = vec![U256::from(5_555u64), U256::from(4_444u64)];
    let mut want_s1 = got_s1.clone();
    assert_eq!(
        enforce_exact_post_sweep_caps(&mut got_s1, &legs_slope1, total_cur, U256::ZERO),
        Ok(()),
        "big slope-1 fast solver must succeed"
    );
    assert_eq!(
        enforce_exact_post_sweep_caps_ref(&mut want_s1, &legs_slope1, total_cur, U256::ZERO),
        Ok(()),
        "big slope-1 reference solver must succeed"
    );
    assert_eq!(
        got_s1, want_s1,
        "U256 > u128::MAX slope-1 must match reference"
    );

    // Linear contraction + min_economic_leg cascade above u128::MAX (near 2^200)
    let huge = U256::from(1u64) << 200usize;
    let legs_huge = vec![
        make_cap_test_leg(0, huge, 4000, 3500, 900),
        make_cap_test_leg(1, huge + big_delta, 3000, 3200, 800),
        make_cap_test_leg(2, huge * U256::from(2u64), 3000, 2800, 700),
    ];
    let total_huge = huge * U256::from(4u64) + big_delta;
    let reward_huge = huge / U256::from(4u64);
    let min_leg = big_delta / U256::from(8u64);
    let mut got_h = vec![
        reward_huge / U256::from(3u64),
        reward_huge / U256::from(3u64),
        reward_huge / U256::from(3u64),
    ];
    let mut want_h = got_h.clone();
    assert_eq!(
        enforce_exact_post_sweep_caps(&mut got_h, &legs_huge, total_huge, min_leg),
        Ok(()),
        "huge cascade fast solver must succeed"
    );
    assert_eq!(
        enforce_exact_post_sweep_caps_ref(&mut want_h, &legs_huge, total_huge, min_leg),
        Ok(()),
        "huge cascade reference solver must succeed"
    );
    assert_eq!(
        got_h, want_h,
        "U256 > u128::MAX cascade must match reference"
    );
}

#[test]
fn knaster_tarski_min_economic_leg_cascade_and_weight_edges() {
    // Defensive gcd/lcm period invariants for w == 0, 10_000, > 10_000, and arbitrary divisors
    assert_eq!(gcd_u64(10_000, 0), 10_000, "gcd(10_000, 0) == 10_000");
    assert_eq!(bps_exact_period(0), 1, "w == 0 period must be 1");
    assert_eq!(
        bps_exact_period(COMPOUND_BPS_SCALE),
        1,
        "w == 10_000 period must be 1"
    );
    assert_eq!(
        bps_exact_period(COMPOUND_BPS_SCALE + 5001),
        10_000,
        "w > 10_000 period wraps mod 10_000"
    );
    for w in [
        0u64, 1, 2, 5, 25, 100, 250, 500, 4999, 5000, 5001, 10_000, 15_000,
    ] {
        let p = bps_exact_period(w);
        assert!(
            (1..=COMPOUND_BPS_SCALE).contains(&p) && COMPOUND_BPS_SCALE.is_multiple_of(p),
            "period {p} for w={w} must divide 10_000"
        );
        let l = lcm_bps_divisor(25, p);
        assert!(
            (1..=COMPOUND_BPS_SCALE).contains(&l) && COMPOUND_BPS_SCALE.is_multiple_of(l),
            "lcm {l} must divide 10_000"
        );
    }

    // Mixed w == 0, w == 10_000, exact U->Z boundary (u_i == min_economic_leg), and cascade
    let legs = vec![
        make_cap_test_leg(0, U256::from(10_000u64), 2500, 0, 900),
        make_cap_test_leg(1, U256::from(10_000u64), 2500, 10_000, 850),
        make_cap_test_leg(2, U256::from(10_000u64), 2500, 3_500, 800),
        make_cap_test_leg(3, U256::from(10_000u64), 2500, 2_900, 750),
        make_cap_test_leg(4, U256::from(10_000u64), 2500, 2_500, 700),
    ];
    let total_current = U256::from(50_000u64);
    let min_leg = U256::from(2_000u64);
    let mut got = vec![
        U256::from(5_000u64),
        U256::from(2_000u64),
        U256::from(8_000u64),
        U256::from(4_000u64),
        U256::from(2_000u64),
    ];
    let mut want = got.clone();

    assert_eq!(
        enforce_exact_post_sweep_caps(&mut got, &legs, total_current, min_leg),
        Ok(()),
        "edge cascade fast solver must succeed"
    );
    assert_eq!(
        enforce_exact_post_sweep_caps_ref(&mut want, &legs, total_current, min_leg),
        Ok(()),
        "edge cascade reference solver must succeed"
    );
    assert_eq!(
        got, want,
        "w==0 / w==10_000 / min_economic_leg cascade must match reference"
    );
    assert_eq!(
        got.first().copied(),
        Some(U256::ZERO),
        "w==0 leg must be zeroed"
    );
}

#[test]
fn knaster_tarski_deterministic_300_case_differential_vs_reference() {
    // Deterministic SplitMix64 PRNG so every CI run checks the exact same 300 adversarial cases
    // spanning slope-1 traps, interior breakpoints, cascades, w==0/10_000, and U256 > u128::MAX.
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for case in 0..300usize {
        let n = 1 + usize::try_from(next_u64() % 14).unwrap_or(1);
        let force_slope1 = case.is_multiple_of(5) && n >= 2;
        let force_huge = case.is_multiple_of(17);
        let scale_shift: usize = if force_huge {
            135
        } else if case.is_multiple_of(7) {
            0
        } else {
            usize::try_from(next_u64() % 24).unwrap_or(0)
        };

        let mut legs = Vec::with_capacity(n);
        let mut init_allocs = Vec::with_capacity(n);
        let mut total_current = U256::ZERO;

        let mut rem_bps = COMPOUND_BPS_SCALE;
        for i in 0..n {
            let cur_raw = next_u64() % 50_000;
            let cur = U256::from(cur_raw) << scale_shift;
            total_current = total_current.saturating_add(cur);

            let cap = if force_slope1 && i < 2 {
                if i == 0 {
                    let c = 1 + (next_u64() % 9_999);
                    rem_bps = COMPOUND_BPS_SCALE.saturating_sub(c);
                    c
                } else {
                    rem_bps
                }
            } else {
                match next_u64() % 12 {
                    0 => 0,
                    1 => COMPOUND_BPS_SCALE,
                    _ => 1 + (next_u64() % COMPOUND_BPS_SCALE),
                }
            };

            let u_raw = if next_u64().is_multiple_of(6) {
                0
            } else {
                1 + (next_u64() % 25_000)
            };
            let u_val = U256::from(u_raw) << scale_shift;
            legs.push(make_cap_test_leg(
                i,
                cur,
                1000,
                cap,
                500 + u64::try_from(i).unwrap_or(0),
            ));
            init_allocs.push(u_val);
        }

        let min_leg = if next_u64().is_multiple_of(3) {
            U256::ZERO
        } else {
            U256::from(1 + (next_u64() % 5_000)) << scale_shift
        };

        let mut got = init_allocs.clone();
        let mut want = init_allocs;
        let r_got = enforce_exact_post_sweep_caps(&mut got, &legs, total_current, min_leg);
        let r_want = enforce_exact_post_sweep_caps_ref(&mut want, &legs, total_current, min_leg);
        assert_eq!(r_got, r_want, "case {case}: error mismatch");
        assert_eq!(got, want, "case {case}: alloc mismatch");

        if !force_huge && case < 40 {
            let mode = [
                CompoundSweepMode::UnderweightRebalance,
                CompoundSweepMode::Proportional,
                CompoundSweepMode::HighestApy,
                CompoundSweepMode::PerPosition,
            ]
            .get(case % 4)
            .copied()
            .unwrap_or(CompoundSweepMode::HighestApy);
            let reward = U256::from(1 + (next_u64() % 50_000));
            let gas = U256::from(next_u64() % 50);
            let plan_res = plan_compound_sweep(reward, gas, U256::from(100u64), n, mode, &legs);
            assert!(plan_res.is_ok(), "case {case}: sweep must succeed");
            if let Ok(plan) = plan_res {
                assert_eq!(
                    plan.total_allocated + plan.unallocated_dust,
                    reward,
                    "case {case}: conservation violated"
                );
            }
        }
    }
}

fn top_up_selected_legs(
    allocs: &mut [U256],
    headrooms: &[U256],
    order: &[usize],
    remaining: &mut U256,
) {
    for &idx in order {
        if remaining.is_zero() {
            break;
        }
        let Some(cur) = allocs.get_mut(idx) else {
            continue;
        };
        if cur.is_zero() {
            continue;
        }
        let room = headrooms
            .get(idx)
            .copied()
            .unwrap_or(U256::ZERO)
            .saturating_sub(*cur);
        let add = (*remaining).min(room);
        if !add.is_zero() {
            *cur = cur.saturating_add(add);
            *remaining = remaining.saturating_sub(add);
        }
    }
}

/// Overflow-proof 576-bit unsigned accumulator (`hi * 2^512 + lo`) for exact integer waterfill
/// pruning bounds without floating-point arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct U576 {
    hi: u64,
    lo: U512,
}

impl U576 {
    const ZERO: Self = Self {
        hi: 0,
        lo: U512::ZERO,
    };

    const fn from_u512(lo: U512) -> Self {
        Self { hi: 0, lo }
    }

    const fn add_u512(&mut self, rhs: U512) {
        let (sum, carry) = self.lo.overflowing_add(rhs);
        self.lo = sum;
        if carry {
            self.hi = self.hi.saturating_add(1);
        }
    }
}

/// Exact `floor(a * b / d)` with a zero-overhead `u128` fast path when all operands fit in `u64`.
#[inline]
fn mul_div_down_exact(a: U256, b: U256, d: U256) -> Result<U256, CompoundSweepError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    let [d0, d1, d2, d3] = *d.as_limbs();
    if (a1 | a2 | a3 | b1 | b2 | b3 | d1 | d2 | d3) == 0 && d0 != 0 {
        let q = (u128::from(a0) * u128::from(b0)) / u128::from(d0);
        if let Ok(q64) = u64::try_from(q) {
            return Ok(U256::from(q64));
        }
    }
    checked_mul_div_u256(
        [a0, a1, a2, a3],
        [b0, b1, b2, b3],
        [d0, d1, d2, d3],
        Rounding::Down,
    )
    .map(U256::from_limbs)
    .map_err(|_| CompoundSweepError::Overflow)
}

/// Reusable scratch buffers for zero-allocation-per-round proportional waterfill.
struct WaterfillScratch {
    alloc_buf: Vec<U256>,
    uncapped: Vec<usize>,
}

impl WaterfillScratch {
    fn with_capacity(cap: usize) -> Self {
        Self {
            alloc_buf: Vec::with_capacity(cap),
            uncapped: Vec::with_capacity(cap),
        }
    }
}

/// Unconditional upper bound on the number of waterfill rounds `R_+` in which the tail leg
/// `active[k - 1]` receives `floor(B_r * w_{k-1} / W_r) >= 1` up to and including the first round
/// reaching `min_leg`.
///
/// In every such round before the final round, `W_{r+1} * B_{r+1} < (9 / 16) * W_r * B_r`, while
/// at the final round `W_{r*} * B_{r*} >= w_{k-1}`. Since `log2(16 / 9) > 83 / 100`,
/// `R_+ <= 1 + floor(net_bits * 100 / 83)` and trivially `R_+ <= min(k, min_leg)`.
fn waterfill_positive_rounds_upper_bound(
    weight_sum: U256,
    reward_pool: U256,
    w_last: U256,
    min_leg: U256,
    k: usize,
) -> u64 {
    let sum_weight_bits = u64::try_from(weight_sum.bit_len()).unwrap_or(256);
    let pool_bits = u64::try_from(reward_pool.bit_len()).unwrap_or(256);
    let tail_weight_bits = u64::try_from(w_last.bit_len()).unwrap_or(1);
    let net_bits = sum_weight_bits
        .saturating_add(pool_bits)
        .saturating_sub(tail_weight_bits)
        .saturating_add(1);
    let pot_bound = 1u64.saturating_add(net_bits.saturating_mul(100) / 83);
    let k_u64 = u64::try_from(k).unwrap_or(u64::MAX);
    let m_u64 = u64::try_from(min_leg).unwrap_or(u64::MAX);
    pot_bound.min(k_u64).min(m_u64)
}

/// Precomputed prefix metadata over `active` sorted in exact canonical reverse-drop / dust order
/// `(weight DESC, id ASC)` with unique `(weight, id)` pairs.
struct SweepPrefixCtx<'a> {
    reward_pool: U256,
    min_leg: U256,
    active: &'a [usize],
    weights: &'a [U256],
    headrooms: &'a [U256],
    prefix_w: &'a [U256],
    min_ratio_pos: &'a [usize],
    prefix_h_ok_len: usize,
}

impl SweepPrefixCtx<'_> {
    #[inline]
    fn weight_at(&self, pos: usize) -> U256 {
        self.active
            .get(pos)
            .and_then(|&idx| self.weights.get(idx))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    #[inline]
    fn headroom_at(&self, pos: usize) -> U256 {
        self.active
            .get(pos)
            .and_then(|&idx| self.headrooms.get(idx))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    #[inline]
    fn prefix_weight(&self, k: usize) -> U256 {
        self.prefix_w.get(k).copied().unwrap_or(U256::ZERO)
    }

    /// Exact `O(1)` test for whether zero legs in `active[..k]` hit their headroom cap in Round 1.
    #[inline]
    fn no_cap_round1(&self, k: usize) -> bool {
        let Some(pos) = k
            .checked_sub(1)
            .and_then(|i| self.min_ratio_pos.get(i).copied())
        else {
            return true;
        };
        let w_min = self.weight_at(pos);
        let h_min = self.headroom_at(pos);
        let w_sum = self.prefix_weight(k);
        U512::from(self.reward_pool) * U512::from(w_min) < U512::from(h_min) * U512::from(w_sum)
    }

    /// Exact `O(1)` decision of whether `active[..k]` has zero sub-dust legs when `no_cap_round1(k)`
    /// holds (single-round waterfill plus deterministic tail dust saturation).
    #[inline]
    fn no_cap_prefix_passes(&self, k: usize) -> bool {
        if k <= self.prefix_h_ok_len {
            return true;
        }
        let Some(last_pos) = k.checked_sub(1) else {
            return false;
        };
        let w_last = self.weight_at(last_pos);
        let w_sum = self.prefix_weight(k);
        U512::from(self.reward_pool) * U512::from(w_last)
            >= U512::from(self.min_leg) * U512::from(w_sum)
    }

    /// Monotone exact necessary condition for prefix `active[..k]` to satisfy `amt(last) >= min_leg`
    /// under a uniform per-leg rounding-loss upper bound `c_loss < min_leg`:
    /// `sum_{i=0..k} min(h_i * w_{k-1}, min_leg * w_i) <= (reward_pool + (k - 1) * c_loss) * w_{k-1}`.
    fn loose_g_feasible(&self, k: usize, c_loss: u64) -> bool {
        let Some(last_pos) = k.checked_sub(1) else {
            return true;
        };
        let w_last = self.weight_at(last_pos);
        let w_first = self.weight_at(0);
        let k_minus_1 = u64::try_from(last_pos).unwrap_or(u64::MAX);

        if let (Ok(b64), Ok(m64), Ok(wl64), Ok(_w0_64)) = (
            u64::try_from(self.reward_pool),
            u64::try_from(self.min_leg),
            u64::try_from(w_last),
            u64::try_from(w_first),
        ) {
            let rhs_opt = u128::from(k_minus_1)
                .checked_mul(u128::from(c_loss))
                .and_then(|extra| u128::from(b64).checked_add(extra))
                .and_then(|budget| budget.checked_mul(u128::from(wl64)));
            if let Some(rhs_u128) = rhs_opt {
                let wl128 = u128::from(wl64);
                let m128 = u128::from(m64);
                let mut lhs_u128 = 0u128;
                for pos in 0..k {
                    let wi = u64::try_from(self.weight_at(pos)).unwrap_or(u64::MAX);
                    let mw = m128 * u128::from(wi);
                    let hi = self.headroom_at(pos);
                    let term = u128::try_from(hi)
                        .ok()
                        .and_then(|h128| h128.checked_mul(wl128))
                        .map_or(mw, |hw| hw.min(mw));
                    let Some(next) = lhs_u128.checked_add(term) else {
                        return false;
                    };
                    if next > rhs_u128 {
                        return false;
                    }
                    lhs_u128 = next;
                }
                return true;
            }
        }

        let tail_w_512 = U512::from(w_last);
        let min_leg_512 = U512::from(self.min_leg);
        let mut rhs = U576::from_u512(U512::from(self.reward_pool) * tail_w_512);
        let loss_scale = U512::from(u128::from(k_minus_1) * u128::from(c_loss));
        rhs.add_u512(loss_scale * tail_w_512);
        let mut lhs = U576::ZERO;
        for pos in 0..k {
            let weight_512 = U512::from(self.weight_at(pos));
            let cap_512 = U512::from(self.headroom_at(pos));
            let term = (cap_512 * tail_w_512).min(min_leg_512 * weight_512);
            lhs.add_u512(term);
            if lhs > rhs {
                return false;
            }
        }
        true
    }

    /// Tight exact per-`k` necessary condition (using exact Round-1 share `q1 < min_leg` and
    /// `w_i % w_{k-1}` residue bounds) ruling out infeasible prefixes without running waterfill.
    fn tight_feasible(&self, k: usize, q1: U256) -> bool {
        let Some(last_pos) = k.checked_sub(1) else {
            return true;
        };
        let w_last = self.weight_at(last_pos);
        let w_first = self.weight_at(0);
        let w_sum = self.prefix_weight(k);
        let rem_q = self
            .min_leg
            .saturating_sub(q1)
            .saturating_sub(U256::from(1u64));
        let rmax =
            waterfill_positive_rounds_upper_bound(w_sum, self.reward_pool, w_last, self.min_leg, k);
        let rmax_before_rstar = rmax.saturating_sub(1);
        let rem_rounds_cap = if q1.is_zero() {
            rmax_before_rstar
        } else {
            rmax_before_rstar.saturating_sub(1)
        };
        let rem_rounds = rem_rounds_cap.min(u64::try_from(rem_q).unwrap_or(u64::MAX));

        if let (Ok(b64), Ok(m64), Ok(wl64), Ok(_w0_64), Ok(q1_64), Ok(rem_q64)) = (
            u64::try_from(self.reward_pool),
            u64::try_from(self.min_leg),
            u64::try_from(w_last),
            u64::try_from(w_first),
            u64::try_from(q1),
            u64::try_from(rem_q),
        ) && wl64 != 0
        {
            let wl128 = u128::from(wl64);
            let m128 = u128::from(m64);
            let q1_128 = u128::from(q1_64);
            let rem_q128 = u128::from(rem_q64);
            let rem_rounds_w = u128::from(rem_rounds) * wl128;
            let mut lhs_u128 = 0u128;
            let mut rhs_u128 = u128::from(b64) * wl128;
            let mut u128_valid = true;

            for pos in 0..k {
                let wi64 = u64::try_from(self.weight_at(pos)).unwrap_or(u64::MAX);
                let mw = m128 * u128::from(wi64);
                let hi = self.headroom_at(pos);
                let term = u128::try_from(hi)
                    .ok()
                    .and_then(|h128| h128.checked_mul(wl128))
                    .map_or(mw, |hw| hw.min(mw));
                let Some(next_lhs) = lhs_u128.checked_add(term) else {
                    u128_valid = false;
                    break;
                };
                lhs_u128 = next_lhs;
                if pos < last_pos {
                    let mod_w = wi64 % wl64;
                    if mod_w != 0 {
                        let mod_w128 = u128::from(mod_w);
                        let l1 = if q1_64 == 0 {
                            0u128
                        } else {
                            (q1_128 * mod_w128) % wl128
                        };
                        let l_rest = rem_rounds_w.min(rem_q128 * mod_w128);
                        let Some(next_rhs) = rhs_u128.checked_add(l1 + l_rest) else {
                            u128_valid = false;
                            break;
                        };
                        rhs_u128 = next_rhs;
                    }
                }
            }
            if u128_valid {
                return lhs_u128 <= rhs_u128;
            }
        }

        let tail_w_512 = U512::from(w_last);
        let min_leg_512 = U512::from(self.min_leg);
        let q1_512 = U512::from(q1);
        let rem_q_512 = U512::from(rem_q);
        let rem_rounds_w = U512::from(rem_rounds) * tail_w_512;
        let mut lhs = U576::ZERO;
        let mut rhs = U576::from_u512(U512::from(self.reward_pool) * tail_w_512);

        for pos in 0..k {
            let wi = self.weight_at(pos);
            let weight_512 = U512::from(wi);
            let cap_512 = U512::from(self.headroom_at(pos));
            lhs.add_u512((cap_512 * tail_w_512).min(min_leg_512 * weight_512));
            if pos < last_pos && !w_last.is_zero() {
                let mod_w = wi % w_last;
                if !mod_w.is_zero() {
                    let mod_w_512 = U512::from(mod_w);
                    if !q1.is_zero() {
                        rhs.add_u512((q1_512 * mod_w_512) % tail_w_512);
                    }
                    rhs.add_u512(rem_rounds_w.min(rem_q_512 * mod_w_512));
                }
            }
        }
        lhs <= rhs
    }

    /// Contracts upper bound `k_hi` using exact fixed-point `q_min` tightening and monotone
    /// exponential-backoff binary search on [`Self::loose_g_feasible`].
    fn contract_upper_bound(&self, mut k_hi: usize) -> Result<usize, CompoundSweepError> {
        for _ in 0..8usize {
            let Some(last_pos) = k_hi.checked_sub(1) else {
                return Ok(0);
            };
            let w_last = self.weight_at(last_pos);
            let w_sum = self.prefix_weight(k_hi);
            let q_min = mul_div_down_exact(self.reward_pool, w_last, w_sum)?;
            if q_min >= self.min_leg {
                return Ok(k_hi);
            }
            let rmax = waterfill_positive_rounds_upper_bound(
                w_sum,
                self.reward_pool,
                w_last,
                self.min_leg,
                k_hi,
            );
            let m_cap = if q_min.is_zero() {
                self.min_leg.saturating_sub(U256::from(1u64))
            } else {
                self.min_leg.saturating_sub(q_min)
            };
            let c_loss = rmax
                .saturating_sub(1)
                .min(u64::try_from(m_cap).unwrap_or(u64::MAX));
            if self.loose_g_feasible(k_hi, c_loss) {
                break;
            }

            let mut step = 1usize;
            let mut hi = last_pos;
            let mut lo = last_pos;
            while lo > 0 && !self.loose_g_feasible(lo, c_loss) {
                hi = lo.saturating_sub(1);
                lo = lo.saturating_sub(step);
                step = step.saturating_mul(2);
            }
            while lo < hi {
                let mid = lo.saturating_add((hi.saturating_sub(lo)).div_ceil(2));
                if self.loose_g_feasible(mid, c_loss) {
                    lo = mid;
                } else {
                    hi = mid.saturating_sub(1);
                }
            }
            if lo == k_hi {
                break;
            }
            k_hi = lo;
        }
        Ok(k_hi)
    }

    /// Runs exact multi-round waterfill on `active[..k]` reusing `scratch` with zero per-round
    /// heap allocations and zero sorting (`active` is already sorted in exact dust order).
    fn waterfill_prefix(
        &self,
        k: usize,
        scratch: &mut WaterfillScratch,
    ) -> Result<(), CompoundSweepError> {
        scratch.alloc_buf.clear();
        scratch.alloc_buf.resize(k, U256::ZERO);
        scratch.uncapped.clear();
        scratch.uncapped.extend(0..k);

        let mut remaining = self.reward_pool;
        let mut weight_sum = self.prefix_weight(k);

        while !remaining.is_zero() && !scratch.uncapped.is_empty() {
            if weight_sum.is_zero() {
                break;
            }
            let round_budget = remaining;
            let round_recip = u256_as_u128(weight_sum)
                .zip(u256_as_u128(round_budget))
                .map(|(ws, rb)| (FastRecip::new(ws), rb));
            let mut distributed = U256::ZERO;
            let mut capped_weight_sum = U256::ZERO;
            let mut any_capped = false;
            let mut write_idx = 0usize;
            let uncapped_len = scratch.uncapped.len();

            for read_idx in 0..uncapped_len {
                let Some(&pos) = scratch.uncapped.get(read_idx) else {
                    break;
                };
                let w = self.weight_at(pos);
                let Some(cur_alloc) = scratch.alloc_buf.get_mut(pos) else {
                    continue;
                };
                let room = self.headroom_at(pos).saturating_sub(*cur_alloc);
                let share = if let (Some((recip, rb128)), Some(w128)) =
                    (round_recip, u256_as_u128(w))
                    && let Some(q128) = recip.mul_div_u128_down(rb128, w128)
                {
                    U256::from(q128)
                } else {
                    mul_div_down_exact(round_budget, w, weight_sum)?
                };

                if share.is_zero() && !room.is_zero() {
                    // Weights are non-increasing and every uncapped leg has positive remaining
                    // headroom (`room >= 1`), so all subsequent uncapped legs also receive `0`.
                    if write_idx == read_idx {
                        write_idx = uncapped_len;
                    } else {
                        for tail_idx in read_idx..uncapped_len {
                            let Some(&tail_pos) = scratch.uncapped.get(tail_idx) else {
                                break;
                            };
                            if let Some(slot) = scratch.uncapped.get_mut(write_idx) {
                                *slot = tail_pos;
                            }
                            write_idx = write_idx.saturating_add(1);
                        }
                    }
                    break;
                }

                if share >= room {
                    *cur_alloc = cur_alloc.saturating_add(room);
                    distributed = distributed.saturating_add(room);
                    capped_weight_sum = capped_weight_sum.saturating_add(w);
                    any_capped = true;
                } else {
                    *cur_alloc = cur_alloc.saturating_add(share);
                    distributed = distributed.saturating_add(share);
                    if write_idx != read_idx
                        && let Some(slot) = scratch.uncapped.get_mut(write_idx)
                    {
                        *slot = pos;
                    }
                    write_idx = write_idx.saturating_add(1);
                }
            }

            scratch.uncapped.truncate(write_idx);
            remaining = remaining.saturating_sub(distributed);
            weight_sum = weight_sum.saturating_sub(capped_weight_sum);

            if !any_capped {
                // `scratch.uncapped` preserves `active[..k]` order `(weight DESC, id ASC)`,
                // which is already the exact deterministic rounding-dust priority order.
                for &pos in &scratch.uncapped {
                    if remaining.is_zero() {
                        break;
                    }
                    let Some(cur_alloc) = scratch.alloc_buf.get_mut(pos) else {
                        continue;
                    };
                    let room = self.headroom_at(pos).saturating_sub(*cur_alloc);
                    let add = remaining.min(room);
                    *cur_alloc = cur_alloc.saturating_add(add);
                    remaining = remaining.saturating_sub(add);
                }
                break;
            }
        }

        Ok(())
    }

    fn write_scratch_allocs(&self, k: usize, scratch: &WaterfillScratch, allocs: &mut [U256]) {
        for pos in 0..k {
            if let (Some(&leg_idx), Some(&amt)) = (self.active.get(pos), scratch.alloc_buf.get(pos))
                && let Some(slot) = allocs.get_mut(leg_idx)
            {
                *slot = amt;
            }
        }
    }
}

/// Exact fallback waterfill used only when direct Rust callers pass duplicate `(weight, id)` pairs.
fn waterfill_proportional_subset_fallback(
    reward_pool: U256,
    active: &[usize],
    weights: &[U256],
    headrooms: &[U256],
    legs: &[CompoundSweepLeg],
) -> Result<Vec<(usize, U256)>, CompoundSweepError> {
    let mut alloc_map: Vec<(usize, U256)> = active.iter().map(|&idx| (idx, U256::ZERO)).collect();
    let mut remaining = reward_pool;
    let mut uncapped: Vec<usize> = (0..alloc_map.len()).collect();

    while !remaining.is_zero() && !uncapped.is_empty() {
        let mut weight_sum = U256::ZERO;
        for &pos in &uncapped {
            let Some(&(leg_idx, _)) = alloc_map.get(pos) else {
                continue;
            };
            let w = weights.get(leg_idx).copied().unwrap_or(U256::ZERO);
            weight_sum = weight_sum
                .checked_add(w)
                .ok_or(CompoundSweepError::Overflow)?;
        }
        if weight_sum.is_zero() {
            break;
        }

        let round_budget = remaining;
        let mut distributed = U256::ZERO;
        let mut next_uncapped: Vec<usize> = Vec::with_capacity(uncapped.len());
        let mut any_capped = false;

        for &pos in &uncapped {
            let Some(&mut (leg_idx, ref mut cur_alloc)) = alloc_map.get_mut(pos) else {
                continue;
            };
            let w = weights.get(leg_idx).copied().unwrap_or(U256::ZERO);
            let room = headrooms
                .get(leg_idx)
                .copied()
                .unwrap_or(U256::ZERO)
                .saturating_sub(*cur_alloc);
            let share = mul_div_down_exact(round_budget, w, weight_sum)?;

            if share >= room {
                *cur_alloc = cur_alloc.saturating_add(room);
                distributed = distributed.saturating_add(room);
                any_capped = true;
            } else {
                *cur_alloc = cur_alloc.saturating_add(share);
                distributed = distributed.saturating_add(share);
                next_uncapped.push(pos);
            }
        }

        remaining = remaining.saturating_sub(distributed);
        if !any_capped {
            next_uncapped.sort_unstable_by(|&a, &b| {
                let la = alloc_map.get(a).map_or(0, |&(i, _)| i);
                let lb = alloc_map.get(b).map_or(0, |&(i, _)| i);
                let wa = weights.get(la).copied().unwrap_or(U256::ZERO);
                let wb = weights.get(lb).copied().unwrap_or(U256::ZERO);
                let ida = legs.get(la).map_or("", |l| l.id.as_str());
                let idb = legs.get(lb).map_or("", |l| l.id.as_str());
                wb.cmp(&wa).then_with(|| ida.cmp(idb))
            });
            for pos in next_uncapped {
                if remaining.is_zero() {
                    break;
                }
                let Some(&mut (leg_idx, ref mut cur_alloc)) = alloc_map.get_mut(pos) else {
                    continue;
                };
                let room = headrooms
                    .get(leg_idx)
                    .copied()
                    .unwrap_or(U256::ZERO)
                    .saturating_sub(*cur_alloc);
                let add = remaining.min(room);
                *cur_alloc = cur_alloc.saturating_add(add);
                remaining = remaining.saturating_sub(add);
            }
            break;
        }
        uncapped = next_uncapped;
    }

    Ok(alloc_map)
}

fn sort_active_by_weight_headroom_id(
    active: &mut [usize],
    weights: &[U256],
    headrooms: &[U256],
    legs: &[CompoundSweepLeg],
) {
    active.sort_unstable_by(|&a, &b| {
        let wa = weights.get(a).copied().unwrap_or(U256::ZERO);
        let wb = weights.get(b).copied().unwrap_or(U256::ZERO);
        let ha = headrooms.get(a).copied().unwrap_or(U256::ZERO);
        let hb = headrooms.get(b).copied().unwrap_or(U256::ZERO);
        let ida = legs.get(a).map_or("", |l| l.id.as_str());
        let idb = legs.get(b).map_or("", |l| l.id.as_str());
        wb.cmp(&wa)
            .then_with(|| hb.cmp(&ha))
            .then_with(|| ida.cmp(idb))
    });
}

/// Fallback one-by-one sub-dust drop loop used strictly when direct Rust callers pass duplicate
/// `(weight, id)` pairs.
fn solve_proportional_duplicate_id_fallback(
    reward_pool: U256,
    min_economic_leg: U256,
    active: &mut Vec<usize>,
    weights: &[U256],
    headrooms: &[U256],
    legs: &[CompoundSweepLeg],
    allocs: &mut [U256],
) -> Result<(), CompoundSweepError> {
    sort_active_by_weight_headroom_id(active, weights, headrooms, legs);
    while !active.is_empty() {
        let tentative =
            waterfill_proportional_subset_fallback(reward_pool, active, weights, headrooms, legs)?;
        let smallest_sub_dust = tentative
            .iter()
            .enumerate()
            .filter(|&(_, &(_, amt))| amt.is_zero() || amt < min_economic_leg)
            .min_by(|&(_, &(ia, aa)), &(_, &(ib, ab))| {
                let wa = weights.get(ia).copied().unwrap_or(U256::ZERO);
                let wb = weights.get(ib).copied().unwrap_or(U256::ZERO);
                let ida = legs.get(ia).map_or("", |l| l.id.as_str());
                let idb = legs.get(ib).map_or("", |l| l.id.as_str());
                aa.cmp(&ab)
                    .then_with(|| wa.cmp(&wb))
                    .then_with(|| idb.cmp(ida))
            })
            .map(|(pos, _)| pos);
        if let Some(drop_pos) = smallest_sub_dust {
            let _ = active.remove(drop_pos);
        } else {
            for (leg_idx, amt) in tentative {
                if let Some(slot) = allocs.get_mut(leg_idx) {
                    *slot = amt;
                }
            }
            break;
        }
    }
    Ok(())
}

/// Finds the largest prefix `active[..k]` with zero sub-dust legs and writes its exact allocations.
fn solve_ordered_prefix_search(
    ctx: &SweepPrefixCtx<'_>,
    allocs: &mut [U256],
) -> Result<(), CompoundSweepError> {
    let m = ctx.active.len();
    let mut scratch = WaterfillScratch::with_capacity(m);

    let max_by_budget = usize::try_from(ctx.reward_pool / ctx.min_leg).unwrap_or(m);
    let mut k_hi = m.min(max_by_budget);
    if k_hi == 0 {
        return Ok(());
    }

    // Fast path for the common no-drop case (`k_hi == m`): check full set first in one pass.
    if k_hi == m {
        if ctx.no_cap_round1(m) {
            if ctx.no_cap_prefix_passes(m) {
                ctx.waterfill_prefix(m, &mut scratch)?;
                ctx.write_scratch_allocs(m, &scratch, allocs);
                return Ok(());
            }
        } else {
            ctx.waterfill_prefix(m, &mut scratch)?;
            if scratch
                .alloc_buf
                .get(m.saturating_sub(1))
                .copied()
                .unwrap_or(U256::ZERO)
                >= ctx.min_leg
            {
                ctx.write_scratch_allocs(m, &scratch, allocs);
                return Ok(());
            }
        }
        k_hi = m.saturating_sub(1);
    }

    // Stage 1: O(1)-per-step exact no-cap scan (resolves pure proportional sub-dust drops in O(m)).
    while k_hi > 0 && ctx.no_cap_round1(k_hi) {
        if ctx.no_cap_prefix_passes(k_hi) {
            ctx.waterfill_prefix(k_hi, &mut scratch)?;
            ctx.write_scratch_allocs(k_hi, &scratch, allocs);
            return Ok(());
        }
        k_hi = k_hi.saturating_sub(1);
    }
    if k_hi == 0 {
        return Ok(());
    }

    // Stage 2: Exact monotone upper-bound contraction via fixed-point `q_min` tightening.
    k_hi = ctx.contract_upper_bound(k_hi)?;
    if k_hi == 0 {
        return Ok(());
    }

    // Stage 3: Exact downward scan from `k_hi` to the largest feasible prefix `k_true`.
    for k in (1..=k_hi).rev() {
        if ctx.no_cap_round1(k) {
            if ctx.no_cap_prefix_passes(k) {
                ctx.waterfill_prefix(k, &mut scratch)?;
                ctx.write_scratch_allocs(k, &scratch, allocs);
                return Ok(());
            }
            continue;
        }
        let w_last = ctx.weight_at(k.saturating_sub(1));
        let w_sum = ctx.prefix_weight(k);
        let q1 = mul_div_down_exact(ctx.reward_pool, w_last, w_sum)?;
        if q1 >= ctx.min_leg {
            ctx.waterfill_prefix(k, &mut scratch)?;
            ctx.write_scratch_allocs(k, &scratch, allocs);
            return Ok(());
        }
        if !ctx.tight_feasible(k, q1) {
            continue;
        }
        ctx.waterfill_prefix(k, &mut scratch)?;
        if scratch
            .alloc_buf
            .get(k.saturating_sub(1))
            .copied()
            .unwrap_or(U256::ZERO)
            >= ctx.min_leg
        {
            ctx.write_scratch_allocs(k, &scratch, allocs);
            return Ok(());
        }
    }

    Ok(())
}

/// Exact bit-identical `Proportional` / `PerPosition` dust-pruned waterfill solver.
fn solve_proportional_dust_waterfill(
    reward_pool: U256,
    min_economic_leg: U256,
    effective_max_recipients: usize,
    mode: CompoundSweepMode,
    headrooms: &[U256],
    legs: &[CompoundSweepLeg],
    allocs: &mut [U256],
) -> Result<(), CompoundSweepError> {
    let weights: Vec<U256> = legs
        .iter()
        .map(|l| match mode {
            CompoundSweepMode::Proportional => l.target_weight_bps,
            CompoundSweepMode::PerPosition => l.current_value,
            CompoundSweepMode::UnderweightRebalance | CompoundSweepMode::HighestApy => U256::ZERO,
        })
        .collect();

    let mut active: Vec<usize> = (0..legs.len())
        .filter(|&i| {
            let w = weights.get(i).copied().unwrap_or(U256::ZERO);
            let h = headrooms.get(i).copied().unwrap_or(U256::ZERO);
            !w.is_zero() && !h.is_zero() && h >= min_economic_leg
        })
        .collect();

    sort_active_by_weight_headroom_id(&mut active, &weights, headrooms, legs);
    active.truncate(effective_max_recipients);
    if active.is_empty() {
        return Ok(());
    }

    // Re-sort truncated candidates into canonical reverse-drop / dust order `(weight DESC, id ASC)`.
    active.sort_unstable_by(|&a, &b| {
        let wa = weights.get(a).copied().unwrap_or(U256::ZERO);
        let wb = weights.get(b).copied().unwrap_or(U256::ZERO);
        let ida = legs.get(a).map_or("", |l| l.id.as_str());
        let idb = legs.get(b).map_or("", |l| l.id.as_str());
        wb.cmp(&wa).then_with(|| ida.cmp(idb))
    });

    let has_dup_w_id = active.windows(2).any(|pair| {
        let (Some(&a), Some(&b)) = (pair.first(), pair.get(1)) else {
            return false;
        };
        let wa = weights.get(a).copied().unwrap_or(U256::ZERO);
        let wb = weights.get(b).copied().unwrap_or(U256::ZERO);
        let ida = legs.get(a).map_or("", |l| l.id.as_str());
        let idb = legs.get(b).map_or("", |l| l.id.as_str());
        wa == wb && ida == idb
    });

    if has_dup_w_id {
        return solve_proportional_duplicate_id_fallback(
            reward_pool,
            min_economic_leg,
            &mut active,
            &weights,
            headrooms,
            legs,
            allocs,
        );
    }

    let m = active.len();
    let min_leg = min_economic_leg.max(U256::from(1u64));
    let dust_h_limit = reward_pool.saturating_sub(min_leg);

    let mut prefix_w: Vec<U256> = Vec::with_capacity(m.saturating_add(1));
    prefix_w.push(U256::ZERO);
    let mut min_ratio_pos: Vec<usize> = Vec::with_capacity(m);
    let mut running_w = U256::ZERO;
    let mut running_h = U256::ZERO;
    let mut running_h_overflow = false;
    let mut prefix_h_ok_len = 1usize;
    let mut best_ratio_pos = 0usize;
    let mut best_ratio_h = U256::ZERO;
    let mut best_ratio_w = U256::ZERO;

    for (pos, &leg_idx) in active.iter().enumerate() {
        let w = weights.get(leg_idx).copied().unwrap_or(U256::ZERO);
        let h = headrooms.get(leg_idx).copied().unwrap_or(U256::ZERO);
        running_w = running_w
            .checked_add(w)
            .ok_or(CompoundSweepError::Overflow)?;
        prefix_w.push(running_w);

        if pos == 0
            || U512::from(h) * U512::from(best_ratio_w) < U512::from(best_ratio_h) * U512::from(w)
        {
            best_ratio_pos = pos;
            best_ratio_h = h;
            best_ratio_w = w;
        }
        min_ratio_pos.push(best_ratio_pos);

        if !running_h_overflow {
            if let Some(next_h) = running_h.checked_add(h) {
                running_h = next_h;
                if running_h <= dust_h_limit {
                    prefix_h_ok_len = pos.saturating_add(2).min(m);
                }
            } else {
                running_h_overflow = true;
            }
        }
    }

    let ctx = SweepPrefixCtx {
        reward_pool,
        min_leg,
        active: &active,
        weights: &weights,
        headrooms,
        prefix_w: &prefix_w,
        min_ratio_pos: &min_ratio_pos,
        prefix_h_ok_len,
    };
    solve_ordered_prefix_search(&ctx, allocs)
}

/// Computes a deterministic, dust-free, gas-gated cross-protocol harvest allocation plan (`#451`).
///
/// # Errors
///
/// Returns [`CompoundSweepError`] if `max_fee_drag_bps` is outside `1..=10_000`, if any leg weight
/// exceeds `10_000`, or if checked `U256` math overflows.
#[expect(
    clippy::too_many_lines,
    reason = "implements all 4 deterministic dust-gated cross-protocol compound sweep policies with exact integer conservation and before/after drift measurement"
)]
pub fn plan_compound_sweep(
    reward_pool: U256,
    marginal_deposit_gas: U256,
    max_fee_drag_bps: U256,
    max_recipients: usize,
    mode: CompoundSweepMode,
    legs: &[CompoundSweepLeg],
) -> Result<CompoundSweepPlan, CompoundSweepError> {
    let bps_scale = U256::from(COMPOUND_BPS_SCALE);
    if max_fee_drag_bps.is_zero() || max_fee_drag_bps > bps_scale {
        return Err(CompoundSweepError::InvalidMaxFeeDragBps(max_fee_drag_bps));
    }
    for leg in legs {
        if leg.target_weight_bps > bps_scale {
            return Err(CompoundSweepError::WeightExceedsBpsCap(
                String::from(leg.id.as_str()),
                leg.target_weight_bps,
            ));
        }
        if leg.max_weight_bps > bps_scale {
            return Err(CompoundSweepError::WeightExceedsBpsCap(
                String::from(leg.id.as_str()),
                leg.max_weight_bps,
            ));
        }
    }

    let min_economic_leg = if marginal_deposit_gas.is_zero() {
        U256::ZERO
    } else {
        checked_mul_div_u256(
            *marginal_deposit_gas.as_limbs(),
            *bps_scale.as_limbs(),
            *max_fee_drag_bps.as_limbs(),
            Rounding::Up,
        )
        .map(U256::from_limbs)
        .map_err(|_| CompoundSweepError::Overflow)?
    };

    let (total_current, max_drift_before_bps) = compute_max_drift_bps_iter(legs, None)?;

    let effective_max_recipients = max_recipients.min(legs.len());
    if reward_pool.is_zero()
        || legs.is_empty()
        || effective_max_recipients == 0
        || reward_pool < min_economic_leg
    {
        let allocations = legs
            .iter()
            .map(|l| (String::from(l.id.as_str()), U256::ZERO))
            .collect();
        return Ok(CompoundSweepPlan {
            execute: false,
            total_allocated: U256::ZERO,
            unallocated_dust: reward_pool,
            min_economic_leg,
            selected_count: U256::ZERO,
            skipped_dust_count: U256::from(u64::try_from(legs.len()).unwrap_or(u64::MAX)),
            max_drift_before_bps,
            max_drift_after_bps: max_drift_before_bps,
            allocations,
        });
    }

    let total_after = total_current
        .checked_add(reward_pool)
        .ok_or(CompoundSweepError::Overflow)?;

    let mut headrooms: Vec<U256> = Vec::with_capacity(legs.len());
    let need_deficits = matches!(mode, CompoundSweepMode::UnderweightRebalance);
    let mut deficits: Vec<U256> = if need_deficits {
        Vec::with_capacity(legs.len())
    } else {
        Vec::new()
    };
    for leg in legs {
        let max_allowed = mul_div_bps_down_fast(total_after, leg.max_weight_bps)?;
        headrooms.push(max_allowed.saturating_sub(leg.current_value));

        if need_deficits {
            let target_after = mul_div_bps_down_fast(total_after, leg.target_weight_bps)?;
            deficits.push(target_after.saturating_sub(leg.current_value));
        }
    }

    let mut allocs = vec![U256::ZERO; legs.len()];
    let mut remaining = reward_pool;

    match mode {
        CompoundSweepMode::UnderweightRebalance => {
            let mut ranked: Vec<usize> = (0..legs.len()).collect();
            ranked.sort_unstable_by(|&a, &b| {
                let da = deficits.get(a).copied().unwrap_or(U256::ZERO);
                let db = deficits.get(b).copied().unwrap_or(U256::ZERO);
                let apy_a = legs.get(a).map_or(U256::ZERO, |l| l.net_apy_bps);
                let apy_b = legs.get(b).map_or(U256::ZERO, |l| l.net_apy_bps);
                let ida = legs.get(a).map_or("", |l| l.id.as_str());
                let idb = legs.get(b).map_or("", |l| l.id.as_str());
                db.cmp(&da)
                    .then_with(|| apy_b.cmp(&apy_a))
                    .then_with(|| ida.cmp(idb))
            });

            let mut selected = 0usize;
            for &idx in &ranked {
                if selected >= effective_max_recipients
                    || remaining.is_zero()
                    || remaining < min_economic_leg
                {
                    break;
                }
                let need = deficits
                    .get(idx)
                    .copied()
                    .unwrap_or(U256::ZERO)
                    .min(headrooms.get(idx).copied().unwrap_or(U256::ZERO));
                let give = remaining.min(need);
                if !give.is_zero() && give >= min_economic_leg {
                    if let Some(slot) = allocs.get_mut(idx) {
                        *slot = give;
                    }
                    remaining = remaining.saturating_sub(give);
                    selected = selected.saturating_add(1);
                }
            }

            // Absorb any residual below `min_economic_leg` into already-selected underweight legs
            // within `max_weight_bps` headroom (zero extra gas, zero stranded dust).
            top_up_selected_legs(&mut allocs, &headrooms, &ranked, &mut remaining);

            // If a balanced portfolio left `remaining >= min_economic_leg` (no single deficit met
            // `min_economic_leg`), route to the most underweight / highest-target eligible leg(s).
            if remaining >= min_economic_leg && selected < effective_max_recipients {
                let mut fallback_order: Vec<usize> = (0..legs.len()).collect();
                fallback_order.sort_unstable_by(|&a, &b| {
                    let da = deficits.get(a).copied().unwrap_or(U256::ZERO);
                    let db = deficits.get(b).copied().unwrap_or(U256::ZERO);
                    let wa = legs.get(a).map_or(U256::ZERO, |l| l.target_weight_bps);
                    let wb = legs.get(b).map_or(U256::ZERO, |l| l.target_weight_bps);
                    let ida = legs.get(a).map_or("", |l| l.id.as_str());
                    let idb = legs.get(b).map_or("", |l| l.id.as_str());
                    db.cmp(&da)
                        .then_with(|| wb.cmp(&wa))
                        .then_with(|| ida.cmp(idb))
                });
                for &idx in &fallback_order {
                    if selected >= effective_max_recipients || remaining < min_economic_leg {
                        break;
                    }
                    let already = allocs.get(idx).copied().unwrap_or(U256::ZERO);
                    if !already.is_zero() {
                        continue;
                    }
                    let room = headrooms.get(idx).copied().unwrap_or(U256::ZERO);
                    let give = remaining.min(room);
                    if !give.is_zero() && give >= min_economic_leg {
                        if let Some(slot) = allocs.get_mut(idx) {
                            *slot = give;
                        }
                        remaining = remaining.saturating_sub(give);
                        selected = selected.saturating_add(1);
                    }
                }
                top_up_selected_legs(&mut allocs, &headrooms, &fallback_order, &mut remaining);
            }
        }
        CompoundSweepMode::HighestApy => {
            let mut ranked: Vec<usize> = (0..legs.len()).collect();
            ranked.sort_unstable_by(|&a, &b| {
                let apy_a = legs.get(a).map_or(U256::ZERO, |l| l.net_apy_bps);
                let apy_b = legs.get(b).map_or(U256::ZERO, |l| l.net_apy_bps);
                let ha = headrooms.get(a).copied().unwrap_or(U256::ZERO);
                let hb = headrooms.get(b).copied().unwrap_or(U256::ZERO);
                let ida = legs.get(a).map_or("", |l| l.id.as_str());
                let idb = legs.get(b).map_or("", |l| l.id.as_str());
                apy_b
                    .cmp(&apy_a)
                    .then_with(|| hb.cmp(&ha))
                    .then_with(|| ida.cmp(idb))
            });
            let mut selected = 0usize;
            for &idx in &ranked {
                if selected >= effective_max_recipients
                    || remaining.is_zero()
                    || remaining < min_economic_leg
                {
                    break;
                }
                let room = headrooms.get(idx).copied().unwrap_or(U256::ZERO);
                let give = remaining.min(room);
                if !give.is_zero() && give >= min_economic_leg {
                    if let Some(slot) = allocs.get_mut(idx) {
                        *slot = give;
                    }
                    remaining = remaining.saturating_sub(give);
                    selected = selected.saturating_add(1);
                }
            }
            top_up_selected_legs(&mut allocs, &headrooms, &ranked, &mut remaining);
        }
        CompoundSweepMode::Proportional | CompoundSweepMode::PerPosition => {
            solve_proportional_dust_waterfill(
                reward_pool,
                min_economic_leg,
                effective_max_recipients,
                mode,
                &headrooms,
                legs,
                &mut allocs,
            )?;
        }
    }

    // Enforce exact concentration caps against ACTUAL post-sweep total (`total_current + sum(allocs)`)
    // rather than assumed `total_current + reward_pool`, dropping any tightened leg that falls
    // below `min_economic_leg` cleanly (`#458`).
    enforce_exact_post_sweep_caps(&mut allocs, legs, total_current, min_economic_leg)?;

    let mut total_allocated = U256::ZERO;
    let mut selected_count = 0usize;
    let mut allocations: Vec<(String, U256)> = Vec::with_capacity(legs.len());

    for (leg, &amt) in legs.iter().zip(allocs.iter()) {
        if !amt.is_zero() {
            selected_count = selected_count.saturating_add(1);
            total_allocated = total_allocated
                .checked_add(amt)
                .ok_or(CompoundSweepError::Overflow)?;
        }
        allocations.push((String::from(leg.id.as_str()), amt));
    }

    let unallocated_dust = reward_pool.saturating_sub(total_allocated);
    let skipped_dust_count = legs.len().saturating_sub(selected_count);
    let (_, max_drift_after_bps) = compute_max_drift_bps_iter(legs, Some(&allocs))?;
    let execute = selected_count > 0 && !total_allocated.is_zero();

    Ok(CompoundSweepPlan {
        execute,
        total_allocated,
        unallocated_dust,
        min_economic_leg,
        selected_count: U256::from(u64::try_from(selected_count).unwrap_or(u64::MAX)),
        skipped_dust_count: U256::from(u64::try_from(skipped_dust_count).unwrap_or(u64::MAX)),
        max_drift_before_bps,
        max_drift_after_bps,
        allocations,
    })
}

fn find_map_field<'a>(
    entries: &'a [(ConstMapKey, ConstValue)],
    key: &str,
) -> Option<&'a ConstValue> {
    entries.iter().find_map(|(k, v)| match k {
        ConstMapKey::String(s) if s == key => Some(v),
        _ => None,
    })
}

fn extract_leg_uint_or_bps(
    entries: &[(ConstMapKey, ConstValue)],
    field: &str,
    default_val: Option<U256>,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<U256> {
    match find_map_field(entries, field) {
        Some(ConstValue::Uint256(u)) => Some(*u),
        Some(ConstValue::Bps(b)) => Some(U256::from(b.raw())),
        None => default_val.or_else(|| {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`plan_compound_sweep` leg object missing required field `{field}`"),
                )
                .with_span(span),
            );
            None
        }),
        Some(_) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`plan_compound_sweep` leg field `{field}` must be `Uint256` or `Bps`"),
                )
                .with_span(span),
            );
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SweepKey {
    legs: (usize, usize),
    reward_pool: U256,
    marginal_gas: U256,
    max_fee_drag_bps: U256,
    max_recipients: usize,
    mode: CompoundSweepMode,
    denom_asset: Option<AssetId>,
}

#[derive(Debug)]
struct CachedSweep {
    key: SweepKey,
    value: ConstValue,
}

#[derive(Clone, Copy)]
struct SweepProjection<'a> {
    path: &'a [&'a str],
    keys: &'a [Key<'a>],
    span: SourceSpan,
}

impl SweepProjection<'_> {
    fn apply(self, value: &ConstValue, diagnostics: &mut DiagnosticEnvelope) -> Option<TypedValue> {
        let found = walk_fields_and_projection(
            BoundValue::Const(value),
            self.path,
            self.keys,
            self.span,
            BindingOrigin::Uncached,
            diagnostics,
        )?;
        Some(constant_at(found, self.span))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "validates all 6 typed HCL arguments, parses leg objects with unit-safe AssetId checks, invokes plan_compound_sweep, and builds typed ConstValue::Map"
)]
fn eval_builtin_plan_compound_sweep(
    arena: &AstArena,
    arg_ids: &[ExprId],
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
    projection: Option<SweepProjection<'_>>,
) -> Option<TypedValue> {
    if !require_arity("plan_compound_sweep", 6, arg_ids.len(), span, diagnostics) {
        return None;
    }
    let a0 = eval_expr_in_scope(arena, *arg_ids.first()?, scope, diagnostics)?;
    let a1 = eval_expr_in_scope(arena, *arg_ids.get(1)?, scope, diagnostics)?;
    let a2 = eval_expr_in_scope(arena, *arg_ids.get(2)?, scope, diagnostics)?;
    let a3 = eval_expr_in_scope(arena, *arg_ids.get(3)?, scope, diagnostics)?;
    let a4 = eval_expr_in_scope(arena, *arg_ids.get(4)?, scope, diagnostics)?;
    let list_expr = *arg_ids.get(5)?;
    let owned;
    let (legs, legs_span, origin) =
        match try_eval_expr_borrowed(arena, list_expr, scope, diagnostics)? {
            BorrowedTarget::Binding { base, span, origin } => (base.as_const(), span, origin),
            BorrowedTarget::Projected {
                value,
                span,
                origin,
            } => (Some(value), span, origin),
            BorrowedTarget::NeedsOwned => {
                owned = eval_expr_in_scope(arena, list_expr, scope, diagnostics)?;
                (owned.as_const(), owned.span, BindingOrigin::Uncached)
            }
        };

    let (reward_pool, pool_asset) =
        extract_uint_or_quantity_raw("plan_compound_sweep", "reward_pool", &a0, diagnostics)?;
    let (marginal_gas, gas_asset) = extract_uint_or_quantity_raw(
        "plan_compound_sweep",
        "marginal_deposit_gas",
        &a1,
        diagnostics,
    )?;
    if let (Some(pa), Some(ga)) = (pool_asset, gas_asset)
        && pa != ga
    {
        diagnostics.push(asset_mismatch_diag(pa, ga, a0.span, a1.span));
        return None;
    }
    let mut denom_asset = pool_asset.or(gas_asset);

    let max_fee_drag_bps =
        extract_uint_or_bps_raw("plan_compound_sweep", "max_fee_drag_bps", &a2, diagnostics)?;
    let Some(ConstValue::Uint256(max_rec_u256)) = a3.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`plan_compound_sweep` argument `max_recipients` must be a compile-time `Uint256`",
            )
            .with_span(a3.span),
        );
        return None;
    };
    let max_recipients = usize::try_from(*max_rec_u256).unwrap_or(usize::MAX);

    let Some(ConstValue::String(mode_str)) = a4.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`plan_compound_sweep` argument `strategy_mode` must be a string (`\"underweight_rebalance\"`, `\"proportional\"`, `\"highest_apy\"`, or `\"per_position\"`)",
            )
            .with_span(a4.span),
        );
        return None;
    };
    let Some(mode) = CompoundSweepMode::parse(mode_str.as_str()) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "unsupported `plan_compound_sweep` strategy_mode `{mode_str}`; expected `underweight_rebalance`, `proportional`, `highest_apy`, or `per_position`"
                ),
            )
            .with_span(a4.span),
        );
        return None;
    };

    let Some(ConstValue::List(raw_legs)) = legs else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`plan_compound_sweep` argument `legs` must be a list of leg objects",
            )
            .with_span(legs_span),
        );
        return None;
    };

    // Only an immutable environment list can outlive a top-level expression.
    // Its cache is cleared on overwrite. Re-evaluate all six arguments, even
    // on hits, so budgets, diagnostics and denomination checks do not change.
    let cache = match (origin, scope.env_map_cache) {
        (BindingOrigin::Cached(source_cache), Some(env))
            if projection.is_some()
                && core::ptr::eq(source_cache, env)
                && (16..=MAX_COMPREHENSION_ITEMS).contains(&raw_legs.len()) =>
        {
            Some(env)
        }
        _ => None,
    };
    let key = SweepKey {
        legs: (raw_legs.as_ptr().addr(), raw_legs.len()),
        reward_pool,
        marginal_gas,
        max_fee_drag_bps,
        max_recipients,
        mode,
        denom_asset,
    };
    if let (Some(cache), Some(project)) = (cache, projection)
        && let Ok(slot) = cache.sweep.try_borrow()
        && let Some(last) = slot.as_deref()
        && last.key == key
    {
        return project.apply(&last.value, diagnostics);
    }

    let mut parsed_legs: Vec<CompoundSweepLeg> = Vec::with_capacity(raw_legs.len());
    let mut seen_ids: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();

    for raw_leg in raw_legs {
        let ConstValue::Map(entries) = raw_leg else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "each element of `plan_compound_sweep` `legs` must be an object `{ id, current_value, target_weight_bps, max_weight_bps, net_apy_bps }`",
                )
                .with_span(legs_span),
            );
            return None;
        };
        for (key, _) in entries {
            let valid_key = matches!(
                key,
                ConstMapKey::String(k)
                    if matches!(
                        k.as_str(),
                        "id" | "current_value"
                            | "target_weight_bps"
                            | "max_weight_bps"
                            | "net_apy_bps"
                    )
            );
            if !valid_key {
                let rendered = match key {
                    ConstMapKey::String(s) => s.as_str(),
                    ConstMapKey::Asset { .. } => "<asset>",
                };
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "unknown field `{rendered}` in `plan_compound_sweep` leg object; expected one of `id`, `current_value`, `target_weight_bps`, `max_weight_bps`, `net_apy_bps`"
                        ),
                    )
                    .with_span(legs_span),
                );
                return None;
            }
        }
        let Some(ConstValue::String(leg_id)) = find_map_field(entries, "id") else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`plan_compound_sweep` leg missing string field `id`",
                )
                .with_span(legs_span),
            );
            return None;
        };
        if leg_id.trim().is_empty() || !seen_ids.insert(leg_id.as_str()) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`plan_compound_sweep` leg `id` `{leg_id}` must be non-empty and unique"
                    ),
                )
                .with_span(legs_span),
            );
            return None;
        }
        let (current_value, leg_asset) = match find_map_field(entries, "current_value") {
            Some(ConstValue::Uint256(u)) => (*u, None),
            Some(ConstValue::Quantity(q)) => (q.raw(), Some(q.asset())),
            _ => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "`plan_compound_sweep` leg `{leg_id}` field `current_value` must be `Uint256` or `Quantity<Asset>`"
                        ),
                    )
                    .with_span(legs_span),
                );
                return None;
            }
        };
        if let Some(actual_asset) = leg_asset {
            if let Some(expected_asset) = denom_asset {
                if expected_asset != actual_asset {
                    diagnostics.push(asset_mismatch_diag(
                        expected_asset,
                        actual_asset,
                        a0.span,
                        legs_span,
                    ));
                    return None;
                }
            } else {
                denom_asset = Some(actual_asset);
            }
        }
        let target_weight_bps =
            extract_leg_uint_or_bps(entries, "target_weight_bps", None, legs_span, diagnostics)?;
        let max_weight_bps = extract_leg_uint_or_bps(
            entries,
            "max_weight_bps",
            Some(U256::from(COMPOUND_BPS_SCALE)),
            legs_span,
            diagnostics,
        )?;
        let net_apy_bps = extract_leg_uint_or_bps(
            entries,
            "net_apy_bps",
            Some(U256::ZERO),
            legs_span,
            diagnostics,
        )?;

        parsed_legs.push(CompoundSweepLeg {
            id: String::from(leg_id.as_str()),
            current_value,
            target_weight_bps,
            max_weight_bps,
            net_apy_bps,
        });
    }

    let plan = match plan_compound_sweep(
        reward_pool,
        marginal_gas,
        max_fee_drag_bps,
        max_recipients,
        mode,
        &parsed_legs,
    ) {
        Ok(p) => p,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`plan_compound_sweep` failed: {err}"),
                )
                .with_span(span),
            );
            return None;
        }
    };

    let alloc_map_entries: Vec<(ConstMapKey, ConstValue)> = plan
        .allocations
        .into_iter()
        .map(|(id, amt)| (ConstMapKey::String(id), wrap_denom(amt, denom_asset)))
        .collect();

    let entries = vec![
        (
            ConstMapKey::String(String::from("execute")),
            ConstValue::Bool(plan.execute),
        ),
        (
            ConstMapKey::String(String::from("total_allocated")),
            wrap_denom(plan.total_allocated, denom_asset),
        ),
        (
            ConstMapKey::String(String::from("unallocated_dust")),
            wrap_denom(plan.unallocated_dust, denom_asset),
        ),
        (
            ConstMapKey::String(String::from("min_economic_leg")),
            wrap_denom(plan.min_economic_leg, denom_asset),
        ),
        (
            ConstMapKey::String(String::from("selected_count")),
            ConstValue::Uint256(plan.selected_count),
        ),
        (
            ConstMapKey::String(String::from("skipped_dust_count")),
            ConstValue::Uint256(plan.skipped_dust_count),
        ),
        (
            ConstMapKey::String(String::from("max_drift_before_bps")),
            ConstValue::Uint256(plan.max_drift_before_bps),
        ),
        (
            ConstMapKey::String(String::from("max_drift_after_bps")),
            ConstValue::Uint256(plan.max_drift_after_bps),
        ),
        (
            ConstMapKey::String(String::from("allocations")),
            ConstValue::Map(alloc_map_entries),
        ),
    ];

    let value = ConstValue::Map(entries);
    let Some(project) = projection else {
        return Some(TypedValue::constant(value, IrType::Bytes, span));
    };
    let result = project.apply(&value, diagnostics);
    // Bound the retained allocation map to 4096 short names. Avoid keeping
    // the input list or adding temporary result buffers to the map index.
    if let Some(cache) = cache
        && seen_ids.iter().all(|id| id.len() <= 128)
        && let Ok(mut slot) = cache.sweep.try_borrow_mut()
    {
        *slot = Some(Box::new(CachedSweep { key, value }));
    }
    result
}

fn eval_conditional(
    arena: &AstArena,
    args: &CondExprArgs,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let span = args.span;
    let cond_v = eval_expr_inner(arena, args.cond_id, scope, sink.as_deref_mut(), diagnostics)?;

    if cond_v.ty != IrType::Bool || is_null_const(&cond_v) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                if is_null_const(&cond_v) {
                    "conditional predicate must be `bool`, got `null`".to_owned()
                } else {
                    format!("conditional predicate must be `bool`, got {:?}", cond_v.ty)
                },
            )
            .with_span(cond_v.span),
        );
        return None;
    }

    if let Some(ConstValue::Bool(b)) = cond_v.as_const() {
        let taken_id = if *b { args.then_id } else { args.else_id };
        let mut chosen = eval_expr_inner(arena, taken_id, scope, sink, diagnostics)?;
        chosen.stage = cond_v.stage.join(chosen.stage);
        chosen.provenance =
            join_provenance(&cond_v.provenance, &chosen.provenance, span, diagnostics)?;
        chosen.availability = chosen.provenance.primary_availability();
        chosen.effects = cond_v.effects.union(chosen.effects);
        chosen.span = span;
        return Some(chosen);
    }

    let then_v = eval_expr_inner(arena, args.then_id, scope, sink.as_deref_mut(), diagnostics)?;
    let else_v = eval_expr_inner(arena, args.else_id, scope, sink.as_deref_mut(), diagnostics)?;

    if is_null_const(&then_v)
        || is_null_const(&else_v)
        || is_descriptor_ref(&then_v)
        || is_descriptor_ref(&else_v)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "runtime conditional `select` cannot return `null` or descriptor references (`asset.*`/`position.*`)",
            )
            .with_span(span),
        );
        return None;
    }
    if then_v.ty != else_v.ty {
        if let (IrType::Quantity { asset: a }, IrType::Quantity { asset: b }) =
            (then_v.ty, else_v.ty)
        {
            diagnostics.push(asset_mismatch_diag(a, b, then_v.span, else_v.span));
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "conditional branches must unify in type: `{:?}` vs `{:?}`",
                        then_v.ty, else_v.ty
                    ),
                )
                .with_span(span)
                .with_label(DiagnosticLabel {
                    span: then_v.span,
                    message: format!("then-branch has type {:?}", then_v.ty),
                    is_primary: true,
                })
                .with_label(DiagnosticLabel {
                    span: else_v.span,
                    message: format!("else-branch has type {:?}", else_v.ty),
                    is_primary: false,
                }),
            );
        }
        return None;
    }

    emit_checked_math_ssa(
        "select",
        &[&cond_v, &then_v, &else_v],
        then_v.ty,
        span,
        sink,
        diagnostics,
    )
}

fn eval_unary(
    arena: &AstArena,
    op: UnaryOpKind,
    inner_id: ExprId,
    span: SourceSpan,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let val = eval_expr_inner(arena, inner_id, scope, sink.as_deref_mut(), diagnostics)?;
    match (op, val.as_const()) {
        (UnaryOpKind::Not, Some(ConstValue::Bool(b))) => Some(TypedValue::constant(
            ConstValue::Bool(!b),
            IrType::Bool,
            span,
        )),
        (UnaryOpKind::Not, None) if val.ty == IrType::Bool => {
            emit_checked_math_ssa("not", &[&val], IrType::Bool, span, sink, diagnostics)
        }
        (UnaryOpKind::Neg, Some(ConstValue::Uint256(u))) => {
            let negated = if *u == I256::MIN.unsigned_abs() {
                Some(I256::MIN)
            } else {
                I256::try_from(*u).ok().and_then(I256::checked_neg)
            };
            let Some(i) = negated else {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3004, "unary negation overflowed I256")
                        .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Int256(i),
                IrType::Int256,
                span,
            ))
        }
        (UnaryOpKind::Neg, Some(ConstValue::Int256(i))) => {
            let Some(neg) = i.checked_neg() else {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3004, "unary negation overflowed I256")
                        .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Int256(neg),
                IrType::Int256,
                span,
            ))
        }
        (UnaryOpKind::Neg, None) if matches!(val.ty, IrType::Uint256 | IrType::Int256) => {
            emit_checked_math_ssa("neg", &[&val], IrType::Int256, span, sink, diagnostics)
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "invalid operand for unary operator")
                    .with_span(span),
            );
            None
        }
    }
}

/// Compare simple constant collections without cloning their contents. An empty
/// literal and an unprojected local each cost one evaluation step. All other
/// expressions retain the ordinary evaluation, type checks and SSA lowering.
fn collection_operand<'a>(
    arena: &AstArena,
    id: ExprId,
    scope: EvalScope<'a>,
) -> Option<(&'a ConstValue, SourceSpan)> {
    static EMPTY_MAP: ConstValue = ConstValue::Map(Vec::new());
    static EMPTY_LIST: ConstValue = ConstValue::List(Vec::new());
    let expr = arena.get_expr(id)?;
    let value = match expr.kind {
        ExprKind::Object(entries) if entries.is_empty() => &EMPTY_MAP,
        ExprKind::Array(items) if items.is_empty() => &EMPTY_LIST,
        ExprKind::Traversal { root, ops } => {
            let ExprKind::Var(sym) = arena.get_expr(root)?.kind else {
                return None;
            };
            if !matches!(arena.resolve(sym)?, "local" | "locals") {
                return None;
            }
            let [
                TraversalOpNode {
                    kind: TraversalOpKind::GetAttr(field),
                    ..
                },
            ] = arena.traversal_ops(ops)
            else {
                return None;
            };
            let (_, tv) = scope.lookup_scoped(&scope.env.locals, arena.resolve(*field)?)?;
            if tv.ty != IrType::Bytes || tv.stage != Stage::Const {
                return None;
            }
            let c @ (ConstValue::Map(_) | ConstValue::List(_)) = tv.as_const()? else {
                return None;
            };
            c
        }
        _ => return None,
    };
    Some((value, expr.span))
}

fn eval_binary(
    arena: &AstArena,
    args: &BinExprArgs,
    scope: EvalScope<'_>,
    mut sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let span = args.span;
    if matches!(args.op, BinaryOpKind::Eq | BinaryOpKind::NotEq)
        && let Some((lhs, lhs_span)) = collection_operand(arena, args.lhs_id, scope)
        && let Some((rhs, rhs_span)) = collection_operand(arena, args.rhs_id, scope)
    {
        if !charge_eval_step(scope, lhs_span, diagnostics)
            || !charge_eval_step(scope, rhs_span, diagnostics)
        {
            return None;
        }
        let equal = lhs == rhs;
        return Some(TypedValue::constant(
            ConstValue::Bool(matches!(args.op, BinaryOpKind::Eq) == equal),
            IrType::Bool,
            span,
        ));
    }
    let lhs = eval_expr_inner(arena, args.lhs_id, scope, sink.as_deref_mut(), diagnostics)?;
    if !check_host_math_stage("binary_op", &lhs, span, diagnostics) {
        return None;
    }

    if matches!(args.op, BinaryOpKind::And | BinaryOpKind::Or) {
        if lhs.ty != IrType::Bool || is_null_const(&lhs) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "logical operator requires boolean operands",
                )
                .with_span(lhs.span),
            );
            return None;
        }
        let short_circuit = matches!(
            (args.op, lhs.as_const()),
            (BinaryOpKind::And, Some(ConstValue::Bool(false)))
                | (BinaryOpKind::Or, Some(ConstValue::Bool(true)))
        );
        if short_circuit {
            let mut out = lhs;
            out.span = span;
            return Some(out);
        }
        let rhs = eval_expr_inner(arena, args.rhs_id, scope, sink.as_deref_mut(), diagnostics)?;
        if !check_host_math_stage("binary_op", &rhs, span, diagnostics) {
            return None;
        }
        return eval_binary_logic(args.op, &lhs, &rhs, span, sink, diagnostics);
    }

    let rhs = eval_expr_inner(arena, args.rhs_id, scope, sink.as_deref_mut(), diagnostics)?;
    if !check_host_math_stage("binary_op", &rhs, span, diagnostics) {
        return None;
    }

    match args.op {
        BinaryOpKind::Plus
        | BinaryOpKind::Minus
        | BinaryOpKind::Mul
        | BinaryOpKind::Div
        | BinaryOpKind::Mod => eval_binary_arith(args.op, &lhs, &rhs, span, sink, diagnostics),
        BinaryOpKind::Eq | BinaryOpKind::NotEq => {
            eval_binary_equality(args.op, &lhs, &rhs, span, sink, diagnostics)
        }
        BinaryOpKind::Less
        | BinaryOpKind::LessEq
        | BinaryOpKind::Greater
        | BinaryOpKind::GreaterEq => eval_binary_cmp(args.op, &lhs, &rhs, span, sink, diagnostics),
        BinaryOpKind::And | BinaryOpKind::Or => {
            eval_binary_logic(args.op, &lhs, &rhs, span, sink, diagnostics)
        }
    }
}

fn eval_binary_equality(
    op: BinaryOpKind,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if is_null_const(lhs) != is_null_const(rhs) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "cannot compare `null` with a non-null value",
            )
            .with_span(span),
        );
        return None;
    }
    if is_descriptor_ref(lhs) != is_descriptor_ref(rhs) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "cannot compare a descriptor reference (`asset.*`/`position.*`) with a value",
            )
            .with_span(span),
        );
        return None;
    }
    if let (IrType::Quantity { asset: a }, IrType::Quantity { asset: b }) = (lhs.ty, rhs.ty)
        && a != b
    {
        diagnostics.push(asset_mismatch_diag(a, b, lhs.span, rhs.span));
        return None;
    }
    if lhs.ty != rhs.ty {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "cannot compare incompatible types `{:?}` and `{:?}`",
                    lhs.ty, rhs.ty
                ),
            )
            .with_span(span),
        );
        return None;
    }
    if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
        let eq = a == b;
        let res = matches!(op, BinaryOpKind::Eq) == eq;
        Some(TypedValue::constant(
            ConstValue::Bool(res),
            IrType::Bool,
            span,
        ))
    } else {
        let op_name = if matches!(op, BinaryOpKind::Eq) {
            "eq"
        } else {
            "neq"
        };
        emit_checked_math_ssa(op_name, &[lhs, rhs], IrType::Bool, span, sink, diagnostics)
    }
}

fn eval_binary_logic(
    op: BinaryOpKind,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if lhs.ty != IrType::Bool || rhs.ty != IrType::Bool || is_null_const(lhs) || is_null_const(rhs)
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "logical operator requires boolean operands",
            )
            .with_span(span),
        );
        return None;
    }
    if let (Some(ConstValue::Bool(a)), Some(ConstValue::Bool(b))) = (lhs.as_const(), rhs.as_const())
    {
        let res = if matches!(op, BinaryOpKind::And) {
            *a && *b
        } else {
            *a || *b
        };
        Some(TypedValue::constant(
            ConstValue::Bool(res),
            IrType::Bool,
            span,
        ))
    } else {
        let op_name = if matches!(op, BinaryOpKind::And) {
            "and"
        } else {
            "or"
        };
        emit_checked_math_ssa(op_name, &[lhs, rhs], IrType::Bool, span, sink, diagnostics)
    }
}

fn eval_binary_arith_symbolic(
    op: BinaryOpKind,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let op_name = match op {
        BinaryOpKind::Plus => "add",
        BinaryOpKind::Minus => "sub",
        BinaryOpKind::Mul => "mul",
        BinaryOpKind::Div => "div",
        BinaryOpKind::Mod => "mod",
        _ => "arith",
    };
    if matches!(op, BinaryOpKind::Mul) && matches!(lhs.ty, IrType::Quantity { .. }) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "cannot multiply `Quantity<Asset>` directly; use `mul_div_down` / `mul_div_up`",
            )
            .with_span(span),
        );
        return None;
    }
    if !check_symbolic_numeric_pair(op_name, lhs, rhs, span, diagnostics) {
        return None;
    }
    emit_checked_math_ssa(op_name, &[lhs, rhs], lhs.ty, span, sink, diagnostics)
}

fn eval_binary_arith_int256(
    op: BinaryOpKind,
    a: I256,
    b: I256,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let res = match op {
        BinaryOpKind::Plus => a.checked_add(b),
        BinaryOpKind::Minus => a.checked_sub(b),
        BinaryOpKind::Mul => a.checked_mul(b),
        BinaryOpKind::Div => a.checked_div(b),
        BinaryOpKind::Mod => a.checked_rem(b),
        _ => None,
    };
    let Some(v) = res else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "checked I256 arithmetic failed (overflow, underflow, or division by zero)",
            )
            .with_span(span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Int256(v),
        IrType::Int256,
        span,
    ))
}

fn eval_binary_arith_quantity(
    op: BinaryOpKind,
    a: Quantity<AssetId>,
    b: Quantity<AssetId>,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if a.asset() != b.asset() {
        diagnostics.push(asset_mismatch_diag(
            a.asset(),
            b.asset(),
            lhs_span,
            rhs_span,
        ));
        return None;
    }
    let res = match op {
        BinaryOpKind::Plus => a.checked_add(b),
        BinaryOpKind::Minus => a.checked_sub(b),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "cannot multiply two `Quantity<Asset>` values directly; use `mul_div_down` / `mul_div_up`",
                )
                .with_span(span),
            );
            return None;
        }
    };
    match res {
        Ok(q) => Some(TypedValue::constant(
            ConstValue::Quantity(q),
            IrType::Quantity { asset: q.asset() },
            span,
        )),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("checked quantity arithmetic failed: {err}"),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn eval_binary_arith(
    op: BinaryOpKind,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if is_descriptor_ref(lhs) || is_descriptor_ref(rhs) {
        let bad_span = if is_descriptor_ref(lhs) {
            lhs.span
        } else {
            rhs.span
        };
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "descriptor reference (`asset.*` / `position.*`) cannot be used as an arithmetic operand",
            )
            .with_span(bad_span),
        );
        return None;
    }
    // Enforce explicit rounding on division of monetary `Quantity<Asset>`!
    if matches!(op, BinaryOpKind::Div | BinaryOpKind::Mod)
        && matches!(lhs.ty, IrType::Quantity { .. })
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "implicit `/` or `%` on `Quantity<Asset>` is forbidden; specify explicit rounding via `mul_div_down(...)` or `mul_div_up(...)`",
            )
            .with_span(span),
        );
        return None;
    }

    match (lhs.as_const(), rhs.as_const()) {
        (Some(ConstValue::Quantity(a)), Some(ConstValue::Quantity(b))) => {
            eval_binary_arith_quantity(op, *a, *b, lhs.span, rhs.span, span, diagnostics)
        }
        (Some(ConstValue::Uint256(a)), Some(ConstValue::Uint256(b))) => {
            let res = match op {
                BinaryOpKind::Plus => a.checked_add(*b),
                BinaryOpKind::Minus => a.checked_sub(*b),
                BinaryOpKind::Mul => a.checked_mul(*b),
                BinaryOpKind::Div => a.checked_div(*b),
                BinaryOpKind::Mod => a.checked_rem(*b),
                _ => None,
            };
            let Some(v) = res else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        "checked U256 arithmetic failed (overflow, underflow, or division by zero)",
                    )
                    .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Uint256(v),
                IrType::Uint256,
                span,
            ))
        }
        (Some(ConstValue::Int256(a)), Some(ConstValue::Int256(b))) => {
            eval_binary_arith_int256(op, *a, *b, span, diagnostics)
        }
        _ if lhs.as_const().is_none() || rhs.as_const().is_none() => {
            eval_binary_arith_symbolic(op, lhs, rhs, span, sink, diagnostics)
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "incompatible arithmetic operands: {:?} vs {:?}",
                        lhs.ty, rhs.ty
                    ),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn eval_binary_cmp(
    op: BinaryOpKind,
    lhs: &TypedValue,
    rhs: &TypedValue,
    span: SourceSpan,
    sink: Option<&mut SsaEvalSink<'_>>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let ord = match (lhs.as_const(), rhs.as_const()) {
        (Some(ConstValue::Quantity(a)), Some(ConstValue::Quantity(b))) => {
            if a.asset() != b.asset() {
                diagnostics.push(asset_mismatch_diag(
                    a.asset(),
                    b.asset(),
                    lhs.span,
                    rhs.span,
                ));
                return None;
            }
            a.raw().cmp(&b.raw())
        }
        (Some(ConstValue::Uint256(a)), Some(ConstValue::Uint256(b))) => a.cmp(b),
        (Some(ConstValue::Int256(a)), Some(ConstValue::Int256(b))) => a.cmp(b),
        (Some(ConstValue::Bps(a)), Some(ConstValue::Bps(b))) => a.cmp(b),
        _ if lhs.as_const().is_none() || rhs.as_const().is_none() => {
            let op_name = match op {
                BinaryOpKind::Less => "lt",
                BinaryOpKind::LessEq => "lte",
                BinaryOpKind::Greater => "gt",
                BinaryOpKind::GreaterEq => "gte",
                _ => "cmp",
            };
            if lhs.ty == IrType::Bps && rhs.ty == IrType::Bps {
                return emit_checked_math_ssa(
                    op_name,
                    &[lhs, rhs],
                    IrType::Bool,
                    span,
                    sink,
                    diagnostics,
                );
            }
            if !check_symbolic_numeric_pair(op_name, lhs, rhs, span, diagnostics) {
                return None;
            }
            return emit_checked_math_ssa(
                op_name,
                &[lhs, rhs],
                IrType::Bool,
                span,
                sink,
                diagnostics,
            );
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "incompatible operands for ordering comparison",
                )
                .with_span(span),
            );
            return None;
        }
    };

    let res = match op {
        BinaryOpKind::Less => ord.is_lt(),
        BinaryOpKind::LessEq => ord.is_le(),
        BinaryOpKind::Greater => ord.is_gt(),
        BinaryOpKind::GreaterEq => ord.is_ge(),
        _ => false,
    };
    Some(TypedValue::constant(
        ConstValue::Bool(res),
        IrType::Bool,
        span,
    ))
}

fn eval_for_map_key(
    arena: &AstArena,
    ke: ExprId,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ConstMapKey> {
    let k_val = eval_expr_in_scope(arena, ke, scope, diagnostics)?;
    let k_span = k_val.span;
    match k_val.payload {
        EvalPayload::Const(ConstValue::String(s)) => Some(ConstMapKey::String(s)),
        EvalPayload::Const(ConstValue::AssetRef {
            asset_id, standard, ..
        }) => Some(ConstMapKey::Asset {
            asset_id,
            standard,
            source_position: None,
        }),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "object `for` comprehension key must be a string or asset reference",
                )
                .with_span(k_span),
            );
            None
        }
    }
}

fn eval_for_predicate(
    arena: &AstArena,
    cond_expr: ExprId,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<bool> {
    let pred = eval_expr_in_scope(arena, cond_expr, scope, diagnostics)?;
    match pred.as_const() {
        Some(ConstValue::Bool(b)) => Some(*b),
        Some(_) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`for` comprehension `if` predicate must evaluate to a `bool`",
                )
                .with_span(pred.span),
            );
            None
        }
        None => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    "`for` comprehension `if` predicate must be a compile-time constant `bool`",
                )
                .with_span(pred.span),
            );
            None
        }
    }
}

fn emit_for_collection_non_list_diag(span: SourceSpan, diagnostics: &mut DiagnosticEnvelope) {
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            "`for` comprehension collection must evaluate to a compile-time list",
        )
        .with_span(span),
    );
}

fn check_comprehension_len(
    len: usize,
    expr_span: SourceSpan,
    coll_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if len <= MAX_COMPREHENSION_ITEMS {
        return true;
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2013,
            format!(
                "`for` comprehension over {len} items exceeds compile-time bound ({MAX_COMPREHENSION_ITEMS})"
            ),
        )
        .with_span(expr_span)
        .with_label(DiagnosticLabel {
            span: coll_span,
            message: format!("collection length {len} > {MAX_COMPREHENSION_ITEMS}"),
            is_primary: true,
        }),
    );
    false
}

/// Cache one immutable table and field. Only row numbers are retained, so
/// the index costs at most `MAX_COMPREHENSION_ITEMS` slots even for long keys.
/// An empty index records a rejected table to avoid repeated validation.
#[derive(Debug)]
struct RowIndex {
    list: (usize, usize),
    field: String,
    order: Vec<usize>,
}

fn row_field<'a>(row: &'a ConstValue, field: &str) -> Option<&'a ConstValue> {
    let ConstValue::Map(entries) = row else {
        return None;
    };
    map_entry(entries, field)
}

impl ConstMapIndexCache {
    fn unique_row<'a>(
        &self,
        items: &'a [ConstValue],
        field: &str,
        needle: &str,
    ) -> Option<&'a ConstValue> {
        let list = (items.as_ptr().addr(), items.len());
        let key = |i: usize| match row_field(items.get(i)?, field)? {
            ConstValue::String(s) => Some(s.as_str()),
            _ => None,
        };
        let mut guard = self.inner.try_borrow_mut().ok()?;
        let inner = guard.get_or_insert_with(MapCacheInner::default);
        let index = inner.row_index.get_or_insert_with(|| {
            let mut order: Vec<_> = (0..items.len()).collect();
            order.sort_by_cached_key(|&i| key(i));
            if order.first().and_then(|&i| key(i)).is_none()
                || order
                    .windows(2)
                    .any(|pair| matches!(pair, [a, b] if key(*a) == key(*b)))
            {
                order.clear();
            }
            Box::new(RowIndex {
                list,
                field: field.to_owned(),
                order,
            })
        });
        if index.list != list || index.field != field {
            return None;
        }
        let hit = index
            .order
            .binary_search_by_key(&Some(needle), |&i| key(i))
            .ok()?;
        items.get(*index.order.get(hit)?)
    }
}

/// Recognize only a single dotted access whose receiver is the loop
/// variable. Reserved namespaces take precedence over loop bindings.
fn loop_field<'a>(arena: &'a AstArena, expr: ExprId, var: &str) -> Option<&'a str> {
    let ExprKind::Traversal { root, ops } = arena.get_expr(expr)?.kind else {
        return None;
    };
    let ExprKind::Var(sym) = arena.get_expr(root)?.kind else {
        return None;
    };
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let TraversalOpKind::GetAttr(field) = step.kind else {
        return None;
    };
    let field = arena.resolve(field)?;
    if arena.resolve(sym)? != var
        || matches!(var, "local" | "locals" | "input" | "param" | "var")
        || is_non_binding_dotted(var, &[field])
    {
        return None;
    }
    Some(field)
}

/// A lookup of the form `[for r in local.rows : r.amount if r.id == "desk"]`.
/// Return to normal evaluation for incomplete or ambiguous tables, misses,
/// other projections, or insufficient budget so diagnostics retain their spans.
fn indexed_for_expr(
    arena: &AstArena,
    args: &ForExprArgs,
    scope: EvalScope<'_>,
    items: &[ConstValue],
    cache: &ConstMapIndexCache,
) -> Option<TypedValue> {
    if args.key_var.is_some() || args.key_expr.is_some() {
        return None;
    }
    let ExprKind::Binary {
        op: BinaryOpKind::Eq,
        lhs,
        rhs,
    } = arena.get_expr(args.cond?)?.kind
    else {
        return None;
    };
    let ExprKind::String(literal) = arena.get_expr(rhs)?.kind else {
        return None;
    };
    let var = arena.resolve(args.value_var)?;
    let key = loop_field(arena, lhs, var)?;
    let projection = match arena.get_expr(args.value_expr)?.kind {
        ExprKind::Var(sym) if arena.resolve(sym)? == var => None,
        _ => Some(loop_field(arena, args.value_expr, var)?),
    };
    // Each iteration charges the loop, equality, field, and literal.
    // The unique match adds one step for the projected field or variable.
    let budget = scope.budget?;
    let remaining = budget
        .get()
        .checked_sub(items.len().checked_mul(4)?.checked_add(1)?)?;
    let row = cache.unique_row(items, key, arena.resolve(literal)?)?;
    let value = match projection {
        Some(name) => row_field(row, name)?,
        None => row,
    };
    budget.set(remaining);
    Some(TypedValue::constant(
        ConstValue::List(vec![copy_const_value(value)]),
        IrType::Bytes,
        args.span,
    ))
}

/// One immutable list indexed by a boolean flag and a string key. Keep row numbers
/// only. The owning binding's cache also records failed validation. As with
/// `RowIndex`, only borrowed lists with a cached origin are eligible. Replacing
/// a binding clears its cache before another list can reuse the buffer address.
#[derive(Debug)]
struct GuardedRows {
    list: (usize, usize),
    flag: String,
    field: String,
    order: Option<Vec<usize>>,
}

impl GuardedRows {
    fn build(items: &[ConstValue], flag: &str, field: &str) -> Option<Vec<usize>> {
        let mut order = Vec::with_capacity(items.len());
        for (i, row) in items.iter().enumerate() {
            let ConstValue::Bool(enabled) = row_field(row, flag)? else {
                return None;
            };
            // Short circuit exactly as in the ordinary evaluator. Disabled
            // rows need neither the lookup key nor the projected field.
            if *enabled {
                Self::key(row, field)?;
                order.push(i);
            }
        }
        // Stable sorting preserves source order for repeated keys.
        order.sort_by_cached_key(|&i| Self::key(items.get(i)?, field));
        Some(order)
    }

    fn key<'a>(row: &'a ConstValue, field: &str) -> Option<&'a str> {
        match row_field(row, field)? {
            ConstValue::String(text) => Some(text),
            _ => None,
        }
    }
}

/// Recognize `[for r in rows : r.amount if r.enabled && r.id == param.desk]`.
/// Leave all other conditions and failures to normal evaluation for diagnostics.
fn indexed_guarded_rows(
    arena: &AstArena,
    args: &ForExprArgs,
    scope: EvalScope<'_>,
    items: &[ConstValue],
    cache: &ConstMapIndexCache,
) -> Option<TypedValue> {
    if args.key_var.is_some() || args.key_expr.is_some() {
        return None;
    }
    let ExprKind::Binary {
        op: BinaryOpKind::And,
        lhs: condition,
        rhs: lookup,
    } = arena.get_expr(args.cond?)?.kind
    else {
        return None;
    };
    let ExprKind::Binary {
        op: BinaryOpKind::Eq,
        lhs,
        rhs,
    } = arena.get_expr(lookup)?.kind
    else {
        return None;
    };
    let var = arena.resolve(args.value_var)?;
    let flag = loop_field(arena, condition, var)?;
    let field = loop_field(arena, lhs, var)?;
    // Bound retained names as well as the row count.
    if flag.len() > 128 || field.len() > 128 {
        return None;
    }
    let needle = match arena.get_expr(rhs)?.kind {
        ExprKind::String(sym) => arena.resolve(sym)?,
        ExprKind::Traversal { .. } => {
            let ("param", name) = single_field(arena, rhs)? else {
                return None;
            };
            // The loop binding would shadow a parameter of the same name.
            if name == var {
                return None;
            }
            let (BoundValue::Typed(value), _) = scope.lookup_binding(name)? else {
                return None;
            };
            let (Stage::Const, IrType::Bytes, Some(ConstValue::String(text))) =
                (value.stage, value.ty, value.as_const())
            else {
                return None;
            };
            text.as_str()
        }
        _ => return None,
    };
    let projection = match arena.get_expr(args.value_expr)?.kind {
        ExprKind::Var(sym) if arena.resolve(sym)? == var => None,
        _ => Some(loop_field(arena, args.value_expr, var)?),
    };

    let list = (items.as_ptr().addr(), items.len());
    let mut guard = cache.inner.try_borrow_mut().ok()?;
    let inner = guard.get_or_insert_with(MapCacheInner::default);
    let index = inner.guarded_rows.get_or_insert_with(|| {
        Box::new(GuardedRows {
            list,
            flag: flag.to_owned(),
            field: field.to_owned(),
            order: GuardedRows::build(items, flag, field),
        })
    });
    if index.list != list || index.flag != flag || index.field != field {
        return None;
    }
    let order = index.order.as_deref()?;
    let key = |i| GuardedRows::key(items.get(i)?, field);
    let start = order.partition_point(|&i| key(i) < Some(needle));
    let tail = order.get(start..)?;
    let count = tail.partition_point(|&i| key(i) == Some(needle));

    // Loop, AND and flag per row. Equality and both operands per enabled row.
    // One projection per match. Commit only after every projection succeeds.
    let budget = scope.budget?;
    let steps = items
        .len()
        .checked_add(order.len())?
        .checked_mul(3)?
        .checked_add(count)?;
    let remaining = budget.get().checked_sub(steps)?;
    let mut values = Vec::with_capacity(count);
    for &i in tail.get(..count)? {
        let row = items.get(i)?;
        let value = match projection {
            Some(name) => row_field(row, name)?,
            None => row,
        };
        values.push(copy_const_value(value));
    }
    budget.set(remaining);
    Some(TypedValue::constant(
        ConstValue::List(values),
        IrType::Bytes,
        args.span,
    ))
}

fn eval_for_expr(
    arena: &AstArena,
    args: &ForExprArgs,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let borrowed_target = try_eval_expr_borrowed(arena, args.collection, scope, diagnostics)?;
    let owned_coll: Option<TypedValue>;
    let owned_coll_cache = ConstMapIndexCache::new();
    let (items, item_origin, coll_span): (&[ConstValue], BindingOrigin<'_>, SourceSpan) =
        if let Some((c, origin, span)) = borrowed_target.borrowed_const() {
            let ConstValue::List(items) = c else {
                emit_for_collection_non_list_diag(span, diagnostics);
                return None;
            };
            (items.as_slice(), origin, span)
        } else {
            let coll_span = match borrowed_target {
                BorrowedTarget::Binding { span, .. } => {
                    emit_for_collection_non_list_diag(span, diagnostics);
                    return None;
                }
                BorrowedTarget::Projected { .. } | BorrowedTarget::NeedsOwned => {
                    let tv = eval_expr_in_scope(arena, args.collection, scope, diagnostics)?;
                    let sp = tv.span;
                    owned_coll = Some(tv);
                    sp
                }
            };
            let Some(ConstValue::List(items)) = owned_coll.as_ref().and_then(TypedValue::as_const)
            else {
                emit_for_collection_non_list_diag(coll_span, diagnostics);
                return None;
            };
            (
                items.as_slice(),
                BindingOrigin::Cached(&owned_coll_cache),
                coll_span,
            )
        };

    if !check_comprehension_len(items.len(), args.span, coll_span, diagnostics) {
        return None;
    }

    if items.len() >= MAP_INDEX_THRESHOLD
        && borrowed_target.borrowed_const().is_some()
        && let BindingOrigin::Cached(cache) = item_origin
        && let Some(result) = indexed_for_expr(arena, args, scope, items, cache)
            .or_else(|| indexed_guarded_rows(arena, args, scope, items, cache))
    {
        return Some(result);
    }

    let val_var = arena.resolve(args.value_var)?;
    let key_var = args.key_var.and_then(|s| arena.resolve(s));

    let mut out_list = if args.key_expr.is_none() {
        Vec::with_capacity(items.len())
    } else {
        Vec::new()
    };
    let mut out_map = if args.key_expr.is_some() {
        Vec::with_capacity(items.len())
    } else {
        Vec::new()
    };

    for (idx, item) in items.iter().enumerate() {
        if !charge_eval_step(scope, args.span, diagnostics) {
            return None;
        }
        let key_const = key_var.map(|_| {
            let idx_u64 = u64::try_from(idx).unwrap_or(u64::MAX);
            ConstValue::Uint256(U256::from(idx_u64))
        });
        let iter_scope = scope.with_loop(val_var, item, item_origin, key_var, key_const.as_ref());

        if let Some(cond_expr) = args.cond
            && !eval_for_predicate(arena, cond_expr, iter_scope, diagnostics)?
        {
            continue;
        }
        let projected = eval_expr_in_scope(arena, args.value_expr, iter_scope, diagnostics)?;
        let proj_span = projected.span;
        let EvalPayload::Const(proj_const) = projected.payload else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    "`for` comprehension body must produce compile-time constants",
                )
                .with_span(proj_span),
            );
            return None;
        };
        if let Some(ke) = args.key_expr {
            let map_key = eval_for_map_key(arena, ke, iter_scope, diagnostics)?;
            out_map.push((map_key, proj_const));
        } else {
            out_list.push(proj_const);
        }
    }

    let payload = if args.key_expr.is_some() {
        ConstValue::Map(out_map)
    } else {
        ConstValue::List(out_list)
    };
    Some(TypedValue::constant(payload, IrType::Bytes, args.span))
}

/// Infers the semantic [`IrType`] of a Stage-0 [`ConstValue`].
#[must_use]
pub(crate) fn infer_const_type(val: &ConstValue) -> IrType {
    match val {
        ConstValue::Null | ConstValue::Bool(_) => IrType::Bool,
        ConstValue::Uint256(_) => IrType::Uint256,
        ConstValue::Int256(_) => IrType::Int256,
        ConstValue::Bps(_) => IrType::Bps,
        ConstValue::Tick(_) => IrType::Tick,
        ConstValue::Address(_) => IrType::Address,
        ConstValue::Bytes32(_) => IrType::Bytes32,
        ConstValue::AssetRef { asset_id, .. } => IrType::Quantity { asset: *asset_id },
        ConstValue::Quantity(q) => IrType::Quantity { asset: q.asset() },
        ConstValue::PositionRef {
            receipt_asset,
            receipt_standard,
            ..
        } => {
            if *receipt_standard == ReceiptStandard::Erc721Nft
                && let hpm_domain::AssetKind::Erc20(collection) = receipt_asset.kind
            {
                return IrType::ReceiptNft {
                    chain: receipt_asset.chain,
                    collection,
                };
            }
            IrType::Shares {
                vault: *receipt_asset,
            }
        }
        ConstValue::String(_) | ConstValue::Bytes(_) | ConstValue::List(_) | ConstValue::Map(_) => {
            IrType::Bytes
        }
    }
}

/// Builds a canonical `E3020` economic-unit mismatch diagnostic highlighting both spans.
#[must_use]
pub(crate) fn asset_mismatch_diag(
    expected: AssetId,
    actual: AssetId,
    expected_span: SourceSpan,
    actual_span: SourceSpan,
) -> Diagnostic {
    let mut diag = Diagnostic::new(
        DiagCode::E3020,
        format!("asset mismatch: expected `{expected}`, got `{actual}`"),
    )
    .with_span(actual_span)
    .with_label(DiagnosticLabel {
        span: actual_span,
        message: format!("provided asset `{actual}`"),
        is_primary: true,
    })
    .with_label(DiagnosticLabel {
        span: expected_span,
        message: format!("expected asset `{expected}` here"),
        is_primary: false,
    });

    if expected.chain == actual.chain {
        diag = diag.with_help(
            "insert an explicit `swap` or wrap/unwrap step to convert between distinct assets",
        );
    } else {
        diag = diag.with_help(format!(
            "assets reside on different chains (`{}` vs `{}`); insert an explicit `bridge` action first",
            actual.chain, expected.chain
        ));
    }
    diag
}

/// Encodes a [`ConstValue`] into canonical bytes for `IrOp::ConstLiteral`.
#[must_use]
pub(crate) fn encode_const_canonical(val: &ConstValue) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_const_canonical_into(val, &mut out);
    out
}

fn write_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn write_len_prefixed_const(val: &ConstValue, out: &mut Vec<u8>) {
    let len_pos = out.len();
    out.extend_from_slice(&[0u8; 4]);
    let start = out.len();
    encode_const_canonical_into(val, out);
    let len = u32::try_from(out.len().saturating_sub(start)).unwrap_or(u32::MAX);
    if let Some(slot) = out.get_mut(len_pos..start) {
        slot.copy_from_slice(&len.to_le_bytes());
    }
}

fn encode_const_canonical_into(val: &ConstValue, out: &mut Vec<u8>) {
    match val {
        ConstValue::Null => out.push(0),
        ConstValue::Bool(b) => {
            out.push(1);
            out.push(u8::from(*b));
        }
        ConstValue::Uint256(u) => {
            out.push(2);
            out.extend_from_slice(&u.to_be_bytes::<32>());
        }
        ConstValue::Int256(i) => {
            out.push(3);
            out.extend_from_slice(&i.to_be_bytes::<32>());
        }
        ConstValue::Bps(b) => {
            out.push(4);
            out.extend_from_slice(&b.raw().to_le_bytes());
        }
        ConstValue::Tick(t) => {
            out.push(5);
            out.extend_from_slice(&t.to_le_bytes());
        }
        ConstValue::Address(a) => {
            out.push(6);
            out.extend_from_slice(a.as_slice());
        }
        ConstValue::String(s) => {
            out.push(7);
            out.extend_from_slice(s.as_bytes());
        }
        ConstValue::Bytes(b) => {
            out.push(8);
            out.extend_from_slice(b);
        }
        ConstValue::Bytes32(b) => {
            out.push(9);
            out.extend_from_slice(b.as_slice());
        }
        ConstValue::AssetRef { asset_id, .. } => {
            out.push(10);
            let _ = write!(out, "{asset_id}");
        }
        ConstValue::Quantity(q) => {
            out.push(11);
            let _ = write!(out, "{}", q.asset());
            out.push(b':');
            out.extend_from_slice(&q.raw().to_be_bytes::<32>());
        }
        ConstValue::PositionRef {
            name,
            receipt_asset,
            ..
        } => {
            out.push(12);
            write_len_prefixed_bytes(out, name.as_bytes());
            let _ = write!(out, "{receipt_asset}");
        }
        ConstValue::List(items) => {
            out.push(13);
            let count = u32::try_from(items.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for item in items {
                write_len_prefixed_const(item, out);
            }
        }
        ConstValue::Map(entries) => {
            out.push(14);
            let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for (k, v) in entries {
                match k {
                    ConstMapKey::String(s) => {
                        out.push(0);
                        write_len_prefixed_bytes(out, s.as_bytes());
                    }
                    ConstMapKey::Asset {
                        asset_id,
                        source_position,
                        ..
                    } => {
                        out.push(1);
                        let rendered = asset_id.to_string();
                        write_len_prefixed_bytes(out, rendered.as_bytes());
                        match source_position {
                            Some(pos) => {
                                out.push(1);
                                write_len_prefixed_bytes(out, pos.as_bytes());
                            }
                            None => out.push(0),
                        }
                    }
                }
                write_len_prefixed_const(v, out);
            }
        }
    }
}

#[test]
fn filtered_rows_match_materialized_list_even_with_late_errors_and_short_budgets() {
    use hpm_domain::{FileId, SourceFile};

    let parse = |receiver: &str| {
        let body = "
            locals {
                active = [for r in local.rows : r if r.enabled][1].amount
                row = [for r in local.rows : r if r.enabled][0]
                past_end = [for r in local.rows : r if r.enabled][2]
                missing = [for r in local.rows : r if r.enabled][0].absent
            }
        "
        .replace("local.rows", &format!("{receiver}.rows"));
        let file = SourceFile::new(FileId(0), "filter.hcl", body).expect("source");
        let parsed = crate::parse_source(&file);
        assert!(!parsed.diagnostics.has_errors());
        parsed.arena
    };
    // Equal-length names preserve spans. A parameter forces ordinary evaluation.
    let direct = parse("local");
    let materialized = parse("param");
    let row = |enabled, amount: u64| {
        ConstValue::Map(vec![
            (ConstMapKey::String("enabled".into()), enabled),
            (
                ConstMapKey::String("amount".into()),
                ConstValue::Uint256(U256::from(amount)),
            ),
        ])
    };
    for last in [ConstValue::Bool(true), ConstValue::Null] {
        let rows = ConstValue::List(vec![
            row(ConstValue::Bool(true), 10),
            row(ConstValue::Bool(false), 20),
            row(last, 30),
        ]);
        let table = TypedValue::constant(rows, IrType::Bytes, SourceSpan::new(FileId(0), 0, 0));
        let mut env = EvalEnv::default();
        env.locals.insert("rows".into(), table.clone());
        env.inputs.insert("rows".into(), table);
        for name in ["active", "row", "past_end", "missing"] {
            for steps in 0..=14 {
                let evaluate = |arena: &AstArena| {
                    let block = arena.blocks(&arena.top_blocks).next().expect("locals");
                    let expr = arena.find_attr(block, name).expect("expression").value;
                    let budget = core::cell::Cell::new(steps);
                    let cache = ConstMapIndexCache::new();
                    let scope = EvalScope::from_env(&env).with_call_state(&budget, &cache, &cache);
                    let mut diagnostics = DiagnosticEnvelope::new();
                    let value = eval_expr_in_scope(arena, expr, scope, &mut diagnostics);
                    (value, diagnostics, budget.get())
                };
                assert_eq!(
                    evaluate(&direct),
                    evaluate(&materialized),
                    "{name}, {steps} steps"
                );
            }
        }
    }
}

#[cfg(test)]
mod compound_sweep_differential_tests {
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{ProptestConfig, Strategy, any, prop_assert_eq, prop_oneof, proptest};

    use super::{
        COMPOUND_BPS_SCALE, CompoundSweepError, CompoundSweepLeg, CompoundSweepMode,
        CompoundSweepPlan, Rounding, U256, checked_mul_div_u256, compute_max_drift_bps,
        enforce_exact_post_sweep_caps, plan_compound_sweep,
    };

    /// Verbatim pre-optimization reference implementation of `waterfill_proportional_subset`
    /// (`e892d2d`) used strictly for wei-for-wei differential verification.
    fn waterfill_proportional_subset_reference(
        reward_pool: U256,
        active: &[usize],
        weights: &[U256],
        headrooms: &[U256],
        legs: &[CompoundSweepLeg],
    ) -> Result<Vec<(usize, U256)>, CompoundSweepError> {
        let mut alloc_map: Vec<(usize, U256)> =
            active.iter().map(|&idx| (idx, U256::ZERO)).collect();
        let mut remaining = reward_pool;
        let mut uncapped: Vec<usize> = (0..alloc_map.len()).collect();

        while !remaining.is_zero() && !uncapped.is_empty() {
            let mut weight_sum = U256::ZERO;
            for &pos in &uncapped {
                let Some(&(leg_idx, _)) = alloc_map.get(pos) else {
                    continue;
                };
                let w = weights.get(leg_idx).copied().unwrap_or(U256::ZERO);
                weight_sum = weight_sum
                    .checked_add(w)
                    .ok_or(CompoundSweepError::Overflow)?;
            }
            if weight_sum.is_zero() {
                break;
            }

            let round_budget = remaining;
            let mut distributed = U256::ZERO;
            let mut next_uncapped: Vec<usize> = Vec::with_capacity(uncapped.len());
            let mut any_capped = false;

            for &pos in &uncapped {
                let Some(&mut (leg_idx, ref mut cur_alloc)) = alloc_map.get_mut(pos) else {
                    continue;
                };
                let w = weights.get(leg_idx).copied().unwrap_or(U256::ZERO);
                let room = headrooms
                    .get(leg_idx)
                    .copied()
                    .unwrap_or(U256::ZERO)
                    .saturating_sub(*cur_alloc);
                let share = checked_mul_div_u256(
                    *round_budget.as_limbs(),
                    *w.as_limbs(),
                    *weight_sum.as_limbs(),
                    Rounding::Down,
                )
                .map(U256::from_limbs)
                .map_err(|_| CompoundSweepError::Overflow)?;

                if share >= room {
                    *cur_alloc = cur_alloc.saturating_add(room);
                    distributed = distributed.saturating_add(room);
                    any_capped = true;
                } else {
                    *cur_alloc = cur_alloc.saturating_add(share);
                    distributed = distributed.saturating_add(share);
                    next_uncapped.push(pos);
                }
            }

            remaining = remaining.saturating_sub(distributed);
            if !any_capped {
                next_uncapped.sort_unstable_by(|&a, &b| {
                    let la = alloc_map.get(a).map_or(0, |&(i, _)| i);
                    let lb = alloc_map.get(b).map_or(0, |&(i, _)| i);
                    let wa = weights.get(la).copied().unwrap_or(U256::ZERO);
                    let wb = weights.get(lb).copied().unwrap_or(U256::ZERO);
                    let ida = legs.get(la).map_or("", |l| l.id.as_str());
                    let idb = legs.get(lb).map_or("", |l| l.id.as_str());
                    wb.cmp(&wa).then_with(|| ida.cmp(idb))
                });
                for pos in next_uncapped {
                    if remaining.is_zero() {
                        break;
                    }
                    let Some(&mut (leg_idx, ref mut cur_alloc)) = alloc_map.get_mut(pos) else {
                        continue;
                    };
                    let room = headrooms
                        .get(leg_idx)
                        .copied()
                        .unwrap_or(U256::ZERO)
                        .saturating_sub(*cur_alloc);
                    let add = remaining.min(room);
                    *cur_alloc = cur_alloc.saturating_add(add);
                    remaining = remaining.saturating_sub(add);
                }
                break;
            }
            uncapped = next_uncapped;
        }

        Ok(alloc_map)
    }

    /// Verbatim pre-optimization reference implementation of `plan_compound_sweep` for
    /// `Proportional` and `PerPosition` modes (`e892d2d`).
    #[expect(
        clippy::too_many_lines,
        reason = "verbatim pre-optimization reference solver kept intact for wei-for-wei differential testing"
    )]
    fn plan_compound_sweep_reference(
        reward_pool: U256,
        marginal_deposit_gas: U256,
        max_fee_drag_bps: U256,
        max_recipients: usize,
        mode: CompoundSweepMode,
        legs: &[CompoundSweepLeg],
    ) -> Result<CompoundSweepPlan, CompoundSweepError> {
        let bps_scale = U256::from(COMPOUND_BPS_SCALE);
        if max_fee_drag_bps.is_zero() || max_fee_drag_bps > bps_scale {
            return Err(CompoundSweepError::InvalidMaxFeeDragBps(max_fee_drag_bps));
        }
        for leg in legs {
            if leg.target_weight_bps > bps_scale {
                return Err(CompoundSweepError::WeightExceedsBpsCap(
                    String::from(leg.id.as_str()),
                    leg.target_weight_bps,
                ));
            }
            if leg.max_weight_bps > bps_scale {
                return Err(CompoundSweepError::WeightExceedsBpsCap(
                    String::from(leg.id.as_str()),
                    leg.max_weight_bps,
                ));
            }
        }

        let min_economic_leg = if marginal_deposit_gas.is_zero() {
            U256::ZERO
        } else {
            checked_mul_div_u256(
                *marginal_deposit_gas.as_limbs(),
                *bps_scale.as_limbs(),
                *max_fee_drag_bps.as_limbs(),
                Rounding::Up,
            )
            .map(U256::from_limbs)
            .map_err(|_| CompoundSweepError::Overflow)?
        };

        let before_values: Vec<U256> = legs.iter().map(|l| l.current_value).collect();
        let max_drift_before_bps = compute_max_drift_bps(&before_values, legs)?;

        let effective_max_recipients = max_recipients.min(legs.len());
        if reward_pool.is_zero()
            || legs.is_empty()
            || effective_max_recipients == 0
            || reward_pool < min_economic_leg
        {
            let allocations = legs
                .iter()
                .map(|l| (String::from(l.id.as_str()), U256::ZERO))
                .collect();
            return Ok(CompoundSweepPlan {
                execute: false,
                total_allocated: U256::ZERO,
                unallocated_dust: reward_pool,
                min_economic_leg,
                selected_count: U256::ZERO,
                skipped_dust_count: U256::from(u64::try_from(legs.len()).unwrap_or(u64::MAX)),
                max_drift_before_bps,
                max_drift_after_bps: max_drift_before_bps,
                allocations,
            });
        }

        let mut total_current = U256::ZERO;
        for leg in legs {
            total_current = total_current
                .checked_add(leg.current_value)
                .ok_or(CompoundSweepError::Overflow)?;
        }
        let total_after = total_current
            .checked_add(reward_pool)
            .ok_or(CompoundSweepError::Overflow)?;

        let mut headrooms: Vec<U256> = Vec::with_capacity(legs.len());
        for leg in legs {
            let max_allowed = checked_mul_div_u256(
                *total_after.as_limbs(),
                *leg.max_weight_bps.as_limbs(),
                *bps_scale.as_limbs(),
                Rounding::Down,
            )
            .map(U256::from_limbs)
            .map_err(|_| CompoundSweepError::Overflow)?;
            headrooms.push(max_allowed.saturating_sub(leg.current_value));
        }

        let mut allocs = vec![U256::ZERO; legs.len()];
        let weights: Vec<U256> = legs
            .iter()
            .map(|l| match mode {
                CompoundSweepMode::Proportional => l.target_weight_bps,
                CompoundSweepMode::PerPosition => l.current_value,
                CompoundSweepMode::UnderweightRebalance | CompoundSweepMode::HighestApy => {
                    U256::ZERO
                }
            })
            .collect();

        let mut active: Vec<usize> = (0..legs.len())
            .filter(|&i| {
                let w = weights.get(i).copied().unwrap_or(U256::ZERO);
                let h = headrooms.get(i).copied().unwrap_or(U256::ZERO);
                !w.is_zero() && !h.is_zero() && h >= min_economic_leg
            })
            .collect();

        active.sort_unstable_by(|&a, &b| {
            let wa = weights.get(a).copied().unwrap_or(U256::ZERO);
            let wb = weights.get(b).copied().unwrap_or(U256::ZERO);
            let ha = headrooms.get(a).copied().unwrap_or(U256::ZERO);
            let hb = headrooms.get(b).copied().unwrap_or(U256::ZERO);
            let ida = legs.get(a).map_or("", |l| l.id.as_str());
            let idb = legs.get(b).map_or("", |l| l.id.as_str());
            wb.cmp(&wa)
                .then_with(|| hb.cmp(&ha))
                .then_with(|| ida.cmp(idb))
        });
        active.truncate(effective_max_recipients);

        while !active.is_empty() {
            let tentative = waterfill_proportional_subset_reference(
                reward_pool,
                &active,
                &weights,
                &headrooms,
                legs,
            )?;
            let smallest_sub_dust = tentative
                .iter()
                .enumerate()
                .filter(|&(_, &(_, amt))| amt.is_zero() || amt < min_economic_leg)
                .min_by(|&(_, &(ia, aa)), &(_, &(ib, ab))| {
                    let wa = weights.get(ia).copied().unwrap_or(U256::ZERO);
                    let wb = weights.get(ib).copied().unwrap_or(U256::ZERO);
                    let ida = legs.get(ia).map_or("", |l| l.id.as_str());
                    let idb = legs.get(ib).map_or("", |l| l.id.as_str());
                    aa.cmp(&ab)
                        .then_with(|| wa.cmp(&wb))
                        .then_with(|| idb.cmp(ida))
                })
                .map(|(pos, _)| pos);
            if let Some(drop_pos) = smallest_sub_dust {
                let _ = active.remove(drop_pos);
            } else {
                for (leg_idx, amt) in tentative {
                    if let Some(slot) = allocs.get_mut(leg_idx) {
                        *slot = amt;
                    }
                }
                break;
            }
        }

        enforce_exact_post_sweep_caps(&mut allocs, legs, total_current, min_economic_leg)?;

        let mut total_allocated = U256::ZERO;
        let mut selected_count = 0usize;
        let mut after_values: Vec<U256> = Vec::with_capacity(legs.len());
        let mut allocations: Vec<(String, U256)> = Vec::with_capacity(legs.len());

        for (leg, &amt) in legs.iter().zip(allocs.iter()) {
            if !amt.is_zero() {
                selected_count = selected_count.saturating_add(1);
                total_allocated = total_allocated
                    .checked_add(amt)
                    .ok_or(CompoundSweepError::Overflow)?;
            }
            let post_val = leg
                .current_value
                .checked_add(amt)
                .ok_or(CompoundSweepError::Overflow)?;
            after_values.push(post_val);
            allocations.push((String::from(leg.id.as_str()), amt));
        }

        let unallocated_dust = reward_pool.saturating_sub(total_allocated);
        let skipped_dust_count = legs.len().saturating_sub(selected_count);
        let max_drift_after_bps = compute_max_drift_bps(&after_values, legs)?;
        let execute = selected_count > 0 && !total_allocated.is_zero();

        Ok(CompoundSweepPlan {
            execute,
            total_allocated,
            unallocated_dust,
            min_economic_leg,
            selected_count: U256::from(u64::try_from(selected_count).unwrap_or(u64::MAX)),
            skipped_dust_count: U256::from(u64::try_from(skipped_dust_count).unwrap_or(u64::MAX)),
            max_drift_before_bps,
            max_drift_after_bps,
            allocations,
        })
    }

    fn u(val: u64) -> U256 {
        U256::from(val)
    }

    fn leg(
        id: &str,
        current: U256,
        target_bps: u64,
        max_bps: u64,
        apy_bps: u64,
    ) -> CompoundSweepLeg {
        CompoundSweepLeg {
            id: String::from(id),
            current_value: current,
            target_weight_bps: u(target_bps),
            max_weight_bps: u(max_bps),
            net_apy_bps: u(apy_bps),
        }
    }

    fn assert_matches_reference(
        reward_pool: U256,
        gas: U256,
        max_fee_drag_bps: U256,
        max_recipients: usize,
        legs: &[CompoundSweepLeg],
    ) {
        for mode in [
            CompoundSweepMode::Proportional,
            CompoundSweepMode::PerPosition,
        ] {
            let expected = plan_compound_sweep_reference(
                reward_pool,
                gas,
                max_fee_drag_bps,
                max_recipients,
                mode,
                legs,
            );
            let actual = plan_compound_sweep(
                reward_pool,
                gas,
                max_fee_drag_bps,
                max_recipients,
                mode,
                legs,
            );
            assert_eq!(
                actual, expected,
                "wei-for-wei parity mismatch in mode={mode:?} pool={reward_pool} gas={gas} drag={max_fee_drag_bps} max_rec={max_recipients}"
            );
        }
    }

    #[test]
    fn differential_multi_round_floor_divergence_7leg_counterexample() {
        // Multi-round waterfill produces `[1, 4, 0, 0, 0, 0, 10]` on B=15, w=[2(h=1), 4, 1, 1, 1, 1, 6]
        // whereas naive single-pass continuous waterfill would produce `[1, 4, 1, 1, 1, 1, 6]`.
        // Construct exact headrooms via total_after = 10_000 (current_value = 9_985 - ...):
        // Use current_value = 0 on leg 0 with max_weight_bps = 1 (floor(10_000 * 1 / 10_000) = 1),
        // and carry total_current = 9_985 on leg 6 with max_weight_bps = 10_000.
        let legs = vec![
            leg("l0", u(0), 2, 1, 500),
            leg("l1", u(0), 4, 10_000, 500),
            leg("l2", u(0), 1, 10_000, 500),
            leg("l3", u(0), 1, 10_000, 500),
            leg("l4", u(0), 1, 10_000, 500),
            leg("l5", u(0), 1, 10_000, 500),
            leg("l6", u(9_985), 6, 10_000, 500),
        ];
        for gas in [0u64, 1] {
            for drag in [10_000u64, 5_000] {
                assert_matches_reference(u(15), u(gas), u(drag), 7, &legs);
            }
        }
    }

    #[test]
    fn differential_non_monotone_prefix_8_and_9_leg_counterexample() {
        // P(8) = true (`[2, 10, 10, 10, 10, 10, 2, 2]`), P(7) = false (`[2, 13, 10, 10, 10, 10, 1]`)
        // at B = 56, M = 2, weights = [20, 5, 5, 5, 5, 5, 1, 1], h0 = 2.
        // Adding a 9th leg (`w = 1`) forces dropping from k = 9 to k = 8, catching any naive
        // binary search over `P(k)`.
        // Set total_after = 10_000 -> current_value on leg 1 = 9_944, B = 56, leg 0 max_weight_bps = 2 -> h0 = 2!
        let mut legs = vec![
            leg("l0", u(0), 20, 2, 500),
            leg("l1", u(9_944), 5, 10_000, 500),
            leg("l2", u(0), 5, 10_000, 500),
            leg("l3", u(0), 5, 10_000, 500),
            leg("l4", u(0), 5, 10_000, 500),
            leg("l5", u(0), 5, 10_000, 500),
            leg("l6", u(0), 1, 10_000, 500),
            leg("l7", u(0), 1, 10_000, 500),
            leg("l8", u(0), 1, 10_000, 500),
        ];
        // min_economic_leg = ceil(1 * 10_000 / 5_000) = 2
        assert_matches_reference(u(56), u(1), u(5_000), 9, &legs);
        assert_matches_reference(u(56), u(1), u(5_000), 8, &legs);
        assert_matches_reference(u(56), u(1), u(5_000), 7, &legs);
        let _ = legs.pop();
        assert_matches_reference(u(56), u(1), u(5_000), 8, &legs);
    }

    #[test]
    fn differential_overshoot_above_continuous_waterfill_65_legs() {
        // Adversarial case where `k_true` exceeds the continuous waterfill threshold `k_star` by
        // +10 legs (`n_cap = 5, n_mid = 50, n_tail = 10, w_mid = 7, w_tail = 5, M = 2, B = 160`).
        // Set total_after = 10_000 (current_value = 9_840 on an uncapped leg, B = 160) so
        // `max_weight_bps = 2..=6` gives exact integer headrooms `2..=6`.
        let mut legs = Vec::with_capacity(70);
        for i in 0..5u64 {
            legs.push(leg(&format!("cap_{i:02}"), u(0), 35, 2 + i, 500));
        }
        for i in 0..50u64 {
            let cur = if i == 0 { u(9_840) } else { u(0) };
            legs.push(leg(&format!("mid_{i:02}"), cur, 7, 10_000, 500));
        }
        for i in 0..15u64 {
            legs.push(leg(&format!("tail_{i:02}"), u(0), 5, 10_000, 500));
        }
        // min_economic_leg = ceil(1 * 10_000 / 5_000) = 2
        for pool in [158u64, 159, 160, 161, 162, 170, 180] {
            assert_matches_reference(u(pool), u(1), u(5_000), 70, &legs);
        }
    }

    #[test]
    fn differential_ties_zero_weights_duplicate_ids_and_one_wei_boundaries() {
        // Equal weights, differing headrooms, lexicographic ID tie-breaks, zero weights,
        // zero headrooms, and 1-wei dust boundaries.
        let legs = vec![
            leg("z_zero_w", u(500), 0, 10_000, 900),
            leg("y_zero_cap", u(500), 2_000, 0, 900),
            leg("c_tie", u(100), 1_000, 2_000, 500),
            leg("a_tie", u(100), 1_000, 1_500, 500),
            leg("b_tie", u(100), 1_000, 3_000, 500),
            leg("d_small", u(100), 333, 10_000, 400),
            leg("e_tiny", u(100), 1, 10_000, 300),
        ];
        for pool in [0u64, 1, 2, 99, 100, 101, 299, 300, 301, 999, 1_000, 10_000] {
            for gas in [0u64, 1, 10, 50] {
                for max_rec in [0usize, 1, 2, 3, 5, 7] {
                    assert_matches_reference(u(pool), u(gas), u(100), max_rec, &legs);
                }
            }
        }

        // Direct Rust API duplicate `(weight, id)` fallback verification.
        let dup_legs = vec![
            leg("dup", u(100), 1_000, 1_500, 500),
            leg("dup", u(100), 1_000, 4_000, 600),
            leg("other", u(100), 500, 10_000, 400),
        ];
        for pool in [50u64, 150, 500, 2_000] {
            for gas in [0u64, 1, 5] {
                assert_matches_reference(u(pool), u(gas), u(100), 3, &dup_legs);
            }
        }
    }

    #[test]
    fn differential_huge_u256_near_overflow_and_u576_paths() {
        let base = U256::MAX >> 6usize;
        let legs = vec![
            leg("h0", base, 9_000, 1_500, 1_200),
            leg("h1", base >> 1usize, 7_000, 2_000, 1_100),
            leg("h2", base >> 2usize, 5_000, 3_000, 1_000),
            leg("h3", base >> 3usize, 2_000, 10_000, 900),
            leg("h4", base >> 4usize, 500, 10_000, 800),
            leg("h5", base >> 5usize, 100, 10_000, 700),
        ];
        let pool = U256::MAX >> 5usize;
        for shift in [6usize, 8, 10, 12] {
            let gas = U256::MAX >> shift;
            assert_matches_reference(pool, gas, u(500), 6, &legs);
            assert_matches_reference(pool, gas, u(500), 4, &legs);
        }
        assert_matches_reference(pool, U256::ZERO, u(100), 6, &legs);

        // Overflow error parity (`total_current + reward_pool` overflows `U256`).
        let overflow_legs = vec![
            leg("o0", U256::MAX - u(10), 5_000, 10_000, 500),
            leg("o1", u(5), 5_000, 10_000, 500),
        ];
        assert_matches_reference(u(20), u(0), u(100), 2, &overflow_legs);
    }

    fn arb_general_case() -> impl Strategy<Value = (U256, U256, U256, usize, Vec<CompoundSweepLeg>)>
    {
        prop_vec(
            (
                0u64..=100_000,
                prop_oneof![0u64..=10, 1u64..=10_000],
                prop_oneof![0u64..=200, 1u64..=10_000],
                0u64..=5_000,
            ),
            1..=24,
        )
        .prop_flat_map(|raw_legs| {
            let n = raw_legs.len();
            let legs: Vec<CompoundSweepLeg> = raw_legs
                .into_iter()
                .enumerate()
                .map(|(i, (cur, tw, mw, apy))| leg(&format!("leg_{i:02}"), u(cur), tw, mw, apy))
                .collect();
            (
                prop_oneof![0u64..=200, 1u64..=500_000],
                prop_oneof![0u64..=5, 1u64..=5_000],
                1u64..=10_000,
                0usize..=n.saturating_add(2),
            )
                .prop_map(move |(pool, gas, drag, max_rec)| {
                    (u(pool), u(gas), u(drag), max_rec, legs.clone())
                })
        })
    }

    fn arb_small_boundary_case()
    -> impl Strategy<Value = (U256, U256, U256, usize, Vec<CompoundSweepLeg>)> {
        prop_vec(
            (
                0u64..=60,
                prop_oneof![0u64..=1, 1u64..=25],
                prop_oneof![0u64..=50, 50u64..=10_000],
                0u64..=1_000,
            ),
            1..=18,
        )
        .prop_flat_map(|raw_legs| {
            let n = raw_legs.len();
            let legs: Vec<CompoundSweepLeg> = raw_legs
                .into_iter()
                .enumerate()
                .map(|(i, (cur, tw, mw, apy))| leg(&format!("sm_{i:02}"), u(cur), tw, mw, apy))
                .collect();
            (
                0u64..=250,
                0u64..=3,
                prop_oneof![1_000u64..=10_000, 100u64..=1_000],
                0usize..=n,
            )
                .prop_map(move |(pool, gas, drag, max_rec)| {
                    (u(pool), u(gas), u(drag), max_rec, legs.clone())
                })
        })
    }

    fn arb_huge_u256_case()
    -> impl Strategy<Value = (U256, U256, U256, usize, Vec<CompoundSweepLeg>)> {
        prop_vec(
            (any::<u128>(), 0u64..=10_000, 0u64..=10_000, 0usize..=96),
            1..=12,
        )
        .prop_flat_map(|raw_legs| {
            let n = raw_legs.len();
            let legs: Vec<CompoundSweepLeg> = raw_legs
                .into_iter()
                .enumerate()
                .map(|(i, (cur_lo, tw, mw, shift))| {
                    let cur = U256::from(cur_lo) << shift;
                    leg(&format!("big_{i:02}"), cur, tw, mw, 500)
                })
                .collect();
            (
                any::<u128>(),
                0usize..=100,
                any::<u128>(),
                0usize..=90,
                1u64..=10_000,
                0usize..=n,
            )
                .prop_map(move |(pool_lo, pool_sh, gas_lo, gas_sh, drag, max_rec)| {
                    let pool = U256::from(pool_lo) << pool_sh;
                    let gas = U256::from(gas_lo) << gas_sh;
                    (pool, gas, u(drag), max_rec, legs.clone())
                })
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn proptest_proportional_and_per_position_bit_exact(
            (pool, gas, drag, max_rec, legs) in arb_general_case()
        ) {
            for mode in [CompoundSweepMode::Proportional, CompoundSweepMode::PerPosition] {
                let expected = plan_compound_sweep_reference(pool, gas, drag, max_rec, mode, &legs);
                let actual = plan_compound_sweep(pool, gas, drag, max_rec, mode, &legs);
                prop_assert_eq!(actual, expected, "mismatch for mode={:?}", mode);
            }
        }

        #[test]
        fn proptest_small_integer_near_dust_boundary_stress(
            (pool, gas, drag, max_rec, legs) in arb_small_boundary_case()
        ) {
            for mode in [CompoundSweepMode::Proportional, CompoundSweepMode::PerPosition] {
                let expected = plan_compound_sweep_reference(pool, gas, drag, max_rec, mode, &legs);
                let actual = plan_compound_sweep(pool, gas, drag, max_rec, mode, &legs);
                prop_assert_eq!(actual, expected, "small boundary mismatch for mode={:?}", mode);
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_huge_u256_bit_exact(
            (pool, gas, drag, max_rec, legs) in arb_huge_u256_case()
        ) {
            for mode in [CompoundSweepMode::Proportional, CompoundSweepMode::PerPosition] {
                let expected = plan_compound_sweep_reference(pool, gas, drag, max_rec, mode, &legs);
                let actual = plan_compound_sweep(pool, gas, drag, max_rec, mode, &legs);
                prop_assert_eq!(actual, expected, "huge u256 mismatch for mode={:?}", mode);
            }
        }
    }
}

#[cfg(test)]
mod filtered_rows_tests {
    use super::*;

    #[test]
    fn filtered_row_index_keeps_only_unique_string_keys_and_follows_clear() {
        let cache = ConstMapIndexCache::new();
        let rows = |names: &[&str]| {
            names
                .iter()
                .map(|name| {
                    ConstValue::Map(vec![
                        (
                            ConstMapKey::String("id".into()),
                            ConstValue::String((*name).to_owned()),
                        ),
                        (
                            ConstMapKey::String("id".into()),
                            ConstValue::String("ignored".into()),
                        ),
                    ])
                })
                .collect::<Vec<_>>()
        };
        let table = rows(&["z", "é", "", "aa"]);
        for (i, name) in [(2, ""), (0, "z"), (1, "é"), (3, "aa")] {
            let row = table.get(i).expect("test row");
            assert_eq!(cache.unique_row(&table, "id", name), Some(row));
        }
        assert_eq!(cache.unique_row(&table, "id", "ignored"), None);
        assert_eq!(cache.unique_row(&table, "other", "z"), None);
        let replacement = rows(&["first", "z"]);
        assert_eq!(cache.unique_row(&replacement, "id", "z"), None);
        cache.clear();
        assert_eq!(
            cache.unique_row(&replacement, "id", "z"),
            replacement.last()
        );
        let duplicate = rows(&["z", "é", "z"]);
        cache.clear();
        assert_eq!(cache.unique_row(&duplicate, "id", "z"), None);
        let mut malformed = rows(&["z", "é"]);
        malformed.push(ConstValue::Map(Vec::new()));
        cache.clear();
        assert_eq!(cache.unique_row(&malformed, "id", "z"), None);
    }

    #[test]
    fn filtered_comprehension_preserves_values_diagnostics_and_step_budget() {
        use hpm_domain::{FileId, SourceFile};

        let source = SourceFile::new(
            FileId(0),
            "filter.hcl",
            r#"
            locals {
                amount = [for r in local.rows : r.amount if r.id == "desk7"]
                row = [for r in local.rows : r if r.id == "desk15"]
                missing = [for r in local.rows : r.amount if r.id == "desk20"]
                absent = [for r in local.rows : r.other if r.id == "desk0"]
            }
        "#,
        )
        .expect("source");
        let parsed = crate::parse_source(&source);
        assert!(!parsed.diagnostics.has_errors());
        let arena = &parsed.arena;
        let block = arena.blocks(&arena.top_blocks).next().expect("locals");
        let rows = (0..16u64)
            .map(|i| {
                ConstValue::Map(vec![
                    (
                        ConstMapKey::String("id".into()),
                        ConstValue::String(format!("desk{i}")),
                    ),
                    (
                        ConstMapKey::String("amount".into()),
                        ConstValue::Uint256(U256::from(i)),
                    ),
                ])
            })
            .collect();
        let mut env = EvalEnv::default();
        env.locals.insert(
            "rows".into(),
            TypedValue::constant(ConstValue::List(rows), IrType::Bytes, block.span),
        );
        let indexed = ConstMapIndexCache::new();
        let scan = ConstMapIndexCache::new();
        // Hold a borrow so the second cache must always use the ordinary scan.
        let _borrow = scan.inner.borrow();
        for name in ["amount", "row", "missing", "absent"] {
            let expr = arena.find_attr(block, name).expect("expression").value;
            for steps in 0..=70 {
                let evaluate = |cache: &ConstMapIndexCache| {
                    let budget = core::cell::Cell::new(steps);
                    let scope = EvalScope::from_env(&env).with_call_state(&budget, cache, cache);
                    let mut diags = DiagnosticEnvelope::new();
                    let value = eval_expr_in_scope(arena, expr, scope, &mut diags);
                    (value, diags, budget.get())
                };
                assert_eq!(evaluate(&indexed), evaluate(&scan), "{name}, {steps} steps");
            }
        }
        assert!(
            indexed
                .inner
                .borrow()
                .as_ref()
                .is_some_and(|inner| inner.row_index.is_some())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarded_row_lookup_preserves_short_circuit_order_spans_and_step_budget() {
        use hpm_domain::{FileId, SourceFile};

        let source = SourceFile::new(
            FileId(0),
            "guard.hcl",
            r#"
            locals {
                field  = [for r in local.rows : r.amount if r.active && r.id == "é"]
                row    = [for r in local.rows : r if r.active && r.id == param.desk]
                miss   = [for r in local.rows : r if r.active && r.id == "absent"]
                shadow = [for r in local.rows : r if r.active && r.id == param.r]
                changed = [for r in local.rows : r if r.active && r.other == "é"]
                temporary = [for r in [for x in local.rows : x] : r.amount if r.active && r.id == "é"]
            }
            "#,
        )
        .expect("source");
        let parsed = crate::parse_source(&source);
        assert!(!parsed.diagnostics.has_errors());
        let arena = &parsed.arena;
        let block = arena.blocks(&arena.top_blocks).next().expect("locals");
        let indexed = ConstMapIndexCache::new();
        let scan = ConstMapIndexCache::new();
        // Force the reference path to run each predicate and projection.
        let _borrow = scan.inner.borrow();
        for invalid in ["", "amount", "id", "active"] {
            let mut env = EvalEnv::default();
            let rows = (0..16_u64)
                .map(|i| {
                    let mut entries = vec![(
                        ConstMapKey::String("active".into()),
                        ConstValue::Bool(i != 0),
                    )];
                    // The disabled row lacks the key and the projected field.
                    if i != 0 {
                        entries.push((
                            ConstMapKey::String("id".into()),
                            ConstValue::String(if i % 2 == 1 { "é" } else { "a" }.into()),
                        ));
                        entries.push((
                            ConstMapKey::String("amount".into()),
                            ConstValue::Uint256(U256::from(i)),
                        ));
                    }
                    if i == 15 {
                        entries.retain(
                            |(key, _)| !matches!(key, ConstMapKey::String(name) if name == invalid),
                        );
                    }
                    ConstValue::Map(entries)
                })
                .collect();
            env.locals.insert(
                "rows".into(),
                TypedValue::constant(ConstValue::List(rows), IrType::Bytes, block.span),
            );
            for param in ["desk", "r"] {
                env.bindings.insert(
                    param.into(),
                    TypedValue::constant(ConstValue::String("é".into()), IrType::Bytes, block.span),
                );
            }
            for name in ["field", "row", "miss", "shadow", "changed", "temporary"] {
                let expr = arena.find_attr(block, name).expect("expression").value;
                for steps in 0..=140 {
                    let evaluate = |cache: &ConstMapIndexCache| {
                        let budget = core::cell::Cell::new(steps);
                        let scope =
                            EvalScope::from_env(&env).with_call_state(&budget, cache, cache);
                        let mut diags = DiagnosticEnvelope::new();
                        let value = eval_expr_in_scope(arena, expr, scope, &mut diags);
                        (value, diags, budget.get())
                    };
                    assert_eq!(
                        evaluate(&indexed),
                        evaluate(&scan),
                        "{name}, {steps} steps, missing {invalid}"
                    );
                }
            }
            assert_eq!(
                indexed
                    .inner
                    .borrow()
                    .as_ref()
                    .and_then(|inner| inner.guarded_rows.as_ref())
                    .and_then(|index| index.order.as_ref())
                    .map(Vec::len),
                matches!(invalid, "" | "amount").then_some(15)
            );
            indexed.clear();
            assert!(
                indexed
                    .inner
                    .borrow()
                    .as_ref()
                    .is_some_and(|inner| inner.guarded_rows.is_none())
            );
        }
    }

    #[test]
    fn nested_parameter_lookup_indexes_the_parent_and_leaves_siblings_independent() {
        let file = hpm_domain::FileId(0);
        let source =
            hpm_domain::SourceFile::new(file, "arg.hcl", "value = param.table[param.key]\n")
                .expect("argument");
        let parsed = crate::parser::parse_source(&source);
        let arena = &parsed.arena;
        let expr = arena
            .get_attr(*arena.top_attrs.first().expect("top attribute"))
            .expect("attribute")
            .value;
        let value = |c| TypedValue::constant(c, IrType::Bytes, SourceSpan::new(file, 0, 1));
        let mut entries: Vec<_> = (0..32_u64)
            .map(|i| {
                (
                    ConstMapKey::String(format!("k{i}")),
                    ConstValue::Uint256(U256::from(i)),
                )
            })
            .collect();
        entries.push((ConstMapKey::String("k7".to_owned()), ConstValue::Null));
        let env = EvalEnv::default();
        let root = EvalScope::from_env(&env);
        let parent = BTreeMap::from([("table".to_owned(), value(ConstValue::Map(entries)))]);
        let indexes = ConstMapIndexCache::new();
        let outer = root.with_map(&parent, &indexes);
        let mut diagnostics = DiagnosticEnvelope::new();
        for i in [7_u64, 31, 0, 7] {
            let bindings =
                BTreeMap::from([("key".to_owned(), value(ConstValue::String(format!("k{i}"))))]);
            let child_indexes = ConstMapIndexCache::new();
            let child = outer.with_map(&bindings, &child_indexes);
            let result = eval_expr_in_scope(arena, expr, child, &mut diagnostics).expect("lookup");
            assert_eq!(result.as_const(), Some(&ConstValue::Uint256(U256::from(i))));
            assert_eq!(indexes.indexed_map_count(), 1);
            assert_eq!(child_indexes.indexed_map_count(), 0);
        }
        assert!(!diagnostics.has_errors());
    }

    #[test]
    fn nested_use_resolves_shadowed_and_inherited_tables_in_order() {
        let source = r#"
template "outer" {
  use "a" {
    template = "select"
    key = "a"
  }
  use "b" {
    template = "select"
    key = "a"
    table = {for i, k in ["p","o","n","m","l","k","j","i","h","g","f","e","d","c","b","a"] : k => i}
  }
  use "c" {
    template = "select"
    key = "b"
  }
}
template "select" {
  use "result" {
    template = "row"
    amount = param.table[param.key]
  }
}
template "row" {
  output "amount" { value = param.amount }
}
use "book" {
  template = "outer"
  table = {for i, k in ["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p"] : k => i}
}
"#;
        let outcome = crate::compile_str(
            "nested.hcl",
            source,
            None,
            &crate::CompileOptions::default(),
        );
        assert!(
            !outcome.diagnostics.has_errors(),
            "{:?}",
            outcome.diagnostics
        );
        let program = outcome.program.expect("nested calls");
        for (branch, expected) in [("a", 0_u64), ("b", 15), ("c", 1)] {
            let output = program
                .outputs
                .get(&format!("book_{branch}_result_amount"))
                .expect("output");
            assert_eq!(
                output.const_value,
                Some(ConstValue::Uint256(U256::from(expected)))
            );
        }
    }

    #[test]
    fn indexed_map_lookup_matches_linear_scan_across_sizes_duplicates_and_asset_keys() {
        let cache = ConstMapIndexCache::new();
        let origin = BindingOrigin::Cached(&cache);

        for size in [0usize, 1, 15, 16, 17, 31, 32, 64, 129] {
            let mut entries: Vec<(ConstMapKey, ConstValue)> = Vec::with_capacity(size + 6);
            // Interleave an Asset key to verify non-string keys are safely skipped.
            entries.push((
                ConstMapKey::Asset {
                    asset_id: AssetId::native(Chain::Base),
                    standard: ReceiptStandard::Native,
                    source_position: None,
                },
                ConstValue::Uint256(U256::from(9_999u64)),
            ));
            for i in 0..size {
                entries.push((
                    ConstMapKey::String(format!("k{i}")),
                    ConstValue::Uint256(U256::from(u64::try_from(i).unwrap_or(0))),
                ));
            }
            // Append duplicate keys with distinct values: first occurrence MUST win.
            if size > 0 {
                entries.push((
                    ConstMapKey::String(String::from("k0")),
                    ConstValue::Uint256(U256::from(777_777u64)),
                ));
                let last = size.saturating_sub(1);
                entries.push((
                    ConstMapKey::String(format!("k{last}")),
                    ConstValue::Uint256(U256::from(888_888u64)),
                ));
            }

            // Probe every present key, duplicated keys, and missing keys twice (build + cache hit).
            for _pass in 0..2 {
                for i in 0..size {
                    let key = format!("k{i}");
                    let expected = map_entry(&entries, &key);
                    let got = lookup_map_entry(&entries, &key, origin);
                    assert_eq!(
                        got, expected,
                        "indexed lookup mismatch for key `{key}` at size {size}"
                    );
                }
                for missing in ["", "missing", "k999999", "k-1"] {
                    assert_eq!(
                        lookup_map_entry(&entries, missing, origin),
                        map_entry(&entries, missing),
                        "missing key `{missing}` mismatch at size {size}"
                    );
                }
            }
        }

        // Map with >= 16 entries where ALL keys are non-string Asset keys must return None cleanly.
        let asset_only: Vec<(ConstMapKey, ConstValue)> = (0..24u64)
            .map(|i| {
                (
                    ConstMapKey::Asset {
                        asset_id: AssetId::native(Chain::EthereumMainnet),
                        standard: ReceiptStandard::Native,
                        source_position: Some(format!("pos_{i}")),
                    },
                    ConstValue::Uint256(U256::from(i)),
                )
            })
            .collect();
        assert_eq!(
            lookup_map_entry(&asset_only, "pos_0", origin),
            None,
            "asset-only map must never match string lookup"
        );
    }

    #[test]
    fn sweep_projections_preserve_values_budget_and_diagnostics() {
        use hpm_domain::{FileId, SourceFile};

        let source = SourceFile::new(
            FileId(0),
            "sweep.hcl",
            r#"
            locals {
                amount = plan_compound_sweep(10000, 1, 100, 16, "proportional", local.legs).allocations["desk2"]
                status = plan_compound_sweep(10000, 1, 100, 16, "proportional", local.legs).execute
                missing = plan_compound_sweep(10000, 1, 100, 16, "proportional", local.legs).allocations["unknown"]
                changed = plan_compound_sweep(20000, 1, 100, 16, "proportional", local.legs).total_allocated
                mode = plan_compound_sweep(20000, 1, 100, 16, "highest_apy", local.legs).allocations["desk0"]
                limit = plan_compound_sweep(20000, 1, 100, 0, "highest_apy", local.legs).total_allocated
                other = plan_compound_sweep(20000, 1, 100, 16, "highest_apy", local.other).allocations["desk0"]
                invalid = plan_compound_sweep(20000, 1, 0, 16, "highest_apy", local.other).execute
            }
            "#,
        )
        .expect("test source");
        let parsed = crate::parse_source(&source);
        assert!(!parsed.diagnostics.has_errors());
        let arena = &parsed.arena;
        let block = arena.blocks(&arena.top_blocks).next().expect("locals");
        let mut env = EvalEnv::default();
        for (name, prefix) in [("legs", "desk"), ("other", "vault")] {
            let rows = (0..16u64)
                .map(|i| {
                    ConstValue::Map(vec![
                        (
                            ConstMapKey::String("id".into()),
                            ConstValue::String(format!("{prefix}{i}")),
                        ),
                        (
                            ConstMapKey::String("current_value".into()),
                            ConstValue::Uint256(U256::from(i)),
                        ),
                        (
                            ConstMapKey::String("target_weight_bps".into()),
                            ConstValue::Uint256(U256::from(625u64)),
                        ),
                    ])
                })
                .collect();
            env.locals.insert(
                name.into(),
                TypedValue::constant(ConstValue::List(rows), IrType::Bytes, block.span),
            );
        }

        let cache = ConstMapIndexCache::new();
        let uncached = ConstMapIndexCache::new();
        let _hold = uncached.sweep.borrow_mut();
        for name in [
            "amount", "status", "missing", "changed", "mode", "limit", "mode", "other", "invalid",
        ] {
            let expr = arena.find_attr(block, name).expect("expression").value;
            for steps in 0..=12 {
                let evaluate = |env_cache: &ConstMapIndexCache| {
                    let budget = core::cell::Cell::new(steps);
                    let local = ConstMapIndexCache::new();
                    let scope =
                        EvalScope::from_env(&env).with_call_state(&budget, env_cache, &local);
                    let mut diagnostics = DiagnosticEnvelope::new();
                    let result = eval_expr_in_scope(arena, expr, scope, &mut diagnostics);
                    (result, diagnostics, budget.get())
                };
                let actual = evaluate(&cache);
                assert_eq!(actual, evaluate(&uncached), "{name} with {steps} steps");
                if steps == 12 {
                    assert_eq!(
                        actual.0.is_none(),
                        matches!(name, "missing" | "other" | "invalid"),
                        "{name}"
                    );
                }
            }
        }
        assert!(cache.sweep.borrow().is_some());
        cache.clear();
        assert!(cache.sweep.borrow().is_none());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive Pre-Codex adversarial verification of reciprocals, u256_isqrt, wad_pow transitions, parsers, and compound cadence parity"
    )]
    fn eval_fast_math_and_parsers_adversarial_zero_error_parity() {
        // 1. Compile-time Recip64 constants & reciprocal_2by1 boundaries (including d = 2^63).
        let rw = Recip64::new(COMPOUND_WAD_U64);
        assert_eq!(
            (RECIP_WAD.d, RECIP_WAD.dn, RECIP_WAD.v, RECIP_WAD.shift),
            (rw.d, rw.dn, rw.v, rw.shift)
        );
        let rb = Recip64::new(COMPOUND_BPS_TO_WAD_U64);
        assert_eq!(
            (
                RECIP_BPS_TO_WAD.d,
                RECIP_BPS_TO_WAD.dn,
                RECIP_BPS_TO_WAD.v,
                RECIP_BPS_TO_WAD.shift
            ),
            (rb.d, rb.dn, rb.v, rb.shift)
        );
        for off in 0u64..64 {
            for d in [(1u64 << 63) + off, u64::MAX - off] {
                let got = reciprocal_2by1(d);
                let ex = u64::try_from((u128::MAX / u128::from(d)) - (1u128 << 64)).unwrap();
                assert_eq!(got, ex, "reciprocal_2by1 mismatch at d={d:#x}");
            }
        }

        // 2. u256_isqrt across all 64/128/192/256-bit square boundaries & U256::MAX.
        let roots: [u128; 11] = [
            0,
            1,
            2,
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) + 1,
            1u128 << 127,
            (1u128 << 127) + 123_456_789,
            u128::MAX - 1,
            u128::MAX,
        ];
        for r in roots {
            let sq = U256::from(r) * U256::from(r);
            for n in [
                sq.saturating_sub(U256::from(1u64)),
                sq,
                sq.saturating_add(U256::from(1u64)),
            ] {
                let got = u256_isqrt(n);
                let floor_sq = U512::from(got) * U512::from(got);
                let next_sq =
                    U512::from(got + U256::from(1u64)) * U512::from(got + U256::from(1u64));
                assert!(floor_sq <= U512::from(n), "isqrt overshoot at {n}");
                assert!(next_sq > U512::from(n), "isqrt undershoot at {n}");
            }
        }
        assert_eq!(u256_isqrt(U256::MAX), U256::from(u128::MAX));

        // 3. wad_pow u64 -> u128 -> U256 transitions (both acc*base and base*base overflow steps).
        let bases: [U256; 7] = [
            U256::from(COMPOUND_WAD),
            U256::from(COMPOUND_WAD + 1),
            U256::from(3_500_000_000_000_000_000u64),
            U256::from(18_000_000_000_000_000_000u64),
            U256::from(u128::from(u64::MAX) * 10),
            U256::from(1u128 << 100),
            U256::from(u128::MAX) + U256::from(1u64),
        ];
        for base in bases {
            for exp in [0u64, 1, 2, 3, 5, 7, 11, 16, 31, 64] {
                let fast = wad_pow(base, exp);
                let ref_cold = wad_pow_u256_cold(U256::from(COMPOUND_WAD), base, exp);
                assert_eq!(fast, ref_cold, "wad_pow mismatch base={base} exp={exp}");
            }
        }

        // 4. parse_raw_u256 & parse_decimal_to_u256 boundary & error-priority parity.
        let u256_max_dec = U256::MAX.to_string();
        let u256_max_hex = format!("0x{}", "f".repeat(64));
        let zero_hex_70 = format!("0x{}", "0".repeat(70));
        let valid_raw = [
            "0",
            "9999999999999999999",
            "10000000000000000000",
            "18446744073709551615",
            "18446744073709551616",
            "99999999999999999999999999999999999999",
            "340282366920938463463374607431768211455",
            "340282366920938463463374607431768211456",
            u256_max_dec.as_str(),
            "0x0",
            zero_hex_70.as_str(),
            "0xffffffffffffffff",
            "0x10000000000000000",
            u256_max_hex.as_str(),
        ];
        for s in valid_raw {
            let got = parse_raw_u256(s).unwrap();
            let want = s.strip_prefix("0x").map_or_else(
                || U256::from_str_radix(s, 10).unwrap(),
                |h| U256::from_str_radix(h, 16).unwrap(),
            );
            assert_eq!(got, want, "parse_raw_u256 mismatch for {s}");
        }
        // InvalidSyntax must take priority over Overflow even past 64 hex / 78 dec digits!
        assert!(matches!(
            parse_raw_u256(&format!("0x{}g", "f".repeat(70))),
            Err(DecimalParseError::InvalidSyntax(_))
        ));
        assert!(matches!(
            parse_raw_u256(&format!("{}a", "9".repeat(80))),
            Err(DecimalParseError::InvalidSyntax(_))
        ));
        assert!(matches!(
            parse_raw_u256(&format!("0x1{}", "0".repeat(64))),
            Err(DecimalParseError::Overflow(_))
        ));
        let u256_overflow_dec = (U512::from(U256::MAX) + U512::from(1u64)).to_string();
        assert!(matches!(
            parse_raw_u256(&u256_overflow_dec),
            Err(DecimalParseError::Overflow(_))
        ));
        assert!(matches!(
            parse_raw_u256("+123"),
            Err(DecimalParseError::InvalidSyntax(_))
        ));
        assert!(matches!(
            parse_decimal_to_u256("12a.1234567", 6),
            Err(DecimalParseError::InvalidSyntax(_))
        ));
        assert!(matches!(
            parse_decimal_to_u256("1.1234567", 6),
            Err(DecimalParseError::ExcessPrecision { .. })
        ));
        assert_eq!(
            parse_decimal_to_u256("9", 18).unwrap(),
            U256::from(9_000_000_000_000_000_000u64)
        );
        assert_eq!(
            parse_decimal_to_u256("9999999999999999999", 0).unwrap(),
            U256::from(9_999_999_999_999_999_999u64)
        );
        assert_eq!(
            parse_decimal_to_u256("10", 18).unwrap(),
            U256::from(10_000_000_000_000_000_000u128)
        );

        // 5. Differential parity of optimal_compound_cadence & compound_apy_bps vs U512 ref.
        let ref_eval = |principal: U256,
                        apr: U256,
                        fee: U256,
                        gas: U256,
                        n: u64|
         -> Result<(U256, U256), CompoundMathError> {
            let bps_cap = U256::from(COMPOUND_BPS_SCALE);
            if fee > bps_cap {
                return Err(CompoundMathError::SwapFeeExceedsBpsCap(fee));
            }
            let net_apr = mul_div_u256(apr, bps_cap - fee, bps_cap, Rounding::Down)?;
            let bps_to_wad = U256::from(COMPOUND_BPS_TO_WAD);
            let wad = U256::from(COMPOUND_WAD);
            if n == 0 {
                let net_wad = net_apr
                    .checked_mul(bps_to_wad)
                    .ok_or(CompoundMathError::Overflow)?;
                return Ok((net_wad, net_apr));
            }
            let step = mul_div_u256(net_apr, bps_to_wad, U256::from(n), Rounding::Down)?;
            let base = wad.checked_add(step).ok_or(CompoundMathError::Overflow)?;
            let comp = wad_pow_u256_cold(wad, base, n)?;
            let gross = comp.saturating_sub(wad);
            let drag_512 = if gas.is_zero() {
                U512::ZERO
            } else if principal.is_zero() {
                U512::MAX
            } else {
                wide_div_ceil_u512(
                    U512::from(gas) * U512::from(u128::from(n) * COMPOUND_WAD),
                    U512::from(principal),
                )
            };
            let g512 = U512::from(gross);
            let net_wad = if g512 >= drag_512 {
                u512_to_u256(g512 - drag_512).unwrap_or(U256::MAX)
            } else {
                U256::ZERO
            };
            Ok((net_wad, net_wad / bps_to_wad))
        };

        let edge_cases: [(U256, U256, U256, U256); 9] = [
            (
                U256::ZERO,
                U256::from(2_500u64),
                U256::from(25u64),
                U256::from(100u64),
            ),
            (
                U256::from(10_000_000_000u64),
                U256::from(2_500u64),
                U256::from(10_000u64),
                U256::from(50_000u64),
            ),
            (
                U256::from(10_000_000_000u64),
                U256::from(2_500u64),
                U256::from(0u64),
                U256::ZERO,
            ),
            (
                U256::from(500_000_000_000u64),
                U256::from(150_000u64),
                U256::from(30u64),
                U256::from(2_000_000u64),
            ),
            (
                U256::from(1u128 << 120),
                U256::from(30_000u64),
                U256::from(15u64),
                U256::from(1u128 << 100),
            ),
            (
                U256::MAX,
                U256::from(10_000u64),
                U256::ZERO,
                U256::MAX / U256::from(100u64),
            ),
            (
                U256::from(1u128 << 100) * U256::from(1u128 << 60),
                U256::from(25_000u64),
                U256::from(50u64),
                U256::from(1u64) << 140usize,
            ),
            (
                U256::from(1_000_000u64),
                U256::from(500_000u64),
                U256::from(10u64),
                U256::from(500u64),
            ),
            (
                U256::from(u128::MAX),
                U256::from(4_500u64),
                U256::from(25u64),
                U256::from(u128::MAX / 10_000),
            ),
        ];
        for (p, apr, fee, gas) in edge_cases {
            let opt = optimal_compound_cadence(p, apr, fee, gas).unwrap();
            let n_star = u64::try_from(opt.optimal_compounds_per_year).unwrap();
            let (_, ref_apy) = ref_eval(p, apr, fee, gas, n_star).unwrap();
            assert_eq!(opt.optimal_net_apy_bps, ref_apy, "opt apy mismatch");
            for n in [0u64, 1, 2, 12, 52, 365, 8_760] {
                let got_bps = compound_apy_bps(p, apr, fee, gas, U256::from(n)).unwrap();
                let (_, want_bps) = ref_eval(p, apr, fee, gas, n).unwrap();
                assert_eq!(got_bps, want_bps, "compound_apy_bps mismatch n={n}");
            }
        }
    }

    #[test]
    fn collection_guards_preserve_structural_equality_and_operand_steps() {
        use hpm_domain::{FileId, SourceFile};

        let mut env = EvalEnv::default();
        let entry = |k: &str| (ConstMapKey::String(k.to_owned()), ConstValue::Bool(true));
        let origin = SourceSpan::new(FileId(0), 0, 0);
        for (name, value) in [
            ("limits", ConstValue::Map(vec![entry("a"), entry("b")])),
            ("blank", ConstValue::Map(Vec::new())),
            ("reversed", ConstValue::Map(vec![entry("b"), entry("a")])),
            ("items", ConstValue::List(vec![ConstValue::Bool(true)])),
        ] {
            env.locals.insert(
                name.to_owned(),
                TypedValue::constant(value, IrType::Bytes, origin),
            );
        }

        for (lhs, op, rhs, expected, steps) in [
            ("local.limits", "!=", "{}", true, 3),
            ("local.blank", "!=", "{}", false, 3),
            ("local.limits", "==", "locals.limits", true, 3),
            ("local.limits", "==", "local.reversed", false, 3),
            ("[]", "==", "local.items", false, 3),
            ("{}", "!=", "[]", true, 3),
            ("local.items", "==", "[true]", true, 4), // The element costs another step.
        ] {
            let text = format!("guard = {lhs} {op} {rhs}");
            let source = SourceFile::new(FileId(1), "guards.hcl", &text).unwrap();
            let parsed = crate::parse_source(&source);
            let arena = &parsed.arena;
            let id = arena
                .get_attr(*arena.top_attrs.first().unwrap())
                .unwrap()
                .value;
            let budget = core::cell::Cell::new(steps);
            let scope = EvalScope {
                budget: Some(&budget),
                ..EvalScope::from_env(&env)
            };
            let mut diagnostics = parsed.diagnostics;
            let value = eval_expr_in_scope(arena, id, scope, &mut diagnostics);
            let span = arena.get_expr(id).unwrap().span;
            let result = TypedValue::constant(ConstValue::Bool(expected), IrType::Bool, span);
            assert_eq!(value, Some(result), "{text}");
            assert_eq!(budget.get(), 0, "{text}");
            assert!(diagnostics.diagnostics.is_empty(), "{diagnostics:?}");

            for (remaining, operand) in [(1, lhs), (2, rhs)] {
                budget.set(remaining);
                let mut errors = DiagnosticEnvelope::new();
                let value = eval_expr_in_scope(arena, id, scope, &mut errors);
                assert!(value.is_none(), "{text}");
                assert_eq!(errors.diagnostics.len(), 1, "{text}");
                let error = errors.diagnostics.first().unwrap();
                assert_eq!(error.code, DiagCode::E2013, "{text}");
                let failed = error.primary_span.and_then(|span| source.slice(span));
                assert_eq!(failed, Some(operand), "{text}");
            }
        }
    }
}

#[cfg(test)]
mod row_map_projection_tests {
    use super::*;
    use hpm_domain::{FileId, SourceFile};

    #[test]
    fn row_projection_matches_materialized_map_and_charges_the_full_loop() {
        // Equal-length receivers keep all spans identical. The parameter
        // version always constructs the entire map before the projection.
        let parse = |receiver: &str| {
            let text = r#"
                locals {
                    whole = { for r in local.rows : r.id => r }["a"].amount
                    field = { for r in local.rows : r.id => r.amount }["b"]
                    miss = { for r in local.rows : r.id => r }["x"]
                    absent = { for r in local.rows : r.id => r.absent }["a"]
                    missing_id = { for r in local.rows : r.id => r }["a"].missing
                }
            "#
            .replace("local.rows", &format!("{receiver}.rows"));
            let parsed = crate::parse_source(
                &SourceFile::new(FileId(0), "projection.hcl", text).expect("source"),
            );
            assert!(!parsed.diagnostics.has_errors());
            parsed.arena
        };
        let direct = parse("local");
        let materialized = parse("param");

        let row = |id: ConstValue, amount: u64| {
            ConstValue::Map(vec![
                (ConstMapKey::String("id".into()), id),
                (
                    ConstMapKey::String("amount".into()),
                    ConstValue::Uint256(U256::from(amount)),
                ),
            ])
        };
        for last_id in [ConstValue::String("a".into()), ConstValue::Bool(false)] {
            let list = ConstValue::List(vec![
                row(ConstValue::String("a".into()), 10),
                row(ConstValue::String("b".into()), 20),
                row(last_id, 30),
            ]);
            let mut env = EvalEnv::default();
            let table = TypedValue::constant(list, IrType::Bytes, SourceSpan::new(FileId(0), 0, 0));
            env.locals.insert("rows".into(), table.clone());
            env.inputs.insert("rows".into(), table);
            for name in ["whole", "field", "miss", "absent", "missing_id"] {
                for steps in 0..=15 {
                    let evaluate = |arena: &AstArena| {
                        let block = arena.blocks(&arena.top_blocks).next().expect("locals");
                        let expr = arena.find_attr(block, name).expect("expression").value;
                        let budget = core::cell::Cell::new(steps);
                        let cache = ConstMapIndexCache::new();
                        let scope =
                            EvalScope::from_env(&env).with_call_state(&budget, &cache, &cache);
                        let mut diagnostics = DiagnosticEnvelope::new();
                        let value = eval_expr_in_scope(arena, expr, scope, &mut diagnostics);
                        (value, diagnostics, budget.get())
                    };
                    assert_eq!(
                        evaluate(&direct),
                        evaluate(&materialized),
                        "{name}, {steps} steps"
                    );
                }
            }
        }
    }
}
