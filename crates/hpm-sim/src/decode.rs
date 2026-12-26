//! EVM revert decoding (`Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom errors,
//! and verified `ContractRegistry` ABIs via `alloy-dyn-abi`) plus ERC-20 / Safe / registry event
//! log decoding.

use core::fmt::Write as _;
use std::cell::RefCell;

use alloy_dyn_abi::{DynSolValue, EventExt, JsonAbiExt};
use alloy_primitives::{Address, B256, Log, U256, b256};
use alloy_sol_types::{Panic, Revert, SolError, sol};
use hpm_domain::{ChainId, DecodedEventDto, DecodedRevert, SourceSpan};
use hpm_registry::ContractRegistry;

use crate::inspector::{SAFE_MODULE_FAILURE_TOPIC, SAFE_MODULE_SUCCESS_TOPIC};

sol! {
    /// Standard ERC-20 `Transfer` event.
    event Transfer(address indexed from, address indexed to, uint256 value);
    /// Standard ERC-20 `Approval` event.
    event Approval(address indexed owner, address indexed spender, uint256 value);

    // Canonical HpmPostConditionGuard custom errors (contracts/src/HpmPostConditionGuard.sol)
    error DeadlineExpired(uint256 nowTs, uint256 deadline);
    error ZeroAddressNotAllowed();
    error InvalidExpectedCodehash(address target);
    error EmptyContractCode(address target);
    error CodehashMismatch(address target, bytes32 expected, bytes32 actual);
    error BeaconProxyBindingUnverifiable(address proxy, bytes4 selector);
    error BeaconProxyMismatch(address proxy, address expectedBeacon, address actualBeacon);
    error BeaconImplementationCodehashMismatch(
        address beacon, address implementation, bytes32 expected, bytes32 actual
    );
    error DiamondFacetCodehashMismatch(
        address diamond, bytes4 selector, address facet, bytes32 expected, bytes32 actual
    );
    error MinBalanceNotMet(address token, address account, uint256 minExpected, uint256 actual);
    error MaxSpendExceeded(address token, address account, uint256 maxSpend, uint256 actualSpend);
    error MinDeltaNotMet(
        address token, address account, uint256 minIncrease, uint256 actualIncrease
    );
    error BalanceDecreasedWhenGainRequired(
        address token, address account, uint256 preBalance, uint256 postBalance, uint256 minIncrease
    );
    error InvalidDeltaBounds(
        address token, address account, uint256 minIncrease, uint256 maxDecrease
    );
    error ResidualAllowanceNonZero(
        address token, address owner, address spender, uint256 remaining
    );
    error HealthFactorTooLow(
        address pool, address account, uint256 minHealthFactor, uint256 actualHealthFactor
    );
    error MaxDebtExceeded(address market, address account, uint256 maxDebt, uint256 actualDebt);
    error ComptrollerLiquidityError(address comptroller, address account, uint256 errorCode);
    error AccountShortfallExceeded(
        address comptroller, address account, uint256 maxShortfall, uint256 actualShortfall
    );
    error MinLiquidityNotMet(
        address comptroller, address account, uint256 minLiquidity, uint256 actualLiquidity
    );
    error SnapshotMissing(address caller, address token, address account);
    error SnapshotBalanceTooLarge(address token, address account);
}

/// Decoded ERC-20 `Transfer(from, to, value)` log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedErc20Transfer {
    /// Emitting ERC-20 token contract address.
    pub token: Address,
    /// Sender address (`Address::ZERO` for mints).
    pub from: Address,
    /// Recipient address (`Address::ZERO` for burns).
    pub to: Address,
    /// Transferred smallest-unit amount.
    pub amount: U256,
}

/// Decoded ERC-20 `Approval(owner, spender, value)` log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedErc20Approval {
    /// Emitting ERC-20 token contract address.
    pub token: Address,
    /// Token owner.
    pub owner: Address,
    /// Approved spender.
    pub spender: Address,
    /// Approved smallest-unit allowance.
    pub amount: U256,
}

/// Compile-time topic0 for `Transfer(address,address,uint256)`.
pub const ERC20_TRANSFER_TOPIC: B256 =
    b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Compile-time topic0 for `Approval(address,address,uint256)`.
pub const ERC20_APPROVAL_TOPIC: B256 =
    b256!("8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925");

/// Canonical topic0 for `Transfer(address,address,uint256)`.
#[must_use]
pub const fn erc20_transfer_topic() -> B256 {
    ERC20_TRANSFER_TOPIC
}

/// Canonical topic0 for `Approval(address,address,uint256)`.
#[must_use]
pub const fn erc20_approval_topic() -> B256 {
    ERC20_APPROVAL_TOPIC
}

/// Extracts all standard ERC-20 `Transfer` logs from committed transaction logs.
#[must_use]
pub fn extract_erc20_transfers(logs: &[Log]) -> Vec<DecodedErc20Transfer> {
    let transfer_sig = erc20_transfer_topic();
    let mut out = Vec::new();
    for log in logs {
        let log_topics = log.topics();
        if log_topics.len() == 3
            && log_topics.first().copied() == Some(transfer_sig)
            && log.data.data.len() >= 32
            && let (Some(t1), Some(t2), Some(word)) = (
                log_topics.get(1),
                log_topics.get(2),
                log.data.data.get(0..32),
            )
        {
            out.push(DecodedErc20Transfer {
                token: log.address,
                from: Address::from_word(*t1),
                to: Address::from_word(*t2),
                amount: U256::from_be_slice(word),
            });
        }
    }
    out
}

/// Extracts all standard ERC-20 `Approval` logs from committed transaction logs.
#[must_use]
pub fn extract_erc20_approvals(logs: &[Log]) -> Vec<DecodedErc20Approval> {
    let approval_sig = erc20_approval_topic();
    let mut out = Vec::new();
    for log in logs {
        let log_topics = log.topics();
        if log_topics.len() == 3
            && log_topics.first().copied() == Some(approval_sig)
            && log.data.data.len() >= 32
            && let (Some(t1), Some(t2), Some(word)) = (
                log_topics.get(1),
                log_topics.get(2),
                log.data.data.get(0..32),
            )
        {
            out.push(DecodedErc20Approval {
                token: log.address,
                owner: Address::from_word(*t1),
                spender: Address::from_word(*t2),
                amount: U256::from_be_slice(word),
            });
        }
    }
    out
}

/// Decodes raw EVM revert bytes against standard Solidity `Error(string)`, `Panic(uint256)`,
/// `HpmPostConditionGuard` custom errors, and verified `ContractRegistry` ABIs (`SPEC-03 §3.1`).
#[must_use]
pub fn decode_revert_data(
    target: Address,
    raw_data: &[u8],
    registry: Option<&ContractRegistry>,
    chain_id: ChainId,
    source_span: Option<SourceSpan>,
) -> DecodedRevert {
    let raw_data_hex = format!("0x{}", hex::encode(raw_data));
    let selector = raw_data
        .get(0..4)
        .map(|bytes| format!("0x{}", hex::encode(bytes)));

    if raw_data.is_empty() {
        return DecodedRevert {
            target,
            selector: None,
            reason: "execution reverted without revert data".to_owned(),
            raw_data_hex,
            source_span,
        };
    }

    let sel_bytes: Option<[u8; 4]> = raw_data.get(0..4).and_then(|s| s.try_into().ok());

    if let Some(sel) = sel_bytes {
        if sel == Revert::SELECTOR
            && let Ok(err) = Revert::abi_decode(raw_data)
        {
            return DecodedRevert {
                target,
                selector,
                reason: format!("Error({})", err.reason),
                raw_data_hex,
                source_span,
            };
        }

        if sel == Panic::SELECTOR
            && let Ok(panic) = Panic::abi_decode(raw_data)
        {
            let code_u64 = u64::try_from(panic.code).unwrap_or(u64::MAX);
            let label = solidity_panic_name(code_u64);
            return DecodedRevert {
                target,
                selector,
                reason: format!("Panic(0x{code_u64:02x}: {label})"),
                raw_data_hex,
                source_span,
            };
        }

        if let Some(guard_reason) = decode_post_condition_guard_error(sel, raw_data) {
            return DecodedRevert {
                target,
                selector,
                reason: guard_reason,
                raw_data_hex,
                source_span,
            };
        }

        if let Some(reg) = registry
            && let Some(abi_reason) =
                decode_registry_custom_error(reg, chain_id, target, sel, raw_data)
        {
            return DecodedRevert {
                target,
                selector,
                reason: abi_reason,
                raw_data_hex,
                source_span,
            };
        }
    }

    let fallback = selector.as_ref().map_or_else(
        || "execution reverted with short data".to_owned(),
        |sel| format!("custom revert ({sel})"),
    );
    DecodedRevert {
        target,
        selector,
        reason: fallback,
        raw_data_hex,
        source_span,
    }
}

const EIP55_CACHE_SETS: usize = 64;
const EIP55_CACHE_MASK: usize = EIP55_CACHE_SETS - 1;
const ERC20_SUMMARY_DEFAULT_CAP: usize = 144;
const ERC20_SUMMARY_WIDE_CAP: usize = 192;
const SAFE_MODULE_SUMMARY_CAP: usize = 49;

const DEC_DIGITS_LUT: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

#[derive(Clone, Copy)]
struct Eip55CacheSet {
    ways: [Option<(Address, [u8; 42])>; 2],
    next_victim: u8,
}

impl Eip55CacheSet {
    const fn empty() -> Self {
        Self {
            ways: [None, None],
            next_victim: 0,
        }
    }
}

thread_local! {
    static EIP55_FORMAT_CACHE: RefCell<[Eip55CacheSet; EIP55_CACHE_SETS]> =
        const { RefCell::new([Eip55CacheSet::empty(); EIP55_CACHE_SETS]) };
}

/// Zero-`as` 20-byte XOR-fold hash indexing into the 64×2-way EIP-55 formatter cache.
#[inline]
fn eip55_set_index(addr: Address) -> usize {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.0.0;
    let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from(u32::from_le_bytes([b16, b17, b18, b19]));
    let mut h = w0 ^ w1.rotate_left(21) ^ w2.rotate_left(43);
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let [low, ..] = h.to_le_bytes();
    usize::from(low) & EIP55_CACHE_MASK
}

/// Formats `addr` as EIP-55 checksummed ASCII (`0x` + 40 hex chars) using a thread-local
/// 64×2-way set-associative cache with zero heap allocation.
#[inline]
fn format_address_eip55_cached(addr: Address) -> [u8; 42] {
    let set_idx = eip55_set_index(addr);
    let cached = EIP55_FORMAT_CACHE.try_with(|cell| {
        if let Ok(mut table) = cell.try_borrow_mut()
            && let Some(set) = table.get_mut(set_idx)
        {
            for (way_idx, entry) in set.ways.iter().enumerate() {
                if let Some((cached_addr, formatted)) = entry
                    && *cached_addr == addr
                {
                    set.next_victim = u8::from(way_idx == 0);
                    return *formatted;
                }
            }
            let mut buf = [0u8; 42];
            let _ = addr.to_checksum_raw(&mut buf, None);
            let victim = usize::from(set.next_victim & 1);
            if let Some(slot) = set.ways.get_mut(victim) {
                *slot = Some((addr, buf));
                set.next_victim = u8::from(victim == 0);
            }
            return buf;
        }
        let mut buf = [0u8; 42];
        let _ = addr.to_checksum_raw(&mut buf, None);
        buf
    });
    cached.unwrap_or_else(|_| {
        let mut buf = [0u8; 42];
        let _ = addr.to_checksum_raw(&mut buf, None);
        buf
    })
}

#[inline]
fn push_eip55_address(out: &mut String, addr: Address, buf: &[u8; 42]) {
    if let Ok(s) = core::str::from_utf8(buf) {
        out.push_str(s);
    } else {
        let _ = write!(out, "{addr}");
    }
}

/// Writes `chunk` into `buf[..pos]` from right to left; when `pad_to_19` is true, left-pads with
/// leading ASCII `'0'` digits to exactly 19 decimal characters.
#[inline]
fn write_u64_dec_chunk(mut chunk: u64, buf: &mut [u8; 40], pos: &mut usize, min_digits: usize) {
    let end = *pos;
    while chunk >= 100 {
        let rem = usize::try_from(chunk % 100).unwrap_or(0);
        chunk /= 100;
        let [hi, lo] = DEC_DIGITS_LUT.get(rem).copied().unwrap_or(*b"00");
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = lo;
        }
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = hi;
        }
    }
    if chunk >= 10 {
        let rem = usize::try_from(chunk).unwrap_or(0);
        let [hi, lo] = DEC_DIGITS_LUT.get(rem).copied().unwrap_or(*b"00");
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = lo;
        }
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = hi;
        }
    } else {
        let digit = u8::try_from(chunk).unwrap_or(0);
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = b'0'.wrapping_add(digit);
        }
    }
    let target_start = end.saturating_sub(min_digits);
    while *pos > target_start {
        *pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(*pos) {
            *slot = b'0';
        }
    }
}

/// Formats `value` as ASCII base-10 digits inside stack buffer `buf` with zero heap allocation
/// and at most two 128-bit divisions across the full `0..=u128::MAX` domain.
#[inline]
fn format_u128_decimal(mut value: u128, buf: &mut [u8; 40]) -> &str {
    const TEN_POW_19: u128 = 10_000_000_000_000_000_000;
    let mut pos = buf.len();
    while value >= TEN_POW_19 {
        let rem = u64::try_from(value % TEN_POW_19).unwrap_or(0);
        value /= TEN_POW_19;
        write_u64_dec_chunk(rem, buf, &mut pos, 19);
    }
    let head = u64::try_from(value).unwrap_or(0);
    write_u64_dec_chunk(head, buf, &mut pos, 1);
    buf.get(pos..)
        .and_then(|slice| core::str::from_utf8(slice).ok())
        .unwrap_or("0")
}

#[inline]
fn format_erc20_transfer_or_approval_summary(
    first_label: &str,
    first_addr: Address,
    second_label: &str,
    second_addr: Address,
    value: U256,
) -> String {
    let first_buf = format_address_eip55_cached(first_addr);
    let second_buf = format_address_eip55_cached(second_addr);
    u128::try_from(value).map_or_else(
        |_| {
            let mut out = String::with_capacity(ERC20_SUMMARY_WIDE_CAP);
            out.push_str(first_label);
            push_eip55_address(&mut out, first_addr, &first_buf);
            out.push_str(second_label);
            push_eip55_address(&mut out, second_addr, &second_buf);
            out.push_str(", value=");
            let _ = write!(out, "{value}");
            out
        },
        |val_u128| {
            let mut dec_buf = [0u8; 40];
            let digits = format_u128_decimal(val_u128, &mut dec_buf);
            let exact_len = first_label
                .len()
                .saturating_add(42)
                .saturating_add(second_label.len())
                .saturating_add(42)
                .saturating_add(8)
                .saturating_add(digits.len());
            let mut out = String::with_capacity(exact_len.max(ERC20_SUMMARY_DEFAULT_CAP));
            out.push_str(first_label);
            push_eip55_address(&mut out, first_addr, &first_buf);
            out.push_str(second_label);
            push_eip55_address(&mut out, second_addr, &second_buf);
            out.push_str(", value=");
            out.push_str(digits);
            out
        },
    )
}

#[inline]
fn decode_safe_module_event(
    log: &Log,
    log_topics: &[B256],
    event_name: &'static str,
) -> DecodedEventDto {
    let module = log_topics
        .get(1)
        .map(|t| Address::from_word(*t))
        .or_else(|| log.data.data.get(12..32).map(Address::from_slice))
        .unwrap_or(Address::ZERO);
    let module_buf = format_address_eip55_cached(module);
    let mut summary = String::with_capacity(SAFE_MODULE_SUMMARY_CAP);
    summary.push_str("module=");
    push_eip55_address(&mut summary, module, &module_buf);
    DecodedEventDto {
        emitter: log.address,
        event_name: event_name.to_owned(),
        summary,
    }
}

/// Decodes a single EVM [`Log`] against well-known ERC-20 / Safe signatures and optional
/// `ContractRegistry` ABIs.
#[must_use]
pub fn decode_log_event(
    log: &Log,
    registry: Option<&ContractRegistry>,
    chain_id: ChainId,
) -> DecodedEventDto {
    let log_topics = log.topics();
    let Some(&event_sig) = log_topics.first() else {
        return DecodedEventDto {
            emitter: log.address,
            event_name: "AnonymousLog".to_owned(),
            summary: format!("data=0x{}", hex::encode(&log.data.data)),
        };
    };

    if event_sig == erc20_transfer_topic()
        && log_topics.len() == 3
        && log.data.data.len() >= 32
        && let (Some(t1), Some(t2), Some(word)) = (
            log_topics.get(1),
            log_topics.get(2),
            log.data.data.get(0..32),
        )
    {
        return DecodedEventDto {
            emitter: log.address,
            event_name: "Transfer".to_owned(),
            summary: format_erc20_transfer_or_approval_summary(
                "from=",
                Address::from_word(*t1),
                ", to=",
                Address::from_word(*t2),
                U256::from_be_slice(word),
            ),
        };
    }

    if event_sig == erc20_approval_topic()
        && log_topics.len() == 3
        && log.data.data.len() >= 32
        && let (Some(t1), Some(t2), Some(word)) = (
            log_topics.get(1),
            log_topics.get(2),
            log.data.data.get(0..32),
        )
    {
        return DecodedEventDto {
            emitter: log.address,
            event_name: "Approval".to_owned(),
            summary: format_erc20_transfer_or_approval_summary(
                "owner=",
                Address::from_word(*t1),
                ", spender=",
                Address::from_word(*t2),
                U256::from_be_slice(word),
            ),
        };
    }

    if event_sig == SAFE_MODULE_FAILURE_TOPIC {
        return decode_safe_module_event(log, log_topics, "ExecutionFromModuleFailure");
    }

    if event_sig == SAFE_MODULE_SUCCESS_TOPIC {
        return decode_safe_module_event(log, log_topics, "ExecutionFromModuleSuccess");
    }

    if let Some(reg) = registry
        && let Some(verified) = reg.get_by_address(chain_id, log.address)
    {
        for event in verified.events_for_topic0(event_sig) {
            if let Ok(decoded) = event.decode_log_parts(log_topics.iter().copied(), &log.data.data)
            {
                let mut parts = Vec::with_capacity(decoded.indexed.len() + decoded.body.len());
                for val in decoded.indexed.iter().chain(decoded.body.iter()) {
                    parts.push(format_dyn_sol_value(val));
                }
                return DecodedEventDto {
                    emitter: log.address,
                    event_name: String::from(event.name.as_str()),
                    summary: parts.join(", "),
                };
            }
        }
    }

    DecodedEventDto {
        emitter: log.address,
        event_name: format!("{event_sig}"),
        summary: format!(
            "topics={}, data_len={}",
            log_topics.len(),
            log.data.data.len()
        ),
    }
}

fn decode_registry_custom_error(
    registry: &ContractRegistry,
    chain_id: ChainId,
    target: Address,
    sel_bytes: [u8; 4],
    raw_data: &[u8],
) -> Option<String> {
    let verified = registry.get_by_address(chain_id, target)?;
    let err = verified.error_for_selector(sel_bytes)?;
    let decoded = err
        .abi_decode_input(raw_data.get(4..).unwrap_or_default())
        .ok()?;
    let args: Vec<String> = decoded.iter().map(format_dyn_sol_value).collect();
    Some(format!("{}({})", err.name, args.join(", ")))
}

#[expect(
    clippy::too_many_lines,
    reason = "single O(1) selector dispatch table across all 22 HpmPostConditionGuard custom errors"
)]
fn decode_post_condition_guard_error(sel: [u8; 4], raw: &[u8]) -> Option<String> {
    match sel {
        DeadlineExpired::SELECTOR => DeadlineExpired::abi_decode(raw).ok().map(|e| {
            format!(
                "DeadlineExpired(nowTs={}, deadline={})",
                e.nowTs, e.deadline
            )
        }),
        ZeroAddressNotAllowed::SELECTOR => ZeroAddressNotAllowed::abi_decode(raw)
            .ok()
            .map(|_| "ZeroAddressNotAllowed()".to_owned()),
        InvalidExpectedCodehash::SELECTOR => InvalidExpectedCodehash::abi_decode(raw)
            .ok()
            .map(|e| format!("InvalidExpectedCodehash(target={})", e.target)),
        EmptyContractCode::SELECTOR => EmptyContractCode::abi_decode(raw)
            .ok()
            .map(|e| format!("EmptyContractCode(target={})", e.target)),
        CodehashMismatch::SELECTOR => CodehashMismatch::abi_decode(raw).ok().map(|e| {
            format!(
                "CodehashMismatch(target={}, expected={}, actual={})",
                e.target, e.expected, e.actual
            )
        }),
        BeaconProxyBindingUnverifiable::SELECTOR => {
            BeaconProxyBindingUnverifiable::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BeaconProxyBindingUnverifiable(proxy={}, selector={})",
                        e.proxy, e.selector
                    )
                })
        }
        BeaconProxyMismatch::SELECTOR => BeaconProxyMismatch::abi_decode(raw).ok().map(|e| {
            format!(
                "BeaconProxyMismatch(proxy={}, expectedBeacon={}, actualBeacon={})",
                e.proxy, e.expectedBeacon, e.actualBeacon
            )
        }),
        BeaconImplementationCodehashMismatch::SELECTOR => {
            BeaconImplementationCodehashMismatch::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BeaconImplementationCodehashMismatch(beacon={}, implementation={}, expected={}, actual={})",
                        e.beacon, e.implementation, e.expected, e.actual
                    )
                })
        }
        DiamondFacetCodehashMismatch::SELECTOR => {
            DiamondFacetCodehashMismatch::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "DiamondFacetCodehashMismatch(diamond={}, selector={}, facet={}, expected={}, actual={})",
                        e.diamond, e.selector, e.facet, e.expected, e.actual
                    )
                })
        }
        MinBalanceNotMet::SELECTOR => MinBalanceNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinBalanceNotMet(token={}, account={}, minExpected={}, actual={})",
                e.token, e.account, e.minExpected, e.actual
            )
        }),
        MaxSpendExceeded::SELECTOR => MaxSpendExceeded::abi_decode(raw).ok().map(|e| {
            format!(
                "MaxSpendExceeded(token={}, account={}, maxSpend={}, actualSpend={})",
                e.token, e.account, e.maxSpend, e.actualSpend
            )
        }),
        MinDeltaNotMet::SELECTOR => MinDeltaNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinDeltaNotMet(token={}, account={}, minIncrease={}, actualIncrease={})",
                e.token, e.account, e.minIncrease, e.actualIncrease
            )
        }),
        BalanceDecreasedWhenGainRequired::SELECTOR => {
            BalanceDecreasedWhenGainRequired::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BalanceDecreasedWhenGainRequired(token={}, account={}, preBalance={}, postBalance={}, minIncrease={})",
                        e.token, e.account, e.preBalance, e.postBalance, e.minIncrease
                    )
                })
        }
        InvalidDeltaBounds::SELECTOR => InvalidDeltaBounds::abi_decode(raw).ok().map(|e| {
            format!(
                "InvalidDeltaBounds(token={}, account={}, minIncrease={}, maxDecrease={})",
                e.token, e.account, e.minIncrease, e.maxDecrease
            )
        }),
        ResidualAllowanceNonZero::SELECTOR => {
            ResidualAllowanceNonZero::abi_decode(raw).ok().map(|e| {
                format!(
                    "ResidualAllowanceNonZero(token={}, owner={}, spender={}, remaining={})",
                    e.token, e.owner, e.spender, e.remaining
                )
            })
        }
        HealthFactorTooLow::SELECTOR => HealthFactorTooLow::abi_decode(raw).ok().map(|e| {
            format!(
                "HealthFactorTooLow(pool={}, account={}, minHealthFactor={}, actualHealthFactor={})",
                e.pool, e.account, e.minHealthFactor, e.actualHealthFactor
            )
        }),
        MaxDebtExceeded::SELECTOR => MaxDebtExceeded::abi_decode(raw).ok().map(|e| {
            format!(
                "MaxDebtExceeded(market={}, account={}, maxDebt={}, actualDebt={})",
                e.market, e.account, e.maxDebt, e.actualDebt
            )
        }),
        ComptrollerLiquidityError::SELECTOR => {
            ComptrollerLiquidityError::abi_decode(raw).ok().map(|e| {
                format!(
                    "ComptrollerLiquidityError(comptroller={}, account={}, errorCode={})",
                    e.comptroller, e.account, e.errorCode
                )
            })
        }
        AccountShortfallExceeded::SELECTOR => {
            AccountShortfallExceeded::abi_decode(raw).ok().map(|e| {
                format!(
                    "AccountShortfallExceeded(comptroller={}, account={}, maxShortfall={}, actualShortfall={})",
                    e.comptroller, e.account, e.maxShortfall, e.actualShortfall
                )
            })
        }
        MinLiquidityNotMet::SELECTOR => MinLiquidityNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinLiquidityNotMet(comptroller={}, account={}, minLiquidity={}, actualLiquidity={})",
                e.comptroller, e.account, e.minLiquidity, e.actualLiquidity
            )
        }),
        SnapshotMissing::SELECTOR => SnapshotMissing::abi_decode(raw).ok().map(|e| {
            format!(
                "SnapshotMissing(caller={}, token={}, account={})",
                e.caller, e.token, e.account
            )
        }),
        SnapshotBalanceTooLarge::SELECTOR => {
            SnapshotBalanceTooLarge::abi_decode(raw).ok().map(|e| {
                format!(
                    "SnapshotBalanceTooLarge(token={}, account={})",
                    e.token, e.account
                )
            })
        }
        _ => None,
    }
}

const fn solidity_panic_name(code: u64) -> &'static str {
    match code {
        0x00 => "GenericCompilerPanic",
        0x01 => "AssertionError",
        0x11 => "ArithmeticOverflowUnderflow",
        0x12 => "DivisionOrModuloByZero",
        0x21 => "InvalidEnumValue",
        0x22 => "InvalidStorageByteArray",
        0x31 => "PopOnEmptyArray",
        0x32 => "ArrayIndexOutOfBounds",
        0x41 => "OutOfMemory",
        0x51 => "ZeroInitializedFunctionPointer",
        _ => "UnknownPanic",
    }
}

fn format_dyn_sol_value(val: &DynSolValue) -> String {
    match val {
        DynSolValue::Bool(b) => b.to_string(),
        DynSolValue::Int(i, _) => i.to_string(),
        DynSolValue::Uint(u, _) => u.to_string(),
        DynSolValue::Address(a) => a.to_checksum(None),
        DynSolValue::FixedBytes(word, len) => {
            let slice = word.as_slice().get(0..*len).unwrap_or(word.as_slice());
            format!("0x{}", hex::encode(slice))
        }
        DynSolValue::Bytes(b) => format!("0x{}", hex::encode(b)),
        DynSolValue::String(s) => format!("\"{s}\""),
        DynSolValue::Array(items) | DynSolValue::FixedArray(items) => {
            let inner: Vec<String> = items.iter().map(format_dyn_sol_value).collect();
            format!("[{}]", inner.join(", "))
        }
        other => {
            if let DynSolValue::Function(f) = other {
                format!("0x{}", hex::encode(f.as_slice()))
            } else {
                other
                    .as_tuple()
                    .or_else(|| other.as_custom_struct().map(|(_, _, items)| items))
                    .map_or_else(String::new, |items| {
                        let inner: Vec<String> = items.iter().map(format_dyn_sol_value).collect();
                        format!("({})", inner.join(", "))
                    })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256, keccak256};
    use alloy_sol_types::SolError;
    use hpm_domain::ChainId;

    use super::{
        DeadlineExpired, MinBalanceNotMet, SnapshotBalanceTooLarge, decode_revert_data,
        erc20_approval_topic, erc20_transfer_topic,
    };

    #[test]
    fn erc20_const_topics_match_keccak256() {
        assert_eq!(
            erc20_transfer_topic(),
            keccak256(b"Transfer(address,address,uint256)"),
            "ERC20_TRANSFER_TOPIC must match runtime keccak256"
        );
        assert_eq!(
            erc20_approval_topic(),
            keccak256(b"Approval(address,address,uint256)"),
            "ERC20_APPROVAL_TOPIC must match runtime keccak256"
        );
    }

    #[test]
    fn post_condition_guard_selector_dispatch_decodes_errors() {
        let target = Address::repeat_byte(0x11);
        let raw_dl = DeadlineExpired {
            nowTs: U256::from(200u64),
            deadline: U256::from(100u64),
        }
        .abi_encode();
        let dec_dl = decode_revert_data(target, &raw_dl, None, ChainId(1), None);
        assert_eq!(dec_dl.reason, "DeadlineExpired(nowTs=200, deadline=100)");

        let raw_min = MinBalanceNotMet {
            token: Address::repeat_byte(0x22),
            account: Address::repeat_byte(0x33),
            minExpected: U256::from(500u64),
            actual: U256::from(400u64),
        }
        .abi_encode();
        let dec_min = decode_revert_data(target, &raw_min, None, ChainId(1), None);
        assert!(
            dec_min.reason.starts_with("MinBalanceNotMet("),
            "expected MinBalanceNotMet, got {}",
            dec_min.reason
        );

        let raw_snap = SnapshotBalanceTooLarge {
            token: Address::repeat_byte(0x44),
            account: Address::repeat_byte(0x55),
        }
        .abi_encode();
        let dec_snap = decode_revert_data(target, &raw_snap, None, ChainId(1), None);
        assert!(
            dec_snap.reason.starts_with("SnapshotBalanceTooLarge("),
            "expected SnapshotBalanceTooLarge, got {}",
            dec_snap.reason
        );
    }

    #[test]
    fn eip55_cache_hits_misses_evictions_match_reference_checksum_across_256_addresses() {
        use super::format_address_eip55_cached;

        // 256 addresses exceed 64x2 = 128 cache capacity, guaranteeing evictions + refills.
        let mut addrs = Vec::with_capacity(260);
        addrs.push(Address::ZERO);
        addrs.push(Address::repeat_byte(0xff));
        for i in 0u32..258u32 {
            let h = keccak256(i.to_be_bytes());
            addrs.push(Address::from_slice(&h.0[12..32]));
        }

        // First pass: cold fills + set evictions.
        for &addr in &addrs {
            let cached_bytes = format_address_eip55_cached(addr);
            let cached_str = core::str::from_utf8(&cached_bytes).expect("valid UTF-8");
            assert_eq!(
                cached_str,
                addr.to_checksum(None),
                "cold cached EIP-55 mismatch for {addr}"
            );
            assert_eq!(
                cached_str,
                format!("{addr}"),
                "cached EIP-55 must match Address::Display"
            );
        }

        // Second pass (reverse order): hits + re-fills of evicted entries.
        for &addr in addrs.iter().rev() {
            let cached_bytes = format_address_eip55_cached(addr);
            let cached_str = core::str::from_utf8(&cached_bytes).expect("valid UTF-8");
            assert_eq!(
                cached_str,
                addr.to_checksum(None),
                "warm/re-filled cached EIP-55 mismatch for {addr}"
            );
        }
    }

    #[test]
    fn transfer_approval_and_safe_module_formatting_match_reference_across_u128_and_u256_edges() {
        use alloy_primitives::{Bytes, Log, LogData};

        use super::{
            SAFE_MODULE_FAILURE_TOPIC, SAFE_MODULE_SUCCESS_TOPIC, decode_log_event,
            format_u128_decimal,
        };

        let edge_u128s: [u128; 17] = [
            0,
            1,
            9,
            10,
            99,
            100,
            999,
            1_000_000,
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            10_000_000_000_000_000_000 - 1,
            10_000_000_000_000_000_000,
            10_000_000_000_000_000_000 + 1,
            100_000_000_000_000_000_000_000_000_000_000_000_000,
            u128::MAX - 1,
            u128::MAX,
        ];
        for n in edge_u128s {
            let mut buf = [0u8; 40];
            assert_eq!(
                format_u128_decimal(n, &mut buf),
                n.to_string(),
                "stack u128 decimal formatting mismatch for {n}"
            );
        }

        let mut edge_u256s: Vec<U256> = edge_u128s.into_iter().map(U256::from).collect();
        edge_u256s.push(U256::from(u128::MAX) + U256::from(1u8));
        edge_u256s.push(U256::MAX - U256::from(1u8));
        edge_u256s.push(U256::MAX);

        let token = Address::repeat_byte(0xaa);
        for (idx, &val) in edge_u256s.iter().enumerate() {
            let idx_u64 = u64::try_from(idx).unwrap_or(0);
            let h1 = keccak256(idx_u64.to_be_bytes());
            let h2 = keccak256((idx_u64 + 1_000).to_be_bytes());
            let a = Address::from_slice(&h1.0[12..32]);
            let b = Address::from_slice(&h2.0[12..32]);

            let transfer_log = Log {
                address: token,
                data: LogData::new_unchecked(
                    vec![erc20_transfer_topic(), a.into_word(), b.into_word()],
                    Bytes::copy_from_slice(&val.to_be_bytes::<32>()),
                ),
            };
            let decoded_t = decode_log_event(&transfer_log, None, ChainId(1));
            assert_eq!(decoded_t.event_name, "Transfer");
            assert_eq!(
                decoded_t.summary,
                format!(
                    "from={}, to={}, value={val}",
                    a.to_checksum(None),
                    b.to_checksum(None)
                ),
                "Transfer summary mismatch for value={val}"
            );

            let approval_log = Log {
                address: token,
                data: LogData::new_unchecked(
                    vec![erc20_approval_topic(), a.into_word(), b.into_word()],
                    Bytes::copy_from_slice(&val.to_be_bytes::<32>()),
                ),
            };
            let decoded_a = decode_log_event(&approval_log, None, ChainId(1));
            assert_eq!(decoded_a.event_name, "Approval");
            assert_eq!(
                decoded_a.summary,
                format!(
                    "owner={}, spender={}, value={val}",
                    a.to_checksum(None),
                    b.to_checksum(None)
                ),
                "Approval summary mismatch for value={val}"
            );
        }

        // Safe module failure & success formatting parity.
        let module = Address::from_slice(&keccak256(b"safe-module").0[12..32]);
        for (topic, expected_name) in [
            (SAFE_MODULE_FAILURE_TOPIC, "ExecutionFromModuleFailure"),
            (SAFE_MODULE_SUCCESS_TOPIC, "ExecutionFromModuleSuccess"),
        ] {
            let log = Log {
                address: token,
                data: LogData::new_unchecked(vec![topic, module.into_word()], Bytes::new()),
            };
            let decoded = decode_log_event(&log, None, ChainId(1));
            assert_eq!(decoded.event_name, expected_name);
            assert_eq!(
                decoded.summary,
                format!("module={}", module.to_checksum(None))
            );
        }
    }
}
