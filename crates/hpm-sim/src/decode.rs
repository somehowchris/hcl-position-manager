//! EVM revert decoding (`Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom errors,
//! and verified `ContractRegistry` ABIs via `alloy-dyn-abi`) plus ERC-20 / Safe / registry event
//! log decoding.

use core::fmt::Write as _;
use std::cell::RefCell;

use alloy_dyn_abi::{DynSolValue, EventExt, JsonAbiExt};
use alloy_json_abi::{Error as AbiError, Event};
use alloy_primitives::{Address, B256, I256, Log, U256, b256};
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
    let raw_data_hex = encode_hex_prefixed(raw_data);
    let selector = raw_data_hex.get(0..10).map(str::to_owned);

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
            let mut reason = String::with_capacity(err.reason.len().saturating_add(7));
            reason.push_str("Error(");
            reason.push_str(&err.reason);
            reason.push(')');
            return DecodedRevert {
                target,
                selector,
                reason,
                raw_data_hex,
                source_span,
            };
        }

        if sel == Panic::SELECTOR
            && let Ok(panic) = Panic::abi_decode(raw_data)
        {
            let code_u64 = u64::try_from(panic.code).unwrap_or(u64::MAX);
            let label = solidity_panic_name(code_u64);
            let mut reason = String::with_capacity(label.len().saturating_add(28));
            reason.push_str("Panic(0x");
            push_hex_u64_min2(&mut reason, code_u64);
            reason.push_str(": ");
            reason.push_str(label);
            reason.push(')');
            return DecodedRevert {
                target,
                selector,
                reason,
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
        |sel| {
            let mut s = String::with_capacity(sel.len().saturating_add(16));
            s.push_str("custom revert (");
            s.push_str(sel);
            s.push(')');
            s
        },
    );
    DecodedRevert {
        target,
        selector,
        reason: fallback,
        raw_data_hex,
        source_span,
    }
}

const EIP55_CACHE_SETS: usize = 2_048;
const EIP55_CACHE_SET_MASK: usize = EIP55_CACHE_SETS - 1;
const EIP55_CACHE_WAYS: usize = 8;
const EIP55_CACHE_WAY_MASK: u8 = 7;
const EIP55_ENTRY_CAP: usize = 8_192;
const EIP55_ENTRY_MASK: usize = EIP55_ENTRY_CAP - 1;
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

struct Eip55Entry {
    addr: Address,
    ascii: [u8; 42],
}

#[derive(Clone, Copy)]
struct Eip55IndexSet {
    tags: [u8; EIP55_CACHE_WAYS],
    slots: [u16; EIP55_CACHE_WAYS],
    cursor: u8,
}

impl Eip55IndexSet {
    const EMPTY: Self = Self {
        tags: [0u8; EIP55_CACHE_WAYS],
        slots: [0u16; EIP55_CACHE_WAYS],
        cursor: 0,
    };

    #[inline]
    fn insert(&mut self, tag: u8, slot: u16) {
        for (way_tag, way_slot) in self.tags.iter_mut().zip(self.slots.iter_mut()) {
            if *way_tag == 0 || *way_slot == slot {
                *way_tag = tag;
                *way_slot = slot;
                return;
            }
        }
        let victim = usize::from(self.cursor & EIP55_CACHE_WAY_MASK);
        if let (Some(way_tag), Some(way_slot)) =
            (self.tags.get_mut(victim), self.slots.get_mut(victim))
        {
            *way_tag = tag;
            *way_slot = slot;
        }
        self.cursor = self.cursor.wrapping_add(1) & EIP55_CACHE_WAY_MASK;
    }
}

/// Lazily heap-allocated 8,192-entry (2,048×8-way) EIP-55 formatter cache.
///
/// Scan up to eight addresses directly. Even if all eight hash to the same
/// set, none can be evicted until the ninth insertion.
///
/// Threads that never decode simulation logs or reverts allocate zero heap memory; hot hits take
/// a read-only `RefCell::try_borrow()` and append directly to the destination `String`.
struct Eip55FormatCache {
    entries: Vec<Eip55Entry>,
    sets: Vec<Eip55IndexSet>,
    ring_cursor: usize,
}

impl Eip55FormatCache {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(EIP55_CACHE_WAYS),
            sets: Vec::new(),
            ring_cursor: 0,
        }
    }

    #[inline]
    fn lookup(&self, addr: Address, set_idx: usize, tag: u8) -> Option<&[u8; 42]> {
        if self.sets.is_empty() {
            return self
                .entries
                .iter()
                .find(|entry| entry.addr == addr)
                .map(|entry| &entry.ascii);
        }
        let set = self.sets.get(set_idx)?;
        for (&way_tag, &slot) in set.tags.iter().zip(set.slots.iter()) {
            if way_tag == tag
                && let Some(entry) = self.entries.get(usize::from(slot))
                && entry.addr == addr
            {
                return Some(&entry.ascii);
            }
        }
        None
    }

    #[inline]
    fn insert(&mut self, addr: Address, ascii: [u8; 42], set_idx: usize, tag: u8) {
        let slot_idx = self.ring_cursor;
        self.ring_cursor = slot_idx.wrapping_add(1) & EIP55_ENTRY_MASK;
        let entry = Eip55Entry { addr, ascii };
        if self.entries.len() == EIP55_CACHE_WAYS {
            self.index_initial_entries();
        }
        if let Some(cell) = self.entries.get_mut(slot_idx) {
            *cell = entry;
        } else {
            self.entries.push(entry);
        }
        if let Some(set) = self.sets.get_mut(set_idx) {
            set.insert(tag, u16::try_from(slot_idx).unwrap_or(0));
        }
    }

    fn index_initial_entries(&mut self) {
        self.sets = vec![Eip55IndexSet::EMPTY; EIP55_CACHE_SETS];
        // Replay in ring order to preserve the original collision and eviction order.
        for (slot, entry) in self.entries.iter().enumerate() {
            let (set_idx, tag) = eip55_addr_hash(entry.addr);
            if let Some(set) = self.sets.get_mut(set_idx) {
                set.insert(tag, u16::try_from(slot).unwrap_or(0));
            }
        }
    }
}

thread_local! {
    static EIP55_FORMAT_CACHE: RefCell<Option<Eip55FormatCache>> = const { RefCell::new(None) };
}

/// Zero-`as` full 20-byte `SplitMix64` hash yielding `(set_idx, non_zero_tag)` for the 2,048×8-way
/// EIP-55 formatter cache.
#[inline]
fn eip55_addr_hash(addr: Address) -> (usize, u8) {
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
    let mut h = w0 ^ w1.rotate_left(21) ^ w2.rotate_left(42);
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    let set_idx =
        usize::try_from(h & u64::try_from(EIP55_CACHE_SET_MASK).unwrap_or(0)).unwrap_or(0);
    let tag = u8::try_from((h >> 16) & 0xff).unwrap_or(0) | 1;
    (set_idx, tag)
}

/// Formats `addr` as EIP-55 checksummed ASCII (`0x` + 40 hex chars) using the thread-local
/// 8,192-entry (2,048×8-way) cache with read-only `try_borrow()` hits.
#[cfg(test)]
#[inline]
fn format_address_eip55_cached(addr: Address) -> [u8; 42] {
    let (set_idx, tag) = eip55_addr_hash(addr);
    if let Ok(Some(cached)) = EIP55_FORMAT_CACHE.try_with(|cell| {
        cell.try_borrow()
            .ok()
            .and_then(|opt| opt.as_ref()?.lookup(addr, set_idx, tag).copied())
    }) {
        return cached;
    }
    let mut buf = [0u8; 42];
    let _ = addr.to_checksum_raw(&mut buf, None);
    let _ = EIP55_FORMAT_CACHE.try_with(|cell| {
        if let Ok(mut opt) = cell.try_borrow_mut() {
            opt.get_or_insert_with(Eip55FormatCache::new)
                .insert(addr, buf, set_idx, tag);
        }
    });
    buf
}

#[inline]
fn push_eip55_address_cached(out: &mut String, addr: Address) {
    let (set_idx, tag) = eip55_addr_hash(addr);
    let hit = EIP55_FORMAT_CACHE
        .try_with(|cell| {
            let Ok(opt) = cell.try_borrow() else {
                return false;
            };
            if let Some(ascii) = opt.as_ref().and_then(|c| c.lookup(addr, set_idx, tag))
                && let Ok(s) = core::str::from_utf8(ascii)
            {
                out.push_str(s);
                return true;
            }
            false
        })
        .unwrap_or(false);
    if hit {
        return;
    }

    let mut buf = [0u8; 42];
    let _ = addr.to_checksum_raw(&mut buf, None);
    if let Ok(s) = core::str::from_utf8(&buf) {
        out.push_str(s);
    } else {
        let _ = write!(out, "{addr}");
    }
    let _ = EIP55_FORMAT_CACHE.try_with(|cell| {
        if let Ok(mut opt) = cell.try_borrow_mut() {
            opt.get_or_insert_with(Eip55FormatCache::new)
                .insert(addr, buf, set_idx, tag);
        }
    });
}

/// Converts a 4-bit nibble (`0..=15`) to its lowercase ASCII hex byte without table indexing.
#[inline]
const fn hex_nibble(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0'.wrapping_add(nibble),
        10..=15 => b'a'.wrapping_add(nibble.wrapping_sub(10)),
        _ => b'0',
    }
}

/// Appends lowercase `"0x"`-prefixed hex for `bytes` directly into `out` via a 128-byte stack
/// staging buffer (zero intermediate `hex::encode` allocation, zero `core::fmt`, zero `unsafe`).
#[inline]
fn push_hex_prefixed(out: &mut String, bytes: &[u8]) {
    out.push_str("0x");
    let mut stage = [0u8; 128];
    for chunk in bytes.chunks(64) {
        let byte_len = chunk.len().saturating_mul(2);
        for ([hi, lo], &byte) in stage.as_chunks_mut::<2>().0.iter_mut().zip(chunk) {
            *hi = hex_nibble(byte >> 4);
            *lo = hex_nibble(byte & 0x0f);
        }
        if let Some(slice) = stage.get(..byte_len)
            && let Ok(s) = core::str::from_utf8(slice)
        {
            out.push_str(s);
        }
    }
}

/// Encodes `bytes` as `"0x"` + lowercase hex in a single exact-capacity heap allocation.
#[inline]
fn encode_hex_prefixed(bytes: &[u8]) -> String {
    let cap = bytes.len().saturating_mul(2).saturating_add(2);
    let mut out = String::with_capacity(cap);
    push_hex_prefixed(&mut out, bytes);
    out
}

/// Appends lowercase hex of `value` with at least 2 hex digits (matching `{value:02x}`).
#[inline]
fn push_hex_u64_min2(out: &mut String, mut value: u64) {
    let mut buf = [0u8; 16];
    let mut pos = buf.len();
    loop {
        let nibble = u8::try_from(value & 0x0f).unwrap_or(0);
        value >>= 4;
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = hex_nibble(nibble);
        }
        if value == 0 {
            break;
        }
    }
    if buf.len().saturating_sub(pos) < 2 {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0';
        }
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(slice)
    {
        out.push_str(s);
    }
}

/// Appends base-10 ASCII digits of `value` using the fast stack `u128` path when `value <= u128::MAX`.
#[inline]
fn push_u256_decimal(out: &mut String, value: U256) {
    if let Ok(v) = u128::try_from(value) {
        let mut buf = [0u8; 40];
        out.push_str(format_u128_decimal(v, &mut buf));
    } else {
        let _ = write!(out, "{value}");
    }
}

/// Appends base-10 ASCII digits of `value` using the fast stack `u128` path when within `i128`.
#[inline]
fn push_i256_decimal(out: &mut String, value: I256) {
    if let Ok(v) = i128::try_from(value) {
        if v < 0 {
            out.push('-');
        }
        let mut buf = [0u8; 40];
        out.push_str(format_u128_decimal(v.unsigned_abs(), &mut buf));
    } else {
        let _ = write!(out, "{value}");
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

/// Appends `first_label`, EIP-55 `first_addr`, `second_label`, EIP-55 `second_addr` under a
/// single `EIP55_FORMAT_CACHE` thread-local read borrow on the common double-hit path.
#[inline]
fn push_two_eip55_addresses_cached(
    out: &mut String,
    first_label: &str,
    first_addr: Address,
    second_label: &str,
    second_addr: Address,
) {
    let (s1, t1) = eip55_addr_hash(first_addr);
    let (s2, t2) = eip55_addr_hash(second_addr);
    let both_hit = EIP55_FORMAT_CACHE
        .try_with(|cell| {
            let Ok(opt) = cell.try_borrow() else {
                return false;
            };
            let Some(cache) = opt.as_ref() else {
                return false;
            };
            if let Some(a1) = cache.lookup(first_addr, s1, t1)
                && let Some(a2) = cache.lookup(second_addr, s2, t2)
                && let (Ok(str1), Ok(str2)) = (core::str::from_utf8(a1), core::str::from_utf8(a2))
            {
                out.push_str(first_label);
                out.push_str(str1);
                out.push_str(second_label);
                out.push_str(str2);
                return true;
            }
            false
        })
        .unwrap_or(false);
    if both_hit {
        return;
    }
    out.push_str(first_label);
    push_eip55_address_cached(out, first_addr);
    out.push_str(second_label);
    push_eip55_address_cached(out, second_addr);
}

#[inline]
fn format_erc20_transfer_or_approval_summary(
    first_label: &str,
    first_addr: Address,
    second_label: &str,
    second_addr: Address,
    value: U256,
) -> String {
    u128::try_from(value).map_or_else(
        |_| {
            let mut out = String::with_capacity(ERC20_SUMMARY_WIDE_CAP);
            push_two_eip55_addresses_cached(
                &mut out,
                first_label,
                first_addr,
                second_label,
                second_addr,
            );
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
            push_two_eip55_addresses_cached(
                &mut out,
                first_label,
                first_addr,
                second_label,
                second_addr,
            );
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
    let mut summary = String::with_capacity(SAFE_MODULE_SUMMARY_CAP);
    summary.push_str("module=");
    push_eip55_address_cached(&mut summary, module);
    DecodedEventDto {
        emitter: log.address,
        event_name: event_name.to_owned(),
        summary,
    }
}

#[inline]
fn decode_unknown_log_event(
    emitter: Address,
    event_sig: B256,
    topic_count: usize,
    data_len: usize,
) -> DecodedEventDto {
    let mut topics_buf = [0u8; 40];
    let topics_str = format_u128_decimal(u128::try_from(topic_count).unwrap_or(0), &mut topics_buf);
    let mut len_buf = [0u8; 40];
    let len_str = format_u128_decimal(u128::try_from(data_len).unwrap_or(0), &mut len_buf);
    let mut summary = String::with_capacity(
        18usize
            .saturating_add(topics_str.len())
            .saturating_add(len_str.len()),
    );
    summary.push_str("topics=");
    summary.push_str(topics_str);
    summary.push_str(", data_len=");
    summary.push_str(len_str);

    DecodedEventDto {
        emitter,
        event_name: encode_hex_prefixed(event_sig.as_slice()),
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
        let mut summary =
            String::with_capacity(log.data.data.len().saturating_mul(2).saturating_add(7));
        summary.push_str("data=");
        push_hex_prefixed(&mut summary, &log.data.data);
        return DecodedEventDto {
            emitter: log.address,
            event_name: "AnonymousLog".to_owned(),
            summary,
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
            if let Some(summary) =
                word_event_summary(event, log).or_else(|| dynamic_event_summary(event, log))
            {
                return DecodedEventDto {
                    emitter: log.address,
                    event_name: String::from(event.name.as_str()),
                    summary,
                };
            }
        }
    }

    decode_unknown_log_event(
        log.address,
        event_sig,
        log_topics.len(),
        log.data.data.len(),
    )
}

const MAX_WORD_PARAMS: usize = 16;

#[derive(Clone, Copy)]
enum SolWordKind {
    Bool,
    Address,
    Uint,
    Int,
    FixedBytes(u8),
}

#[inline]
fn parse_sol_decimal_u16(s: &str) -> Option<u16> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 || bytes.first() == Some(&b'0') {
        return None;
    }
    let mut val = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .wrapping_mul(10)
            .wrapping_add(u16::from(b.wrapping_sub(b'0')));
    }
    Some(val)
}

/// Single-word Solidity scalar types and estimated summary lengths (including `", "` separator).
/// Covers all canonical single-word ABI types (`bool`, `address`, `function`, `bytes1..=bytes32`,
/// `uint8..=uint256`, `int8..=int256`) while rejecting arrays, unsized `bytes`/`string`, and tuples.
#[inline]
fn sol_word_kind(ty: &str) -> Option<(SolWordKind, usize)> {
    match ty {
        "address" => Some((SolWordKind::Address, 44)),
        "uint256" => Some((SolWordKind::Uint, 22)),
        "bytes32" => Some((SolWordKind::FixedBytes(32), 68)),
        "bool" => Some((SolWordKind::Bool, 7)),
        "int256" => Some((SolWordKind::Int, 23)),
        "function" => Some((SolWordKind::FixedBytes(24), 52)),
        _ => {
            if let Some(rest) = ty.strip_prefix("uint") {
                let bits = parse_sol_decimal_u16(rest)?;
                ((8..=256).contains(&bits) && bits.trailing_zeros() >= 3)
                    .then_some((SolWordKind::Uint, if bits <= 24 { 10 } else { 22 }))
            } else if let Some(rest) = ty.strip_prefix("int") {
                let bits = parse_sol_decimal_u16(rest)?;
                ((8..=256).contains(&bits) && bits.trailing_zeros() >= 3)
                    .then_some((SolWordKind::Int, 23))
            } else if let Some(rest) = ty.strip_prefix("bytes") {
                let len = parse_sol_decimal_u16(rest)?;
                if (1..=32).contains(&len) {
                    let len_u8 = u8::try_from(len).ok()?;
                    Some((
                        SolWordKind::FixedBytes(len_u8),
                        usize::from(len_u8).wrapping_mul(2).wrapping_add(4),
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        }
    }
}

/// Formats a single 32-byte ABI word using Alloy's exact `detokenize` semantics (including
/// noncanonical dirty padding) without constructing `DynSolType` or `DynSolValue`.
#[inline]
fn push_word_value(out: &mut String, kind: SolWordKind, word: [u8; 32]) {
    match kind {
        SolWordKind::Bool => out.push_str(if word == [0u8; 32] { "false" } else { "true" }),
        SolWordKind::Address => {
            push_eip55_address_cached(out, Address::from_word(B256::from(word)));
        }
        SolWordKind::Uint => push_u256_decimal(out, U256::from_be_bytes(word)),
        SolWordKind::Int => push_i256_decimal(out, I256::from_be_bytes(word)),
        SolWordKind::FixedBytes(len) => {
            let slice = word.get(..usize::from(len)).unwrap_or(&word);
            push_hex_prefixed(out, slice);
        }
    }
}

/// Only for candidates from `events_for_topic0`, which already matched the full selector.
/// Leave all other layouts (including trailing data) to Alloy's event decoder.
fn word_event_summary(event: &Event, log: &Log) -> Option<String> {
    let (_, topics) = log.topics().split_first()?;
    let (body, tail) = log.data.data.as_chunks::<32>();
    let n = event.inputs.len();
    if event.anonymous
        || topics.len() > 3
        || n > MAX_WORD_PARAMS
        || !tail.is_empty()
        || topics.len().checked_add(body.len())? != n
    {
        return None;
    }

    let mut parsed = [(SolWordKind::Bool, false); MAX_WORD_PARAMS];
    let mut capacity = 0usize;
    let mut indexed_count = 0usize;
    for (slot, param) in parsed.iter_mut().zip(event.inputs.iter()) {
        if !param.components.is_empty() {
            return None;
        }
        let (kind, size) = sol_word_kind(&param.ty)?;
        *slot = (kind, param.indexed);
        indexed_count = indexed_count.saturating_add(usize::from(param.indexed));
        capacity = capacity.saturating_add(size);
    }
    if indexed_count != topics.len() {
        return None;
    }

    let mut summary = String::with_capacity(capacity.saturating_sub(2));
    let active = parsed.get(..n)?;
    // Alloy emits indexed values first, then the body, each in declaration order.
    let mut first = true;
    for (&(kind, _), &topic) in active
        .iter()
        .filter(|(_, indexed)| *indexed)
        .zip(topics.iter())
    {
        if !first {
            summary.push_str(", ");
        }
        first = false;
        push_word_value(&mut summary, kind, topic.0);
    }
    for (&(kind, _), &word) in active
        .iter()
        .filter(|(_, indexed)| !*indexed)
        .zip(body.iter())
    {
        if !first {
            summary.push_str(", ");
        }
        first = false;
        push_word_value(&mut summary, kind, word);
    }
    Some(summary)
}

fn dynamic_event_summary(event: &Event, log: &Log) -> Option<String> {
    let decoded = event.decode_log(&log.data).ok()?;
    let field_count = decoded.indexed.len().saturating_add(decoded.body.len());
    let mut summary = String::with_capacity(field_count.saturating_mul(48));
    for (idx, val) in decoded
        .indexed
        .iter()
        .chain(decoded.body.iter())
        .enumerate()
    {
        if idx > 0 {
            summary.push_str(", ");
        }
        push_dyn_sol_value(&mut summary, val);
    }
    Some(summary)
}

/// Fast path for custom errors with 0..=16 single-word scalar inputs (no `winnow` parser or
/// `Vec<DynSolValue>`). Leaves dynamic, tuple, array, trailing-byte, or truncated layouts to Alloy.
fn word_error_summary(err: &AbiError, body: &[u8]) -> Option<String> {
    let n = err.inputs.len();
    if n == 0 {
        let mut out = String::with_capacity(err.name.len().saturating_add(2));
        out.push_str(&err.name);
        out.push_str("()");
        return Some(out);
    }
    let (words, tail) = body.as_chunks::<32>();
    if n > MAX_WORD_PARAMS || !tail.is_empty() || words.len() != n {
        return None;
    }

    let mut kinds = [SolWordKind::Bool; MAX_WORD_PARAMS];
    let mut capacity = 0usize;
    for (slot, param) in kinds.iter_mut().zip(err.inputs.iter()) {
        if !param.components.is_empty() {
            return None;
        }
        let (kind, size) = sol_word_kind(&param.ty)?;
        *slot = kind;
        capacity = capacity.saturating_add(size);
    }

    let mut out = String::with_capacity(err.name.len().saturating_add(capacity).saturating_add(2));
    out.push_str(&err.name);
    out.push('(');
    for (idx, (&kind, &word)) in kinds.get(..n)?.iter().zip(words.iter()).enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_word_value(&mut out, kind, word);
    }
    out.push(')');
    Some(out)
}

#[cold]
#[inline(never)]
fn dynamic_error_summary(err: &AbiError, body: &[u8]) -> Option<String> {
    let decoded = err.abi_decode_input(body).ok()?;
    let mut out = String::with_capacity(
        err.name
            .len()
            .saturating_add(decoded.len().saturating_mul(48))
            .saturating_add(2),
    );
    out.push_str(&err.name);
    out.push('(');
    for (idx, val) in decoded.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_dyn_sol_value(&mut out, val);
    }
    out.push(')');
    Some(out)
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
    let body = raw_data.get(4..).unwrap_or_default();
    word_error_summary(err, body).or_else(|| dynamic_error_summary(err, body))
}

enum GuardFmtField<'a> {
    Addr(Address),
    U256(U256),
    Hex(&'a [u8]),
}

fn format_guard_error(name: &str, fields: &[(&str, GuardFmtField<'_>)]) -> String {
    let mut out = String::with_capacity(
        name.len()
            .saturating_add(fields.len().saturating_mul(56))
            .saturating_add(2),
    );
    out.push_str(name);
    out.push('(');
    for (idx, (label, val)) in fields.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(label);
        out.push('=');
        match *val {
            GuardFmtField::Addr(a) => push_eip55_address_cached(&mut out, a),
            GuardFmtField::U256(u) => push_u256_decimal(&mut out, u),
            GuardFmtField::Hex(bytes) => push_hex_prefixed(&mut out, bytes),
        }
    }
    out.push(')');
    out
}

#[expect(
    clippy::too_many_lines,
    reason = "single O(1) selector dispatch table across all 22 HpmPostConditionGuard custom errors"
)]
fn decode_post_condition_guard_error(sel: [u8; 4], raw: &[u8]) -> Option<String> {
    match sel {
        DeadlineExpired::SELECTOR => DeadlineExpired::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "DeadlineExpired",
                &[
                    ("nowTs", GuardFmtField::U256(e.nowTs)),
                    ("deadline", GuardFmtField::U256(e.deadline)),
                ],
            )
        }),
        ZeroAddressNotAllowed::SELECTOR => ZeroAddressNotAllowed::abi_decode(raw)
            .ok()
            .map(|_| "ZeroAddressNotAllowed()".to_owned()),
        InvalidExpectedCodehash::SELECTOR => {
            InvalidExpectedCodehash::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "InvalidExpectedCodehash",
                    &[("target", GuardFmtField::Addr(e.target))],
                )
            })
        }
        EmptyContractCode::SELECTOR => EmptyContractCode::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "EmptyContractCode",
                &[("target", GuardFmtField::Addr(e.target))],
            )
        }),
        CodehashMismatch::SELECTOR => CodehashMismatch::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "CodehashMismatch",
                &[
                    ("target", GuardFmtField::Addr(e.target)),
                    ("expected", GuardFmtField::Hex(e.expected.as_slice())),
                    ("actual", GuardFmtField::Hex(e.actual.as_slice())),
                ],
            )
        }),
        BeaconProxyBindingUnverifiable::SELECTOR => BeaconProxyBindingUnverifiable::abi_decode(raw)
            .ok()
            .map(|e| {
                format_guard_error(
                    "BeaconProxyBindingUnverifiable",
                    &[
                        ("proxy", GuardFmtField::Addr(e.proxy)),
                        ("selector", GuardFmtField::Hex(e.selector.as_slice())),
                    ],
                )
            }),
        BeaconProxyMismatch::SELECTOR => BeaconProxyMismatch::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "BeaconProxyMismatch",
                &[
                    ("proxy", GuardFmtField::Addr(e.proxy)),
                    ("expectedBeacon", GuardFmtField::Addr(e.expectedBeacon)),
                    ("actualBeacon", GuardFmtField::Addr(e.actualBeacon)),
                ],
            )
        }),
        BeaconImplementationCodehashMismatch::SELECTOR => {
            BeaconImplementationCodehashMismatch::abi_decode(raw)
                .ok()
                .map(|e| {
                    format_guard_error(
                        "BeaconImplementationCodehashMismatch",
                        &[
                            ("beacon", GuardFmtField::Addr(e.beacon)),
                            ("implementation", GuardFmtField::Addr(e.implementation)),
                            ("expected", GuardFmtField::Hex(e.expected.as_slice())),
                            ("actual", GuardFmtField::Hex(e.actual.as_slice())),
                        ],
                    )
                })
        }
        DiamondFacetCodehashMismatch::SELECTOR => {
            DiamondFacetCodehashMismatch::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "DiamondFacetCodehashMismatch",
                    &[
                        ("diamond", GuardFmtField::Addr(e.diamond)),
                        ("selector", GuardFmtField::Hex(e.selector.as_slice())),
                        ("facet", GuardFmtField::Addr(e.facet)),
                        ("expected", GuardFmtField::Hex(e.expected.as_slice())),
                        ("actual", GuardFmtField::Hex(e.actual.as_slice())),
                    ],
                )
            })
        }
        MinBalanceNotMet::SELECTOR => MinBalanceNotMet::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "MinBalanceNotMet",
                &[
                    ("token", GuardFmtField::Addr(e.token)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("minExpected", GuardFmtField::U256(e.minExpected)),
                    ("actual", GuardFmtField::U256(e.actual)),
                ],
            )
        }),
        MaxSpendExceeded::SELECTOR => MaxSpendExceeded::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "MaxSpendExceeded",
                &[
                    ("token", GuardFmtField::Addr(e.token)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("maxSpend", GuardFmtField::U256(e.maxSpend)),
                    ("actualSpend", GuardFmtField::U256(e.actualSpend)),
                ],
            )
        }),
        MinDeltaNotMet::SELECTOR => MinDeltaNotMet::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "MinDeltaNotMet",
                &[
                    ("token", GuardFmtField::Addr(e.token)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("minIncrease", GuardFmtField::U256(e.minIncrease)),
                    ("actualIncrease", GuardFmtField::U256(e.actualIncrease)),
                ],
            )
        }),
        BalanceDecreasedWhenGainRequired::SELECTOR => {
            BalanceDecreasedWhenGainRequired::abi_decode(raw)
                .ok()
                .map(|e| {
                    format_guard_error(
                        "BalanceDecreasedWhenGainRequired",
                        &[
                            ("token", GuardFmtField::Addr(e.token)),
                            ("account", GuardFmtField::Addr(e.account)),
                            ("preBalance", GuardFmtField::U256(e.preBalance)),
                            ("postBalance", GuardFmtField::U256(e.postBalance)),
                            ("minIncrease", GuardFmtField::U256(e.minIncrease)),
                        ],
                    )
                })
        }
        InvalidDeltaBounds::SELECTOR => InvalidDeltaBounds::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "InvalidDeltaBounds",
                &[
                    ("token", GuardFmtField::Addr(e.token)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("minIncrease", GuardFmtField::U256(e.minIncrease)),
                    ("maxDecrease", GuardFmtField::U256(e.maxDecrease)),
                ],
            )
        }),
        ResidualAllowanceNonZero::SELECTOR => {
            ResidualAllowanceNonZero::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "ResidualAllowanceNonZero",
                    &[
                        ("token", GuardFmtField::Addr(e.token)),
                        ("owner", GuardFmtField::Addr(e.owner)),
                        ("spender", GuardFmtField::Addr(e.spender)),
                        ("remaining", GuardFmtField::U256(e.remaining)),
                    ],
                )
            })
        }
        HealthFactorTooLow::SELECTOR => HealthFactorTooLow::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "HealthFactorTooLow",
                &[
                    ("pool", GuardFmtField::Addr(e.pool)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("minHealthFactor", GuardFmtField::U256(e.minHealthFactor)),
                    (
                        "actualHealthFactor",
                        GuardFmtField::U256(e.actualHealthFactor),
                    ),
                ],
            )
        }),
        MaxDebtExceeded::SELECTOR => MaxDebtExceeded::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "MaxDebtExceeded",
                &[
                    ("market", GuardFmtField::Addr(e.market)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("maxDebt", GuardFmtField::U256(e.maxDebt)),
                    ("actualDebt", GuardFmtField::U256(e.actualDebt)),
                ],
            )
        }),
        ComptrollerLiquidityError::SELECTOR => {
            ComptrollerLiquidityError::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "ComptrollerLiquidityError",
                    &[
                        ("comptroller", GuardFmtField::Addr(e.comptroller)),
                        ("account", GuardFmtField::Addr(e.account)),
                        ("errorCode", GuardFmtField::U256(e.errorCode)),
                    ],
                )
            })
        }
        AccountShortfallExceeded::SELECTOR => {
            AccountShortfallExceeded::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "AccountShortfallExceeded",
                    &[
                        ("comptroller", GuardFmtField::Addr(e.comptroller)),
                        ("account", GuardFmtField::Addr(e.account)),
                        ("maxShortfall", GuardFmtField::U256(e.maxShortfall)),
                        ("actualShortfall", GuardFmtField::U256(e.actualShortfall)),
                    ],
                )
            })
        }
        MinLiquidityNotMet::SELECTOR => MinLiquidityNotMet::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "MinLiquidityNotMet",
                &[
                    ("comptroller", GuardFmtField::Addr(e.comptroller)),
                    ("account", GuardFmtField::Addr(e.account)),
                    ("minLiquidity", GuardFmtField::U256(e.minLiquidity)),
                    ("actualLiquidity", GuardFmtField::U256(e.actualLiquidity)),
                ],
            )
        }),
        SnapshotMissing::SELECTOR => SnapshotMissing::abi_decode(raw).ok().map(|e| {
            format_guard_error(
                "SnapshotMissing",
                &[
                    ("caller", GuardFmtField::Addr(e.caller)),
                    ("token", GuardFmtField::Addr(e.token)),
                    ("account", GuardFmtField::Addr(e.account)),
                ],
            )
        }),
        SnapshotBalanceTooLarge::SELECTOR => {
            SnapshotBalanceTooLarge::abi_decode(raw).ok().map(|e| {
                format_guard_error(
                    "SnapshotBalanceTooLarge",
                    &[
                        ("token", GuardFmtField::Addr(e.token)),
                        ("account", GuardFmtField::Addr(e.account)),
                    ],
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

fn push_dyn_sol_value(out: &mut String, val: &DynSolValue) {
    match val {
        DynSolValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        DynSolValue::Int(i, _) => push_i256_decimal(out, *i),
        DynSolValue::Uint(u, _) => push_u256_decimal(out, *u),
        DynSolValue::Address(a) => push_eip55_address_cached(out, *a),
        DynSolValue::FixedBytes(word, len) => {
            let slice = word.as_slice().get(0..*len).unwrap_or(word.as_slice());
            push_hex_prefixed(out, slice);
        }
        DynSolValue::Bytes(b) => push_hex_prefixed(out, b),
        DynSolValue::String(s) => {
            out.push('"');
            out.push_str(s);
            out.push('"');
        }
        DynSolValue::Array(items) | DynSolValue::FixedArray(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                push_dyn_sol_value(out, item);
            }
            out.push(']');
        }
        other => {
            if let DynSolValue::Function(f) = other {
                push_hex_prefixed(out, f.as_slice());
            } else if let Some(items) = other
                .as_tuple()
                .or_else(|| other.as_custom_struct().map(|(_, _, items)| items))
            {
                out.push('(');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    push_dyn_sol_value(out, item);
                }
                out.push(')');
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
    fn word_summaries_match_alloy_for_indexed_and_body_values() {
        use alloy_json_abi::Event;
        use alloy_primitives::{B256, Log};

        use super::{dynamic_event_summary, word_event_summary};

        for ty in [
            "address", "bytes32", "uint8", "uint16", "uint24", "uint112", "uint128", "uint160",
            "uint256", "int24", "int128", "int256",
        ] {
            // Interleave topics and body fields. Use distinct words and include dirty padding.
            let event = Event::parse(&format!(
                "Sample({ty} a, address indexed b, bytes32 c, {ty} indexed d)"
            ))
            .expect("valid event");
            for fill in [0, 1, 0x80, 0xff] {
                let topics = vec![
                    event.selector(),
                    B256::repeat_byte(0xab),
                    B256::repeat_byte(!fill),
                ];
                let body = [[fill; 32], [0x42; 32]].concat();
                let log = Log::new_unchecked(Address::ZERO, topics, body.into());
                let expected =
                    dynamic_event_summary(&event, &log).expect("Alloy accepts each word");
                assert_eq!(
                    word_event_summary(&event, &log),
                    Some(expected),
                    "{ty} {fill}"
                );
            }
        }
    }

    #[test]
    fn word_summaries_defer_ambiguous_and_composite_layouts_to_alloy() {
        use alloy_json_abi::Event;
        use alloy_primitives::{B256, Log};

        use super::word_event_summary;

        // Even a single word may represent an indexed hash, a tuple or an array.
        for (signature, indexed, bytes) in [
            ("Sample(string indexed a)", 1, 0),
            ("Sample((uint256) a)", 0, 32),
            ("Sample(uint256[1] a)", 0, 32),
            ("Sample(bytes a)", 0, 32),
            ("Sample(uint256 a) anonymous", 0, 32),
            (
                "Sample(uint8 indexed a, uint8 indexed b, uint8 indexed c, uint8 indexed d)",
                4,
                0,
            ),
        ] {
            let event = Event::parse(signature).expect("valid event declaration");
            let mut topics = vec![event.selector()];
            topics.resize(1 + indexed, B256::ZERO);
            let log = Log::new_unchecked(Address::ZERO, topics, vec![0; bytes].into());
            assert_eq!(word_event_summary(&event, &log), None, "{signature}");
        }
    }

    #[test]
    fn registry_fallback_preserves_tuples_and_dynamic_values() {
        use std::path::Path;

        use alloy_primitives::{B256, Bytes, Log};
        use alloy_sol_types::SolValue;
        use hpm_domain::DecodedEventDto;
        use hpm_registry::ContractRegistry;

        use super::decode_log_event;

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&dir).expect("registry");
        let hash = B256::repeat_byte(0xab);
        let addr = Address::repeat_byte(0xcd);
        for (abi, name, indexed, data, summary) in [
            (
                "AaveV4Spoke.json",
                "Repay",
                vec![B256::ZERO, addr.into_word(), addr.into_word()],
                [1_u64, 2, 3, 4, 5].abi_encode(),
                format!("0, {addr}, {addr}, 1, 2, (3, 4, 5)"),
            ),
            (
                "AaveV3PoolAddressesProvider.json",
                "MarketIdSet",
                vec![hash, B256::ZERO],
                Vec::new(),
                format!("{hash}, {}", B256::ZERO),
            ),
            (
                "CCTPV2MessageTransmitter.json",
                "MessageSent",
                Vec::new(),
                Bytes::from_static(&[0xab, 0xcd]).abi_encode(),
                "0xabcd".to_owned(),
            ),
        ] {
            let contract = registry
                .iter_contracts()
                .find(|c| c.abi_path.ends_with(abi))
                .expect("contract");
            let event = contract
                .abi_ref()
                .events()
                .find(|e| e.name == name)
                .expect("event");
            let mut topics = vec![event.selector()];
            topics.extend(indexed);
            let log = Log::new_unchecked(contract.address, topics, data.into());
            assert_eq!(
                decode_log_event(&log, Some(&registry), contract.chain_id),
                DecodedEventDto {
                    emitter: contract.address,
                    event_name: name.to_owned(),
                    summary,
                }
            );
        }
    }

    #[test]
    fn registry_event_dispatch_preserves_malformed_logs_and_erc20_precedence() {
        use std::path::Path;

        use alloy_primitives::{B256, Log};
        use hpm_domain::DecodedEventDto;
        use hpm_registry::ContractRegistry;

        use super::{decode_log_event, dynamic_event_summary, word_event_summary};

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&dir).expect("registry");
        let weth = registry
            .iter_contracts()
            .find(|c| c.abi_path.ends_with("WETH9.json"))
            .expect("WETH");
        let event = weth
            .abi_ref()
            .events()
            .find(|e| e.name == "Deposit")
            .expect("Deposit");
        let who = Address::repeat_byte(0xab).into_word();
        let decode = |log: &Log| decode_log_event(log, Some(&registry), weth.chain_id);
        // Missing and excess topics also cover the right total word count in the wrong places.
        for (indexed, bytes) in [(1, 32), (0, 64), (2, 0), (1, 31), (1, 33), (1, 64)] {
            let mut topics = vec![event.selector()];
            topics.resize(1 + indexed, who);
            let log = Log::new_unchecked(weth.address, topics, vec![0xff; bytes].into());
            let canonical = dynamic_event_summary(event, &log);
            if (indexed, bytes) == (1, 32) {
                assert_eq!(word_event_summary(event, &log), canonical);
            } else {
                assert_eq!(word_event_summary(event, &log), None);
            }
            let unknown = decode_log_event(&log, None, weth.chain_id);
            assert_eq!(decode_log_event(&log, Some(&registry), ChainId(0)), unknown);
            let expected = canonical.map_or(unknown, |summary| DecodedEventDto {
                emitter: weth.address,
                event_name: "Deposit".to_owned(),
                summary,
            });
            assert_eq!(decode(&log), expected, "{indexed} topics and {bytes} bytes");
        }
        for selector in [erc20_transfer_topic(), erc20_approval_topic(), B256::ZERO] {
            let log =
                Log::new_unchecked(weth.address, vec![selector, who, who], vec![1; 32].into());
            assert_eq!(decode(&log), decode_log_event(&log, None, weth.chain_id));
        }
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
    fn eip55_cache_grows_without_losing_initial_addresses() {
        use super::{
            EIP55_CACHE_SETS, EIP55_CACHE_WAYS, EIP55_ENTRY_CAP, Eip55FormatCache, eip55_addr_hash,
        };

        let mut cache = Eip55FormatCache::new();
        let mut inserted = Vec::new();
        for index in 0..=EIP55_CACHE_WAYS {
            let address = Address::repeat_byte(u8::try_from(index).expect("small index"));
            let (set, tag) = eip55_addr_hash(address);
            assert!(cache.lookup(address, set, tag).is_none());
            let mut ascii = [0; 42];
            let _ = address.to_checksum_raw(&mut ascii, None);
            cache.insert(address, ascii, set, tag);
            inserted.push((address, ascii));
            assert_eq!(cache.entries.len(), inserted.len());
            if index < EIP55_CACHE_WAYS {
                assert!(cache.sets.is_empty());
                assert!(cache.entries.capacity() < EIP55_ENTRY_CAP);
            } else {
                assert_eq!(cache.sets.len(), EIP55_CACHE_SETS);
            }
            for &(prior, expected) in &inserted {
                let (prior_set, prior_tag) = eip55_addr_hash(prior);
                assert_eq!(cache.lookup(prior, prior_set, prior_tag), Some(&expected));
            }
        }
    }

    #[test]
    fn eip55_cache_hits_misses_evictions_match_reference_checksum_across_256_addresses() {
        use super::format_address_eip55_cached;

        // Exercise both the small cache and indexed lookups.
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

    #[test]
    fn eip55_cache_ring_wraparound_9way_set_collision_and_reentrancy_fallback_exact() {
        use super::{
            EIP55_CACHE_WAYS, EIP55_ENTRY_CAP, EIP55_FORMAT_CACHE, eip55_addr_hash,
            format_address_eip55_cached, push_eip55_address_cached,
            push_two_eip55_addresses_cached,
        };

        // 1. Ring wraparound beyond EIP55_ENTRY_CAP (8,192 -> 8,500 distinct addresses),
        // exercising stale index-set slot rejection and re-insertion.
        let total = EIP55_ENTRY_CAP + 308;
        let mut ring_addrs = Vec::with_capacity(total);
        for i in 0u32..u32::try_from(total).expect("u32") {
            let h = keccak256((i.wrapping_add(100_000)).to_be_bytes());
            let addr = Address::from_slice(&h.0[12..32]);
            ring_addrs.push(addr);
            let mut out = String::new();
            push_eip55_address_cached(&mut out, addr);
            assert_eq!(out, addr.to_checksum(None), "ring fill mismatch at i={i}");
        }
        EIP55_FORMAT_CACHE.with(|cell| {
            let cache = cell.borrow();
            assert_eq!(
                cache.as_ref().expect("initialized cache").entries.len(),
                EIP55_ENTRY_CAP
            );
        });
        // Re-query the oldest (evicted) and newest (resident) entries.
        for &addr in ring_addrs
            .iter()
            .take(256)
            .chain(ring_addrs.iter().rev().take(256))
        {
            let mut out = String::new();
            push_eip55_address_cached(&mut out, addr);
            assert_eq!(
                out,
                addr.to_checksum(None),
                "post-wraparound mismatch for {addr}"
            );
        }

        // 2. Mine 12 distinct addresses colliding into the EXACT same cache set (> 8 ways).
        let target_set = 42usize;
        let mut same_set = Vec::with_capacity(EIP55_CACHE_WAYS + 4);
        let mut nonce: u32 = 0;
        while same_set.len() < EIP55_CACHE_WAYS + 4 {
            let h = keccak256(nonce.to_le_bytes());
            let addr = Address::from_slice(&h.0[12..32]);
            let (set_idx, _) = eip55_addr_hash(addr);
            if set_idx == target_set && !same_set.contains(&addr) {
                same_set.push(addr);
            }
            nonce = nonce.wrapping_add(1);
        }
        for round in 0..3 {
            for &addr in &same_set {
                let mut out = String::new();
                push_eip55_address_cached(&mut out, addr);
                assert_eq!(
                    out,
                    addr.to_checksum(None),
                    "same-set collision mismatch round={round} addr={addr}"
                );
            }
        }

        // 3. RefCell re-entrancy fallback when EIP55_FORMAT_CACHE is already mutably borrowed.
        let a = *same_set.first().expect("first colliding address");
        let b = *same_set.get(1).expect("second colliding address");
        EIP55_FORMAT_CACHE.with(|cell| {
            let _active_borrow = cell.borrow_mut();
            let raw = format_address_eip55_cached(a);
            assert_eq!(
                core::str::from_utf8(&raw).expect("utf8"),
                a.to_checksum(None)
            );
            let mut single = String::new();
            push_eip55_address_cached(&mut single, a);
            assert_eq!(single, a.to_checksum(None));
            let mut pair = String::new();
            push_two_eip55_addresses_cached(&mut pair, "from=", a, ", to=", b);
            assert_eq!(
                pair,
                format!("from={}, to={}", a.to_checksum(None), b.to_checksum(None))
            );
        });
    }

    #[test]
    fn hex_prefixed_chunk_boundaries_and_u64_min2_match_reference() {
        use super::{encode_hex_prefixed, push_hex_u64_min2};

        let lengths = [
            0usize, 1, 2, 3, 4, 5, 31, 32, 63, 64, 65, 127, 128, 129, 257,
        ];
        for len in lengths {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 13) & 0xff).expect("u8"))
                .collect();
            assert_eq!(
                encode_hex_prefixed(&data),
                format!("0x{}", hex::encode(&data)),
                "encode_hex_prefixed mismatch at len={len}"
            );
        }

        let vals = [
            0u64,
            1,
            9,
            10,
            15,
            16,
            17,
            0x51,
            255,
            256,
            0x0fff,
            0x1000,
            u64::from(u32::MAX),
            u64::MAX,
        ];
        for v in vals {
            let mut out = String::new();
            push_hex_u64_min2(&mut out, v);
            assert_eq!(
                out,
                format!("{v:02x}"),
                "push_hex_u64_min2 mismatch for {v}"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive exact-string parity coverage across all 22 HpmPostConditionGuard custom errors plus standard Solidity reverts"
    )]
    #[test]
    fn all_22_post_condition_guard_errors_and_std_reverts_match_reference_exact() {
        use alloy_primitives::FixedBytes;
        use alloy_sol_types::{Panic, Revert};

        use super::{
            AccountShortfallExceeded, BalanceDecreasedWhenGainRequired,
            BeaconImplementationCodehashMismatch, BeaconProxyBindingUnverifiable,
            BeaconProxyMismatch, CodehashMismatch, ComptrollerLiquidityError,
            DiamondFacetCodehashMismatch, EmptyContractCode, HealthFactorTooLow,
            InvalidDeltaBounds, InvalidExpectedCodehash, MaxDebtExceeded, MaxSpendExceeded,
            MinDeltaNotMet, MinLiquidityNotMet, ResidualAllowanceNonZero, SnapshotMissing,
            ZeroAddressNotAllowed,
        };

        let target = Address::repeat_byte(0x99);
        let a = Address::from_slice(&keccak256(b"addr-a").0[12..32]);
        let b = Address::from_slice(&keccak256(b"addr-b").0[12..32]);
        let c = Address::from_slice(&keccak256(b"addr-c").0[12..32]);
        let h1 = keccak256(b"hash-1");
        let h2 = keccak256(b"hash-2");
        let sel = FixedBytes::<4>::from([0x12, 0x34, 0xab, 0xcd]);
        let big = U256::from(u128::MAX) + U256::from(42u64);

        let cases: Vec<(Vec<u8>, String)> = vec![
            (
                DeadlineExpired {
                    nowTs: big,
                    deadline: U256::from(100u64),
                }
                .abi_encode(),
                format!("DeadlineExpired(nowTs={big}, deadline=100)"),
            ),
            (
                ZeroAddressNotAllowed {}.abi_encode(),
                "ZeroAddressNotAllowed()".to_owned(),
            ),
            (
                InvalidExpectedCodehash { target: a }.abi_encode(),
                format!("InvalidExpectedCodehash(target={a})"),
            ),
            (
                EmptyContractCode { target: a }.abi_encode(),
                format!("EmptyContractCode(target={a})"),
            ),
            (
                CodehashMismatch {
                    target: a,
                    expected: h1,
                    actual: h2,
                }
                .abi_encode(),
                format!(
                    "CodehashMismatch(target={a}, expected=0x{}, actual=0x{})",
                    hex::encode(h1),
                    hex::encode(h2)
                ),
            ),
            (
                BeaconProxyBindingUnverifiable {
                    proxy: a,
                    selector: sel,
                }
                .abi_encode(),
                format!(
                    "BeaconProxyBindingUnverifiable(proxy={a}, selector=0x{})",
                    hex::encode(sel)
                ),
            ),
            (
                BeaconProxyMismatch {
                    proxy: a,
                    expectedBeacon: b,
                    actualBeacon: c,
                }
                .abi_encode(),
                format!("BeaconProxyMismatch(proxy={a}, expectedBeacon={b}, actualBeacon={c})"),
            ),
            (
                BeaconImplementationCodehashMismatch {
                    beacon: a,
                    implementation: b,
                    expected: h1,
                    actual: h2,
                }
                .abi_encode(),
                format!(
                    "BeaconImplementationCodehashMismatch(beacon={a}, implementation={b}, expected=0x{}, actual=0x{})",
                    hex::encode(h1),
                    hex::encode(h2)
                ),
            ),
            (
                DiamondFacetCodehashMismatch {
                    diamond: a,
                    selector: sel,
                    facet: b,
                    expected: h1,
                    actual: h2,
                }
                .abi_encode(),
                format!(
                    "DiamondFacetCodehashMismatch(diamond={a}, selector=0x{}, facet={b}, expected=0x{}, actual=0x{})",
                    hex::encode(sel),
                    hex::encode(h1),
                    hex::encode(h2)
                ),
            ),
            (
                MinBalanceNotMet {
                    token: a,
                    account: b,
                    minExpected: big,
                    actual: U256::ZERO,
                }
                .abi_encode(),
                format!("MinBalanceNotMet(token={a}, account={b}, minExpected={big}, actual=0)"),
            ),
            (
                MaxSpendExceeded {
                    token: a,
                    account: b,
                    maxSpend: U256::from(10u64),
                    actualSpend: U256::from(20u64),
                }
                .abi_encode(),
                format!("MaxSpendExceeded(token={a}, account={b}, maxSpend=10, actualSpend=20)"),
            ),
            (
                MinDeltaNotMet {
                    token: a,
                    account: b,
                    minIncrease: U256::from(5u64),
                    actualIncrease: U256::from(1u64),
                }
                .abi_encode(),
                format!("MinDeltaNotMet(token={a}, account={b}, minIncrease=5, actualIncrease=1)"),
            ),
            (
                BalanceDecreasedWhenGainRequired {
                    token: a,
                    account: b,
                    preBalance: U256::from(100u64),
                    postBalance: U256::from(90u64),
                    minIncrease: U256::from(5u64),
                }
                .abi_encode(),
                format!(
                    "BalanceDecreasedWhenGainRequired(token={a}, account={b}, preBalance=100, postBalance=90, minIncrease=5)"
                ),
            ),
            (
                InvalidDeltaBounds {
                    token: a,
                    account: b,
                    minIncrease: U256::from(1u64),
                    maxDecrease: U256::from(2u64),
                }
                .abi_encode(),
                format!("InvalidDeltaBounds(token={a}, account={b}, minIncrease=1, maxDecrease=2)"),
            ),
            (
                ResidualAllowanceNonZero {
                    token: a,
                    owner: b,
                    spender: c,
                    remaining: big,
                }
                .abi_encode(),
                format!(
                    "ResidualAllowanceNonZero(token={a}, owner={b}, spender={c}, remaining={big})"
                ),
            ),
            (
                HealthFactorTooLow {
                    pool: a,
                    account: b,
                    minHealthFactor: U256::from(150u64),
                    actualHealthFactor: U256::from(110u64),
                }
                .abi_encode(),
                format!(
                    "HealthFactorTooLow(pool={a}, account={b}, minHealthFactor=150, actualHealthFactor=110)"
                ),
            ),
            (
                MaxDebtExceeded {
                    market: a,
                    account: b,
                    maxDebt: U256::from(50u64),
                    actualDebt: U256::from(60u64),
                }
                .abi_encode(),
                format!("MaxDebtExceeded(market={a}, account={b}, maxDebt=50, actualDebt=60)"),
            ),
            (
                ComptrollerLiquidityError {
                    comptroller: a,
                    account: b,
                    errorCode: U256::from(7u64),
                }
                .abi_encode(),
                format!("ComptrollerLiquidityError(comptroller={a}, account={b}, errorCode=7)"),
            ),
            (
                AccountShortfallExceeded {
                    comptroller: a,
                    account: b,
                    maxShortfall: U256::ZERO,
                    actualShortfall: U256::from(9u64),
                }
                .abi_encode(),
                format!(
                    "AccountShortfallExceeded(comptroller={a}, account={b}, maxShortfall=0, actualShortfall=9)"
                ),
            ),
            (
                MinLiquidityNotMet {
                    comptroller: a,
                    account: b,
                    minLiquidity: U256::from(100u64),
                    actualLiquidity: U256::from(10u64),
                }
                .abi_encode(),
                format!(
                    "MinLiquidityNotMet(comptroller={a}, account={b}, minLiquidity=100, actualLiquidity=10)"
                ),
            ),
            (
                SnapshotMissing {
                    caller: a,
                    token: b,
                    account: c,
                }
                .abi_encode(),
                format!("SnapshotMissing(caller={a}, token={b}, account={c})"),
            ),
            (
                SnapshotBalanceTooLarge {
                    token: a,
                    account: b,
                }
                .abi_encode(),
                format!("SnapshotBalanceTooLarge(token={a}, account={b})"),
            ),
        ];

        assert_eq!(cases.len(), 22);
        for (raw, expected_reason) in cases {
            let dec = decode_revert_data(target, &raw, None, ChainId(1), None);
            assert_eq!(dec.reason, expected_reason);
            assert_eq!(dec.raw_data_hex, format!("0x{}", hex::encode(&raw)));
            assert_eq!(
                dec.selector.as_deref(),
                Some(format!("0x{}", hex::encode(raw.get(..4).expect("4B selector"))).as_str())
            );
        }

        // Empty, short (1..=3 bytes), unknown 4-byte, Revert(string), and Panic codes.
        let empty = decode_revert_data(target, &[], None, ChainId(1), None);
        assert_eq!(empty.selector, None);
        assert_eq!(empty.raw_data_hex, "0x");
        assert_eq!(empty.reason, "execution reverted without revert data");

        for short in [&[0xaa][..], &[0xaa, 0xbb][..], &[0xaa, 0xbb, 0xcc][..]] {
            let dec = decode_revert_data(target, short, None, ChainId(1), None);
            assert_eq!(dec.selector, None);
            assert_eq!(dec.raw_data_hex, format!("0x{}", hex::encode(short)));
            assert_eq!(dec.reason, "execution reverted with short data");
        }

        let unknown = decode_revert_data(target, &[0xde, 0xad, 0xbe, 0xef], None, ChainId(1), None);
        assert_eq!(unknown.selector.as_deref(), Some("0xdeadbeef"));
        assert_eq!(unknown.reason, "custom revert (0xdeadbeef)");

        for msg in ["", "insufficient output", "unicode €"] {
            let raw = Revert {
                reason: msg.to_owned(),
            }
            .abi_encode();
            let dec = decode_revert_data(target, &raw, None, ChainId(1), None);
            assert_eq!(dec.reason, format!("Error({msg})"));
        }

        for (code, expected) in [
            (U256::ZERO, "Panic(0x00: GenericCompilerPanic)"),
            (U256::from(0x01u64), "Panic(0x01: AssertionError)"),
            (
                U256::from(0x11u64),
                "Panic(0x11: ArithmeticOverflowUnderflow)",
            ),
            (U256::from(0x12u64), "Panic(0x12: DivisionOrModuloByZero)"),
            (
                U256::from(0x51u64),
                "Panic(0x51: ZeroInitializedFunctionPointer)",
            ),
            (U256::from(0x100u64), "Panic(0x100: UnknownPanic)"),
            (U256::MAX, "Panic(0xffffffffffffffff: UnknownPanic)"),
        ] {
            let raw = Panic { code }.abi_encode();
            let dec = decode_revert_data(target, &raw, None, ChainId(1), None);
            assert_eq!(dec.reason, expected);
        }
    }

    #[test]
    fn push_dyn_sol_value_all_variants_and_i256_edges_match_reference() {
        use alloy_dyn_abi::{DynSolValue, Word};
        use alloy_primitives::{Function, I256};

        use super::push_dyn_sol_value;

        let addr = Address::from_slice(&keccak256(b"dyn-addr").0[12..32]);
        let i256_edges = [
            I256::MIN,
            I256::try_from(i128::MIN).expect("i128::MIN") - I256::ONE,
            I256::try_from(i128::MIN).expect("i128::MIN"),
            I256::MINUS_ONE,
            I256::ZERO,
            I256::ONE,
            I256::try_from(i128::MAX).expect("i128::MAX"),
            I256::try_from(i128::MAX).expect("i128::MAX") + I256::ONE,
            I256::MAX,
        ];
        for v in i256_edges {
            let mut out = String::new();
            push_dyn_sol_value(&mut out, &DynSolValue::Int(v, 256));
            assert_eq!(out, v.to_string(), "I256 mismatch for {v}");
        }

        let long_bytes: Vec<u8> = (0u8..130u8).collect();
        let word = Word::from(keccak256(b"fixed-word").0);
        let func = Function::from([0xab; 24]);

        let composite = DynSolValue::Tuple(vec![
            DynSolValue::Bool(true),
            DynSolValue::Bool(false),
            DynSolValue::Uint(U256::MAX, 256),
            DynSolValue::Address(addr),
            DynSolValue::FixedBytes(word, 4),
            DynSolValue::Bytes(long_bytes.clone()),
            DynSolValue::String("hello".to_owned()),
            DynSolValue::Array(vec![
                DynSolValue::Address(addr),
                DynSolValue::Int(I256::try_from(-42i128).expect("-42"), 256),
            ]),
            DynSolValue::FixedArray(vec![DynSolValue::Uint(U256::from(7u64), 256)]),
            DynSolValue::Tuple(vec![
                DynSolValue::Uint(U256::from(1u64), 256),
                DynSolValue::Function(func),
            ]),
        ]);

        let expected = format!(
            "(true, false, {}, {}, 0x{}, 0x{}, \"hello\", [{}, -42], [7], (1, 0x{}))",
            U256::MAX,
            addr.to_checksum(None),
            hex::encode(word.get(..4).expect("4B fixed")),
            hex::encode(&long_bytes),
            addr.to_checksum(None),
            hex::encode(func.as_slice()),
        );
        let mut actual = String::new();
        push_dyn_sol_value(&mut actual, &composite);
        assert_eq!(actual, expected);
    }

    #[test]
    fn word_event_and_error_summaries_match_alloy_across_all_scalar_types_and_edges() {
        use alloy_json_abi::{Error as AbiError, Event};
        use alloy_primitives::{B256, Log};

        use super::{
            dynamic_error_summary, dynamic_event_summary, sol_word_kind, word_error_summary,
            word_event_summary,
        };

        // Every single canonical Solidity single-word type (bool, address, function, bytes1..=32,
        // uint8..=256, int8..=256) must match Alloy's detokenize across clean & dirty padding.
        let mut all_types: Vec<String> = vec![
            "bool".to_owned(),
            "address".to_owned(),
            "function".to_owned(),
        ];
        for n in 1u8..=32u8 {
            all_types.push(format!("bytes{n}"));
        }
        for bits in (8u16..=256u16).step_by(8) {
            all_types.push(format!("uint{bits}"));
            all_types.push(format!("int{bits}"));
        }

        for ty in &all_types {
            assert!(
                sol_word_kind(ty).is_some(),
                "expected fast-path support for {ty}"
            );
            let event = Event::parse(&format!(
                "Evt({ty} a, address indexed b, {ty} indexed c, bool d)"
            ))
            .expect("valid event");
            let err =
                AbiError::parse(&format!("Err({ty} a, address b, bool c)")).expect("valid error");

            for fill in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut w0 = [fill; 32];
                w0[31] = fill ^ 0x2a;
                let mut w1 = [fill; 32];
                w1[31] = fill;
                let mut w2 = [0u8; 32];
                w2[0] = fill; // dirty high-byte bool test!
                let mut body = Vec::with_capacity(96);
                body.extend_from_slice(&w0);
                body.extend_from_slice(&w2);
                let log = Log::new_unchecked(
                    Address::ZERO,
                    vec![event.selector(), B256::from(w1), B256::from(w0)],
                    body.clone().into(),
                );
                assert_eq!(
                    word_event_summary(&event, &log),
                    dynamic_event_summary(&event, &log),
                    "event mismatch for {ty} fill={fill:#x}"
                );

                let mut err_body = Vec::with_capacity(96);
                err_body.extend_from_slice(&w0);
                err_body.extend_from_slice(&w1);
                err_body.extend_from_slice(&w2);
                assert_eq!(
                    word_error_summary(&err, &err_body),
                    dynamic_error_summary(&err, &err_body),
                    "error mismatch for {ty} fill={fill:#x}"
                );
            }
        }

        // Dynamic, tuple, array, malformed-width types must reject fast path cleanly.
        for non_word in [
            "bytes",
            "string",
            "bytes0",
            "bytes33",
            "bytes01",
            "uint0",
            "uint7",
            "uint264",
            "uint08",
            "int0",
            "int12",
            "int264",
            "uint256[]",
            "uint256[2]",
            "tuple",
        ] {
            assert!(
                sol_word_kind(non_word).is_none(),
                "must NOT match non-word type {non_word}"
            );
        }

        // 0-arg error (empty and trailing bytes) matches Alloy.
        let zero_err = AbiError::parse("EmptyErr()").expect("valid zero-arg error");
        assert_eq!(
            word_error_summary(&zero_err, &[]),
            dynamic_error_summary(&zero_err, &[])
        );
        assert_eq!(
            word_error_summary(&zero_err, &[0xde, 0xad]),
            dynamic_error_summary(&zero_err, &[0xde, 0xad])
        );

        // Truncated and trailing-byte custom errors defer cleanly to dynamic_error_summary.
        let one_err = AbiError::parse("OneErr(uint256 x)").expect("valid 1-arg error");
        assert!(word_error_summary(&one_err, &[0u8; 31]).is_none());
        assert!(word_error_summary(&one_err, &[0u8; 33]).is_none());
        assert!(word_error_summary(&one_err, &[0u8; 64]).is_none());

        // Dynamic-parameter custom error defers cleanly to dynamic_error_summary.
        let dyn_err = AbiError::parse("MsgErr(string msg)").expect("valid dynamic error");
        assert!(word_error_summary(&dyn_err, &[0u8; 64]).is_none());
    }
}
