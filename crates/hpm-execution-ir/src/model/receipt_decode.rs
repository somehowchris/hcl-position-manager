//! Pure shared receipt and simulated-trace log decoder (design §5.3.5, §5.9; PR-40.2).
//!
//! Both `hpm-runtime::receipts` (on-chain receipts) and `hpm-sim::proceeds` (simulated traces)
//! call [`decode_logs`] so settlement and simulation cannot drift. This module is strictly pure:
//! zero I/O, zero `hpm-runtime` dependency, zero `dyn`, zero `unsafe`, and checked arithmetic
//! throughout.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use alloy_json_abi::{Event, EventParam, Param};
use alloy_primitives::{Address, B256, Bytes, I256, Keccak256, Log, U256, b256, keccak256};
use hpm_domain::{AssetId, AssetKind, Chain, DiagCode, ResourceAddress};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use super::{AbiValue, Proceed, ReceiptRules, YieldRule};

/// `keccak256("Transfer(address,address,uint256)")`, shared by ERC-20 and ERC-721.
const TRANSFER_TOPIC: B256 =
    b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Maximum ABI nesting depth accepted when decoding non-indexed event data.
const MAX_ABI_DEPTH: u8 = 16;

/// One log from a transaction receipt or simulated execution trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodableLog {
    /// Emitting contract address.
    pub address: Address,
    /// Indexed topics (`topics[0]` is the event signature for non-anonymous events).
    pub topics: Vec<B256>,
    /// ABI-encoded non-indexed event data.
    pub data: Bytes,
    /// Log index within the block or simulated trace.
    pub log_index: u32,
    /// Whether the RPC flagged this log as removed by a reorg.
    pub removed: bool,
}

impl DecodableLog {
    /// Builds a [`DecodableLog`] from an [`alloy_primitives::Log`] and its log index.
    #[must_use]
    pub fn from_primitive(log: &Log, log_index: u32) -> Self {
        Self {
            address: log.address,
            topics: log.topics().to_vec(),
            data: Bytes::clone(&log.data.data),
            log_index,
            removed: false,
        }
    }
}

/// Swap output received above the sum of enforced minimums for one output token in a receipt
/// (design §5.3.5 "Swap surplus", revision 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapSurplus {
    /// Output token whose receipt transfers exceeded `Σ enforced_min`.
    pub token: AssetId,
    /// Excess amount (`Σ Transfer.value - Σ enforced_min`, strictly positive).
    pub amount: U256,
    /// Lowest `log_index` among the counted swap `Transfer` logs for `token`.
    pub log_index: u32,
}

/// Decoded outcome of running [`decode_logs`] over one receipt or simulated trace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedLogs {
    /// The bound NFT token id minted by `ReceiptRules::binds`, if declared.
    pub bound_id: Option<U256>,
    /// Proceeds booked by `ReceiptRules::yields`, in ascending log order.
    pub proceeds: Vec<Proceed>,
    /// Swap surplus per output token, in deterministic `AssetId` order.
    pub surplus: Vec<SwapSurplus>,
}

/// Failure while decoding receipt or simulated logs against [`ReceiptRules`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of receipt log decoding failures"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// A log was flagged `removed = true` (reorg inconsistency).
    #[error("log at index {log_index} is flagged removed")]
    RemovedLog {
        /// Index of the removed log.
        log_index: u32,
    },
    /// `IdBindingRule::to` does not match the expected holder.
    #[error("binding rule recipient {actual} does not match holder {expected}")]
    BindingRecipientMismatch {
        /// Expected holder address.
        expected: Address,
        /// Recipient declared on the binding rule.
        actual: Address,
    },
    /// `ReceiptRules::binds` did not match exactly one ERC-721 mint to `to`.
    #[error("expected exactly one ERC-721 mint from {emitter} to {to}, found {found}")]
    BindingMintCount {
        /// Emitting NFT collection.
        emitter: Address,
        /// Expected mint recipient.
        to: Address,
        /// Number of matching mint logs found.
        found: usize,
    },
    /// An anonymous event was supplied in a [`YieldRule`].
    #[error("anonymous event `{event}` is not supported in yield rules")]
    AnonymousEvent {
        /// Event name.
        event: String,
    },
    /// Decoding a candidate yield log against its ABI failed.
    #[error("failed to decode event `{event}` at log index {log_index}: {reason}")]
    EventDecodeFailed {
        /// Event name.
        event: String,
        /// Log index.
        log_index: u32,
        /// Failure detail.
        reason: String,
    },
    /// A yield log matched an allowed emitter and event signature, but failed every candidate
    /// rule's filter (for example another `tokenId` or a non-holder recipient).
    #[error("event `{event}` at log index {log_index} failed filter checks")]
    FilterMismatch {
        /// Event name.
        event: String,
        /// Log index.
        log_index: u32,
    },
    /// More than one yield rule matched the same log.
    #[error("log at index {log_index} matched multiple yield rules")]
    AmbiguousYieldLog {
        /// Log index.
        log_index: u32,
    },
    /// A yield rule referenced an event field that was not present on the decoded log.
    #[error("event `{event}` at log index {log_index} has no field `{field}`")]
    MissingEventField {
        /// Event name.
        event: String,
        /// Missing field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// A yield rule's asset field had an unexpected ABI type.
    #[error("event `{event}` field `{field}` at log index {log_index} has unsupported asset type")]
    InvalidAssetField {
        /// Event name.
        event: String,
        /// Field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// A yield rule's amount field did not decode to an unsigned integer.
    #[error("event `{event}` field `{field}` at log index {log_index} is not an unsigned integer")]
    InvalidAmountField {
        /// Event name.
        event: String,
        /// Field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// `(emitter, program_id)` was absent from `YieldRule::program_assets`.
    #[error(
        "unknown program asset for emitter {emitter} program {program_id} at log index {log_index}"
    )]
    UnknownProgramAsset {
        /// Emitting contract.
        emitter: Address,
        /// Program identifier from the event.
        program_id: U256,
        /// Log index.
        log_index: u32,
    },
    /// An `OutputRule` names a recipient other than the holder.
    #[error("output rule recipient {actual} does not match holder {expected}")]
    OutputRecipientMismatch {
        /// Expected holder address.
        expected: Address,
        /// Recipient declared on the output rule.
        actual: Address,
    },
    /// Summing swap minimums or swap transfer amounts overflowed checked arithmetic.
    #[error("swap output arithmetic overflow for token {token}")]
    AmountOverflow {
        /// Output token whose sum overflowed.
        token: AssetId,
    },
}

impl DecodeError {
    /// Diagnostic code associated with this decoding failure.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::RemovedLog { .. } => DiagCode::E6100,
            Self::AmountOverflow { .. } => DiagCode::E6112,
            Self::BindingRecipientMismatch { .. }
            | Self::BindingMintCount { .. }
            | Self::AnonymousEvent { .. }
            | Self::EventDecodeFailed { .. }
            | Self::FilterMismatch { .. }
            | Self::AmbiguousYieldLog { .. }
            | Self::MissingEventField { .. }
            | Self::InvalidAssetField { .. }
            | Self::InvalidAmountField { .. }
            | Self::UnknownProgramAsset { .. }
            | Self::OutputRecipientMismatch { .. } => DiagCode::E7105,
        }
    }
}

/// Decodes a receipt's or simulated trace's logs against `rules`.
///
/// - Rejects any log with `removed == true` (`E6100`).
/// - Evaluates `rules.binds` requiring exactly one ERC-721 `Transfer(0, holder, id)` from the
///   declared emitter (`E7105`).
/// - Evaluates `rules.yields`, ignoring emitters outside a rule's allowlist, failing with
///   `E7105` when a matching emitter/event log violates filters, applying `native_alias` and
///   `program_assets`, and marking every booked log index so swap surplus never double-counts it.
/// - Evaluates `rules.outputs` (revision 5.1): per output token, sums ERC-20
///   `Transfer(from, holder, value)` logs where `from` is in `swap_senders` and the log was not
///   booked by a `YieldRule`, emitting one [`SwapSurplus`] when `Σ value > Σ enforced_min`.
///
/// # Errors
/// Returns [`DecodeError`] on reorg-removed logs (`E6100`), arithmetic overflow (`E6112`), or any
/// binding, filter, decoding, or recipient failure (`E7105`).
pub fn decode_logs(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
    swap_senders: &BTreeSet<Address>,
) -> Result<DecodedLogs, DecodeError> {
    for log in logs {
        if log.removed {
            return Err(DecodeError::RemovedLog {
                log_index: log.log_index,
            });
        }
    }

    let bound_id = decode_binds(rules, logs, holder)?;
    let book_mode = if rules.outputs.is_empty() {
        BookingMode::Skip
    } else {
        BookingMode::Track
    };
    let (proceeds, booked_log_indices) =
        decode_yields(chain, rules, logs, swap_senders, book_mode)?;
    let surplus = decode_surplus(rules, logs, holder, swap_senders, &booked_log_indices)?;

    Ok(DecodedLogs {
        bound_id,
        proceeds,
        surplus,
    })
}

fn decode_binds(
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
) -> Result<Option<U256>, DecodeError> {
    let Some(bind) = rules.binds else {
        return Ok(None);
    };
    if bind.to != holder {
        return Err(DecodeError::BindingRecipientMismatch {
            expected: holder,
            actual: bind.to,
        });
    }
    let mut found_id: Option<U256> = None;
    let mut count: usize = 0;
    for log in logs {
        if log.address != bind.emitter {
            continue;
        }
        // ERC-721 Transfer(address indexed from, address indexed to, uint256 indexed tokenId)
        let [t0, t1, t2, t3] = log.topics.as_slice() else {
            continue;
        };
        if *t0 != TRANSFER_TOPIC {
            continue;
        }
        let Some(from) = decode_topic_address(*t1) else {
            continue;
        };
        let Some(to) = decode_topic_address(*t2) else {
            continue;
        };
        if from == Address::ZERO && to == bind.to {
            count = count.saturating_add(1);
            found_id = Some(U256::from_be_bytes(t3.0));
        }
    }
    if count != 1 {
        return Err(DecodeError::BindingMintCount {
            emitter: bind.emitter,
            to: bind.to,
            found: count,
        });
    }
    Ok(found_id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BookingMode {
    Skip,
    Track,
}

/// Fast deterministic non-cryptographic hasher for internal receipt-local tables (`Address`,
/// `(Address, B256)`, `u32`). Receipt logs are ephemeral per-call data, never shared across
/// untrusted requests, so SipHash-1-3 randomization is pure overhead.
#[derive(Default)]
struct FastKeyHasher {
    state: u64,
}

impl FastKeyHasher {
    const MUL: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    const fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(Self::MUL);
    }
}

impl Hasher for FastKeyHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.state;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &arr in chunks {
            self.mix(u64::from_le_bytes(arr));
        }
        if !rem.is_empty() {
            let mut tail = 0u64;
            for (idx, &b) in rem.iter().enumerate() {
                tail |= u64::from(b) << (idx.saturating_mul(8));
            }
            self.mix(tail);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(u64::try_from(i).unwrap_or(0));
    }
}

type FastBuildHasher = BuildHasherDefault<FastKeyHasher>;

#[inline]
fn mix_address_slot(addr: Address) -> usize {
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
    let h = (w0 ^ w1.rotate_left(17) ^ w2.rotate_left(37)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    usize::from((h >> 58).to_le_bytes()[0]) & 63
}

enum BookedLogIndices {
    Inline(SmallVec<[u32; 8]>),
    Large(HashSet<u32, FastBuildHasher>),
}

impl BookedLogIndices {
    fn new() -> Self {
        Self::Inline(SmallVec::new())
    }

    fn insert(&mut self, log_index: u32) {
        match self {
            Self::Inline(list) => {
                if list.contains(&log_index) {
                    return;
                }
                if list.len() < 8 {
                    list.push(log_index);
                } else {
                    let mut set = HashSet::with_capacity_and_hasher(16, FastBuildHasher::default());
                    for &idx in list.iter() {
                        set.insert(idx);
                    }
                    set.insert(log_index);
                    *self = Self::Large(set);
                }
            }
            Self::Large(set) => {
                set.insert(log_index);
            }
        }
    }

    fn contains(&self, log_index: u32) -> bool {
        match self {
            Self::Inline(list) => list.contains(&log_index),
            Self::Large(set) => set.contains(&log_index),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum FieldLoc {
    Indexed(usize),
    Data(usize),
}

#[derive(Clone, Copy, Debug, Default)]
struct NeededDataMask {
    low_bits: u64,
    overflow_all: bool,
}

impl NeededDataMask {
    fn mark(&mut self, idx: usize) {
        if let Ok(shift) = u32::try_from(idx)
            && shift < 64
        {
            self.low_bits |= 1_u64 << shift;
        } else {
            self.overflow_all = true;
        }
    }

    const fn union(self, other: Self) -> Self {
        Self {
            low_bits: self.low_bits | other.low_bits,
            overflow_all: self.overflow_all || other.overflow_all,
        }
    }

    fn is_needed(self, idx: usize) -> bool {
        if self.overflow_all {
            return true;
        }
        u32::try_from(idx).is_ok_and(|shift| shift < 64 && (self.low_bits & (1_u64 << shift)) != 0)
    }

    const fn is_superset_of(self, other: Self) -> bool {
        if other.overflow_all && !self.overflow_all {
            return false;
        }
        (self.low_bits & other.low_bits) == other.low_bits
    }
}

#[derive(Debug)]
struct CompiledEventSpec<'a> {
    expected_topics: usize,
    indexed_types: SmallVec<[SolType; 4]>,
    non_indexed_types: SmallVec<[SolType; 4]>,
    field_index: SmallVec<[(&'a str, FieldLoc); 6]>,
}

impl CompiledEventSpec<'_> {
    #[inline]
    fn field_loc(&self, field: &str) -> Option<FieldLoc> {
        self.field_index
            .iter()
            .find(|(name, _)| *name == field)
            .map(|&(_, loc)| loc)
    }
}

enum DecodedSlot {
    Value(AbiValue),
    Validated,
}

struct CompiledYieldRule<'a> {
    rule_idx: usize,
    topic: B256,
    event_spec: Option<Result<CompiledEventSpec<'a>, String>>,
    needed_data: NeededDataMask,
    is_erc20_transfer: bool,
    expected_from: Option<Address>,
}

enum DecodedEventView<'a, 'b> {
    Compiled {
        spec: &'b CompiledEventSpec<'a>,
        indexed_vals: &'b [AbiValue],
        data_vals: &'b [DecodedSlot],
    },
    Erc20Transfer {
        names: [&'a str; 3],
        indexed_vals: &'b [AbiValue; 2],
        value: &'b AbiValue,
    },
}

impl<'b> DecodedEventView<'_, 'b> {
    fn get(&self, field: &str) -> Option<&'b AbiValue> {
        match self {
            Self::Compiled {
                spec,
                indexed_vals,
                data_vals,
            } => match spec.field_loc(field)? {
                FieldLoc::Indexed(idx) => indexed_vals.get(idx),
                FieldLoc::Data(idx) => match data_vals.get(idx)? {
                    DecodedSlot::Value(val) => Some(val),
                    DecodedSlot::Validated => None,
                },
            },
            Self::Erc20Transfer {
                names,
                indexed_vals,
                value,
            } => {
                // Match `BTreeMap::insert` overwrite order: later duplicate param names win.
                if names[2] == field {
                    return Some(value);
                }
                if names[1] == field {
                    return indexed_vals.get(1);
                }
                if names[0] == field {
                    return indexed_vals.first();
                }
                None
            }
        }
    }
}

const ADDR_INLINE_CAP: usize = 32;
const ADDR_TABLE_SLOTS: usize = 64;
const ADDR_EMPTY_SLOT: u8 = u8::MAX;

/// Compact unique emitting-address set for receipt logs.
///
/// Uses a 64-slot open-addressed stack table for `<= 32` unique contracts (`O(1)` insert/lookup
/// with zero heap allocations) and spills once to a pre-sized `FastKeyHasher` `HashSet<Address>`
/// for larger receipts.
#[expect(
    clippy::large_enum_variant,
    reason = "single stack-local set inside compile_active_yield_rules, never stored in collections"
)]
enum LogAddressSet {
    Inline {
        addrs: SmallVec<[Address; ADDR_INLINE_CAP]>,
        slots: [u8; ADDR_TABLE_SLOTS],
    },
    Large(HashSet<Address, FastBuildHasher>),
}

impl LogAddressSet {
    fn new() -> Self {
        Self::Inline {
            addrs: SmallVec::new(),
            slots: [ADDR_EMPTY_SLOT; ADDR_TABLE_SLOTS],
        }
    }

    #[inline]
    fn inline_contains(addrs: &[Address], slots: &[u8; ADDR_TABLE_SLOTS], addr: Address) -> bool {
        let mut idx = mix_address_slot(addr);
        for _ in 0..ADDR_TABLE_SLOTS {
            let Some(&slot) = slots.get(idx) else {
                return false;
            };
            if slot == ADDR_EMPTY_SLOT {
                return false;
            }
            if addrs.get(usize::from(slot)) == Some(&addr) {
                return true;
            }
            idx = idx.wrapping_add(1) & (ADDR_TABLE_SLOTS - 1);
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn spill_to_large(
        addrs: &[Address],
        new_addr: Address,
        logs_len: usize,
    ) -> HashSet<Address, FastBuildHasher> {
        let cap = (logs_len / 3).clamp(64, 256);
        let mut set = HashSet::with_capacity_and_hasher(cap, FastBuildHasher::default());
        for &existing in addrs {
            set.insert(existing);
        }
        set.insert(new_addr);
        set
    }

    #[inline]
    fn insert(&mut self, addr: Address, logs_len: usize) {
        match self {
            Self::Inline { addrs, slots } => {
                let mut idx = mix_address_slot(addr);
                for _ in 0..ADDR_TABLE_SLOTS {
                    let Some(&slot) = slots.get(idx) else {
                        break;
                    };
                    if slot == ADDR_EMPTY_SLOT {
                        if addrs.len() < ADDR_INLINE_CAP
                            && let Ok(pos) = u8::try_from(addrs.len())
                        {
                            addrs.push(addr);
                            if let Some(entry) = slots.get_mut(idx) {
                                *entry = pos;
                            }
                            return;
                        }
                        let set = Self::spill_to_large(addrs.as_slice(), addr, logs_len);
                        *self = Self::Large(set);
                        return;
                    }
                    if addrs.get(usize::from(slot)) == Some(&addr) {
                        return;
                    }
                    idx = idx.wrapping_add(1) & (ADDR_TABLE_SLOTS - 1);
                }
                let set = Self::spill_to_large(addrs.as_slice(), addr, logs_len);
                *self = Self::Large(set);
            }
            Self::Large(set) => {
                set.insert(addr);
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Inline { addrs, .. } => addrs.len(),
            Self::Large(set) => set.len(),
        }
    }

    fn matches_any_emitter(&self, emitters: &BTreeMap<Address, Address>) -> bool {
        match self {
            Self::Inline { addrs, slots } => {
                if emitters.len() <= addrs.len() {
                    emitters
                        .keys()
                        .any(|&addr| Self::inline_contains(addrs.as_slice(), slots, addr))
                } else {
                    addrs.iter().any(|addr| emitters.contains_key(addr))
                }
            }
            Self::Large(set) => {
                if emitters.len() <= set.len() {
                    emitters.keys().any(|addr| set.contains(addr))
                } else {
                    set.iter().any(|addr| emitters.contains_key(addr))
                }
            }
        }
    }

    fn for_each_matching_emitter(
        &self,
        emitters: &BTreeMap<Address, Address>,
        mut f: impl FnMut(Address),
    ) {
        match self {
            Self::Inline { addrs, slots } => {
                if emitters.len() <= addrs.len() {
                    for &addr in emitters.keys() {
                        if Self::inline_contains(addrs.as_slice(), slots, addr) {
                            f(addr);
                        }
                    }
                } else {
                    for &addr in addrs {
                        if emitters.contains_key(&addr) {
                            f(addr);
                        }
                    }
                }
            }
            Self::Large(set) => {
                if emitters.len() <= set.len() {
                    for &addr in emitters.keys() {
                        if set.contains(&addr) {
                            f(addr);
                        }
                    }
                } else {
                    for &addr in set {
                        if emitters.contains_key(&addr) {
                            f(addr);
                        }
                    }
                }
            }
        }
    }
}

/// 16,384-bit (2 KiB stack-resident, zero-heap) 3-probe Bloom filter over Keccak-256 `topic0`
/// words.
///
/// Rejects inactive yield rules in `O(1)` without hashing or allocating a per-log `(Address, B256)`
/// table. False positives are strictly harmless because final rule dispatch matches exact
/// `(log.address, topic0)` against the actual logs.
struct TopicBloom {
    bits: [u64; 256],
}

impl TopicBloom {
    const fn new() -> Self {
        Self { bits: [0u64; 256] }
    }

    #[inline]
    fn probes(topic: B256) -> [usize; 3] {
        let [b0, b1, b2, b3, b4, b5, ..] = topic.0;
        [
            usize::from(u16::from_le_bytes([b0, b1]) & 0x3FFF),
            usize::from(u16::from_le_bytes([b2, b3]) & 0x3FFF),
            usize::from(u16::from_le_bytes([b4, b5]) & 0x3FFF),
        ]
    }

    #[inline]
    fn insert(&mut self, topic: B256) {
        for h in Self::probes(topic) {
            if let Some(word) = self.bits.get_mut(h >> 6) {
                *word |= 1u64 << (h & 63);
            }
        }
    }

    #[inline]
    fn might_contain(&self, topic: B256) -> bool {
        for h in Self::probes(topic) {
            let Some(&word) = self.bits.get(h >> 6) else {
                return true;
            };
            if (word & (1u64 << (h & 63))) == 0 {
                return false;
            }
        }
        true
    }
}

/// 512-bit (64-byte, single cache-line) 2-probe Bloom filter over active candidate rule topics,
/// rejecting unrelated noise logs in `O(1)` before binary search or hash-table probing.
struct SmallTopicBloom {
    bits: [u64; 8],
}

impl SmallTopicBloom {
    const fn new() -> Self {
        Self { bits: [0u64; 8] }
    }

    #[inline]
    fn probes(topic: B256) -> [usize; 2] {
        let [b0, b1, b2, b3, ..] = topic.0;
        [
            usize::from(u16::from_le_bytes([b0, b1]) & 0x01FF),
            usize::from(u16::from_le_bytes([b2, b3]) & 0x01FF),
        ]
    }

    #[inline]
    fn insert(&mut self, topic: B256) {
        for h in Self::probes(topic) {
            if let Some(word) = self.bits.get_mut(h >> 6) {
                *word |= 1u64 << (h & 63);
            }
        }
    }

    #[inline]
    fn might_contain(&self, topic: B256) -> bool {
        for h in Self::probes(topic) {
            let Some(&word) = self.bits.get(h >> 6) else {
                return true;
            };
            if (word & (1u64 << (h & 63))) == 0 {
                return false;
            }
        }
        true
    }
}

/// Compact single-pass log pre-filter built once from receipt logs.
///
/// - For `<= 16` logs with `topic0`: exact stack-resident `(Address, B256)` list (zero heap).
/// - For `> 16` logs with `topic0`: compact unique `LogAddressSet` + stack-resident 16,384-bit
///   `TopicBloom` (zero per-log `(Address, B256)` heap table!).
#[expect(
    clippy::large_enum_variant,
    reason = "single stack-local pre-filter inside compile_active_yield_rules, never stored in collections"
)]
enum LogFilter {
    Inline(SmallVec<[(Address, B256); 16]>),
    Large {
        addrs: LogAddressSet,
        topic_bloom: TopicBloom,
    },
}

impl LogFilter {
    fn from_logs(logs: &[DecodableLog]) -> Self {
        if logs.len() <= 16 {
            let mut pairs: SmallVec<[(Address, B256); 16]> = SmallVec::new();
            for log in logs {
                let Some(&topic0) = log.topics.first() else {
                    continue;
                };
                let pair = (log.address, topic0);
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
            }
            return Self::Inline(pairs);
        }

        let mut addrs = LogAddressSet::new();
        let mut topic_bloom = TopicBloom::new();
        let logs_len = logs.len();
        for log in logs {
            let Some(&topic0) = log.topics.first() else {
                continue;
            };
            addrs.insert(log.address, logs_len);
            topic_bloom.insert(topic0);
        }
        Self::Large { addrs, topic_bloom }
    }

    fn matches_any_emitter(&self, emitters: &BTreeMap<Address, Address>) -> bool {
        match self {
            Self::Inline(pairs) => {
                if emitters.len() <= pairs.len() {
                    emitters
                        .keys()
                        .any(|&addr| pairs.iter().any(|&(a, _)| a == addr))
                } else {
                    pairs.iter().any(|&(addr, _)| emitters.contains_key(&addr))
                }
            }
            Self::Large { addrs, .. } => addrs.matches_any_emitter(emitters),
        }
    }

    fn might_match_emitter_topic(
        &self,
        emitters: &BTreeMap<Address, Address>,
        topic: B256,
    ) -> bool {
        match self {
            Self::Inline(pairs) => {
                if emitters.len() <= pairs.len() {
                    emitters.keys().any(|&addr| pairs.contains(&(addr, topic)))
                } else {
                    pairs
                        .iter()
                        .any(|&(addr, t)| t == topic && emitters.contains_key(&addr))
                }
            }
            Self::Large { topic_bloom, .. } => topic_bloom.might_contain(topic),
        }
    }

    fn max_matching_emitters_estimate(&self, emitters: &BTreeMap<Address, Address>) -> usize {
        match self {
            Self::Inline(pairs) => emitters.len().min(pairs.len()),
            Self::Large { addrs, .. } => emitters.len().min(addrs.len()),
        }
    }

    fn for_each_matching_emitter_topic(
        &self,
        emitters: &BTreeMap<Address, Address>,
        topic: B256,
        mut f: impl FnMut(Address),
    ) {
        match self {
            Self::Inline(pairs) => {
                for &(addr, t) in pairs {
                    if t == topic && emitters.contains_key(&addr) {
                        f(addr);
                    }
                }
            }
            Self::Large { addrs, .. } => addrs.for_each_matching_emitter(emitters, f),
        }
    }
}

// A shared emitter and topic can cover many positions in one receipt. Only
// narrow a large group if an indexed unsigned filter proves at most one match.
const MIN_FILTER_GROUP: usize = 32;

struct IndexedUintFilter {
    topic_idx: usize,
    by_value: HashMap<B256, usize, FastBuildHasher>,
}

impl IndexedUintFilter {
    fn build(
        rules: &ReceiptRules,
        active: &[CompiledYieldRule<'_>],
        group: &[usize],
    ) -> Option<Self> {
        let rule_at = |idx: usize| rules.yields.get(active.get(idx)?.rule_idx);
        let first = rule_at(*group.first()?)?;
        // Stay on the ordinary path for nested ABI definitions. For flat
        // events compare the full ABI, including names and indexed flags.
        if first.event.inputs.iter().any(|p| !p.components.is_empty()) {
            return None;
        }
        let spec = compile_event_spec(&first.event).ok()?;
        let (filter_idx, topic_idx) =
            first
                .filter
                .iter()
                .enumerate()
                .find_map(|(i, (name, value))| {
                    let FieldLoc::Indexed(idx) = spec.field_loc(name)? else {
                        return None;
                    };
                    (matches!(value, AbiValue::Uint(..))
                        && matches!(spec.indexed_types.get(idx)?.kind, SolTypeKind::Uint(_)))
                    .then_some((i, idx.saturating_add(1)))
                })?;

        let mut by_value =
            HashMap::with_capacity_and_hasher(group.len(), FastBuildHasher::default());
        for &active_idx in group {
            let rule = rule_at(active_idx)?;
            // The decoder must still validate all the same indexed and
            // payload fields. Identical field names preserve the union mask.
            if rule.event != first.event
                || rule.asset_field != first.asset_field
                || rule.amount_field != first.amount_field
                || !rule
                    .filter
                    .iter()
                    .map(|(k, _)| k)
                    .eq(first.filter.iter().map(|(k, _)| k))
            {
                return None;
            }
            let (_, AbiValue::Uint(value, _)) = rule.filter.get(filter_idx)? else {
                return None;
            };
            // Numeric comparison ignores the ABI width. Never break ties
            // here: duplicates require the usual ambiguity check.
            if by_value
                .insert(B256::from(value.to_be_bytes::<32>()), active_idx)
                .is_some()
            {
                return None;
            }
        }
        Some(Self {
            topic_idx,
            by_value,
        })
    }

    fn candidate(&self, log: &DecodableLog) -> Option<&usize> {
        self.by_value.get(log.topics.get(self.topic_idx)?)
    }
}

enum ActiveYieldLookup {
    Inline,
    SortedByTopic {
        bloom: SmallTopicBloom,
        entries: Vec<(B256, usize)>,
    },
    Indexed {
        bloom: SmallTopicBloom,
        by_emitter_topic: HashMap<(Address, B256), SmallVec<[usize; 2]>, FastBuildHasher>,
    },
}

struct CompiledYieldSet<'a> {
    active: SmallVec<[CompiledYieldRule<'a>; 4]>,
    lookup: ActiveYieldLookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YieldEventKind {
    Erc20Transfer,
    General,
}

fn rule_needed_data_mask(
    rule: &YieldRule,
    spec: &CompiledEventSpec<'_>,
    kind: YieldEventKind,
) -> NeededDataMask {
    let mut mask = NeededDataMask::default();
    let mut mark_field = |name: &str| {
        if let Some(FieldLoc::Data(idx)) = spec.field_loc(name) {
            mask.mark(idx);
        }
    };
    for (field, _) in &rule.filter {
        mark_field(field.as_str());
    }
    if let Some(asset_field) = rule.asset_field.as_deref() {
        mark_field(asset_field);
    }
    mark_field(rule.amount_field.as_str());
    if matches!(kind, YieldEventKind::Erc20Transfer) {
        mark_field("from");
        mark_field("to");
    }
    mask
}

/// Zero-allocation stack signature buffer that spills cleanly to a streaming [`Keccak256`]
/// if an ABI signature exceeds 256 bytes, avoiding both heap `String` allocation and repeated
/// per-slice `Keccak256::update` calls for normal Solidity event signatures.
enum SigSink {
    Stack { buf: [u8; 256], len: usize },
    Stream(Keccak256),
}

impl SigSink {
    const fn new() -> Self {
        Self::Stack {
            buf: [0u8; 256],
            len: 0,
        }
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        match self {
            Self::Stack { buf, len } => {
                let next_len = len.saturating_add(bytes.len());
                if next_len <= buf.len()
                    && let Some(dst) = buf.get_mut(*len..next_len)
                {
                    dst.copy_from_slice(bytes);
                    *len = next_len;
                    return;
                }
                let mut hasher = Keccak256::new();
                if let Some(prefix) = buf.get(..*len) {
                    hasher.update(prefix);
                }
                hasher.update(bytes);
                *self = Self::Stream(hasher);
            }
            Self::Stream(hasher) => hasher.update(bytes),
        }
    }

    #[inline]
    fn finalize(self) -> B256 {
        match self {
            Self::Stack { buf, len } => keccak256(buf.get(..len).unwrap_or(&[])),
            Self::Stream(hasher) => hasher.finalize(),
        }
    }
}

fn feed_selector_type_raw(sink: &mut SigSink, ty: &str, components: &[Param], depth: u8) -> bool {
    if depth >= MAX_ABI_DEPTH {
        return false;
    }
    if components.is_empty() {
        sink.push_bytes(ty.as_bytes());
        return true;
    }
    sink.push_bytes(b"(");
    let next_depth = depth.saturating_add(1);
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 {
            sink.push_bytes(b",");
        }
        if !feed_selector_type_raw(sink, comp.ty.as_str(), &comp.components, next_depth) {
            return false;
        }
    }
    sink.push_bytes(b")");
    if let Some(suffix) = ty.strip_prefix("tuple") {
        sink.push_bytes(suffix.as_bytes());
    }
    true
}

fn event_selector_zero_alloc(event: &Event) -> B256 {
    let mut sink = SigSink::new();
    sink.push_bytes(event.name.as_bytes());
    sink.push_bytes(b"(");
    for (idx, input) in event.inputs.iter().enumerate() {
        if idx > 0 {
            sink.push_bytes(b",");
        }
        if !feed_selector_type_raw(&mut sink, input.ty.as_str(), &input.components, 0) {
            return event.selector();
        }
    }
    sink.push_bytes(b")");
    sink.finalize()
}

fn rule_event_topic(event: &Event) -> (B256, bool) {
    if is_erc20_transfer_event(event) && event.name == "Transfer" {
        return (TRANSFER_TOPIC, true);
    }
    let topic = event_selector_zero_alloc(event);
    let is_transfer = topic == TRANSFER_TOPIC && is_erc20_transfer_event(event);
    (topic, is_transfer)
}

fn build_active_yield_lookup(
    rules: &ReceiptRules,
    log_filter: &LogFilter,
    active: &[CompiledYieldRule<'_>],
) -> ActiveYieldLookup {
    if active.len() <= 4 {
        return ActiveYieldLookup::Inline;
    }

    let mut bloom = SmallTopicBloom::new();
    let mut entries: Vec<(B256, usize)> = Vec::with_capacity(active.len());
    for (active_idx, compiled) in active.iter().enumerate() {
        bloom.insert(compiled.topic);
        entries.push((compiled.topic, active_idx));
    }
    entries.sort_unstable_by_key(|&(topic, active_idx)| (topic, active_idx));

    // Check if any topic is shared by > 4 candidate rules AND expanding `(emitter, topic)`
    // stays bounded; otherwise sorted binary-search by `topic` is O(log C) with a single Vec.
    let mut max_topic_group: usize = 0;
    let mut cur_group: usize = 0;
    let mut prev_topic: Option<B256> = None;
    for &(topic, _) in &entries {
        if prev_topic == Some(topic) {
            cur_group = cur_group.saturating_add(1);
        } else {
            prev_topic = Some(topic);
            cur_group = 1;
        }
        if cur_group > max_topic_group {
            max_topic_group = cur_group;
        }
    }

    let projected_pairs: usize = if max_topic_group > 4 {
        active
            .iter()
            .filter_map(|c| rules.yields.get(c.rule_idx))
            .fold(0usize, |acc, r| {
                acc.saturating_add(log_filter.max_matching_emitters_estimate(&r.emitters))
            })
    } else {
        usize::MAX
    };

    let pair_cap = active.len().saturating_mul(16).max(512);
    if max_topic_group <= 4 || projected_pairs > pair_cap {
        return ActiveYieldLookup::SortedByTopic { bloom, entries };
    }

    let mut by_emitter_topic: HashMap<(Address, B256), SmallVec<[usize; 2]>, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(
            projected_pairs.min(active.len().saturating_mul(2)),
            FastBuildHasher::default(),
        );
    for (active_idx, compiled) in active.iter().enumerate() {
        if let Some(rule) = rules.yields.get(compiled.rule_idx) {
            log_filter.for_each_matching_emitter_topic(&rule.emitters, compiled.topic, |emitter| {
                by_emitter_topic
                    .entry((emitter, compiled.topic))
                    .or_default()
                    .push(active_idx);
            });
        }
    }
    ActiveYieldLookup::Indexed {
        bloom,
        by_emitter_topic,
    }
}

fn compile_active_yield_rules<'a>(
    rules: &'a ReceiptRules,
    logs: &[DecodableLog],
) -> Result<CompiledYieldSet<'a>, DecodeError> {
    for rule in &rules.yields {
        if rule.event.anonymous {
            return Err(DecodeError::AnonymousEvent {
                event: String::from(rule.event.name.as_str()),
            });
        }
    }
    if logs.is_empty() {
        return Ok(CompiledYieldSet {
            active: SmallVec::new(),
            lookup: ActiveYieldLookup::Inline,
        });
    }

    let log_filter = LogFilter::from_logs(logs);
    let mut active: SmallVec<[CompiledYieldRule<'a>; 4]> = SmallVec::new();

    for (rule_idx, rule) in rules.yields.iter().enumerate() {
        if !log_filter.matches_any_emitter(&rule.emitters) {
            continue;
        }
        let (topic, is_erc20_transfer) = rule_event_topic(&rule.event);
        if !log_filter.might_match_emitter_topic(&rule.emitters, topic) {
            continue;
        }
        let expected_from =
            rule.filter
                .iter()
                .find(|(k, _)| k == "from")
                .and_then(|(_, v)| match v {
                    AbiValue::Address(addr) => Some(*addr),
                    _ => None,
                });
        active.push(CompiledYieldRule {
            rule_idx,
            topic,
            event_spec: None,
            needed_data: NeededDataMask::default(),
            is_erc20_transfer,
            expected_from,
        });
    }

    let lookup = build_active_yield_lookup(rules, &log_filter, &active);
    Ok(CompiledYieldSet { active, lookup })
}

fn ensure_compiled_spec<'a>(compiled: &mut CompiledYieldRule<'a>, rule: &'a YieldRule) {
    if compiled.event_spec.is_none() {
        let spec_res = compile_event_spec(&rule.event);
        if let Ok(ref spec) = spec_res {
            let kind = if compiled.is_erc20_transfer {
                YieldEventKind::Erc20Transfer
            } else {
                YieldEventKind::General
            };
            compiled.needed_data = rule_needed_data_mask(rule, spec, kind);
        }
        compiled.event_spec = Some(spec_res);
    }
}

// When many positions pay the same token from distinct contracts, a transfer
// can satisfy at most one active rule for that token. Restrict this to the
// canonical ERC-20 event to preserve decoding, field names and swap exclusions.
fn transfer_senders(
    rules: &ReceiptRules,
    active: &[CompiledYieldRule<'_>],
    group: &[usize],
) -> Option<HashMap<Address, usize, FastBuildHasher>> {
    let mut senders = HashMap::with_capacity_and_hasher(group.len(), FastBuildHasher::default());
    for &idx in group {
        let compiled = active.get(idx)?;
        let event = &rules.yields.get(compiled.rule_idx)?.event;
        let [from, to, amount] = event.inputs.as_slice() else {
            return None;
        };
        if !compiled.is_erc20_transfer
            || event.name != "Transfer"
            || from.name != "from"
            || to.name != "to"
            || amount.name != "value"
            || event.inputs.iter().any(|p| !p.components.is_empty())
            || senders.insert(compiled.expected_from?, idx).is_some()
        {
            return None;
        }
    }
    Some(senders)
}

#[derive(Default)]
struct TransferGroups {
    by_token: HashMap<Address, Option<HashMap<Address, usize, FastBuildHasher>>, FastBuildHasher>,
}

impl TransferGroups {
    fn narrow<'a>(
        &'a mut self,
        rules: &ReceiptRules,
        compiled: &CompiledYieldSet<'_>,
        group: &'a [usize],
        log: &DecodableLog,
        log_count: usize,
    ) -> &'a [usize] {
        // Keep the same bound on expanded emitter pairs as the existing
        // lookup. Skip short receipts, small groups and malformed logs.
        if group.len() >= 32
            && log_count >= 4
            && matches!(compiled.lookup, ActiveYieldLookup::Indexed { .. })
            && let [TRANSFER_TOPIC, from, to] = log.topics.as_slice()
            && let Some(sender) = decode_topic_address(*from)
            && decode_topic_address(*to).is_some()
            && log.data.len() >= 32
            && let Some(index) = self
                .by_token
                .entry(log.address)
                .or_insert_with(|| transfer_senders(rules, &compiled.active, group))
                .as_ref()
        {
            // A miss means every rule rejects this source. All of them
            // classify it identically as unrelated swap or filter mismatch.
            index
                .get(&sender)
                .or_else(|| group.first())
                .map_or(group, std::slice::from_ref)
        } else {
            group
        }
    }
}

fn compile_yield_rule_entry(rule_idx: usize, rule: &YieldRule) -> CompiledYieldRule<'_> {
    let (topic, is_erc20_transfer) = rule_event_topic(&rule.event);
    let expected_from = rule
        .filter
        .iter()
        .find(|(k, _)| k == "from")
        .and_then(|(_, v)| match v {
            AbiValue::Address(addr) => Some(*addr),
            _ => None,
        });
    CompiledYieldRule {
        rule_idx,
        topic,
        event_spec: None,
        needed_data: NeededDataMask::default(),
        is_erc20_transfer,
        expected_from,
    }
}

#[inline]
const fn addr_fast_bit(addr: Address) -> u64 {
    let [b0, .., b19] = addr.0.0;
    1u64 << ((b0 ^ b19) & 63)
}

/// Zero-alloc single-pass yield decoder for small rule sets (`<= 8` rules and `<= 8` total
/// emitters). Checks `log.address` against the flat stack emitter list before dereferencing
/// `log.topics`, lazily compiling `rule_event_topic` only for rules whose emitter actually
/// appears in `logs` (bypassing `LogFilter`, `TopicBloom`, and `HashSet` construction).
fn decode_yields_small(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    swap_senders: &BTreeSet<Address>,
    book_mode: BookingMode,
) -> Result<(Vec<Proceed>, BookedLogIndices), DecodeError> {
    for rule in &rules.yields {
        if rule.event.anonymous {
            return Err(DecodeError::AnonymousEvent {
                event: String::from(rule.event.name.as_str()),
            });
        }
    }
    if logs.is_empty() {
        return Ok((Vec::new(), BookedLogIndices::new()));
    }

    let mut emitter_rules: SmallVec<[(Address, usize); 8]> = SmallVec::new();
    let mut emitter_mask = 0u64;
    for (rule_idx, rule) in rules.yields.iter().enumerate() {
        for &emitter in rule.emitters.keys() {
            emitter_mask |= addr_fast_bit(emitter);
            emitter_rules.push((emitter, rule_idx));
        }
    }
    if emitter_rules.is_empty() {
        return Ok((Vec::new(), BookedLogIndices::new()));
    }

    let mut compiled: SmallVec<[CompiledYieldRule<'_>; 8]> = SmallVec::new();
    let mut rule_to_active = [u8::MAX; 8];
    let mut proceeds = Vec::new();
    let mut booked_log_indices = BookedLogIndices::new();
    let mut inline_candidates: SmallVec<[usize; 4]> = SmallVec::new();

    for log in logs {
        let log_addr = log.address;
        if (emitter_mask & addr_fast_bit(log_addr)) == 0 {
            continue;
        }
        if !emitter_rules
            .iter()
            .any(|&(emitter, _)| emitter == log_addr)
        {
            continue;
        }
        let Some(topic0) = log.topics.first().copied() else {
            continue;
        };
        inline_candidates.clear();
        for &(emitter, rule_idx) in &emitter_rules {
            if emitter != log_addr {
                continue;
            }
            let Some(slot) = rule_to_active.get_mut(rule_idx) else {
                continue;
            };
            let active_idx = if *slot == u8::MAX {
                let Some(rule) = rules.yields.get(rule_idx) else {
                    continue;
                };
                let idx = compiled.len();
                if let Ok(idx_u8) = u8::try_from(idx) {
                    *slot = idx_u8;
                }
                compiled.push(compile_yield_rule_entry(rule_idx, rule));
                idx
            } else {
                usize::from(*slot)
            };
            if compiled.get(active_idx).is_some_and(|c| c.topic == topic0) {
                inline_candidates.push(active_idx);
            }
        }
        if inline_candidates.is_empty() {
            continue;
        }
        if let Some(proceed) = match_log_against_yield_candidates(
            chain,
            rules,
            &mut compiled,
            inline_candidates.as_slice(),
            log,
            swap_senders,
        )? {
            if matches!(book_mode, BookingMode::Track) {
                booked_log_indices.insert(log.log_index);
            }
            proceeds.push(proceed);
        }
    }

    Ok((proceeds, booked_log_indices))
}

fn decode_yields(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    swap_senders: &BTreeSet<Address>,
    book_mode: BookingMode,
) -> Result<(Vec<Proceed>, BookedLogIndices), DecodeError> {
    if rules.yields.is_empty() {
        return Ok((Vec::new(), BookedLogIndices::new()));
    }
    if rules.yields.len() <= 8 {
        let total_emitters = rules
            .yields
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.emitters.len()));
        if total_emitters <= 8 {
            return decode_yields_small(chain, rules, logs, swap_senders, book_mode);
        }
    }

    decode_yields_general(chain, rules, logs, swap_senders, book_mode)
}

fn decode_yields_general(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    swap_senders: &BTreeSet<Address>,
    book_mode: BookingMode,
) -> Result<(Vec<Proceed>, BookedLogIndices), DecodeError> {
    let mut yield_set = compile_active_yield_rules(rules, logs)?;
    if yield_set.active.is_empty() {
        return Ok((Vec::new(), BookedLogIndices::new()));
    }

    let mut transfer_groups = TransferGroups::default();
    let mut proceeds = Vec::new();
    let mut booked_log_indices = BookedLogIndices::new();
    let mut inline_candidates: SmallVec<[usize; 4]> = SmallVec::new();
    let mut filters: HashMap<(Address, B256), Option<IndexedUintFilter>, FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher::default());

    for log in logs {
        let Some(topic0) = log.topics.first().copied() else {
            continue;
        };
        let candidates: &[usize] = match &yield_set.lookup {
            ActiveYieldLookup::Inline => {
                inline_candidates.clear();
                for (active_idx, compiled) in yield_set.active.iter().enumerate() {
                    if compiled.topic == topic0
                        && rules
                            .yields
                            .get(compiled.rule_idx)
                            .is_some_and(|r| r.emitters.contains_key(&log.address))
                    {
                        inline_candidates.push(active_idx);
                    }
                }
                inline_candidates.as_slice()
            }
            ActiveYieldLookup::SortedByTopic { bloom, entries } => {
                if !bloom.might_contain(topic0) {
                    continue;
                }
                inline_candidates.clear();
                let start = entries.partition_point(|&(t, _)| t < topic0);
                for &(t, active_idx) in entries.get(start..).unwrap_or(&[]) {
                    if t != topic0 {
                        break;
                    }
                    if let Some(compiled) = yield_set.active.get(active_idx)
                        && rules
                            .yields
                            .get(compiled.rule_idx)
                            .is_some_and(|r| r.emitters.contains_key(&log.address))
                    {
                        inline_candidates.push(active_idx);
                    }
                }
                inline_candidates.as_slice()
            }
            ActiveYieldLookup::Indexed {
                bloom,
                by_emitter_topic,
            } => {
                if !bloom.might_contain(topic0) {
                    continue;
                }
                let Some(found) = by_emitter_topic.get(&(log.address, topic0)) else {
                    continue;
                };
                // Wait for a successful match before building any index.
                // Cache ineligible groups too. A miss still uses the ordinary
                // decoder to preserve validation and first-error precedence.
                if found.len() >= MIN_FILTER_GROUP && !proceeds.is_empty() {
                    filters
                        .entry((log.address, topic0))
                        .or_insert_with(|| {
                            IndexedUintFilter::build(rules, &yield_set.active, found)
                        })
                        .as_ref()
                        .and_then(|filter| filter.candidate(log))
                        .map_or(found.as_slice(), std::slice::from_ref)
                } else {
                    found.as_slice()
                }
            }
        };
        if candidates.is_empty() {
            continue;
        }
        let candidates = transfer_groups.narrow(rules, &yield_set, candidates, log, logs.len());
        if let Some(proceed) = match_log_against_yield_candidates(
            chain,
            rules,
            &mut yield_set.active,
            candidates,
            log,
            swap_senders,
        )? {
            if matches!(book_mode, BookingMode::Track) {
                booked_log_indices.insert(log.log_index);
            }
            proceeds.push(proceed);
        }
    }

    Ok((proceeds, booked_log_indices))
}

fn match_single_erc20_transfer_candidate(
    chain: Chain,
    rule: &YieldRule,
    expected_from: Option<Address>,
    log: &DecodableLog,
    swap_senders: &BTreeSet<Address>,
) -> Result<Option<Proceed>, DecodeError> {
    let fail = |reason: &str| DecodeError::EventDecodeFailed {
        event: String::from(rule.event.name.as_str()),
        log_index: log.log_index,
        reason: String::from(reason),
    };
    let [_, t1, t2] = log.topics.as_slice() else {
        return Err(fail("topic count does not match event ABI"));
    };
    let from =
        decode_topic_address(*t1).ok_or_else(|| fail("dirty upper bytes in ABI address word"))?;
    let to =
        decode_topic_address(*t2).ok_or_else(|| fail("dirty upper bytes in ABI address word"))?;
    let word = read_word(log.data.as_ref(), 0).map_err(|r| fail(&r))?;
    let amount_val = AbiValue::Uint(U256::from_be_bytes(word), 256);
    let indexed_vals = [AbiValue::Address(from), AbiValue::Address(to)];

    let (Some(p0), Some(p1), Some(p2)) = (
        rule.event.inputs.first(),
        rule.event.inputs.get(1),
        rule.event.inputs.get(2),
    ) else {
        return Err(fail("invalid ERC-20 Transfer ABI"));
    };
    let decoded = DecodedEventView::Erc20Transfer {
        names: [p0.name.as_str(), p1.name.as_str(), p2.name.as_str()],
        indexed_vals: &indexed_vals,
        value: &amount_val,
    };

    if is_unrelated_swap_transfer(expected_from, &decoded, swap_senders) {
        return Ok(None);
    }
    if !filter_matches(rule, &decoded) {
        return Err(DecodeError::FilterMismatch {
            event: String::from(rule.event.name.as_str()),
            log_index: log.log_index,
        });
    }
    build_matched_proceed(chain, rule, log, &decoded)
}

type CachedTopics = SmallVec<[(usize, SmallVec<[AbiValue; 4]>); 1]>;
type CachedPayloads = SmallVec<[(usize, NeededDataMask, SmallVec<[DecodedSlot; 4]>); 1]>;

fn find_or_decode_indexed_topics(
    compiled_rules: &[CompiledYieldRule<'_>],
    spec: &CompiledEventSpec<'_>,
    active_idx: usize,
    event_name: &str,
    log: &DecodableLog,
    cache: &mut CachedTopics,
) -> Result<usize, DecodeError> {
    for (cache_idx, (provider_idx, _)) in cache.iter().enumerate() {
        if let Some(provider) = compiled_rules.get(*provider_idx)
            && let Some(Ok(provider_spec)) = &provider.event_spec
            && provider_spec.indexed_types == spec.indexed_types
        {
            return Ok(cache_idx);
        }
    }
    let decoded = decode_log_indexed_topics(log, event_name, spec)?;
    let cache_idx = cache.len();
    cache.push((active_idx, decoded));
    Ok(cache_idx)
}

fn find_or_decode_non_indexed_payload(
    compiled_rules: &[CompiledYieldRule<'_>],
    spec: &CompiledEventSpec<'_>,
    active_idx: usize,
    needed_mask: NeededDataMask,
    event_name: &str,
    log: &DecodableLog,
    cache: &mut CachedPayloads,
) -> Result<usize, DecodeError> {
    for (cache_idx, (provider_idx, cached_mask, _)) in cache.iter().enumerate() {
        if let Some(provider) = compiled_rules.get(*provider_idx)
            && let Some(Ok(provider_spec)) = &provider.event_spec
            && provider_spec.non_indexed_types == spec.non_indexed_types
            && cached_mask.is_superset_of(needed_mask)
        {
            return Ok(cache_idx);
        }
    }
    let decoded = decode_log_non_indexed_data(log, event_name, spec, needed_mask)?;
    let cache_idx = cache.len();
    cache.push((active_idx, needed_mask, decoded));
    Ok(cache_idx)
}

#[derive(Default)]
struct LogDecodeCache {
    topics: CachedTopics,
    payloads: CachedPayloads,
}

impl LogDecodeCache {
    fn decode_for_rule(
        &mut self,
        compiled_rules: &[CompiledYieldRule<'_>],
        spec: &CompiledEventSpec<'_>,
        active_idx: usize,
        needed_mask: NeededDataMask,
        event_name: &str,
        log: &DecodableLog,
    ) -> Result<(usize, usize), DecodeError> {
        let topics_idx = find_or_decode_indexed_topics(
            compiled_rules,
            spec,
            active_idx,
            event_name,
            log,
            &mut self.topics,
        )?;
        let payload_idx = find_or_decode_non_indexed_payload(
            compiled_rules,
            spec,
            active_idx,
            needed_mask,
            event_name,
            log,
            &mut self.payloads,
        )?;
        Ok((topics_idx, payload_idx))
    }

    fn view<'a, 'b>(
        &'b self,
        spec: &'b CompiledEventSpec<'a>,
        topics_idx: usize,
        payload_idx: usize,
    ) -> Option<DecodedEventView<'a, 'b>> {
        let (_, indexed_vals) = self.topics.get(topics_idx)?;
        let (_, _, data_vals) = self.payloads.get(payload_idx)?;
        Some(DecodedEventView::Compiled {
            spec,
            indexed_vals: indexed_vals.as_slice(),
            data_vals: data_vals.as_slice(),
        })
    }
}

fn match_log_against_yield_candidates<'a>(
    chain: Chain,
    rules: &'a ReceiptRules,
    compiled_rules: &mut [CompiledYieldRule<'a>],
    candidate_indices: &[usize],
    log: &DecodableLog,
    swap_senders: &BTreeSet<Address>,
) -> Result<Option<Proceed>, DecodeError> {
    if let [only_idx] = candidate_indices
        && let Some(compiled) = compiled_rules.get(*only_idx)
        && compiled.is_erc20_transfer
        && let Some(rule) = rules.yields.get(compiled.rule_idx)
    {
        return match_single_erc20_transfer_candidate(
            chain,
            rule,
            compiled.expected_from,
            log,
            swap_senders,
        );
    }

    for &active_idx in candidate_indices {
        if let Some(compiled) = compiled_rules.get_mut(active_idx)
            && let Some(rule) = rules.yields.get(compiled.rule_idx)
        {
            ensure_compiled_spec(compiled, rule);
        }
    }

    let mut union_needed = NeededDataMask::default();
    for &active_idx in candidate_indices {
        if let Some(compiled) = compiled_rules.get(active_idx) {
            union_needed = union_needed.union(compiled.needed_data);
        }
    }

    let mut cache = LogDecodeCache::default();
    let mut matched: Option<(usize, usize, usize)> = None;
    let mut all_skipped_as_swap_transfer = true;

    for &active_idx in candidate_indices {
        let Some(compiled) = compiled_rules.get(active_idx) else {
            continue;
        };
        let Some(rule) = rules.yields.get(compiled.rule_idx) else {
            continue;
        };
        let spec = match compiled.event_spec.as_ref() {
            Some(Ok(spec)) => spec,
            Some(Err(reason)) => {
                return Err(DecodeError::EventDecodeFailed {
                    event: String::from(rule.event.name.as_str()),
                    log_index: log.log_index,
                    reason: String::from(reason.as_str()),
                });
            }
            None => continue,
        };

        let (topics_idx, payload_idx) = cache.decode_for_rule(
            compiled_rules,
            spec,
            active_idx,
            union_needed,
            rule.event.name.as_str(),
            log,
        )?;
        let Some(decoded) = cache.view(spec, topics_idx, payload_idx) else {
            continue;
        };

        if compiled.is_erc20_transfer
            && is_unrelated_swap_transfer(compiled.expected_from, &decoded, swap_senders)
        {
            continue;
        }
        all_skipped_as_swap_transfer = false;

        if filter_matches(rule, &decoded) {
            if matched.is_some() {
                return Err(DecodeError::AmbiguousYieldLog {
                    log_index: log.log_index,
                });
            }
            matched = Some((active_idx, topics_idx, payload_idx));
        }
    }

    if all_skipped_as_swap_transfer {
        return Ok(None);
    }

    let Some((active_idx, topics_idx, payload_idx)) = matched else {
        let event_name = candidate_indices
            .first()
            .and_then(|i| compiled_rules.get(*i))
            .and_then(|c| rules.yields.get(c.rule_idx))
            .map_or_else(String::new, |r| String::from(r.event.name.as_str()));
        return Err(DecodeError::FilterMismatch {
            event: event_name,
            log_index: log.log_index,
        });
    };

    let Some(compiled) = compiled_rules.get(active_idx) else {
        return Ok(None);
    };
    let Some(rule) = rules.yields.get(compiled.rule_idx) else {
        return Ok(None);
    };
    let Some(Ok(spec)) = &compiled.event_spec else {
        return Ok(None);
    };
    let Some(decoded) = cache.view(spec, topics_idx, payload_idx) else {
        return Ok(None);
    };
    build_matched_proceed(chain, rule, log, &decoded)
}

fn build_matched_proceed(
    chain: Chain,
    rule: &YieldRule,
    log: &DecodableLog,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<Option<Proceed>, DecodeError> {
    let Some(&origin) = rule.emitters.get(&log.address) else {
        return Ok(None);
    };
    let asset = resolve_yield_asset(chain, rule, log.address, log.log_index, decoded)?;
    let amount = resolve_yield_amount(rule, log.log_index, decoded)?;
    Ok(Some(Proceed {
        source: copy_resource_address(&rule.source, log.log_index)?,
        origin,
        asset,
        amount,
        log_index: log.log_index,
    }))
}

fn is_erc20_transfer_event(event: &Event) -> bool {
    if event.inputs.len() != 3 {
        return false;
    }
    let Some(p0) = event.inputs.first() else {
        return false;
    };
    let Some(p1) = event.inputs.get(1) else {
        return false;
    };
    let Some(p2) = event.inputs.get(2) else {
        return false;
    };
    p0.indexed
        && p1.indexed
        && !p2.indexed
        && p0.ty == "address"
        && p1.ty == "address"
        && p2.ty == "uint256"
}

fn is_unrelated_swap_transfer(
    expected_from: Option<Address>,
    decoded: &DecodedEventView<'_, '_>,
    swap_senders: &BTreeSet<Address>,
) -> bool {
    if swap_senders.is_empty() {
        return false;
    }
    let Some(AbiValue::Address(log_from)) = decoded.get("from") else {
        return false;
    };
    let Some(AbiValue::Address(log_to)) = decoded.get("to") else {
        return false;
    };
    if expected_from == Some(*log_from) {
        return false;
    }
    swap_senders.contains(log_from) || swap_senders.contains(log_to)
}

fn filter_matches(rule: &YieldRule, decoded: &DecodedEventView<'_, '_>) -> bool {
    rule.filter.iter().all(|(field, expected)| {
        decoded
            .get(field.as_str())
            .is_some_and(|actual| abi_values_equal(actual, expected))
    })
}

fn abi_values_equal(a: &AbiValue, b: &AbiValue) -> bool {
    match (a, b) {
        (AbiValue::Uint(x, _), AbiValue::Uint(y, _)) => x == y,
        (AbiValue::Int(x, _), AbiValue::Int(y, _)) => x == y,
        _ => a == b,
    }
}

fn resolve_yield_asset(
    chain: Chain,
    rule: &YieldRule,
    emitter: Address,
    log_index: u32,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<AssetId, DecodeError> {
    let Some(field) = rule.asset_field.as_deref() else {
        return Ok(if rule.native_alias == Some(emitter) {
            AssetId::native(chain)
        } else {
            AssetId::erc20(chain, emitter)
        });
    };
    let Some(val) = decoded.get(field) else {
        return Err(DecodeError::MissingEventField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(field),
            log_index,
        });
    };
    match val {
        AbiValue::Address(token) => Ok(if rule.native_alias == Some(*token) {
            AssetId::native(chain)
        } else {
            AssetId::erc20(chain, *token)
        }),
        AbiValue::Uint(program_id, _) => rule
            .program_assets
            .get(&(emitter, *program_id))
            .copied()
            .ok_or(DecodeError::UnknownProgramAsset {
                emitter,
                program_id: *program_id,
                log_index,
            }),
        _ => Err(DecodeError::InvalidAssetField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(field),
            log_index,
        }),
    }
}

fn resolve_yield_amount(
    rule: &YieldRule,
    log_index: u32,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<U256, DecodeError> {
    let Some(val) = decoded.get(rule.amount_field.as_str()) else {
        return Err(DecodeError::MissingEventField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(rule.amount_field.as_str()),
            log_index,
        });
    };
    match val {
        AbiValue::Uint(amount, _) => Ok(*amount),
        _ => Err(DecodeError::InvalidAmountField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(rule.amount_field.as_str()),
            log_index,
        }),
    }
}

struct SurplusAccumulator {
    token: AssetId,
    token_addr: Address,
    min_sum: U256,
    received: U256,
    lowest_log_index: Option<u32>,
}

fn finalize_surplus(
    accumulators: impl IntoIterator<Item = SurplusAccumulator>,
) -> Vec<SwapSurplus> {
    let mut surplus = Vec::new();
    for acc in accumulators {
        if let Some(excess) = acc.received.checked_sub(acc.min_sum)
            && !excess.is_zero()
            && let Some(log_index) = acc.lowest_log_index
        {
            surplus.push(SwapSurplus {
                token: acc.token,
                amount: excess,
                log_index,
            });
        }
    }
    surplus
}

fn decode_surplus_small(
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
    swap_senders: &BTreeSet<Address>,
    booked_log_indices: &BookedLogIndices,
) -> Result<Vec<SwapSurplus>, DecodeError> {
    let mut min_sums: SmallVec<[(AssetId, U256); 4]> = SmallVec::new();
    for out in &rules.outputs {
        if out.to != holder {
            return Err(DecodeError::OutputRecipientMismatch {
                expected: holder,
                actual: out.to,
            });
        }
        if let Some((_, sum)) = min_sums.iter_mut().find(|(t, _)| *t == out.token) {
            *sum = sum
                .checked_add(out.enforced_min)
                .ok_or(DecodeError::AmountOverflow { token: out.token })?;
        } else {
            min_sums.push((out.token, out.enforced_min));
        }
    }
    if min_sums.len() > 1 {
        min_sums.sort_unstable_by_key(|(token, _)| *token);
    }

    let mut accumulators: SmallVec<[SurplusAccumulator; 4]> = SmallVec::new();
    for (token, min_sum) in min_sums {
        if let AssetKind::Erc20(token_addr) = token.kind {
            accumulators.push(SurplusAccumulator {
                token,
                token_addr,
                min_sum,
                received: U256::ZERO,
                lowest_log_index: None,
            });
        }
    }
    if accumulators.is_empty() || swap_senders.is_empty() {
        return Ok(Vec::new());
    }

    for log in logs {
        if !accumulators.iter().any(|acc| acc.token_addr == log.address) {
            continue;
        }
        if booked_log_indices.contains(log.log_index) {
            continue;
        }
        let [t0, t1, t2] = log.topics.as_slice() else {
            continue;
        };
        if *t0 != TRANSFER_TOPIC || log.data.len() != 32 {
            continue;
        }
        let Some(from) = decode_topic_address(*t1) else {
            continue;
        };
        let Some(to) = decode_topic_address(*t2) else {
            continue;
        };
        if to != holder || !swap_senders.contains(&from) {
            continue;
        }
        let value = U256::from_be_slice(log.data.as_ref());
        for acc in &mut accumulators {
            if acc.token_addr == log.address {
                acc.received = acc
                    .received
                    .checked_add(value)
                    .ok_or(DecodeError::AmountOverflow { token: acc.token })?;
                acc.lowest_log_index = Some(
                    acc.lowest_log_index
                        .map_or(log.log_index, |prev| prev.min(log.log_index)),
                );
            }
        }
    }

    Ok(finalize_surplus(accumulators))
}

fn decode_surplus(
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
    swap_senders: &BTreeSet<Address>,
    booked_log_indices: &BookedLogIndices,
) -> Result<Vec<SwapSurplus>, DecodeError> {
    if rules.outputs.is_empty() {
        return Ok(Vec::new());
    }
    if rules.outputs.len() <= 4 {
        return decode_surplus_small(rules, logs, holder, swap_senders, booked_log_indices);
    }

    let mut min_by_token: BTreeMap<AssetId, U256> = BTreeMap::new();
    for out in &rules.outputs {
        if out.to != holder {
            return Err(DecodeError::OutputRecipientMismatch {
                expected: holder,
                actual: out.to,
            });
        }
        let entry = min_by_token.entry(out.token).or_insert(U256::ZERO);
        *entry = entry
            .checked_add(out.enforced_min)
            .ok_or(DecodeError::AmountOverflow { token: out.token })?;
    }

    let mut accumulators: Vec<SurplusAccumulator> = Vec::with_capacity(min_by_token.len());
    let mut by_token_addr: HashMap<Address, SmallVec<[usize; 1]>, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(min_by_token.len(), FastBuildHasher::default());
    for (token, min_sum) in min_by_token {
        let AssetKind::Erc20(token_addr) = token.kind else {
            continue;
        };
        let acc_idx = accumulators.len();
        accumulators.push(SurplusAccumulator {
            token,
            token_addr,
            min_sum,
            received: U256::ZERO,
            lowest_log_index: None,
        });
        by_token_addr.entry(token_addr).or_default().push(acc_idx);
    }

    if accumulators.is_empty() || swap_senders.is_empty() {
        return Ok(Vec::new());
    }

    for log in logs {
        let Some(acc_indices) = by_token_addr.get(&log.address) else {
            continue;
        };
        if booked_log_indices.contains(log.log_index) {
            continue;
        }
        let [t0, t1, t2] = log.topics.as_slice() else {
            continue;
        };
        if *t0 != TRANSFER_TOPIC || log.data.len() != 32 {
            continue;
        }
        let Some(from) = decode_topic_address(*t1) else {
            continue;
        };
        let Some(to) = decode_topic_address(*t2) else {
            continue;
        };
        if to != holder || !swap_senders.contains(&from) {
            continue;
        }
        let value = U256::from_be_slice(log.data.as_ref());
        for &acc_idx in acc_indices {
            if let Some(acc) = accumulators.get_mut(acc_idx) {
                acc.received = acc
                    .received
                    .checked_add(value)
                    .ok_or(DecodeError::AmountOverflow { token: acc.token })?;
                acc.lowest_log_index = Some(
                    acc.lowest_log_index
                        .map_or(log.log_index, |prev| prev.min(log.log_index)),
                );
            }
        }
    }

    Ok(finalize_surplus(accumulators))
}

fn copy_resource_address(
    addr: &ResourceAddress,
    log_index: u32,
) -> Result<ResourceAddress, DecodeError> {
    ResourceAddress::new(addr.name(), addr.key()).map_err(|_| DecodeError::EventDecodeFailed {
        event: String::from("yield"),
        log_index,
        reason: String::from("invalid resource address on yield rule"),
    })
}

// ============================================================================
// Pure Solidity ABI event & tuple decoder (zero dyn, zero unsafe, checked math)
// ============================================================================

fn insert_field_index<'a>(
    field_index: &mut SmallVec<[(&'a str, FieldLoc); 6]>,
    name: &'a str,
    loc: FieldLoc,
) {
    if let Some((_, existing)) = field_index.iter_mut().find(|(k, _)| *k == name) {
        *existing = loc;
    } else {
        field_index.push((name, loc));
    }
}

fn compile_event_spec(event: &Event) -> Result<CompiledEventSpec<'_>, String> {
    let mut indexed_types: SmallVec<[SolType; 4]> = SmallVec::new();
    let mut indexed_names: SmallVec<[&str; 4]> = SmallVec::new();
    let mut non_indexed_types: SmallVec<[SolType; 4]> = SmallVec::new();
    let mut non_indexed_names: SmallVec<[&str; 4]> = SmallVec::new();

    for param in &event.inputs {
        let sol_ty = parse_event_param_type(param)?;
        if param.indexed {
            indexed_types.push(sol_ty);
            indexed_names.push(param.name.as_str());
        } else {
            non_indexed_types.push(sol_ty);
            non_indexed_names.push(param.name.as_str());
        }
    }

    let expected_topics = indexed_types
        .len()
        .checked_add(1)
        .ok_or_else(|| String::from("topic count overflow"))?;

    let mut field_index: SmallVec<[(&str, FieldLoc); 6]> = SmallVec::new();
    for (idx, name) in indexed_names.into_iter().enumerate() {
        insert_field_index(&mut field_index, name, FieldLoc::Indexed(idx));
    }
    for (idx, name) in non_indexed_names.into_iter().enumerate() {
        insert_field_index(&mut field_index, name, FieldLoc::Data(idx));
    }

    Ok(CompiledEventSpec {
        expected_topics,
        indexed_types,
        non_indexed_types,
        field_index,
    })
}

fn decode_log_indexed_topics(
    log: &DecodableLog,
    event_name: &str,
    spec: &CompiledEventSpec<'_>,
) -> Result<SmallVec<[AbiValue; 4]>, DecodeError> {
    let fail = |reason: &str| DecodeError::EventDecodeFailed {
        event: String::from(event_name),
        log_index: log.log_index,
        reason: String::from(reason),
    };
    if log.topics.len() != spec.expected_topics {
        return Err(fail("topic count does not match event ABI"));
    }
    let mut values: SmallVec<[AbiValue; 4]> = SmallVec::with_capacity(spec.indexed_types.len());
    let mut topic_idx: usize = 1;
    for sol_ty in &spec.indexed_types {
        let topic = log
            .topics
            .get(topic_idx)
            .copied()
            .ok_or_else(|| fail("missing indexed topic"))?;
        topic_idx = topic_idx
            .checked_add(1)
            .ok_or_else(|| fail("topic index overflow"))?;
        let val = decode_indexed_topic(topic, sol_ty).map_err(|r| fail(&r))?;
        values.push(val);
    }
    Ok(values)
}

fn decode_log_non_indexed_data(
    log: &DecodableLog,
    event_name: &str,
    spec: &CompiledEventSpec<'_>,
    needed_mask: NeededDataMask,
) -> Result<SmallVec<[DecodedSlot; 4]>, DecodeError> {
    let fail = |reason: &str| DecodeError::EventDecodeFailed {
        event: String::from(event_name),
        log_index: log.log_index,
        reason: String::from(reason),
    };
    if spec.non_indexed_types.is_empty() {
        if !log.data.is_empty() {
            return Err(fail("unexpected non-empty data for fully indexed event"));
        }
        return Ok(SmallVec::new());
    }
    decode_non_indexed_tuple(log.data.as_ref(), &spec.non_indexed_types, needed_mask)
        .map_err(|r| fail(&r))
}

fn decode_non_indexed_tuple(
    data: &[u8],
    types: &[SolType],
    needed_mask: NeededDataMask,
) -> Result<SmallVec<[DecodedSlot; 4]>, String> {
    let mut head_offset: usize = 0;
    let mut out: SmallVec<[DecodedSlot; 4]> = SmallVec::with_capacity(types.len());
    for (idx, ty) in types.iter().enumerate() {
        let slot = if needed_mask.is_needed(idx) {
            DecodedSlot::Value(decode_head_item(data, head_offset, ty, 1)?)
        } else {
            validate_head_item(data, head_offset, ty, 1)?;
            DecodedSlot::Validated
        };
        let words = ty
            .static_word_count()
            .ok_or_else(|| String::from("ABI head size overflow"))?;
        let advance = words
            .checked_mul(32)
            .ok_or_else(|| String::from("ABI head byte size overflow"))?;
        head_offset = head_offset
            .checked_add(advance)
            .ok_or_else(|| String::from("ABI head offset overflow"))?;
        out.push(slot);
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
struct SolType {
    kind: SolTypeKind,
    dynamic: bool,
    static_words: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
enum SolTypeKind {
    Bool,
    Address,
    Uint(u16),
    Int(u16),
    FixedBytes(u8),
    Bytes,
    Text,
    FixedArray(Box<SolType>, usize),
    Array(Box<SolType>),
    Tuple(Vec<(Option<String>, SolType)>),
}

impl SolType {
    fn from_kind(kind: SolTypeKind) -> Self {
        let dynamic = match &kind {
            SolTypeKind::Bool
            | SolTypeKind::Address
            | SolTypeKind::Uint(_)
            | SolTypeKind::Int(_)
            | SolTypeKind::FixedBytes(_) => false,
            SolTypeKind::Bytes | SolTypeKind::Text | SolTypeKind::Array(_) => true,
            SolTypeKind::FixedArray(inner, len) => *len > 0 && inner.dynamic,
            SolTypeKind::Tuple(elems) => elems.iter().any(|(_, ty)| ty.dynamic),
        };
        let static_words = if dynamic {
            Some(1)
        } else {
            compute_static_words(&kind)
        };
        Self {
            kind,
            dynamic,
            static_words,
        }
    }

    #[inline]
    const fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    #[inline]
    const fn static_word_count(&self) -> Option<usize> {
        self.static_words
    }
}

fn compute_static_words(kind: &SolTypeKind) -> Option<usize> {
    match kind {
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_)
        | SolTypeKind::Bytes
        | SolTypeKind::Text
        | SolTypeKind::Array(_) => Some(1),
        SolTypeKind::FixedArray(inner, len) => inner.static_words?.checked_mul(*len),
        SolTypeKind::Tuple(elems) => {
            let mut total: usize = 0;
            for (_, ty) in elems {
                total = total.checked_add(ty.static_words?)?;
            }
            Some(total)
        }
    }
}

fn parse_event_param_type(param: &EventParam) -> Result<SolType, String> {
    parse_sol_type(param.ty.as_str(), &param.components, 0)
}

fn parse_param_type(param: &Param, depth: u8) -> Result<SolType, String> {
    parse_sol_type(param.ty.as_str(), &param.components, depth)
}

fn parse_sol_type(ty: &str, components: &[Param], depth: u8) -> Result<SolType, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI type nesting exceeds depth limit"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;

    if let Some(base) = ty.strip_suffix("[]") {
        let inner = parse_sol_type(base, components, next_depth)?;
        return Ok(SolType::from_kind(SolTypeKind::Array(Box::new(inner))));
    }
    if let Some(open) = ty.rfind('[')
        && ty.ends_with(']')
    {
        let base = ty
            .get(..open)
            .ok_or_else(|| String::from("invalid fixed array slice"))?;
        let start = open.checked_add(1).ok_or_else(|| String::from("slice"))?;
        let end = ty
            .len()
            .checked_sub(1)
            .ok_or_else(|| String::from("slice"))?;
        let len_str = ty
            .get(start..end)
            .ok_or_else(|| String::from("invalid fixed array slice"))?;
        let len = len_str
            .parse::<usize>()
            .map_err(|_| String::from("invalid fixed array length"))?;
        let inner = parse_sol_type(base, components, next_depth)?;
        return Ok(SolType::from_kind(SolTypeKind::FixedArray(
            Box::new(inner),
            len,
        )));
    }

    let kind = match ty {
        "bool" => SolTypeKind::Bool,
        "address" => SolTypeKind::Address,
        "bytes" => SolTypeKind::Bytes,
        "string" => SolTypeKind::Text,
        "uint" => SolTypeKind::Uint(256),
        "int" => SolTypeKind::Int(256),
        "tuple" => {
            let mut out = Vec::with_capacity(components.len());
            for comp in components {
                let comp_ty = parse_param_type(comp, next_depth)?;
                let name = if comp.name.is_empty() {
                    None
                } else {
                    Some(String::from(comp.name.as_str()))
                };
                out.push((name, comp_ty));
            }
            SolTypeKind::Tuple(out)
        }
        other => parse_scalar_width_kind(other)?,
    };
    Ok(SolType::from_kind(kind))
}

fn parse_scalar_width_kind(other: &str) -> Result<SolTypeKind, String> {
    if let Some(bits_str) = other.strip_prefix("uint") {
        let bits = bits_str
            .parse::<u16>()
            .map_err(|_| String::from("invalid uint width"))?;
        if bits == 0 || bits > 256 || bits % 8 != 0 {
            return Err(String::from("invalid uint bit width"));
        }
        return Ok(SolTypeKind::Uint(bits));
    }
    if let Some(bits_str) = other.strip_prefix("int") {
        let bits = bits_str
            .parse::<u16>()
            .map_err(|_| String::from("invalid int width"))?;
        if bits == 0 || bits > 256 || bits % 8 != 0 {
            return Err(String::from("invalid int bit width"));
        }
        return Ok(SolTypeKind::Int(bits));
    }
    if let Some(len_str) = other.strip_prefix("bytes") {
        let size = len_str
            .parse::<u8>()
            .map_err(|_| String::from("invalid bytesN width"))?;
        if size == 0 || size > 32 {
            return Err(String::from("invalid bytesN byte width"));
        }
        return Ok(SolTypeKind::FixedBytes(size));
    }
    Err(format!("unsupported Solidity ABI type `{other}`"))
}

fn decode_indexed_topic(topic: B256, sol_ty: &SolType) -> Result<AbiValue, String> {
    match sol_ty.kind {
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_) => decode_static_word(topic.0, sol_ty),
        SolTypeKind::Bytes
        | SolTypeKind::Text
        | SolTypeKind::Array(_)
        | SolTypeKind::FixedArray(_, _)
        | SolTypeKind::Tuple(_) => Ok(AbiValue::FixedBytes(topic, 32)),
    }
}

fn decode_topic_address(topic: B256) -> Option<Address> {
    let slice = topic.as_slice();
    if slice.get(..12)?.iter().any(|&b| b != 0) {
        return None;
    }
    Some(Address::from_slice(slice.get(12..32)?))
}

fn decode_static_word(word: [u8; 32], sol_ty: &SolType) -> Result<AbiValue, String> {
    match sol_ty.kind {
        SolTypeKind::Bool => {
            if word[..31].iter().any(|&b| b != 0) || word[31] > 1 {
                return Err(String::from("invalid ABI bool word"));
            }
            Ok(AbiValue::Bool(word[31] == 1))
        }
        SolTypeKind::Address => {
            if word[..12].iter().any(|&b| b != 0) {
                return Err(String::from("dirty upper bytes in ABI address word"));
            }
            Ok(AbiValue::Address(Address::from_slice(&word[12..32])))
        }
        SolTypeKind::Uint(bits) => {
            let val = U256::from_be_bytes(word);
            if bits < 256 {
                let shift = usize::from(bits);
                let max = U256::ONE
                    .checked_shl(shift)
                    .and_then(|v| v.checked_sub(U256::ONE))
                    .ok_or_else(|| String::from("uint mask overflow"))?;
                if val > max {
                    return Err(String::from("ABI uint value exceeds declared bit width"));
                }
            }
            Ok(AbiValue::Uint(val, bits))
        }
        SolTypeKind::Int(bits) => {
            let raw = U256::from_be_bytes(word);
            let signed = I256::from_raw(raw);
            if bits < 256 {
                let byte_width = usize::from(bits) / 8;
                let pad_len = 32_usize
                    .checked_sub(byte_width)
                    .ok_or_else(|| String::from("int width overflow"))?;
                let sign_byte = word
                    .get(pad_len)
                    .copied()
                    .ok_or_else(|| String::from("int sign byte out of bounds"))?;
                let expected_pad = if sign_byte & 0x80 != 0 { 0xff } else { 0x00 };
                let pad = word
                    .get(..pad_len)
                    .ok_or_else(|| String::from("int padding out of bounds"))?;
                if pad.iter().any(|&b| b != expected_pad) {
                    return Err(String::from("ABI int word not properly sign-extended"));
                }
            }
            Ok(AbiValue::Int(signed, bits))
        }
        SolTypeKind::FixedBytes(size) => {
            let size_usize = usize::from(size);
            let trailing = word
                .get(size_usize..)
                .ok_or_else(|| String::from("bytesN size out of bounds"))?;
            if trailing.iter().any(|&b| b != 0) {
                return Err(String::from("dirty trailing bytes in ABI bytesN word"));
            }
            Ok(AbiValue::FixedBytes(B256::from(word), size))
        }
        _ => Err(String::from("expected static scalar ABI type")),
    }
}

fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], String> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| String::from("ABI offset overflow"))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| String::from("ABI data truncated"))?;
    let mut word = [0_u8; 32];
    word.copy_from_slice(slice);
    Ok(word)
}

fn read_usize_word(data: &[u8], offset: usize) -> Result<usize, String> {
    let word = read_word(data, offset)?;
    let val = U256::from_be_bytes(word);
    usize::try_from(val).map_err(|_| String::from("ABI offset or length exceeds usize"))
}

fn decode_tuple_slice(
    data: &[u8],
    elems: &[(Option<String>, SolType)],
    depth: u8,
) -> Result<Vec<(Option<String>, AbiValue)>, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut head_offset: usize = 0;
    let mut out = Vec::with_capacity(elems.len());

    for (name, ty) in elems {
        let value = decode_head_item(data, head_offset, ty, next_depth)?;
        let words = ty
            .static_word_count()
            .ok_or_else(|| String::from("ABI head size overflow"))?;
        let advance = words
            .checked_mul(32)
            .ok_or_else(|| String::from("ABI head byte size overflow"))?;
        head_offset = head_offset
            .checked_add(advance)
            .ok_or_else(|| String::from("ABI head offset overflow"))?;
        out.push((name.as_deref().map(String::from), value));
    }
    Ok(out)
}

fn decode_head_item(
    data: &[u8],
    head_offset: usize,
    ty: &SolType,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    if !ty.is_dynamic() {
        return decode_static_at(data, head_offset, ty, next_depth);
    }
    let tail_offset = read_usize_word(data, head_offset)?;
    let tail = data
        .get(tail_offset..)
        .ok_or_else(|| String::from("ABI dynamic offset out of bounds"))?;
    match &ty.kind {
        SolTypeKind::Bytes => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("bytes length overflow"))?;
            let bytes = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI bytes truncated"))?;
            Ok(AbiValue::Bytes(Bytes::copy_from_slice(bytes)))
        }
        SolTypeKind::Text => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("string length overflow"))?;
            let raw = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI string truncated"))?;
            let text = std::str::from_utf8(raw)
                .map_err(|_| String::from("ABI string is not valid UTF-8"))?;
            Ok(AbiValue::Text(String::from(text)))
        }
        SolTypeKind::Array(inner) => {
            let len = read_usize_word(tail, 0)?;
            let body = tail
                .get(32..)
                .ok_or_else(|| String::from("ABI array body truncated"))?;
            decode_array_body(body, inner, len, next_depth)
        }
        SolTypeKind::FixedArray(inner, len) => decode_array_body(tail, inner, *len, next_depth),
        SolTypeKind::Tuple(elems) => Ok(AbiValue::Tuple(decode_tuple_slice(
            tail, elems, next_depth,
        )?)),
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_) => Err(String::from("scalar type cannot be dynamic")),
    }
}

fn decode_static_at(
    data: &[u8],
    offset: usize,
    ty: &SolType,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    match &ty.kind {
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_) => {
            let word = read_word(data, offset)?;
            decode_static_word(word, ty)
        }
        SolTypeKind::FixedArray(inner, len) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI fixed array out of bounds"))?;
            decode_array_body(sub, inner, *len, next_depth)
        }
        SolTypeKind::Tuple(elems) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI static tuple out of bounds"))?;
            Ok(AbiValue::Tuple(decode_tuple_slice(sub, elems, next_depth)?))
        }
        SolTypeKind::Bytes | SolTypeKind::Text | SolTypeKind::Array(_) => {
            Err(String::from("dynamic type decoded as static"))
        }
    }
}

fn validate_tuple_slice(
    data: &[u8],
    elems: &[(Option<String>, SolType)],
    depth: u8,
) -> Result<(), String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut head_offset: usize = 0;

    for (_, ty) in elems {
        validate_head_item(data, head_offset, ty, next_depth)?;
        let words = ty
            .static_word_count()
            .ok_or_else(|| String::from("ABI head size overflow"))?;
        let advance = words
            .checked_mul(32)
            .ok_or_else(|| String::from("ABI head byte size overflow"))?;
        head_offset = head_offset
            .checked_add(advance)
            .ok_or_else(|| String::from("ABI head offset overflow"))?;
    }
    Ok(())
}

fn validate_head_item(
    data: &[u8],
    head_offset: usize,
    ty: &SolType,
    depth: u8,
) -> Result<(), String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    if !ty.is_dynamic() {
        return validate_static_at(data, head_offset, ty, next_depth);
    }
    let tail_offset = read_usize_word(data, head_offset)?;
    let tail = data
        .get(tail_offset..)
        .ok_or_else(|| String::from("ABI dynamic offset out of bounds"))?;
    match &ty.kind {
        SolTypeKind::Bytes => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("bytes length overflow"))?;
            let _bytes = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI bytes truncated"))?;
            Ok(())
        }
        SolTypeKind::Text => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("string length overflow"))?;
            let raw = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI string truncated"))?;
            let _text = std::str::from_utf8(raw)
                .map_err(|_| String::from("ABI string is not valid UTF-8"))?;
            Ok(())
        }
        SolTypeKind::Array(inner) => {
            let len = read_usize_word(tail, 0)?;
            let body = tail
                .get(32..)
                .ok_or_else(|| String::from("ABI array body truncated"))?;
            validate_array_body(body, inner, len, next_depth)
        }
        SolTypeKind::FixedArray(inner, len) => validate_array_body(tail, inner, *len, next_depth),
        SolTypeKind::Tuple(elems) => validate_tuple_slice(tail, elems, next_depth),
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_) => Err(String::from("scalar type cannot be dynamic")),
    }
}

fn validate_static_at(data: &[u8], offset: usize, ty: &SolType, depth: u8) -> Result<(), String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    match &ty.kind {
        SolTypeKind::Uint(256) | SolTypeKind::Int(256) | SolTypeKind::FixedBytes(32) => {
            let end = offset
                .checked_add(32)
                .ok_or_else(|| String::from("ABI offset overflow"))?;
            if end > data.len() {
                return Err(String::from("ABI data truncated"));
            }
            Ok(())
        }
        SolTypeKind::Bool
        | SolTypeKind::Address
        | SolTypeKind::Uint(_)
        | SolTypeKind::Int(_)
        | SolTypeKind::FixedBytes(_) => {
            let word = read_word(data, offset)?;
            let _ = decode_static_word(word, ty)?;
            Ok(())
        }
        SolTypeKind::FixedArray(inner, len) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI fixed array out of bounds"))?;
            validate_array_body(sub, inner, *len, next_depth)
        }
        SolTypeKind::Tuple(elems) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI static tuple out of bounds"))?;
            validate_tuple_slice(sub, elems, next_depth)
        }
        SolTypeKind::Bytes | SolTypeKind::Text | SolTypeKind::Array(_) => {
            Err(String::from("dynamic type decoded as static"))
        }
    }
}

fn validate_array_body(body: &[u8], inner: &SolType, len: usize, depth: u8) -> Result<(), String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let elem_words = inner
        .static_word_count()
        .ok_or_else(|| String::from("array element size overflow"))?;
    let elem_stride = elem_words
        .checked_mul(32)
        .ok_or_else(|| String::from("array element stride overflow"))?;
    let total_head = len
        .checked_mul(elem_stride)
        .ok_or_else(|| String::from("array head size overflow"))?;
    if total_head > body.len() {
        return Err(String::from("ABI array truncated"));
    }

    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut head_offset: usize = 0;
    for _ in 0..len {
        validate_head_item(body, head_offset, inner, next_depth)?;
        head_offset = head_offset
            .checked_add(elem_stride)
            .ok_or_else(|| String::from("array head offset overflow"))?;
    }
    Ok(())
}

fn decode_array_body(
    body: &[u8],
    inner: &SolType,
    len: usize,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let elem_words = inner
        .static_word_count()
        .ok_or_else(|| String::from("array element size overflow"))?;
    let elem_stride = elem_words
        .checked_mul(32)
        .ok_or_else(|| String::from("array element stride overflow"))?;
    let total_head = len
        .checked_mul(elem_stride)
        .ok_or_else(|| String::from("array head size overflow"))?;
    if total_head > body.len() {
        return Err(String::from("ABI array truncated"));
    }

    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut items = Vec::with_capacity(len);
    let mut head_offset: usize = 0;
    for _ in 0..len {
        items.push(decode_head_item(body, head_offset, inner, next_depth)?);
        head_offset = head_offset
            .checked_add(elem_stride)
            .ok_or_else(|| String::from("array head offset overflow"))?;
    }
    Ok(AbiValue::Array(items))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{LogData, address};

    use super::*;
    use crate::model::{BucketId, IdBindingRule, OutputRule};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const OTHER: Address = address!("0x2222222222222222222222222222222222222222");
    const COLLECTION: Address = address!("0x3333333333333333333333333333333333333333");
    const MANAGER: Address = address!("0x4444444444444444444444444444444444444444");
    const POOL_A: Address = address!("0x5555555555555555555555555555555555555555");
    const WRAPPED_NATIVE: Address = address!("0x4200000000000000000000000000000000000006");
    const REWARD_TOKEN: Address = address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
    const QUOTE_TOKEN: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const GAUGE: Address = address!("0x6666666666666666666666666666666666666666");
    const ROUTER: Address = address!("0x7777777777777777777777777777777777777777");

    fn addr_topic(addr: Address) -> B256 {
        let mut word = [0_u8; 32];
        word[12..32].copy_from_slice(addr.as_slice());
        B256::from(word)
    }

    fn u256_topic(val: U256) -> B256 {
        B256::from(val.to_be_bytes::<32>())
    }

    fn u256_data(val: U256) -> Bytes {
        Bytes::copy_from_slice(&val.to_be_bytes::<32>())
    }

    fn erc721_transfer_log(
        emitter: Address,
        from: Address,
        to: Address,
        token_id: U256,
        log_index: u32,
    ) -> DecodableLog {
        DecodableLog {
            address: emitter,
            topics: vec![
                TRANSFER_TOPIC,
                addr_topic(from),
                addr_topic(to),
                u256_topic(token_id),
            ],
            data: Bytes::new(),
            log_index,
            removed: false,
        }
    }

    fn erc20_transfer_log(
        token: Address,
        from: Address,
        to: Address,
        amount: U256,
        log_index: u32,
    ) -> DecodableLog {
        DecodableLog {
            address: token,
            topics: vec![TRANSFER_TOPIC, addr_topic(from), addr_topic(to)],
            data: u256_data(amount),
            log_index,
            removed: false,
        }
    }

    fn src(name: &str) -> ResourceAddress {
        ResourceAddress::new(name, None).expect("valid")
    }

    #[test]
    fn receipt_decode_binds_requires_exactly_one_erc721_mint() {
        let rules = ReceiptRules {
            binds: Some(IdBindingRule {
                emitter: COLLECTION,
                to: HOLDER,
            }),
            yields: Vec::new(),
            outputs: Vec::new(),
        };
        let senders = BTreeSet::new();

        // Zero mints -> E7105
        let err_zero = decode_logs(Chain::Base, &rules, &[], HOLDER, &senders)
            .expect_err("zero mints must fail");
        assert_eq!(err_zero.diag_code(), DiagCode::E7105);

        // Mint from another collection + transfer (non-mint) are ignored; exactly one mint succeeds.
        let logs = vec![
            erc721_transfer_log(OTHER, Address::ZERO, HOLDER, U256::from(99_u64), 0),
            erc721_transfer_log(COLLECTION, OTHER, HOLDER, U256::from(100_u64), 1),
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 2),
        ];
        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &senders).expect("one mint");
        assert_eq!(decoded.bound_id, Some(U256::from(42_u64)));

        // Two mints -> E7105
        let dup_logs = vec![
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 1),
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(43_u64), 2),
        ];
        let err_two = decode_logs(Chain::Base, &rules, &dup_logs, HOLDER, &senders)
            .expect_err("two mints must fail");
        assert_eq!(err_two.diag_code(), DiagCode::E7105);

        // Mint to a non-holder -> zero matching mints -> E7105
        let wrong_to = vec![erc721_transfer_log(
            COLLECTION,
            Address::ZERO,
            OTHER,
            U256::from(42_u64),
            1,
        )];
        let err_recipient = decode_logs(Chain::Base, &rules, &wrong_to, HOLDER, &senders)
            .expect_err("mint to non-holder must fail");
        assert_eq!(err_recipient.diag_code(), DiagCode::E7105);

        // Removed log -> E6100
        let mut removed =
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 3);
        removed.removed = true;
        let err_removed = decode_logs(Chain::Base, &rules, &[removed], HOLDER, &senders)
            .expect_err("removed log must fail");
        assert_eq!(err_removed.diag_code(), DiagCode::E6100);
    }

    fn claim_rules() -> (Event, Event, ReceiptRules) {
        let claim_fees = Event::parse(
            "event ClaimFees(uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount)",
        )
        .expect("ClaimFees event");
        let claim_incentives = Event::parse(
            "event ClaimIncentives(uint256 indexed tokenId, address indexed recipient, uint256 indexed programId, uint256 amount)",
        )
        .expect("ClaimIncentives event");
        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                YieldRule {
                    source: src("stake"),
                    policy: None,
                    event: claim_fees.clone(),
                    emitters: BTreeMap::from([(MANAGER, POOL_A)]),
                    filter: vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(7_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                    asset_field: Some("token".into()),
                    amount_field: "amount".into(),
                    native_alias: Some(WRAPPED_NATIVE),
                    program_assets: BTreeMap::new(),
                },
                YieldRule {
                    source: src("stake"),
                    policy: None,
                    event: claim_incentives.clone(),
                    emitters: BTreeMap::from([(MANAGER, POOL_A)]),
                    filter: vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(7_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                    asset_field: Some("programId".into()),
                    amount_field: "amount".into(),
                    native_alias: None,
                    program_assets: BTreeMap::from([(
                        (MANAGER, U256::from(11_u64)),
                        AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    )]),
                },
            ],
            outputs: Vec::new(),
        };
        (claim_fees, claim_incentives, rules)
    }

    #[test]
    fn receipt_decode_yields_native_alias_and_program_assets() {
        let (claim_fees, claim_incentives, rules) = claim_rules();
        let senders = BTreeSet::new();
        let ok_logs = vec![
            // Unknown emitter is silently ignored.
            DecodableLog {
                address: OTHER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(999_u64)),
                    addr_topic(OTHER),
                    addr_topic(QUOTE_TOKEN),
                ],
                data: u256_data(U256::from(1_u64)),
                log_index: 0,
                removed: false,
            },
            // Wrapped native fee is booked as native ETH via native_alias.
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(7_u64)),
                    addr_topic(HOLDER),
                    addr_topic(WRAPPED_NATIVE),
                ],
                data: u256_data(U256::from(500_u64)),
                log_index: 1,
                removed: false,
            },
            // Program 11 maps to QUOTE_TOKEN via program_assets.
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_incentives.selector(),
                    u256_topic(U256::from(7_u64)),
                    addr_topic(HOLDER),
                    u256_topic(U256::from(11_u64)),
                ],
                data: u256_data(U256::from(750_u64)),
                log_index: 2,
                removed: false,
            },
        ];

        let decoded = decode_logs(Chain::Base, &rules, &ok_logs, HOLDER, &senders).expect("ok");
        assert_eq!(
            decoded.proceeds,
            vec![
                Proceed {
                    source: src("stake"),
                    origin: POOL_A,
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(500_u64),
                    log_index: 1,
                },
                Proceed {
                    source: src("stake"),
                    origin: POOL_A,
                    asset: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    amount: U256::from(750_u64),
                    log_index: 2,
                },
            ]
        );
    }

    #[test]
    fn receipt_decode_yields_filter_and_unknown_program_failures() {
        let (claim_fees, claim_incentives, rules) = claim_rules();
        let senders = BTreeSet::new();

        // Wrong tokenId from allowed emitter -> E7105
        let wrong_id_log = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_fees.selector(),
                u256_topic(U256::from(8_u64)),
                addr_topic(HOLDER),
                addr_topic(QUOTE_TOKEN),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 3,
            removed: false,
        };
        let err_id = decode_logs(Chain::Base, &rules, &[wrong_id_log], HOLDER, &senders)
            .expect_err("other token id must fail");
        assert_eq!(err_id.diag_code(), DiagCode::E7105);

        // Non-holder recipient from allowed emitter -> E7105
        let wrong_recip_log = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_fees.selector(),
                u256_topic(U256::from(7_u64)),
                addr_topic(OTHER),
                addr_topic(QUOTE_TOKEN),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 4,
            removed: false,
        };
        let err_recip = decode_logs(Chain::Base, &rules, &[wrong_recip_log], HOLDER, &senders)
            .expect_err("non-holder recipient must fail");
        assert_eq!(err_recip.diag_code(), DiagCode::E7105);

        // Unknown programId -> E7105
        let unknown_prog = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_incentives.selector(),
                u256_topic(U256::from(7_u64)),
                addr_topic(HOLDER),
                u256_topic(U256::from(99_u64)),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 5,
            removed: false,
        };
        let err_prog = decode_logs(Chain::Base, &rules, &[unknown_prog], HOLDER, &senders)
            .expect_err("unknown program id must fail");
        assert_eq!(err_prog.diag_code(), DiagCode::E7105);
    }

    #[test]
    fn receipt_decode_swap_surplus_per_token_excludes_booked_yields_and_non_senders() {
        let erc20_transfer =
            Event::parse("event Transfer(address indexed from, address indexed to, uint256 value)")
                .expect("Transfer event");

        let rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: src("cl_lp"),
                policy: None,
                event: erc20_transfer,
                emitters: BTreeMap::from([(REWARD_TOKEN, POOL_A)]),
                filter: vec![
                    ("from".into(), AbiValue::Address(GAUGE)),
                    ("to".into(), AbiValue::Address(HOLDER)),
                ],
                asset_field: None, // log.emitter -> REWARD_TOKEN
                amount_field: "value".into(),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: vec![
                // Two buckets both swapping into REWARD_TOKEN in one router batch:
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    enforced_min: U256::from(100_u64),
                },
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x02)),
                    enforced_min: U256::from(200_u64),
                },
                // One bucket swapping into QUOTE_TOKEN whose output equals exact min (no surplus):
                OutputRule {
                    token: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x03)),
                    enforced_min: U256::from(500_u64),
                },
            ],
        };

        let swap_senders = BTreeSet::from([ROUTER, POOL_A]);
        let logs = vec![
            // Claimed REWARD_TOKEN from GAUGE -> HOLDER (booked by YieldRule, must NOT enter SwapSurplus!)
            erc20_transfer_log(REWARD_TOKEN, GAUGE, HOLDER, U256::from(1_000_u64), 1),
            // Swap input transfer HOLDER -> ROUTER (must NOT trigger YieldRule FilterMismatch!)
            erc20_transfer_log(REWARD_TOKEN, HOLDER, ROUTER, U256::from(50_u64), 2),
            // Unrelated transfer from OTHER (not a swap sender) -> ignored by surplus
            erc20_transfer_log(QUOTE_TOKEN, OTHER, HOLDER, U256::from(9_999_u64), 3),
            // Two swap outputs delivering REWARD_TOKEN from swap senders: 150 + 185 = 335 > (100 + 200) -> surplus 35, lowest log_index 4
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(150_u64), 4),
            erc20_transfer_log(REWARD_TOKEN, POOL_A, HOLDER, U256::from(185_u64), 7),
            // Swap output delivering exact min QUOTE_TOKEN (500 == 500 -> no surplus)
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(500_u64), 8),
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &swap_senders).expect("ok");
        assert_eq!(
            decoded.proceeds,
            vec![Proceed {
                source: src("cl_lp"),
                origin: POOL_A,
                asset: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                amount: U256::from(1_000_u64),
                log_index: 1,
            }]
        );

        assert_eq!(
            decoded.surplus,
            vec![SwapSurplus {
                token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                amount: U256::from(35_u64),
                log_index: 4,
            }]
        );

        // Also test from_primitive convenience constructor.
        let prim = Log {
            address: REWARD_TOKEN,
            data: LogData::new_unchecked(
                vec![TRANSFER_TOPIC, addr_topic(ROUTER), addr_topic(HOLDER)],
                u256_data(U256::from(10_u64)),
            ),
        };
        let converted = DecodableLog::from_primitive(&prim, 12);
        assert_eq!(converted.address, REWARD_TOKEN);
        assert_eq!(converted.log_index, 12);
        assert!(!converted.removed);
        assert_eq!(converted.data, prim.data.data);
    }

    fn claim_fees_rule(
        source_name: &str,
        event: Event,
        filter: Vec<(String, AbiValue)>,
    ) -> YieldRule {
        YieldRule {
            source: src(source_name),
            policy: None,
            event,
            emitters: BTreeMap::from([(MANAGER, POOL_A)]),
            filter,
            asset_field: Some("token".into()),
            amount_field: "amount".into(),
            native_alias: None,
            program_assets: BTreeMap::new(),
        }
    }

    #[test]
    fn receipt_decode_multiple_yield_rules_share_payload_decode_and_detect_ambiguity() {
        let claim_fees = Event::parse(
            "event ClaimFees(uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount)",
        )
        .expect("ClaimFees event");

        // Two rules share the exact same (emitter, topic0) differentiated by tokenId filter.
        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                claim_fees_rule(
                    "pos_a",
                    claim_fees.clone(),
                    vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(1_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                ),
                claim_fees_rule(
                    "pos_b",
                    claim_fees.clone(),
                    vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(2_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                ),
            ],
            outputs: Vec::new(),
        };

        let logs = vec![
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(2_u64)),
                    addr_topic(HOLDER),
                    addr_topic(QUOTE_TOKEN),
                ],
                data: u256_data(U256::from(250_u64)),
                log_index: 10,
                removed: false,
            },
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(1_u64)),
                    addr_topic(HOLDER),
                    addr_topic(REWARD_TOKEN),
                ],
                data: u256_data(U256::from(125_u64)),
                log_index: 11,
                removed: false,
            },
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new())
            .expect("disambiguated");
        assert_eq!(decoded.proceeds.len(), 2);
        assert_eq!(
            decoded.proceeds.first().map(|p| (&p.source, p.amount)),
            Some((&src("pos_b"), U256::from(250_u64)))
        );
        assert_eq!(
            decoded.proceeds.get(1).map(|p| (&p.source, p.amount)),
            Some((&src("pos_a"), U256::from(125_u64)))
        );

        // Two overlapping rules matching the same log fail closed with AmbiguousYieldLog.
        let ambiguous_rules = ReceiptRules {
            binds: None,
            yields: vec![
                claim_fees_rule(
                    "pos_a",
                    claim_fees.clone(),
                    vec![("recipient".into(), AbiValue::Address(HOLDER))],
                ),
                claim_fees_rule(
                    "pos_b",
                    claim_fees,
                    vec![("recipient".into(), AbiValue::Address(HOLDER))],
                ),
            ],
            outputs: Vec::new(),
        };
        let err = decode_logs(
            Chain::Base,
            &ambiguous_rules,
            logs.get(..1).unwrap_or(&[]),
            HOLDER,
            &BTreeSet::new(),
        )
        .expect_err("ambiguous yield rules must fail");
        assert_eq!(err, DecodeError::AmbiguousYieldLog { log_index: 10 });
    }

    #[test]
    fn receipt_decode_indexed_yields_validate_hits_misses_and_ambiguity() {
        let event = Event::parse(
            "event ClaimFees(address indexed recipient, uint256 indexed tokenId, address indexed token, uint256 amount)",
        )
        .expect("ClaimFees event");
        let rule_for = |id: u64, bits| {
            claim_fees_rule(
                &format!("pos_{id}"),
                event.clone(),
                vec![
                    ("recipient".into(), AbiValue::Address(HOLDER)),
                    ("tokenId".into(), AbiValue::Uint(U256::from(id), bits)),
                ],
            )
        };
        let mut rules = ReceiptRules {
            yields: (1..=64).map(|id| rule_for(id, 256)).collect(),
            ..ReceiptRules::default()
        };
        let claim = |id: u64, log_index| DecodableLog {
            address: MANAGER,
            topics: vec![
                event.selector(),
                addr_topic(HOLDER),
                u256_topic(U256::from(id)),
                addr_topic(QUOTE_TOKEN),
            ],
            data: u256_data(U256::from(id)),
            log_index,
            removed: false,
        };
        let decode = |rules: &ReceiptRules, second| {
            decode_logs(
                Chain::Base,
                rules,
                &[claim(17, 7), second],
                HOLDER,
                &BTreeSet::new(),
            )
        };
        let decoded = decode(&rules, claim(63, 8)).expect("distinct ids");
        assert_eq!(
            decoded
                .proceeds
                .iter()
                .map(|p| &p.source)
                .collect::<Vec<_>>(),
            [&src("pos_17"), &src("pos_63")]
        );
        let mut wrong_recipient = claim(63, 8);
        *wrong_recipient.topics.get_mut(1).expect("recipient") = addr_topic(OTHER);
        for log in [wrong_recipient, claim(65, 8)] {
            assert_eq!(
                decode(&rules, log),
                Err(DecodeError::FilterMismatch {
                    event: "ClaimFees".into(),
                    log_index: 8
                })
            );
        }
        for id in [63, 65] {
            let mut malformed = claim(id, 8);
            malformed.data = Bytes::new();
            assert!(matches!(
                decode(&rules, malformed),
                Err(DecodeError::EventDecodeFailed { log_index: 8, .. })
            ));
        }
        rules.yields.push(rule_for(63, 64));
        assert_eq!(
            decode(&rules, claim(63, 8)),
            Err(DecodeError::AmbiguousYieldLog { log_index: 8 })
        );
    }

    #[test]
    fn receipt_decode_surplus_single_pass_preserves_deterministic_asset_order() {
        let rules = ReceiptRules {
            binds: None,
            yields: Vec::new(),
            outputs: vec![
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    enforced_min: U256::from(100_u64),
                },
                OutputRule {
                    token: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x02)),
                    enforced_min: U256::from(50_u64),
                },
                OutputRule {
                    token: AssetId::native(Chain::Base),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x03)),
                    enforced_min: U256::from(10_u64),
                },
            ],
        };
        let senders = BTreeSet::from([ROUTER]);
        // Deliberately emit REWARD_TOKEN logs before QUOTE_TOKEN logs; output must stay sorted by AssetId.
        let logs = vec![
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(120_u64), 9),
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(40_u64), 3),
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(35_u64), 5),
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(5_u64), 2),
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &senders).expect("ok");
        let quote_asset = AssetId::erc20(Chain::Base, QUOTE_TOKEN);
        let reward_asset = AssetId::erc20(Chain::Base, REWARD_TOKEN);
        assert!(quote_asset < reward_asset, "QUOTE_TOKEN < REWARD_TOKEN");
        assert_eq!(
            decoded.surplus,
            vec![
                SwapSurplus {
                    token: quote_asset,
                    amount: U256::from(25_u64),
                    log_index: 3,
                },
                SwapSurplus {
                    token: reward_asset,
                    amount: U256::from(25_u64),
                    log_index: 2,
                },
            ]
        );
    }

    fn encode_complex_tuple_array_data(amount: U256, tuple_count: usize) -> Vec<u8> {
        // Non-indexed: (uint256 amount, (address,uint256,bytes32,uint128)[] items)
        let cap = 96_usize.saturating_add(tuple_count.saturating_mul(128));
        let mut buf = Vec::with_capacity(cap);
        buf.extend_from_slice(&amount.to_be_bytes::<32>());
        buf.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
        buf.extend_from_slice(&U256::from(tuple_count).to_be_bytes::<32>());
        for i in 0..tuple_count {
            let mut addr_word = [0_u8; 32];
            addr_word[31] = u8::try_from(i & 0xff).unwrap_or(0);
            buf.extend_from_slice(&addr_word);
            buf.extend_from_slice(&U256::from(i.saturating_mul(17)).to_be_bytes::<32>());
            buf.extend_from_slice(
                B256::repeat_byte(u8::try_from(i & 0xff).unwrap_or(0)).as_slice(),
            );
            buf.extend_from_slice(&U256::from(i.saturating_add(1)).to_be_bytes::<32>());
        }
        buf
    }

    #[test]
    fn receipt_decode_rejects_anonymous_event_even_when_unmatched_or_empty_logs() {
        let mut anon_ev = Event::parse("event SecretYield(uint256 amount)").expect("valid");
        anon_ev.anonymous = true;
        let rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: ResourceAddress::new("anon_pos", None).expect("valid"),
                policy: None,
                emitters: BTreeMap::from([(GAUGE, GAUGE)]),
                event: anon_ev,
                filter: Vec::new(),
                asset_field: None,
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: Vec::new(),
        };

        let err_empty = decode_logs(Chain::Base, &rules, &[], HOLDER, &BTreeSet::new())
            .expect_err("anonymous event must fail even with empty logs");
        assert_eq!(
            err_empty,
            DecodeError::AnonymousEvent {
                event: String::from("SecretYield"),
            }
        );

        let unrelated_log = erc20_transfer_log(REWARD_TOKEN, OTHER, HOLDER, U256::from(10_u64), 1);
        let err_unmatched = decode_logs(
            Chain::Base,
            &rules,
            &[unrelated_log],
            HOLDER,
            &BTreeSet::new(),
        )
        .expect_err("anonymous event must fail even when emitter unmatched");
        assert_eq!(
            err_unmatched,
            DecodeError::AnonymousEvent {
                event: String::from("SecretYield"),
            }
        );
    }

    fn make_complex_claim_rules(
        event: Event,
        extra_filter: Option<(String, AbiValue)>,
    ) -> ReceiptRules {
        ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: ResourceAddress::new("complex_pos", None).expect("valid"),
                policy: None,
                emitters: BTreeMap::from([(GAUGE, GAUGE)]),
                event,
                filter: extra_filter.map_or_else(
                    || vec![(String::from("recipient"), AbiValue::Address(HOLDER))],
                    |extra| {
                        vec![
                            (String::from("recipient"), AbiValue::Address(HOLDER)),
                            extra,
                        ]
                    },
                ),
                asset_field: Some(String::from("token")),
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: Vec::new(),
        }
    }

    #[test]
    fn receipt_decode_unreferenced_tuple_array_matches_referenced_and_validates_fail_closed() {
        let complex_ev = Event::parse(
            "event ComplexClaim(address indexed recipient, address indexed token, uint256 amount, (address,uint256,bytes32,uint128)[] items)",
        )
        .expect("valid event");
        let topic = complex_ev.selector();

        let small_bytes = encode_complex_tuple_array_data(U256::from(77_000_u64), 1);
        let expected_items = AbiValue::Array(vec![AbiValue::Tuple(vec![
            (None, AbiValue::Address(Address::ZERO)),
            (None, AbiValue::Uint(U256::ZERO, 256)),
            (None, AbiValue::FixedBytes(B256::repeat_byte(0), 32)),
            (None, AbiValue::Uint(U256::from(1_u64), 128)),
        ])]);
        let small_log = DecodableLog {
            address: GAUGE,
            topics: vec![topic, addr_topic(HOLDER), addr_topic(REWARD_TOKEN)],
            data: Bytes::from(small_bytes),
            log_index: 2,
            removed: false,
        };
        let unref_rules = make_complex_claim_rules(complex_ev.clone(), None);
        let ref_rules =
            make_complex_claim_rules(complex_ev, Some((String::from("items"), expected_items)));
        let dec_unref = decode_logs(
            Chain::Base,
            &unref_rules,
            std::slice::from_ref(&small_log),
            HOLDER,
            &BTreeSet::new(),
        )
        .expect("unreferenced decode must succeed");
        let dec_ref = decode_logs(
            Chain::Base,
            &ref_rules,
            &[small_log],
            HOLDER,
            &BTreeSet::new(),
        )
        .expect("referenced decode must succeed");
        assert_eq!(dec_unref, dec_ref);

        let valid_bytes = encode_complex_tuple_array_data(U256::from(77_000_u64), 64);
        let valid_log = DecodableLog {
            address: GAUGE,
            topics: vec![topic, addr_topic(HOLDER), addr_topic(REWARD_TOKEN)],
            data: Bytes::from(valid_bytes.clone()),
            log_index: 5,
            removed: false,
        };
        let decoded = decode_logs(
            Chain::Base,
            &unref_rules,
            std::slice::from_ref(&valid_log),
            HOLDER,
            &BTreeSet::new(),
        )
        .expect("valid 64-element payload must decode");
        assert_eq!(
            decoded.proceeds.first().map(|p| p.amount),
            Some(U256::from(77_000_u64))
        );

        let mut dirty_addr = valid_bytes.clone();
        if let Some(b) = dirty_addr.get_mut(96) {
            *b = 0xff;
        }
        let mut bad_uint128 = valid_bytes.clone();
        if let Some(b) = bad_uint128.get_mut(192) {
            *b = 0x01;
        }
        let truncated = valid_bytes
            .get(..valid_bytes.len().saturating_sub(32))
            .expect("slice")
            .to_vec();
        for bad_data in [dirty_addr, bad_uint128, truncated] {
            let bad_log = DecodableLog {
                data: Bytes::from(bad_data),
                ..valid_log.clone()
            };
            assert!(
                matches!(
                    decode_logs(
                        Chain::Base,
                        &unref_rules,
                        &[bad_log],
                        HOLDER,
                        &BTreeSet::new()
                    ),
                    Err(DecodeError::EventDecodeFailed { log_index: 5, .. })
                ),
                "corrupted unreferenced tuple array must fail closed"
            );
        }
    }

    #[test]
    fn receipt_decode_unreferenced_string_rejects_invalid_utf8_fail_closed() {
        let str_ev =
            Event::parse("event NoteClaim(uint256 amount, string memo)").expect("valid event");
        let mut bad_utf8_data = Vec::new();
        bad_utf8_data.extend_from_slice(&U256::from(500_u64).to_be_bytes::<32>());
        bad_utf8_data.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
        bad_utf8_data.extend_from_slice(&U256::from(2_u64).to_be_bytes::<32>());
        let mut word = [0_u8; 32];
        word[0] = 0xff;
        word[1] = 0xfe;
        bad_utf8_data.extend_from_slice(&word);
        let str_rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: ResourceAddress::new("note_pos", None).expect("valid"),
                policy: None,
                emitters: BTreeMap::from([(GAUGE, GAUGE)]),
                event: str_ev.clone(),
                filter: Vec::new(),
                asset_field: None,
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: Vec::new(),
        };
        let bad_utf8_log = DecodableLog {
            address: GAUGE,
            topics: vec![str_ev.selector()],
            data: Bytes::from(bad_utf8_data),
            log_index: 9,
            removed: false,
        };
        assert!(
            matches!(
                decode_logs(
                    Chain::Base,
                    &str_rules,
                    &[bad_utf8_log],
                    HOLDER,
                    &BTreeSet::new(),
                ),
                Err(DecodeError::EventDecodeFailed { log_index: 9, .. })
            ),
            "invalid UTF-8 in unreferenced string field must fail closed"
        );
    }

    #[test]
    fn receipt_decode_single_candidate_erc20_transfer_handles_renamed_fields_and_dirty_topics() {
        let renamed_transfer =
            Event::parse("event Transfer(address indexed src, address indexed dst, uint256 wad)")
                .expect("valid");
        let single_rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: ResourceAddress::new("single_xfer", None).expect("valid"),
                policy: None,
                emitters: BTreeMap::from([(REWARD_TOKEN, GAUGE)]),
                event: renamed_transfer,
                filter: vec![
                    (String::from("src"), AbiValue::Address(GAUGE)),
                    (String::from("dst"), AbiValue::Address(HOLDER)),
                ],
                asset_field: None,
                amount_field: String::from("wad"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: Vec::new(),
        };
        let log_ok = erc20_transfer_log(REWARD_TOKEN, GAUGE, HOLDER, U256::from(420_u64), 3);
        let decoded_single = decode_logs(
            Chain::Base,
            &single_rules,
            std::slice::from_ref(&log_ok),
            HOLDER,
            &BTreeSet::new(),
        )
        .expect("renamed single-candidate ERC-20 transfer must succeed");
        assert_eq!(
            decoded_single.proceeds.first().map(|p| p.amount),
            Some(U256::from(420_u64))
        );

        let mut dirty_topic = addr_topic(GAUGE);
        dirty_topic.0[0] = 0x01;
        let bad_topic_log = DecodableLog {
            address: REWARD_TOKEN,
            topics: vec![TRANSFER_TOPIC, dirty_topic, addr_topic(HOLDER)],
            data: u256_data(U256::from(420_u64)),
            log_index: 4,
            removed: false,
        };
        assert!(
            matches!(
                decode_logs(
                    Chain::Base,
                    &single_rules,
                    &[bad_topic_log],
                    HOLDER,
                    &BTreeSet::new(),
                ),
                Err(DecodeError::EventDecodeFailed { log_index: 4, .. })
            ),
            "dirty topic address must fail closed on single-candidate Transfer path"
        );
    }

    fn make_transfer_yield_rule(
        name: &str,
        token: Address,
        from: Address,
        event: Event,
    ) -> YieldRule {
        YieldRule {
            source: ResourceAddress::new(name, None).expect("valid"),
            policy: None,
            emitters: BTreeMap::from([(token, from)]),
            event,
            filter: vec![
                (String::from("from"), AbiValue::Address(from)),
                (String::from("to"), AbiValue::Address(HOLDER)),
            ],
            asset_field: None,
            amount_field: String::from("value"),
            native_alias: None,
            program_assets: BTreeMap::new(),
        }
    }

    #[test]
    fn receipt_decode_shared_token_sender_filters_preserve_swaps_and_ambiguity() {
        let event =
            Event::parse("event Transfer(address indexed from, address indexed to, uint256 value)")
                .expect("Transfer event");
        let make_rule = |i: u8| {
            make_transfer_yield_rule(
                &format!("stake_{i}"),
                REWARD_TOKEN,
                Address::repeat_byte(i),
                event.clone(),
            )
        };
        let mut rules = ReceiptRules {
            yields: (1..=64).map(make_rule).collect(),
            outputs: vec![OutputRule {
                token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                to: HOLDER,
                bucket: BucketId(B256::ZERO),
                enforced_min: U256::from(1),
            }],
            ..ReceiptRules::default()
        };
        let transfer =
            |sender, index| erc20_transfer_log(REWARD_TOKEN, sender, HOLDER, U256::from(7), index);
        let sender = Address::repeat_byte(64);
        let senders = BTreeSet::from([sender, ROUTER]);
        let decode = |rules: &ReceiptRules, last| {
            let logs = [
                transfer(Address::repeat_byte(1), 0),
                transfer(ROUTER, 1),
                transfer(Address::repeat_byte(2), 2),
                last,
            ];
            decode_logs(Chain::Base, rules, &logs, HOLDER, &senders)
        };
        let matched = transfer(sender, 3);
        let decoded = decode(&rules, matched.clone()).expect("matched even when also a sender");
        assert_eq!(
            decoded
                .proceeds
                .iter()
                .map(|p| &p.source)
                .collect::<Vec<_>>(),
            [&src("stake_1"), &src("stake_2"), &src("stake_64")]
        );
        assert_eq!(decoded.surplus.len(), 1);
        assert_eq!(
            decoded.surplus.first().map(|s| s.amount),
            Some(U256::from(6))
        );
        for bad in [
            transfer(GAUGE, 3),
            erc20_transfer_log(REWARD_TOKEN, sender, OTHER, U256::from(7), 3),
        ] {
            assert_eq!(
                decode(&rules, bad),
                Err(DecodeError::FilterMismatch {
                    event: "Transfer".into(),
                    log_index: 3,
                })
            );
        }
        let mut malformed = transfer(ROUTER, 3);
        malformed.data = Bytes::new();
        assert!(
            matches!(
                decode(&rules, malformed),
                Err(DecodeError::EventDecodeFailed { log_index: 3, .. })
            ),
            "validate swap data"
        );
        rules.yields.push(make_rule(64));
        assert_eq!(
            decode(&rules, matched),
            Err(DecodeError::AmbiguousYieldLog { log_index: 3 })
        );
    }

    #[test]
    fn receipt_decode_multi_candidate_transfer_indexed_fanout_and_large_surplus_parity() {
        let std_transfer =
            Event::parse("event Transfer(address indexed from, address indexed to, uint256 value)")
                .expect("valid");
        let mut yields = vec![
            make_transfer_yield_rule("xfer_gauge", REWARD_TOKEN, GAUGE, std_transfer.clone()),
            make_transfer_yield_rule("xfer_pool", REWARD_TOKEN, POOL_A, std_transfer.clone()),
        ];
        let mut logs = vec![
            erc20_transfer_log(REWARD_TOKEN, GAUGE, HOLDER, U256::from(100_u64), 1),
            erc20_transfer_log(REWARD_TOKEN, POOL_A, HOLDER, U256::from(200_u64), 2),
        ];
        for i in 0_u8..5 {
            let tok = Address::repeat_byte(0xc0_u8.saturating_add(i));
            yields.push(make_transfer_yield_rule(
                &format!("fanout_{i}"),
                tok,
                MANAGER,
                std_transfer.clone(),
            ));
            let base_idx = 10_u32.saturating_add(u32::from(i).saturating_mul(2));
            logs.push(erc20_transfer_log(
                tok,
                MANAGER,
                HOLDER,
                U256::from(50_u64),
                base_idx,
            ));
            logs.push(erc20_transfer_log(
                tok,
                MANAGER,
                HOLDER,
                U256::from(60_u64),
                base_idx.saturating_add(1),
            ));
        }

        let mut outputs = Vec::new();
        for i in 0_u8..5 {
            let tok = Address::repeat_byte(0xd0_u8.saturating_add(i));
            outputs.push(OutputRule {
                token: AssetId::erc20(Chain::Base, tok),
                to: HOLDER,
                bucket: BucketId(B256::repeat_byte(i.saturating_add(1))),
                enforced_min: U256::from(100_u64),
            });
            logs.push(erc20_transfer_log(
                tok,
                ROUTER,
                HOLDER,
                U256::from(100_u64.saturating_add(u64::from(i).saturating_add(1))),
                50_u32.saturating_add(u32::from(i)),
            ));
        }
        outputs.push(OutputRule {
            token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
            to: HOLDER,
            bucket: BucketId(B256::repeat_byte(0x99)),
            enforced_min: U256::from(50_u64),
        });

        let rules = ReceiptRules {
            binds: None,
            yields,
            outputs,
        };
        let senders = BTreeSet::from([ROUTER, GAUGE]);
        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &senders)
            .expect("indexed fanout + large booked set + large surplus must succeed");
        assert_eq!(
            decoded.proceeds.len(),
            12,
            "all 12 matched yield logs must book"
        );
        assert_eq!(
            decoded.surplus.len(),
            5,
            "only 5 unbooked output tokens yield surplus"
        );
        let mut prev_token: Option<AssetId> = None;
        for entry in &decoded.surplus {
            if let Some(prev) = prev_token {
                assert!(
                    prev < entry.token,
                    "surplus must stay in ascending AssetId order"
                );
            }
            prev_token = Some(entry.token);
        }
    }

    #[test]
    fn event_selector_zero_alloc_matches_alloy_across_types_tuples_and_long_stream_spill() {
        let signatures = [
            "event Transfer(address indexed from, address indexed to, uint256 value)",
            "event AliasCheck(uint a, int b, uint[] c, int[2] d, bytes32 e, string f)",
            "event NestedTuple((address,(uint,int[]),bytes32)[2] items, (uint256,address)[] pairs)",
            "event VeryLongEventNameForStreamingSigSinkSpillPastTwoHundredFiftySixBytes(address p0, uint256 p1, bytes32 p2, address p3, uint256 p4, bytes32 p5, address p6, uint256 p7, bytes32 p8, address p9, uint256 p10, bytes32 p11, address p12, uint256 p13, bytes32 p14, (address,uint256,bytes32)[] p15, (address,uint256,bytes32)[4] p16)",
        ];
        for sig in signatures {
            let ev = Event::parse(sig).expect("valid solidity event");
            assert_eq!(
                event_selector_zero_alloc(&ev),
                ev.selector(),
                "zero-alloc selector must match alloy Event::selector for {sig}"
            );
        }

        // Raw/unparsed `EventParam` types (fixed/ufixed, uncanonicalized uint/int, empty tuple)
        // must match `alloy_json_abi::Event::selector()` bit-for-bit.
        for raw_ty in [
            "ufixed128x18",
            "fixed128x18",
            "fixed",
            "ufixed",
            "uint",
            "int",
            "tuple",
            "tuple[]",
        ] {
            let raw_ev = Event {
                name: String::from("RawParamParity"),
                inputs: vec![EventParam {
                    name: String::from("val"),
                    ty: String::from(raw_ty),
                    indexed: false,
                    components: Vec::new(),
                    internal_type: None,
                }],
                anonymous: false,
            };
            assert_eq!(
                event_selector_zero_alloc(&raw_ev),
                raw_ev.selector(),
                "raw_ty={raw_ty}"
            );
        }

        // Additional ABI parity cases: nested tuples, empty tuple `()`, dynamic/fixed arrays,
        // `bytes`/`string`, deep recursion (`>= MAX_ABI_DEPTH`), and anonymous event struct.
        let extra_sigs = [
            "event DeepNested(((uint256,address[]),bytes32[3]) payload, uint256[2][] matrix, uint[3][] aliased, int[][4] signed_grid, bytes raw, string label, bool ok)",
            "event EmptyTupleCheck(() empty_one, ()[] empty_arr)",
        ];
        for sig in extra_sigs {
            let ev = Event::parse(sig).expect("valid solidity event");
            assert_eq!(event_selector_zero_alloc(&ev), ev.selector(), "sig={sig}");
        }

        // Depth >= MAX_ABI_DEPTH (18 nested tuples) exercises exact fallback to `Event::selector()`.
        let mut nested = Param {
            name: String::from("leaf"),
            ty: String::from("uint"),
            components: Vec::new(),
            internal_type: None,
        };
        for _ in 0..18 {
            nested = Param {
                name: String::from("wrap"),
                ty: String::from("tuple"),
                components: vec![nested],
                internal_type: None,
            };
        }
        let deep_ev = Event {
            name: String::from("DeepDepthFallback"),
            inputs: vec![EventParam {
                name: String::from("root"),
                ty: String::from("tuple"),
                indexed: false,
                components: vec![nested],
                internal_type: None,
            }],
            anonymous: true,
        };
        assert_eq!(event_selector_zero_alloc(&deep_ev), deep_ev.selector());
    }

    #[test]
    fn receipt_decode_lazy_invalid_spec_error_parity_and_forced_bloom_false_positive() {
        let valid_ev = Event::parse(
            "event ValidClaim(address indexed user, address indexed token, uint256 amount)",
        )
        .expect("valid event");
        let valid_topic = valid_ev.selector();

        // Rule with an invalid/unsupported ABI type (`bogus_custom_type`): baseline only surfaces
        // `EventDecodeFailed` when a log actually matches `(emitter, topic0)`.
        let invalid_ev = Event {
            name: String::from("BrokenYield"),
            inputs: vec![EventParam {
                name: String::from("bad"),
                ty: String::from("bogus_custom_type"),
                indexed: false,
                components: Vec::new(),
                internal_type: None,
            }],
            anonymous: false,
        };
        let invalid_topic = invalid_ev.selector();

        // Construct a noise topic sharing the EXACT 6 leading bytes of `invalid_topic` so
        // `TopicBloom::might_contain(invalid_topic)` is guaranteed `true` (forced Bloom FP!).
        let mut colliding_bytes = invalid_topic.0;
        if let Some(last) = colliding_bytes.last_mut() {
            *last ^= 0xFF;
        }
        let colliding_topic = B256::from(colliding_bytes);
        assert_ne!(colliding_topic, invalid_topic);

        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                YieldRule {
                    source: ResourceAddress::new("broken", None).expect("valid"),
                    policy: None,
                    emitters: BTreeMap::from([(GAUGE, GAUGE)]),
                    event: invalid_ev,
                    filter: Vec::new(),
                    asset_field: None,
                    amount_field: String::from("bad"),
                    native_alias: None,
                    program_assets: BTreeMap::new(),
                },
                YieldRule {
                    source: ResourceAddress::new("good", None).expect("valid"),
                    policy: None,
                    emitters: BTreeMap::from([(GAUGE, GAUGE)]),
                    event: valid_ev,
                    filter: vec![(String::from("user"), AbiValue::Address(HOLDER))],
                    asset_field: Some(String::from("token")),
                    amount_field: String::from("amount"),
                    native_alias: None,
                    program_assets: BTreeMap::new(),
                },
            ],
            outputs: Vec::new(),
        };

        // > 16 logs triggers `LogFilter::Large` + forced Bloom FP on `invalid_topic`; because no
        // log actually has `invalid_topic`, decode MUST succeed (exact baseline parity!).
        let mut logs = vec![
            DecodableLog {
                address: GAUGE,
                topics: vec![valid_topic, addr_topic(HOLDER), addr_topic(REWARD_TOKEN)],
                data: Bytes::copy_from_slice(&U256::from(777_u64).to_be_bytes::<32>()),
                log_index: 5,
                removed: false,
            },
            DecodableLog {
                address: GAUGE,
                topics: vec![colliding_topic],
                data: Bytes::new(),
                log_index: 6,
                removed: false,
            },
        ];
        for i in 0_u32..20 {
            logs.push(DecodableLog {
                address: POOL_A,
                topics: vec![B256::repeat_byte(u8::try_from(i).unwrap_or(0))],
                data: Bytes::new(),
                log_index: 20_u32.saturating_add(i),
                removed: false,
            });
        }
        let ok_decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new())
            .expect("unmatched invalid EventSpec with forced Bloom FP must not error");
        assert_eq!(ok_decoded.proceeds.len(), 1);
        assert_eq!(
            ok_decoded.proceeds.first().map(|p| p.amount),
            Some(U256::from(777_u64))
        );

        // Now add a log that ACTUALLY matches `(GAUGE, invalid_topic)`: MUST fail with exact
        // `DecodeError::EventDecodeFailed` on that log index.
        logs.push(DecodableLog {
            address: GAUGE,
            topics: vec![invalid_topic],
            data: Bytes::copy_from_slice(&[0_u8; 32]),
            log_index: 99,
            removed: false,
        });
        let err = decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new())
            .expect_err("matched invalid EventSpec must return EventDecodeFailed");
        assert!(matches!(
            err,
            DecodeError::EventDecodeFailed {
                ref event,
                log_index: 99,
                ..
            } if event == "BrokenYield"
        ));
    }

    #[test]
    fn receipt_decode_large_bloom_sorted_by_topic_and_wide_emitter_parity() {
        let mut yields = Vec::new();
        let mut logs = Vec::new();

        // 6 distinct active custom events -> triggers `ActiveYieldLookup::SortedByTopic`
        // (active.len() == 6 > 4, max_topic_group == 1 <= 4) plus 20 inactive rules and
        // > 16 logs so `LogFilter::Large` (with `LogAddressSet` + `TopicBloom`) is exercised.
        for idx in 0_u8..6 {
            let ev = Event::parse(&format!(
                "event DistinctYield{idx}(address indexed user, address indexed token, uint256 amount)"
            ))
            .expect("valid event");
            let topic = ev.selector();
            let emitter = Address::repeat_byte(0x40_u8.saturating_add(idx));
            let mut emitters = BTreeMap::new();
            emitters.insert(emitter, emitter);
            for extra in 0_u8..24 {
                let decoy = Address::repeat_byte(0x80_u8.saturating_add(extra));
                emitters.insert(decoy, decoy);
            }
            yields.push(YieldRule {
                source: ResourceAddress::new("dist", Some(&format!("d{idx}"))).expect("valid"),
                policy: None,
                emitters,
                event: ev,
                filter: vec![(String::from("user"), AbiValue::Address(HOLDER))],
                asset_field: Some(String::from("token")),
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            });
            logs.push(DecodableLog {
                address: emitter,
                topics: vec![topic, addr_topic(HOLDER), addr_topic(REWARD_TOKEN)],
                data: Bytes::copy_from_slice(
                    &U256::from(100_u64.saturating_add(u64::from(idx))).to_be_bytes::<32>(),
                ),
                log_index: u32::from(idx),
                removed: false,
            });
        }
        for inactive in 0_u8..20 {
            let ev = Event::parse(&format!(
                "event InactiveYield{inactive}(address indexed user, uint256 amount)"
            ))
            .expect("valid event");
            yields.push(YieldRule {
                source: ResourceAddress::new("inact", Some(&format!("i{inactive}")))
                    .expect("valid"),
                policy: None,
                emitters: BTreeMap::from([(
                    Address::repeat_byte(0x40),
                    Address::repeat_byte(0x40),
                )]),
                event: ev,
                filter: vec![(String::from("user"), AbiValue::Address(HOLDER))],
                asset_field: None,
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            });
        }

        let rules = ReceiptRules {
            binds: None,
            yields,
            outputs: Vec::new(),
        };
        let inline_decoded =
            decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new()).expect("inline");
        assert_eq!(inline_decoded.proceeds.len(), 6);

        // Append 24 noise logs with unique emitters & topics so `LogFilter::Large` + `HashSet` spill fire.
        for noise in 0_u8..24 {
            logs.push(DecodableLog {
                address: Address::repeat_byte(0xa0_u8.saturating_add(noise)),
                topics: vec![B256::repeat_byte(0xe0_u8.saturating_add(noise))],
                data: Bytes::new(),
                log_index: 100_u32.saturating_add(u32::from(noise)),
                removed: false,
            });
        }
        let large_decoded =
            decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new()).expect("large");
        assert_eq!(
            large_decoded, inline_decoded,
            "Large LogFilter + SortedByTopic must match Inline decode byte-for-byte"
        );
    }

    #[test]
    fn small_direct_yield_fast_path_matches_general_path_and_preserves_precedence() {
        // 1. Differential parity between `decode_yields_small` (R <= 8, E <= 8) and
        //    `decode_yields_general` across shared emitters, unmatched rules, empty topics,
        //    and > 32 unique noise contracts (forcing LogAddressSet spill to FastKeyHasher).
        let shared_emitter = Address::repeat_byte(0x11);
        let second_emitter = Address::repeat_byte(0x22);
        let ev_claim = Event::parse(
            "event RewardClaimed(address indexed user, address token, uint256 amount)",
        )
        .expect("valid event");
        let ev_other = Event::parse("event FeePaid(address indexed user, uint256 amount)")
            .expect("valid event");
        let topic_claim = ev_claim.selector();
        let topic_other = ev_other.selector();

        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                YieldRule {
                    source: ResourceAddress::new("vault", Some("v1")).expect("valid"),
                    policy: None,
                    emitters: BTreeMap::from([(shared_emitter, REWARD_TOKEN)]),
                    event: ev_claim,
                    filter: vec![(String::from("user"), AbiValue::Address(HOLDER))],
                    asset_field: Some(String::from("token")),
                    amount_field: String::from("amount"),
                    native_alias: None,
                    program_assets: BTreeMap::new(),
                },
                YieldRule {
                    source: ResourceAddress::new("vault", Some("v2")).expect("valid"),
                    policy: None,
                    emitters: BTreeMap::from([
                        (shared_emitter, REWARD_TOKEN),
                        (second_emitter, REWARD_TOKEN),
                    ]),
                    event: ev_other,
                    filter: vec![(String::from("user"), AbiValue::Address(HOLDER))],
                    asset_field: None,
                    amount_field: String::from("amount"),
                    native_alias: None,
                    program_assets: BTreeMap::new(),
                },
            ],
            outputs: Vec::new(),
        };

        let mut logs = vec![
            DecodableLog {
                address: shared_emitter,
                topics: Vec::new(), // empty topics on matching emitter must be ignored cleanly
                data: Bytes::new(),
                log_index: 0,
                removed: false,
            },
            DecodableLog {
                address: shared_emitter,
                topics: vec![topic_claim, addr_topic(HOLDER)],
                data: {
                    let mut d = Vec::with_capacity(64);
                    d.extend_from_slice(&addr_topic(REWARD_TOKEN).0);
                    d.extend_from_slice(&U256::from(777u64).to_be_bytes::<32>());
                    Bytes::from(d)
                },
                log_index: 1,
                removed: false,
            },
            DecodableLog {
                address: second_emitter,
                topics: vec![topic_other, addr_topic(HOLDER)],
                data: Bytes::copy_from_slice(&U256::from(333u64).to_be_bytes::<32>()),
                log_index: 2,
                removed: false,
            },
        ];
        // Add 48 unique noise contracts (> 32 inline cap) including identical low-byte patterns.
        for i in 0u8..48 {
            let mut raw = [0u8; 20];
            raw[0] = i;
            raw[19] = i & 3;
            logs.push(DecodableLog {
                address: Address::from(raw),
                topics: vec![B256::repeat_byte(0xc0u8.wrapping_add(i))],
                data: Bytes::new(),
                log_index: 10u32.saturating_add(u32::from(i)),
                removed: false,
            });
        }

        let senders = BTreeSet::new();
        let (fast_proceeds, _) =
            decode_yields_small(Chain::Base, &rules, &logs, &senders, BookingMode::Track)
                .expect("small fast path");
        let (gen_proceeds, _) =
            decode_yields_general(Chain::Base, &rules, &logs, &senders, BookingMode::Track)
                .expect("general path");
        assert_eq!(
            fast_proceeds, gen_proceeds,
            "small fast path must match general path byte-for-byte"
        );
        assert_eq!(fast_proceeds.len(), 2);
    }

    #[test]
    fn log_address_set_spill_and_error_precedence() {
        let senders = BTreeSet::new();
        // 1. AnonymousEvent error precedence holds even with empty logs and empty emitters.
        let mut anon_ev = Event::parse(
            "event RewardClaimed(address indexed user, address token, uint256 amount)",
        )
        .expect("valid event");
        anon_ev.anonymous = true;
        let anon_rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: ResourceAddress::new("anon", None).expect("valid"),
                policy: None,
                emitters: BTreeMap::new(),
                event: anon_ev,
                filter: Vec::new(),
                asset_field: None,
                amount_field: String::from("amount"),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: Vec::new(),
        };
        assert!(matches!(
            decode_logs(Chain::Base, &anon_rules, &[], HOLDER, &senders),
            Err(DecodeError::AnonymousEvent { .. })
        ));

        // 2. LogAddressSet open-addressed table + spill boundary (31, 32, 33, 64 unique addrs).
        let mut set = LogAddressSet::new();
        let mut expected = BTreeMap::new();
        for i in 0u8..64 {
            let mut raw = [0u8; 20];
            raw[0] = i;
            raw[10] = i.wrapping_mul(7);
            let addr = Address::from(raw);
            set.insert(addr, 128);
            set.insert(addr, 128); // duplicate must not inflate len
            expected.insert(addr, addr);
            assert_eq!(set.len(), usize::from(i).saturating_add(1));
            assert!(set.matches_any_emitter(&BTreeMap::from([(addr, addr)])));
        }
        let mut seen = 0usize;
        set.for_each_matching_emitter(&expected, |_| seen = seen.saturating_add(1));
        assert_eq!(seen, 64);

        // 3. Empty swap_senders still validates OutputRecipientMismatch before short-circuiting.
        let bad_output_rules = ReceiptRules {
            binds: None,
            yields: Vec::new(),
            outputs: vec![OutputRule {
                token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                to: Address::repeat_byte(0x99),
                bucket: BucketId(B256::repeat_byte(0x01)),
                enforced_min: U256::from(1u64),
            }],
        };
        assert!(matches!(
            decode_logs(Chain::Base, &bad_output_rules, &[], HOLDER, &senders),
            Err(DecodeError::OutputRecipientMismatch { .. })
        ));
    }
}
