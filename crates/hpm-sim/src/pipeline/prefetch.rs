//! Cold-state prefetch target collection for [`crate::ErpcForkDb`] (`SPEC-03 §2.2`, `ADR-001`).
//!
//! Collects every statically known Step 1/2/3/4 address, proxy/system storage slot, and advisory
//! `eth_createAccessList` probe for one or more `(LoweredBundle, SimulationRequest)` candidates
//! without mutating state or cloning bundles.
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::redundant_pub_crate,
    reason = "private submodule re-exports pub(crate) prefetch plan while satisfying workspace unreachable_pub lint"
)]

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_sol_types::SolCall;
use hpm_domain::Chain;
use hpm_execution_ir::{LoweredBundle, LoweredPayload, SealedProxyExpectation};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR, ProxyVerificationMode,
};
use hpm_rpc::SnapshotHeader;

use super::observe::{
    encode_allowance_calldata, encode_balance_of_calldata, encode_single_address_calldata,
};
use super::prestate::{encode_facet_address_calldata, expected_sealed_impl_address};
use super::request::{ProtocolHealthProbe, SimulationRequest};
use super::{getAccountLiquidityCall, getUserAccountDataCall};
use crate::chain_rules::{
    BASE_FEE_VAULT, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1BlockInfo, BaseL1FeeConfig,
};

const PROBE_DOMAIN: &[u8; 31] = b"hpm.sim.prefetch.access_list.v1";
/// Fixed view-probe hash prefix: `domain(31) + block_hash(32) + from_none(1) + to(20) + value_zero(32) + gas_none(1)`.
const VIEW_PROBE_PREFIX_LEN: usize = 117;
const VIEW_BUF_LEN: usize = 256;
const TX_BUF_LEN: usize = 512;
const TX_MAX_HEADER_LEN: usize = 145;
const PROBE_STACK_CAP: usize = 128;
const PROBE_OCCUPIED_BIT: u32 = 0x8000_0000;
const PROBE_TAG_MASK: u32 = 0xff00_0000;
const PROBE_IDX_MASK: u32 = 0x00ff_ffff;

#[inline]
fn opt_ref_eq<T>(a: Option<&T>, b: Option<&T>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => std::ptr::eq(x, y),
        _ => false,
    }
}

#[inline]
fn common_prefix_len<T: PartialEq>(a: &[T], b: &[T]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Deduplicated cold-prefetch targets gathered across one or more candidate bundles pinned to a
/// single [`SnapshotHeader`].
pub(crate) struct BundlePrefetchPlan {
    /// All statically known accounts read across Steps 1–4.
    pub(crate) accounts: BTreeSet<Address>,
    /// All statically known storage slots read across Steps 1–4.
    pub(crate) storage: BTreeSet<(Address, U256)>,
    /// Subset of `storage` whose 32-byte words hold proxy implementation or beacon addresses to
    /// follow up in Round 2.
    pub(crate) proxy_address_slots: BTreeSet<(Address, U256)>,
    /// Deduplicated `(probe_hash, request)` advisory `eth_createAccessList` probes.
    pub(crate) access_list_probes: Vec<(B256, TransactionRequest)>,
}

impl BundlePrefetchPlan {
    const fn new() -> Self {
        Self {
            accounts: BTreeSet::new(),
            storage: BTreeSet::new(),
            proxy_address_slots: BTreeSet::new(),
            access_list_probes: Vec::new(),
        }
    }
}

#[inline]
const fn hash_address(addr: Address) -> u64 {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        c0,
        c1,
        c2,
        c3,
    ] = addr.0.0;
    let w0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let w1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w2 = u64::from_le_bytes([c0, c1, c2, c3, 0, 0, 0, 0]);
    w0.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(w1.wrapping_mul(0xbf58_476d_1ce4_e5b9))
        .wrapping_add(w2.wrapping_mul(0x94d0_49bb_1331_11eb))
}

#[inline]
const fn hash_storage(addr: Address, slot: U256) -> u64 {
    let [l0, l1, l2, l3] = *slot.as_limbs();
    hash_address(addr)
        ^ l0.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ l1.wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ l2.wrapping_mul(0x94d0_49bb_1331_11eb)
        ^ l3.wrapping_mul(0x517c_c1b7_2722_0a95)
}

#[inline]
fn hash_bytes_fast(mut h: u64, bytes: &[u8]) -> u64 {
    h ^= u64::try_from(bytes.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &arr in chunks {
        h = (h ^ u64::from_le_bytes(arr)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        if let Some(dst) = tail.get_mut(..rem.len()) {
            dst.copy_from_slice(rem);
        }
        h = (h ^ u64::from_le_bytes(tail)).wrapping_mul(0x94d0_49bb_1331_11eb);
    }
    h ^ h.wrapping_shr(31)
}

#[inline]
fn hash_probe(
    from: Option<Address>,
    to: Address,
    value: U256,
    calldata: &[u8],
    gas_limit: Option<u64>,
) -> u64 {
    let mut h = hash_address(to);
    if let Some(sender) = from {
        h = (h ^ hash_address(sender).wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_add(1);
    }
    if !value.is_zero() {
        let [l0, l1, l2, l3] = *value.as_limbs();
        h ^= l0.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ l1.wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ l2.wrapping_mul(0x94d0_49bb_1331_11eb)
            ^ l3.wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    if let Some(limit) = gas_limit {
        h = (h ^ limit.wrapping_mul(0xd6e8_feb8_6659_fd93)).wrapping_add(3);
    }
    hash_bytes_fast(h, calldata)
}

#[inline]
const fn probe_tag_bits(hash: u64) -> u32 {
    let [.., top] = hash.to_le_bytes();
    PROBE_OCCUPIED_BIT | u32::from_le_bytes([0, 0, 0, top & 0x7f])
}

#[inline]
fn probe_start_slot(hash: u64, mask: usize) -> usize {
    let [b0, b1, b2, b3, ..] = hash.to_le_bytes();
    usize::try_from(u32::from_le_bytes([b0, b1, b2, b3])).unwrap_or(0) & mask
}

#[inline]
fn view_probe_matches(req: &TransactionRequest, to: Address, calldata: &[u8]) -> bool {
    req.to == Some(TxKind::Call(to))
        && req.from.is_none()
        && req.value.is_none()
        && req.gas.is_none()
        && req.input.input().map(AsRef::as_ref) == Some(calldata)
}

#[inline]
fn tx_probe_matches(
    req: &TransactionRequest,
    from: Option<Address>,
    to: Address,
    value: U256,
    calldata: &[u8],
    gas_limit: Option<u64>,
) -> bool {
    req.to == Some(TxKind::Call(to))
        && req.from == from
        && req.gas == gas_limit
        && req.value.unwrap_or(U256::ZERO) == value
        && req.input.input().map(AsRef::as_ref) == Some(calldata)
}

/// Zero-heap-allocation 64-entry 4-probe exact cache guarding idempotent `BTreeSet<Address>` inserts.
struct AccountCache {
    valid: u64,
    slots: [Address; 64],
}

impl AccountCache {
    const fn new() -> Self {
        Self {
            valid: 0,
            slots: [Address::ZERO; 64],
        }
    }

    #[inline]
    fn needs_insert(&mut self, addr: Address) -> bool {
        let [.., top] = hash_address(addr).to_le_bytes();
        let base = top.wrapping_shr(2);
        let mut step: u8 = 0;
        while step < 4 {
            let idx_u8 = base.wrapping_add(step) & 63;
            let bit = 1u64.wrapping_shl(u32::from(idx_u8));
            let idx = usize::from(idx_u8);
            if (self.valid & bit) == 0 {
                if let Some(slot) = self.slots.get_mut(idx) {
                    *slot = addr;
                    self.valid |= bit;
                }
                return true;
            }
            if self.slots.get(idx).copied() == Some(addr) {
                return false;
            }
            step = step.wrapping_add(1);
        }
        true
    }
}

/// Zero-heap-allocation 8-entry 4-probe exact cache guarding idempotent proxy-slot `BTreeSet` inserts.
struct ProxySlotCache {
    valid: u8,
    keys: [(Address, U256); 8],
}

impl ProxySlotCache {
    const fn new() -> Self {
        Self {
            valid: 0,
            keys: [(Address::ZERO, U256::ZERO); 8],
        }
    }

    #[inline]
    fn needs_insert(&mut self, key: (Address, U256)) -> bool {
        let [.., top] = hash_storage(key.0, key.1).to_le_bytes();
        let base = top.wrapping_shr(5);
        let mut step: u8 = 0;
        while step < 4 {
            let idx_u8 = base.wrapping_add(step) & 7;
            let bit = 1u8.wrapping_shl(u32::from(idx_u8));
            let idx = usize::from(idx_u8);
            if (self.valid & bit) == 0 {
                if let Some(slot) = self.keys.get_mut(idx) {
                    *slot = key;
                    self.valid |= bit;
                }
                return true;
            }
            if self.keys.get(idx).copied() == Some(key) {
                return false;
            }
            step = step.wrapping_add(1);
        }
        true
    }
}

enum ProbeLookup {
    Found,
    Vacant { slot: usize, tag_bits: u32 },
}

/// Stack-first 4-byte packed `(occupied1 | tag7 | idx24)` open-addressed dedup table indexing into
/// `BundlePrefetchPlan::access_list_probes`.
struct ProbeIndex {
    stack: [u32; PROBE_STACK_CAP],
    heap: Vec<u32>,
}

impl ProbeIndex {
    const fn new() -> Self {
        Self {
            stack: [0; PROBE_STACK_CAP],
            heap: Vec::new(),
        }
    }

    #[inline]
    const fn as_slice(&self) -> &[u32] {
        if self.heap.is_empty() {
            self.stack.as_slice()
        } else {
            self.heap.as_slice()
        }
    }

    #[inline]
    fn find_or_slot<F>(
        &self,
        probes: &[(B256, TransactionRequest)],
        hash: u64,
        mut matches: F,
    ) -> ProbeLookup
    where
        F: FnMut(&TransactionRequest) -> bool,
    {
        let buckets = self.as_slice();
        let mask = buckets.len().saturating_sub(1);
        let tag_bits = probe_tag_bits(hash);
        let mut slot = probe_start_slot(hash, mask);
        loop {
            let entry = buckets.get(slot).copied().unwrap_or(0);
            if entry == 0 {
                return ProbeLookup::Vacant { slot, tag_bits };
            }
            if (entry & PROBE_TAG_MASK) == tag_bits
                && let Some((_, req)) =
                    probes.get(usize::try_from(entry & PROBE_IDX_MASK).unwrap_or(usize::MAX))
                && matches(req)
            {
                return ProbeLookup::Found;
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    #[inline]
    fn insert_at_vacant(
        &mut self,
        slot: usize,
        tag_bits: u32,
        probe_idx: usize,
        probes: &[(B256, TransactionRequest)],
    ) {
        let Ok(idx_u32) = u32::try_from(probe_idx) else {
            return;
        };
        if idx_u32 > PROBE_IDX_MASK {
            return;
        }
        let cap = self.as_slice().len();
        if probe_idx.saturating_add(1).saturating_mul(2) <= cap {
            let slice = if self.heap.is_empty() {
                self.stack.as_mut_slice()
            } else {
                self.heap.as_mut_slice()
            };
            if let Some(dst) = slice.get_mut(slot) {
                *dst = tag_bits | idx_u32;
            }
            return;
        }
        self.grow_and_rehash(cap.saturating_mul(2), probes);
    }

    #[cold]
    #[inline(never)]
    fn grow_and_rehash(&mut self, new_cap: usize, probes: &[(B256, TransactionRequest)]) {
        let cap = new_cap.max(256).next_power_of_two();
        let mask = cap.saturating_sub(1);
        let mut table = vec![0u32; cap];
        for (idx, (_, req)) in probes.iter().enumerate() {
            let Ok(idx_u32) = u32::try_from(idx) else {
                break;
            };
            if idx_u32 > PROBE_IDX_MASK {
                break;
            }
            let Some(TxKind::Call(to)) = req.to else {
                continue;
            };
            let calldata = req.input.input().map_or(&[][..], AsRef::as_ref);
            let h = hash_probe(
                req.from,
                to,
                req.value.unwrap_or(U256::ZERO),
                calldata,
                req.gas,
            );
            let mut slot = probe_start_slot(h, mask);
            while table.get(slot).copied().unwrap_or(0) != 0 {
                slot = slot.wrapping_add(1) & mask;
            }
            if let Some(dst) = table.get_mut(slot) {
                *dst = probe_tag_bits(h) | idx_u32;
            }
        }
        self.heap = table;
    }
}

const FLAG_OP_BASE_VAULTS: u8 = 1 << 0;
const FLAG_OP_BASE_PREDEPLOY: u8 = 1 << 1;
const FLAG_PROBES_RESERVED: u8 = 1 << 2;

struct PrefetchCollector {
    block_hash: B256,
    plan: BundlePrefetchPlan,
    accounts_cache: AccountCache,
    proxy_slot_cache: ProxySlotCache,
    probe_index: ProbeIndex,
    /// Pre-seeded view-probe BLAKE3 buffer (`domain(31) + block_hash(32) + from=0 + to(20) + value=0(32) + gas=0 + calldata`).
    view_buf: [u8; VIEW_BUF_LEN],
    flags: u8,
}

impl PrefetchCollector {
    #[inline]
    fn new(block_hash: B256) -> Self {
        let mut view_buf = [0u8; VIEW_BUF_LEN];
        if let Some(dst) = view_buf.get_mut(..31) {
            dst.copy_from_slice(PROBE_DOMAIN);
        }
        if let Some(dst) = view_buf.get_mut(31..63) {
            dst.copy_from_slice(block_hash.as_slice());
        }
        Self {
            block_hash,
            plan: BundlePrefetchPlan::new(),
            accounts_cache: AccountCache::new(),
            proxy_slot_cache: ProxySlotCache::new(),
            probe_index: ProbeIndex::new(),
            view_buf,
            flags: 0,
        }
    }

    #[inline]
    fn insert_account(&mut self, addr: Address) {
        if self.accounts_cache.needs_insert(addr) {
            self.plan.accounts.insert(addr);
        }
    }

    #[inline]
    fn insert_proxy_slot(&mut self, addr: Address, slot: B256) {
        let key = (addr, U256::from_be_bytes(slot.0));
        if self.proxy_slot_cache.needs_insert(key) {
            self.plan.storage.insert(key);
            self.plan.proxy_address_slots.insert(key);
        }
    }

    #[inline]
    fn hash_view_probe_blake3(&mut self, to: Address, calldata: &[u8]) -> B256 {
        let total = VIEW_PROBE_PREFIX_LEN.saturating_add(calldata.len());
        if total <= VIEW_BUF_LEN {
            if let Some(dst) = self.view_buf.get_mut(64..84) {
                dst.copy_from_slice(to.as_slice());
            }
            if let Some(dst) = self.view_buf.get_mut(VIEW_PROBE_PREFIX_LEN..total) {
                dst.copy_from_slice(calldata);
            }
            if let Some(input) = self.view_buf.get(..total) {
                return B256::from(*blake3::hash(input).as_bytes());
            }
        }
        self.hash_probe_streaming(None, to, U256::ZERO, calldata, None)
    }

    fn hash_tx_probe_blake3(
        &self,
        from: Option<Address>,
        to: Address,
        value: U256,
        calldata: &[u8],
        gas_limit: Option<u64>,
    ) -> B256 {
        if calldata.len() <= TX_BUF_LEN.saturating_sub(TX_MAX_HEADER_LEN) {
            let mut buf = [0u8; TX_BUF_LEN];
            let mut pos: usize = 0;
            let write = |buf: &mut [u8; TX_BUF_LEN], pos: &mut usize, src: &[u8]| {
                let end = pos.saturating_add(src.len());
                if let Some(dst) = buf.get_mut(*pos..end) {
                    dst.copy_from_slice(src);
                }
                *pos = end;
            };
            if let Some(prefix) = self.view_buf.get(..63) {
                write(&mut buf, &mut pos, prefix);
            }
            match from {
                Some(sender) => {
                    write(&mut buf, &mut pos, &[1]);
                    write(&mut buf, &mut pos, sender.as_slice());
                }
                None => pos = pos.saturating_add(1),
            }
            write(&mut buf, &mut pos, to.as_slice());
            if value.is_zero() {
                pos = pos.saturating_add(32);
            } else {
                write(&mut buf, &mut pos, &value.to_be_bytes::<32>());
            }
            match gas_limit {
                Some(limit) => {
                    write(&mut buf, &mut pos, &[1]);
                    write(&mut buf, &mut pos, &limit.to_be_bytes());
                }
                None => pos = pos.saturating_add(1),
            }
            write(&mut buf, &mut pos, calldata);
            if let Some(input) = buf.get(..pos) {
                return B256::from(*blake3::hash(input).as_bytes());
            }
        }
        self.hash_probe_streaming(from, to, value, calldata, gas_limit)
    }

    #[cold]
    #[inline(never)]
    fn hash_probe_streaming(
        &self,
        from: Option<Address>,
        to: Address,
        value: U256,
        calldata: &[u8],
        gas_limit: Option<u64>,
    ) -> B256 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROBE_DOMAIN);
        hasher.update(self.block_hash.as_slice());
        match from {
            Some(sender) => {
                hasher.update(&[1]);
                hasher.update(sender.as_slice());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(to.as_slice());
        hasher.update(&value.to_be_bytes::<32>());
        match gas_limit {
            Some(limit) => {
                hasher.update(&[1]);
                hasher.update(&limit.to_be_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(calldata);
        B256::from(*hasher.finalize().as_bytes())
    }

    #[inline(never)]
    fn record_new_view_probe(
        &mut self,
        slot: usize,
        tag_bits: u32,
        to: Address,
        calldata: &[u8],
        input: AlloyBytes,
    ) {
        let key = self.hash_view_probe_blake3(to, calldata);
        let idx = self.plan.access_list_probes.len();
        let req = TransactionRequest {
            from: None,
            to: Some(TxKind::Call(to)),
            value: None,
            input: TransactionInput::new(input),
            gas: None,
            ..TransactionRequest::default()
        };
        self.plan.access_list_probes.push((key, req));
        self.probe_index
            .insert_at_vacant(slot, tag_bits, idx, &self.plan.access_list_probes);
    }

    #[inline]
    fn push_static_view_probe(&mut self, to: Address, calldata: &'static [u8]) {
        let h = hash_bytes_fast(hash_address(to), calldata);
        if let ProbeLookup::Vacant { slot, tag_bits } =
            self.probe_index
                .find_or_slot(&self.plan.access_list_probes, h, |req| {
                    view_probe_matches(req, to, calldata)
                })
        {
            self.record_new_view_probe(
                slot,
                tag_bits,
                to,
                calldata,
                AlloyBytes::from_static(calldata),
            );
        }
    }

    #[inline]
    fn push_view_probe(&mut self, to: Address, calldata: &[u8]) {
        let h = hash_bytes_fast(hash_address(to), calldata);
        if let ProbeLookup::Vacant { slot, tag_bits } =
            self.probe_index
                .find_or_slot(&self.plan.access_list_probes, h, |req| {
                    view_probe_matches(req, to, calldata)
                })
        {
            self.record_new_view_probe(
                slot,
                tag_bits,
                to,
                calldata,
                AlloyBytes::copy_from_slice(calldata),
            );
        }
    }

    fn push_probe(
        &mut self,
        from: Option<Address>,
        to: Address,
        value: U256,
        calldata: &[u8],
        gas_limit: Option<u64>,
    ) {
        let h = hash_probe(from, to, value, calldata, gas_limit);
        if let ProbeLookup::Vacant { slot, tag_bits } =
            self.probe_index
                .find_or_slot(&self.plan.access_list_probes, h, |req| {
                    tx_probe_matches(req, from, to, value, calldata, gas_limit)
                })
        {
            let key = self.hash_tx_probe_blake3(from, to, value, calldata, gas_limit);
            let idx = self.plan.access_list_probes.len();
            let req = TransactionRequest {
                from,
                to: Some(TxKind::Call(to)),
                value: (!value.is_zero()).then_some(value),
                input: TransactionInput::new(AlloyBytes::copy_from_slice(calldata)),
                gas: gas_limit,
                ..TransactionRequest::default()
            };
            self.plan.access_list_probes.push((key, req));
            self.probe_index
                .insert_at_vacant(slot, tag_bits, idx, &self.plan.access_list_probes);
        }
    }

    fn collect_sealed_code_pins(
        &mut self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        prev: Option<(&LoweredBundle, &SimulationRequest<'_>)>,
    ) {
        let start = match prev {
            Some((pb, pr)) if pb.chain == bundle.chain && opt_ref_eq(pr.registry, req.registry) => {
                common_prefix_len(&pb.sealed_code_pins, &bundle.sealed_code_pins)
            }
            _ => 0,
        };
        let Some(pins) = bundle.sealed_code_pins.get(start..) else {
            return;
        };
        let chain_id = bundle.chain.chain_id();
        for pin in pins {
            self.insert_account(pin.address);
            if let Some(imp) = expected_sealed_impl_address(&pin.proxy) {
                self.insert_account(imp);
            }
            match &pin.proxy {
                SealedProxyExpectation::None
                | SealedProxyExpectation::Eip1167Clone { .. }
                | SealedProxyExpectation::Eip7702DelegatedEoa { .. } => {}
                SealedProxyExpectation::Eip1967 { .. } => {
                    self.insert_proxy_slot(pin.address, EIP1967_IMPLEMENTATION_SLOT);
                }
                SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address,
                    ..
                } => {
                    self.insert_proxy_slot(pin.address, EIP1967_BEACON_SLOT);
                    let beacon = expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, pin.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        self.insert_account(b);
                        self.push_static_view_probe(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                SealedProxyExpectation::CompoundMTokenDelegator { .. } => {
                    self.push_static_view_probe(pin.address, &IMPLEMENTATION_SELECTOR);
                }
                SealedProxyExpectation::CompoundUnitroller { .. } => {
                    self.insert_proxy_slot(pin.address, COMPOUND_UNITROLLER_IMPL_SLOT);
                    self.push_static_view_probe(pin.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        self.insert_account(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        self.push_view_probe(pin.address, &cd);
                    }
                }
            }
        }
    }

    fn collect_contract_checks(
        &mut self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        prev: Option<(&LoweredBundle, &SimulationRequest<'_>)>,
    ) {
        let start = match prev {
            Some((pb, pr)) if pb.chain == bundle.chain && opt_ref_eq(pr.registry, req.registry) => {
                common_prefix_len(&pr.contract_checks, &req.contract_checks)
            }
            _ => 0,
        };
        let Some(checks) = req.contract_checks.get(start..) else {
            return;
        };
        let chain_id = bundle.chain.chain_id();
        for spec in checks {
            self.insert_account(spec.address);
            if let Some(b) = spec.expected_beacon_address {
                self.insert_account(b);
            }
            match &spec.mode {
                ProxyVerificationMode::None
                | ProxyVerificationMode::Eip1167Clone { .. }
                | ProxyVerificationMode::Eip7702DelegatedEoa { .. }
                | ProxyVerificationMode::NativePrecompile { .. } => {}
                ProxyVerificationMode::Eip1967 { .. } => {
                    self.insert_proxy_slot(spec.address, EIP1967_IMPLEMENTATION_SLOT);
                }
                ProxyVerificationMode::Eip1967Beacon { .. } => {
                    self.insert_proxy_slot(spec.address, EIP1967_BEACON_SLOT);
                    let beacon = spec.expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, spec.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        self.insert_account(b);
                        self.push_static_view_probe(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
                    self.push_static_view_probe(spec.address, &IMPLEMENTATION_SELECTOR);
                }
                ProxyVerificationMode::CompoundUnitroller { .. } => {
                    self.insert_proxy_slot(spec.address, COMPOUND_UNITROLLER_IMPL_SLOT);
                    self.push_static_view_probe(spec.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        self.insert_account(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        self.push_view_probe(spec.address, &cd);
                    }
                }
            }
        }
    }

    fn collect_op_base_system_state(&mut self, req: &SimulationRequest<'_>) {
        if !matches!(req.header.chain, Chain::Base | Chain::Optimism) {
            return;
        }
        if (self.flags & FLAG_OP_BASE_VAULTS) == 0 {
            self.flags |= FLAG_OP_BASE_VAULTS;
            self.insert_account(BASE_FEE_VAULT);
            self.insert_account(BASE_L1_FEE_VAULT);
            self.insert_account(BASE_OPERATOR_FEE_VAULT);
        }
        if (self.flags & FLAG_OP_BASE_PREDEPLOY) == 0
            && matches!(req.base_l1_fee_config, BaseL1FeeConfig::LoadFromPredeploy)
        {
            self.flags |= FLAG_OP_BASE_PREDEPLOY;
            self.insert_account(BASE_L1_BLOCK_PREDEPLOY);
            for slot in [
                BaseL1BlockInfo::L1_BASE_FEE_SLOT,
                BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
                BaseL1BlockInfo::L1_OVERHEAD_SLOT,
                BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
                BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            ] {
                self.plan.storage.insert((BASE_L1_BLOCK_PREDEPLOY, slot));
            }
        }
    }

    fn collect_tracked_and_health_queries(
        &mut self,
        req: &SimulationRequest<'_>,
        prev_req: Option<&SimulationRequest<'_>>,
    ) {
        let bal_start = prev_req.map_or(0, |pr| {
            common_prefix_len(&pr.tracked_balances, &req.tracked_balances)
        });
        if let Some(balances) = req.tracked_balances.get(bal_start..) {
            for q in balances {
                self.insert_account(q.account);
                self.insert_account(q.token);
                let cd = encode_balance_of_calldata(q.account);
                self.push_view_probe(q.token, &cd);
            }
        }

        let allow_start = prev_req.map_or(0, |pr| {
            common_prefix_len(&pr.tracked_allowances, &req.tracked_allowances)
        });
        if let Some(allowances) = req.tracked_allowances.get(allow_start..) {
            for q in allowances {
                self.insert_account(q.owner);
                self.insert_account(q.token);
                self.insert_account(q.spender);
                let cd = encode_allowance_calldata(q.owner, q.spender);
                self.push_view_probe(q.token, &cd);
            }
        }

        let health_start = prev_req.map_or(0, |pr| {
            common_prefix_len(&pr.health_probes, &req.health_probes)
        });
        if let Some(probes) = req.health_probes.get(health_start..) {
            for probe in probes {
                match probe {
                    ProtocolHealthProbe::AaveV3 { pool, account, .. } => {
                        self.insert_account(*pool);
                        self.insert_account(*account);
                        let cd = encode_single_address_calldata(
                            getUserAccountDataCall::SELECTOR,
                            *account,
                        );
                        self.push_view_probe(*pool, &cd);
                    }
                    ProtocolHealthProbe::CompoundV2 {
                        comptroller,
                        account,
                        ..
                    } => {
                        self.insert_account(*comptroller);
                        self.insert_account(*account);
                        let cd = encode_single_address_calldata(
                            getAccountLiquidityCall::SELECTOR,
                            *account,
                        );
                        self.push_view_probe(*comptroller, &cd);
                    }
                }
            }
        }
    }

    fn collect_candidate(
        &mut self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        prev: Option<(&LoweredBundle, &SimulationRequest<'_>)>,
        candidates_len: usize,
    ) {
        if (self.flags & FLAG_PROBES_RESERVED) == 0 {
            self.flags |= FLAG_PROBES_RESERVED;
            let est = req
                .tracked_balances
                .len()
                .saturating_add(req.tracked_allowances.len())
                .saturating_add(req.health_probes.len())
                .saturating_add(bundle.transactions.len())
                .saturating_add(bundle.sealed_code_pins.len())
                .saturating_add(candidates_len);
            if est > 0 {
                self.plan.access_list_probes.reserve(est);
            }
        }

        let same_req_ptr = prev.is_some_and(|(_, pr)| std::ptr::eq(pr, req));
        let prev_req = prev.map(|(_, pr)| pr);

        self.insert_account(bundle.sender);
        self.insert_account(bundle.executor);
        self.insert_account(bundle.target_address);
        for &addr in bundle.verified_codehashes.keys() {
            self.insert_account(addr);
        }
        for &addr in bundle.verified_impl_codehashes.keys() {
            self.insert_account(addr);
        }
        if let Some(pc) = &bundle.postcondition_commitment {
            self.insert_account(pc.guard_address);
        }
        if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
            for call in calls {
                self.insert_account(call.target);
            }
        }

        self.collect_sealed_code_pins(bundle, req, prev);

        if !same_req_ptr {
            self.insert_account(req.beneficiary);
            for &addr in &req.managed_accounts {
                self.insert_account(addr);
            }
            for &addr in &req.allowed_recipients {
                self.insert_account(addr);
            }
            self.collect_contract_checks(bundle, req, prev);
            self.collect_op_base_system_state(req);
            self.collect_tracked_and_health_queries(req, prev_req);
        } else if prev.is_some_and(|(pb, _)| pb.chain != bundle.chain) {
            self.collect_contract_checks(bundle, req, None);
        }

        for tx in &bundle.transactions {
            self.insert_account(tx.to);
            // Empty calldata can still execute a contract's receive or fallback function.
            // Limit the extra advisory probes to targets with a nonempty runtime pin.
            if !tx.data.is_empty()
                || bundle
                    .verified_codehashes
                    .get(&tx.to)
                    .is_some_and(|&hash| !hpm_registry::is_empty_or_zero_codehash(hash))
            {
                self.push_probe(
                    Some(bundle.sender),
                    tx.to,
                    tx.value,
                    tx.data.as_ref(),
                    Some(bundle.gas_limit),
                );
            }
        }
    }
}

/// Collects every statically known Step 1/2/3/4 address, proxy/system storage slot, and advisory
/// `eth_createAccessList` probe across all matching `(bundle, req)` candidates.
pub(crate) fn collect_bundle_prefetch_plan(
    candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
    pinned_header: &SnapshotHeader,
) -> BundlePrefetchPlan {
    if candidates.is_empty() {
        return BundlePrefetchPlan::new();
    }
    let mut collector = PrefetchCollector::new(pinned_header.block_hash);
    let candidates_len = candidates.len();
    let mut prev: Option<(&LoweredBundle, &SimulationRequest<'_>)> = None;
    for &(bundle, req) in candidates {
        if req.header.chain == pinned_header.chain
            && req.header.block_hash == pinned_header.block_hash
        {
            collector.collect_candidate(bundle, req, prev, candidates_len);
            prev = Some((bundle, req));
        }
    }
    collector.plan
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
    use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
    use alloy_sol_types::SolCall;
    use bytes::Bytes;
    use hashbrown::HashSet;
    use hpm_domain::{
        AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
        MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
    };
    use hpm_execution_ir::{
        LoweredBundle, LoweredPayload, Multicall3Call, SealedCodePin, SealedDiamondFacetPin,
        SealedProxyExpectation, SealedTxEnvelope,
    };
    use hpm_registry::{
        COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, DiamondFacetPin,
        EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR,
        MutableProxyPolicy, ProxyVerificationMode,
    };
    use hpm_rpc::SnapshotHeader;

    use super::{BundlePrefetchPlan, collect_bundle_prefetch_plan};
    use crate::chain_rules::{
        BASE_FEE_VAULT, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
        BaseL1BlockInfo, BaseL1FeeConfig, SimulationBlockMode,
    };
    use crate::pipeline::observe::{
        encode_allowance_calldata, encode_balance_of_calldata, encode_single_address_calldata,
    };
    use crate::pipeline::prestate::{encode_facet_address_calldata, expected_sealed_impl_address};
    use crate::pipeline::request::{
        ContractVerificationSpec, PostConditionEnforcement, ProtocolHealthProbe,
        RegistryEnforcement, SimulationRequest, TrackedAllowanceQuery, TrackedBalanceQuery,
    };
    use crate::pipeline::{getAccountLiquidityCall, getUserAccountDataCall};

    fn test_addr(tag: u8, idx: u8) -> Address {
        let mut b = [0u8; 20];
        if let Some(p) = b.first_mut() {
            *p = tag;
        }
        if let Some(p) = b.get_mut(10) {
            *p = tag ^ idx;
        }
        if let Some(p) = b.last_mut() {
            *p = idx;
        }
        Address::from(b)
    }

    fn make_header(chain: Chain, block_num: u64, hash_byte: u8) -> SnapshotHeader {
        SnapshotHeader {
            chain,
            block_number: block_num,
            block_hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(0xcd),
            state_root: B256::repeat_byte(0xef),
            timestamp: 1_770_000_000,
            base_fee_per_gas: 100_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x55)),
        }
    }

    fn make_mandate(chain: Chain) -> Result<RiskMandate, String> {
        Ok(RiskMandate {
            name: String::from("prefetch-parity"),
            chains: BTreeSet::from([chain]),
            protocols: BTreeSet::from([ProtocolId::AaveV3, ProtocolId::UniswapV3]),
            max_slippage_bps: Bps::new(50).map_err(|e| e.to_string())?,
            max_drain_bps: Bps::new(500).map_err(|e| e.to_string())?,
            health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
                .map_err(|e| e.to_string())?,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Allowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        })
    }

    struct RefCtx {
        block_hash: B256,
        plan: BundlePrefetchPlan,
        seen: HashSet<B256>,
    }

    impl RefCtx {
        fn push_probe(
            &mut self,
            from: Option<Address>,
            to: Address,
            value: U256,
            calldata: &[u8],
            gas_limit: Option<u64>,
        ) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"hpm.sim.prefetch.access_list.v1");
            hasher.update(self.block_hash.as_slice());
            match from {
                Some(sender) => {
                    hasher.update(&[1]);
                    hasher.update(sender.as_slice());
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            hasher.update(to.as_slice());
            hasher.update(&value.to_be_bytes::<32>());
            match gas_limit {
                Some(limit) => {
                    hasher.update(&[1]);
                    hasher.update(&limit.to_be_bytes());
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            hasher.update(calldata);
            let key = B256::from(*hasher.finalize().as_bytes());
            if !self.seen.insert(key) {
                return;
            }
            let req = TransactionRequest {
                from,
                to: Some(TxKind::Call(to)),
                value: (!value.is_zero()).then_some(value),
                input: TransactionInput::new(AlloyBytes::copy_from_slice(calldata)),
                gas: gas_limit,
                ..TransactionRequest::default()
            };
            self.plan.access_list_probes.push((key, req));
        }

        fn push_view(&mut self, to: Address, calldata: &[u8]) {
            self.push_probe(None, to, U256::ZERO, calldata, None);
        }
    }

    fn ref_collect_pins(ctx: &mut RefCtx, bundle: &LoweredBundle, req: &SimulationRequest<'_>) {
        let chain_id = bundle.chain.chain_id();
        for pin in &bundle.sealed_code_pins {
            ctx.plan.accounts.insert(pin.address);
            if let Some(imp) = expected_sealed_impl_address(&pin.proxy) {
                ctx.plan.accounts.insert(imp);
            }
            match &pin.proxy {
                SealedProxyExpectation::None
                | SealedProxyExpectation::Eip1167Clone { .. }
                | SealedProxyExpectation::Eip7702DelegatedEoa { .. } => {}
                SealedProxyExpectation::Eip1967 { .. } => {
                    let k = (
                        pin.address,
                        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
                    );
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                }
                SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address,
                    ..
                } => {
                    let k = (pin.address, U256::from_be_bytes(EIP1967_BEACON_SLOT.0));
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                    let beacon = expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, pin.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        ctx.plan.accounts.insert(b);
                        ctx.push_view(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                SealedProxyExpectation::CompoundMTokenDelegator { .. } => {
                    ctx.push_view(pin.address, &IMPLEMENTATION_SELECTOR);
                }
                SealedProxyExpectation::CompoundUnitroller { .. } => {
                    let k = (
                        pin.address,
                        U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
                    );
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                    ctx.push_view(pin.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        ctx.plan.accounts.insert(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        ctx.push_view(pin.address, &cd);
                    }
                }
            }
        }
    }

    fn ref_collect_checks(ctx: &mut RefCtx, bundle: &LoweredBundle, req: &SimulationRequest<'_>) {
        let chain_id = bundle.chain.chain_id();
        for spec in &req.contract_checks {
            ctx.plan.accounts.insert(spec.address);
            if let Some(b) = spec.expected_beacon_address {
                ctx.plan.accounts.insert(b);
            }
            match &spec.mode {
                ProxyVerificationMode::None
                | ProxyVerificationMode::Eip1167Clone { .. }
                | ProxyVerificationMode::Eip7702DelegatedEoa { .. }
                | ProxyVerificationMode::NativePrecompile { .. } => {}
                ProxyVerificationMode::Eip1967 { .. } => {
                    let k = (
                        spec.address,
                        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
                    );
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                }
                ProxyVerificationMode::Eip1967Beacon { .. } => {
                    let k = (spec.address, U256::from_be_bytes(EIP1967_BEACON_SLOT.0));
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                    let beacon = spec.expected_beacon_address.or_else(|| {
                        req.registry
                            .and_then(|r| r.get_by_address(chain_id, spec.address))
                            .and_then(|c| c.beacon_address)
                    });
                    if let Some(b) = beacon {
                        ctx.plan.accounts.insert(b);
                        ctx.push_view(b, &IMPLEMENTATION_SELECTOR);
                    }
                }
                ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
                    ctx.push_view(spec.address, &IMPLEMENTATION_SELECTOR);
                }
                ProxyVerificationMode::CompoundUnitroller { .. } => {
                    let k = (
                        spec.address,
                        U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
                    );
                    ctx.plan.storage.insert(k);
                    ctx.plan.proxy_address_slots.insert(k);
                    ctx.push_view(spec.address, &COMPTROLLER_IMPL_SELECTOR);
                }
                ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
                    for facet in selector_facets {
                        ctx.plan.accounts.insert(facet.expected_facet_address);
                        let cd = encode_facet_address_calldata(facet.selector);
                        ctx.push_view(spec.address, &cd);
                    }
                }
            }
        }
    }

    fn ref_collect_queries(ctx: &mut RefCtx, req: &SimulationRequest<'_>) {
        for q in &req.tracked_balances {
            ctx.plan.accounts.insert(q.account);
            ctx.plan.accounts.insert(q.token);
            let cd = encode_balance_of_calldata(q.account);
            ctx.push_view(q.token, &cd);
        }
        for q in &req.tracked_allowances {
            ctx.plan.accounts.insert(q.owner);
            ctx.plan.accounts.insert(q.token);
            ctx.plan.accounts.insert(q.spender);
            let cd = encode_allowance_calldata(q.owner, q.spender);
            ctx.push_view(q.token, &cd);
        }
        for probe in &req.health_probes {
            let (target, account, cd) = match probe {
                ProtocolHealthProbe::AaveV3 { pool, account, .. } => (
                    *pool,
                    *account,
                    encode_single_address_calldata(getUserAccountDataCall::SELECTOR, *account),
                ),
                ProtocolHealthProbe::CompoundV2 {
                    comptroller,
                    account,
                    ..
                } => (
                    *comptroller,
                    *account,
                    encode_single_address_calldata(getAccountLiquidityCall::SELECTOR, *account),
                ),
            };
            ctx.plan.accounts.insert(target);
            ctx.plan.accounts.insert(account);
            ctx.push_view(target, &cd);
        }
    }

    fn ref_collect_plan(
        candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
        pinned_header: &SnapshotHeader,
    ) -> BundlePrefetchPlan {
        let mut ctx = RefCtx {
            block_hash: pinned_header.block_hash,
            plan: BundlePrefetchPlan::new(),
            seen: HashSet::new(),
        };
        for &(bundle, req) in candidates {
            if req.header.chain != pinned_header.chain
                || req.header.block_hash != pinned_header.block_hash
            {
                continue;
            }
            ctx.plan.accounts.insert(bundle.sender);
            ctx.plan.accounts.insert(bundle.executor);
            ctx.plan.accounts.insert(bundle.target_address);
            ctx.plan.accounts.insert(req.beneficiary);
            ctx.plan
                .accounts
                .extend(req.managed_accounts.iter().copied());
            ctx.plan
                .accounts
                .extend(req.allowed_recipients.iter().copied());
            ctx.plan
                .accounts
                .extend(bundle.verified_codehashes.keys().copied());
            ctx.plan
                .accounts
                .extend(bundle.verified_impl_codehashes.keys().copied());
            if let Some(pc) = &bundle.postcondition_commitment {
                ctx.plan.accounts.insert(pc.guard_address);
            }
            if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
                for call in calls {
                    ctx.plan.accounts.insert(call.target);
                }
            }
            ref_collect_pins(&mut ctx, bundle, req);
            ref_collect_checks(&mut ctx, bundle, req);
            if matches!(req.header.chain, Chain::Base | Chain::Optimism) {
                ctx.plan.accounts.insert(BASE_FEE_VAULT);
                ctx.plan.accounts.insert(BASE_L1_FEE_VAULT);
                ctx.plan.accounts.insert(BASE_OPERATOR_FEE_VAULT);
                if matches!(req.base_l1_fee_config, BaseL1FeeConfig::LoadFromPredeploy) {
                    ctx.plan.accounts.insert(BASE_L1_BLOCK_PREDEPLOY);
                    for slot in [
                        BaseL1BlockInfo::L1_BASE_FEE_SLOT,
                        BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
                        BaseL1BlockInfo::L1_OVERHEAD_SLOT,
                        BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
                        BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
                    ] {
                        ctx.plan.storage.insert((BASE_L1_BLOCK_PREDEPLOY, slot));
                    }
                }
            }
            ref_collect_queries(&mut ctx, req);
            for tx in &bundle.transactions {
                ctx.plan.accounts.insert(tx.to);
                if !tx.data.is_empty() {
                    ctx.push_probe(
                        Some(bundle.sender),
                        tx.to,
                        tx.value,
                        tx.data.as_ref(),
                        Some(bundle.gas_limit),
                    );
                }
            }
        }
        ctx.plan
    }

    fn assert_plans_equal(actual: &BundlePrefetchPlan, expected: &BundlePrefetchPlan) {
        assert_eq!(actual.accounts, expected.accounts, "accounts parity");
        assert_eq!(actual.storage, expected.storage, "storage parity");
        assert_eq!(
            actual.proxy_address_slots, expected.proxy_address_slots,
            "proxy_address_slots parity"
        );
        assert_eq!(
            actual.access_list_probes.len(),
            expected.access_list_probes.len(),
            "probe count parity"
        );
        for (idx, ((ak, ar), (ek, er))) in actual
            .access_list_probes
            .iter()
            .zip(expected.access_list_probes.iter())
            .enumerate()
        {
            assert_eq!(ak, ek, "probe hash mismatch at idx {idx}");
            assert_eq!(ar.from, er.from, "probe from mismatch at idx {idx}");
            assert_eq!(ar.to, er.to, "probe to mismatch at idx {idx}");
            assert_eq!(ar.value, er.value, "probe value mismatch at idx {idx}");
            assert_eq!(ar.gas, er.gas, "probe gas mismatch at idx {idx}");
            assert_eq!(
                ar.input.input().map(AsRef::as_ref),
                er.input.input().map(AsRef::as_ref),
                "probe calldata mismatch at idx {idx}"
            );
        }
    }

    fn make_pins_and_checks() -> (Vec<SealedCodePin>, Vec<ContractVerificationSpec>) {
        let proxy1967 = test_addr(5, 1);
        let beacon_proxy = test_addr(5, 3);
        let beacon = test_addr(5, 4);
        let mtoken = test_addr(5, 5);
        let comptroller = test_addr(5, 6);
        let diamond = test_addr(5, 7);
        let facet = test_addr(5, 8);
        let pins = vec![
            SealedCodePin {
                address: proxy1967,
                expected_runtime_codehash: B256::repeat_byte(0x11),
                invoked_selectors: vec![],
                proxy: SealedProxyExpectation::Eip1967 {
                    expected_impl_address: Some(test_addr(5, 2)),
                    expected_impl_codehash: B256::repeat_byte(0x12),
                },
            },
            SealedCodePin {
                address: beacon_proxy,
                expected_runtime_codehash: B256::repeat_byte(0x13),
                invoked_selectors: vec![],
                proxy: SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address: Some(beacon),
                    expected_beacon_codehash: Some(B256::repeat_byte(0x14)),
                    expected_impl_address: None,
                    expected_impl_codehash: B256::repeat_byte(0x15),
                },
            },
            SealedCodePin {
                address: mtoken,
                expected_runtime_codehash: B256::repeat_byte(0x16),
                invoked_selectors: vec![],
                proxy: SealedProxyExpectation::CompoundMTokenDelegator {
                    expected_impl_address: None,
                    expected_impl_codehash: B256::repeat_byte(0x17),
                },
            },
            SealedCodePin {
                address: comptroller,
                expected_runtime_codehash: B256::repeat_byte(0x18),
                invoked_selectors: vec![],
                proxy: SealedProxyExpectation::CompoundUnitroller {
                    expected_impl_address: None,
                    expected_impl_codehash: B256::repeat_byte(0x19),
                },
            },
            SealedCodePin {
                address: diamond,
                expected_runtime_codehash: B256::repeat_byte(0x1a),
                invoked_selectors: vec![[0xaa, 0xbb, 0xcc, 0xdd]],
                proxy: SealedProxyExpectation::Eip2535Diamond {
                    selector_facets: vec![SealedDiamondFacetPin {
                        selector: [0xaa, 0xbb, 0xcc, 0xdd],
                        expected_facet_address: facet,
                        expected_facet_codehash: B256::repeat_byte(0x1b),
                    }],
                },
            },
        ];
        let checks = vec![
            ContractVerificationSpec {
                address: proxy1967,
                expected_codehash: B256::repeat_byte(0x11),
                mode: ProxyVerificationMode::Eip1967 {
                    expected_impl_codehash: B256::repeat_byte(0x12),
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: diamond,
                expected_codehash: B256::repeat_byte(0x1a),
                mode: ProxyVerificationMode::Eip2535Diamond {
                    selector_facets: vec![DiamondFacetPin {
                        selector: [0xaa, 0xbb, 0xcc, 0xdd],
                        expected_facet_address: facet,
                        expected_facet_codehash: B256::repeat_byte(0x1b),
                    }],
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
        ];
        (pins, checks)
    }

    fn make_bundle(
        chain: Chain,
        header: SnapshotHeader,
        idx: u8,
        tx_len: usize,
        mandate_hash: B256,
        sealed_code_pins: Vec<SealedCodePin>,
    ) -> LoweredBundle {
        let sender = test_addr(1, 1);
        let router = test_addr(2, 1);
        let mut tx_data = vec![0xab; tx_len];
        if let Some(first) = tx_data.first_mut() {
            *first = idx;
        }
        LoweredBundle {
            bundle_id: u32::from(idx),
            program_id: ProgramId(B256::repeat_byte(0x33)),
            wave: 0,
            chain,
            target: ExecutionTarget::Multicall3,
            sender,
            executor: test_addr(1, 2),
            target_address: router,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            gas_limit: 1_500_000,
            block_ref: header.to_block_ref(),
            verified_codehashes: BTreeMap::from([(router, B256::repeat_byte(0x21))]),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash,
            expires_at_unix_secs: header.timestamp.saturating_add(3600),
            transactions: vec![
                SealedTxEnvelope {
                    to: router,
                    value: if (idx & 1) == 0 {
                        U256::ZERO
                    } else {
                        U256::from(1_000u64)
                    },
                    nonce: 0,
                    data: Bytes::from(tx_data),
                },
                SealedTxEnvelope {
                    to: test_addr(7, 0),
                    value: U256::ZERO,
                    nonce: 1,
                    data: Bytes::new(),
                },
            ],
            required_boundaries: Vec::new(),
            sealed_code_pins,
            postcondition_commitment: None,
            payload: LoweredPayload::Multicall3 {
                calls: vec![Multicall3Call {
                    target: test_addr(7, idx & 3),
                    allow_failure: false,
                    value: U256::ZERO,
                    call_data: Bytes::from_static(&[1, 2, 3, 4]),
                }],
            },
        }
    }

    fn make_candidate(
        chain: Chain,
        header: SnapshotHeader,
        idx: u8,
        tx_len: usize,
        l1_cfg: BaseL1FeeConfig,
    ) -> Result<(LoweredBundle, SimulationRequest<'static>), String> {
        let sender = test_addr(1, 1);
        let router = test_addr(2, 1);
        let comptroller = test_addr(5, 6);
        let (sealed_code_pins, contract_checks) = make_pins_and_checks();
        let mandate = make_mandate(chain)?;
        let bundle = make_bundle(
            chain,
            header,
            idx,
            tx_len,
            mandate.canonical_hash(),
            sealed_code_pins,
        );
        let req = SimulationRequest {
            plan_id: PlanId(B256::repeat_byte(0x44)),
            header,
            block_mode: SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: header.block_number.saturating_add(1),
                next_timestamp: header.timestamp.saturating_add(2),
                next_base_fee: None,
            },
            beneficiary: test_addr(3, 1),
            prevrandao: B256::repeat_byte(0x55),
            base_l1_fee_config: l1_cfg,
            mandate,
            base_currency: AssetId::native(chain),
            expected_execution_id: None,
            postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
            registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
            registry: None,
            contract_checks,
            tracked_balances: vec![
                TrackedBalanceQuery {
                    account: sender,
                    token: test_addr(7, 0),
                },
                TrackedBalanceQuery {
                    account: sender,
                    token: test_addr(7, 1),
                },
            ],
            tracked_allowances: vec![TrackedAllowanceQuery {
                owner: sender,
                token: test_addr(7, 0),
                spender: router,
            }],
            allowed_spenders: BTreeSet::from([router]),
            allowed_recipients: BTreeSet::from([sender, router]),
            managed_accounts: BTreeSet::from([sender]),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices: BTreeMap::new(),
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: vec![
                ProtocolHealthProbe::AaveV3 {
                    protocol: String::from("aave_v3"),
                    pool: test_addr(4, 1),
                    account: sender,
                },
                ProtocolHealthProbe::CompoundV2 {
                    protocol: String::from("moonwell_core"),
                    comptroller,
                    account: sender,
                },
            ],
            expected_outputs: Vec::new(),
            max_call_frames: 1024,
        };
        Ok((bundle, req))
    }

    #[test]
    fn prefetch_plan_bit_exact_parity_across_shared_reordered_and_mismatched_batches()
    -> Result<(), String> {
        let base_hdr = make_header(Chain::Base, 28_000_000, 0xab);
        let wrong_hdr = make_header(Chain::Base, 28_000_001, 0xbc);

        // Empty batch.
        assert_plans_equal(
            &collect_bundle_prefetch_plan(&[], &base_hdr),
            &ref_collect_plan(&[], &base_hdr),
        );

        // Candidate 0 uses explicit BaseL1FeeConfig; candidate 1 switches to LoadFromPredeploy
        // (proving op_base_predeploy_added only activates when LoadFromPredeploy is observed).
        let c0 = make_candidate(
            Chain::Base,
            base_hdr,
            0,
            68,
            BaseL1FeeConfig::explicit(BaseL1BlockInfo::zero(28_000_000)),
        )?;
        let mut c1 = make_candidate(
            Chain::Base,
            base_hdr,
            1,
            367,
            BaseL1FeeConfig::LoadFromPredeploy,
        )?;
        c1.1.tracked_balances.push(TrackedBalanceQuery {
            account: test_addr(1, 1),
            token: test_addr(7, 9),
        });
        let c_wrong = make_candidate(
            Chain::Base,
            wrong_hdr,
            2,
            68,
            BaseL1FeeConfig::LoadFromPredeploy,
        )?;
        // Reordered candidate with reversed tracked_balances + >367B streaming BLAKE3 tx calldata.
        let mut c2 = make_candidate(
            Chain::Base,
            base_hdr,
            3,
            512,
            BaseL1FeeConfig::LoadFromPredeploy,
        )?;
        c2.1.tracked_balances.reverse();

        let batch = [
            (&c0.0, &c0.1),
            (&c_wrong.0, &c_wrong.1),
            (&c1.0, &c1.1),
            (&c2.0, &c2.1),
        ];
        assert_plans_equal(
            &collect_bundle_prefetch_plan(&batch, &base_hdr),
            &ref_collect_plan(&batch, &base_hdr),
        );

        // Shared `&SimulationRequest` pointer fast path across multiple bundles.
        let shared_batch = [(&c0.0, &c1.1), (&c1.0, &c1.1), (&c2.0, &c1.1)];
        assert_plans_equal(
            &collect_bundle_prefetch_plan(&shared_batch, &base_hdr),
            &ref_collect_plan(&shared_batch, &base_hdr),
        );
        Ok(())
    }

    #[test]
    fn prefetch_plan_parity_beyond_stack_cache_and_probe_table_spill_thresholds()
    -> Result<(), String> {
        let hdr = make_header(Chain::EthereumMainnet, 22_000_000, 0x77);
        let (mut bundle, mut req) = make_candidate(
            Chain::EthereumMainnet,
            hdr,
            0,
            368,
            BaseL1FeeConfig::LoadFromPredeploy,
        )?;

        // > 64 unique accounts, > 8 unique proxy slots, > 64 unique probes (forces ProbeIndex::Heap
        // rehash + AccountCache and ProxySlotCache 4-probe overflow fallthrough).
        for i in 0..85u8 {
            let tok = test_addr(0x90, i);
            req.tracked_balances.push(TrackedBalanceQuery {
                account: test_addr(0x91, i),
                token: tok,
            });
            if i < 12 {
                bundle.sealed_code_pins.push(SealedCodePin {
                    address: test_addr(0x92, i),
                    expected_runtime_codehash: B256::repeat_byte(0x41),
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::Eip1967 {
                        expected_impl_address: Some(test_addr(0x93, i)),
                        expected_impl_codehash: B256::repeat_byte(0x42),
                    },
                });
            }
        }
        // Re-append duplicates after spill to verify post-rehash deduplication exactness.
        for i in 0..20u8 {
            req.tracked_balances.push(TrackedBalanceQuery {
                account: test_addr(0x91, i),
                token: test_addr(0x90, i),
            });
        }

        let batch = [(&bundle, &req), (&bundle, &req)];
        assert_plans_equal(
            &collect_bundle_prefetch_plan(&batch, &hdr),
            &ref_collect_plan(&batch, &hdr),
        );
        Ok(())
    }
}
