//! Native deterministic EIP-2930 access-list inspector (`HpmAccessListInspector`) built directly
//! on `evm2`'s sparse-table [`InspectorConfig`] / [`OpcodeSet`] mechanism.
//!
//! Steps ONLY the 11 account/storage-touching opcodes (`SLOAD`, `SSTORE`, `BALANCE`,
//! `EXTCODESIZE`, `EXTCODECOPY`, `EXTCODEHASH`, `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`,
//! `SELFDESTRUCT`) via `evm2`'s `SparseTable`, or zero opcodes (`InspectorConfig::without_steps`)
//! when disabled for candidate pre-screening. Produces deterministically ordered
//! [`AccessList`] values without `revm-inspectors` or `evm2-inspectors`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256};
use evm2::evm::precompile::PrecompileProvider;
use evm2::interpreter::{Host, Interpreter, Message, MessageResult, op};
use evm2::{
    BaseEvmTypes, EvmTypesHost, Inspector, InspectorConfig, OpcodeSet, Precompiles, SpecId,
};
use hashbrown::{HashMap, HashSet};

const BASE_SPEC_CACHE_LEN: usize = 15;
const MAX_POOLED_SLOT_SETS: usize = 64;
const MAX_POOLED_SLOT_SET_CAPACITY: usize = 4_096;

const fn spec_id_cache_index(spec: SpecId) -> Option<usize> {
    match spec {
        SpecId::FRONTIER => Some(0),
        SpecId::HOMESTEAD => Some(1),
        SpecId::TANGERINE => Some(2),
        SpecId::SPURIOUS_DRAGON => Some(3),
        SpecId::BYZANTIUM => Some(4),
        SpecId::PETERSBURG => Some(5),
        SpecId::ISTANBUL => Some(6),
        SpecId::BERLIN => Some(7),
        SpecId::LONDON => Some(8),
        SpecId::MERGE => Some(9),
        SpecId::SHANGHAI => Some(10),
        SpecId::CANCUN => Some(11),
        SpecId::PRAGUE => Some(12),
        SpecId::OSAKA => Some(13),
        SpecId::AMSTERDAM => Some(14),
        _ => None,
    }
}

static BASE_PRECOMPILE_CACHE: [OnceLock<Box<[Address]>>; BASE_SPEC_CACHE_LEN] =
    [const { OnceLock::new() }; BASE_SPEC_CACHE_LEN];
static BASE_PRECOMPILE_FALLBACK_OSAKA: OnceLock<Box<[Address]>> = OnceLock::new();

/// Returns the cached immutable precompile address list for Ethereum `spec` (`OnceLock`, zero
/// per-transaction `Precompiles::base(spec)` rebuilds).
#[must_use]
pub(crate) fn cached_base_precompile_addresses(spec: SpecId) -> &'static [Address] {
    if let Some(idx) = spec_id_cache_index(spec)
        && let Some(slot) = BASE_PRECOMPILE_CACHE.get(idx)
    {
        return slot
            .get_or_init(|| {
                Precompiles::<BaseEvmTypes>::base(spec)
                    .addresses()
                    .into_boxed_slice()
            })
            .as_ref();
    }
    BASE_PRECOMPILE_FALLBACK_OSAKA
        .get_or_init(|| {
            Precompiles::<BaseEvmTypes>::base(SpecId::OSAKA)
                .addresses()
                .into_boxed_slice()
        })
        .as_ref()
}

/// Exact compile-time [`OpcodeSet`] stepped by [`HpmAccessListInspector`] when enabled.
///
/// `evm2` builds a cached `SparseTable` per interpreter frame that leaves all other 245 opcodes
/// on the uninspected fast dispatch table.
pub const ACCESS_LIST_OPCODES: OpcodeSet = {
    let mut set = OpcodeSet::EMPTY;
    set.insert(op::SLOAD);
    set.insert(op::SSTORE);
    set.insert(op::BALANCE);
    set.insert(op::EXTCODESIZE);
    set.insert(op::EXTCODECOPY);
    set.insert(op::EXTCODEHASH);
    set.insert(op::CALL);
    set.insert(op::CALLCODE);
    set.insert(op::DELEGATECALL);
    set.insert(op::STATICCALL);
    set.insert(op::SELFDESTRUCT);
    set
};

/// Whether [`HpmAccessListInspector`] actively steps opcodes to build an EIP-2930 access list.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state access-list collection switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AccessListMode {
    /// Collect accessed accounts and storage slots using `SparseTable` stepping.
    #[default]
    Enabled,
    /// Zero-overhead no-op mode (`InspectorConfig::without_steps()`) for top-N screening.
    Disabled,
}

/// Native static-dispatch `evm2` inspector collecting deterministic EIP-2930 [`AccessList`]s.
///
/// Tracks touched accounts and storage slots in O(1) `hashbrown` hash tables during `step()` and
/// sorts once on [`Self::access_list`] / [`Self::into_access_list`] / [`Self::take_access_list`]
/// for exact deterministic EIP-2930 ordering.
#[derive(Clone, Debug, Default)]
pub struct HpmAccessListInspector {
    /// Collection mode (`Enabled` vs zero-overhead `Disabled`).
    mode: AccessListMode,
    /// Dynamic addresses excluded from bare-address access-list entries (tx sender, tx
    /// recipient/created contract, caller-supplied exclusions, and EIP-7702 authorization
    /// authorities).
    excluded: HashSet<Address>,
    /// Static immutable precompile exclusion slice bound per transaction without hash insertions.
    static_precompiles: &'static [Address],
    /// 256-bit first-byte filter over `static_precompiles` for 1-cycle fast rejection on ordinary
    /// contract addresses.
    static_precompile_first_bytes: [u64; 4],
    /// O(1) map of touched account addresses to touched storage keys (sorted once on extraction).
    touched_slots: HashMap<Address, HashSet<B256>>,
    /// Hoisted active `(contract, slots)` entry avoiding repeated outer `HashMap<Address, _>`
    /// probes across consecutive `SLOAD`/`SSTORE` steps inside the same contract frame.
    ///
    /// Invariant: whenever `Some((addr, _))`, `addr` is disjoint from `touched_slots` until
    /// flushed on account switch, top-level frame end, reset, or access-list extraction.
    active_slot_cache: Option<(Address, HashSet<B256>)>,
    /// Bounded pool (capped at [`MAX_POOLED_SLOT_SETS`]) of cleared inner `HashSet<B256>` tables
    /// recycled across `reset`, `reset_for_tx`, and `take_access_list`.
    slot_set_pool: Vec<HashSet<B256>>,
    /// Tracks whether base spec precompiles were already bound to `static_precompiles` or
    /// `excluded`.
    base_precompiles_excluded: bool,
}

#[inline]
fn build_first_byte_mask(addresses: &[Address]) -> [u64; 4] {
    let mut mask = [0u64; 4];
    for addr in addresses {
        if let Some(&first) = addr.as_slice().first() {
            let word_idx = usize::from(first >> 6);
            let bit = u32::from(first & 63);
            if let Some(word) = mask.get_mut(word_idx) {
                *word |= 1u64 << bit;
            }
        }
    }
    mask
}

impl From<AccessList> for HpmAccessListInspector {
    fn from(access_list: AccessList) -> Self {
        Self::from_access_list(access_list)
    }
}

impl HpmAccessListInspector {
    /// Creates an enabled [`HpmAccessListInspector`] with an empty initial access list.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mode: AccessListMode::Enabled,
            excluded: HashSet::new(),
            static_precompiles: &[],
            static_precompile_first_bytes: [0; 4],
            touched_slots: HashMap::new(),
            active_slot_cache: None,
            slot_set_pool: Vec::new(),
            base_precompiles_excluded: false,
        }
    }

    /// Creates a zero-overhead disabled [`HpmAccessListInspector`] that requests no stepped
    /// opcodes and produces an empty [`AccessList`].
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            mode: AccessListMode::Disabled,
            excluded: HashSet::new(),
            static_precompiles: &[],
            static_precompile_first_bytes: [0; 4],
            touched_slots: HashMap::new(),
            active_slot_cache: None,
            slot_set_pool: Vec::new(),
            base_precompiles_excluded: false,
        }
    }

    /// Creates an [`HpmAccessListInspector`] with an explicit [`AccessListMode`].
    #[must_use]
    pub fn with_mode(mode: AccessListMode) -> Self {
        Self {
            mode,
            excluded: HashSet::new(),
            static_precompiles: &[],
            static_precompile_first_bytes: [0; 4],
            touched_slots: HashMap::new(),
            active_slot_cache: None,
            slot_set_pool: Vec::new(),
            base_precompiles_excluded: false,
        }
    }

    /// Creates an enabled [`HpmAccessListInspector`] pre-seeded with an existing [`AccessList`].
    #[must_use]
    pub fn from_access_list(access_list: AccessList) -> Self {
        let mut touched_slots: HashMap<Address, HashSet<B256>> =
            HashMap::with_capacity(access_list.0.len());
        for item in access_list.0 {
            touched_slots
                .entry(item.address)
                .or_default()
                .extend(item.storage_keys);
        }
        Self {
            mode: AccessListMode::Enabled,
            excluded: HashSet::new(),
            static_precompiles: &[],
            static_precompile_first_bytes: [0; 4],
            touched_slots,
            active_slot_cache: None,
            slot_set_pool: Vec::new(),
            base_precompiles_excluded: false,
        }
    }

    /// Pre-seeds addresses that must be excluded from bare-address access-list entries (for
    /// example, chain-specific precompiles or EIP-7702 authorization authorities).
    #[must_use]
    pub fn with_excluded(mut self, addresses: impl IntoIterator<Item = Address>) -> Self {
        self.excluded.extend(addresses);
        self
    }

    /// Adds a single address to the exclusion set.
    pub fn exclude_address(&mut self, address: Address) {
        self.excluded.insert(address);
    }

    #[inline]
    fn recycle_slot_set(pool: &mut Vec<HashSet<B256>>, mut set: HashSet<B256>) {
        let cap = set.capacity();
        if cap > 0 && cap <= MAX_POOLED_SLOT_SET_CAPACITY && pool.len() < MAX_POOLED_SLOT_SETS {
            set.clear();
            pool.push(set);
        }
    }

    #[inline]
    fn flush_active_slot_cache(&mut self) {
        if let Some((addr, slots)) = self.active_slot_cache.take() {
            match self.touched_slots.entry(addr) {
                hashbrown::hash_map::Entry::Occupied(mut occupied) => {
                    occupied.get_mut().extend(slots);
                }
                hashbrown::hash_map::Entry::Vacant(vacant) => {
                    vacant.insert(slots);
                }
            }
        }
    }

    #[inline]
    fn drain_and_recycle_touched_slots(&mut self) {
        if let Some((_, active_slots)) = self.active_slot_cache.take() {
            Self::recycle_slot_set(&mut self.slot_set_pool, active_slots);
        }
        for (_, slots) in self.touched_slots.drain() {
            Self::recycle_slot_set(&mut self.slot_set_pool, slots);
        }
    }

    /// Clears collected touched slots and per-transaction exclusions so the inspector can be
    /// reused across sequential transactions while retaining allocated hash-table capacity.
    pub fn reset(&mut self) {
        self.excluded.clear();
        self.static_precompiles = &[];
        self.static_precompile_first_bytes = [0; 4];
        self.drain_and_recycle_touched_slots();
        self.base_precompiles_excluded = false;
    }

    /// Resets and configures this inspector in place for one transaction, binding cached static
    /// precompile exclusions in O(1) (zero per-tx precompile hash insertions) and seeding any
    /// EIP-7702 authorization authorities.
    pub(crate) fn reset_for_tx(
        &mut self,
        mode: AccessListMode,
        precompile_exclusions: &'static [Address],
        extra_exclusions: &[Address],
    ) {
        self.excluded.clear();
        self.drain_and_recycle_touched_slots();
        self.mode = mode;
        if matches!(mode, AccessListMode::Enabled) {
            if !core::ptr::eq(self.static_precompiles, precompile_exclusions) {
                self.static_precompiles = precompile_exclusions;
                self.static_precompile_first_bytes = build_first_byte_mask(precompile_exclusions);
            }
            if !extra_exclusions.is_empty() {
                self.excluded
                    .reserve(extra_exclusions.len().saturating_add(2));
                self.excluded.extend(extra_exclusions.iter().copied());
            }
            self.base_precompiles_excluded = !precompile_exclusions.is_empty();
        } else {
            self.static_precompiles = &[];
            self.static_precompile_first_bytes = [0; 4];
            self.base_precompiles_excluded = false;
        }
    }

    /// Returns the active [`AccessListMode`].
    #[must_use]
    pub const fn mode(&self) -> AccessListMode {
        self.mode
    }

    /// Returns `true` iff collection is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        matches!(self.mode, AccessListMode::Enabled)
    }

    /// Returns the excluded address set.
    #[must_use]
    pub const fn excluded(&self) -> &HashSet<Address> {
        &self.excluded
    }

    /// Returns the touched-address to touched-slot hash map.
    #[must_use]
    pub const fn touched_slots(&self) -> &HashMap<Address, HashSet<B256>> {
        &self.touched_slots
    }

    /// Consumes the inspector and returns the deterministically sorted touched-slot map.
    #[must_use]
    pub fn into_touched_slots(mut self) -> BTreeMap<Address, BTreeSet<B256>> {
        self.flush_active_slot_cache();
        self.touched_slots
            .into_iter()
            .map(|(addr, slots)| (addr, slots.into_iter().collect()))
            .collect()
    }

    /// Builds a deterministically sorted EIP-2930 [`AccessList`] without consuming `self`.
    #[must_use]
    pub fn access_list(&self) -> AccessList {
        let active_iter = self
            .active_slot_cache
            .as_ref()
            .into_iter()
            .map(|(addr, slots)| (addr, slots));
        let mut items: Vec<AccessListItem> = self
            .touched_slots
            .iter()
            .chain(active_iter)
            .map(|(&address, slots)| {
                let mut storage_keys: Vec<B256> = slots.iter().copied().collect();
                storage_keys.sort_unstable();
                AccessListItem {
                    address,
                    storage_keys,
                }
            })
            .collect();
        items.sort_unstable_by_key(|item| item.address);
        AccessList(items)
    }

    /// Drains collected touched slots into a deterministically sorted EIP-2930 [`AccessList`]
    /// while retaining outer hash-table capacity and recycling cleared inner slot sets for
    /// inspector reuse.
    #[must_use]
    pub fn take_access_list(&mut self) -> AccessList {
        self.flush_active_slot_cache();
        let mut items: Vec<AccessListItem> = Vec::with_capacity(self.touched_slots.len());
        for (address, mut slots) in self.touched_slots.drain() {
            let mut storage_keys: Vec<B256> = slots.drain().collect();
            storage_keys.sort_unstable();
            Self::recycle_slot_set(&mut self.slot_set_pool, slots);
            items.push(AccessListItem {
                address,
                storage_keys,
            });
        }
        items.sort_unstable_by_key(|item| item.address);
        AccessList(items)
    }

    /// Consumes the inspector and builds a deterministically sorted EIP-2930 [`AccessList`].
    #[must_use]
    pub fn into_access_list(mut self) -> AccessList {
        self.take_access_list()
    }

    fn record_top_level_exclusions<T: EvmTypesHost>(
        &mut self,
        interp: &Interpreter<'_, '_, T>,
        message: &Message<T>,
    ) {
        self.excluded.insert(message.caller);
        self.excluded.insert(message.destination);
        if !self.base_precompiles_excluded {
            let spec = interp.spec();
            let precompiles = cached_base_precompile_addresses(spec);
            self.static_precompiles = precompiles;
            self.static_precompile_first_bytes = build_first_byte_mask(precompiles);
            self.base_precompiles_excluded = true;
        }
    }

    #[inline]
    fn is_static_precompile(&self, addr: Address) -> bool {
        if self.static_precompiles.is_empty() {
            return false;
        }
        if let Some(&first) = addr.as_slice().first() {
            let word_idx = usize::from(first >> 6);
            let bit = u32::from(first & 63);
            if self
                .static_precompile_first_bytes
                .get(word_idx)
                .is_none_or(|&w| (w & (1u64 << bit)) == 0)
            {
                return false;
            }
        }
        self.static_precompiles.contains(&addr)
    }

    #[inline]
    fn touch_address(&mut self, addr: Address) {
        if let Some((active_addr, _)) = &self.active_slot_cache
            && *active_addr == addr
        {
            return;
        }
        if !self.excluded.contains(&addr) && !self.is_static_precompile(addr) {
            self.touched_slots.entry(addr).or_default();
        }
    }

    #[inline]
    fn record_storage_slot(&mut self, contract: Address, slot: B256) {
        if let Some((active_addr, active_slots)) = &mut self.active_slot_cache
            && *active_addr == contract
        {
            active_slots.insert(slot);
            return;
        }
        self.flush_active_slot_cache();
        let mut slots = match self.touched_slots.remove(&contract) {
            Some(existing) if existing.capacity() > 0 => existing,
            Some(_) | None => self.slot_set_pool.pop().unwrap_or_default(),
        };
        slots.insert(slot);
        self.active_slot_cache = Some((contract, slots));
    }
}

impl<T: EvmTypesHost> Inspector<T> for HpmAccessListInspector {
    #[inline]
    fn inspector_config(&self) -> InspectorConfig {
        match self.mode {
            AccessListMode::Enabled => {
                InspectorConfig::without_steps().with_steps(ACCESS_LIST_OPCODES)
            }
            AccessListMode::Disabled => InspectorConfig::without_steps(),
        }
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, T>) {
        if !self.is_enabled() {
            return;
        }
        match interp.opcode() {
            op::SLOAD | op::SSTORE => {
                if let Some(slot_word) = interp.stack().peek(0) {
                    let cur_contract = interp.message().destination;
                    self.record_storage_slot(
                        cur_contract,
                        B256::from(slot_word.to_be_bytes::<32>()),
                    );
                }
            }
            op::BALANCE
            | op::EXTCODESIZE
            | op::EXTCODECOPY
            | op::EXTCODEHASH
            | op::SELFDESTRUCT => {
                if let Some(addr_word) = interp.stack().peek(0) {
                    let addr = Address::from_word(B256::from(addr_word.to_be_bytes::<32>()));
                    self.touch_address(addr);
                }
            }
            op::CALL | op::CALLCODE | op::DELEGATECALL | op::STATICCALL => {
                if let Some(addr_word) = interp.stack().peek(1) {
                    let addr = Address::from_word(B256::from(addr_word.to_be_bytes::<32>()));
                    self.touch_address(addr);
                }
            }
            _ => {}
        }
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if !self.is_enabled() {
            return None;
        }
        if message.depth == interp.host().initial_call_depth() {
            self.record_top_level_exclusions(interp, message);
        }
        // If EIP-7702 delegation resolved `call_target` -> `code_address`, the delegate account
        // was loaded alongside `call_target` and belongs in the access list unless excluded.
        if message.code_address != message.call_target {
            self.touch_address(message.code_address);
        }
        None
    }

    fn call_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        _result: &mut MessageResult<T>,
    ) {
        if self.is_enabled() && message.depth == interp.host().initial_call_depth() {
            self.flush_active_slot_cache();
        }
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &mut Message<T>,
    ) -> Option<MessageResult<T>> {
        if !self.is_enabled() {
            return None;
        }
        if message.depth == interp.host().initial_call_depth() {
            self.record_top_level_exclusions(interp, message);
        }
        None
    }

    fn create_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, T>,
        message: &Message<T>,
        _result: &mut MessageResult<T>,
    ) {
        if self.is_enabled() && message.depth == interp.host().initial_call_depth() {
            self.flush_active_slot_cache();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::TxEip1559;
    use alloy_consensus::transaction::Recovered;
    use alloy_primitives::{Bytes, TxKind, U256, address};
    use evm2::bytecode::Bytecode;
    use evm2::env::BlockEnvExt;
    use evm2::ethereum::{TxEnvelope, ethereum_tx_registry};
    use evm2::evm::{AccountInfo, InMemoryDB};
    use evm2::{BaseEvmTypes, Evm, Precompiles, SpecId};

    fn make_evm(db: InMemoryDB) -> Evm<'static, BaseEvmTypes> {
        let block = BlockEnvExt {
            gas_limit: U256::from(30_000_000u64),
            basefee: U256::from(1u64),
            ..BlockEnvExt::default()
        };
        Evm::<BaseEvmTypes>::new(
            SpecId::OSAKA,
            block,
            ethereum_tx_registry(SpecId::OSAKA),
            db,
            Precompiles::base(SpecId::OSAKA),
        )
    }

    fn make_tx(sender: Address, to: Address) -> Recovered<TxEnvelope> {
        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 500_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input: Bytes::new(),
            access_list: AccessList::default(),
        };
        Recovered::new_unchecked(TxEnvelope::Eip1559(tx), sender)
    }

    #[test]
    fn sparse_table_opcode_set_matches_exact_eleven_opcodes() {
        let expected = [
            op::SLOAD,
            op::SSTORE,
            op::BALANCE,
            op::EXTCODESIZE,
            op::EXTCODECOPY,
            op::EXTCODEHASH,
            op::CALL,
            op::CALLCODE,
            op::DELEGATECALL,
            op::STATICCALL,
            op::SELFDESTRUCT,
        ];
        for op_byte in 0..=u8::MAX {
            assert_eq!(
                ACCESS_LIST_OPCODES.contains(op_byte),
                expected.contains(&op_byte),
                "unexpected opcode membership for 0x{op_byte:02x}"
            );
        }
        assert_eq!(
            <HpmAccessListInspector as Inspector<BaseEvmTypes>>::inspector_config(
                &HpmAccessListInspector::new()
            )
            .steps(),
            ACCESS_LIST_OPCODES,
            "enabled inspector must request sparse ACCESS_LIST_OPCODES"
        );
        assert_eq!(
            <HpmAccessListInspector as Inspector<BaseEvmTypes>>::inspector_config(
                &HpmAccessListInspector::disabled()
            )
            .steps(),
            OpcodeSet::EMPTY,
            "disabled inspector must request zero stepped opcodes"
        );
    }

    #[test]
    fn collects_deterministic_sorted_access_list_and_excludes_sender_target_precompiles() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let caller_contract = address!("0x5000000000000000000000000000000000000005");
        let observed_high = address!("0x9000000000000000000000000000000000000009");
        let observed_low = address!("0x2000000000000000000000000000000000000002");
        let precompile_sha256 = address!("0x0000000000000000000000000000000000000002");

        // Program:
        // 1. SLOAD(slot=5), POP
        // 2. SSTORE(slot=2, val=1)
        // 3. BALANCE(observed_high), POP
        // 4. EXTCODESIZE(precompile_sha256), POP  (must be excluded!)
        // 5. STATICCALL(gas=GAS, addr=observed_low, 0, 0, 0, 0), POP
        // 6. STOP
        let mut code = vec![
            0x60,
            0x05,
            op::SLOAD,
            op::POP, // SLOAD slot 5
            0x60,
            0x01,
            0x60,
            0x02,
            op::SSTORE, // SSTORE slot 2 = 1
            0x73,
        ];
        code.extend_from_slice(observed_high.as_slice());
        code.extend_from_slice(&[op::BALANCE, op::POP, 0x73]);
        code.extend_from_slice(precompile_sha256.as_slice());
        code.extend_from_slice(&[
            op::EXTCODESIZE,
            op::POP,
            0x60,
            0x00,
            0x60,
            0x00,
            0x60,
            0x00,
            0x60,
            0x00,
            0x73,
        ]);
        code.extend_from_slice(observed_low.as_slice());
        code.extend_from_slice(&[op::GAS, op::STATICCALL, op::POP, op::STOP]);

        // observed_low: SLOAD(slot=9), POP, STOP
        let low_code = vec![0x60, 0x09, op::SLOAD, op::POP, op::STOP];

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &caller_contract,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(code))),
        );
        db.insert_account_info(
            &observed_low,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(low_code))),
        );

        let mut evm = make_evm(db);
        let tx = make_tx(sender, caller_contract);
        let mut al_insp = HpmAccessListInspector::new();
        let res = evm
            .transact_with_inspector(&tx, &mut al_insp)
            .expect("tx executes")
            .discard();
        assert!(res.is_success(), "tx must succeed");

        let al = al_insp.into_access_list();
        assert_eq!(
            al.0,
            vec![
                AccessListItem {
                    address: observed_low,
                    storage_keys: vec![B256::from(U256::from(9u64).to_be_bytes::<32>())],
                },
                AccessListItem {
                    address: caller_contract,
                    storage_keys: vec![
                        B256::from(U256::from(2u64).to_be_bytes::<32>()),
                        B256::from(U256::from(5u64).to_be_bytes::<32>()),
                    ],
                },
                AccessListItem {
                    address: observed_high,
                    storage_keys: Vec::new(),
                },
            ],
            "access list must be deterministically sorted and exclude sender/precompiles"
        );

        // Disabled mode returns empty access list with zero step overhead.
        let mut disabled = HpmAccessListInspector::disabled();
        let res_disabled = evm
            .transact_with_inspector(&tx, &mut disabled)
            .expect("disabled tx executes")
            .discard();
        assert!(res_disabled.is_success(), "disabled tx must succeed");
        assert!(
            disabled.into_access_list().0.is_empty(),
            "disabled inspector must emit empty access list"
        );
    }

    #[test]
    fn delegatecall_records_storage_under_destination_not_code_address() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let proxy = address!("0x4000000000000000000000000000000000000004");
        let impl_addr = address!("0x6000000000000000000000000000000000000006");

        // Impl: SLOAD(slot=7), POP, STOP
        let impl_code = vec![0x60, 0x07, op::SLOAD, op::POP, op::STOP];
        // Proxy: DELEGATECALL(GAS, impl_addr, 0, 0, 0, 0), POP, STOP
        let mut proxy_code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
        proxy_code.extend_from_slice(impl_addr.as_slice());
        proxy_code.extend_from_slice(&[op::GAS, op::DELEGATECALL, op::POP, op::STOP]);

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &proxy,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(proxy_code))),
        );
        db.insert_account_info(
            &impl_addr,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(impl_code))),
        );

        let mut evm = make_evm(db);
        let tx = make_tx(sender, proxy);
        let mut al_insp = HpmAccessListInspector::new();
        let res = evm
            .transact_with_inspector(&tx, &mut al_insp)
            .expect("proxy tx executes")
            .discard();
        assert!(res.is_success(), "proxy tx must succeed");

        let al = al_insp.into_access_list();
        assert_eq!(
            al.0,
            vec![
                AccessListItem {
                    address: proxy,
                    storage_keys: vec![B256::from(U256::from(7u64).to_be_bytes::<32>())],
                },
                AccessListItem {
                    address: impl_addr,
                    storage_keys: Vec::new(),
                },
            ],
            "DELEGATECALL storage slot must be attributed to proxy (destination), with impl_addr touched as bare address"
        );
    }

    fn build_interleaved_sload_revert_db(
        sender: Address,
        root: Address,
        sload_callee: Address,
        revert_callee: Address,
    ) -> InMemoryDB {
        let mut sload_code = vec![
            0x60,
            0x01,
            op::SLOAD,
            op::POP,
            0x60,
            0xaa,
            0x60,
            0x02,
            op::SSTORE,
            0x73,
        ];
        sload_code.extend_from_slice(sload_callee.as_slice());
        sload_code.extend_from_slice(&[
            op::BALANCE,
            op::POP,
            0x60,
            0x03,
            op::SLOAD,
            op::POP,
            op::STOP,
        ]);

        let revert_code = vec![
            0x60,
            0x0a,
            op::SLOAD,
            op::POP,
            0x60,
            0xbb,
            0x60,
            0x0b,
            op::SSTORE,
            0x60,
            0x00,
            0x60,
            0x00,
            op::REVERT,
        ];

        let mut root_code = vec![0x60, 0x00, op::SLOAD, op::POP];
        for (target, after_slot) in [
            (sload_callee, 4u8),
            (revert_callee, 5u8),
            (sload_callee, 6u8),
        ] {
            root_code.extend_from_slice(&[
                0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
            ]);
            root_code.extend_from_slice(target.as_slice());
            root_code.extend_from_slice(&[op::GAS, op::CALL, op::POP]);
            if after_slot == 5 {
                root_code.extend_from_slice(&[0x60, 0x01, 0x60, after_slot, op::SSTORE]);
            } else {
                root_code.extend_from_slice(&[0x60, after_slot, op::SLOAD, op::POP]);
            }
        }
        root_code.push(op::STOP);

        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000u128)),
        );
        db.insert_account_info(
            &root,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(root_code))),
        );
        db.insert_account_info(
            &sload_callee,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(sload_code))),
        );
        db.insert_account_info(
            &revert_callee,
            AccountInfo::default().with_code(Bytecode::new_legacy(Bytes::from(revert_code))),
        );
        db
    }

    #[test]
    fn interleaved_multi_account_sload_sstore_nested_reverts_and_warm_reuse_match_baseline() {
        let sender = address!("0x1000000000000000000000000000000000000001");
        let root = address!("0x4000000000000000000000000000000000000001");
        let sload_callee = address!("0x5000000000000000000000000000000000000001");
        let revert_callee = address!("0x6000000000000000000000000000000000000002");

        let db = build_interleaved_sload_revert_db(sender, root, sload_callee, revert_callee);
        let mut evm = make_evm(db);
        let tx = make_tx(sender, root);

        let expected = vec![
            AccessListItem {
                address: root,
                storage_keys: vec![
                    B256::from(U256::from(0u64).to_be_bytes::<32>()),
                    B256::from(U256::from(4u64).to_be_bytes::<32>()),
                    B256::from(U256::from(5u64).to_be_bytes::<32>()),
                    B256::from(U256::from(6u64).to_be_bytes::<32>()),
                ],
            },
            AccessListItem {
                address: sload_callee,
                storage_keys: vec![
                    B256::from(U256::from(1u64).to_be_bytes::<32>()),
                    B256::from(U256::from(2u64).to_be_bytes::<32>()),
                    B256::from(U256::from(3u64).to_be_bytes::<32>()),
                ],
            },
            AccessListItem {
                address: revert_callee,
                storage_keys: vec![
                    B256::from(U256::from(10u64).to_be_bytes::<32>()),
                    B256::from(U256::from(11u64).to_be_bytes::<32>()),
                ],
            },
        ];

        let mut warm = HpmAccessListInspector::new();
        let precompiles = cached_base_precompile_addresses(SpecId::OSAKA);
        for round in 0usize..5 {
            if round % 2 == 0 {
                warm.reset();
            } else {
                warm.reset_for_tx(AccessListMode::Enabled, precompiles, &[]);
            }
            let res = evm
                .transact_with_inspector(&tx, &mut warm)
                .expect("warm tx executes")
                .discard();
            assert!(res.is_success(), "warm tx round {round} must succeed");

            assert!(
                warm.active_slot_cache.is_none(),
                "top-level call_end must flush active_slot_cache"
            );
            assert_eq!(warm.touched_slots().len(), 3);
            assert_eq!(warm.access_list().0, expected);

            let taken = warm.take_access_list();
            assert_eq!(taken.0, expected, "round {round} take_access_list mismatch");
            assert!(
                !warm.slot_set_pool.is_empty(),
                "take_access_list must recycle inner HashSets into slot_set_pool"
            );
        }
    }

    #[test]
    fn slot_set_pool_recycles_cleanly_respects_cap_of_64_and_drops_oversized_sets() {
        let mut insp = HpmAccessListInspector::new();

        // Touch 100 distinct accounts with 2 slots each -> exceeds MAX_POOLED_SLOT_SETS (64).
        for idx in 0u16..100u16 {
            let mut bytes = [0u8; 20];
            bytes[18..20].copy_from_slice(&idx.to_be_bytes());
            let addr = Address::from(bytes);
            insp.record_storage_slot(addr, B256::from(U256::from(1u64).to_be_bytes::<32>()));
            insp.record_storage_slot(addr, B256::from(U256::from(2u64).to_be_bytes::<32>()));
        }
        // `access_list(&self)` must include the hoisted active_slot_cache without mutating self.
        assert!(insp.active_slot_cache.is_some());
        assert_eq!(insp.access_list().0.len(), 100);

        // `reset` drains and recycles up to cap 64.
        insp.reset();
        assert!(insp.active_slot_cache.is_none());
        assert!(insp.touched_slots().is_empty());
        assert_eq!(
            insp.slot_set_pool.len(),
            MAX_POOLED_SLOT_SETS,
            "reset must cap recycled slot_set_pool at 64"
        );
        assert!(
            insp.slot_set_pool.iter().all(HashSet::is_empty),
            "all recycled slot sets must be cleared"
        );

        // Re-seed 80 accounts and test `reset_for_tx` cap & zero stale leakage.
        let precompiles = cached_base_precompile_addresses(SpecId::OSAKA);
        for idx in 200u16..280u16 {
            let mut bytes = [0u8; 20];
            bytes[18..20].copy_from_slice(&idx.to_be_bytes());
            let addr = Address::from(bytes);
            insp.record_storage_slot(addr, B256::from(U256::from(9u64).to_be_bytes::<32>()));
        }
        insp.reset_for_tx(AccessListMode::Enabled, precompiles, &[]);
        assert_eq!(
            insp.slot_set_pool.len(),
            MAX_POOLED_SLOT_SETS,
            "reset_for_tx must cap recycled slot_set_pool at 64"
        );
        assert!(insp.touched_slots().is_empty());
        assert_eq!(insp.access_list().0, Vec::new());

        // Oversized inner HashSet (> MAX_POOLED_SLOT_SET_CAPACITY) must be discarded, not pooled.
        insp.slot_set_pool.clear();
        let big_addr = address!("0x9999999999999999999999999999999999999999");
        for s in 0u64..5_000u64 {
            insp.record_storage_slot(big_addr, B256::from(U256::from(s).to_be_bytes::<32>()));
        }
        let al = insp.take_access_list();
        assert_eq!(al.0.len(), 1);
        assert_eq!(
            al.0.first().map(|item| item.storage_keys.len()),
            Some(5_000)
        );
        assert!(
            insp.slot_set_pool.is_empty(),
            "oversized slot set (> 4096 capacity) must be discarded rather than retained in pool"
        );
    }
}
