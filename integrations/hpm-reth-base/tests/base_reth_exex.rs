//! Integration and unit verification suite for `integrations/hpm-reth-base` (`SPEC-14`,
//! `SPEC-15`, `ADR-030`).
//!
//! Verifies:
//! 1. `BaseMdbxStateBridge` zero-`dyn` boundary and `TMPO19-13`/`19`/`24`/`29` witness invariants.
//! 2. `BundleState` + receipts -> `BundleDiffView` deterministic translation and `CoWStateDelta`
//!    materialization.
//! 3. Base Denim 200 ms `BaseTime` (`0x4200...0030`) millisecond timestamp tracking and Layer-1
//!    pass-through (zero retired Base Flashblocks).
//! 4. Per-block `redb` ACID undo WAL + 5-block (`1 s`) cadenced crash-atomic `.rkyv` disk
//!    publication + immediate in-process `watch`/`scc` sharing.
//! 5. `ChainCommitted`, `ChainReorged`, and `ChainReverted` `ExExEvent::FinishedHeight` safety
//!    invariants + warm-restart `ExExHead` checkpoint recovery.
//! 6. In-process `"hpm-indexer"` -> `"hpm-sentinel"` `lane_id = 0` `ProtocolRiskSignal`
//!    propagation and `SentinelWatchlistSync` -> `WatchlistAck` handshake.
//! 7. Real `base-node-runner` (`BaseNodeRunner` / `HpmBaseExExExtension` / `NodeHooks`) dual-ExEx
//!    registration wiring.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, HashMap};
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use alloy_consensus::{BlockBody, BlockHeader, Eip658Value, Header, Receipt, Sealable};
use alloy_eips::{BlockId, BlockNumHash, BlockNumberOrTag};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, StorageKey, StorageValue, TxKind, U256,
    address, keccak256,
};
use base_common_consensus::{
    BaseBlock, BasePrimitives, BaseReceipt, BaseTimeUpdateTx, BaseTxEnvelope, DepositReceipt,
    SystemAddresses, TxDeposit,
};
use base_execution_chainspec::{BaseChainSpec, BaseChainSpecBuilder};
use base_node_core::args::RollupArgs;
use base_node_runner::{BaseNodeExtension, BaseNodeRunner, FromExtensionConfig, NodeHooks};
use hpm_domain::{BlockRef, SwapWireAbi};
use hpm_exex_core::{
    AccountTransitionKind, ChainFeedEvent, DEFAULT_STATE_CHANNEL_CAPACITY, GuardianCustodyTier,
    PeerUidAllowlist, ProtocolRiskKind, RiskSeverity, TxExecutionStatus,
};
use hpm_exex_indexer::{WalDurabilityPolicy, verify_and_read_pool_snapshot};
use hpm_exex_sentinel::{
    BidTierSpec, CandidateEvalOutcome, EIP1967_IMPLEMENTATION_SLOT, HotExitCacheKey,
    HotExitCallStep, HotExitPlan, IndexerEventOutcome, NativePriceQuote, OnnxRolloutStage,
    PINNED_TIER_A_MODEL_SHA256, PINNED_TIER_B_MODEL_SHA256, PositionStateProbe, TriggerClass,
};
use hpm_pool_state::{PoolKindTag, PoolSnapshot};
use hpm_reth_base::{
    BASE_CHAIN, BASE_DENIM_BLOCK_INTERVAL_MS, BASE_DENIM_RKYV_CADENCE_BLOCKS, BASE_DENIM_TIMESTAMP,
    BASE_TIME_PREDEPLOY, BaseBootstrapPoolSeed, BaseExExError, BaseIndexerExExDriver,
    BaseMdbxStateBridge, BaseMonitoredPosition, BaseSentinelExExDriver, BaseSentinelSignalAction,
    HpmBaseExExExtension, HpmBaseHostConfig, MdbxBridgeError, PersistentBaseMdbxBridge,
    SharedBaseExExBus, build_base_onnx_client_config, build_empty_base_snapshot,
    chain_to_committed_transitions, chain_to_committed_transitions_for_sentinel,
    chain_to_committed_transitions_for_watch, extract_base_timestamp_ms, install_hpm_base_exexes,
    open_pinned_state_reader, translate_notification, validate_base_chain_spec,
    validate_base_mainnet_chain_id,
};
use hpm_sim::{LayeredOverlayDb, SimError, SimStateRead};
use reth_chain_state::ExecutedBlock;
use reth_chainspec::{Chain as RethChainId, ChainInfo};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::{ExExHead, ExExNotification};
use reth_primitives_traits::{Account, Bytecode, RecoveredBlock, SealedHeader};
use reth_storage_api::noop::NoopProvider;
use reth_storage_api::{
    AccountReader, BlockHashReader, BlockIdReader, BlockNumReader, BytecodeReader,
    HashedPostStateProvider, HeaderProvider, StateProofProvider, StateProvider, StateProviderBox,
    StateProviderFactory, StateRootProvider, StorageRootProvider,
};
use reth_storage_errors::provider::{ProviderError, ProviderResult};
use reth_trie::{
    AccountProof, DecodedMultiProofV2, ExecutionWitnessMode, HashedPostState, HashedStorage,
    MultiProof, MultiProofTargets, MultiProofTargetsV2, StorageMultiProof, StorageProof, TrieInput,
    updates::TrieUpdates,
};
use revm::database::states::{AccountStatus, BundleAccount, BundleState, StorageSlot};
use revm::state::AccountInfo;
use tempfile::TempDir;

/// Per-block-hash state override for [`MockBaseProvider`], allowing tests to verify strict
/// historical MDBX state pinning (`W2-03`, `W2-04`, `W2-05a`).
#[derive(Clone, Debug, Default)]
struct MockBlockStateOverride {
    accounts: HashMap<Address, Account>,
    bytecodes: HashMap<B256, Bytecode>,
    storage: HashMap<(Address, B256), U256>,
}

/// Minimal deterministic in-memory Reth `StateProvider` + `StateProviderFactory` +
/// `HeaderProvider` for exercising `BaseMdbxStateBridge` and dual Base `ExEx` drivers without
/// spawning external P2P or RPC endpoints.
#[derive(Clone, Debug)]
struct MockBaseProvider {
    noop: NoopProvider<BaseChainSpec, BasePrimitives>,
    accounts: HashMap<Address, Account>,
    bytecodes: HashMap<B256, Bytecode>,
    storage: HashMap<(Address, B256), U256>,
    block_hashes: HashMap<u64, B256>,
    headers: HashMap<B256, Header>,
    per_block_states: HashMap<B256, MockBlockStateOverride>,
}

#[expect(
    clippy::default_trait_access,
    reason = "Genesis is transitive through base-execution-chainspec; Default avoids adding a direct dep"
)]
fn lightweight_base_spec(chain: RethChainId) -> BaseChainSpec {
    BaseChainSpecBuilder::default()
        .chain(chain)
        .genesis(Default::default())
        .build()
}

fn shared_base_mainnet_spec() -> Arc<BaseChainSpec> {
    static SPEC: OnceLock<Arc<BaseChainSpec>> = OnceLock::new();
    Arc::clone(SPEC.get_or_init(|| Arc::new(lightweight_base_spec(RethChainId::base_mainnet()))))
}

impl MockBaseProvider {
    fn new() -> Self {
        Self {
            noop: NoopProvider::new(shared_base_mainnet_spec()),
            accounts: HashMap::new(),
            bytecodes: HashMap::new(),
            storage: HashMap::new(),
            block_hashes: HashMap::new(),
            headers: HashMap::new(),
            per_block_states: HashMap::new(),
        }
    }

    fn insert_account(&mut self, addr: Address, account: Account) {
        self.accounts.insert(addr, account);
    }

    fn insert_bytecode(&mut self, code_hash: B256, raw: Bytes) {
        self.bytecodes.insert(code_hash, Bytecode::new_raw(raw));
    }

    fn insert_storage(&mut self, addr: Address, slot: U256, value: U256) {
        self.storage
            .insert((addr, B256::from(slot.to_be_bytes::<32>())), value);
    }

    fn insert_block_storage(&mut self, block_hash: B256, addr: Address, slot: U256, value: U256) {
        self.per_block_states
            .entry(block_hash)
            .or_default()
            .storage
            .insert((addr, B256::from(slot.to_be_bytes::<32>())), value);
    }

    fn insert_block_account(&mut self, block_hash: B256, addr: Address, account: Account) {
        self.per_block_states
            .entry(block_hash)
            .or_default()
            .accounts
            .insert(addr, account);
    }

    fn insert_block_bytecode(&mut self, block_hash: B256, code_hash: B256, raw: Bytes) {
        self.per_block_states
            .entry(block_hash)
            .or_default()
            .bytecodes
            .insert(code_hash, Bytecode::new_raw(raw));
    }

    fn insert_header(&mut self, hash: B256, header: Header) {
        self.block_hashes.insert(header.number, hash);
        self.headers.insert(hash, header);
    }

    fn snapshot_for_block(&self, block_hash: B256) -> Self {
        let mut snap = self.clone();
        if let Some(ov) = self.per_block_states.get(&block_hash) {
            for (&addr, &acct) in &ov.accounts {
                snap.accounts.insert(addr, acct);
            }
            for (&ch, code) in &ov.bytecodes {
                snap.bytecodes.insert(ch, code.clone());
            }
            for (&key, &val) in &ov.storage {
                snap.storage.insert(key, val);
            }
        }
        snap
    }
}

impl AccountReader for MockBaseProvider {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        Ok(self.accounts.get(address).copied())
    }
}

impl BytecodeReader for MockBaseProvider {
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        Ok(self.bytecodes.get(code_hash).cloned())
    }
}

impl BlockHashReader for MockBaseProvider {
    fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
        Ok(self.block_hashes.get(&number).copied())
    }

    fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
        let mut out = Vec::new();
        for num in start..end {
            if let Some(&hash) = self.block_hashes.get(&num) {
                out.push(hash);
            }
        }
        Ok(out)
    }
}

impl StateRootProvider for MockBaseProvider {
    fn state_root(&self, state: HashedPostState) -> ProviderResult<B256> {
        self.noop.state_root(state)
    }

    fn state_root_from_nodes(&self, input: TrieInput) -> ProviderResult<B256> {
        self.noop.state_root_from_nodes(input)
    }

    fn state_root_with_updates(
        &self,
        state: HashedPostState,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.noop.state_root_with_updates(state)
    }

    fn state_root_from_nodes_with_updates(
        &self,
        input: TrieInput,
    ) -> ProviderResult<(B256, TrieUpdates)> {
        self.noop.state_root_from_nodes_with_updates(input)
    }
}

impl StorageRootProvider for MockBaseProvider {
    fn storage_root(
        &self,
        address: Address,
        hashed_storage: HashedStorage,
    ) -> ProviderResult<B256> {
        self.noop.storage_root(address, hashed_storage)
    }

    fn storage_proof(
        &self,
        address: Address,
        slot: B256,
        hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageProof> {
        self.noop.storage_proof(address, slot, hashed_storage)
    }

    fn storage_multiproof(
        &self,
        address: Address,
        slots: &[B256],
        hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageMultiProof> {
        self.noop.storage_multiproof(address, slots, hashed_storage)
    }
}

impl StateProofProvider for MockBaseProvider {
    fn proof(
        &self,
        input: TrieInput,
        address: Address,
        slots: &[B256],
    ) -> ProviderResult<AccountProof> {
        self.noop.proof(input, address, slots)
    }

    fn multiproof(
        &self,
        input: TrieInput,
        targets: MultiProofTargets,
    ) -> ProviderResult<MultiProof> {
        self.noop.multiproof(input, targets)
    }

    fn multiproof_v2(
        &self,
        input: TrieInput,
        targets: MultiProofTargetsV2,
    ) -> ProviderResult<DecodedMultiProofV2> {
        self.noop.multiproof_v2(input, targets)
    }

    fn witness(
        &self,
        input: TrieInput,
        target: HashedPostState,
        mode: ExecutionWitnessMode,
    ) -> ProviderResult<Vec<Bytes>> {
        self.noop.witness(input, target, mode)
    }
}

impl HashedPostStateProvider for MockBaseProvider {
    fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
        self.noop.hashed_post_state(bundle_state)
    }
}

impl StateProvider for MockBaseProvider {
    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        Ok(self.storage.get(&(account, storage_key)).copied())
    }
}

impl BlockNumReader for MockBaseProvider {
    fn chain_info(&self) -> ProviderResult<ChainInfo> {
        self.noop.chain_info()
    }

    fn best_block_number(&self) -> ProviderResult<u64> {
        Ok(self.block_hashes.keys().copied().max().unwrap_or(0))
    }

    fn last_block_number(&self) -> ProviderResult<u64> {
        self.best_block_number()
    }

    fn block_number(&self, hash: B256) -> ProviderResult<Option<u64>> {
        Ok(self.headers.get(&hash).map(|hdr| hdr.number))
    }
}

impl BlockIdReader for MockBaseProvider {
    fn pending_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.noop.pending_block_num_hash()
    }

    fn safe_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.noop.safe_block_num_hash()
    }

    fn finalized_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
        self.noop.finalized_block_num_hash()
    }
}

impl HeaderProvider for MockBaseProvider {
    type Header = Header;

    fn header(&self, block_hash: B256) -> ProviderResult<Option<Self::Header>> {
        Ok(self.headers.get(&block_hash).cloned())
    }

    fn header_by_number(&self, num: u64) -> ProviderResult<Option<Self::Header>> {
        Ok(self
            .block_hashes
            .get(&num)
            .and_then(|hash| self.headers.get(hash))
            .cloned())
    }

    fn headers_range(&self, range: impl RangeBounds<u64>) -> ProviderResult<Vec<Self::Header>> {
        let mut out: Vec<Header> = self
            .headers
            .values()
            .filter(|hdr| range.contains(&hdr.number))
            .cloned()
            .collect();
        out.sort_by_key(|hdr| hdr.number);
        Ok(out)
    }

    fn sealed_header(&self, number: u64) -> ProviderResult<Option<SealedHeader<Self::Header>>> {
        Ok(self.block_hashes.get(&number).and_then(|&hash| {
            self.headers
                .get(&hash)
                .map(|hdr| SealedHeader::new(hdr.clone(), hash))
        }))
    }

    fn sealed_headers_while(
        &self,
        range: impl RangeBounds<u64>,
        mut predicate: impl FnMut(&SealedHeader<Self::Header>) -> bool,
    ) -> ProviderResult<Vec<SealedHeader<Self::Header>>> {
        let mut out = Vec::new();
        let mut entries: Vec<(u64, B256)> = self
            .block_hashes
            .iter()
            .filter(|&(num, _)| range.contains(num))
            .map(|(&num, &hash)| (num, hash))
            .collect();
        entries.sort_by_key(|&(num, _)| num);
        for (_, hash) in entries {
            if let Some(hdr) = self.headers.get(&hash) {
                let sealed = SealedHeader::new(hdr.clone(), hash);
                if !predicate(&sealed) {
                    break;
                }
                out.push(sealed);
            }
        }
        Ok(out)
    }
}

impl StateProviderFactory for MockBaseProvider {
    type Primitives = BasePrimitives;

    fn latest(&self) -> ProviderResult<StateProviderBox> {
        Ok(Box::new(self.clone()))
    }

    fn state_with_block_appended(
        &self,
        _parent_hash: B256,
        _block: ExecutedBlock<Self::Primitives>,
    ) -> ProviderResult<StateProviderBox> {
        Ok(Box::new(self.clone()))
    }

    fn state_by_block_id(&self, block_id: BlockId) -> ProviderResult<StateProviderBox> {
        match block_id {
            BlockId::Number(tag) => self.state_by_block_number_or_tag(tag),
            BlockId::Hash(hash) => self.state_by_block_hash(hash.block_hash),
        }
    }

    fn state_by_block_number_or_tag(
        &self,
        number_or_tag: BlockNumberOrTag,
    ) -> ProviderResult<StateProviderBox> {
        match number_or_tag {
            BlockNumberOrTag::Number(n) => self.history_by_block_number(n),
            _ => self.latest(),
        }
    }

    fn history_by_block_number(&self, block: u64) -> ProviderResult<StateProviderBox> {
        if let Some(&hash) = self.block_hashes.get(&block) {
            Ok(Box::new(self.snapshot_for_block(hash)))
        } else {
            Err(ProviderError::StateForNumberNotFound(block))
        }
    }

    fn history_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
        if self.headers.contains_key(&block) {
            Ok(Box::new(self.snapshot_for_block(block)))
        } else {
            Err(ProviderError::StateForHashNotFound(block))
        }
    }

    fn state_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
        self.history_by_block_hash(block)
    }

    fn pending(&self) -> ProviderResult<StateProviderBox> {
        self.latest()
    }

    fn pending_state_by_hash(&self, _block_hash: B256) -> ProviderResult<Option<StateProviderBox>> {
        Ok(Some(Box::new(self.clone())))
    }

    fn maybe_pending(&self) -> ProviderResult<Option<StateProviderBox>> {
        Ok(Some(Box::new(self.clone())))
    }
}

fn deterministic_hash(tag: u8, num: u64) -> B256 {
    let mut seed = [0u8; 9];
    seed[0] = tag;
    if let Some(dst) = seed.get_mut(1..9) {
        dst.copy_from_slice(&num.to_be_bytes());
    }
    keccak256(seed)
}

fn dummy_l1_info_deposit(block_number: u64) -> BaseTxEnvelope {
    let tx = TxDeposit {
        source_hash: deterministic_hash(0x01, block_number),
        from: SystemAddresses::DEPOSITOR_ACCOUNT,
        to: TxKind::Call(Address::repeat_byte(0x15)),
        mint: 0,
        value: U256::ZERO,
        gas_limit: 1_000_000,
        is_system_transaction: false,
        input: Bytes::from_static(&[0x44, 0x0a, 0x5e, 0x20]),
    };
    BaseTxEnvelope::Deposit(tx.seal_slow())
}

fn build_base_denim_block(
    number: u64,
    parent_hash: B256,
    timestamp_secs: u64,
    millis_part: Option<u16>,
    extra_txs: Vec<(BaseTxEnvelope, Address)>,
    fork_tag: u8,
) -> eyre::Result<RecoveredBlock<BaseBlock>> {
    let mut txs = Vec::new();
    let mut senders = Vec::new();

    if let Some(ms) = millis_part {
        txs.push(dummy_l1_info_deposit(number));
        senders.push(SystemAddresses::DEPOSITOR_ACCOUNT);
        let base_time_tx = BaseTimeUpdateTx::new(ms)?.into_deposit_tx(number);
        txs.push(BaseTxEnvelope::Deposit(base_time_tx));
        senders.push(SystemAddresses::DEPOSITOR_ACCOUNT);
    }

    for (tx, sender) in extra_txs {
        txs.push(tx);
        senders.push(sender);
    }

    let header = Header {
        parent_hash,
        number,
        state_root: deterministic_hash(fork_tag.wrapping_add(0x40), number),
        timestamp: timestamp_secs,
        base_fee_per_gas: Some(1_000_000),
        mix_hash: deterministic_hash(fork_tag.wrapping_add(0x80), number),
        gas_limit: 60_000_000,
        ..Header::default()
    };
    let block = BaseBlock {
        header,
        body: BlockBody {
            transactions: txs,
            ommers: Vec::new(),
            withdrawals: None,
        },
    };
    let hash = deterministic_hash(fork_tag, number);
    let sealed = reth_primitives_traits::SealedBlock::new_unchecked(block, hash);
    Ok(RecoveredBlock::new_sealed(sealed, senders))
}

fn register_block_header(provider: &mut MockBaseProvider, block: &RecoveredBlock<BaseBlock>) {
    provider.insert_header(block.hash(), block.header().clone());
}

fn single_block_chain(
    block: RecoveredBlock<BaseBlock>,
    bundle: BundleState,
    receipts: Vec<BaseReceipt>,
) -> RethChain<BasePrimitives> {
    let first_block = block.number();
    let outcome = ExecutionOutcome::new(bundle, vec![receipts], first_block, Vec::new());
    RethChain::new([block], outcome, BTreeMap::new())
}

fn make_anchor(provider: &mut MockBaseProvider, number: u64, timestamp_secs: u64) -> BlockRef {
    let hash = deterministic_hash(0xA0, number);
    let header = Header {
        parent_hash: B256::ZERO,
        number,
        state_root: deterministic_hash(0xE0, number),
        timestamp: timestamp_secs,
        base_fee_per_gas: Some(1_000_000),
        mix_hash: deterministic_hash(0xF0, number),
        gas_limit: 60_000_000,
        ..Header::default()
    };
    provider.insert_header(hash, header.clone());
    BlockRef {
        chain: BASE_CHAIN,
        number,
        hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
    }
}

#[test]
fn mdbx_bridge_serves_accounts_bytecodes_storage_block_hashes_and_enforces_tmpo19_invariants()
-> eyre::Result<()> {
    let eoa = Address::repeat_byte(0x11);
    let contract = Address::repeat_byte(0x22);
    let empty_acct = Address::repeat_byte(0x33);
    let absent_acct = Address::repeat_byte(0x44);
    let runtime_code =
        Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let code_hash = keccak256(&runtime_code);
    let missing_code_hash = B256::repeat_byte(0xEE);

    let mut provider = MockBaseProvider::new();
    let anchor = make_anchor(&mut provider, 100, BASE_DENIM_TIMESTAMP);

    provider.insert_account(eoa, Account::new(7, U256::from(5_000u64), None));
    provider.insert_account(
        contract,
        Account::new(1, U256::from(100u64), Some(code_hash)),
    );
    provider.insert_account(
        empty_acct,
        Account::new(0, U256::ZERO, Some(KECCAK256_EMPTY)),
    );
    provider.insert_bytecode(code_hash, runtime_code.clone());
    provider.insert_storage(contract, U256::from(3u64), U256::from(0xDEAD_BEEFu64));

    let bridge = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        anchor.number,
        anchor.hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?;
    assert_eq!(bridge.chain(), BASE_CHAIN);
    assert_eq!(bridge.pinned_block_number(), 100);
    assert_eq!(bridge.pinned_block_hash(), anchor.hash);

    let reader = bridge.canonical_reader();

    // Present EOA -> Some with code stripped to None (TMPO19-29).
    let eoa_info = reader
        .basic_account(eoa)?
        .ok_or_else(|| eyre::eyre!("expected EOA account"))?;
    assert_eq!(eoa_info.nonce, 7);
    assert_eq!(eoa_info.balance, U256::from(5_000u64));
    assert_eq!(eoa_info.code_hash, KECCAK256_EMPTY);
    assert!(eoa_info.code.is_none());

    // Absent & EIP-161-empty accounts normalize to None (TMPO19-13 / TMPO19-19).
    assert_eq!(reader.basic_account(absent_acct)?, None);
    assert_eq!(reader.basic_account(empty_acct)?, None);

    // Contract loads metadata with code == None and bytecode strictly via code_by_hash.
    let contract_info = reader
        .basic_account(contract)?
        .ok_or_else(|| eyre::eyre!("expected contract account"))?;
    assert_eq!(contract_info.code_hash, code_hash);
    assert!(contract_info.code.is_none());
    let loaded_code = reader.code_by_hash(code_hash)?;
    assert_eq!(loaded_code.original_byte_slice(), runtime_code.as_ref());

    // Empty hashes resolve to empty bytecode; unknown non-empty hash fails closed.
    assert!(reader.code_by_hash(KECCAK256_EMPTY)?.is_empty());
    assert!(reader.code_by_hash(B256::ZERO)?.is_empty());
    let miss_code = reader.code_by_hash(missing_code_hash);
    assert!(matches!(miss_code, Err(SimError::MissingWitness { .. })));

    // Storage lookup & zero-absence semantics.
    assert_eq!(
        reader.storage_at(contract, U256::from(3u64))?,
        U256::from(0xDEAD_BEEFu64)
    );
    assert_eq!(reader.storage_at(contract, U256::from(99u64))?, U256::ZERO);

    // Block hash lookup & fail-closed missing witness.
    assert_eq!(reader.block_hash(100)?, anchor.hash);
    let miss_block = reader.block_hash(999);
    assert!(matches!(miss_block, Err(SimError::MissingWitness { .. })));

    // Verify LayeredOverlayDb works zero-clone over CanonicalStateReader::MdbxLocal.
    let layered = LayeredOverlayDb::with_layers(&reader, None, None, None);
    assert_eq!(
        layered.storage_at(contract, U256::from(3u64))?,
        U256::from(0xDEAD_BEEFu64)
    );
    reader.clear_cache();

    drop(reader);
    bridge.shutdown();
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bundle_state_to_diff_view_translates_accounts_storage_codes_and_logs_deterministically()
-> eyre::Result<()> {
    let created_addr = Address::repeat_byte(0x21);
    let changed_addr = Address::repeat_byte(0x22);
    let destroyed_addr = Address::repeat_byte(0x23);
    let recreated_addr = Address::repeat_byte(0x24);
    let untouched_addr = Address::repeat_byte(0x25);

    let deployed_bytes = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
    let deployed_hash = keccak256(&deployed_bytes);
    let inline_bytes = Bytes::from_static(&[0x60, 0x02, 0x00]);
    let inline_hash = keccak256(&inline_bytes);

    let mut bundle = BundleState::default();

    // 1. Created contract with storage + bytecode in bundle.contracts.
    let mut created_storage = revm::primitives::HashMap::default();
    created_storage.insert(
        U256::from(1u64),
        StorageSlot::new_changed(U256::ZERO, U256::from(777u64)),
    );
    bundle.state.insert(
        created_addr,
        BundleAccount::new(
            None,
            Some(AccountInfo::new(
                U256::from(10u64),
                1,
                deployed_hash,
                revm::bytecode::Bytecode::default(),
            )),
            created_storage,
            AccountStatus::InMemoryChange,
        ),
    );
    bundle.contracts.insert(
        deployed_hash,
        revm::bytecode::Bytecode::new_raw(deployed_bytes.clone()),
    );

    // 2. Changed account with one changed slot, one unchanged slot (must be skipped), and inline
    //    bytecode absent from bundle.contracts (verifying TMPO19-29 fallback capture).
    let mut changed_storage = revm::primitives::HashMap::default();
    changed_storage.insert(
        U256::from(2u64),
        StorageSlot::new_changed(U256::from(10u64), U256::from(20u64)),
    );
    changed_storage.insert(
        U256::from(3u64),
        StorageSlot::new_changed(U256::from(5u64), U256::from(5u64)),
    );
    bundle.state.insert(
        changed_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::from(100u64),
                2,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::from(250u64),
                3,
                inline_hash,
                revm::bytecode::Bytecode::new_raw(inline_bytes.clone()),
            )),
            changed_storage,
            AccountStatus::Changed,
        ),
    );

    // 3. Destroyed account.
    bundle.state.insert(
        destroyed_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::from(99u64),
                4,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            None,
            revm::primitives::HashMap::default(),
            AccountStatus::Destroyed,
        ),
    );

    // 4. DestroyedChanged account.
    bundle.state.insert(
        recreated_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::from(1u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::from(2u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            revm::primitives::HashMap::default(),
            AccountStatus::DestroyedChanged,
        ),
    );

    // 5. Unmodified Loaded account (must be skipped).
    bundle.state.insert(
        untouched_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::from(50u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::from(50u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            revm::primitives::HashMap::default(),
            AccountStatus::Loaded,
        ),
    );

    let user_tx = BaseTxEnvelope::Deposit(
        TxDeposit {
            source_hash: deterministic_hash(0x55, 1),
            from: Address::repeat_byte(0xAA),
            to: TxKind::Call(changed_addr),
            mint: 0,
            value: U256::ZERO,
            gas_limit: 200_000,
            is_system_transaction: false,
            input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        }
        .seal_slow(),
    );
    let block = build_base_denim_block(
        501,
        deterministic_hash(0xA0, 500),
        BASE_DENIM_TIMESTAMP.saturating_add(10),
        Some(600),
        vec![(user_tx, Address::repeat_byte(0xAA))],
        0xB0,
    )?;

    let topic0 = B256::repeat_byte(0xCC);
    let log = Log {
        address: changed_addr,
        data: LogData::new_unchecked(vec![topic0], Bytes::from_static(&[0x01, 0x02, 0x03, 0x04])),
    };
    let receipts = vec![
        BaseReceipt::Deposit(DepositReceipt {
            inner: Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: 45_000,
                logs: Vec::new(),
            },
            deposit_nonce: None,
            deposit_receipt_version: None,
        }),
        BaseReceipt::Deposit(DepositReceipt {
            inner: Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: 95_000,
                logs: Vec::new(),
            },
            deposit_nonce: None,
            deposit_receipt_version: None,
        }),
        BaseReceipt::Deposit(DepositReceipt {
            inner: Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: 165_000,
                logs: vec![log],
            },
            deposit_nonce: Some(1),
            deposit_receipt_version: Some(1),
        }),
    ];

    let chain = single_block_chain(block, bundle, receipts);
    let notification = ExExNotification::ChainCommitted {
        new: Arc::new(chain),
    };
    let feed = translate_notification(&notification)?;

    let ChainFeedEvent::CanonicalCommitted {
        chain: ev_chain,
        blocks,
        diff,
    } = feed
    else {
        return Err(eyre::eyre!("expected CanonicalCommitted"));
    };

    assert_eq!(ev_chain, BASE_CHAIN);
    assert_eq!(blocks.len(), 1);
    let frame = blocks
        .first()
        .ok_or_else(|| eyre::eyre!("missing block frame"))?;
    assert_eq!(
        frame.timestamp_ms,
        Some(
            BASE_DENIM_TIMESTAMP
                .saturating_add(10)
                .saturating_mul(1_000)
                .saturating_add(600)
        )
    );
    assert_eq!(frame.transactions.len(), 3);
    let tx2 = frame
        .transactions
        .get(2)
        .ok_or_else(|| eyre::eyre!("missing user tx"))?;
    assert_eq!(tx2.status_code, TxExecutionStatus::Succeeded);
    assert_eq!(tx2.gas_used, 70_000);
    assert_eq!(tx2.to, Some(changed_addr));

    // Unmodified Loaded account skipped; remaining 4 sorted by address.
    assert_eq!(diff.account_diffs.len(), 4);
    let statuses: Vec<(Address, AccountTransitionKind)> = diff
        .account_diffs
        .iter()
        .map(|a| (a.address, a.status))
        .collect();
    assert_eq!(
        statuses,
        vec![
            (created_addr, AccountTransitionKind::Created),
            (changed_addr, AccountTransitionKind::Changed),
            (destroyed_addr, AccountTransitionKind::Destroyed),
            (recreated_addr, AccountTransitionKind::DestroyedChanged),
        ]
    );

    // Only genuinely changed storage slots emitted (slot 3 unchanged -> omitted).
    assert_eq!(diff.storage_diffs.len(), 2);
    let s0 = diff
        .storage_diffs
        .first()
        .ok_or_else(|| eyre::eyre!("missing first storage diff"))?;
    assert_eq!(
        (s0.address, s0.slot, s0.next_value),
        (created_addr, U256::from(1u64), U256::from(777u64))
    );
    let s1 = diff
        .storage_diffs
        .get(1)
        .ok_or_else(|| eyre::eyre!("missing second storage diff"))?;
    assert_eq!(
        (s1.address, s1.slot, s1.prev_value, s1.next_value),
        (
            changed_addr,
            U256::from(2u64),
            U256::from(10u64),
            U256::from(20u64)
        )
    );

    // Both bundle.contracts AND inline bytecode captured cleanly.
    assert_eq!(diff.deployed_codes.len(), 2);
    assert!(
        diff.deployed_codes
            .iter()
            .any(|c| c.codehash == deployed_hash && c.bytecode == deployed_bytes)
    );
    assert!(
        diff.deployed_codes
            .iter()
            .any(|c| c.codehash == inline_hash && c.bytecode == inline_bytes)
    );

    // Committed receipt log captured cleanly.
    assert_eq!(diff.receipt_logs.len(), 1);
    let rl = diff
        .receipt_logs
        .first()
        .ok_or_else(|| eyre::eyre!("missing receipt log"))?;
    assert_eq!(rl.block_number, 501);
    assert_eq!(rl.tx_index, 2);
    assert_eq!(rl.log_index, 0);
    assert_eq!(rl.address, changed_addr);
    assert_eq!(rl.topics.as_slice(), &[topic0]);

    // CoWStateDelta conversion honors TMPO19-13/19/29.
    let delta = diff.to_cow_state_delta();
    let mut base_provider = MockBaseProvider::new();
    base_provider.insert_account(destroyed_addr, Account::new(4, U256::from(99u64), None));
    let bridge = BaseMdbxStateBridge::spawn_base(
        500,
        deterministic_hash(0xA0, 500),
        Box::new(base_provider),
    )?;
    let base_reader = bridge.canonical_reader();
    let post = LayeredOverlayDb::with_active(&base_reader, &delta);
    assert_eq!(post.basic_account(destroyed_addr)?, None);
    assert_eq!(
        post.code_by_hash(deployed_hash)?.original_byte_slice(),
        deployed_bytes.as_ref()
    );
    drop(base_reader);
    bridge.shutdown();
    Ok(())
}

fn write_test_seed_snapshot(dir: &Path, anchor: BlockRef) -> eyre::Result<std::path::PathBuf> {
    let path = dir.join(format!("seed-{}.rkyv", anchor.number));
    let snap = build_empty_base_snapshot(anchor);
    snap.write_rkyv_file(&path)?;
    Ok(path)
}

#[tokio::test]
async fn base_denim_200ms_basetime_slots_and_zero_flashblocks_passthrough() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let mut config = HpmBaseHostConfig::new(dir.path());
    assert_eq!(BASE_DENIM_BLOCK_INTERVAL_MS, 200);
    assert_eq!(
        BASE_TIME_PREDEPLOY,
        alloy_primitives::address!("0x4200000000000000000000000000000000000030")
    );

    // Pre-Denim block without BaseTime tx produces None.
    let pre_denim = build_base_denim_block(
        10,
        deterministic_hash(0x09, 9),
        BASE_DENIM_TIMESTAMP.saturating_sub(100),
        None,
        Vec::new(),
        0x09,
    )?;
    assert_eq!(extract_base_timestamp_ms(&pre_denim), None);

    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(120);
    let anchor = make_anchor(&mut provider, 1_000, base_sec);
    config.seed_snapshot_path = Some(write_test_seed_snapshot(dir.path(), anchor)?);

    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open(&config, anchor, None, Arc::clone(&bus))?;
    let init_reader = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        anchor.number,
        anchor.hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?
    .into_reader();
    let mut sentinel = BaseSentinelExExDriver::open(
        &config,
        anchor,
        1_000_000,
        B256::ZERO,
        init_reader,
        Arc::clone(&bus),
    )?;

    // 6 consecutive 200 ms canonical blocks spanning a full 1-second rollover (000..800 + next 000).
    let schedule: [(u64, u64, u16); 6] = [
        (1_001, base_sec.saturating_add(1), 0),
        (1_002, base_sec.saturating_add(1), 200),
        (1_003, base_sec.saturating_add(1), 400),
        (1_004, base_sec.saturating_add(1), 600),
        (1_005, base_sec.saturating_add(1), 800),
        (1_006, base_sec.saturating_add(2), 0),
    ];

    let mut parent = anchor.hash;
    for (num, ts_sec, ms_part) in schedule {
        let block = build_base_denim_block(num, parent, ts_sec, Some(ms_part), Vec::new(), 0xC0)?;
        let expected_ms = ts_sec
            .saturating_mul(1_000)
            .saturating_add(u64::from(ms_part));
        assert_eq!(extract_base_timestamp_ms(&block), Some(expected_ms));
        register_block_header(&mut provider, &block);
        parent = block.hash();

        let notif = ExExNotification::ChainCommitted {
            new: Arc::new(single_block_chain(
                block,
                BundleState::default(),
                Vec::new(),
            )),
        };
        let _ = indexer.handle_notification(&notif, &provider)?;
        let _ = sentinel.handle_notification(&notif, &provider).await?;

        let pin = sentinel.engine().overlay_pin();
        assert_eq!(pin.canonical_block_number, num);
        assert_eq!(pin.effective_timestamp_ms, Some(expected_ms));
        // Base post-Denim: Layer-1 preconf overlay MUST remain strictly pass-through (zero Flashblocks).
        assert_eq!(pin.preconf_index, None);
    }

    Ok(())
}

#[tokio::test]
async fn base_denim_5_block_cadenced_rkyv_publication_with_per_block_redb_wal_and_live_watch_scc()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let config = HpmBaseHostConfig::new(dir.path());
    assert_eq!(
        config.rkyv_checkpoint_cadence_blocks,
        BASE_DENIM_RKYV_CADENCE_BLOCKS
    );
    assert_eq!(config.rkyv_checkpoint_cadence_blocks, 5);

    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(300);
    let anchor = make_anchor(&mut provider, 0, base_sec);

    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open(&config, anchor, None, Arc::clone(&bus))?;
    let init_reader = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        anchor.number,
        anchor.hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?
    .into_reader();
    let mut sentinel = BaseSentinelExExDriver::open(
        &config,
        anchor,
        1_000_000,
        B256::ZERO,
        init_reader,
        Arc::clone(&bus),
    )?;

    let genesis_rkyv_path = indexer.checkpoint().rkyv_snapshot_file.clone();
    assert!(Path::new(&genesis_rkyv_path).exists());

    let mut parent = anchor.hash;
    let mut block5_rkyv_path = String::new();

    for num in 1u64..=10 {
        let ts_sec = base_sec.saturating_add(num / 5).saturating_add(1);
        let ms_part = u16::try_from((num % 5).saturating_mul(200)).unwrap_or(0);
        let block = build_base_denim_block(num, parent, ts_sec, Some(ms_part), Vec::new(), 0xD0)?;
        register_block_header(&mut provider, &block);
        let hash = block.hash();
        parent = hash;

        let notif = ExExNotification::ChainCommitted {
            new: Arc::new(single_block_chain(
                block,
                BundleState::default(),
                Vec::new(),
            )),
        };
        let idx_out = indexer.handle_notification(&notif, &provider)?;
        let sent_out = sentinel.handle_notification(&notif, &provider).await?;

        // Every 200 ms block commits to redb ACID WAL & emits FinishedHeight strictly post-fsync!
        assert_eq!(idx_out.finished_height, Some(BlockNumHash::new(num, hash)));
        assert_eq!(sent_out.finished_height, Some(BlockNumHash::new(num, hash)));
        assert_eq!(indexer.checkpoint().block_number, num);
        assert_eq!(indexer.checkpoint().finished_height, num);

        // Immediate in-process watch AND scc::HashMap snapshot sharing on EVERY block!
        let shared = sentinel
            .latest_shared_snapshot()
            .ok_or_else(|| eyre::eyre!("missing scc shared snapshot at block {num}"))?;
        let watched = sentinel
            .latest_watched_snapshot()
            .ok_or_else(|| eyre::eyre!("missing watch snapshot at block {num}"))?;
        assert_eq!(shared.header.block_number, num);
        assert_eq!(shared.header.format_version, PoolSnapshot::FORMAT_VERSION);
        assert_eq!(watched.header.block_number, num);
        assert_eq!(shared.header.generation, watched.header.generation);

        let published = idx_out
            .step
            .published_header
            .as_ref()
            .ok_or_else(|| eyre::eyre!("missing published header at block {num}"))?;

        if num < 5 {
            // Blocks 1..=4 reuse genesis on-disk .rkyv file (cadence = 5 blocks = 1 s).
            assert_eq!(published.rkyv_snapshot_path, genesis_rkyv_path);
        } else if num == 5 {
            // Block 5 hits 5-block (1 s) cadence -> fresh crash-atomic .rkyv written & BLAKE3 verified!
            assert_ne!(published.rkyv_snapshot_path, genesis_rkyv_path);
            assert!(Path::new(&published.rkyv_snapshot_path).exists());
            let _verified = verify_and_read_pool_snapshot(published)?;
            block5_rkyv_path.clone_from(&published.rkyv_snapshot_path);
        } else if num < 10 {
            // Blocks 6..=9 reuse block 5's on-disk .rkyv file while WAL commits every block!
            assert_eq!(published.rkyv_snapshot_path, block5_rkyv_path);
        } else {
            // Block 10 hits 5-block cadence again -> fresh crash-atomic .rkyv file!
            assert_ne!(published.rkyv_snapshot_path, block5_rkyv_path);
            assert!(Path::new(&published.rkyv_snapshot_path).exists());
            let _verified = verify_and_read_pool_snapshot(published)?;
        }
    }

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chain_committed_reorged_reverted_finished_height_safety_and_warm_restart_exex_head()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let mut config = HpmBaseHostConfig::new(dir.path());
    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(600);
    let anchor = make_anchor(&mut provider, 10, base_sec);
    config.seed_snapshot_path = Some(write_test_seed_snapshot(dir.path(), anchor)?);

    let b11 = build_base_denim_block(
        11,
        anchor.hash,
        base_sec.saturating_add(1),
        Some(0),
        Vec::new(),
        0x11,
    )?;
    let b12 = build_base_denim_block(
        12,
        b11.hash(),
        base_sec.saturating_add(1),
        Some(200),
        Vec::new(),
        0x11,
    )?;
    let b13 = build_base_denim_block(
        13,
        b12.hash(),
        base_sec.saturating_add(1),
        Some(400),
        Vec::new(),
        0x11,
    )?;
    register_block_header(&mut provider, &b11);
    register_block_header(&mut provider, &b12);
    register_block_header(&mut provider, &b13);

    // Replacement fork diverging at block 11 -> [12', 13', 14'].
    let b12_alt = build_base_denim_block(
        12,
        b11.hash(),
        base_sec.saturating_add(1),
        Some(200),
        Vec::new(),
        0x22,
    )?;
    let b13_alt = build_base_denim_block(
        13,
        b12_alt.hash(),
        base_sec.saturating_add(1),
        Some(400),
        Vec::new(),
        0x22,
    )?;
    let b14_alt = build_base_denim_block(
        14,
        b13_alt.hash(),
        base_sec.saturating_add(1),
        Some(600),
        Vec::new(),
        0x22,
    )?;
    register_block_header(&mut provider, &b12_alt);
    register_block_header(&mut provider, &b13_alt);
    register_block_header(&mut provider, &b14_alt);

    let expected_head_after_reorg = ExExHead::new(BlockNumHash::new(13, b13_alt.hash()));

    {
        let bus = SharedBaseExExBus::new();
        let mut indexer = BaseIndexerExExDriver::open(&config, anchor, None, Arc::clone(&bus))?;
        let init_reader = BaseMdbxStateBridge::from_factory(
            &provider,
            BASE_CHAIN,
            anchor.number,
            anchor.hash,
            DEFAULT_STATE_CHANNEL_CAPACITY,
        )?
        .into_reader();
        let mut sentinel = BaseSentinelExExDriver::open(
            &config,
            anchor,
            1_000_000,
            B256::ZERO,
            init_reader,
            Arc::clone(&bus),
        )?;

        // 1. ChainCommitted for blocks 11, 12, 13 -> FinishedHeight advances monotonically.
        for blk in [&b11, &b12, &b13] {
            let notif = ExExNotification::ChainCommitted {
                new: Arc::new(single_block_chain(
                    blk.clone(),
                    BundleState::default(),
                    Vec::new(),
                )),
            };
            let idx_out = indexer.handle_notification(&notif, &provider)?;
            let sent_out = sentinel.handle_notification(&notif, &provider).await?;
            assert_eq!(
                idx_out.finished_height,
                Some(BlockNumHash::new(blk.number(), blk.hash()))
            );
            assert_eq!(
                sent_out.finished_height,
                Some(BlockNumHash::new(blk.number(), blk.hash()))
            );
        }

        // 2. ChainReverted for block 13 -> NEVER emits or advances FinishedHeight!
        let revert_notif = ExExNotification::ChainReverted {
            old: Arc::new(single_block_chain(
                b13.clone(),
                BundleState::default(),
                Vec::new(),
            )),
        };
        let idx_rev = indexer.handle_notification(&revert_notif, &provider)?;
        assert_eq!(idx_rev.finished_height, None);
        assert_eq!(indexer.checkpoint().block_number, 12);
        assert_eq!(indexer.checkpoint().block_hash.to_b256(), b12.hash());

        let sent_rev = sentinel
            .handle_notification(&revert_notif, &provider)
            .await?;
        assert_eq!(sent_rev.finished_height, None);
        assert_eq!(sentinel.engine().overlay_pin().canonical_block_number, 12);
        assert_eq!(
            sentinel.engine().overlay_pin().canonical_block_hash,
            b12.hash()
        );

        // 3. ChainReorged replacing block 12 with [12', 13'] -> unwinds 12, commits 12' & 13',
        //    emits FinishedHeight(13, b13_alt) strictly post-fsync, and lifts sentinel suspension!
        let old_chain = single_block_chain(b12.clone(), BundleState::default(), Vec::new());
        let new_chain = RethChain::new(
            [b12_alt.clone(), b13_alt.clone()],
            ExecutionOutcome::new(
                BundleState::default(),
                vec![Vec::new(), Vec::new()],
                12,
                Vec::new(),
            ),
            BTreeMap::new(),
        );
        let reorg_notif = ExExNotification::ChainReorged {
            old: Arc::new(old_chain),
            new: Arc::new(new_chain),
        };
        let idx_reorg = indexer.handle_notification(&reorg_notif, &provider)?;
        assert_eq!(
            idx_reorg.finished_height,
            Some(BlockNumHash::new(13, b13_alt.hash()))
        );
        assert_eq!(indexer.checkpoint().block_number, 13);
        assert_eq!(indexer.checkpoint().block_hash.to_b256(), b13_alt.hash());

        let sent_reorg = sentinel
            .handle_notification(&reorg_notif, &provider)
            .await?;
        assert_eq!(
            sent_reorg.finished_height,
            Some(BlockNumHash::new(13, b13_alt.hash()))
        );
        assert_eq!(sentinel.engine().overlay_pin().canonical_block_number, 13);
        assert_eq!(
            sentinel.engine().overlay_pin().canonical_block_hash,
            b13_alt.hash()
        );
        // Sentinel drained indexer's matching SnapshotPublished(13, b13_alt) -> suspension lifted!
        assert!(!sentinel.engine().is_suspended_for_reorg_sync());
    }

    // 4. Warm restart: reopen both drivers from the same redb data_dir via `open_from_provider`
    //    and verify ExExHead recovery matches persisted ExExCheckpoint (13, b13_alt) and continues
    //    seamlessly at 14'!
    let bus_restarted = SharedBaseExExBus::new();
    let mut indexer_restarted = BaseIndexerExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(14, b14_alt.hash()),
        &provider,
        Arc::clone(&bus_restarted),
    )?;
    assert_eq!(
        indexer_restarted.startup_exex_head(),
        expected_head_after_reorg
    );

    let mut sentinel_restarted = BaseSentinelExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(14, b14_alt.hash()),
        &provider,
        Arc::clone(&bus_restarted),
    )?;
    assert_eq!(
        sentinel_restarted.startup_exex_head(),
        expected_head_after_reorg
    );

    let notif_14 = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(
            b14_alt.clone(),
            BundleState::default(),
            Vec::new(),
        )),
    };
    let idx_14 = indexer_restarted.handle_notification(&notif_14, &provider)?;
    let sent_14 = sentinel_restarted
        .handle_notification(&notif_14, &provider)
        .await?;
    assert_eq!(
        idx_14.finished_height,
        Some(BlockNumHash::new(14, b14_alt.hash()))
    );
    assert_eq!(
        sent_14.finished_height,
        Some(BlockNumHash::new(14, b14_alt.hash()))
    );

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn in_process_indexer_to_sentinel_lane0_risk_propagation_and_watchlist_sync()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let watched_proxy = Address::repeat_byte(0x77);
    let old_impl = Address::repeat_byte(0x11);
    let new_impl = Address::repeat_byte(0x99);

    let mut config = HpmBaseHostConfig::new(dir.path());
    config.initial_watchlist_addresses.push(watched_proxy);
    // Keep Channel-3 replay disabled here to prove Channel-2 silent zero-log SSTORE alone
    // catches proxy implementation mutations and fires critical lane_id = 0 risk alerts.
    config.enable_channel3_replay = false;

    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(900);
    let anchor = make_anchor(&mut provider, 200, base_sec);
    config.seed_snapshot_path = Some(write_test_seed_snapshot(dir.path(), anchor)?);

    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open(&config, anchor, None, Arc::clone(&bus))?;
    let init_reader = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        anchor.number,
        anchor.hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?
    .into_reader();
    let mut sentinel = BaseSentinelExExDriver::open(
        &config,
        anchor,
        1_000_000,
        B256::ZERO,
        init_reader,
        Arc::clone(&bus),
    )?;

    // Handshake: indexer drains sentinel's initial SentinelWatchlistSync and broadcasts WatchlistAck
    // on lane_id = 0; sentinel consumes WatchlistAck and marks watchlist synced.
    let acks = indexer.drain_watchlist_syncs()?;
    assert_eq!(acks.len(), 1);
    let initial_outcomes = sentinel.drain_indexer_events()?;
    assert!(initial_outcomes.iter().any(|o| matches!(
        o,
        IndexerEventOutcome::WatchlistAcknowledged {
            fully_synced: true,
            ..
        }
    )));
    assert!(sentinel.engine().watchlist().is_synced());

    // Silent zero-log EIP-1967 implementation slot mutation on `watched_proxy` at block 201!
    let mut bundle = BundleState::default();
    let eip1967_slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    let old_slot_val = U256::from_be_slice(old_impl.as_slice());
    let new_slot_val = U256::from_be_slice(new_impl.as_slice());
    let mut proxy_storage = revm::primitives::HashMap::default();
    proxy_storage.insert(
        eip1967_slot,
        StorageSlot::new_changed(old_slot_val, new_slot_val),
    );
    bundle.state.insert(
        watched_proxy,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            proxy_storage,
            AccountStatus::Changed,
        ),
    );

    let b201 = build_base_denim_block(
        201,
        anchor.hash,
        base_sec.saturating_add(1),
        Some(200),
        Vec::new(),
        0xE0,
    )?;
    register_block_header(&mut provider, &b201);
    let notif = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(b201, bundle, Vec::new())),
    };

    // Indexer detects silent proxy upgrade via Channel 2 and emits Critical ProtocolRiskSignal on lane_id = 0.
    let idx_out = indexer.handle_notification(&notif, &provider)?;
    assert!(
        idx_out.step.risk_signals.iter().any(|sig| {
            sig.severity == RiskSeverity::Critical
                && matches!(
                    sig.kind,
                    ProtocolRiskKind::ProxyImplementationChanged { contract, .. }
                        if contract.to_address() == watched_proxy
                )
        }),
        "expected Critical ProxyImplementationChanged signal from silent EIP-1967 SSTORE"
    );

    // Sentinel receives the lane_id = 0 risk signal directly in-process and fires ProxyOrAdminMutation!
    let sent_out = sentinel.handle_notification(&notif, &provider).await?;
    let fired = sent_out.indexer_outcomes.iter().find_map(|o| match o {
        IndexerEventOutcome::RiskSignalEvaluated {
            fired_trigger: Some(trigger),
        } => Some(trigger),
        _ => None,
    });
    let trigger = fired.ok_or_else(|| {
        eyre::eyre!(
            "expected sentinel to fire trigger from in-process lane_id=0 ProtocolRiskSignal"
        )
    })?;
    assert_eq!(trigger.class(), TriggerClass::ProxyOrAdminMutation);

    Ok(())
}

#[test]
fn base_node_runner_install_hpm_base_exexes_wires_both_exexes() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let config = HpmBaseHostConfig::new(dir.path());

    // Direct NodeHooks extension wiring (`BaseNodeExtension` + `FromExtensionConfig`).
    let ext = Box::new(HpmBaseExExExtension::from_config(config.clone()));
    let _hooks = ext.apply(NodeHooks::new());

    // Real `BaseNodeRunner` installation via `install_hpm_base_exexes`.
    let mut runner = BaseNodeRunner::new(RollupArgs::default());
    install_hpm_base_exexes(&mut runner, config);
    let dbg = format!("{runner:?}");
    assert!(dbg.contains("extensions: 1"));

    Ok(())
}

// ============================================================================
// Wave-2 Slice-1 Regression Tests (W2-01, W2-03, W2-04, W2-05, W2-08, W2-09)
// ============================================================================

/// Builds minimal EVM runtime bytecode dispatching each 4-byte selector to its ABI-encoded
/// return bytes (must be a multiple of 32 bytes) and reverting on unknown selectors.
fn build_selector_router_bytecode(entries: &[([u8; 4], Vec<u8>)]) -> Bytes {
    let mut code = Vec::new();
    // PUSH1 0x00, CALLDATALOAD, PUSH1 0xe0, SHR (6 bytes)
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);

    let dispatch_len = entries.len().saturating_mul(11);
    let header_len = 6usize.saturating_add(dispatch_len).saturating_add(5);
    let mut handler_offsets = Vec::with_capacity(entries.len());
    let mut cursor = header_len;
    for (_, ret) in entries {
        handler_offsets.push(cursor);
        let words = ret.len().saturating_add(31) / 32;
        // JUMPDEST (1) + per-word (PUSH32(33) + PUSH1(2) + MSTORE(1) = 36) + PUSH2(3) + PUSH1(2) + RETURN(1)
        let handler_len = 1usize
            .saturating_add(words.saturating_mul(36))
            .saturating_add(6);
        cursor = cursor.saturating_add(handler_len);
    }

    for ((sel, _), &offset) in entries.iter().zip(handler_offsets.iter()) {
        let pc = u16::try_from(offset).unwrap_or(u16::MAX);
        code.push(0x80); // DUP1
        code.push(0x63); // PUSH4
        code.extend_from_slice(sel);
        code.push(0x14); // EQ
        code.push(0x61); // PUSH2
        code.extend_from_slice(&pc.to_be_bytes());
        code.push(0x57); // JUMPI
    }
    // Fallthrough: PUSH1 0, PUSH1 0, REVERT (5 bytes)
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);

    for (_, ret) in entries {
        code.push(0x5b); // JUMPDEST
        let words = ret.len().saturating_add(31) / 32;
        for w in 0..words {
            let start = w.saturating_mul(32);
            let mut word = [0u8; 32];
            if let Some(src) = ret.get(start..) {
                let copy_len = src.len().min(32);
                if let (Some(dst), Some(slice)) = (word.get_mut(..copy_len), src.get(..copy_len)) {
                    dst.copy_from_slice(slice);
                }
            }
            code.push(0x7f); // PUSH32
            code.extend_from_slice(&word);
            code.push(0x60); // PUSH1
            code.push(u8::try_from(start).unwrap_or(0));
            code.push(0x52); // MSTORE
        }
        let ret_len = u16::try_from(ret.len()).unwrap_or(u16::MAX);
        code.push(0x61); // PUSH2
        code.extend_from_slice(&ret_len.to_be_bytes());
        code.extend_from_slice(&[0x60, 0x00, 0xf3]); // PUSH1 0, RETURN
    }

    Bytes::from(code)
}

fn abi_word_u256(val: U256) -> Vec<u8> {
    val.to_be_bytes::<32>().to_vec()
}

fn abi_word_address(addr: Address) -> Vec<u8> {
    let mut word = [0u8; 32];
    if let Some(dst) = word.get_mut(12..32) {
        dst.copy_from_slice(addr.as_slice());
    }
    word.to_vec()
}

/// Builds a minimal real EVM token/reserve contract:
/// - `balanceOf(address)` (`0x70a08231`) returns `SLOAD(0)`,
/// - Any other call executes `SSTORE(0, drained_value)` and stops (simulating a pool reserve drain).
fn build_erc20_balance_and_drain_bytecode(drained_value: U256) -> Bytes {
    // 00: PUSH1 0x00, CALLDATALOAD, PUSH1 0xe0, SHR (6 bytes)
    // 06: PUSH4 0x70a08231, EQ, PUSH1 0x13, JUMPI (9 bytes -> offset 15)
    // 0f: PUSH32 drained_value (33 bytes), PUSH1 0x00 (2), SSTORE (1), STOP (1) -> wait, place drain after jump!
    // Simpler fixed layout:
    // 00..06: PUSH1 0, CALLDATALOAD, PUSH1 0xe0, SHR
    // 06..0f: PUSH4 0x70a08231, EQ, PUSH1 <bal_pc>, JUMPI
    // 0f..34: PUSH32 drained_value (33 bytes) + PUSH1 0 (2) + SSTORE (1) + STOP (1) = 37 bytes -> bal_pc = 0x0f + 37 = 0x34 (52)
    // 34..3e: JUMPDEST, PUSH1 0, SLOAD, PUSH1 0, MSTORE, PUSH1 0x20, PUSH1 0, RETURN
    let mut code = Vec::new();
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
    code.extend_from_slice(&[0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x34, 0x57]);
    code.push(0x7f);
    code.extend_from_slice(&drained_value.to_be_bytes::<32>());
    code.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    // Offset 0x34: JUMPDEST
    code.extend_from_slice(&[
        0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    Bytes::from(code)
}

fn build_test_hot_exit_plan(
    position_key: B256,
    holder: Address,
    sink_token: Address,
    target_pool: Address,
    block_number: u64,
    block_hash: B256,
) -> HotExitPlan {
    HotExitPlan {
        key: HotExitCacheKey::new(position_key, 10_000),
        chain: BASE_CHAIN,
        holder,
        custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
        pinned_block_number: block_number,
        pinned_block_hash: block_hash,
        snapshot_generation: 1,
        exit_sink_asset: sink_token,
        expected_gas_units: 250_000,
        estimated_slippage_base: U256::from(1_000_000u64),
        expected_net_output_base: U256::from(499_000_000_000u64),
        min_amount_out_base: U256::from(495_000_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
        touched_pool_ids: hpm_pool_state::PoolBitmaps::default().active_pools,
        has_native_arg_bounds: false,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: target_pool,
            selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
            calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn w2_01_live_sentinel_drives_canonical_candidate_tx_and_risk_signal_to_observable_intent_and_alert()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let pool_addr = Address::repeat_byte(0x41);
    let token_addr = Address::repeat_byte(0x42);
    let proxy_addr = Address::repeat_byte(0x43);
    let holder = Address::repeat_byte(0x44);
    let attacker = Address::repeat_byte(0x45);
    let drain_position_key = B256::repeat_byte(0xA1);
    let proxy_position_key = B256::repeat_byte(0xA2);

    // Pre-tx reserve = 1_000_000_000_000 (1M USDC 6-dec), post-tx = 100_000_000_000 (90% drain).
    let pre_reserve = U256::from(1_000_000_000_000u64);
    let drained_reserve = U256::from(100_000_000_000u64);
    let drain_code = build_erc20_balance_and_drain_bytecode(drained_reserve);
    let drain_code_hash = keccak256(&drain_code);

    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(1_200);
    let anchor = make_anchor(&mut provider, 0, base_sec);

    provider.insert_account(
        attacker,
        Account::new(0, U256::from(10_000_000_000_000_000_000u128), None),
    );
    provider.insert_account(
        token_addr,
        Account::new(1, U256::ZERO, Some(drain_code_hash)),
    );
    provider.insert_bytecode(drain_code_hash, drain_code);
    provider.insert_storage(token_addr, U256::ZERO, pre_reserve);

    let bid_tiers = vec![BidTierSpec {
        label: "base_p90",
        priority_fee_per_gas_wei: 100_000_000,
        p_incl_bps: 9_800,
    }];
    let native_price = NativePriceQuote {
        native_price_base_num: U256::from(3_000_000_000u64),
        native_price_base_den: U256::from(1_000_000_000_000_000_000u128),
    };

    let mut config = HpmBaseHostConfig::new(dir.path());
    config.enable_channel3_replay = false;
    config.monitored_positions.push(BaseMonitoredPosition {
        position_key: drain_position_key,
        holder,
        watched_addresses: vec![pool_addr, token_addr],
        probes: vec![PositionStateProbe::PoolTokenBalance {
            pool: pool_addr,
            token: token_addr,
            fallback_storage_slot: Some(U256::ZERO),
            position_share_bps: 5_000,
            unit_price_base_num: U256::from(1u64),
            unit_price_base_den: U256::from(1u64),
        }],
        native_price,
        forgone_yield_base: U256::ZERO,
        reentry_gas_limit: 200_000,
        base_p_material_bps: 10_000,
        bid_tiers: bid_tiers.clone(),
        guard_v2_address: None,
        estimated_position_value_base: U256::from(500_000_000_000u64),
    });
    config.monitored_positions.push(BaseMonitoredPosition {
        position_key: proxy_position_key,
        holder,
        watched_addresses: vec![proxy_addr],
        probes: vec![PositionStateProbe::ProxyAndCodehash { target: proxy_addr }],
        native_price,
        forgone_yield_base: U256::ZERO,
        reentry_gas_limit: 200_000,
        base_p_material_bps: 10_000,
        bid_tiers,
        guard_v2_address: None,
        estimated_position_value_base: U256::from(500_000_000_000u64),
    });

    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(anchor.number, anchor.hash),
        &provider,
        Arc::clone(&bus),
    )?;
    let mut sentinel = BaseSentinelExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(anchor.number, anchor.hash),
        &provider,
        Arc::clone(&bus),
    )?;

    // Complete initial watchlist sync handshake.
    let _ = indexer.drain_watchlist_syncs()?;
    let _ = sentinel.drain_indexer_events()?;
    assert!(sentinel.engine().watchlist().is_synced());

    // Upsert fresh HotExitPlans pinned to anchor for both positions.
    let _ = sentinel
        .engine_mut()
        .upsert_hot_exit_plan(build_test_hot_exit_plan(
            drain_position_key,
            holder,
            token_addr,
            pool_addr,
            anchor.number,
            anchor.hash,
        ))?;
    let _ = sentinel
        .engine_mut()
        .upsert_hot_exit_plan(build_test_hot_exit_plan(
            proxy_position_key,
            holder,
            token_addr,
            proxy_addr,
            anchor.number,
            anchor.hash,
        ))?;

    // 1. Canonical Base Denim block #1 carries:
    //    (a) a real Base transaction calling `token_addr` that drains pool reserves by 90%
    //        -> driven through LIVE `SentinelEngine::evaluate_candidate_tx` -> DispatchedTier0Webhook!
    //    (b) a silent zero-log EIP-1967 SSTORE on `proxy_addr` -> indexer emits Critical lane_id=0
    //        ProtocolRiskSignal -> driven through live Sentinel risk-signal exit evaluation
    //        -> RiskSignalExitDispatched!
    let drain_tx = BaseTxEnvelope::Deposit(
        TxDeposit {
            source_hash: deterministic_hash(0x71, 1),
            from: attacker,
            to: TxKind::Call(token_addr),
            mint: 0,
            value: U256::ZERO,
            gas_limit: 500_000,
            is_system_transaction: false,
            input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        }
        .seal_slow(),
    );
    let drain_tx_hash = *alloy_consensus::transaction::TxHashRef::tx_hash(&drain_tx);

    let b1 = build_base_denim_block(
        1,
        anchor.hash,
        base_sec.saturating_add(1),
        Some(200),
        vec![(drain_tx, attacker)],
        0x71,
    )?;
    register_block_header(&mut provider, &b1);

    // Silent EIP-1967 implementation mutation on `proxy_addr` in block #1's BundleState.
    let mut bundle = BundleState::default();
    let eip1967_slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    let mut proxy_storage = revm::primitives::HashMap::default();
    proxy_storage.insert(
        eip1967_slot,
        StorageSlot::new_changed(
            U256::from_be_slice(Address::repeat_byte(0x11).as_slice()),
            U256::from_be_slice(Address::repeat_byte(0x99).as_slice()),
        ),
    );
    bundle.state.insert(
        proxy_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            proxy_storage,
            AccountStatus::Changed,
        ),
    );

    let notif = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(b1.clone(), bundle, Vec::new())),
    };

    let _idx_out = indexer.handle_notification(&notif, &provider)?;
    let sent_out = sentinel.handle_notification(&notif, &provider).await?;

    // Verify canonical candidate tx flowed through LIVE `SentinelEngine::evaluate_candidate_tx`
    // and dispatched an observable Tier-0 webhook payload!
    let candidate_dispatched = sent_out.signal_actions.iter().any(|action| {
        matches!(
            action,
            BaseSentinelSignalAction::CandidateEvaluated {
                position_key,
                tx_hash,
                outcome,
            } if *position_key == drain_position_key
                && *tx_hash == drain_tx_hash
                && matches!(
                    outcome.as_ref(),
                    CandidateEvalOutcome::DispatchedTier0Webhook { payload, .. }
                        if payload.chain_id == BASE_CHAIN.chain_id().0
                            && payload.unwind_pct_bps == 10_000
                )
        )
    });
    assert!(
        candidate_dispatched,
        "expected canonical Base drain tx to dispatch live Sentinel Tier-0 webhook; actions={:?}",
        sent_out.signal_actions
    );
    assert_eq!(
        sentinel.engine().tier0_sink().emitted().len(),
        1,
        "expected live SentinelEngine tier0_sink to record the dispatched candidate exit payload"
    );

    // Verify fired lane_id=0 ProtocolRiskSignal ALSO produced an observable Sentinel exit dispatch!
    let risk_dispatched = sent_out.signal_actions.iter().any(|action| {
        matches!(
            action,
            BaseSentinelSignalAction::RiskSignalExitDispatched {
                position_key,
                trigger,
                payload,
                ..
            } if *position_key == proxy_position_key
                && trigger.class() == TriggerClass::ProxyOrAdminMutation
                && payload.chain_id == BASE_CHAIN.chain_id().0
                && payload.unwind_pct_bps == 10_000
        )
    });
    assert!(
        risk_dispatched,
        "expected fired lane_id=0 ProtocolRiskSignal to dispatch observable Sentinel Tier-0 exit; actions={:?}",
        sent_out.signal_actions
    );
    assert_eq!(sentinel.emitted_tier0_alerts().len(), 1);

    // 2. Also verify when NO fresh HotExitPlan is cached, a fired ProtocolRiskSignal degrades
    //    cleanly to an observable `BaseSentinelSignalAction::AlertOnly` outcome (never silent!).
    let b2 = build_base_denim_block(
        2,
        b1.hash(),
        base_sec.saturating_add(1),
        Some(400),
        Vec::new(),
        0x71,
    )?;
    register_block_header(&mut provider, &b2);
    // Invalidate all hot-exit plans via reorg/flush simulation: remove plans by committing block 2
    // without refreshing `proxy_position_key` after flushing `hot_exit_cache`!
    sentinel
        .engine_mut()
        .hot_exit_cache_mut()
        .invalidate_all_on_reorg(1, b1.hash());
    let mut bundle2 = BundleState::default();
    let mut proxy_storage2 = revm::primitives::HashMap::default();
    proxy_storage2.insert(
        eip1967_slot,
        StorageSlot::new_changed(
            U256::from_be_slice(Address::repeat_byte(0x99).as_slice()),
            U256::from_be_slice(Address::repeat_byte(0xAA).as_slice()),
        ),
    );
    bundle2.state.insert(
        proxy_addr,
        BundleAccount::new(
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                B256::repeat_byte(0xAA),
                revm::bytecode::Bytecode::default(),
            )),
            proxy_storage2,
            AccountStatus::Changed,
        ),
    );
    let notif2 = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(b2, bundle2, Vec::new())),
    };
    let _ = indexer.handle_notification(&notif2, &provider)?;
    let sent_out2 = sentinel.handle_notification(&notif2, &provider).await?;
    assert!(
        sent_out2.signal_actions.iter().any(|action| matches!(
            action,
            BaseSentinelSignalAction::AlertOnly {
                position_key,
                trigger_class: TriggerClass::ProxyOrAdminMutation,
                ..
            } if *position_key == proxy_position_key
        )),
        "expected observable AlertOnly outcome when hot-exit plan is unavailable; actions={:?}",
        sent_out2.signal_actions
    );

    Ok(())
}

#[tokio::test]
async fn w2_03_mdbx_bridge_and_drivers_fail_closed_without_latest_fallback() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(1_500);
    let anchor = make_anchor(&mut provider, 0, base_sec);

    // Note: `provider.latest()` succeeds even for unknown historical hashes!
    assert!(provider.latest().is_ok());

    let missing_hash = deterministic_hash(0xEE, 999);
    // 1. Direct `BaseMdbxStateBridge::from_factory` MUST fail closed (never fall back to latest).
    let bridge_err = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        999,
        missing_hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    );
    assert!(matches!(
        bridge_err,
        Err(MdbxBridgeError::ProviderLookup { block_hash, .. }) if block_hash == missing_hash
    ));

    // 2. `open_pinned_state_reader` MUST fail closed with zero `latest()` fallback.
    let reader_err =
        open_pinned_state_reader(&provider, 999, missing_hash, DEFAULT_STATE_CHANNEL_CAPACITY);
    assert!(matches!(
        reader_err,
        Err(BaseExExError::MdbxBridge(MdbxBridgeError::ProviderLookup { block_hash, .. }))
            if block_hash == missing_hash
    ));

    // 3. `BaseSentinelExExDriver::handle_notification` MUST fail closed when the committed
    //    block's historical MDBX state is absent from `provider` (even though `latest()` works!).
    let config = HpmBaseHostConfig::new(dir.path());
    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(anchor.number, anchor.hash),
        &provider,
        Arc::clone(&bus),
    )?;
    let mut sentinel = BaseSentinelExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(anchor.number, anchor.hash),
        &provider,
        Arc::clone(&bus),
    )?;

    // Build block 1 WITHOUT registering its header/state in `provider`!
    let b1 = build_base_denim_block(
        1,
        anchor.hash,
        base_sec.saturating_add(1),
        Some(200),
        Vec::new(),
        0x72,
    )?;
    let b1_hash = b1.hash();
    let notif_missing_tip = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(
            b1.clone(),
            BundleState::default(),
            Vec::new(),
        )),
    };
    let sentinel_res = sentinel
        .handle_notification(&notif_missing_tip, &provider)
        .await;
    assert!(
        matches!(
            sentinel_res,
            Err(BaseExExError::MdbxBridge(MdbxBridgeError::ProviderLookup { block_hash, .. }))
                if block_hash == b1_hash
        ),
        "sentinel must fail closed when historical MDBX state for tip is missing; got {sentinel_res:?}"
    );

    // 4. `BaseIndexerExExDriver::handle_notification` MUST fail closed when the parent-block
    //    pre-state is missing (even when tip state IS present!).
    register_block_header(&mut provider, &b1);
    let b2 = build_base_denim_block(
        2,
        b1_hash,
        base_sec.saturating_add(1),
        Some(400),
        Vec::new(),
        0x72,
    )?;
    register_block_header(&mut provider, &b2);
    // Commit block 1 normally first so checkpoint is at 1.
    let _ = indexer.handle_notification(&notif_missing_tip, &provider)?;
    // Now remove block 1's historical state while keeping block 2's tip state!
    provider.headers.remove(&b1_hash);
    let notif_missing_parent = ExExNotification::ChainCommitted {
        new: Arc::new(single_block_chain(b2, BundleState::default(), Vec::new())),
    };
    let idx_res = indexer.handle_notification(&notif_missing_parent, &provider);
    assert!(
        matches!(
            idx_res,
            Err(BaseExExError::MdbxBridge(MdbxBridgeError::ProviderLookup { block_hash, .. }))
                if block_hash == b1_hash
        ),
        "indexer must fail closed when parent-block pre-state is missing (never fall back to tip); got {idx_res:?}"
    );

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn w2_04_sentinel_warm_restart_opens_mdbx_reader_and_overlay_pin_at_persisted_checkpoint_not_newer_head()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let watched = Address::repeat_byte(0x55);
    let caller = Address::repeat_byte(0x56);
    let slot = U256::from(7u64);
    let noop_code = Bytes::from_static(&[0x00]); // STOP
    let noop_ch = keccak256(&noop_code);

    let mut config = HpmBaseHostConfig::new(dir.path());
    config.initial_watchlist_addresses.push(watched);

    let mut provider = MockBaseProvider::new();
    let ts_0 = BASE_DENIM_TIMESTAMP.saturating_add(2_000);
    let anchor = make_anchor(&mut provider, 0, ts_0);
    provider.insert_account(
        caller,
        Account::new(0, U256::from(10_000_000_000_000_000_000u128), None),
    );
    provider.insert_block_storage(anchor.hash, watched, slot, U256::from(1_000u64));

    // Block 1 (will become persisted Sentinel checkpoint) with distinct timestamp, base_fee,
    // prevrandao, and MDBX storage value = 11_111.
    let ts_1 = ts_0.saturating_add(10);
    let fee_1: u64 = 1_234_567;
    let randao_1 = deterministic_hash(0x91, 1);
    let b1_hash = deterministic_hash(0x81, 1);
    let b1_hdr = Header {
        parent_hash: anchor.hash,
        number: 1,
        state_root: deterministic_hash(0xA1, 1),
        timestamp: ts_1,
        base_fee_per_gas: Some(fee_1),
        mix_hash: randao_1,
        gas_limit: 60_000_000,
        ..Header::default()
    };
    let b1 = RecoveredBlock::new_sealed(
        reth_primitives_traits::SealedBlock::new_unchecked(
            BaseBlock {
                header: b1_hdr.clone(),
                body: BlockBody {
                    transactions: Vec::new(),
                    ommers: Vec::new(),
                    withdrawals: None,
                },
            },
            b1_hash,
        ),
        Vec::new(),
    );
    provider.insert_header(b1_hash, b1_hdr);
    provider.insert_block_account(b1_hash, watched, Account::new(1, U256::ZERO, Some(noop_ch)));
    provider.insert_block_bytecode(b1_hash, noop_ch, noop_code.clone());
    provider.insert_block_storage(b1_hash, watched, slot, U256::from(11_111u64));

    // Newer node head block 20 with DIFFERENT timestamp, base_fee, prevrandao, and MDBX storage
    // value = 99_999.
    let head_ts = ts_0.saturating_add(500);
    let fee_20: u64 = 9_876_543;
    let randao_20 = deterministic_hash(0x99, 20);
    let b20_hash = deterministic_hash(0x82, 20);
    let b20_hdr = Header {
        parent_hash: b1_hash,
        number: 20,
        state_root: deterministic_hash(0xA2, 20),
        timestamp: head_ts,
        base_fee_per_gas: Some(fee_20),
        mix_hash: randao_20,
        gas_limit: 60_000_000,
        ..Header::default()
    };
    provider.insert_header(b20_hash, b20_hdr);
    provider.insert_block_account(
        b20_hash,
        watched,
        Account::new(1, U256::ZERO, Some(noop_ch)),
    );
    provider.insert_block_bytecode(b20_hash, noop_ch, noop_code);
    provider.insert_block_storage(b20_hash, watched, slot, U256::from(99_999u64));

    // Persist checkpoint at block 1.
    {
        let bus = SharedBaseExExBus::new();
        let mut indexer = BaseIndexerExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(0, anchor.hash),
            &provider,
            Arc::clone(&bus),
        )?;
        let mut sentinel = BaseSentinelExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(0, anchor.hash),
            &provider,
            Arc::clone(&bus),
        )?;
        let notif = ExExNotification::ChainCommitted {
            new: Arc::new(single_block_chain(b1, BundleState::default(), Vec::new())),
        };
        let _ = indexer.handle_notification(&notif, &provider)?;
        let _ = sentinel.handle_notification(&notif, &provider).await?;
    }

    // Warm restart when Reth's `ctx.head` has moved ahead to block 20!
    let bus_restarted = SharedBaseExExBus::new();
    let indexer_restarted = BaseIndexerExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(20, b20_hash),
        &provider,
        Arc::clone(&bus_restarted),
    )?;
    let mut sentinel_restarted = BaseSentinelExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(20, b20_hash),
        &provider,
        Arc::clone(&bus_restarted),
    )?;

    // Both drivers MUST align to persisted checkpoint block 1 (NOT block 20)!
    assert_eq!(
        indexer_restarted.startup_exex_head(),
        ExExHead::new(BlockNumHash::new(1, b1_hash))
    );
    assert_eq!(
        sentinel_restarted.startup_exex_head(),
        ExExHead::new(BlockNumHash::new(1, b1_hash))
    );

    // Sentinel OverlayPin MUST carry block 1's actual timestamp, base fee, and prevrandao — NEVER
    // block 20's!
    let pin = sentinel_restarted.engine().overlay_pin();
    assert_eq!(pin.canonical_block_number, 1);
    assert_eq!(pin.canonical_block_hash, b1_hash);
    assert_eq!(pin.effective_timestamp, ts_1);
    assert_eq!(pin.effective_base_fee_wei, u128::from(fee_1));
    assert_eq!(pin.prevrandao, randao_1);

    // Verify Sentinel's OWN startup MDBX reader inside `StateOverlayStack` reads block 1's storage
    // (11_111) and NOT block 20's (99_999) via a live probe evaluation!
    let probe_tx = BaseTxEnvelope::Deposit(
        TxDeposit {
            source_hash: deterministic_hash(0x79, 1),
            from: caller,
            to: TxKind::Call(watched),
            mint: 0,
            value: U256::ZERO,
            gas_limit: 200_000,
            is_system_transaction: false,
            input: Bytes::new(),
        }
        .seal_slow(),
    );
    let raw_probe_tx = Bytes::from(alloy_eips::eip2718::Encodable2718::encoded_2718(&probe_tx));
    let probe_tx_hash = *alloy_consensus::transaction::TxHashRef::tx_hash(&probe_tx);
    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: watched,
        token: watched,
        fallback_storage_slot: Some(slot),
        position_share_bps: 10_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    }];
    let snap_hdr = hpm_rpc::SnapshotHeader {
        chain: BASE_CHAIN,
        block_number: pin.canonical_block_number,
        block_hash: pin.canonical_block_hash,
        parent_hash: pin.canonical_parent_hash,
        state_root: pin.canonical_state_root,
        timestamp: pin.effective_timestamp,
        base_fee_per_gas: pin.effective_base_fee_wei,
        excess_blob_gas: None,
        prevrandao: Some(pin.prevrandao),
    };
    let chain_sim = hpm_sim::ChainSimulator::for_header(
        snap_hdr,
        hpm_sim::SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        hpm_sim::BaseL1FeeConfig::zero(1),
    )?
    .with_prevrandao(pin.prevrandao);
    let fee_env = hpm_exex_sentinel::ChainFeeEnvironment::BasePostDenim {
        l2_base_fee_wei: pin.effective_base_fee_wei,
        da_model: config.base_da_model,
        l1_block_info: None,
        upgrade: hpm_sim::BaseUpgradeId::Denim,
        block_timestamp: pin.effective_timestamp,
    };
    let bid_tiers = hpm_reth_base::default_base_bid_tiers();
    let eval_ctx = hpm_exex_sentinel::CandidateEvalContext {
        position_key: B256::repeat_byte(0x55),
        holder: caller,
        confirmation_tier: hpm_kernel::ConfirmationTier::Tier2CanonicalBlock,
        now_unix_secs: ts_1,
        tx_summary: hpm_exex_sentinel::CandidateTxSummary {
            tx_hash: probe_tx_hash,
            from: caller,
            to: Some(watched),
            input: &[],
            gas_limit: 200_000,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 1,
            target_age_blocks: u64::MAX,
            is_eip7702_delegated: false,
        },
        raw_calldata: &[],
        target_code: &[],
        tx_input: hpm_exex_sentinel::CounterfactualTxInput::RawEip2718 {
            tx_hash: probe_tx_hash,
            raw_eip2718: raw_probe_tx,
            sender_override: Some(caller),
        },
        chain_sim,
        probes: &probes,
        fee_env: &fee_env,
        native_price: NativePriceQuote {
            native_price_base_num: U256::from(3_000_000_000u64),
            native_price_base_den: U256::from(1_000_000_000_000_000_000u128),
        },
        forgone_yield_base: U256::ZERO,
        reentry_gas_limit: 200_000,
        base_p_material_bps: 10_000,
        bid_tiers: &bid_tiers,
        frontrun_preservation: hpm_exex_sentinel::FrontrunPreservation::DoesNotPreserve,
        standalone_credibility: None,
        guard_v2_address: None,
    };
    let eval_out = sentinel_restarted.evaluate_candidate_tx(&eval_ctx).await?;
    let CandidateEvalOutcome::NoTriggerFired { sim_result, .. } = eval_out else {
        return Err(eyre::eyre!("expected NoTriggerFired from noop probe tx"));
    };
    assert_eq!(
        sim_result.v_pre_base,
        U256::from(11_111u64),
        "Sentinel startup MDBX reader MUST read checkpoint block 1 state (11_111), NOT head block 20 (99_999)"
    );

    // Indexer's startup MDBX reader MUST ALSO read block 1's state (11_111), NOT block 20's!
    let idx_reader = indexer_restarted
        .engine()
        .state_reader()
        .ok_or_else(|| eyre::eyre!("missing indexer startup reader"))?;
    assert_eq!(idx_reader.storage_at(watched, slot)?, U256::from(11_111u64));

    // Release exclusive redb lock before testing manual `open()` mismatch guard!
    drop(sentinel_restarted);

    // Verify manual `open()` fails closed if a newer head's anchor/reader is passed against an
    // older persisted checkpoint!
    let newer_reader =
        open_pinned_state_reader(&provider, 20, b20_hash, DEFAULT_STATE_CHANNEL_CAPACITY)?;
    let mismatch = BaseSentinelExExDriver::open(
        &config,
        BlockRef {
            chain: BASE_CHAIN,
            number: 20,
            hash: b20_hash,
            parent_hash: b1_hash,
            state_root: deterministic_hash(0xA2, 20),
            timestamp: head_ts,
        },
        u128::from(fee_20),
        randao_20,
        newer_reader,
        bus_restarted,
    );
    assert!(matches!(
        mismatch,
        Err(BaseExExError::CheckpointPinMismatch {
            expected_block: 1,
            observed_block: 20,
            ..
        })
    ));

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn w2_05a_multi_block_transitions_parent_ch3_prestate_and_mid_batch_group_commit_finished_block()
-> eyre::Result<()> {
    let dir = TempDir::new()?;
    let mut config = HpmBaseHostConfig::new(dir.path());
    // GroupCommit fsync every 3 blocks -> a 5-block batch hits its durable barrier mid-batch at
    // block 3 while the tip checkpoint advances to block 5!
    config.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
        fsync_every_blocks: 3,
    };

    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(3_000);
    let anchor = make_anchor(&mut provider, 0, base_sec);

    let contract_a = Address::repeat_byte(0x61);
    let contract_b = Address::repeat_byte(0x62);
    let slot_s = U256::from(8u64);
    let code_a = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
    let code_a_hash = keccak256(&code_a);

    // Build 5 contiguous canonical blocks [1..=5] in ONE multi-block ChainCommitted notification
    // with exact per-block `revm::database::BundleState` reverts:
    // - Block 1: creates `contract_a` (code_a) and sets slot_s: 0 -> 100
    // - Block 2: updates `contract_a` slot_s: 100 -> 250 and creates `contract_b` (balance 50)
    // - Blocks 3..=5: empty state changes
    let mut blocks = Vec::new();
    let mut parent = anchor.hash;
    for num in 1u64..=5 {
        let blk = build_base_denim_block(
            num,
            parent,
            base_sec.saturating_add(num),
            Some(200),
            Vec::new(),
            0x75,
        )?;
        register_block_header(&mut provider, &blk);
        parent = blk.hash();
        blocks.push(blk);
    }
    let b3_hash = blocks
        .get(2)
        .ok_or_else(|| eyre::eyre!("missing b3"))?
        .hash();
    let b5_hash = blocks
        .get(4)
        .ok_or_else(|| eyre::eyre!("missing b5"))?
        .hash();

    let mut builder = BundleState::builder(1..=5);
    builder.set_contract(
        code_a_hash,
        revm::bytecode::Bytecode::new_raw(code_a.clone()),
    );
    builder.set_state_present_account_info(
        contract_a,
        AccountInfo::new(
            U256::ZERO,
            1,
            code_a_hash,
            revm::bytecode::Bytecode::default(),
        ),
    );
    builder.set_state_storage(
        contract_a,
        revm::primitives::HashMap::from_iter([(slot_s, (U256::ZERO, U256::from(250u64)))]),
    );
    builder.set_state_present_account_info(
        contract_b,
        AccountInfo::new(
            U256::from(50u64),
            1,
            KECCAK256_EMPTY,
            revm::bytecode::Bytecode::default(),
        ),
    );
    // Block 1 reverts: contract_a didn't exist before block 1; slot_s was 0.
    builder.set_revert_account_info(1, contract_a, Some(None));
    builder.set_revert_storage(1, contract_a, vec![(slot_s, U256::ZERO)]);
    // Block 2 reverts: contract_a slot_s was 100 before block 2; contract_b didn't exist.
    builder.set_revert_storage(2, contract_a, vec![(slot_s, U256::from(100u64))]);
    builder.set_revert_account_info(2, contract_b, Some(None));

    let bundle = builder.build();
    let outcome = ExecutionOutcome::new(bundle, vec![Vec::new(); 5], 1, Vec::new());
    let multi_chain = RethChain::new(blocks.clone(), outcome, BTreeMap::new());

    // 1. Verify exact per-block transition decomposition!
    let transitions = chain_to_committed_transitions(&multi_chain)?;
    assert_eq!(transitions.len(), 5);
    let t1 = transitions
        .first()
        .ok_or_else(|| eyre::eyre!("missing t1"))?;
    let t2 = transitions
        .get(1)
        .ok_or_else(|| eyre::eyre!("missing t2"))?;
    assert_eq!(t1.frame.header.number, 1);
    assert_eq!(t1.diff.deployed_codes.len(), 1);
    assert_eq!(t1.diff.storage_diffs.len(), 1);
    assert_eq!(
        (t1.diff
            .storage_diffs
            .first()
            .map(|s| (s.address, s.prev_value, s.next_value))),
        Some((contract_a, U256::ZERO, U256::from(100u64)))
    );

    assert_eq!(t2.frame.header.number, 2);
    assert!(
        t2.diff.deployed_codes.is_empty(),
        "block 2 must not re-emit block 1's deployed bytecode"
    );
    assert_eq!(
        t2.diff
            .storage_diffs
            .first()
            .map(|s| (s.address, s.prev_value, s.next_value)),
        Some((contract_a, U256::from(100u64), U256::from(250u64)))
    );
    assert!(
        t2.diff
            .account_diffs
            .iter()
            .any(|a| a.address == contract_b && a.status == AccountTransitionKind::Created)
    );

    // 2. Verify multi-block notification with non-empty state and missing reverts fails closed!
    let mut bad_bundle = BundleState::default();
    bad_bundle.state.insert(
        contract_b,
        BundleAccount::new(
            None,
            Some(AccountInfo::new(
                U256::from(1u64),
                1,
                KECCAK256_EMPTY,
                revm::bytecode::Bytecode::default(),
            )),
            revm::primitives::HashMap::default(),
            AccountStatus::InMemoryChange,
        ),
    );
    let bad_chain = RethChain::new(
        blocks,
        ExecutionOutcome::new(bad_bundle, vec![Vec::new(); 5], 1, Vec::new()),
        BTreeMap::new(),
    );
    assert!(matches!(
        chain_to_committed_transitions(&bad_chain),
        Err(BaseExExError::MissingPerBlockReverts {
            block_count: 5,
            revert_count: 0,
        })
    ));

    // 3. Drive the 5-block batch through BaseIndexerExExDriver under GroupCommit(3):
    //    - Must emit the EXACT mid-batch durable barrier (block 3, b3_hash) from
    //      `step.finished_block_to_emit` even though checkpoint is now at block 5!
    //    - Must attach the parent-block (block 0) pre-state MDBX reader!
    let bus = SharedBaseExExBus::new();
    let mut indexer = BaseIndexerExExDriver::open_from_provider(
        &config,
        BlockNumHash::new(0, anchor.hash),
        &provider,
        bus,
    )?;
    let notif = ExExNotification::ChainCommitted {
        new: Arc::new(multi_chain),
    };
    let idx_out = indexer.handle_notification(&notif, &provider)?;
    assert_eq!(indexer.checkpoint().block_number, 5);
    assert_eq!(
        idx_out.finished_height,
        Some(BlockNumHash::new(3, b3_hash)),
        "must emit exact mid-batch GroupCommit durable block (3, b3_hash) from finished_block_to_emit"
    );

    // Explicit durable flush advances the barrier to block 5!
    let flushed = indexer.flush_durable_block()?;
    assert_eq!(flushed, Some(BlockNumHash::new(5, b5_hash)));

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn w2_05b_non_genesis_bootstrap_refuses_empty_snapshot_supports_seed_snapshot_and_hydrates_from_mdbx()
-> eyre::Result<()> {
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(4_000);

    // 1. Fresh data dir at non-genesis block 100 WITHOUT `--hpm.seed-snapshot` and WITHOUT any
    //    pools in MDBX MUST fail closed (`BootstrapRequired`) and write NO empty checkpoint!
    {
        let dir = TempDir::new()?;
        let config = HpmBaseHostConfig::new(dir.path());
        let mut provider = MockBaseProvider::new();
        let anchor = make_anchor(&mut provider, 100, base_sec);
        let bus = SharedBaseExExBus::new();

        let res = BaseIndexerExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(anchor.number, anchor.hash),
            &provider,
            bus,
        );
        assert!(
            matches!(
                res,
                Err(BaseExExError::BootstrapRequired {
                    block_number: 100,
                    ..
                })
            ),
            "non-genesis cold start without seed snapshot or live pools must fail closed; got {res:?}"
        );
        assert!(
            !config.indexer_config().wal_path.exists(),
            "failed cold-start bootstrap must NOT create an empty redb checkpoint"
        );
    }

    // 2. Live MDBX manifest-factory pool hydration at non-genesis block 100 WITHOUT
    //    `--hpm.seed-snapshot` hydrates an existing Aerodrome V2 pool directly from MDBX state
    //    BEFORE committing the initial checkpoint!
    let hydrated_seed_dir = TempDir::new()?;
    let mut provider = MockBaseProvider::new();
    let anchor = make_anchor(&mut provider, 100, base_sec);

    // Canonical Aerodrome V2PoolFactory on Base Mainnet (present in `AMM_VENUES`).
    let aero_v2_factory = address!("0x420DD381b31aEf6683db6B902084cB0FFECe40Da");
    let pool_addr = Address::repeat_byte(0x91);
    let token0 = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"); // Base USDC (6 dec)
    let token1 = address!("0x4200000000000000000000000000000000000006"); // Base WETH (18 dec)

    // Factory serves `allPoolsLength() -> 1`, `allPools(0) -> pool_addr`, `getFee(pool,bool) -> 30` (30 bps = 3000 ppm).
    let factory_code = build_selector_router_bytecode(&[
        ([0xef, 0xde, 0x4e, 0x64], abi_word_u256(U256::from(1u64))),
        ([0x41, 0xd1, 0xde, 0x97], abi_word_address(pool_addr)),
        ([0xcc, 0x56, 0xb2, 0xc5], abi_word_u256(U256::from(30u64))),
    ]);
    let factory_ch = keccak256(&factory_code);
    provider.insert_account(
        aero_v2_factory,
        Account::new(1, U256::ZERO, Some(factory_ch)),
    );
    provider.insert_bytecode(factory_ch, factory_code);

    // Pool serves `token0()`, `token1()`, `stable() -> false`, `fee() -> 3000`, `getReserves() -> (500_000e6, 200e18, ts)`.
    let r0 = U256::from(500_000_000_000u64);
    let r1 = U256::from(200_000_000_000_000_000_000u128);
    let mut reserves_ret = Vec::with_capacity(96);
    reserves_ret.extend_from_slice(&abi_word_u256(r0));
    reserves_ret.extend_from_slice(&abi_word_u256(r1));
    reserves_ret.extend_from_slice(&abi_word_u256(U256::from(base_sec)));
    let pool_code = build_selector_router_bytecode(&[
        ([0x0d, 0xfe, 0x16, 0x81], abi_word_address(token0)),
        ([0xd2, 0x12, 0x20, 0xa7], abi_word_address(token1)),
        ([0x22, 0xbe, 0x3d, 0xe1], abi_word_u256(U256::ZERO)),
        (
            [0xdd, 0xca, 0x3f, 0x43],
            abi_word_u256(U256::from(3_000u64)),
        ),
        ([0x09, 0x02, 0xf1, 0xac], reserves_ret),
    ]);
    let pool_ch = keccak256(&pool_code);
    provider.insert_account(pool_addr, Account::new(1, U256::ZERO, Some(pool_ch)));
    provider.insert_bytecode(pool_ch, pool_code);

    // Tokens serve `decimals()` (`0x313ce567`): USDC = 6, WETH = 18.
    let tok0_code = build_selector_router_bytecode(&[(
        [0x31, 0x3c, 0xe5, 0x67],
        abi_word_u256(U256::from(6u64)),
    )]);
    let tok0_ch = keccak256(&tok0_code);
    provider.insert_account(token0, Account::new(1, U256::ZERO, Some(tok0_ch)));
    provider.insert_bytecode(tok0_ch, tok0_code);

    let tok1_code = build_selector_router_bytecode(&[(
        [0x31, 0x3c, 0xe5, 0x67],
        abi_word_u256(U256::from(18u64)),
    )]);
    let tok1_ch = keccak256(&tok1_code);
    provider.insert_account(token1, Account::new(1, U256::ZERO, Some(tok1_ch)));
    provider.insert_bytecode(tok1_ch, tok1_code);

    let hydrated_rkyv_path = hydrated_seed_dir.path().join("hydrated-seed-100.rkyv");
    {
        let dir = TempDir::new()?;
        let config = HpmBaseHostConfig::new(dir.path());
        let bus = SharedBaseExExBus::new();
        let driver = BaseIndexerExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(anchor.number, anchor.hash),
            &provider,
            bus,
        )?;
        assert_eq!(driver.checkpoint().block_number, 100);
        assert_eq!(
            driver.engine().working_pools().csr.num_pools,
            1,
            "expected Aerodrome V2 pool to be hydrated from live MDBX manifest factory"
        );
        assert_eq!(
            driver
                .engine()
                .working_pools()
                .aero_v2
                .reserve0
                .first()
                .map(|v| v.to_u256()),
            Some(r0)
        );
        assert_eq!(
            driver
                .engine()
                .working_pools()
                .aero_v2
                .reserve1
                .first()
                .map(|v| v.to_u256()),
            Some(r1)
        );
        driver
            .engine()
            .working_pools()
            .write_rkyv_file(&hydrated_rkyv_path)?;
    }

    // 3. `--hpm.seed-snapshot <PATH>` loads the persisted 1-pool seed snapshot into a brand-new
    //    data directory at block 100 (and rejects a mismatched anchor hash fail-closed!).
    {
        let dir = TempDir::new()?;
        let mut config = HpmBaseHostConfig::new(dir.path());
        config.seed_snapshot_path = Some(hydrated_rkyv_path.clone());
        let bus = SharedBaseExExBus::new();
        let driver = BaseIndexerExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(anchor.number, anchor.hash),
            &provider,
            bus,
        )?;
        assert_eq!(driver.checkpoint().block_number, 100);
        assert_eq!(driver.engine().working_pools().csr.num_pools, 1);
    }

    // Mismatched head at block 100 with different hash must fail closed!
    {
        let dir = TempDir::new()?;
        let mut config = HpmBaseHostConfig::new(dir.path());
        config.seed_snapshot_path = Some(hydrated_rkyv_path);
        let wrong_anchor = BlockRef {
            hash: deterministic_hash(0xFF, 100),
            ..anchor
        };
        let bus = SharedBaseExExBus::new();
        let res = BaseIndexerExExDriver::open(&config, wrong_anchor, None, bus);
        assert!(matches!(res, Err(BaseExExError::BootstrapMismatch(_))));
    }

    // 5. Explicit `bootstrap_seed_pools` path (with manifest factory scanning disabled) also
    //    hydrates live reserves from MDBX without requiring an `.rkyv` seed file.
    {
        let dir = TempDir::new()?;
        let mut config = HpmBaseHostConfig::new(dir.path());
        config.max_bootstrap_pools_per_factory = 0;
        config.bootstrap_seed_pools = vec![BaseBootstrapPoolSeed {
            address: pool_addr,
            pool_kind: PoolKindTag::AeroV2,
            wire_abi: SwapWireAbi::SolidlyV2,
            protocol_id: 2,
            version: 1,
            factory_address: Some(aero_v2_factory),
            token0: Some(token0),
            token1: Some(token1),
            fee_ppm: Some(3_000),
            tick_spacing: None,
            is_stable: Some(false),
            token0_decimals: Some(6),
            token1_decimals: Some(18),
        }];
        let bus = SharedBaseExExBus::new();
        let driver = BaseIndexerExExDriver::open_from_provider(
            &config,
            BlockNumHash::new(anchor.number, anchor.hash),
            &provider,
            bus,
        )?;
        assert_eq!(driver.engine().working_pools().csr.num_pools, 1);
    }

    Ok(())
}

#[test]
fn w2_08_base_onnx_client_config_pins_uid_allowlist_and_both_model_sha256_digests()
-> eyre::Result<()> {
    let expected_allowlist = PeerUidAllowlist::same_effective_uid()?;
    let sock = std::path::PathBuf::from("/run/hpm/onnx-sidecar.sock");

    // 1. Default compile-time pinned digests + SO_PEERCRED UID allowlist.
    let (cfg, manifest_opt) = build_base_onnx_client_config(sock.clone(), None)?;
    assert!(manifest_opt.is_none());
    assert_eq!(cfg.socket_path, sock);
    assert_eq!(cfg.allowed_peer_uids, Some(expected_allowlist.clone()));
    assert_eq!(cfg.expected_tier_a_sha256, Some(PINNED_TIER_A_MODEL_SHA256));
    assert_eq!(cfg.expected_tier_b_sha256, Some(PINNED_TIER_B_MODEL_SHA256));
    assert!(cfg.validate().is_ok());

    // 2. Manifest-loaded digests (`--hpm.models-manifest`) via `HpmBaseHostConfig`.
    let manifest_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/manifest.toml");
    let dir = TempDir::new()?;
    let mut host_cfg = HpmBaseHostConfig::new(dir.path());
    host_cfg.onnx_socket_path = Some(sock.clone());
    host_cfg.onnx_models_manifest_path = Some(manifest_path);

    let (from_manifest, manifest_loaded) = host_cfg
        .build_onnx_client_config()?
        .ok_or_else(|| eyre::eyre!("expected ONNX config when onnx_socket_path is Some"))?;
    let manifest =
        manifest_loaded.ok_or_else(|| eyre::eyre!("expected loaded PinnedOnnxModelManifest"))?;
    assert_eq!(from_manifest.socket_path, sock);
    assert_eq!(from_manifest.allowed_peer_uids, Some(expected_allowlist));
    assert_eq!(
        from_manifest.expected_tier_a_sha256,
        Some(PINNED_TIER_A_MODEL_SHA256)
    );
    assert_eq!(
        from_manifest.expected_tier_b_sha256,
        Some(PINNED_TIER_B_MODEL_SHA256)
    );
    assert_eq!(manifest.effective_rollout_stage(), OnnxRolloutStage::Shadow);

    // 3. Missing manifest file fails closed!
    host_cfg.onnx_models_manifest_path = Some(dir.path().join("nonexistent-manifest.toml"));
    assert!(host_cfg.build_onnx_client_config().is_err());

    Ok(())
}

#[test]
fn w2_09_base_host_rejects_non_mainnet_chain_ids_including_base_sepolia() -> eyre::Result<()> {
    // Base Mainnet (8453) is accepted.
    validate_base_mainnet_chain_id(BASE_CHAIN.chain_id().0)?;
    validate_base_chain_spec(shared_base_mainnet_spec().as_ref())?;

    // Base Sepolia (84532) is rejected fail-closed!
    let sepolia_spec = lightweight_base_spec(RethChainId::base_sepolia());
    assert_eq!(sepolia_spec.chain.id(), 84_532);
    assert!(matches!(
        validate_base_chain_spec(&sepolia_spec),
        Err(BaseExExError::UnsupportedChainId {
            expected: 8_453,
            observed: 84_532,
        })
    ));

    // Ethereum Mainnet (1) and arbitrary chain IDs are rejected fail-closed!
    assert!(matches!(
        validate_base_mainnet_chain_id(1),
        Err(BaseExExError::UnsupportedChainId {
            expected: 8_453,
            observed: 1,
        })
    ));
    assert!(matches!(
        validate_base_mainnet_chain_id(10),
        Err(BaseExExError::UnsupportedChainId {
            expected: 8_453,
            observed: 10,
        })
    ));

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn w3_persistent_mdbx_bridge_reuses_worker_preserves_code_cache_and_enforces_reorg_safety()
-> eyre::Result<()> {
    use hpm_exex_core::SharedCodeCache;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Debug)]
    struct CountingBlockProvider {
        inner: MockBaseProvider,
        bytecode_reads: Arc<AtomicUsize>,
        storage_reads: Arc<AtomicUsize>,
    }

    impl AccountReader for CountingBlockProvider {
        fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
            self.inner.basic_account(address)
        }
    }
    impl BytecodeReader for CountingBlockProvider {
        fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
            self.bytecode_reads.fetch_add(1, Ordering::SeqCst);
            self.inner.bytecode_by_hash(code_hash)
        }
    }
    impl BlockHashReader for CountingBlockProvider {
        fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
            self.inner.block_hash(number)
        }
        fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
            self.inner.canonical_hashes_range(start, end)
        }
    }
    impl StateRootProvider for CountingBlockProvider {
        fn state_root(&self, state: HashedPostState) -> ProviderResult<B256> {
            self.inner.state_root(state)
        }
        fn state_root_from_nodes(&self, input: TrieInput) -> ProviderResult<B256> {
            self.inner.state_root_from_nodes(input)
        }
        fn state_root_with_updates(
            &self,
            state: HashedPostState,
        ) -> ProviderResult<(B256, TrieUpdates)> {
            self.inner.state_root_with_updates(state)
        }
        fn state_root_from_nodes_with_updates(
            &self,
            input: TrieInput,
        ) -> ProviderResult<(B256, TrieUpdates)> {
            self.inner.state_root_from_nodes_with_updates(input)
        }
    }
    impl StorageRootProvider for CountingBlockProvider {
        fn storage_root(
            &self,
            address: Address,
            hashed_storage: HashedStorage,
        ) -> ProviderResult<B256> {
            self.inner.storage_root(address, hashed_storage)
        }
        fn storage_proof(
            &self,
            address: Address,
            slot: B256,
            hashed_storage: HashedStorage,
        ) -> ProviderResult<StorageProof> {
            self.inner.storage_proof(address, slot, hashed_storage)
        }
        fn storage_multiproof(
            &self,
            address: Address,
            slots: &[B256],
            hashed_storage: HashedStorage,
        ) -> ProviderResult<StorageMultiProof> {
            self.inner
                .storage_multiproof(address, slots, hashed_storage)
        }
    }
    impl StateProofProvider for CountingBlockProvider {
        fn proof(
            &self,
            input: TrieInput,
            address: Address,
            slots: &[B256],
        ) -> ProviderResult<AccountProof> {
            self.inner.proof(input, address, slots)
        }
        fn multiproof(
            &self,
            input: TrieInput,
            targets: MultiProofTargets,
        ) -> ProviderResult<MultiProof> {
            self.inner.multiproof(input, targets)
        }
        fn multiproof_v2(
            &self,
            input: TrieInput,
            targets: MultiProofTargetsV2,
        ) -> ProviderResult<DecodedMultiProofV2> {
            self.inner.multiproof_v2(input, targets)
        }
        fn witness(
            &self,
            input: TrieInput,
            target: HashedPostState,
            mode: ExecutionWitnessMode,
        ) -> ProviderResult<Vec<Bytes>> {
            self.inner.witness(input, target, mode)
        }
    }
    impl HashedPostStateProvider for CountingBlockProvider {
        fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
            self.inner.hashed_post_state(bundle_state)
        }
    }
    impl StateProvider for CountingBlockProvider {
        fn storage(
            &self,
            account: Address,
            storage_key: StorageKey,
        ) -> ProviderResult<Option<StorageValue>> {
            self.storage_reads.fetch_add(1, Ordering::SeqCst);
            self.inner.storage(account, storage_key)
        }
    }
    impl BlockNumReader for CountingBlockProvider {
        fn chain_info(&self) -> ProviderResult<ChainInfo> {
            self.inner.chain_info()
        }
        fn best_block_number(&self) -> ProviderResult<u64> {
            self.inner.best_block_number()
        }
        fn last_block_number(&self) -> ProviderResult<u64> {
            self.inner.last_block_number()
        }
        fn block_number(&self, hash: B256) -> ProviderResult<Option<u64>> {
            self.inner.block_number(hash)
        }
    }
    impl BlockIdReader for CountingBlockProvider {
        fn pending_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.inner.pending_block_num_hash()
        }
        fn safe_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.inner.safe_block_num_hash()
        }
        fn finalized_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.inner.finalized_block_num_hash()
        }
    }
    impl StateProviderFactory for CountingBlockProvider {
        type Primitives = BasePrimitives;
        fn latest(&self) -> ProviderResult<StateProviderBox> {
            Ok(Box::new(self.clone()))
        }
        fn state_with_block_appended(
            &self,
            _parent_hash: B256,
            _block: ExecutedBlock<Self::Primitives>,
        ) -> ProviderResult<StateProviderBox> {
            Ok(Box::new(self.clone()))
        }
        fn state_by_block_id(&self, _block_id: BlockId) -> ProviderResult<StateProviderBox> {
            self.latest()
        }
        fn state_by_block_number_or_tag(
            &self,
            _number_or_tag: BlockNumberOrTag,
        ) -> ProviderResult<StateProviderBox> {
            self.latest()
        }
        fn history_by_block_number(&self, _block: u64) -> ProviderResult<StateProviderBox> {
            self.latest()
        }
        fn history_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
            self.state_by_block_hash(block)
        }
        fn state_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
            let snap = self.inner.snapshot_for_block(block);
            Ok(Box::new(Self {
                inner: snap,
                bytecode_reads: Arc::clone(&self.bytecode_reads),
                storage_reads: Arc::clone(&self.storage_reads),
            }))
        }
        fn pending(&self) -> ProviderResult<StateProviderBox> {
            self.latest()
        }
        fn pending_state_by_hash(
            &self,
            _block_hash: B256,
        ) -> ProviderResult<Option<StateProviderBox>> {
            Ok(Some(Box::new(self.clone())))
        }
        fn maybe_pending(&self) -> ProviderResult<Option<StateProviderBox>> {
            Ok(Some(Box::new(self.clone())))
        }
    }

    let pool = Address::repeat_byte(0x55);
    let slot0 = U256::from(8u64);
    let valid_code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x00]);
    let valid_hash = keccak256(&valid_code);
    let forged_hash = B256::repeat_byte(0xee);

    let blk1_hash = deterministic_hash(0x11, 1);
    let blk2_hash = deterministic_hash(0x22, 2);
    let reorg_hash = deterministic_hash(0x33, 2);

    let mut mock = MockBaseProvider::new();
    mock.insert_header(
        blk1_hash,
        Header {
            number: 1,
            ..Default::default()
        },
    );
    mock.insert_header(
        blk2_hash,
        Header {
            number: 2,
            parent_hash: blk1_hash,
            ..Default::default()
        },
    );
    mock.insert_header(
        reorg_hash,
        Header {
            number: 2,
            parent_hash: blk1_hash,
            ..Default::default()
        },
    );
    mock.insert_bytecode(valid_hash, Bytes::clone(&valid_code));
    // Intentionally insert mismatched bytes under `forged_hash` to verify E3031 fail-closed check.
    mock.insert_bytecode(forged_hash, Bytes::from_static(&[0xfe, 0xfe]));
    mock.insert_block_storage(blk1_hash, pool, slot0, U256::from(100u64));
    mock.insert_block_storage(blk2_hash, pool, slot0, U256::from(200u64));
    mock.insert_block_storage(reorg_hash, pool, slot0, U256::from(999u64));
    mock.insert_block_account(
        blk1_hash,
        pool,
        Account::new(1, U256::from(10u64), Some(valid_hash)),
    );
    mock.insert_block_account(
        blk2_hash,
        pool,
        Account::new(2, U256::from(20u64), Some(valid_hash)),
    );
    mock.insert_block_account(
        reorg_hash,
        pool,
        Account::new(9, U256::from(99u64), Some(valid_hash)),
    );

    let provider = CountingBlockProvider {
        inner: mock,
        bytecode_reads: Arc::new(AtomicUsize::new(0)),
        storage_reads: Arc::new(AtomicUsize::new(0)),
    };

    let shared_cache = SharedCodeCache::new(64);
    let mut bridge = PersistentBaseMdbxBridge::from_factory_with_code_cache(
        &provider,
        BASE_CHAIN,
        1,
        blk1_hash,
        DEFAULT_STATE_CHANNEL_CAPACITY,
        shared_cache.share(),
    )?;

    let r1 = bridge
        .canonical_reader()
        .ok_or_else(|| eyre::eyre!("expected reader at blk1"))?;
    assert_eq!(r1.storage_at(pool, slot0)?, U256::from(100u64));
    assert_eq!(
        r1.basic_account(pool)?
            .ok_or_else(|| eyre::eyre!("acct blk1"))?
            .nonce,
        1
    );
    assert_eq!(
        r1.code_by_hash(valid_hash)?.original_byte_slice(),
        valid_code.as_ref()
    );
    assert_eq!(provider.bytecode_reads.load(Ordering::SeqCst), 1);

    // Corrupted MDBX bytecode MUST fail closed with E3031 and not poison SharedCodeCache.
    assert!(matches!(
        r1.code_by_hash(forged_hash),
        Err(SimError::VerificationFailed {
            code: hpm_domain::DiagCode::E3031,
            ..
        })
    ));
    assert!(shared_cache.get(&forged_hash).is_none());

    // Switch head in-place to block 2 (reusing the SAME worker thread and SharedCodeCache).
    let r2 = bridge.switch_head_from_factory(&provider, 2, blk2_hash)?;
    assert_eq!(r2.storage_at(pool, slot0)?, U256::from(200u64));
    assert_eq!(
        r2.basic_account(pool)?
            .ok_or_else(|| eyre::eyre!("acct blk2"))?
            .nonce,
        2
    );
    // Stale block-1 handle MUST fail closed on mutable reads immediately!
    assert!(matches!(
        r1.storage_at(pool, slot0),
        Err(SimError::ReorgDetected { expected, observed })
            if expected == blk1_hash && observed == blk2_hash
    ));
    // Immutable code_by_hash hits caller-side SharedCodeCache with ZERO extra provider reads!
    let reads_before_hit = provider.bytecode_reads.load(Ordering::SeqCst);
    assert_eq!(
        r2.code_by_hash(valid_hash)?.original_byte_slice(),
        valid_code.as_ref()
    );
    assert_eq!(
        provider.bytecode_reads.load(Ordering::SeqCst),
        reads_before_hit
    );

    // Reorg to alternative block 2: mutable state reflects reorg fork, old r2 fails closed,
    // immutable verified bytecode remains warm with 0 provider reads.
    let r_reorg = bridge.switch_head_from_factory(&provider, 2, reorg_hash)?;
    assert_eq!(r_reorg.storage_at(pool, slot0)?, U256::from(999u64));
    assert_eq!(
        r_reorg
            .basic_account(pool)?
            .ok_or_else(|| eyre::eyre!("acct reorg"))?
            .nonce,
        9
    );
    assert!(matches!(
        r2.basic_account(pool),
        Err(SimError::ReorgDetected { expected, observed })
            if expected == blk2_hash && observed == reorg_hash
    ));
    assert_eq!(
        r_reorg.code_by_hash(valid_hash)?.original_byte_slice(),
        valid_code.as_ref()
    );
    assert_eq!(
        provider.bytecode_reads.load(Ordering::SeqCst),
        reads_before_hit
    );

    // release_head drops provider without killing worker or clearing SharedCodeCache.
    bridge.release_head();
    assert!(bridge.canonical_reader().is_none());
    assert!(matches!(
        r_reorg.storage_at(pool, slot0),
        Err(SimError::ReorgDetected { .. })
    ));
    assert!(shared_cache.get(&valid_hash).is_some());

    // Subsequent switch_head_from_factory re-pins cleanly on the same worker!
    let r_again = bridge.switch_head_from_factory(&provider, 1, blk1_hash)?;
    assert_eq!(r_again.storage_at(pool, slot0)?, U256::from(100u64));
    bridge.shutdown();
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn w3_sparse_revert_overlay_bit_exact_parity_and_lazy_eip2718_encoding() -> eyre::Result<()> {
    use alloy_consensus::{Signed, TxEip1559};
    use alloy_primitives::Signature;
    use hpm_exex_core::{AccountDiff, BundleDiffView, DeployedCodeDiff, StorageSlotDiff};
    use hpm_exex_indexer::ExtractionWatchSets;
    use hpm_exex_sentinel::WatchlistRegistry;
    use reth_primitives_traits::SealedBlock;
    use revm::database::states::reverts::AccountInfoRevert;
    use revm::database::states::{AccountRevert, RevertToSlot};

    // Baseline reference implementation using full BundleState::clone() + revert_latest().
    fn reference_clone_decompose(
        bundle: &BundleState,
        block_numbers: &[u64],
    ) -> Vec<BundleDiffView> {
        let mut working = bundle.clone();
        let mut out_rev = Vec::with_capacity(block_numbers.len());
        for (idx, block_reverts) in bundle.reverts.iter().enumerate().rev() {
            let mut ordered: BTreeMap<Address, &AccountRevert> = BTreeMap::new();
            for (addr, rev) in block_reverts {
                ordered.insert(*addr, rev);
            }
            let mut account_diffs = Vec::new();
            let mut storage_diffs = Vec::new();
            let mut codes_by_hash: BTreeMap<B256, Bytes> = BTreeMap::new();

            for (address, revert) in ordered {
                let post_acct = working.state.get(&address);
                let next_info = post_acct.and_then(|a| a.info.as_ref());
                let post_status = post_acct.map(|a| a.status);
                let prev_info = match &revert.account {
                    AccountInfoRevert::DoNothing => next_info,
                    AccountInfoRevert::DeleteIt => None,
                    AccountInfoRevert::RevertTo(info) => Some(info),
                };
                let norm = |h: B256| if h.is_zero() { KECCAK256_EMPTY } else { h };
                let (prev_nonce, prev_balance, prev_codehash) = prev_info
                    .map_or((0, U256::ZERO, KECCAK256_EMPTY), |i| {
                        (i.nonce, i.balance, norm(i.code_hash))
                    });
                let (next_nonce, next_balance, next_codehash) =
                    next_info.map_or((0, U256::ZERO, KECCAK256_EMPTY), |i| {
                        let ch = norm(i.code_hash);
                        if ch != KECCAK256_EMPTY && ch != prev_codehash {
                            if let Some(bc) = bundle.contracts.get(&ch) {
                                let raw = bc.original_bytes();
                                if !raw.is_empty() {
                                    codes_by_hash.entry(ch).or_insert(raw);
                                }
                            } else if let Some(ic) = i.code.as_ref() {
                                let raw = ic.original_bytes();
                                if !raw.is_empty() {
                                    codes_by_hash.entry(ch).or_insert(raw);
                                }
                            }
                        }
                        (i.nonce, i.balance, ch)
                    });

                let mut slot_map: BTreeMap<U256, (U256, U256)> = BTreeMap::new();
                for (&slot, &rev_slot) in &revert.storage {
                    let prev_val = match rev_slot {
                        RevertToSlot::Some(v) => v,
                        RevertToSlot::Destroyed => U256::ZERO,
                    };
                    let next_val = post_acct
                        .and_then(|a| a.storage.get(&slot))
                        .map_or(U256::ZERO, |s| s.present_value);
                    if prev_val != next_val || revert.wipe_storage || next_info.is_none() {
                        slot_map.insert(slot, (prev_val, next_val));
                    }
                }
                if (matches!(revert.account, AccountInfoRevert::DeleteIt) || revert.wipe_storage)
                    && let Some(acct) = post_acct
                {
                    for (&slot, s_val) in &acct.storage {
                        if !s_val.present_value.is_zero() {
                            slot_map
                                .entry(slot)
                                .or_insert((U256::ZERO, s_val.present_value));
                        }
                    }
                }

                let acct_changed = prev_info.is_some() != next_info.is_some()
                    || prev_nonce != next_nonce
                    || prev_balance != next_balance
                    || prev_codehash != next_codehash
                    || revert.wipe_storage;
                if acct_changed || !slot_map.is_empty() {
                    let status = if next_info.is_none() {
                        match post_status {
                            Some(AccountStatus::DestroyedAgain) => {
                                AccountTransitionKind::DestroyedAgain
                            }
                            _ => AccountTransitionKind::Destroyed,
                        }
                    } else if revert.wipe_storage {
                        AccountTransitionKind::DestroyedChanged
                    } else if prev_info.is_none()
                        || matches!(revert.account, AccountInfoRevert::DeleteIt)
                    {
                        AccountTransitionKind::Created
                    } else {
                        AccountTransitionKind::Changed
                    };
                    account_diffs.push(AccountDiff {
                        address,
                        status,
                        prev_nonce,
                        next_nonce,
                        prev_balance,
                        next_balance,
                        prev_codehash,
                        next_codehash,
                    });
                    for (slot, (prev_value, next_value)) in slot_map {
                        storage_diffs.push(StorageSlotDiff {
                            address,
                            slot,
                            prev_value,
                            next_value,
                        });
                    }
                }
            }
            let _ = working.revert_latest();
            out_rev.push(BundleDiffView {
                first_block: block_numbers.get(idx).copied().unwrap_or(0),
                account_diffs,
                storage_diffs,
                deployed_codes: codes_by_hash
                    .into_iter()
                    .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
                    .collect(),
                receipt_logs: Vec::new(),
            });
        }
        out_rev.reverse();
        out_rev
    }

    let watched_vault = Address::repeat_byte(0xaa);
    let shared_eoa = Address::repeat_byte(0x05);
    let unrelated_to = Address::repeat_byte(0xbb);
    let contract_created = Address::repeat_byte(0xc1);
    let contract_recreated = Address::repeat_byte(0xc2);
    let contract_destroyed = Address::repeat_byte(0xc3);

    let code_v1 = Bytes::from_static(&[0x60, 0x01, 0x00]);
    let code_v1_hash = keccak256(&code_v1);
    let code_v2 = Bytes::from_static(&[0x60, 0x02, 0x00]);
    let code_v2_hash = keccak256(&code_v2);

    // Build 4 blocks with mixed watched, predecessor (same-sender + CREATE), and unrelated txs.
    let mut blocks = Vec::new();
    let mut receipts_all = Vec::new();
    let mut parent = B256::repeat_byte(0x01);
    for blk_num in 1..=4u64 {
        let mut txs = Vec::new();
        let mut senders = Vec::new();
        let mut receipts = Vec::new();
        for t in 0..20usize {
            let (sender, kind) = if blk_num == 1 && t == 2 {
                // D1-09 predecessor: same sender as watched tx at idx 10.
                (shared_eoa, TxKind::Call(unrelated_to))
            } else if blk_num == 1 && t == 10 {
                // Direct watched custody/singleton tx.
                (shared_eoa, TxKind::Call(watched_vault))
            } else {
                (
                    Address::repeat_byte(u8::try_from(t.saturating_add(20)).unwrap_or(20)),
                    TxKind::Call(unrelated_to),
                )
            };
            let tx = TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: u64::try_from(t).unwrap_or(0),
                gas_limit: 50_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: kind,
                value: U256::from(10u64),
                access_list: alloy_eips::eip2930::AccessList::default(),
                input: Bytes::from(vec![0xab_u8; 64]),
            };
            let signed = Signed::new_unchecked(
                tx,
                Signature::test_signature(),
                keccak256([blk_num.to_le_bytes().as_slice(), t.to_le_bytes().as_slice()].concat()),
            );
            txs.push(BaseTxEnvelope::Eip1559(signed));
            senders.push(sender);
            receipts.push(BaseReceipt::Eip1559(Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: u64::try_from(t.saturating_add(1))
                    .unwrap_or(1)
                    .saturating_mul(21_000),
                logs: Vec::new(),
            }));
        }
        let header = Header {
            parent_hash: parent,
            number: blk_num,
            timestamp: BASE_DENIM_TIMESTAMP.saturating_add(blk_num),
            base_fee_per_gas: Some(1_000_000),
            ..Default::default()
        };
        let sealed = SealedBlock::seal_slow(BaseBlock {
            header,
            body: BlockBody {
                transactions: txs,
                ommers: Vec::new(),
                withdrawals: None,
            },
        });
        parent = sealed.hash();
        blocks.push(RecoveredBlock::new_sealed(sealed, senders));
        receipts_all.push(receipts);
    }

    // Build complex multi-block BundleState covering:
    // - Block 1: create `contract_created` with code_v1 + slot 0 = 11
    // - Block 2: mutate `contract_created` slot 0: 11 -> 22, slot 1: 0 -> 33
    // - Block 3: destroy + recreate `contract_recreated` (wipe_storage=true, code_v1 -> code_v2)
    // - Block 4: destroy `contract_destroyed` (next_info = None) & mutate `contract_created` slot 0: 22 -> 44
    let mut bundle = BundleState::default();
    bundle.contracts.insert(
        code_v1_hash,
        revm::bytecode::Bytecode::new_raw(Bytes::clone(&code_v1)),
    );
    bundle.contracts.insert(
        code_v2_hash,
        revm::bytecode::Bytecode::new_raw(Bytes::clone(&code_v2)),
    );

    let info_c1_b1 = AccountInfo::new(
        U256::from(10u64),
        1,
        code_v1_hash,
        revm::bytecode::Bytecode::default(),
    );
    let info_c1_b2 = AccountInfo::new(
        U256::from(20u64),
        2,
        code_v1_hash,
        revm::bytecode::Bytecode::default(),
    );
    let info_c1_b4 = AccountInfo::new(
        U256::from(40u64),
        3,
        code_v1_hash,
        revm::bytecode::Bytecode::default(),
    );
    bundle.state.insert(
        contract_created,
        BundleAccount::new(
            None,
            Some(info_c1_b4),
            revm::primitives::HashMap::from_iter([
                (
                    U256::from(0u64),
                    StorageSlot::new_changed(U256::ZERO, U256::from(44u64)),
                ),
                (
                    U256::from(1u64),
                    StorageSlot::new_changed(U256::ZERO, U256::from(33u64)),
                ),
            ]),
            AccountStatus::InMemoryChange,
        ),
    );

    let info_c2_old = AccountInfo::new(
        U256::from(5u64),
        1,
        code_v1_hash,
        revm::bytecode::Bytecode::default(),
    );
    let info_c2_new = AccountInfo::new(
        U256::from(7u64),
        1,
        code_v2_hash,
        revm::bytecode::Bytecode::default(),
    );
    bundle.state.insert(
        contract_recreated,
        BundleAccount::new(
            Some(info_c2_old.clone()),
            Some(info_c2_new),
            revm::primitives::HashMap::from_iter([(
                U256::from(5u64),
                StorageSlot::new_changed(U256::from(500u64), U256::from(777u64)),
            )]),
            AccountStatus::DestroyedChanged,
        ),
    );

    let info_c3_old = AccountInfo::new(
        U256::from(99u64),
        4,
        KECCAK256_EMPTY,
        revm::bytecode::Bytecode::default(),
    );
    bundle.state.insert(
        contract_destroyed,
        BundleAccount::new(
            Some(info_c3_old.clone()),
            None,
            revm::primitives::HashMap::from_iter([(
                U256::from(9u64),
                StorageSlot::new_changed(U256::from(900u64), U256::ZERO),
            )]),
            AccountStatus::Destroyed,
        ),
    );

    bundle.reverts = revm::database::states::reverts::Reverts::new(vec![
        // Block 1 reverts
        vec![(
            contract_created,
            AccountRevert {
                account: AccountInfoRevert::DeleteIt,
                storage: revm::primitives::HashMap::from_iter([(
                    U256::from(0u64),
                    RevertToSlot::Destroyed,
                )]),
                previous_status: AccountStatus::LoadedNotExisting,
                wipe_storage: false,
            },
        )],
        // Block 2 reverts
        vec![(
            contract_created,
            AccountRevert {
                account: AccountInfoRevert::RevertTo(info_c1_b1),
                storage: revm::primitives::HashMap::from_iter([
                    (U256::from(0u64), RevertToSlot::Some(U256::from(11u64))),
                    (U256::from(1u64), RevertToSlot::Destroyed),
                ]),
                previous_status: AccountStatus::InMemoryChange,
                wipe_storage: false,
            },
        )],
        // Block 3 reverts
        vec![(
            contract_recreated,
            AccountRevert {
                account: AccountInfoRevert::RevertTo(info_c2_old),
                storage: revm::primitives::HashMap::from_iter([(
                    U256::from(5u64),
                    RevertToSlot::Some(U256::from(500u64)),
                )]),
                previous_status: AccountStatus::Loaded,
                wipe_storage: true,
            },
        )],
        // Block 4 reverts
        vec![
            (
                contract_created,
                AccountRevert {
                    account: AccountInfoRevert::RevertTo(info_c1_b2),
                    storage: revm::primitives::HashMap::from_iter([(
                        U256::from(0u64),
                        RevertToSlot::Some(U256::from(22u64)),
                    )]),
                    previous_status: AccountStatus::InMemoryChange,
                    wipe_storage: false,
                },
            ),
            (
                contract_destroyed,
                AccountRevert {
                    account: AccountInfoRevert::RevertTo(info_c3_old),
                    storage: revm::primitives::HashMap::from_iter([(
                        U256::from(9u64),
                        RevertToSlot::Some(U256::from(900u64)),
                    )]),
                    previous_status: AccountStatus::Loaded,
                    wipe_storage: false,
                },
            ),
        ],
    ]);

    bundle.state_size = bundle.state.values().map(BundleAccount::size_hint).sum();
    bundle.reverts_size = bundle
        .reverts
        .iter()
        .flatten()
        .map(|(_, rev)| rev.size_hint())
        .sum();
    let expected_diffs = reference_clone_decompose(&bundle, &[1, 2, 3, 4]);
    let chain = RethChain::new(
        blocks,
        ExecutionOutcome::new(bundle, receipts_all, 1, Vec::new()),
        BTreeMap::new(),
    );

    // 1. Prove 100% bit-exact parity across ALL 4 blocks!
    let actual = chain_to_committed_transitions(&chain)?;
    assert_eq!(actual.len(), expected_diffs.len());
    for (tr, exp) in actual.iter().zip(expected_diffs.iter()) {
        assert_eq!(
            tr.diff.as_ref(),
            exp,
            "per-block diff mismatch at block {}",
            exp.first_block
        );
    }

    // 2. Verify lazy EIP-2718 encoding when Channel 3 is disabled (`None`) -> 0 encoded bytes!
    let disabled = chain_to_committed_transitions_for_watch(&chain, None)?;
    let disabled_bytes: usize = disabled
        .iter()
        .flat_map(|t| t.frame.transactions.iter())
        .map(|tx| tx.raw_eip2718.len())
        .sum();
    assert_eq!(disabled_bytes, 0);

    // 3. Verify lazy EIP-2718 encoding with watch set skips unrelated blocks/txs while preserving
    //    both watched tx (blk 1 idx 10) AND D1-09 same-sender predecessor (blk 1 idx 2)!
    let mut watch = ExtractionWatchSets::for_chain(BASE_CHAIN);
    watch.watched_custody_accounts.insert(watched_vault);
    watch.rebuild_addr_flags();
    // Use block 2..=4 vs block 1 without deployed contract trigger: test sentinel filter directly
    // and verify watch filter on a chain without contract deployment too.
    let mut wl = WatchlistRegistry::new(BASE_CHAIN);
    wl.watch_protocol_or_proxy(watched_vault);
    let sentinel_trs = chain_to_committed_transitions_for_sentinel(&chain, &wl)?;
    let sentinel_encoded_count: usize = sentinel_trs
        .iter()
        .flat_map(|t| t.frame.transactions.iter())
        .filter(|tx| !tx.raw_eip2718.is_empty())
        .count();
    assert_eq!(
        sentinel_encoded_count, 1,
        "sentinel lazy filter must encode ONLY the single watched tx across 80 txs"
    );

    // Verify D1-09 predecessor preservation on a clean block with no contract creation.
    let blk1_receipts = chain
        .execution_outcome()
        .receipts()
        .first()
        .cloned()
        .ok_or_else(|| eyre::eyre!("missing block 1 receipts"))?;
    let blk1_only = RethChain::new(
        vec![chain.first().clone()],
        ExecutionOutcome::new(BundleState::default(), vec![blk1_receipts], 1, Vec::new()),
        BTreeMap::new(),
    );
    let watch_trs = chain_to_committed_transitions_for_watch(&blk1_only, Some(&watch))?;
    let blk1_txs = &watch_trs
        .first()
        .ok_or_else(|| eyre::eyre!("missing block 1 transition"))?
        .frame
        .transactions;
    for idx in 0..=10usize {
        assert!(
            blk1_txs
                .get(idx)
                .is_some_and(|tx| !tx.raw_eip2718.is_empty()),
            "complete prefix tx idx {idx} (0..=10) must be encoded for sound D1-09 replay"
        );
    }
    for idx in 11..20usize {
        assert!(
            blk1_txs
                .get(idx)
                .is_some_and(|tx| tx.raw_eip2718.is_empty()),
            "post-candidate tail tx idx {idx} must remain unencoded"
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn w3_codex_p1_ch3_prefix_preserves_other_sender_funding_and_post_32_priority_candidates()
-> eyre::Result<()> {
    use alloy_consensus::{Signed, TxEip1559};
    use alloy_primitives::Signature;
    use hpm_exex_core::CanonicalStateReader;
    use hpm_exex_indexer::{Channel3TriggerReason, ExtractionWatchSets, ThreeChannelExtractor};
    use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
    use reth_primitives_traits::SealedBlock;

    let funder_a = Address::repeat_byte(0xa1);
    let sender_b = Address::repeat_byte(0xb2);
    let watched_vault = Address::repeat_byte(0xb9);
    let reverter_c = Address::repeat_byte(0xc3);
    let other_d = Address::repeat_byte(0xd4);
    let ordinary_to = Address::repeat_byte(0x99);
    let deployed_addr = Address::repeat_byte(0xf6);

    let mut watch = ExtractionWatchSets::for_chain(BASE_CHAIN);
    watch.watched_custody_accounts.insert(watched_vault);
    watch.rebuild_addr_flags();

    let make_eip1559 = |nonce: u64, to: TxKind, value: U256, tag: u8| -> BaseTxEnvelope {
        let tx = TxEip1559 {
            chain_id: BASE_CHAIN.chain_id().0,
            nonce,
            gas_limit: 50_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            to,
            value,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: Bytes::new(),
        };
        BaseTxEnvelope::Eip1559(Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            keccak256([tag, u8::try_from(nonce % 251).unwrap_or(0)]),
        ))
    };

    // === P1 #1: Earlier completely non-watched tx from sender A funds unwatched sender B at tx 0,
    //     enabling sender B's subsequent custody deposit to watched_vault at tx 3 ===
    let two_eth = U256::from(2_000_000_000_000_000_000u128);
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let tiny_eth = U256::from(1_000_000_000_000_000u128); // 0.001 ETH — cannot pay 1 ETH without tx 0!

    let mut p1_txs = Vec::with_capacity(10);
    let mut p1_senders = Vec::with_capacity(10);
    let mut p1_receipts = Vec::with_capacity(10);
    // tx 0: funder_a -> sender_b (BOTH unwatched, no CREATE, no watched logs — NOT admitted!)
    p1_txs.push(make_eip1559(0, TxKind::Call(sender_b), two_eth, 10));
    p1_senders.push(funder_a);
    p1_receipts.push(BaseReceipt::Eip1559(Receipt {
        status: Eip658Value::Eip658(true),
        cumulative_gas_used: 21_000,
        logs: Vec::new(),
    }));
    // tx 1: reverted predecessor in 0..=3 (still needs encoding for nonce/gas state)
    p1_txs.push(make_eip1559(
        0,
        TxKind::Call(ordinary_to),
        U256::from(1u64),
        11,
    ));
    p1_senders.push(reverter_c);
    p1_receipts.push(BaseReceipt::Eip1559(Receipt {
        status: Eip658Value::Eip658(false),
        cumulative_gas_used: 42_000,
        logs: Vec::new(),
    }));
    // tx 2: ordinary non-watched transfer from sender D
    p1_txs.push(make_eip1559(
        0,
        TxKind::Call(ordinary_to),
        U256::from(10u64),
        12,
    ));
    p1_senders.push(other_d);
    p1_receipts.push(BaseReceipt::Eip1559(Receipt {
        status: Eip658Value::Eip658(true),
        cumulative_gas_used: 63_000,
        logs: Vec::new(),
    }));
    // tx 3: sender_b -> watched_vault (ONLY admitted Trigger-1 candidate in the block!)
    p1_txs.push(make_eip1559(0, TxKind::Call(watched_vault), one_eth, 13));
    p1_senders.push(sender_b);
    p1_receipts.push(BaseReceipt::Eip1559(Receipt {
        status: Eip658Value::Eip658(true),
        cumulative_gas_used: 84_000,
        logs: Vec::new(),
    }));
    // tx 4..10: unrelated tail txs after last admitted candidate
    for i in 4..10usize {
        let sender = Address::repeat_byte(u8::try_from(i.saturating_add(40)).unwrap_or(40));
        p1_txs.push(make_eip1559(
            0,
            TxKind::Call(ordinary_to),
            U256::from(5u64),
            u8::try_from(i.saturating_add(10)).unwrap_or(0),
        ));
        p1_senders.push(sender);
        p1_receipts.push(BaseReceipt::Eip1559(Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        }));
    }

    let p1_header = Header {
        parent_hash: B256::repeat_byte(0x01),
        number: 100,
        timestamp: BASE_DENIM_TIMESTAMP.saturating_add(100),
        base_fee_per_gas: Some(1_000_000),
        gas_limit: 30_000_000,
        ..Default::default()
    };
    let p1_sealed = SealedBlock::seal_slow(BaseBlock {
        header: p1_header,
        body: BlockBody {
            transactions: p1_txs,
            ommers: Vec::new(),
            withdrawals: None,
        },
    });
    let p1_chain = RethChain::new(
        vec![RecoveredBlock::new_sealed(p1_sealed, p1_senders)],
        ExecutionOutcome::new(BundleState::default(), vec![p1_receipts], 100, Vec::new()),
        BTreeMap::new(),
    );

    let full_trs = chain_to_committed_transitions(&p1_chain)?;
    let lazy_trs = chain_to_committed_transitions_for_watch(&p1_chain, Some(&watch))?;
    let lazy_tr = lazy_trs
        .first()
        .ok_or_else(|| eyre::eyre!("missing lazy transition"))?;
    let full_tr = full_trs
        .first()
        .ok_or_else(|| eyre::eyre!("missing full transition"))?;

    // Prefix 0..=3 MUST all be encoded; tail 4..10 MUST remain empty.
    for idx in 0..=3usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|tx| !tx.raw_eip2718.is_empty()),
            "P1 #1: prefix tx {idx} must have non-empty raw_eip2718"
        );
    }
    for idx in 4..10usize {
        assert!(
            lazy_tr
                .frame
                .transactions
                .get(idx)
                .is_some_and(|tx| tx.raw_eip2718.is_empty()),
            "P1 #1: tail tx {idx} after last candidate must remain empty"
        );
    }

    // Prove end-to-end ThreeChannelExtractor replay parity against parent OfflineWitnessDb!
    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(funder_a, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(sender_b, tiny_eth, 0);
    snap.insert_eoa(reverter_c, one_eth, 0);
    snap.insert_eoa(other_d, one_eth, 0);
    let parent_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let extractor = ThreeChannelExtractor::new(BASE_CHAIN);
    let full_res = extractor.extract_block(
        &full_tr.frame,
        full_tr.diff.as_ref(),
        &watch,
        Some(&parent_reader),
    )?;
    let lazy_res = extractor.extract_block(
        &lazy_tr.frame,
        lazy_tr.diff.as_ref(),
        &watch,
        Some(&parent_reader),
    )?;

    assert_eq!(lazy_res.ch3_admitted, full_res.ch3_admitted);
    assert_eq!(lazy_res.ch3_admitted.len(), 1);
    assert_eq!(lazy_res.ch3_traces.len(), 1);
    assert_eq!(full_res.ch3_traces.len(), 1);
    let lazy_trace = lazy_res
        .ch3_traces
        .first()
        .ok_or_else(|| eyre::eyre!("missing lazy trace"))?;
    let full_trace = full_res
        .ch3_traces
        .first()
        .ok_or_else(|| eyre::eyre!("missing full trace"))?;
    assert_eq!(lazy_trace.tx_index, 3);
    assert!(
        lazy_trace.succeeded,
        "custody tx 3 MUST succeed using ETH funded by non-watched sender A's tx 0"
    );
    assert_eq!(lazy_trace.succeeded, full_trace.succeeded);
    assert_eq!(lazy_trace.gas_used, full_trace.gas_used);
    assert_eq!(lazy_trace.state_delta, full_trace.state_delta);

    // === P1 #2: Contract creation at tx 0 + 38 ordinary successes + custody tx at index 39 ===
    let mut p2_txs = Vec::with_capacity(55);
    let mut p2_senders = Vec::with_capacity(55);
    let mut p2_receipts = Vec::with_capacity(55);
    for i in 0..55usize {
        let sender = Address::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1));
        let kind = if i == 0 {
            TxKind::Create
        } else if i == 39 {
            TxKind::Call(watched_vault)
        } else {
            TxKind::Call(ordinary_to)
        };
        p2_txs.push(make_eip1559(
            0,
            kind,
            U256::from(1u64),
            u8::try_from(i.saturating_add(100)).unwrap_or(0),
        ));
        p2_senders.push(sender);
        p2_receipts.push(BaseReceipt::Eip1559(Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        }));
    }

    let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let codehash = keccak256(&code);
    let mut p2_bundle = BundleState::default();
    p2_bundle.contracts.insert(
        codehash,
        revm::bytecode::Bytecode::new_raw(Bytes::clone(&code)),
    );
    p2_bundle.state.insert(
        deployed_addr,
        BundleAccount::new(
            None,
            Some(AccountInfo::new(
                U256::ZERO,
                1,
                codehash,
                revm::bytecode::Bytecode::default(),
            )),
            revm::primitives::HashMap::default(),
            AccountStatus::InMemoryChange,
        ),
    );
    let p2_header = Header {
        parent_hash: B256::repeat_byte(0x02),
        number: 101,
        timestamp: BASE_DENIM_TIMESTAMP.saturating_add(101),
        base_fee_per_gas: Some(1_000_000),
        gas_limit: 30_000_000,
        ..Default::default()
    };
    let p2_sealed = SealedBlock::seal_slow(BaseBlock {
        header: p2_header,
        body: BlockBody {
            transactions: p2_txs,
            ommers: Vec::new(),
            withdrawals: None,
        },
    });
    let p2_chain = RethChain::new(
        vec![RecoveredBlock::new_sealed(p2_sealed, p2_senders)],
        ExecutionOutcome::new(p2_bundle, vec![p2_receipts], 101, Vec::new()),
        BTreeMap::new(),
    );

    let p2_transitions = chain_to_committed_transitions_for_watch(&p2_chain, Some(&watch))?;
    let p2_transition = p2_transitions
        .first()
        .ok_or_else(|| eyre::eyre!("missing p2 transition"))?;
    for idx in 0..=39usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|tx| !tx.raw_eip2718.is_empty()),
            "P1 #2: tx {idx} in prefix 0..=39 must be encoded despite tx 0 contract creation"
        );
    }
    for idx in 40..55usize {
        assert!(
            p2_transition
                .frame
                .transactions
                .get(idx)
                .is_some_and(|tx| tx.raw_eip2718.is_empty()),
            "P1 #2: tail tx {idx} after index 39 must remain empty"
        );
    }
    let p2_extract = extractor.extract_block(
        &p2_transition.frame,
        p2_transition.diff.as_ref(),
        &watch,
        None,
    )?;
    assert!(
        p2_extract.ch3_admitted.iter().any(|c| {
            c.tx_index == 39 && c.reason == Channel3TriggerReason::CustodyOrBridgeDeepWrapper
        }),
        "ThreeChannelExtractor must admit higher-priority custody tx 39"
    );

    // === Zero-candidate block: 0 txs encoded ===
    let mut z_txs = Vec::with_capacity(40);
    let mut z_senders = Vec::with_capacity(40);
    let mut z_receipts = Vec::with_capacity(40);
    for i in 0..40usize {
        let sender = Address::repeat_byte(u8::try_from(i.saturating_add(1)).unwrap_or(1));
        z_txs.push(make_eip1559(
            0,
            TxKind::Call(ordinary_to),
            U256::from(1u64),
            u8::try_from(i.saturating_add(180)).unwrap_or(0),
        ));
        z_senders.push(sender);
        z_receipts.push(BaseReceipt::Eip1559(Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: u64::try_from(i.saturating_add(1))
                .unwrap_or(1)
                .saturating_mul(21_000),
            logs: Vec::new(),
        }));
    }
    let z_header = Header {
        parent_hash: B256::repeat_byte(0x03),
        number: 102,
        timestamp: BASE_DENIM_TIMESTAMP.saturating_add(102),
        base_fee_per_gas: Some(1_000_000),
        ..Default::default()
    };
    let z_sealed = SealedBlock::seal_slow(BaseBlock {
        header: z_header,
        body: BlockBody {
            transactions: z_txs,
            ommers: Vec::new(),
            withdrawals: None,
        },
    });
    let z_chain = RethChain::new(
        vec![RecoveredBlock::new_sealed(z_sealed, z_senders)],
        ExecutionOutcome::new(BundleState::default(), vec![z_receipts], 102, Vec::new()),
        BTreeMap::new(),
    );
    let zero_transitions = chain_to_committed_transitions_for_watch(&z_chain, Some(&watch))?;
    assert!(
        zero_transitions
            .first()
            .ok_or_else(|| eyre::eyre!("missing zero transition"))?
            .frame
            .transactions
            .iter()
            .all(|tx| tx.raw_eip2718.is_empty()),
        "zero-candidate block must encode 0 transactions"
    );

    Ok(())
}
