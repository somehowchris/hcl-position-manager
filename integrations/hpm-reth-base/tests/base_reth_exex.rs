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
use std::sync::Arc;

use alloy_consensus::{BlockBody, BlockHeader, Eip658Value, Header, Receipt, Sealable};
use alloy_eips::{BlockId, BlockNumHash, BlockNumberOrTag};
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, StorageKey, StorageValue, TxKind, U256,
    keccak256,
};
use base_common_consensus::{
    BaseBlock, BasePrimitives, BaseReceipt, BaseTimeUpdateTx, BaseTxEnvelope, DepositReceipt,
    SystemAddresses, TxDeposit,
};
use base_execution_chainspec::BaseChainSpec;
use base_node_core::args::RollupArgs;
use base_node_runner::{BaseNodeExtension, BaseNodeRunner, FromExtensionConfig, NodeHooks};
use hpm_domain::BlockRef;
use hpm_exex_core::{
    AccountTransitionKind, ChainFeedEvent, DEFAULT_STATE_CHANNEL_CAPACITY, ProtocolRiskKind,
    RiskSeverity, TxExecutionStatus,
};
use hpm_exex_indexer::verify_and_read_pool_snapshot;
use hpm_exex_sentinel::{EIP1967_IMPLEMENTATION_SLOT, IndexerEventOutcome, TriggerClass};
use hpm_pool_state::PoolSnapshot;
use hpm_reth_base::{
    BASE_CHAIN, BASE_DENIM_BLOCK_INTERVAL_MS, BASE_DENIM_RKYV_CADENCE_BLOCKS, BASE_DENIM_TIMESTAMP,
    BASE_TIME_PREDEPLOY, BaseIndexerExExDriver, BaseMdbxStateBridge, BaseSentinelExExDriver,
    HpmBaseExExExtension, HpmBaseHostConfig, SharedBaseExExBus, extract_base_timestamp_ms,
    install_hpm_base_exexes, translate_notification,
};
use hpm_sim::{LayeredOverlayDb, SimError, SimStateRead};
use reth_chain_state::ExecutedBlock;
use reth_chainspec::ChainInfo;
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
}

impl MockBaseProvider {
    fn new() -> Self {
        Self {
            noop: NoopProvider::new(Arc::new(BaseChainSpec::mainnet())),
            accounts: HashMap::new(),
            bytecodes: HashMap::new(),
            storage: HashMap::new(),
            block_hashes: HashMap::new(),
            headers: HashMap::new(),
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

    fn insert_header(&mut self, hash: B256, header: Header) {
        self.block_hashes.insert(header.number, hash);
        self.headers.insert(hash, header);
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
        if self.block_hashes.contains_key(&block) {
            Ok(Box::new(self.clone()))
        } else {
            Err(ProviderError::StateForNumberNotFound(block))
        }
    }

    fn history_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
        if self.headers.contains_key(&block) {
            Ok(Box::new(self.clone()))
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

#[tokio::test]
async fn base_denim_200ms_basetime_slots_and_zero_flashblocks_passthrough() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let config = HpmBaseHostConfig::new(dir.path());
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
    let config = HpmBaseHostConfig::new(dir.path());
    let mut provider = MockBaseProvider::new();
    let base_sec = BASE_DENIM_TIMESTAMP.saturating_add(600);
    let anchor = make_anchor(&mut provider, 10, base_sec);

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

    // 4. Warm restart: reopen both drivers from the same redb data_dir and verify ExExHead
    //    recovery matches persisted ExExCheckpoint (13, b13_alt) and continues seamlessly at 14'!
    let bus_restarted = SharedBaseExExBus::new();
    let mut indexer_restarted =
        BaseIndexerExExDriver::open(&config, anchor, None, Arc::clone(&bus_restarted))?;
    assert_eq!(
        indexer_restarted.startup_exex_head(),
        expected_head_after_reorg
    );

    let restart_reader = BaseMdbxStateBridge::from_factory(
        &provider,
        BASE_CHAIN,
        13,
        b13_alt.hash(),
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?
    .into_reader();
    let mut sentinel_restarted = BaseSentinelExExDriver::open(
        &config,
        anchor,
        1_000_000,
        B256::ZERO,
        restart_reader,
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
