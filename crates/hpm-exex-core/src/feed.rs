//! Normalized Reth-free chain feed events, post-execution `BundleDiffView`, and `FC-08`
//! [`OverlayPin`] (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
//!
//! Emitted identically by isolated Reth `ExEx` host workspaces (`integrations/hpm-reth-mainnet`,
//! `integrations/hpm-reth-base`, `integrations/hpm-op-reth`) and `crates/hpm-nitro-adapter` so
//! `hpm-exex-indexer` and `hpm-exex-sentinel` execute 100% shared multi-chain code with zero
//! Reth dependencies inside root `crates/`.

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{CoWStateDelta, SimAccountInfo, SimBytecode};
use smallvec::SmallVec;

use crate::checkpoint::PublishedSnapshotHeader;

/// Normalized multi-chain ingestion event emitted identically by Reth `ExEx` hosts
/// (`integrations/hpm-reth-{mainnet,base,op-reth}`) and `crates/hpm-nitro-adapter`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed five-variant normalized chain feed ontology locked across SPEC-14 and SPEC-15"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFeedEvent {
    /// One or more canonical blocks committed (`ExExNotification::ChainCommitted` or Nitro canonical).
    CanonicalCommitted {
        /// Network chain.
        chain: Chain,
        /// Ordered ascending canonical block frames committed in this notification.
        blocks: Vec<CanonicalBlockFrame>,
        /// Consolidated Reth-agnostic account, storage, bytecode, and receipt-log diff.
        diff: Arc<BundleDiffView>,
    },
    /// Canonical chain reorganized (`ExExNotification::ChainReorged`).
    CanonicalReorged {
        /// Network chain.
        chain: Chain,
        /// Orphaned blocks removed from the canonical chain.
        reverted_blocks: Vec<BlockRef>,
        /// Replacement canonical blocks ordered ascending from the common ancestor.
        committed_blocks: Vec<CanonicalBlockFrame>,
        /// Consolidated diff for `committed_blocks`.
        new_diff: Arc<BundleDiffView>,
    },
    /// Canonical chain reverted without immediate replacement (`ExExNotification::ChainReverted`).
    CanonicalReverted {
        /// Network chain.
        chain: Chain,
        /// Orphaned blocks removed from the canonical chain.
        reverted_blocks: Vec<BlockRef>,
        /// New canonical head block immediately preceding `reverted_blocks`.
        reverted_to: BlockRef,
    },
    /// Preconfirmation / subblock delta (OP 200 ms `FlashblocksPayloadV1` or Arbitrum Fast Feed;
    /// unused/pass-through on Base post-Denim 200 ms canonical blocks and Ethereum L1).
    PreconfDelta {
        /// Network chain.
        chain: Chain,
        /// Canonical Layer-0 block hash that this preconfirmation builds upon.
        parent_block_hash: B256,
        /// Sequencer payload identifier shared across contiguous subblocks of one block.
        payload_id: B256,
        /// Zero-based contiguous subblock index (`0..10` for OP Flashblocks).
        preconf_index: u32,
        /// Subblock Unix timestamp in milliseconds.
        timestamp_ms: u64,
        /// Ordered raw EIP-2718 (or OP `0x7e` deposit) transactions in this subblock delta.
        txs_raw_rlp: Vec<Bytes>,
    },
    /// Unconfirmed pending transaction (Ethereum Mainnet P2P transaction pool / MEV-Share hint).
    PendingMempoolTx {
        /// Network chain.
        chain: Chain,
        /// Transaction hash.
        tx_hash: B256,
        /// Raw EIP-2718 encoded transaction bytes.
        raw_eip2718: Bytes,
        /// Local observation timestamp in Unix milliseconds.
        seen_at_unix_ms: u64,
        /// Recovered transaction sender (`from`).
        from: Address,
        /// Destination contract or `None` for contract deployment.
        to: Option<Address>,
        /// Transaction nonce.
        nonce: u64,
        /// EIP-1559 `maxFeePerGas` (or legacy `gasPrice`) in wei.
        max_fee_per_gas: u128,
        /// EIP-1559 `maxPriorityFeePerGas` in wei.
        max_priority_fee_per_gas: u128,
        /// Transaction gas limit.
        gas_limit: u64,
    },
}

impl ChainFeedEvent {
    /// Returns the [`Chain`] associated with this event.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        match self {
            Self::CanonicalCommitted { chain, .. }
            | Self::CanonicalReorged { chain, .. }
            | Self::CanonicalReverted { chain, .. }
            | Self::PreconfDelta { chain, .. }
            | Self::PendingMempoolTx { chain, .. } => *chain,
        }
    }
}

/// Single canonical block paired with its own exact per-block post-execution [`BundleDiffView`].
///
/// Used by multi-block commit and reorg APIs (`process_committed_transitions` /
/// `process_reorg_transitions`) so every intermediate block in a multi-block batch preserves its
/// exact pre/post state transition and reversible undo record without collapsing state diffs onto
/// the tip block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedBlockTransition {
    /// Canonical block header & transaction frame.
    pub frame: CanonicalBlockFrame,
    /// Exact account, storage, deployed-code, and receipt-log diff for [`Self::frame`] alone.
    pub diff: Arc<BundleDiffView>,
}

/// Canonical block header & transaction frame carried inside
/// [`ChainFeedEvent::CanonicalCommitted`] and [`ChainFeedEvent::CanonicalReorged`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalBlockFrame {
    /// Pinned block reference (`chain`, `number`, `hash`, `parent_hash`, `state_root`, `timestamp`).
    pub header: BlockRef,
    /// Block EIP-1559 base fee per gas in wei.
    pub base_fee_per_gas: u128,
    /// Optional EIP-4844 excess blob gas.
    pub excess_blob_gas: Option<u64>,
    /// Verified EIP-4399 `PREVRANDAO` / `mixHash` (`FC-08`).
    pub prevrandao: B256,
    /// Sub-second Unix timestamp in milliseconds (populated on Base Denim `BaseTime` and OP
    /// Flashblocks).
    pub timestamp_ms: Option<u64>,
    /// Committed transactions in canonical execution order (retained for selective Channel-3
    /// `evm2` replay).
    pub transactions: Vec<RawCommittedTx>,
}

impl CanonicalBlockFrame {
    /// Converts this frame's header metadata into an `hpm-rpc` [`SnapshotHeader`] suitable for
    /// constructing a [`hpm_sim::ChainSimulator`].
    #[must_use]
    pub const fn to_snapshot_header(&self) -> SnapshotHeader {
        SnapshotHeader {
            chain: self.header.chain,
            block_number: self.header.number,
            block_hash: self.header.hash,
            parent_hash: self.header.parent_hash,
            state_root: self.header.state_root,
            timestamp: self.header.timestamp,
            base_fee_per_gas: self.base_fee_per_gas,
            excess_blob_gas: self.excess_blob_gas,
            prevrandao: Some(self.prevrandao),
        }
    }
}

/// Canonical committed transaction metadata retained for selective Channel-3 `evm2` replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawCommittedTx {
    /// Zero-based index of the transaction within the block.
    pub tx_index: u32,
    /// Canonical transaction hash.
    pub tx_hash: B256,
    /// Recovered transaction sender (`from`).
    pub sender: Address,
    /// Destination address or `None` for contract deployment.
    pub to: Option<Address>,
    /// Raw EIP-2718 (or OP `0x7e` deposit) encoded bytes.
    pub raw_eip2718: Bytes,
    /// Post-execution receipt status (`Succeeded` vs `Reverted`).
    pub status_code: TxExecutionStatus,
    /// Final receipt gas consumed by this transaction.
    pub gas_used: u64,
}

/// Binary receipt execution outcome for a committed transaction.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EIP-658 binary receipt status ontology"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxExecutionStatus {
    /// Transaction reverted (`status = 0`).
    Reverted = 0,
    /// Transaction succeeded (`status = 1`).
    Succeeded = 1,
}

impl TxExecutionStatus {
    /// Returns `true` iff the transaction succeeded (`status == 1`).
    #[must_use]
    pub const fn is_succeeded(self) -> bool {
        matches!(self, Self::Succeeded)
    }
}

/// Reth-agnostic view of `ExecutionOutcome` (`BundleState` account/storage/bytecode transitions
/// plus committed receipt event logs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleDiffView {
    /// First block height covered by this consolidated bundle diff.
    pub first_block: u64,
    /// Account balance, nonce, codehash, and lifecycle transitions (`Channel 2`).
    pub account_diffs: Vec<AccountDiff>,
    /// Persistent `SSTORE` slot transitions across all depths (`Channel 2`).
    pub storage_diffs: Vec<StorageSlotDiff>,
    /// Newly deployed runtime bytecodes keyed by `keccak256(bytecode)` (`Channel 2`).
    pub deployed_codes: Vec<DeployedCodeDiff>,
    /// Committed receipt event logs with reverted sub-frames stripped (`Channel 1`).
    pub receipt_logs: Vec<CommittedReceiptLog>,
}

impl BundleDiffView {
    /// Returns `true` when this bundle diff records no account, storage, code, or log changes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.account_diffs.is_empty()
            && self.storage_diffs.is_empty()
            && self.deployed_codes.is_empty()
            && self.receipt_logs.is_empty()
    }

    /// Materializes this [`BundleDiffView`] into an `hpm-sim` [`CoWStateDelta`] obeying
    /// `TMPO19-13`/`19` (destroyed and empty accounts represented as explicit `None` deletion
    /// entries with wiped storage) and `TMPO19-29` (`code` stored solely in `contracts` keyed by
    /// `code_hash`).
    #[must_use]
    pub fn to_cow_state_delta(&self) -> CoWStateDelta {
        let mut delta = CoWStateDelta::new();
        if !self.deployed_codes.is_empty() {
            delta.contracts.reserve(self.deployed_codes.len());
        }
        if !self.account_diffs.is_empty() {
            delta.accounts.reserve(self.account_diffs.len());
        }
        if !self.storage_diffs.is_empty() {
            let est_storage_addrs = if self.account_diffs.is_empty() {
                self.storage_diffs.len()
            } else {
                self.account_diffs.len().min(self.storage_diffs.len())
            };
            delta.storage.reserve(est_storage_addrs);
        }
        for code in &self.deployed_codes {
            let bytecode = SimBytecode::from_stored(Bytes::clone(&code.bytecode));
            delta.insert_contract(code.codehash, bytecode);
        }
        for acct in &self.account_diffs {
            match acct.status {
                AccountTransitionKind::Destroyed | AccountTransitionKind::DestroyedAgain => {
                    delta.delete_account(acct.address);
                }
                AccountTransitionKind::DestroyedChanged => {
                    delta.wipe_storage(acct.address);
                    if is_eip161_empty(acct.next_balance, acct.next_nonce, acct.next_codehash) {
                        delta.delete_account(acct.address);
                    } else {
                        delta.insert_account(
                            acct.address,
                            SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_codehash(acct.next_codehash),
                                None,
                            ),
                        );
                    }
                }
                AccountTransitionKind::Changed | AccountTransitionKind::Created => {
                    if is_eip161_empty(acct.next_balance, acct.next_nonce, acct.next_codehash) {
                        delta.delete_account(acct.address);
                    } else {
                        delta.insert_account(
                            acct.address,
                            SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_codehash(acct.next_codehash),
                                None,
                            ),
                        );
                    }
                }
            }
        }
        for slot in &self.storage_diffs {
            delta.insert_storage(slot.address, slot.slot, slot.next_value);
        }
        delta
    }
}

#[inline]
fn normalize_codehash(hash: B256) -> B256 {
    if hash.is_zero() {
        KECCAK256_EMPTY
    } else {
        hash
    }
}

#[inline]
fn is_eip161_empty(balance: U256, nonce: u64, codehash: B256) -> bool {
    balance.is_zero() && nonce == 0 && (codehash == KECCAK256_EMPTY || codehash.is_zero())
}

/// Account state transition captured from `BundleState` (`Channel 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountDiff {
    /// Touched EVM account address.
    pub address: Address,
    /// Account lifecycle transition kind.
    pub status: AccountTransitionKind,
    /// Pre-block account nonce.
    pub prev_nonce: u64,
    /// Post-block account nonce.
    pub next_nonce: u64,
    /// Pre-block native balance in wei.
    pub prev_balance: U256,
    /// Post-block native balance in wei.
    pub next_balance: U256,
    /// Pre-block runtime bytecode keccak256 hash.
    pub prev_codehash: B256,
    /// Post-block runtime bytecode keccak256 hash.
    pub next_codehash: B256,
}

/// Reth `BundleAccount` status classification mapped into a Reth-free enum.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed five-state EVM bundle account transition ontology"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountTransitionKind {
    /// Existing account whose balance, nonce, code, or storage changed.
    Changed = 0,
    /// Account created in this block (`CREATE`/`CREATE2` or first funding).
    Created = 1,
    /// Account destroyed (`SELFDESTRUCT` / EIP-161 clearing).
    Destroyed = 2,
    /// Account destroyed and subsequently recreated/funded in the same bundle.
    DestroyedChanged = 3,
    /// Previously destroyed account destroyed again in the same bundle.
    DestroyedAgain = 4,
}

/// Persistent storage slot transition captured from `BundleState` (`Channel 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageSlotDiff {
    /// Contract address whose storage trie was mutated.
    pub address: Address,
    /// 256-bit storage slot key.
    pub slot: U256,
    /// Pre-block slot value.
    pub prev_value: U256,
    /// Post-block slot value.
    pub next_value: U256,
}

/// Newly deployed runtime bytecode captured from `BundleState.contracts` (`Channel 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployedCodeDiff {
    /// Keccak256 hash of [`Self::bytecode`].
    pub codehash: B256,
    /// Raw runtime bytecode bytes.
    pub bytecode: Bytes,
}

/// Channel-1 committed receipt event log (reverted sub-frame logs already stripped by EVM).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedReceiptLog {
    /// Block number containing the emitting transaction.
    pub block_number: u64,
    /// Zero-based index of the emitting transaction within the block.
    pub tx_index: u32,
    /// Canonical hash of the emitting transaction.
    pub tx_hash: B256,
    /// Block-wide zero-based log index.
    pub log_index: u32,
    /// Contract address that emitted this log.
    pub address: Address,
    /// Up to four indexed 32-byte topics (`LOG0..LOG4`).
    pub topics: SmallVec<[B256; 4]>,
    /// Unindexed ABI-encoded event payload bytes.
    pub data: Bytes,
}

/// Exact `FC-08` execution pin binding overlay state to canonical header, preconfirmation subblock,
/// and reorg epoch metadata (`SPEC-14 §2.2`, `SPEC-15 §5.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OverlayPin {
    /// Network chain.
    pub chain: Chain,
    /// Canonical Layer-0 block number.
    pub canonical_block_number: u64,
    /// Canonical Layer-0 block hash.
    pub canonical_block_hash: B256,
    /// Parent hash of the canonical Layer-0 block.
    pub canonical_parent_hash: B256,
    /// State root of the canonical Layer-0 block.
    pub canonical_state_root: B256,
    /// `None` for canonical Layer 0; `Some(k)` for OP 200 ms Flashblock or Arbitrum Fast Feed
    /// subblock index `k`.
    pub preconf_index: Option<u32>,
    /// Effective block Unix timestamp in seconds.
    pub effective_timestamp: u64,
    /// Sub-second Unix timestamp in milliseconds (populated on Base Denim `BaseTime` and OP
    /// Flashblocks).
    pub effective_timestamp_ms: Option<u64>,
    /// Effective EIP-1559 base fee per gas in wei.
    pub effective_base_fee_wei: u128,
    /// Verified block `PREVRANDAO` / `mixHash` (`FC-08`).
    pub prevrandao: B256,
    /// Monotonic reorg epoch incremented atomically on every `CanonicalReorged` or
    /// `CanonicalReverted`.
    pub reorg_epoch: u64,
}

impl OverlayPin {
    /// Constructs a canonical Layer-0 [`OverlayPin`] (`preconf_index = None`) from a
    /// [`CanonicalBlockFrame`] and active `reorg_epoch`.
    #[must_use]
    pub const fn from_block_frame(frame: &CanonicalBlockFrame, reorg_epoch: u64) -> Self {
        Self {
            chain: frame.header.chain,
            canonical_block_number: frame.header.number,
            canonical_block_hash: frame.header.hash,
            canonical_parent_hash: frame.header.parent_hash,
            canonical_state_root: frame.header.state_root,
            preconf_index: None,
            effective_timestamp: frame.header.timestamp,
            effective_timestamp_ms: frame.timestamp_ms,
            effective_base_fee_wei: frame.base_fee_per_gas,
            prevrandao: frame.prevrandao,
            reorg_epoch,
        }
    }

    /// Constructs a canonical Layer-0 [`OverlayPin`] directly from a [`BlockRef`] and fee/randao
    /// metadata.
    #[must_use]
    pub const fn from_block_ref(
        block: BlockRef,
        effective_base_fee_wei: u128,
        prevrandao: B256,
        reorg_epoch: u64,
    ) -> Self {
        Self {
            chain: block.chain,
            canonical_block_number: block.number,
            canonical_block_hash: block.hash,
            canonical_parent_hash: block.parent_hash,
            canonical_state_root: block.state_root,
            preconf_index: None,
            effective_timestamp: block.timestamp,
            effective_timestamp_ms: None,
            effective_base_fee_wei,
            prevrandao,
            reorg_epoch,
        }
    }

    /// Converts the canonical Layer-0 header coordinates of this pin into a domain [`BlockRef`].
    #[must_use]
    pub const fn to_block_ref(&self) -> BlockRef {
        BlockRef {
            chain: self.chain,
            number: self.canonical_block_number,
            hash: self.canonical_block_hash,
            parent_hash: self.canonical_parent_hash,
            state_root: self.canonical_state_root,
            timestamp: self.effective_timestamp,
        }
    }

    /// Converts this pin into an `hpm-rpc` [`SnapshotHeader`] for constructing a
    /// [`hpm_sim::ChainSimulator`].
    #[must_use]
    pub const fn to_snapshot_header(&self, excess_blob_gas: Option<u64>) -> SnapshotHeader {
        SnapshotHeader {
            chain: self.chain,
            block_number: self.canonical_block_number,
            block_hash: self.canonical_block_hash,
            parent_hash: self.canonical_parent_hash,
            state_root: self.canonical_state_root,
            timestamp: self.effective_timestamp,
            base_fee_per_gas: self.effective_base_fee_wei,
            excess_blob_gas,
            prevrandao: Some(self.prevrandao),
        }
    }

    /// Returns `true` iff `header` from `hpm-exex-indexer` (`SPEC-15`) matches this pin's exact
    /// `(chain_id, canonical_block_number, canonical_block_hash)` (`SPEC-14 §2.4` reorg sync).
    #[must_use]
    pub fn matches_snapshot_header(&self, header: &PublishedSnapshotHeader) -> bool {
        header.chain_id == self.chain.chain_id().0
            && header.block_number == self.canonical_block_number
            && header.block_hash.to_b256() == self.canonical_block_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_pool_state::B256Bytes;
    use hpm_sim::SimStateRead;
    use hpm_sim::{LayeredOverlayDb, OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};

    #[test]
    fn bundle_diff_to_cow_delta_enforces_tmpo19_13_and_29() {
        let addr_deleted = Address::repeat_byte(0x11);
        let addr_created = Address::repeat_byte(0x22);
        let addr_empty = Address::repeat_byte(0x33);
        let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let codehash = alloy_primitives::keccak256(&code);

        let mut base_snap = OfflineWitnessSnapshot::new();
        base_snap.insert_eoa(addr_deleted, U256::from(100u64), 3);
        base_snap.insert_storage(addr_deleted, U256::from(1u64), U256::from(999u64));
        let base_db = OfflineWitnessDb::new(base_snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let diff = BundleDiffView {
            first_block: 50,
            account_diffs: vec![
                AccountDiff {
                    address: addr_deleted,
                    status: AccountTransitionKind::Destroyed,
                    prev_nonce: 3,
                    next_nonce: 0,
                    prev_balance: U256::from(100u64),
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: KECCAK256_EMPTY,
                },
                AccountDiff {
                    address: addr_created,
                    status: AccountTransitionKind::Created,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_balance: U256::ZERO,
                    next_balance: U256::from(5u64),
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: codehash,
                },
                AccountDiff {
                    address: addr_empty,
                    status: AccountTransitionKind::Changed,
                    prev_nonce: 0,
                    next_nonce: 0,
                    prev_balance: U256::from(1u64),
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: B256::ZERO,
                },
            ],
            storage_diffs: vec![StorageSlotDiff {
                address: addr_created,
                slot: U256::from(7u64),
                prev_value: U256::ZERO,
                next_value: U256::from(42u64),
            }],
            deployed_codes: vec![DeployedCodeDiff {
                codehash,
                bytecode: Bytes::clone(&code),
            }],
            receipt_logs: Vec::new(),
        };

        let delta = diff.to_cow_state_delta();
        let layered = LayeredOverlayDb::with_active(&base_db, &delta);

        // TMPO19-13/19: destroyed & empty accounts shadow base to None and wipe storage.
        assert_eq!(layered.basic_account(addr_deleted).unwrap(), None);
        assert_eq!(
            layered.storage_at(addr_deleted, U256::from(1u64)).unwrap(),
            U256::ZERO
        );
        assert_eq!(layered.basic_account(addr_empty).unwrap(), None);

        // TMPO19-29: created account has code == None, resolved via code_by_hash.
        let created = layered
            .basic_account(addr_created)
            .unwrap()
            .expect("created account present");
        assert!(created.code.is_none());
        assert_eq!(created.code_hash, codehash);
        assert_eq!(
            layered
                .code_by_hash(codehash)
                .unwrap()
                .original_byte_slice(),
            code.as_ref()
        );
        assert_eq!(
            layered.storage_at(addr_created, U256::from(7u64)).unwrap(),
            U256::from(42u64)
        );
    }

    #[test]
    fn overlay_pin_matches_published_snapshot_header() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 1_000,
            hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_793_901_700,
        };
        let pin = OverlayPin::from_block_ref(block, 1_000_000, B256::repeat_byte(0xCC), 2);
        let header = PublishedSnapshotHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number: 1_000,
            block_hash: B256Bytes::from(block.hash),
            parent_hash: B256Bytes::from(block.parent_hash),
            state_root: B256Bytes::from(block.state_root),
            timestamp: block.timestamp,
            generation: 5,
            format_version: hpm_pool_state::PoolSnapshot::FORMAT_VERSION,
            pool_snapshot_blake3: B256Bytes::default(),
            rkyv_snapshot_path: "/run/hpm/snapshots/base-5.rkyv".to_owned(),
            bridge_snapshot_path: None,
            protocol_snapshot_path: None,
        };
        assert!(pin.matches_snapshot_header(&header));

        let mut mismatched = header;
        mismatched.block_hash = B256Bytes::from(B256::repeat_byte(0xDD));
        assert!(!pin.matches_snapshot_header(&mismatched));
    }
}
