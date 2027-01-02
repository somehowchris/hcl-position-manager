//! Reth [`RethChain<BasePrimitives>`] / [`ExecutionOutcome<BaseReceipt>`] to HPM Reth-free
//! [`CanonicalBlockFrame`], [`BundleDiffView`], [`CommittedBlockTransition`], and
//! [`ChainFeedEvent`] translation (`SPEC-14`, `SPEC-15`, `ADR-030`, `W2-05a`).

use std::sync::Arc;

use alloy_consensus::transaction::TxHashRef;
use alloy_consensus::{BlockHeader, Header, Transaction, TxReceipt};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::bytes::BytesMut;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use base_common_consensus::{
    BaseBlock, BasePrimitives, BaseReceipt, BaseTimeUpdateTx, BaseTxEnvelope,
};
use hpm_domain::BlockRef;
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedBlockTransition, CommittedReceiptLog, DeployedCodeDiff, RawCommittedTx,
    StorageSlotDiff, TxExecutionStatus,
};
use hpm_exex_indexer::{
    Ch3TxMeta, ExtractionWatchSets, channel3_replay_prefix_end, diff_may_expand_watch_sets,
};
use hpm_exex_sentinel::{
    CandidateTxSummary, PrefilterDecision, WRAPPER_PROMOTION_MIN_GAS_LIMIT, WatchlistRegistry,
};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::ExExNotification;
use reth_primitives_traits::RecoveredBlock;
use reth_storage_api::HeaderProvider;
use revm::database::BundleState;
use revm::database::states::reverts::AccountInfoRevert;
use revm::database::states::{AccountRevert, AccountStatus, RevertToSlot};
use revm::state::AccountInfo;
use smallvec::SmallVec;

use crate::exex::{BASE_CHAIN, BASE_DENIM_TIMESTAMP, BaseExExError};

/// Contiguous zero-copy slab encoder for EIP-2718 / OP-deposit transactions.
///
/// Allocates exact length on the first encoded tx (zero waste for single-hit sentinel blocks) and
/// grows slab chunks geometrically up to 64 KiB for full-block batches, avoiding per-tx heap
/// allocations and `Bytes::copy_from_slice` copies.
struct TxEncodeSlab {
    buf: BytesMut,
    next_chunk: usize,
}

impl TxEncodeSlab {
    fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            next_chunk: 0,
        }
    }

    #[inline]
    fn encode<T: Encodable2718>(&mut self, tx: &T) -> Bytes {
        if self.buf.capacity() < 256 {
            let needed = tx.encode_2718_len();
            if self.buf.capacity() < needed {
                let reserve_len = if self.next_chunk == 0 {
                    self.next_chunk = 8_192;
                    needed
                } else {
                    let chunk = self.next_chunk;
                    self.next_chunk = chunk.saturating_mul(2).min(65_536);
                    needed.max(chunk)
                };
                self.buf = BytesMut::with_capacity(reserve_len);
            }
        }
        tx.encode_2718(&mut self.buf);
        Bytes::from(self.buf.split().freeze())
    }
}

#[inline]
fn finalize_deployed_codes(deployed_codes: &mut Vec<DeployedCodeDiff>) {
    if deployed_codes.len() > 1 {
        // Stable sort + dedup preserves first-inserted bytecode per codehash, matching
        // `BTreeMap::entry(ch).or_insert(raw)`.
        deployed_codes.sort_by_key(|d| d.codehash);
        deployed_codes.dedup_by_key(|d| d.codehash);
    }
}

/// Extracts Base Denim's millisecond block timestamp from `block`.
///
/// Resolution order:
/// 1. Strict deposit validation via [`BaseTimeUpdateTx::extract_timestamp_ms`] on `tx[1]` targeting
///    `BaseTime` (`0x4200000000000000000000000000000000000030`).
/// 2. Consensus-validated calldata decode via [`BaseTimeUpdateTx::decode_timestamp_ms`] on `tx[1]`.
/// 3. Post-Denim fallback (`header.timestamp >= BASE_DENIM_TIMESTAMP`) returning exact second
///    boundary `header.timestamp * 1_000`. Pre-Denim blocks without a `BaseTime` update return
///    `None`.
pub fn extract_base_timestamp_ms(block: &RecoveredBlock<BaseBlock>) -> Option<u64> {
    let header = block.header();
    let txs = &block.body().transactions;
    if let Ok(ts_ms) =
        BaseTimeUpdateTx::extract_timestamp_ms(txs, header.number(), header.timestamp())
    {
        return Some(ts_ms);
    }
    if let Some(ts_ms) = BaseTimeUpdateTx::decode_timestamp_ms(txs, header.timestamp()) {
        return Some(ts_ms);
    }
    if header.timestamp() >= BASE_DENIM_TIMESTAMP {
        return Some(header.timestamp().saturating_mul(1_000));
    }
    None
}

/// Converts a Reth [`Header`] and canonical block hash into an HPM domain [`BlockRef`] on
/// [`Chain::Base`](hpm_domain::Chain::Base).
pub fn header_to_block_ref(header: &Header, hash: B256) -> BlockRef {
    BlockRef {
        chain: BASE_CHAIN,
        number: header.number(),
        hash,
        parent_hash: header.parent_hash(),
        state_root: header.state_root(),
        timestamp: header.timestamp(),
    }
}

/// Converts a Reth [`RecoveredBlock<BaseBlock>`] header into an HPM [`BlockRef`].
pub fn recovered_block_to_ref(block: &RecoveredBlock<BaseBlock>) -> BlockRef {
    header_to_block_ref(block.header(), block.hash())
}

/// Converts Reth's [`ExecutionOutcome<BaseReceipt>`] (`BundleState` + committed receipts) paired
/// with its ascending block list into HPM's Reth-free [`BundleDiffView`] (`Channel 1` +
/// `Channel 2`).
///
/// Output vectors are deterministically ordered (`account_diffs` by `Address`, `storage_diffs` by
/// `(Address, U256)`, `deployed_codes` by `B256` codehash, `receipt_logs` in canonical execution
/// order).
pub fn execution_outcome_to_bundle_diff(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> BundleDiffView {
    let bundle = outcome.state();

    // Deterministically sort accounts by Address while pre-summing storage slot capacity.
    let mut sorted_accounts: Vec<(Address, &revm::database::BundleAccount)> =
        Vec::with_capacity(bundle.state.len());
    let mut storage_cap: usize = 0;
    for (&addr, acct) in &bundle.state {
        storage_cap = storage_cap.saturating_add(acct.storage.len());
        sorted_accounts.push((addr, acct));
    }
    sorted_accounts.sort_unstable_by_key(|(addr, _)| *addr);

    let mut account_diffs = Vec::with_capacity(sorted_accounts.len());
    let mut storage_diffs = Vec::with_capacity(storage_cap);
    let mut deployed_codes = Vec::with_capacity(bundle.contracts.len());
    let mut slot_scratch: Vec<(U256, &revm::database::states::StorageSlot)> = Vec::new();

    for (&codehash, bytecode) in &bundle.contracts {
        if codehash != KECCAK256_EMPTY && !codehash.is_zero() {
            let raw = bytecode.original_bytes();
            if !raw.is_empty() {
                deployed_codes.push(DeployedCodeDiff {
                    codehash,
                    bytecode: raw,
                });
            }
        }
    }

    for (address, acct) in sorted_accounts {
        let not_modified = acct.status.is_not_modified();
        if not_modified && acct.storage.is_empty() {
            continue;
        }
        let slot_start = storage_diffs.len();
        append_sorted_storage_diffs(address, acct, &mut slot_scratch, &mut storage_diffs);
        if not_modified && storage_diffs.len() == slot_start {
            continue;
        }

        let status = map_account_status(acct);
        let (prev_nonce, prev_balance, prev_codehash) = acct
            .original_info
            .as_ref()
            .map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
                (info.nonce, info.balance, normalize_codehash(info.code_hash))
            });
        let (next_nonce, next_balance, next_codehash) =
            acct.info
                .as_ref()
                .map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
                    let ch = normalize_codehash(info.code_hash);
                    // TMPO19-29 safety net: capture inline bytecode if absent from `bundle.contracts`.
                    if ch != KECCAK256_EMPTY
                        && bundle
                            .contracts
                            .get(&ch)
                            .is_none_or(revm::bytecode::Bytecode::is_empty)
                        && let Some(inline_code) = info.code.as_ref()
                    {
                        let raw = inline_code.original_bytes();
                        if !raw.is_empty() {
                            deployed_codes.push(DeployedCodeDiff {
                                codehash: ch,
                                bytecode: raw,
                            });
                        }
                    }
                    (info.nonce, info.balance, ch)
                });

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
    }

    finalize_deployed_codes(&mut deployed_codes);
    let receipt_logs = collect_receipt_logs(outcome, blocks);

    BundleDiffView {
        first_block: outcome.first_block,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs,
    }
}

fn append_sorted_storage_diffs<'a>(
    address: Address,
    acct: &'a revm::database::BundleAccount,
    slot_scratch: &mut Vec<(U256, &'a revm::database::states::StorageSlot)>,
    storage_diffs: &mut Vec<StorageSlotDiff>,
) {
    if acct.storage.is_empty() {
        return;
    }
    slot_scratch.clear();
    let was_destroyed = acct.status.was_destroyed();
    for (&slot, slot_val) in &acct.storage {
        if was_destroyed || slot_val.is_changed() {
            slot_scratch.push((slot, slot_val));
        }
    }
    if slot_scratch.len() > 1 {
        slot_scratch.sort_unstable_by_key(|(slot, _)| *slot);
    }
    for &(slot, slot_val) in slot_scratch.iter() {
        storage_diffs.push(StorageSlotDiff {
            address,
            slot,
            prev_value: slot_val.previous_or_original_value,
            next_value: slot_val.present_value,
        });
    }
}

#[inline]
fn count_block_receipt_logs(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
) -> usize {
    let n = block.body().transactions.len().min(block_receipts.len());
    block_receipts
        .get(..n)
        .unwrap_or(&[])
        .iter()
        .map(|receipt| receipt.logs().len())
        .sum()
}

fn append_receipt_logs_for_block(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
    out: &mut Vec<CommittedReceiptLog>,
) {
    let block_number = block.number();
    let mut log_index: u32 = 0;
    for (tx_idx, (tx, receipt)) in block
        .body()
        .transactions
        .iter()
        .zip(block_receipts.iter())
        .enumerate()
    {
        let logs = receipt.logs();
        if logs.is_empty() {
            continue;
        }
        let tx_index = u32::try_from(tx_idx).unwrap_or(u32::MAX);
        let tx_hash = B256::from(*tx.tx_hash());
        for log in logs {
            out.push(CommittedReceiptLog {
                block_number,
                tx_index,
                tx_hash,
                log_index,
                address: log.address,
                topics: SmallVec::from_slice(log.topics()),
                data: Bytes::clone(&log.data.data),
            });
            log_index = log_index.saturating_add(1);
        }
    }
}

fn collect_receipt_logs_for_block(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
) -> Vec<CommittedReceiptLog> {
    let total = count_block_receipt_logs(block, block_receipts);
    if total == 0 {
        return Vec::new();
    }
    let mut receipt_logs = Vec::with_capacity(total);
    append_receipt_logs_for_block(block, block_receipts, &mut receipt_logs);
    receipt_logs
}

fn collect_receipt_logs(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> Vec<CommittedReceiptLog> {
    let total: usize = blocks
        .iter()
        .zip(outcome.receipts().iter())
        .map(|(&block, block_receipts)| count_block_receipt_logs(block, block_receipts))
        .sum();
    if total == 0 {
        return Vec::new();
    }
    let mut receipt_logs = Vec::with_capacity(total);
    for (&block, block_receipts) in blocks.iter().zip(outcome.receipts().iter()) {
        append_receipt_logs_for_block(block, block_receipts, &mut receipt_logs);
    }
    receipt_logs
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into its consolidated [`BundleDiffView`].
pub fn chain_to_bundle_diff(chain: &RethChain<BasePrimitives>) -> BundleDiffView {
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    execution_outcome_to_bundle_diff(chain.execution_outcome(), &blocks)
}

/// Converts every block in a Reth [`RethChain<BasePrimitives>`] into ascending
/// [`CanonicalBlockFrame`]s, lazily EIP-2718-encoding ONLY transactions for which `should_encode`
/// returns `true` using a single reusable scratch `Vec<u8>`.
pub fn chain_to_block_frames_filtered<F>(
    chain: &RethChain<BasePrimitives>,
    mut should_encode: F,
) -> Vec<CanonicalBlockFrame>
where
    F: FnMut(usize, usize, Address, Option<Address>, &BaseTxEnvelope, Option<&BaseReceipt>) -> bool,
{
    let receipts_by_block = chain.execution_outcome().receipts();
    let mut frames = Vec::with_capacity(chain.blocks().len());
    let mut slab = TxEncodeSlab::new();

    for (block_idx, block) in chain.blocks_iter().enumerate() {
        let header = block.header();
        let block_receipts = receipts_by_block
            .get(block_idx)
            .map_or(&[][..], Vec::as_slice);
        let mut prev_cumulative_gas: u64 = 0;
        let mut transactions = Vec::with_capacity(block.body().transactions.len());

        for (tx_idx, tx_recovered) in block.transactions_recovered().enumerate() {
            let receipt_opt = block_receipts.get(tx_idx);
            let (status_code, gas_used) = if let Some(receipt) = receipt_opt {
                let cum = receipt.cumulative_gas_used();
                let used = cum.saturating_sub(prev_cumulative_gas);
                prev_cumulative_gas = cum;
                let status = if receipt.status() {
                    TxExecutionStatus::Succeeded
                } else {
                    TxExecutionStatus::Reverted
                };
                (status, used)
            } else {
                (TxExecutionStatus::Succeeded, 0)
            };

            let sender = tx_recovered.signer();
            let to = tx_recovered.to();
            let raw_eip2718 = if should_encode(
                block_idx,
                tx_idx,
                sender,
                to,
                tx_recovered.inner(),
                receipt_opt,
            ) {
                slab.encode(tx_recovered.inner())
            } else {
                Bytes::new()
            };

            transactions.push(RawCommittedTx {
                tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                tx_hash: *tx_recovered.tx_hash(),
                sender,
                to,
                raw_eip2718,
                status_code,
                gas_used,
            });
        }

        frames.push(CanonicalBlockFrame {
            header: recovered_block_to_ref(block),
            base_fee_per_gas: u128::from(header.base_fee_per_gas().unwrap_or(0)),
            excess_blob_gas: header.excess_blob_gas(),
            prevrandao: header.mix_hash().unwrap_or(B256::ZERO),
            timestamp_ms: extract_base_timestamp_ms(block),
            transactions,
        });
    }

    frames
}

/// Converts every block in a Reth [`RethChain<BasePrimitives>`] into ascending
/// [`CanonicalBlockFrame`]s preserving Base Denim `BaseTime` millisecond timestamps and raw
/// EIP-2718 / OP-deposit (`0x7e`) transaction encodings.
pub fn chain_to_block_frames(chain: &RethChain<BasePrimitives>) -> Vec<CanonicalBlockFrame> {
    chain_to_block_frames_filtered(chain, |_, _, _, _, _, _| true)
}

/// Borrowed sparse overlay walking `&bundle.reverts` in reverse without cloning `BundleState`,
/// `BundleAccount`, `AccountRevert`, `AccountInfo`, or `bundle.contracts`.
struct SparseAccountOverlay<'a> {
    info: Option<&'a AccountInfo>,
    status: AccountStatus,
    storage_wiped: bool,
    storage_overrides: revm::primitives::HashMap<U256, Option<U256>>,
}

enum AccountOverlayState<'b, 'a> {
    Unmodified,
    Deleted,
    Overridden(&'b SparseAccountOverlay<'a>),
}

struct SparseAccountView<'b, 'a> {
    base_acct: Option<&'a revm::database::BundleAccount>,
    overlay: AccountOverlayState<'b, 'a>,
}

impl<'a> SparseAccountView<'_, 'a> {
    #[inline]
    fn info(&self) -> Option<&'a AccountInfo> {
        match self.overlay {
            AccountOverlayState::Overridden(ov) => ov.info,
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Unmodified => self.base_acct.and_then(|a| a.info.as_ref()),
        }
    }

    #[inline]
    fn status(&self) -> Option<AccountStatus> {
        match self.overlay {
            AccountOverlayState::Overridden(ov) => Some(ov.status),
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Unmodified => self.base_acct.map(|a| a.status),
        }
    }

    #[inline]
    fn slot_value(&self, slot: U256) -> U256 {
        match self.overlay {
            AccountOverlayState::Deleted => U256::ZERO,
            AccountOverlayState::Overridden(ov) => {
                if let Some(overridden) = ov.storage_overrides.get(&slot) {
                    return overridden.unwrap_or(U256::ZERO);
                }
                if ov.storage_wiped {
                    return U256::ZERO;
                }
                self.base_acct
                    .and_then(|a| a.storage.get(&slot))
                    .map_or(U256::ZERO, |s| s.present_value)
            }
            AccountOverlayState::Unmodified => self
                .base_acct
                .and_then(|a| a.storage.get(&slot))
                .map_or(U256::ZERO, |s| s.present_value),
        }
    }

    fn for_each_nonzero_slot(&self, mut f: impl FnMut(U256, U256)) {
        match self.overlay {
            AccountOverlayState::Deleted => {}
            AccountOverlayState::Overridden(ov) => {
                for (&slot, &val_opt) in &ov.storage_overrides {
                    if let Some(v) = val_opt
                        && !v.is_zero()
                    {
                        f(slot, v);
                    }
                }
                if !ov.storage_wiped
                    && let Some(base_acct) = self.base_acct
                {
                    for (&slot, s_val) in &base_acct.storage {
                        if !ov.storage_overrides.contains_key(&slot)
                            && !s_val.present_value.is_zero()
                        {
                            f(slot, s_val.present_value);
                        }
                    }
                }
            }
            AccountOverlayState::Unmodified => {
                if let Some(base_acct) = self.base_acct {
                    for (&slot, s_val) in &base_acct.storage {
                        if !s_val.present_value.is_zero() {
                            f(slot, s_val.present_value);
                        }
                    }
                }
            }
        }
    }
}

struct SparseRevertOverlay<'a> {
    base: &'a BundleState,
    overlays: revm::primitives::HashMap<Address, Option<SparseAccountOverlay<'a>>>,
}

impl<'a> SparseRevertOverlay<'a> {
    fn with_capacity(base: &'a BundleState, capacity: usize) -> Self {
        let mut overlays = revm::primitives::HashMap::default();
        overlays.reserve(capacity);
        Self { base, overlays }
    }

    #[inline]
    fn account_view<'b>(&'b self, address: &Address) -> SparseAccountView<'b, 'a> {
        let overlay = if self.overlays.is_empty() {
            AccountOverlayState::Unmodified
        } else {
            match self.overlays.get(address) {
                Some(Some(ov)) => AccountOverlayState::Overridden(ov),
                Some(None) => AccountOverlayState::Deleted,
                None => AccountOverlayState::Unmodified,
            }
        };
        let base_acct = match overlay {
            AccountOverlayState::Deleted => None,
            AccountOverlayState::Overridden(ov) if ov.storage_wiped => None,
            AccountOverlayState::Overridden(_) | AccountOverlayState::Unmodified => {
                self.base.state.get(address)
            }
        };
        SparseAccountView { base_acct, overlay }
    }

    fn apply_revert(&mut self, address: Address, revert: &'a AccountRevert) {
        let base_acct = self.base.state.get(&address);
        let original_info_is_none = base_acct.is_none_or(|a| a.original_info.is_none());

        let slot = self.overlays.entry(address).or_insert_with(|| {
            base_acct.map(|acct| SparseAccountOverlay {
                info: acct.info.as_ref(),
                status: acct.status,
                storage_wiped: false,
                storage_overrides: revm::primitives::HashMap::default(),
            })
        });

        let ov = slot.get_or_insert_with(|| SparseAccountOverlay {
            info: None,
            status: AccountStatus::LoadedNotExisting,
            storage_wiped: true,
            storage_overrides: revm::primitives::HashMap::default(),
        });

        ov.status = revert.previous_status;
        match &revert.account {
            AccountInfoRevert::DoNothing => {}
            AccountInfoRevert::DeleteIt => {
                ov.info = None;
                ov.storage_wiped = true;
                ov.storage_overrides.clear();
                if original_info_is_none {
                    *slot = None;
                }
                return;
            }
            AccountInfoRevert::RevertTo(info) => {
                ov.info = Some(info);
            }
        }

        if !revert.storage.is_empty() {
            if ov.storage_overrides.is_empty() {
                ov.storage_overrides.reserve(revert.storage.len());
            }
            for (&key, &rev_slot) in &revert.storage {
                match rev_slot {
                    RevertToSlot::Some(value) => {
                        ov.storage_overrides.insert(key, Some(value));
                    }
                    RevertToSlot::Destroyed => {
                        ov.storage_overrides.insert(key, None);
                    }
                }
            }
        }
    }
}

fn decompose_per_block_diffs(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> Result<Vec<BundleDiffView>, BaseExExError> {
    if blocks.is_empty() {
        return Err(BaseExExError::EmptyChainNotification);
    }
    if blocks.len() == 1 {
        return Ok(vec![execution_outcome_to_bundle_diff(outcome, blocks)]);
    }

    let bundle = outcome.state();
    let receipts_by_block = outcome.receipts();

    // Multi-block batch with no account/storage/contract diffs: emit per-block receipt logs only.
    if bundle.state.is_empty() && bundle.contracts.is_empty() && bundle.reverts.is_empty() {
        let mut diffs = Vec::with_capacity(blocks.len());
        for (idx, &block) in blocks.iter().enumerate() {
            let block_receipts = receipts_by_block.get(idx).map_or(&[][..], Vec::as_slice);
            diffs.push(BundleDiffView {
                first_block: block.number(),
                account_diffs: Vec::new(),
                storage_diffs: Vec::new(),
                deployed_codes: Vec::new(),
                receipt_logs: collect_receipt_logs_for_block(block, block_receipts),
            });
        }
        return Ok(diffs);
    }

    if bundle.reverts.len() != blocks.len() {
        return Err(BaseExExError::MissingPerBlockReverts {
            block_count: blocks.len(),
            revert_count: bundle.reverts.len(),
        });
    }

    // Track the earliest block index `< last_idx` where each address appears in `bundle.reverts`
    // so accounts never touched again in earlier blocks skip overlay materialization completely.
    let prefix_len = bundle.reverts.len().saturating_sub(1);
    let mut earliest_revert_block: revm::primitives::HashMap<Address, usize> =
        revm::primitives::HashMap::default();
    let mut shared_cap: usize = 0;
    for (idx, block_reverts) in bundle.reverts.iter().take(prefix_len).enumerate() {
        for (addr, _) in block_reverts {
            match earliest_revert_block.entry(*addr) {
                revm::primitives::map::Entry::Vacant(slot) => {
                    slot.insert(idx);
                }
                revm::primitives::map::Entry::Occupied(_) => {
                    shared_cap = shared_cap.saturating_add(1);
                }
            }
        }
    }

    let mut overlay = SparseRevertOverlay::with_capacity(bundle, shared_cap.min(256));
    let contracts_catalog = &bundle.contracts;
    let mut diffs_rev = Vec::with_capacity(blocks.len());
    let mut ordered_scratch: Vec<(Address, usize)> = Vec::new();

    for (idx, block_reverts) in bundle.reverts.iter().enumerate().rev() {
        let Some(&block) = blocks.get(idx) else {
            return Err(BaseExExError::EmptyChainNotification);
        };
        let block_receipts = receipts_by_block.get(idx).map_or(&[][..], Vec::as_slice);
        let diff = extract_block_diff_from_sparse_overlay(
            &overlay,
            contracts_catalog,
            block_reverts,
            &mut ordered_scratch,
            block,
            block_receipts,
        );
        if idx > 0 {
            for (address, revert) in block_reverts {
                if earliest_revert_block
                    .get(address)
                    .is_some_and(|&first_idx| first_idx < idx)
                {
                    overlay.apply_revert(*address, revert);
                }
            }
        }
        diffs_rev.push(diff);
    }

    diffs_rev.reverse();
    Ok(diffs_rev)
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending per-block
/// [`CommittedBlockTransition`]s (`W2-05a`, `D1-03`).
///
/// - For single-block notifications, delegates directly to [`execution_outcome_to_bundle_diff`].
/// - For multi-block notifications with per-block `revm` `BundleState::reverts`, walks backward
///   through `&bundle.reverts` with a zero-clone `SparseRevertOverlay` to reconstruct every
///   block's exact pre/post account, storage, deployed-code, and receipt-log diff without cloning
///   `BundleState` or `bundle.contracts`.
/// - For multi-block notifications with zero state/contract changes, splits per-block receipt logs.
/// - **Fail-closed:** Returns [`BaseExExError::MissingPerBlockReverts`] if a multi-block
///   notification carries non-empty state/contract diffs without matching per-block reverts.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks, or
/// [`BaseExExError::MissingPerBlockReverts`] if multi-block state diffs cannot be decomposed per
/// block.
pub fn chain_to_committed_transitions(
    chain: &RethChain<BasePrimitives>,
) -> Result<Vec<CommittedBlockTransition>, BaseExExError> {
    chain_to_committed_transitions_filtered(chain, |_, _, _, _, _, _| true)
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending per-block
/// [`CommittedBlockTransition`]s without cloning `BundleState`, lazily EIP-2718-encoding ONLY
/// transactions accepted by `should_encode` using a single reusable scratch `Vec<u8>`.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks, or
/// [`BaseExExError::MissingPerBlockReverts`] if multi-block state diffs lack matching per-block
/// reverts.
pub fn chain_to_committed_transitions_filtered<F>(
    chain: &RethChain<BasePrimitives>,
    should_encode: F,
) -> Result<Vec<CommittedBlockTransition>, BaseExExError>
where
    F: FnMut(usize, usize, Address, Option<Address>, &BaseTxEnvelope, Option<&BaseReceipt>) -> bool,
{
    if chain.is_empty() {
        return Err(BaseExExError::EmptyChainNotification);
    }
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    let diffs = decompose_per_block_diffs(chain.execution_outcome(), &blocks)?;
    let frames = chain_to_block_frames_filtered(chain, should_encode);
    Ok(frames
        .into_iter()
        .zip(diffs)
        .map(|(frame, diff)| CommittedBlockTransition {
            frame,
            diff: Arc::new(diff),
        })
        .collect())
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending per-block
/// [`CommittedBlockTransition`]s for `"hpm-indexer"`, lazily EIP-2718-encoding ONLY the exact
/// replay prefix `0..=max_admitted_tx_index` required by `ThreeChannelExtractor` when `watch` is
/// `Some` (zero encoded bytes when `watch` is `None` or zero Channel-3 candidates are admitted).
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks, or
/// [`BaseExExError::MissingPerBlockReverts`] if multi-block state diffs lack matching per-block
/// reverts.
pub fn chain_to_committed_transitions_for_watch(
    chain: &RethChain<BasePrimitives>,
    watch: Option<&ExtractionWatchSets>,
) -> Result<Vec<CommittedBlockTransition>, BaseExExError> {
    if chain.is_empty() {
        return Err(BaseExExError::EmptyChainNotification);
    }
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    let diffs = decompose_per_block_diffs(chain.execution_outcome(), &blocks)?;
    let receipts_by_block = chain.execution_outcome().receipts();

    let per_block_prefix_ends: Vec<Option<usize>> = if let Some(watch_sets) = watch {
        let fast_probe = FastCh3WatchProbe::new(watch_sets);
        let mut tx_metas: Vec<Ch3TxMeta> = Vec::new();
        let last_block_idx = blocks.len().saturating_sub(1);
        let mut prior_block_may_discover = false;
        let mut ends = Vec::with_capacity(blocks.len());
        for (idx, &block) in blocks.iter().enumerate() {
            let prefix_end = if prior_block_may_discover {
                block.body().transactions.len().checked_sub(1)
            } else {
                let block_receipts = receipts_by_block.get(idx).map_or(&[][..], Vec::as_slice);
                diffs.get(idx).and_then(|diff| {
                    compute_block_ch3_prefix_end(
                        block,
                        block_receipts,
                        diff,
                        watch_sets,
                        &fast_probe,
                        &mut tx_metas,
                    )
                })
            };
            ends.push(prefix_end);
            if idx < last_block_idx
                && !prior_block_may_discover
                && diffs.get(idx).is_some_and(diff_may_expand_watch_sets)
            {
                prior_block_may_discover = true;
            }
        }
        ends
    } else {
        vec![None; blocks.len()]
    };

    let any_encoded = per_block_prefix_ends.iter().any(Option::is_some);
    let frames = if any_encoded {
        chain_to_block_frames_filtered(chain, |block_idx, tx_idx, _, _, _, _| {
            per_block_prefix_ends
                .get(block_idx)
                .and_then(|opt| *opt)
                .is_some_and(|max_inclusive| tx_idx <= max_inclusive)
        })
    } else {
        chain_to_block_frames_filtered(chain, |_, _, _, _, _, _| false)
    };

    Ok(frames
        .into_iter()
        .zip(diffs)
        .map(|(frame, diff)| CommittedBlockTransition {
            frame,
            diff: Arc::new(diff),
        })
        .collect())
}

/// Policy controlling whether transactions classified as [`PrefilterDecision::ProbeOnnxTierA`]
/// need EIP-2718 encoding when building [`CommittedBlockTransition`]s for `"hpm-sentinel"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TierAProbePolicy {
    /// Encode both direct watchlist hits and Tier-A probe candidates (ONNX enabled or reorg resync).
    Include,
    /// Skip encoding Tier-A probe candidates (ONNX disabled and not suspended for reorg resync).
    Skip,
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending per-block
/// [`CommittedBlockTransition`]s for `"hpm-sentinel"`, lazily EIP-2718-encoding ONLY transactions
/// that pass `watchlist.filter_tx` (zero encoded bytes when the watchlist is empty or no tx
/// matches).
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks, or
/// [`BaseExExError::MissingPerBlockReverts`] if multi-block state diffs lack matching per-block
/// reverts.
pub fn chain_to_committed_transitions_for_sentinel(
    chain: &RethChain<BasePrimitives>,
    watchlist: &WatchlistRegistry,
) -> Result<Vec<CommittedBlockTransition>, BaseExExError> {
    chain_to_committed_transitions_for_sentinel_with_policy(
        chain,
        watchlist,
        TierAProbePolicy::Include,
    )
}

fn sentinel_should_encode_tx(
    sender: Address,
    to: Option<Address>,
    envelope: &BaseTxEnvelope,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
    access_slots: &mut Vec<(Address, B256)>,
) -> bool {
    if to.is_some_and(|target| watchlist.is_watched_address(target))
        || watchlist.is_watched_address(sender)
    {
        return true;
    }
    if let Some(al) = envelope.access_list() {
        let mut any_slots = false;
        for item in &al.0 {
            if watchlist.is_watched_address(item.address) {
                return true;
            }
            if !item.storage_keys.is_empty() {
                any_slots = true;
            }
        }
        if any_slots {
            access_slots.clear();
            for item in &al.0 {
                for &key in &item.storage_keys {
                    access_slots.push((item.address, key));
                }
            }
            let is_eip7702_delegated = envelope
                .authorization_list()
                .is_some_and(|auths| !auths.is_empty());
            let summary = CandidateTxSummary {
                tx_hash: B256::ZERO,
                from: sender,
                to,
                input: envelope.input(),
                gas_limit: envelope.gas_limit(),
                access_list_addresses: &[],
                access_list_slots: access_slots,
                target_code_len: 0,
                target_age_blocks: u64::MAX,
                is_eip7702_delegated,
            };
            return match watchlist.filter_tx(&summary) {
                PrefilterDecision::AdmitDirect { .. } => true,
                PrefilterDecision::ProbeOnnxTierA { .. } => {
                    matches!(probe_policy, TierAProbePolicy::Include)
                }
                PrefilterDecision::Skip => false,
            };
        }
    }
    matches!(probe_policy, TierAProbePolicy::Include)
        && envelope.gas_limit() >= WRAPPER_PROMOTION_MIN_GAS_LIMIT
        && (to.is_none()
            || envelope
                .authorization_list()
                .is_some_and(|auths| !auths.is_empty()))
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending [`CanonicalBlockFrame`]s
/// for `"hpm-sentinel"` without materializing per-block [`BundleDiffView`]s (which
/// `SentinelEngine::on_chain_event` never reads), lazily EIP-2718-encoding ONLY candidate
/// transactions accepted by `watchlist` under `probe_policy`.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks.
pub fn chain_to_block_frames_for_sentinel_with_policy(
    chain: &RethChain<BasePrimitives>,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
) -> Result<Vec<CanonicalBlockFrame>, BaseExExError> {
    if chain.is_empty() {
        return Err(BaseExExError::EmptyChainNotification);
    }
    if watchlist.all_watched_addresses().is_empty() {
        return Ok(chain_to_block_frames_filtered(chain, |_, _, _, _, _, _| {
            false
        }));
    }
    let mut access_slots: Vec<(Address, B256)> = Vec::new();
    Ok(chain_to_block_frames_filtered(
        chain,
        |_, _, sender, to, envelope, _| {
            sentinel_should_encode_tx(
                sender,
                to,
                envelope,
                watchlist,
                probe_policy,
                &mut access_slots,
            )
        },
    ))
}

/// Policy-aware variant of [`chain_to_committed_transitions_for_sentinel`]: under
/// [`TierAProbePolicy::Skip`] (`OnnxAssistMode::Disabled` and not suspended for reorg resync),
/// transactions classified as [`PrefilterDecision::ProbeOnnxTierA`] are also omitted from
/// EIP-2718 encoding since `evaluate_canonical_block_candidates` skips them immediately.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if `chain` has zero blocks, or
/// [`BaseExExError::MissingPerBlockReverts`] if multi-block state diffs lack matching per-block
/// reverts.
pub fn chain_to_committed_transitions_for_sentinel_with_policy(
    chain: &RethChain<BasePrimitives>,
    watchlist: &WatchlistRegistry,
    probe_policy: TierAProbePolicy,
) -> Result<Vec<CommittedBlockTransition>, BaseExExError> {
    if watchlist.all_watched_addresses().is_empty() {
        return chain_to_committed_transitions_filtered(chain, |_, _, _, _, _, _| false);
    }
    let mut access_slots: Vec<(Address, B256)> = Vec::new();
    chain_to_committed_transitions_filtered(chain, |_, _, sender, to, envelope, _| {
        sentinel_should_encode_tx(
            sender,
            to,
            envelope,
            watchlist,
            probe_policy,
            &mut access_slots,
        )
    })
}

struct FastAddrSet {
    is_large: bool,
    small: SmallVec<[Address; 8]>,
}

impl FastAddrSet {
    fn from_iter_len(len: usize, iter: impl Iterator<Item = Address>) -> Self {
        if len == 0 {
            Self {
                is_large: false,
                small: SmallVec::new(),
            }
        } else if len <= 8 {
            Self {
                is_large: false,
                small: iter.collect(),
            }
        } else {
            Self {
                is_large: true,
                small: SmallVec::new(),
            }
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        !self.is_large && self.small.is_empty()
    }
}

struct FastCh3WatchProbe {
    custody: FastAddrSet,
    bridges: FastAddrSet,
    singletons: FastAddrSet,
}

impl FastCh3WatchProbe {
    fn new(watch: &ExtractionWatchSets) -> Self {
        Self {
            custody: FastAddrSet::from_iter_len(
                watch.watched_custody_accounts.len(),
                watch.watched_custody_accounts.iter().copied(),
            ),
            bridges: FastAddrSet::from_iter_len(
                watch.watched_bridges.len(),
                watch.watched_bridges.iter().copied(),
            ),
            singletons: FastAddrSet::from_iter_len(
                watch.transient_singletons.len(),
                watch.transient_singletons.iter().copied(),
            ),
        }
    }

    #[inline]
    fn contains_custody(&self, watch: &ExtractionWatchSets, addr: &Address) -> bool {
        if self.custody.is_large {
            watch.watched_custody_accounts.contains(addr)
        } else {
            self.custody.small.contains(addr)
        }
    }

    #[inline]
    fn contains_bridge(&self, watch: &ExtractionWatchSets, addr: &Address) -> bool {
        if self.bridges.is_large {
            watch.watched_bridges.contains(addr)
        } else {
            self.bridges.small.contains(addr)
        }
    }

    #[inline]
    fn contains_singleton(&self, watch: &ExtractionWatchSets, addr: &Address) -> bool {
        if self.singletons.is_large {
            watch.transient_singletons.contains(addr)
        } else {
            self.singletons.small.contains(addr)
        }
    }
}

/// Zero-allocation fast path proving `channel3_replay_prefix_end == None` when a block emits no
/// receipt logs, deploys no code, mutates no watched storage slots, and executes no succeeded
/// transaction touching custody, bridge, or transient-singleton addresses.
fn fast_ch3_quiet_block_provably_empty(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
    diff: &BundleDiffView,
    watch: &ExtractionWatchSets,
    probe: &FastCh3WatchProbe,
) -> bool {
    if !diff.receipt_logs.is_empty() || !diff.deployed_codes.is_empty() {
        return false;
    }
    if !diff.storage_diffs.is_empty() {
        let mut last_checked: Option<Address> = None;
        for slot_diff in &diff.storage_diffs {
            if slot_diff.prev_value == slot_diff.next_value {
                continue;
            }
            if last_checked == Some(slot_diff.address) {
                continue;
            }
            last_checked = Some(slot_diff.address);
            if watch.is_any_watched(slot_diff.address) {
                return false;
            }
        }
    }
    if probe.custody.is_empty() && probe.bridges.is_empty() && probe.singletons.is_empty() {
        return true;
    }
    if probe.custody.is_empty() {
        for (tx_idx, tx) in block.body().transactions.iter().enumerate() {
            if !block_receipts.get(tx_idx).is_none_or(TxReceipt::status) {
                continue;
            }
            if let Some(to) = tx.to()
                && (probe.contains_singleton(watch, &to) || probe.contains_bridge(watch, &to))
            {
                return false;
            }
        }
        return true;
    }
    for (tx_idx, tx_recovered) in block.transactions_recovered().enumerate() {
        if !block_receipts.get(tx_idx).is_none_or(TxReceipt::status) {
            continue;
        }
        if probe.contains_custody(watch, &tx_recovered.signer()) {
            return false;
        }
        if let Some(to) = tx_recovered.to()
            && (probe.contains_custody(watch, &to)
                || probe.contains_bridge(watch, &to)
                || probe.contains_singleton(watch, &to))
        {
            return false;
        }
    }
    true
}

fn compute_block_ch3_prefix_end(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
    diff: &BundleDiffView,
    watch: &ExtractionWatchSets,
    probe: &FastCh3WatchProbe,
    tx_metas: &mut Vec<Ch3TxMeta>,
) -> Option<usize> {
    let tx_count = block.body().transactions.len();
    if tx_count == 0
        || fast_ch3_quiet_block_provably_empty(block, block_receipts, diff, watch, probe)
    {
        return None;
    }
    tx_metas.clear();
    tx_metas.reserve(tx_count);
    for (tx_idx, tx_recovered) in block.transactions_recovered().enumerate() {
        let succeeded = block_receipts.get(tx_idx).is_none_or(TxReceipt::status);
        tx_metas.push(Ch3TxMeta {
            tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
            sender: tx_recovered.signer(),
            to: tx_recovered.to(),
            succeeded,
        });
    }
    channel3_replay_prefix_end(block.number(), tx_metas, diff, watch)
        .and_then(|idx| usize::try_from(idx).ok())
}

fn extract_block_diff_from_sparse_overlay<'a>(
    overlay: &SparseRevertOverlay<'a>,
    contracts_catalog: &'a revm::primitives::B256Map<revm::bytecode::Bytecode>,
    block_reverts: &'a [(Address, AccountRevert)],
    ordered_scratch: &mut Vec<(Address, usize)>,
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
) -> BundleDiffView {
    // Deterministic ascending Address ordering via zero-allocation unstable sort keyed by
    // `(address, original_idx)` so later duplicates shadow earlier ones identically to
    // `BTreeMap::insert`.
    ordered_scratch.clear();
    ordered_scratch.reserve(block_reverts.len());
    let mut storage_cap: usize = 0;
    for (orig_idx, (addr, revert)) in block_reverts.iter().enumerate() {
        storage_cap = storage_cap.saturating_add(revert.storage.len());
        ordered_scratch.push((*addr, orig_idx));
    }
    ordered_scratch.sort_unstable_by_key(|&(addr, orig_idx)| (addr, orig_idx));

    let mut buffers = PerBlockDiffBuffers {
        contracts_catalog,
        account_diffs: Vec::with_capacity(ordered_scratch.len()),
        storage_diffs: Vec::with_capacity(storage_cap),
        deployed_codes: Vec::new(),
    };

    let len = ordered_scratch.len();
    for i in 0..len {
        let Some(&(address, orig_idx)) = ordered_scratch.get(i) else {
            continue;
        };
        // Skip shadowed earlier duplicate if the next entry shares the same address.
        if ordered_scratch
            .get(i.saturating_add(1))
            .is_some_and(|(next_addr, _)| *next_addr == address)
        {
            continue;
        }
        let Some((_, revert)) = block_reverts.get(orig_idx) else {
            continue;
        };
        collect_per_block_account_diff_sparse(address, overlay, revert, &mut buffers);
    }

    finalize_deployed_codes(&mut buffers.deployed_codes);
    let receipt_logs = collect_receipt_logs_for_block(block, block_receipts);

    BundleDiffView {
        first_block: block.number(),
        account_diffs: buffers.account_diffs,
        storage_diffs: buffers.storage_diffs,
        deployed_codes: buffers.deployed_codes,
        receipt_logs,
    }
}

struct PerBlockDiffBuffers<'a> {
    contracts_catalog: &'a revm::primitives::B256Map<revm::bytecode::Bytecode>,
    account_diffs: Vec<AccountDiff>,
    storage_diffs: Vec<StorageSlotDiff>,
    deployed_codes: Vec<DeployedCodeDiff>,
}

fn push_per_block_storage_diffs(
    address: Address,
    view: &SparseAccountView<'_, '_>,
    revert: &AccountRevert,
    storage_diffs: &mut Vec<StorageSlotDiff>,
) {
    let always_emit = revert.wipe_storage || view.info().is_none();
    match view.overlay {
        AccountOverlayState::Deleted => {
            for (&slot, &rev_slot) in &revert.storage {
                let prev_val = match rev_slot {
                    RevertToSlot::Some(v) => v,
                    RevertToSlot::Destroyed => U256::ZERO,
                };
                if !prev_val.is_zero() || always_emit {
                    storage_diffs.push(StorageSlotDiff {
                        address,
                        slot,
                        prev_value: prev_val,
                        next_value: U256::ZERO,
                    });
                }
            }
        }
        AccountOverlayState::Unmodified => {
            let base_storage = view.base_acct.map(|a| &a.storage);
            for (&slot, &rev_slot) in &revert.storage {
                let prev_val = match rev_slot {
                    RevertToSlot::Some(v) => v,
                    RevertToSlot::Destroyed => U256::ZERO,
                };
                let next_val = base_storage
                    .and_then(|s| s.get(&slot))
                    .map_or(U256::ZERO, |s| s.present_value);
                if prev_val != next_val || always_emit {
                    storage_diffs.push(StorageSlotDiff {
                        address,
                        slot,
                        prev_value: prev_val,
                        next_value: next_val,
                    });
                }
            }
        }
        AccountOverlayState::Overridden(_) => {
            for (&slot, &rev_slot) in &revert.storage {
                let prev_val = match rev_slot {
                    RevertToSlot::Some(v) => v,
                    RevertToSlot::Destroyed => U256::ZERO,
                };
                let next_val = view.slot_value(slot);
                if prev_val != next_val || always_emit {
                    storage_diffs.push(StorageSlotDiff {
                        address,
                        slot,
                        prev_value: prev_val,
                        next_value: next_val,
                    });
                }
            }
        }
    }
    if matches!(revert.account, AccountInfoRevert::DeleteIt) || revert.wipe_storage {
        view.for_each_nonzero_slot(|slot, present_val| {
            let already_recorded = revert.storage.get(&slot).is_some_and(|&rev_slot| {
                let prev_val = match rev_slot {
                    RevertToSlot::Some(v) => v,
                    RevertToSlot::Destroyed => U256::ZERO,
                };
                prev_val != present_val || always_emit
            });
            if !already_recorded {
                storage_diffs.push(StorageSlotDiff {
                    address,
                    slot,
                    prev_value: U256::ZERO,
                    next_value: present_val,
                });
            }
        });
    }
}

fn collect_per_block_account_diff_sparse<'a>(
    address: Address,
    overlay: &SparseRevertOverlay<'a>,
    revert: &AccountRevert,
    buffers: &mut PerBlockDiffBuffers<'a>,
) {
    let view = overlay.account_view(&address);
    let next_info = view.info();
    let post_status = view.status();
    let prev_info = match &revert.account {
        AccountInfoRevert::DoNothing => next_info,
        AccountInfoRevert::DeleteIt => None,
        AccountInfoRevert::RevertTo(info) => Some(info),
    };

    let (prev_nonce, prev_balance, prev_codehash) = prev_info
        .map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
            (info.nonce, info.balance, normalize_codehash(info.code_hash))
        });
    let (next_nonce, next_balance, next_codehash) =
        next_info.map_or((0, U256::ZERO, KECCAK256_EMPTY), |info| {
            let ch = normalize_codehash(info.code_hash);
            if ch != KECCAK256_EMPTY && ch != prev_codehash {
                if let Some(bytecode) = buffers.contracts_catalog.get(&ch) {
                    let raw = bytecode.original_bytes();
                    if !raw.is_empty() {
                        buffers.deployed_codes.push(DeployedCodeDiff {
                            codehash: ch,
                            bytecode: raw,
                        });
                    }
                } else if let Some(inline_code) = info.code.as_ref() {
                    let raw = inline_code.original_bytes();
                    if !raw.is_empty() {
                        buffers.deployed_codes.push(DeployedCodeDiff {
                            codehash: ch,
                            bytecode: raw,
                        });
                    }
                }
            }
            (info.nonce, info.balance, ch)
        });

    let slot_start = buffers.storage_diffs.len();
    push_per_block_storage_diffs(address, &view, revert, &mut buffers.storage_diffs);

    let slots_added = buffers.storage_diffs.len().saturating_sub(slot_start);
    let acct_changed = prev_info.is_some() != next_info.is_some()
        || prev_nonce != next_nonce
        || prev_balance != next_balance
        || prev_codehash != next_codehash
        || revert.wipe_storage;
    if !acct_changed && slots_added == 0 {
        return;
    }

    if slots_added > 1
        && let Some(slice) = buffers.storage_diffs.get_mut(slot_start..)
    {
        slice.sort_unstable_by_key(|diff| diff.slot);
    }

    let status = classify_per_block_transition(prev_info, next_info, post_status, revert);

    buffers.account_diffs.push(AccountDiff {
        address,
        status,
        prev_nonce,
        next_nonce,
        prev_balance,
        next_balance,
        prev_codehash,
        next_codehash,
    });
}

#[inline]
const fn classify_per_block_transition(
    prev_info: Option<&revm::state::AccountInfo>,
    next_info: Option<&revm::state::AccountInfo>,
    post_status: Option<AccountStatus>,
    revert: &AccountRevert,
) -> AccountTransitionKind {
    if next_info.is_none() {
        return match post_status {
            Some(AccountStatus::DestroyedAgain) => AccountTransitionKind::DestroyedAgain,
            _ => AccountTransitionKind::Destroyed,
        };
    }
    if revert.wipe_storage {
        return AccountTransitionKind::DestroyedChanged;
    }
    if prev_info.is_none() || matches!(revert.account, AccountInfoRevert::DeleteIt) {
        return AccountTransitionKind::Created;
    }
    AccountTransitionKind::Changed
}

/// Translates a Reth [`ExExNotification<BasePrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`] without querying a header provider (using fallback parent coordinates on
/// `ChainReverted`).
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if any contained [`RethChain`] has zero
/// blocks.
pub fn translate_notification(
    notification: &ExExNotification<BasePrimitives>,
) -> Result<ChainFeedEvent, BaseExExError> {
    translate_notification_inner(notification, None)
}

/// Translates a Reth [`ExExNotification<BasePrimitives>`] into HPM's Reth-free
/// [`ChainFeedEvent`], hydrating the `reverted_to` ancestor header from `provider` on
/// `ChainReverted`.
///
/// # Errors
///
/// Returns [`BaseExExError::EmptyChainNotification`] if any contained [`RethChain`] has zero
/// blocks, or [`BaseExExError::Provider`] if reading the ancestor header fails or is missing.
pub fn translate_notification_with_provider<P>(
    notification: &ExExNotification<BasePrimitives>,
    provider: &P,
) -> Result<ChainFeedEvent, BaseExExError>
where
    P: HeaderProvider<Header = Header>,
{
    let ancestor_override = match notification {
        ExExNotification::ChainReverted { old } => {
            if old.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let parent_hash = old.first().parent_hash();
            let hdr = provider
                .header(parent_hash)
                .map_err(|err| BaseExExError::Provider(format!("header({parent_hash}): {err}")))?
                .ok_or_else(|| {
                    BaseExExError::Provider(format!(
                        "missing canonical ancestor header for ChainReverted parent {parent_hash}"
                    ))
                })?;
            Some(header_to_block_ref(&hdr, parent_hash))
        }
        ExExNotification::ChainCommitted { .. } | ExExNotification::ChainReorged { .. } => None,
    };
    translate_notification_inner(notification, ancestor_override)
}

fn translate_notification_inner(
    notification: &ExExNotification<BasePrimitives>,
    reverted_to_override: Option<BlockRef>,
) -> Result<ChainFeedEvent, BaseExExError> {
    match notification {
        ExExNotification::ChainCommitted { new } => {
            if new.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let blocks = chain_to_block_frames(new);
            let diff = Arc::new(chain_to_bundle_diff(new));
            Ok(ChainFeedEvent::CanonicalCommitted {
                chain: BASE_CHAIN,
                blocks,
                diff,
            })
        }
        ExExNotification::ChainReorged { old, new } => {
            if old.is_empty() || new.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let reverted_blocks: Vec<BlockRef> = old
                .blocks_iter()
                .map(|b| recovered_block_to_ref(b))
                .collect();
            let committed_blocks = chain_to_block_frames(new);
            let new_diff = Arc::new(chain_to_bundle_diff(new));
            Ok(ChainFeedEvent::CanonicalReorged {
                chain: BASE_CHAIN,
                reverted_blocks,
                committed_blocks,
                new_diff,
            })
        }
        ExExNotification::ChainReverted { old } => {
            if old.is_empty() {
                return Err(BaseExExError::EmptyChainNotification);
            }
            let reverted_blocks: Vec<BlockRef> = old
                .blocks_iter()
                .map(|b| recovered_block_to_ref(b))
                .collect();
            let first = old.first();
            let reverted_to = reverted_to_override.unwrap_or_else(|| BlockRef {
                chain: BASE_CHAIN,
                number: first.number().saturating_sub(1),
                hash: first.parent_hash(),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: first.timestamp().saturating_sub(1),
            });
            Ok(ChainFeedEvent::CanonicalReverted {
                chain: BASE_CHAIN,
                reverted_blocks,
                reverted_to,
            })
        }
    }
}

#[inline]
const fn map_account_status(acct: &revm::database::BundleAccount) -> AccountTransitionKind {
    match acct.status {
        AccountStatus::Destroyed => AccountTransitionKind::Destroyed,
        AccountStatus::DestroyedAgain => AccountTransitionKind::DestroyedAgain,
        AccountStatus::DestroyedChanged => AccountTransitionKind::DestroyedChanged,
        AccountStatus::InMemoryChange | AccountStatus::Changed
            if acct.original_info.is_none() && acct.info.is_some() =>
        {
            AccountTransitionKind::Created
        }
        AccountStatus::InMemoryChange
        | AccountStatus::Changed
        | AccountStatus::Loaded
        | AccountStatus::LoadedEmptyEIP161
        | AccountStatus::LoadedNotExisting => AccountTransitionKind::Changed,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use alloy_consensus::{BlockBody, Eip658Value, Receipt, Signed, TxEip1559};
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::{Signature, TxKind};
    use reth_primitives_traits::SealedBlock;
    use revm::database::states::reverts::Reverts;
    use revm::database::states::{BundleAccount, StorageSlot};

    fn make_test_block(
        number: u64,
        parent_hash: B256,
        txs: Vec<(BaseTxEnvelope, Address)>,
    ) -> RecoveredBlock<BaseBlock> {
        let (transactions, senders): (Vec<_>, Vec<_>) = txs.into_iter().unzip();
        let header = Header {
            number,
            parent_hash,
            timestamp: BASE_DENIM_TIMESTAMP.saturating_add(number),
            base_fee_per_gas: Some(1_000_000),
            excess_blob_gas: Some(0),
            mix_hash: B256::repeat_byte(0x33),
            ..Default::default()
        };
        let block = BaseBlock {
            header,
            body: BlockBody {
                transactions,
                ommers: Vec::new(),
                withdrawals: None,
            },
        };
        RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), senders)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises wiped, DeleteIt-with-unchanged-slot, and destroyed sparse revert cases against linear oracle"
    )]
    fn sparse_wiped_and_delete_it_storage_parity_across_all_edge_cases() {
        let addr_wiped = Address::repeat_byte(0xA1);
        let addr_delete_it = Address::repeat_byte(0xA2);
        let addr_destroyed = Address::repeat_byte(0xA3);

        let cur_info = AccountInfo {
            balance: U256::from(100u64),
            nonce: 2,
            code_hash: KECCAK256_EMPTY,
            code: None,
            account_id: None,
        };

        let mut wiped_storage = revm::primitives::HashMap::default();
        let mut wiped_rev = revm::primitives::HashMap::default();
        for s in 1u64..=64 {
            let slot = U256::from(s);
            let val = U256::from(s.saturating_mul(10));
            wiped_storage.insert(slot, StorageSlot::new_changed(val, val));
            if s <= 32 {
                wiped_rev.insert(
                    slot,
                    if (s & 1) == 0 {
                        RevertToSlot::Some(val)
                    } else {
                        RevertToSlot::Destroyed
                    },
                );
            }
        }

        // DeleteIt with wipe_storage=false AND next_info=Some: includes a slot where
        // rev_slot == Some(present_val) (not emitted in first loop, must be emitted in second loop).
        let mut del_storage = revm::primitives::HashMap::default();
        let mut del_rev = revm::primitives::HashMap::default();
        for s in 1u64..=48 {
            let slot = U256::from(s);
            let cur = U256::from(s.saturating_mul(3));
            del_storage.insert(slot, StorageSlot::new_changed(U256::ZERO, cur));
            match s & 3 {
                0 => {
                    del_rev.insert(slot, RevertToSlot::Some(cur));
                }
                1 => {
                    del_rev.insert(slot, RevertToSlot::Some(cur.saturating_add(U256::ONE)));
                }
                2 => {
                    del_rev.insert(slot, RevertToSlot::Destroyed);
                }
                _ => {}
            }
        }

        let mut bundle = BundleState::default();
        bundle.state.insert(
            addr_wiped,
            BundleAccount {
                info: Some(cur_info.clone()),
                original_info: None,
                storage: wiped_storage,
                status: AccountStatus::DestroyedChanged,
            },
        );
        bundle.state.insert(
            addr_delete_it,
            BundleAccount {
                info: Some(cur_info),
                original_info: None,
                storage: del_storage,
                status: AccountStatus::Changed,
            },
        );
        bundle.state.insert(
            addr_destroyed,
            BundleAccount {
                info: None,
                original_info: None,
                storage: revm::primitives::HashMap::default(),
                status: AccountStatus::Destroyed,
            },
        );

        let rev_wiped = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            storage: wiped_rev,
            previous_status: AccountStatus::Loaded,
            wipe_storage: true,
        };
        let rev_del = AccountRevert {
            account: AccountInfoRevert::DeleteIt,
            storage: del_rev,
            previous_status: AccountStatus::Loaded,
            wipe_storage: false,
        };
        let mut dest_rev_storage = revm::primitives::HashMap::default();
        dest_rev_storage.insert(U256::from(9u64), RevertToSlot::Some(U256::from(99u64)));
        let rev_destroyed = AccountRevert {
            account: AccountInfoRevert::RevertTo(AccountInfo {
                balance: U256::from(5u64),
                nonce: 1,
                code_hash: KECCAK256_EMPTY,
                code: None,
                account_id: None,
            }),
            storage: dest_rev_storage,
            previous_status: AccountStatus::Loaded,
            wipe_storage: false,
        };

        let overlay = SparseRevertOverlay::with_capacity(&bundle, 0);
        for (addr, revert) in [
            (addr_wiped, &rev_wiped),
            (addr_delete_it, &rev_del),
            (addr_destroyed, &rev_destroyed),
        ] {
            let mut actual = PerBlockDiffBuffers {
                contracts_catalog: &bundle.contracts,
                account_diffs: Vec::new(),
                storage_diffs: Vec::new(),
                deployed_codes: Vec::new(),
            };
            collect_per_block_account_diff_sparse(addr, &overlay, revert, &mut actual);

            // Reference linear-scan specification matching the pre-optimization implementation.
            let view = overlay.account_view(&addr);
            let next_info = view.info();
            let mut expected_slots: Vec<(U256, U256, U256)> = Vec::new();
            for (&slot, &rev_slot) in &revert.storage {
                let prev_val = match rev_slot {
                    RevertToSlot::Some(v) => v,
                    RevertToSlot::Destroyed => U256::ZERO,
                };
                let next_val = view.slot_value(slot);
                if prev_val != next_val || revert.wipe_storage || next_info.is_none() {
                    expected_slots.push((slot, prev_val, next_val));
                }
            }
            if matches!(revert.account, AccountInfoRevert::DeleteIt) || revert.wipe_storage {
                view.for_each_nonzero_slot(|slot, present_val| {
                    if !expected_slots.iter().any(|(s, _, _)| *s == slot) {
                        expected_slots.push((slot, U256::ZERO, present_val));
                    }
                });
            }
            expected_slots.sort_unstable_by_key(|(slot, _, _)| *slot);
            let actual_slots: Vec<(U256, U256, U256)> = actual
                .storage_diffs
                .iter()
                .map(|d| (d.slot, d.prev_value, d.next_value))
                .collect();
            assert_eq!(actual_slots, expected_slots, "slot mismatch for {addr}");
        }
    }

    #[test]
    fn sentinel_block_frames_match_committed_transitions_across_policies()
    -> Result<(), BaseExExError> {
        let watched_pool = Address::repeat_byte(0xAA);
        let benign_to = Address::repeat_byte(0x22);
        let sender = Address::repeat_byte(0x11);
        let sig = Signature::test_signature();

        let mk_tx = |nonce: u64, to: TxKind, gas_limit: u64, al: AccessList| {
            BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                TxEip1559 {
                    chain_id: BASE_CHAIN.chain_id().0,
                    nonce,
                    gas_limit,
                    max_fee_per_gas: 2_000_000_000,
                    max_priority_fee_per_gas: 100_000_000,
                    to,
                    value: U256::ZERO,
                    access_list: al,
                    input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                },
                sig,
            ))
        };

        let txs = vec![
            (
                mk_tx(0, TxKind::Call(benign_to), 50_000, AccessList::default()),
                sender,
            ),
            (
                mk_tx(1, TxKind::Call(watched_pool), 50_000, AccessList::default()),
                sender,
            ),
            (
                mk_tx(
                    2,
                    TxKind::Call(benign_to),
                    50_000,
                    AccessList(vec![AccessListItem {
                        address: watched_pool,
                        storage_keys: Vec::new(),
                    }]),
                ),
                sender,
            ),
            (
                mk_tx(3, TxKind::Create, 250_000, AccessList::default()),
                sender,
            ),
        ];
        let b0 = make_test_block(100, B256::repeat_byte(0x01), txs);
        let receipts = vec![
            (0..4)
                .map(|_| {
                    BaseReceipt::Eip1559(Receipt {
                        status: Eip658Value::Eip658(true),
                        cumulative_gas_used: 50_000,
                        logs: Vec::new(),
                    })
                })
                .collect(),
        ];
        let outcome = ExecutionOutcome::new(
            BundleState {
                reverts: Reverts::new(vec![Vec::new()]),
                ..Default::default()
            },
            receipts,
            100,
            Vec::new(),
        );
        let chain = RethChain::new(vec![b0], outcome, BTreeMap::new());

        let empty_wl = WatchlistRegistry::new(BASE_CHAIN);
        let mut active_wl = WatchlistRegistry::new(BASE_CHAIN);
        active_wl.watch_pool(watched_pool);

        for wl in [&empty_wl, &active_wl] {
            for policy in [TierAProbePolicy::Include, TierAProbePolicy::Skip] {
                let fast = chain_to_block_frames_for_sentinel_with_policy(&chain, wl, policy)?;
                let full: Vec<CanonicalBlockFrame> =
                    chain_to_committed_transitions_for_sentinel_with_policy(&chain, wl, policy)?
                        .into_iter()
                        .map(|t| t.frame)
                        .collect();
                assert_eq!(fast, full);
            }
        }
        Ok(())
    }

    #[test]
    fn tx_encode_slab_matches_individual_eip2718_encodings_across_sizes() {
        let sig = Signature::test_signature();
        let mut slab = TxEncodeSlab::new();
        for idx in 0u64..128 {
            let payload_len = if idx == 0 {
                32
            } else if idx % 17 == 0 {
                1_024
            } else {
                96
            };
            let tx = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                TxEip1559 {
                    chain_id: BASE_CHAIN.chain_id().0,
                    nonce: idx,
                    gas_limit: 100_000,
                    max_fee_per_gas: 2_000_000_000,
                    max_priority_fee_per_gas: 100_000_000,
                    to: TxKind::Call(Address::repeat_byte(0x42)),
                    value: U256::from(idx),
                    access_list: AccessList::default(),
                    input: Bytes::from(vec![0xab_u8; payload_len]),
                },
                sig,
            ));
            let mut expected = Vec::new();
            tx.encode_2718(&mut expected);
            assert_eq!(slab.encode(&tx).as_ref(), expected.as_slice());
        }
    }

    #[test]
    fn sentinel_storage_slot_watchlist_matches_filter_tx() {
        let sig = Signature::test_signature();
        let sender = Address::repeat_byte(0x11);
        let benign = Address::repeat_byte(0x22);
        let slot_target = Address::repeat_byte(0x33);
        let watched_slot = B256::repeat_byte(0x99);
        let mut wl = WatchlistRegistry::new(BASE_CHAIN);
        wl.watch_pool(Address::repeat_byte(0xAA));
        wl.watch_storage_slot(slot_target, watched_slot);

        let tx_slot_hit = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
            TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 0,
                gas_limit: 50_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: TxKind::Call(benign),
                value: U256::ZERO,
                access_list: AccessList(vec![AccessListItem {
                    address: slot_target,
                    storage_keys: vec![watched_slot],
                }]),
                input: Bytes::new(),
            },
            sig,
        ));
        let tx_slot_miss = BaseTxEnvelope::Eip1559(Signed::new_unhashed(
            TxEip1559 {
                chain_id: BASE_CHAIN.chain_id().0,
                nonce: 1,
                gas_limit: 50_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 100_000_000,
                to: TxKind::Call(benign),
                value: U256::ZERO,
                access_list: AccessList(vec![AccessListItem {
                    address: slot_target,
                    storage_keys: vec![B256::repeat_byte(0x12)],
                }]),
                input: Bytes::new(),
            },
            sig,
        ));

        let mut scratch = Vec::new();
        assert!(sentinel_should_encode_tx(
            sender,
            Some(benign),
            &tx_slot_hit,
            &wl,
            TierAProbePolicy::Skip,
            &mut scratch,
        ));
        assert!(!sentinel_should_encode_tx(
            sender,
            Some(benign),
            &tx_slot_miss,
            &wl,
            TierAProbePolicy::Skip,
            &mut scratch,
        ));
    }

    #[test]
    fn quiet_ch3_fast_path_matches_channel3_replay_prefix_end() {
        let sig = Signature::test_signature();
        let sender = Address::repeat_byte(0x11);
        let benign = Address::repeat_byte(0x22);
        let mut watch = ExtractionWatchSets::for_chain(BASE_CHAIN);
        let custody = Address::repeat_byte(0xC1);
        watch.watched_custody_accounts.insert(custody);
        let singleton = watch
            .transient_singletons
            .iter()
            .next()
            .copied()
            .unwrap_or(Address::repeat_byte(0xD1));
        watch.transient_singletons.insert(singleton);
        let probe = FastCh3WatchProbe::new(&watch);

        let mk_tx = |nonce: u64, to: Address| {
            BaseTxEnvelope::Eip1559(Signed::new_unhashed(
                TxEip1559 {
                    chain_id: BASE_CHAIN.chain_id().0,
                    nonce,
                    gas_limit: 50_000,
                    max_fee_per_gas: 2_000_000_000,
                    max_priority_fee_per_gas: 100_000_000,
                    to: TxKind::Call(to),
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    input: Bytes::new(),
                },
                sig,
            ))
        };
        let b_quiet = make_test_block(
            200,
            B256::repeat_byte(0x01),
            vec![(mk_tx(0, benign), sender)],
        );
        let b_custody = make_test_block(
            201,
            B256::repeat_byte(0x02),
            vec![(mk_tx(1, benign), custody)],
        );
        let b_singleton = make_test_block(
            202,
            B256::repeat_byte(0x03),
            vec![(mk_tx(2, singleton), sender)],
        );
        let ok_rcpt = vec![BaseReceipt::Eip1559(Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
        })];
        let empty_diff = BundleDiffView::default();
        let mut metas = Vec::new();
        assert_eq!(
            compute_block_ch3_prefix_end(
                &b_quiet,
                &ok_rcpt,
                &empty_diff,
                &watch,
                &probe,
                &mut metas
            ),
            None
        );
        assert_eq!(
            compute_block_ch3_prefix_end(
                &b_custody,
                &ok_rcpt,
                &empty_diff,
                &watch,
                &probe,
                &mut metas
            ),
            Some(0)
        );
        assert_eq!(
            compute_block_ch3_prefix_end(
                &b_singleton,
                &ok_rcpt,
                &empty_diff,
                &watch,
                &probe,
                &mut metas
            ),
            Some(0)
        );
    }
}
