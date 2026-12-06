//! Reth [`RethChain<BasePrimitives>`] / [`ExecutionOutcome<BaseReceipt>`] to HPM Reth-free
//! [`CanonicalBlockFrame`], [`BundleDiffView`], [`CommittedBlockTransition`], and
//! [`ChainFeedEvent`] translation (`SPEC-14`, `SPEC-15`, `ADR-030`, `W2-05a`).

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_consensus::transaction::TxHashRef;
use alloy_consensus::{BlockHeader, Header, Transaction, TxReceipt};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use base_common_consensus::{BaseBlock, BasePrimitives, BaseReceipt, BaseTimeUpdateTx};
use hpm_domain::BlockRef;
use hpm_exex_core::{
    AccountDiff, AccountTransitionKind, BundleDiffView, CanonicalBlockFrame, ChainFeedEvent,
    CommittedBlockTransition, CommittedReceiptLog, DeployedCodeDiff, RawCommittedTx,
    StorageSlotDiff, TxExecutionStatus,
};
use reth_execution_types::{Chain as RethChain, ExecutionOutcome};
use reth_exex::ExExNotification;
use reth_primitives_traits::RecoveredBlock;
use reth_storage_api::HeaderProvider;
use revm::database::states::reverts::AccountInfoRevert;
use revm::database::states::{AccountRevert, AccountStatus, RevertToSlot};
use smallvec::SmallVec;

use crate::exex::{BASE_CHAIN, BASE_DENIM_TIMESTAMP, BaseExExError};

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

    // Deterministically sort accounts by Address.
    let mut sorted_accounts: Vec<(Address, &revm::database::BundleAccount)> = bundle
        .state
        .iter()
        .map(|(&addr, acct)| (addr, acct))
        .collect();
    sorted_accounts.sort_unstable_by_key(|(addr, _)| *addr);

    let mut account_diffs = Vec::with_capacity(sorted_accounts.len());
    let mut storage_diffs = Vec::new();
    let mut codes_by_hash: BTreeMap<B256, Bytes> = BTreeMap::new();

    for (&codehash, bytecode) in &bundle.contracts {
        if codehash != KECCAK256_EMPTY && !codehash.is_zero() {
            let raw = bytecode.original_bytes();
            if !raw.is_empty() {
                codes_by_hash.insert(codehash, raw);
            }
        }
    }

    for (address, acct) in sorted_accounts {
        let has_storage_change = acct.status.was_destroyed()
            || acct
                .storage
                .values()
                .any(revm::database::states::StorageSlot::is_changed);
        if acct.status.is_not_modified() && !has_storage_change {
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
                        && let Some(inline_code) = info.code.as_ref()
                    {
                        let raw = inline_code.original_bytes();
                        if !raw.is_empty() {
                            codes_by_hash.entry(ch).or_insert(raw);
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

        append_sorted_storage_diffs(address, acct, &mut storage_diffs);
    }

    let deployed_codes: Vec<DeployedCodeDiff> = codes_by_hash
        .into_iter()
        .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
        .collect();
    let receipt_logs = collect_receipt_logs(outcome, blocks);

    BundleDiffView {
        first_block: outcome.first_block,
        account_diffs,
        storage_diffs,
        deployed_codes,
        receipt_logs,
    }
}

fn append_sorted_storage_diffs(
    address: Address,
    acct: &revm::database::BundleAccount,
    storage_diffs: &mut Vec<StorageSlotDiff>,
) {
    if acct.storage.is_empty() {
        return;
    }
    let mut sorted_slots: Vec<(U256, U256, U256)> = acct
        .storage
        .iter()
        .filter(|(_, slot_val)| acct.status.was_destroyed() || slot_val.is_changed())
        .map(|(&slot, slot_val)| {
            (
                slot,
                slot_val.previous_or_original_value,
                slot_val.present_value,
            )
        })
        .collect();
    sorted_slots.sort_unstable_by_key(|(slot, _, _)| *slot);

    for (slot, prev_value, next_value) in sorted_slots {
        storage_diffs.push(StorageSlotDiff {
            address,
            slot,
            prev_value,
            next_value,
        });
    }
}

fn collect_receipt_logs_for_block(
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
) -> Vec<CommittedReceiptLog> {
    let mut receipt_logs = Vec::new();
    let block_number = block.number();
    let mut log_index: u32 = 0;
    for (tx_idx, (tx_recovered, receipt)) in block
        .transactions_recovered()
        .zip(block_receipts.iter())
        .enumerate()
    {
        let tx_index = u32::try_from(tx_idx).unwrap_or(u32::MAX);
        let tx_hash = *tx_recovered.tx_hash();
        for log in receipt.logs() {
            receipt_logs.push(CommittedReceiptLog {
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
    receipt_logs
}

fn collect_receipt_logs(
    outcome: &ExecutionOutcome<BaseReceipt>,
    blocks: &[&RecoveredBlock<BaseBlock>],
) -> Vec<CommittedReceiptLog> {
    let mut receipt_logs = Vec::new();
    for (&block, block_receipts) in blocks.iter().zip(outcome.receipts().iter()) {
        receipt_logs.extend(collect_receipt_logs_for_block(block, block_receipts));
    }
    receipt_logs
}

/// Converts a Reth [`RethChain<BasePrimitives>`] into its consolidated [`BundleDiffView`].
pub fn chain_to_bundle_diff(chain: &RethChain<BasePrimitives>) -> BundleDiffView {
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    execution_outcome_to_bundle_diff(chain.execution_outcome(), &blocks)
}

/// Converts every block in a Reth [`RethChain<BasePrimitives>`] into ascending
/// [`CanonicalBlockFrame`]s preserving Base Denim `BaseTime` millisecond timestamps and raw
/// EIP-2718 / OP-deposit (`0x7e`) transaction encodings.
pub fn chain_to_block_frames(chain: &RethChain<BasePrimitives>) -> Vec<CanonicalBlockFrame> {
    let receipts_by_block = chain.execution_outcome().receipts();
    let mut frames = Vec::with_capacity(chain.blocks().len());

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

            transactions.push(RawCommittedTx {
                tx_index: u32::try_from(tx_idx).unwrap_or(u32::MAX),
                tx_hash: *tx_recovered.tx_hash(),
                sender: tx_recovered.signer(),
                to: tx_recovered.to(),
                raw_eip2718: Bytes::from(tx_recovered.inner().encoded_2718()),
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

/// Converts a Reth [`RethChain<BasePrimitives>`] into exact ascending per-block
/// [`CommittedBlockTransition`]s (`W2-05a`, `D1-03`).
///
/// - For single-block notifications, delegates directly to [`execution_outcome_to_bundle_diff`].
/// - For multi-block notifications with per-block `revm` `BundleState::reverts`, walks backward
///   through `BundleState::revert_latest()` to reconstruct every block's exact pre/post account,
///   storage, deployed-code, and receipt-log diff without collapsing state onto the tip block.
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
    if chain.is_empty() {
        return Err(BaseExExError::EmptyChainNotification);
    }
    let frames = chain_to_block_frames(chain);
    let blocks: Vec<&RecoveredBlock<BaseBlock>> = chain.blocks_iter().map(Arc::as_ref).collect();
    let outcome = chain.execution_outcome();

    if blocks.len() == 1 {
        let diff = Arc::new(execution_outcome_to_bundle_diff(outcome, &blocks));
        let Some(frame) = frames.into_iter().next() else {
            return Err(BaseExExError::EmptyChainNotification);
        };
        return Ok(vec![CommittedBlockTransition { frame, diff }]);
    }

    let bundle = outcome.state();
    let receipts_by_block = outcome.receipts();

    // Multi-block batch with no account/storage/contract diffs: emit per-block receipt logs only.
    if bundle.state.is_empty() && bundle.contracts.is_empty() && bundle.reverts.is_empty() {
        let mut transitions = Vec::with_capacity(blocks.len());
        for (idx, (frame, &block)) in frames.into_iter().zip(blocks.iter()).enumerate() {
            let block_receipts = receipts_by_block.get(idx).map_or(&[][..], Vec::as_slice);
            let diff = BundleDiffView {
                first_block: block.number(),
                account_diffs: Vec::new(),
                storage_diffs: Vec::new(),
                deployed_codes: Vec::new(),
                receipt_logs: collect_receipt_logs_for_block(block, block_receipts),
            };
            transitions.push(CommittedBlockTransition {
                frame,
                diff: Arc::new(diff),
            });
        }
        return Ok(transitions);
    }

    if bundle.reverts.len() != blocks.len() {
        return Err(BaseExExError::MissingPerBlockReverts {
            block_count: blocks.len(),
            revert_count: bundle.reverts.len(),
        });
    }

    let mut working = bundle.clone();
    let contracts_catalog = &bundle.contracts;
    let mut transitions_rev = Vec::with_capacity(blocks.len());

    for idx in (0..blocks.len()).rev() {
        let Some(&block) = blocks.get(idx) else {
            return Err(BaseExExError::EmptyChainNotification);
        };
        let Some(frame) = frames.get(idx).cloned() else {
            return Err(BaseExExError::EmptyChainNotification);
        };
        let block_receipts = receipts_by_block.get(idx).map_or(&[][..], Vec::as_slice);
        let diff = extract_tip_block_diff_and_revert(
            &mut working,
            contracts_catalog,
            block,
            block_receipts,
        );
        transitions_rev.push(CommittedBlockTransition {
            frame,
            diff: Arc::new(diff),
        });
    }

    transitions_rev.reverse();
    Ok(transitions_rev)
}

fn extract_tip_block_diff_and_revert(
    working: &mut revm::database::BundleState,
    contracts_catalog: &revm::primitives::B256Map<revm::bytecode::Bytecode>,
    block: &RecoveredBlock<BaseBlock>,
    block_receipts: &[BaseReceipt],
) -> BundleDiffView {
    let block_reverts: Vec<(Address, AccountRevert)> =
        working.reverts.last().cloned().unwrap_or_default();

    let mut post_by_addr: BTreeMap<
        Address,
        (Option<revm::database::BundleAccount>, AccountRevert),
    > = BTreeMap::new();
    for (addr, revert) in block_reverts {
        let post = working.state.get(&addr).cloned();
        post_by_addr.insert(addr, (post, revert));
    }

    // Rewind working state to exact pre-block state for this block.
    let _ = working.revert_latest();

    let mut buffers = PerBlockDiffBuffers {
        contracts_catalog,
        account_diffs: Vec::with_capacity(post_by_addr.len()),
        storage_diffs: Vec::new(),
        codes_by_hash: BTreeMap::new(),
    };

    for (address, (post_opt, revert)) in post_by_addr {
        let pre_opt = working.state.get(&address);
        collect_per_block_account_diff(address, pre_opt, post_opt.as_ref(), &revert, &mut buffers);
    }

    let deployed_codes: Vec<DeployedCodeDiff> = buffers
        .codes_by_hash
        .into_iter()
        .map(|(codehash, bytecode)| DeployedCodeDiff { codehash, bytecode })
        .collect();
    let receipt_logs = collect_receipt_logs_for_block(block, block_receipts);

    BundleDiffView {
        first_block: block.number(),
        account_diffs: buffers.account_diffs,
        storage_diffs: buffers.storage_diffs,
        deployed_codes,
        receipt_logs,
    }
}

struct PerBlockDiffBuffers<'a> {
    contracts_catalog: &'a revm::primitives::B256Map<revm::bytecode::Bytecode>,
    account_diffs: Vec<AccountDiff>,
    storage_diffs: Vec<StorageSlotDiff>,
    codes_by_hash: BTreeMap<B256, Bytes>,
}

fn collect_per_block_account_diff(
    address: Address,
    pre_opt: Option<&revm::database::BundleAccount>,
    post_opt: Option<&revm::database::BundleAccount>,
    revert: &AccountRevert,
    buffers: &mut PerBlockDiffBuffers<'_>,
) {
    let prev_info = pre_opt.and_then(|a| a.info.as_ref());
    let next_info = post_opt.and_then(|a| a.info.as_ref());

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
                        buffers.codes_by_hash.entry(ch).or_insert(raw);
                    }
                } else if let Some(inline_code) = info.code.as_ref() {
                    let raw = inline_code.original_bytes();
                    if !raw.is_empty() {
                        buffers.codes_by_hash.entry(ch).or_insert(raw);
                    }
                }
            }
            (info.nonce, info.balance, ch)
        });

    let mut slot_map: BTreeMap<U256, (U256, U256)> = BTreeMap::new();
    for (&slot, &rev_slot) in &revert.storage {
        let prev_val = match rev_slot {
            RevertToSlot::Some(v) => v,
            RevertToSlot::Destroyed => U256::ZERO,
        };
        let next_val = post_opt
            .and_then(|a| a.storage.get(&slot))
            .map_or(U256::ZERO, |s| s.present_value);
        if prev_val != next_val || revert.wipe_storage || next_info.is_none() {
            slot_map.insert(slot, (prev_val, next_val));
        }
    }
    if matches!(revert.account, AccountInfoRevert::DeleteIt) || revert.wipe_storage {
        for (&slot, s_val) in post_opt.iter().flat_map(|a| a.storage.iter()) {
            if !slot_map.contains_key(&slot) && !s_val.present_value.is_zero() {
                slot_map.insert(slot, (U256::ZERO, s_val.present_value));
            }
        }
    }

    let acct_changed = prev_info.is_some() != next_info.is_some()
        || prev_nonce != next_nonce
        || prev_balance != next_balance
        || prev_codehash != next_codehash
        || revert.wipe_storage;
    if !acct_changed && slot_map.is_empty() {
        return;
    }

    let status =
        classify_per_block_transition(prev_info, next_info, post_opt.map(|a| a.status), revert);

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

    for (slot, (prev_value, next_value)) in slot_map {
        buffers.storage_diffs.push(StorageSlotDiff {
            address,
            slot,
            prev_value,
            next_value,
        });
    }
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
