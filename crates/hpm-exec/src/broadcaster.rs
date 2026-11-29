//! `ExecutionId`-gated, journal-before-broadcast transaction broadcaster (`SPEC-02`, `FC-01`,
//! `FC-07`, `OFFCHAIN_EVM_DEVSECOPS`).
//!
//! Routes 100% of `eth_sendRawTransaction` and `eth_getTransactionReceipt` calls exclusively
//! through endpoints validated by [`hpm_rpc::ErpcClient`] and hardened with
//! [`hpm_rpc::build_strict_erpc_http_client`] (no redirects, no ambient proxies).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::TransactionReceipt;
use bytes::Bytes;
use hpm_domain::{Chain, ExecutionId};
use hpm_rpc::{ErpcClient, RpcError, build_strict_erpc_http_client};

use crate::error::ExecError;
use crate::gate::{
    BroadcastAuthorization, VerifiedExecutionTicket, verify_broadcast_authorization,
};
use crate::journal::{
    ExecutionJournal, JournalEntry, ReceiptExecutionStatus, ReserveTxRequest, TxConfirmation,
    TxJournalState,
};
use crate::signer::{
    Eip1559FeeParams, ExecutionSigner, ExternalWalletMode, SignedEip1559Tx,
    UnsignedEip1559Envelope, build_unsigned_eip1559_envelope, sign_sealed_tx_to_raw_rlp,
    verify_signed_tx_matches_sealed,
};

/// Single signed and broadcast transaction record returned inside [`BroadcastReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastedTx {
    /// Zero-based transaction index in `LoweredBundle::transactions`.
    pub tx_index: u32,
    /// Leased sender nonce.
    pub nonce: u64,
    /// Verified EIP-2718 transaction hash (`keccak256(raw_eip2718)`).
    pub tx_hash: B256,
    /// `SealedTxEnvelope::tx_digest(chain, sender)`.
    pub tx_envelope_hash: B256,
    /// Exact EIP-2718 raw wire bytes submitted via `eth_sendRawTransaction`.
    pub raw_eip2718: Bytes,
}

/// Complete receipt returned by [`Broadcaster::broadcast_bundle`].
///
/// Produced ONLY after every transaction in the bundle passed pre-broadcast gating, byte-identity
/// verification, durable `redb` journaling, and `eth_sendRawTransaction` submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastReceipt {
    /// Verified canonical [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Verified operator `approval_digest`.
    pub approval_digest: B256,
    /// Target chain.
    pub chain: Chain,
    /// Verified sender EOA address.
    pub sender: Address,
    /// Ordered broadcast records matching `bundle.transactions` 1:1.
    pub transactions: Vec<BroadcastedTx>,
}

/// Crash-recovery reconciliation result for a pending [`JournalEntry`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed crash-recovery reconciliation outcome ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReconciliationOutcome {
    /// Transaction receipt was verified on a canonical block and journaled as `Confirmed`.
    Confirmed {
        /// Confirmed transaction hash.
        tx_hash: B256,
        /// Canonical block hash.
        block_hash: B256,
        /// Canonical block height.
        block_number: u64,
        /// EVM execution receipt status (`1` = success, `0` = reverted).
        evm_succeeded: bool,
    },
    /// Previously confirmed block hash was evicted by a chain reorg; journal marked `Reorged`.
    Reorged {
        /// Affected transaction hash.
        tx_hash: B256,
        /// Evicted non-canonical block hash.
        evicted_block_hash: B256,
    },
    /// Transaction receipt not yet present, and sender's onchain nonce has already advanced past
    /// this leased nonce (another tx consumed it). NEVER auto-rebroadcast!
    NonceConsumedByOtherTx {
        /// Leased nonce that was consumed externally.
        leased_nonce: u64,
        /// Current canonical onchain nonce.
        onchain_nonce: u64,
    },
    /// Transaction receipt not yet present and onchain nonce has not passed this leased nonce.
    StillPending {
        /// Leased nonce.
        leased_nonce: u64,
        /// Current canonical onchain nonce.
        onchain_nonce: u64,
    },
    /// Entry was already terminal (`Replaced`).
    AlreadyReplaced {
        /// Replacement transaction hash.
        replacement_tx_hash: B256,
    },
}

/// `ExecutionId`-gated broadcaster uniting [`verify_broadcast_authorization`],
/// [`verify_signed_tx_matches_sealed`], [`ExecutionJournal`] (`redb` `Durability::Immediate`), and
/// hardened `hpm-rpc` JSON-RPC submission.
pub struct Broadcaster {
    erpc: ErpcClient,
    tx_clients: BTreeMap<Chain, RpcClient>,
    journal: ExecutionJournal,
}

impl fmt::Debug for Broadcaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broadcaster")
            .field("erpc", &self.erpc)
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

impl Broadcaster {
    /// Constructs a [`Broadcaster`] backed exclusively by the validated endpoints inside `erpc`
    /// and a durable [`ExecutionJournal`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::Rpc`] if constructing the hardened no-redirect/no-proxy HTTP client
    /// fails.
    pub fn new(erpc: ErpcClient, journal: ExecutionJournal) -> Result<Self, ExecError> {
        let http = build_strict_erpc_http_client()?;
        let mut tx_clients = BTreeMap::new();
        for (&chain, url) in erpc.config().endpoints() {
            let client = RpcClient::new_http_with_client(http.clone(), url.clone());
            tx_clients.insert(chain, client);
        }
        Ok(Self {
            erpc,
            tx_clients,
            journal,
        })
    }

    /// Borrows the underlying [`ErpcClient`].
    #[must_use]
    pub const fn erpc(&self) -> &ErpcClient {
        &self.erpc
    }

    /// Borrows the underlying durable [`ExecutionJournal`].
    #[must_use]
    pub const fn journal(&self) -> &ExecutionJournal {
        &self.journal
    }

    /// Verifies the full pre-broadcast safety gate (`FC-01` + `FC-07`) and exports unsigned
    /// EIP-1559 envelopes for out-of-process wallet signing (EIP-1193 / `WalletConnect` / QR).
    ///
    /// Never leases nonces or touches any private key material.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if pre-broadcast authorization fails or `wallet_sender` disagrees
    /// with `auth.bundle.sender`.
    pub fn prepare_unsigned_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        wallet_sender: Address,
        wallet_mode: ExternalWalletMode,
    ) -> Result<Vec<UnsignedEip1559Envelope>, ExecError> {
        let ticket = verify_broadcast_authorization(auth)?;
        if wallet_sender != ticket.sender() {
            return Err(ExecError::SenderMismatch {
                expected: ticket.sender(),
                signer: wallet_sender,
            });
        }
        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };
        let mut envelopes = Vec::with_capacity(auth.bundle.transactions.len());
        for (idx, sealed) in auth.bundle.transactions.iter().enumerate() {
            let tx_index = u32::try_from(idx).map_err(|_| {
                ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded)
            })?;
            envelopes.push(build_unsigned_eip1559_envelope(
                ticket.execution_id(),
                tx_index,
                ticket.chain(),
                ticket.sender(),
                sealed,
                fees,
                wallet_mode,
            ));
        }
        Ok(envelopes)
    }

    /// Executes the full fail-closed broadcast pipeline for `auth.bundle`:
    ///
    /// 1. Pre-broadcast safety gate (`validate_sealed_invariants`, recomputed `ExecutionId`,
    ///    `SimulationCertificate::verify_against_metadata`, expiry check `now >= expires_at`,
    ///    `BoundaryReservationProof` for `wave > 0` / cross-chain, Creusot kernel gate).
    /// 2. Sender address verification (`signer.address() == bundle.sender`).
    /// 3. Per-transaction signing via `signer` -> full EIP-2718 decode + `k256` recovery +
    ///    byte-identity check against [`hpm_execution_ir::SealedTxEnvelope`].
    /// 4. Atomic `redb` `Durability::Immediate` Journal-Before-Broadcast + [`crate::NonceLease`].
    /// 5. RPC-only `eth_sendRawTransaction` via `hpm-rpc` validated endpoint, verifying the
    ///    returned tx hash matches `keccak256(raw_eip2718)` before updating the journal to
    ///    `Broadcasted`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] on any safety gate, custody, byte-identity, nonce-lease, journal, or
    /// RPC failure.
    pub async fn broadcast_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        signer: &ExecutionSigner,
    ) -> Result<BroadcastReceipt, ExecError> {
        let ticket = verify_broadcast_authorization(auth)?;
        if signer.address() != ticket.sender() {
            return Err(ExecError::SenderMismatch {
                expected: ticket.sender(),
                signer: signer.address(),
            });
        }
        if signer.is_external() {
            return Err(ExecError::ExternalSigningRequired {
                sender: signer.address(),
            });
        }

        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };

        let mut signed_txs: Vec<SignedEip1559Tx> =
            Vec::with_capacity(auth.bundle.transactions.len());
        for sealed in &auth.bundle.transactions {
            let signed_tx = sign_sealed_tx_to_raw_rlp(signer, ticket.chain(), sealed, fees)?;
            signed_txs.push(signed_tx);
        }

        let raw_envelopes: Vec<Bytes> = signed_txs
            .into_iter()
            .map(|item| item.raw_eip2718)
            .collect();

        self.verify_journal_and_submit_raw(auth, ticket, &raw_envelopes)
            .await
    }

    /// Broadcasts externally signed EIP-2718 raw RLP transactions (produced by EIP-1193,
    /// `WalletConnect`, or air-gapped QR wallets) through the IDENTICAL pre-broadcast safety gate,
    /// byte-identity verification against [`hpm_execution_ir::SealedTxEnvelope`], durable `redb`
    /// Journal-Before-Broadcast, and RPC-only `eth_sendRawTransaction` path.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if pre-broadcast authorization fails, transaction count differs, ANY
    /// single signed field disagrees with `SealedTxEnvelope`, signer recovery disagrees with
    /// `bundle.sender`, nonce leasing conflicts, or RPC broadcast fails.
    pub async fn broadcast_externally_signed_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        raw_eip2718_txs: &[Bytes],
    ) -> Result<BroadcastReceipt, ExecError> {
        let ticket = verify_broadcast_authorization(auth)?;
        self.verify_journal_and_submit_raw(auth, ticket, raw_eip2718_txs)
            .await
    }

    async fn verify_journal_and_submit_raw(
        &self,
        auth: &BroadcastAuthorization<'_>,
        ticket: VerifiedExecutionTicket,
        raw_eip2718_txs: &[Bytes],
    ) -> Result<BroadcastReceipt, ExecError> {
        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };
        let verified_hashes = verify_all_signed_envelopes(auth, ticket, raw_eip2718_txs, fees)?;
        let rpc_client = self.tx_client_for(ticket.chain())?;

        // Phase 2: Per-tx Journal-Before-Broadcast (`redb` Immediate durability) -> eth_sendRawTransaction.
        let mut broadcasted = Vec::with_capacity(raw_eip2718_txs.len());
        for (idx, ((sealed, raw_bytes), &expected_tx_hash)) in auth
            .bundle
            .transactions
            .iter()
            .zip(raw_eip2718_txs.iter())
            .zip(verified_hashes.iter())
            .enumerate()
        {
            let tx_index = u32::try_from(idx).map_err(|_| {
                ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded)
            })?;
            let submitted = self
                .journal_and_send_single_tx(
                    rpc_client,
                    ticket,
                    tx_index,
                    sealed,
                    raw_bytes,
                    expected_tx_hash,
                    fees,
                    auth.now_unix_secs,
                )
                .await?;
            broadcasted.push(submitted);
        }

        Ok(BroadcastReceipt {
            execution_id: ticket.execution_id(),
            approval_digest: ticket.approval_digest(),
            chain: ticket.chain(),
            sender: ticket.sender(),
            transactions: broadcasted,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal single-tx journal-and-broadcast helper with explicit typed fields"
    )]
    async fn journal_and_send_single_tx(
        &self,
        rpc_client: &RpcClient,
        ticket: VerifiedExecutionTicket,
        tx_index: u32,
        sealed: &hpm_execution_ir::SealedTxEnvelope,
        raw_bytes: &Bytes,
        expected_tx_hash: B256,
        fees: Eip1559FeeParams,
        now_unix_secs: u64,
    ) -> Result<BroadcastedTx, ExecError> {
        let tx_envelope_hash = sealed.tx_digest(ticket.chain(), ticket.sender());

        let _lease = self
            .journal
            .reserve_nonce_and_journal_tx(ReserveTxRequest {
                execution_id: ticket.execution_id(),
                tx_index,
                chain: ticket.chain(),
                sender: ticket.sender(),
                nonce: sealed.nonce,
                tx_envelope_hash,
                raw_tx_digest: expected_tx_hash,
                max_fee_per_gas: fees.max_fee_per_gas,
                max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                now_unix_secs,
            })?;

        tracing::info!(
            execution_id = %ticket.execution_id(),
            tx_index,
            chain = %ticket.chain(),
            sender = %ticket.sender(),
            nonce = sealed.nonce,
            tx_hash = %expected_tx_hash,
            "journaled ReservedPendingBroadcast; submitting eth_sendRawTransaction"
        );

        let raw_hex_param = AlloyBytes::from(raw_bytes.clone());
        let rpc_tx_hash: B256 = rpc_client
            .request("eth_sendRawTransaction", (raw_hex_param,))
            .await
            .map_err(|e| ExecError::BroadcastFailed {
                chain: ticket.chain(),
                tx_index,
                detail: e.to_string(),
            })?;

        if rpc_tx_hash != expected_tx_hash {
            return Err(ExecError::BroadcastFailed {
                chain: ticket.chain(),
                tx_index,
                detail: format!(
                    "RPC returned mismatched tx_hash {rpc_tx_hash} != expected {expected_tx_hash}"
                ),
            });
        }

        let _entry = self.journal.mark_broadcasted(
            ticket.execution_id(),
            tx_index,
            rpc_tx_hash,
            now_unix_secs,
        )?;

        Ok(BroadcastedTx {
            tx_index,
            nonce: sealed.nonce,
            tx_hash: rpc_tx_hash,
            tx_envelope_hash,
            raw_eip2718: raw_bytes.clone(),
        })
    }

    /// Reconciles a durable journal entry against live canonical chain state via `hpm-rpc`
    /// (`eth_getTransactionReceipt`, `verify_header_canonical`, and `get_transaction_count_pinned`).
    ///
    /// Used after ambiguous RPC timeouts or process crash restarts — NEVER allocates a new nonce
    /// or re-submits blindly.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the journal entry does not exist or RPC queries fail.
    pub async fn reconcile_journal_entry(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, ExecError> {
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("cannot reconcile missing journal entry"),
            });
        };

        if let TxJournalState::Replaced {
            replacement_tx_hash,
            ..
        } = entry.state
        {
            return Ok(ReconciliationOutcome::AlreadyReplaced {
                replacement_tx_hash,
            });
        }

        // If previously Confirmed, check whether the confirmed block hash is still canonical!
        if let TxJournalState::Confirmed {
            tx_hash,
            block_hash,
            block_number,
            execution_status,
        } = entry.state
        {
            let live_header = self
                .erpc
                .fetch_snapshot_header(entry.chain, BlockNumberOrTag::Number(block_number))
                .await?;
            if live_header.block_hash != block_hash {
                let _ =
                    self.journal
                        .mark_reorged(execution_id, tx_index, block_hash, now_unix_secs)?;
                return Ok(ReconciliationOutcome::Reorged {
                    tx_hash,
                    evicted_block_hash: block_hash,
                });
            }
            return Ok(ReconciliationOutcome::Confirmed {
                tx_hash,
                block_hash,
                block_number,
                evm_succeeded: execution_status.is_succeeded(),
            });
        }

        self.reconcile_unconfirmed_entry(&entry, now_unix_secs)
            .await
    }

    async fn reconcile_unconfirmed_entry(
        &self,
        entry: &JournalEntry,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, ExecError> {
        let rpc_client = self.tx_client_for(entry.chain)?;
        let maybe_receipt: Option<TransactionReceipt> = rpc_client
            .request("eth_getTransactionReceipt", (entry.raw_tx_digest,))
            .await
            .map_err(|e| RpcError::RpcCallFailed {
                chain: entry.chain,
                method: "eth_getTransactionReceipt",
                detail: e.to_string(),
            })?;

        if let Some(receipt) = maybe_receipt {
            let (block_hash, block_number) = validate_receipt_identity(&receipt, entry)?;

            let header = self
                .erpc
                .fetch_block_by_hash(entry.chain, block_hash)
                .await?;
            if header.block_number != block_number {
                return Err(ExecError::Rpc(RpcError::ReorgDetected {
                    chain: entry.chain,
                    expected: block_hash,
                    observed: header.block_hash,
                }));
            }
            self.erpc.verify_header_canonical(&header).await?;

            let execution_status = if receipt.status() {
                ReceiptExecutionStatus::Succeeded
            } else {
                ReceiptExecutionStatus::Reverted
            };
            let _ = self.journal.mark_confirmed(
                entry.execution_id,
                entry.tx_index,
                TxConfirmation {
                    tx_hash: entry.raw_tx_digest,
                    block_hash,
                    block_number,
                    execution_status,
                    now_unix_secs,
                },
            )?;

            return Ok(ReconciliationOutcome::Confirmed {
                tx_hash: entry.raw_tx_digest,
                block_hash,
                block_number,
                evm_succeeded: execution_status.is_succeeded(),
            });
        }

        // No receipt found — inspect canonical latest onchain nonce via EIP-1898-pinned header.
        let latest_header = self
            .erpc
            .fetch_snapshot_header(entry.chain, BlockNumberOrTag::Latest)
            .await?;
        let onchain_nonce = self
            .erpc
            .get_transaction_count_pinned(&latest_header, entry.sender)
            .await?;

        if onchain_nonce > entry.nonce {
            Ok(ReconciliationOutcome::NonceConsumedByOtherTx {
                leased_nonce: entry.nonce,
                onchain_nonce,
            })
        } else {
            Ok(ReconciliationOutcome::StillPending {
                leased_nonce: entry.nonce,
                onchain_nonce,
            })
        }
    }

    fn tx_client_for(&self, chain: Chain) -> Result<&RpcClient, ExecError> {
        self.tx_clients
            .get(&chain)
            .ok_or(ExecError::Rpc(RpcError::UnconfiguredChain(chain)))
    }
}

fn validate_receipt_identity(
    receipt: &TransactionReceipt,
    entry: &JournalEntry,
) -> Result<(B256, u64), ExecError> {
    if receipt.transaction_hash != entry.raw_tx_digest {
        return Err(ExecError::BroadcastFailed {
            chain: entry.chain,
            tx_index: entry.tx_index,
            detail: format!(
                "receipt transaction_hash {} disagrees with journaled digest {}",
                receipt.transaction_hash, entry.raw_tx_digest
            ),
        });
    }
    if receipt.from != entry.sender {
        return Err(ExecError::SenderMismatch {
            expected: entry.sender,
            signer: receipt.from,
        });
    }
    let block_hash = receipt
        .block_hash
        .ok_or_else(|| ExecError::BroadcastFailed {
            chain: entry.chain,
            tx_index: entry.tx_index,
            detail: "receipt missing block_hash".to_owned(),
        })?;
    let block_number = receipt
        .block_number
        .ok_or_else(|| ExecError::BroadcastFailed {
            chain: entry.chain,
            tx_index: entry.tx_index,
            detail: "receipt missing block_number".to_owned(),
        })?;
    Ok((block_hash, block_number))
}

fn verify_all_signed_envelopes(
    auth: &BroadcastAuthorization<'_>,
    ticket: VerifiedExecutionTicket,
    raw_eip2718_txs: &[Bytes],
    fees: Eip1559FeeParams,
) -> Result<Vec<B256>, ExecError> {
    if raw_eip2718_txs.len() != auth.bundle.transactions.len() {
        return Err(ExecError::RlpDecodeError(Cow::Owned(format!(
            "signed tx count {} != sealed bundle tx count {}",
            raw_eip2718_txs.len(),
            auth.bundle.transactions.len()
        ))));
    }

    let mut verified_hashes: Vec<B256> = Vec::with_capacity(raw_eip2718_txs.len());
    for (idx, (sealed, raw_bytes)) in auth
        .bundle
        .transactions
        .iter()
        .zip(raw_eip2718_txs.iter())
        .enumerate()
    {
        let tx_index = u32::try_from(idx)
            .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;
        let tx_hash = verify_signed_tx_matches_sealed(
            raw_bytes.as_ref(),
            tx_index,
            ticket.chain(),
            ticket.sender(),
            sealed,
            fees,
        )?;
        verified_hashes.push(tx_hash);
    }
    Ok(verified_hashes)
}
