//! Durable ACID `redb` (`Durability::Immediate`) unsigned signing-intent journal (`NAT-004`).
//!
//! Enforces **zero double-broadcast** (`INV-NAT-06`, `SPEC-17 §2.3.3`) across wallet abandonment,
//! explicit user rejection (`WC 4001`), iOS Jetsam suspension, and Android process death.
//!
//! Strictly zero private keys, zero seeds, and zero signer dependencies (`INV-CLI-06`).

#[cfg(feature = "local-journal")]
use std::path::Path;

use core::fmt;
#[cfg(feature = "local-journal")]
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

use crate::format::{abbreviate_hex_id, is_valid_canonical_b256_hex, is_valid_evm_address};
use crate::model::ExternalSignerTransport;

/// Fixed 32-byte zero-allocation EVM hash (`0x` + 64 lowercase hex in JSON), keeping
/// [`SigningIntentStatus`] strictly `Copy` without adding external dependencies.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct B256(pub [u8; 32]);

impl B256 {
    /// All-zero 32-byte hash (`0x00…00`).
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a [`B256`] from a raw 32-byte array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a `0x`-prefixed or bare 64-hex-character string into a [`B256`].
    #[must_use]
    pub fn from_hex(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if stripped.len() != 64 {
            return None;
        }
        let decoded = hex::decode(stripped).ok()?;
        let arr: [u8; 32] = decoded.as_slice().try_into().ok()?;
        Some(Self(arr))
    }

    /// Borrows the underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats as lowercase `0x`-prefixed 64-hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }
}

impl fmt::Debug for B256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl fmt::Display for B256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl Serialize for B256 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for B256 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).ok_or_else(|| de::Error::custom("expected 32-byte 64-hex B256 string"))
    }
}

/// Shareable, zero-custody Safe co-signer brief enabling async multi-sitting `k`-of-`n` signing
/// (`SPEC-17 §2.3.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoSignerBrief {
    /// Direct Safe app URL or self-hosted review link (zero secrets).
    pub safe_url: String,
    /// Calm plain-English action summary shown before hex hashes.
    pub plain_summary: String,
    /// EIP-712 `safeTxHash` displayed natively by Safe wallets.
    pub safe_tx_hash: String,
    /// EIP-712 domain separator hash (`0x...`).
    pub domain_hash: String,
    /// EIP-712 message hash (`0x...`).
    pub message_hash: String,
    /// Fixed proposed Safe nonce (enables deterministic same-nonce replacement).
    pub fixed_nonce: u64,
    /// Co-signing shelf-life deadline (Unix ms; enforced on-chain via `GuardV2` deadline).
    pub shelf_life_unix_ms: u64,
}

/// Visual chip summarizing one collected Safe owner signature (`●○` pips in UI).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerSignatureChip {
    /// Human-readable signer label (e.g., `"Treasury Key A"`).
    pub label: String,
    /// Abbreviated signer address (`"0x1111…1111"`).
    pub signer_short: String,
    /// Observation timestamp (Unix ms).
    pub signed_at_unix_ms: u64,
}

/// Exact wallet-visible verification fields rendered inside `"What your wallet will show"`.
///
/// External wallets NEVER compute or display HPM's internal BLAKE3 `approval_digest` (`plan_id`).
/// Always display these native fields alongside `plan_id` so operators cross-check authentic
/// wallet prompts (`SPEC-17 §2.3.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-variant wallet-visible verification fingerprint taxonomy"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "wallet_kind", rename_all = "snake_case")]
pub enum WalletVerificationView {
    /// Safe multi-sig contract wallet (`safeTxHash`, `to`, `nonce`, operation label).
    Safe {
        /// EIP-712 `safeTxHash` displayed by Safe Mobile / Safe Web / Ledger clear-signing.
        safe_tx_hash: String,
        /// Abbreviated target contract address (`"0x3333…3333"`).
        to_short: String,
        /// Fixed proposed Safe nonce.
        nonce: u64,
        /// Operation kind label (`"Call"` or `"DelegateCall"`).
        operation_label: String,
    },
    /// Standard EOA wallet (Rabby, `MetaMask`, Rainbow, Frame, Ledger).
    Eoa {
        /// Abbreviated `to` contract address.
        to_short: String,
        /// Fixed EOA transaction nonce.
        nonce: u64,
        /// Formatted native value string (e.g., `"0.0000 ETH"`).
        value_display: String,
        /// Decoded human-readable method signature or name (e.g., `"executeBatch"`).
        method_label: String,
    },
    /// Generic EIP-712 typed-data signature prompt.
    Eip712 {
        /// EIP-712 `domainSeparator` hash (`0x...`).
        domain_hash: String,
        /// EIP-712 `structHash` / message hash (`0x...`).
        message_hash: String,
    },
    /// OS Secure Enclave / `StrongBox` P-256 WebAuthn passkey Safe co-signer.
    Passkey {
        /// Relying party domain identifier (e.g., `"glacier.local"`).
        rp_id: String,
        /// Abbreviated WebAuthn challenge digest derived from `safeTxHash`.
        challenge_short: String,
    },
}

/// Single immutable verified unsigned execution artifact (`P0-03`, `INV-CLI-06`).
///
/// Every wallet verification prompt, clipboard unsigned JSON export, QR payload, and durable
/// signing-journal entry MUST derive strictly from this verified artifact rather than shell-local
/// defaults or certificate metadata. Contains zero private keys or custody material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUnsignedExecution {
    /// Canonical `0x` + 64-hex `ExecutionId` binding exact lowered calldata.
    pub execution_id: String,
    /// Canonical `0x` + 64-hex `approval_digest` (internal HPM approval binding).
    pub approval_digest: String,
    /// Canonical `PlanId` (distinct from `approval_digest` and external wallet hashes).
    pub plan_id: String,
    /// Target EVM chain ID (`1`, `8453`, `10`, `42161`, ...).
    pub chain_id: u64,
    /// Position holder EVM address (`0x` + 40 hex, public only).
    pub holder: String,
    /// Submitter / Safe contract EVM address (`0x` + 40 hex, public only).
    pub submitter: String,
    /// Target contract EVM address (`0x` + 40 hex).
    pub to: String,
    /// Exact leased EOA or Safe transaction nonce.
    pub nonce: u64,
    /// Exact native value in wei (decimal string).
    pub value_wei: String,
    /// Human-readable native value display (e.g., `"0.0000 ETH"`).
    pub value_display: String,
    /// Approved gas limit ceiling.
    pub gas_ceiling: u64,
    /// Approved maximum total fee ceiling in wei (decimal string).
    pub max_fee_ceiling_wei: String,
    /// Exact `keccak256` (`0x` + 64 hex) of the lowered unsigned transaction calldata.
    pub calldata_keccak: String,
    /// Decoded human-readable method name (e.g., `"executeBatch"`, `"execTransaction"`).
    pub method_label: String,
    /// Operation label (`"Call"` or `"DelegateCall"`).
    pub operation_label: String,
    /// Optional authentic EIP-712 `safeTxHash` (`0x` + 64 hex) for Safe multi-sig wallets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_tx_hash: Option<String>,
    /// Optional EIP-712 domain separator hash (`0x` + 64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eip712_domain_hash: Option<String>,
    /// Optional EIP-712 struct/message hash (`0x` + 64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eip712_message_hash: Option<String>,
    /// Optional WebAuthn relying party identifier for Passkey Safe co-signers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_rp_id: Option<String>,
    /// Canonical executable unsigned transaction JSON (EIP-1559 or Safe EIP-712; never cert JSON).
    pub unsigned_payload_json: String,
}

impl VerifiedUnsignedExecution {
    /// Returns `true` iff every mandatory identity, address, hash, and unsigned payload field is
    /// structurally valid and non-empty.
    #[must_use]
    pub fn is_complete_and_valid(&self) -> bool {
        if self.chain_id == 0
            || self.gas_ceiling == 0
            || self.plan_id.trim().is_empty()
            || self.method_label.trim().is_empty()
            || self.operation_label.trim().is_empty()
            || self.unsigned_payload_json.trim().is_empty()
            || self.max_fee_ceiling_wei.trim().is_empty()
            || self.value_wei.trim().is_empty()
        {
            return false;
        }
        if !is_valid_canonical_b256_hex(&self.execution_id)
            || !is_valid_canonical_b256_hex(&self.approval_digest)
            || !is_valid_canonical_b256_hex(&self.calldata_keccak)
        {
            return false;
        }
        if !is_valid_evm_address(&self.holder)
            || !is_valid_evm_address(&self.submitter)
            || !is_valid_evm_address(&self.to)
        {
            return false;
        }
        if let Some(safe_hash) = self.safe_tx_hash.as_deref()
            && !is_valid_canonical_b256_hex(safe_hash)
        {
            return false;
        }
        true
    }

    /// Projects the authentic wallet-visible verification fields directly from this verified
    /// unsigned execution artifact (never substituting HPM's internal BLAKE3 `approval_digest`
    /// for a Safe hash, passkey challenge, or EOA field!).
    #[must_use]
    pub fn derive_wallet_verification(
        &self,
        transport: ExternalSignerTransport,
    ) -> Option<WalletVerificationView> {
        if !self.is_complete_and_valid() {
            return None;
        }
        if transport == ExternalSignerTransport::PasskeySafeCosigner {
            let safe_hash = self.safe_tx_hash.as_deref()?;
            let rp_id = self
                .passkey_rp_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())?;
            return Some(WalletVerificationView::Passkey {
                rp_id: String::from(rp_id),
                challenge_short: abbreviate_hex_id(safe_hash),
            });
        }
        if let Some(safe_hash) = self.safe_tx_hash.as_deref() {
            return Some(WalletVerificationView::Safe {
                safe_tx_hash: String::from(safe_hash),
                to_short: abbreviate_hex_id(&self.to),
                nonce: self.nonce,
                operation_label: String::from(self.operation_label.as_str()),
            });
        }
        if let (Some(domain), Some(message)) = (
            self.eip712_domain_hash.as_deref(),
            self.eip712_message_hash.as_deref(),
        ) && is_valid_canonical_b256_hex(domain)
            && is_valid_canonical_b256_hex(message)
        {
            return Some(WalletVerificationView::Eip712 {
                domain_hash: String::from(domain),
                message_hash: String::from(message),
            });
        }
        Some(WalletVerificationView::Eoa {
            to_short: abbreviate_hex_id(&self.to),
            nonce: self.nonce,
            value_display: String::from(self.value_display.as_str()),
            method_label: String::from(self.method_label.as_str()),
        })
    }

    /// Creates an exact copy without calling `.clone()` (keeps `hpm-app-core` at 0 clones).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            execution_id: String::from(self.execution_id.as_str()),
            approval_digest: String::from(self.approval_digest.as_str()),
            plan_id: String::from(self.plan_id.as_str()),
            chain_id: self.chain_id,
            holder: String::from(self.holder.as_str()),
            submitter: String::from(self.submitter.as_str()),
            to: String::from(self.to.as_str()),
            nonce: self.nonce,
            value_wei: String::from(self.value_wei.as_str()),
            value_display: String::from(self.value_display.as_str()),
            gas_ceiling: self.gas_ceiling,
            max_fee_ceiling_wei: String::from(self.max_fee_ceiling_wei.as_str()),
            calldata_keccak: String::from(self.calldata_keccak.as_str()),
            method_label: String::from(self.method_label.as_str()),
            operation_label: String::from(self.operation_label.as_str()),
            safe_tx_hash: self.safe_tx_hash.as_deref().map(String::from),
            eip712_domain_hash: self.eip712_domain_hash.as_deref().map(String::from),
            eip712_message_hash: self.eip712_message_hash.as_deref().map(String::from),
            passkey_rp_id: self.passkey_rp_id.as_deref().map(String::from),
            unsigned_payload_json: String::from(self.unsigned_payload_json.as_str()),
        }
    }
}

/// `redb` table storing serialized [`SigningIntentRecord`] rows keyed by `intent_id`.
#[cfg(feature = "local-journal")]
const SIGNING_INTENTS_TABLE: TableDefinition<'_, &str, &[u8]> =
    TableDefinition::new("hpm_signing_intents_v1");

/// `redb` metadata table storing durable schema/index version markers for `O(1)` read-only warm
/// open (`NAT-004`).
#[cfg(feature = "local-journal")]
const JOURNAL_META_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("hpm_signing_journal_meta_v1");

/// Key inside [`JOURNAL_META_TABLE`] storing the current initialized journal schema version.
#[cfg(feature = "local-journal")]
const META_SCHEMA_VERSION_KEY: &str = "schema_version";

/// Key inside [`JOURNAL_META_TABLE`] storing the authoritative row count of
/// [`SIGNING_INTENTS_TABLE`] when secondary indexes were last synchronized, so an older v1 writer
/// inserting rows after a rollback is detected in `O(1)` on warm `open()`.
#[cfg(feature = "local-journal")]
const META_INDEXED_INTENT_COUNT_KEY: &str = "indexed_intent_count";

/// Current durable schema version of [`SigningIntentJournal`] (v2 adds `ACTIVE_NONCE_LEASES` and
/// `PENDING_INDEX` secondary tables with automatic one-time backfill from legacy v1 databases).
#[cfg(feature = "local-journal")]
const CURRENT_JOURNAL_SCHEMA_VERSION: u64 = 2;

/// Secondary `redb` index storing `(chain_id, canonical_submitter_hex, nonce, intent_id)` -> `()`
/// for every row where [`SigningIntentStatus::blocks_retry`] is `true`, enforcing single-writer
/// nonce-lease uniqueness in `O(log N)` without lossy collisions even if a migrated v1 database
/// contained multiple blocking rows for the same nonce.
#[cfg(feature = "local-journal")]
const ACTIVE_NONCE_LEASES_TABLE: TableDefinition<'_, (u64, &str, u64, &str), ()> =
    TableDefinition::new("hpm_signing_active_nonce_leases_v2");

/// Secondary `redb` index storing `intent_id` -> `row_fp64(intent_id, raw_json_bytes)` strictly
/// for non-terminal rows where [`SigningIntentStatus::is_pending`] is `true`, enabling
/// `O(K_pending * log N)` boot recovery and `O(K_pending)` same-cardinality rollback drift
/// detection on warm `open()`.
#[cfg(feature = "local-journal")]
const PENDING_INDEX_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("hpm_signing_pending_index_v2");

/// Explicit lifecycle states of an external-wallet unsigned signing intent (`NAT-004`).
///
/// Includes multi-sig `CollectingSignatures` support and plain-English ambiguous reconciliation
/// states (`SPEC-17 §2.3.3`). Note: HPM-side TTL expiry does NOT void a pending prompt inside an
/// external wallet app — on-chain enforcement relies on transaction deadline / `GuardV2`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-double-broadcast signing intent state machine (single-sig + multi-sig)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningIntentStatus {
    /// Prepared and journaled locally prior to launching an external wallet.
    Prepared,
    /// Handed off to an external wallet / QR / `HPM-LINK/1`; awaiting wallet callback or receipt.
    HandedOffToExternalWallet,
    /// Wallet returned a rejection code (e.g., `WC 4001`); still MUST reconcile nonce on-chain
    /// before permitting any retry or re-export!
    WalletRejected,
    /// Actively verifying on-chain nonce / Safe `ExecutionSuccess` status via `erpc`.
    ReconcilingOnChain,
    /// Exact matching transaction verified on-chain (at-most-once terminal success).
    BroadcastConfirmed,
    /// On-chain nonce / Safe logs verified strictly unused after rejection or abandonment; safe
    /// to re-price or retry without double-broadcast risk.
    AbandonedSafeToRetry,
    /// Expired or invalidated (e.g., TTL elapsed or nonce consumed by another transaction).
    Expired,
    /// A new Safe owner signature was just observed (`signed_count` of `threshold`).
    SignatureObserved {
        /// Verified owner signatures observed so far.
        signed_count: u8,
        /// Required Safe threshold (`M` in `M-of-N`).
        threshold: u8,
    },
    /// Multi-sig proposal parked below threshold awaiting additional co-signers (`k < n`).
    CollectingSignatures {
        /// Verified owner signatures collected so far.
        signed_count: u8,
        /// Required Safe threshold (`M` in `M-of-N`).
        threshold: u8,
        /// Co-signing shelf-life deadline (Unix ms).
        shelf_life_unix_ms: u64,
    },
    /// Required multi-sig threshold reached (`signed_count >= threshold`); ready to execute.
    ThresholdMet {
        /// Verified owner signatures collected.
        signed_count: u8,
        /// Required Safe threshold.
        threshold: u8,
    },
    /// Multi-sig co-signing shelf life elapsed before threshold execution.
    ShelfLifeExpired,
    /// Superseded cleanly by a replacement transaction executed at the same nonce.
    SupersededAtNonce,
    /// Explicit on-chain rejection transaction consumed this Safe nonce.
    RejectedOnChain,
    /// RPC node has not answered definitively yet (`"Can't tell yet — waiting on node"`).
    OutcomeUnknownPendingRpc,
    /// A different external transaction consumed the leased nonce.
    NonceConsumedByExternalTx {
        /// Verified 32-byte hash of the conflicting external transaction.
        observed_tx_hash: B256,
    },
    /// Broadcast is waiting in the mempool beyond expected inclusion time.
    BroadcastStuckInMempool {
        /// `true` when post-condition guard & deadline keep holder funds protected.
        is_still_safe: bool,
    },
}

impl SigningIntentStatus {
    /// Returns `true` when this intent still blocks any new export or retry at the same nonce.
    #[must_use]
    pub const fn blocks_retry(self) -> bool {
        matches!(
            self,
            Self::Prepared
                | Self::HandedOffToExternalWallet
                | Self::WalletRejected
                | Self::ReconcilingOnChain
                | Self::BroadcastConfirmed
                | Self::SignatureObserved { .. }
                | Self::CollectingSignatures { .. }
                | Self::ThresholdMet { .. }
                | Self::OutcomeUnknownPendingRpc
                | Self::BroadcastStuckInMempool { .. }
        )
    }

    /// Returns `true` when this intent is non-terminal and should be surfaced in recovery lists.
    #[must_use]
    pub const fn is_pending(self) -> bool {
        matches!(
            self,
            Self::Prepared
                | Self::HandedOffToExternalWallet
                | Self::WalletRejected
                | Self::ReconcilingOnChain
                | Self::SignatureObserved { .. }
                | Self::CollectingSignatures { .. }
                | Self::ThresholdMet { .. }
                | Self::OutcomeUnknownPendingRpc
                | Self::BroadcastStuckInMempool { .. }
        )
    }

    /// Returns `true` ONLY when on-chain verification proved a retry cannot double-broadcast.
    #[must_use]
    pub const fn is_safe_to_retry(self) -> bool {
        matches!(self, Self::AbandonedSafeToRetry)
    }

    /// Returns `true` when an operator may issue an explicit same-nonce Safe replacement/rejection.
    #[must_use]
    pub const fn allows_same_nonce_replacement(self) -> bool {
        matches!(
            self,
            Self::SignatureObserved { .. }
                | Self::CollectingSignatures { .. }
                | Self::ShelfLifeExpired
                | Self::BroadcastStuckInMempool { .. }
        )
    }

    /// Calm plain-English status copy free of raw RPC jargon (`SPEC-17 §2.3.3`).
    #[must_use]
    pub fn plain_english_label(self) -> String {
        match self {
            Self::Prepared => String::from("Prepared — ready to send to wallet"),
            Self::HandedOffToExternalWallet => String::from("Waiting for wallet confirmation"),
            Self::WalletRejected => {
                String::from("Cancelled in wallet — checking nonce before retry")
            }
            Self::ReconcilingOnChain => String::from("Checking transaction status on-chain"),
            Self::BroadcastConfirmed => String::from("Confirmed on-chain"),
            Self::AbandonedSafeToRetry => String::from("Nonce unused — safe to try again"),
            Self::Expired => String::from(
                "Expired — create a fresh quote (also dismiss any prompt still open in your wallet)",
            ),
            Self::SignatureObserved {
                signed_count,
                threshold,
            } => format!("Signature recorded ({signed_count} of {threshold})"),
            Self::CollectingSignatures {
                signed_count,
                threshold,
                ..
            } => format!("Waiting for co-signers ({signed_count} of {threshold} signed)"),
            Self::ThresholdMet {
                signed_count,
                threshold,
            } => format!("Ready to submit ({signed_count} of {threshold} signed)"),
            Self::ShelfLifeExpired => {
                String::from("Co-signing window expired — create a fresh proposal")
            }
            Self::SupersededAtNonce => {
                String::from("Replaced by a newer transaction at this nonce")
            }
            Self::RejectedOnChain => String::from("Rejected on-chain at this nonce"),
            Self::OutcomeUnknownPendingRpc => {
                String::from("Can't tell yet \u{2014} waiting on node")
            }
            Self::NonceConsumedByExternalTx { .. } => {
                String::from("A different transaction used this nonce")
            }
            Self::BroadcastStuckInMempool {
                is_still_safe: true,
            } => String::from("Waiting in mempool \u{2014} funds remain safe"),
            Self::BroadcastStuckInMempool {
                is_still_safe: false,
            } => String::from("Delayed in mempool \u{2014} check deadline or speed up"),
        }
    }
}

/// Durable unsigned signing-intent record persisted BEFORE switching to any external wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningIntentRecord {
    /// Unique intent identifier (e.g., `0x...` digest or deterministic ID).
    pub intent_id: String,
    /// Associated `PlanApproval` run ID.
    pub run_id: String,
    /// Canonical `ExecutionId` binding exact lowered calldata bytes.
    pub execution_id: String,
    /// Full `0x...` `approval_digest`.
    pub approval_digest: String,
    /// Lowercase 6-hex anti-phishing tail for Dynamic Island / live status chip.
    pub approval_digest_short: String,
    /// Target EVM chain ID.
    pub chain_id: u64,
    /// Position holder address (`0x...`, public only).
    pub holder: String,
    /// Transaction submitter / Safe address (`0x...`, public only).
    pub submitter: String,
    /// Leased EOA or Safe nonce.
    pub nonce: u64,
    /// Optional Safe EIP-712 `safeTxHash` when signing for a Safe multi-sig.
    pub safe_tx_hash: Option<String>,
    /// Expected `keccak256` digest (`0x...`) of the unsigned lowered calldata bytes.
    pub expected_calldata_keccak: String,
    /// Approved maximum total fee ceiling in wei (decimal string for lossless cross-language FFI).
    pub max_fee_ceiling_wei: String,
    /// Approved gas limit ceiling.
    pub gas_ceiling: u64,
    /// External zero-custody signer transport used for this handoff.
    pub transport: ExternalSignerTransport,
    /// Human-readable target wallet label (e.g., `"Safe Mobile"`, `"Rabby"`).
    pub wallet_name: String,
    /// Pinned block number when the intent was exported.
    pub exported_at_block: u64,
    /// Creation timestamp (Unix ms).
    pub created_at_unix_ms: u64,
    /// Last state mutation timestamp (Unix ms).
    pub updated_at_unix_ms: u64,
    /// Server-clock-anchored approval expiration timestamp (Unix ms).
    pub expires_at_unix_ms: u64,
    /// Current lifecycle state.
    pub status: SigningIntentStatus,
    /// Verified on-chain transaction hash once observed.
    pub observed_tx_hash: Option<String>,
    /// Human-readable diagnostic or reconciliation note.
    pub last_note: Option<String>,
}

/// Observed transaction mined or pending at the leased EOA nonce via `erpc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedOnChainTx {
    /// Transaction hash (`0x...`).
    pub tx_hash: String,
    /// `keccak256` of the observed transaction calldata (`0x...`).
    pub calldata_keccak: String,
}

/// Observed Safe `ExecutionSuccess` / `ExecutionFailure` log state for `safe_tx_hash` via `erpc`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Safe execution log reconciliation result"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SafeExecutionLog {
    /// RPC log scan has not completed yet — fail closed and block retries.
    Unverified,
    /// Complete RPC log scan since `exported_at_block` confirmed no execution event exists.
    Absent,
    /// `ExecutionSuccess` observed for this `safeTxHash`.
    ExecutionSuccess {
        /// Canonical transaction hash containing `ExecutionSuccess`.
        tx_hash: String,
    },
    /// `ExecutionFailure` observed for this `safeTxHash`.
    ExecutionFailure {
        /// Canonical transaction hash containing `ExecutionFailure`.
        tx_hash: String,
    },
}

/// Account-kind-specific on-chain nonce observation fetched strictly from `erpc` (`ADR-001`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EOA vs Safe nonce reconciliation observation"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "account_kind", rename_all = "snake_case")]
pub enum AccountNonceObservation {
    /// Externally owned account (`eth_getTransactionCount(submitter, pending)` + `find_tx_by_nonce`).
    Eoa {
        /// Pending nonce reported by `erpc`.
        pending_nonce: u64,
        /// Matching transaction found at the leased nonce, if any.
        tx_at_leased_nonce: Option<ObservedOnChainTx>,
    },
    /// Safe multi-sig contract (`safe.nonce()` + `ExecutionSuccess`/`ExecutionFailure` logs).
    Safe {
        /// Current `safe.nonce()` reported by `erpc`.
        safe_nonce: u64,
        /// Verified log query outcome for `safe_tx_hash`.
        execution_log: SafeExecutionLog,
    },
}

/// Optional callback/user feedback from the external wallet app accompanying reconciliation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed external wallet feedback signal"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WalletFeedback {
    /// No terminal callback received (e.g., app returned early or resumed after process kill).
    #[default]
    None,
    /// External wallet returned an explicit rejection (e.g., `WC 4001`).
    Rejected {
        /// Error code (e.g., `4001`).
        code: u32,
        /// Human-readable message.
        reason: String,
    },
    /// Operator confirmed abandoning the external wallet session (or mailbox expired empty).
    Abandoned,
}

/// Input bundle passed to [`reconcile_nonce_observation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceObservation {
    /// Current deterministic clock (Unix ms).
    pub now_unix_ms: u64,
    /// On-chain account nonce & tx/log observation from `erpc`.
    pub account: AccountNonceObservation,
    /// External wallet callback status.
    pub wallet_feedback: WalletFeedback,
}

/// Outcome returned by [`reconcile_nonce_observation`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed deterministic nonce reconciliation verdict"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconciliationOutcome {
    /// Matching transaction already exists on-chain — attached cleanly with zero double-broadcast!
    AttachedExistingBroadcast {
        /// Verified canonical/pending tx hash.
        tx_hash: String,
        /// Explanatory status note.
        note: String,
    },
    /// On-chain status is still ambiguous or pending — retry/re-export remains **blocked**.
    StillPendingReconciliation {
        /// Reason retry is blocked fail-closed.
        reason: String,
    },
    /// Nonce and logs proved strictly unused AND wallet rejected/abandoned — safe to retry!
    SafeToRetry {
        /// Explanatory confirmation note.
        note: String,
    },
    /// Intent expired cleanly with nonce still unused; fresh simulation required.
    ExpiredUnused {
        /// Explanatory note.
        note: String,
    },
    /// Leased nonce was consumed by a *different* transaction (or reverted Safe execution);
    /// abort and re-plan at a new nonce.
    InvalidatedNonceConsumed {
        /// Optional conflicting tx hash.
        conflicting_tx_hash: Option<String>,
        /// Explanatory note.
        note: String,
    },
}

impl ReconciliationOutcome {
    /// Target [`SigningIntentStatus`] implied by this reconciliation outcome.
    #[must_use]
    pub const fn next_status(&self) -> SigningIntentStatus {
        match self {
            Self::AttachedExistingBroadcast { .. } => SigningIntentStatus::BroadcastConfirmed,
            Self::StillPendingReconciliation { .. } => SigningIntentStatus::ReconcilingOnChain,
            Self::SafeToRetry { .. } => SigningIntentStatus::AbandonedSafeToRetry,
            Self::ExpiredUnused { .. } | Self::InvalidatedNonceConsumed { .. } => {
                SigningIntentStatus::Expired
            }
        }
    }

    /// Returns `true` iff a retry/re-export is strictly safe after this observation.
    #[must_use]
    pub const fn allows_retry(&self) -> bool {
        matches!(self, Self::SafeToRetry { .. })
    }

    /// High-resolution plain-English [`SigningIntentStatus`] preserving exact conflict tx hashes
    /// (`NonceConsumedByExternalTx`) and ambiguous node waits (`OutcomeUnknownPendingRpc`).
    #[must_use]
    pub fn detailed_status(&self) -> SigningIntentStatus {
        match self {
            Self::AttachedExistingBroadcast { .. } => SigningIntentStatus::BroadcastConfirmed,
            Self::StillPendingReconciliation { .. } => {
                SigningIntentStatus::OutcomeUnknownPendingRpc
            }
            Self::SafeToRetry { .. } => SigningIntentStatus::AbandonedSafeToRetry,
            Self::ExpiredUnused { .. } => SigningIntentStatus::Expired,
            Self::InvalidatedNonceConsumed {
                conflicting_tx_hash: Some(hex_hash),
                ..
            } => B256::from_hex(hex_hash).map_or(
                SigningIntentStatus::SupersededAtNonce,
                |observed_tx_hash| SigningIntentStatus::NonceConsumedByExternalTx {
                    observed_tx_hash,
                },
            ),
            Self::InvalidatedNonceConsumed {
                conflicting_tx_hash: None,
                ..
            } => SigningIntentStatus::SupersededAtNonce,
        }
    }
}

/// Errors emitted by [`SigningIntentJournal`] operations.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed typed journal error contract (replaces opaque anyhow)"
)]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JournalError {
    /// Underlying `redb` I/O, transaction, or durability error.
    #[error("signing intent journal storage error: {0}")]
    Storage(String),
    /// Serialization or deserialization failure on a journal row.
    #[error("signing intent journal codec error: {0}")]
    Codec(String),
    /// Attempted to create a duplicate `intent_id`.
    #[error("signing intent `{intent_id}` already exists")]
    DuplicateIntent {
        /// Conflicting intent ID.
        intent_id: String,
    },
    /// Requested `intent_id` was not found in the journal.
    #[error("signing intent `{intent_id}` not found")]
    NotFound {
        /// Missing intent ID.
        intent_id: String,
    },
    /// Invalid state transition refused fail-closed.
    #[error("invalid signing intent transition from {from:?} to {to:?}")]
    InvalidTransition {
        /// Existing state.
        from: SigningIntentStatus,
        /// Rejected target state.
        to: SigningIntentStatus,
    },
    /// Retry or duplicate export refused to guarantee zero double-broadcast (`NAT-004`).
    #[error("double-broadcast blocked for intent `{intent_id}`: {reason}")]
    DoubleBroadcastBlocked {
        /// Blocking intent ID.
        intent_id: String,
        /// Fail-closed explanation.
        reason: String,
    },
    /// Input field failed basic sanity validation.
    #[error("invalid signing intent record: {0}")]
    InvalidRecord(String),
}

/// Pure, deterministic reconciliation predicate deciding whether a `SigningIntentRecord` already
/// landed on-chain, remains unverified (retry blocked), expired, or is strictly safe to retry
/// (`NAT-004`).
#[must_use]
pub fn reconcile_nonce_observation(
    record: &SigningIntentRecord,
    obs: &NonceObservation,
) -> ReconciliationOutcome {
    // Already confirmed on-chain: idempotent terminal state, never re-broadcast.
    if record.status == SigningIntentStatus::BroadcastConfirmed {
        let tx_hash = record
            .observed_tx_hash
            .as_deref()
            .map_or_else(|| String::from("0x0"), String::from);
        return ReconciliationOutcome::AttachedExistingBroadcast {
            tx_hash,
            note: String::from("Intent already confirmed on-chain; zero re-broadcast permitted."),
        };
    }

    match &obs.account {
        AccountNonceObservation::Eoa {
            pending_nonce,
            tx_at_leased_nonce,
        } => reconcile_eoa(record, obs, *pending_nonce, tx_at_leased_nonce.as_ref()),
        AccountNonceObservation::Safe {
            safe_nonce,
            execution_log,
        } => reconcile_safe(record, obs, *safe_nonce, execution_log),
    }
}

fn reconcile_eoa(
    record: &SigningIntentRecord,
    obs: &NonceObservation,
    pending_nonce: u64,
    tx_at_leased_nonce: Option<&ObservedOnChainTx>,
) -> ReconciliationOutcome {
    if let Some(tx) = tx_at_leased_nonce {
        if normalized_hex_eq(&tx.calldata_keccak, &record.expected_calldata_keccak) {
            return ReconciliationOutcome::AttachedExistingBroadcast {
                tx_hash: String::from(tx.tx_hash.as_str()),
                note: format!(
                    "Matched existing broadcast at EOA nonce #{} — tracking live tx with zero double-broadcast.",
                    record.nonce
                ),
            };
        }
        return ReconciliationOutcome::InvalidatedNonceConsumed {
            conflicting_tx_hash: Some(String::from(tx.tx_hash.as_str())),
            note: format!(
                "EOA nonce #{} was consumed by a different transaction — abort and re-plan.",
                record.nonce
            ),
        };
    }

    if pending_nonce > record.nonce {
        return ReconciliationOutcome::StillPendingReconciliation {
            reason: format!(
                "Pending EOA nonce ({pending_nonce}) already exceeds leased nonce #{}; retry blocked until tx bytes resolve.",
                record.nonce
            ),
        };
    }

    if pending_nonce < record.nonce {
        return ReconciliationOutcome::StillPendingReconciliation {
            reason: format!(
                "Observed EOA nonce ({pending_nonce}) lags leased nonce #{}; waiting for canonical RPC sync.",
                record.nonce
            ),
        };
    }

    // `pending_nonce == record.nonce` AND `tx_at_leased_nonce.is_none()`.
    if obs.now_unix_ms >= record.expires_at_unix_ms {
        return ReconciliationOutcome::ExpiredUnused {
            note: format!(
                "Approval expired with EOA nonce #{} verified unused; run fresh simulation.",
                record.nonce
            ),
        };
    }

    classify_unused_nonce_feedback(record, &obs.wallet_feedback, "EOA")
}

fn reconcile_safe(
    record: &SigningIntentRecord,
    obs: &NonceObservation,
    safe_nonce: u64,
    execution_log: &SafeExecutionLog,
) -> ReconciliationOutcome {
    match execution_log {
        SafeExecutionLog::ExecutionSuccess { tx_hash } => {
            ReconciliationOutcome::AttachedExistingBroadcast {
                tx_hash: String::from(tx_hash.as_str()),
                note: format!(
                    "Safe ExecutionSuccess verified at nonce #{} — zero double-broadcast.",
                    record.nonce
                ),
            }
        }
        SafeExecutionLog::ExecutionFailure { tx_hash } => {
            ReconciliationOutcome::InvalidatedNonceConsumed {
                conflicting_tx_hash: Some(String::from(tx_hash.as_str())),
                note: format!(
                    "Safe ExecutionFailure observed at nonce #{} — abort and re-plan.",
                    record.nonce
                ),
            }
        }
        SafeExecutionLog::Unverified => ReconciliationOutcome::StillPendingReconciliation {
            reason: String::from(
                "Safe ExecutionSuccess/ExecutionFailure log scan incomplete — retry blocked fail-closed.",
            ),
        },
        SafeExecutionLog::Absent => {
            if safe_nonce > record.nonce {
                return ReconciliationOutcome::InvalidatedNonceConsumed {
                    conflicting_tx_hash: None,
                    note: format!(
                        "Safe nonce ({safe_nonce}) moved past leased nonce #{} via another transaction — abort and re-plan.",
                        record.nonce
                    ),
                };
            }
            if safe_nonce < record.nonce {
                return ReconciliationOutcome::StillPendingReconciliation {
                    reason: format!(
                        "Observed Safe nonce ({safe_nonce}) lags leased nonce #{}; waiting for canonical RPC sync.",
                        record.nonce
                    ),
                };
            }
            if obs.now_unix_ms >= record.expires_at_unix_ms {
                return ReconciliationOutcome::ExpiredUnused {
                    note: format!(
                        "Approval expired with Safe nonce #{} verified unused; run fresh simulation.",
                        record.nonce
                    ),
                };
            }
            classify_unused_nonce_feedback(record, &obs.wallet_feedback, "Safe")
        }
    }
}

fn classify_unused_nonce_feedback(
    record: &SigningIntentRecord,
    feedback: &WalletFeedback,
    account_label: &str,
) -> ReconciliationOutcome {
    let previously_rejected = record.status == SigningIntentStatus::WalletRejected;
    match feedback {
        WalletFeedback::Rejected { code, reason } => ReconciliationOutcome::SafeToRetry {
            note: format!(
                "Wallet rejected (code {code}: {reason}); {account_label} nonce #{} verified unused — safe to retry.",
                record.nonce
            ),
        },
        WalletFeedback::Abandoned => ReconciliationOutcome::SafeToRetry {
            note: format!(
                "External wallet session abandoned; {account_label} nonce #{} verified unused — safe to retry.",
                record.nonce
            ),
        },
        WalletFeedback::None if previously_rejected => ReconciliationOutcome::SafeToRetry {
            note: format!(
                "Prior wallet rejection confirmed; {account_label} nonce #{} verified unused — safe to retry.",
                record.nonce
            ),
        },
        WalletFeedback::None => ReconciliationOutcome::StillPendingReconciliation {
            reason: format!(
                "{account_label} nonce #{} currently unused, but wallet session is still unconfirmed — retry blocked until rejected, abandoned, or expired.",
                record.nonce
            ),
        },
    }
}

/// Applies a [`ReconciliationOutcome`] to a mutable [`SigningIntentRecord`] in place.
pub fn apply_reconciliation_outcome(
    record: &mut SigningIntentRecord,
    outcome: &ReconciliationOutcome,
    now_unix_ms: u64,
) {
    record.status = outcome.next_status();
    record.updated_at_unix_ms = now_unix_ms;
    match outcome {
        ReconciliationOutcome::AttachedExistingBroadcast { tx_hash, note } => {
            record.observed_tx_hash = Some(String::from(tx_hash.as_str()));
            record.last_note = Some(String::from(note.as_str()));
        }
        ReconciliationOutcome::StillPendingReconciliation { reason } => {
            record.last_note = Some(String::from(reason.as_str()));
        }
        ReconciliationOutcome::SafeToRetry { note }
        | ReconciliationOutcome::ExpiredUnused { note } => {
            record.last_note = Some(String::from(note.as_str()));
        }
        ReconciliationOutcome::InvalidatedNonceConsumed {
            conflicting_tx_hash,
            note,
        } => {
            record.observed_tx_hash = conflicting_tx_hash.as_deref().map(String::from);
            record.last_note = Some(String::from(note.as_str()));
        }
    }
}

fn normalized_hex_eq(lhs: &str, rhs: &str) -> bool {
    let a = lhs
        .trim()
        .strip_prefix("0x")
        .or_else(|| lhs.trim().strip_prefix("0X"))
        .unwrap_or_else(|| lhs.trim());
    let b = rhs
        .trim()
        .strip_prefix("0x")
        .or_else(|| rhs.trim().strip_prefix("0X"))
        .unwrap_or_else(|| rhs.trim());
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

#[cfg(feature = "local-journal")]
fn validate_record(record: &SigningIntentRecord) -> Result<(), JournalError> {
    if record.intent_id.trim().is_empty() {
        return Err(JournalError::InvalidRecord(String::from(
            "intent_id must not be empty",
        )));
    }
    if record.execution_id.trim().is_empty() {
        return Err(JournalError::InvalidRecord(String::from(
            "execution_id must not be empty",
        )));
    }
    if record.submitter.trim().is_empty() {
        return Err(JournalError::InvalidRecord(String::from(
            "submitter address must not be empty",
        )));
    }
    if record.expected_calldata_keccak.trim().is_empty() {
        return Err(JournalError::InvalidRecord(String::from(
            "expected_calldata_keccak must not be empty",
        )));
    }
    Ok(())
}

#[cfg(feature = "local-journal")]
fn canonical_submitter_key(submitter: &str) -> String {
    let trimmed = submitter.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

/// Deterministic 64-bit FNV-1a fingerprint over `(intent_id, raw_json_bytes)` used to detect
/// same-cardinality in-place mutations by a rolled-back v1 writer on warm `open()`.
#[cfg(feature = "local-journal")]
fn row_fp64(intent_id: &str, raw_bytes: &[u8]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in intent_id.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(FNV_PRIME);
    for &byte in raw_bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Checks in a single read-only transaction (zero write txn, zero write `fdatasync`) whether `db`
/// already has all primary & secondary tables initialized at [`CURRENT_JOURNAL_SCHEMA_VERSION`]
/// with zero count or pending-row drift from an older v1 writer.
#[cfg(feature = "local-journal")]
fn is_schema_current(db: &Database) -> Result<bool, JournalError> {
    let read_txn = db
        .begin_read()
        .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
    let meta = match read_txn.open_table(JOURNAL_META_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => {
            return Err(JournalError::Storage(format!(
                "open journal meta table failed: {e}"
            )));
        }
    };
    let Some(version_guard) = meta
        .get(META_SCHEMA_VERSION_KEY)
        .map_err(|e| JournalError::Storage(format!("read journal schema_version failed: {e}")))?
    else {
        return Ok(false);
    };
    let stored = version_guard.value();
    if stored > CURRENT_JOURNAL_SCHEMA_VERSION {
        return Err(JournalError::Storage(format!(
            "signing journal schema_version {stored} is newer than supported {CURRENT_JOURNAL_SCHEMA_VERSION}"
        )));
    }
    if stored != CURRENT_JOURNAL_SCHEMA_VERSION {
        return Ok(false);
    }
    let Some(count_guard) = meta
        .get(META_INDEXED_INTENT_COUNT_KEY)
        .map_err(|e| JournalError::Storage(format!("read indexed_intent_count failed: {e}")))?
    else {
        return Ok(false);
    };
    let expected_count = count_guard.value();

    let intents = match read_txn.open_table(SIGNING_INTENTS_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => {
            return Err(JournalError::Storage(format!(
                "open intents table during boot check failed: {e}"
            )));
        }
    };
    match read_txn.open_table(ACTIVE_NONCE_LEASES_TABLE) {
        Ok(_) => {}
        Err(TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => {
            return Err(JournalError::Storage(format!(
                "open active_nonce_leases during boot check failed: {e}"
            )));
        }
    }
    let pending_idx = match read_txn.open_table(PENDING_INDEX_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => {
            return Err(JournalError::Storage(format!(
                "open pending_index during boot check failed: {e}"
            )));
        }
    };

    let actual_count = redb::ReadableTableMetadata::len(&intents)
        .map_err(|e| JournalError::Storage(format!("read intents len failed: {e}")))?;
    if actual_count != expected_count {
        return Ok(false);
    }

    // Verify every pending index entry against its authoritative primary row bytes in O(K_pending)
    // so same-cardinality in-place mutations by a rolled-back v1 writer trigger atomic backfill.
    let pending_iter = pending_idx
        .iter()
        .map_err(|e| JournalError::Storage(format!("pending_index boot iter failed: {e}")))?;
    for entry in pending_iter {
        let (id_guard, fp_guard) = entry
            .map_err(|e| JournalError::Storage(format!("pending_index boot entry failed: {e}")))?;
        let id = id_guard.value();
        let Some(raw) = intents
            .get(id)
            .map_err(|e| JournalError::Storage(format!("intents boot lookup failed: {e}")))?
        else {
            return Ok(false);
        };
        if row_fp64(id, raw.value()) != fp_guard.value() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Finds any blocking intent (optionally excluding `exclude_intent_id`) currently holding a lease
/// on `(chain_id, canon_submitter, nonce)` via an `O(log N)` prefix range scan.
#[cfg(feature = "local-journal")]
fn find_blocking_lease_owner(
    intents: &redb::Table<'_, &str, &[u8]>,
    active_leases: &redb::Table<'_, (u64, &str, u64, &str), ()>,
    chain_id: u64,
    canon_submitter: &str,
    nonce: u64,
    exclude_intent_id: Option<&str>,
) -> Result<Option<(String, SigningIntentStatus)>, JournalError> {
    let range = active_leases
        .range((chain_id, canon_submitter, nonce, "")..)
        .map_err(|e| JournalError::Storage(format!("active_nonce_leases range failed: {e}")))?;
    for entry in range {
        let (key_guard, _) = entry
            .map_err(|e| JournalError::Storage(format!("active_nonce_leases entry failed: {e}")))?;
        let (k_chain, k_sub, k_nonce, k_id) = key_guard.value();
        if k_chain != chain_id || k_nonce != nonce || k_sub != canon_submitter {
            break;
        }
        if exclude_intent_id == Some(k_id) {
            continue;
        }
        if let Some(raw_existing) = intents
            .get(k_id)
            .map_err(|e| JournalError::Storage(format!("get existing lease failed: {e}")))?
        {
            let existing: SigningIntentRecord = serde_json::from_slice(raw_existing.value())
                .map_err(|e| JournalError::Codec(format!("corrupt journal entry: {e}")))?;
            if existing.status.blocks_retry() {
                return Ok(Some((existing.intent_id, existing.status)));
            }
        }
    }
    Ok(None)
}

/// Atomically synchronizes [`ACTIVE_NONCE_LEASES_TABLE`] and [`PENDING_INDEX_TABLE`] for `rec`
/// inside an active `Durability::Immediate` write transaction.
#[cfg(feature = "local-journal")]
fn sync_intent_indexes(
    intents: &redb::Table<'_, &str, &[u8]>,
    active_leases: &mut redb::Table<'_, (u64, &str, u64, &str), ()>,
    pending_idx: &mut redb::Table<'_, &str, u64>,
    rec: &SigningIntentRecord,
    raw_bytes: &[u8],
) -> Result<(), JournalError> {
    if rec.status.is_pending() {
        let fp = row_fp64(rec.intent_id.as_str(), raw_bytes);
        let _ = pending_idx
            .insert(rec.intent_id.as_str(), fp)
            .map_err(|e| JournalError::Storage(format!("pending_index insert failed: {e}")))?;
    } else {
        let _ = pending_idx
            .remove(rec.intent_id.as_str())
            .map_err(|e| JournalError::Storage(format!("pending_index remove failed: {e}")))?;
    }

    let canon_submitter = canonical_submitter_key(&rec.submitter);
    let self_key = (
        rec.chain_id,
        canon_submitter.as_str(),
        rec.nonce,
        rec.intent_id.as_str(),
    );
    let already_owned = active_leases
        .get(self_key)
        .map_err(|e| JournalError::Storage(format!("active_nonce_leases get failed: {e}")))?
        .is_some();

    if rec.status.blocks_retry() {
        if !already_owned
            && let Some((owner, owner_status)) = find_blocking_lease_owner(
                intents,
                active_leases,
                rec.chain_id,
                canon_submitter.as_str(),
                rec.nonce,
                Some(rec.intent_id.as_str()),
            )?
        {
            return Err(JournalError::DoubleBroadcastBlocked {
                intent_id: owner,
                reason: format!(
                    "chain {} submitter {} nonce #{} already locked in state {owner_status:?}; reconcile on-chain before retry",
                    rec.chain_id, rec.submitter, rec.nonce
                ),
            });
        }
        let _ = active_leases.insert(self_key, ()).map_err(|e| {
            JournalError::Storage(format!("active_nonce_leases insert failed: {e}"))
        })?;
    } else if already_owned {
        let _ = active_leases.remove(self_key).map_err(|e| {
            JournalError::Storage(format!("active_nonce_leases remove failed: {e}"))
        })?;
    }
    Ok(())
}

/// Rebuilds [`ACTIVE_NONCE_LEASES_TABLE`] and [`PENDING_INDEX_TABLE`] from every authoritative
/// row in [`SIGNING_INTENTS_TABLE`]. Fails closed on any corrupt JSON row or mismatched row key so
/// recovery never silently drops an active nonce lease.
#[cfg(feature = "local-journal")]
fn backfill_secondary_indexes(
    intents: &redb::Table<'_, &str, &[u8]>,
    active_leases: &mut redb::Table<'_, (u64, &str, u64, &str), ()>,
    pending_idx: &mut redb::Table<'_, &str, u64>,
) -> Result<u64, JournalError> {
    active_leases
        .retain(|_, ()| false)
        .map_err(|e| JournalError::Storage(format!("clear active_nonce_leases failed: {e}")))?;
    pending_idx
        .retain(|_, _| false)
        .map_err(|e| JournalError::Storage(format!("clear pending_index failed: {e}")))?;

    let mut row_count = 0u64;
    let iter = intents
        .iter()
        .map_err(|e| JournalError::Storage(format!("backfill iter failed: {e}")))?;
    for entry in iter {
        let (raw_key, raw_val) =
            entry.map_err(|e| JournalError::Storage(format!("backfill entry failed: {e}")))?;
        let key_id = raw_key.value();
        let raw_bytes = raw_val.value();
        let rec: SigningIntentRecord = serde_json::from_slice(raw_bytes).map_err(|e| {
            JournalError::Codec(format!("corrupt journal entry during backfill: {e}"))
        })?;
        if rec.intent_id != key_id {
            return Err(JournalError::Codec(format!(
                "corrupt journal row key `{key_id}` does not match payload intent_id `{}`",
                rec.intent_id
            )));
        }
        row_count = row_count.saturating_add(1);
        if rec.status.is_pending() {
            let fp = row_fp64(rec.intent_id.as_str(), raw_bytes);
            let _ = pending_idx
                .insert(rec.intent_id.as_str(), fp)
                .map_err(|e| {
                    JournalError::Storage(format!("backfill pending insert failed: {e}"))
                })?;
        }
        if rec.status.blocks_retry() {
            let canon_submitter = canonical_submitter_key(&rec.submitter);
            let lease_key = (
                rec.chain_id,
                canon_submitter.as_str(),
                rec.nonce,
                rec.intent_id.as_str(),
            );
            let _ = active_leases
                .insert(lease_key, ())
                .map_err(|e| JournalError::Storage(format!("backfill lease insert failed: {e}")))?;
        }
    }
    Ok(row_count)
}

#[cfg(feature = "local-journal")]
#[derive(Deserialize)]
struct IntentRawHeader<'a> {
    #[serde(borrow)]
    intent_id: std::borrow::Cow<'a, str>,
    created_at_unix_ms: u64,
    status: SigningIntentStatus,
}

#[cfg(feature = "local-journal")]
#[derive(Clone, Copy)]
struct RawIntentSlice {
    created_at_unix_ms: u64,
    raw_start: usize,
    raw_len: usize,
    id_start: usize,
    id_len: usize,
}

#[cfg(feature = "local-journal")]
fn validate_raw_intent_header(
    raw_bytes: &[u8],
) -> Result<(&str, IntentRawHeader<'_>), JournalError> {
    let raw_str = core::str::from_utf8(raw_bytes)
        .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
    let header: IntentRawHeader<'_> = serde_json::from_str(raw_str)
        .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
    Ok((raw_str, header))
}

#[cfg(feature = "local-journal")]
fn wrap_single_raw_json_array(raw_str: &str) -> String {
    let mut out = String::with_capacity(raw_str.len().saturating_add(2));
    out.push('[');
    out.push_str(raw_str);
    out.push(']');
    out
}

#[cfg(feature = "local-journal")]
struct RawIntentJsonCollector {
    entries: Vec<RawIntentSlice>,
    raw_arena: String,
    id_arena: String,
}

#[cfg(feature = "local-journal")]
impl RawIntentJsonCollector {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            raw_arena: String::with_capacity(cap.saturating_mul(960)),
            id_arena: String::with_capacity(cap.saturating_mul(24)),
        }
    }

    fn push(&mut self, raw_str: &str, created_at_unix_ms: u64, intent_id: &str) {
        let raw_start = self.raw_arena.len();
        self.raw_arena.push_str(raw_str);
        let id_start = self.id_arena.len();
        self.id_arena.push_str(intent_id);
        self.entries.push(RawIntentSlice {
            created_at_unix_ms,
            raw_start,
            raw_len: raw_str.len(),
            id_start,
            id_len: intent_id.len(),
        });
    }

    fn finish_sorted_json_array(mut self) -> String {
        if self.entries.is_empty() {
            return String::from("[]");
        }
        let id_arena = &self.id_arena;
        self.entries.sort_by(|a, b| {
            let id_a = id_arena
                .get(a.id_start..a.id_start.saturating_add(a.id_len))
                .unwrap_or("");
            let id_b = id_arena
                .get(b.id_start..b.id_start.saturating_add(b.id_len))
                .unwrap_or("");
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| id_a.cmp(id_b))
        });

        let total_len = self
            .raw_arena
            .len()
            .saturating_add(self.entries.len())
            .saturating_add(1);
        let mut out = String::with_capacity(total_len);
        out.push('[');
        for (idx, item) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            if let Some(slice) = self
                .raw_arena
                .get(item.raw_start..item.raw_start.saturating_add(item.raw_len))
            {
                out.push_str(slice);
            }
        }
        out.push(']');
        out
    }
}

/// Durable ACID `redb` (`Durability::Immediate`) store tracking unsigned external-wallet signing
/// intents (`NAT-004`).
///
/// Every write commits with `Durability::Immediate` (fsync before returning) so an OS process kill
/// or Jetsam eviction immediately after handoff never loses the active nonce lease.
#[cfg(feature = "local-journal")]
#[derive(Debug)]
pub struct SigningIntentJournal {
    db: Database,
}

#[cfg(feature = "local-journal")]
impl SigningIntentJournal {
    /// Opens or creates a durable `redb` signing-intent journal at `path`.
    ///
    /// Existing up-to-date journals open strictly via a single read-only schema check (zero write
    /// transaction). Fresh databases and legacy pre-index v1 databases initialize and backfill
    /// secondary indexes once atomically with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] if `redb` fails to open, create, or fsync the schema table.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let db = Database::create(path.as_ref())
            .map_err(|e| JournalError::Storage(format!("failed opening journal redb: {e}")))?;
        if is_schema_current(&db)? {
            return Ok(Self { db });
        }
        let mut write_txn = db
            .begin_write()
            .map_err(|e| JournalError::Storage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| JournalError::Storage(format!("set_durability failed: {e}")))?;
        {
            let intents = write_txn
                .open_table(SIGNING_INTENTS_TABLE)
                .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
            let mut active_leases =
                write_txn
                    .open_table(ACTIVE_NONCE_LEASES_TABLE)
                    .map_err(|e| {
                        JournalError::Storage(format!("open active_nonce_leases failed: {e}"))
                    })?;
            let mut pending_idx = write_txn
                .open_table(PENDING_INDEX_TABLE)
                .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
            let mut meta = write_txn
                .open_table(JOURNAL_META_TABLE)
                .map_err(|e| JournalError::Storage(format!("open journal_meta failed: {e}")))?;
            let row_count =
                backfill_secondary_indexes(&intents, &mut active_leases, &mut pending_idx)?;
            let _ = meta
                .insert(META_SCHEMA_VERSION_KEY, CURRENT_JOURNAL_SCHEMA_VERSION)
                .map_err(|e| JournalError::Storage(format!("write schema_version failed: {e}")))?;
            let _ = meta
                .insert(META_INDEXED_INTENT_COUNT_KEY, row_count)
                .map_err(|e| {
                    JournalError::Storage(format!("write indexed_intent_count failed: {e}"))
                })?;
        }
        write_txn
            .commit()
            .map_err(|e| JournalError::Storage(format!("initial commit failed: {e}")))?;
        Ok(Self { db })
    }

    fn begin_immediate_write(&self) -> Result<redb::WriteTransaction, JournalError> {
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| JournalError::Storage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| JournalError::Storage(format!("set_durability failed: {e}")))?;
        Ok(write_txn)
    }

    /// Persists a newly prepared unsigned signing intent atomically with `Durability::Immediate`.
    ///
    /// Fails closed with [`JournalError::DoubleBroadcastBlocked`] if any other intent for the same
    /// `(chain_id, submitter, nonce)` is still in a blocking state (`Prepared`,
    /// `HandedOffToExternalWallet`, `WalletRejected`, `ReconcilingOnChain`, or
    /// `BroadcastConfirmed`).
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] on validation failure, duplicate ID, active nonce conflict, or I/O error.
    pub fn record_prepared(
        &self,
        mut record: SigningIntentRecord,
    ) -> Result<SigningIntentRecord, JournalError> {
        validate_record(&record)?;
        record.status = SigningIntentStatus::Prepared;

        let write_txn = self.begin_immediate_write()?;
        {
            let mut table = write_txn
                .open_table(SIGNING_INTENTS_TABLE)
                .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
            let mut active_leases =
                write_txn
                    .open_table(ACTIVE_NONCE_LEASES_TABLE)
                    .map_err(|e| {
                        JournalError::Storage(format!("open active_nonce_leases failed: {e}"))
                    })?;
            let mut pending_idx = write_txn
                .open_table(PENDING_INDEX_TABLE)
                .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
            let mut meta = write_txn
                .open_table(JOURNAL_META_TABLE)
                .map_err(|e| JournalError::Storage(format!("open journal_meta failed: {e}")))?;

            if table
                .get(record.intent_id.as_str())
                .map_err(|e| JournalError::Storage(format!("get failed: {e}")))?
                .is_some()
            {
                return Err(JournalError::DuplicateIntent {
                    intent_id: record.intent_id,
                });
            }

            // Enforce single unverified intent per `(chain_id, submitter, nonce)` atomically in
            // O(log N) via `ACTIVE_NONCE_LEASES_TABLE`.
            let canon_submitter = canonical_submitter_key(&record.submitter);
            if let Some((existing_id, existing_status)) = find_blocking_lease_owner(
                &table,
                &active_leases,
                record.chain_id,
                canon_submitter.as_str(),
                record.nonce,
                None,
            )? {
                return Err(JournalError::DoubleBroadcastBlocked {
                    intent_id: existing_id,
                    reason: format!(
                        "chain {} submitter {} nonce #{} already locked in state {existing_status:?}; reconcile on-chain before retry",
                        record.chain_id, record.submitter, record.nonce
                    ),
                });
            }

            let encoded = serde_json::to_vec(&record)
                .map_err(|e| JournalError::Codec(format!("encode failed: {e}")))?;
            let _ = table
                .insert(record.intent_id.as_str(), encoded.as_slice())
                .map_err(|e| JournalError::Storage(format!("insert failed: {e}")))?;
            let lease_key = (
                record.chain_id,
                canon_submitter.as_str(),
                record.nonce,
                record.intent_id.as_str(),
            );
            let _ = active_leases.insert(lease_key, ()).map_err(|e| {
                JournalError::Storage(format!("active_nonce_leases insert failed: {e}"))
            })?;
            let fp = row_fp64(record.intent_id.as_str(), encoded.as_slice());
            let _ = pending_idx
                .insert(record.intent_id.as_str(), fp)
                .map_err(|e| JournalError::Storage(format!("pending_index insert failed: {e}")))?;
            let new_count = redb::ReadableTableMetadata::len(&table)
                .map_err(|e| JournalError::Storage(format!("intents len failed: {e}")))?;
            let _ = meta
                .insert(META_INDEXED_INTENT_COUNT_KEY, new_count)
                .map_err(|e| {
                    JournalError::Storage(format!("write indexed_intent_count failed: {e}"))
                })?;
        }
        write_txn
            .commit()
            .map_err(|e| JournalError::Storage(format!("commit failed: {e}")))?;
        Ok(record)
    }

    /// Transitions a `Prepared` intent to `HandedOffToExternalWallet` with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::NotFound`] or [`JournalError::InvalidTransition`] if not `Prepared`.
    pub fn record_handoff(
        &self,
        intent_id: &str,
        now_unix_ms: u64,
    ) -> Result<SigningIntentRecord, JournalError> {
        self.update_intent(intent_id, |rec| {
            if rec.status != SigningIntentStatus::Prepared {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: SigningIntentStatus::HandedOffToExternalWallet,
                });
            }
            rec.status = SigningIntentStatus::HandedOffToExternalWallet;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(format!(
                "Handed off to {} via {}.",
                rec.wallet_name,
                rec.transport.display_name()
            ));
            Ok(())
        })
    }

    /// Records an external wallet rejection (`WalletRejected`). Note that retries remain **blocked**
    /// until [`Self::reconcile_nonce_observation`] verifies on-chain that the nonce is unused!
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if the intent is missing or already terminal (`BroadcastConfirmed`).
    pub fn record_wallet_rejected(
        &self,
        intent_id: &str,
        now_unix_ms: u64,
        reason: &str,
    ) -> Result<SigningIntentRecord, JournalError> {
        self.update_intent(intent_id, |rec| {
            if !matches!(
                rec.status,
                SigningIntentStatus::HandedOffToExternalWallet
                    | SigningIntentStatus::ReconcilingOnChain
            ) {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: SigningIntentStatus::WalletRejected,
                });
            }
            rec.status = SigningIntentStatus::WalletRejected;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(format!(
                "Wallet rejected ({reason}); awaiting on-chain nonce reconciliation before retry."
            ));
            Ok(())
        })
    }

    /// Moves an active intent into `ReconcilingOnChain` (e.g., on foreground return or cold restart).
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if missing or already terminal.
    pub fn begin_reconciliation(
        &self,
        intent_id: &str,
        now_unix_ms: u64,
    ) -> Result<SigningIntentRecord, JournalError> {
        self.update_intent(intent_id, |rec| {
            if !matches!(
                rec.status,
                SigningIntentStatus::Prepared
                    | SigningIntentStatus::HandedOffToExternalWallet
                    | SigningIntentStatus::WalletRejected
                    | SigningIntentStatus::ReconcilingOnChain
            ) {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: SigningIntentStatus::ReconcilingOnChain,
                });
            }
            rec.status = SigningIntentStatus::ReconcilingOnChain;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(String::from(
                "Reconciling on-chain nonce / Safe execution status via eRPC.",
            ));
            Ok(())
        })
    }

    /// Atomically evaluates [`reconcile_nonce_observation`] and persists the resulting state with
    /// `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::NotFound`] or storage/codec errors.
    pub fn reconcile_nonce_observation(
        &self,
        intent_id: &str,
        obs: &NonceObservation,
    ) -> Result<(SigningIntentRecord, ReconciliationOutcome), JournalError> {
        let write_txn = self.begin_immediate_write()?;
        let (record, outcome) = {
            let mut table = write_txn
                .open_table(SIGNING_INTENTS_TABLE)
                .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
            let mut active_leases =
                write_txn
                    .open_table(ACTIVE_NONCE_LEASES_TABLE)
                    .map_err(|e| {
                        JournalError::Storage(format!("open active_nonce_leases failed: {e}"))
                    })?;
            let mut pending_idx = write_txn
                .open_table(PENDING_INDEX_TABLE)
                .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
            let raw = table
                .get(intent_id)
                .map_err(|e| JournalError::Storage(format!("get failed: {e}")))?
                .ok_or_else(|| JournalError::NotFound {
                    intent_id: String::from(intent_id),
                })?;
            let mut rec: SigningIntentRecord = serde_json::from_slice(raw.value())
                .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
            drop(raw);

            let outcome = reconcile_nonce_observation(&rec, obs);
            apply_reconciliation_outcome(&mut rec, &outcome, obs.now_unix_ms);

            let encoded = serde_json::to_vec(&rec)
                .map_err(|e| JournalError::Codec(format!("encode failed: {e}")))?;
            let _ = table
                .insert(intent_id, encoded.as_slice())
                .map_err(|e| JournalError::Storage(format!("insert failed: {e}")))?;
            sync_intent_indexes(
                &table,
                &mut active_leases,
                &mut pending_idx,
                &rec,
                encoded.as_slice(),
            )?;
            (rec, outcome)
        };
        write_txn
            .commit()
            .map_err(|e| JournalError::Storage(format!("commit failed: {e}")))?;
        Ok((record, outcome))
    }

    /// Moves a multi-sig intent into [`SigningIntentStatus::CollectingSignatures`] (`k < n`) or
    /// [`SigningIntentStatus::ThresholdMet`] (`k >= n`) with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::InvalidTransition`] if the intent is terminal or `threshold == 0`.
    pub fn record_multisig_progress(
        &self,
        intent_id: &str,
        signed_count: u8,
        threshold: u8,
        shelf_life_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SigningIntentRecord, JournalError> {
        if threshold == 0 {
            return Err(JournalError::InvalidRecord(String::from(
                "multi-sig threshold must be >= 1",
            )));
        }
        let target = if signed_count >= threshold {
            SigningIntentStatus::ThresholdMet {
                signed_count,
                threshold,
            }
        } else {
            SigningIntentStatus::CollectingSignatures {
                signed_count,
                threshold,
                shelf_life_unix_ms,
            }
        };
        self.update_intent(intent_id, |rec| {
            if !rec.status.is_pending() {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: target,
                });
            }
            rec.status = target;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(target.plain_english_label());
            Ok(())
        })
    }

    /// Marks an intent with a specific plain-English ambiguous or multi-sig lifecycle status
    /// (refused if already confirmed on-chain!).
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::InvalidTransition`] if already [`SigningIntentStatus::BroadcastConfirmed`].
    pub fn set_status_note(
        &self,
        intent_id: &str,
        target: SigningIntentStatus,
        now_unix_ms: u64,
    ) -> Result<SigningIntentRecord, JournalError> {
        self.update_intent(intent_id, |rec| {
            if rec.status == SigningIntentStatus::BroadcastConfirmed {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: target,
                });
            }
            rec.status = target;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(target.plain_english_label());
            Ok(())
        })
    }

    /// Marks an intent explicitly as `Expired` (refused if already `BroadcastConfirmed`).
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if missing or already confirmed on-chain.
    pub fn mark_expired(
        &self,
        intent_id: &str,
        now_unix_ms: u64,
        reason: &str,
    ) -> Result<SigningIntentRecord, JournalError> {
        self.update_intent(intent_id, |rec| {
            if rec.status == SigningIntentStatus::BroadcastConfirmed {
                return Err(JournalError::InvalidTransition {
                    from: rec.status,
                    to: SigningIntentStatus::Expired,
                });
            }
            rec.status = SigningIntentStatus::Expired;
            rec.updated_at_unix_ms = now_unix_ms;
            rec.last_note = Some(String::from(reason));
            Ok(())
        })
    }

    /// Verifies fail-closed whether `intent_id` is safe to retry / re-export.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::DoubleBroadcastBlocked`] whenever the intent is still in any
    /// unverified or already-broadcast state.
    pub fn assert_safe_to_retry(&self, intent_id: &str) -> Result<(), JournalError> {
        let Some(rec) = self.get_intent(intent_id)? else {
            return Err(JournalError::NotFound {
                intent_id: String::from(intent_id),
            });
        };
        if rec.status.is_safe_to_retry() {
            Ok(())
        } else {
            Err(JournalError::DoubleBroadcastBlocked {
                intent_id: rec.intent_id,
                reason: format!(
                    "intent is in state {:?}; only AbandonedSafeToRetry permits retrying nonce #{}",
                    rec.status, rec.nonce
                ),
            })
        }
    }

    /// Fetches a single [`SigningIntentRecord`] by `intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read failure.
    pub fn get_intent(&self, intent_id: &str) -> Result<Option<SigningIntentRecord>, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let Some(raw) = table
            .get(intent_id)
            .map_err(|e| JournalError::Storage(format!("get failed: {e}")))?
        else {
            return Ok(None);
        };
        let rec = serde_json::from_slice(raw.value())
            .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
        Ok(Some(rec))
    }

    /// Lists all pending (non-terminal) signing intents ordered by `(created_at_unix_ms, intent_id)`
    /// ascending in `O(K_pending * log N)` via `PENDING_INDEX_TABLE`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read failure.
    pub fn list_pending_intents(&self) -> Result<Vec<SigningIntentRecord>, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let pending_idx = read_txn
            .open_table(PENDING_INDEX_TABLE)
            .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
        let pending_len = usize::try_from(
            redb::ReadableTableMetadata::len(&pending_idx)
                .map_err(|e| JournalError::Storage(format!("pending_index len failed: {e}")))?,
        )
        .unwrap_or(0);
        if pending_len == 0 {
            return Ok(Vec::new());
        }
        let iter = pending_idx
            .iter()
            .map_err(|e| JournalError::Storage(format!("pending_index iter failed: {e}")))?;
        let mut out = Vec::with_capacity(pending_len);
        for entry in iter {
            let (id_guard, _) = entry
                .map_err(|e| JournalError::Storage(format!("pending_index entry failed: {e}")))?;
            if let Some(raw) = table
                .get(id_guard.value())
                .map_err(|e| JournalError::Storage(format!("get pending intent failed: {e}")))?
            {
                let rec: SigningIntentRecord = serde_json::from_slice(raw.value())
                    .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
                if rec.status.is_pending() {
                    out.push(rec);
                }
            }
        }
        out.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
        });
        Ok(out)
    }

    /// Lists every persisted signing intent ordered deterministically by `(created_at_unix_ms, intent_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read failure.
    pub fn list_all_intents(&self) -> Result<Vec<SigningIntentRecord>, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let table_len = usize::try_from(
            redb::ReadableTableMetadata::len(&table)
                .map_err(|e| JournalError::Storage(format!("table len failed: {e}")))?,
        )
        .unwrap_or(0);
        let iter = table
            .iter()
            .map_err(|e| JournalError::Storage(format!("iter failed: {e}")))?;
        let mut out = Vec::with_capacity(table_len);
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| JournalError::Storage(format!("iter entry failed: {e}")))?;
            let rec: SigningIntentRecord = serde_json::from_slice(val.value())
                .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
            out.push(rec);
        }
        out.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
        });
        Ok(out)
    }

    /// Fetches a single persisted [`SigningIntentRecord`] as its stored compact JSON string without
    /// deserializing and re-serializing every field, or `None` if absent.
    ///
    /// Every row persisted by [`SigningIntentJournal`] is encoded via `serde_json::to_vec`, so the
    /// stored bytes match `serde_json::to_string(&record)` byte-for-byte. Validates UTF-8 and full
    /// JSON syntax fail-closed in a single zero-allocation pass (borrowing `intent_id` and skipping
    /// all other fields via [`de::IgnoredAny`]) before returning the raw compact JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read or corruption failure.
    pub fn get_intent_raw_json(&self, intent_id: &str) -> Result<Option<String>, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let Some(raw) = table
            .get(intent_id)
            .map_err(|e| JournalError::Storage(format!("get failed: {e}")))?
        else {
            return Ok(None);
        };
        let (raw_str, header) = validate_raw_intent_header(raw.value())?;
        let _ = (header.intent_id, header.created_at_unix_ms, header.status);
        Ok(Some(String::from(raw_str)))
    }

    /// Lists all pending (non-terminal) signing intents directly as a compact JSON array ordered
    /// deterministically by `(created_at_unix_ms, intent_id)` in `O(K_pending * log N)` via
    /// [`PENDING_INDEX_TABLE`], never reading or parsing terminal historical rows.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read or corruption failure.
    pub fn list_pending_intents_raw_json(&self) -> Result<String, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let pending_idx = read_txn
            .open_table(PENDING_INDEX_TABLE)
            .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
        let pending_len = usize::try_from(
            redb::ReadableTableMetadata::len(&pending_idx)
                .map_err(|e| JournalError::Storage(format!("pending_index len failed: {e}")))?,
        )
        .unwrap_or(0);
        if pending_len == 0 {
            return Ok(String::from("[]"));
        }

        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let mut iter = pending_idx
            .iter()
            .map_err(|e| JournalError::Storage(format!("pending_index iter failed: {e}")))?;

        if pending_len == 1 {
            if let Some(entry) = iter.next() {
                let (id_guard, _) = entry.map_err(|e| {
                    JournalError::Storage(format!("pending_index entry failed: {e}"))
                })?;
                if let Some(raw) = table
                    .get(id_guard.value())
                    .map_err(|e| JournalError::Storage(format!("get pending intent failed: {e}")))?
                {
                    let (raw_str, header) = validate_raw_intent_header(raw.value())?;
                    if header.status.is_pending() {
                        return Ok(wrap_single_raw_json_array(raw_str));
                    }
                }
            }
            return Ok(String::from("[]"));
        }

        let mut collector = RawIntentJsonCollector::with_capacity(pending_len);
        for entry in iter {
            let (id_guard, _) = entry
                .map_err(|e| JournalError::Storage(format!("pending_index entry failed: {e}")))?;
            if let Some(raw) = table
                .get(id_guard.value())
                .map_err(|e| JournalError::Storage(format!("get pending intent failed: {e}")))?
            {
                let (raw_str, header) = validate_raw_intent_header(raw.value())?;
                if header.status.is_pending() {
                    collector.push(
                        raw_str,
                        header.created_at_unix_ms,
                        header.intent_id.as_ref(),
                    );
                }
            }
        }
        Ok(collector.finish_sorted_json_array())
    }

    /// Lists every persisted signing intent directly as a compact JSON array ordered
    /// deterministically by `(created_at_unix_ms, intent_id)` without full struct round-trip
    /// deserialization/re-serialization.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError::Storage`] or [`JournalError::Codec`] on read or corruption failure.
    pub fn list_all_intents_raw_json(&self) -> Result<String, JournalError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| JournalError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(SIGNING_INTENTS_TABLE)
            .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
        let table_len = usize::try_from(
            redb::ReadableTableMetadata::len(&table)
                .map_err(|e| JournalError::Storage(format!("table len failed: {e}")))?,
        )
        .unwrap_or(0);
        if table_len == 0 {
            return Ok(String::from("[]"));
        }

        let mut iter = table
            .iter()
            .map_err(|e| JournalError::Storage(format!("iter failed: {e}")))?;
        if table_len == 1 {
            if let Some(entry) = iter.next() {
                let (_, val) =
                    entry.map_err(|e| JournalError::Storage(format!("iter entry failed: {e}")))?;
                let (raw_str, _) = validate_raw_intent_header(val.value())?;
                return Ok(wrap_single_raw_json_array(raw_str));
            }
            return Ok(String::from("[]"));
        }

        let mut collector = RawIntentJsonCollector::with_capacity(table_len);
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| JournalError::Storage(format!("iter entry failed: {e}")))?;
            let (raw_str, header) = validate_raw_intent_header(val.value())?;
            collector.push(
                raw_str,
                header.created_at_unix_ms,
                header.intent_id.as_ref(),
            );
        }
        Ok(collector.finish_sorted_json_array())
    }

    fn update_intent<F>(
        &self,
        intent_id: &str,
        mutate: F,
    ) -> Result<SigningIntentRecord, JournalError>
    where
        F: FnOnce(&mut SigningIntentRecord) -> Result<(), JournalError>,
    {
        let write_txn = self.begin_immediate_write()?;
        let rec = {
            let mut table = write_txn
                .open_table(SIGNING_INTENTS_TABLE)
                .map_err(|e| JournalError::Storage(format!("open table failed: {e}")))?;
            let mut active_leases =
                write_txn
                    .open_table(ACTIVE_NONCE_LEASES_TABLE)
                    .map_err(|e| {
                        JournalError::Storage(format!("open active_nonce_leases failed: {e}"))
                    })?;
            let mut pending_idx = write_txn
                .open_table(PENDING_INDEX_TABLE)
                .map_err(|e| JournalError::Storage(format!("open pending_index failed: {e}")))?;
            let raw = table
                .get(intent_id)
                .map_err(|e| JournalError::Storage(format!("get failed: {e}")))?
                .ok_or_else(|| JournalError::NotFound {
                    intent_id: String::from(intent_id),
                })?;
            let mut rec: SigningIntentRecord = serde_json::from_slice(raw.value())
                .map_err(|e| JournalError::Codec(format!("decode failed: {e}")))?;
            drop(raw);

            mutate(&mut rec)?;

            let encoded = serde_json::to_vec(&rec)
                .map_err(|e| JournalError::Codec(format!("encode failed: {e}")))?;
            let _ = table
                .insert(intent_id, encoded.as_slice())
                .map_err(|e| JournalError::Storage(format!("insert failed: {e}")))?;
            sync_intent_indexes(
                &table,
                &mut active_leases,
                &mut pending_idx,
                &rec,
                encoded.as_slice(),
            )?;
            rec
        };
        write_txn
            .commit()
            .map_err(|e| JournalError::Storage(format!("commit failed: {e}")))?;
        Ok(rec)
    }
}

#[cfg(all(test, feature = "local-journal"))]
mod journal_index_tests {
    use super::*;

    fn sample_record(
        intent_id: &str,
        submitter: &str,
        nonce: u64,
        status: SigningIntentStatus,
    ) -> SigningIntentRecord {
        SigningIntentRecord {
            intent_id: String::from(intent_id),
            run_id: String::from("run_idx_test"),
            execution_id: String::from(
                "0x1111111111111111111111111111111111111111111111111111111111111111",
            ),
            approval_digest: String::from(
                "0x2222222222222222222222222222222222222222222222222222222222222222",
            ),
            approval_digest_short: String::from("222222"),
            chain_id: 8453,
            holder: String::from("0x1111111111111111111111111111111111111111"),
            submitter: String::from(submitter),
            nonce,
            safe_tx_hash: None,
            expected_calldata_keccak: String::from(
                "0x3333333333333333333333333333333333333333333333333333333333333333",
            ),
            max_fee_ceiling_wei: String::from("5000000000000000"),
            gas_ceiling: 300_000,
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Rabby"),
            exported_at_block: 100,
            created_at_unix_ms: 1_700_000_000_000 + nonce,
            updated_at_unix_ms: 1_700_000_000_000 + nonce,
            expires_at_unix_ms: 1_700_000_900_000,
            status,
            observed_tx_hash: None,
            last_note: None,
        }
    }

    #[test]
    fn legacy_v1_db_backfills_secondary_indexes_and_warm_reopen_is_current() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("legacy_v1.redb");
        let submitter_mixed = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
        let submitter_lower = "0xabcdef0123456789abcdef0123456789abcdef01";

        // Create a genuine legacy v1 database with ONLY `hpm_signing_intents_v1`.
        {
            let db = Database::create(&path).expect("raw create");
            let wtxn = db.begin_write().expect("begin write");
            {
                let mut tbl = wtxn.open_table(SIGNING_INTENTS_TABLE).expect("open table");
                for (id, nonce, status) in [
                    (
                        "legacy_confirmed",
                        1,
                        SigningIntentStatus::BroadcastConfirmed,
                    ),
                    (
                        "legacy_pending",
                        2,
                        SigningIntentStatus::HandedOffToExternalWallet,
                    ),
                    ("legacy_expired", 3, SigningIntentStatus::Expired),
                ] {
                    let rec = sample_record(id, submitter_mixed, nonce, status);
                    let bytes = serde_json::to_vec(&rec).expect("encode");
                    let _ = tbl.insert(id, bytes.as_slice()).expect("insert");
                }
            }
            wtxn.commit().expect("commit");
        }

        // First open detects missing v2 schema and backfills indexes atomically.
        {
            let journal = SigningIntentJournal::open(&path).expect("open legacy db");
            assert!(is_schema_current(&journal.db).expect("schema current"));
            let pending = journal.list_pending_intents().expect("pending");
            assert_eq!(pending.len(), 1);
            assert_eq!(
                pending.first().map(|r| r.intent_id.as_str()),
                Some("legacy_pending")
            );

            // Mixed-case vs lowercase submitter conflicts must both be caught in O(log N)!
            assert!(matches!(
                journal.record_prepared(sample_record(
                    "dup_confirmed",
                    submitter_lower,
                    1,
                    SigningIntentStatus::Prepared,
                )),
                Err(JournalError::DoubleBroadcastBlocked { .. })
            ));
            assert!(matches!(
                journal.record_prepared(sample_record(
                    "dup_pending",
                    submitter_lower,
                    2,
                    SigningIntentStatus::Prepared,
                )),
                Err(JournalError::DoubleBroadcastBlocked { .. })
            ));
            // Expired legacy nonce #3 is NOT blocking, so a fresh intent succeeds.
            let fresh = journal
                .record_prepared(sample_record(
                    "reuse_expired",
                    submitter_lower,
                    3,
                    SigningIntentStatus::Prepared,
                ))
                .expect("reuse expired nonce");
            assert_eq!(fresh.status, SigningIntentStatus::Prepared);
        }

        // Reopen is immediately on the current v2 schema fast path.
        let reopened = SigningIntentJournal::open(&path).expect("warm reopen");
        assert!(is_schema_current(&reopened.db).expect("warm schema current"));
        assert_eq!(reopened.list_pending_intents().expect("pending").len(), 2);
    }

    #[test]
    fn retiring_prior_intent_never_evicts_replacement_nonce_lease() {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = SigningIntentJournal::open(dir.path().join("lease.redb")).expect("open");
        let submitter = "0x2222222222222222222222222222222222222222";

        let _ = journal
            .record_prepared(sample_record(
                "intent_a",
                submitter,
                7,
                SigningIntentStatus::Prepared,
            ))
            .expect("prepare A");
        let _ = journal
            .reconcile_nonce_observation(
                "intent_a",
                &NonceObservation {
                    now_unix_ms: 1_700_000_010_000,
                    account: AccountNonceObservation::Eoa {
                        pending_nonce: 7,
                        tx_at_leased_nonce: None,
                    },
                    wallet_feedback: WalletFeedback::Abandoned,
                },
            )
            .expect("abandon A");

        let _ = journal
            .record_prepared(sample_record(
                "intent_b",
                submitter,
                7,
                SigningIntentStatus::Prepared,
            ))
            .expect("prepare B at freed nonce 7");

        // Marking old intent_a Expired must NOT remove intent_b's active lease on nonce 7!
        let _ = journal
            .mark_expired("intent_a", 1_700_000_020_000, "cleanup old intent")
            .expect("mark A expired");
        assert!(matches!(
            journal.record_prepared(sample_record(
                "intent_c",
                submitter,
                7,
                SigningIntentStatus::Prepared,
            )),
            Err(JournalError::DoubleBroadcastBlocked { intent_id, .. }) if intent_id == "intent_b"
        ));
    }

    #[test]
    fn legacy_v1_multiple_blocking_intents_same_nonce_preserve_every_lease() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("legacy_multi_lease.redb");
        let submitter = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";

        // Authentic pre-v2 journal with ONLY `hpm_signing_intents_v1` containing two blocking
        // intents for the same `(chain_id, submitter, nonce)` (possible in v1 via reconciliation
        // or status-note updates after a prior abandon).
        {
            let db = Database::create(&path).expect("raw create");
            let wtxn = db.begin_write().expect("begin write");
            {
                let mut tbl = wtxn.open_table(SIGNING_INTENTS_TABLE).expect("open table");
                for (id, status) in [
                    ("legacy_a", SigningIntentStatus::ReconcilingOnChain),
                    ("legacy_b", SigningIntentStatus::Prepared),
                ] {
                    let rec = sample_record(id, submitter, 9, status);
                    let bytes = serde_json::to_vec(&rec).expect("encode");
                    let _ = tbl.insert(id, bytes.as_slice()).expect("insert");
                }
            }
            wtxn.commit().expect("commit");
        }

        let journal = SigningIntentJournal::open(&path).expect("migrate legacy db");
        assert!(is_schema_current(&journal.db).expect("schema current"));
        assert_eq!(journal.list_pending_intents().expect("pending").len(), 2);

        // Retiring legacy_a must NOT release legacy_b's active lease on nonce #9!
        let _ = journal
            .mark_expired("legacy_a", 1_700_000_050_000, "retire legacy_a")
            .expect("expire legacy_a");
        assert!(matches!(
            journal.record_prepared(sample_record(
                "new_intent_c",
                "0xabcdef0123456789abcdef0123456789abcdef01",
                9,
                SigningIntentStatus::Prepared,
            )),
            Err(JournalError::DoubleBroadcastBlocked { intent_id, .. }) if intent_id == "legacy_b"
        ));

        // Only after legacy_b is also retired may nonce #9 be reused.
        let _ = journal
            .mark_expired("legacy_b", 1_700_000_060_000, "retire legacy_b")
            .expect("expire legacy_b");
        let reused = journal
            .record_prepared(sample_record(
                "new_intent_c",
                "0xabcdef0123456789abcdef0123456789abcdef01",
                9,
                SigningIntentStatus::Prepared,
            ))
            .expect("reuse after both retired");
        assert_eq!(reused.intent_id, "new_intent_c");
    }

    #[test]
    fn rollback_v1_writer_insert_and_inplace_mutation_rebackfill_on_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rollback_drift.redb");
        let submitter = "0x3333333333333333333333333333333333333333";

        // 1. Initialize v2 journal with one pending intent.
        {
            let journal = SigningIntentJournal::open(&path).expect("open v2");
            let _ = journal
                .record_prepared(sample_record(
                    "v2_intent",
                    submitter,
                    1,
                    SigningIntentStatus::Prepared,
                ))
                .expect("prepare v2_intent");
        }

        // 2. Simulate an older v1 binary mutating `v2_intent` in-place (same row count!) to
        //    `BroadcastConfirmed` without updating v2 secondary tables.
        {
            let db = Database::open(&path).expect("raw v1 open");
            let wtxn = db.begin_write().expect("v1 write");
            {
                let mut tbl = wtxn.open_table(SIGNING_INTENTS_TABLE).expect("open table");
                let mut rec = sample_record(
                    "v2_intent",
                    submitter,
                    1,
                    SigningIntentStatus::BroadcastConfirmed,
                );
                rec.observed_tx_hash = Some(String::from(
                    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ));
                let bytes = serde_json::to_vec(&rec).expect("encode");
                let _ = tbl.insert("v2_intent", bytes.as_slice()).expect("insert");
            }
            wtxn.commit().expect("commit");
        }

        // Reopening with v2 MUST detect the same-cardinality pending-row fingerprint drift!
        {
            let journal = SigningIntentJournal::open(&path).expect("reopen after v1 mutation");
            assert!(is_schema_current(&journal.db).expect("current after repair"));
            assert_eq!(
                journal.list_pending_intents().expect("pending empty").len(),
                0
            );
            assert!(matches!(
                journal.record_prepared(sample_record(
                    "dup_after_v1_confirm",
                    submitter,
                    1,
                    SigningIntentStatus::Prepared,
                )),
                Err(JournalError::DoubleBroadcastBlocked { intent_id, .. }) if intent_id == "v2_intent"
            ));
        }

        // 3. Simulate an older v1 binary inserting a brand-new pending intent at nonce #2 without
        //    updating v2 secondary tables or metadata counts.
        {
            let db = Database::open(&path).expect("raw v1 open 2");
            let wtxn = db.begin_write().expect("v1 write 2");
            {
                let mut tbl = wtxn.open_table(SIGNING_INTENTS_TABLE).expect("open table");
                let rec = sample_record(
                    "v1_inserted_after_rollback",
                    submitter,
                    2,
                    SigningIntentStatus::HandedOffToExternalWallet,
                );
                let bytes = serde_json::to_vec(&rec).expect("encode");
                let _ = tbl
                    .insert("v1_inserted_after_rollback", bytes.as_slice())
                    .expect("insert");
            }
            wtxn.commit().expect("commit");
        }

        // Reopening with v2 MUST detect the count drift in O(1), re-backfill, surface the pending
        // intent, AND block double-broadcast on nonce #2!
        let journal = SigningIntentJournal::open(&path).expect("reopen after v1 insert");
        assert!(is_schema_current(&journal.db).expect("current after insert repair"));
        let pending = journal.list_pending_intents().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending.first().map(|r| r.intent_id.as_str()),
            Some("v1_inserted_after_rollback")
        );
        assert!(matches!(
            journal.record_prepared(sample_record(
                "dup_v1_nonce_2",
                submitter,
                2,
                SigningIntentStatus::Prepared,
            )),
            Err(JournalError::DoubleBroadcastBlocked { intent_id, .. })
                if intent_id == "v1_inserted_after_rollback"
        ));
    }

    #[test]
    fn corrupt_v1_row_fails_closed_without_writing_v2_schema_marker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("corrupt_v1.redb");

        {
            let db = Database::create(&path).expect("raw create");
            let wtxn = db.begin_write().expect("begin write");
            {
                let mut tbl = wtxn.open_table(SIGNING_INTENTS_TABLE).expect("open table");
                let _ = tbl
                    .insert("bad_row", b"{not valid json".as_slice())
                    .expect("insert");
            }
            wtxn.commit().expect("commit");
        }

        let err = SigningIntentJournal::open(&path).expect_err("corrupt v1 row must fail closed");
        assert!(matches!(err, JournalError::Codec(_)));

        // Because the migration write transaction rolled back, schema must still NOT be marked v2.
        let raw_db = Database::open(&path).expect("raw reopen");
        assert!(!is_schema_current(&raw_db).expect("still not v2"));
    }

    #[test]
    fn list_pending_intents_raw_json_uses_pending_index_and_matches_struct_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("indexed_raw_json.redb");
        let journal = SigningIntentJournal::open(&path).expect("open");
        let submitter = "0x2222222222222222222222222222222222222222";

        // 1. Empty journal
        assert_eq!(
            journal.list_pending_intents_raw_json().expect("empty"),
            "[]"
        );
        assert_eq!(
            journal.list_all_intents_raw_json().expect("empty all"),
            "[]"
        );

        // 2. Single pending row fast path (K = 1)
        let mut first = sample_record("intent-solo", submitter, 1, SigningIntentStatus::Prepared);
        first.created_at_unix_ms = 1_795_876_200_100;
        let _ = journal.record_prepared(first).expect("record solo");
        let expected_solo =
            serde_json::to_string(&journal.list_pending_intents().expect("struct solo"))
                .expect("encode solo");
        assert_eq!(
            journal.list_pending_intents_raw_json().expect("raw solo"),
            expected_solo
        );
        assert_eq!(
            journal.list_all_intents_raw_json().expect("raw all solo"),
            expected_solo
        );

        // 3. Expire solo -> all-terminal journal (K = 0 with N > 0)
        let _ = journal
            .mark_expired("intent-solo", 1_795_876_200_500, "ttl")
            .expect("expire solo");
        assert_eq!(
            journal
                .list_pending_intents_raw_json()
                .expect("all terminal"),
            "[]"
        );

        // 4. Bulk seed 120 terminal rows + 4 mixed pending rows with tied timestamps & escaped id
        let base_ts = 1_795_876_300_000u64;
        for i in 0u64..120 {
            let id = format!("term-{i:04}");
            let mut rec = sample_record(&id, submitter, i + 10, SigningIntentStatus::Prepared);
            rec.created_at_unix_ms = base_ts.saturating_add(i);
            let _ = journal.record_prepared(rec).expect("record term");
            let _ = journal
                .mark_expired(&id, base_ts.saturating_add(i + 500), "done")
                .expect("expire term");
        }
        let pending_specs = [
            ("pend-z", 500u64, base_ts + 200),
            ("pend-\"quoted\"\\id", 501, base_ts + 100),
            ("pend-a", 502, base_ts + 100),
            ("pend-mid", 503, base_ts + 150),
        ];
        for (id, nonce, ts) in pending_specs {
            let mut rec = sample_record(id, submitter, nonce, SigningIntentStatus::Prepared);
            rec.created_at_unix_ms = ts;
            let _ = journal.record_prepared(rec).expect("record pend");
        }
        let _ = journal
            .record_handoff("pend-z", base_ts + 210)
            .expect("handoff pend-z");
        let _ = journal
            .record_handoff("pend-mid", base_ts + 155)
            .expect("handoff pend-mid");
        let _ = journal
            .record_wallet_rejected("pend-mid", base_ts + 160, "user_declined")
            .expect("reject pend-mid");

        let expected_pending =
            serde_json::to_string(&journal.list_pending_intents().expect("struct pending"))
                .expect("encode pending");
        let got_pending = journal
            .list_pending_intents_raw_json()
            .expect("raw pending");
        assert_eq!(got_pending, expected_pending);

        let expected_all = serde_json::to_string(&journal.list_all_intents().expect("struct all"))
            .expect("encode all");
        let got_all = journal.list_all_intents_raw_json().expect("raw all");
        assert_eq!(got_all, expected_all);
    }

    #[test]
    fn list_pending_intents_raw_json_fails_closed_on_corrupt_pending_and_skips_stale_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pending_adversarial.redb");
        let journal = SigningIntentJournal::open(&path).expect("open");
        let submitter = "0x2222222222222222222222222222222222222222";

        let _ = journal
            .record_prepared(sample_record(
                "term-row",
                submitter,
                1,
                SigningIntentStatus::Prepared,
            ))
            .expect("record term");
        let _ = journal
            .mark_expired("term-row", 1_795_876_200_500, "expired")
            .expect("expire term");
        let _ = journal
            .record_prepared(sample_record(
                "live-row",
                submitter,
                2,
                SigningIntentStatus::Prepared,
            ))
            .expect("record live");

        // Inject stale pending index pointers (missing row + terminal row) without corrupting live-row
        {
            let wtxn = journal.db.begin_write().expect("begin write");
            {
                let mut pidx = wtxn
                    .open_table(PENDING_INDEX_TABLE)
                    .expect("open pending_index");
                let _ = pidx.insert("ghost-missing-id", 1u64).expect("insert ghost");
                let _ = pidx.insert("term-row", 2u64).expect("insert term stale");
            }
            wtxn.commit().expect("commit stale");
        }

        let expected =
            serde_json::to_string(&journal.list_pending_intents().expect("struct pending"))
                .expect("encode");
        let got = journal
            .list_pending_intents_raw_json()
            .expect("raw pending skips stale");
        assert_eq!(got, expected);

        // Corrupt live-row JSON directly -> must fail closed with JournalError::Codec
        {
            let wtxn = journal.db.begin_write().expect("begin write");
            {
                let mut tbl = wtxn
                    .open_table(SIGNING_INTENTS_TABLE)
                    .expect("open intents");
                let _ = tbl
                    .insert("live-row", b"{corrupt json".as_slice())
                    .expect("corrupt live");
            }
            wtxn.commit().expect("commit corrupt");
        }
        let err = journal
            .list_pending_intents_raw_json()
            .expect_err("corrupt pending row must fail closed");
        assert!(matches!(err, JournalError::Codec(_)));
    }
}
