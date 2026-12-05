//! Isolated `hpm-exec` Guardian Daemon, Custody-Tier Enforcement, Independent `evm2`
//! Re-Verification, and Multi-Chain Inclusion Rails (`SPEC-14 §3.6–§3.8`, `ADR-029`, `ADR-030`,
//! `INV-CLI-06`).
//!
//! This module implements the process-isolated execution guardian that receives short-lived
//! (`expires_at <= now + 12s`), monotonically sequenced, RFC-2104 HMAC-SHA256-authenticated
//! [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] frames over a `0600` +
//! `SO_PEERCRED`-verified Unix domain socket (`/run/hpm/sentinel-exec.sock`).
//!
//! Security & custody guarantees:
//! - **Zero blind trust in Sentinel:** Every accepted trigger intent is matched against a
//!   guardian-local [`RegisteredExitPlan`] by `(policy_id, exit_plan_digest)`, checked against
//!   the active [`GuardianCustodyPolicy`], independently re-simulated on local pinned state via
//!   [`Evm2ReplaySession`], and passed through [`crate::gate::verify_executable_gate`] before
//!   durably committing to [`ExecutionJournal`] (`redb` `Durability::Immediate`).
//! - **Durable anti-replay across restarts:** Monotonic `last_accepted_seq` and active L1 builder
//!   `replacementUuid` records are persisted inside the same `redb` database with
//!   `Durability::Immediate` so process restarts never permit replaying an already-accepted intent.
//! - **Custody-tier enforcement (`ADR-030 §3`):**
//!   - Tier 0 ([`GuardianCustodyPolicy::UnsignedOnly`], default): emits unsigned
//!     [`SealedExecutable`] + [`SimulationCertificate`] JSON without touching any signer.
//!   - Tier 1 ([`GuardianCustodyPolicy::MakinaCaliberLeaf`]): recomputes exact `MediciV1` /
//!     `MakinaCoreV2` / `MakinaX` Merkle leaves and paired accounting leaves and verifies their
//!     proofs against the active Caliber Merkle root (`E5015` on mismatch).
//!   - Tier 2 Safe Path A ([`GuardianCustodyPolicy::SafePreSignedPathA`]): verifies owner
//!     pre-signed EIP-712 `SafeTx` signatures, `recipient == safe`, `HpmPostConditionGuardV2`
//!     precondition + post-condition, `deadline`, and zero enabled Safe modules/guards (`E7106`
//!     unchanged).
//!   - Tier 2 Safe Path B ([`GuardianCustodyPolicy::SafePinnedModulePathB`]): targeted `ADR-029`
//!     `E7106` carve-out enforcing all four `ADR-030` invariants fail-closed with `E7106`.
//!   - Tier 2 EOA ([`GuardianCustodyPolicy::EoaNativeArgOnly`]): enforces protocol-native
//!     `NativeArg` bounds and fails closed with `E7100` on any exit lacking `NativeArg` bounds.
//! - **Multi-chain inclusion rails ([`GuardianBroadcaster`]):** Ethereum Mainnet multi-builder
//!   PBS (`eth_sendBundle` / `mev_sendBundle`, `canRevert: false`, `T_threat` omitted from
//!   `revertingTxHashes`/`droppingTxHashes`, `eth_cancelBundle` on `ProtectionIntentCancel`) and
//!   direct L2 sequencer `eth_sendRawTransaction` (Base, Optimism, Arbitrum One PGA / FCFS).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, KECCAK256_EMPTY, Keccak256, Signature, U256, b256,
    eip191_hash_message, keccak256,
};
use bytes::Bytes;
use hpm_domain::merkle::verify_merkle_proof;
use hpm_domain::{
    BlockRef, CanonicalWriter, Chain, DiagCode, ExecutableId, MakinaDialect, SafePin,
    SimulationCertificate,
};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH, HPM_POST_CONDITION_GUARD_V2_ADDRESS,
};
use hpm_execution_ir::model::{
    BoundKind, EnforcementMode, Envelope, GateCertificate, MultiSendCall, PlanApproval,
    SafeExecutable, SafeTx, SealedExecutable, StepBound,
};
use hpm_execution_ir::{MakinaAccountingDispatch, MakinaCaliberDispatch, MakinaCaliberEntrypoint};
use hpm_exex_core::{
    BundleConditioningMode, ExExCoreError, GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_INTENT_CANCEL,
    GUARDIAN_LANE_TRIGGER_INTENT, GuardianCustodyTier, GuardianIntentStatus, HPMX_FLAG_ERROR,
    HPMX_FLAG_RESPONSE, HpmxAlignedBuf, MAX_GUARDIAN_FRAME_BYTES, MIN_GUARDIAN_HMAC_KEY_LEN,
    OverlayPin, ProtectionIntentAck, ProtectionIntentCancel, ProtectionTriggerIntent,
    SecureUdsListener, deserialize_rkyv_payload, read_hpmx_frame_into, rkyv_to_aligned_bytes,
    write_hpmx_frame_vectored,
};
use hpm_pool_state::B256Bytes;
use hpm_registry::{
    ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, EIP7702_DESIGNATOR_PREFIX, ProxyKind,
    RegistryError, is_empty_or_zero_codehash,
};
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{
    ARBITRUM_TX_GAS_LIMIT_CAP, BaseL1FeeConfig, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, EvmSpecId, MainnetSimContext, ReplayOptions, ReplayTxOutcome,
    ReplayTxRequest, SimError, SimStateRead, SimulationBlockMode, mainnet_blob_params_at,
};
use redb::{Durability, ReadableDatabase, ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::broadcaster::BroadcastClock;
use crate::error::ExecError;
use crate::gate::verify_executable_gate;
use crate::journal::{ExecutableReservation, ExecutionJournal, executable_row};
use crate::signer::{ExecutionSigner, SignedEnvelope, TxFees, eoa_tx, sign_eoa_executable};

/// Maximum Weiroll/Makina state slot count permitted by `Caliber.sol` / `WeirollComponent.sol`.
const MAKINA_MAX_STATE_SLOTS: usize = 127;

/// Default maximum internal EVM call frames allowed during guardian re-simulation.
const GUARDIAN_MAX_CALL_FRAMES: usize = 4_096;

/// Maximum concurrent in-flight HTTP requests when fanning out L1 PBS bundle submissions or
/// cancellations across builders (`#29`).
const MAX_CONCURRENT_BUILDER_REQUESTS: usize = 16;

/// Key under [`GUARDIAN_SEQ_TABLE`] storing the persisted monotonic `last_accepted_seq`.
const LAST_ACCEPTED_SEQ_KEY: &str = "last_accepted_seq";

/// `redb` table persisting monotonic `last_accepted_seq` (`Durability::Immediate`).
const GUARDIAN_SEQ_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("guardian_seq_state");

/// `redb` table persisting active L1 builder `replacementUuid` records (`Durability::Immediate`).
const GUARDIAN_BUNDLES_TABLE: TableDefinition<'_, &[u8; 16], &[u8]> =
    TableDefinition::new("guardian_active_bundles");

/// `redb` secondary index mapping `[chain_id_be(8) || pinned_block_hash(32) || uuid(16)]` -> `()`
/// for `O(log N + K_block)` active bundle cancellation lookups (`#36`).
const GUARDIAN_BUNDLES_BY_BLOCK_TABLE: TableDefinition<'_, &[u8; 56], ()> =
    TableDefinition::new("guardian_active_bundles_by_block");

/// Hoisted Safe v1.4.1 EIP-712 `EIP712Domain(uint256 chainId,address verifyingContract)` typehash.
const SAFE_DOMAIN_SEPARATOR_TYPEHASH: B256 =
    b256!("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

/// Hoisted Safe v1.4.1 EIP-712 `SafeTx(...)` typehash.
const SAFE_TX_TYPEHASH: B256 =
    b256!("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");

/// Allowlisted `HpmPostConditionGuardV2` precondition selectors (`contracts/src/HpmPostConditionGuardV2.sol`).
pub const GUARD_V2_PRECONDITION_SELECTORS: [[u8; 4]; 7] = [
    [0x3b, 0xc9, 0x96, 0xc5], // assertCodehashChanged
    [0x75, 0xe8, 0xfc, 0xc4], // assertErc20BalanceAtMost
    [0xd9, 0x0d, 0x90, 0xdc], // assertErc4626ShareRateAtMost
    [0xa4, 0x39, 0xa4, 0x50], // assertStaticCallUintLe
    [0xda, 0x52, 0x71, 0xc5], // assertStaticCallUintGe
    [0xfa, 0x7e, 0x7f, 0x1c], // assertStaticCallIntAbsDiffGe
    [0xf0, 0x4f, 0x06, 0xa7], // assertPreconditions
];

/// Allowlisted `HpmPostConditionGuardV2` post-condition selectors inherited from V1 & V2.
pub const GUARD_V2_POSTCONDITION_SELECTORS: [[u8; 4]; 11] = [
    [0x2c, 0x30, 0x8f, 0x15], // assertSnapshotPostConditions
    [0xb6, 0x51, 0x4d, 0x56], // assertPostConditions
    [0x10, 0xd5, 0x54, 0x42], // assertSnapshotMaxSpends
    [0x8c, 0x65, 0xeb, 0x82], // assertSnapshotBalanceDeltas
    [0x37, 0x08, 0x6f, 0xaf], // assertMaxSpends
    [0x29, 0x36, 0x4b, 0x22], // assertBalanceDeltas
    [0x81, 0x04, 0x7e, 0xb4], // assertBalanceFloors
    [0x12, 0x1d, 0x8c, 0x02], // assertZeroAllowances
    [0x04, 0x7a, 0xae, 0x35], // assertCodehashes
    [0x73, 0xfd, 0x0f, 0xbc], // assertLendingInvariants
    [0xf2, 0xa0, 0xd4, 0x27], // assertDeadline
];

/// `HpmPostConditionGuardV2::snapshotBalances(address,address[])` selector (`0x0ed2a9bc`).
pub const GUARD_V2_SNAPSHOT_BALANCES_SELECTOR: [u8; 4] = [0x0e, 0xd2, 0xa9, 0xbc];

// ============================================================================
// Error Taxonomy
// ============================================================================

/// Typed fail-closed error taxonomy for the isolated `hpm-exec` guardian daemon.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GuardianError {
    /// UDS peer credential, HMAC key, or HMAC verification failure (`E9130`).
    #[error("guardian IPC authentication failed: {0}")]
    IpcAuth(String),
    /// Intent expired or exceeded the hard `+12s` TTL bound (`E9130`).
    #[error("guardian intent TTL check failed: {0}")]
    IntentExpired(String),
    /// Non-monotonic or zero `intent_seq` replay attempt (`E9130`).
    #[error("guardian intent replay rejected: {0}")]
    IntentReplay(String),
    /// Malformed `HPMX` frame or `rkyv` bytecheck failure (`E9007`).
    #[error("guardian IPC framing error: {0}")]
    IpcFraming(String),
    /// Trigger intent referenced an unregistered `(policy_id, exit_plan_digest)` (`E9110`).
    #[error(
        "no guardian exit plan registered for policy_id={policy_id} exit_plan_digest={exit_plan_digest}"
    )]
    PlanNotRegistered {
        /// Policy digest from the intent.
        policy_id: B256,
        /// Exit plan digest from the intent.
        exit_plan_digest: B256,
    },
    /// Trigger intent fields disagreed with the registered guardian exit plan (`E9130`).
    #[error("guardian intent coherence mismatch: {0}")]
    IntentMismatch(String),
    /// Requested custody tier disagreed with the guardian daemon's configured tier (`E9100`).
    #[error("guardian custody tier mismatch: configured={configured:?}, requested={requested:?}")]
    CustodyTierMismatch {
        /// Active custody tier enforced by the guardian daemon.
        configured: GuardianCustodyTier,
        /// Custody tier named inside the incoming intent.
        requested: GuardianCustodyTier,
    },
    /// Makina Caliber Merkle leaf or paired accounting verification failed (`E5015`).
    #[error("Makina Caliber Merkle leaf verification failed: {0}")]
    MakinaLeafInvalid(String),
    /// Pre-signed EIP-712 `SafeTx` hash or owner signature threshold verification failed (`E8106`).
    #[error("Safe pre-signed transaction verification failed: {0}")]
    SafeSignatureInvalid(String),
    /// Safe module/guard invariant violation or disabled/unpinned Path B carve-out (`E7106`).
    #[error("Safe module/guard policy violation: {0}")]
    SafeModuleOrGuardPolicy(String),
    /// EOA exit lacked mandatory protocol-native `NativeArg` bounds (`E7100`).
    #[error("EOA exit lacks mandatory protocol-native NativeArg bounds: {0}")]
    EoaNativeArgRequired(String),
    /// EOA sender carries an unpinned EIP-7702 delegation designator (`E7107`).
    #[error("EOA carries unpinned EIP-7702 delegation designator: {0}")]
    Eip7702Unpinned(String),
    /// Independent local `evm2` re-simulation reverted, halted, or flagged unsafe frames (`E7001`).
    #[error("independent local evm2 re-simulation failed: {detail}")]
    IndependentSimFailed {
        /// Diagnostic failure detail.
        detail: String,
    },
    /// Offered priority fee or EIP-1559 fee cap breached `c_bribe_max_wei` or approval ceiling
    /// (`E8104`).
    #[error("guardian fee ceiling breached: {0}")]
    FeeCapExceeded(String),
    /// Custody-enabled tier lacked a configured [`ExecutionSigner`] (`E8010`).
    #[error("guardian custody signer required: {0}")]
    MissingSigner(String),
    /// Ethereum L1 PBS builder submission or cancellation failed (`E6002`).
    #[error("Ethereum L1 builder RPC failed at {endpoint}: {detail}")]
    BuilderBroadcastFailed {
        /// Builder endpoint URL string.
        endpoint: String,
        /// Failure detail.
        detail: String,
    },
    /// L2 sequencer or direct RPC `eth_sendRawTransaction` failed (`E6002`).
    #[error("sequencer broadcast failed on {chain}: {detail}")]
    SequencerBroadcastFailed {
        /// Target chain.
        chain: Chain,
        /// Failure detail.
        detail: String,
    },
    /// Durable `redb` guardian table error (`E8020`).
    #[error("guardian durable storage error: {0}")]
    Storage(String),
    /// Filesystem or transport I/O error (`E8001`).
    #[error("guardian I/O error: {0}")]
    Io(String),
    /// Underlying `hpm-exec` signing, gate, or journal error.
    #[error("execution error: {0}")]
    Exec(#[from] ExecError),
    /// Underlying `hpm-sim` replay or database error.
    #[error("simulation error: {0}")]
    Sim(#[from] SimError),
    /// Underlying `hpm-registry` manifest verification error.
    #[error("contract registry error: {0}")]
    Registry(#[from] RegistryError),
    /// Underlying `hpm-exex-core` IPC or wire error.
    #[error("ExEx core error: {0}")]
    ExEx(#[from] ExExCoreError),
}

impl GuardianError {
    /// Maps this error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::IpcAuth(_)
            | Self::IntentExpired(_)
            | Self::IntentReplay(_)
            | Self::IntentMismatch(_) => DiagCode::E9130,
            Self::IpcFraming(_) => DiagCode::E9007,
            Self::PlanNotRegistered { .. } => DiagCode::E9110,
            Self::CustodyTierMismatch { .. } => DiagCode::E9100,
            Self::MakinaLeafInvalid(_) => DiagCode::E5015,
            Self::SafeSignatureInvalid(_) => DiagCode::E8106,
            Self::SafeModuleOrGuardPolicy(_) => DiagCode::E7106,
            Self::EoaNativeArgRequired(_) => DiagCode::E7100,
            Self::Eip7702Unpinned(_) => DiagCode::E7107,
            Self::IndependentSimFailed { .. } => DiagCode::E7001,
            Self::FeeCapExceeded(_) => DiagCode::E8104,
            Self::MissingSigner(_) => DiagCode::E8010,
            Self::BuilderBroadcastFailed { .. } | Self::SequencerBroadcastFailed { .. } => {
                DiagCode::E6002
            }
            Self::Storage(_) => DiagCode::E8020,
            Self::Io(_) => DiagCode::E8001,
            Self::Exec(err) => err.diag_code(),
            Self::Sim(err) => err.diag_code(),
            Self::Registry(RegistryError::VerificationFailed { code, .. }) => *code,
            Self::Registry(_) => DiagCode::E3031,
            Self::ExEx(err) => err.diag_code(),
        }
    }

    /// Maps this error into the wire [`GuardianIntentStatus`] returned in [`ProtectionIntentAck`].
    #[must_use]
    pub const fn ack_status(&self) -> GuardianIntentStatus {
        match self {
            Self::IpcAuth(_) => GuardianIntentStatus::RejectedAuth,
            Self::IntentExpired(_) => GuardianIntentStatus::RejectedExpired,
            Self::IntentReplay(_) => GuardianIntentStatus::RejectedReplay,
            Self::ExEx(ExExCoreError::PeerUnauthorized { .. }) => {
                GuardianIntentStatus::RejectedAuth
            }
            Self::Sim(SimError::ReorgDetected { .. }) => GuardianIntentStatus::RejectedReorged,
            _ => GuardianIntentStatus::RejectedGateFailed,
        }
    }
}

/// Converts a [`DiagCode`] into its numeric 4-digit wire code (e.g. `DiagCode::E9130 -> 9130`).
#[must_use]
pub fn diag_code_to_u16(code: DiagCode) -> Option<u16> {
    code.as_str().get(1..)?.parse::<u16>().ok()
}

// ============================================================================
// Zeroizing Session HMAC Key Custody
// ============================================================================

/// Zeroizing session-scoped RFC-2104 HMAC-SHA256 shared secret for `/run/hpm/sentinel-exec.sock`.
///
/// Strictly omits `Clone`, `Copy`, `Serialize`, and `Deserialize`, redacts `Debug`/`Display`,
/// and enforces `>= 32` bytes (`MIN_GUARDIAN_HMAC_KEY_LEN`) plus `0600`/`0400` file permissions.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GuardianHmacKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for GuardianHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardianHmacKey(<REDACTED>)")
    }
}

impl fmt::Display for GuardianHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

impl GuardianHmacKey {
    /// Moves secret bytes out of `raw` into a zeroizing container and immediately scrubs `raw`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::IpcAuth`] (`E9130`) if `raw` is shorter than
    /// [`MIN_GUARDIAN_HMAC_KEY_LEN`] (32 bytes).
    pub fn from_zeroized_bytes(raw: &mut Vec<u8>) -> Result<Self, GuardianError> {
        let taken = core::mem::take(raw);
        let mut owned = Zeroizing::new(taken);
        if owned.len() < MIN_GUARDIAN_HMAC_KEY_LEN {
            let observed_len = owned.len();
            owned.zeroize();
            return Err(GuardianError::IpcAuth(format!(
                "guardian HMAC key length {observed_len} < minimum {MIN_GUARDIAN_HMAC_KEY_LEN} bytes"
            )));
        }
        Ok(Self { bytes: owned })
    }

    /// Loads an HMAC shared secret from a `0600` (or `0400`) non-symlink keyfile on disk.
    ///
    /// Accepts either raw binary bytes (`>= 32` bytes) or a hex-encoded key string (optional `0x`
    /// prefix, `>= 64` hex characters, trimmed of trailing newlines).
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::IpcAuth`] (`E9130`) if `path` is a symlink, has group/other
    /// permissions set, cannot be read, or contains fewer than 32 secret bytes.
    pub fn from_secret_file(path: impl AsRef<Path>) -> Result<Self, GuardianError> {
        let path = path.as_ref();
        let meta = fs::symlink_metadata(path).map_err(|err| {
            GuardianError::IpcAuth(format!(
                "failed reading metadata for HMAC keyfile {}: {err}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(GuardianError::IpcAuth(format!(
                "refusing to read guardian HMAC keyfile through symlink {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 || (mode & 0o400) == 0 {
                return Err(GuardianError::IpcAuth(format!(
                    "guardian HMAC keyfile {} must have owner-only permissions (0600 or 0400), observed 0{mode:o}",
                    path.display()
                )));
            }
        }

        let raw_read = fs::read(path).map_err(|err| {
            GuardianError::IpcAuth(format!(
                "failed reading guardian HMAC keyfile {}: {err}",
                path.display()
            ))
        })?;
        let mut file_buf = Zeroizing::new(raw_read);
        let decoded = decode_hmac_key_material(file_buf.as_slice())?;
        file_buf.zeroize();
        let mut key_vec = decoded;
        Self::from_zeroized_bytes(&mut key_vec)
    }

    /// Borrows the raw HMAC secret slice strictly for authentication calls.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

fn decode_hmac_key_material(raw: &[u8]) -> Result<Vec<u8>, GuardianError> {
    if let Ok(text) = core::str::from_utf8(raw) {
        let trimmed = text.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if stripped.len() >= MIN_GUARDIAN_HMAC_KEY_LEN.saturating_mul(2)
            && stripped.len().is_multiple_of(2)
            && stripped.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(bytes) = hex::decode(stripped)
        {
            return Ok(bytes);
        }
    }
    if raw.len() < MIN_GUARDIAN_HMAC_KEY_LEN {
        return Err(GuardianError::IpcAuth(format!(
            "guardian HMAC keyfile contains {} bytes < minimum {MIN_GUARDIAN_HMAC_KEY_LEN} bytes",
            raw.len()
        )));
    }
    Ok(raw.to_vec())
}

// ============================================================================
// Durable Anti-Replay & Active L1 Bundle Tracking (`redb`)
// ============================================================================

/// Persisted record for an active Ethereum L1 builder bundle supporting `replacementUuid`
/// cancellation across guardian daemon restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBundleRecord {
    /// Builder `replacementUuid` bytes.
    pub replacement_uuid: [u8; 16],
    /// Target chain.
    pub chain: Chain,
    /// Canonical pinned block hash at which the bundle was simulated.
    pub pinned_block_hash: B256,
    /// Submitted exit transaction hash.
    pub tx_hash: B256,
    /// Sealed executable identifier.
    pub executable_id: ExecutableId,
    /// Originating monotonic `intent_seq`.
    pub intent_seq: u64,
}

const fn encode_bundle_block_key(chain: Chain, block_hash: B256, uuid: [u8; 16]) -> [u8; 56] {
    let mut key = [0u8; 56];
    let (chain_slice, rest) = key.split_at_mut(8);
    let (block_slice, uuid_slice) = rest.split_at_mut(32);
    chain_slice.copy_from_slice(&chain.chain_id().0.to_be_bytes());
    block_slice.copy_from_slice(&block_hash.0);
    uuid_slice.copy_from_slice(&uuid);
    key
}

fn decode_bundle_uuid_from_block_key(key: &[u8; 56]) -> [u8; 16] {
    let mut uuid = [0u8; 16];
    if let Some(tail) = key.get(40..56) {
        uuid.copy_from_slice(tail);
    }
    uuid
}

enum GuardianTableProbe {
    Ready(Option<u64>),
    NeedsInit,
}

fn try_read_guardian_seq_fast(
    journal: &ExecutionJournal,
) -> Result<GuardianTableProbe, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let seq_table = match read_txn.open_table(GUARDIAN_SEQ_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
        Err(e) => {
            return Err(GuardianError::Storage(format!(
                "open guardian_seq_state failed: {e}"
            )));
        }
    };
    for check in [
        read_txn.open_table(GUARDIAN_BUNDLES_TABLE).map(drop),
        read_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map(drop),
    ] {
        match check {
            Ok(()) => {}
            Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
            Err(e) => {
                return Err(GuardianError::Storage(format!(
                    "open guardian bundle table failed: {e}"
                )));
            }
        }
    }
    let existing_seq = seq_table
        .get(LAST_ACCEPTED_SEQ_KEY)
        .map_err(|e| GuardianError::Storage(format!("read last_accepted_seq failed: {e}")))?
        .map(|guard| guard.value());
    Ok(GuardianTableProbe::Ready(existing_seq))
}

fn init_guardian_tables(journal: &ExecutionJournal) -> Result<Option<u64>, GuardianError> {
    if let GuardianTableProbe::Ready(existing_seq) = try_read_guardian_seq_fast(journal)? {
        return Ok(existing_seq);
    }
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    let existing_seq = {
        let seq_table = write_txn
            .open_table(GUARDIAN_SEQ_TABLE)
            .map_err(|e| GuardianError::Storage(format!("open guardian_seq_state failed: {e}")))?;
        let bundles = write_txn.open_table(GUARDIAN_BUNDLES_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles failed: {e}"))
        })?;
        let mut by_block = write_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
            })?;
        // One-time backfill of secondary block index for any pre-existing active bundles.
        for row in bundles
            .iter()
            .map_err(|e| GuardianError::Storage(format!("iterate active bundles failed: {e}")))?
        {
            let (_k, v) =
                row.map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?;
            let rec: ActiveBundleRecord = serde_json::from_slice(v.value()).map_err(|e| {
                GuardianError::Storage(format!("decode ActiveBundleRecord failed: {e}"))
            })?;
            let idx_key =
                encode_bundle_block_key(rec.chain, rec.pinned_block_hash, rec.replacement_uuid);
            let _ = by_block.insert(&idx_key, ()).map_err(|e| {
                GuardianError::Storage(format!("backfill active bundle block index failed: {e}"))
            })?;
        }
        seq_table
            .get(LAST_ACCEPTED_SEQ_KEY)
            .map_err(|e| GuardianError::Storage(format!("read last_accepted_seq failed: {e}")))?
            .map(|guard| guard.value())
    };
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("guardian table init commit failed: {e}")))?;
    Ok(existing_seq)
}

fn persist_last_accepted_seq(
    journal: &ExecutionJournal,
    intent_seq: u64,
) -> Result<(), GuardianError> {
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut seq_table = write_txn
            .open_table(GUARDIAN_SEQ_TABLE)
            .map_err(|e| GuardianError::Storage(format!("open guardian_seq_state failed: {e}")))?;
        if let Some(prev) = seq_table
            .get(LAST_ACCEPTED_SEQ_KEY)
            .map_err(|e| GuardianError::Storage(format!("read last_accepted_seq failed: {e}")))?
            && intent_seq <= prev.value()
        {
            return Err(GuardianError::IntentReplay(format!(
                "persisted last_accepted_seq {} >= incoming intent_seq {intent_seq}",
                prev.value()
            )));
        }
        let _ = seq_table
            .insert(LAST_ACCEPTED_SEQ_KEY, intent_seq)
            .map_err(|e| GuardianError::Storage(format!("write last_accepted_seq failed: {e}")))?;
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit last_accepted_seq failed: {e}")))?;
    Ok(())
}

fn persist_active_bundle(
    journal: &ExecutionJournal,
    record: &ActiveBundleRecord,
) -> Result<(), GuardianError> {
    let encoded = serde_json::to_vec(record)
        .map_err(|e| GuardianError::Storage(format!("serialize ActiveBundleRecord failed: {e}")))?;
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut table = write_txn.open_table(GUARDIAN_BUNDLES_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles failed: {e}"))
        })?;
        let mut by_block = write_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
            })?;
        let old_idx_key = {
            if let Some(existing) = table
                .get(&record.replacement_uuid)
                .map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?
            {
                let prev: ActiveBundleRecord =
                    serde_json::from_slice(existing.value()).map_err(|e| {
                        GuardianError::Storage(format!("decode ActiveBundleRecord failed: {e}"))
                    })?;
                if prev.chain != record.chain || prev.pinned_block_hash != record.pinned_block_hash
                {
                    Some(encode_bundle_block_key(
                        prev.chain,
                        prev.pinned_block_hash,
                        prev.replacement_uuid,
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(stale_key) = old_idx_key {
            let _ = by_block.remove(&stale_key).map_err(|e| {
                GuardianError::Storage(format!("remove stale active bundle index failed: {e}"))
            })?;
        }
        let _ = table
            .insert(&record.replacement_uuid, encoded.as_slice())
            .map_err(|e| GuardianError::Storage(format!("insert active bundle failed: {e}")))?;
        let new_idx_key = encode_bundle_block_key(
            record.chain,
            record.pinned_block_hash,
            record.replacement_uuid,
        );
        let _ = by_block.insert(&new_idx_key, ()).map_err(|e| {
            GuardianError::Storage(format!("insert active bundle block index failed: {e}"))
        })?;
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit active bundle failed: {e}")))?;
    Ok(())
}

fn collect_active_bundles_for_block(
    journal: &ExecutionJournal,
    chain: Chain,
    orphaned_block_hash: B256,
) -> Result<Vec<[u8; 16]>, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let by_block = read_txn
        .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
        .map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
        })?;
    let start_key = encode_bundle_block_key(chain, orphaned_block_hash, [0x00u8; 16]);
    let end_key = encode_bundle_block_key(chain, orphaned_block_hash, [0xffu8; 16]);
    let mut matching = Vec::new();
    let iter = by_block.range(&start_key..=&end_key).map_err(|e| {
        GuardianError::Storage(format!("range active bundles by block failed: {e}"))
    })?;
    for entry in iter {
        let (k, _unit) = entry.map_err(|e| {
            GuardianError::Storage(format!("read active bundle index entry failed: {e}"))
        })?;
        matching.push(decode_bundle_uuid_from_block_key(k.value()));
    }
    Ok(matching)
}

fn remove_active_bundles(
    journal: &ExecutionJournal,
    uuids: &[[u8; 16]],
) -> Result<(), GuardianError> {
    if uuids.is_empty() {
        return Ok(());
    }
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut table = write_txn.open_table(GUARDIAN_BUNDLES_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles failed: {e}"))
        })?;
        let mut by_block = write_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
            })?;
        for uuid in uuids {
            if let Some(removed) = table
                .remove(uuid)
                .map_err(|e| GuardianError::Storage(format!("remove active bundle failed: {e}")))?
            {
                let rec: ActiveBundleRecord =
                    serde_json::from_slice(removed.value()).map_err(|e| {
                        GuardianError::Storage(format!("decode ActiveBundleRecord failed: {e}"))
                    })?;
                let idx_key =
                    encode_bundle_block_key(rec.chain, rec.pinned_block_hash, rec.replacement_uuid);
                let _ = by_block.remove(&idx_key).map_err(|e| {
                    GuardianError::Storage(format!("remove active bundle block index failed: {e}"))
                })?;
            }
        }
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit active bundle removal failed: {e}")))?;
    Ok(())
}

// ============================================================================
// Custody Tier Configurations, Artifacts & Verifiers (`ADR-030 §3`)
// ============================================================================

/// Tier 0 unsigned JSON payload emitted by [`GuardianCustodyPolicy::UnsignedOnly`] without
/// touching any signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedProtectionPayload {
    /// Monotonic authenticated `intent_seq`.
    pub intent_seq: u64,
    /// Target chain.
    pub chain: Chain,
    /// Authorizing policy digest.
    pub policy_id: B256,
    /// Holder account address.
    pub holder: Address,
    /// Pre-committed exit plan digest.
    pub exit_plan_digest: B256,
    /// Unsigned sealed executable ready for external approval/signing.
    pub executable: SealedExecutable,
    /// Simulation certificate bound to the exit plan.
    pub simulation_certificate: SimulationCertificate,
    /// Fresh gate certificate produced by the guardian's independent local `evm2` replay.
    pub gate_certificate: GateCertificate,
}

/// Zero-clone serialization mirror of [`UnsignedProtectionPayload`].
#[derive(Serialize)]
struct UnsignedProtectionPayloadRef<'a> {
    intent_seq: u64,
    chain: Chain,
    policy_id: B256,
    holder: Address,
    exit_plan_digest: B256,
    executable: &'a SealedExecutable,
    simulation_certificate: &'a SimulationCertificate,
    gate_certificate: GateCertificate,
}

/// Output record captured when Tier 0 exports an unsigned payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedProtectionExport {
    /// Originating monotonic `intent_seq`.
    pub intent_seq: u64,
    /// Target chain.
    pub chain: Chain,
    /// Exit plan digest.
    pub exit_plan_digest: B256,
    /// Canonical JSON encoding of [`UnsignedProtectionPayload`].
    pub payload_json: String,
    /// Optional path written on disk when an `output_dir` is configured.
    pub written_path: Option<PathBuf>,
}

/// Tier 1 Makina Caliber Merkle-leaf guard configuration (`ADR-030 §3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakinaLeafGuardConfig {
    /// Pinned Makina `Caliber` or `MakinaXModule` contract address.
    pub caliber_address: Address,
    /// Active on-chain Merkle root committed in the Caliber verifier.
    pub active_merkle_root: B256,
    /// Makina verifier dialect (`MediciV1`, `MakinaCoreV2`, or `MakinaX`).
    pub dialect: MakinaDialect,
    /// Expected holder / vault address.
    pub expected_holder: Address,
    /// When `true`, `ManagePosition` exits MUST carry a verified paired accounting leaf under
    /// [`Self::active_merkle_root`].
    pub require_paired_accounting: bool,
    /// Optional explicit allowlist of `position_id` values (empty allows any leaf in the tree).
    pub allowed_position_ids: BTreeSet<U256>,
}

/// Pre-committed Makina Caliber leaf & Merkle proof artifact verified by Tier 1 custody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaCaliberLeafArtifact {
    /// Target verifier dialect.
    pub dialect: MakinaDialect,
    /// Target Caliber / `MakinaXModule` contract address.
    pub caliber_address: Address,
    /// Weiroll command words committed in the Merkle leaf.
    pub commands: Vec<B256>,
    /// Initial Weiroll state slots committed in the Merkle leaf.
    pub state: Vec<Bytes>,
    /// MSB-first `uint128` checked-slot bitmap.
    pub checked_bitmap: u128,
    /// Sorted-pair Merkle proof siblings in leaf-to-root order.
    pub merkle_proof: Vec<B256>,
    /// Caliber v2 / `MakinaX` instruction metadata and optional paired accounting instruction.
    pub dispatch: Option<MakinaCaliberDispatch>,
}

/// One Safe owner's pre-signed ECDSA signature over `safe_tx_hash` (Path A).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeOwnerSignature {
    /// Expected Safe owner address (must appear in [`SafePin::owners`]).
    pub owner: Address,
    /// ECDSA signature over the canonical EIP-712 Safe v1.4.1 `safeTxHash`.
    pub signature: Signature,
}

/// Tier 2 Safe Path A configuration (owner-pre-signed `SafeTx`, zero Safe modules, `E7106`
/// unchanged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafePreSignedConfig {
    /// Expected Gnosis Safe address (`recipient == expected_safe`).
    pub expected_safe: Address,
    /// Expected `HpmPostConditionGuardV2` address (defaults to
    /// [`HPM_POST_CONDITION_GUARD_V2_ADDRESS`]).
    pub required_guard_v2_address: Address,
}

impl SafePreSignedConfig {
    /// Creates a Safe Path A configuration pinned to `expected_safe` and canonical
    /// [`HPM_POST_CONDITION_GUARD_V2_ADDRESS`].
    #[must_use]
    pub const fn new(expected_safe: Address) -> Self {
        Self {
            expected_safe,
            required_guard_v2_address: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
        }
    }
}

/// Pre-signed EIP-712 Safe transaction artifact held exclusively inside `hpm-exec` (Path A).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafePreSignedArtifact {
    /// Pinned Safe executable (includes `safe`, `tx`, `safe_tx_hash`, and `inner` calls).
    pub safe_executable: SafeExecutable,
    /// Owner ECDSA signatures sorted strictly ascending by owner address.
    pub owner_signatures: Vec<SafeOwnerSignature>,
    /// Hard exit deadline in Unix seconds.
    pub deadline: u64,
    /// Sealed step bounds committing `BoundKind::Recipient` and `BoundKind::Deadline`.
    pub bounds: Vec<StepBound>,
}

/// Tier 2 Safe Path B configuration — targeted `ADR-029` `E7106` carve-out (`ADR-030 §3`).
///
/// Disabled by default (`enabled: false`). Enforces ALL 4 binding `ADR-030` invariants
/// fail-closed with [`DiagCode::E7106`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafePinnedModuleConfig {
    /// Invariant (i): explicit opt-in switch (MUST default to `false`!).
    pub enabled: bool,
    /// Expected Gnosis Safe address (`recipient == safe_address`).
    pub safe_address: Address,
    /// Invariant (ii): sole permitted Safe Sentinel Exit Module address (must be pinned in
    /// `ContractRegistry`).
    pub allowed_module_address: Address,
    /// Invariant (ii): expected runtime bytecode `keccak256` pinned in `ContractRegistry` and
    /// verified live on-chain.
    pub allowed_module_codehash: B256,
    /// Invariant (ii): expected EIP-1967 implementation runtime bytecode `keccak256` when the
    /// pinned module is a proxy.
    pub allowed_module_impl_codehash: Option<B256>,
    /// Invariant (iii): explicit least-privilege `(target, selector)` allowlist for inner actions.
    pub allowed_targets_and_selectors: BTreeSet<(Address, [u8; 4])>,
    /// Invariant (iii): mandatory `HpmPostConditionGuardV2` contract address.
    pub required_guard_v2_address: Address,
    /// When `true` (default), verifies live runtime bytecode at `required_guard_v2_address`
    /// matches [`CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH`].
    pub verify_guard_v2_live_codehash: bool,
}

impl SafePinnedModuleConfig {
    /// Creates a **disabled-by-default** (`enabled: false`) Safe Path B configuration.
    #[must_use]
    pub const fn disabled(
        safe_address: Address,
        allowed_module_address: Address,
        allowed_module_codehash: B256,
    ) -> Self {
        Self {
            enabled: false,
            safe_address,
            allowed_module_address,
            allowed_module_codehash,
            allowed_module_impl_codehash: None,
            allowed_targets_and_selectors: BTreeSet::new(),
            required_guard_v2_address: HPM_POST_CONDITION_GUARD_V2_ADDRESS,
            verify_guard_v2_live_codehash: true,
        }
    }
}

/// Safe Path B module exit payload inspected against all four `ADR-030` invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeModuleExitArtifact {
    /// Observed pinned Safe configuration (`modules`, `tx_guard`, `owners`, `threshold`).
    pub safe: SafePin,
    /// Target Safe Sentinel Exit Module address invoked by the outer EOA transaction.
    pub module_address: Address,
    /// Ordered inner calls executed by the Safe module (must open with `GuardV2` precondition,
    /// execute only allowlisted `(target, selector)` calls, and close with `GuardV2` post-condition).
    pub inner_calls: Vec<MultiSendCall>,
    /// Declared bounds committing `BoundKind::Recipient == safe.address`.
    pub bounds: Vec<StepBound>,
}

/// Active custody policy enforced by [`GuardianDaemon`] (`ADR-030 §3`, defaults to Tier 0).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-mode ADR-030 custody-tier policy ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardianCustodyPolicy {
    /// Tier 0 default: emits unsigned `SealedExecutable` + `SimulationCertificate` JSON payload
    /// without touching any signer.
    UnsignedOnly {
        /// Optional directory where unsigned JSON exports are written atomically.
        output_dir: Option<PathBuf>,
    },
    /// Tier 1: Makina Caliber pre-committed Merkle leaf + paired accounting verification.
    MakinaCaliberLeaf(MakinaLeafGuardConfig),
    /// Tier 2 Safe Path A: rolling owner-pre-signed EIP-712 `SafeTx` (zero modules, `E7106`
    /// unchanged).
    SafePreSignedPathA(SafePreSignedConfig),
    /// Tier 2 Safe Path B: explicitly opted-in, manifest-codehash-pinned Safe Sentinel Exit
    /// Module (`ADR-030` targeted `E7106` carve-out).
    SafePinnedModulePathB(SafePinnedModuleConfig),
    /// Tier 2 EOA: strictly enforces protocol-native `NativeArg` bounds (`E7100` fail-closed
    /// otherwise).
    EoaNativeArgOnly,
}

impl Default for GuardianCustodyPolicy {
    fn default() -> Self {
        Self::UnsignedOnly { output_dir: None }
    }
}

impl GuardianCustodyPolicy {
    /// Returns the wire [`GuardianCustodyTier`] corresponding to this policy.
    #[must_use]
    pub const fn wire_tier(&self) -> GuardianCustodyTier {
        match self {
            Self::UnsignedOnly { .. } => GuardianCustodyTier::Tier0UnsignedWebhook,
            Self::MakinaCaliberLeaf(_) => GuardianCustodyTier::Tier1MakinaLeaf,
            Self::SafePreSignedPathA(_) => GuardianCustodyTier::Tier2SafePresigned,
            Self::SafePinnedModulePathB(_) => GuardianCustodyTier::Tier2SafeModule,
            Self::EoaNativeArgOnly => GuardianCustodyTier::Tier2EoaGuardian,
        }
    }
}

/// Custody-tier-specific verification artifact attached to a [`RegisteredExitPlan`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed custody artifact ontology matching GuardianCustodyPolicy 1:1"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyExitArtifact {
    /// Tier 0 unsigned export (no signing credentials or delegation artifact).
    Unsigned,
    /// Tier 1 Makina Caliber Merkle leaf proof & optional paired accounting leaf.
    MakinaLeaf(MakinaCaliberLeafArtifact),
    /// Tier 2 Safe Path A owner-pre-signed EIP-712 `SafeTx`.
    SafePreSigned(Box<SafePreSignedArtifact>),
    /// Tier 2 Safe Path B pinned module exit call bundle.
    SafePinnedModule(SafeModuleExitArtifact),
    /// Tier 2 EOA exit verified purely via `outer_executable.bounds` (`NativeArg` required).
    EoaNativeArg,
}

/// Pre-authorized exit plan registered inside the isolated guardian daemon and referenced by
/// `(policy_id, exit_plan_digest)` from [`ProtectionTriggerIntent`].
///
/// Because Sentinel NEVER sends arbitrary calldata over IPC, the guardian executes ONLY
/// pre-registered plans whose digest matches `intent.exit_plan_digest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredExitPlan {
    /// Authorizing `policy "protect"` digest.
    pub policy_id: B256,
    /// Pre-committed exit plan digest matching `ProtectionTriggerIntent::exit_plan_digest`.
    pub exit_plan_digest: B256,
    /// Holder custody account address.
    pub holder: Address,
    /// Target chain.
    pub chain: Chain,
    /// Pinned plan block reference used when constructing [`GateCertificate`].
    pub plan_block: BlockRef,
    /// Concrete outer executable signed/submitted (or exported unsigned in Tier 0).
    pub outer_executable: SealedExecutable,
    /// Plan approval sealing executable ID, gas ceiling, fee ceilings, cancel ceilings, and expiry.
    pub approval: PlanApproval,
    /// Baseline simulation certificate emitted alongside [`SealedExecutable`] in Tier 0 exports.
    pub base_simulation_certificate: SimulationCertificate,
    /// Custody-tier verification artifact.
    pub custody_artifact: CustodyExitArtifact,
    /// Default EIP-1559 gas limit (`<= outer_executable.gas_ceiling`).
    pub default_gas_limit: u64,
    /// Default EIP-1559 `maxFeePerGas` in wei (clamped to approval ceiling & base fee).
    pub default_max_fee_per_gas: u128,
    /// Default EIP-1559 `maxPriorityFeePerGas` in wei (clamped to `c_bribe_max_wei / gas_limit`).
    pub default_max_priority_fee_per_gas: u128,
}

// ============================================================================
// Pure Custody-Tier Verification Functions
// ============================================================================

/// Returns `true` iff `selector` is an allowlisted `HpmPostConditionGuardV2` precondition
/// function selector.
#[must_use]
pub fn is_guard_v2_precondition_selector(selector: [u8; 4]) -> bool {
    GUARD_V2_PRECONDITION_SELECTORS.contains(&selector)
}

/// Returns `true` iff `selector` is an allowlisted `HpmPostConditionGuardV2` post-condition
/// function selector.
#[must_use]
pub fn is_guard_v2_postcondition_selector(selector: [u8; 4]) -> bool {
    GUARD_V2_POSTCONDITION_SELECTORS.contains(&selector)
}

fn call_selector(data: &[u8]) -> Option<[u8; 4]> {
    let head = data.get(..4)?;
    head.try_into().ok()
}

/// Computes the canonical EIP-712 Safe v1.4.1 `safeTxHash` matching `hpm-lowering` byte-for-byte
/// using zero-allocation streaming `Keccak256` (`#18`, `#91`).
#[must_use]
pub fn compute_safe_eip712_tx_hash(chain: Chain, safe: &SafePin, tx: &SafeTx) -> B256 {
    let mut domain_hasher = Keccak256::new();
    domain_hasher.update(SAFE_DOMAIN_SEPARATOR_TYPEHASH.as_slice());
    domain_hasher.update([0u8; 24]);
    domain_hasher.update(chain.chain_id().0.to_be_bytes());
    domain_hasher.update([0u8; 12]);
    domain_hasher.update(safe.address.as_slice());
    let domain = domain_hasher.finalize();

    let (to, data, operation): (Address, &[u8], u8) = match tx {
        SafeTx::Batch { multisend, data } => (*multisend, data.as_ref(), 1),
        SafeTx::Rejection => (safe.address, &[], 0),
    };
    let data_hash = keccak256(data);
    let mut struct_hasher = Keccak256::new();
    struct_hasher.update(SAFE_TX_TYPEHASH.as_slice());
    struct_hasher.update([0u8; 12]);
    struct_hasher.update(to.as_slice());
    struct_hasher.update([0u8; 32]); // value = 0
    struct_hasher.update(data_hash.as_slice());
    struct_hasher.update([0u8; 31]);
    struct_hasher.update([operation]);
    struct_hasher.update([0u8; 32]); // safeTxGas = 0
    struct_hasher.update([0u8; 32]); // baseGas = 0
    struct_hasher.update([0u8; 32]); // gasPrice = 0
    struct_hasher.update([0u8; 32]); // gasToken = Address::ZERO
    struct_hasher.update([0u8; 32]); // refundReceiver = Address::ZERO
    struct_hasher.update(safe.nonce.to_be_bytes::<32>());
    let struct_hash = struct_hasher.finalize();

    let mut digest_hasher = Keccak256::new();
    digest_hasher.update([0x19u8, 0x01u8]);
    digest_hasher.update(domain.as_slice());
    digest_hasher.update(struct_hash.as_slice());
    digest_hasher.finalize()
}

fn compute_makina_commands_hash(commands: &[B256]) -> B256 {
    let mut hasher = Keccak256::new();
    for cmd in commands {
        hasher.update(cmd.as_slice());
    }
    hasher.finalize()
}

fn compute_packed_address_hash(tokens: &[Address]) -> B256 {
    let mut hasher = Keccak256::new();
    for token in tokens {
        hasher.update([0u8; 12]);
        hasher.update(token.as_slice());
    }
    hasher.finalize()
}

fn compute_medici_state_hash(state: &[Bytes], checked_bitmap: u128) -> Result<B256, GuardianError> {
    if state.len() > MAKINA_MAX_STATE_SLOTS {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "Makina state slot count {} exceeds {MAKINA_MAX_STATE_SLOTS}",
            state.len()
        )));
    }
    if checked_bitmap == 0 {
        return Ok(B256::ZERO);
    }
    let mut hasher = Keccak256::new();
    for (idx, slot) in state.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).map_err(|_| {
            GuardianError::MakinaLeafInvalid("Makina state slot index overflow".to_owned())
        })?;
        let shift = 127u32.checked_sub(idx_u32).ok_or_else(|| {
            GuardianError::MakinaLeafInvalid("Makina state slot index >= 127".to_owned())
        })?;
        if (checked_bitmap & (1u128 << shift)) != 0 {
            hasher.update(slot.as_ref());
        }
    }
    Ok(hasher.finalize())
}

fn compute_caliber_state_hash(
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, GuardianError> {
    if state.len() > MAKINA_MAX_STATE_SLOTS {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "Makina state slot count {} exceeds {MAKINA_MAX_STATE_SLOTS}",
            state.len()
        )));
    }
    if checked_bitmap == 0 {
        return Ok(B256::ZERO);
    }
    let mut hasher = Keccak256::new();
    for (idx, slot) in state.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).map_err(|_| {
            GuardianError::MakinaLeafInvalid("Makina state slot index overflow".to_owned())
        })?;
        let shift = 127u32.checked_sub(idx_u32).ok_or_else(|| {
            GuardianError::MakinaLeafInvalid("Makina state slot index >= 127".to_owned())
        })?;
        if (checked_bitmap & (1u128 << shift)) != 0 {
            let slot_hash = keccak256(slot);
            hasher.update(slot_hash.as_slice());
        }
    }
    Ok(hasher.finalize())
}

/// Computes the exact `MediciV1` single-hashed Merkle leaf (`Caliber` v1).
///
/// # Errors
///
/// Returns [`GuardianError::MakinaLeafInvalid`] (`E5015`) if `state.len() > 127`.
pub fn compute_guardian_medici_v1_leaf(
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, GuardianError> {
    let commands_hash = compute_makina_commands_hash(commands);
    let state_hash = compute_medici_state_hash(state, checked_bitmap)?;
    let mut preimage = [0u8; 96];
    if let Some(dst) = preimage.get_mut(0..32) {
        dst.copy_from_slice(commands_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(32..64) {
        dst.copy_from_slice(state_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(80..96) {
        dst.copy_from_slice(&checked_bitmap.to_be_bytes());
    }
    Ok(keccak256(preimage))
}

/// Asset vs debt side selector for Makina Caliber v2 / `MakinaX` leaf hashing.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Makina Caliber asset vs debt position side ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MakinaPositionSide {
    /// Positive collateral/LP/vault asset position (`isDebt = false`).
    Asset,
    /// Borrowed debt liability position (`isDebt = true`).
    Debt,
}

impl MakinaPositionSide {
    /// Returns `true` iff this side represents a debt liability position.
    #[must_use]
    pub const fn is_debt(self) -> bool {
        matches!(self, Self::Debt)
    }
}

/// Computes the exact `MakinaCoreV2` (`Caliber.sol:878-895`) / `MakinaX`
/// (`WeirollComponent.sol:260-285`) `OpenZeppelin` double-hashed Merkle leaf.
///
/// # Errors
///
/// Returns [`GuardianError::MakinaLeafInvalid`] (`E5015`) if `state.len() > 127`.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors all fields of ICaliber.Instruction cleanly"
)]
pub fn compute_guardian_caliber_v2_leaf(
    position_id: U256,
    side: MakinaPositionSide,
    group_id: U256,
    instruction_type: u8,
    affected_tokens: &[Address],
    position_tokens: &[Address],
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, GuardianError> {
    let commands_hash = compute_makina_commands_hash(commands);
    let state_hash = compute_caliber_state_hash(state, checked_bitmap)?;
    let affected_tokens_hash = compute_packed_address_hash(affected_tokens);
    let position_tokens_hash = compute_packed_address_hash(position_tokens);

    // Stream the exact 9-word static ABI encoding (`Caliber.sol:878-895` /
    // `WeirollComponent.sol:260-285`) with zero heap allocations (`#18`, `#91`).
    let mut hasher = Keccak256::new();
    hasher.update(commands_hash.as_slice());
    hasher.update(state_hash.as_slice());
    hasher.update([0u8; 16]);
    hasher.update(checked_bitmap.to_be_bytes());
    hasher.update(position_id.to_be_bytes::<32>());
    hasher.update([0u8; 31]);
    hasher.update([u8::from(matches!(side, MakinaPositionSide::Debt))]);
    hasher.update(group_id.to_be_bytes::<32>());
    hasher.update(affected_tokens_hash.as_slice());
    hasher.update(position_tokens_hash.as_slice());
    hasher.update([0u8; 31]);
    hasher.update([instruction_type]);
    let inner_hash = hasher.finalize();
    Ok(keccak256(inner_hash.as_slice()))
}

/// Verifies a Tier 1 Makina Caliber Merkle leaf artifact and its paired accounting instruction
/// against `config` (`ADR-030 §3`).
///
/// # Errors
///
/// Returns [`GuardianError::MakinaLeafInvalid`] (`E5015`) if the Caliber address/dialect
/// disagrees, the Merkle proof does not reconstruct `config.active_merkle_root`, or required
/// paired accounting fails verification.
pub fn verify_makina_caliber_leaf(
    config: &MakinaLeafGuardConfig,
    artifact: &MakinaCaliberLeafArtifact,
    outer_executable: &SealedExecutable,
) -> Result<B256, GuardianError> {
    if config.active_merkle_root.is_zero() {
        return Err(GuardianError::MakinaLeafInvalid(
            "active Makina Caliber Merkle root must be non-zero".to_owned(),
        ));
    }
    if artifact.caliber_address != config.caliber_address {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "artifact caliber {} != configured {}",
            artifact.caliber_address, config.caliber_address
        )));
    }
    if artifact.dialect != config.dialect {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "artifact dialect {:?} != configured {:?}",
            artifact.dialect, config.dialect
        )));
    }
    if artifact.commands.is_empty() {
        return Err(GuardianError::MakinaLeafInvalid(
            "Makina Caliber instruction commands must be non-empty".to_owned(),
        ));
    }
    let outer_tx = eoa_tx(outer_executable)?;
    if outer_tx.to != config.caliber_address {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "outer transaction target {} != pinned Caliber {}",
            outer_tx.to, config.caliber_address
        )));
    }

    let primary_leaf = match artifact.dialect {
        MakinaDialect::MediciV1 => compute_guardian_medici_v1_leaf(
            &artifact.commands,
            &artifact.state,
            artifact.checked_bitmap,
        )?,
        MakinaDialect::MakinaCoreV2 | MakinaDialect::MakinaX => {
            let Some(dispatch) = artifact.dispatch.as_ref() else {
                return Err(GuardianError::MakinaLeafInvalid(
                    "MakinaCoreV2/MakinaX artifact requires MakinaCaliberDispatch metadata"
                        .to_owned(),
                ));
            };
            if !config.allowed_position_ids.is_empty()
                && !config.allowed_position_ids.contains(&dispatch.position_id)
            {
                return Err(GuardianError::MakinaLeafInvalid(format!(
                    "Makina position_id {} is not in guardian allowlist",
                    dispatch.position_id
                )));
            }
            let side = if dispatch.is_debt {
                MakinaPositionSide::Debt
            } else {
                MakinaPositionSide::Asset
            };
            let leaf = compute_guardian_caliber_v2_leaf(
                dispatch.position_id,
                side,
                dispatch.group_id,
                dispatch.entrypoint.instruction_type(),
                &dispatch.affected_tokens,
                &dispatch.position_tokens,
                &artifact.commands,
                &artifact.state,
                artifact.checked_bitmap,
            )?;

            if let MakinaCaliberEntrypoint::ManagePosition { paired_accounting } =
                &dispatch.entrypoint
            {
                verify_makina_paired_accounting(config, dispatch, paired_accounting.as_deref())?;
            }
            leaf
        }
    };

    if !verify_merkle_proof(
        primary_leaf,
        &artifact.merkle_proof,
        config.active_merkle_root,
    ) {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "primary Makina leaf {primary_leaf} failed Merkle proof verification against root {}",
            config.active_merkle_root
        )));
    }

    Ok(primary_leaf)
}

fn verify_makina_paired_accounting(
    config: &MakinaLeafGuardConfig,
    dispatch: &MakinaCaliberDispatch,
    paired_accounting: Option<&MakinaAccountingDispatch>,
) -> Result<(), GuardianError> {
    let Some(acct) = paired_accounting else {
        if config.require_paired_accounting {
            return Err(GuardianError::MakinaLeafInvalid(
                "ManagePosition exit requires paired accounting instruction under active Merkle root"
                    .to_owned(),
            ));
        }
        return Ok(());
    };
    if acct.commands.is_empty() {
        return Err(GuardianError::MakinaLeafInvalid(
            "paired Makina accounting instruction commands must be non-empty".to_owned(),
        ));
    }
    if !acct.state.is_empty() && acct.state_bitmap == 0 {
        return Err(GuardianError::MakinaLeafInvalid(
            "paired Makina accounting instruction has unchecked state slots (bitmap == 0)"
                .to_owned(),
        ));
    }
    let side = if dispatch.is_debt {
        MakinaPositionSide::Debt
    } else {
        MakinaPositionSide::Asset
    };
    let acct_leaf = compute_guardian_caliber_v2_leaf(
        dispatch.position_id,
        side,
        acct.group_id,
        MakinaCaliberEntrypoint::AccountForPosition.instruction_type(),
        &acct.affected_tokens,
        &acct.position_tokens,
        &acct.commands,
        &acct.state,
        acct.state_bitmap,
    )?;
    if !verify_merkle_proof(acct_leaf, &acct.merkle_proof, config.active_merkle_root) {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "paired Makina accounting leaf {acct_leaf} failed Merkle proof verification against root {}",
            config.active_merkle_root
        )));
    }
    Ok(())
}

/// Verifies a Tier 2 Safe Path A owner-pre-signed EIP-712 `SafeTx` (`ADR-030 §3`, zero Safe
/// modules permitted — preserves `ADR-029` `E7106` unchanged).
///
/// # Errors
///
/// Returns:
/// - [`GuardianError::SafeModuleOrGuardPolicy`] (`E7106`) if any Safe module or transaction guard
///   is enabled, if `safe.address != config.expected_safe`, if `recipient != safe`, or if
///   `HpmPostConditionGuardV2` precondition/post-condition calls are missing.
/// - [`GuardianError::SafeSignatureInvalid`] (`E8106`) if `safe_tx_hash` mismatches, threshold is
///   unmet, owner signatures are unsorted/duplicated/non-owners, or ECDSA recovery fails.
/// - [`GuardianError::IntentExpired`] (`E9130`) if `artifact.deadline <= now_unix_secs`.
pub fn verify_safe_presigned_path_a(
    config: &SafePreSignedConfig,
    chain: Chain,
    artifact: &SafePreSignedArtifact,
    outer_executable: &SealedExecutable,
    now_unix_secs: u64,
) -> Result<B256, GuardianError> {
    let safe = &artifact.safe_executable.safe;
    if safe.address != config.expected_safe {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A address {} != expected {}",
            safe.address, config.expected_safe
        )));
    }
    if !safe.modules.is_empty() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A prohibits enabled Safe modules (found {} modules; ADR-029 E7106)",
            safe.modules.len()
        )));
    }
    if !safe.tx_guard.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A prohibits unpinned Safe tx_guard {} (ADR-029 E7106)",
            safe.tx_guard
        )));
    }
    if artifact.deadline <= now_unix_secs {
        return Err(GuardianError::IntentExpired(format!(
            "Safe Path A pre-signed exit deadline {} <= now {now_unix_secs}",
            artifact.deadline
        )));
    }
    let outer_tx = eoa_tx(outer_executable)?;
    if outer_tx.to != safe.address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A outer submitter target {} != Safe {}",
            outer_tx.to, safe.address
        )));
    }

    // Recompute canonical EIP-712 Safe v1.4.1 safeTxHash and validate owner signatures.
    let expected_hash = compute_safe_eip712_tx_hash(chain, safe, &artifact.safe_executable.tx);
    if expected_hash != artifact.safe_executable.safe_tx_hash {
        return Err(GuardianError::SafeSignatureInvalid(format!(
            "SafeTx EIP-712 hash mismatch: expected {expected_hash}, artifact claims {}",
            artifact.safe_executable.safe_tx_hash
        )));
    }
    verify_safe_owner_signatures(safe, expected_hash, &artifact.owner_signatures)?;

    // Verify recipient == safe and deadline bound.
    verify_safe_recipient_bounds(&artifact.bounds, safe.address)?;
    let has_deadline = artifact.bounds.iter().any(|b| match b.bound {
        BoundKind::Deadline { unix } => unix == artifact.deadline && unix > now_unix_secs,
        _ => false,
    });
    if !has_deadline {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A exit is missing an active matching BoundKind::Deadline".to_owned(),
        ));
    }

    // Verify opening GuardV2 precondition + closing post-condition calls on SafeTx::Batch.
    if matches!(artifact.safe_executable.tx, SafeTx::Batch { .. }) {
        verify_guard_v2_envelope_calls(
            &artifact.safe_executable.inner,
            config.required_guard_v2_address,
            "Safe Path A",
        )?;
    }

    Ok(expected_hash)
}

fn verify_safe_owner_signatures(
    safe: &SafePin,
    expected_hash: B256,
    owner_signatures: &[SafeOwnerSignature],
) -> Result<(), GuardianError> {
    if safe.threshold == 0 {
        return Err(GuardianError::SafeSignatureInvalid(
            "Safe threshold must be >= 1".to_owned(),
        ));
    }
    let required_sigs = usize::from(safe.threshold);
    if owner_signatures.len() < required_sigs {
        return Err(GuardianError::SafeSignatureInvalid(format!(
            "SafeTx owner signatures {} < threshold {required_sigs}",
            owner_signatures.len()
        )));
    }
    let mut prev_owner: Option<Address> = None;
    for sig_entry in owner_signatures {
        if let Some(prev) = prev_owner
            && sig_entry.owner <= prev
        {
            return Err(GuardianError::SafeSignatureInvalid(
                "SafeTx owner signatures must be unique and sorted strictly ascending by owner address"
                    .to_owned(),
            ));
        }
        if !safe.owners.contains_key(&sig_entry.owner) {
            return Err(GuardianError::SafeSignatureInvalid(format!(
                "signer {} is not a pinned Safe owner",
                sig_entry.owner
            )));
        }
        let recovered = sig_entry
            .signature
            .recover_address_from_prehash(&expected_hash)
            .map_err(|_| {
                GuardianError::SafeSignatureInvalid(format!(
                    "invalid ECDSA SafeTx signature for owner {}",
                    sig_entry.owner
                ))
            })?;
        if recovered != sig_entry.owner {
            return Err(GuardianError::SafeSignatureInvalid(format!(
                "SafeTx signature recovered {recovered}, expected owner {}",
                sig_entry.owner
            )));
        }
        prev_owner = Some(sig_entry.owner);
    }
    Ok(())
}

fn verify_safe_recipient_bounds(
    bounds: &[StepBound],
    safe_address: Address,
) -> Result<(), GuardianError> {
    let mut seen_recipient = false;
    for step_bound in bounds {
        if let BoundKind::Recipient { address } = step_bound.bound {
            seen_recipient = true;
            if address != safe_address {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "Safe exit recipient {address} != Safe address {safe_address}"
                )));
            }
        }
    }
    if !seen_recipient {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe exit must explicitly bind BoundKind::Recipient == safe".to_owned(),
        ));
    }
    Ok(())
}

fn verify_guard_v2_envelope_calls(
    inner_calls: &[MultiSendCall],
    guard_v2_address: Address,
    context: &'static str,
) -> Result<(), GuardianError> {
    let Some(first) = inner_calls.first() else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} batch must not be empty"
        )));
    };
    let Some(last) = inner_calls.last() else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} batch must not be empty"
        )));
    };
    if inner_calls.len() < 3 {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} batch requires opening GuardV2 precondition, >=1 action call, and closing GuardV2 post-condition"
        )));
    }
    let Some(first_sel) = call_selector(first.data.as_ref()) else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} opening GuardV2 precondition call lacks 4-byte selector"
        )));
    };
    if first.to != guard_v2_address || !is_guard_v2_precondition_selector(first_sel) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} must open with HpmPostConditionGuardV2 ({guard_v2_address}) precondition call"
        )));
    }
    let Some(last_sel) = call_selector(last.data.as_ref()) else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} closing GuardV2 post-condition call lacks 4-byte selector"
        )));
    };
    if last.to != guard_v2_address || !is_guard_v2_postcondition_selector(last_sel) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "{context} must close with HpmPostConditionGuardV2 ({guard_v2_address}) post-condition call"
        )));
    }
    Ok(())
}

/// Verifies a Tier 2 Safe Path B pinned-module exit against ALL FOUR binding `ADR-030`
/// invariants, failing closed with [`DiagCode::E7106`] on any violation:
///
/// 1. Explicitly enabled in config/mandate (`config.enabled == true`; disabled by default).
/// 2. Module address + runtime `codehash` + optional proxy impl `codehash` pinned in
///    [`ContractRegistry`] (`contracts/manifest.toml`) AND verified live against `live_state`.
/// 3. Least-privilege scope: every non-guard inner call's `(target, selector)` is allowlisted,
///    `recipient == safe`, and mandatory opening `HpmPostConditionGuardV2` precondition + closing
///    post-condition calls are present.
/// 4. Every other Safe module or unpinned Safe transaction guard still fails closed with `E7106`.
///
/// # Errors
///
/// Returns [`GuardianError::SafeModuleOrGuardPolicy`] (`E7106`) on any invariant breach.
pub fn verify_safe_pinned_module_path_b<S: SimStateRead>(
    config: &SafePinnedModuleConfig,
    chain: Chain,
    registry: &ContractRegistry,
    live_state: &S,
    artifact: &SafeModuleExitArtifact,
    outer_executable: &SealedExecutable,
) -> Result<(), GuardianError> {
    // Invariant (i): explicit opt-in required (disabled by default!).
    if !config.enabled {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path B module carve-out is disabled by default; explicit opt-in required (ADR-030 E7106)"
                .to_owned(),
        ));
    }
    if config.allowed_module_address.is_zero()
        || is_empty_or_zero_codehash(config.allowed_module_codehash)
    {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path B module address and pinned runtime codehash must be non-zero (E7106)"
                .to_owned(),
        ));
    }

    // Invariant (iv): zero other Safe modules and zero unpinned tx_guard.
    if artifact.safe.address != config.safe_address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B safe {} != configured {} (E7106)",
            artifact.safe.address, config.safe_address
        )));
    }
    if !artifact.safe.tx_guard.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B prohibits unpinned Safe tx_guard {} (E7106)",
            artifact.safe.tx_guard
        )));
    }
    if artifact.module_address != config.allowed_module_address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe module {} is not the pinned Path B module {} (E7106)",
            artifact.module_address, config.allowed_module_address
        )));
    }
    if artifact.safe.modules.len() != 1
        || !artifact
            .safe
            .modules
            .contains(&config.allowed_module_address)
    {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe enabled modules {:?} violate Path B sole-pinned-module invariant (expected only {}; E7106)",
            artifact.safe.modules, config.allowed_module_address
        )));
    }

    let outer_tx = eoa_tx(outer_executable)?;
    if outer_tx.to != config.allowed_module_address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B outer transaction target {} != pinned module {} (E7106)",
            outer_tx.to, config.allowed_module_address
        )));
    }

    // Invariant (ii): manifest pin in ContractRegistry + live runtime & impl codehash verification.
    verify_safe_module_manifest_and_live_code(config, chain, registry, live_state)?;

    // Invariant (iii): least-privilege scope (GuardV2 precondition + allowlisted (target, selector)
    // + recipient == safe + GuardV2 post-condition).
    verify_safe_module_inner_scope(config, artifact)
}

fn verify_safe_module_manifest_and_live_code<S: SimStateRead>(
    config: &SafePinnedModuleConfig,
    chain: Chain,
    registry: &ContractRegistry,
    live_state: &S,
) -> Result<(), GuardianError> {
    let Some(manifest_entry) =
        registry.get_by_address(chain.chain_id(), config.allowed_module_address)
    else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe module {} on {chain} is not pinned in ContractRegistry manifest (E7106)",
            config.allowed_module_address
        )));
    };
    if is_empty_or_zero_codehash(manifest_entry.codehash)
        || manifest_entry.codehash != config.allowed_module_codehash
    {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe module {} manifest codehash {} != configured {} (E7106)",
            config.allowed_module_address, manifest_entry.codehash, config.allowed_module_codehash
        )));
    }

    let observed_module_hash =
        read_live_runtime_codehash(live_state, config.allowed_module_address)?;
    if observed_module_hash != manifest_entry.codehash {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe module {} live codehash {observed_module_hash} drifted from manifest pin {} (E7106)",
            config.allowed_module_address, manifest_entry.codehash
        )));
    }

    if manifest_entry.proxy_kind != ProxyKind::None || config.allowed_module_impl_codehash.is_some()
    {
        let Some(manifest_impl_hash) = manifest_entry.implementation_codehash else {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "proxy Safe module {} is missing implementation_codehash in ContractRegistry (E7106)",
                config.allowed_module_address
            )));
        };
        let Some(config_impl_hash) = config.allowed_module_impl_codehash else {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "proxy Safe module {} requires allowed_module_impl_codehash in Path B config (E7106)",
                config.allowed_module_address
            )));
        };
        if is_empty_or_zero_codehash(manifest_impl_hash) || manifest_impl_hash != config_impl_hash {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "proxy Safe module {} impl codehash pin mismatch: manifest={manifest_impl_hash}, config={config_impl_hash} (E7106)",
                config.allowed_module_address
            )));
        }
        let impl_slot_val = live_state
            .storage_at(
                config.allowed_module_address,
                U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            )
            .map_err(|err| {
                GuardianError::SafeModuleOrGuardPolicy(format!(
                    "failed reading EIP-1967 implementation slot for Safe module {}: {err} (E7106)",
                    config.allowed_module_address
                ))
            })?;
        let impl_bytes: [u8; 32] = impl_slot_val.to_be_bytes();
        let impl_addr = Address::from_slice(impl_bytes.get(12..32).ok_or_else(|| {
            GuardianError::SafeModuleOrGuardPolicy(
                "invalid EIP-1967 slot slice while verifying Safe module implementation (E7106)"
                    .to_owned(),
            )
        })?);
        if impl_addr.is_zero() {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "proxy Safe module {} has zero live EIP-1967 implementation address (E7106)",
                config.allowed_module_address
            )));
        }
        let live_impl_hash = read_live_runtime_codehash(live_state, impl_addr)?;
        if live_impl_hash != manifest_impl_hash {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "proxy Safe module {} live implementation {impl_addr} codehash {live_impl_hash} != pinned {manifest_impl_hash} (E7106)",
                config.allowed_module_address
            )));
        }
    }

    if config.verify_guard_v2_live_codehash {
        let guard_live_hash =
            read_live_runtime_codehash(live_state, config.required_guard_v2_address)?;
        if guard_live_hash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "HpmPostConditionGuardV2 at {} live codehash {guard_live_hash} != canonical {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH} (E7106)",
                config.required_guard_v2_address
            )));
        }
    }
    Ok(())
}

fn verify_safe_module_inner_scope(
    config: &SafePinnedModuleConfig,
    artifact: &SafeModuleExitArtifact,
) -> Result<(), GuardianError> {
    verify_safe_recipient_bounds(&artifact.bounds, artifact.safe.address)?;
    verify_guard_v2_envelope_calls(
        &artifact.inner_calls,
        config.required_guard_v2_address,
        "Safe Path B",
    )?;
    if config.allowed_targets_and_selectors.is_empty() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path B allowed_targets_and_selectors allowlist must be non-empty (E7106)"
                .to_owned(),
        ));
    }
    let middle_end = artifact.inner_calls.len().saturating_sub(1);
    let middle_calls = artifact.inner_calls.get(1..middle_end).unwrap_or(&[]);
    let mut non_guard_action_count: usize = 0;
    for call in middle_calls {
        let Some(sel) = call_selector(call.data.as_ref()) else {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "Safe Path B inner call to {} lacks 4-byte function selector (E7106)",
                call.to
            )));
        };
        if call.to == config.required_guard_v2_address {
            if sel != GUARD_V2_SNAPSHOT_BALANCES_SELECTOR
                && !is_guard_v2_precondition_selector(sel)
                && !is_guard_v2_postcondition_selector(sel)
            {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "Safe Path B inner GuardV2 call uses unallowlisted selector 0x{} (E7106)",
                    hex::encode(sel)
                )));
            }
            continue;
        }
        if !config
            .allowed_targets_and_selectors
            .contains(&(call.to, sel))
        {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "Safe Path B inner call ({}, 0x{}) is outside least-privilege allowlist (E7106)",
                call.to,
                hex::encode(sel)
            )));
        }
        non_guard_action_count = non_guard_action_count.saturating_add(1);
    }
    if non_guard_action_count == 0 {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path B exit must contain at least one allowlisted protocol exit call (E7106)"
                .to_owned(),
        ));
    }
    Ok(())
}

fn read_live_runtime_codehash<S: SimStateRead>(
    live_state: &S,
    address: Address,
) -> Result<B256, GuardianError> {
    let account = live_state
        .basic_account(address)
        .map_err(|err| {
            GuardianError::SafeModuleOrGuardPolicy(format!(
                "failed reading live account {address}: {err} (E7106)"
            ))
        })?
        .ok_or_else(|| {
            GuardianError::SafeModuleOrGuardPolicy(format!(
                "contract {address} has no deployed account in live pinned state (E7106)"
            ))
        })?;
    let code_hash = account.normalized_code_hash();
    if is_empty_or_zero_codehash(code_hash) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "contract {address} has empty runtime code in live pinned state (E7106)"
        )));
    }
    let bytecode = live_state.code_by_hash(code_hash).map_err(|err| {
        GuardianError::SafeModuleOrGuardPolicy(format!(
            "failed reading live bytecode for {address} (codehash {code_hash}): {err} (E7106)"
        ))
    })?;
    let raw_bytes = bytecode.original_byte_slice();
    if raw_bytes.is_empty() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "contract {address} resolved empty runtime bytecode (E7106)"
        )));
    }
    let computed = keccak256(raw_bytes);
    if computed != code_hash {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "contract {address} live bytecode keccak {computed} != account code_hash {code_hash} (E7106)"
        )));
    }
    Ok(computed)
}

/// Verifies a Tier 2 EOA exit strictly against protocol-native `NativeArg` bounds (`ADR-029 §3`,
/// `ADR-030 §3`), failing closed with [`DiagCode::E7100`] on any exit lacking `NativeArg` bounds.
///
/// # Errors
///
/// Returns [`GuardianError::EoaNativeArgRequired`] (`E7100`) if the executable is not an EOA
/// transaction from `expected_holder`, lacks a non-zero `MinReceived` enforced by `NativeArg`,
/// uses `SimulationGateOnly`/`BatchGuard` for output/recipient/spend/deadline bounds, or sends
/// proceeds to a foreign recipient.
pub fn verify_eoa_native_arg_only(
    exe: &SealedExecutable,
    expected_holder: Address,
    now_unix_secs: u64,
) -> Result<(), GuardianError> {
    let tx = match &exe.envelope {
        Envelope::Eoa(tx) => tx,
        Envelope::Safe(_) => {
            return Err(GuardianError::EoaNativeArgRequired(
                "EoaNativeArgOnly tier requires an EOA executable envelope (E7100)".to_owned(),
            ));
        }
    };
    if tx.from != expected_holder {
        return Err(GuardianError::EoaNativeArgRequired(format!(
            "EOA executable sender {} != expected holder {expected_holder} (E7100)",
            tx.from
        )));
    }
    if exe.deadline <= now_unix_secs {
        return Err(GuardianError::IntentExpired(format!(
            "EOA executable deadline {} <= now {now_unix_secs}",
            exe.deadline
        )));
    }

    let mut has_native_min_received = false;
    let mut has_native_recipient = false;
    for step_bound in &exe.bounds {
        match &step_bound.bound {
            BoundKind::MinReceived { amount, .. } => {
                if !matches!(
                    step_bound.mode,
                    EnforcementMode::NativeArg { .. } | EnforcementMode::NativeCheck { .. }
                ) {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA MinReceived bound enforced via {:?} instead of protocol-native NativeArg/NativeCheck (E7100)",
                        step_bound.mode
                    )));
                }
                if amount.is_zero() {
                    return Err(GuardianError::EoaNativeArgRequired(
                        "EOA NativeArg MinReceived bound must be strictly > 0 (non-vacuous; E7100)"
                            .to_owned(),
                    ));
                }
                has_native_min_received = true;
            }
            BoundKind::MaxSpent { .. } => {
                if !matches!(
                    step_bound.mode,
                    EnforcementMode::NativeArg { .. } | EnforcementMode::Allowance { .. }
                ) {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA MaxSpent bound enforced via {:?} instead of NativeArg/Allowance (E7100)",
                        step_bound.mode
                    )));
                }
            }
            BoundKind::Recipient { address } => {
                if !matches!(step_bound.mode, EnforcementMode::NativeArg { .. }) {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA Recipient bound enforced via {:?} instead of NativeArg (E7100)",
                        step_bound.mode
                    )));
                }
                if *address != expected_holder {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Recipient {address} != holder {expected_holder} (E7100)"
                    )));
                }
                has_native_recipient = true;
            }
            BoundKind::Deadline { unix } => {
                if !matches!(step_bound.mode, EnforcementMode::NativeArg { .. }) {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA Deadline bound enforced via {:?} instead of NativeArg (E7100)",
                        step_bound.mode
                    )));
                }
                if *unix != exe.deadline || *unix <= now_unix_secs {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Deadline {unix} invalid or disagrees with sealed deadline {} (E7100)",
                        exe.deadline
                    )));
                }
            }
            BoundKind::CodeIdentity { .. } => {}
        }
    }

    if !has_native_min_received {
        return Err(GuardianError::EoaNativeArgRequired(
            "EOA exit has no protocol-native NativeArg MinReceived bound (e.g. ERC-4626 without minAssetsOut; E7100)"
                .to_owned(),
        ));
    }
    if !has_native_recipient {
        return Err(GuardianError::EoaNativeArgRequired(
            "EOA exit has no protocol-native NativeArg Recipient bound pinning holder (E7100)"
                .to_owned(),
        ));
    }
    Ok(())
}

// ============================================================================
// Multi-Chain Submission Rails (`GuardianBroadcaster`)
// ============================================================================

/// Ethereum Mainnet PBS builder JSON-RPC submission format.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-format Ethereum L1 PBS builder RPC ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum L1BuilderMethod {
    /// Standard Flashbots / Beaver / Titan `eth_sendBundle` (plus `eth_cancelBundle`).
    #[default]
    EthSendBundle,
    /// MEV-Share `mev_sendBundle` v0.1 (`body: [{ tx, canRevert: false }]`).
    MevSendBundle,
}

/// Arbitrum One sequencer tip policy separating 125 ms Priority Gas Auction from FCFS fallback.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-mode Arbitrum One sequencer tip ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ArbitrumTipMode {
    /// Arbitrum 125 ms Priority Gas Auction (honors priority fee capped by `c_bribe_max_wei`).
    #[default]
    PriorityGasAuction,
    /// First-Come-First-Served fallback enforcing zero priority tip (`0` wei).
    FcfsZeroTip,
}

/// Configuration for [`GuardianBroadcaster`] covering Ethereum L1 PBS builders and L2 sequencer
/// RPCs (Base, Optimism, Arbitrum One).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianBroadcasterConfig {
    /// Ethereum Mainnet PBS builder/relay JSON-RPC endpoints.
    pub ethereum_builders: Vec<Url>,
    /// JSON-RPC method used on Ethereum Mainnet PBS builders.
    pub ethereum_bundle_method: L1BuilderMethod,
    /// Direct local/sequencer JSON-RPC endpoints per chain (`eth_sendRawTransaction`).
    pub sequencer_rpcs: BTreeMap<Chain, Url>,
    /// Arbitrum One sequencer tip mode (`PriorityGasAuction` vs `FcfsZeroTip` fallback).
    pub arbitrum_tip_mode: ArbitrumTipMode,
    /// HTTP connect timeout in milliseconds (default `3_000`).
    pub connect_timeout_ms: u64,
    /// HTTP request timeout in milliseconds (default `8_000`).
    pub request_timeout_ms: u64,
}

impl Default for GuardianBroadcasterConfig {
    fn default() -> Self {
        Self {
            ethereum_builders: Vec::new(),
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            sequencer_rpcs: BTreeMap::new(),
            arbitrum_tip_mode: ArbitrumTipMode::PriorityGasAuction,
            connect_timeout_ms: 3_000,
            request_timeout_ms: 8_000,
        }
    }
}

/// Result of broadcasting an exit over an L1 PBS builder or L2 sequencer inclusion rail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianBroadcastOutcome {
    /// Canonical transaction hash of the submitted exit transaction.
    pub tx_hash: B256,
    /// Number of endpoints that accepted the submission.
    pub accepted_endpoints: usize,
    /// Optional RFC-4122 builder `replacementUuid` string (Ethereum Mainnet bundles).
    pub replacement_uuid: Option<String>,
}

/// Hardened multi-chain inclusion-rail broadcaster for the isolated `hpm-exec` guardian daemon.
///
/// Uses a redirect-disabled, proxy-disabled `reqwest::Client` (strict RPC/builder data plane) and
/// enforces `canRevert: false` + strict omission of `T_threat` from `revertingTxHashes` /
/// `droppingTxHashes` on Ethereum Mainnet PBS bundles.
#[derive(Debug)]
pub struct GuardianBroadcaster {
    client: reqwest::Client,
    config: GuardianBroadcasterConfig,
    flashbots_signer: Option<ExecutionSigner>,
}

impl GuardianBroadcaster {
    /// Constructs a hardened [`GuardianBroadcaster`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Io`] if the HTTP client cannot be constructed.
    pub fn new(config: GuardianBroadcasterConfig) -> Result<Self, GuardianError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_millis(config.connect_timeout_ms.max(100)))
            .timeout(Duration::from_millis(config.request_timeout_ms.max(250)))
            .build()
            .map_err(|err| {
                GuardianError::Io(format!("failed constructing hardened HTTP client: {err}"))
            })?;
        Ok(Self {
            client,
            config,
            flashbots_signer: None,
        })
    }

    /// Attaches an optional Flashbots reputation/authentication [`ExecutionSigner`] used to sign
    /// `X-Flashbots-Signature` ONCE per pre-serialized L1 PBS bundle request body (`#29`).
    #[must_use]
    pub fn with_flashbots_signer(mut self, signer: ExecutionSigner) -> Self {
        self.flashbots_signer = Some(signer);
        self
    }

    /// Borrows the active broadcaster configuration.
    #[must_use]
    pub const fn config(&self) -> &GuardianBroadcasterConfig {
        &self.config
    }

    /// Formats a 16-byte UUID into canonical lowercase RFC-4122 hyphenated form.
    #[must_use]
    pub fn format_replacement_uuid(uuid: [u8; 16]) -> String {
        let h = hex::encode(uuid);
        let p1 = h.get(0..8).unwrap_or("");
        let p2 = h.get(8..12).unwrap_or("");
        let p3 = h.get(12..16).unwrap_or("");
        let p4 = h.get(16..20).unwrap_or("");
        let p5 = h.get(20..32).unwrap_or("");
        format!("{p1}-{p2}-{p3}-{p4}-{p5}")
    }

    /// Builds the exact Ethereum L1 PBS JSON-RPC request body (`eth_sendBundle` or
    /// `mev_sendBundle`) with `canRevert: false` and `T_threat` strictly omitted from
    /// `revertingTxHashes` and `droppingTxHashes`.
    #[must_use]
    pub fn build_l1_bundle_rpc_body(
        method: L1BuilderMethod,
        ordered_raw_txs: &[&[u8]],
        target_block_number: u64,
        replacement_uuid: Option<[u8; 16]>,
    ) -> serde_json::Value {
        let hex_txs: Vec<String> = ordered_raw_txs
            .iter()
            .map(|raw| format!("0x{}", hex::encode(raw)))
            .collect();
        let block_hex = format!("0x{target_block_number:x}");
        let uuid_str = replacement_uuid.map(Self::format_replacement_uuid);

        match method {
            L1BuilderMethod::EthSendBundle => {
                let mut param = serde_json::Map::new();
                param.insert("txs".to_owned(), serde_json::Value::from(hex_txs));
                param.insert(
                    "blockNumber".to_owned(),
                    serde_json::Value::String(block_hex),
                );
                param.insert(
                    "revertingTxHashes".to_owned(),
                    serde_json::Value::Array(Vec::new()),
                );
                param.insert(
                    "droppingTxHashes".to_owned(),
                    serde_json::Value::Array(Vec::new()),
                );
                param.insert("canRevert".to_owned(), serde_json::Value::Bool(false));
                if let Some(uuid) = uuid_str {
                    param.insert(
                        "replacementUuid".to_owned(),
                        serde_json::Value::String(uuid),
                    );
                }
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1u64,
                    "method": "eth_sendBundle",
                    "params": [serde_json::Value::Object(param)]
                })
            }
            L1BuilderMethod::MevSendBundle => {
                let body_entries: Vec<serde_json::Value> = hex_txs
                    .into_iter()
                    .map(|tx_hex| {
                        serde_json::json!({
                            "tx": tx_hex,
                            "canRevert": false
                        })
                    })
                    .collect();
                let mut param = serde_json::Map::new();
                param.insert(
                    "version".to_owned(),
                    serde_json::Value::String("v0.1".to_owned()),
                );
                param.insert(
                    "inclusion".to_owned(),
                    serde_json::json!({
                        "block": block_hex,
                        "maxBlock": format!("0x{:x}", target_block_number.saturating_add(1)),
                    }),
                );
                param.insert("body".to_owned(), serde_json::Value::Array(body_entries));
                if let Some(uuid) = uuid_str {
                    param.insert(
                        "replacementUuid".to_owned(),
                        serde_json::Value::String(uuid),
                    );
                }
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1u64,
                    "method": "mev_sendBundle",
                    "params": [serde_json::Value::Object(param)]
                })
            }
        }
    }

    /// Submits an Ethereum Mainnet PBS bundle to every configured builder URL.
    ///
    /// Succeeds when at least one configured builder accepts the bundle cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::BuilderBroadcastFailed`] (`E6002`) if no Ethereum builder URL is
    /// configured, if atomic conditioning lacks `threat_raw_eip2718`, or if every builder rejects
    /// or fails.
    pub async fn submit_l1_bundle(
        &self,
        conditioning: BundleConditioningMode,
        exit_signed: &SignedEnvelope,
        threat_raw_eip2718: Option<&[u8]>,
        target_block_number: u64,
        replacement_uuid: Option<[u8; 16]>,
    ) -> Result<GuardianBroadcastOutcome, GuardianError> {
        if self.config.ethereum_builders.is_empty() {
            return Err(GuardianError::BuilderBroadcastFailed {
                endpoint: "<none>".to_owned(),
                detail: "no Ethereum L1 PBS builder URLs configured".to_owned(),
            });
        }
        let exit_raw = exit_signed.raw_eip2718().as_ref();
        let ordered_txs: Vec<&[u8]> = match conditioning {
            BundleConditioningMode::L1AtomicBackrun => {
                let Some(threat) = threat_raw_eip2718 else {
                    return Err(GuardianError::BuilderBroadcastFailed {
                        endpoint: "<pre-flight>".to_owned(),
                        detail: "L1AtomicBackrun requires raw T_threat EIP-2718 bytes".to_owned(),
                    });
                };
                vec![threat, exit_raw]
            }
            BundleConditioningMode::L1AtomicFrontrunIfPreserving => {
                let Some(threat) = threat_raw_eip2718 else {
                    return Err(GuardianError::BuilderBroadcastFailed {
                        endpoint: "<pre-flight>".to_owned(),
                        detail: "L1AtomicFrontrunIfPreserving requires raw T_threat EIP-2718 bytes"
                            .to_owned(),
                    });
                };
                vec![exit_raw, threat]
            }
            BundleConditioningMode::L1PrivateStandaloneCredible
            | BundleConditioningMode::L2SequencerPga => vec![exit_raw],
        };

        let body = Self::build_l1_bundle_rpc_body(
            self.config.ethereum_bundle_method,
            &ordered_txs,
            target_block_number,
            replacement_uuid,
        );
        let body_bytes = Self::serialize_json_rpc_body(&body).map_err(|detail| {
            GuardianError::BuilderBroadcastFailed {
                endpoint: "<pre-flight>".to_owned(),
                detail,
            }
        })?;
        let flashbots_sig = self.compute_flashbots_signature(body_bytes.as_ref())?;

        // Fan out across all configured L1 builders concurrently using the shared pre-serialized
        // `Bytes` payload and single Flashbots signature (`#29`).
        let mut tasks = Vec::with_capacity(self.config.ethereum_builders.len());
        for builder_url in &self.config.ethereum_builders {
            tasks.push(self.post_json_rpc_bytes(
                builder_url,
                Bytes::clone(&body_bytes),
                flashbots_sig.as_deref(),
            ));
        }
        let outcomes = join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await;

        let mut accepted: usize = 0;
        let mut last_err: Option<(String, String)> = None;
        for (builder_url, outcome) in self.config.ethereum_builders.iter().zip(outcomes) {
            match outcome {
                Ok(_result) => {
                    accepted = accepted.saturating_add(1);
                }
                Err(detail) => {
                    tracing::warn!(
                        endpoint = %builder_url,
                        error = %detail,
                        "Ethereum L1 builder rejected bundle submission"
                    );
                    last_err = Some((builder_url.as_str().to_owned(), detail));
                }
            }
        }

        if accepted == 0 {
            let (endpoint, detail) = last_err
                .unwrap_or_else(|| ("<unknown>".to_owned(), "all builders failed".to_owned()));
            return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
        }

        Ok(GuardianBroadcastOutcome {
            tx_hash: exit_signed.tx_hash(),
            accepted_endpoints: accepted,
            replacement_uuid: replacement_uuid.map(Self::format_replacement_uuid),
        })
    }

    /// Cancels one or more active Ethereum Mainnet PBS bundles via `eth_cancelBundle` across
    /// every configured builder URL concurrently (`#29`).
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::BuilderBroadcastFailed`] (`E6002`) if builders are configured and
    /// every cancel call fails for any UUID.
    pub async fn cancel_l1_bundles(&self, uuids: &[[u8; 16]]) -> Result<usize, GuardianError> {
        if uuids.is_empty() || self.config.ethereum_builders.is_empty() {
            return Ok(0);
        }
        // Pre-serialize each UUID's JSON-RPC request body and optional Flashbots signature ONCE.
        let mut prepared: Vec<(String, Bytes, Option<String>)> = Vec::with_capacity(uuids.len());
        for &uuid in uuids {
            let uuid_str = Self::format_replacement_uuid(uuid);
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "eth_cancelBundle",
                "params": [{ "replacementUuid": uuid_str }]
            });
            let body_bytes = Self::serialize_json_rpc_body(&body).map_err(|detail| {
                GuardianError::BuilderBroadcastFailed {
                    endpoint: "<pre-flight>".to_owned(),
                    detail,
                }
            })?;
            let flashbots_sig = self.compute_flashbots_signature(body_bytes.as_ref())?;
            prepared.push((uuid_str, body_bytes, flashbots_sig));
        }

        let mut tasks = Vec::with_capacity(
            prepared
                .len()
                .saturating_mul(self.config.ethereum_builders.len()),
        );
        for (_uuid_str, body_bytes, flashbots_sig) in &prepared {
            for builder_url in &self.config.ethereum_builders {
                tasks.push(self.post_json_rpc_bytes(
                    builder_url,
                    Bytes::clone(body_bytes),
                    flashbots_sig.as_deref(),
                ));
            }
        }
        let outcomes = join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await;

        let mut total_cancelled: usize = 0;
        let mut outcomes_iter = outcomes.into_iter();
        for (uuid_str, _body_bytes, _sig) in &prepared {
            let mut accepted_for_uuid: usize = 0;
            let mut last_err: Option<(String, String)> = None;
            for builder_url in &self.config.ethereum_builders {
                let outcome = outcomes_iter
                    .next()
                    .unwrap_or_else(|| Err("missing builder cancel response".to_owned()));
                match outcome {
                    Ok(_) => {
                        accepted_for_uuid = accepted_for_uuid.saturating_add(1);
                    }
                    Err(detail) => {
                        tracing::warn!(
                            endpoint = %builder_url,
                            replacement_uuid = %uuid_str,
                            error = %detail,
                            "Ethereum L1 builder eth_cancelBundle failed"
                        );
                        last_err = Some((builder_url.as_str().to_owned(), detail));
                    }
                }
            }
            if accepted_for_uuid == 0 {
                let (endpoint, detail) = last_err
                    .unwrap_or_else(|| ("<unknown>".to_owned(), "cancel failed".to_owned()));
                return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
            }
            total_cancelled = total_cancelled.saturating_add(1);
        }
        Ok(total_cancelled)
    }

    /// Submits a signed EIP-2718 raw transaction directly via `eth_sendRawTransaction` to the
    /// configured local/sequencer RPC URL for `chain` (Base, Optimism, Arbitrum One) and verifies
    /// the returned transaction hash matches `signed.tx_hash()`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::SequencerBroadcastFailed`] (`E6002`) if no RPC URL is configured
    /// for `chain`, if the RPC returns an error, or if the returned hash disagrees with
    /// `signed.tx_hash()`.
    pub async fn submit_l2_raw_tx(
        &self,
        chain: Chain,
        signed: &SignedEnvelope,
    ) -> Result<GuardianBroadcastOutcome, GuardianError> {
        let Some(rpc_url) = self.config.sequencer_rpcs.get(&chain) else {
            return Err(GuardianError::SequencerBroadcastFailed {
                chain,
                detail: format!("no sequencer/local RPC URL configured for {chain}"),
            });
        };
        let raw_hex = format!("0x{}", hex::encode(signed.raw_eip2718().as_ref()));
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "eth_sendRawTransaction",
            "params": [raw_hex]
        });
        let body_bytes = Self::serialize_json_rpc_body(&body)
            .map_err(|detail| GuardianError::SequencerBroadcastFailed { chain, detail })?;
        let result = self
            .post_json_rpc_bytes(rpc_url, body_bytes, None)
            .await
            .map_err(|detail| GuardianError::SequencerBroadcastFailed { chain, detail })?;
        let returned_str =
            result
                .as_str()
                .ok_or_else(|| GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!("eth_sendRawTransaction returned non-string result: {result}"),
                })?;
        let returned_hash: B256 =
            returned_str
                .parse()
                .map_err(|err| GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!("eth_sendRawTransaction returned invalid tx hash: {err}"),
                })?;
        if returned_hash != signed.tx_hash() {
            return Err(GuardianError::SequencerBroadcastFailed {
                chain,
                detail: format!(
                    "eth_sendRawTransaction returned hash {returned_hash}, expected {}",
                    signed.tx_hash()
                ),
            });
        }
        Ok(GuardianBroadcastOutcome {
            tx_hash: signed.tx_hash(),
            accepted_endpoints: 1,
            replacement_uuid: None,
        })
    }

    fn serialize_json_rpc_body(body: &serde_json::Value) -> Result<Bytes, String> {
        serde_json::to_vec(body)
            .map(Bytes::from)
            .map_err(|err| format!("failed serializing JSON-RPC body: {err}"))
    }

    fn compute_flashbots_signature(
        &self,
        body_bytes: &[u8],
    ) -> Result<Option<String>, GuardianError> {
        let Some(signer) = self.flashbots_signer.as_ref() else {
            return Ok(None);
        };
        let body_hash_hex = format!("0x{}", hex::encode(keccak256(body_bytes)));
        let eip191_digest = eip191_hash_message(body_hash_hex.as_bytes());
        let sig = signer.sign_prehash(&eip191_digest).map_err(|err| {
            GuardianError::BuilderBroadcastFailed {
                endpoint: "<flashbots-auth>".to_owned(),
                detail: format!("failed signing X-Flashbots-Signature: {err}"),
            }
        })?;
        Ok(Some(format!(
            "{}:0x{}",
            signer.address(),
            hex::encode(sig.as_bytes())
        )))
    }

    async fn post_json_rpc_bytes(
        &self,
        url: &Url,
        body_bytes: Bytes,
        flashbots_signature: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let mut req = self
            .client
            .post(url.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes);
        if let Some(sig) = flashbots_signature {
            req = req.header("X-Flashbots-Signature", sig);
        }
        let response = req
            .send()
            .await
            .map_err(|err| format!("HTTP transport error: {err}"))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|err| format!("failed reading HTTP body: {err}"))?;
        if !status.is_success() {
            return Err(format!("HTTP {status}: {text}"));
        }
        let mut parsed: serde_json::Value = serde_json::from_str(&text)
            .map_err(|err| format!("invalid JSON-RPC response: {err}"))?;
        if let Some(rpc_err) = parsed.get("error")
            && !rpc_err.is_null()
        {
            return Err(format!("JSON-RPC error: {rpc_err}"));
        }
        parsed
            .as_object_mut()
            .and_then(|obj| obj.remove("result"))
            .ok_or_else(|| "JSON-RPC response missing result field".to_owned())
    }
}

/// Zero-dependency, zero-`dyn`, zero-`unsafe`, zero-clone bounded concurrent fan-out helper that
/// preserves exact input order of results (`#29`).
async fn join_all_bounded<F, T>(tasks: Vec<F>, max_in_flight: usize) -> Vec<T>
where
    F: Future<Output = T>,
{
    let limit = max_in_flight.max(1);
    let mut pending_iter = tasks.into_iter().enumerate();
    let mut in_flight: Vec<(usize, Pin<Box<F>>)> = Vec::new();
    let mut completed: Vec<(usize, T)> = Vec::new();

    std::future::poll_fn(|cx| {
        while in_flight.len() < limit {
            let Some((idx, fut)) = pending_iter.next() else {
                break;
            };
            in_flight.push((idx, Box::pin(fut)));
        }

        let mut pos: usize = 0;
        while pos < in_flight.len() {
            let poll_res = in_flight
                .get_mut(pos)
                .map(|(_idx, fut)| fut.as_mut().poll(cx));
            match poll_res {
                Some(Poll::Ready(val)) => {
                    let (orig_idx, _fut) = in_flight.swap_remove(pos);
                    completed.push((orig_idx, val));
                    if in_flight.len() < limit
                        && let Some((next_idx, next_fut)) = pending_iter.next()
                    {
                        in_flight.push((next_idx, Box::pin(next_fut)));
                    }
                }
                Some(Poll::Pending) => {
                    pos = pos.saturating_add(1);
                }
                None => break,
            }
        }

        if in_flight.is_empty() {
            let mut out = std::mem::take(&mut completed);
            out.sort_unstable_by_key(|(idx, _)| *idx);
            Poll::Ready(out.into_iter().map(|(_, val)| val).collect())
        } else {
            Poll::Pending
        }
    })
    .await
}

// ============================================================================
// Guardian Daemon Engine & Authenticated UDS Server
// ============================================================================

/// Runtime configuration for [`GuardianDaemon`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianDaemonConfig {
    /// Maximum internal call frames permitted during independent `evm2` re-simulation.
    pub max_call_frames: usize,
    /// Per-frame `evm2` memory limit in bytes (default 64 MiB).
    pub memory_limit_bytes: u64,
    /// Optional explicit OP Stack / Base L1 DA fee override for offline witness testing (`None`
    /// loads live predeploy storage).
    pub base_l1_fee_override: Option<BaseL1FeeConfig>,
    /// Optional pinned Arbitrum Nitro L1 DA gas model required for independent Arbitrum One
    /// `evm2` re-simulation (`None` fails closed on Arbitrum).
    pub arbitrum_da_model: Option<RollupDaModel>,
}

impl Default for GuardianDaemonConfig {
    fn default() -> Self {
        Self {
            max_call_frames: GUARDIAN_MAX_CALL_FRAMES,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            base_l1_fee_override: None,
            arbitrum_da_model: None,
        }
    }
}

/// Encapsulated single-pass HMAC & monotonic sequence tracker (`#73`).
///
/// [`VerifiedSeqToken`] can ONLY be minted inside this private module after RFC-2104
/// HMAC-SHA256, monotonic `intent_seq`, and bounded `+12s` TTL verification succeed, and is
/// consumed by [`GuardianSeqTracker::advance_verified_seq`] strictly AFTER the durable `redb`
/// commit succeeds — eliminating redundant double HMAC computation while keeping crash-safe
/// anti-replay 100% intact.
mod seq_guard {
    use hpm_exex_core::{
        ProtectionIntentCancel, ProtectionTriggerIntent, verify_intent_cancel,
        verify_trigger_intent,
    };

    use super::{GuardianError, classify_guardian_auth_error};

    /// Private linear capability proof for an already HMAC-authenticated monotonic `intent_seq`.
    #[derive(Debug)]
    pub(super) struct VerifiedSeqToken(u64);

    impl VerifiedSeqToken {
        pub(super) const fn seq(&self) -> u64 {
            self.0
        }
    }

    /// Monotonic intent sequence tracker for [`super::GuardianDaemon`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct GuardianSeqTracker {
        last_accepted_seq: Option<u64>,
    }

    impl GuardianSeqTracker {
        pub(super) const fn new(last_accepted_seq: Option<u64>) -> Self {
            Self { last_accepted_seq }
        }

        pub(super) const fn last_accepted_seq(&self) -> Option<u64> {
            self.last_accepted_seq
        }

        pub(super) fn verify_trigger_intent(
            &self,
            key: &[u8],
            intent: &ProtectionTriggerIntent,
            now_unix_secs: u64,
        ) -> Result<VerifiedSeqToken, GuardianError> {
            verify_trigger_intent(key, intent, now_unix_secs, self.last_accepted_seq)
                .map_err(classify_guardian_auth_error)?;
            Ok(VerifiedSeqToken(intent.intent_seq))
        }

        pub(super) fn verify_cancel_intent(
            &self,
            key: &[u8],
            cancel: &ProtectionIntentCancel,
            now_unix_secs: u64,
        ) -> Result<VerifiedSeqToken, GuardianError> {
            verify_intent_cancel(key, cancel, now_unix_secs, self.last_accepted_seq)
                .map_err(classify_guardian_auth_error)?;
            Ok(VerifiedSeqToken(cancel.intent_seq))
        }

        #[expect(
            clippy::needless_pass_by_value,
            reason = "consumes the linear VerifiedSeqToken capability so a verified seq cannot be re-applied"
        )]
        pub(super) fn advance_verified_seq(
            &mut self,
            token: VerifiedSeqToken,
        ) -> Result<(), GuardianError> {
            let VerifiedSeqToken(next_seq) = token;
            if let Some(prev) = self.last_accepted_seq
                && next_seq <= prev
            {
                return Err(GuardianError::IntentReplay(format!(
                    "in-memory last_accepted_seq {prev} >= verified intent_seq {next_seq}"
                )));
            }
            self.last_accepted_seq = Some(next_seq);
            Ok(())
        }
    }
}

/// Wire flag disposition for outbound `ProtectionIntentAck` frames (zero `bool` parameters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckDisposition {
    Ok,
    Error,
}

impl AckDisposition {
    const fn wire_flags(self) -> u8 {
        match self {
            Self::Ok => HPMX_FLAG_RESPONSE,
            Self::Error => HPMX_FLAG_RESPONSE | HPMX_FLAG_ERROR,
        }
    }
}

struct GuardianConnRequest {
    lane_id: u8,
    payload: HpmxAlignedBuf,
    reply_tx: oneshot::Sender<GuardianConnReply>,
}

struct GuardianConnReply {
    ack: ProtectionIntentAck,
    disposition: AckDisposition,
    buf: HpmxAlignedBuf,
}

async fn write_ack_frame_vectored(
    stream: &mut UnixStream,
    ack: &ProtectionIntentAck,
    disposition: AckDisposition,
) -> Result<(), ExExCoreError> {
    let encoded = rkyv_to_aligned_bytes(ack)?;
    write_hpmx_frame_vectored(
        stream,
        GUARDIAN_LANE_INTENT_ACK,
        disposition.wire_flags(),
        encoded.as_slice(),
        MAX_GUARDIAN_FRAME_BYTES,
    )
    .await
}

async fn serve_peer_io(
    mut stream: UnixStream,
    req_tx: Arc<mpsc::Sender<GuardianConnRequest>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut scratch = HpmxAlignedBuf::new();
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let read_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            res = read_hpmx_frame_into(&mut stream, &mut scratch, MAX_GUARDIAN_FRAME_BYTES) => res,
        };
        let header = match read_res {
            Ok(header) => header,
            Err(ExExCoreError::PeerClosed) => return,
            Err(err) => {
                let ack = ProtectionIntentAck {
                    intent_seq: 0,
                    chain_id: 0,
                    status: GuardianIntentStatus::RejectedGateFailed,
                    diag_code: diag_code_to_u16(err.diag_code()),
                    tx_hash: None,
                    detail: err.to_string(),
                };
                let _ = write_ack_frame_vectored(&mut stream, &ack, AckDisposition::Error).await;
                return;
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        let payload = std::mem::replace(&mut scratch, HpmxAlignedBuf::new());
        let req = GuardianConnRequest {
            lane_id: header.lane_id,
            payload,
            reply_tx,
        };
        let send_ok = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                false
            }
            res = req_tx.send(req) => res.is_ok(),
        };
        if !send_ok {
            return;
        }

        let reply = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                return;
            }
            res = reply_rx => match res {
                Ok(reply) => reply,
                Err(_) => return,
            },
        };
        // Reclaim the 16-byte-aligned scratch buffer for zero-alloc reuse on the next frame.
        scratch = reply.buf;

        if let Err(err) = write_ack_frame_vectored(&mut stream, &reply.ack, reply.disposition).await
        {
            tracing::warn!(error = %err, "guardian UDS peer ack write failed");
            return;
        }
    }
}

/// Isolated `hpm-exec` protection guardian daemon.
///
/// Enforces UDS `SO_PEERCRED` + HMAC-SHA256 + `+12s` TTL + durable `redb` anti-replay +
/// custody-tier invariants + independent local `evm2` re-simulation + [`verify_executable_gate`]
/// + Journal-Before-Broadcast.
pub struct GuardianDaemon<S: SimStateRead> {
    config: GuardianDaemonConfig,
    hmac_key: GuardianHmacKey,
    journal: ExecutionJournal,
    seq_tracker: seq_guard::GuardianSeqTracker,
    policy: GuardianCustodyPolicy,
    signer: Option<ExecutionSigner>,
    registry: Option<ContractRegistry>,
    state_db: S,
    broadcaster: GuardianBroadcaster,
    plans: BTreeMap<(B256, B256), RegisteredExitPlan>,
    threat_txs: BTreeMap<B256, Bytes>,
    clock: BroadcastClock,
    last_unsigned_export: Option<UnsignedProtectionExport>,
}

impl<S: SimStateRead> fmt::Debug for GuardianDaemon<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianDaemon")
            .field("policy_tier", &self.policy.wire_tier())
            .field("last_accepted_seq", &self.seq_tracker.last_accepted_seq())
            .field("has_signer", &self.signer.is_some())
            .field("has_registry", &self.registry.is_some())
            .field("registered_plans", &self.plans.len())
            .finish_non_exhaustive()
    }
}

impl<S: SimStateRead + Send + Sync> GuardianDaemon<S> {
    /// Initializes a new [`GuardianDaemon`], loading the persisted monotonic `last_accepted_seq`
    /// from `journal`'s `redb` database so restarts never allow intent replay.
    ///
    /// Attach an [`ExecutionSigner`] via [`Self::with_signer`] for Tier 1 / Tier 2 custody, and
    /// a [`ContractRegistry`] via [`Self::with_registry`] for Safe Path B manifest verification.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Storage`] if `redb` tables cannot be initialized or read.
    pub fn new(
        config: GuardianDaemonConfig,
        hmac_key: GuardianHmacKey,
        journal: ExecutionJournal,
        policy: GuardianCustodyPolicy,
        state_db: S,
        broadcaster: GuardianBroadcaster,
    ) -> Result<Self, GuardianError> {
        let persisted_seq = init_guardian_tables(&journal)?;
        Ok(Self {
            config,
            hmac_key,
            journal,
            seq_tracker: seq_guard::GuardianSeqTracker::new(persisted_seq),
            policy,
            signer: None,
            registry: None,
            state_db,
            broadcaster,
            plans: BTreeMap::new(),
            threat_txs: BTreeMap::new(),
            clock: BroadcastClock::SystemWallClock,
            last_unsigned_export: None,
        })
    }

    /// Attaches an isolated [`ExecutionSigner`] (`ZeroizeOnDrop` custody) for Tier 1 / Tier 2.
    #[must_use]
    pub fn with_signer(mut self, signer: ExecutionSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Attaches a verified [`ContractRegistry`] required by Safe Path B manifest verification.
    #[must_use]
    pub fn with_registry(mut self, registry: ContractRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Overrides the wall clock (for deterministic testing only).
    #[must_use]
    pub fn with_clock(mut self, clock: BroadcastClock) -> Self {
        self.clock = clock;
        self
    }

    /// Registers a guardian-local pre-authorized exit plan indexed by
    /// `(plan.policy_id, plan.exit_plan_digest)`.
    pub fn register_exit_plan(&mut self, plan: RegisteredExitPlan) {
        let key = (plan.policy_id, plan.exit_plan_digest);
        self.plans.insert(key, plan);
    }

    /// Registers raw EIP-2718 bytes for a threat transaction hash `tx_hash` used in Ethereum L1
    /// atomic backrun / frontrun bundle assembly.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::IntentMismatch`] if `keccak256(&raw_eip2718) != tx_hash`.
    pub fn register_threat_tx_bytes(
        &mut self,
        tx_hash: B256,
        raw_eip2718: Bytes,
    ) -> Result<(), GuardianError> {
        let computed = keccak256(raw_eip2718.as_ref());
        if computed != tx_hash {
            return Err(GuardianError::IntentMismatch(format!(
                "raw threat tx keccak {computed} != expected threat_tx_hash {tx_hash}"
            )));
        }
        self.threat_txs.insert(tx_hash, raw_eip2718);
        Ok(())
    }

    /// Returns the highest durably persisted `intent_seq` accepted so far.
    #[must_use]
    pub const fn last_accepted_seq(&self) -> Option<u64> {
        self.seq_tracker.last_accepted_seq()
    }

    /// Returns the most recent Tier 0 unsigned export payload, if any.
    #[must_use]
    pub const fn last_unsigned_export(&self) -> Option<&UnsignedProtectionExport> {
        self.last_unsigned_export.as_ref()
    }

    /// Borrows the underlying durable [`ExecutionJournal`].
    #[must_use]
    pub const fn journal(&self) -> &ExecutionJournal {
        &self.journal
    }

    /// Borrows the active [`GuardianCustodyPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &GuardianCustodyPolicy {
        &self.policy
    }

    /// Runs the authenticated UDS accept loop until `shutdown_rx` signals `true`.
    ///
    /// Accepted peers perform socket I/O in lightweight spawned reader tasks with reusable
    /// `HpmxAlignedBuf` buffers so persistent pooled UDS connections never block new peers or
    /// shutdown notifications, while all state transitions remain strictly serialized through
    /// `&mut self`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Io`] or [`GuardianError::ExEx`] on unrecoverable listener accept
    /// errors.
    pub async fn run_until_shutdown(
        &mut self,
        listener: &SecureUdsListener,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), GuardianError> {
        let (req_tx, mut req_rx) = mpsc::channel::<GuardianConnRequest>(64);
        let req_tx = Arc::new(req_tx);
        let (local_shutdown_tx, _) = watch::channel(false);
        let mut peer_tasks: JoinSet<()> = JoinSet::new();

        loop {
            if *shutdown_rx.borrow() {
                let _ = local_shutdown_tx.send(true);
                peer_tasks.shutdown().await;
                return Ok(());
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        let _ = local_shutdown_tx.send(true);
                        peer_tasks.shutdown().await;
                        return Ok(());
                    }
                }
                Some(req) = req_rx.recv() => {
                    let (ack, disposition) =
                        self.dispatch_hpmx_frame(req.lane_id, &req.payload).await;
                    let _ = req.reply_tx.send(GuardianConnReply {
                        ack,
                        disposition,
                        buf: req.payload,
                    });
                }
                Some(_) = peer_tasks.join_next(), if !peer_tasks.is_empty() => {}
                res = listener.accept_verified() => {
                    match res {
                        Ok((stream, peer)) => {
                            tracing::debug!(
                                peer_uid = peer.uid,
                                peer_gid = peer.gid,
                                peer_pid = ?peer.pid,
                                "accepted verified UDS peer on guardian socket"
                            );
                            peer_tasks.spawn(serve_peer_io(
                                stream,
                                Arc::clone(&req_tx),
                                local_shutdown_tx.subscribe(),
                            ));
                        }
                        Err(ExExCoreError::PeerUnauthorized { peer_uid, peer_gid }) => {
                            tracing::warn!(
                                peer_uid,
                                peer_gid,
                                "[E9130] dropped unauthorized UDS peer"
                            );
                        }
                        Err(err) => {
                            let _ = local_shutdown_tx.send(true);
                            peer_tasks.shutdown().await;
                            return Err(GuardianError::ExEx(err));
                        }
                    }
                }
            }
        }
    }

    /// Serves all `HPMX` frames on one already `SO_PEERCRED`-verified [`UnixStream`] until clean
    /// EOF using a reusable 16-byte-aligned scratch buffer and vectored writes.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::ExEx`] on unrecoverable socket write errors.
    pub async fn serve_connection(&mut self, stream: &mut UnixStream) -> Result<(), GuardianError> {
        let mut scratch = HpmxAlignedBuf::new();
        loop {
            let header =
                match read_hpmx_frame_into(stream, &mut scratch, MAX_GUARDIAN_FRAME_BYTES).await {
                    Ok(header) => header,
                    Err(ExExCoreError::PeerClosed) => return Ok(()),
                    Err(err) => {
                        let ack = ProtectionIntentAck {
                            intent_seq: 0,
                            chain_id: 0,
                            status: GuardianIntentStatus::RejectedGateFailed,
                            diag_code: diag_code_to_u16(err.diag_code()),
                            tx_hash: None,
                            detail: err.to_string(),
                        };
                        let _ = write_ack_frame_vectored(stream, &ack, AckDisposition::Error).await;
                        return Ok(());
                    }
                };

            let (ack, disposition) = self.dispatch_hpmx_frame(header.lane_id, &scratch).await;
            write_ack_frame_vectored(stream, &ack, disposition).await?;
        }
    }

    async fn dispatch_hpmx_frame(
        &mut self,
        lane_id: u8,
        payload: &HpmxAlignedBuf,
    ) -> (ProtectionIntentAck, AckDisposition) {
        match lane_id {
            GUARDIAN_LANE_TRIGGER_INTENT => {
                match deserialize_rkyv_payload::<ProtectionTriggerIntent>(payload) {
                    Ok(intent) => {
                        let ack = self.handle_trigger_intent(&intent).await;
                        let disposition = if matches!(
                            ack.status,
                            GuardianIntentStatus::Accepted | GuardianIntentStatus::Submitted
                        ) {
                            AckDisposition::Ok
                        } else {
                            AckDisposition::Error
                        };
                        (ack, disposition)
                    }
                    Err(err) => (
                        ProtectionIntentAck {
                            intent_seq: 0,
                            chain_id: 0,
                            status: GuardianIntentStatus::RejectedGateFailed,
                            diag_code: diag_code_to_u16(err.diag_code()),
                            tx_hash: None,
                            detail: format!("malformed ProtectionTriggerIntent: {err}"),
                        },
                        AckDisposition::Error,
                    ),
                }
            }
            GUARDIAN_LANE_INTENT_CANCEL => {
                match deserialize_rkyv_payload::<ProtectionIntentCancel>(payload) {
                    Ok(cancel) => {
                        let ack = self.handle_intent_cancel(&cancel).await;
                        let disposition = if ack.status == GuardianIntentStatus::Cancelled {
                            AckDisposition::Ok
                        } else {
                            AckDisposition::Error
                        };
                        (ack, disposition)
                    }
                    Err(err) => (
                        ProtectionIntentAck {
                            intent_seq: 0,
                            chain_id: 0,
                            status: GuardianIntentStatus::RejectedGateFailed,
                            diag_code: diag_code_to_u16(err.diag_code()),
                            tx_hash: None,
                            detail: format!("malformed ProtectionIntentCancel: {err}"),
                        },
                        AckDisposition::Error,
                    ),
                }
            }
            other_lane => (
                ProtectionIntentAck {
                    intent_seq: 0,
                    chain_id: 0,
                    status: GuardianIntentStatus::RejectedGateFailed,
                    diag_code: diag_code_to_u16(DiagCode::E9007),
                    tx_hash: None,
                    detail: format!("unsupported guardian HPMX lane_id {other_lane}"),
                },
                AckDisposition::Error,
            ),
        }
    }

    /// Processes one [`ProtectionTriggerIntent`] end-to-end and returns a structured
    /// [`ProtectionIntentAck`].
    pub async fn handle_trigger_intent(
        &mut self,
        intent: &ProtectionTriggerIntent,
    ) -> ProtectionIntentAck {
        match self.process_trigger_intent(intent).await {
            Ok(ack) => ack,
            Err(err) => ProtectionIntentAck {
                intent_seq: intent.intent_seq,
                chain_id: intent.chain_id,
                status: err.ack_status(),
                diag_code: diag_code_to_u16(err.diag_code()),
                tx_hash: None,
                detail: err.to_string(),
            },
        }
    }

    /// Processes one [`ProtectionIntentCancel`] end-to-end and returns a structured
    /// [`ProtectionIntentAck`].
    pub async fn handle_intent_cancel(
        &mut self,
        cancel: &ProtectionIntentCancel,
    ) -> ProtectionIntentAck {
        match self.process_intent_cancel(cancel).await {
            Ok(ack) => ack,
            Err(err) => ProtectionIntentAck {
                intent_seq: cancel.intent_seq,
                chain_id: cancel.chain_id,
                status: err.ack_status(),
                diag_code: diag_code_to_u16(err.diag_code()),
                tx_hash: None,
                detail: err.to_string(),
            },
        }
    }

    async fn process_trigger_intent(
        &mut self,
        intent: &ProtectionTriggerIntent,
    ) -> Result<ProtectionIntentAck, GuardianError> {
        let now_unix_secs = self.clock.now_unix_secs()?;

        // 1. Authenticate HMAC-SHA256, monotonic intent_seq, and bounded +12s TTL ONCE (`#73`).
        let verified_seq = self.seq_tracker.verify_trigger_intent(
            self.hmac_key.as_bytes(),
            intent,
            now_unix_secs,
        )?;

        // Persist monotonic sequence durably BEFORE advancing in-memory state or executing.
        persist_last_accepted_seq(&self.journal, verified_seq.seq())?;
        self.seq_tracker.advance_verified_seq(verified_seq)?;

        // 2. Resolve registered exit plan strictly by (policy_id, exit_plan_digest).
        let policy_id = intent.policy_id.to_b256();
        let exit_plan_digest = intent.exit_plan_digest.to_b256();
        let pin = OverlayPin::try_from(intent.overlay_pin)?;
        let Some(plan) = self.plans.get(&(policy_id, exit_plan_digest)) else {
            return Err(GuardianError::PlanNotRegistered {
                policy_id,
                exit_plan_digest,
            });
        };

        let intent_holder = intent.holder.to_address();
        if plan.holder != intent_holder {
            return Err(GuardianError::IntentMismatch(format!(
                "intent holder {intent_holder} != registered plan holder {}",
                plan.holder
            )));
        }
        if plan.chain != pin.chain {
            return Err(GuardianError::IntentMismatch(format!(
                "intent chain {} != registered plan chain {}",
                pin.chain, plan.chain
            )));
        }
        let configured_tier = self.policy.wire_tier();
        if intent.custody_tier != configured_tier {
            return Err(GuardianError::CustodyTierMismatch {
                configured: configured_tier,
                requested: intent.custody_tier,
            });
        }

        // 3. Enforce custody-tier invariants BEFORE touching any signer or RPC.
        self.verify_custody_policy_for_plan(plan, now_unix_secs)?;

        // 4. Tier 0 fast-path: independent unsigned evm2 replay + JSON export (ZERO signer touch!).
        if matches!(self.policy, GuardianCustodyPolicy::UnsignedOnly { .. }) {
            return self.handle_tier0_unsigned_export(intent, &pin, policy_id, exit_plan_digest);
        }

        // 5. Custody-enabled Tiers 1 & 2: independent replay + gate + journal + broadcast.
        self.execute_custody_exit(intent, &pin, policy_id, exit_plan_digest, now_unix_secs)
            .await
    }

    fn handle_tier0_unsigned_export(
        &mut self,
        intent: &ProtectionTriggerIntent,
        pin: &OverlayPin,
        policy_id: B256,
        exit_plan_digest: B256,
    ) -> Result<ProtectionIntentAck, GuardianError> {
        let Some(plan) = self.plans.get(&(policy_id, exit_plan_digest)) else {
            return Err(GuardianError::PlanNotRegistered {
                policy_id,
                exit_plan_digest,
            });
        };
        let outcome = self.simulate_unsigned_executable(pin, plan)?;
        let gate_cert = build_gate_certificate(plan, pin, None, &outcome);
        let payload_ref = UnsignedProtectionPayloadRef {
            intent_seq: intent.intent_seq,
            chain: plan.chain,
            policy_id,
            holder: plan.holder,
            exit_plan_digest,
            executable: &plan.outer_executable,
            simulation_certificate: &plan.base_simulation_certificate,
            gate_certificate: gate_cert,
        };
        let payload_json = serde_json::to_string_pretty(&payload_ref).map_err(|err| {
            GuardianError::Io(format!("failed serializing Tier 0 unsigned payload: {err}"))
        })?;
        let output_dir = match &self.policy {
            GuardianCustodyPolicy::UnsignedOnly { output_dir } => output_dir.as_deref(),
            _ => None,
        };
        let written_path = if let Some(dir) = output_dir {
            Some(write_unsigned_export_file(
                dir,
                intent.intent_seq,
                exit_plan_digest,
                payload_json.as_bytes(),
            )?)
        } else {
            None
        };
        self.last_unsigned_export = Some(UnsignedProtectionExport {
            intent_seq: intent.intent_seq,
            chain: plan.chain,
            exit_plan_digest,
            payload_json,
            written_path,
        });
        Ok(ProtectionIntentAck {
            intent_seq: intent.intent_seq,
            chain_id: intent.chain_id,
            status: GuardianIntentStatus::Accepted,
            diag_code: None,
            tx_hash: None,
            detail: "Tier 0 unsigned SealedExecutable + SimulationCertificate exported".to_owned(),
        })
    }

    async fn execute_custody_exit(
        &self,
        intent: &ProtectionTriggerIntent,
        pin: &OverlayPin,
        policy_id: B256,
        exit_plan_digest: B256,
        now_unix_secs: u64,
    ) -> Result<ProtectionIntentAck, GuardianError> {
        let configured_tier = self.policy.wire_tier();
        let Some(plan) = self.plans.get(&(policy_id, exit_plan_digest)) else {
            return Err(GuardianError::PlanNotRegistered {
                policy_id,
                exit_plan_digest,
            });
        };
        let custody_signer = self.signer.as_ref().ok_or_else(|| {
            GuardianError::MissingSigner(format!(
                "custody tier {configured_tier:?} requires an ExecutionSigner"
            ))
        })?;
        let outer_tx = eoa_tx(&plan.outer_executable)?;
        self.verify_sender_not_unpinned_eip7702(outer_tx.from, &plan.outer_executable)?;

        let fees = compute_bounded_eip1559_fees(
            plan,
            intent,
            self.broadcaster.config().arbitrum_tip_mode,
        )?;
        let gas_limit = plan
            .default_gas_limit
            .min(plan.outer_executable.gas_ceiling);
        let signed = sign_eoa_executable(custody_signer, &plan.outer_executable, &fees, gas_limit)?;

        // Independent local evm2 re-simulation of the EXACT signed EIP-2718 bytes.
        let outcome = self.simulate_signed_raw_tx(pin, &signed)?;
        let gate_cert = build_gate_certificate(plan, pin, Some(signed.tx_hash()), &outcome);

        // Full `verify_executable_gate` check + durable `ExecutionJournal` + `NonceLease`
        // reservation BEFORE any network broadcast.
        let auth = verify_executable_gate(
            &plan.approval,
            &plan.outer_executable,
            &gate_cert,
            &self.journal,
            now_unix_secs,
            &signed,
        )?;
        self.journal.reserve_attempt(&ExecutableReservation {
            attempt: auth.attempt(),
            signed: &signed,
            now_unix_secs,
        })?;

        let plan_chain = plan.chain;
        let executable_id = plan.outer_executable.id;
        let broadcast_outcome = match plan_chain {
            Chain::EthereumMainnet => {
                let threat_raw = intent
                    .threat_tx_hash
                    .and_then(|wire| self.threat_txs.get(&wire.to_b256()).map(Bytes::as_ref));
                let target_block = pin.canonical_block_number.saturating_add(1);
                let res = self
                    .broadcaster
                    .submit_l1_bundle(
                        intent.bundle_conditioning,
                        &signed,
                        threat_raw,
                        target_block,
                        intent.replacement_uuid,
                    )
                    .await?;
                if let Some(uuid) = intent.replacement_uuid {
                    persist_active_bundle(
                        &self.journal,
                        &ActiveBundleRecord {
                            replacement_uuid: uuid,
                            chain: plan_chain,
                            pinned_block_hash: pin.canonical_block_hash,
                            tx_hash: signed.tx_hash(),
                            executable_id,
                            intent_seq: intent.intent_seq,
                        },
                    )?;
                }
                res
            }
            Chain::Base | Chain::Optimism | Chain::ArbitrumOne => {
                self.broadcaster
                    .submit_l2_raw_tx(plan_chain, &signed)
                    .await?
            }
        };

        let (execution_id, tx_index) = executable_row(executable_id);
        let _ = self.journal.mark_broadcasted(
            execution_id,
            tx_index,
            broadcast_outcome.tx_hash,
            now_unix_secs,
        )?;

        Ok(ProtectionIntentAck {
            intent_seq: intent.intent_seq,
            chain_id: intent.chain_id,
            status: GuardianIntentStatus::Submitted,
            diag_code: None,
            tx_hash: Some(B256Bytes::from(broadcast_outcome.tx_hash)),
            detail: format!(
                "submitted via {} endpoint(s)",
                broadcast_outcome.accepted_endpoints
            ),
        })
    }

    async fn process_intent_cancel(
        &mut self,
        cancel: &ProtectionIntentCancel,
    ) -> Result<ProtectionIntentAck, GuardianError> {
        let now_unix_secs = self.clock.now_unix_secs()?;

        let verified_seq = self.seq_tracker.verify_cancel_intent(
            self.hmac_key.as_bytes(),
            cancel,
            now_unix_secs,
        )?;
        persist_last_accepted_seq(&self.journal, verified_seq.seq())?;
        self.seq_tracker.advance_verified_seq(verified_seq)?;

        let chain = Chain::from_chain_id(cancel.chain_id)
            .map_err(|err| GuardianError::IntentMismatch(err.to_string()))?;
        let orphaned_block = cancel.orphaned_block_hash.to_b256();
        let persisted_uuids =
            collect_active_bundles_for_block(&self.journal, chain, orphaned_block)?;

        let mut all_uuids: BTreeSet<[u8; 16]> = BTreeSet::new();
        for &uuid in &cancel.replacement_uuids {
            all_uuids.insert(uuid);
        }
        for uuid in persisted_uuids {
            all_uuids.insert(uuid);
        }
        let uuid_list: Vec<[u8; 16]> = all_uuids.into_iter().collect();

        let cancelled_count = if chain == Chain::EthereumMainnet {
            self.broadcaster.cancel_l1_bundles(&uuid_list).await?
        } else {
            0
        };
        remove_active_bundles(&self.journal, &uuid_list)?;

        Ok(ProtectionIntentAck {
            intent_seq: cancel.intent_seq,
            chain_id: cancel.chain_id,
            status: GuardianIntentStatus::Cancelled,
            diag_code: None,
            tx_hash: None,
            detail: format!(
                "cancelled {cancelled_count} active L1 builder bundle(s) for reorg epoch {}",
                cancel.reorg_epoch
            ),
        })
    }

    fn verify_custody_policy_for_plan(
        &self,
        plan: &RegisteredExitPlan,
        now_unix_secs: u64,
    ) -> Result<(), GuardianError> {
        match (&self.policy, &plan.custody_artifact) {
            (GuardianCustodyPolicy::UnsignedOnly { .. }, _) => Ok(()),
            (
                GuardianCustodyPolicy::MakinaCaliberLeaf(cfg),
                CustodyExitArtifact::MakinaLeaf(artifact),
            ) => {
                let _ = verify_makina_caliber_leaf(cfg, artifact, &plan.outer_executable)?;
                Ok(())
            }
            (
                GuardianCustodyPolicy::SafePreSignedPathA(cfg),
                CustodyExitArtifact::SafePreSigned(artifact),
            ) => {
                let _ = verify_safe_presigned_path_a(
                    cfg,
                    plan.chain,
                    artifact,
                    &plan.outer_executable,
                    now_unix_secs,
                )?;
                Ok(())
            }
            (
                GuardianCustodyPolicy::SafePinnedModulePathB(cfg),
                CustodyExitArtifact::SafePinnedModule(artifact),
            ) => {
                let Some(registry) = self.registry.as_ref() else {
                    return Err(GuardianError::SafeModuleOrGuardPolicy(
                        "Safe Path B requires a loaded ContractRegistry to verify manifest module pins (E7106)"
                            .to_owned(),
                    ));
                };
                verify_safe_pinned_module_path_b(
                    cfg,
                    plan.chain,
                    registry,
                    &self.state_db,
                    artifact,
                    &plan.outer_executable,
                )
            }
            (GuardianCustodyPolicy::EoaNativeArgOnly, CustodyExitArtifact::EoaNativeArg) => {
                verify_eoa_native_arg_only(&plan.outer_executable, plan.holder, now_unix_secs)
            }
            (GuardianCustodyPolicy::SafePinnedModulePathB(_), _) => {
                Err(GuardianError::SafeModuleOrGuardPolicy(
                    "registered exit plan lacks SafeModuleExitArtifact for Path B (E7106)"
                        .to_owned(),
                ))
            }
            (GuardianCustodyPolicy::EoaNativeArgOnly, _) => {
                Err(GuardianError::EoaNativeArgRequired(
                    "registered exit plan lacks EoaNativeArg custody artifact (E7100)".to_owned(),
                ))
            }
            (GuardianCustodyPolicy::MakinaCaliberLeaf(_), _) => {
                Err(GuardianError::MakinaLeafInvalid(
                    "registered exit plan lacks MakinaCaliberLeafArtifact (E5015)".to_owned(),
                ))
            }
            (GuardianCustodyPolicy::SafePreSignedPathA(_), _) => {
                Err(GuardianError::SafeSignatureInvalid(
                    "registered exit plan lacks SafePreSignedArtifact (E8106)".to_owned(),
                ))
            }
        }
    }

    fn verify_sender_not_unpinned_eip7702(
        &self,
        sender: Address,
        exe: &SealedExecutable,
    ) -> Result<(), GuardianError> {
        let Some(acc) = self.state_db.basic_account(sender)? else {
            return Ok(());
        };
        let code_hash = acc.normalized_code_hash();
        if code_hash == KECCAK256_EMPTY {
            return Ok(());
        }
        let code = self.state_db.code_by_hash(code_hash)?;
        let raw = code.original_byte_slice();
        if raw.starts_with(&EIP7702_DESIGNATOR_PREFIX) {
            let pinned = exe
                .code_pins
                .iter()
                .any(|pin| pin.address == sender && pin.expected_runtime_codehash == code_hash);
            if !pinned {
                return Err(GuardianError::Eip7702Unpinned(format!(
                    "sender EOA {sender} carries unpinned EIP-7702 delegation codehash {code_hash} (E7107)"
                )));
            }
        }
        Ok(())
    }

    fn build_chain_simulator(&self, pin: &OverlayPin) -> Result<ChainSimulator, GuardianError> {
        let header = SnapshotHeader {
            chain: pin.chain,
            block_number: pin.canonical_block_number,
            timestamp: pin.effective_timestamp,
            block_hash: pin.canonical_block_hash,
            parent_hash: pin.canonical_parent_hash,
            state_root: pin.canonical_state_root,
            base_fee_per_gas: pin.effective_base_fee_wei,
            excess_blob_gas: matches!(pin.chain, Chain::EthereumMainnet).then_some(0),
            prevrandao: Some(pin.prevrandao),
        };
        if pin.chain == Chain::ArbitrumOne {
            if !matches!(
                self.config.arbitrum_da_model,
                Some(RollupDaModel::ArbitrumNitro { .. })
            ) {
                return Err(GuardianError::Sim(SimError::ContextMismatch(
                    "Arbitrum simulation requires a pinned Nitro gas quote".to_owned(),
                )));
            }
            let spec_id = if header.timestamp >= 1_767_891_673 {
                EvmSpecId::Osaka
            } else if header.timestamp >= 1_750_200_983 {
                EvmSpecId::Prague
            } else {
                EvmSpecId::Cancun
            };
            let base_fee = u64::try_from(header.base_fee_per_gas).unwrap_or(u64::MAX);
            return Ok(ChainSimulator::EthereumMainnet(MainnetSimContext {
                header,
                block_number: pin.canonical_block_number,
                timestamp: pin.effective_timestamp,
                base_fee,
                beneficiary: Address::ZERO,
                prevrandao: pin.prevrandao,
                block_gas_limit: ARBITRUM_TX_GAS_LIMIT_CAP,
                spec_id,
                blob_params: mainnet_blob_params_at(pin.effective_timestamp),
                memory_limit_bytes: self.config.memory_limit_bytes,
            }));
        }
        let l1_fee_cfg = match &self.config.base_l1_fee_override {
            Some(BaseL1FeeConfig::Explicit(info)) => BaseL1FeeConfig::Explicit(Arc::clone(info)),
            Some(BaseL1FeeConfig::LoadFromPredeploy) | None => BaseL1FeeConfig::LoadFromPredeploy,
        };
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            l1_fee_cfg,
        )?
        .with_prevrandao(pin.prevrandao)
        .with_memory_limit_bytes(self.config.memory_limit_bytes);
        Ok(sim)
    }

    fn simulate_signed_raw_tx(
        &self,
        pin: &OverlayPin,
        signed: &SignedEnvelope,
    ) -> Result<ReplayTxOutcome, GuardianError> {
        let chain_sim = self.build_chain_simulator(pin)?;
        let mut session = Evm2ReplaySession::new(chain_sim, &self.state_db);
        let opts = ReplayOptions::full_certification(
            self.config.max_call_frames,
            self.config.memory_limit_bytes,
        );
        let mut outcome =
            session.execute_raw_eip2718_tx(signed.raw_eip2718().as_ref(), None, opts)?;
        if pin.chain == Chain::ArbitrumOne
            && let Some(da_model @ RollupDaModel::ArbitrumNitro { collects_tips, .. }) =
                self.config.arbitrum_da_model
        {
            let fees = signed.fees();
            let effective_price = if collects_tips {
                fees.max_fee_per_gas.min(
                    pin.effective_base_fee_wei
                        .saturating_add(fees.max_priority_fee_per_gas),
                )
            } else {
                pin.effective_base_fee_wei
            };
            let posting_fee_wei = da_model.estimate_l1_da_fee_wei(signed.raw_eip2718().as_ref());
            let posting_gas_u128 =
                posting_fee_wei
                    .checked_div(effective_price)
                    .ok_or_else(|| {
                        GuardianError::Sim(SimError::InvalidTxEnv(
                            "Arbitrum L2 gas price is zero".to_owned(),
                        ))
                    })?;
            let posting_gas = u64::try_from(posting_gas_u128).map_err(|_| {
                GuardianError::Sim(SimError::InvalidTxEnv(
                    "Nitro posting gas overflows u64".to_owned(),
                ))
            })?;
            outcome.gas_used = outcome.gas_used.saturating_add(posting_gas);
            outcome.l1_fee_wei =
                U256::from(posting_gas).saturating_mul(U256::from(effective_price));
        }
        validate_replay_outcome(&outcome)?;
        Ok(outcome)
    }

    fn simulate_unsigned_executable(
        &self,
        pin: &OverlayPin,
        plan: &RegisteredExitPlan,
    ) -> Result<ReplayTxOutcome, GuardianError> {
        let chain_sim = self.build_chain_simulator(pin)?;
        let mut session = Evm2ReplaySession::new(chain_sim, &self.state_db);
        let opts = ReplayOptions::full_certification(
            self.config.max_call_frames,
            self.config.memory_limit_bytes,
        );
        let req = match &plan.outer_executable.envelope {
            Envelope::Eoa(tx) => ReplayTxRequest::eip1559_call(
                tx.from,
                tx.to,
                tx.value,
                AlloyBytes::from(Bytes::clone(&tx.data.0)),
                tx.nonce,
                plan.default_gas_limit
                    .min(plan.outer_executable.gas_ceiling),
                plan.default_max_fee_per_gas.max(pin.effective_base_fee_wei),
                plan.default_max_priority_fee_per_gas,
            ),
            Envelope::Safe(safe_exec) => {
                let (to, data) = match &safe_exec.tx {
                    SafeTx::Batch { multisend, data } => {
                        (*multisend, AlloyBytes::from(Bytes::clone(&data.0)))
                    }
                    SafeTx::Rejection => (safe_exec.safe.address, AlloyBytes::new()),
                };
                ReplayTxRequest::eip1559_call(
                    safe_exec.submitter,
                    to,
                    U256::ZERO,
                    data,
                    0,
                    plan.default_gas_limit
                        .min(plan.outer_executable.gas_ceiling),
                    plan.default_max_fee_per_gas.max(pin.effective_base_fee_wei),
                    plan.default_max_priority_fee_per_gas,
                )
            }
        };
        let outcome = session.execute_tx(&req, opts)?;
        validate_replay_outcome(&outcome)?;
        Ok(outcome)
    }
}

fn validate_replay_outcome(outcome: &ReplayTxOutcome) -> Result<(), GuardianError> {
    if !outcome.is_success() {
        return Err(GuardianError::IndependentSimFailed {
            detail: format!(
                "local evm2 replay did not succeed (stop_reason={:?}, gas_used={})",
                outcome.stop_reason, outcome.gas_used
            ),
        });
    }
    if !outcome.safe_module_failures.is_empty() {
        return Err(GuardianError::IndependentSimFailed {
            detail: format!(
                "local evm2 replay detected {} Safe ExecutionFromModuleFailure event(s)",
                outcome.safe_module_failures.len()
            ),
        });
    }
    if !outcome.erc20_false_returns.is_empty() {
        return Err(GuardianError::IndependentSimFailed {
            detail: format!(
                "local evm2 replay detected {} silent ERC-20 false return(s)",
                outcome.erc20_false_returns.len()
            ),
        });
    }
    if !outcome.selfdestructs.is_empty() {
        return Err(GuardianError::IndependentSimFailed {
            detail: format!(
                "local evm2 replay detected {} unexpected SELFDESTRUCT call(s)",
                outcome.selfdestructs.len()
            ),
        });
    }
    Ok(())
}

fn compute_replay_outcome_digest(outcome: &ReplayTxOutcome) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/guardian-replay-outcome");
    w.write_u8(u8::from(outcome.status))
        .write_u64(outcome.gas_used)
        .write_bytes(outcome.output.as_ref())
        .write_u64(u64::try_from(outcome.logs.len()).unwrap_or(u64::MAX));
    for log in &outcome.logs {
        w.write_address(log.address)
            .write_u64(u64::try_from(log.topics().len()).unwrap_or(u64::MAX));
        for topic in log.topics() {
            w.write_b256(*topic);
        }
        w.write_bytes(log.data.data.as_ref());
    }
    w.finalize()
}

fn build_gate_certificate(
    plan: &RegisteredExitPlan,
    pin: &OverlayPin,
    signed_tx_hash: Option<B256>,
    outcome: &ReplayTxOutcome,
) -> GateCertificate {
    GateCertificate {
        executable: plan.outer_executable.id,
        intent: plan.approval.intent_id,
        plan_block: plan.plan_block,
        gate_block: BlockRef {
            chain: pin.chain,
            number: pin.canonical_block_number,
            hash: pin.canonical_block_hash,
            parent_hash: pin.canonical_parent_hash,
            state_root: pin.canonical_state_root,
            timestamp: pin.effective_timestamp,
        },
        signed_tx_hash,
        gas_used: outcome.gas_used,
        outcome_digest: compute_replay_outcome_digest(outcome),
    }
}

/// Computes bounded EIP-1559 fees for a guardian exit transaction.
///
/// Strictly honors both `PlanApproval::fee_ceilings` and
/// `ProtectionTriggerIntent::c_bribe_max_wei`, enforcing zero priority tips on Arbitrum One when
/// `arbitrum_tip_mode == ArbitrumTipMode::FcfsZeroTip`.
///
/// # Errors
///
/// Returns [`GuardianError::FeeCapExceeded`] (`E8104`) if the chain lacks a fee ceiling, if
/// `gas_limit == 0`, or if `base_fee + priority_fee` exceeds the approved `max_fee_per_gas`
/// ceiling.
pub fn compute_bounded_eip1559_fees(
    plan: &RegisteredExitPlan,
    intent: &ProtectionTriggerIntent,
    arbitrum_tip_mode: ArbitrumTipMode,
) -> Result<TxFees, GuardianError> {
    let Some(ceiling) = plan.approval.fee_ceilings.get(&plan.chain) else {
        return Err(GuardianError::FeeCapExceeded(format!(
            "PlanApproval has no fee ceiling for {}",
            plan.chain
        )));
    };
    let gas_limit = plan
        .default_gas_limit
        .min(plan.outer_executable.gas_ceiling);
    if gas_limit == 0 {
        return Err(GuardianError::FeeCapExceeded(
            "exit gas_limit must be > 0".to_owned(),
        ));
    }

    let max_tip_from_bribe = intent
        .c_bribe_max_wei
        .checked_div(u128::from(gas_limit))
        .unwrap_or(0);
    let priority_fee =
        if plan.chain == Chain::ArbitrumOne && arbitrum_tip_mode == ArbitrumTipMode::FcfsZeroTip {
            0
        } else {
            plan.default_max_priority_fee_per_gas
                .min(max_tip_from_bribe)
                .min(ceiling.max_priority_fee_per_gas)
        };

    let base_fee = intent.overlay_pin.effective_base_fee_wei;
    let min_max_fee = base_fee.saturating_add(priority_fee);
    if min_max_fee > ceiling.max_fee_per_gas {
        return Err(GuardianError::FeeCapExceeded(format!(
            "required base_fee ({base_fee}) + priority_fee ({priority_fee}) = {min_max_fee} exceeds approval ceiling {}",
            ceiling.max_fee_per_gas
        )));
    }

    let max_fee = plan
        .default_max_fee_per_gas
        .max(min_max_fee)
        .min(ceiling.max_fee_per_gas);
    let total_bribe = u128::from(gas_limit).saturating_mul(priority_fee);
    if total_bribe > intent.c_bribe_max_wei {
        return Err(GuardianError::FeeCapExceeded(format!(
            "priority fee budget {total_bribe} exceeds intent c_bribe_max_wei {}",
            intent.c_bribe_max_wei
        )));
    }

    Ok(TxFees {
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: priority_fee,
    })
}

fn classify_guardian_auth_error(err: ExExCoreError) -> GuardianError {
    match err {
        ExExCoreError::GuardianAuthFailed(msg) => {
            if msg.contains("replayed")
                || msg.contains("non-monotonic")
                || msg.contains("intent_seq must be >= 1")
            {
                GuardianError::IntentReplay(msg)
            } else if msg.contains("expired") || msg.contains("TTL exceeds") {
                GuardianError::IntentExpired(msg)
            } else {
                GuardianError::IpcAuth(msg)
            }
        }
        ExExCoreError::PeerUnauthorized { peer_uid, peer_gid } => GuardianError::IpcAuth(format!(
            "unauthorized UDS peer uid={peer_uid} gid={peer_gid}"
        )),
        other => GuardianError::ExEx(other),
    }
}

fn write_unsigned_export_file(
    dir: &Path,
    intent_seq: u64,
    exit_plan_digest: B256,
    bytes: &[u8],
) -> Result<PathBuf, GuardianError> {
    fs::create_dir_all(dir).map_err(|err| {
        GuardianError::Io(format!(
            "failed creating unsigned export directory {}: {err}",
            dir.display()
        ))
    })?;
    let digest_hex = hex::encode(exit_plan_digest.as_slice());
    let short_digest = digest_hex.get(..16).unwrap_or("plan");
    let final_path = dir.join(format!(
        "unsigned-exit-seq-{intent_seq}-{short_digest}.json"
    ));
    let tmp_path = dir.join(format!(
        ".unsigned-exit-seq-{intent_seq}-{short_digest}.tmp"
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp_path).map_err(|err| {
        GuardianError::Io(format!(
            "failed creating temp unsigned export {}: {err}",
            tmp_path.display()
        ))
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| {
            GuardianError::Io(format!(
                "failed writing unsigned export {}: {err}",
                tmp_path.display()
            ))
        })?;
    drop(file);
    fs::rename(&tmp_path, &final_path).map_err(|err| {
        GuardianError::Io(format!(
            "failed renaming unsigned export {} -> {}: {err}",
            tmp_path.display(),
            final_path.display()
        ))
    })?;
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use alloy_primitives::{
        Address, B256, Bytes as AlloyBytes, Signature, U256, address, keccak256,
    };
    use alloy_sol_types::{SolValue, sol};
    use bytes::Bytes;
    use hpm_domain::{Chain, ExecutableId, SafePin, SafeVersion};
    use hpm_execution_ir::model::SafeTx;
    use hpm_exex_core::BundleConditioningMode;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::signer::{LocalPrivateKeySigner, TxFees, sign_eoa_executable};

    sol! {
        #[derive(Debug, PartialEq, Eq)]
        struct RefCaliberLeafPreimage {
            bytes32 commandsHash;
            bytes32 stateHash;
            uint128 stateBitmap;
            uint256 positionId;
            bool isDebt;
            uint256 groupId;
            bytes32 affectedTokensHash;
            bytes32 positionTokensHash;
            uint8 instructionType;
        }
    }

    #[test]
    fn streaming_safe_eip712_tx_hash_is_bit_exact() {
        assert_eq!(
            SAFE_DOMAIN_SEPARATOR_TYPEHASH,
            keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)"),
            "SAFE_DOMAIN_SEPARATOR_TYPEHASH must match exact EIP-712 type string"
        );
        assert_eq!(
            SAFE_TX_TYPEHASH,
            keccak256(
                b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
            ),
            "SAFE_TX_TYPEHASH must match exact Safe v1.4.1 SafeTx type string"
        );

        let safe = SafePin {
            address: address!("0x1111111111111111111111111111111111111111"),
            version: SafeVersion::V1_4_1,
            singleton: address!("0x2222222222222222222222222222222222222222"),
            singleton_codehash: B256::repeat_byte(0x11),
            proxy_codehash: B256::repeat_byte(0x22),
            owners: BTreeMap::new(),
            threshold: 1,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: Address::ZERO,
            nonce: U256::from(42u64),
        };
        let multisend = address!("0x3333333333333333333333333333333333333333");
        let batch_data = AlloyBytes::from_static(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        for tx in [
            SafeTx::Batch {
                multisend,
                data: batch_data,
            },
            SafeTx::Rejection,
        ] {
            let domain = keccak256(
                (
                    SAFE_DOMAIN_SEPARATOR_TYPEHASH,
                    U256::from(Chain::Base.chain_id().0),
                    safe.address,
                )
                    .abi_encode_params(),
            );
            let (to, data, op): (Address, &[u8], u8) = match &tx {
                SafeTx::Batch { multisend, data } => (*multisend, data.as_ref(), 1),
                SafeTx::Rejection => (safe.address, &[], 0),
            };
            let struct_hash = keccak256(
                (
                    SAFE_TX_TYPEHASH,
                    to,
                    U256::ZERO,
                    keccak256(data),
                    U256::from(op),
                    U256::ZERO,
                    U256::ZERO,
                    U256::ZERO,
                    Address::ZERO,
                    Address::ZERO,
                    safe.nonce,
                )
                    .abi_encode_params(),
            );
            let mut ref_preimage = Vec::with_capacity(66);
            ref_preimage.extend_from_slice(&[0x19u8, 0x01u8]);
            ref_preimage.extend_from_slice(domain.as_slice());
            ref_preimage.extend_from_slice(struct_hash.as_slice());
            assert_eq!(
                compute_safe_eip712_tx_hash(Chain::Base, &safe, &tx),
                keccak256(&ref_preimage),
                "streaming Safe EIP-712 hash must match ABI reference byte-for-byte"
            );
        }
    }

    #[test]
    fn streaming_makina_leaf_hashes_are_bit_exact() {
        let commands = [B256::repeat_byte(0xaa), B256::repeat_byte(0xbb)];
        let affected = [
            address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ];
        let pos_tokens = [address!("0xcccccccccccccccccccccccccccccccccccccccc")];
        let state = [
            Bytes::from_static(&[1, 2, 3, 4]),
            Bytes::from_static(&[5, 6, 7]),
            Bytes::from_static(&[8, 9]),
        ];
        let bitmap: u128 = (1u128 << 127) | (1u128 << 125);

        let mut cmd_buf = Vec::new();
        for c in &commands {
            cmd_buf.extend_from_slice(c.as_slice());
        }
        let mut aff_buf = Vec::new();
        for t in &affected {
            aff_buf.extend_from_slice(&[0u8; 12]);
            aff_buf.extend_from_slice(t.as_slice());
        }
        let mut pos_buf = Vec::new();
        for t in &pos_tokens {
            pos_buf.extend_from_slice(&[0u8; 12]);
            pos_buf.extend_from_slice(t.as_slice());
        }
        let mut medici_buf = Vec::new();
        medici_buf.extend_from_slice(state.first().expect("s0"));
        medici_buf.extend_from_slice(state.get(2).expect("s2"));
        assert_eq!(
            compute_medici_state_hash(&state, bitmap).expect("medici"),
            keccak256(&medici_buf),
            "streaming medici state hash must match reference"
        );

        let mut cal_buf = Vec::new();
        cal_buf.extend_from_slice(keccak256(state.first().expect("s0")).as_slice());
        cal_buf.extend_from_slice(keccak256(state.get(2).expect("s2")).as_slice());
        let ref_inner = RefCaliberLeafPreimage {
            commandsHash: keccak256(&cmd_buf),
            stateHash: keccak256(&cal_buf),
            stateBitmap: bitmap,
            positionId: U256::from(77u64),
            isDebt: true,
            groupId: U256::from(9u64),
            affectedTokensHash: keccak256(&aff_buf),
            positionTokensHash: keccak256(&pos_buf),
            instructionType: 3,
        }
        .abi_encode_params();
        let ref_leaf = keccak256(keccak256(&ref_inner).abi_encode());

        let streaming_leaf = compute_guardian_caliber_v2_leaf(
            U256::from(77u64),
            MakinaPositionSide::Debt,
            U256::from(9u64),
            3,
            &affected,
            &pos_tokens,
            &commands,
            &state,
            bitmap,
        )
        .expect("streaming leaf");
        assert_eq!(
            streaming_leaf, ref_leaf,
            "streaming Caliber v2 leaf must match ABI SolValue reference byte-for-byte"
        );
    }

    #[test]
    fn active_bundle_block_index_supports_range_lookup_update_remove_and_backfill() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("bundles.redb");
        let journal = ExecutionJournal::open(&db_path).expect("open journal");
        let _ = init_guardian_tables(&journal).expect("init tables");

        let blk_a = B256::repeat_byte(0xaa);
        let blk_b = B256::repeat_byte(0xbb);
        let uuid1 = [0x01u8; 16];
        let uuid2 = [0x02u8; 16];
        let uuid3 = [0x03u8; 16];
        let mk = |uuid: [u8; 16], chain: Chain, blk: B256, seq: u64| ActiveBundleRecord {
            replacement_uuid: uuid,
            chain,
            pinned_block_hash: blk,
            tx_hash: B256::repeat_byte(u8::try_from(seq).unwrap_or(1)),
            executable_id: ExecutableId(B256::repeat_byte(u8::try_from(seq).unwrap_or(1))),
            intent_seq: seq,
        };
        persist_active_bundle(&journal, &mk(uuid1, Chain::EthereumMainnet, blk_a, 1))
            .expect("persist 1");
        persist_active_bundle(&journal, &mk(uuid2, Chain::EthereumMainnet, blk_a, 2))
            .expect("persist 2");
        persist_active_bundle(&journal, &mk(uuid3, Chain::EthereumMainnet, blk_b, 3))
            .expect("persist 3");

        let got_a = collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_a)
            .expect("collect a");
        assert_eq!(got_a, vec![uuid1, uuid2], "block A returns exact two UUIDs");
        let got_b = collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_b)
            .expect("collect b");
        assert_eq!(got_b, vec![uuid3], "block B returns exact one UUID");
        assert!(
            collect_active_bundles_for_block(&journal, Chain::Base, blk_a)
                .expect("collect wrong chain")
                .is_empty(),
            "different chain must not match"
        );

        // Moving uuid2 to blk_b removes its stale blk_a index entry.
        persist_active_bundle(&journal, &mk(uuid2, Chain::EthereumMainnet, blk_b, 4))
            .expect("move uuid2");
        assert_eq!(
            collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_a)
                .expect("collect a after move"),
            vec![uuid1],
            "stale index key cleaned on overwrite"
        );
        assert_eq!(
            collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_b)
                .expect("collect b after move"),
            vec![uuid2, uuid3],
            "new block B has both uuid2 and uuid3"
        );

        // Removing uuid1 cleans both primary and secondary tables.
        remove_active_bundles(&journal, &[uuid1]).expect("remove uuid1");
        assert!(
            collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_a)
                .expect("collect a empty")
                .is_empty(),
            "removed bundle gone from index"
        );

        // Delete secondary index to simulate an upgrade from a pre-index database, then init.
        {
            let write = journal.database().begin_write().expect("write");
            let _ = write.delete_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE);
            write.commit().expect("commit");
        }
        let _ = init_guardian_tables(&journal).expect("backfill index");
        assert_eq!(
            collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, blk_b)
                .expect("collect b after backfill"),
            vec![uuid2, uuid3],
            "one-time backfill restores all secondary index entries"
        );
    }

    #[derive(Clone, Copy)]
    enum MockBuilderBehavior {
        Accept,
        Reject,
    }

    async fn spawn_delayed_builder(
        delay_ms: u64,
        behavior: MockBuilderBehavior,
    ) -> (Url, Arc<tokio::sync::Mutex<Vec<(String, String)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<(String, String)>::new()));
        let cap_clone = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cap = Arc::clone(&cap_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let raw =
                        String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned();
                    let (headers, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
                    let sig_hdr = headers
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("x-flashbots-signature")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    cap.lock().await.push((sig_hdr, body.to_owned()));
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let resp_body = match behavior {
                        MockBuilderBehavior::Reject => {
                            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"rejected"}}"#
                        }
                        MockBuilderBehavior::Accept => {
                            r#"{"jsonrpc":"2.0","id":1,"result":{"bundleHash":"0x1234"}}"#
                        }
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                });
            }
        });
        (
            Url::parse(&format!("http://{addr}")).expect("url"),
            captured,
        )
    }

    #[tokio::test]
    async fn concurrent_l1_bundle_submit_and_cancel_fan_out_in_parallel_with_single_flashbots_sig()
    {
        let (url_a, cap_a) = spawn_delayed_builder(180, MockBuilderBehavior::Accept).await;
        let (url_b, cap_b) = spawn_delayed_builder(180, MockBuilderBehavior::Accept).await;
        let (url_c, cap_c) = spawn_delayed_builder(180, MockBuilderBehavior::Accept).await;

        let auth_signer = LocalPrivateKeySigner::random_ephemeral().expect("auth signer");
        let auth_addr = auth_signer.address();
        let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![url_a, url_b, url_c],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("broadcaster")
        .with_flashbots_signer(ExecutionSigner::LocalPrivateKey(auth_signer));

        let tx_signer =
            ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral().expect("k"));
        let exe = crate::signer::tests::eoa_executable(tx_signer.address(), 0, 1);
        let signed = sign_eoa_executable(
            &tx_signer,
            &exe,
            &TxFees {
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
            },
            90_000,
        )
        .expect("sign");

        let uuid = [0x42u8; 16];
        let t0 = Instant::now();
        let outcome = broadcaster
            .submit_l1_bundle(
                BundleConditioningMode::L1PrivateStandaloneCredible,
                &signed,
                None,
                25_000_500,
                Some(uuid),
            )
            .await
            .expect("concurrent submit");
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(outcome.accepted_endpoints, 3, "all 3 builders accepted");
        assert!(
            elapsed_ms < 450,
            "3x180ms builders must fan out concurrently (<450ms), took {elapsed_ms}ms"
        );

        // All 3 builders received the exact same pre-serialized body AND identical valid
        // `X-Flashbots-Signature` header!
        let a_reqs = cap_a.lock().await;
        let b_reqs = cap_b.lock().await;
        let c_reqs = cap_c.lock().await;
        let (sig_a, body_a) = a_reqs.first().expect("req a");
        let (sig_b, body_b) = b_reqs.first().expect("req b");
        let (sig_c, body_c) = c_reqs.first().expect("req c");
        assert_eq!(body_a, body_b, "identical pre-serialized JSON body A==B");
        assert_eq!(body_b, body_c, "identical pre-serialized JSON body B==C");
        assert_eq!(sig_a, sig_b, "identical Flashbots signature A==B");
        assert_eq!(sig_b, sig_c, "identical Flashbots signature B==C");
        let (hdr_addr, hdr_sig_hex) = sig_a.split_once(':').expect("addr:sig");
        assert_eq!(
            hdr_addr.parse::<Address>().expect("addr"),
            auth_addr,
            "Flashbots signature address matches auth signer"
        );
        let sig_bytes =
            hex::decode(hdr_sig_hex.strip_prefix("0x").unwrap_or(hdr_sig_hex)).expect("sig hex");
        let parsed_sig = Signature::try_from(sig_bytes.as_slice()).expect("65B sig");
        let body_hash_hex = format!("0x{}", hex::encode(keccak256(body_a.as_bytes())));
        let eip191 = eip191_hash_message(body_hash_hex.as_bytes());
        assert_eq!(
            parsed_sig
                .recover_address_from_prehash(&eip191)
                .expect("recover"),
            auth_addr,
            "X-Flashbots-Signature recovers auth signer over exact serialized HTTP body"
        );
        drop(a_reqs);
        drop(b_reqs);
        drop(c_reqs);

        // Concurrent cancellation across 2 UUIDs x 3 builders = 6 calls in ~180ms (NOT 1080ms!).
        let t1 = Instant::now();
        let cancelled = broadcaster
            .cancel_l1_bundles(&[uuid, [0x43u8; 16]])
            .await
            .expect("concurrent cancel");
        let cancel_ms = t1.elapsed().as_millis();
        assert_eq!(cancelled, 2, "both UUIDs cancelled");
        assert!(
            cancel_ms < 500,
            "2x3x180ms cancels must fan out concurrently (<500ms), took {cancel_ms}ms"
        );
    }

    #[tokio::test]
    async fn concurrent_l1_bundle_all_reject_fails_closed_deterministically() {
        let tx_signer =
            ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral().expect("k"));
        let exe = crate::signer::tests::eoa_executable(tx_signer.address(), 0, 2);
        let signed = sign_eoa_executable(
            &tx_signer,
            &exe,
            &TxFees {
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
            },
            90_000,
        )
        .expect("sign");

        let (rej_a, _cap_ra) = spawn_delayed_builder(10, MockBuilderBehavior::Reject).await;
        let (rej_b, _cap_rb) = spawn_delayed_builder(10, MockBuilderBehavior::Reject).await;
        let rej_b_str = rej_b.as_str().to_owned();
        let failing = GuardianBroadcaster::new(GuardianBroadcasterConfig {
            ethereum_builders: vec![rej_a, rej_b],
            ethereum_bundle_method: L1BuilderMethod::EthSendBundle,
            ..GuardianBroadcasterConfig::default()
        })
        .expect("failing broadcaster");
        let err = failing
            .submit_l1_bundle(
                BundleConditioningMode::L1PrivateStandaloneCredible,
                &signed,
                None,
                25_000_501,
                Some([0x44u8; 16]),
            )
            .await
            .expect_err("all builders rejecting must fail closed");
        assert!(
            matches!(
                err,
                GuardianError::BuilderBroadcastFailed { ref endpoint, .. } if *endpoint == rej_b_str
            ),
            "deterministic aggregation must report final builder endpoint {rej_b_str}, got {err:?}"
        );
    }

    #[tokio::test]
    async fn join_all_bounded_enforces_concurrency_limit_and_preserves_input_order() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let futs: Vec<_> = (0usize..10)
            .map(|idx| {
                let active_ref = Arc::clone(&active);
                let max_ref = Arc::clone(&max_seen);
                async move {
                    let cur = active_ref.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                    max_ref.fetch_max(cur, Ordering::SeqCst);
                    let delay = u64::try_from(10usize.saturating_sub(idx)).unwrap_or(1);
                    tokio::time::sleep(Duration::from_millis(delay.saturating_mul(5))).await;
                    active_ref.fetch_sub(1, Ordering::SeqCst);
                    idx.saturating_mul(10)
                }
            })
            .collect();
        let out = join_all_bounded(futs, 3).await;
        assert_eq!(
            out,
            vec![0, 10, 20, 30, 40, 50, 60, 70, 80, 90],
            "results must match exact input order regardless of completion order"
        );
        assert!(
            max_seen.load(Ordering::SeqCst) <= 3,
            "concurrency must stay <= max_in_flight (3)"
        );
    }
}
