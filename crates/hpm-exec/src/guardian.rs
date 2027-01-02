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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Poll;
use std::time::Duration;

use alloy_consensus::TxEip1559;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, KECCAK256_EMPTY, Keccak256, Signature, TxKind, U256,
    address, b256, eip191_hash_message, keccak256,
};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::merkle::verify_merkle_proof;
use hpm_domain::{
    BlockRef, CanonicalWriter, Chain, DiagCode, ExecutableId, MakinaDialect, RunId, SafePin,
    SimulationCertificate,
};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH, HPM_POST_CONDITION_GUARD_V2_ADDRESS,
};
use hpm_execution_ir::model::{
    ArgPath, ArgStep, BoundKind, EnforcementMode, Envelope, FeeCeiling, GateCertificate,
    GuardSection, MultiSendCall, PlanApproval, SafeExecutable, SafeTx, SealedExecutable,
    SimOnlyReason, StepBound, WriteCanonical, YieldClass,
};
use hpm_execution_ir::{
    MakinaAccountingDispatch, MakinaCaliberDispatch, MakinaCaliberEntrypoint, SealedCodePin,
    SealedProxyExpectation,
};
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
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, ContractRegistry,
    EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, EIP7702_DESIGNATOR_PREFIX,
    FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR, ProxyKind, RegistryError,
    eip7702_designator_codehash, extract_eip1167_clone_target, is_empty_or_zero_codehash,
    verify_eip7702_designator_bytes,
};
use hpm_rpc::{ErpcClient, RollupDaModel, SnapshotHeader};
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, ChainSimulator, CoWStateDelta,
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, ErpcForkDb, Evm2ReplaySession, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, ReplayOptions, ReplayTxOutcome, ReplayTxRequest, SimAccountInfo, SimBytecode,
    SimError, SimStateRead, SimulationBlockMode,
};
use redb::{Durability, ReadableDatabase, ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::broadcaster::{
    BATCH_CAPABILITY_SUPPORTED, BATCH_CAPABILITY_UNKNOWN, BATCH_CAPABILITY_UNSUPPORTED,
    BatchProbeOutcome, BatchSupport, BroadcastClock, CHAIN_SLOT_COUNT, chain_slot,
    probe_json_rpc_batch_support,
};
use crate::error::ExecError;
use crate::gate::{PendingPbsRetryPolicy, verify_executable_gate_with_pbs_policy};
use crate::journal::{
    ExecutableReservation, ExecutionJournal, PbsBundleConditioning, ReplacedEntryUpdate,
    SubmissionRail, TxJournalState, executable_row, min_replacement_fee_bump,
};
use crate::signer::{
    CANCEL_GAS_LIMIT, ExecutionSigner, SignedEnvelope, TxFees, eoa_tx, sign_eoa_executable,
    sign_eoa_txs_to_raw_rlp,
};

/// Maximum Weiroll/Makina state slot count permitted by `Caliber.sol` / `WeirollComponent.sol`.
const MAKINA_MAX_STATE_SLOTS: usize = 127;

/// Default maximum internal EVM call frames allowed during guardian re-simulation.
const GUARDIAN_MAX_CALL_FRAMES: usize = 4_096;

/// Maximum concurrent in-flight HTTP requests when fanning out L1 PBS bundle submissions or
/// cancellations across builders (`#29`).
const MAX_CONCURRENT_BUILDER_REQUESTS: usize = 16;

/// Maximum number of L2 replacement transactions packed into a single ordered JSON-RPC 2.0
/// `eth_sendRawTransaction` batch (`C2-14`).
const MAX_L2_CANCEL_BATCH_SIZE: usize = 64;

/// Legacy key under [`GUARDIAN_SEQ_TABLE`] storing a pre-v2 global `last_accepted_seq` floor.
const LAST_ACCEPTED_SEQ_KEY: &str = "last_accepted_seq";

/// Legacy `redb` table storing a single global `last_accepted_seq` (read-only backwards-compat
/// migration floor for [`GUARDIAN_CHAIN_SEQ_TABLE`], `C2-03`).
const GUARDIAN_SEQ_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("guardian_seq_state");

/// `redb` table persisting monotonic `last_accepted_seq` independently per `chain_id`
/// (`Durability::Immediate`, `C2-03`).
const GUARDIAN_CHAIN_SEQ_TABLE: TableDefinition<'_, u64, u64> =
    TableDefinition::new("guardian_chain_seq_state");

/// `redb` table persisting active L1 builder `replacementUuid` records (`Durability::Immediate`).
const GUARDIAN_BUNDLES_TABLE: TableDefinition<'_, &[u8; 16], &[u8]> =
    TableDefinition::new("guardian_active_bundles");

/// `redb` secondary index mapping `[chain_id_be(8) || pinned_block_hash(32) || uuid(16)]` -> `()`
/// for `O(log N + K_block)` active bundle cancellation lookups (`#36`).
const GUARDIAN_BUNDLES_BY_BLOCK_TABLE: TableDefinition<'_, &[u8; 56], ()> =
    TableDefinition::new("guardian_active_bundles_by_block");

/// `redb` table persisting active L2 exit transactions keyed by
/// `[chain_id_be(8) || pinned_block_hash(32) || executable_id(32)]` -> JSON [`ActiveL2ExitRecord`]
/// (`Durability::Immediate`, `C2-14`).
const GUARDIAN_L2_EXITS_TABLE: TableDefinition<'_, &[u8; 72], &[u8]> =
    TableDefinition::new("guardian_active_l2_exits");

/// `redb` table persisting minimum observed `reorg_epoch` per `chain_id` (`Durability::Immediate`,
/// `C2-02`).
const GUARDIAN_REORG_EPOCH_TABLE: TableDefinition<'_, u64, u64> =
    TableDefinition::new("guardian_reorg_epoch_state");

/// Hoisted Safe v1.4.1 EIP-712 `EIP712Domain(uint256 chainId,address verifyingContract)` typehash.
const SAFE_DOMAIN_SEPARATOR_TYPEHASH: B256 =
    b256!("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

/// Hoisted Safe v1.4.1 EIP-712 `SafeTx(...)` typehash.
const SAFE_TX_TYPEHASH: B256 =
    b256!("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");

/// Gnosis Safe transaction guard storage slot (`keccak256("guard_manager.guard.address")`, `C2-08`).
const SAFE_GUARD_STORAGE_SLOT: B256 =
    b256!("4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8");

/// Gnosis Safe `ModuleManager` sentinel linked-list head address (`address(0x1)`, `C2-08`).
const SAFE_SENTINEL_MODULES: Address = address!("0x0000000000000000000000000000000000000001");

/// Gnosis Safe `ExecutionSuccess(bytes32,uint256)` log topic0 (`C2-19`).
const SAFE_EXECUTION_SUCCESS_TOPIC: B256 =
    b256!("442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e");

/// Maximum Gnosis Safe module linked-list hops before failing closed (`C2-08`).
const MAX_SAFE_MODULE_LIST_HOPS: usize = 64;

/// Domain tag matching `hpm-lowering::seal::v2::EOA_EXECUTABLE_DOMAIN` byte-for-byte (`C2-04`).
const EOA_EXECUTABLE_DOMAIN: &str = "hpm.dev/v2/executable/eoa";
/// Domain tag matching `hpm-lowering::seal::v2::SAFE_EXECUTABLE_DOMAIN` byte-for-byte (`C2-04`).
const SAFE_EXECUTABLE_DOMAIN: &str = "hpm.dev/v2/executable/safe";
/// Domain tag matching `hpm-lowering::seal::v2::APPROVAL_DOMAIN` byte-for-byte (`C2-04`).
const APPROVAL_DOMAIN: &str = "hpm.dev/v2/approval";
/// Domain tag matching `hpm-exex-sentinel::HotExitPlan::compute_digest` byte-for-byte (`C2-04`).
const HOT_EXIT_PLAN_DIGEST_DOMAIN: &str = "hpm.dev/v2.1/hot-exit-plan";
/// Domain tag for canonical standalone [`RegisteredExitPlan`] digests (`C2-04`).
const GUARDIAN_EXIT_PLAN_DIGEST_DOMAIN: &str = "hpm.guardian.exit_plan.v1";

sol! {
    /// `MediciV1` Caliber executor entrypoint (`C2-05`).
    function executeAndReturnData11818653(
        bytes32[] commands,
        bytes[] state,
        uint128 bitmap,
        bytes32[] proof
    ) external returns (bool, bytes);

    /// `MakinaCoreV2` / `MakinaX` instruction struct matching `Caliber.json` 1:1 (`C2-05`).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct GuardianCaliberInstruction {
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        uint8 instructionType;
        address[] affectedTokens;
        address[] positionTokens;
        bytes32[] commands;
        bytes[] state;
        uint128 stateBitmap;
        bytes32[] merkleProof;
    }

    /// `MakinaCoreV2` / `MakinaX` harvest swap order struct (`C2-05`).
    #[derive(Debug, PartialEq, Eq)]
    struct GuardianCaliberSwapOrder {
        uint16 swapperId;
        bytes data;
        address inputToken;
        address outputToken;
        uint256 inputAmount;
        uint256 minOutputAmount;
    }

    /// `Caliber.managePosition(Instruction, Instruction)` (`C2-05`).
    function managePosition(
        GuardianCaliberInstruction mgmtInstruction,
        GuardianCaliberInstruction acctInstruction
    ) external returns (uint256, int256);

    /// `Caliber.accountForPosition(Instruction)` (`C2-05`).
    function accountForPosition(GuardianCaliberInstruction instruction) external returns (uint256, int256);

    /// `Caliber.harvest(Instruction, SwapOrder[])` (`C2-05`).
    function harvest(
        GuardianCaliberInstruction instruction,
        GuardianCaliberSwapOrder[] swapOrders
    ) external;

    /// Gnosis Safe `execTransaction(...)` (`0x6a761202`, `C2-05`, `C2-19`).
    function execTransaction(
        address to,
        uint256 value,
        bytes data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        bytes signatures
    ) external payable returns (bool success);

    /// Gnosis Safe `MultiSendCallOnly.multiSend(bytes)` (`0x8d80ff0a`, `C2-05`, `C2-19`).
    function multiSend(bytes transactions) external payable;

    /// Gnosis Safe `ModuleManager.getModulesPaginated(address,uint256)` (`0xcc2f8452`, `C2-08`).
    function getModulesPaginated(address start, uint256 pageSize)
        external
        view
        returns (address[] array, address next);

    /// Gnosis Safe `OwnerManager.getThreshold()` (`0xe75235b8`, `C2-19`).
    function getThreshold() external view returns (uint256);

    /// Gnosis Safe `Safe.nonce()` (`0xaffed0e0`, `C2-19`).
    function nonce() external view returns (uint256);

    /// Canonical Safe Sentinel Exit Module inner call descriptor (`C2-05`).
    #[derive(Debug, PartialEq, Eq)]
    struct SafeModuleExitCall {
        address to;
        uint256 value;
        bytes data;
    }

    /// Canonical Safe Sentinel Exit Module outer entrypoint (`C2-05`).
    function executeProtectionExit(address safe, SafeModuleExitCall[] calls) external payable;
}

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

/// Persisted write-ahead record for an active Ethereum L1 builder bundle supporting crash-safe
/// per-builder `replacementUuid` cancellation across guardian daemon restarts (`C2-12`, `C2-13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Exact set of builder endpoint URLs that may hold this bundle and have not yet acknowledged
    /// `eth_cancelBundle` or explicit rejection (`C2-12`, `C2-13`).
    #[serde(default)]
    pub outstanding_builders: Vec<String>,
}

/// Persisted write-ahead record for an active L2 exit transaction (Base, Optimism, Arbitrum One)
/// supporting same-nonce zero-value self-transfer replacement on reorg cancellation (`C2-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveL2ExitRecord {
    /// Target L2 chain (`Base`, `Optimism`, or `ArbitrumOne`).
    pub chain: Chain,
    /// Canonical pinned block hash at which the exit was simulated.
    pub pinned_block_hash: B256,
    /// Sealed executable identifier (journal row key).
    pub executable_id: ExecutableId,
    /// Sender EOA address holding the active nonce lease.
    pub sender: Address,
    /// Leased transaction nonce to replace on cancellation.
    pub nonce: u64,
    /// Submitted exit transaction hash.
    pub tx_hash: B256,
    /// Current attempt's `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// Current attempt's `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Approved cancel fee ceiling from `PlanApproval::cancel_fee_ceilings`.
    pub cancel_fee_ceiling: FeeCeiling,
    /// Originating monotonic `intent_seq`.
    pub intent_seq: u64,
}

/// Zero-DOM SWAR JSON codecs for persisted guardian write-ahead records (`ActiveL2ExitRecord`,
/// `ActiveBundleRecord`, borrowed cancel-target builders) and 64-tx L2 cancel JSON-RPC batch
/// responses.
///
/// Encoders emit byte-for-byte identical compact JSON to `serde_json::to_vec` in one pre-sized
/// allocation. Decoders validate every field strictly on the canonical path with zero intermediate
/// `serde_json::Value` DOM or `BTreeMap` allocations, and fall back to `serde_json` on any
/// non-canonical whitespace, escapes, reordered/unknown fields, RPC errors, or malformed input.
mod guardian_fast_json {
    use std::borrow::Cow;

    use alloy_primitives::{Address, B256, hex as alloy_hex};
    use hpm_domain::{Chain, ExecutableId};
    use hpm_execution_ir::model::FeeCeiling;

    use super::{
        ActiveBundleRecord, ActiveBundleRecordBorrowed, ActiveL2ExitRecord,
        GuardianBroadcastOutcome, GuardianError, MAX_L2_CANCEL_BATCH_SIZE, RpcPostError,
        parse_l2_send_raw_response,
    };

    const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
    const INLINE_BUILDER_CAP: usize = 8;

    /// Stack-inline borrowed builder URLs decoded from an [`ActiveBundleRecord`] row without heap
    /// allocation on the common (`<= 8` unescaped URLs) path.
    pub(super) enum BorrowedBundleBuilders<'a> {
        Inline {
            len: usize,
            items: [&'a str; INLINE_BUILDER_CAP],
        },
        Fallback(Vec<Cow<'a, str>>),
    }

    impl BorrowedBundleBuilders<'_> {
        #[inline]
        pub(super) const fn len(&self) -> usize {
            match self {
                Self::Inline { len, .. } => *len,
                Self::Fallback(v) => v.len(),
            }
        }

        #[inline]
        pub(super) fn get(&self, idx: usize) -> Option<&str> {
            match self {
                Self::Inline { len, items } => (idx < *len).then(|| items.get(idx).copied())?,
                Self::Fallback(v) => v.get(idx).map(Cow::as_ref),
            }
        }

        #[inline]
        pub(super) fn matches_by<T>(&self, other: &[T], as_str: impl Fn(&T) -> &str) -> bool {
            self.len() == other.len()
                && other
                    .iter()
                    .enumerate()
                    .all(|(i, item)| self.get(i) == Some(as_str(item)))
        }
    }

    #[inline]
    pub(super) fn push_u64_dec(buf: &mut Vec<u8>, mut v: u64) {
        if v < 10 {
            buf.push(b'0'.saturating_add(u8::try_from(v).unwrap_or(0)));
            return;
        }
        let mut tmp = [0u8; 20];
        let mut pos = tmp.len();
        while v != 0 {
            pos = pos.saturating_sub(1);
            if let Some(slot) = tmp.get_mut(pos) {
                *slot = b'0'.saturating_add(u8::try_from(v % 10).unwrap_or(0));
            }
            v /= 10;
        }
        if let Some(slice) = tmp.get(pos..) {
            buf.extend_from_slice(slice);
        }
    }

    #[inline]
    fn push_u128_dec(buf: &mut Vec<u8>, v: u128) {
        if let Ok(small) = u64::try_from(v) {
            push_u64_dec(buf, small);
        } else {
            let _ = std::io::Write::write_fmt(buf, format_args!("{v}"));
        }
    }

    #[inline]
    fn push_u128_hex_quoted(buf: &mut Vec<u8>, mut v: u128) {
        if v == 0 {
            buf.extend_from_slice(br#""0x0""#);
            return;
        }
        let mut tmp = [0u8; 36];
        let mut pos = 35usize;
        if let Some(slot) = tmp.get_mut(pos) {
            *slot = b'"';
        }
        while v != 0 {
            pos = pos.saturating_sub(1);
            let nib = usize::try_from(v & 0x0f).unwrap_or(0);
            v >>= 4;
            if let (Some(slot), Some(&ch)) = (tmp.get_mut(pos), HEX_LOWER.get(nib)) {
                *slot = ch;
            }
        }
        pos = pos.saturating_sub(3);
        if let Some(prefix) = tmp.get_mut(pos..pos.saturating_add(3)) {
            prefix.copy_from_slice(br#""0x"#);
        }
        if let Some(slice) = tmp.get(pos..36) {
            buf.extend_from_slice(slice);
        }
    }

    #[inline]
    fn push_hex_quoted(buf: &mut Vec<u8>, raw: &[u8]) {
        let mut tmp = [0u8; 68];
        let hex_len = raw.len().saturating_mul(2);
        let end = hex_len.saturating_add(3);
        if let Some(p) = tmp.get_mut(0..3) {
            p.copy_from_slice(br#""0x"#);
        }
        if let Some(dst) = tmp.get_mut(3..end) {
            let _ = alloy_hex::encode_to_slice(raw, dst);
        }
        if let Some(q) = tmp.get_mut(end) {
            *q = b'"';
        }
        if let Some(slice) = tmp.get(..end.saturating_add(1)) {
            buf.extend_from_slice(slice);
        }
    }

    #[inline]
    const fn swar_needs_json_escape(w: u64) -> bool {
        let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080;
        let q = w ^ 0x2222_2222_2222_2222;
        let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & 0x8080_8080_8080_8080;
        let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & 0x8080_8080_8080_8080;
        (ctrl | quote | slash) != 0
    }

    #[inline]
    fn push_json_str(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        let (chunks, rem) = bytes.as_chunks::<8>();
        let dirty = chunks
            .iter()
            .any(|&c| swar_needs_json_escape(u64::from_ne_bytes(c)))
            || rem.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\');
        if !dirty {
            buf.push(b'"');
            buf.extend_from_slice(bytes);
            buf.push(b'"');
            return;
        }
        let _ = serde_json::to_writer(buf, s);
    }

    pub(super) fn encode_active_l2_exit_record(record: &ActiveL2ExitRecord) -> Vec<u8> {
        let mut buf = Vec::with_capacity(460);
        buf.extend_from_slice(br#"{"chain":""#);
        buf.extend_from_slice(record.chain.slug().as_bytes());
        buf.extend_from_slice(br#"","pinned_block_hash":"#);
        push_hex_quoted(&mut buf, record.pinned_block_hash.as_slice());
        buf.extend_from_slice(br#","executable_id":"#);
        push_hex_quoted(&mut buf, record.executable_id.0.as_slice());
        buf.extend_from_slice(br#","sender":"#);
        push_hex_quoted(&mut buf, record.sender.as_slice());
        buf.extend_from_slice(br#","nonce":"#);
        push_u64_dec(&mut buf, record.nonce);
        buf.extend_from_slice(br#","tx_hash":"#);
        push_hex_quoted(&mut buf, record.tx_hash.as_slice());
        buf.extend_from_slice(br#","max_fee_per_gas":"#);
        push_u128_dec(&mut buf, record.max_fee_per_gas);
        buf.extend_from_slice(br#","max_priority_fee_per_gas":"#);
        push_u128_dec(&mut buf, record.max_priority_fee_per_gas);
        buf.extend_from_slice(br#","cancel_fee_ceiling":{"max_fee_per_gas":"#);
        push_u128_hex_quoted(&mut buf, record.cancel_fee_ceiling.max_fee_per_gas);
        buf.extend_from_slice(br#","max_priority_fee_per_gas":"#);
        push_u128_hex_quoted(&mut buf, record.cancel_fee_ceiling.max_priority_fee_per_gas);
        buf.extend_from_slice(br#"},"intent_seq":"#);
        push_u64_dec(&mut buf, record.intent_seq);
        buf.push(b'}');
        buf
    }

    pub(super) fn encode_active_bundle_record(record: &ActiveBundleRecord) -> Vec<u8> {
        let builders_bytes: usize = record.outstanding_builders.iter().fold(0usize, |acc, b| {
            acc.saturating_add(b.len().saturating_add(3))
        });
        let mut buf = Vec::with_capacity(420usize.saturating_add(builders_bytes));
        buf.extend_from_slice(br#"{"replacement_uuid":["#);
        for (idx, &byte) in record.replacement_uuid.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            push_u64_dec(&mut buf, u64::from(byte));
        }
        buf.extend_from_slice(br#"],"chain":""#);
        buf.extend_from_slice(record.chain.slug().as_bytes());
        buf.extend_from_slice(br#"","pinned_block_hash":"#);
        push_hex_quoted(&mut buf, record.pinned_block_hash.as_slice());
        buf.extend_from_slice(br#","tx_hash":"#);
        push_hex_quoted(&mut buf, record.tx_hash.as_slice());
        buf.extend_from_slice(br#","executable_id":"#);
        push_hex_quoted(&mut buf, record.executable_id.0.as_slice());
        buf.extend_from_slice(br#","intent_seq":"#);
        push_u64_dec(&mut buf, record.intent_seq);
        buf.extend_from_slice(br#","outstanding_builders":["#);
        for (idx, builder) in record.outstanding_builders.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            push_json_str(&mut buf, builder.as_str());
        }
        buf.extend_from_slice(b"]}");
        buf
    }

    struct SliceCursor<'a>(&'a [u8]);

    impl<'a> SliceCursor<'a> {
        #[inline]
        fn eat(&mut self, lit: &[u8]) -> bool {
            self.0.strip_prefix(lit).is_some_and(|rest| {
                self.0 = rest;
                true
            })
        }

        #[inline]
        fn expect(&mut self, lit: &[u8]) -> Option<()> {
            self.eat(lit).then_some(())
        }

        #[inline]
        const fn skip_ws(&mut self) {
            while let Some((&b, rest)) = self.0.split_first() {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.0 = rest;
                } else {
                    break;
                }
            }
        }

        #[inline]
        fn read_chain(&mut self) -> Option<Chain> {
            for (lit, chain) in [
                (br#""mainnet""#.as_slice(), Chain::EthereumMainnet),
                (br#""base""#.as_slice(), Chain::Base),
                (br#""optimism""#.as_slice(), Chain::Optimism),
                (br#""arbitrum""#.as_slice(), Chain::ArbitrumOne),
            ] {
                if self.eat(lit) {
                    return Some(chain);
                }
            }
            None
        }

        #[inline]
        fn read_hex_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
            self.expect(br#""0x"#)?;
            let hex_len = N.checked_mul(2)?;
            (self.0.get(hex_len).copied() == Some(b'"')).then_some(())?;
            let mut out = [0u8; N];
            alloy_hex::decode_to_slice(self.0.get(..hex_len)?, &mut out).ok()?;
            self.0 = self.0.get(hex_len.checked_add(1)?..)?;
            Some(out)
        }

        #[inline]
        fn read_u128(&mut self) -> Option<u128> {
            let first = *self.0.first()?;
            if !first.is_ascii_digit() {
                return None;
            }
            if first == b'0' {
                let bad = self
                    .0
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                if bad {
                    return None;
                }
                self.0 = self.0.get(1..)?;
                return Some(0);
            }
            let mut val = u128::from(first.saturating_sub(b'0'));
            let mut idx = 1usize;
            while let Some(&b) = self.0.get(idx) {
                if !b.is_ascii_digit() {
                    if matches!(b, b'.' | b'e' | b'E') {
                        return None;
                    }
                    break;
                }
                val = val
                    .checked_mul(10)?
                    .checked_add(u128::from(b.saturating_sub(b'0')))?;
                idx = idx.checked_add(1)?;
            }
            self.0 = self.0.get(idx..)?;
            Some(val)
        }

        #[inline]
        fn read_u64(&mut self) -> Option<u64> {
            u64::try_from(self.read_u128()?).ok()
        }

        #[inline]
        fn read_u128_hex_quoted(&mut self) -> Option<u128> {
            self.expect(br#""0x"#)?;
            let mut val = 0u128;
            let mut digits = 0usize;
            while let Some(&b) = self.0.get(digits) {
                if b == b'"' {
                    if digits == 0 {
                        return None;
                    }
                    self.0 = self.0.get(digits.checked_add(1)?..)?;
                    return Some(val);
                }
                if digits >= 32 {
                    return None;
                }
                let nib = match b {
                    b'0'..=b'9' => b.saturating_sub(b'0'),
                    b'a'..=b'f' => b.saturating_sub(b'a').saturating_add(10),
                    b'A'..=b'F' => b.saturating_sub(b'A').saturating_add(10),
                    _ => return None,
                };
                val = (val << 4) | u128::from(nib);
                digits = digits.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_plain_str(&mut self) -> Option<&'a str> {
            self.expect(b"\"")?;
            let mut offset = 0usize;
            let (chunks, _) = self.0.as_chunks::<8>();
            for &chunk in chunks {
                if swar_needs_json_escape(u64::from_ne_bytes(chunk)) {
                    break;
                }
                offset = offset.checked_add(8)?;
            }
            for &b in self.0.get(offset..)? {
                if b == b'"' {
                    let s = core::str::from_utf8(self.0.get(..offset)?).ok()?;
                    self.0 = self.0.get(offset.checked_add(1)?..)?;
                    return Some(s);
                }
                if b < 0x20 || b == b'\\' {
                    return None;
                }
                offset = offset.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_uuid_array(&mut self) -> Option<[u8; 16]> {
            self.expect(b"[")?;
            let mut uuid = [0u8; 16];
            for (idx, slot) in uuid.iter_mut().enumerate() {
                if idx > 0 {
                    self.expect(b",")?;
                }
                *slot = u8::try_from(self.read_u128()?).ok()?;
            }
            self.expect(b"]")?;
            Some(uuid)
        }

        #[inline]
        fn skip_plain_json_int(&mut self) -> Option<()> {
            let _ = self.eat(b"-");
            let first = *self.0.first()?;
            if !first.is_ascii_digit() {
                return None;
            }
            if first == b'0' {
                let bad = self
                    .0
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                if bad {
                    return None;
                }
                self.0 = self.0.get(1..)?;
                return Some(());
            }
            let mut idx = 1usize;
            while let Some(&b) = self.0.get(idx) {
                if !b.is_ascii_digit() {
                    if matches!(b, b'.' | b'e' | b'E') {
                        return None;
                    }
                    break;
                }
                idx = idx.checked_add(1)?;
                if idx > 18 {
                    return None;
                }
            }
            self.0 = self.0.get(idx..)?;
            Some(())
        }

        #[inline]
        fn skip_plain_str(&mut self) -> Option<()> {
            self.expect(b"\"")?;
            let mut offset = 0usize;
            let (chunks, _) = self.0.as_chunks::<8>();
            for &chunk in chunks {
                if swar_needs_json_escape(u64::from_ne_bytes(chunk)) {
                    break;
                }
                offset = offset.checked_add(8)?;
            }
            for &b in self.0.get(offset..)? {
                if b == b'"' {
                    self.0 = self.0.get(offset.checked_add(1)?..)?;
                    return Some(());
                }
                if b < 0x20 || b == b'\\' {
                    return None;
                }
                offset = offset.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_plain_json_id(&mut self) -> Option<()> {
            match self.0.first().copied()? {
                b'"' => self.skip_plain_str(),
                b'n' => self.expect(b"null"),
                b'-' | b'0'..=b'9' => self.skip_plain_json_int(),
                _ => None,
            }
        }

        fn skip_plain_json_value(&mut self) -> Option<()> {
            const MAX_DEPTH: usize = 8;
            let mut stack = [0u8; MAX_DEPTH];
            let mut depth: usize = 0;

            loop {
                self.skip_ws();
                match self.0.first().copied()? {
                    b'{' => {
                        let slot = stack.get_mut(depth)?;
                        *slot = 1;
                        depth = depth.checked_add(1)?;
                        self.0 = self.0.get(1..)?;
                        self.skip_ws();
                        if self.eat(b"}") {
                            depth = depth.saturating_sub(1);
                        } else {
                            self.skip_plain_str()?;
                            self.skip_ws();
                            self.expect(b":")?;
                            continue;
                        }
                    }
                    b'[' => {
                        let slot = stack.get_mut(depth)?;
                        *slot = 2;
                        depth = depth.checked_add(1)?;
                        self.0 = self.0.get(1..)?;
                        self.skip_ws();
                        if self.eat(b"]") {
                            depth = depth.saturating_sub(1);
                        } else {
                            continue;
                        }
                    }
                    b'"' => self.skip_plain_str()?,
                    b't' => self.expect(b"true")?,
                    b'f' => self.expect(b"false")?,
                    b'n' => self.expect(b"null")?,
                    b'-' | b'0'..=b'9' => self.skip_plain_json_int()?,
                    _ => return None,
                }

                while depth > 0 {
                    self.skip_ws();
                    match stack.get(depth.saturating_sub(1)).copied() {
                        Some(1) => {
                            if self.eat(b",") {
                                self.skip_ws();
                                self.skip_plain_str()?;
                                self.skip_ws();
                                self.expect(b":")?;
                                break;
                            }
                            self.expect(b"}")?;
                            depth = depth.saturating_sub(1);
                        }
                        Some(2) => {
                            if self.eat(b",") {
                                break;
                            }
                            self.expect(b"]")?;
                            depth = depth.saturating_sub(1);
                        }
                        _ => return None,
                    }
                }
                if depth == 0 {
                    return Some(());
                }
            }
        }
    }

    fn try_decode_active_l2_exit(bytes: &[u8]) -> Option<ActiveL2ExitRecord> {
        let mut c = SliceCursor(bytes);
        c.expect(br#"{"chain":"#)?;
        let chain = c.read_chain()?;
        c.expect(br#","pinned_block_hash":"#)?;
        let pinned_block_hash = B256::from(c.read_hex_fixed::<32>()?);
        c.expect(br#","executable_id":"#)?;
        let executable_id = ExecutableId(B256::from(c.read_hex_fixed::<32>()?));
        c.expect(br#","sender":"#)?;
        let sender = Address::from(c.read_hex_fixed::<20>()?);
        c.expect(br#","nonce":"#)?;
        let nonce = c.read_u64()?;
        c.expect(br#","tx_hash":"#)?;
        let tx_hash = B256::from(c.read_hex_fixed::<32>()?);
        c.expect(br#","max_fee_per_gas":"#)?;
        let max_fee_per_gas = c.read_u128()?;
        c.expect(br#","max_priority_fee_per_gas":"#)?;
        let max_priority_fee_per_gas = c.read_u128()?;
        c.expect(br#","cancel_fee_ceiling":{"max_fee_per_gas":"#)?;
        let ceil_max_fee = c.read_u128_hex_quoted()?;
        c.expect(br#","max_priority_fee_per_gas":"#)?;
        let ceil_priority_fee = c.read_u128_hex_quoted()?;
        c.expect(br#"},"intent_seq":"#)?;
        let intent_seq = c.read_u64()?;
        c.expect(b"}")?;
        c.0.is_empty().then_some(ActiveL2ExitRecord {
            chain,
            pinned_block_hash,
            executable_id,
            sender,
            nonce,
            tx_hash,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            cancel_fee_ceiling: FeeCeiling {
                max_fee_per_gas: ceil_max_fee,
                max_priority_fee_per_gas: ceil_priority_fee,
            },
            intent_seq,
        })
    }

    pub(super) fn decode_active_l2_exit_record(
        bytes: &[u8],
    ) -> Result<ActiveL2ExitRecord, GuardianError> {
        if let Some(rec) = try_decode_active_l2_exit(bytes) {
            return Ok(rec);
        }
        serde_json::from_slice(bytes)
            .map_err(|e| GuardianError::Storage(format!("decode ActiveL2ExitRecord failed: {e}")))
    }

    fn try_read_bundle_and_builders<'a>(
        bytes: &'a [u8],
        mut push_builder: impl FnMut(&'a str) -> Option<()>,
    ) -> Option<ActiveBundleRecord> {
        let mut c = SliceCursor(bytes);
        c.expect(br#"{"replacement_uuid":"#)?;
        let replacement_uuid = c.read_uuid_array()?;
        c.expect(br#","chain":"#)?;
        let chain = c.read_chain()?;
        c.expect(br#","pinned_block_hash":"#)?;
        let pinned_block_hash = B256::from(c.read_hex_fixed::<32>()?);
        c.expect(br#","tx_hash":"#)?;
        let tx_hash = B256::from(c.read_hex_fixed::<32>()?);
        c.expect(br#","executable_id":"#)?;
        let executable_id = ExecutableId(B256::from(c.read_hex_fixed::<32>()?));
        c.expect(br#","intent_seq":"#)?;
        let intent_seq = c.read_u64()?;
        if !c.eat(b"}") {
            c.expect(br#","outstanding_builders":["#)?;
            if !c.eat(b"]}") {
                loop {
                    push_builder(c.read_plain_str()?)?;
                    if !c.eat(b",") {
                        c.expect(b"]}")?;
                        break;
                    }
                }
            }
        }
        c.0.is_empty().then_some(ActiveBundleRecord {
            replacement_uuid,
            chain,
            pinned_block_hash,
            tx_hash,
            executable_id,
            intent_seq,
            outstanding_builders: Vec::new(),
        })
    }

    pub(super) fn decode_active_bundle_record(
        bytes: &[u8],
    ) -> Result<ActiveBundleRecord, GuardianError> {
        let mut outstanding_builders = Vec::new();
        if let Some(mut rec) = try_read_bundle_and_builders(bytes, |s| {
            outstanding_builders.push(String::from(s));
            Some(())
        }) {
            rec.outstanding_builders = outstanding_builders;
            return Ok(rec);
        }
        serde_json::from_slice(bytes)
            .map_err(|e| GuardianError::Storage(format!("decode ActiveBundleRecord failed: {e}")))
    }

    pub(super) fn decode_active_bundle_builders_borrowed(
        bytes: &[u8],
    ) -> Result<BorrowedBundleBuilders<'_>, GuardianError> {
        let mut items = [""; INLINE_BUILDER_CAP];
        let mut len = 0usize;
        if try_read_bundle_and_builders(bytes, |s| {
            let slot = items.get_mut(len)?;
            *slot = s;
            len = len.saturating_add(1);
            Some(())
        })
        .is_some()
        {
            return Ok(BorrowedBundleBuilders::Inline { len, items });
        }
        let rec: ActiveBundleRecordBorrowed<'_> = serde_json::from_slice(bytes).map_err(|e| {
            GuardianError::Storage(format!("decode ActiveBundleRecord failed: {e}"))
        })?;
        Ok(BorrowedBundleBuilders::Fallback(rec.outstanding_builders))
    }

    #[derive(Clone, Copy)]
    enum BatchRespSlot {
        Missing,
        Hash(B256),
        Duplicate,
    }

    fn read_l2_batch_item(c: &mut SliceCursor<'_>) -> Option<(u64, B256)> {
        c.skip_ws();
        c.expect(b"{")?;
        c.skip_ws();
        let (mut seen_rpc, mut seen_id, mut seen_res, mut seen_err) = (false, false, false, false);
        let (mut item_id, mut item_hash) = (0u64, B256::ZERO);
        if !c.eat(b"}") {
            loop {
                c.skip_ws();
                let key = if c.eat(br#""id""#) {
                    1u8
                } else if c.eat(br#""result""#) {
                    2
                } else if c.eat(br#""jsonrpc""#) {
                    3
                } else if c.eat(br#""error""#) {
                    4
                } else {
                    return None;
                };
                c.skip_ws();
                c.expect(b":")?;
                c.skip_ws();
                match key {
                    1 if !seen_id => {
                        item_id = c.read_u64()?;
                        seen_id = true;
                    }
                    2 if !seen_res => {
                        item_hash = B256::from(c.read_hex_fixed::<32>()?);
                        seen_res = true;
                    }
                    3 if !seen_rpc => {
                        let _ = c.read_plain_str()?;
                        seen_rpc = true;
                    }
                    4 if !seen_err => {
                        c.expect(b"null")?;
                        seen_err = true;
                    }
                    _ => return None,
                }
                c.skip_ws();
                if !c.eat(b",") {
                    c.expect(b"}")?;
                    break;
                }
            }
        }
        (seen_id && seen_res).then_some((item_id, item_hash))
    }

    fn try_parse_l2_cancel_batch_fast(
        chain: Chain,
        chunk: &[(B256, &[u8])],
        bytes: &[u8],
    ) -> Option<Vec<Result<GuardianBroadcastOutcome, GuardianError>>> {
        (chunk.len() <= MAX_L2_CANCEL_BATCH_SIZE).then_some(())?;
        let mut c = SliceCursor(bytes);
        c.skip_ws();
        c.expect(b"[")?;
        c.skip_ws();
        let mut slots = [BatchRespSlot::Missing; MAX_L2_CANCEL_BATCH_SIZE];
        if !c.eat(b"]") {
            loop {
                let (item_id, item_hash) = read_l2_batch_item(&mut c)?;
                let slot_idx = usize::try_from(item_id.checked_sub(1)?).ok()?;
                (slot_idx < chunk.len()).then_some(())?;
                let slot = slots.get_mut(slot_idx)?;
                *slot = match *slot {
                    BatchRespSlot::Missing => BatchRespSlot::Hash(item_hash),
                    BatchRespSlot::Hash(_) | BatchRespSlot::Duplicate => BatchRespSlot::Duplicate,
                };
                c.skip_ws();
                if !c.eat(b",") {
                    c.expect(b"]")?;
                    break;
                }
            }
        }
        c.skip_ws();
        c.0.is_empty().then_some(())?;
        let mut outcomes = Vec::with_capacity(chunk.len());
        for (idx, &(expected_tx_hash, _raw)) in chunk.iter().enumerate() {
            let expected_id = u64::try_from(idx).unwrap_or(0).saturating_add(1);
            let outcome = match slots.get(idx).copied().unwrap_or(BatchRespSlot::Missing) {
                BatchRespSlot::Hash(h) if h == expected_tx_hash => Ok(GuardianBroadcastOutcome {
                    tx_hash: expected_tx_hash,
                    accepted_endpoints: 1,
                    replacement_uuid: None,
                }),
                other => Err(GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: match other {
                        BatchRespSlot::Missing => {
                            format!("missing JSON-RPC batch response for id {expected_id}")
                        }
                        BatchRespSlot::Duplicate => {
                            format!("duplicate JSON-RPC batch response for id {expected_id}")
                        }
                        BatchRespSlot::Hash(h) => format!(
                            "eth_sendRawTransaction returned hash {h}, expected {expected_tx_hash}"
                        ),
                    },
                }),
            };
            outcomes.push(outcome);
        }
        Some(outcomes)
    }

    pub(super) fn parse_l2_cancel_batch_response(
        chain: Chain,
        chunk: &[(B256, &[u8])],
        text: &str,
    ) -> Vec<Result<GuardianBroadcastOutcome, GuardianError>> {
        if let Some(outcomes) = try_parse_l2_cancel_batch_fast(chain, chunk, text.as_bytes()) {
            return outcomes;
        }
        let fail_all = |detail: &str| -> Vec<Result<GuardianBroadcastOutcome, GuardianError>> {
            (0..chunk.len())
                .map(|_| {
                    Err(GuardianError::SequencerBroadcastFailed {
                        chain,
                        detail: detail.to_owned(),
                    })
                })
                .collect()
        };
        let parsed: serde_json::Value = match serde_json::from_str(text) {
            Ok(val) => val,
            Err(err) => return fail_all(&format!("invalid JSON-RPC batch response: {err}")),
        };
        let Some(resp_items) = parsed.as_array() else {
            if let Some(rpc_err) = parsed.get("error")
                && !rpc_err.is_null()
            {
                return fail_all(&format!("JSON-RPC batch error: {rpc_err}"));
            }
            return fail_all(&format!(
                "expected JSON-RPC batch array response, received: {parsed}"
            ));
        };

        let mut by_id: std::collections::BTreeMap<u64, Result<&serde_json::Value, ()>> =
            std::collections::BTreeMap::new();
        for item in resp_items {
            if let Some(id) = item.get("id").and_then(serde_json::Value::as_u64) {
                by_id
                    .entry(id)
                    .and_modify(|slot| *slot = Err(()))
                    .or_insert(Ok(item));
            }
        }

        let mut outcomes = Vec::with_capacity(chunk.len());
        for (idx, &(expected_tx_hash, _raw)) in chunk.iter().enumerate() {
            let expected_id = u64::try_from(idx).unwrap_or(0).saturating_add(1);
            let outcome = match by_id.get(&expected_id) {
                None => Err(GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!("missing JSON-RPC batch response for id {expected_id}"),
                }),
                Some(Err(())) => Err(GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!("duplicate JSON-RPC batch response for id {expected_id}"),
                }),
                Some(Ok(resp_obj)) => parse_l2_send_raw_response(chain, expected_tx_hash, resp_obj),
            };
            outcomes.push(outcome);
        }
        outcomes
    }

    #[inline]
    fn read_rpc_top_key(c: &mut SliceCursor<'_>) -> Option<u8> {
        match c.0.get(1).copied()? {
            b'j' => c.eat(br#""jsonrpc""#).then_some(1),
            b'i' => c.eat(br#""id""#).then_some(2),
            b'r' => c.eat(br#""result""#).then_some(3),
            b'e' => c.eat(br#""error""#).then_some(4),
            _ => None,
        }
    }

    fn try_parse_single_rpc_ack_fast(bytes: &[u8]) -> Option<()> {
        let mut c = SliceCursor(bytes);
        c.skip_ws();
        c.expect(b"{")?;
        c.skip_ws();
        let (mut seen_rpc, mut seen_id, mut seen_res, mut seen_err) = (false, false, false, false);
        if !c.eat(b"}") {
            loop {
                c.skip_ws();
                let key = read_rpc_top_key(&mut c)?;
                c.skip_ws();
                c.expect(b":")?;
                c.skip_ws();
                match key {
                    1 if !seen_rpc => {
                        c.skip_plain_str()?;
                        seen_rpc = true;
                    }
                    2 if !seen_id => {
                        c.read_plain_json_id()?;
                        seen_id = true;
                    }
                    3 if !seen_res => {
                        c.skip_plain_json_value()?;
                        seen_res = true;
                    }
                    4 if !seen_err => {
                        c.expect(b"null")?;
                        seen_err = true;
                    }
                    _ => return None,
                }
                c.skip_ws();
                if !c.eat(b",") {
                    c.expect(b"}")?;
                    break;
                }
            }
        }
        c.skip_ws();
        (seen_res && c.0.is_empty()).then_some(())
    }

    fn try_parse_single_rpc_tx_hash_fast(bytes: &[u8]) -> Option<B256> {
        let mut c = SliceCursor(bytes);
        c.skip_ws();
        c.expect(b"{")?;
        c.skip_ws();
        let (mut seen_rpc, mut seen_id, mut seen_res, mut seen_err) = (false, false, false, false);
        let mut tx_hash = B256::ZERO;
        if !c.eat(b"}") {
            loop {
                c.skip_ws();
                let key = read_rpc_top_key(&mut c)?;
                c.skip_ws();
                c.expect(b":")?;
                c.skip_ws();
                match key {
                    1 if !seen_rpc => {
                        c.skip_plain_str()?;
                        seen_rpc = true;
                    }
                    2 if !seen_id => {
                        c.read_plain_json_id()?;
                        seen_id = true;
                    }
                    3 if !seen_res => {
                        tx_hash = B256::from(c.read_hex_fixed::<32>()?);
                        seen_res = true;
                    }
                    4 if !seen_err => {
                        c.expect(b"null")?;
                        seen_err = true;
                    }
                    _ => return None,
                }
                c.skip_ws();
                if !c.eat(b",") {
                    c.expect(b"}")?;
                    break;
                }
            }
        }
        c.skip_ws();
        (seen_res && c.0.is_empty()).then_some(tx_hash)
    }

    fn parse_single_rpc_value_fallback(text: &str) -> Result<serde_json::Value, RpcPostError> {
        let mut parsed: serde_json::Value = serde_json::from_str(text)
            .map_err(|err| RpcPostError::Ambiguous(format!("invalid JSON-RPC response: {err}")))?;
        if let Some(rpc_err) = parsed.get("error")
            && !rpc_err.is_null()
        {
            return Err(RpcPostError::ExplicitRejection(format!(
                "JSON-RPC error: {rpc_err}"
            )));
        }
        parsed
            .as_object_mut()
            .and_then(|obj| obj.remove("result"))
            .ok_or_else(|| {
                RpcPostError::Ambiguous("JSON-RPC response missing result field".to_owned())
            })
    }

    #[inline(never)]
    pub(super) fn parse_single_rpc_ack_response(text: &str) -> Result<(), RpcPostError> {
        if try_parse_single_rpc_ack_fast(text.as_bytes()).is_some() {
            return Ok(());
        }
        let _ = parse_single_rpc_value_fallback(text)?;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn parse_single_rpc_tx_hash_response(
        chain: Chain,
        expected_tx_hash: B256,
        text: &str,
    ) -> Result<GuardianBroadcastOutcome, GuardianError> {
        if let Some(returned_hash) = try_parse_single_rpc_tx_hash_fast(text.as_bytes()) {
            if returned_hash != expected_tx_hash {
                return Err(GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!(
                        "eth_sendRawTransaction returned hash {returned_hash}, expected {expected_tx_hash}"
                    ),
                });
            }
            return Ok(GuardianBroadcastOutcome {
                tx_hash: expected_tx_hash,
                accepted_endpoints: 1,
                replacement_uuid: None,
            });
        }
        let result = parse_single_rpc_value_fallback(text).map_err(|err| {
            GuardianError::SequencerBroadcastFailed {
                chain,
                detail: err.into_detail(),
            }
        })?;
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
        if returned_hash != expected_tx_hash {
            return Err(GuardianError::SequencerBroadcastFailed {
                chain,
                detail: format!(
                    "eth_sendRawTransaction returned hash {returned_hash}, expected {expected_tx_hash}"
                ),
            });
        }
        Ok(GuardianBroadcastOutcome {
            tx_hash: expected_tx_hash,
            accepted_endpoints: 1,
            replacement_uuid: None,
        })
    }
}

use guardian_fast_json::{
    decode_active_bundle_builders_borrowed, decode_active_bundle_record,
    decode_active_l2_exit_record, encode_active_bundle_record, encode_active_l2_exit_record,
    parse_l2_cancel_batch_response, parse_single_rpc_ack_response,
    parse_single_rpc_tx_hash_response, push_u64_dec,
};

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

const fn encode_l2_exit_key(
    chain: Chain,
    block_hash: B256,
    executable_id: ExecutableId,
) -> [u8; 72] {
    let mut key = [0u8; 72];
    let (chain_slice, rest) = key.split_at_mut(8);
    let (block_slice, exe_slice) = rest.split_at_mut(32);
    chain_slice.copy_from_slice(&chain.chain_id().0.to_be_bytes());
    block_slice.copy_from_slice(&block_hash.0);
    exe_slice.copy_from_slice(&executable_id.0.0);
    key
}

#[derive(Debug, Default)]
struct GuardianPersistedState {
    per_chain_seq: BTreeMap<u64, u64>,
    legacy_global_floor: Option<u64>,
    min_reorg_epoch_by_chain: BTreeMap<u64, u64>,
}

enum GuardianTableProbe {
    Ready(GuardianPersistedState),
    NeedsInit,
}

fn try_read_guardian_state_fast(
    journal: &ExecutionJournal,
) -> Result<GuardianTableProbe, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let legacy_seq_table = match read_txn.open_table(GUARDIAN_SEQ_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
        Err(e) => {
            return Err(GuardianError::Storage(format!(
                "open guardian_seq_state failed: {e}"
            )));
        }
    };
    let chain_seq_table = match read_txn.open_table(GUARDIAN_CHAIN_SEQ_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
        Err(e) => {
            return Err(GuardianError::Storage(format!(
                "open guardian_chain_seq_state failed: {e}"
            )));
        }
    };
    let reorg_epoch_table = match read_txn.open_table(GUARDIAN_REORG_EPOCH_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
        Err(e) => {
            return Err(GuardianError::Storage(format!(
                "open guardian_reorg_epoch_state failed: {e}"
            )));
        }
    };
    for check in [
        read_txn.open_table(GUARDIAN_BUNDLES_TABLE).map(drop),
        read_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map(drop),
        read_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map(drop),
    ] {
        match check {
            Ok(()) => {}
            Err(TableError::TableDoesNotExist(_)) => return Ok(GuardianTableProbe::NeedsInit),
            Err(e) => {
                return Err(GuardianError::Storage(format!(
                    "open guardian table failed: {e}"
                )));
            }
        }
    }
    let legacy_global_floor = legacy_seq_table
        .get(LAST_ACCEPTED_SEQ_KEY)
        .map_err(|e| GuardianError::Storage(format!("read legacy last_accepted_seq failed: {e}")))?
        .map(|guard| guard.value());
    let mut per_chain_seq = BTreeMap::new();
    for row in chain_seq_table
        .iter()
        .map_err(|e| GuardianError::Storage(format!("iterate guardian_chain_seq_state: {e}")))?
    {
        let (k, v) =
            row.map_err(|e| GuardianError::Storage(format!("read guardian_chain_seq_state: {e}")))?;
        per_chain_seq.insert(k.value(), v.value());
    }
    let mut min_reorg_epoch_by_chain = BTreeMap::new();
    for row in reorg_epoch_table
        .iter()
        .map_err(|e| GuardianError::Storage(format!("iterate guardian_reorg_epoch_state: {e}")))?
    {
        let (k, v) = row
            .map_err(|e| GuardianError::Storage(format!("read guardian_reorg_epoch_state: {e}")))?;
        min_reorg_epoch_by_chain.insert(k.value(), v.value());
    }
    Ok(GuardianTableProbe::Ready(GuardianPersistedState {
        per_chain_seq,
        legacy_global_floor,
        min_reorg_epoch_by_chain,
    }))
}

fn init_guardian_tables(
    journal: &ExecutionJournal,
) -> Result<GuardianPersistedState, GuardianError> {
    if let GuardianTableProbe::Ready(state) = try_read_guardian_state_fast(journal)? {
        return Ok(state);
    }
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    let persisted = {
        let legacy_seq_table = write_txn
            .open_table(GUARDIAN_SEQ_TABLE)
            .map_err(|e| GuardianError::Storage(format!("open guardian_seq_state failed: {e}")))?;
        let chain_seq_table = write_txn
            .open_table(GUARDIAN_CHAIN_SEQ_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_chain_seq_state failed: {e}"))
            })?;
        let reorg_epoch_table = write_txn
            .open_table(GUARDIAN_REORG_EPOCH_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_reorg_epoch_state failed: {e}"))
            })?;
        let bundles = write_txn.open_table(GUARDIAN_BUNDLES_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles failed: {e}"))
        })?;
        let mut by_block = write_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
            })?;
        let _l2_exits = write_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_l2_exits failed: {e}"))
        })?;
        // One-time backfill of secondary block index for any pre-existing active bundles.
        for row in bundles
            .iter()
            .map_err(|e| GuardianError::Storage(format!("iterate active bundles failed: {e}")))?
        {
            let (_k, v) =
                row.map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?;
            let rec = decode_active_bundle_record(v.value())?;
            let idx_key =
                encode_bundle_block_key(rec.chain, rec.pinned_block_hash, rec.replacement_uuid);
            let _ = by_block.insert(&idx_key, ()).map_err(|e| {
                GuardianError::Storage(format!("backfill active bundle block index failed: {e}"))
            })?;
        }
        let legacy_global_floor = legacy_seq_table
            .get(LAST_ACCEPTED_SEQ_KEY)
            .map_err(|e| GuardianError::Storage(format!("read last_accepted_seq failed: {e}")))?
            .map(|guard| guard.value());
        let mut per_chain_seq = BTreeMap::new();
        for row in chain_seq_table
            .iter()
            .map_err(|e| GuardianError::Storage(format!("iterate guardian_chain_seq_state: {e}")))?
        {
            let (k, v) = row.map_err(|e| {
                GuardianError::Storage(format!("read guardian_chain_seq_state: {e}"))
            })?;
            per_chain_seq.insert(k.value(), v.value());
        }
        let mut min_reorg_epoch_by_chain = BTreeMap::new();
        for row in reorg_epoch_table.iter().map_err(|e| {
            GuardianError::Storage(format!("iterate guardian_reorg_epoch_state: {e}"))
        })? {
            let (k, v) = row.map_err(|e| {
                GuardianError::Storage(format!("read guardian_reorg_epoch_state: {e}"))
            })?;
            min_reorg_epoch_by_chain.insert(k.value(), v.value());
        }
        GuardianPersistedState {
            per_chain_seq,
            legacy_global_floor,
            min_reorg_epoch_by_chain,
        }
    };
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("guardian table init commit failed: {e}")))?;
    Ok(persisted)
}

fn persist_last_accepted_seq(
    journal: &ExecutionJournal,
    chain_id: u64,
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
        let mut chain_seq_table = write_txn
            .open_table(GUARDIAN_CHAIN_SEQ_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_chain_seq_state failed: {e}"))
            })?;
        let legacy_seq_table = write_txn
            .open_table(GUARDIAN_SEQ_TABLE)
            .map_err(|e| GuardianError::Storage(format!("open guardian_seq_state failed: {e}")))?;
        let prev = match chain_seq_table
            .get(chain_id)
            .map_err(|e| GuardianError::Storage(format!("read per-chain seq failed: {e}")))?
        {
            Some(guard) => Some(guard.value()),
            None => legacy_seq_table
                .get(LAST_ACCEPTED_SEQ_KEY)
                .map_err(|e| GuardianError::Storage(format!("read legacy seq failed: {e}")))?
                .map(|guard| guard.value()),
        };
        if let Some(prev_val) = prev
            && intent_seq <= prev_val
        {
            return Err(GuardianError::IntentReplay(format!(
                "persisted last_accepted_seq {prev_val} for chain_id={chain_id} >= incoming intent_seq {intent_seq}"
            )));
        }
        let _ = chain_seq_table
            .insert(chain_id, intent_seq)
            .map_err(|e| GuardianError::Storage(format!("write per-chain seq failed: {e}")))?;
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit per-chain seq failed: {e}")))?;
    Ok(())
}

fn persist_min_reorg_epoch(
    journal: &ExecutionJournal,
    chain_id: u64,
    reorg_epoch: u64,
) -> Result<(), GuardianError> {
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut table = write_txn
            .open_table(GUARDIAN_REORG_EPOCH_TABLE)
            .map_err(|e| {
                GuardianError::Storage(format!("open guardian_reorg_epoch_state failed: {e}"))
            })?;
        let current = table
            .get(chain_id)
            .map_err(|e| GuardianError::Storage(format!("read reorg_epoch failed: {e}")))?
            .map_or(0, |g| g.value());
        if reorg_epoch > current {
            let _ = table
                .insert(chain_id, reorg_epoch)
                .map_err(|e| GuardianError::Storage(format!("write reorg_epoch failed: {e}")))?;
        }
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit reorg_epoch failed: {e}")))?;
    Ok(())
}

fn persist_active_bundle(
    journal: &ExecutionJournal,
    record: &ActiveBundleRecord,
) -> Result<(), GuardianError> {
    let encoded = encode_active_bundle_record(record);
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
                let prev = decode_active_bundle_record(existing.value())?;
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

fn load_active_bundle_record(
    journal: &ExecutionJournal,
    uuid: &[u8; 16],
) -> Result<Option<ActiveBundleRecord>, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let table = read_txn
        .open_table(GUARDIAN_BUNDLES_TABLE)
        .map_err(|e| GuardianError::Storage(format!("open guardian_active_bundles failed: {e}")))?;
    let Some(guard) = table
        .get(uuid)
        .map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?
    else {
        return Ok(None);
    };
    let rec = decode_active_bundle_record(guard.value())?;
    Ok(Some(rec))
}

#[derive(Deserialize)]
struct ActiveBundleRecordBorrowed<'a> {
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    replacement_uuid: [u8; 16],
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    chain: Chain,
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    pinned_block_hash: B256,
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    tx_hash: B256,
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    executable_id: ExecutableId,
    #[expect(
        dead_code,
        reason = "deserialized to preserve strict schema validation on persisted ActiveBundleRecord rows"
    )]
    intent_seq: u64,
    #[serde(default, borrow)]
    outstanding_builders: Vec<Cow<'a, str>>,
}

#[cfg(test)]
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

#[derive(Debug)]
enum L1CancelBuilders {
    /// Targets every builder in `GuardianBroadcasterConfig::ethereum_builders` in exact order.
    Configured,
    /// Indices into `[configured_builders..., extra_urls...]`.
    Indexed(Arc<[usize]>),
}

#[derive(Debug)]
struct PreparedL1CancelPlan {
    /// Distinct non-configured persisted builder URLs parsed at most once across the batch.
    extra_urls: Vec<Url>,
    /// Strictly ascending deduplicated `(replacement_uuid, builder_set)` targets.
    targets: Vec<([u8; 16], L1CancelBuilders)>,
}

#[derive(Clone, Copy)]
enum CancelTargetBuilders<'a> {
    Slice(&'a [Url]),
    Indexed {
        configured: &'a [Url],
        extra: &'a [Url],
        indices: &'a [usize],
    },
}

impl<'a> CancelTargetBuilders<'a> {
    const fn len(&self) -> usize {
        match self {
            Self::Slice(urls) => urls.len(),
            Self::Indexed { indices, .. } => indices.len(),
        }
    }

    const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn url_at(&self, pos: usize) -> Option<&'a Url> {
        match self {
            Self::Slice(urls) => urls.get(pos),
            Self::Indexed {
                configured,
                extra,
                indices,
            } => {
                let idx = *indices.get(pos)?;
                configured
                    .get(idx)
                    .or_else(|| extra.get(idx.saturating_sub(configured.len())))
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-snapshot L1 cancel target resolution with zero Url::clone deduplication and strict schema/URL validation"
)]
fn resolve_l1_cancel_targets(
    journal: &ExecutionJournal,
    chain: Chain,
    orphaned_block: B256,
    explicit_uuids: &[[u8; 16]],
    configured_builders: &[Url],
) -> Result<PreparedL1CancelPlan, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let by_block = read_txn
        .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
        .map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_bundles_by_block failed: {e}"))
        })?;
    let bundles_table = read_txn
        .open_table(GUARDIAN_BUNDLES_TABLE)
        .map_err(|e| GuardianError::Storage(format!("open guardian_active_bundles failed: {e}")))?;

    let start_key = encode_bundle_block_key(chain, orphaned_block, [0x00u8; 16]);
    let end_key = encode_bundle_block_key(chain, orphaned_block, [0xffu8; 16]);
    let mut all_uuids: Vec<[u8; 16]> = Vec::with_capacity(explicit_uuids.len());
    for entry in by_block
        .range(&start_key..=&end_key)
        .map_err(|e| GuardianError::Storage(format!("scan active bundles by block failed: {e}")))?
    {
        let (k, _) = entry
            .map_err(|e| GuardianError::Storage(format!("iter active bundle index failed: {e}")))?;
        all_uuids.push(decode_bundle_uuid_from_block_key(k.value()));
    }
    if !explicit_uuids.is_empty() {
        all_uuids.extend_from_slice(explicit_uuids);
        all_uuids.sort_unstable();
        all_uuids.dedup();
    }
    if all_uuids.is_empty() {
        return Ok(PreparedL1CancelPlan {
            extra_urls: Vec::new(),
            targets: Vec::new(),
        });
    }

    let mut extra_urls: Vec<Url> = Vec::new();
    let mut extra_url_index: HashMap<String, usize> = HashMap::new();
    let mut last_custom: Option<(Vec<String>, Arc<[usize]>)> = None;
    let mut targets: Vec<([u8; 16], L1CancelBuilders)> = Vec::with_capacity(all_uuids.len());

    for uuid in all_uuids {
        let builders: L1CancelBuilders = if let Some(guard) = bundles_table
            .get(&uuid)
            .map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?
        {
            let persisted_builders = decode_active_bundle_builders_borrowed(guard.value())?;
            if persisted_builders.len() == 0
                || persisted_builders.matches_by(configured_builders, Url::as_str)
            {
                L1CancelBuilders::Configured
            } else if let Some((prev_urls, prev_indices)) = &last_custom
                && persisted_builders.matches_by(prev_urls, String::as_str)
            {
                L1CancelBuilders::Indexed(Arc::clone(prev_indices))
            } else {
                let mut indices = Vec::with_capacity(persisted_builders.len());
                let mut cache_keys = Vec::with_capacity(persisted_builders.len());
                for b_idx in 0..persisted_builders.len() {
                    let Some(url_str) = persisted_builders.get(b_idx) else {
                        break;
                    };
                    let idx = if let Some(pos) = configured_builders
                        .iter()
                        .position(|cfg| cfg.as_str() == url_str)
                    {
                        pos
                    } else if let Some(&cached_idx) = extra_url_index.get(url_str) {
                        cached_idx
                    } else {
                        let parsed = Url::parse(url_str).map_err(|err| {
                            GuardianError::Storage(format!(
                                "invalid persisted builder URL `{url_str}` in ActiveBundleRecord: {err}"
                            ))
                        })?;
                        let new_idx = configured_builders.len().saturating_add(extra_urls.len());
                        extra_urls.push(parsed);
                        extra_url_index.insert(url_str.to_owned(), new_idx);
                        new_idx
                    };
                    indices.push(idx);
                    cache_keys.push(url_str.to_owned());
                }
                let shared: Arc<[usize]> = Arc::from(indices);
                last_custom = Some((cache_keys, Arc::clone(&shared)));
                L1CancelBuilders::Indexed(shared)
            }
        } else {
            L1CancelBuilders::Configured
        };

        // `C2-13`: Fail closed if there are active UUIDs to cancel but zero builder URLs.
        let builder_count = match &builders {
            L1CancelBuilders::Configured => configured_builders.len(),
            L1CancelBuilders::Indexed(indices) => indices.len(),
        };
        if builder_count == 0 {
            return Err(GuardianError::BuilderBroadcastFailed {
                endpoint: "<none>".to_owned(),
                detail: format!(
                    "cannot cancel L1 bundle {}: no Ethereum L1 builder URLs configured",
                    GuardianBroadcaster::format_replacement_uuid(uuid)
                ),
            });
        }
        targets.push((uuid, builders));
    }

    Ok(PreparedL1CancelPlan {
        extra_urls,
        targets,
    })
}

fn update_active_bundle_builders(
    journal: &ExecutionJournal,
    uuid: &[u8; 16],
    chain: Chain,
    orphaned_block_hash: B256,
    intent_seq: u64,
    remaining_builders: Vec<String>,
) -> Result<(), GuardianError> {
    if remaining_builders.is_empty() {
        return remove_active_bundles(journal, &[*uuid]);
    }
    let existing = load_active_bundle_record(journal, uuid)?;
    let updated = match existing {
        Some(mut rec) => {
            rec.outstanding_builders = remaining_builders;
            rec
        }
        None => ActiveBundleRecord {
            replacement_uuid: *uuid,
            chain,
            pinned_block_hash: orphaned_block_hash,
            tx_hash: B256::ZERO,
            executable_id: ExecutableId(B256::ZERO),
            intent_seq,
            outstanding_builders: remaining_builders,
        },
    };
    persist_active_bundle(journal, &updated)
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
                let rec = decode_active_bundle_record(removed.value())?;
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

fn persist_active_l2_exit(
    journal: &ExecutionJournal,
    record: &ActiveL2ExitRecord,
) -> Result<(), GuardianError> {
    let encoded = encode_active_l2_exit_record(record);
    let key = encode_l2_exit_key(record.chain, record.pinned_block_hash, record.executable_id);
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut table = write_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_l2_exits failed: {e}"))
        })?;
        let _ = table
            .insert(&key, encoded.as_slice())
            .map_err(|e| GuardianError::Storage(format!("insert active l2 exit failed: {e}")))?;
    }
    write_txn
        .commit()
        .map_err(|e| GuardianError::Storage(format!("commit active l2 exit failed: {e}")))?;
    Ok(())
}

fn collect_active_l2_exits_for_block(
    journal: &ExecutionJournal,
    chain: Chain,
    orphaned_block_hash: B256,
) -> Result<Vec<ActiveL2ExitRecord>, GuardianError> {
    let read_txn = journal
        .database()
        .begin_read()
        .map_err(|e| GuardianError::Storage(format!("begin_read failed: {e}")))?;
    let table = read_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map_err(|e| {
        GuardianError::Storage(format!("open guardian_active_l2_exits failed: {e}"))
    })?;
    let start_key = encode_l2_exit_key(chain, orphaned_block_hash, ExecutableId(B256::ZERO));
    let end_key = encode_l2_exit_key(
        chain,
        orphaned_block_hash,
        ExecutableId(B256::repeat_byte(0xff)),
    );
    let mut records = Vec::new();
    for entry in table
        .range(&start_key..=&end_key)
        .map_err(|e| GuardianError::Storage(format!("range active l2 exits failed: {e}")))?
    {
        let (_k, v) = entry
            .map_err(|e| GuardianError::Storage(format!("read active l2 exit failed: {e}")))?;
        let rec = decode_active_l2_exit_record(v.value())?;
        records.push(rec);
    }
    Ok(records)
}

fn remove_active_l2_exit(
    journal: &ExecutionJournal,
    chain: Chain,
    pinned_block_hash: B256,
    executable_id: ExecutableId,
) -> Result<(), GuardianError> {
    let key = encode_l2_exit_key(chain, pinned_block_hash, executable_id);
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    {
        let mut table = write_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_l2_exits failed: {e}"))
        })?;
        let _ = table
            .remove(&key)
            .map_err(|e| GuardianError::Storage(format!("remove active l2 exit failed: {e}")))?;
    }
    write_txn.commit().map_err(|e| {
        GuardianError::Storage(format!("commit active l2 exit removal failed: {e}"))
    })?;
    Ok(())
}

/// Atomically commits all succeeded `(mark_replaced + remove_active_l2_exit)` updates inside a
/// SINGLE `Durability::Immediate` `redb` write transaction (`2N -> 1` fsyncs, `C2-14`).
fn commit_replaced_l2_exits_atomic(
    journal: &ExecutionJournal,
    updates: &[ReplacedEntryUpdate],
    exits_to_remove: &[(Chain, B256, ExecutableId)],
) -> Result<(), GuardianError> {
    if updates.is_empty() && exits_to_remove.is_empty() {
        return Ok(());
    }
    let db = journal.database();
    let mut write_txn = db
        .begin_write()
        .map_err(|e| GuardianError::Storage(format!("begin_write failed: {e}")))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| GuardianError::Storage(format!("set_durability failed: {e}")))?;
    let _ = ExecutionJournal::mark_replaced_batch_in_write_txn(&write_txn, updates)?;
    {
        let mut table = write_txn.open_table(GUARDIAN_L2_EXITS_TABLE).map_err(|e| {
            GuardianError::Storage(format!("open guardian_active_l2_exits failed: {e}"))
        })?;
        for &(chain, pinned_block_hash, executable_id) in exits_to_remove {
            let key = encode_l2_exit_key(chain, pinned_block_hash, executable_id);
            let _ = table.remove(&key).map_err(|e| {
                GuardianError::Storage(format!("remove active l2 exit failed: {e}"))
            })?;
        }
    }
    write_txn.commit().map_err(|e| {
        GuardianError::Storage(format!("commit atomic L2 replacement cancel failed: {e}"))
    })?;
    Ok(())
}

// ============================================================================
// Overlay-Pin-Bound Replay State Abstraction (Zero-`dyn`, `FC-08`, `C2-02`)
// ============================================================================

/// Static-dispatch replay-state provider strictly bound to each requested [`OverlayPin`]
/// (zero `dyn`, zero stale-state reuse; `FC-08`, `C2-02`).
pub trait GuardianReplayState: Send + Sync {
    /// Concrete [`SimStateRead`] snapshot bound to the verified [`OverlayPin`].
    type BoundDb<'a>: SimStateRead
    where
        Self: 'a;

    /// Verifies that this backend serves the exact requested [`OverlayPin`] (`chain`,
    /// `canonical_block_number`, `canonical_block_hash`, `canonical_parent_hash`,
    /// `canonical_state_root`, `preconf_index`, and `reorg_epoch`) and returns a pinned
    /// [`SimStateRead`] handle for that exact state.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Sim`] (`SimError::ReorgDetected` or `SimError::ContextMismatch`)
    /// if the backend is unpinned, disagrees with `pin`, or cannot verify canonicality.
    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError>;
}

fn verify_snapshot_header_matches_overlay_pin(
    hdr: &SnapshotHeader,
    pin: &OverlayPin,
    context: &'static str,
) -> Result<(), GuardianError> {
    if pin.preconf_index.is_some() {
        return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "{context} serves canonical layer-0 state only and cannot replay preconfirmation subblock {:?}",
            pin.preconf_index
        ))));
    }
    if hdr.chain != pin.chain {
        return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "{context} pinned chain {} != requested pin chain {}",
            hdr.chain, pin.chain
        ))));
    }
    if hdr.block_hash != pin.canonical_block_hash {
        return Err(GuardianError::Sim(SimError::ReorgDetected {
            expected: pin.canonical_block_hash,
            observed: hdr.block_hash,
        }));
    }
    if hdr.block_number != pin.canonical_block_number
        || hdr.parent_hash != pin.canonical_parent_hash
        || hdr.state_root != pin.canonical_state_root
    {
        return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "{context} pinned header (block #{}, parent {}, state_root {}) != requested pin (block #{}, parent {}, state_root {})",
            hdr.block_number,
            hdr.parent_hash,
            hdr.state_root,
            pin.canonical_block_number,
            pin.canonical_parent_hash,
            pin.canonical_state_root
        ))));
    }
    Ok(())
}

fn verify_exact_overlay_pin_match(
    bound: &OverlayPin,
    requested: &OverlayPin,
) -> Result<(), GuardianError> {
    if bound.chain != requested.chain {
        return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "replay DB bound chain {} != requested {}",
            bound.chain, requested.chain
        ))));
    }
    if bound.canonical_block_hash != requested.canonical_block_hash {
        return Err(GuardianError::Sim(SimError::ReorgDetected {
            expected: requested.canonical_block_hash,
            observed: bound.canonical_block_hash,
        }));
    }
    if bound.reorg_epoch != requested.reorg_epoch {
        return Err(GuardianError::Sim(SimError::ReorgDetected {
            expected: requested.canonical_block_hash,
            observed: bound.canonical_block_hash,
        }));
    }
    if bound.canonical_block_number != requested.canonical_block_number
        || bound.canonical_parent_hash != requested.canonical_parent_hash
        || bound.canonical_state_root != requested.canonical_state_root
        || bound.preconf_index != requested.preconf_index
    {
        return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "replay DB pin (block #{}, parent {}, state_root {}, subblock {:?}) != requested pin (block #{}, parent {}, state_root {}, subblock {:?})",
            bound.canonical_block_number,
            bound.canonical_parent_hash,
            bound.canonical_state_root,
            bound.preconf_index,
            requested.canonical_block_number,
            requested.canonical_parent_hash,
            requested.canonical_state_root,
            requested.preconf_index
        ))));
    }
    Ok(())
}

/// Wrapper binding any [`SimStateRead`] explicitly to an exact [`OverlayPin`] (including
/// `preconf_index` and `reorg_epoch`) so mismatched pins fail closed (`C2-02`).
#[derive(Debug)]
pub struct PinnedReplayDb<S: SimStateRead> {
    pin: OverlayPin,
    db: S,
}

impl<S: SimStateRead> PinnedReplayDb<S> {
    /// Binds `db` strictly to `pin`.
    #[must_use]
    pub const fn new(pin: OverlayPin, db: S) -> Self {
        Self { pin, db }
    }

    /// Returns the exact [`OverlayPin`] this replay DB represents.
    #[must_use]
    pub const fn pin(&self) -> &OverlayPin {
        &self.pin
    }

    /// Borrows the underlying [`SimStateRead`] database.
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.db
    }
}

impl<S: SimStateRead + Send + Sync> GuardianReplayState for PinnedReplayDb<S> {
    type BoundDb<'a>
        = &'a S
    where
        Self: 'a;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        verify_exact_overlay_pin_match(&self.pin, pin)?;
        Ok(&self.db)
    }
}

/// Multi-pin replay-state registry mapping exact [`OverlayPin`]s to pinned [`SimStateRead`]
/// snapshots (zero `dyn`, useful for multi-chain or multi-block deterministic replay; `C2-02`).
#[derive(Debug)]
pub struct MultiPinReplayDb<S: SimStateRead> {
    entries: Vec<(OverlayPin, S)>,
}

impl<S: SimStateRead> Default for MultiPinReplayDb<S> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<S: SimStateRead> MultiPinReplayDb<S> {
    /// Creates an empty multi-pin replay DB map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers a pinned state snapshot for `pin`.
    pub fn insert(&mut self, pin: OverlayPin, db: S) {
        self.entries.push((pin, db));
    }
}

impl<S: SimStateRead + Send + Sync> GuardianReplayState for MultiPinReplayDb<S> {
    type BoundDb<'a>
        = &'a S
    where
        Self: 'a;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        for (bound_pin, db) in &self.entries {
            if verify_exact_overlay_pin_match(bound_pin, pin).is_ok() {
                return Ok(db);
            }
        }
        Err(GuardianError::Sim(SimError::ContextMismatch(format!(
            "no pinned replay DB registered for {} block #{} hash {} state_root {} subblock {:?} epoch {}",
            pin.chain,
            pin.canonical_block_number,
            pin.canonical_block_hash,
            pin.canonical_state_root,
            pin.preconf_index,
            pin.reorg_epoch
        ))))
    }
}

impl GuardianReplayState for OfflineWitnessDb {
    type BoundDb<'a> = &'a Self;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        let Some(hdr) = self.snapshot().pinned_header.as_ref() else {
            return Err(GuardianError::Sim(SimError::ContextMismatch(
                "FC-08: unpinned OfflineWitnessDb cannot certify a guardian replay; pin with OfflineWitnessSnapshot::pinned_to(header) or PinnedReplayDb::new(pin, db)"
                    .to_owned(),
            )));
        };
        verify_snapshot_header_matches_overlay_pin(hdr, pin, "OfflineWitnessDb")?;
        Ok(self)
    }
}

impl GuardianReplayState for ErpcForkDb {
    type BoundDb<'a> = &'a Self;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        if self.has_nonce_overrides() {
            return Err(GuardianError::Sim(SimError::ContextMismatch(
                "FC-08: ErpcForkDb with caller known_nonces overrides cannot certify guardian replay"
                    .to_owned(),
            )));
        }
        verify_snapshot_header_matches_overlay_pin(self.header(), pin, "ErpcForkDb")?;
        self.verify_header_canonical()?;
        Ok(self)
    }
}

/// Maximum warm `(chain, block_hash)` [`ErpcForkDb`] handles retained by
/// [`ErpcReplayStateProvider`] before LRU eviction.
const ERPC_FORK_DB_CACHE_CAPACITY: usize = 4;

#[derive(Debug)]
struct CachedForkDbEntry {
    key: (Chain, B256),
    db: ErpcForkDb,
}

/// Live EIP-1898 block-hash-pinned eRPC replay state provider (`C2-01`, `C2-02`).
///
/// Retains a bounded 4-entry LRU cache of warm [`ErpcForkDb`] handles keyed by
/// `(chain, canonical_block_hash)` so bursts of triggers pinned to the same canonical block reuse
/// warm storage/account caches without spawning redundant OS threads, while still running live
/// [`ErpcForkDb::verify_header_canonical`] on every pin resolution.
#[derive(Debug)]
pub struct ErpcReplayStateProvider {
    client: Arc<ErpcClient>,
    cache: tokio::sync::Mutex<Vec<CachedForkDbEntry>>,
}

impl ErpcReplayStateProvider {
    /// Creates an EIP-1898 replay provider backed by `client` with an empty bounded LRU cache.
    #[must_use]
    pub const fn new(client: Arc<ErpcClient>) -> Self {
        Self {
            client,
            cache: tokio::sync::Mutex::const_new(Vec::new()),
        }
    }

    /// Borrows the underlying [`ErpcClient`].
    #[must_use]
    pub fn client(&self) -> &ErpcClient {
        &self.client
    }

    /// Returns the number of warm block-pinned [`ErpcForkDb`] handles currently cached.
    #[must_use]
    pub fn cached_block_count(&self) -> usize {
        self.lock_cache().len()
    }

    fn lock_cache(&self) -> tokio::sync::MutexGuard<'_, Vec<CachedForkDbEntry>> {
        let mut spins: u32 = 0;
        loop {
            if let Ok(guard) = self.cache.try_lock() {
                return guard;
            }
            if spins < 16 {
                std::hint::spin_loop();
                spins = spins.saturating_add(1);
            } else {
                std::thread::yield_now();
            }
        }
    }

    fn lookup_warm_db(&self, key: (Chain, B256), expected: &SnapshotHeader) -> Option<ErpcForkDb> {
        let mut cache = self.lock_cache();
        let pos = cache
            .iter()
            .position(|entry| entry.key == key && entry.db.header() == expected)?;
        let entry = cache.remove(pos);
        let shared = entry.db.share();
        cache.push(entry);
        Some(shared)
    }

    fn evict_key(&self, key: (Chain, B256), expected: &SnapshotHeader) {
        let evicted = {
            let mut cache = self.lock_cache();
            cache
                .iter()
                .position(|entry| entry.key == key && entry.db.header() == expected)
                .map(|pos| cache.remove(pos))
        };
        drop(evicted);
    }

    fn insert_warm_db(
        &self,
        key: (Chain, B256),
        expected: &SnapshotHeader,
        fresh: ErpcForkDb,
    ) -> ErpcForkDb {
        let mut to_drop: Option<CachedForkDbEntry> = None;
        let selected = {
            let mut cache = self.lock_cache();
            if let Some(pos) = cache
                .iter()
                .position(|entry| entry.key == key && entry.db.header() == expected)
            {
                let entry = cache.remove(pos);
                let shared = entry.db.share();
                cache.push(entry);
                to_drop = Some(CachedForkDbEntry { key, db: fresh });
                shared
            } else {
                if let Some(pos) = cache.iter().position(|entry| entry.key == key) {
                    to_drop = Some(cache.remove(pos));
                } else if cache.len() >= ERPC_FORK_DB_CACHE_CAPACITY {
                    to_drop = Some(cache.remove(0));
                }
                let shared = fresh.share();
                cache.push(CachedForkDbEntry { key, db: fresh });
                shared
            }
        };
        drop(to_drop);
        selected
    }
}

impl GuardianReplayState for ErpcReplayStateProvider {
    type BoundDb<'a> = ErpcForkDb;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        if pin.preconf_index.is_some() {
            return Err(GuardianError::Sim(SimError::ContextMismatch(format!(
                "ErpcReplayStateProvider resolves canonical EIP-1898 block state only and cannot replay preconfirmation subblock {:?}",
                pin.preconf_index
            ))));
        }
        let key = (pin.chain, pin.canonical_block_hash);
        let expected_header = overlay_pin_to_snapshot_header(pin);

        if let Some(warm_db) = self.lookup_warm_db(key, &expected_header) {
            if let Err(err) = warm_db.verify_header_canonical() {
                if matches!(err, SimError::ReorgDetected { .. }) {
                    self.evict_key(key, &expected_header);
                }
                return Err(err.into());
            }
            return Ok(warm_db);
        }

        let fork_db = ErpcForkDb::new(Arc::clone(&self.client), expected_header, BTreeMap::new())?;
        fork_db.verify_header_canonical()?;
        Ok(self.insert_warm_db(key, &expected_header, fork_db))
    }
}

/// Concrete bound database handle yielded by [`GuardianReplayBackend`] (zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed replay backend handle matching GuardianReplayBackend variants"
)]
#[derive(Debug)]
pub enum GuardianBoundReplayDb<'a> {
    /// Fresh EIP-1898 block-hash-pinned live eRPC fork database.
    Erpc(ErpcForkDb),
    /// Borrowed explicitly pinned offline witness database.
    Witness(&'a OfflineWitnessDb),
}

impl SimStateRead for GuardianBoundReplayDb<'_> {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        match self {
            Self::Erpc(db) => db.basic_account(address),
            Self::Witness(db) => db.basic_account(address),
        }
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        match self {
            Self::Erpc(db) => db.code_by_hash(code_hash),
            Self::Witness(db) => db.code_by_hash(code_hash),
        }
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        match self {
            Self::Erpc(db) => db.storage_at(address, slot),
            Self::Witness(db) => db.storage_at(address, slot),
        }
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        match self {
            Self::Erpc(db) => db.block_hash(number),
            Self::Witness(db) => db.block_hash(number),
        }
    }
}

/// Closed zero-`dyn` replay state backend used by the `hpm-guardian` binary (`C2-01`, `C2-02`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed replay state backend ontology for hpm-guardian"
)]
#[derive(Debug)]
pub enum GuardianReplayBackend {
    /// Live EIP-1898 block-hash-pinned eRPC replay provider.
    ErpcPinned(ErpcReplayStateProvider),
    /// Explicitly pinned offline witness database.
    PinnedWitness(Box<PinnedReplayDb<OfflineWitnessDb>>),
}

impl GuardianReplayState for GuardianReplayBackend {
    type BoundDb<'a> = GuardianBoundReplayDb<'a>;

    fn resolve_for_pin<'a>(&'a self, pin: &OverlayPin) -> Result<Self::BoundDb<'a>, GuardianError> {
        match self {
            Self::ErpcPinned(provider) => {
                Ok(GuardianBoundReplayDb::Erpc(provider.resolve_for_pin(pin)?))
            }
            Self::PinnedWitness(pinned) => Ok(GuardianBoundReplayDb::Witness(
                pinned.as_ref().resolve_for_pin(pin)?,
            )),
        }
    }
}

const fn overlay_pin_to_snapshot_header(pin: &OverlayPin) -> SnapshotHeader {
    SnapshotHeader {
        chain: pin.chain,
        block_number: pin.canonical_block_number,
        timestamp: pin.effective_timestamp,
        block_hash: pin.canonical_block_hash,
        parent_hash: pin.canonical_parent_hash,
        state_root: pin.canonical_state_root,
        base_fee_per_gas: pin.effective_base_fee_wei,
        excess_blob_gas: if matches!(pin.chain, Chain::EthereumMainnet) {
            Some(0)
        } else {
            None
        },
        prevrandao: Some(pin.prevrandao),
    }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Invariant (ii): expected proxy implementation runtime bytecode `keccak256` when the pinned
    /// module is a proxy.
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

mod serde_custody_tier {
    use hpm_exex_core::GuardianCustodyTier;
    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde(with) serialize hook requires &GuardianCustodyTier"
    )]
    pub(super) fn serialize<S>(tier: &GuardianCustodyTier, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(tier.as_u8())
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<GuardianCustodyTier, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        match raw {
            0 => Ok(GuardianCustodyTier::Tier0UnsignedWebhook),
            1 => Ok(GuardianCustodyTier::Tier1MakinaLeaf),
            2 => Ok(GuardianCustodyTier::Tier2SafePresigned),
            3 => Ok(GuardianCustodyTier::Tier2SafeModule),
            4 => Ok(GuardianCustodyTier::Tier2EoaGuardian),
            other => Err(serde::de::Error::custom(format!(
                "invalid GuardianCustodyTier discriminant {other}"
            ))),
        }
    }
}

/// Precondition call fields committed in `hpm-exex-sentinel`'s `HotExitPlan::compute_digest`
/// (`C2-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotExitPreconditionCommitment {
    /// Target guard/precondition contract address.
    pub target: Address,
    /// Optional 4-byte selector committed in the Sentinel precondition call.
    pub selector: Option<[u8; 4]>,
    /// Optional raw calldata override bytes.
    pub raw_calldata_override: Option<Bytes>,
    /// Dynamic tail argument payloads in order.
    #[serde(default)]
    pub dynamic_tail_args: Vec<Bytes>,
}

/// Single step committed in `hpm-exex-sentinel`'s `HotExitPlan::compute_digest` (`C2-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotExitStepCommitment {
    /// Target contract address.
    pub target: Address,
    /// Whether the step is a static read-only check.
    pub is_static: bool,
    /// Native ETH value forwarded in wei.
    pub native_value: U256,
    /// Exact ABI-encoded calldata bytes.
    pub calldata: Bytes,
}

/// Authenticated Sentinel `HotExitPlan` commitment (`C2-04`).
///
/// Enables `GuardianDaemon::register_exit_plan` to recompute and verify the exact
/// `"hpm.dev/v2.1/hot-exit-plan"` digest and bind it to `outer_executable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotExitPlanCommitment {
    /// Position key committed by Sentinel (`ProtectionTriggerIntent::position_key`).
    pub position_key: B256,
    /// Unwind percentage in basis points (`ProtectionTriggerIntent::unwind_pct_bps`).
    pub unwind_pct_bps: u16,
    /// Active custody tier committed in the hot exit plan.
    #[serde(with = "serde_custody_tier")]
    pub custody_tier: GuardianCustodyTier,
    /// Pinned block height matching `plan_block.number`.
    pub pinned_block_number: u64,
    /// Pinned block hash matching `plan_block.hash`.
    pub pinned_block_hash: B256,
    /// Snapshot generation counter.
    pub snapshot_generation: u64,
    /// Exit sink token address.
    pub exit_sink_asset: Address,
    /// Expected total gas units.
    pub expected_gas_units: u64,
    /// Estimated slippage in base asset units.
    pub estimated_slippage_base: U256,
    /// Expected net output in base asset units.
    pub expected_net_output_base: U256,
    /// Minimum acceptable output in base asset units.
    pub min_amount_out_base: U256,
    /// Whether the Sentinel hot plan declares native argument bounds.
    pub has_native_arg_bounds: bool,
    /// Optional `GuardV2` precondition commitment.
    pub precondition_call: Option<HotExitPreconditionCommitment>,
    /// Ordered concrete exit steps verified 1:1 against `outer_executable`.
    pub steps: Vec<HotExitStepCommitment>,
}

impl HotExitPlanCommitment {
    /// Recomputes the exact `"hpm.dev/v2.1/hot-exit-plan"` digest matching
    /// `hpm-exex-sentinel::HotExitPlan::compute_digest` byte-for-byte (`C2-04`).
    #[must_use]
    pub fn compute_digest(&self, chain: Chain, holder: Address) -> B256 {
        let mut w = CanonicalWriter::new(HOT_EXIT_PLAN_DIGEST_DOMAIN);
        w.write_b256(self.position_key)
            .write_u16(self.unwind_pct_bps)
            .write_u64(chain.chain_id().0)
            .write_address(holder)
            .write_u8(self.custody_tier.as_u8())
            .write_u64(self.pinned_block_number)
            .write_b256(self.pinned_block_hash)
            .write_u64(self.snapshot_generation)
            .write_address(self.exit_sink_asset)
            .write_u64(self.expected_gas_units)
            .write_u256(self.estimated_slippage_base)
            .write_u256(self.expected_net_output_base)
            .write_u256(self.min_amount_out_base)
            .write_u8(u8::from(self.has_native_arg_bounds));

        if let Some(precond) = &self.precondition_call {
            w.write_u8(1)
                .write_address(precond.target)
                .write_bytes(precond.selector.as_ref().map_or(&[][..], |s| s.as_slice()));
            if let Some(raw) = &precond.raw_calldata_override {
                w.write_bytes(raw.as_ref());
            }
            w.write_len(precond.dynamic_tail_args.len());
            for tail in &precond.dynamic_tail_args {
                w.write_bytes(tail.as_ref());
            }
        } else {
            w.write_u8(0);
        }

        w.write_len(self.steps.len());
        for step in &self.steps {
            w.write_address(step.target)
                .write_u8(u8::from(step.is_static))
                .write_u256(step.native_value)
                .write_bytes(step.calldata.as_ref());
        }

        w.finalize()
    }
}

/// Pre-authorized exit plan registered inside the isolated guardian daemon and referenced by
/// `(policy_id, exit_plan_digest)` from [`ProtectionTriggerIntent`].
///
/// Because Sentinel NEVER sends arbitrary calldata over IPC, the guardian executes ONLY
/// pre-registered plans whose cryptographic digest and approval commitments authenticate cleanly
/// via [`validate_registered_exit_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional Sentinel `HotExitPlan` commitment when `exit_plan_digest` was produced by
    /// `hpm-exex-sentinel::HotExitPlan::compute_digest` (`C2-04`). When `None`, `exit_plan_digest`
    /// MUST equal [`compute_registered_exit_plan_digest`].
    #[serde(default)]
    pub hot_exit_commitment: Option<HotExitPlanCommitment>,
}

// ============================================================================
// Canonical Plan & Approval Authentication (`C2-04`)
// ============================================================================

/// Recomputes the canonical sealed [`ExecutableId`] matching `hpm-lowering::seal::v2`
/// byte-for-byte (`C2-04`).
#[must_use]
pub fn compute_sealed_executable_id(
    executable: &SealedExecutable,
    plan_block: &BlockRef,
) -> ExecutableId {
    let mut w = match &executable.envelope {
        Envelope::Eoa(tx) => {
            let mut w = CanonicalWriter::new(EOA_EXECUTABLE_DOMAIN);
            executable.chain.write_canonical(&mut w);
            w.write_address(tx.from)
                .write_u64(tx.nonce)
                .write_address(tx.to)
                .write_u256(tx.value)
                .write_bytes(&tx.data);
            w
        }
        Envelope::Safe(safe) => {
            let mut w = CanonicalWriter::new(SAFE_EXECUTABLE_DOMAIN);
            executable.chain.write_canonical(&mut w);
            safe.safe.write_canonical(&mut w);
            w.write_address(safe.submitter);
            match &safe.tx {
                SafeTx::Batch { multisend, data } => {
                    w.write_u8(0).write_address(*multisend).write_bytes(data);
                }
                SafeTx::Rejection => {
                    w.write_u8(1);
                }
            }
            w.write_b256(safe.safe_tx_hash);
            w.write_len(safe.inner.len());
            for call in &safe.inner {
                w.write_address(call.to)
                    .write_u256(call.value)
                    .write_bytes(&call.data);
            }
            w
        }
    };
    w.write_u64(plan_block.number)
        .write_b256(plan_block.hash)
        .write_u64(executable.deadline);
    w.write_len(executable.bounds.len());
    for bound in &executable.bounds {
        write_step_bound_canonical(&mut w, bound);
    }
    w.write_len(executable.code_pins.len());
    for pin in &executable.code_pins {
        pin.write_canonical(&mut w);
    }
    ExecutableId(w.finalize())
}

/// Recomputes the canonical [`PlanApproval::digest`] ([`RunId`]) matching `hpm-lowering::seal::v2`
/// byte-for-byte (`C2-04`).
#[must_use]
pub fn compute_plan_approval_digest(approval: &PlanApproval) -> RunId {
    let mut w = CanonicalWriter::new(APPROVAL_DOMAIN);
    w.write_b256(approval.intent_id.0);
    w.write_len(approval.executables.len());
    for executable in &approval.executables {
        w.write_b256(executable.id.0);
    }
    write_fee_ceilings_canonical(&mut w, &approval.fee_ceilings);
    w.write_len(approval.executables.len());
    for executable in &approval.executables {
        w.write_u64(executable.gas_ceiling);
    }
    write_fee_ceilings_canonical(&mut w, &approval.cancel_fee_ceilings);
    w.write_u64(approval.expires_at_unix);
    RunId(w.finalize())
}

/// Computes the canonical standalone guardian exit-plan digest (`C2-04`).
///
/// Binds policy, chain, holder, plan block, sealed executable, approval, simulation certificate,
/// custody artifact, and gas/fee defaults under `"hpm.guardian.exit_plan.v1"`.
#[must_use]
pub fn compute_registered_exit_plan_digest(plan: &RegisteredExitPlan) -> B256 {
    let mut w = CanonicalWriter::new(GUARDIAN_EXIT_PLAN_DIGEST_DOMAIN);
    w.write_b256(plan.policy_id)
        .write_u64(plan.chain.chain_id().0)
        .write_address(plan.holder);
    write_block_ref_canonical(&mut w, &plan.plan_block);
    let computed_exe_id = compute_sealed_executable_id(&plan.outer_executable, &plan.plan_block);
    let computed_approval = compute_plan_approval_digest(&plan.approval);
    w.write_b256(computed_exe_id.0)
        .write_u16(plan.outer_executable.step)
        .write_u64(plan.outer_executable.gas_ceiling)
        .write_b256(computed_approval.0)
        .write_b256(plan.base_simulation_certificate.approval_digest)
        .write_u64(plan.base_simulation_certificate.block_ref.number)
        .write_b256(plan.base_simulation_certificate.block_ref.hash);
    write_custody_artifact_canonical(&mut w, &plan.custody_artifact);
    w.write_u64(plan.default_gas_limit)
        .write_u128(plan.default_max_fee_per_gas)
        .write_u128(plan.default_max_priority_fee_per_gas);
    w.finalize()
}

/// Authenticates every cryptographic commitment inside `plan` before admitting it to
/// [`GuardianDaemon`] (`C2-04`).
///
/// Verifies:
/// 1. Non-zero `policy_id`, `exit_plan_digest`, `holder`, and consistent `chain`.
/// 2. `default_gas_limit` in `1..=outer_executable.gas_ceiling` and presence of chain fee ceiling.
/// 3. `outer_executable.id == compute_sealed_executable_id(&plan.outer_executable, &plan.plan_block)`.
/// 4. `approval.executables[outer_executable.step]` matches `outer_executable.id` and `gas_ceiling`.
/// 5. `approval.digest == compute_plan_approval_digest(&plan.approval)`.
/// 6. `base_simulation_certificate.approval_digest == approval.digest`.
/// 7. `exit_plan_digest` matches either `hot_exit_commitment.compute_digest(chain, holder)` (with
///    1:1 step verification against `outer_executable`) or [`compute_registered_exit_plan_digest`].
///
/// # Errors
///
/// Returns [`GuardianError::IntentMismatch`] (`E9130`) on any invalid or tampered commitment.
#[expect(
    clippy::too_many_lines,
    reason = "sequential commitment checks authenticating every field of RegisteredExitPlan"
)]
pub fn validate_registered_exit_plan(plan: &RegisteredExitPlan) -> Result<(), GuardianError> {
    if plan.policy_id.is_zero() {
        return Err(GuardianError::IntentMismatch(
            "registered exit plan policy_id must be non-zero".to_owned(),
        ));
    }
    if plan.exit_plan_digest.is_zero() {
        return Err(GuardianError::IntentMismatch(
            "registered exit plan exit_plan_digest must be non-zero".to_owned(),
        ));
    }
    if plan.holder.is_zero() {
        return Err(GuardianError::IntentMismatch(
            "registered exit plan holder must be non-zero".to_owned(),
        ));
    }
    if plan.plan_block.chain != plan.chain {
        return Err(GuardianError::IntentMismatch(format!(
            "plan_block chain {} != plan chain {}",
            plan.plan_block.chain, plan.chain
        )));
    }
    if plan.outer_executable.chain != plan.chain {
        return Err(GuardianError::IntentMismatch(format!(
            "outer_executable chain {} != plan chain {}",
            plan.outer_executable.chain, plan.chain
        )));
    }
    if plan.default_gas_limit == 0 || plan.default_gas_limit > plan.outer_executable.gas_ceiling {
        return Err(GuardianError::IntentMismatch(format!(
            "default_gas_limit {} must be within 1..={}",
            plan.default_gas_limit, plan.outer_executable.gas_ceiling
        )));
    }
    if !plan.approval.fee_ceilings.contains_key(&plan.chain) {
        return Err(GuardianError::IntentMismatch(format!(
            "PlanApproval is missing fee ceiling for {}",
            plan.chain
        )));
    }

    let expected_exe_id = compute_sealed_executable_id(&plan.outer_executable, &plan.plan_block);
    if plan.outer_executable.id != expected_exe_id {
        return Err(GuardianError::IntentMismatch(format!(
            "outer_executable.id {} != canonical digest {expected_exe_id}",
            plan.outer_executable.id
        )));
    }

    let step_idx = usize::from(plan.outer_executable.step);
    let Some(approved_exe) = plan.approval.executables.get(step_idx) else {
        return Err(GuardianError::IntentMismatch(format!(
            "outer_executable.step {step_idx} out of bounds for PlanApproval.executables (len={})",
            plan.approval.executables.len()
        )));
    };
    if approved_exe.id != plan.outer_executable.id {
        return Err(GuardianError::IntentMismatch(format!(
            "PlanApproval.executables[{step_idx}].id {} != outer_executable.id {}",
            approved_exe.id, plan.outer_executable.id
        )));
    }
    if approved_exe.gas_ceiling != plan.outer_executable.gas_ceiling {
        return Err(GuardianError::IntentMismatch(format!(
            "PlanApproval.executables[{step_idx}].gas_ceiling {} != outer_executable.gas_ceiling {}",
            approved_exe.gas_ceiling, plan.outer_executable.gas_ceiling
        )));
    }

    let expected_approval_digest = compute_plan_approval_digest(&plan.approval);
    if plan.approval.digest != expected_approval_digest {
        return Err(GuardianError::IntentMismatch(format!(
            "PlanApproval.digest {} != canonical digest {expected_approval_digest}",
            plan.approval.digest
        )));
    }
    if plan.base_simulation_certificate.approval_digest != plan.approval.digest.0 {
        return Err(GuardianError::IntentMismatch(format!(
            "base_simulation_certificate.approval_digest {} != PlanApproval.digest {}",
            plan.base_simulation_certificate.approval_digest, plan.approval.digest
        )));
    }

    if let Some(commitment) = &plan.hot_exit_commitment {
        let computed = commitment.compute_digest(plan.chain, plan.holder);
        if computed != plan.exit_plan_digest {
            return Err(GuardianError::IntentMismatch(format!(
                "exit_plan_digest {} != HotExitPlanCommitment digest {computed}",
                plan.exit_plan_digest
            )));
        }
        if commitment.pinned_block_number != plan.plan_block.number
            || commitment.pinned_block_hash != plan.plan_block.hash
        {
            return Err(GuardianError::IntentMismatch(format!(
                "HotExitPlanCommitment block ({}, {}) != plan_block ({}, {})",
                commitment.pinned_block_number,
                commitment.pinned_block_hash,
                plan.plan_block.number,
                plan.plan_block.hash
            )));
        }
        verify_hot_exit_steps_match_executable(commitment, &plan.outer_executable)?;
    } else {
        let computed = compute_registered_exit_plan_digest(plan);
        if computed != plan.exit_plan_digest {
            return Err(GuardianError::IntentMismatch(format!(
                "exit_plan_digest {} != canonical registered plan digest {computed}",
                plan.exit_plan_digest
            )));
        }
    }

    Ok(())
}

fn verify_hot_exit_steps_match_executable(
    commitment: &HotExitPlanCommitment,
    exe: &SealedExecutable,
) -> Result<(), GuardianError> {
    if commitment.steps.is_empty() {
        return Err(GuardianError::IntentMismatch(
            "HotExitPlanCommitment must bind at least one execution step".to_owned(),
        ));
    }
    match &exe.envelope {
        Envelope::Eoa(tx) => {
            if commitment.steps.len() != 1 {
                return Err(GuardianError::IntentMismatch(format!(
                    "EOA HotExitPlanCommitment must have exactly 1 step, found {}",
                    commitment.steps.len()
                )));
            }
            let Some(step) = commitment.steps.first() else {
                return Err(GuardianError::IntentMismatch(
                    "HotExitPlanCommitment missing step 0".to_owned(),
                ));
            };
            if step.is_static
                || step.target != tx.to
                || step.native_value != tx.value
                || step.calldata.as_ref() != tx.data.as_ref()
            {
                return Err(GuardianError::IntentMismatch(
                    "HotExitPlanCommitment step 0 does not match EOA outer_executable (to, value, data)"
                        .to_owned(),
                ));
            }
        }
        Envelope::Safe(safe_exec) => {
            if commitment.steps.len() != safe_exec.inner.len() {
                return Err(GuardianError::IntentMismatch(format!(
                    "Safe HotExitPlanCommitment steps ({}) != Safe inner calls ({})",
                    commitment.steps.len(),
                    safe_exec.inner.len()
                )));
            }
            for (idx, (step, inner)) in commitment
                .steps
                .iter()
                .zip(safe_exec.inner.iter())
                .enumerate()
            {
                if step.is_static
                    || step.target != inner.to
                    || step.native_value != inner.value
                    || step.calldata.as_ref() != inner.data.as_ref()
                {
                    return Err(GuardianError::IntentMismatch(format!(
                        "Safe HotExitPlanCommitment step {idx} does not match inner call"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn write_block_ref_canonical(w: &mut CanonicalWriter, block: &BlockRef) {
    block.chain.write_canonical(w);
    w.write_u64(block.number)
        .write_b256(block.hash)
        .write_b256(block.parent_hash)
        .write_b256(block.state_root)
        .write_u64(block.timestamp);
}

fn write_fee_ceilings_canonical(w: &mut CanonicalWriter, ceilings: &BTreeMap<Chain, FeeCeiling>) {
    w.write_len(ceilings.len());
    for (chain, ceiling) in Chain::ALL
        .iter()
        .filter_map(|chain| ceilings.get(chain).map(|ceiling| (chain, ceiling)))
    {
        chain.write_canonical(w);
        w.write_u128(ceiling.max_fee_per_gas)
            .write_u128(ceiling.max_priority_fee_per_gas);
    }
}

fn write_step_bound_canonical(w: &mut CanonicalWriter, step_bound: &StepBound) {
    match &step_bound.bound {
        BoundKind::MaxSpent { asset, amount } => {
            w.write_u8(0);
            asset.write_canonical(w);
            w.write_u256(*amount);
        }
        BoundKind::MinReceived {
            asset,
            amount,
            class,
        } => {
            w.write_u8(1);
            asset.write_canonical(w);
            let class_tag = match class {
                YieldClass::Market => 0u8,
                YieldClass::ProtocolRate => 1u8,
                YieldClass::Discovered => 2u8,
            };
            w.write_u256(*amount).write_u8(class_tag);
        }
        BoundKind::Deadline { unix } => {
            w.write_u8(2).write_u64(*unix);
        }
        BoundKind::Recipient { address } => {
            w.write_u8(3).write_address(*address);
        }
        BoundKind::CodeIdentity { address, pin } => {
            w.write_u8(4).write_address(*address);
            pin.write_canonical(w);
        }
    }
    match &step_bound.mode {
        EnforcementMode::BatchGuard { guard_call, check } => {
            let section_tag = match check.section {
                GuardSection::Deadline => 0u8,
                GuardSection::Codehash => 1u8,
                GuardSection::Beacon => 2u8,
                GuardSection::BalanceFloor => 3u8,
                GuardSection::ZeroAllowance => 4u8,
                GuardSection::MaxSpend => 5u8,
                GuardSection::BalanceDelta => 6u8,
                GuardSection::SnapshotMaxSpend => 7u8,
                GuardSection::SnapshotBalanceDelta => 8u8,
            };
            w.write_u8(0)
                .write_u16(*guard_call)
                .write_u8(section_tag)
                .write_u16(check.index);
        }
        EnforcementMode::NativeArg { call, path } => {
            w.write_u8(1).write_u16(*call).write_str(path.as_str());
        }
        EnforcementMode::NativeCheck { call, command } => {
            w.write_u8(2).write_u16(*call).write_u16(*command);
        }
        EnforcementMode::Allowance { approval_call } => {
            w.write_u8(3).write_u16(*approval_call);
        }
        EnforcementMode::SimulationGateOnly(reason) => {
            let reason_tag = match reason {
                SimOnlyReason::CodeIdentityOnEoa => 0u8,
                SimOnlyReason::ProxyImplementationSlot => 1u8,
                SimOnlyReason::NativePrecompile => 2u8,
                SimOnlyReason::NonTokenReceipt => 3u8,
                SimOnlyReason::ProtocolRateOnEoa => 4u8,
                SimOnlyReason::NoDeadlineArg => 5u8,
            };
            w.write_u8(4).write_u8(reason_tag);
        }
    }
}

fn write_custody_artifact_canonical(w: &mut CanonicalWriter, artifact: &CustodyExitArtifact) {
    match artifact {
        CustodyExitArtifact::Unsigned => {
            w.write_u8(0);
        }
        CustodyExitArtifact::MakinaLeaf(leaf) => {
            let dialect_tag = match leaf.dialect {
                MakinaDialect::MediciV1 => 0u8,
                MakinaDialect::MakinaCoreV2 => 1u8,
                MakinaDialect::MakinaX => 2u8,
            };
            w.write_u8(1)
                .write_u8(dialect_tag)
                .write_address(leaf.caliber_address)
                .write_u128(leaf.checked_bitmap);
            w.write_len(leaf.commands.len());
            for cmd in &leaf.commands {
                w.write_b256(*cmd);
            }
            w.write_len(leaf.state.len());
            for slot in &leaf.state {
                w.write_bytes(slot.as_ref());
            }
            w.write_len(leaf.merkle_proof.len());
            for node in &leaf.merkle_proof {
                w.write_b256(*node);
            }
            if let Ok(encoded) = encode_makina_caliber_calldata(leaf) {
                w.write_u8(1).write_bytes(encoded.as_ref());
            } else {
                w.write_u8(0);
            }
        }
        CustodyExitArtifact::SafePreSigned(presigned) => {
            w.write_u8(2);
            presigned.safe_executable.safe.write_canonical(w);
            w.write_address(presigned.safe_executable.submitter)
                .write_b256(presigned.safe_executable.safe_tx_hash)
                .write_u64(presigned.deadline);
            w.write_len(presigned.owner_signatures.len());
            for sig in &presigned.owner_signatures {
                w.write_address(sig.owner)
                    .write_bytes(&sig.signature.as_bytes());
            }
            w.write_len(presigned.bounds.len());
            for bound in &presigned.bounds {
                write_step_bound_canonical(w, bound);
            }
        }
        CustodyExitArtifact::SafePinnedModule(module) => {
            w.write_u8(3);
            module.safe.write_canonical(w);
            w.write_address(module.module_address);
            w.write_len(module.inner_calls.len());
            for call in &module.inner_calls {
                w.write_address(call.to)
                    .write_u256(call.value)
                    .write_bytes(call.data.as_ref());
            }
            w.write_len(module.bounds.len());
            for bound in &module.bounds {
                write_step_bound_canonical(w, bound);
            }
        }
        CustodyExitArtifact::EoaNativeArg => {
            w.write_u8(4);
        }
    }
}

// ============================================================================
// Canonical Exact Outer Calldata Encoders & Zero-Alloc Verifiers (`C2-05`)
// ============================================================================

/// Static-dispatch ABI sink shared by exact-capacity single-buffer encoders ([`AbiBufWriter`])
/// and zero-allocation streaming byte-exact verifiers ([`AbiMatchCursor`]).
trait AbiSink {
    fn emit_slice(&mut self, bytes: &[u8]) -> bool;
    fn emit_zeros(&mut self, len: usize) -> bool;

    #[inline]
    fn emit_u256(&mut self, val: U256) -> bool {
        self.emit_slice(&val.to_be_bytes::<32>())
    }
    #[inline]
    fn emit_u128(&mut self, val: u128) -> bool {
        self.emit_zeros(16) && self.emit_slice(&val.to_be_bytes())
    }
    #[inline]
    fn emit_usize(&mut self, val: usize) -> bool {
        u64::try_from(val).is_ok_and(|v| self.emit_zeros(24) && self.emit_slice(&v.to_be_bytes()))
    }
    #[inline]
    fn emit_u16(&mut self, val: u16) -> bool {
        self.emit_zeros(30) && self.emit_slice(&val.to_be_bytes())
    }
    #[inline]
    fn emit_u8(&mut self, val: u8) -> bool {
        self.emit_zeros(31) && self.emit_slice(&[val])
    }
    #[inline]
    fn emit_address(&mut self, addr: Address) -> bool {
        self.emit_zeros(12) && self.emit_slice(addr.as_slice())
    }
    #[inline]
    fn emit_pad32(&mut self, unpadded_len: usize) -> bool {
        let rem = unpadded_len & 31;
        rem == 0 || self.emit_zeros(32usize.saturating_sub(rem))
    }
    #[inline]
    fn emit_abi_bytes(&mut self, data: &[u8]) -> bool {
        self.emit_usize(data.len()) && self.emit_slice(data) && self.emit_pad32(data.len())
    }
    fn emit_b256_array(&mut self, items: &[B256]) -> bool {
        self.emit_usize(items.len()) && items.iter().all(|w| self.emit_slice(w.as_slice()))
    }
    fn emit_address_array(&mut self, items: &[Address]) -> bool {
        self.emit_usize(items.len()) && items.iter().all(|&a| self.emit_address(a))
    }
    fn emit_bytes_array(&mut self, items: &[Bytes]) -> bool {
        if !self.emit_usize(items.len()) {
            return false;
        }
        let Some(mut offset) = items.len().checked_mul(32) else {
            return false;
        };
        for item in items {
            let Some(next) = abi_bytes_encoded_len(item.len()).and_then(|n| offset.checked_add(n))
            else {
                return false;
            };
            if !self.emit_usize(offset) {
                return false;
            }
            offset = next;
        }
        items.iter().all(|item| self.emit_abi_bytes(item.as_ref()))
    }
}

struct AbiBufWriter(Vec<u8>);

impl AbiSink for AbiBufWriter {
    #[inline]
    fn emit_slice(&mut self, bytes: &[u8]) -> bool {
        self.0.extend_from_slice(bytes);
        true
    }
    #[inline]
    fn emit_zeros(&mut self, len: usize) -> bool {
        const ZERO_32: [u8; 32] = [0u8; 32];
        if let Some(zeros) = ZERO_32.get(..len) {
            self.0.extend_from_slice(zeros);
        } else {
            self.0.resize(self.0.len().saturating_add(len), 0u8);
        }
        true
    }
}

struct AbiMatchCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> AbiMatchCursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    #[inline]
    const fn is_exhausted(&self) -> bool {
        self.pos == self.buf.len()
    }
}

impl AbiSink for AbiMatchCursor<'_> {
    #[inline]
    fn emit_slice(&mut self, expected: &[u8]) -> bool {
        let Some(end) = self.pos.checked_add(expected.len()) else {
            return false;
        };
        if self.buf.get(self.pos..end) != Some(expected) {
            return false;
        }
        self.pos = end;
        true
    }
    #[inline]
    fn emit_zeros(&mut self, len: usize) -> bool {
        const ZERO_32: [u8; 32] = [0u8; 32];
        let Some(end) = self.pos.checked_add(len) else {
            return false;
        };
        let Some(mut slice) = self.buf.get(self.pos..end) else {
            return false;
        };
        while !slice.is_empty() {
            let take = slice.len().min(32);
            let Some((head, tail)) = slice.split_at_checked(take) else {
                return false;
            };
            if ZERO_32.get(..take) != Some(head) {
                return false;
            }
            slice = tail;
        }
        self.pos = end;
        true
    }
}

#[inline]
fn abi_bytes_encoded_len(len: usize) -> Option<usize> {
    (len.checked_add(31)? & !31usize).checked_add(32)
}

#[inline]
fn abi_static_array_encoded_len(count: usize) -> Option<usize> {
    count.checked_mul(32)?.checked_add(32)
}

fn abi_bytes_array_encoded_len(items: &[Bytes]) -> Option<usize> {
    let mut total = abi_static_array_encoded_len(items.len())?;
    for item in items {
        total = total.checked_add(abi_bytes_encoded_len(item.len())?)?;
    }
    Some(total)
}

struct CaliberInstructionRef<'a> {
    position_id: U256,
    is_debt: bool,
    group_id: U256,
    instruction_type: u8,
    affected_tokens: &'a [Address],
    position_tokens: &'a [Address],
    commands: &'a [B256],
    state: &'a [Bytes],
    state_bitmap: u128,
    merkle_proof: &'a [B256],
}

impl<'a> CaliberInstructionRef<'a> {
    const EMPTY: Self = Self {
        position_id: U256::ZERO,
        is_debt: false,
        group_id: U256::ZERO,
        instruction_type: 0,
        affected_tokens: &[],
        position_tokens: &[],
        commands: &[],
        state: &[],
        state_bitmap: 0,
        merkle_proof: &[],
    };

    const fn from_primary(
        artifact: &'a MakinaCaliberLeafArtifact,
        dispatch: &'a MakinaCaliberDispatch,
    ) -> Self {
        Self {
            position_id: dispatch.position_id,
            is_debt: dispatch.is_debt,
            group_id: dispatch.group_id,
            instruction_type: dispatch.entrypoint.instruction_type(),
            affected_tokens: dispatch.affected_tokens.as_slice(),
            position_tokens: dispatch.position_tokens.as_slice(),
            commands: artifact.commands.as_slice(),
            state: artifact.state.as_slice(),
            state_bitmap: artifact.checked_bitmap,
            merkle_proof: artifact.merkle_proof.as_slice(),
        }
    }

    fn from_paired(
        dispatch: &'a MakinaCaliberDispatch,
        paired: Option<&'a MakinaAccountingDispatch>,
    ) -> Self {
        paired.map_or(Self::EMPTY, |acct| Self {
            position_id: dispatch.position_id,
            is_debt: dispatch.is_debt,
            group_id: acct.group_id,
            instruction_type: MakinaCaliberEntrypoint::AccountForPosition.instruction_type(),
            affected_tokens: acct.affected_tokens.as_slice(),
            position_tokens: acct.position_tokens.as_slice(),
            commands: acct.commands.as_slice(),
            state: acct.state.as_slice(),
            state_bitmap: acct.state_bitmap,
            merkle_proof: acct.merkle_proof.as_slice(),
        })
    }

    /// Returns `(off_position, off_commands, off_state, off_proof, total_encoded_len)`.
    fn layout(&self) -> Option<(usize, usize, usize, usize, usize)> {
        let off_pos =
            320usize.checked_add(abi_static_array_encoded_len(self.affected_tokens.len())?)?;
        let off_cmd =
            off_pos.checked_add(abi_static_array_encoded_len(self.position_tokens.len())?)?;
        let off_state = off_cmd.checked_add(abi_static_array_encoded_len(self.commands.len())?)?;
        let off_proof = off_state.checked_add(abi_bytes_array_encoded_len(self.state)?)?;
        let total =
            off_proof.checked_add(abi_static_array_encoded_len(self.merkle_proof.len())?)?;
        Some((off_pos, off_cmd, off_state, off_proof, total))
    }

    fn emit_to<S: AbiSink>(&self, sink: &mut S) -> bool {
        let Some((off_pos, off_cmd, off_state, off_proof, _)) = self.layout() else {
            return false;
        };
        sink.emit_u256(self.position_id)
            && sink.emit_u8(u8::from(self.is_debt))
            && sink.emit_u256(self.group_id)
            && sink.emit_u8(self.instruction_type)
            && sink.emit_usize(320)
            && sink.emit_usize(off_pos)
            && sink.emit_usize(off_cmd)
            && sink.emit_usize(off_state)
            && sink.emit_u128(self.state_bitmap)
            && sink.emit_usize(off_proof)
            && sink.emit_address_array(self.affected_tokens)
            && sink.emit_address_array(self.position_tokens)
            && sink.emit_b256_array(self.commands)
            && sink.emit_bytes_array(self.state)
            && sink.emit_b256_array(self.merkle_proof)
    }
}

fn abi_swap_orders_encoded_len(
    orders: &[hpm_execution_ir::MakinaDispatchSwapOrder],
) -> Option<usize> {
    let mut total = abi_static_array_encoded_len(orders.len())?;
    for order in orders {
        total =
            total.checked_add(192usize.checked_add(abi_bytes_encoded_len(order.data.len())?)?)?;
    }
    Some(total)
}

fn emit_swap_orders<S: AbiSink>(
    sink: &mut S,
    orders: &[hpm_execution_ir::MakinaDispatchSwapOrder],
) -> bool {
    let Some(mut offset) = orders.len().checked_mul(32) else {
        return false;
    };
    if !sink.emit_usize(orders.len()) {
        return false;
    }
    for order in orders {
        let Some(next) = abi_bytes_encoded_len(order.data.len())
            .and_then(|d| 192usize.checked_add(d))
            .and_then(|e| offset.checked_add(e))
        else {
            return false;
        };
        if !sink.emit_usize(offset) {
            return false;
        }
        offset = next;
    }
    orders.iter().all(|order| {
        sink.emit_u16(order.swapper_id)
            && sink.emit_usize(192)
            && sink.emit_address(order.input_token)
            && sink.emit_address(order.output_token)
            && sink.emit_u256(order.input_amount)
            && sink.emit_u256(order.min_output_amount)
            && sink.emit_abi_bytes(order.data.as_ref())
    })
}

fn emit_makina_caliber_calldata<S: AbiSink>(
    sink: &mut S,
    artifact: &MakinaCaliberLeafArtifact,
) -> Result<bool, GuardianError> {
    match artifact.dialect {
        MakinaDialect::MediciV1 => {
            let Some((state_off, proof_off)) =
                abi_static_array_encoded_len(artifact.commands.len())
                    .and_then(|c| 128usize.checked_add(c))
                    .and_then(|so| {
                        abi_bytes_array_encoded_len(&artifact.state)
                            .and_then(|sl| so.checked_add(sl))
                            .map(|po| (so, po))
                    })
            else {
                return Ok(false);
            };
            Ok(sink.emit_slice(&executeAndReturnData11818653Call::SELECTOR)
                && sink.emit_usize(128)
                && sink.emit_usize(state_off)
                && sink.emit_u128(artifact.checked_bitmap)
                && sink.emit_usize(proof_off)
                && sink.emit_b256_array(&artifact.commands)
                && sink.emit_bytes_array(&artifact.state)
                && sink.emit_b256_array(&artifact.merkle_proof))
        }
        MakinaDialect::MakinaCoreV2 | MakinaDialect::MakinaX => {
            let Some(dispatch) = artifact.dispatch.as_ref() else {
                return Err(GuardianError::MakinaLeafInvalid(
                    "MakinaCoreV2/MakinaX artifact requires MakinaCaliberDispatch metadata"
                        .to_owned(),
                ));
            };
            let primary = CaliberInstructionRef::from_primary(artifact, dispatch);
            let ok = match &dispatch.entrypoint {
                MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
                    let Some((_, _, _, _, mgmt_len)) = primary.layout() else {
                        return Ok(false);
                    };
                    let Some(acct_off) = 64usize.checked_add(mgmt_len) else {
                        return Ok(false);
                    };
                    let acct =
                        CaliberInstructionRef::from_paired(dispatch, paired_accounting.as_deref());
                    sink.emit_slice(&managePositionCall::SELECTOR)
                        && sink.emit_usize(64)
                        && sink.emit_usize(acct_off)
                        && primary.emit_to(sink)
                        && acct.emit_to(sink)
                }
                MakinaCaliberEntrypoint::AccountForPosition => {
                    sink.emit_slice(&accountForPositionCall::SELECTOR)
                        && sink.emit_usize(32)
                        && primary.emit_to(sink)
                }
                MakinaCaliberEntrypoint::Harvest { swap_orders } => {
                    let Some((_, _, _, _, primary_len)) = primary.layout() else {
                        return Ok(false);
                    };
                    let Some(orders_off) = 64usize.checked_add(primary_len) else {
                        return Ok(false);
                    };
                    sink.emit_slice(&harvestCall::SELECTOR)
                        && sink.emit_usize(64)
                        && sink.emit_usize(orders_off)
                        && primary.emit_to(sink)
                        && emit_swap_orders(sink, swap_orders)
                }
            };
            Ok(ok)
        }
    }
}

fn makina_caliber_calldata_len(artifact: &MakinaCaliberLeafArtifact) -> usize {
    match artifact.dialect {
        MakinaDialect::MediciV1 => 132usize
            .saturating_add(abi_static_array_encoded_len(artifact.commands.len()).unwrap_or(0))
            .saturating_add(abi_bytes_array_encoded_len(&artifact.state).unwrap_or(0))
            .saturating_add(abi_static_array_encoded_len(artifact.merkle_proof.len()).unwrap_or(0)),
        MakinaDialect::MakinaCoreV2 | MakinaDialect::MakinaX => {
            let Some(dispatch) = artifact.dispatch.as_ref() else {
                return 0;
            };
            let primary_len = CaliberInstructionRef::from_primary(artifact, dispatch)
                .layout()
                .map_or(0, |(_, _, _, _, total)| total);
            match &dispatch.entrypoint {
                MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
                    let acct_len =
                        CaliberInstructionRef::from_paired(dispatch, paired_accounting.as_deref())
                            .layout()
                            .map_or(0, |(_, _, _, _, total)| total);
                    68usize.saturating_add(primary_len).saturating_add(acct_len)
                }
                MakinaCaliberEntrypoint::AccountForPosition => 36usize.saturating_add(primary_len),
                MakinaCaliberEntrypoint::Harvest { swap_orders } => 68usize
                    .saturating_add(primary_len)
                    .saturating_add(abi_swap_orders_encoded_len(swap_orders).unwrap_or(0)),
            }
        }
    }
}

/// Encodes the exact outer Caliber transaction calldata corresponding to a verified
/// [`MakinaCaliberLeafArtifact`] (`C2-05`).
///
/// # Errors
///
/// Returns [`GuardianError::MakinaLeafInvalid`] (`E5015`) if a `MakinaCoreV2` / `MakinaX` artifact
/// lacks [`MakinaCaliberDispatch`] metadata.
pub fn encode_makina_caliber_calldata(
    artifact: &MakinaCaliberLeafArtifact,
) -> Result<AlloyBytes, GuardianError> {
    if matches!(
        artifact.dialect,
        MakinaDialect::MakinaCoreV2 | MakinaDialect::MakinaX
    ) && artifact.dispatch.is_none()
    {
        return Err(GuardianError::MakinaLeafInvalid(
            "MakinaCoreV2/MakinaX artifact requires MakinaCaliberDispatch metadata".to_owned(),
        ));
    }
    let mut writer = AbiBufWriter(Vec::with_capacity(makina_caliber_calldata_len(artifact)));
    let _ = emit_makina_caliber_calldata(&mut writer, artifact)?;
    Ok(AlloyBytes::from(writer.0))
}

fn matches_makina_caliber_calldata(
    buf: &[u8],
    artifact: &MakinaCaliberLeafArtifact,
) -> Result<bool, GuardianError> {
    let mut cur = AbiMatchCursor::new(buf);
    let ok = emit_makina_caliber_calldata(&mut cur, artifact)?;
    Ok(ok && cur.is_exhausted())
}

fn safe_multisend_packed_len(calls: &[MultiSendCall]) -> Option<usize> {
    calls.iter().try_fold(0usize, |acc, c| {
        acc.checked_add(85)?.checked_add(c.data.len())
    })
}

fn emit_safe_multisend_calldata<S: AbiSink>(sink: &mut S, calls: &[MultiSendCall]) -> bool {
    let Some(packed_len) = safe_multisend_packed_len(calls) else {
        return false;
    };
    sink.emit_slice(&multiSendCall::SELECTOR)
        && sink.emit_usize(32)
        && sink.emit_usize(packed_len)
        && calls.iter().all(|call| {
            // MultiSendCallOnly strictly encodes operation = 0 (CALL).
            sink.emit_slice(&[0u8])
                && sink.emit_slice(call.to.as_slice())
                && sink.emit_u256(call.value)
                && sink.emit_usize(call.data.len())
                && sink.emit_slice(call.data.as_ref())
        })
        && sink.emit_pad32(packed_len)
}

/// Encodes ordered [`MultiSendCall`] entries into canonical Gnosis Safe `MultiSendCallOnly`
/// `multiSend(bytes)` calldata (`0x8d80ff0a`, `C2-05`, `C2-19`).
#[must_use]
pub fn encode_safe_multisend_calldata(calls: &[MultiSendCall]) -> AlloyBytes {
    let cap = safe_multisend_packed_len(calls)
        .and_then(abi_bytes_encoded_len)
        .map_or(0, |n| 36usize.saturating_add(n));
    let mut writer = AbiBufWriter(Vec::with_capacity(cap));
    let _ = emit_safe_multisend_calldata(&mut writer, calls);
    AlloyBytes::from(writer.0)
}

fn matches_safe_multisend_calldata(buf: &[u8], calls: &[MultiSendCall]) -> bool {
    let mut cur = AbiMatchCursor::new(buf);
    emit_safe_multisend_calldata(&mut cur, calls) && cur.is_exhausted()
}

fn emit_safe_exec_transaction_prefix<S: AbiSink>(
    sink: &mut S,
    to: Address,
    data: &[u8],
    operation: u8,
    sigs_len: usize,
) -> bool {
    let Some(sigs_off) = abi_bytes_encoded_len(data.len()).and_then(|n| 320usize.checked_add(n))
    else {
        return false;
    };
    sink.emit_slice(&execTransactionCall::SELECTOR)
        && sink.emit_address(to)
        && sink.emit_zeros(32)
        && sink.emit_usize(320)
        && sink.emit_u8(operation)
        && sink.emit_zeros(160)
        && sink.emit_usize(sigs_off)
        && sink.emit_abi_bytes(data)
        && sink.emit_usize(sigs_len)
}

fn emit_safe_exec_transaction_calldata<S: AbiSink>(
    sink: &mut S,
    artifact: &SafePreSignedArtifact,
) -> Result<bool, GuardianError> {
    let SafeTx::Batch { multisend, data } = &artifact.safe_executable.tx else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A prohibits SafeTx::Rejection nonce-burn transactions as protection exits (E7106)"
                .to_owned(),
        ));
    };
    let Some(sigs_len) = artifact.owner_signatures.len().checked_mul(65) else {
        return Ok(false);
    };
    Ok(
        emit_safe_exec_transaction_prefix(sink, *multisend, data.as_ref(), 1, sigs_len)
            && artifact.owner_signatures.iter().all(|entry| {
                let v_byte = if entry.signature.v() { 28u8 } else { 27u8 };
                sink.emit_slice(&entry.signature.r().to_be_bytes::<32>())
                    && sink.emit_slice(&entry.signature.s().to_be_bytes::<32>())
                    && sink.emit_slice(&[v_byte])
            })
            && sink.emit_pad32(sigs_len),
    )
}

fn encode_safe_exec_transaction_prevalidated<'a, I>(
    to: Address,
    data: &[u8],
    operation: u8,
    owner_count: usize,
    owners: I,
) -> AlloyBytes
where
    I: IntoIterator<Item = &'a Address>,
{
    let sigs_len = owner_count.saturating_mul(65);
    let cap = 324usize
        .saturating_add(abi_bytes_encoded_len(data.len()).unwrap_or(0))
        .saturating_add(abi_bytes_encoded_len(sigs_len).unwrap_or(0));
    let mut writer = AbiBufWriter(Vec::with_capacity(cap));
    let _ = emit_safe_exec_transaction_prefix(&mut writer, to, data, operation, sigs_len);
    for &owner in owners {
        let _ = writer.emit_zeros(12)
            && writer.emit_slice(owner.as_slice())
            && writer.emit_zeros(32)
            && writer.emit_slice(&[1u8]);
    }
    let _ = writer.emit_pad32(sigs_len);
    AlloyBytes::from(writer.0)
}

/// Encodes the exact Gnosis Safe `execTransaction(...)` calldata (`0x6a761202`) for a verified
/// Path A [`SafePreSignedArtifact`] (`C2-05`).
///
/// # Errors
///
/// Returns [`GuardianError::SafeModuleOrGuardPolicy`] (`E7106`) if `artifact.safe_executable.tx`
/// is [`SafeTx::Rejection`] (`C2-18`).
pub fn encode_safe_exec_transaction_calldata(
    artifact: &SafePreSignedArtifact,
) -> Result<AlloyBytes, GuardianError> {
    let SafeTx::Batch { data, .. } = &artifact.safe_executable.tx else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A prohibits SafeTx::Rejection nonce-burn transactions as protection exits (E7106)"
                .to_owned(),
        ));
    };
    let sigs_len = artifact.owner_signatures.len().saturating_mul(65);
    let cap = 324usize
        .saturating_add(abi_bytes_encoded_len(data.len()).unwrap_or(0))
        .saturating_add(abi_bytes_encoded_len(sigs_len).unwrap_or(0));
    let mut writer = AbiBufWriter(Vec::with_capacity(cap));
    let _ = emit_safe_exec_transaction_calldata(&mut writer, artifact)?;
    Ok(AlloyBytes::from(writer.0))
}

fn matches_safe_exec_transaction_calldata(
    buf: &[u8],
    artifact: &SafePreSignedArtifact,
) -> Result<bool, GuardianError> {
    let mut cur = AbiMatchCursor::new(buf);
    let ok = emit_safe_exec_transaction_calldata(&mut cur, artifact)?;
    Ok(ok && cur.is_exhausted())
}

fn safe_module_exit_calldata_len(calls: &[MultiSendCall]) -> Option<usize> {
    let mut total = 68usize.checked_add(abi_static_array_encoded_len(calls.len())?)?;
    for call in calls {
        total = total.checked_add(96usize.checked_add(abi_bytes_encoded_len(call.data.len())?)?)?;
    }
    Some(total)
}

fn emit_safe_module_exit_calldata<S: AbiSink>(
    sink: &mut S,
    artifact: &SafeModuleExitArtifact,
) -> bool {
    let calls = &artifact.inner_calls;
    let Some(mut offset) = calls.len().checked_mul(32) else {
        return false;
    };
    if !(sink.emit_slice(&executeProtectionExitCall::SELECTOR)
        && sink.emit_address(artifact.safe.address)
        && sink.emit_usize(64)
        && sink.emit_usize(calls.len()))
    {
        return false;
    }
    for call in calls {
        let Some(next) = abi_bytes_encoded_len(call.data.len())
            .and_then(|d| 96usize.checked_add(d))
            .and_then(|e| offset.checked_add(e))
        else {
            return false;
        };
        if !sink.emit_usize(offset) {
            return false;
        }
        offset = next;
    }
    calls.iter().all(|call| {
        sink.emit_address(call.to)
            && sink.emit_u256(call.value)
            && sink.emit_usize(96)
            && sink.emit_abi_bytes(call.data.as_ref())
    })
}

/// Encodes the exact outer Safe Sentinel Exit Module `executeProtectionExit(address,(address,uint256,bytes)[])`
/// calldata matching `artifact` (`C2-05`).
#[must_use]
pub fn encode_safe_module_exit_calldata(artifact: &SafeModuleExitArtifact) -> AlloyBytes {
    let cap = safe_module_exit_calldata_len(&artifact.inner_calls).unwrap_or(0);
    let mut writer = AbiBufWriter(Vec::with_capacity(cap));
    let _ = emit_safe_module_exit_calldata(&mut writer, artifact);
    AlloyBytes::from(writer.0)
}

fn matches_safe_module_exit_calldata(buf: &[u8], artifact: &SafeModuleExitArtifact) -> bool {
    let mut cur = AbiMatchCursor::new(buf);
    emit_safe_module_exit_calldata(&mut cur, artifact) && cur.is_exhausted()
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

/// Verifies a Tier 1 Makina Caliber Merkle leaf artifact, its paired accounting instruction, AND
/// byte-exact outer transaction calldata & value against `config` (`ADR-030 §3`, `C2-05`).
///
/// # Errors
///
/// Returns [`GuardianError::MakinaLeafInvalid`] (`E5015`) if the Caliber address/dialect
/// disagrees, outer calldata or native value does not match the verified leaf instruction, the
/// Merkle proof does not reconstruct `config.active_merkle_root`, or required paired accounting
/// fails verification.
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
    // `C2-05`: Caliber executor entrypoints are non-payable and MUST carry the exact ABI-encoded
    // calldata matching the verified Merkle leaf artifact.
    if !outer_tx.value.is_zero() {
        return Err(GuardianError::MakinaLeafInvalid(format!(
            "Makina Caliber outer transaction value {} must be 0",
            outer_tx.value
        )));
    }
    if !matches_makina_caliber_calldata(outer_tx.data.as_ref(), artifact)? {
        return Err(GuardianError::MakinaLeafInvalid(
            "outer transaction calldata does not match verified Makina Caliber Merkle leaf ABI encoding"
                .to_owned(),
        ));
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

fn address_from_storage_word(word: U256, context: &str) -> Result<Address, GuardianError> {
    let raw: [u8; 32] = word.to_be_bytes();
    let Some(high) = raw.get(0..12) else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "invalid 32-byte word while decoding {context} (E7106)"
        )));
    };
    if high.iter().any(|&b| b != 0) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "non-canonical upper bits in storage word for {context} (E7106)"
        )));
    }
    let Some(low) = raw.get(12..32) else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "invalid address slice while decoding {context} (E7106)"
        )));
    };
    Ok(Address::from_slice(low))
}

fn safe_modules_mapping_slot(cursor: Address) -> U256 {
    let mut preimage = [0u8; 64];
    if let Some(dst) = preimage.get_mut(12..32) {
        dst.copy_from_slice(cursor.as_slice());
    }
    if let Some(dst) = preimage.get_mut(63) {
        *dst = 1u8; // Gnosis Safe ModuleManager `modules` mapping slot = 1
    }
    U256::from_be_bytes(keccak256(preimage).0)
}

/// Static canonical calldata for Gnosis Safe `getModulesPaginated(SENTINEL_MODULES, 16)`.
const SAFE_GET_MODULES_PAGINATED_CALLDATA: [u8; 68] = {
    let [s0, s1, s2, s3] = getModulesPaginatedCall::SELECTOR;
    [
        s0, s1, s2, s3, // selector
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, // start = SAFE_SENTINEL_MODULES (0x00..01)
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 16, // pageSize = 16
    ]
};

fn decode_canonical_abi_address(word: &[u8]) -> Option<Address> {
    let (hi, lo) = word.split_at_checked(12)?;
    (lo.len() == 20 && hi.iter().all(|&b| b == 0)).then(|| Address::from_slice(lo))
}

/// Zero-allocation fast-path verifier for canonical ABI-encoded
/// `getModulesPaginated(SENTINEL, 16) -> (address[] array, address next)` return bytes.
fn matches_canonical_safe_modules_paginated_return(
    output: &[u8],
    live_modules: &BTreeSet<Address>,
) -> bool {
    const MAX_FAST_MODULES: usize = 16;
    let count = live_modules.len();
    if count > MAX_FAST_MODULES
        || count.checked_mul(32).and_then(|n| n.checked_add(96)) != Some(output.len())
    {
        return false;
    }
    let mut cur = AbiMatchCursor::new(output);
    let Some(next_addr) = output.get(32..64).and_then(decode_canonical_abi_address) else {
        return false;
    };
    if !cur.emit_usize(64) || (!next_addr.is_zero() && next_addr != SAFE_SENTINEL_MODULES) {
        return false;
    }
    cur.pos = 64;
    if !cur.emit_usize(count) {
        return false;
    }
    if count == 0 {
        return true;
    }
    if count == 1 {
        return live_modules
            .first()
            .is_some_and(|&only| cur.emit_address(only) && cur.is_exhausted());
    }
    let mut seen = [Address::ZERO; MAX_FAST_MODULES];
    for idx in 0..count {
        let Some(word_end) = cur.pos.checked_add(32) else {
            return false;
        };
        let Some(addr) = output
            .get(cur.pos..word_end)
            .and_then(decode_canonical_abi_address)
        else {
            return false;
        };
        if !live_modules.contains(&addr) || seen.get(..idx).is_none_or(|p| p.contains(&addr)) {
            return false;
        }
        if let Some(slot) = seen.get_mut(idx) {
            *slot = addr;
        }
        cur.pos = word_end;
    }
    cur.is_exhausted()
}

fn read_live_safe_modules_and_guard<S: SimStateRead>(
    live_state: &S,
    chain: Chain,
    safe_address: Address,
) -> Result<(BTreeSet<Address>, Address), GuardianError> {
    // Confirm the Safe contract itself has deployed runtime code on the pinned replay state.
    let _ = read_live_runtime_codehash(live_state, safe_address)?;

    // Read live Gnosis Safe transaction guard from `keccak256("guard_manager.guard.address")`.
    let guard_word = live_state
        .storage_at(safe_address, U256::from_be_bytes(SAFE_GUARD_STORAGE_SLOT.0))
        .map_err(|err| {
            GuardianError::SafeModuleOrGuardPolicy(format!(
                "failed reading live Safe tx_guard storage slot for {safe_address}: {err} (E7106)"
            ))
        })?;
    let live_tx_guard = address_from_storage_word(guard_word, "Safe tx_guard")?;

    // Walk Gnosis Safe `ModuleManager.modules` linked list from `SENTINEL_MODULES (0x1)`.
    let mut live_modules = BTreeSet::new();
    let mut cursor = SAFE_SENTINEL_MODULES;
    let mut terminated = false;
    for _ in 0..MAX_SAFE_MODULE_LIST_HOPS {
        let slot = safe_modules_mapping_slot(cursor);
        let word = live_state.storage_at(safe_address, slot).map_err(|err| {
            GuardianError::SafeModuleOrGuardPolicy(format!(
                "failed reading live Safe modules slot for {safe_address} (cursor {cursor}): {err} (E7106)"
            ))
        })?;
        let next = address_from_storage_word(word, "Safe module linked-list pointer")?;
        if next.is_zero() || next == SAFE_SENTINEL_MODULES {
            terminated = true;
            break;
        }
        if !live_modules.insert(next) {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "cycle detected in live Safe modules linked list for {safe_address} at {next} (E7106)"
            )));
        }
        cursor = next;
    }
    if !terminated {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "live Safe modules list for {safe_address} exceeded {MAX_SAFE_MODULE_LIST_HOPS} entries (E7106)"
        )));
    }

    // Cross-check `getModulesPaginated(SENTINEL, 16)` whenever the Safe contract responds with
    // non-empty ABI return data.
    if let Ok(sim) = build_view_chain_simulator_for_chain(chain) {
        let mut session = Evm2ReplaySession::new(sim, live_state);
        if let Ok(output) =
            session.static_view_bytes(safe_address, &SAFE_GET_MODULES_PAGINATED_CALLDATA)
            && !output.is_empty()
            && !matches_canonical_safe_modules_paginated_return(&output, &live_modules)
        {
            let decoded = getModulesPaginatedCall::abi_decode_returns(&output).map_err(|err| {
                GuardianError::SafeModuleOrGuardPolicy(format!(
                    "Safe {safe_address} getModulesPaginated returned invalid ABI data: {err} (E7106)"
                ))
            })?;
            if !decoded.next.is_zero() && decoded.next != SAFE_SENTINEL_MODULES {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "Safe {safe_address} has more than one page of live enabled modules (E7106)"
                )));
            }
            let view_modules: BTreeSet<Address> = decoded.array.into_iter().collect();
            if view_modules != live_modules {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "Safe {safe_address} live getModulesPaginated {view_modules:?} disagrees with storage module list {live_modules:?} (E7106)"
                )));
            }
        }
    }

    Ok((live_modules, live_tx_guard))
}

fn verify_live_guard_v2_codehash<S: SimStateRead>(
    live_state: &S,
    guard_v2_address: Address,
) -> Result<(), GuardianError> {
    let guard_live_hash = read_live_runtime_codehash(live_state, guard_v2_address)?;
    if guard_live_hash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "HpmPostConditionGuardV2 at {guard_v2_address} live codehash {guard_live_hash} != canonical {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH} (E7106)"
        )));
    }
    Ok(())
}

/// Verifies a Tier 2 Safe Path A owner-pre-signed EIP-712 `SafeTx` (`ADR-030 §3`).
///
/// Validates against live pinned replay state (`C2-05`, `C2-08`, `C2-09`, `C2-18`); zero Safe
/// modules are permitted, preserving `ADR-029` `E7106` unchanged.
///
/// # Errors
///
/// Returns:
/// - [`GuardianError::SafeModuleOrGuardPolicy`] (`E7106`) if `SafeTx::Rejection` is used, if any
///   static OR live Safe module or transaction guard is enabled, if `safe.address != config.expected_safe`,
///   if outer calldata or value mismatches `execTransaction(...)`, if `recipient != safe`, if
///   `HpmPostConditionGuardV2` precondition/post-condition calls are missing, or if `GuardV2` is
///   not deployed with its canonical runtime codehash in `live_state`.
/// - [`GuardianError::SafeSignatureInvalid`] (`E8106`) if `safe_tx_hash` mismatches, threshold is
///   unmet, owner signatures are unsorted/duplicated/non-owners, or ECDSA recovery fails.
/// - [`GuardianError::IntentExpired`] (`E9130`) if `artifact.deadline <= now_unix_secs`.
pub fn verify_safe_presigned_path_a<S: SimStateRead>(
    config: &SafePreSignedConfig,
    chain: Chain,
    live_state: &S,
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
    // `C2-18`: SafeTx::Rejection nonce-burn transactions are NEVER valid protection exits.
    let SafeTx::Batch {
        data: multisend_data,
        ..
    } = &artifact.safe_executable.tx
    else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A rejects SafeTx::Rejection nonce-burn transactions as protection exits (E7106)"
                .to_owned(),
        ));
    };
    if artifact.deadline <= now_unix_secs {
        return Err(GuardianError::IntentExpired(format!(
            "Safe Path A pre-signed exit deadline {} <= now {now_unix_secs}",
            artifact.deadline
        )));
    }

    // `C2-08`: Read LIVE enabled Safe modules and transaction guard from bound replay state.
    let (live_modules, live_tx_guard) =
        read_live_safe_modules_and_guard(live_state, chain, safe.address)?;
    if !live_modules.is_empty() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A prohibits live enabled Safe modules {live_modules:?} in replay state (ADR-029 E7106)"
        )));
    }
    if !live_tx_guard.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A prohibits live Safe tx_guard {live_tx_guard} in replay state (ADR-029 E7106)"
        )));
    }

    let outer_tx = eoa_tx(outer_executable)?;
    if outer_tx.to != safe.address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A outer submitter target {} != Safe {}",
            outer_tx.to, safe.address
        )));
    }
    // `C2-05`: Outer transaction MUST carry value == 0 and exact ABI-encoded `execTransaction(...)`
    // matching the verified `SafeTx` and sorted owner signatures.
    if !outer_tx.value.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path A outer transaction value {} must be 0 (E7106)",
            outer_tx.value
        )));
    }
    if !matches_safe_multisend_calldata(multisend_data.as_ref(), &artifact.safe_executable.inner) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A SafeTx::Batch MultiSend calldata does not match inner calls (E7106)"
                .to_owned(),
        ));
    }
    if !matches_safe_exec_transaction_calldata(outer_tx.data.as_ref(), artifact)? {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path A outer transaction calldata does not match execTransaction(...) encoding of verified SafeTx (E7106)"
                .to_owned(),
        ));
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

    // Verify opening GuardV2 precondition + closing post-condition calls AND `C2-09` canonical
    // deployed `HpmPostConditionGuardV2` runtime bytecode in bound replay state.
    verify_guard_v2_envelope_calls(
        &artifact.safe_executable.inner,
        config.required_guard_v2_address,
        "Safe Path A",
    )?;
    verify_live_guard_v2_codehash(live_state, config.required_guard_v2_address)?;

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

fn build_view_chain_simulator_for_chain(chain: Chain) -> Result<ChainSimulator, GuardianError> {
    let timestamp = match chain {
        Chain::Base => BASE_DENIM_TIMESTAMP,
        Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => MAINNET_BPO2_TIMESTAMP,
    };
    let header = SnapshotHeader {
        chain,
        block_number: 1,
        timestamp,
        block_hash: B256::repeat_byte(0x01),
        parent_hash: B256::ZERO,
        state_root: B256::repeat_byte(0x02),
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: matches!(chain, Chain::EthereumMainnet).then_some(0),
        prevrandao: Some(B256::repeat_byte(0x03)),
    };
    let sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        BaseL1FeeConfig::LoadFromPredeploy,
    )?;
    if chain == Chain::ArbitrumOne {
        let nitro_view_model = RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 1_000_000_000,
            per_l1_calldata_byte_wei: 16_000_000_000,
            l2_base_fee_wei: 1_000_000_000,
            brotli_level: 1,
            collects_tips: false,
        };
        Ok(sim.with_arbitrum_da_model(nitro_view_model)?)
    } else {
        Ok(sim)
    }
}

fn static_call_returns_address<S: SimStateRead>(
    live_state: &S,
    chain: Chain,
    target: Address,
    calldata: &[u8],
    context: &str,
) -> Result<Address, GuardianError> {
    let view_sim = build_view_chain_simulator_for_chain(chain)?;
    let mut session = Evm2ReplaySession::new(view_sim, live_state);
    let output = session.static_view_bytes(target, calldata).map_err(|err| {
        GuardianError::SafeModuleOrGuardPolicy(format!(
            "static view call failed for {context} on {target}: {err} (E7106)"
        ))
    })?;
    if output.len() != 32 {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "static view call for {context} on {target} returned {} bytes (expected 32; E7106)",
            output.len()
        )));
    }
    let word = U256::from_be_slice(output.as_ref());
    address_from_storage_word(word, context)
}

/// Verifies a Tier 2 Safe Path B pinned-module exit against ALL FOUR binding `ADR-030`
/// invariants (`C2-05`, `C2-08`, `C2-22`), failing closed with [`DiagCode::E7106`] on any
/// violation:
///
/// 1. Explicitly enabled in config/mandate (`config.enabled == true`; disabled by default).
/// 2. Module address + runtime `codehash` + proxy impl/beacon pins in [`ContractRegistry`]
///    (`contracts/manifest.toml`) AND verified live against `live_state` according to `proxy_kind`.
/// 3. Least-privilege scope: exact outer calldata & value match `executeProtectionExit(safe, calls)`,
///    every non-guard inner call's `(target, selector)` is allowlisted, `recipient == safe`, and
///    mandatory opening `HpmPostConditionGuardV2` precondition + closing post-condition calls are
///    present.
/// 4. Live Safe storage/view enabled-module set equals `{allowed_module_address}` and live
///    `tx_guard == 0` (every other Safe module or unpinned tx guard fails closed with `E7106`).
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

    // Invariant (iv): zero other Safe modules and zero unpinned tx_guard (both static pin AND
    // live replay state `C2-08`).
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

    let (live_modules, live_tx_guard) =
        read_live_safe_modules_and_guard(live_state, chain, artifact.safe.address)?;
    if !live_tx_guard.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B prohibits live Safe tx_guard {live_tx_guard} in replay state (E7106)"
        )));
    }
    if live_modules.len() != 1 || !live_modules.contains(&config.allowed_module_address) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "live Safe enabled modules {live_modules:?} violate Path B sole-pinned-module invariant (expected only {}; E7106)",
            config.allowed_module_address
        )));
    }

    let outer_tx = eoa_tx(outer_executable)?;
    if outer_tx.to != config.allowed_module_address {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B outer transaction target {} != pinned module {} (E7106)",
            outer_tx.to, config.allowed_module_address
        )));
    }
    // `C2-05`: Outer transaction calldata & value MUST match the verified inner calls exactly.
    let mut expected_total_value = U256::ZERO;
    for call in &artifact.inner_calls {
        expected_total_value = expected_total_value
            .checked_add(call.value)
            .ok_or_else(|| {
                GuardianError::SafeModuleOrGuardPolicy(
                    "Safe Path B inner call native value sum overflow (E7106)".to_owned(),
                )
            })?;
    }
    if outer_tx.value != expected_total_value {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe Path B outer transaction value {} != sum of inner call values {expected_total_value} (E7106)",
            outer_tx.value
        )));
    }
    if !matches_safe_module_exit_calldata(outer_tx.data.as_ref(), artifact) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe Path B outer transaction calldata does not match executeProtectionExit(safe, inner_calls) (E7106)"
                .to_owned(),
        ));
    }

    // Invariant (ii): manifest pin in ContractRegistry + live runtime & proxy-kind-aware impl
    // verification (`C2-22`).
    verify_safe_module_manifest_and_live_code(config, chain, registry, live_state)?;

    // Invariant (iii): least-privilege scope (GuardV2 precondition + allowlisted (target, selector)
    // + recipient == safe + GuardV2 post-condition).
    verify_safe_module_inner_scope(config, artifact)
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive proxy-kind dispatch (None/Eip1967/Eip1967Beacon/Eip1167Clone) for Safe Path B"
)]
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

    let (observed_module_hash, observed_module_code) =
        read_live_runtime_codehash_and_bytes(live_state, config.allowed_module_address)?;
    if observed_module_hash != manifest_entry.codehash {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "Safe module {} live codehash {observed_module_hash} drifted from manifest pin {} (E7106)",
            config.allowed_module_address, manifest_entry.codehash
        )));
    }

    // `C2-22`: Resolve proxy implementation strictly according to `manifest_entry.proxy_kind`.
    match manifest_entry.proxy_kind {
        ProxyKind::None => {
            if config.allowed_module_impl_codehash.is_some() {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "non-proxy Safe module {} forbids allowed_module_impl_codehash override (E7106)",
                    config.allowed_module_address
                )));
            }
        }
        ProxyKind::Eip1967 => {
            let (manifest_impl_hash, _) = require_proxy_impl_codehash_pins(config, manifest_entry)?;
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
            let impl_addr =
                address_from_storage_word(impl_slot_val, "Safe module EIP-1967 implementation")?;
            verify_resolved_module_impl(
                live_state,
                config.allowed_module_address,
                manifest_entry.implementation,
                impl_addr,
                manifest_impl_hash,
            )?;
        }
        ProxyKind::Eip1967Beacon => {
            let (manifest_impl_hash, _) = require_proxy_impl_codehash_pins(config, manifest_entry)?;
            let Some(expected_beacon_addr) = manifest_entry.beacon_address else {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "EIP-1967 beacon Safe module {} is missing beacon_address in ContractRegistry (E7106)",
                    config.allowed_module_address
                )));
            };
            let Some(expected_beacon_hash) = manifest_entry.beacon_codehash else {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "EIP-1967 beacon Safe module {} is missing beacon_codehash in ContractRegistry (E7106)",
                    config.allowed_module_address
                )));
            };
            if expected_beacon_addr.is_zero() || is_empty_or_zero_codehash(expected_beacon_hash) {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "EIP-1967 beacon Safe module {} has zero beacon_address or beacon_codehash pin (E7106)",
                    config.allowed_module_address
                )));
            }
            let beacon_slot_val = live_state
                .storage_at(
                    config.allowed_module_address,
                    U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
                )
                .map_err(|err| {
                    GuardianError::SafeModuleOrGuardPolicy(format!(
                        "failed reading EIP-1967 beacon slot for Safe module {}: {err} (E7106)",
                        config.allowed_module_address
                    ))
                })?;
            let live_beacon_addr =
                address_from_storage_word(beacon_slot_val, "Safe module EIP-1967 beacon")?;
            if live_beacon_addr != expected_beacon_addr {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "beacon Safe module {} live beacon {live_beacon_addr} != pinned beacon {expected_beacon_addr} (E7106)",
                    config.allowed_module_address
                )));
            }
            let live_beacon_hash = read_live_runtime_codehash(live_state, live_beacon_addr)?;
            if live_beacon_hash != expected_beacon_hash {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "beacon Safe module {} live beacon {live_beacon_addr} codehash {live_beacon_hash} != pinned {expected_beacon_hash} (E7106)",
                    config.allowed_module_address
                )));
            }
            let impl_addr = static_call_returns_address(
                live_state,
                chain,
                live_beacon_addr,
                &IMPLEMENTATION_SELECTOR,
                "EIP-1967 beacon implementation()",
            )?;
            verify_resolved_module_impl(
                live_state,
                config.allowed_module_address,
                manifest_entry.implementation,
                impl_addr,
                manifest_impl_hash,
            )?;
        }
        ProxyKind::Eip1167Clone => {
            let (manifest_impl_hash, _) = require_proxy_impl_codehash_pins(config, manifest_entry)?;
            let Some(impl_addr) =
                extract_eip1167_clone_target(observed_module_code.original_byte_slice())
            else {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "EIP-1167 clone Safe module {} bytecode is not a valid 45-byte minimal proxy (E7106)",
                    config.allowed_module_address
                )));
            };
            verify_resolved_module_impl(
                live_state,
                config.allowed_module_address,
                manifest_entry.implementation,
                impl_addr,
                manifest_impl_hash,
            )?;
        }
        other_kind => {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "Safe Path B module {} uses unsupported proxy_kind {other_kind:?} (E7106)",
                config.allowed_module_address
            )));
        }
    }

    if config.verify_guard_v2_live_codehash {
        verify_live_guard_v2_codehash(live_state, config.required_guard_v2_address)?;
    }
    Ok(())
}

fn require_proxy_impl_codehash_pins(
    config: &SafePinnedModuleConfig,
    manifest_entry: &hpm_registry::VerifiedContract,
) -> Result<(B256, B256), GuardianError> {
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
    Ok((manifest_impl_hash, config_impl_hash))
}

fn verify_resolved_module_impl<S: SimStateRead>(
    live_state: &S,
    module_address: Address,
    expected_impl_addr: Option<Address>,
    live_impl_addr: Address,
    expected_impl_hash: B256,
) -> Result<(), GuardianError> {
    if live_impl_addr.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "proxy Safe module {module_address} resolved zero live implementation address (E7106)"
        )));
    }
    if let Some(pinned_addr) = expected_impl_addr
        && live_impl_addr != pinned_addr
    {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "proxy Safe module {module_address} live implementation {live_impl_addr} != pinned {pinned_addr} (E7106)"
        )));
    }
    let live_impl_hash = read_live_runtime_codehash(live_state, live_impl_addr)?;
    if live_impl_hash != expected_impl_hash {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "proxy Safe module {module_address} live implementation {live_impl_addr} codehash {live_impl_hash} != pinned {expected_impl_hash} (E7106)"
        )));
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

fn read_live_runtime_codehash_and_bytes<S: SimStateRead>(
    live_state: &S,
    address: Address,
) -> Result<(B256, SimBytecode), GuardianError> {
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
    if bytecode.is_empty() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "contract {address} resolved empty runtime bytecode (E7106)"
        )));
    }
    let computed = bytecode.code_hash();
    if computed != code_hash {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "contract {address} live bytecode keccak {computed} != account code_hash {code_hash} (E7106)"
        )));
    }
    Ok((computed, bytecode))
}

fn read_live_runtime_codehash<S: SimStateRead>(
    live_state: &S,
    address: Address,
) -> Result<B256, GuardianError> {
    let (hash, _) = read_live_runtime_codehash_and_bytes(live_state, address)?;
    Ok(hash)
}

// ============================================================================
// Sealed Code-Pin & EIP-7702 Delegate Revalidation (`C2-07`)
// ============================================================================

/// Maximum verified `(ExecutableId, code_pins_digest)` entries retained per immutable canonical
/// pin (`C2-07`).
const MAX_CACHED_VERIFIED_PLANS_PER_PIN: usize = 256;

/// Maximum verified per-address codehash, bytecode digest, and static view target entries
/// retained per immutable canonical pin (`C2-07`).
const MAX_CACHED_VERIFIED_ENTRIES_PER_PIN: usize = 1_024;

/// Cache key for static view target resolution: `(target, fn_selector, arg_selector_or_zero)`.
type ViewTargetKey = (Address, [u8; 4], [u8; 4]);

/// Strictly immutable canonical block pin key eligible for single-pin code verification caching.
///
/// Preconfirmation pins (`preconf_index.is_some()`) and pins with a zero `canonical_block_hash`
/// or zero `canonical_state_root` are NEVER cacheable (`C2-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CanonicalPinKey {
    chain: Chain,
    canonical_block_number: u64,
    canonical_block_hash: B256,
    canonical_state_root: B256,
}

impl CanonicalPinKey {
    fn from_overlay_pin(pin: &OverlayPin) -> Option<Self> {
        if pin.preconf_index.is_some()
            || pin.canonical_block_hash.is_zero()
            || pin.canonical_state_root.is_zero()
        {
            return None;
        }
        Some(Self {
            chain: pin.chain,
            canonical_block_number: pin.canonical_block_number,
            canonical_block_hash: pin.canonical_block_hash,
            canonical_state_root: pin.canonical_state_root,
        })
    }
}

/// Bounded single-pin code-pin verification cache owned by [`GuardianDaemon`] (`C2-07`).
///
/// Security invariants:
/// 1. Active ONLY for immutable canonical pins (`preconf_index.is_none() &&
///    !canonical_block_hash.is_zero() && !canonical_state_root.is_zero()`).
/// 2. Cleared immediately whenever the active pin changes or a non-canonical pin arrives.
/// 3. Never caches failed verifications (entries are committed strictly after `Ok(())`).
/// 4. Verified plan keys bind `(exe.id, hash_sealed_code_pins(&exe.code_pins))`, preventing a
///    mutated executable reusing an `ExecutableId` from hitting an untampered cache entry.
/// 5. Bounded to `<= 256` plans and `<= 1,024` per-pin address/digest/view entries.
#[derive(Debug, Default)]
struct PinCodeVerificationCache {
    active_pin: Option<CanonicalPinKey>,
    verified_plans: BTreeSet<(ExecutableId, B256)>,
    verified_addr_codehash: BTreeMap<Address, B256>,
    verified_codehashes: BTreeSet<B256>,
    verified_view_targets: BTreeMap<ViewTargetKey, Address>,
}

impl PinCodeVerificationCache {
    fn clear(&mut self) {
        self.active_pin = None;
        self.verified_plans.clear();
        self.verified_addr_codehash.clear();
        self.verified_codehashes.clear();
        self.verified_view_targets.clear();
    }

    fn prepare_for_pin(&mut self, pin: &OverlayPin) -> Option<CanonicalPinKey> {
        let Some(key) = CanonicalPinKey::from_overlay_pin(pin) else {
            self.clear();
            return None;
        };
        if self.active_pin != Some(key) {
            self.clear();
            self.active_pin = Some(key);
        }
        Some(key)
    }

    fn commit_verified(
        &mut self,
        pin_key: CanonicalPinKey,
        plan_key: (ExecutableId, B256),
        facts: VerifiedPinFacts,
    ) {
        if self.active_pin != Some(pin_key) {
            return;
        }
        if self.verified_plans.len() < MAX_CACHED_VERIFIED_PLANS_PER_PIN {
            self.verified_plans.insert(plan_key);
        }
        for (addr, hash) in facts.addr_codehash {
            if self.verified_addr_codehash.len() >= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN {
                break;
            }
            self.verified_addr_codehash.insert(addr, hash);
        }
        for hash in facts.codehashes {
            if self.verified_codehashes.len() >= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN {
                break;
            }
            self.verified_codehashes.insert(hash);
        }
        for (view_key, addr) in facts.view_targets {
            if self.verified_view_targets.len() >= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN {
                break;
            }
            self.verified_view_targets.insert(view_key, addr);
        }
    }
}

struct VerifiedPinFacts {
    addr_codehash: BTreeMap<Address, B256>,
    codehashes: BTreeSet<B256>,
    view_targets: BTreeMap<ViewTargetKey, Address>,
}

fn feed_opt_address(hasher: &mut Keccak256, addr: Option<Address>) {
    match addr {
        Some(a) => {
            hasher.update([1u8]);
            hasher.update(a.as_slice());
        }
        None => hasher.update([0u8]),
    }
}

fn feed_opt_b256(hasher: &mut Keccak256, value: Option<B256>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            hasher.update(v.as_slice());
        }
        None => hasher.update([0u8]),
    }
}

/// Zero-allocation domain-tagged `keccak256` commitment over every field of `pins`.
fn hash_sealed_code_pins(pins: &[SealedCodePin]) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update(b"hpm.guardian.sealed_code_pins.v1");
    hasher.update(u64::try_from(pins.len()).unwrap_or(u64::MAX).to_be_bytes());
    for pin in pins {
        hasher.update(pin.address.as_slice());
        hasher.update(pin.expected_runtime_codehash.as_slice());
        hasher.update(
            u64::try_from(pin.invoked_selectors.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        for sel in &pin.invoked_selectors {
            hasher.update(sel);
        }
        match &pin.proxy {
            SealedProxyExpectation::None => hasher.update([0u8]),
            SealedProxyExpectation::Eip1967 {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                hasher.update([1u8]);
                feed_opt_address(&mut hasher, *expected_impl_address);
                hasher.update(expected_impl_codehash.as_slice());
            }
            SealedProxyExpectation::Eip1967Beacon {
                expected_beacon_address,
                expected_beacon_codehash,
                expected_impl_address,
                expected_impl_codehash,
            } => {
                hasher.update([2u8]);
                feed_opt_address(&mut hasher, *expected_beacon_address);
                feed_opt_b256(&mut hasher, *expected_beacon_codehash);
                feed_opt_address(&mut hasher, *expected_impl_address);
                hasher.update(expected_impl_codehash.as_slice());
            }
            SealedProxyExpectation::Eip1167Clone {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                hasher.update([3u8]);
                feed_opt_address(&mut hasher, *expected_impl_address);
                hasher.update(expected_impl_codehash.as_slice());
            }
            SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
                hasher.update([4u8]);
                hasher.update(
                    u64::try_from(selector_facets.len())
                        .unwrap_or(u64::MAX)
                        .to_be_bytes(),
                );
                for facet in selector_facets {
                    hasher.update(facet.selector);
                    hasher.update(facet.expected_facet_address.as_slice());
                    hasher.update(facet.expected_facet_codehash.as_slice());
                }
            }
            SealedProxyExpectation::CompoundMTokenDelegator {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                hasher.update([5u8]);
                feed_opt_address(&mut hasher, *expected_impl_address);
                hasher.update(expected_impl_codehash.as_slice());
            }
            SealedProxyExpectation::CompoundUnitroller {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                hasher.update([6u8]);
                feed_opt_address(&mut hasher, *expected_impl_address);
                hasher.update(expected_impl_codehash.as_slice());
            }
            SealedProxyExpectation::Eip7702DelegatedEoa {
                expected_delegate_address,
                expected_delegate_codehash,
            } => {
                hasher.update([7u8]);
                hasher.update(expected_delegate_address.as_slice());
                hasher.update(expected_delegate_codehash.as_slice());
            }
        }
    }
    hasher.finalize()
}

/// Reusable per-trigger verifier for sealed `code_pins` that lazily creates at most ONE
/// [`Evm2ReplaySession`] across all Diamond/Beacon/Compound/Unitroller static view calls and
/// deduplicates `(Address -> B256)`, `B256` bytecode `keccak256` checks, and static view targets.
struct SealedPinVerifier<'a, S: SimStateRead> {
    live_state: &'a S,
    chain: Chain,
    shared_cache: Option<&'a PinCodeVerificationCache>,
    view_session: Option<Evm2ReplaySession<'a, S>>,
    local_addr_codehash: BTreeMap<Address, B256>,
    local_codehashes: BTreeSet<B256>,
    local_view_targets: BTreeMap<ViewTargetKey, Address>,
}

impl<'a, S: SimStateRead> SealedPinVerifier<'a, S> {
    const fn new(
        live_state: &'a S,
        chain: Chain,
        shared_cache: Option<&'a PinCodeVerificationCache>,
    ) -> Self {
        Self {
            live_state,
            chain,
            shared_cache,
            view_session: None,
            local_addr_codehash: BTreeMap::new(),
            local_codehashes: BTreeSet::new(),
            local_view_targets: BTreeMap::new(),
        }
    }

    fn verify_executable(&mut self, exe: &SealedExecutable) -> Result<(), GuardianError> {
        for pin in &exe.code_pins {
            self.verify_single_pin(pin)?;
        }
        Ok(())
    }

    fn is_codehash_verified(&self, code_hash: B256) -> bool {
        self.local_codehashes.contains(&code_hash)
            || self
                .shared_cache
                .is_some_and(|cache| cache.verified_codehashes.contains(&code_hash))
    }

    fn cached_addr_codehash(&self, address: Address) -> Option<B256> {
        self.local_addr_codehash.get(&address).copied().or_else(|| {
            self.shared_cache
                .and_then(|cache| cache.verified_addr_codehash.get(&address).copied())
        })
    }

    fn cached_view_target(&self, key: ViewTargetKey) -> Option<Address> {
        self.local_view_targets.get(&key).copied().or_else(|| {
            self.shared_cache
                .and_then(|cache| cache.verified_view_targets.get(&key).copied())
        })
    }

    fn read_pin_target_codehash(&mut self, address: Address) -> Result<B256, GuardianError> {
        if let Some(hash) = self.cached_addr_codehash(address) {
            return Ok(hash);
        }
        let Some(account) = self.live_state.basic_account(address)? else {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                address,
                detail: "sealed code pin target has no deployed account in bound replay state"
                    .to_owned(),
            }));
        };
        let live_code_hash = account.normalized_code_hash();
        if is_empty_or_zero_codehash(live_code_hash) {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                address,
                detail: "sealed code pin target has empty runtime code in bound replay state"
                    .to_owned(),
            }));
        }
        if !self.is_codehash_verified(live_code_hash) {
            let live_bytecode = self.live_state.code_by_hash(live_code_hash)?;
            let computed_hash = live_bytecode.code_hash();
            if computed_hash != live_code_hash {
                return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E3031,
                    address,
                    detail: format!(
                        "sealed runtime codehash drifted: live={computed_hash}, expected={live_code_hash}"
                    ),
                }));
            }
            self.local_codehashes.insert(live_code_hash);
        }
        self.local_addr_codehash.insert(address, live_code_hash);
        Ok(live_code_hash)
    }

    fn read_live_runtime_codehash(&mut self, address: Address) -> Result<B256, GuardianError> {
        if let Some(hash) = self.cached_addr_codehash(address) {
            return Ok(hash);
        }
        let account = self
            .live_state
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
        if !self.is_codehash_verified(code_hash) {
            let bytecode = self.live_state.code_by_hash(code_hash).map_err(|err| {
                GuardianError::SafeModuleOrGuardPolicy(format!(
                    "failed reading live bytecode for {address} (codehash {code_hash}): {err} (E7106)"
                ))
            })?;
            if bytecode.is_empty() {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "contract {address} resolved empty runtime bytecode (E7106)"
                )));
            }
            let computed = bytecode.code_hash();
            if computed != code_hash {
                return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                    "contract {address} live bytecode keccak {computed} != account code_hash {code_hash} (E7106)"
                )));
            }
            self.local_codehashes.insert(code_hash);
        }
        self.local_addr_codehash.insert(address, code_hash);
        Ok(code_hash)
    }

    fn static_call_returns_address(
        &mut self,
        target: Address,
        fn_selector: [u8; 4],
        arg_selector: [u8; 4],
        calldata: &[u8],
        context: &str,
    ) -> Result<Address, GuardianError> {
        let cache_key = (target, fn_selector, arg_selector);
        if let Some(addr) = self.cached_view_target(cache_key) {
            return Ok(addr);
        }
        if self.view_session.is_none() {
            let view_sim = build_view_chain_simulator_for_chain(self.chain)?;
            self.view_session = Some(Evm2ReplaySession::new(view_sim, self.live_state));
        }
        let Some(session) = self.view_session.as_mut() else {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "static view session unavailable for {context} on {target} (E7106)"
            )));
        };
        let output = session.static_view_bytes(target, calldata).map_err(|err| {
            GuardianError::SafeModuleOrGuardPolicy(format!(
                "static view call failed for {context} on {target}: {err} (E7106)"
            ))
        })?;
        if output.len() != 32 {
            return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
                "static view call for {context} on {target} returned {} bytes (expected 32; E7106)",
                output.len()
            )));
        }
        let word = U256::from_be_slice(output.as_ref());
        let addr = address_from_storage_word(word, context)?;
        self.local_view_targets.insert(cache_key, addr);
        Ok(addr)
    }

    fn verify_impl_target(
        &mut self,
        proxy_address: Address,
        expected_impl_address: Option<Address>,
        live_impl_address: Address,
        expected_impl_codehash: B256,
    ) -> Result<(), GuardianError> {
        if live_impl_address.is_zero() || is_empty_or_zero_codehash(expected_impl_codehash) {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: proxy_address,
                detail: "proxy resolved zero live implementation or empty expected impl codehash"
                    .to_owned(),
            }));
        }
        if let Some(exp_addr) = expected_impl_address
            && live_impl_address != exp_addr
        {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: proxy_address,
                detail: format!(
                    "proxy implementation address drifted: live={live_impl_address}, expected={exp_addr}"
                ),
            }));
        }
        let live_impl_hash = self
            .read_live_runtime_codehash(live_impl_address)
            .map_err(|err| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: live_impl_address,
                detail: err.to_string(),
            })?;
        if live_impl_hash != expected_impl_codehash {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: live_impl_address,
                detail: format!(
                    "proxy implementation codehash drifted: live={live_impl_hash}, expected={expected_impl_codehash}"
                ),
            }));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive verification of all 8 SealedProxyExpectation variants against live replay state"
    )]
    fn verify_single_pin(&mut self, pin: &SealedCodePin) -> Result<(), GuardianError> {
        if pin.address.is_zero() || is_empty_or_zero_codehash(pin.expected_runtime_codehash) {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                address: pin.address,
                detail: "sealed code pin has zero address or empty expected_runtime_codehash"
                    .to_owned(),
            }));
        }

        // Only EIP-1167 minimal clones and EIP-7702 delegated EOAs inspect the raw bytecode of
        // `pin.address` directly; all other 6 variants only need its verified runtime codehash.
        if matches!(
            pin.proxy,
            SealedProxyExpectation::Eip1167Clone { .. }
                | SealedProxyExpectation::Eip7702DelegatedEoa { .. }
        ) {
            let Some(account) = self.live_state.basic_account(pin.address)? else {
                return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E3031,
                    address: pin.address,
                    detail: "sealed code pin target has no deployed account in bound replay state"
                        .to_owned(),
                }));
            };
            let live_code_hash = account.normalized_code_hash();
            if is_empty_or_zero_codehash(live_code_hash) {
                return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E3031,
                    address: pin.address,
                    detail: "sealed code pin target has empty runtime code in bound replay state"
                        .to_owned(),
                }));
            }
            let live_bytecode = self.live_state.code_by_hash(live_code_hash)?;
            let raw_bytes = live_bytecode.original_byte_slice();
            let computed_hash = live_bytecode.code_hash();
            if computed_hash != live_code_hash || computed_hash != pin.expected_runtime_codehash {
                if matches!(
                    pin.proxy,
                    SealedProxyExpectation::Eip7702DelegatedEoa { .. }
                ) {
                    return Err(GuardianError::Eip7702Unpinned(format!(
                        "EIP-7702 account {} live designator codehash {computed_hash} != sealed {} (E7107)",
                        pin.address, pin.expected_runtime_codehash
                    )));
                }
                return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E3031,
                    address: pin.address,
                    detail: format!(
                        "sealed runtime codehash drifted: live={computed_hash}, expected={}",
                        pin.expected_runtime_codehash
                    ),
                }));
            }
            self.local_codehashes.insert(live_code_hash);
            self.local_addr_codehash.insert(pin.address, live_code_hash);
            return match &pin.proxy {
                SealedProxyExpectation::Eip1167Clone {
                    expected_impl_address,
                    expected_impl_codehash,
                } => {
                    let Some(impl_addr) = extract_eip1167_clone_target(raw_bytes) else {
                        return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                            code: DiagCode::E3032,
                            address: pin.address,
                            detail: "EIP-1167 clone bytecode invalid in bound replay state"
                                .to_owned(),
                        }));
                    };
                    self.verify_impl_target(
                        pin.address,
                        *expected_impl_address,
                        impl_addr,
                        *expected_impl_codehash,
                    )
                }
                SealedProxyExpectation::Eip7702DelegatedEoa {
                    expected_delegate_address,
                    expected_delegate_codehash,
                } => {
                    if is_empty_or_zero_codehash(*expected_delegate_codehash) {
                        return Err(GuardianError::Eip7702Unpinned(format!(
                            "EIP-7702 EOA {} sealed pin has empty expected_delegate_codehash (E7107)",
                            pin.address
                        )));
                    }
                    let verified_designator_hash = verify_eip7702_designator_bytes(
                        pin.address,
                        raw_bytes,
                        *expected_delegate_address,
                    )
                    .map_err(|err| GuardianError::Eip7702Unpinned(format!("{err} (E7107)")))?;
                    let expected_designator_hash =
                        eip7702_designator_codehash(*expected_delegate_address);
                    if verified_designator_hash != expected_designator_hash {
                        return Err(GuardianError::Eip7702Unpinned(format!(
                            "EIP-7702 EOA {} designator hash mismatch (E7107)",
                            pin.address
                        )));
                    }
                    let live_delegate_hash = self
                        .read_live_runtime_codehash(*expected_delegate_address)
                        .map_err(|err| {
                            GuardianError::Eip7702Unpinned(format!(
                                "EIP-7702 delegate {expected_delegate_address} for EOA {} failed live code check: {err} (E7107)",
                                pin.address
                            ))
                        })?;
                    if live_delegate_hash != *expected_delegate_codehash {
                        return Err(GuardianError::Eip7702Unpinned(format!(
                            "EIP-7702 delegate {expected_delegate_address} for EOA {} runtime codehash {live_delegate_hash} != pinned {expected_delegate_codehash} (E7107)",
                            pin.address
                        )));
                    }
                    Ok(())
                }
                _ => Ok(()),
            };
        }

        let live_code_hash = self.read_pin_target_codehash(pin.address)?;
        if live_code_hash != pin.expected_runtime_codehash {
            return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                address: pin.address,
                detail: format!(
                    "sealed runtime codehash drifted: live={live_code_hash}, expected={}",
                    pin.expected_runtime_codehash
                ),
            }));
        }

        match &pin.proxy {
            SealedProxyExpectation::Eip1967 {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                let word = self.live_state.storage_at(
                    pin.address,
                    U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
                )?;
                let impl_addr = address_from_storage_word(word, "EIP-1967 implementation")?;
                self.verify_impl_target(
                    pin.address,
                    *expected_impl_address,
                    impl_addr,
                    *expected_impl_codehash,
                )
            }
            SealedProxyExpectation::Eip1967Beacon {
                expected_beacon_address,
                expected_beacon_codehash,
                expected_impl_address,
                expected_impl_codehash,
            } => {
                let Some(exp_beacon) = *expected_beacon_address else {
                    return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: "EIP-1967 beacon pin is missing expected_beacon_address".to_owned(),
                    }));
                };
                let word = self
                    .live_state
                    .storage_at(pin.address, U256::from_be_bytes(EIP1967_BEACON_SLOT.0))?;
                let live_beacon = address_from_storage_word(word, "EIP-1967 beacon")?;
                if live_beacon != exp_beacon {
                    return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: format!(
                            "EIP-1967 beacon drifted: live={live_beacon}, expected={exp_beacon}"
                        ),
                    }));
                }
                if let Some(exp_beacon_hash) = *expected_beacon_codehash {
                    let live_beacon_hash =
                        self.read_live_runtime_codehash(live_beacon)
                            .map_err(|err| RegistryError::VerificationFailed {
                                code: DiagCode::E3032,
                                address: live_beacon,
                                detail: err.to_string(),
                            })?;
                    if live_beacon_hash != exp_beacon_hash {
                        return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                            code: DiagCode::E3032,
                            address: live_beacon,
                            detail: format!(
                                "EIP-1967 beacon codehash drifted: live={live_beacon_hash}, expected={exp_beacon_hash}"
                            ),
                        }));
                    }
                }
                let impl_addr = self
                    .static_call_returns_address(
                        live_beacon,
                        IMPLEMENTATION_SELECTOR,
                        [0u8; 4],
                        &IMPLEMENTATION_SELECTOR,
                        "EIP-1967 beacon implementation()",
                    )
                    .map_err(|err| RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: live_beacon,
                        detail: err.to_string(),
                    })?;
                self.verify_impl_target(
                    pin.address,
                    *expected_impl_address,
                    impl_addr,
                    *expected_impl_codehash,
                )
            }
            SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
                for facet_pin in selector_facets {
                    let mut calldata = [0u8; 36];
                    if let Some(dst) = calldata.get_mut(0..4) {
                        dst.copy_from_slice(&FACET_ADDRESS_SELECTOR);
                    }
                    if let Some(dst) = calldata.get_mut(4..8) {
                        dst.copy_from_slice(&facet_pin.selector);
                    }
                    let live_facet = self
                        .static_call_returns_address(
                            pin.address,
                            FACET_ADDRESS_SELECTOR,
                            facet_pin.selector,
                            &calldata,
                            "EIP-2535 facetAddress(bytes4)",
                        )
                        .map_err(|err| RegistryError::VerificationFailed {
                            code: DiagCode::E3032,
                            address: pin.address,
                            detail: err.to_string(),
                        })?;
                    self.verify_impl_target(
                        pin.address,
                        Some(facet_pin.expected_facet_address),
                        live_facet,
                        facet_pin.expected_facet_codehash,
                    )?;
                }
                Ok(())
            }
            SealedProxyExpectation::CompoundMTokenDelegator {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                let impl_addr = self
                    .static_call_returns_address(
                        pin.address,
                        IMPLEMENTATION_SELECTOR,
                        [0u8; 4],
                        &IMPLEMENTATION_SELECTOR,
                        "Compound MErc20Delegator implementation()",
                    )
                    .map_err(|err| RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: err.to_string(),
                    })?;
                self.verify_impl_target(
                    pin.address,
                    *expected_impl_address,
                    impl_addr,
                    *expected_impl_codehash,
                )
            }
            SealedProxyExpectation::CompoundUnitroller {
                expected_impl_address,
                expected_impl_codehash,
            } => {
                let slot_word = self.live_state.storage_at(
                    pin.address,
                    U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
                )?;
                let slot_impl =
                    address_from_storage_word(slot_word, "Compound Unitroller slot 2 impl")?;
                let view_impl = self
                    .static_call_returns_address(
                        pin.address,
                        COMPTROLLER_IMPL_SELECTOR,
                        [0u8; 4],
                        &COMPTROLLER_IMPL_SELECTOR,
                        "Compound Unitroller comptrollerImplementation()",
                    )
                    .map_err(|err| RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: err.to_string(),
                    })?;
                if slot_impl != view_impl {
                    return Err(GuardianError::Registry(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: format!(
                            "Unitroller slot 2 ({slot_impl}) disagrees with comptrollerImplementation() ({view_impl})"
                        ),
                    }));
                }
                self.verify_impl_target(
                    pin.address,
                    *expected_impl_address,
                    view_impl,
                    *expected_impl_codehash,
                )
            }
            SealedProxyExpectation::None
            | SealedProxyExpectation::Eip1167Clone { .. }
            | SealedProxyExpectation::Eip7702DelegatedEoa { .. } => Ok(()),
        }
    }
    fn into_verified_facts(self) -> VerifiedPinFacts {
        VerifiedPinFacts {
            addr_codehash: self.local_addr_codehash,
            codehashes: self.local_codehashes,
            view_targets: self.local_view_targets,
        }
    }
}

fn verify_sealed_code_pins_with_cache<S: SimStateRead>(
    live_state: &S,
    pin: &OverlayPin,
    chain: Chain,
    exe: &SealedExecutable,
    cache: &mut PinCodeVerificationCache,
) -> Result<(), GuardianError> {
    if let Some(pin_key) = cache.prepare_for_pin(pin) {
        let plan_key = (exe.id, hash_sealed_code_pins(&exe.code_pins));
        if cache.verified_plans.contains(&plan_key) {
            return Ok(());
        }
        let mut verifier = SealedPinVerifier::new(live_state, chain, Some(cache));
        verifier.verify_executable(exe)?;
        let facts = verifier.into_verified_facts();
        cache.commit_verified(pin_key, plan_key, facts);
        Ok(())
    } else {
        let mut verifier = SealedPinVerifier::new(live_state, chain, None);
        verifier.verify_executable(exe)
    }
}

fn verify_eip7702_designator_and_delegate_runtime<S: SimStateRead>(
    live_state: &S,
    eoa_address: Address,
    designator_bytes: &[u8],
    expected_delegate_address: Address,
    expected_delegate_codehash: B256,
) -> Result<(), GuardianError> {
    if is_empty_or_zero_codehash(expected_delegate_codehash) {
        return Err(GuardianError::Eip7702Unpinned(format!(
            "EIP-7702 EOA {eoa_address} sealed pin has empty expected_delegate_codehash (E7107)"
        )));
    }
    let verified_designator_hash =
        verify_eip7702_designator_bytes(eoa_address, designator_bytes, expected_delegate_address)
            .map_err(|err| GuardianError::Eip7702Unpinned(format!("{err} (E7107)")))?;
    let expected_designator_hash = eip7702_designator_codehash(expected_delegate_address);
    if verified_designator_hash != expected_designator_hash {
        return Err(GuardianError::Eip7702Unpinned(format!(
            "EIP-7702 EOA {eoa_address} designator hash mismatch (E7107)"
        )));
    }
    // `C2-07`: Also verify the LIVE runtime bytecode of the resolved delegate contract itself!
    let live_delegate_hash =
        read_live_runtime_codehash(live_state, expected_delegate_address).map_err(|err| {
            GuardianError::Eip7702Unpinned(format!(
                "EIP-7702 delegate {expected_delegate_address} for EOA {eoa_address} failed live code check: {err} (E7107)"
            ))
        })?;
    if live_delegate_hash != expected_delegate_codehash {
        return Err(GuardianError::Eip7702Unpinned(format!(
            "EIP-7702 delegate {expected_delegate_address} for EOA {eoa_address} runtime codehash {live_delegate_hash} != pinned {expected_delegate_codehash} (E7107)"
        )));
    }
    Ok(())
}

fn verify_sender_not_unpinned_eip7702<S: SimStateRead>(
    live_state: &S,
    sender: Address,
    exe: &SealedExecutable,
) -> Result<(), GuardianError> {
    let Some(acc) = live_state.basic_account(sender)? else {
        return Ok(());
    };
    let code_hash = acc.normalized_code_hash();
    if code_hash == KECCAK256_EMPTY {
        return Ok(());
    }
    let code = live_state.code_by_hash(code_hash)?;
    let raw = code.original_byte_slice();
    if raw.starts_with(&EIP7702_DESIGNATOR_PREFIX) {
        let Some(matched_pin) = exe.code_pins.iter().find(|pin| {
            pin.address == sender
                && pin.expected_runtime_codehash == code_hash
                && matches!(
                    pin.proxy,
                    SealedProxyExpectation::Eip7702DelegatedEoa { .. }
                )
        }) else {
            return Err(GuardianError::Eip7702Unpinned(format!(
                "sender EOA {sender} carries unpinned EIP-7702 delegation codehash {code_hash} (E7107)"
            )));
        };
        if let SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            expected_delegate_codehash,
        } = matched_pin.proxy
        {
            verify_eip7702_designator_and_delegate_runtime(
                live_state,
                sender,
                raw,
                expected_delegate_address,
                expected_delegate_codehash,
            )?;
        }
    }
    Ok(())
}

// ============================================================================
// Tier 2 EOA Protocol-Native Calldata Argument Verifier (`C2-06`)
// ============================================================================

fn read_abi_word(args_bytes: &[u8], byte_offset: usize) -> Result<&[u8; 32], GuardianError> {
    let end = byte_offset.checked_add(32).ok_or_else(|| {
        GuardianError::EoaNativeArgRequired("ABI word offset overflow (E7100)".to_owned())
    })?;
    let slice = args_bytes.get(byte_offset..end).ok_or_else(|| {
        GuardianError::EoaNativeArgRequired(format!(
            "EOA calldata length {} too short for ABI word at byte offset {byte_offset} (E7100)",
            args_bytes.len().saturating_add(4)
        ))
    })?;
    slice.try_into().map_err(|_| {
        GuardianError::EoaNativeArgRequired("ABI word slice length != 32 (E7100)".to_owned())
    })
}

fn known_selector_native_arg_offset(
    selector: [u8; 4],
    args_bytes: &[u8],
    path: &str,
) -> Result<Option<usize>, GuardianError> {
    // Uniswap V3 SwapRouter `exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))`
    // Static 8-word inline tuple (256 bytes after 4-byte selector).
    const EXACT_INPUT_SINGLE: [u8; 4] = [0x41, 0x4b, 0xf3, 0x89];
    // Uniswap V3 SwapRouter `exactInput((bytes,address,uint256,uint256,uint256))`
    // Dynamic tuple pointed to by word 0.
    const EXACT_INPUT: [u8; 4] = [0xc0, 0x4b, 0x8d, 0x59];
    // Uniswap V2 / Aerodrome `swapExactTokensForTokens(uint256,uint256,address[],address,uint256)`
    const SWAP_EXACT_TOKENS_FOR_TOKENS: [u8; 4] = [0x38, 0xed, 0x17, 0x39];
    // Uniswap V2 `swapExactTokensForETH(uint256,uint256,address[],address,uint256)`
    const SWAP_EXACT_TOKENS_FOR_ETH: [u8; 4] = [0x18, 0xcb, 0xaf, 0xe5];
    // Uniswap V2 `removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)`
    const REMOVE_LIQUIDITY: [u8; 4] = [0xba, 0xa2, 0xab, 0xde];
    // Uniswap V2 `removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)`
    const REMOVE_LIQUIDITY_ETH: [u8; 4] = [0x02, 0x75, 0x1c, 0xec];

    match selector {
        EXACT_INPUT_SINGLE => {
            let word_idx: Option<usize> = match path {
                "params.tokenIn" | "tokenIn" => Some(0),
                "params.tokenOut" | "tokenOut" => Some(1),
                "params.fee" | "fee" => Some(2),
                "params.recipient" | "recipient" => Some(3),
                "params.deadline" | "deadline" => Some(4),
                "params.amountIn" | "amountIn" => Some(5),
                "params.amountOutMinimum" | "amountOutMinimum" | "minAmountOut" => Some(6),
                "params.sqrtPriceLimitX96" | "sqrtPriceLimitX96" => Some(7),
                _ => None,
            };
            Ok(word_idx.and_then(|idx| idx.checked_mul(32)))
        }
        EXACT_INPUT => {
            let inner_idx: Option<usize> = match path {
                "params.recipient" | "recipient" => Some(1),
                "params.deadline" | "deadline" => Some(2),
                "params.amountIn" | "amountIn" => Some(3),
                "params.amountOutMinimum" | "amountOutMinimum" | "minAmountOut" => Some(4),
                _ => None,
            };
            let Some(idx) = inner_idx else {
                return Ok(None);
            };
            let head_word = read_abi_word(args_bytes, 0)?;
            let base = usize::try_from(U256::from_be_slice(head_word)).map_err(|_| {
                GuardianError::EoaNativeArgRequired(
                    "dynamic tuple offset overflow in exactInput calldata (E7100)".to_owned(),
                )
            })?;
            if !base.is_multiple_of(32) {
                return Err(GuardianError::EoaNativeArgRequired(
                    "non-aligned dynamic tuple offset in exactInput calldata (E7100)".to_owned(),
                ));
            }
            let rel = idx.checked_mul(32).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired("ABI field offset overflow (E7100)".to_owned())
            })?;
            let abs = base.checked_add(rel).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired("ABI offset overflow (E7100)".to_owned())
            })?;
            Ok(Some(abs))
        }
        SWAP_EXACT_TOKENS_FOR_TOKENS | SWAP_EXACT_TOKENS_FOR_ETH => {
            let word_idx: Option<usize> = match path {
                "amountIn" => Some(0),
                "amountOutMin" | "minAmountOut" | "amountOutMinimum" => Some(1),
                "to" | "recipient" => Some(3),
                "deadline" => Some(4),
                _ => None,
            };
            Ok(word_idx.and_then(|idx| idx.checked_mul(32)))
        }
        REMOVE_LIQUIDITY => {
            let word_idx: Option<usize> = match path {
                "liquidity" => Some(2),
                "amountAMin" => Some(3),
                "amountBMin" => Some(4),
                "to" | "recipient" => Some(5),
                "deadline" => Some(6),
                _ => None,
            };
            Ok(word_idx.and_then(|idx| idx.checked_mul(32)))
        }
        REMOVE_LIQUIDITY_ETH => {
            let word_idx: Option<usize> = match path {
                "liquidity" => Some(1),
                "amountTokenMin" => Some(2),
                "amountETHMin" => Some(3),
                "to" | "recipient" => Some(4),
                "deadline" => Some(5),
                _ => None,
            };
            Ok(word_idx.and_then(|idx| idx.checked_mul(32)))
        }
        _ => Ok(None),
    }
}

fn resolve_native_arg_word<'a>(
    selector: [u8; 4],
    args_bytes: &'a [u8],
    path: &ArgPath,
) -> Result<&'a [u8; 32], GuardianError> {
    let mut indices = [0usize; 2];
    let mut count: usize = 0;
    for step in path.steps() {
        if let ArgStep::Index(idx) = step {
            let idx_usize = usize::try_from(idx).map_err(|_| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg index {idx} in path `{path}` overflows usize (E7100)"
                ))
            })?;
            if let Some(slot) = indices.get_mut(count) {
                *slot = idx_usize;
            }
            count = count.saturating_add(1);
        }
    }

    match count {
        1 => {
            let [word_idx, _] = indices;
            let offset = word_idx.checked_mul(32).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg word offset overflow for `{path}` (E7100)"
                ))
            })?;
            read_abi_word(args_bytes, offset)
        }
        2 => {
            let [head_word_idx, inner_word_idx] = indices;
            let head_offset = head_word_idx.checked_mul(32).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg dynamic head offset overflow for `{path}` (E7100)"
                ))
            })?;
            let head_word = read_abi_word(args_bytes, head_offset)?;
            let base = usize::try_from(U256::from_be_slice(head_word)).map_err(|_| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg dynamic pointer overflow for `{path}` (E7100)"
                ))
            })?;
            if !base.is_multiple_of(32) {
                return Err(GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg dynamic pointer {base} for `{path}` is not 32-byte aligned (E7100)"
                )));
            }
            let rel = inner_word_idx.checked_mul(32).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg inner field offset overflow for `{path}` (E7100)"
                ))
            })?;
            let abs = base.checked_add(rel).ok_or_else(|| {
                GuardianError::EoaNativeArgRequired(format!(
                    "NativeArg combined offset overflow for `{path}` (E7100)"
                ))
            })?;
            read_abi_word(args_bytes, abs)
        }
        0 => known_selector_native_arg_offset(selector, args_bytes, path.as_str())?.map_or_else(
            || {
                Err(GuardianError::EoaNativeArgRequired(format!(
                    "cannot verify NativeArg path `{path}` against selector 0x{} without explicit ABI word index or known protocol ABI layout (E7100)",
                    hex::encode(selector)
                )))
            },
            |offset| read_abi_word(args_bytes, offset),
        ),
        _ => Err(GuardianError::EoaNativeArgRequired(format!(
            "unsupported multi-level NativeArg index path `{path}` (E7100)"
        ))),
    }
}

/// Verifies a Tier 2 EOA exit against protocol-native `NativeArg` bounds (`C2-06`).
///
/// Decodes `outer_tx.data` (`ADR-029 §3`, `ADR-030 §3`), failing closed with [`DiagCode::E7100`]
/// on any exit lacking verified calldata bounds.
///
/// Requires ALL THREE protocol-native bounds (`MinReceived`, `Recipient`, and `Deadline`) encoded
/// directly in `outer_tx.data` (or `msg.sender` matching `outer_tx.from == expected_holder` for
/// protocols that pay `msg.sender` directly), rejecting selector-only or mismatched calldata.
///
/// # Errors
///
/// Returns [`GuardianError::EoaNativeArgRequired`] (`E7100`) if the executable is not an EOA
/// transaction from `expected_holder`, has selector-only or unaligned calldata, lacks a verified
/// non-zero `MinReceived`, `Recipient`, or `Deadline` bound in `outer_tx.data`, or encodes a
/// mismatched recipient, lowered `min_out`, or mismatched deadline.
#[expect(
    clippy::too_many_lines,
    reason = "validates EOA envelope, alignment, and all three mandatory calldata NativeArg bounds"
)]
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

    // `C2-06`: Reject selector-only or non-ABI-aligned calldata before inspecting bounds.
    let raw_data = tx.data.as_ref();
    let Some(selector) = call_selector(raw_data) else {
        return Err(GuardianError::EoaNativeArgRequired(
            "EOA calldata is shorter than 4-byte function selector (E7100)".to_owned(),
        ));
    };
    let args_bytes = raw_data.get(4..).unwrap_or(&[]);
    if args_bytes.len() < 32 || !args_bytes.len().is_multiple_of(32) {
        return Err(GuardianError::EoaNativeArgRequired(format!(
            "EOA calldata length {} cannot carry ABI-encoded NativeArg parameters (E7100)",
            raw_data.len()
        )));
    }

    let mut has_native_min_received = false;
    let mut has_native_recipient = false;
    let mut has_native_deadline = false;

    for step_bound in &exe.bounds {
        match &step_bound.bound {
            BoundKind::MinReceived { amount, .. } => {
                let EnforcementMode::NativeArg { call, path } = &step_bound.mode else {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA MinReceived bound enforced via {:?} instead of protocol-native NativeArg (E7100)",
                        step_bound.mode
                    )));
                };
                if *call != 0 {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg MinReceived references call {call} != 0 (E7100)"
                    )));
                }
                if amount.is_zero() {
                    return Err(GuardianError::EoaNativeArgRequired(
                        "EOA NativeArg MinReceived bound must be strictly > 0 (non-vacuous; E7100)"
                            .to_owned(),
                    ));
                }
                let word = resolve_native_arg_word(selector, args_bytes, path)?;
                let encoded_min_out = U256::from_be_slice(word);
                if encoded_min_out < *amount {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA calldata NativeArg `{path}` min_amount_out {encoded_min_out} < declared MinReceived {amount} (E7100)"
                    )));
                }
                has_native_min_received = true;
            }
            BoundKind::MaxSpent { amount, .. } => match &step_bound.mode {
                EnforcementMode::NativeArg { call, path } => {
                    if *call != 0 {
                        return Err(GuardianError::EoaNativeArgRequired(format!(
                            "EOA NativeArg MaxSpent references call {call} != 0 (E7100)"
                        )));
                    }
                    let word = resolve_native_arg_word(selector, args_bytes, path)?;
                    let encoded_spend = U256::from_be_slice(word);
                    if encoded_spend > *amount {
                        return Err(GuardianError::EoaNativeArgRequired(format!(
                            "EOA calldata NativeArg `{path}` spend {encoded_spend} > declared MaxSpent {amount} (E7100)"
                        )));
                    }
                }
                EnforcementMode::Allowance { .. } => {}
                other => {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA MaxSpent bound enforced via {other:?} instead of NativeArg/Allowance (E7100)"
                    )));
                }
            },
            BoundKind::Recipient { address } => {
                let EnforcementMode::NativeArg { call, path } = &step_bound.mode else {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA Recipient bound enforced via {:?} instead of NativeArg (E7100)",
                        step_bound.mode
                    )));
                };
                if *call != 0 {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Recipient references call {call} != 0 (E7100)"
                    )));
                }
                if *address != expected_holder {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Recipient {address} != holder {expected_holder} (E7100)"
                    )));
                }
                if path.as_str() == "msg.sender" {
                    if tx.from != *address {
                        return Err(GuardianError::EoaNativeArgRequired(format!(
                            "EOA msg.sender recipient {address} != tx.from {} (E7100)",
                            tx.from
                        )));
                    }
                } else {
                    let word = resolve_native_arg_word(selector, args_bytes, path)?;
                    let Some(high) = word.get(0..12) else {
                        return Err(GuardianError::EoaNativeArgRequired(
                            "invalid ABI address word slice (E7100)".to_owned(),
                        ));
                    };
                    if high.iter().any(|&b| b != 0) {
                        return Err(GuardianError::EoaNativeArgRequired(format!(
                            "EOA calldata NativeArg `{path}` recipient has non-zero upper 12 bytes (E7100)"
                        )));
                    }
                    let Some(low) = word.get(12..32) else {
                        return Err(GuardianError::EoaNativeArgRequired(
                            "invalid ABI address low 20 bytes (E7100)".to_owned(),
                        ));
                    };
                    let encoded_recipient = Address::from_slice(low);
                    if encoded_recipient != *address {
                        return Err(GuardianError::EoaNativeArgRequired(format!(
                            "EOA calldata NativeArg `{path}` recipient {encoded_recipient} != declared {address} (E7100)"
                        )));
                    }
                }
                has_native_recipient = true;
            }
            BoundKind::Deadline { unix } => {
                let EnforcementMode::NativeArg { call, path } = &step_bound.mode else {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA Deadline bound enforced via {:?} instead of NativeArg (E7100)",
                        step_bound.mode
                    )));
                };
                if *call != 0 {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Deadline references call {call} != 0 (E7100)"
                    )));
                }
                if *unix != exe.deadline || *unix <= now_unix_secs {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA NativeArg Deadline {unix} invalid or disagrees with sealed deadline {} (E7100)",
                        exe.deadline
                    )));
                }
                let word = resolve_native_arg_word(selector, args_bytes, path)?;
                let encoded_deadline = u64::try_from(U256::from_be_slice(word)).map_err(|_| {
                    GuardianError::EoaNativeArgRequired(format!(
                        "EOA calldata NativeArg `{path}` deadline exceeds u64::MAX (E7100)"
                    ))
                })?;
                if encoded_deadline != *unix {
                    return Err(GuardianError::EoaNativeArgRequired(format!(
                        "EOA calldata NativeArg `{path}` deadline {encoded_deadline} != declared {unix} (E7100)"
                    )));
                }
                has_native_deadline = true;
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
    if !has_native_deadline {
        return Err(GuardianError::EoaNativeArgRequired(
            "EOA exit has no protocol-native NativeArg Deadline bound verified in calldata (E7100)"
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

/// Target builder set for one `eth_cancelBundle` UUID (`C2-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleCancelTarget {
    /// RFC-4122 `replacementUuid` bytes.
    pub replacement_uuid: [u8; 16],
    /// Exact outstanding builder endpoints that must acknowledge cancellation.
    pub builders: Vec<Url>,
}

/// Per-UUID builder acknowledgement breakdown from [`GuardianBroadcaster::cancel_l1_bundle_targets`]
/// (`C2-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleCancelResult {
    /// RFC-4122 `replacementUuid` bytes.
    pub replacement_uuid: [u8; 16],
    /// Builder URLs that explicitly acknowledged `eth_cancelBundle`.
    pub acknowledged_builders: Vec<String>,
    /// Builder URLs that failed or timed out `(endpoint, detail)` and MUST remain persisted.
    pub failed_builders: Vec<(String, String)>,
}

/// Internal per-builder classification for `C2-12` / `C2-13` WAL reconciliation.
struct L1BundleSubmitReport {
    tx_hash: B256,
    accepted_builders: Vec<String>,
    ambiguous_builders: Vec<String>,
    last_error: Option<(String, String)>,
    replacement_uuid: Option<String>,
}

enum RpcPostError {
    ExplicitRejection(String),
    Ambiguous(String),
}

impl RpcPostError {
    fn into_detail(self) -> String {
        match self {
            Self::ExplicitRejection(msg) | Self::Ambiguous(msg) => msg,
        }
    }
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
    l2_batch_capability: [AtomicU8; CHAIN_SLOT_COUNT],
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
            .tcp_nodelay(true)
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
            l2_batch_capability: [const { AtomicU8::new(BATCH_CAPABILITY_UNKNOWN) };
                CHAIN_SLOT_COUNT],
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

    /// Formats a 16-byte UUID into canonical lowercase RFC-4122 hyphenated ASCII bytes on the
    /// stack without heap allocations.
    #[must_use]
    fn format_replacement_uuid_bytes(uuid: [u8; 16]) -> [u8; 36] {
        let mut raw_hex = [0u8; 32];
        let _ = hex::encode_to_slice(uuid, &mut raw_hex);
        let mut out = [b'-'; 36];
        if let (Some(dst), Some(src)) = (out.get_mut(0..8), raw_hex.get(0..8)) {
            dst.copy_from_slice(src);
        }
        if let (Some(dst), Some(src)) = (out.get_mut(9..13), raw_hex.get(8..12)) {
            dst.copy_from_slice(src);
        }
        if let (Some(dst), Some(src)) = (out.get_mut(14..18), raw_hex.get(12..16)) {
            dst.copy_from_slice(src);
        }
        if let (Some(dst), Some(src)) = (out.get_mut(19..23), raw_hex.get(16..20)) {
            dst.copy_from_slice(src);
        }
        if let (Some(dst), Some(src)) = (out.get_mut(24..36), raw_hex.get(20..32)) {
            dst.copy_from_slice(src);
        }
        out
    }

    /// Formats a 16-byte UUID into canonical lowercase RFC-4122 hyphenated form.
    #[must_use]
    pub fn format_replacement_uuid(uuid: [u8; 16]) -> String {
        let bytes = Self::format_replacement_uuid_bytes(uuid);
        String::from_utf8(bytes.to_vec()).unwrap_or_default()
    }

    /// Directly encodes the exact canonical Ethereum L1 PBS JSON-RPC request body (`eth_sendBundle`
    /// or `mev_sendBundle`) into a single pre-sized [`Bytes`] buffer without constructing an
    /// intermediate `serde_json::Value` DOM.
    ///
    /// Byte-for-byte identical to `serde_json::to_vec(&Self::build_l1_bundle_rpc_body(...))`.
    #[must_use]
    pub fn build_l1_bundle_rpc_body_bytes(
        method: L1BuilderMethod,
        ordered_raw_txs: &[&[u8]],
        target_block_number: u64,
        replacement_uuid: Option<[u8; 16]>,
    ) -> Bytes {
        let mut total_raw_bytes: usize = 0;
        for raw in ordered_raw_txs {
            total_raw_bytes = total_raw_bytes.saturating_add(raw.len());
        }
        let capacity = 256usize
            .saturating_add(total_raw_bytes.saturating_mul(2))
            .saturating_add(ordered_raw_txs.len().saturating_mul(32));
        let mut buf = Vec::with_capacity(capacity);
        match method {
            L1BuilderMethod::EthSendBundle => {
                buf.extend_from_slice(
                    br#"{"id":1,"jsonrpc":"2.0","method":"eth_sendBundle","params":[{"blockNumber":"0x"#,
                );
                Self::push_u64_hex_lower(&mut buf, target_block_number);
                buf.extend_from_slice(br#"","canRevert":false,"droppingTxHashes":[],"#);
                if let Some(uuid) = replacement_uuid {
                    buf.extend_from_slice(br#""replacementUuid":""#);
                    let uuid_bytes = Self::format_replacement_uuid_bytes(uuid);
                    buf.extend_from_slice(&uuid_bytes);
                    buf.extend_from_slice(br#"","#);
                }
                buf.extend_from_slice(br#""revertingTxHashes":[],"txs":["#);
                for (idx, raw) in ordered_raw_txs.iter().enumerate() {
                    if idx > 0 {
                        buf.push(b',');
                    }
                    buf.extend_from_slice(br#""0x"#);
                    Self::push_hex_lower(&mut buf, raw);
                    buf.push(b'"');
                }
                buf.extend_from_slice(b"]}]}");
            }
            L1BuilderMethod::MevSendBundle => {
                buf.extend_from_slice(
                    br#"{"id":1,"jsonrpc":"2.0","method":"mev_sendBundle","params":[{"body":["#,
                );
                for (idx, raw) in ordered_raw_txs.iter().enumerate() {
                    if idx > 0 {
                        buf.push(b',');
                    }
                    buf.extend_from_slice(br#"{"canRevert":false,"tx":"0x"#);
                    Self::push_hex_lower(&mut buf, raw);
                    buf.extend_from_slice(br#""}"#);
                }
                buf.extend_from_slice(br#"],"inclusion":{"block":"0x"#);
                Self::push_u64_hex_lower(&mut buf, target_block_number);
                buf.extend_from_slice(br#"","maxBlock":"0x"#);
                Self::push_u64_hex_lower(&mut buf, target_block_number.saturating_add(1));
                buf.extend_from_slice(br#""}"#);
                if let Some(uuid) = replacement_uuid {
                    buf.extend_from_slice(br#","replacementUuid":""#);
                    let uuid_bytes = Self::format_replacement_uuid_bytes(uuid);
                    buf.extend_from_slice(&uuid_bytes);
                    buf.push(b'"');
                }
                buf.extend_from_slice(br#","version":"v0.1"}]}"#);
            }
        }
        Bytes::from(buf)
    }

    /// Directly encodes the exact canonical `eth_cancelBundle` JSON-RPC request body into a single
    /// pre-sized [`Bytes`] buffer without constructing an intermediate `serde_json::Value` DOM.
    #[must_use]
    pub fn build_l1_cancel_rpc_body_bytes(uuid: [u8; 16]) -> Bytes {
        let mut buf = Vec::with_capacity(112);
        buf.extend_from_slice(
            br#"{"id":1,"jsonrpc":"2.0","method":"eth_cancelBundle","params":[{"replacementUuid":""#,
        );
        let uuid_bytes = Self::format_replacement_uuid_bytes(uuid);
        buf.extend_from_slice(&uuid_bytes);
        buf.extend_from_slice(br#""}]}"#);
        Bytes::from(buf)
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
        let report = self
            .submit_l1_bundle_detailed(
                conditioning,
                exit_signed.tx_hash(),
                exit_signed.raw_eip2718().as_ref(),
                threat_raw_eip2718,
                target_block_number,
                replacement_uuid,
            )
            .await?;
        if report.accepted_builders.is_empty() {
            let (endpoint, detail) = report
                .last_error
                .unwrap_or_else(|| ("<unknown>".to_owned(), "all builders failed".to_owned()));
            return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
        }
        Ok(GuardianBroadcastOutcome {
            tx_hash: report.tx_hash,
            accepted_endpoints: report.accepted_builders.len(),
            replacement_uuid: report.replacement_uuid,
        })
    }

    async fn submit_l1_bundle_detailed(
        &self,
        conditioning: BundleConditioningMode,
        exit_tx_hash: B256,
        exit_raw: &[u8],
        threat_raw_eip2718: Option<&[u8]>,
        target_block_number: u64,
        replacement_uuid: Option<[u8; 16]>,
    ) -> Result<L1BundleSubmitReport, GuardianError> {
        if self.config.ethereum_builders.is_empty() {
            return Err(GuardianError::BuilderBroadcastFailed {
                endpoint: "<none>".to_owned(),
                detail: "no Ethereum L1 PBS builder URLs configured".to_owned(),
            });
        }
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

        let body_bytes = Self::build_l1_bundle_rpc_body_bytes(
            self.config.ethereum_bundle_method,
            &ordered_txs,
            target_block_number,
            replacement_uuid,
        );
        let flashbots_sig = self.compute_flashbots_signature(body_bytes.as_ref())?;

        // Fan out across all configured L1 builders concurrently using the shared pre-serialized
        // `Bytes` payload and single Flashbots signature (`#29`).
        let mut tasks = Vec::with_capacity(self.config.ethereum_builders.len());
        for builder_url in &self.config.ethereum_builders {
            tasks.push(self.post_json_rpc_ack(
                builder_url,
                Bytes::clone(&body_bytes),
                flashbots_sig.as_deref(),
            ));
        }
        let outcomes = join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await;

        let mut accepted_builders = Vec::new();
        let mut ambiguous_builders = Vec::new();
        let mut last_error: Option<(String, String)> = None;
        for (builder_url, outcome) in self.config.ethereum_builders.iter().zip(outcomes) {
            match outcome {
                Ok(()) => {
                    accepted_builders.push(builder_url.as_str().to_owned());
                }
                Err(RpcPostError::ExplicitRejection(detail)) => {
                    tracing::warn!(
                        endpoint = %builder_url,
                        error = %detail,
                        "Ethereum L1 builder explicitly rejected bundle submission"
                    );
                    last_error = Some((builder_url.as_str().to_owned(), detail));
                }
                Err(RpcPostError::Ambiguous(detail)) => {
                    tracing::warn!(
                        endpoint = %builder_url,
                        error = %detail,
                        "Ethereum L1 builder submission failed ambiguously; retaining builder for cancellation"
                    );
                    ambiguous_builders.push(builder_url.as_str().to_owned());
                    last_error = Some((builder_url.as_str().to_owned(), detail));
                }
            }
        }

        Ok(L1BundleSubmitReport {
            tx_hash: exit_tx_hash,
            accepted_builders,
            ambiguous_builders,
            last_error,
            replacement_uuid: replacement_uuid.map(Self::format_replacement_uuid),
        })
    }

    /// Cancels each `(replacement_uuid, builders)` target concurrently via `eth_cancelBundle`,
    /// reporting exact per-builder acknowledgements and failures (`C2-13`).
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::BuilderBroadcastFailed`] (`E6002`) if any target has an empty
    /// builder list or if JSON-RPC serialization / Flashbots auth signing fails.
    pub async fn cancel_l1_bundle_targets(
        &self,
        targets: &[BundleCancelTarget],
    ) -> Result<Vec<BundleCancelResult>, GuardianError> {
        let refs: Vec<([u8; 16], CancelTargetBuilders<'_>)> = targets
            .iter()
            .map(|target| {
                (
                    target.replacement_uuid,
                    CancelTargetBuilders::Slice(target.builders.as_slice()),
                )
            })
            .collect();
        self.cancel_l1_bundle_refs(&refs).await
    }

    async fn cancel_l1_bundle_refs(
        &self,
        targets: &[([u8; 16], CancelTargetBuilders<'_>)],
    ) -> Result<Vec<BundleCancelResult>, GuardianError> {
        struct PreparedCancelRequest<'a> {
            uuid: [u8; 16],
            body_bytes: Bytes,
            flashbots_sig: Option<String>,
            builders: CancelTargetBuilders<'a>,
        }

        if targets.is_empty() {
            return Ok(Vec::new());
        }
        // Fail closed if any UUID lacks target builder endpoints (`C2-13`).
        for &(uuid, builders) in targets {
            if builders.is_empty() {
                return Err(GuardianError::BuilderBroadcastFailed {
                    endpoint: "<none>".to_owned(),
                    detail: format!(
                        "cannot cancel L1 bundle {}: no Ethereum L1 builder URLs configured",
                        Self::format_replacement_uuid(uuid)
                    ),
                });
            }
        }

        // Pre-serialize each UUID's JSON-RPC request body and optional Flashbots signature ONCE.
        let mut prepared: Vec<PreparedCancelRequest<'_>> = Vec::with_capacity(targets.len());
        let mut total_calls: usize = 0;
        for &(uuid, builders) in targets {
            let body_bytes = Self::build_l1_cancel_rpc_body_bytes(uuid);
            let flashbots_sig = self.compute_flashbots_signature(body_bytes.as_ref())?;
            total_calls = total_calls.saturating_add(builders.len());
            prepared.push(PreparedCancelRequest {
                uuid,
                body_bytes,
                flashbots_sig,
                builders,
            });
        }

        let mut tasks = Vec::with_capacity(total_calls);
        for req in &prepared {
            for pos in 0..req.builders.len() {
                if let Some(builder_url) = req.builders.url_at(pos) {
                    tasks.push(self.post_json_rpc_ack(
                        builder_url,
                        Bytes::clone(&req.body_bytes),
                        req.flashbots_sig.as_deref(),
                    ));
                }
            }
        }
        let outcomes = join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await;

        let mut results = Vec::with_capacity(prepared.len());
        let mut outcomes_iter = outcomes.into_iter();
        for req in &prepared {
            let mut acknowledged_builders = Vec::new();
            let mut failed_builders = Vec::new();
            for pos in 0..req.builders.len() {
                let Some(builder_url) = req.builders.url_at(pos) else {
                    continue;
                };
                let outcome = outcomes_iter.next().unwrap_or_else(|| {
                    Err(RpcPostError::Ambiguous(
                        "missing builder cancel response".to_owned(),
                    ))
                });
                match outcome {
                    Ok(()) => {
                        acknowledged_builders.push(builder_url.as_str().to_owned());
                    }
                    Err(err) => {
                        let detail = err.into_detail();
                        let uuid_str = Self::format_replacement_uuid(req.uuid);
                        tracing::warn!(
                            endpoint = %builder_url,
                            replacement_uuid = %uuid_str,
                            error = %detail,
                            "Ethereum L1 builder eth_cancelBundle failed"
                        );
                        failed_builders.push((builder_url.as_str().to_owned(), detail));
                    }
                }
            }
            results.push(BundleCancelResult {
                replacement_uuid: req.uuid,
                acknowledged_builders,
                failed_builders,
            });
        }
        Ok(results)
    }

    /// Cancels one or more active Ethereum Mainnet PBS bundles via `eth_cancelBundle` across
    /// every configured builder URL concurrently (`#29`, `C2-13`).
    ///
    /// Fails closed if `uuids` is non-empty and no Ethereum builders are configured, or if ANY
    /// configured builder fails to acknowledge ANY UUID.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::BuilderBroadcastFailed`] (`E6002`) if no builders are configured
    /// or if any builder fails to acknowledge cancellation.
    pub async fn cancel_l1_bundles(&self, uuids: &[[u8; 16]]) -> Result<usize, GuardianError> {
        if uuids.is_empty() {
            return Ok(0);
        }
        let builders = CancelTargetBuilders::Slice(self.config.ethereum_builders.as_slice());
        let refs: Vec<([u8; 16], CancelTargetBuilders<'_>)> =
            uuids.iter().map(|&uuid| (uuid, builders)).collect();
        let results = self.cancel_l1_bundle_refs(&refs).await?;
        for res in &results {
            if let Some((endpoint, detail)) = res.failed_builders.first() {
                return Err(GuardianError::BuilderBroadcastFailed {
                    endpoint: endpoint.to_owned(),
                    detail: format!(
                        "incomplete cancellation for {}: {detail}",
                        Self::format_replacement_uuid(res.replacement_uuid)
                    ),
                });
            }
        }
        Ok(results.len())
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
        self.submit_l2_raw_bytes(chain, signed.tx_hash(), signed.raw_eip2718().as_ref())
            .await
    }

    /// Submits raw EIP-2718 signed transaction bytes via `eth_sendRawTransaction` to the
    /// configured sequencer RPC for `chain`, verifying the returned hash equals
    /// `expected_tx_hash` (`C2-14`).
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::SequencerBroadcastFailed`] (`E6002`) on missing RPC, transport or
    /// JSON-RPC error, or returned hash mismatch.
    pub async fn submit_l2_raw_bytes(
        &self,
        chain: Chain,
        expected_tx_hash: B256,
        raw_eip2718: &[u8],
    ) -> Result<GuardianBroadcastOutcome, GuardianError> {
        let Some(rpc_url) = self.config.sequencer_rpcs.get(&chain) else {
            return Err(GuardianError::SequencerBroadcastFailed {
                chain,
                detail: format!("no sequencer/local RPC URL configured for {chain}"),
            });
        };
        let body_bytes = Self::build_l2_single_raw_tx_body(raw_eip2718);
        let text = self
            .post_json_rpc_raw_text(rpc_url, body_bytes, None)
            .await
            .map_err(|err| GuardianError::SequencerBroadcastFailed {
                chain,
                detail: err.into_detail(),
            })?;
        parse_single_rpc_tx_hash_response(chain, expected_tx_hash, &text)
    }

    /// Submits raw EIP-2718 signed transactions via an ordered JSON-RPC 2.0 batch (`C2-14`).
    ///
    /// Uses a single JSON-RPC object for `1` tx, one ordered JSON-RPC batch array for `2..=64`
    /// txs (`N -> 1` HTTP round-trip), and bounded concurrent batches for `> 64` txs, returning an
    /// exact 1:1 per-transaction outcome vector in input order.
    ///
    /// **Strict non-retry policy:** Each raw transaction is transmitted AT MOST ONCE. Ambiguous
    /// HTTP/network errors are NEVER blindly resent; every unacknowledged item returns
    /// `Err(GuardianError::SequencerBroadcastFailed)` so callers keep failed exits active for
    /// deterministic reconciliation or explicit retry.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::SequencerBroadcastFailed`] (`E6002`) before any network I/O if no
    /// sequencer RPC URL is configured for `chain` or if pre-flight JSON serialization fails.
    pub async fn submit_l2_raw_bytes_batch(
        &self,
        chain: Chain,
        txs: &[(B256, &[u8])],
    ) -> Result<Vec<Result<GuardianBroadcastOutcome, GuardianError>>, GuardianError> {
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let Some(rpc_url) = self.config.sequencer_rpcs.get(&chain) else {
            return Err(GuardianError::SequencerBroadcastFailed {
                chain,
                detail: format!("no sequencer/local RPC URL configured for {chain}"),
            });
        };
        if let &[(expected_tx_hash, raw_eip2718)] = txs {
            let outcome = self
                .submit_l2_raw_bytes(chain, expected_tx_hash, raw_eip2718)
                .await;
            return Ok(vec![outcome]);
        }
        match self.resolve_l2_batch_support(chain, rpc_url).await {
            Ok(BatchSupport::Supported) => {}
            Ok(BatchSupport::Unsupported) => {
                // Gateway rejects JSON-RPC arrays: dispatch singleton `eth_sendRawTransaction`
                // objects concurrently over the keep-alive pool with strict non-retry semantics.
                let mut tasks = Vec::with_capacity(txs.len());
                for &(expected_tx_hash, raw_eip2718) in txs {
                    tasks.push(self.submit_l2_raw_bytes(chain, expected_tx_hash, raw_eip2718));
                }
                return Ok(join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await);
            }
            Err(detail) => {
                let detail_str = detail.as_str();
                return Ok((0..txs.len())
                    .map(|_| {
                        Err(GuardianError::SequencerBroadcastFailed {
                            chain,
                            detail: String::from(detail_str),
                        })
                    })
                    .collect());
            }
        }
        if txs.len() <= MAX_L2_CANCEL_BATCH_SIZE {
            return Ok(self
                .submit_l2_raw_bytes_batch_chunk(chain, rpc_url, txs)
                .await);
        }

        let chunks: Vec<&[(B256, &[u8])]> = txs.chunks(MAX_L2_CANCEL_BATCH_SIZE).collect();
        let mut prepared_bodies = Vec::with_capacity(chunks.len());
        for chunk in &chunks {
            prepared_bodies.push(Self::build_l2_batch_body(chunk));
        }

        let mut tasks = Vec::with_capacity(chunks.len());
        for (chunk, body_bytes) in chunks.into_iter().zip(prepared_bodies) {
            tasks.push(self.dispatch_l2_batch_chunk(chain, rpc_url, chunk, body_bytes));
        }
        let chunk_outcomes = join_all_bounded(tasks, MAX_CONCURRENT_BUILDER_REQUESTS).await;

        let mut all_outcomes = Vec::with_capacity(txs.len());
        for mut batch_res in chunk_outcomes {
            all_outcomes.append(&mut batch_res);
        }
        Ok(all_outcomes)
    }

    async fn resolve_l2_batch_support(
        &self,
        chain: Chain,
        rpc_url: &Url,
    ) -> Result<BatchSupport, String> {
        let slot = self.l2_batch_capability.get(chain_slot(chain));
        if let Some(flag) = slot {
            match flag.load(Ordering::Acquire) {
                BATCH_CAPABILITY_SUPPORTED => return Ok(BatchSupport::Supported),
                BATCH_CAPABILITY_UNSUPPORTED => return Ok(BatchSupport::Unsupported),
                _ => {}
            }
        }
        match probe_json_rpc_batch_support(&self.client, rpc_url).await {
            BatchProbeOutcome::Supported => {
                if let Some(flag) = slot {
                    flag.store(BATCH_CAPABILITY_SUPPORTED, Ordering::Release);
                }
                Ok(BatchSupport::Supported)
            }
            BatchProbeOutcome::Unsupported => {
                if let Some(flag) = slot {
                    flag.store(BATCH_CAPABILITY_UNSUPPORTED, Ordering::Release);
                }
                tracing::debug!(
                    %chain,
                    "L2 sequencer RPC rejected read-only JSON-RPC batch probe; falling back to concurrent singleton eth_sendRawTransaction calls"
                );
                Ok(BatchSupport::Unsupported)
            }
            BatchProbeOutcome::TransientFailure(detail) => Err(format!(
                "pre-cancel JSON-RPC batch capability probe failed: {detail}"
            )),
        }
    }

    async fn submit_l2_raw_bytes_batch_chunk(
        &self,
        chain: Chain,
        rpc_url: &Url,
        chunk: &[(B256, &[u8])],
    ) -> Vec<Result<GuardianBroadcastOutcome, GuardianError>> {
        let body_bytes = Self::build_l2_batch_body(chunk);
        self.dispatch_l2_batch_chunk(chain, rpc_url, chunk, body_bytes)
            .await
    }

    const fn hex_nibble_lower(nibble: u8) -> u8 {
        match nibble & 0x0f {
            0 => b'0',
            1 => b'1',
            2 => b'2',
            3 => b'3',
            4 => b'4',
            5 => b'5',
            6 => b'6',
            7 => b'7',
            8 => b'8',
            9 => b'9',
            10 => b'a',
            11 => b'b',
            12 => b'c',
            13 => b'd',
            14 => b'e',
            _ => b'f',
        }
    }

    fn push_u64_ascii(buf: &mut Vec<u8>, value: u64) {
        push_u64_dec(buf, value);
    }

    fn push_hex_lower(buf: &mut Vec<u8>, bytes: &[u8]) {
        let mut chunk_buf = [0u8; 256];
        for chunk in bytes.chunks(128) {
            let encoded_len = chunk.len().saturating_mul(2);
            if let Some(dst) = chunk_buf.get_mut(..encoded_len)
                && hex::encode_to_slice(chunk, dst).is_ok()
            {
                buf.extend_from_slice(dst);
            }
        }
    }

    fn push_u64_hex_lower(buf: &mut Vec<u8>, mut value: u64) {
        if value == 0 {
            buf.push(b'0');
            return;
        }
        let mut digits = [0u8; 16];
        let mut written: usize = 0;
        for slot in digits.iter_mut().rev() {
            if value == 0 {
                break;
            }
            let nibble = u8::try_from(value & 0x0f).unwrap_or(0);
            value >>= 4;
            *slot = Self::hex_nibble_lower(nibble);
            written = written.saturating_add(1);
        }
        let start = digits.len().saturating_sub(written);
        if let Some(slice) = digits.get(start..) {
            buf.extend_from_slice(slice);
        }
    }

    fn encode_l2_batch_entry(buf: &mut Vec<u8>, id: u64, raw_eip2718: &[u8]) {
        buf.extend_from_slice(br#"{"id":"#);
        Self::push_u64_ascii(buf, id);
        buf.extend_from_slice(
            br#","jsonrpc":"2.0","method":"eth_sendRawTransaction","params":["0x"#,
        );
        Self::push_hex_lower(buf, raw_eip2718);
        buf.extend_from_slice(br#""]}"#);
    }

    fn build_l2_single_raw_tx_body(raw_eip2718: &[u8]) -> Bytes {
        let capacity = 84usize.saturating_add(raw_eip2718.len().saturating_mul(2));
        let mut buf = Vec::with_capacity(capacity);
        Self::encode_l2_batch_entry(&mut buf, 1, raw_eip2718);
        Bytes::from(buf)
    }

    fn build_l2_batch_body(chunk: &[(B256, &[u8])]) -> Bytes {
        let mut total_raw_bytes: usize = 0;
        for &(_expected_hash, raw_eip2718) in chunk {
            total_raw_bytes = total_raw_bytes.saturating_add(raw_eip2718.len());
        }
        let capacity = 2usize
            .saturating_add(chunk.len().saturating_mul(84))
            .saturating_add(total_raw_bytes.saturating_mul(2));
        let mut buf = Vec::with_capacity(capacity);
        buf.push(b'[');
        for (idx, &(_expected_hash, raw_eip2718)) in chunk.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            let id = u64::try_from(idx).unwrap_or(0).saturating_add(1);
            Self::encode_l2_batch_entry(&mut buf, id, raw_eip2718);
        }
        buf.push(b']');
        Bytes::from(buf)
    }

    async fn dispatch_l2_batch_chunk(
        &self,
        chain: Chain,
        rpc_url: &Url,
        chunk: &[(B256, &[u8])],
        body_bytes: Bytes,
    ) -> Vec<Result<GuardianBroadcastOutcome, GuardianError>> {
        let fail_all = |detail: &str| -> Vec<Result<GuardianBroadcastOutcome, GuardianError>> {
            (0..chunk.len())
                .map(|_| {
                    Err(GuardianError::SequencerBroadcastFailed {
                        chain,
                        detail: detail.to_owned(),
                    })
                })
                .collect()
        };

        let response = match self
            .client
            .post(rpc_url.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => return fail_all(&format!("HTTP transport error: {err}")),
        };
        let status = response.status();
        let text = match response.text().await {
            Ok(body) => body,
            Err(err) => return fail_all(&format!("failed reading HTTP body: {err}")),
        };
        if !status.is_success() {
            return fail_all(&format!("HTTP {status}: {text}"));
        }
        parse_l2_cancel_batch_response(chain, chunk, &text)
    }

    #[cfg(test)]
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
        let digest = keccak256(body_bytes);
        let mut body_hash_hex = [0u8; 66];
        if let Some(prefix) = body_hash_hex.get_mut(0..2) {
            prefix.copy_from_slice(b"0x");
        }
        if let Some(dst) = body_hash_hex.get_mut(2..66) {
            let _ = hex::encode_to_slice(digest.as_slice(), dst);
        }
        let eip191_digest = eip191_hash_message(body_hash_hex);
        let sig = signer.sign_prehash(&eip191_digest).map_err(|err| {
            GuardianError::BuilderBroadcastFailed {
                endpoint: "<flashbots-auth>".to_owned(),
                detail: format!("failed signing X-Flashbots-Signature: {err}"),
            }
        })?;
        let mut sig_hex = [0u8; 130];
        let _ = hex::encode_to_slice(sig.as_bytes(), &mut sig_hex);
        let sig_hex_str = std::str::from_utf8(&sig_hex).unwrap_or("");
        Ok(Some(format!("{}:0x{sig_hex_str}", signer.address())))
    }

    async fn post_json_rpc_raw_text(
        &self,
        url: &Url,
        body_bytes: Bytes,
        flashbots_signature: Option<&str>,
    ) -> Result<String, RpcPostError> {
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
            .map_err(|err| RpcPostError::Ambiguous(format!("HTTP transport error: {err}")))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|err| RpcPostError::Ambiguous(format!("failed reading HTTP body: {err}")))?;
        if !status.is_success() {
            let msg = format!("HTTP {status}: {text}");
            return if status.is_client_error() {
                Err(RpcPostError::ExplicitRejection(msg))
            } else {
                Err(RpcPostError::Ambiguous(msg))
            };
        }
        Ok(text)
    }

    async fn post_json_rpc_ack(
        &self,
        url: &Url,
        body_bytes: Bytes,
        flashbots_signature: Option<&str>,
    ) -> Result<(), RpcPostError> {
        let text = self
            .post_json_rpc_raw_text(url, body_bytes, flashbots_signature)
            .await?;
        parse_single_rpc_ack_response(&text)
    }
}

fn parse_l2_send_raw_response(
    chain: Chain,
    expected_tx_hash: B256,
    resp_obj: &serde_json::Value,
) -> Result<GuardianBroadcastOutcome, GuardianError> {
    if let Some(rpc_err) = resp_obj.get("error")
        && !rpc_err.is_null()
    {
        return Err(GuardianError::SequencerBroadcastFailed {
            chain,
            detail: format!("JSON-RPC error: {rpc_err}"),
        });
    }
    let Some(result) = resp_obj.get("result") else {
        return Err(GuardianError::SequencerBroadcastFailed {
            chain,
            detail: "JSON-RPC response missing result field".to_owned(),
        });
    };
    let returned_str = result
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
    if returned_hash != expected_tx_hash {
        return Err(GuardianError::SequencerBroadcastFailed {
            chain,
            detail: format!(
                "eth_sendRawTransaction returned hash {returned_hash}, expected {expected_tx_hash}"
            ),
        });
    }
    Ok(GuardianBroadcastOutcome {
        tx_hash: expected_tx_hash,
        accepted_endpoints: 1,
        replacement_uuid: None,
    })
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

/// Encapsulated single-pass HMAC & per-chain monotonic sequence tracker (`#73`, `C2-03`).
///
/// [`VerifiedSeqToken`] can ONLY be minted inside this private module after RFC-2104
/// HMAC-SHA256, per-`chain_id` monotonic `intent_seq`, and bounded `+12s` TTL verification
/// succeed, and is consumed by [`GuardianSeqTracker::advance_verified_seq`] strictly AFTER the
/// durable `redb` commit succeeds.
mod seq_guard {
    use std::collections::BTreeMap;

    use hpm_exex_core::{
        ProtectionIntentCancel, ProtectionTriggerIntent, verify_intent_cancel,
        verify_trigger_intent,
    };

    use super::{GuardianError, classify_guardian_auth_error};

    /// Private linear capability proof for an already HMAC-authenticated per-chain `intent_seq`.
    #[derive(Debug)]
    pub(super) struct VerifiedSeqToken {
        chain_id: u64,
        seq: u64,
    }

    impl VerifiedSeqToken {
        pub(super) const fn chain_id(&self) -> u64 {
            self.chain_id
        }

        pub(super) const fn seq(&self) -> u64 {
            self.seq
        }
    }

    /// Independent per-chain monotonic intent sequence tracker for [`super::GuardianDaemon`]
    /// (`C2-03`), preserving any legacy global sequence floor read from pre-v2 databases.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(super) struct GuardianSeqTracker {
        per_chain_last_seq: BTreeMap<u64, u64>,
        legacy_global_floor: Option<u64>,
    }

    impl GuardianSeqTracker {
        pub(super) const fn new(
            per_chain_last_seq: BTreeMap<u64, u64>,
            legacy_global_floor: Option<u64>,
        ) -> Self {
            Self {
                per_chain_last_seq,
                legacy_global_floor,
            }
        }

        pub(super) fn last_accepted_seq_for_chain(&self, chain_id: u64) -> Option<u64> {
            self.per_chain_last_seq
                .get(&chain_id)
                .copied()
                .or(self.legacy_global_floor)
        }

        pub(super) fn last_accepted_seq(&self) -> Option<u64> {
            let max_chain = self.per_chain_last_seq.values().copied().max();
            match (max_chain, self.legacy_global_floor) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, b) => b,
            }
        }

        pub(super) fn verify_trigger_intent(
            &self,
            key: &[u8],
            intent: &ProtectionTriggerIntent,
            now_unix_secs: u64,
        ) -> Result<VerifiedSeqToken, GuardianError> {
            let last_for_chain = self.last_accepted_seq_for_chain(intent.chain_id);
            verify_trigger_intent(key, intent, now_unix_secs, last_for_chain)
                .map_err(classify_guardian_auth_error)?;
            Ok(VerifiedSeqToken {
                chain_id: intent.chain_id,
                seq: intent.intent_seq,
            })
        }

        pub(super) fn verify_cancel_intent(
            &self,
            key: &[u8],
            cancel: &ProtectionIntentCancel,
            now_unix_secs: u64,
        ) -> Result<VerifiedSeqToken, GuardianError> {
            let last_for_chain = self.last_accepted_seq_for_chain(cancel.chain_id);
            verify_intent_cancel(key, cancel, now_unix_secs, last_for_chain)
                .map_err(classify_guardian_auth_error)?;
            Ok(VerifiedSeqToken {
                chain_id: cancel.chain_id,
                seq: cancel.intent_seq,
            })
        }

        #[expect(
            clippy::needless_pass_by_value,
            reason = "consumes the linear VerifiedSeqToken capability so a verified seq cannot be re-applied"
        )]
        pub(super) fn advance_verified_seq(
            &mut self,
            token: VerifiedSeqToken,
        ) -> Result<(), GuardianError> {
            let VerifiedSeqToken {
                chain_id,
                seq: next_seq,
            } = token;
            if let Some(prev) = self.last_accepted_seq_for_chain(chain_id)
                && next_seq <= prev
            {
                return Err(GuardianError::IntentReplay(format!(
                    "in-memory last_accepted_seq {prev} for chain_id={chain_id} >= verified intent_seq {next_seq}"
                )));
            }
            self.per_chain_last_seq.insert(chain_id, next_seq);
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

fn share_broadcast_clock(clock: &BroadcastClock) -> BroadcastClock {
    match clock {
        BroadcastClock::SystemWallClock => BroadcastClock::SystemWallClock,
        BroadcastClock::Deterministic(atom) => BroadcastClock::Deterministic(Arc::clone(atom)),
    }
}

const fn map_bundle_conditioning_to_journal(mode: BundleConditioningMode) -> PbsBundleConditioning {
    match mode {
        BundleConditioningMode::L1AtomicBackrun => PbsBundleConditioning::AtomicBackrun,
        BundleConditioningMode::L1AtomicFrontrunIfPreserving => {
            PbsBundleConditioning::AtomicFrontrunIfPreserving
        }
        BundleConditioningMode::L1PrivateStandaloneCredible
        | BundleConditioningMode::L2SequencerPga => {
            PbsBundleConditioning::PrivateStandaloneCredible
        }
    }
}

const fn map_journal_conditioning_to_wire(mode: PbsBundleConditioning) -> BundleConditioningMode {
    match mode {
        PbsBundleConditioning::AtomicBackrun => BundleConditioningMode::L1AtomicBackrun,
        PbsBundleConditioning::AtomicFrontrunIfPreserving => {
            BundleConditioningMode::L1AtomicFrontrunIfPreserving
        }
        PbsBundleConditioning::PrivateStandaloneCredible => {
            BundleConditioningMode::L1PrivateStandaloneCredible
        }
    }
}

struct PreparedBroadcastTask {
    journal: Arc<ExecutionJournal>,
    broadcaster: Arc<GuardianBroadcaster>,
    clock: BroadcastClock,
    intent_seq: u64,
    chain_id: u64,
    plan_chain: Chain,
    executable_id: ExecutableId,
    pinned_block_hash: B256,
    signed: SignedEnvelope,
    conditioning: BundleConditioningMode,
    threat_raw_eip2718: Option<Bytes>,
    target_block: u64,
    replacement_uuid: Option<[u8; 16]>,
    intent_expires_at_unix: u64,
    executable_deadline: u64,
}

struct PreparedL2Replacement {
    record: ActiveL2ExitRecord,
    cancel_tx_hash: B256,
    cancel_raw_eip2718: Bytes,
    cancel_max_fee_per_gas: u128,
    cancel_max_priority_fee_per_gas: u128,
}

enum PreparedCancelTask {
    L1Bundles {
        journal: Arc<ExecutionJournal>,
        broadcaster: Arc<GuardianBroadcaster>,
        intent_seq: u64,
        chain_id: u64,
        chain: Chain,
        orphaned_block_hash: B256,
        reorg_epoch: u64,
        plan: PreparedL1CancelPlan,
    },
    L2Replacements {
        journal: Arc<ExecutionJournal>,
        broadcaster: Arc<GuardianBroadcaster>,
        clock: BroadcastClock,
        intent_seq: u64,
        chain_id: u64,
        chain: Chain,
        reorg_epoch: u64,
        replacements: Vec<PreparedL2Replacement>,
    },
}

enum PreparedFrameAction {
    Immediate(ProtectionIntentAck, AckDisposition),
    DeferredBroadcast(Box<PreparedBroadcastTask>),
    DeferredCancel(PreparedCancelTask),
}

fn ack_from_trigger_result(
    intent_seq: u64,
    chain_id: u64,
    res: Result<ProtectionIntentAck, GuardianError>,
) -> (ProtectionIntentAck, AckDisposition) {
    let ack = match res {
        Ok(ack) => ack,
        Err(err) => ProtectionIntentAck {
            intent_seq,
            chain_id,
            status: err.ack_status(),
            diag_code: diag_code_to_u16(err.diag_code()),
            tx_hash: None,
            detail: err.to_string(),
        },
    };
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

fn ack_from_cancel_result(
    intent_seq: u64,
    chain_id: u64,
    res: Result<ProtectionIntentAck, GuardianError>,
) -> (ProtectionIntentAck, AckDisposition) {
    let ack = match res {
        Ok(ack) => ack,
        Err(err) => ProtectionIntentAck {
            intent_seq,
            chain_id,
            status: err.ack_status(),
            diag_code: diag_code_to_u16(err.diag_code()),
            tx_hash: None,
            detail: err.to_string(),
        },
    };
    let disposition = if ack.status == GuardianIntentStatus::Cancelled {
        AckDisposition::Ok
    } else {
        AckDisposition::Error
    };
    (ack, disposition)
}

async fn execute_prepared_broadcast(
    task: PreparedBroadcastTask,
) -> Result<ProtectionIntentAck, GuardianError> {
    // `C2-15`: Recheck deadline IMMEDIATELY before issuing any network HTTP request so an intent
    // that expired during signing, evm2 replay, or queue scheduling is NEVER broadcast.
    let send_now = task.clock.now_unix_secs()?;
    if send_now > task.intent_expires_at_unix || send_now >= task.executable_deadline {
        if let Some(uuid) = task.replacement_uuid {
            let _ = remove_active_bundles(&task.journal, &[uuid]);
        }
        if task.plan_chain != Chain::EthereumMainnet {
            let _ = remove_active_l2_exit(
                &task.journal,
                task.plan_chain,
                task.pinned_block_hash,
                task.executable_id,
            );
        }
        return Err(GuardianError::IntentExpired(format!(
            "intent expired immediately before network broadcast (now={send_now}, intent_expires_at={}, exe_deadline={})",
            task.intent_expires_at_unix, task.executable_deadline
        )));
    }

    let broadcast_outcome = match task.plan_chain {
        Chain::EthereumMainnet => {
            let report = task
                .broadcaster
                .submit_l1_bundle_detailed(
                    task.conditioning,
                    task.signed.tx_hash(),
                    task.signed.raw_eip2718().as_ref(),
                    task.threat_raw_eip2718.as_deref(),
                    task.target_block,
                    task.replacement_uuid,
                )
                .await?;

            // `C2-12` & `C2-13`: Retain ONLY builders that accepted OR failed ambiguously; remove
            // builders that returned an explicit application-level rejection. Never resurrect a
            // record already removed by a concurrent cancellation if all builders rejected.
            if let Some(uuid) = task.replacement_uuid {
                let mut outstanding = Vec::with_capacity(
                    report
                        .accepted_builders
                        .len()
                        .saturating_add(report.ambiguous_builders.len()),
                );
                for url in &report.accepted_builders {
                    outstanding.push(url.to_owned());
                }
                for url in &report.ambiguous_builders {
                    outstanding.push(url.to_owned());
                }
                if outstanding.is_empty() {
                    remove_active_bundles(&task.journal, &[uuid])?;
                } else if load_active_bundle_record(&task.journal, &uuid)?.is_some() {
                    update_active_bundle_builders(
                        &task.journal,
                        &uuid,
                        task.plan_chain,
                        task.pinned_block_hash,
                        task.intent_seq,
                        outstanding,
                    )?;
                }
            }

            if report.accepted_builders.is_empty() {
                let (endpoint, detail) = report
                    .last_error
                    .unwrap_or_else(|| ("<unknown>".to_owned(), "all builders failed".to_owned()));
                return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
            }

            GuardianBroadcastOutcome {
                tx_hash: report.tx_hash,
                accepted_endpoints: report.accepted_builders.len(),
                replacement_uuid: report.replacement_uuid,
            }
        }
        Chain::Base | Chain::Optimism | Chain::ArbitrumOne => {
            task.broadcaster
                .submit_l2_raw_tx(task.plan_chain, &task.signed)
                .await?
        }
    };

    let mark_now = task.clock.now_unix_secs().unwrap_or(send_now);
    let (execution_id, tx_index) = executable_row(task.executable_id);
    let _ = task.journal.mark_broadcasted(
        execution_id,
        tx_index,
        broadcast_outcome.tx_hash,
        mark_now,
    )?;

    Ok(ProtectionIntentAck {
        intent_seq: task.intent_seq,
        chain_id: task.chain_id,
        status: GuardianIntentStatus::Submitted,
        diag_code: None,
        tx_hash: Some(B256Bytes::from(broadcast_outcome.tx_hash)),
        detail: format!(
            "submitted via {} endpoint(s)",
            broadcast_outcome.accepted_endpoints
        ),
    })
}

fn apply_l1_bundle_partial_failure(
    table: &mut redb::Table<'_, &'static [u8; 16], &'static [u8]>,
    by_block: &mut redb::Table<'_, &'static [u8; 56], ()>,
    uuid: [u8; 16],
    chain: Chain,
    orphaned_block_hash: B256,
    intent_seq: u64,
    remaining_builders: Vec<String>,
) -> Result<(), GuardianError> {
    if remaining_builders.is_empty() {
        if let Some(removed) = table
            .remove(&uuid)
            .map_err(|e| GuardianError::Storage(format!("remove active bundle failed: {e}")))?
        {
            let rec = decode_active_bundle_record(removed.value())?;
            let idx_key =
                encode_bundle_block_key(rec.chain, rec.pinned_block_hash, rec.replacement_uuid);
            let _ = by_block.remove(&idx_key).map_err(|e| {
                GuardianError::Storage(format!("remove active bundle block index failed: {e}"))
            })?;
        }
        return Ok(());
    }

    let (updated, old_idx_key) = {
        if let Some(existing) = table
            .get(&uuid)
            .map_err(|e| GuardianError::Storage(format!("read active bundle failed: {e}")))?
        {
            let mut prev = decode_active_bundle_record(existing.value())?;
            let prev_key =
                encode_bundle_block_key(prev.chain, prev.pinned_block_hash, prev.replacement_uuid);
            prev.outstanding_builders = remaining_builders;
            (prev, Some(prev_key))
        } else {
            (
                ActiveBundleRecord {
                    replacement_uuid: uuid,
                    chain,
                    pinned_block_hash: orphaned_block_hash,
                    tx_hash: B256::ZERO,
                    executable_id: ExecutableId(B256::ZERO),
                    intent_seq,
                    outstanding_builders: remaining_builders,
                },
                None,
            )
        }
    };

    let encoded = encode_active_bundle_record(&updated);
    let new_idx_key = encode_bundle_block_key(
        updated.chain,
        updated.pinned_block_hash,
        updated.replacement_uuid,
    );
    if let Some(stale_key) = old_idx_key
        && stale_key != new_idx_key
    {
        let _ = by_block.remove(&stale_key).map_err(|e| {
            GuardianError::Storage(format!("remove stale active bundle index failed: {e}"))
        })?;
    }
    let _ = table
        .insert(&updated.replacement_uuid, encoded.as_slice())
        .map_err(|e| GuardianError::Storage(format!("insert active bundle failed: {e}")))?;
    let _ = by_block.insert(&new_idx_key, ()).map_err(|e| {
        GuardianError::Storage(format!("insert active bundle block index failed: {e}"))
    })?;
    Ok(())
}

fn reconcile_l1_bundle_cancellations_atomic(
    journal: &ExecutionJournal,
    chain: Chain,
    orphaned_block_hash: B256,
    intent_seq: u64,
    results: Vec<BundleCancelResult>,
) -> Result<(usize, Option<(String, String)>), GuardianError> {
    if results.is_empty() {
        return Ok((0, None));
    }

    let mut fully_cancelled: usize = 0;
    let mut first_failure: Option<(String, String)> = None;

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

        // `C2-13`: Reconcile all full removals and partial unacknowledged-builder updates in one
        // `Durability::Immediate` `redb` transaction (eliminating N sequential fsync barriers and
        // any torn partial-commit window across bundles in one reorg epoch).
        for res in results {
            if res.failed_builders.is_empty() {
                if let Some(removed) = table.remove(&res.replacement_uuid).map_err(|e| {
                    GuardianError::Storage(format!("remove active bundle failed: {e}"))
                })? {
                    let rec = decode_active_bundle_record(removed.value())?;
                    let idx_key = encode_bundle_block_key(
                        rec.chain,
                        rec.pinned_block_hash,
                        rec.replacement_uuid,
                    );
                    let _ = by_block.remove(&idx_key).map_err(|e| {
                        GuardianError::Storage(format!(
                            "remove active bundle block index failed: {e}"
                        ))
                    })?;
                }
                fully_cancelled = fully_cancelled.saturating_add(1);
            } else {
                if first_failure.is_none()
                    && let Some((endpoint, detail)) = res.failed_builders.first()
                {
                    first_failure = Some((
                        endpoint.to_owned(),
                        format!(
                            "incomplete cancellation for {}: {} builder(s) still unacknowledged ({detail})",
                            GuardianBroadcaster::format_replacement_uuid(res.replacement_uuid),
                            res.failed_builders.len()
                        ),
                    ));
                }
                let remaining_urls: Vec<String> = res
                    .failed_builders
                    .into_iter()
                    .map(|(endpoint, _)| endpoint)
                    .collect();
                apply_l1_bundle_partial_failure(
                    &mut table,
                    &mut by_block,
                    res.replacement_uuid,
                    chain,
                    orphaned_block_hash,
                    intent_seq,
                    remaining_urls,
                )?;
            }
        }
    }
    write_txn.commit().map_err(|e| {
        GuardianError::Storage(format!(
            "commit L1 bundle cancellation reconciliation failed: {e}"
        ))
    })?;
    Ok((fully_cancelled, first_failure))
}

#[expect(
    clippy::too_many_lines,
    reason = "handles L1 multi-builder cancellation reconciliation and L2 same-nonce replacement"
)]
async fn execute_prepared_cancel(
    task: PreparedCancelTask,
) -> Result<ProtectionIntentAck, GuardianError> {
    match task {
        PreparedCancelTask::L1Bundles {
            journal,
            broadcaster,
            intent_seq,
            chain_id,
            chain,
            orphaned_block_hash,
            reorg_epoch,
            plan,
        } => {
            if plan.targets.is_empty() {
                return Ok(ProtectionIntentAck {
                    intent_seq,
                    chain_id,
                    status: GuardianIntentStatus::Cancelled,
                    diag_code: None,
                    tx_hash: None,
                    detail: format!(
                        "cancelled 0 active L1 builder bundle(s) for reorg epoch {reorg_epoch}"
                    ),
                });
            }
            let configured = broadcaster.config().ethereum_builders.as_slice();
            let refs: Vec<([u8; 16], CancelTargetBuilders<'_>)> = plan
                .targets
                .iter()
                .map(|(uuid, builders)| {
                    let target_urls = match builders {
                        L1CancelBuilders::Configured => CancelTargetBuilders::Slice(configured),
                        L1CancelBuilders::Indexed(indices) => CancelTargetBuilders::Indexed {
                            configured,
                            extra: plan.extra_urls.as_slice(),
                            indices: indices.as_ref(),
                        },
                    };
                    (*uuid, target_urls)
                })
                .collect();
            let results = broadcaster.cancel_l1_bundle_refs(&refs).await?;
            let (fully_cancelled, first_failure) = reconcile_l1_bundle_cancellations_atomic(
                &journal,
                chain,
                orphaned_block_hash,
                intent_seq,
                results,
            )?;

            if let Some((endpoint, detail)) = first_failure {
                return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
            }

            Ok(ProtectionIntentAck {
                intent_seq,
                chain_id,
                status: GuardianIntentStatus::Cancelled,
                diag_code: None,
                tx_hash: None,
                detail: format!(
                    "cancelled {fully_cancelled} active L1 builder bundle(s) for reorg epoch {reorg_epoch}"
                ),
            })
        }
        PreparedCancelTask::L2Replacements {
            journal,
            broadcaster,
            clock,
            intent_seq,
            chain_id,
            chain,
            reorg_epoch,
            replacements,
        } => {
            if replacements.is_empty() {
                return Ok(ProtectionIntentAck {
                    intent_seq,
                    chain_id,
                    status: GuardianIntentStatus::Cancelled,
                    diag_code: None,
                    tx_hash: None,
                    detail: format!(
                        "replaced 0 active {chain} exit transaction(s) for reorg epoch {reorg_epoch}"
                    ),
                });
            }

            // `C2-14`: Submit every same-nonce zero-value self-transfer replacement tx BEFORE
            // marking any journal row `Replaced` or removing any active L2 exit record.
            let batch_inputs: Vec<(B256, &[u8])> = replacements
                .iter()
                .map(|item| (item.cancel_tx_hash, item.cancel_raw_eip2718.as_ref()))
                .collect();
            let outcomes = broadcaster
                .submit_l2_raw_bytes_batch(chain, &batch_inputs)
                .await?;

            let now_unix = clock.now_unix_secs()?;
            let mut updates: Vec<ReplacedEntryUpdate> = Vec::with_capacity(replacements.len());
            let mut exits_to_remove: Vec<(Chain, B256, ExecutableId)> =
                Vec::with_capacity(replacements.len());
            let mut last_tx_hash: Option<B256> = None;
            let mut failed_count: usize = 0;
            let mut first_failure_detail: Option<String> = None;

            for (item, outcome) in replacements.into_iter().zip(outcomes) {
                match outcome {
                    Ok(broadcast_ok) => {
                        let (execution_id, tx_index) = executable_row(item.record.executable_id);
                        updates.push(ReplacedEntryUpdate {
                            execution_id,
                            tx_index,
                            replacement_tx_hash: broadcast_ok.tx_hash,
                            replacement_max_fee_per_gas: item.cancel_max_fee_per_gas,
                            replacement_max_priority_fee_per_gas: item
                                .cancel_max_priority_fee_per_gas,
                            now_unix_secs: now_unix,
                        });
                        exits_to_remove.push((
                            item.record.chain,
                            item.record.pinned_block_hash,
                            item.record.executable_id,
                        ));
                        last_tx_hash = Some(broadcast_ok.tx_hash);
                    }
                    Err(err) => {
                        failed_count = failed_count.saturating_add(1);
                        if first_failure_detail.is_none() {
                            first_failure_detail = Some(format!(
                                "executable {} nonce {} cancel failed: {err}",
                                item.record.executable_id, item.record.nonce
                            ));
                        }
                    }
                }
            }

            let replaced_count = updates.len();
            // Commit all succeeded `(mark_replaced + remove_active_l2_exit)` updates in ONE atomic
            // `Durability::Immediate` `redb` write transaction (`2N -> 1` fsyncs, `C2-14`).
            if !updates.is_empty() {
                commit_replaced_l2_exits_atomic(&journal, &updates, &exits_to_remove)?;
            }

            if failed_count > 0 {
                let first_detail = first_failure_detail
                    .unwrap_or_else(|| "L2 replacement submission failed".to_owned());
                return Err(GuardianError::SequencerBroadcastFailed {
                    chain,
                    detail: format!(
                        "partial L2 cancellation: {replaced_count} replaced, {failed_count} failed ({first_detail})"
                    ),
                });
            }

            Ok(ProtectionIntentAck {
                intent_seq,
                chain_id,
                status: GuardianIntentStatus::Cancelled,
                diag_code: None,
                tx_hash: last_tx_hash.map(B256Bytes::from),
                detail: format!(
                    "replaced {replaced_count} active {chain} exit transaction(s) for reorg epoch {reorg_epoch}"
                ),
            })
        }
    }
}

async fn wait_for_shutdown_signal(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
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
/// Enforces UDS `SO_PEERCRED`, HMAC-SHA256, `+12s` TTL, durable per-chain `redb` anti-replay,
/// authenticated exit-plan registration, overlay-pin-bound replay state, custody-tier invariants,
/// sealed code-pin revalidation, independent local `evm2` re-simulation,
/// `verify_executable_gate_with_pbs_policy`, Journal-Before-Broadcast, and crash-safe WAL.
pub struct GuardianDaemon<S: GuardianReplayState> {
    config: GuardianDaemonConfig,
    hmac_key: GuardianHmacKey,
    journal: Arc<ExecutionJournal>,
    seq_tracker: seq_guard::GuardianSeqTracker,
    min_reorg_epoch_by_chain: BTreeMap<u64, u64>,
    policy: GuardianCustodyPolicy,
    signer: Option<ExecutionSigner>,
    registry: Option<ContractRegistry>,
    state_db: S,
    broadcaster: Arc<GuardianBroadcaster>,
    plans: BTreeMap<(B256, B256), RegisteredExitPlan>,
    threat_txs: BTreeMap<B256, Bytes>,
    pin_code_cache: PinCodeVerificationCache,
    clock: BroadcastClock,
    last_unsigned_export: Option<UnsignedProtectionExport>,
}

impl<S: GuardianReplayState> fmt::Debug for GuardianDaemon<S> {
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

impl<S: GuardianReplayState> GuardianDaemon<S> {
    /// Initializes a new [`GuardianDaemon`], loading per-chain monotonic `last_accepted_seq` and
    /// `min_reorg_epoch` state from `journal`'s `redb` database so restarts never allow replay or
    /// stale pre-reorg pins (`C2-02`, `C2-03`).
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
        let persisted = init_guardian_tables(&journal)?;
        Ok(Self {
            config,
            hmac_key,
            journal: Arc::new(journal),
            seq_tracker: seq_guard::GuardianSeqTracker::new(
                persisted.per_chain_seq,
                persisted.legacy_global_floor,
            ),
            min_reorg_epoch_by_chain: persisted.min_reorg_epoch_by_chain,
            policy,
            signer: None,
            registry: None,
            state_db,
            broadcaster: Arc::new(broadcaster),
            plans: BTreeMap::new(),
            threat_txs: BTreeMap::new(),
            pin_code_cache: PinCodeVerificationCache::default(),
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

    /// Authenticates and registers a guardian-local pre-authorized exit plan indexed by
    /// `(plan.policy_id, plan.exit_plan_digest)` (`C2-04`).
    ///
    /// Recomputes and verifies `outer_executable.id`, `approval.digest`, `approval.executables`,
    /// `base_simulation_certificate.approval_digest`, and `exit_plan_digest`, and rejects
    /// conflicting replacements under an already-registered `(policy_id, exit_plan_digest)` key.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::IntentMismatch`] (`E9130`) if any cryptographic commitment fails
    /// verification or if a different plan is already registered under the same key.
    pub fn register_exit_plan(&mut self, plan: RegisteredExitPlan) -> Result<(), GuardianError> {
        validate_registered_exit_plan(&plan)?;
        let key = (plan.policy_id, plan.exit_plan_digest);
        if let Some(existing) = self.plans.get(&key) {
            if *existing == plan {
                return Ok(());
            }
            return Err(GuardianError::IntentMismatch(format!(
                "conflicting exit plan replacement rejected for policy_id={} exit_plan_digest={}",
                plan.policy_id, plan.exit_plan_digest
            )));
        }
        self.plans.insert(key, plan);
        Ok(())
    }

    /// Returns the number of authenticated exit plans currently registered in this daemon.
    #[must_use]
    pub fn registered_plan_count(&self) -> usize {
        self.plans.len()
    }

    /// Registers raw EIP-2718 bytes for a threat transaction hash `tx_hash` used in Ethereum L1
    /// atomic backrun / frontrun bundle assembly and sequential `evm2` replay (`C2-10`).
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

    /// Returns the highest durably persisted `intent_seq` accepted across all chains.
    #[must_use]
    pub fn last_accepted_seq(&self) -> Option<u64> {
        self.seq_tracker.last_accepted_seq()
    }

    /// Returns the highest durably persisted `intent_seq` accepted for `chain_id` (`C2-03`).
    #[must_use]
    pub fn last_accepted_seq_for_chain(&self, chain_id: u64) -> Option<u64> {
        self.seq_tracker.last_accepted_seq_for_chain(chain_id)
    }

    /// Returns the most recent Tier 0 unsigned export payload, if any.
    #[must_use]
    pub const fn last_unsigned_export(&self) -> Option<&UnsignedProtectionExport> {
        self.last_unsigned_export.as_ref()
    }

    /// Borrows the underlying durable [`ExecutionJournal`].
    #[must_use]
    pub fn journal(&self) -> &ExecutionJournal {
        self.journal.as_ref()
    }

    /// Borrows the active [`GuardianCustodyPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &GuardianCustodyPolicy {
        &self.policy
    }

    /// Resumes an unbroadcasted `ReservedPendingBroadcast` Ethereum L1 private PBS bundle entry
    /// strictly over the private PBS builder rail (NEVER public RPC; `C2-11`).
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Exec`] if the journal row does not exist or is not an
    /// unbroadcasted private PBS reservation, [`GuardianError::IntentExpired`] if the original
    /// intent deadline has elapsed, or [`GuardianError::BuilderBroadcastFailed`] if submission
    /// fails.
    #[expect(
        clippy::too_many_lines,
        reason = "rehydrates private PBS bundle reservation, rechecks deadline, and broadcasts strictly to builders"
    )]
    pub async fn resume_pending_pbs_bundle(
        &self,
        executable_id: ExecutableId,
    ) -> Result<GuardianBroadcastOutcome, GuardianError> {
        let (execution_id, tx_index) = executable_row(executable_id);
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(GuardianError::Storage(format!(
                "no journal reservation found for executable_id={executable_id}"
            )));
        };
        if entry.state != TxJournalState::ReservedPendingBroadcast {
            return Err(GuardianError::Storage(format!(
                "journal entry for executable_id={executable_id} is not ReservedPendingBroadcast (state={:?})",
                entry.state
            )));
        }
        let SubmissionRail::PrivatePbsBundle {
            conditioning,
            threat_tx_raw,
            target_block,
            replacement_uuid,
            intent_expires_at_unix,
        } = &entry.submission_rail
        else {
            return Err(GuardianError::IntentMismatch(format!(
                "journal entry for executable_id={executable_id} is not a PrivatePbsBundle reservation"
            )));
        };
        let now_unix = self.clock.now_unix_secs()?;
        if now_unix > *intent_expires_at_unix {
            return Err(GuardianError::IntentExpired(format!(
                "pending PBS bundle expired before resume (now={now_unix}, expires_at={intent_expires_at_unix})"
            )));
        }
        let raw_eip2718 = entry.raw_eip2718.as_slice();
        if raw_eip2718.is_empty() {
            return Err(GuardianError::Storage(format!(
                "pending PBS journal entry for executable_id={executable_id} is missing raw_eip2718 bytes"
            )));
        }
        if keccak256(raw_eip2718) != entry.raw_tx_digest {
            return Err(GuardianError::Storage(format!(
                "pending PBS journal entry raw_eip2718 hash mismatch for executable_id={executable_id}"
            )));
        }
        if self.broadcaster.config().ethereum_builders.is_empty() {
            return Err(GuardianError::BuilderBroadcastFailed {
                endpoint: "<none>".to_owned(),
                detail: "no Ethereum L1 PBS builder URLs configured for PBS resume".to_owned(),
            });
        }
        if let Some(uuid) = *replacement_uuid {
            let outstanding: Vec<String> = self
                .broadcaster
                .config()
                .ethereum_builders
                .iter()
                .map(|url| url.as_str().to_owned())
                .collect();
            let existing = load_active_bundle_record(&self.journal, &uuid)?;
            let (pinned_block_hash, intent_seq) = existing.map_or((B256::ZERO, 0), |rec| {
                (rec.pinned_block_hash, rec.intent_seq)
            });
            persist_active_bundle(
                &self.journal,
                &ActiveBundleRecord {
                    replacement_uuid: uuid,
                    chain: entry.chain,
                    pinned_block_hash,
                    tx_hash: entry.raw_tx_digest,
                    executable_id,
                    intent_seq,
                    outstanding_builders: outstanding,
                },
            )?;
        }

        let report = self
            .broadcaster
            .submit_l1_bundle_detailed(
                map_journal_conditioning_to_wire(*conditioning),
                entry.raw_tx_digest,
                raw_eip2718,
                threat_tx_raw.as_deref(),
                *target_block,
                *replacement_uuid,
            )
            .await?;

        if let Some(uuid) = *replacement_uuid {
            let mut outstanding = Vec::with_capacity(
                report
                    .accepted_builders
                    .len()
                    .saturating_add(report.ambiguous_builders.len()),
            );
            for url in &report.accepted_builders {
                outstanding.push(url.to_owned());
            }
            for url in &report.ambiguous_builders {
                outstanding.push(url.to_owned());
            }
            if outstanding.is_empty() {
                remove_active_bundles(&self.journal, &[uuid])?;
            } else if load_active_bundle_record(&self.journal, &uuid)?.is_some() {
                update_active_bundle_builders(
                    &self.journal,
                    &uuid,
                    entry.chain,
                    B256::ZERO,
                    0,
                    outstanding,
                )?;
            }
        }

        if report.accepted_builders.is_empty() {
            let (endpoint, detail) = report
                .last_error
                .unwrap_or_else(|| ("<unknown>".to_owned(), "all builders failed".to_owned()));
            return Err(GuardianError::BuilderBroadcastFailed { endpoint, detail });
        }

        let mark_now = self.clock.now_unix_secs().unwrap_or(now_unix);
        let _ = self
            .journal
            .mark_broadcasted(execution_id, tx_index, report.tx_hash, mark_now)?;

        Ok(GuardianBroadcastOutcome {
            tx_hash: report.tx_hash,
            accepted_endpoints: report.accepted_builders.len(),
            replacement_uuid: report.replacement_uuid,
        })
    }

    /// Runs the authenticated UDS accept loop until `shutdown_rx` signals `true` (`C2-23`).
    ///
    /// Accepted peers perform socket I/O in spawned reader tasks, state validation / signing /
    /// replay / WAL persistence execute quickly and serially on `&mut self`, and slow builder or
    /// sequencer HTTP requests execute concurrently inside `io_tasks` so a stalled builder NEVER
    /// starves new UDS accepts, concurrent `ProtectionIntentCancel` messages, or `shutdown_rx`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardianError::Io`] or [`GuardianError::ExEx`] on unrecoverable listener accept
    /// errors.
    #[expect(
        clippy::too_many_lines,
        reason = "event loop multiplexing UDS accepts, fast state prep, concurrent builder I/O, and shutdown"
    )]
    pub async fn run_until_shutdown(
        &mut self,
        listener: &SecureUdsListener,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), GuardianError> {
        let (req_tx, mut req_rx) = mpsc::channel::<GuardianConnRequest>(64);
        let req_tx = Arc::new(req_tx);
        let (local_shutdown_tx, _) = watch::channel(false);
        let mut peer_tasks: JoinSet<()> = JoinSet::new();
        let mut io_tasks: JoinSet<()> = JoinSet::new();

        loop {
            if *shutdown_rx.borrow() {
                let _ = local_shutdown_tx.send(true);
                io_tasks.shutdown().await;
                peer_tasks.shutdown().await;
                return Ok(());
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        let _ = local_shutdown_tx.send(true);
                        io_tasks.shutdown().await;
                        peer_tasks.shutdown().await;
                        return Ok(());
                    }
                }
                Some(req) = req_rx.recv() => {
                    match self.prepare_hpmx_frame(req.lane_id, &req.payload) {
                        PreparedFrameAction::Immediate(ack, disposition) => {
                            let _ = req.reply_tx.send(GuardianConnReply {
                                ack,
                                disposition,
                                buf: req.payload,
                            });
                        }
                        PreparedFrameAction::DeferredBroadcast(task) => {
                            let intent_seq = task.intent_seq;
                            let chain_id = task.chain_id;
                            let reply_tx = req.reply_tx;
                            let buf = req.payload;
                            let mut task_shutdown = local_shutdown_tx.subscribe();
                            io_tasks.spawn(async move {
                                let res = tokio::select! {
                                    biased;
                                    () = wait_for_shutdown_signal(&mut task_shutdown) => return,
                                    res = execute_prepared_broadcast(*task) => res,
                                };
                                let (ack, disposition) =
                                    ack_from_trigger_result(intent_seq, chain_id, res);
                                let _ = reply_tx.send(GuardianConnReply {
                                    ack,
                                    disposition,
                                    buf,
                                });
                            });
                        }
                        PreparedFrameAction::DeferredCancel(task) => {
                            let (intent_seq, chain_id) = match &task {
                                PreparedCancelTask::L1Bundles {
                                    intent_seq,
                                    chain_id,
                                    ..
                                }
                                | PreparedCancelTask::L2Replacements {
                                    intent_seq,
                                    chain_id,
                                    ..
                                } => (*intent_seq, *chain_id),
                            };
                            let reply_tx = req.reply_tx;
                            let buf = req.payload;
                            let mut task_shutdown = local_shutdown_tx.subscribe();
                            io_tasks.spawn(async move {
                                let res = tokio::select! {
                                    biased;
                                    () = wait_for_shutdown_signal(&mut task_shutdown) => return,
                                    res = execute_prepared_cancel(task) => res,
                                };
                                let (ack, disposition) =
                                    ack_from_cancel_result(intent_seq, chain_id, res);
                                let _ = reply_tx.send(GuardianConnReply {
                                    ack,
                                    disposition,
                                    buf,
                                });
                            });
                        }
                    }
                }
                Some(_) = io_tasks.join_next(), if !io_tasks.is_empty() => {}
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
                            io_tasks.shutdown().await;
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

            let (ack, disposition) = match self.prepare_hpmx_frame(header.lane_id, &scratch) {
                PreparedFrameAction::Immediate(ack, disposition) => (ack, disposition),
                PreparedFrameAction::DeferredBroadcast(task) => {
                    let intent_seq = task.intent_seq;
                    let chain_id = task.chain_id;
                    let res = execute_prepared_broadcast(*task).await;
                    ack_from_trigger_result(intent_seq, chain_id, res)
                }
                PreparedFrameAction::DeferredCancel(task) => {
                    let (intent_seq, chain_id) = match &task {
                        PreparedCancelTask::L1Bundles {
                            intent_seq,
                            chain_id,
                            ..
                        }
                        | PreparedCancelTask::L2Replacements {
                            intent_seq,
                            chain_id,
                            ..
                        } => (*intent_seq, *chain_id),
                    };
                    let res = execute_prepared_cancel(task).await;
                    ack_from_cancel_result(intent_seq, chain_id, res)
                }
            };
            write_ack_frame_vectored(stream, &ack, disposition).await?;
        }
    }

    fn prepare_hpmx_frame(&mut self, lane_id: u8, payload: &HpmxAlignedBuf) -> PreparedFrameAction {
        match lane_id {
            GUARDIAN_LANE_TRIGGER_INTENT => {
                match deserialize_rkyv_payload::<ProtectionTriggerIntent>(payload) {
                    Ok(intent) => match self.prepare_trigger_intent(&intent) {
                        Ok(PreparedTriggerAction::ImmediateAck(ack)) => {
                            let (ack, disp) = ack_from_trigger_result(
                                intent.intent_seq,
                                intent.chain_id,
                                Ok(ack),
                            );
                            PreparedFrameAction::Immediate(ack, disp)
                        }
                        Ok(PreparedTriggerAction::NetworkBroadcast(task)) => {
                            PreparedFrameAction::DeferredBroadcast(task)
                        }
                        Err(err) => {
                            let (ack, disp) = ack_from_trigger_result(
                                intent.intent_seq,
                                intent.chain_id,
                                Err(err),
                            );
                            PreparedFrameAction::Immediate(ack, disp)
                        }
                    },
                    Err(err) => PreparedFrameAction::Immediate(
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
                    Ok(cancel) => match self.prepare_intent_cancel(&cancel) {
                        Ok(task) => PreparedFrameAction::DeferredCancel(task),
                        Err(err) => {
                            let (ack, disp) = ack_from_cancel_result(
                                cancel.intent_seq,
                                cancel.chain_id,
                                Err(err),
                            );
                            PreparedFrameAction::Immediate(ack, disp)
                        }
                    },
                    Err(err) => PreparedFrameAction::Immediate(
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
            other_lane => PreparedFrameAction::Immediate(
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
        let res = match self.prepare_trigger_intent(intent) {
            Ok(PreparedTriggerAction::ImmediateAck(ack)) => Ok(ack),
            Ok(PreparedTriggerAction::NetworkBroadcast(task)) => {
                execute_prepared_broadcast(*task).await
            }
            Err(err) => Err(err),
        };
        ack_from_trigger_result(intent.intent_seq, intent.chain_id, res).0
    }

    /// Processes one [`ProtectionIntentCancel`] end-to-end and returns a structured
    /// [`ProtectionIntentAck`].
    pub async fn handle_intent_cancel(
        &mut self,
        cancel: &ProtectionIntentCancel,
    ) -> ProtectionIntentAck {
        let res = match self.prepare_intent_cancel(cancel) {
            Ok(task) => execute_prepared_cancel(task).await,
            Err(err) => Err(err),
        };
        ack_from_cancel_result(cancel.intent_seq, cancel.chain_id, res).0
    }

    #[expect(
        clippy::too_many_lines,
        reason = "ordered fail-closed trigger authentication, custody checks, replay, signing, gate, and WAL"
    )]
    fn prepare_trigger_intent(
        &mut self,
        intent: &ProtectionTriggerIntent,
    ) -> Result<PreparedTriggerAction, GuardianError> {
        let now_unix_secs = self.clock.now_unix_secs()?;

        // 1. Authenticate HMAC-SHA256, per-chain monotonic intent_seq, and +12s TTL (`C2-03`).
        let verified_seq = self.seq_tracker.verify_trigger_intent(
            self.hmac_key.as_bytes(),
            intent,
            now_unix_secs,
        )?;
        persist_last_accepted_seq(&self.journal, verified_seq.chain_id(), verified_seq.seq())?;
        self.seq_tracker.advance_verified_seq(verified_seq)?;

        // 2. Resolve registered exit plan strictly by (policy_id, exit_plan_digest).
        let policy_id = intent.policy_id.to_b256();
        let exit_plan_digest = intent.exit_plan_digest.to_b256();
        let pin = OverlayPin::try_from(intent.overlay_pin)?;
        if let Some(&min_epoch) = self.min_reorg_epoch_by_chain.get(&intent.chain_id)
            && pin.reorg_epoch < min_epoch
        {
            return Err(GuardianError::Sim(SimError::ReorgDetected {
                expected: pin.canonical_block_hash,
                observed: B256::ZERO,
            }));
        }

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
        if let Some(commitment) = &plan.hot_exit_commitment {
            let intent_pos = intent.position_key.to_b256();
            if commitment.position_key != intent_pos
                || commitment.unwind_pct_bps != intent.unwind_pct_bps
                || commitment.custody_tier != intent.custody_tier
            {
                return Err(GuardianError::IntentMismatch(format!(
                    "intent (position_key={intent_pos}, unwind_pct_bps={}, tier={:?}) disagrees with authenticated HotExitPlanCommitment",
                    intent.unwind_pct_bps, intent.custody_tier
                )));
            }
        }

        // 3. `C2-02`: Bind the replay database strictly to the requested OverlayPin!
        let bound_db = self.state_db.resolve_for_pin(&pin)?;

        // 4. Enforce custody-tier invariants against live bound state (`C2-05..C2-09`, `C2-18`,
        // `C2-20`, `C2-22`) BEFORE touching any signer or RPC.
        self.verify_custody_policy_for_plan(plan, &bound_db, now_unix_secs)?;

        // 5. `C2-07`: Revalidate ALL sealed `code_pins` against the bound replay state (reusing
        // a single Evm2ReplaySession and bounded canonical-pin cache while staying strictly live
        // on preconf/zero-root pins and clearing immediately on any pin change).
        verify_sealed_code_pins_with_cache(
            &bound_db,
            &pin,
            plan.chain,
            &plan.outer_executable,
            &mut self.pin_code_cache,
        )?;

        // 6. Tier 0 fast-path: independent unsigned evm2 replay + JSON export (ZERO signer touch!).
        if matches!(self.policy, GuardianCustodyPolicy::UnsignedOnly { .. }) {
            let outcome = self.simulate_unsigned_executable(&bound_db, &pin, plan)?;
            let gate_cert = build_gate_certificate(plan, &pin, None, &outcome);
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
            let plan_chain = plan.chain;
            drop(bound_db);
            self.last_unsigned_export = Some(UnsignedProtectionExport {
                intent_seq: intent.intent_seq,
                chain: plan_chain,
                exit_plan_digest,
                payload_json,
                written_path,
            });
            return Ok(PreparedTriggerAction::ImmediateAck(ProtectionIntentAck {
                intent_seq: intent.intent_seq,
                chain_id: intent.chain_id,
                status: GuardianIntentStatus::Accepted,
                diag_code: None,
                tx_hash: None,
                detail: "Tier 0 unsigned SealedExecutable + SimulationCertificate exported"
                    .to_owned(),
            }));
        }

        // 7. Custody-enabled Tiers 1 & 2: verify signer & EIP-7702 delegate, resolve threat tx
        // BEFORE replay/nonce reservation, replay in exact bundle order, recheck clock, gate,
        // journal with submission rail, and persist crash-safe WAL BEFORE network I/O!
        let custody_signer = self.signer.as_ref().ok_or_else(|| {
            GuardianError::MissingSigner(format!(
                "custody tier {configured_tier:?} requires an ExecutionSigner"
            ))
        })?;
        let outer_tx = eoa_tx(&plan.outer_executable)?;
        verify_sender_not_unpinned_eip7702(&bound_db, outer_tx.from, &plan.outer_executable)?;

        let fees = compute_bounded_eip1559_fees(
            plan,
            intent,
            self.broadcaster.config().arbitrum_tip_mode,
        )?;
        let gas_limit = plan
            .default_gas_limit
            .min(plan.outer_executable.gas_ceiling);
        let signed = sign_eoa_executable(custody_signer, &plan.outer_executable, &fees, gas_limit)?;

        // `C2-10`: Resolve `threat_raw` BEFORE replay and BEFORE `reserve_attempt`!
        let threat_raw_bytes: Option<Bytes> = if plan.chain == Chain::EthereumMainnet {
            match intent.bundle_conditioning {
                BundleConditioningMode::L1AtomicBackrun
                | BundleConditioningMode::L1AtomicFrontrunIfPreserving => {
                    let Some(wire_hash) = intent.threat_tx_hash else {
                        return Err(GuardianError::BuilderBroadcastFailed {
                            endpoint: "<pre-flight>".to_owned(),
                            detail: format!(
                                "{:?} requires threat_tx_hash and raw T_threat EIP-2718 bytes before replay",
                                intent.bundle_conditioning
                            ),
                        });
                    };
                    let threat_hash = wire_hash.to_b256();
                    let Some(raw) = self.threat_txs.get(&threat_hash) else {
                        return Err(GuardianError::BuilderBroadcastFailed {
                            endpoint: "<pre-flight>".to_owned(),
                            detail: format!(
                                "{:?} missing registered raw EIP-2718 bytes for threat_tx_hash {threat_hash}",
                                intent.bundle_conditioning
                            ),
                        });
                    };
                    Some(Bytes::clone(raw))
                }
                BundleConditioningMode::L1PrivateStandaloneCredible
                | BundleConditioningMode::L2SequencerPga => None,
            }
        } else {
            None
        };

        // Verify broadcast rail configuration exists BEFORE reserving nonce or persisting WAL!
        match plan.chain {
            Chain::EthereumMainnet => {
                if self.broadcaster.config().ethereum_builders.is_empty() {
                    return Err(GuardianError::BuilderBroadcastFailed {
                        endpoint: "<none>".to_owned(),
                        detail: "no Ethereum L1 PBS builder URLs configured".to_owned(),
                    });
                }
            }
            Chain::Base | Chain::Optimism | Chain::ArbitrumOne => {
                if !self
                    .broadcaster
                    .config()
                    .sequencer_rpcs
                    .contains_key(&plan.chain)
                {
                    return Err(GuardianError::SequencerBroadcastFailed {
                        chain: plan.chain,
                        detail: format!("no sequencer/local RPC URL configured for {}", plan.chain),
                    });
                }
            }
        }

        // `C2-10` & `C2-16`: Independent local evm2 replay in the EXACT requested L1 bundle order
        // (or single L2 tx under genuine ChainSimulator::ArbitrumOne / Base / Optimism).
        let chain_sim = self.build_chain_simulator(&pin)?;
        let outcome = self.simulate_signed_bundle_or_tx(
            &bound_db,
            chain_sim,
            plan.chain,
            intent.bundle_conditioning,
            &signed,
            threat_raw_bytes.as_deref(),
        )?;

        // `C2-15`: Recheck clock AFTER signing & evm2 replay before gating & journaling.
        let gate_now = self.clock.now_unix_secs()?;
        if gate_now > intent.expires_at_unix_secs || gate_now >= plan.outer_executable.deadline {
            return Err(GuardianError::IntentExpired(format!(
                "intent expired during signing/evm2 replay (now={gate_now}, intent_expires_at={}, exe_deadline={})",
                intent.expires_at_unix_secs, plan.outer_executable.deadline
            )));
        }

        let gate_cert = build_gate_certificate(plan, &pin, Some(signed.tx_hash()), &outcome);
        let pbs_retry_policy = if plan.chain == Chain::EthereumMainnet {
            PendingPbsRetryPolicy::AllowUnbroadcastedPbs
        } else {
            PendingPbsRetryPolicy::Deny
        };
        let auth = verify_executable_gate_with_pbs_policy(
            &plan.approval,
            &plan.outer_executable,
            &gate_cert,
            &self.journal,
            gate_now,
            &signed,
            pbs_retry_policy,
        )?;

        let target_block = pin.canonical_block_number.saturating_add(1);
        let submission_rail = if plan.chain == Chain::EthereumMainnet {
            SubmissionRail::PrivatePbsBundle {
                conditioning: map_bundle_conditioning_to_journal(intent.bundle_conditioning),
                threat_tx_raw: threat_raw_bytes.as_ref().map(|b| b.to_vec()),
                target_block,
                replacement_uuid: intent.replacement_uuid,
                intent_expires_at_unix: intent.expires_at_unix_secs,
            }
        } else {
            SubmissionRail::PublicRpc
        };

        let (exec_id, tx_idx) = executable_row(plan.outer_executable.id);
        let is_pbs_resume = plan.chain == Chain::EthereumMainnet
            && self.journal.load_entry(exec_id, tx_idx)?.is_some_and(|e| {
                e.state == TxJournalState::ReservedPendingBroadcast
                    && e.submission_rail.is_private_pbs()
            });
        let reservation = ExecutableReservation {
            attempt: auth.attempt(),
            signed: &signed,
            now_unix_secs: gate_now,
            submission_rail,
        };
        if is_pbs_resume {
            self.journal.resume_pending_pbs_attempt(reservation)?;
        } else {
            self.journal.reserve_attempt(reservation)?;
        }

        // `C2-12`, `C2-13`, `C2-14`: Crash-safe WAL persistence BEFORE contacting ANY builder or
        // sequencer RPC!
        match plan.chain {
            Chain::EthereumMainnet => {
                if let Some(uuid) = intent.replacement_uuid {
                    let outstanding_builders: Vec<String> = self
                        .broadcaster
                        .config()
                        .ethereum_builders
                        .iter()
                        .map(|url| url.as_str().to_owned())
                        .collect();
                    persist_active_bundle(
                        &self.journal,
                        &ActiveBundleRecord {
                            replacement_uuid: uuid,
                            chain: plan.chain,
                            pinned_block_hash: pin.canonical_block_hash,
                            tx_hash: signed.tx_hash(),
                            executable_id: plan.outer_executable.id,
                            intent_seq: intent.intent_seq,
                            outstanding_builders,
                        },
                    )?;
                }
            }
            Chain::Base | Chain::Optimism | Chain::ArbitrumOne => {
                let cancel_fee_ceiling = plan
                    .approval
                    .cancel_fee_ceilings
                    .get(&plan.chain)
                    .or_else(|| plan.approval.fee_ceilings.get(&plan.chain))
                    .copied()
                    .ok_or_else(|| {
                        GuardianError::FeeCapExceeded(format!(
                            "PlanApproval lacks cancel_fee_ceilings for {}",
                            plan.chain
                        ))
                    })?;
                persist_active_l2_exit(
                    &self.journal,
                    &ActiveL2ExitRecord {
                        chain: plan.chain,
                        pinned_block_hash: pin.canonical_block_hash,
                        executable_id: plan.outer_executable.id,
                        sender: outer_tx.from,
                        nonce: outer_tx.nonce,
                        tx_hash: signed.tx_hash(),
                        max_fee_per_gas: fees.max_fee_per_gas,
                        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
                        cancel_fee_ceiling,
                        intent_seq: intent.intent_seq,
                    },
                )?;
            }
        }

        Ok(PreparedTriggerAction::NetworkBroadcast(Box::new(
            PreparedBroadcastTask {
                journal: Arc::clone(&self.journal),
                broadcaster: Arc::clone(&self.broadcaster),
                clock: share_broadcast_clock(&self.clock),
                intent_seq: intent.intent_seq,
                chain_id: intent.chain_id,
                plan_chain: plan.chain,
                executable_id: plan.outer_executable.id,
                pinned_block_hash: pin.canonical_block_hash,
                signed,
                conditioning: intent.bundle_conditioning,
                threat_raw_eip2718: threat_raw_bytes,
                target_block,
                replacement_uuid: intent.replacement_uuid,
                intent_expires_at_unix: intent.expires_at_unix_secs,
                executable_deadline: plan.outer_executable.deadline,
            },
        )))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "prepares authenticated L1 builder cancel targets or L2 same-nonce fee-bumped replacements"
    )]
    fn prepare_intent_cancel(
        &mut self,
        cancel: &ProtectionIntentCancel,
    ) -> Result<PreparedCancelTask, GuardianError> {
        let now_unix_secs = self.clock.now_unix_secs()?;

        let verified_seq = self.seq_tracker.verify_cancel_intent(
            self.hmac_key.as_bytes(),
            cancel,
            now_unix_secs,
        )?;
        persist_last_accepted_seq(&self.journal, verified_seq.chain_id(), verified_seq.seq())?;
        self.seq_tracker.advance_verified_seq(verified_seq)?;

        let chain = Chain::from_chain_id(cancel.chain_id)
            .map_err(|err| GuardianError::IntentMismatch(err.to_string()))?;

        // Advance durable per-chain minimum reorg epoch so stale pre-reorg trigger pins are
        // rejected fail-closed (`C2-02`).
        persist_min_reorg_epoch(&self.journal, cancel.chain_id, cancel.reorg_epoch)?;
        let current_epoch = self
            .min_reorg_epoch_by_chain
            .get(&cancel.chain_id)
            .copied()
            .unwrap_or(0);
        if cancel.reorg_epoch > current_epoch {
            self.min_reorg_epoch_by_chain
                .insert(cancel.chain_id, cancel.reorg_epoch);
        }

        let orphaned_block = cancel.orphaned_block_hash.to_b256();
        if chain == Chain::EthereumMainnet {
            let plan = resolve_l1_cancel_targets(
                &self.journal,
                chain,
                orphaned_block,
                &cancel.replacement_uuids,
                &self.broadcaster.config().ethereum_builders,
            )?;

            return Ok(PreparedCancelTask::L1Bundles {
                journal: Arc::clone(&self.journal),
                broadcaster: Arc::clone(&self.broadcaster),
                intent_seq: cancel.intent_seq,
                chain_id: cancel.chain_id,
                chain,
                orphaned_block_hash: orphaned_block,
                reorg_epoch: cancel.reorg_epoch,
                plan,
            });
        }

        // `C2-14`: L2 reorg cancellation (Base, Optimism, Arbitrum One) — sign a same-nonce
        // zero-value self-transfer bumped >= 12.5% bounded by `cancel_fee_ceiling` for every
        // active exit pinned to `orphaned_block`.
        let active_l2 = collect_active_l2_exits_for_block(&self.journal, chain, orphaned_block)?;
        let mut replacements = Vec::with_capacity(active_l2.len());
        if !active_l2.is_empty() {
            let custody_signer = self.signer.as_ref().ok_or_else(|| {
                GuardianError::MissingSigner(format!(
                    "cannot submit same-nonce {chain} cancellation replacement without ExecutionSigner"
                ))
            })?;
            let mut validated_records = Vec::with_capacity(active_l2.len());
            let mut cancel_txs = Vec::with_capacity(active_l2.len());
            for record in active_l2 {
                if custody_signer.address() != record.sender {
                    return Err(GuardianError::MissingSigner(format!(
                        "signer {} does not match active {chain} exit sender {}",
                        custody_signer.address(),
                        record.sender
                    )));
                }
                let bumped_priority = min_replacement_fee_bump(record.max_priority_fee_per_gas)?;
                let bumped_max_fee =
                    min_replacement_fee_bump(record.max_fee_per_gas)?.max(bumped_priority);
                if bumped_max_fee > record.cancel_fee_ceiling.max_fee_per_gas
                    || bumped_priority > record.cancel_fee_ceiling.max_priority_fee_per_gas
                {
                    return Err(GuardianError::FeeCapExceeded(format!(
                        "{chain} cancellation replacement fee (max_fee={bumped_max_fee}, priority={bumped_priority}) exceeds cancel_fee_ceiling (max_fee={}, priority={})",
                        record.cancel_fee_ceiling.max_fee_per_gas,
                        record.cancel_fee_ceiling.max_priority_fee_per_gas
                    )));
                }
                cancel_txs.push(TxEip1559 {
                    chain_id: chain.chain_id().0,
                    nonce: record.nonce,
                    gas_limit: CANCEL_GAS_LIMIT,
                    max_fee_per_gas: bumped_max_fee,
                    max_priority_fee_per_gas: bumped_priority,
                    to: TxKind::Call(record.sender),
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    input: AlloyBytes::new(),
                });
                validated_records.push((record, bumped_max_fee, bumped_priority));
            }
            let signed_cancels = sign_eoa_txs_to_raw_rlp(custody_signer, cancel_txs)?;
            for ((record, bumped_max_fee, bumped_priority), signed_cancel) in
                validated_records.into_iter().zip(signed_cancels)
            {
                replacements.push(PreparedL2Replacement {
                    record,
                    cancel_tx_hash: signed_cancel.tx_hash,
                    cancel_raw_eip2718: signed_cancel.raw_eip2718,
                    cancel_max_fee_per_gas: bumped_max_fee,
                    cancel_max_priority_fee_per_gas: bumped_priority,
                });
            }
        }

        Ok(PreparedCancelTask::L2Replacements {
            journal: Arc::clone(&self.journal),
            broadcaster: Arc::clone(&self.broadcaster),
            clock: share_broadcast_clock(&self.clock),
            intent_seq: cancel.intent_seq,
            chain_id: cancel.chain_id,
            chain,
            reorg_epoch: cancel.reorg_epoch,
            replacements,
        })
    }

    fn verify_custody_policy_for_plan<B: SimStateRead>(
        &self,
        plan: &RegisteredExitPlan,
        bound_db: &B,
        now_unix_secs: u64,
    ) -> Result<(), GuardianError> {
        match (&self.policy, &plan.custody_artifact) {
            (GuardianCustodyPolicy::UnsignedOnly { .. }, _) => Ok(()),
            (
                GuardianCustodyPolicy::MakinaCaliberLeaf(cfg),
                CustodyExitArtifact::MakinaLeaf(artifact),
            ) => {
                // `C2-20`: Honor `MakinaLeafGuardConfig.expected_holder` fail-closed.
                if !cfg.expected_holder.is_zero() && plan.holder != cfg.expected_holder {
                    return Err(GuardianError::MakinaLeafInvalid(format!(
                        "plan/intent holder {} != configured Makina expected_holder {}",
                        plan.holder, cfg.expected_holder
                    )));
                }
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
                    bound_db,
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
                    bound_db,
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

    /// Builds a chain-accurate [`ChainSimulator`] for `pin`, using genuine
    /// `ChainSimulator::ArbitrumOne` Nitro execution semantics on Arbitrum (`C2-16`).
    fn build_chain_simulator(&self, pin: &OverlayPin) -> Result<ChainSimulator, GuardianError> {
        let header = overlay_pin_to_snapshot_header(pin);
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

        if pin.chain == Chain::ArbitrumOne {
            let Some(da_model @ RollupDaModel::ArbitrumNitro { .. }) =
                self.config.arbitrum_da_model
            else {
                return Err(GuardianError::Sim(SimError::ContextMismatch(
                    "Arbitrum simulation requires a pinned Nitro gas quote".to_owned(),
                )));
            };
            return Ok(sim.with_arbitrum_da_model(da_model)?);
        }
        Ok(sim)
    }

    /// Independently replays an L1 bundle in its exact requested transaction order (`C2-10`) or a
    /// single L2 transaction (`C2-16`) inside one sequential `evm2` session.
    fn simulate_signed_bundle_or_tx<B: SimStateRead>(
        &self,
        bound_db: &B,
        chain_sim: ChainSimulator,
        chain: Chain,
        conditioning: BundleConditioningMode,
        signed: &SignedEnvelope,
        threat_raw_eip2718: Option<&[u8]>,
    ) -> Result<ReplayTxOutcome, GuardianError> {
        let mut session = Evm2ReplaySession::new(chain_sim, bound_db);
        let opts = ReplayOptions::full_certification(
            self.config.max_call_frames,
            self.config.memory_limit_bytes,
        );
        if chain == Chain::EthereumMainnet {
            match conditioning {
                BundleConditioningMode::L1AtomicBackrun => {
                    let Some(threat_raw) = threat_raw_eip2718 else {
                        return Err(GuardianError::IndependentSimFailed {
                            detail: "L1AtomicBackrun replay requires raw T_threat bytes".to_owned(),
                        });
                    };
                    let threat_outcome = session
                        .execute_raw_eip2718_tx(threat_raw, None, opts)
                        .map_err(|err| GuardianError::IndependentSimFailed {
                            detail: format!("L1AtomicBackrun threat tx replay failed: {err}"),
                        })?;
                    if !threat_outcome.is_success() {
                        return Err(GuardianError::IndependentSimFailed {
                            detail: format!(
                                "L1AtomicBackrun threat tx did not succeed (stop_reason={:?})",
                                threat_outcome.stop_reason
                            ),
                        });
                    }
                    let exit_outcome = session.execute_raw_eip2718_tx(
                        signed.raw_eip2718().as_ref(),
                        None,
                        opts,
                    )?;
                    validate_replay_outcome(&exit_outcome)?;
                    return Ok(exit_outcome);
                }
                BundleConditioningMode::L1AtomicFrontrunIfPreserving => {
                    let Some(threat_raw) = threat_raw_eip2718 else {
                        return Err(GuardianError::IndependentSimFailed {
                            detail:
                                "L1AtomicFrontrunIfPreserving replay requires raw T_threat bytes"
                                    .to_owned(),
                        });
                    };
                    let exit_outcome = session.execute_raw_eip2718_tx(
                        signed.raw_eip2718().as_ref(),
                        None,
                        opts,
                    )?;
                    validate_replay_outcome(&exit_outcome)?;
                    let threat_outcome = session
                        .execute_raw_eip2718_tx(threat_raw, None, opts)
                        .map_err(|err| GuardianError::IndependentSimFailed {
                            detail: format!(
                                "L1AtomicFrontrunIfPreserving post-exit threat tx failed: {err}"
                            ),
                        })?;
                    if !threat_outcome.is_success() {
                        return Err(GuardianError::IndependentSimFailed {
                            detail: format!(
                                "L1AtomicFrontrunIfPreserving exit broke subsequent threat tx (stop_reason={:?})",
                                threat_outcome.stop_reason
                            ),
                        });
                    }
                    return Ok(exit_outcome);
                }
                BundleConditioningMode::L1PrivateStandaloneCredible
                | BundleConditioningMode::L2SequencerPga => {}
            }
        }
        let outcome = session.execute_raw_eip2718_tx(signed.raw_eip2718().as_ref(), None, opts)?;
        validate_replay_outcome(&outcome)?;
        Ok(outcome)
    }

    /// Independently replays an unsigned Tier 0 executable on `bound_db`, routing Safe envelopes
    /// through the Safe (`execTransaction` or ephemeral `DELEGATECALL` trampoline) with the
    /// submitter's real nonce so balances & allowances belong to the Safe (`C2-18`, `C2-19`).
    fn simulate_unsigned_executable<B: SimStateRead>(
        &self,
        bound_db: &B,
        pin: &OverlayPin,
        plan: &RegisteredExitPlan,
    ) -> Result<ReplayTxOutcome, GuardianError> {
        let opts = ReplayOptions::full_certification(
            self.config.max_call_frames,
            self.config.memory_limit_bytes,
        );
        let gas_limit = plan
            .default_gas_limit
            .min(plan.outer_executable.gas_ceiling);
        let max_fee = plan.default_max_fee_per_gas.max(pin.effective_base_fee_wei);
        let max_priority = plan.default_max_priority_fee_per_gas;

        match &plan.outer_executable.envelope {
            Envelope::Eoa(tx) => {
                let chain_sim = self.build_chain_simulator(pin)?;
                let mut session = Evm2ReplaySession::new(chain_sim, bound_db);
                let req = ReplayTxRequest::eip1559_call(
                    tx.from,
                    tx.to,
                    tx.value,
                    AlloyBytes::from(Bytes::clone(&tx.data.0)),
                    tx.nonce,
                    gas_limit,
                    max_fee,
                    max_priority,
                );
                let outcome = session.execute_tx(&req, opts)?;
                validate_replay_outcome(&outcome)?;
                Ok(outcome)
            }
            Envelope::Safe(safe_exec) => self.simulate_unsigned_safe_executable(
                bound_db,
                pin,
                safe_exec,
                gas_limit,
                max_fee,
                max_priority,
                opts,
            ),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "explicit Safe Tier-0 replay via live execTransaction or ephemeral DELEGATECALL trampoline"
    )]
    fn simulate_unsigned_safe_executable<B: SimStateRead>(
        &self,
        bound_db: &B,
        pin: &OverlayPin,
        safe_exec: &SafeExecutable,
        gas_limit: u64,
        max_fee: u128,
        max_priority: u128,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, GuardianError> {
        // `C2-18`: Never certify SafeTx::Rejection nonce-burn transactions as protection exits.
        let SafeTx::Batch {
            multisend,
            data: multisend_data,
        } = &safe_exec.tx
        else {
            return Err(GuardianError::SafeModuleOrGuardPolicy(
                "Tier 0 Safe export rejects SafeTx::Rejection nonce-burn transactions (E7106)"
                    .to_owned(),
            ));
        };
        if !matches_safe_multisend_calldata(multisend_data.as_ref(), &safe_exec.inner) {
            return Err(GuardianError::SafeModuleOrGuardPolicy(
                "Tier 0 Safe MultiSend calldata does not match inner calls (E7106)".to_owned(),
            ));
        }

        // Verify both Safe and MultiSend contracts are deployed in bound replay state.
        let safe_account = bound_db
            .basic_account(safe_exec.safe.address)?
            .ok_or_else(|| GuardianError::IndependentSimFailed {
                detail: format!(
                    "Safe {} has no deployed account in bound replay state",
                    safe_exec.safe.address
                ),
            })?;
        let _ = read_live_runtime_codehash(bound_db, safe_exec.safe.address)?;
        let _ = read_live_runtime_codehash(bound_db, *multisend)?;

        // Read the submitter's real nonce from bound replay state (NOT hardcoded 0).
        let submitter_nonce = bound_db
            .basic_account(safe_exec.submitter)?
            .map_or(0, |acc| acc.nonce);

        // Probe whether the deployed Safe implements full Gnosis Safe `getThreshold()` + `nonce()`.
        let probe_sim = self.build_chain_simulator(pin)?;
        let mut probe_session = Evm2ReplaySession::new(probe_sim, bound_db);
        let live_threshold = probe_session
            .static_view_bytes(safe_exec.safe.address, &getThresholdCall::SELECTOR)
            .ok()
            .filter(|out| out.len() == 32)
            .and_then(|out| usize::try_from(U256::from_be_slice(out.as_ref())).ok());
        let live_nonce = probe_session
            .static_view_bytes(safe_exec.safe.address, &nonceCall::SELECTOR)
            .ok()
            .filter(|out| out.len() == 32)
            .map(|out| U256::from_be_slice(out.as_ref()));

        if let (Some(threshold), Some(onchain_nonce)) = (live_threshold, live_nonce)
            && threshold >= 1
            && onchain_nonce == safe_exec.safe.nonce
            && safe_exec.safe.owners.len() >= threshold
        {
            // Real Gnosis Safe detected: seed `approvedHashes[owner][safe_tx_hash] = 1` (slot 8)
            // inside an ephemeral CoWStateDelta overlay and replay the real `execTransaction`.
            let expected_hash =
                compute_safe_eip712_tx_hash(pin.chain, &safe_exec.safe, &safe_exec.tx);
            let mut overlay = CoWStateDelta::new();
            for &owner in safe_exec.safe.owners.keys().take(threshold) {
                let slot = safe_approved_hash_storage_slot(owner, expected_hash);
                overlay.insert_storage(safe_exec.safe.address, slot, U256::from(1u64));
            }
            let exec_calldata = encode_safe_exec_transaction_prevalidated(
                *multisend,
                multisend_data.as_ref(),
                1u8, // DELEGATECALL
                threshold,
                safe_exec.safe.owners.keys().take(threshold),
            );
            let exec_sim = self.build_chain_simulator(pin)?;
            let mut session =
                Evm2ReplaySession::new(exec_sim, bound_db).with_initial_overlay(&overlay);
            let req = ReplayTxRequest::eip1559_call(
                safe_exec.submitter,
                safe_exec.safe.address,
                U256::ZERO,
                exec_calldata,
                submitter_nonce,
                gas_limit,
                max_fee,
                max_priority,
            );
            let outcome = session.execute_tx(&req, opts)?;
            validate_replay_outcome(&outcome)?;
            let emitted_success = outcome.logs.iter().any(|log| {
                log.address == safe_exec.safe.address
                    && log.topics().first() == Some(&SAFE_EXECUTION_SUCCESS_TOPIC)
            });
            let returned_true = outcome.output.len() == 32
                && U256::from_be_slice(outcome.output.as_ref()) == U256::from(1u64);
            if !emitted_success && !returned_true {
                return Err(GuardianError::IndependentSimFailed {
                    detail:
                        "Safe execTransaction replay did not emit ExecutionSuccess or return true"
                            .to_owned(),
                });
            }
            return Ok(outcome);
        }

        // Fallback for minimal/mock Safe deployments in offline witnesses: install an ephemeral
        // 54-byte `DELEGATECALL(gas, multisend, 0, calldatasize, 0, 0)` trampoline at
        // `safe.address` in a `CoWStateDelta` (preserving Safe's exact balance, nonce, and storage)
        // so inner calls execute with `msg.sender == safe.address` on the Safe's balances!
        let trampoline_bytes = build_safe_delegatecall_trampoline(*multisend);
        let trampoline_hash = keccak256(trampoline_bytes);
        let trampoline_code = SimBytecode::from_raw_checked(AlloyBytes::from(trampoline_bytes))?;
        let mut overlay = CoWStateDelta::new();
        overlay.insert_account(
            safe_exec.safe.address,
            SimAccountInfo::new(
                safe_account.balance,
                safe_account.nonce,
                trampoline_hash,
                Some(trampoline_code),
            ),
        );
        let trampoline_sim = self.build_chain_simulator(pin)?;
        let mut session =
            Evm2ReplaySession::new(trampoline_sim, bound_db).with_initial_overlay(&overlay);
        let req = ReplayTxRequest::eip1559_call(
            safe_exec.submitter,
            safe_exec.safe.address,
            U256::ZERO,
            AlloyBytes::from(Bytes::clone(&multisend_data.0)),
            submitter_nonce,
            gas_limit,
            max_fee,
            max_priority,
        );
        let outcome = session.execute_tx(&req, opts)?;
        validate_replay_outcome(&outcome)?;
        Ok(outcome)
    }
}

enum PreparedTriggerAction {
    ImmediateAck(ProtectionIntentAck),
    NetworkBroadcast(Box<PreparedBroadcastTask>),
}

/// Computes Gnosis Safe v1.3/v1.4 `approvedHashes[owner][safeTxHash]` storage slot (slot 8).
fn safe_approved_hash_storage_slot(owner: Address, safe_tx_hash: B256) -> U256 {
    let mut inner_preimage = [0u8; 64];
    if let Some(dst) = inner_preimage.get_mut(12..32) {
        dst.copy_from_slice(owner.as_slice());
    }
    if let Some(dst) = inner_preimage.get_mut(63) {
        *dst = 8u8;
    }
    let inner_slot = keccak256(inner_preimage);

    let mut outer_preimage = [0u8; 64];
    if let Some(dst) = outer_preimage.get_mut(0..32) {
        dst.copy_from_slice(safe_tx_hash.as_slice());
    }
    if let Some(dst) = outer_preimage.get_mut(32..64) {
        dst.copy_from_slice(inner_slot.as_slice());
    }
    U256::from_be_bytes(keccak256(outer_preimage).0)
}

/// Builds a 54-byte EVM trampoline executing `DELEGATECALL(gas, multisend, 0, calldatasize, 0, 0)`
/// and bubbling up return or revert data (`C2-19`).
fn build_safe_delegatecall_trampoline(multisend: Address) -> [u8; 54] {
    let mut code = [0u8; 54];
    let prefix: [u8; 14] = [
        0x36, // CALLDATASIZE
        0x60, 0x00, // PUSH1 0
        0x60, 0x00, // PUSH1 0
        0x37, // CALLDATACOPY
        0x60, 0x00, // PUSH1 0 (retSize)
        0x60, 0x00, // PUSH1 0 (retOffset)
        0x36, // CALLDATASIZE (argsSize)
        0x60, 0x00, // PUSH1 0 (argsOffset)
        0x73, // PUSH20 <multisend>
    ];
    let suffix: [u8; 20] = [
        0x5a, // GAS
        0xf4, // DELEGATECALL
        0x3d, // RETURNDATASIZE
        0x60, 0x00, // PUSH1 0
        0x60, 0x00, // PUSH1 0
        0x3e, // RETURNDATACOPY
        0x60, 0x31, // PUSH1 0x31 (JUMPDEST offset)
        0x57, // JUMPI
        0x3d, // RETURNDATASIZE
        0x60, 0x00, // PUSH1 0
        0xfd, // REVERT
        0x5b, // JUMPDEST (0x31)
        0x3d, // RETURNDATASIZE
        0x60, 0x00, // PUSH1 0
        0xf3, // RETURN
    ];
    if let Some(dst) = code.get_mut(0..14) {
        dst.copy_from_slice(&prefix);
    }
    if let Some(dst) = code.get_mut(14..34) {
        dst.copy_from_slice(multisend.as_slice());
    }
    if let Some(dst) = code.get_mut(34..54) {
        dst.copy_from_slice(&suffix);
    }
    code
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
    use std::pin::pin;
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
    use tokio::sync::Notify;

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

    fn reference_l2_batch_body_dom(chunk: &[(B256, &[u8])]) -> Bytes {
        let mut requests = Vec::with_capacity(chunk.len());
        for (idx, &(_expected_hash, raw_eip2718)) in chunk.iter().enumerate() {
            let id = u64::try_from(idx).unwrap_or(0).saturating_add(1);
            let raw_hex = format!("0x{}", hex::encode(raw_eip2718));
            requests.push(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "eth_sendRawTransaction",
                "params": [raw_hex]
            }));
        }
        let body = serde_json::Value::Array(requests);
        GuardianBroadcaster::serialize_json_rpc_body(&body).expect("reference DOM serialize")
    }

    #[test]
    fn direct_l2_batch_body_encoding_is_bit_exact_against_serde_json_value() {
        // 1. Empty batch
        let empty: &[(B256, &[u8])] = &[];
        let got_empty = GuardianBroadcaster::build_l2_batch_body(empty);
        let ref_empty = reference_l2_batch_body_dom(empty);
        assert_eq!(got_empty.as_ref(), b"[]");
        assert_eq!(got_empty, ref_empty);
        assert_eq!(keccak256(got_empty.as_ref()), keccak256(ref_empty.as_ref()));

        // 2. Single-tx batch (both empty payload and full 0x00..=0xff byte range)
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        for payload in [&[][..], all_bytes.as_slice()] {
            let single = [(B256::repeat_byte(0x11), payload)];
            let got = GuardianBroadcaster::build_l2_batch_body(&single);
            let expected = reference_l2_batch_body_dom(&single);
            assert_eq!(got, expected, "1-tx direct encode must match DOM bit-exact");
            assert_eq!(keccak256(got.as_ref()), keccak256(expected.as_ref()));
        }

        // 3. Normal (8-tx) and Stress (64-tx) batches across deterministic varied payloads
        for (count, payload_len) in [(8usize, 256usize), (64usize, 1024usize)] {
            let payloads: Vec<Vec<u8>> = (0..count)
                .map(|i| {
                    (0..payload_len)
                        .map(|j| {
                            u8::try_from((i.saturating_mul(31).saturating_add(j)) & 0xff)
                                .unwrap_or(0)
                        })
                        .collect()
                })
                .collect();
            let chunk: Vec<(B256, &[u8])> = payloads
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    (
                        B256::repeat_byte(u8::try_from(i & 0xff).unwrap_or(0)),
                        p.as_slice(),
                    )
                })
                .collect();
            let got = GuardianBroadcaster::build_l2_batch_body(&chunk);
            let expected = reference_l2_batch_body_dom(&chunk);
            assert_eq!(
                got, expected,
                "{count}-tx direct encode must match serde_json::Value bit-for-bit"
            );
            assert_eq!(keccak256(got.as_ref()), keccak256(expected.as_ref()));
        }

        // 4. High id boundary values (0, 1, 9, 10, u64::MAX - 1, u64::MAX) + full 0x00..=0xff bytes
        for id in [0u64, 1, 9, 10, 99, 100, u64::MAX - 1, u64::MAX] {
            let mut buf = Vec::new();
            GuardianBroadcaster::encode_l2_batch_entry(&mut buf, id, &all_bytes);
            let expected_val = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "eth_sendRawTransaction",
                "params": [format!("0x{}", hex::encode(&all_bytes))]
            });
            let expected = serde_json::to_vec(&expected_val).expect("serialize high-id ref");
            assert_eq!(
                buf, expected,
                "direct entry encoding for id={id} must match serde_json::Value bit-for-bit"
            );
            assert_eq!(keccak256(&buf), keccak256(&expected));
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
            outstanding_builders: vec!["http://127.0.0.1:8545/".to_owned()],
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

    fn dump_guardian_bundle_tables_keccak(journal: &ExecutionJournal) -> B256 {
        let read_txn = journal.database().begin_read().expect("begin_read");
        let table = read_txn
            .open_table(GUARDIAN_BUNDLES_TABLE)
            .expect("open bundles");
        let by_block = read_txn
            .open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE)
            .expect("open by_block");

        let mut hasher = Keccak256::new();
        hasher.update(b"bundles:");
        for entry in table.iter().expect("iter bundles") {
            let (k, v) = entry.expect("row");
            hasher.update(k.value());
            hasher.update(u64::try_from(v.value().len()).unwrap_or(0).to_le_bytes());
            hasher.update(v.value());
        }
        hasher.update(b"by_block:");
        for entry in by_block.iter().expect("iter by_block") {
            let (k, _unit) = entry.expect("idx row");
            hasher.update(k.value());
        }
        hasher.finalize()
    }

    fn seed_active_bundles(journal: &ExecutionJournal, count: usize, blk: B256) -> Vec<[u8; 16]> {
        let mut uuids = Vec::with_capacity(count);
        for i in 0..count {
            let mut uuid = [0u8; 16];
            let seq = u64::try_from(i).unwrap_or(0).saturating_add(1);
            uuid[..8].copy_from_slice(&seq.to_be_bytes());
            uuid[8..].copy_from_slice(&(seq ^ 0xa5a5_5a5a_1234_5678u64).to_be_bytes());
            let rec = ActiveBundleRecord {
                replacement_uuid: uuid,
                chain: Chain::EthereumMainnet,
                pinned_block_hash: blk,
                tx_hash: B256::repeat_byte(u8::try_from(i % 251).unwrap_or(1)),
                executable_id: ExecutableId(B256::repeat_byte(
                    u8::try_from(i.saturating_add(7) % 251).unwrap_or(1),
                )),
                intent_seq: seq,
                outstanding_builders: vec![
                    "https://builder-a.example/".to_owned(),
                    "https://builder-b.example/".to_owned(),
                    "https://builder-c.example/".to_owned(),
                ],
            };
            persist_active_bundle(journal, &rec).expect("seed bundle");
            uuids.push(uuid);
        }
        uuids
    }

    fn reconcile_l1_bundle_cancellations_sequential_ref(
        journal: &ExecutionJournal,
        chain: Chain,
        orphaned_block_hash: B256,
        intent_seq: u64,
        results: Vec<BundleCancelResult>,
    ) -> Result<(usize, Option<(String, String)>), GuardianError> {
        let mut fully_cancelled: usize = 0;
        let mut first_failure: Option<(String, String)> = None;
        for res in results {
            if res.failed_builders.is_empty() {
                remove_active_bundles(journal, &[res.replacement_uuid])?;
                fully_cancelled = fully_cancelled.saturating_add(1);
            } else {
                let remaining_urls: Vec<String> = res
                    .failed_builders
                    .iter()
                    .map(|(endpoint, _)| endpoint.to_owned())
                    .collect();
                if first_failure.is_none()
                    && let Some((endpoint, detail)) = res.failed_builders.first()
                {
                    first_failure = Some((
                        endpoint.to_owned(),
                        format!(
                            "incomplete cancellation for {}: {} builder(s) still unacknowledged ({detail})",
                            GuardianBroadcaster::format_replacement_uuid(res.replacement_uuid),
                            res.failed_builders.len()
                        ),
                    ));
                }
                update_active_bundle_builders(
                    journal,
                    &res.replacement_uuid,
                    chain,
                    orphaned_block_hash,
                    intent_seq,
                    remaining_urls,
                )?;
            }
        }
        Ok((fully_cancelled, first_failure))
    }

    #[test]
    fn atomic_l1_bundle_cancel_reconciliation_matches_sequential_keccak_across_workloads() {
        let blk = B256::repeat_byte(0xab);
        let workloads: [(&str, usize, bool); 3] = [
            ("normal_5_all_ack", 5, false),
            ("stress_64_all_ack", 64, false),
            ("mixed_64_half_partial_failure", 64, true),
        ];

        for (label, count, mixed) in workloads {
            let dir_seq = TempDir::new().expect("seq tempdir");
            let j_seq = ExecutionJournal::open(dir_seq.path().join("seq.redb")).expect("seq db");
            let _ = init_guardian_tables(&j_seq).expect("init seq");
            let uuids = seed_active_bundles(&j_seq, count, blk);

            let dir_atm = TempDir::new().expect("atm tempdir");
            let j_atm = ExecutionJournal::open(dir_atm.path().join("atm.redb")).expect("atm db");
            let _ = init_guardian_tables(&j_atm).expect("init atm");
            let uuids_atm = seed_active_bundles(&j_atm, count, blk);
            assert_eq!(uuids, uuids_atm);

            let make_results = || -> Vec<BundleCancelResult> {
                uuids
                    .iter()
                    .enumerate()
                    .map(|(i, &uuid)| {
                        if mixed && i % 2 == 1 {
                            BundleCancelResult {
                                replacement_uuid: uuid,
                                acknowledged_builders: vec![
                                    "https://builder-a.example/".to_owned(),
                                ],
                                failed_builders: vec![
                                    (
                                        "https://builder-b.example/".to_owned(),
                                        format!("timeout-b-{i}"),
                                    ),
                                    (
                                        "https://builder-c.example/".to_owned(),
                                        format!("503-c-{i}"),
                                    ),
                                ],
                            }
                        } else {
                            BundleCancelResult {
                                replacement_uuid: uuid,
                                acknowledged_builders: vec![
                                    "https://builder-a.example/".to_owned(),
                                    "https://builder-b.example/".to_owned(),
                                    "https://builder-c.example/".to_owned(),
                                ],
                                failed_builders: Vec::new(),
                            }
                        }
                    })
                    .collect()
            };

            let seq_out = reconcile_l1_bundle_cancellations_sequential_ref(
                &j_seq,
                Chain::EthereumMainnet,
                blk,
                999,
                make_results(),
            )
            .expect("seq reconcile");
            let atm_out = reconcile_l1_bundle_cancellations_atomic(
                &j_atm,
                Chain::EthereumMainnet,
                blk,
                999,
                make_results(),
            )
            .expect("atomic reconcile");

            assert_eq!(
                atm_out, seq_out,
                "{label}: outcome & first_failure must match"
            );
            assert_eq!(
                dump_guardian_bundle_tables_keccak(&j_atm),
                dump_guardian_bundle_tables_keccak(&j_seq),
                "{label}: full redb table + secondary index Keccak-256 dump must match bit-for-bit"
            );

            let remaining_idx =
                collect_active_bundles_for_block(&j_atm, Chain::EthereumMainnet, blk)
                    .expect("collect remaining");
            let expected_remaining = if mixed { count / 2 } else { 0 };
            assert_eq!(
                remaining_idx.len(),
                expected_remaining,
                "{label}: secondary index cardinality must match remaining active bundles"
            );
        }
    }

    #[test]
    fn atomic_l1_bundle_cancel_handles_empty_and_missing_entries_with_seq_parity() {
        let dir = TempDir::new().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("edge.redb")).expect("open db");
        let _ = init_guardian_tables(&journal).expect("init");
        let blk = B256::repeat_byte(0xcc);

        // 1. Empty results is a no-op.
        assert_eq!(
            reconcile_l1_bundle_cancellations_atomic(
                &journal,
                Chain::EthereumMainnet,
                blk,
                1,
                Vec::new(),
            )
            .expect("empty"),
            (0, None)
        );

        // 2. Missing UUIDs: full removal succeeds and increments count; partial failure inserts
        // fallback record + secondary index matching sequential behavior bit-for-bit.
        let missing_rm = [0x11u8; 16];
        let missing_partial = [0x22u8; 16];
        let missing_results = vec![
            BundleCancelResult {
                replacement_uuid: missing_rm,
                acknowledged_builders: vec!["https://builder-a.example/".to_owned()],
                failed_builders: Vec::new(),
            },
            BundleCancelResult {
                replacement_uuid: missing_partial,
                acknowledged_builders: Vec::new(),
                failed_builders: vec![(
                    "https://builder-b.example/".to_owned(),
                    "connection refused".to_owned(),
                )],
            },
        ];
        let dir_seq = TempDir::new().expect("seq tempdir");
        let j_seq = ExecutionJournal::open(dir_seq.path().join("edge_seq.redb")).expect("seq db");
        let _ = init_guardian_tables(&j_seq).expect("init seq");

        let seq_missing = reconcile_l1_bundle_cancellations_sequential_ref(
            &j_seq,
            Chain::EthereumMainnet,
            blk,
            77,
            missing_results.clone(),
        )
        .expect("seq missing");
        let atm_missing = reconcile_l1_bundle_cancellations_atomic(
            &journal,
            Chain::EthereumMainnet,
            blk,
            77,
            missing_results,
        )
        .expect("atm missing");
        assert_eq!(atm_missing, seq_missing);
        assert_eq!(
            dump_guardian_bundle_tables_keccak(&journal),
            dump_guardian_bundle_tables_keccak(&j_seq),
            "missing-entry fallback records and secondary index must match sequentially"
        );
    }

    #[test]
    fn atomic_l1_bundle_cancel_rolls_back_atomically_on_corrupt_entry_and_cleans_stale_index() {
        let dir = TempDir::new().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("corrupt.redb")).expect("open db");
        let _ = init_guardian_tables(&journal).expect("init");
        let blk = B256::repeat_byte(0xcc);
        let other_blk = B256::repeat_byte(0xdd);

        // Full removal cleans secondary index on the record's stored block hash even when different
        // from the trigger's orphaned_block_hash.
        let cross_blk_uuid = [0x55u8; 16];
        persist_active_bundle(
            &journal,
            &ActiveBundleRecord {
                replacement_uuid: cross_blk_uuid,
                chain: Chain::EthereumMainnet,
                pinned_block_hash: other_blk,
                tx_hash: B256::repeat_byte(0x55),
                executable_id: ExecutableId(B256::repeat_byte(0x55)),
                intent_seq: 80,
                outstanding_builders: vec!["https://builder-a.example/".to_owned()],
            },
        )
        .expect("persist cross block");
        let (cancelled, failure) = reconcile_l1_bundle_cancellations_atomic(
            &journal,
            Chain::EthereumMainnet,
            blk,
            81,
            vec![BundleCancelResult {
                replacement_uuid: cross_blk_uuid,
                acknowledged_builders: vec!["https://builder-a.example/".to_owned()],
                failed_builders: Vec::new(),
            }],
        )
        .expect("reconcile cross block");
        assert_eq!((cancelled, failure), (1, None));
        assert!(
            collect_active_bundles_for_block(&journal, Chain::EthereumMainnet, other_blk)
                .expect("collect other_blk")
                .is_empty(),
            "secondary index entry on stored block hash must be removed"
        );

        // Corrupt JSON entry fails closed AND rolls back earlier mutations in the same batch.
        let valid_uuid = [0x33u8; 16];
        let corrupt_uuid = [0x44u8; 16];
        persist_active_bundle(
            &journal,
            &ActiveBundleRecord {
                replacement_uuid: valid_uuid,
                chain: Chain::EthereumMainnet,
                pinned_block_hash: blk,
                tx_hash: B256::repeat_byte(0x33),
                executable_id: ExecutableId(B256::repeat_byte(0x33)),
                intent_seq: 88,
                outstanding_builders: vec!["https://builder-a.example/".to_owned()],
            },
        )
        .expect("persist valid");
        {
            let write_txn = journal.database().begin_write().expect("begin_write");
            {
                let mut table = write_txn
                    .open_table(GUARDIAN_BUNDLES_TABLE)
                    .expect("open bundles");
                let _ = table
                    .insert(&corrupt_uuid, b"{not valid json".as_slice())
                    .expect("insert corrupt");
            }
            write_txn.commit().expect("commit corrupt");
        }
        let pre_err_digest = dump_guardian_bundle_tables_keccak(&journal);
        let err = reconcile_l1_bundle_cancellations_atomic(
            &journal,
            Chain::EthereumMainnet,
            blk,
            89,
            vec![
                BundleCancelResult {
                    replacement_uuid: valid_uuid,
                    acknowledged_builders: vec!["https://builder-a.example/".to_owned()],
                    failed_builders: Vec::new(),
                },
                BundleCancelResult {
                    replacement_uuid: corrupt_uuid,
                    acknowledged_builders: Vec::new(),
                    failed_builders: vec![(
                        "https://builder-b.example/".to_owned(),
                        "timeout".to_owned(),
                    )],
                },
            ],
        )
        .expect_err("corrupt JSON entry must fail closed");
        assert!(
            matches!(err, GuardianError::Storage(_)),
            "expected Storage error on corrupt JSON, got {err:?}"
        );
        assert_eq!(
            dump_guardian_bundle_tables_keccak(&journal),
            pre_err_digest,
            "atomic transaction rollback must preserve prior bundle state when a later entry is corrupt"
        );
    }

    #[derive(Clone, Copy)]
    enum MockBuilderBehavior {
        Accept,
        Reject,
    }

    struct MockBuilderBarrier {
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        target: AtomicUsize,
        notify: Notify,
    }

    impl MockBuilderBarrier {
        fn new(target: usize) -> Self {
            Self {
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                target: AtomicUsize::new(target),
                notify: Notify::new(),
            }
        }

        fn reset(&self, target: usize) {
            self.in_flight.store(0, Ordering::SeqCst);
            self.max_in_flight.store(0, Ordering::SeqCst);
            self.target.store(target, Ordering::SeqCst);
        }

        fn max_seen(&self) -> usize {
            self.max_in_flight.load(Ordering::SeqCst)
        }

        async fn arrive_and_wait(&self, timeout: Duration) {
            let cur = self
                .in_flight
                .fetch_add(1, Ordering::SeqCst)
                .saturating_add(1);
            let prev_max = self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            let target = self.target.load(Ordering::SeqCst);
            if target > 0 {
                if prev_max.max(cur) >= target {
                    self.notify.notify_waiters();
                } else {
                    let mut notified = pin!(self.notify.notified());
                    notified.as_mut().enable();
                    if self.max_in_flight.load(Ordering::SeqCst) < target {
                        let _ = tokio::time::timeout(timeout, notified).await;
                    }
                }
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    async fn spawn_mock_builder(
        barrier: Option<Arc<MockBuilderBarrier>>,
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
                let _ = sock.set_nodelay(true);
                let cap = Arc::clone(&cap_clone);
                let barrier = barrier.clone();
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
                    if let Some(gate) = barrier {
                        gate.arrive_and_wait(Duration::from_millis(500)).await;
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
        let barrier = Arc::new(MockBuilderBarrier::new(3));
        let (url_a, cap_a) =
            spawn_mock_builder(Some(Arc::clone(&barrier)), MockBuilderBehavior::Accept).await;
        let (url_b, cap_b) =
            spawn_mock_builder(Some(Arc::clone(&barrier)), MockBuilderBehavior::Accept).await;
        let (url_c, cap_c) =
            spawn_mock_builder(Some(Arc::clone(&barrier)), MockBuilderBehavior::Accept).await;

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
            barrier.max_seen() >= 3,
            "all 3 builders must overlap concurrently, saw max_in_flight={}",
            barrier.max_seen()
        );
        assert!(
            elapsed_ms < 450,
            "3 builders must fan out concurrently (<450ms), took {elapsed_ms}ms"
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

        // Concurrent cancellation across 2 UUIDs x 3 builders = 6 calls overlapping in parallel.
        barrier.reset(6);
        let t1 = Instant::now();
        let cancelled = broadcaster
            .cancel_l1_bundles(&[uuid, [0x43u8; 16]])
            .await
            .expect("concurrent cancel");
        let cancel_ms = t1.elapsed().as_millis();
        assert_eq!(cancelled, 2, "both UUIDs cancelled");
        assert!(
            barrier.max_seen() >= 6,
            "all 6 builder cancel requests must overlap concurrently, saw max_in_flight={}",
            barrier.max_seen()
        );
        assert!(
            cancel_ms < 500,
            "2x3 cancels must fan out concurrently (<500ms), took {cancel_ms}ms"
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

        let (rej_a, _cap_ra) = spawn_mock_builder(None, MockBuilderBehavior::Reject).await;
        let (rej_b, _cap_rb) = spawn_mock_builder(None, MockBuilderBehavior::Reject).await;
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
                    for _ in 0..10usize.saturating_sub(idx) {
                        tokio::task::yield_now().await;
                    }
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
        assert_eq!(
            max_seen.load(Ordering::SeqCst),
            3,
            "concurrency must reach and stay bounded by max_in_flight (3)"
        );
    }

    fn test_addr_to_word(addr: Address) -> U256 {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(12..32) {
            dst.copy_from_slice(addr.as_slice());
        }
        U256::from_be_bytes(word)
    }

    fn test_beacon_runtime_code(impl_addr: Address) -> Vec<u8> {
        let mut code = Vec::with_capacity(29);
        code.push(0x73);
        code.extend_from_slice(impl_addr.as_slice());
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        code
    }

    fn test_canonical_pin(block_number: u64, hash_byte: u8, root_byte: u8) -> OverlayPin {
        OverlayPin {
            chain: Chain::Base,
            canonical_block_number: block_number,
            canonical_block_hash: B256::repeat_byte(hash_byte),
            canonical_parent_hash: B256::repeat_byte(0x99),
            canonical_state_root: B256::repeat_byte(root_byte),
            preconf_index: None,
            effective_timestamp: BASE_DENIM_TIMESTAMP.saturating_add(600),
            effective_timestamp_ms: Some(
                BASE_DENIM_TIMESTAMP
                    .saturating_add(600)
                    .saturating_mul(1_000),
            ),
            effective_base_fee_wei: 1_000_000_000,
            prevrandao: B256::repeat_byte(0xCC),
            reorg_epoch: 1,
        }
    }

    #[derive(Clone, Copy)]
    enum FacetFixtureState {
        Clean,
        Tampered,
    }

    fn build_diamond_and_beacon_fixture(
        state: FacetFixtureState,
    ) -> (OfflineWitnessDb, SealedExecutable) {
        use hpm_execution_ir::SealedDiamondFacetPin;
        use hpm_sim::{OfflineWitnessSnapshot, WitnessMissPolicy};

        // Diamond runtime: slot = CALLDATALOAD(4); RETURN(SLOAD(slot))
        let diamond_code: &[u8] = &[
            0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let proxy_stub: &[u8] = &[0x60, 0x01, 0x50, 0x00];
        let diamond_addr = address!("0x7777777777777777777777777777777777777777");
        let primary_facet = address!("0xf100000000000000000000000000000000000001");
        let secondary_facet = address!("0xf100000000000000000000000000000000000002");
        let primary_code = [0x60, 0x0a, 0x50, 0x00];
        let secondary_code = [0x60, 0x0b, 0x50, 0x00];
        let tampered_code = [0x60, 0xff, 0x50, 0x00];

        let mut snap = OfflineWitnessSnapshot::new();
        let _ = snap.insert_contract(diamond_addr, diamond_code, U256::ZERO, 1);
        let _ = snap.insert_contract(
            primary_facet,
            match state {
                FacetFixtureState::Clean => &primary_code,
                FacetFixtureState::Tampered => &tampered_code,
            },
            U256::ZERO,
            1,
        );
        let _ = snap.insert_contract(secondary_facet, &secondary_code, U256::ZERO, 1);

        let mut selector_facets = Vec::new();
        for idx in 0u8..8u8 {
            let sel = [0xaa, 0xbb, 0x00, idx.saturating_add(1)];
            let mut slot = [0u8; 32];
            if let Some(dst) = slot.get_mut(0..4) {
                dst.copy_from_slice(&sel);
            }
            let (f_addr, f_hash) = if idx % 2 == 0 {
                (primary_facet, keccak256(primary_code))
            } else {
                (secondary_facet, keccak256(secondary_code))
            };
            snap.insert_storage(
                diamond_addr,
                U256::from_be_bytes(slot),
                test_addr_to_word(f_addr),
            );
            selector_facets.push(SealedDiamondFacetPin {
                selector: sel,
                expected_facet_address: f_addr,
                expected_facet_codehash: f_hash,
            });
        }

        let mut code_pins = vec![SealedCodePin {
            address: diamond_addr,
            expected_runtime_codehash: keccak256(diamond_code),
            invoked_selectors: selector_facets.iter().map(|f| f.selector).collect(),
            proxy: SealedProxyExpectation::Eip2535Diamond { selector_facets },
        }];

        for b in 1u8..=2u8 {
            let proxy_addr = Address::new([
                0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b,
            ]);
            let beacon_addr = Address::new([
                0xb1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b,
            ]);
            let impl_addr = Address::new([
                0xb2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b,
            ]);

            let impl_code = [0x60, 0x20u8.saturating_add(b), 0x50, 0x00];
            let beacon_code = test_beacon_runtime_code(impl_addr);
            let _ = snap.insert_contract(proxy_addr, proxy_stub, U256::ZERO, 1);
            snap.insert_storage(
                proxy_addr,
                U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
                test_addr_to_word(beacon_addr),
            );
            let _ = snap.insert_contract(beacon_addr, &beacon_code, U256::ZERO, 1);
            let _ = snap.insert_contract(impl_addr, &impl_code, U256::ZERO, 1);

            code_pins.push(SealedCodePin {
                address: proxy_addr,
                expected_runtime_codehash: keccak256(proxy_stub),
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address: Some(beacon_addr),
                    expected_beacon_codehash: Some(keccak256(&beacon_code)),
                    expected_impl_address: Some(impl_addr),
                    expected_impl_codehash: keccak256(impl_code),
                },
            });
        }

        let mut exe = crate::signer::tests::eoa_executable(
            address!("0x2222222222222222222222222222222222222222"),
            0,
            1,
        );
        exe.code_pins = code_pins;
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        (db, exe)
    }

    #[test]
    fn sealed_pin_verifier_cold_and_warm_diamond_and_beacon_parity() {
        let (db, exe) = build_diamond_and_beacon_fixture(FacetFixtureState::Clean);
        let pin = test_canonical_pin(25_000_100, 0xAA, 0xBB);
        let mut cache = PinCodeVerificationCache::default();

        // Cold verification populates cache after full verification succeeds.
        verify_sealed_code_pins_with_cache(&db, &pin, Chain::Base, &exe, &mut cache)
            .expect("cold Diamond+Beacon verification succeeds");
        assert_eq!(cache.verified_plans.len(), 1);
        assert!(cache.verified_addr_codehash.len() >= 7);
        assert!(cache.verified_view_targets.len() >= 10);

        // Warm verification hits verified_plans on the same canonical pin.
        verify_sealed_code_pins_with_cache(&db, &pin, Chain::Base, &exe, &mut cache)
            .expect("warm Diamond+Beacon verification succeeds");
        assert_eq!(cache.verified_plans.len(), 1);

        // A second distinct executable sharing the same Diamond+Beacons on the same canonical pin
        // reuses cached address/view facts and commits cleanly.
        let mut exe_two = exe.clone();
        exe_two.id = ExecutableId(B256::repeat_byte(0x42));
        verify_sealed_code_pins_with_cache(&db, &pin, Chain::Base, &exe_two, &mut cache)
            .expect("second executable on same canonical pin succeeds");
        assert_eq!(cache.verified_plans.len(), 2);
    }

    #[test]
    fn pin_code_cache_rejects_tampered_bytecode_and_never_poisons_cache() {
        let (tampered_db, exe) = build_diamond_and_beacon_fixture(FacetFixtureState::Tampered);
        let pin = test_canonical_pin(25_000_100, 0xAA, 0xBB);
        let mut cache = PinCodeVerificationCache::default();

        let err =
            verify_sealed_code_pins_with_cache(&tampered_db, &pin, Chain::Base, &exe, &mut cache)
                .expect_err("tampered facet bytecode must fail closed");
        assert_eq!(err.diag_code(), DiagCode::E3032);
        assert!(
            cache.verified_plans.is_empty(),
            "failed verification must never populate verified_plans"
        );
        assert!(
            cache.verified_addr_codehash.is_empty(),
            "failed verification must never populate verified_addr_codehash"
        );
        assert!(
            cache.verified_codehashes.is_empty(),
            "failed verification must never populate verified_codehashes"
        );
        assert!(
            cache.verified_view_targets.is_empty(),
            "failed verification must never populate verified_view_targets"
        );
    }

    #[test]
    fn pin_code_cache_invalidates_on_pin_change_and_never_caches_preconf_or_zero_roots() {
        let (good_db, exe) = build_diamond_and_beacon_fixture(FacetFixtureState::Clean);
        let (tampered_db, _) = build_diamond_and_beacon_fixture(FacetFixtureState::Tampered);
        let mut cache = PinCodeVerificationCache::default();

        // Populate cache on canonical pin A.
        let pin_a = test_canonical_pin(25_000_100, 0xAA, 0xBB);
        verify_sealed_code_pins_with_cache(&good_db, &pin_a, Chain::Base, &exe, &mut cache)
            .expect("pin A succeeds");
        assert_eq!(cache.verified_plans.len(), 1);

        // Changing canonical_block_hash invalidates cache immediately and fails closed on tampered DB.
        let pin_diff_hash = test_canonical_pin(25_000_100, 0xAC, 0xBB);
        assert!(
            verify_sealed_code_pins_with_cache(
                &tampered_db,
                &pin_diff_hash,
                Chain::Base,
                &exe,
                &mut cache,
            )
            .is_err(),
            "changed block_hash must invalidate cache and fail closed"
        );
        assert!(cache.verified_plans.is_empty());

        // Repopulate on pin A, then change canonical_state_root -> invalidates immediately.
        verify_sealed_code_pins_with_cache(&good_db, &pin_a, Chain::Base, &exe, &mut cache)
            .expect("repopulate pin A");
        let pin_diff_root = test_canonical_pin(25_000_100, 0xAA, 0xBC);
        assert!(
            verify_sealed_code_pins_with_cache(
                &tampered_db,
                &pin_diff_root,
                Chain::Base,
                &exe,
                &mut cache,
            )
            .is_err(),
            "changed state_root must invalidate cache and fail closed"
        );
        assert!(cache.verified_plans.is_empty());

        // Preconfirmation pin (`preconf_index.is_some()`), zero block_hash, and zero state_root
        // must NEVER populate or read cache.
        let mut preconf_pin = pin_a;
        preconf_pin.preconf_index = Some(7);
        let mut zero_hash_pin = pin_a;
        zero_hash_pin.canonical_block_hash = B256::ZERO;
        let mut zero_root_pin = pin_a;
        zero_root_pin.canonical_state_root = B256::ZERO;

        for non_cacheable in [preconf_pin, zero_hash_pin, zero_root_pin] {
            verify_sealed_code_pins_with_cache(
                &good_db,
                &non_cacheable,
                Chain::Base,
                &exe,
                &mut cache,
            )
            .expect("valid non-cacheable pin succeeds live");
            assert!(
                cache.active_pin.is_none(),
                "non-cacheable pin must not set active_pin"
            );
            assert!(
                cache.verified_plans.is_empty(),
                "non-cacheable pin must not cache plans"
            );
            assert!(
                verify_sealed_code_pins_with_cache(
                    &tampered_db,
                    &non_cacheable,
                    Chain::Base,
                    &exe,
                    &mut cache,
                )
                .is_err(),
                "non-cacheable pin must re-verify live and reject tampered state"
            );
        }
    }

    #[test]
    fn pin_code_cache_rejects_mutated_executable_with_same_id_and_enforces_bounds() {
        let (good_db, exe) = build_diamond_and_beacon_fixture(FacetFixtureState::Clean);
        let pin = test_canonical_pin(25_000_100, 0xAA, 0xBB);
        let mut cache = PinCodeVerificationCache::default();

        verify_sealed_code_pins_with_cache(&good_db, &pin, Chain::Base, &exe, &mut cache)
            .expect("untampered executable succeeds");

        // Mutate a single facet's expected_facet_codehash while preserving the exact same `exe.id`!
        let mut mutated = exe.clone();
        if let Some(first_pin) = mutated.code_pins.first_mut()
            && let SealedProxyExpectation::Eip2535Diamond { selector_facets } = &mut first_pin.proxy
            && let Some(first_facet) = selector_facets.first_mut()
        {
            first_facet.expected_facet_codehash = B256::repeat_byte(0xFE);
        }
        assert_eq!(mutated.id, exe.id);
        assert!(
            verify_sealed_code_pins_with_cache(&good_db, &pin, Chain::Base, &mutated, &mut cache)
                .is_err(),
            "mutated code_pins reusing the same ExecutableId must miss cache and fail closed"
        );

        // Strict bound check: verifying > MAX_CACHED_VERIFIED_PLANS_PER_PIN plans stays bounded.
        for idx in 0u32..300u32 {
            let mut distinct = exe.clone();
            let mut id_bytes = [0u8; 32];
            if let Some(dst) = id_bytes.get_mut(28..32) {
                dst.copy_from_slice(&idx.to_be_bytes());
            }
            distinct.id = ExecutableId(B256::from(id_bytes));
            verify_sealed_code_pins_with_cache(&good_db, &pin, Chain::Base, &distinct, &mut cache)
                .expect("distinct plan verifies");
        }
        assert!(
            cache.verified_plans.len() <= MAX_CACHED_VERIFIED_PLANS_PER_PIN,
            "verified_plans exceeded cap: {}",
            cache.verified_plans.len()
        );
        assert!(
            cache.verified_addr_codehash.len() <= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN
                && cache.verified_codehashes.len() <= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN
                && cache.verified_view_targets.len() <= MAX_CACHED_VERIFIED_ENTRIES_PER_PIN
        );
    }

    #[test]
    fn direct_l1_bundle_and_cancel_rpc_bodies_match_dom_serialization_byte_for_byte() {
        let empty: Vec<u8> = Vec::new();
        let small = vec![0x00u8, 0x0f, 0xf0, 0xff, 0x12, 0xab];
        let multi_chunk: Vec<u8> = (0u16..317u16)
            .map(|i| u8::try_from(i & 0xff).unwrap_or(0))
            .collect();
        let long_tx: Vec<u8> = (0u16..1_029u16)
            .map(|i| u8::try_from((i.wrapping_mul(37)) & 0xff).unwrap_or(0))
            .collect();
        let tx_sets: Vec<Vec<&[u8]>> = vec![
            vec![],
            vec![empty.as_slice()],
            vec![small.as_slice()],
            vec![multi_chunk.as_slice(), long_tx.as_slice()],
            vec![small.as_slice(), multi_chunk.as_slice(), long_tx.as_slice()],
        ];
        let blocks = [0u64, 1, 0xf, 0x10, 21_500_000, u64::MAX - 1, u64::MAX];
        let uuids = [
            None,
            Some([0x00u8; 16]),
            Some([0xffu8; 16]),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10,
            ]),
        ];

        for method in [
            L1BuilderMethod::EthSendBundle,
            L1BuilderMethod::MevSendBundle,
        ] {
            for txs in &tx_sets {
                for &block in &blocks {
                    for &uuid in &uuids {
                        let dom =
                            GuardianBroadcaster::build_l1_bundle_rpc_body(method, txs, block, uuid);
                        let dom_bytes = GuardianBroadcaster::serialize_json_rpc_body(&dom)
                            .expect("DOM serialize");
                        let direct_bytes = GuardianBroadcaster::build_l1_bundle_rpc_body_bytes(
                            method, txs, block, uuid,
                        );
                        assert_eq!(
                            direct_bytes.as_ref(),
                            dom_bytes.as_ref(),
                            "byte mismatch for method={method:?}, n_txs={}, block={block}, uuid={uuid:?}",
                            txs.len()
                        );
                    }
                }
            }
        }

        for uuid in uuids.into_iter().flatten() {
            let expected_uuid = {
                let h = hex::encode(uuid);
                format!(
                    "{}-{}-{}-{}-{}",
                    &h[0..8],
                    &h[8..12],
                    &h[12..16],
                    &h[16..20],
                    &h[20..32]
                )
            };
            assert_eq!(
                GuardianBroadcaster::format_replacement_uuid(uuid),
                expected_uuid
            );
            let dom_cancel = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "eth_cancelBundle",
                "params": [{ "replacementUuid": expected_uuid }]
            });
            let dom_cancel_bytes = GuardianBroadcaster::serialize_json_rpc_body(&dom_cancel)
                .expect("DOM cancel serialize");
            let direct_cancel = GuardianBroadcaster::build_l1_cancel_rpc_body_bytes(uuid);
            assert_eq!(direct_cancel.as_ref(), dom_cancel_bytes.as_ref());
        }

        for raw in [
            empty.as_slice(),
            small.as_slice(),
            multi_chunk.as_slice(),
            long_tx.as_slice(),
        ] {
            let dom_l2 = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1u64,
                "method": "eth_sendRawTransaction",
                "params": [format!("0x{}", hex::encode(raw))]
            });
            let dom_l2_bytes =
                GuardianBroadcaster::serialize_json_rpc_body(&dom_l2).expect("DOM L2 serialize");
            let direct_l2 = GuardianBroadcaster::build_l2_single_raw_tx_body(raw);
            assert_eq!(direct_l2.as_ref(), dom_l2_bytes.as_ref());
        }
    }

    #[test]
    fn flashbots_signature_matches_reference_eip191_format_byte_for_byte() {
        let mut raw_key = [0x42u8; 32];
        let local =
            LocalPrivateKeySigner::from_zeroized_bytes(&mut raw_key).expect("valid test key");
        let signer = ExecutionSigner::LocalPrivateKey(local);
        let signer_addr = signer.address();
        let mut ref_raw = [0x42u8; 32];
        let ref_local =
            LocalPrivateKeySigner::from_zeroized_bytes(&mut ref_raw).expect("valid ref key");
        let ref_signer = ExecutionSigner::LocalPrivateKey(ref_local);

        let broadcaster = GuardianBroadcaster::new(GuardianBroadcasterConfig::default())
            .expect("broadcaster")
            .with_flashbots_signer(signer);
        let payload = br#"{"id":1,"jsonrpc":"2.0","method":"eth_cancelBundle","params":[{"replacementUuid":"01234567-89ab-cdef-fedc-ba9876543210"}]}"#;
        let got = broadcaster
            .compute_flashbots_signature(payload)
            .expect("sig ok")
            .expect("signer attached");

        let ref_body_hash_hex = format!("0x{}", hex::encode(keccak256(payload)));
        let ref_eip191 = eip191_hash_message(ref_body_hash_hex.as_bytes());
        let ref_sig = ref_signer.sign_prehash(&ref_eip191).expect("ref sign");
        let expected = format!("{signer_addr}:0x{}", hex::encode(ref_sig.as_bytes()));
        assert_eq!(got, expected);
    }

    fn persist_test_l1_bundle(
        journal: &ExecutionJournal,
        blk: B256,
        uuid: [u8; 16],
        seq: u64,
        builders: Vec<String>,
    ) {
        persist_active_bundle(
            journal,
            &ActiveBundleRecord {
                replacement_uuid: uuid,
                chain: Chain::EthereumMainnet,
                pinned_block_hash: blk,
                tx_hash: B256::repeat_byte(0xaa),
                executable_id: ExecutableId(B256::repeat_byte(0xbb)),
                intent_seq: seq,
                outstanding_builders: builders,
            },
        )
        .expect("persist bundle");
    }

    fn plan_target_urls(
        plan: &PreparedL1CancelPlan,
        cfg_urls: &[Url],
        builders: &L1CancelBuilders,
    ) -> Vec<Url> {
        let view = match builders {
            L1CancelBuilders::Configured => CancelTargetBuilders::Slice(cfg_urls),
            L1CancelBuilders::Indexed(indices) => CancelTargetBuilders::Indexed {
                configured: cfg_urls,
                extra: plan.extra_urls.as_slice(),
                indices: indices.as_ref(),
            },
        };
        (0..view.len())
            .filter_map(|i| view.url_at(i).cloned())
            .collect()
    }

    #[test]
    fn resolve_l1_cancel_targets_handles_dedup_subset_cache_and_escaped_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("journal.redb")).expect("journal");
        let _ = init_guardian_tables(&journal).expect("init tables");

        let blk = b256!("1111111111111111111111111111111111111111111111111111111111111111");
        let cfg_urls = vec![
            Url::parse("https://b1.example.invalid/rpc").expect("u1"),
            Url::parse("https://b2.example.invalid/rpc").expect("u2"),
            Url::parse("https://b3.example.invalid/rpc").expect("u3"),
        ];
        let (u_explicit_only, u_cfg_match, u_subset_a, u_subset_b, u_non_canonical, u_escaped) = (
            [0x05u8; 16],
            [0x10u8; 16],
            [0x20u8; 16],
            [0x21u8; 16],
            [0x30u8; 16],
            [0x40u8; 16],
        );

        persist_test_l1_bundle(
            &journal,
            blk,
            u_cfg_match,
            1,
            cfg_urls.iter().map(|u| u.as_str().to_owned()).collect(),
        );
        let custom_subset = vec![
            "https://b2.example.invalid/rpc".to_owned(),
            "https://custom-relay.example.invalid/rpc".to_owned(),
        ];
        persist_test_l1_bundle(&journal, blk, u_subset_a, 2, custom_subset.clone());
        persist_test_l1_bundle(&journal, blk, u_subset_b, 3, custom_subset);
        persist_test_l1_bundle(
            &journal,
            blk,
            u_non_canonical,
            4,
            vec!["https://B1.EXAMPLE.INVALID:443/rpc".to_owned()],
        );
        {
            let mut w = journal.database().begin_write().expect("w");
            w.set_durability(Durability::Immediate).expect("dur");
            {
                let mut t = w.open_table(GUARDIAN_BUNDLES_TABLE).expect("t");
                let mut idx = w.open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE).expect("idx");
                let escaped_json = br#"{"replacement_uuid":[64,64,64,64,64,64,64,64,64,64,64,64,64,64,64,64],"chain":"mainnet","pinned_block_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","tx_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","executable_id":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","intent_seq":5,"outstanding_builders":["https:\/\/escaped.example.invalid\/rpc"]}"#;
                let _ = t.insert(&u_escaped, escaped_json.as_slice()).expect("ins");
                let k = encode_bundle_block_key(Chain::EthereumMainnet, blk, u_escaped);
                let _ = idx.insert(&k, ()).expect("ins idx");
            }
            w.commit().expect("commit");
        }

        let explicit = [u_cfg_match, u_explicit_only, u_explicit_only];
        let plan =
            resolve_l1_cancel_targets(&journal, Chain::EthereumMainnet, blk, &explicit, &cfg_urls)
                .expect("resolve ok");
        assert_eq!(plan.targets.len(), 6);
        let r0 = plan.targets.first().expect("r0");
        let r1 = plan.targets.get(1).expect("r1");
        let r2 = plan.targets.get(2).expect("r2");
        let r3 = plan.targets.get(3).expect("r3");
        let r4 = plan.targets.get(4).expect("r4");
        let r5 = plan.targets.get(5).expect("r5");
        assert_eq!(
            [r0.0, r1.0, r2.0, r3.0, r4.0, r5.0],
            [
                u_explicit_only,
                u_cfg_match,
                u_subset_a,
                u_subset_b,
                u_non_canonical,
                u_escaped,
            ]
        );
        assert!(matches!(r0.1, L1CancelBuilders::Configured));
        assert!(matches!(r1.1, L1CancelBuilders::Configured));
        if let (L1CancelBuilders::Indexed(a), L1CancelBuilders::Indexed(b)) = (&r2.1, &r3.1) {
            assert!(Arc::ptr_eq(a, b));
        } else {
            assert!(matches!(r2.1, L1CancelBuilders::Indexed(_)));
            assert!(matches!(r3.1, L1CancelBuilders::Indexed(_)));
        }
        assert_eq!(plan_target_urls(&plan, &cfg_urls, &r1.1), cfg_urls);
        assert_eq!(
            plan_target_urls(&plan, &cfg_urls, &r2.1),
            vec![
                Url::parse("https://b2.example.invalid/rpc").expect("u"),
                Url::parse("https://custom-relay.example.invalid/rpc").expect("u"),
            ]
        );
        assert_eq!(
            plan_target_urls(&plan, &cfg_urls, &r4.1),
            vec![Url::parse("https://b1.example.invalid/rpc").expect("u")]
        );
        assert_eq!(
            plan_target_urls(&plan, &cfg_urls, &r5.1),
            vec![Url::parse("https://escaped.example.invalid/rpc").expect("u")]
        );
    }

    #[test]
    fn resolve_l1_cancel_targets_fails_closed_on_empty_builders_bad_url_and_corrupt_schema() {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("journal.redb")).expect("journal");
        let _ = init_guardian_tables(&journal).expect("init tables");

        let blk = b256!("1111111111111111111111111111111111111111111111111111111111111111");
        let cfg_urls = vec![Url::parse("https://b1.example.invalid/rpc").expect("u1")];
        let u_explicit_only = [0x05u8; 16];

        // Fail closed when configured_builders is empty and explicit UUID has no record (`C2-13`).
        let empty_cfg_err = resolve_l1_cancel_targets(
            &journal,
            Chain::EthereumMainnet,
            blk,
            &[u_explicit_only],
            &[],
        )
        .expect_err("must fail closed with zero builders");
        assert!(matches!(
            empty_cfg_err,
            GuardianError::BuilderBroadcastFailed { .. }
        ));

        // Fail closed on invalid persisted URL.
        let u_bad_url = [0x90u8; 16];
        persist_active_bundle(
            &journal,
            &ActiveBundleRecord {
                replacement_uuid: u_bad_url,
                chain: Chain::EthereumMainnet,
                pinned_block_hash: blk,
                tx_hash: B256::repeat_byte(0xaa),
                executable_id: ExecutableId(B256::repeat_byte(0xbb)),
                intent_seq: 6,
                outstanding_builders: vec![":::not-a-valid-url".to_owned()],
            },
        )
        .expect("persist bad url");
        let bad_url_err =
            resolve_l1_cancel_targets(&journal, Chain::EthereumMainnet, blk, &[], &cfg_urls)
                .expect_err("invalid persisted URL must fail closed");
        assert!(matches!(bad_url_err, GuardianError::Storage(_)));

        // Remove bad_url, verify legacy row omitting `outstanding_builders` defaults cleanly to
        // configured builders, and then verify corrupt non-builder field (`tx_hash`) fails closed!
        remove_active_bundles(&journal, &[u_bad_url]).expect("remove bad_url");
        let u_legacy = [0x92u8; 16];
        {
            let mut w = journal.database().begin_write().expect("w");
            w.set_durability(Durability::Immediate).expect("dur");
            {
                let mut t = w.open_table(GUARDIAN_BUNDLES_TABLE).expect("t");
                let mut idx = w.open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE).expect("idx");
                let legacy_json = br#"{"replacement_uuid":[146,146,146,146,146,146,146,146,146,146,146,146,146,146,146,146],"chain":"mainnet","pinned_block_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","tx_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","executable_id":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","intent_seq":8}"#;
                let _ = t
                    .insert(&u_legacy, legacy_json.as_slice())
                    .expect("ins legacy");
                let k = encode_bundle_block_key(Chain::EthereumMainnet, blk, u_legacy);
                let _ = idx.insert(&k, ()).expect("ins legacy idx");
            }
            w.commit().expect("commit");
        }
        let legacy_resolved =
            resolve_l1_cancel_targets(&journal, Chain::EthereumMainnet, blk, &[], &cfg_urls)
                .expect("legacy row without outstanding_builders must default to configured");
        assert_eq!(legacy_resolved.targets.len(), 1);
        assert!(matches!(
            legacy_resolved.targets.first().expect("row").1,
            L1CancelBuilders::Configured
        ));

        let u_corrupt = [0x91u8; 16];
        {
            let mut w = journal.database().begin_write().expect("w");
            w.set_durability(Durability::Immediate).expect("dur");
            {
                let mut t = w.open_table(GUARDIAN_BUNDLES_TABLE).expect("t");
                let mut idx = w.open_table(GUARDIAN_BUNDLES_BY_BLOCK_TABLE).expect("idx");
                let corrupt_json = br#"{"replacement_uuid":[145,145,145,145,145,145,145,145,145,145,145,145,145,145,145,145],"chain":"mainnet","pinned_block_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","tx_hash":"not-hex","executable_id":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","intent_seq":7,"outstanding_builders":["https://b1.example.invalid/rpc"]}"#;
                let _ = t.insert(&u_corrupt, corrupt_json.as_slice()).expect("ins");
                let k = encode_bundle_block_key(Chain::EthereumMainnet, blk, u_corrupt);
                let _ = idx.insert(&k, ()).expect("ins idx");
            }
            w.commit().expect("commit");
        }
        let corrupt_err =
            resolve_l1_cancel_targets(&journal, Chain::EthereumMainnet, blk, &[], &cfg_urls)
                .expect_err("corrupt ActiveBundleRecord non-builder field must fail closed");
        assert!(matches!(corrupt_err, GuardianError::Storage(_)));
        assert!(
            corrupt_err
                .to_string()
                .contains("decode ActiveBundleRecord failed"),
            "unexpected error: {corrupt_err}"
        );
    }

    #[test]
    fn fast_json_active_l2_exit_matches_serde_byte_for_byte_and_fallbacks() {
        let cases = [
            ActiveL2ExitRecord {
                chain: Chain::Base,
                pinned_block_hash: B256::ZERO,
                executable_id: ExecutableId(B256::repeat_byte(0x11)),
                sender: Address::ZERO,
                nonce: 0,
                tx_hash: B256::repeat_byte(0x22),
                max_fee_per_gas: 0,
                max_priority_fee_per_gas: 0,
                cancel_fee_ceiling: FeeCeiling {
                    max_fee_per_gas: 0,
                    max_priority_fee_per_gas: 0,
                },
                intent_seq: 0,
            },
            ActiveL2ExitRecord {
                chain: Chain::Optimism,
                pinned_block_hash: B256::repeat_byte(0xaa),
                executable_id: ExecutableId(B256::repeat_byte(0xbb)),
                sender: Address::repeat_byte(0xcc),
                nonce: u64::MAX,
                tx_hash: B256::repeat_byte(0xdd),
                max_fee_per_gas: u128::MAX,
                max_priority_fee_per_gas: 1_234_567_890_123_456_789_012_345,
                cancel_fee_ceiling: FeeCeiling {
                    max_fee_per_gas: u128::MAX,
                    max_priority_fee_per_gas: 0x0123_4567_89ab_cdef_u128,
                },
                intent_seq: u64::MAX - 1,
            },
            ActiveL2ExitRecord {
                chain: Chain::ArbitrumOne,
                pinned_block_hash: B256::repeat_byte(0x33),
                executable_id: ExecutableId(B256::repeat_byte(0x44)),
                sender: Address::repeat_byte(0x55),
                nonce: 42,
                tx_hash: B256::repeat_byte(0x66),
                max_fee_per_gas: 100_000_000,
                max_priority_fee_per_gas: 1_000_000,
                cancel_fee_ceiling: FeeCeiling {
                    max_fee_per_gas: 16,
                    max_priority_fee_per_gas: 1,
                },
                intent_seq: 9,
            },
            ActiveL2ExitRecord {
                chain: Chain::EthereumMainnet,
                pinned_block_hash: B256::repeat_byte(0x77),
                executable_id: ExecutableId(B256::repeat_byte(0x88)),
                sender: Address::repeat_byte(0x99),
                nonce: 7,
                tx_hash: B256::repeat_byte(0xef),
                max_fee_per_gas: 9,
                max_priority_fee_per_gas: 10,
                cancel_fee_ceiling: FeeCeiling {
                    max_fee_per_gas: 15,
                    max_priority_fee_per_gas: 255,
                },
                intent_seq: 100,
            },
        ];

        for rec in &cases {
            let fast = encode_active_l2_exit_record(rec);
            let reference = serde_json::to_vec(rec).expect("serde encode l2 exit");
            assert_eq!(fast, reference, "encode byte parity for {:?}", rec.chain);

            let decoded = decode_active_l2_exit_record(&fast).expect("fast decode l2 exit");
            assert_eq!(&decoded, rec);

            // Pretty-printed JSON must also decode identically via serde fallback.
            let pretty = serde_json::to_vec_pretty(rec).expect("pretty encode");
            let decoded_pretty =
                decode_active_l2_exit_record(&pretty).expect("pretty fallback decode");
            assert_eq!(&decoded_pretty, rec);
        }

        // Trailing garbage and malformed fields must fail closed identically to serde_json.
        let mut with_trailing = encode_active_l2_exit_record(cases.first().expect("case 0"));
        with_trailing.extend_from_slice(b" trailing");
        assert!(decode_active_l2_exit_record(&with_trailing).is_err());
        assert!(decode_active_l2_exit_record(br#"{"chain":"base"}"#).is_err());
    }

    #[test]
    fn fast_json_active_bundle_matches_serde_including_escapes_and_overflow_builders() {
        let ctrl_str = String::from_utf8(vec![
            b'h', b't', b't', b'p', b's', b':', b'/', b'/', b'"', b'\\', 0x01, 0x08, 0x0c, b'\n',
            b'\r', b'\t', b'x',
        ])
        .expect("valid utf8");
        let many_builders: Vec<String> = (0..10)
            .map(|i| format!("https://builder-{i}.example.invalid/rpc"))
            .collect();

        let cases = [
            ActiveBundleRecord {
                replacement_uuid: [0u8; 16],
                chain: Chain::EthereumMainnet,
                pinned_block_hash: B256::repeat_byte(0x12),
                tx_hash: B256::repeat_byte(0x34),
                executable_id: ExecutableId(B256::repeat_byte(0x56)),
                intent_seq: 0,
                outstanding_builders: vec![],
            },
            ActiveBundleRecord {
                replacement_uuid: [
                    0, 1, 9, 10, 99, 100, 199, 200, 254, 255, 42, 7, 13, 88, 128, 201,
                ],
                chain: Chain::Base,
                pinned_block_hash: B256::repeat_byte(0xab),
                tx_hash: B256::repeat_byte(0xcd),
                executable_id: ExecutableId(B256::repeat_byte(0xef)),
                intent_seq: u64::MAX,
                outstanding_builders: vec![
                    ctrl_str,
                    "https://plain.example.invalid/rpc".to_owned(),
                ],
            },
            ActiveBundleRecord {
                replacement_uuid: [0x55; 16],
                chain: Chain::Optimism,
                pinned_block_hash: B256::repeat_byte(0x21),
                tx_hash: B256::repeat_byte(0x43),
                executable_id: ExecutableId(B256::repeat_byte(0x65)),
                intent_seq: 777,
                outstanding_builders: many_builders,
            },
        ];

        for rec in &cases {
            let fast = encode_active_bundle_record(rec);
            let reference = serde_json::to_vec(rec).expect("serde encode bundle");
            assert_eq!(fast, reference, "bundle encode parity");

            let decoded = decode_active_bundle_record(&fast).expect("decode bundle");
            assert_eq!(&decoded, rec);

            let borrowed =
                decode_active_bundle_builders_borrowed(&fast).expect("decode borrowed builders");
            assert_eq!(borrowed.len(), rec.outstanding_builders.len());
            assert!(borrowed.matches_by(&rec.outstanding_builders, String::as_str));
        }

        // Legacy row without `outstanding_builders` and corrupt row fail-closed parity.
        let legacy = br#"{"replacement_uuid":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"chain":"mainnet","pinned_block_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","tx_hash":"0x2222222222222222222222222222222222222222222222222222222222222222","executable_id":"0x3333333333333333333333333333333333333333333333333333333333333333","intent_seq":5}"#;
        let dec_legacy = decode_active_bundle_record(legacy).expect("legacy bundle");
        assert_eq!(dec_legacy.outstanding_builders.len(), 0);
        assert_eq!(
            decode_active_bundle_builders_borrowed(legacy)
                .expect("legacy borrowed")
                .len(),
            0
        );

        let corrupt_uuid = br#"{"replacement_uuid":[256,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"chain":"mainnet","pinned_block_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","tx_hash":"0x2222222222222222222222222222222222222222222222222222222222222222","executable_id":"0x3333333333333333333333333333333333333333333333333333333333333333","intent_seq":5}"#;
        assert!(decode_active_bundle_record(corrupt_uuid).is_err());
        assert!(decode_active_bundle_builders_borrowed(corrupt_uuid).is_err());
    }

    #[test]
    fn fast_json_l2_cancel_batch_response_matches_value_dom_on_all_edge_cases() {
        let h1 = B256::repeat_byte(0x11);
        let h2 = B256::repeat_byte(0x22);
        let h3 = B256::repeat_byte(0x33);
        let wrong = B256::repeat_byte(0xff);
        let raw: &[u8] = &[0x02];
        let chunk = [(h1, raw), (h2, raw), (h3, raw)];

        // Permuted IDs, mixed key order, whitespace, and `"error": null`.
        let ok_json = format!(
            "[\n  {{\"result\": \"{h3}\", \"id\": 3, \"jsonrpc\": \"2.0\", \"error\": null}},\n  {{\"id\": 1, \"jsonrpc\": \"2.0\", \"result\": \"{h1}\"}},\n  {{\"jsonrpc\": \"2.0\", \"id\": 2, \"result\": \"{h2}\"}}\n]"
        );
        let ok_res = parse_l2_cancel_batch_response(Chain::Base, &chunk, &ok_json);
        assert_eq!(ok_res.len(), 3);
        assert_eq!(
            ok_res.first().expect("0").as_ref().expect("tx1").tx_hash,
            h1
        );
        assert_eq!(ok_res.get(1).expect("1").as_ref().expect("tx2").tx_hash, h2);
        assert_eq!(ok_res.get(2).expect("2").as_ref().expect("tx3").tx_hash, h3);

        // Missing id 2, duplicate id 1, mismatched hash on id 3.
        let mixed_json = format!(
            r#"[{{"jsonrpc":"2.0","id":1,"result":"{h1}"}},{{"jsonrpc":"2.0","id":1,"result":"{h1}"}},{{"jsonrpc":"2.0","id":3,"result":"{wrong}"}}]"#
        );
        let mixed_res = parse_l2_cancel_batch_response(Chain::Optimism, &chunk, &mixed_json);
        assert!(
            mixed_res
                .first()
                .expect("0")
                .as_ref()
                .expect_err("dup 1")
                .to_string()
                .contains("duplicate JSON-RPC batch response for id 1")
        );
        assert!(
            mixed_res
                .get(1)
                .expect("1")
                .as_ref()
                .expect_err("missing 2")
                .to_string()
                .contains("missing JSON-RPC batch response for id 2")
        );
        assert!(
            mixed_res
                .get(2)
                .expect("2")
                .as_ref()
                .expect_err("mismatch 3")
                .to_string()
                .contains("returned hash")
        );

        // Non-null RPC error, unknown key, batch-level error object, and invalid JSON fallbacks.
        let rpc_err_json = format!(
            r#"[{{"jsonrpc":"2.0","id":1,"error":{{"code":-32000,"message":"nonce too low"}}}},{{"jsonrpc":"2.0","id":2,"result":"{h2}","extra":true}},{{"jsonrpc":"2.0","id":3,"result":"{h3}"}}]"#
        );
        let err_res = parse_l2_cancel_batch_response(Chain::ArbitrumOne, &chunk, &rpc_err_json);
        assert!(err_res.first().expect("0").is_err());
        assert_eq!(
            err_res
                .get(1)
                .expect("1")
                .as_ref()
                .expect("tx2 fallback")
                .tx_hash,
            h2
        );
        assert_eq!(
            err_res
                .get(2)
                .expect("2")
                .as_ref()
                .expect("tx3 fallback")
                .tx_hash,
            h3
        );

        let batch_err = parse_l2_cancel_batch_response(
            Chain::Base,
            &chunk,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"batch disabled"}}"#,
        );
        assert!(batch_err.iter().all(Result::is_err));

        let malformed = parse_l2_cancel_batch_response(Chain::Base, &chunk, "not-json");
        assert!(malformed.iter().all(Result::is_err));
    }

    #[test]
    fn fast_single_rpc_parsers_match_serde_reference_across_valid_and_edge_cases() {
        fn ref_ack(text: &str) -> Result<(), String> {
            let mut parsed: serde_json::Value = serde_json::from_str(text)
                .map_err(|e| format!("amb:invalid JSON-RPC response: {e}"))?;
            if let Some(rpc_err) = parsed.get("error")
                && !rpc_err.is_null()
            {
                return Err(format!("rej:JSON-RPC error: {rpc_err}"));
            }
            let _ = parsed
                .as_object_mut()
                .and_then(|obj| obj.remove("result"))
                .ok_or_else(|| "amb:JSON-RPC response missing result field".to_owned())?;
            Ok(())
        }

        fn normalize_ack(res: Result<(), RpcPostError>) -> Result<(), String> {
            match res {
                Ok(()) => Ok(()),
                Err(RpcPostError::ExplicitRejection(s)) => Err(format!("rej:{s}")),
                Err(RpcPostError::Ambiguous(s)) => Err(format!("amb:{s}")),
            }
        }

        let ack_cases = [
            r#"{"jsonrpc":"2.0","id":1,"result":{"bundleHash":"0x4b93c8a1f2d0e7b6a5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2"}}"#,
            r#"{"jsonrpc":"2.0","id":"req-1","result":{"smart":true,"nums":[0,-42,99],"nested":{"empty":{},"arr":[]}}}"#,
            r#"{"id":null,"jsonrpc":"2.0","error":null,"result":null}"#,
            r#"{"result":true,"id":7,"jsonrpc":"2.0"}"#,
            r#"  { "jsonrpc" : "2.0" , "id" : -1 , "result" : false }  "#,
            r#"{"jsonrpc":"2.0","id":1,"result":"escaped\nline"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":1.25}"#,
            r#"{"jsonrpc":"2.0","id":1,"extra":1,"result":true}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nonce too low"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":null,"error":{"code":-32000},"result":true}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000},"error":null,"result":true}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":true,}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":[1,]}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":01}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":1e99999}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":true} trailing"#,
            "[]",
            "not-json",
        ];
        for case in ack_cases {
            assert_eq!(
                normalize_ack(parse_single_rpc_ack_response(case)),
                ref_ack(case),
                "ack parity mismatch for {case}"
            );
        }

        let h1 = B256::repeat_byte(0x4a);
        let h2 = B256::repeat_byte(0x9c);
        let h1_upper = format!("0x{h1:X}");
        let h1_raw_no_prefix = format!("{h1:x}");
        let tx_ok_cases = [
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{h1:#x}"}}"#),
            format!(r#"{{"id":1,"jsonrpc":"2.0","result":"{h1_upper}","error":null}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":"abc","result":"{h1_raw_no_prefix}"}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":1,"extra":true,"result":"{h1:#x}"}}"#),
        ];
        for case in &tx_ok_cases {
            let outcome = parse_single_rpc_tx_hash_response(Chain::Base, h1, case)
                .expect("valid tx hash response must succeed");
            assert_eq!(outcome.tx_hash, h1);
            assert_eq!(outcome.accepted_endpoints, 1);
        }

        let mismatch_case = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{h2:#x}"}}"#);
        let mismatch_err = parse_single_rpc_tx_hash_response(Chain::Base, h1, &mismatch_case)
            .expect_err("hash mismatch must fail");
        assert!(
            format!("{mismatch_err}").contains(&format!("returned hash {h2}, expected {h1}")),
            "unexpected mismatch error: {mismatch_err}"
        );

        for bad in [
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":123}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"0xnothex"}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"known tx"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":null,"error":{"code":-32000},"result":"0x4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            "not-json",
        ] {
            assert!(
                parse_single_rpc_tx_hash_response(Chain::Base, h1, bad).is_err(),
                "must reject invalid tx hash response: {bad}"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively verifies all 4 Makina/Medici and Safe ABI codecs + matchers against sol!"
    )]
    #[test]
    fn custody_abi_direct_encoders_and_matchers_match_sol_types_bit_exact() {
        let addr_a = address!("0x1111111111111111111111111111111111111111");
        let addr_b = address!("0x2222222222222222222222222222222222222222");
        let addr_c = address!("0x3333333333333333333333333333333333333333");
        let addr_d = address!("0x4444444444444444444444444444444444444444");
        let commands = vec![B256::repeat_byte(0x12), B256::repeat_byte(0x34)];
        let state = vec![
            Bytes::new(),
            Bytes::from_static(&[0xaa]),
            Bytes::from_static(&[0xbb; 31]),
            Bytes::from_static(&[0xcc; 32]),
            Bytes::from_static(&[0xdd; 33]),
        ];
        let proof = vec![B256::repeat_byte(0x56), B256::repeat_byte(0x78)];
        let bitmap: u128 = 0xf000_0000_0000_0000_0000_0000_0000_0005;

        // 1. MediciV1
        let medici = MakinaCaliberLeafArtifact {
            dialect: MakinaDialect::MediciV1,
            caliber_address: addr_a,
            commands: commands.clone(),
            state: state.clone(),
            checked_bitmap: bitmap,
            merkle_proof: proof.clone(),
            dispatch: None,
        };
        let medici_got = encode_makina_caliber_calldata(&medici).expect("medici encode");
        let medici_ref = executeAndReturnData11818653Call {
            commands: commands.clone(),
            state: state.iter().map(|s| AlloyBytes::from(s.clone())).collect(),
            bitmap,
            proof: proof.clone(),
        }
        .abi_encode();
        assert_eq!(
            medici_got.as_ref(),
            medici_ref.as_slice(),
            "MediciV1 parity"
        );
        assert!(
            matches_makina_caliber_calldata(medici_got.as_ref(), &medici).expect("medici match"),
            "MediciV1 matcher accepts exact"
        );
        let mut flipped = medici_got.to_vec();
        *flipped.last_mut().expect("non-empty") ^= 0x01;
        assert!(
            !matches_makina_caliber_calldata(&flipped, &medici).expect("medici flip"),
            "MediciV1 matcher rejects bit flip"
        );
        assert!(
            !matches_makina_caliber_calldata(
                medici_got
                    .get(..medici_got.len().saturating_sub(1))
                    .expect("slice"),
                &medici,
            )
            .expect("medici trunc"),
            "MediciV1 matcher rejects truncation"
        );
        let mut trailing = medici_got.to_vec();
        trailing.push(0);
        assert!(
            !matches_makina_caliber_calldata(&trailing, &medici).expect("medici trailing"),
            "MediciV1 matcher rejects trailing byte"
        );

        // 2. MakinaCoreV2 ManagePosition (with and without paired accounting) + AccountForPosition + Harvest
        let paired = MakinaAccountingDispatch {
            group_id: U256::from(99u64),
            affected_tokens: vec![addr_b],
            position_tokens: vec![addr_c, addr_d],
            commands: vec![B256::repeat_byte(0x9a)],
            state: vec![
                Bytes::from_static(&[0xee; 17]),
                Bytes::from_static(&[0xff; 64]),
            ],
            state_bitmap: 0xc000_0000_0000_0000_0000_0000_0000_0000,
            merkle_proof: vec![B256::repeat_byte(0xbc)],
        };
        let make_ref_primary = |inst_type: u8| GuardianCaliberInstruction {
            positionId: U256::from(7u64),
            isDebt: true,
            groupId: U256::from(42u64),
            instructionType: inst_type,
            affectedTokens: vec![addr_a, addr_b],
            positionTokens: vec![addr_c],
            commands: commands.clone(),
            state: state.iter().map(|s| AlloyBytes::from(s.clone())).collect(),
            stateBitmap: bitmap,
            merkleProof: proof.clone(),
        };

        let missing_dispatch = MakinaCaliberLeafArtifact {
            dialect: MakinaDialect::MakinaCoreV2,
            dispatch: None,
            ..medici.clone()
        };
        assert!(
            encode_makina_caliber_calldata(&missing_dispatch).is_err(),
            "missing dispatch encode must fail"
        );
        assert!(
            matches_makina_caliber_calldata(medici_got.as_ref(), &missing_dispatch).is_err(),
            "missing dispatch matcher must fail with same error"
        );

        for paired_opt in [None, Some(Box::new(paired))] {
            let entrypoint = MakinaCaliberEntrypoint::ManagePosition {
                paired_accounting: paired_opt.clone(),
            };
            let inst_type = entrypoint.instruction_type();
            let art = MakinaCaliberLeafArtifact {
                dialect: MakinaDialect::MakinaCoreV2,
                dispatch: Some(MakinaCaliberDispatch {
                    position_id: U256::from(7u64),
                    is_debt: true,
                    group_id: U256::from(42u64),
                    affected_tokens: vec![addr_a, addr_b],
                    position_tokens: vec![addr_c],
                    entrypoint,
                }),
                ..medici.clone()
            };
            let got = encode_makina_caliber_calldata(&art).expect("managePosition encode");
            let ref_acct =
                paired_opt
                    .as_deref()
                    .map_or_else(GuardianCaliberInstruction::default, |p| {
                        GuardianCaliberInstruction {
                            positionId: U256::from(7u64),
                            isDebt: true,
                            groupId: p.group_id,
                            instructionType: MakinaCaliberEntrypoint::AccountForPosition
                                .instruction_type(),
                            affectedTokens: p.affected_tokens.clone(),
                            positionTokens: p.position_tokens.clone(),
                            commands: p.commands.clone(),
                            state: p
                                .state
                                .iter()
                                .map(|s| AlloyBytes::from(s.clone()))
                                .collect(),
                            stateBitmap: p.state_bitmap,
                            merkleProof: p.merkle_proof.clone(),
                        }
                    });
            let ref_bytes = managePositionCall {
                mgmtInstruction: make_ref_primary(inst_type),
                acctInstruction: ref_acct,
            }
            .abi_encode();
            assert_eq!(got.as_ref(), ref_bytes.as_slice(), "managePosition parity");
            assert!(
                matches_makina_caliber_calldata(got.as_ref(), &art).expect("managePosition match"),
                "managePosition matcher accepts exact"
            );
        }

        let acct_art = MakinaCaliberLeafArtifact {
            dialect: MakinaDialect::MakinaCoreV2,
            dispatch: Some(MakinaCaliberDispatch {
                position_id: U256::from(7u64),
                is_debt: true,
                group_id: U256::from(42u64),
                affected_tokens: vec![addr_a, addr_b],
                position_tokens: vec![addr_c],
                entrypoint: MakinaCaliberEntrypoint::AccountForPosition,
            }),
            ..medici.clone()
        };
        let acct_got =
            encode_makina_caliber_calldata(&acct_art).expect("accountForPosition encode");
        let acct_ref = accountForPositionCall {
            instruction: make_ref_primary(
                MakinaCaliberEntrypoint::AccountForPosition.instruction_type(),
            ),
        }
        .abi_encode();
        assert_eq!(
            acct_got.as_ref(),
            acct_ref.as_slice(),
            "accountForPosition parity"
        );
        assert!(
            matches_makina_caliber_calldata(acct_got.as_ref(), &acct_art)
                .expect("accountForPosition match"),
            "accountForPosition matcher accepts exact"
        );

        let swap_orders = vec![
            hpm_execution_ir::MakinaDispatchSwapOrder {
                swapper_id: 3,
                data: Bytes::from_static(&[1, 2, 3, 4, 5]),
                input_token: addr_a,
                output_token: addr_b,
                input_amount: U256::from(1_000_000u64),
                min_output_amount: U256::from(990_000u64),
            },
            hpm_execution_ir::MakinaDispatchSwapOrder {
                swapper_id: 11,
                data: Bytes::from_static(&[0x42; 64]),
                input_token: addr_c,
                output_token: addr_d,
                input_amount: U256::from(5_000_000u64),
                min_output_amount: U256::from(4_950_000u64),
            },
        ];
        let harvest_entry = MakinaCaliberEntrypoint::Harvest {
            swap_orders: swap_orders.clone(),
        };
        let harvest_type = harvest_entry.instruction_type();
        let harvest_art = MakinaCaliberLeafArtifact {
            dialect: MakinaDialect::MakinaX,
            dispatch: Some(MakinaCaliberDispatch {
                position_id: U256::from(7u64),
                is_debt: true,
                group_id: U256::from(42u64),
                affected_tokens: vec![addr_a, addr_b],
                position_tokens: vec![addr_c],
                entrypoint: harvest_entry,
            }),
            ..medici
        };
        let harvest_got = encode_makina_caliber_calldata(&harvest_art).expect("harvest encode");
        let harvest_ref = harvestCall {
            instruction: make_ref_primary(harvest_type),
            swapOrders: swap_orders
                .iter()
                .map(|o| GuardianCaliberSwapOrder {
                    swapperId: o.swapper_id,
                    data: AlloyBytes::from(o.data.clone()),
                    inputToken: o.input_token,
                    outputToken: o.output_token,
                    inputAmount: o.input_amount,
                    minOutputAmount: o.min_output_amount,
                })
                .collect(),
        }
        .abi_encode();
        assert_eq!(
            harvest_got.as_ref(),
            harvest_ref.as_slice(),
            "harvest parity"
        );
        assert!(
            matches_makina_caliber_calldata(harvest_got.as_ref(), &harvest_art)
                .expect("harvest match"),
            "harvest matcher accepts exact"
        );

        // 3. Safe MultiSend
        let calls = vec![
            MultiSendCall {
                to: addr_a,
                value: U256::ZERO,
                data: AlloyBytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            },
            MultiSendCall {
                to: addr_b,
                value: U256::from(123_456u64),
                data: AlloyBytes::from_static(&[0x55; 37]),
            },
            MultiSendCall {
                to: addr_c,
                value: U256::ZERO,
                data: AlloyBytes::new(),
            },
        ];
        for subset in [
            calls.get(..0).expect("empty"),
            calls.get(..1).expect("one"),
            calls.as_slice(),
        ] {
            let ms_got = encode_safe_multisend_calldata(subset);
            let mut packed = Vec::new();
            for c in subset {
                packed.push(0u8);
                packed.extend_from_slice(c.to.as_slice());
                packed.extend_from_slice(&c.value.to_be_bytes::<32>());
                packed.extend_from_slice(&U256::from(c.data.len()).to_be_bytes::<32>());
                packed.extend_from_slice(c.data.as_ref());
            }
            let ms_ref = multiSendCall {
                transactions: AlloyBytes::from(packed),
            }
            .abi_encode();
            assert_eq!(ms_got.as_ref(), ms_ref.as_slice(), "multiSend parity");
            assert!(
                matches_safe_multisend_calldata(ms_got.as_ref(), subset),
                "multiSend matcher accepts exact"
            );
            assert!(
                !matches_safe_multisend_calldata(
                    ms_got.get(..ms_got.len().saturating_sub(1)).expect("trunc"),
                    subset,
                ),
                "multiSend matcher rejects truncated"
            );
        }

        // 4. Safe execTransaction (Path A + prevalidated)
        let ms_bytes = encode_safe_multisend_calldata(&calls);
        let safe_pin = SafePin {
            address: addr_a,
            version: SafeVersion::V1_4_1,
            threshold: 2,
            owners: BTreeMap::from([
                (addr_b, hpm_domain::AccountCode::Empty),
                (addr_c, hpm_domain::AccountCode::Empty),
            ]),
            nonce: U256::from(4u64),
            modules: BTreeSet::new(),
            tx_guard: Address::ZERO,
            fallback_handler: Address::ZERO,
            singleton: addr_d,
            singleton_codehash: B256::repeat_byte(0x11),
            proxy_codehash: B256::repeat_byte(0x22),
        };
        let sig1 = Signature::new(U256::from(11u64), U256::from(22u64), false);
        let sig2 = Signature::new(U256::from(33u64), U256::from(44u64), true);
        let presigned = SafePreSignedArtifact {
            safe_executable: SafeExecutable {
                safe: safe_pin.clone(),
                submitter: addr_d,
                tx: SafeTx::Batch {
                    multisend: addr_d,
                    data: ms_bytes.clone(),
                },
                inner: calls.clone(),
                safe_tx_hash: B256::repeat_byte(0x77),
            },
            owner_signatures: vec![
                SafeOwnerSignature {
                    owner: addr_b,
                    signature: sig1,
                },
                SafeOwnerSignature {
                    owner: addr_c,
                    signature: sig2,
                },
            ],
            deadline: 9_999_999,
            bounds: Vec::new(),
        };
        let exec_got = encode_safe_exec_transaction_calldata(&presigned).expect("execTx encode");
        let mut packed_sigs = Vec::new();
        for s in [sig1, sig2] {
            packed_sigs.extend_from_slice(&s.r().to_be_bytes::<32>());
            packed_sigs.extend_from_slice(&s.s().to_be_bytes::<32>());
            packed_sigs.push(if s.v() { 28 } else { 27 });
        }
        let exec_ref = execTransactionCall {
            to: addr_d,
            value: U256::ZERO,
            data: ms_bytes.clone(),
            operation: 1,
            safeTxGas: U256::ZERO,
            baseGas: U256::ZERO,
            gasPrice: U256::ZERO,
            gasToken: Address::ZERO,
            refundReceiver: Address::ZERO,
            signatures: AlloyBytes::from(packed_sigs),
        }
        .abi_encode();
        assert_eq!(
            exec_got.as_ref(),
            exec_ref.as_slice(),
            "execTransaction parity"
        );
        assert!(
            matches_safe_exec_transaction_calldata(exec_got.as_ref(), &presigned)
                .expect("execTx match"),
            "execTransaction matcher accepts exact"
        );
        let pre_got = encode_safe_exec_transaction_prevalidated(
            addr_d,
            ms_bytes.as_ref(),
            1,
            2,
            safe_pin.owners.keys().take(2),
        );
        let mut pre_sigs = Vec::new();
        for &owner in safe_pin.owners.keys().take(2) {
            pre_sigs.extend_from_slice(&[0u8; 12]);
            pre_sigs.extend_from_slice(owner.as_slice());
            pre_sigs.extend_from_slice(&[0u8; 32]);
            pre_sigs.push(1u8);
        }
        let pre_ref = execTransactionCall {
            to: addr_d,
            value: U256::ZERO,
            data: ms_bytes,
            operation: 1,
            safeTxGas: U256::ZERO,
            baseGas: U256::ZERO,
            gasPrice: U256::ZERO,
            gasToken: Address::ZERO,
            refundReceiver: Address::ZERO,
            signatures: AlloyBytes::from(pre_sigs),
        }
        .abi_encode();
        assert_eq!(
            pre_got.as_ref(),
            pre_ref.as_slice(),
            "prevalidated execTransaction parity"
        );

        // 5. Safe Path B executeProtectionExit
        let mod_art = SafeModuleExitArtifact {
            safe: safe_pin,
            module_address: addr_d,
            inner_calls: calls.clone(),
            bounds: Vec::new(),
        };
        let mod_got = encode_safe_module_exit_calldata(&mod_art);
        let mod_ref = executeProtectionExitCall {
            safe: addr_a,
            calls: calls
                .iter()
                .map(|c| SafeModuleExitCall {
                    to: c.to,
                    value: c.value,
                    data: c.data.clone(),
                })
                .collect(),
        }
        .abi_encode();
        assert_eq!(
            mod_got.as_ref(),
            mod_ref.as_slice(),
            "executeProtectionExit parity"
        );
        assert!(
            matches_safe_module_exit_calldata(mod_got.as_ref(), &mod_art),
            "executeProtectionExit matcher accepts exact"
        );
        let mut mod_bad = mod_got.to_vec();
        if let Some(byte) = mod_bad.get_mut(10) {
            *byte ^= 0x80;
        }
        assert!(
            !matches_safe_module_exit_calldata(&mod_bad, &mod_art),
            "executeProtectionExit matcher rejects flip"
        );

        // 6. getModulesPaginated constant calldata & canonical fast return matcher
        let ref_paginated = getModulesPaginatedCall {
            start: SAFE_SENTINEL_MODULES,
            pageSize: U256::from(16u64),
        }
        .abi_encode();
        assert_eq!(
            SAFE_GET_MODULES_PAGINATED_CALLDATA.as_slice(),
            ref_paginated.as_slice(),
            "SAFE_GET_MODULES_PAGINATED_CALLDATA parity"
        );
        let ret_empty = getModulesPaginatedCall::abi_encode_returns(&getModulesPaginatedReturn {
            array: Vec::new(),
            next: SAFE_SENTINEL_MODULES,
        });
        assert!(
            matches_canonical_safe_modules_paginated_return(&ret_empty, &BTreeSet::new()),
            "empty paginated return must match"
        );
        let one_set = BTreeSet::from([addr_b]);
        let ret_one = getModulesPaginatedCall::abi_encode_returns(&getModulesPaginatedReturn {
            array: vec![addr_b],
            next: SAFE_SENTINEL_MODULES,
        });
        assert!(
            matches_canonical_safe_modules_paginated_return(&ret_one, &one_set),
            "single-module paginated return must match"
        );
        let two_set = BTreeSet::from([addr_b, addr_c]);
        let ret_two_perm =
            getModulesPaginatedCall::abi_encode_returns(&getModulesPaginatedReturn {
                array: vec![addr_c, addr_b],
                next: Address::ZERO,
            });
        assert!(
            matches_canonical_safe_modules_paginated_return(&ret_two_perm, &two_set),
            "permuted multi-module paginated return must match"
        );
        let ret_dup = getModulesPaginatedCall::abi_encode_returns(&getModulesPaginatedReturn {
            array: vec![addr_b, addr_b],
            next: SAFE_SENTINEL_MODULES,
        });
        assert!(
            !matches_canonical_safe_modules_paginated_return(&ret_dup, &two_set),
            "duplicate module return must fall back"
        );
        let ret_more_pages =
            getModulesPaginatedCall::abi_encode_returns(&getModulesPaginatedReturn {
                array: vec![addr_b],
                next: addr_d,
            });
        assert!(
            !matches_canonical_safe_modules_paginated_return(&ret_more_pages, &one_set),
            "non-sentinel next pointer must fall back"
        );
    }

    #[test]
    fn cached_codehash_accepts_valid_and_rejects_tampered_bytecode_parity() {
        use hpm_sim::{OfflineWitnessSnapshot, WitnessMissPolicy};

        let contract_addr = address!("0x1234567890abcdef1234567890abcdef12345678");
        let valid_code = vec![0x60u8, 0x00, 0x60, 0x00, 0x55, 0x00];
        let valid_hash = keccak256(&valid_code);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_contract(contract_addr, &valid_code, U256::ZERO, 1);
        let db = OfflineWitnessDb::new(snap.clone(), WitnessMissPolicy::AllowEmptyAccountLookup);

        let (obs_hash, obs_code) =
            read_live_runtime_codehash_and_bytes(&db, contract_addr).expect("valid codehash");
        assert_eq!(obs_hash, valid_hash, "cached codehash must equal keccak256");
        assert_eq!(obs_code.original_byte_slice(), valid_code.as_slice());

        // Tamper `code_by_hash` so `code_hash` points at different runtime bytes without
        // matching `keccak256(bytes)`: `SimBytecode::code_hash()` must reject fail-closed.
        let tampered_bytes = AlloyBytes::from_static(&[0x60, 0x01, 0x00]);
        let tampered_code = SimBytecode::from_stored(tampered_bytes);
        snap.code_by_hash.insert(valid_hash, tampered_code);
        let tampered_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

        let err = read_live_runtime_codehash_and_bytes(&tampered_db, contract_addr)
            .expect_err("tampered bytecode must fail closed");
        assert!(
            format!("{err}").contains("live bytecode keccak"),
            "unexpected error for tampered bytecode: {err}"
        );

        let mut verifier = SealedPinVerifier::new(&tampered_db, Chain::Base, None);
        let pin_err = verifier
            .read_pin_target_codehash(contract_addr)
            .expect_err("SealedPinVerifier must reject tampered bytecode");
        assert!(
            format!("{pin_err}").contains("sealed runtime codehash drifted"),
            "unexpected pin verifier error: {pin_err}"
        );
    }
}
