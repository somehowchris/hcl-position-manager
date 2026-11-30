#![doc = include_str!("../README.md")]

//! 100% Local REVM (`=43.0.3`) + Alloy EVM (`=0.39.0`) + Base EVM (`990694f`) Simulation Engine.
//!
//! Zero external simulation APIs, zero first-party `dyn` trait objects, zero `unsafe`, and zero
//! silent empty-account or chain-rule fallbacks (`SPEC-03`):
//!
//! - [`db`]: Static-dispatch [`SimBackendDb`] uniting deterministic [`OfflineWitnessDb`] and
//!   EIP-1898 block-hash-pinned [`ErpcForkDb`] with per-candidate [`revm::database::CacheDB`]
//!   overlays.
//! - [`chain_rules`]: Explicit closed-enum [`ChainSimulator`] for Ethereum Mainnet (Osaka/BPO2)
//!   and Base Mainnet (Jovian/Azul/Beryl/Cobalt/Denim + Fjord L1 DA fee + Jovian operator fee),
//!   failing closed with [`SimError::UnsupportedFork`] on unknown chain rules (`FC-08`); a Base
//!   certificate also needs schedule evidence covering its block through its approval's expiry
//!   ([`SimError::ScheduleUnverified`], design §5.9).
//! - [`inspector`]: Static-dispatch [`HpmInspector`] recording call trees, emitted logs, Gnosis
//!   Safe `ExecutionFromModuleFailure` silent module failures, and `SELFDESTRUCT` traces.
//! - [`decode`]: Standard `Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom error,
//!   and verified `ContractRegistry` ABI revert & event decoders.
//! - [`guards`]: All 7 `AnomalyKind` scam/drain & safety invariant evaluators backed by
//!   `hpm-kernel` exact cross-multiplied arithmetic (`E5010`).
//! - [`pipeline`]: Complete 7-step simulation pipeline executing exact concrete
//!   [`hpm_execution_ir::LoweredBundle`] bytes and issuing cryptographically bound
//!   [`hpm_domain::SimulationCertificate`]s (`FC-01`, `FC-02`, `FC-10`).

use alloy_eip7928 as _;
use alloy_rlp as _;
use alloy_trie as _;
use blake3 as _;
use bytes as _;
use hashbrown as _;
use serde as _;
use serde_json as _;
use smallvec as _;
use tracing as _;

pub mod chain_rules;
pub mod db;
pub mod decode;
pub mod error;
pub mod external_quote;
pub mod guards;
pub mod inspector;
pub mod pipeline;

pub use chain_rules::{
    BASE_AZUL_TIMESTAMP, BASE_BERYL_TIMESTAMP, BASE_COBALT_TIMESTAMP, BASE_FEE_VAULT,
    BASE_JOVIAN_TIMESTAMP, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1FeeConfig, BaseSimContext, ChainSimulator, EnvelopeFeeInput, MAINNET_BPO1_TIMESTAMP,
    MAINNET_BPO2_TIMESTAMP, MAINNET_OSAKA_TIMESTAMP, MainnetSimContext, SimulationBlockMode,
    compute_base_operator_fee, encode_placeholder_eip1559_envelope, mainnet_blob_params_at,
};
pub use chain_rules::{
    BASE_DENIM_TIMESTAMP, base_evm_factory, is_supported_base_upgrade, resolve_base_spec,
};
pub use chain_rules::{
    BASE_PROTOCOL_VERSIONS_L1, BASE_SCHEDULE_ATTESTED_ENTRIES, BASE_SCHEDULE_ATTESTED_L1_BLOCK,
    BASE_SCHEDULE_ATTESTED_L1_HASH, BASE_SCHEDULE_ATTESTED_MIN_PROTOCOL_VERSION,
    BASE_SCHEDULE_ATTESTED_TIMESTAMP, BASE_SCHEDULE_MAX_ENTRIES, BASE_SCHEDULE_NOTICE_FLOOR_SECS,
    BaseScheduleEvidence, BaseScheduleSource, base_certification_horizon, certify_base_window,
    contract_schedule, first_activation_above_ceiling, first_schedule_divergence,
    pinned_contract_schedule,
};
pub use db::{
    ErpcForkDb, OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, WitnessMissPolicy,
};
pub use decode::{
    DecodedErc20Approval, DecodedErc20Transfer, decode_log_event, decode_revert_data,
    erc20_approval_topic, erc20_transfer_topic, extract_erc20_approvals, extract_erc20_transfers,
};
pub use error::SimError;
pub use external_quote::{
    VerifiedExternalQuoteOutput, VerifiedExternalQuoteReceipt, VerifiedExternalQuoteRequest,
    compare_local_vs_external_quote, simulate_verified_external_quote,
};
pub use guards::{
    BalanceReconciliationEntry, ExpectedOutputCheck, GuardEvalContext, HealthCheckStage,
    HealthReading, Multicall3SubcallFailure, WitnessPinningStatus, evaluate_all_guards,
};
pub use inspector::{
    CallFrame, CallFrameKind, HpmInspector, SafeModuleFailure, SelfDestructRecord,
    safe_module_failure_topic, safe_module_success_topic,
};
pub use pipeline::{
    AssetBasePrice, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, CertifiedWaveSpendAttestation,
    ContractVerificationSpec, MAINNET_USDT_ADDRESS, PostConditionEnforcement, ProtocolHealthProbe,
    RegistryEnforcement, SimulationOutcomeEvidence, SimulationOutput, SimulationRequest, Simulator,
    TrackedAllowanceQuery, TrackedBalanceQuery, compute_simulation_report_digest,
    default_void_return_erc20_allowlist, runtime_codehash, verify_certificate_against_bundle,
    verify_report_matches_certificate,
};

/// Canonical schema version for simulation reports.
pub const SIM_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
