#![doc = include_str!("../README.md")]

//! 100% Local `evm2` (`=1.0.0`) Simulation Engine with quarantined Base B20 fallback (`990694f`).
//!
//! Zero external simulation APIs, zero first-party `dyn` trait objects, zero `unsafe`, zero
//! leaked third-party EVM engine types in the public API, and zero silent empty-account or
//! chain-rule fallbacks (`SPEC-03`):
//!
//! - [`db`]: Static-dispatch [`SimBackendDb`] uniting deterministic [`OfflineWitnessDb`] and
//!   EIP-1898 block-hash-pinned [`ErpcForkDb`] with zero-clone [`LayeredOverlayDb`] and
//!   [`CoWStateDelta`] write overlays.
//! - [`chain_rules`]: Chain-specific [`ChainSimulator`] for Ethereum Mainnet, Base, Optimism,
//!   and Arbitrum One. Base and Optimism execute natively on `evm2 1.0.0` with OP Stack L1 DA and
//!   Jovian operator fee accounting, transparently routing Base Beryl/Cobalt/Denim B20 precompiles
//!   to a quarantined private adapter. Arbitrum uses local `evm2` execution with a pinned Nitro
//!   posting-fee estimate.
//! - [`inspector`] & [`access_list`]: Static-dispatch [`HpmInspector`] (`InspectorConfig::without_steps`)
//!   recording call trees, emitted logs, Gnosis Safe `ExecutionFromModuleFailure` silent module
//!   failures, ERC-20 silent `false` returns, and `SELFDESTRUCT` traces, composed with native
//!   `SparseTable` [`HpmAccessListInspector`].
//! - [`replay`]: Reusable warm [`Evm2ReplaySession`] and [`derive_subblock_overlay`] powering both
//!   the 7-step bundle pipeline and live `ExEx` counterfactual replay.
//! - [`decode`]: Standard `Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom error,
//!   and verified `ContractRegistry` ABI revert & event decoders.
//! - [`guards`]: All 7 `AnomalyKind` scam/drain & safety invariant evaluators backed by
//!   `hpm-kernel` exact cross-multiplied arithmetic (`E5010`).
//! - [`pipeline`]: Complete 7-step simulation pipeline executing exact concrete
//!   [`hpm_execution_ir::LoweredBundle`] bytes and issuing cryptographically bound
//!   [`hpm_domain::SimulationCertificate`]s (`FC-01`, `FC-02`, `FC-10`).

pub mod access_list;
pub(crate) mod base_b20_fallback;
pub mod chain_rules;
pub mod db;
pub mod decode;
pub mod error;
pub mod external_quote;
pub mod guards;
pub mod inspector;
pub(crate) mod op_base_evm;
pub mod pipeline;
pub mod replay;

pub use access_list::{AccessListMode, HpmAccessListInspector};
pub use chain_rules::{
    ARBITRUM_TX_GAS_LIMIT_CAP, ArbitrumSimContext, BASE_AZUL_TIMESTAMP, BASE_BERYL_TIMESTAMP,
    BASE_COBALT_TIMESTAMP, BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_FJORD_TIMESTAMP,
    BASE_JOVIAN_TIMESTAMP, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseActivationCondition, BaseL1BlockInfo, BaseL1FeeConfig, BaseSimContext, BaseUpgradeId,
    BaseUpgradeSchedule, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES, EnvelopeFeeInput,
    EvmSpecId, MAINNET_BPO1_TIMESTAMP, MAINNET_BPO2_TIMESTAMP, MAINNET_CANCUN_TIMESTAMP,
    MAINNET_OSAKA_TIMESTAMP, MAINNET_PRAGUE_TIMESTAMP, MainnetSimContext, SimulationBlockMode,
    compute_base_operator_fee, encode_placeholder_eip1559_envelope, is_supported_base_upgrade,
    mainnet_blob_params_at, mainnet_spec_id_at, resolve_base_upgrade,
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
    AccountStorageOverlay, CoWStateDelta, ErpcForkDb, LayeredOverlayDb, OfflineWitnessDb,
    OfflineWitnessSnapshot, SimAccountInfo, SimBackendDb, SimBytecode, SimStateRead,
    StateDiffSummary, WitnessMissPolicy,
};
pub use decode::{
    DecodedErc20Approval, DecodedErc20Transfer, ERC20_APPROVAL_TOPIC, ERC20_TRANSFER_TOPIC,
    decode_log_event, decode_revert_data, erc20_approval_topic, erc20_transfer_topic,
    extract_erc20_approvals, extract_erc20_transfers,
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
    BaseB20Detection, CallFrame, CallFrameKind, ERC20_APPROVE_SELECTOR,
    ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR, Erc20SilentFalseReturn, FrameBudgetMode,
    HPM_B20_FALLBACK_ERROR, HPM_MAX_CALL_FRAMES_ERROR, HpmInspector, InspectorLogCapture,
    SAFE_MODULE_FAILURE_TOPIC, SAFE_MODULE_SUCCESS_TOPIC, SafeModuleFailure, SelfDestructRecord,
    is_base_b20_target, safe_module_failure_topic, safe_module_success_topic,
};
pub use pipeline::{
    AssetBasePrice, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, CertifiedWaveSpendAttestation,
    ContractVerificationSpec, DecodeEventsMode, MAINNET_USDT_ADDRESS, PostConditionEnforcement,
    ProtocolHealthProbe, RegistryEnforcement, SimulationOutcomeEvidence, SimulationOutput,
    SimulationRequest, Simulator, TrackedAllowanceQuery, TrackedBalanceQuery,
    compute_simulation_report_digest, default_void_return_erc20_allowlist, runtime_codehash,
    verify_certificate_against_bundle, verify_report_matches_certificate,
};
pub use replay::{
    BlockStartSystemContext, DEFAULT_VIEW_CALLER, DEFAULT_VIEW_CALLER_BALANCE_WEI,
    DEFAULT_VIEW_GAS_LIMIT, Evm2ReplaySession, ReplayCallFramesMode, ReplayCommitMode,
    ReplayDbStats, ReplayLogsMode, ReplayOptions, ReplayStopReason, ReplayTxOutcome,
    ReplayTxRequest, ViewCallOutput, derive_subblock_overlay, derive_subblock_overlay_with_senders,
    derive_subblock_overlay_with_session, derive_subblock_overlay_with_system_context,
};

/// Canonical schema version for simulation reports.
pub const SIM_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
