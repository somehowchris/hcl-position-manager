//! Runtime orchestrator configuration defaults (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).

use std::collections::BTreeSet;

use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BorrowAuthority, Bps, Chain, CostBasisMethod, ExecutionTarget,
    HealthBand, MandateMode, MetamorphicPolicy, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_indexer::DeltaSyncConfig;
use hpm_lowering::LoweringPolicy;
use hpm_sim::{PostConditionEnforcement, RegistryEnforcement};

use crate::error::RuntimeError;

/// Default maximum REVM call-frame budget enforced during local simulation.
pub const DEFAULT_MAX_CALL_FRAMES: usize = 512;

/// Default maximum stale-block tolerance for historical checkpoint valuation (`0` = fresh only).
pub const DEFAULT_MAX_STALE_BLOCKS: u64 = 0;

/// Immutable default policies for [`crate::HpmRuntime`].
///
/// Every security-sensitive default fails closed:
/// - `LoweringPolicy::default()` requires mandatory terminal `HpmPostConditionGuard` (`FC-10`)
///   and disallows raw unchecked calldata (`E5005`).
/// - `PostConditionEnforcement::MandatoryForStateChanging` and
///   `RegistryEnforcement::RequireManifestForCertification` enforce `FC-10` & `FC-02` in REVM.
/// - `RiskMandate` defaults to `MandateMode::Passive`, `BorrowAuthority::Forbidden`, and
///   `MetamorphicPolicy::RejectSelfDestruct`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Default onchain execution backend selected when lifting HCL IR to Flow DAG.
    pub default_target: ExecutionTarget,
    /// Cross-chain async execution strategy (`ParallelPreAsync` default per `SPEC-02 §4.2`).
    pub async_strategy: AsyncExecutionStrategy,
    /// Portfolio base denominator currency.
    pub base_currency: AssetId,
    /// Default operator risk mandate applied when a request omits a mandate override.
    pub mandate: RiskMandate,
    /// Default concrete backend lowering policy.
    pub lowering_policy: LoweringPolicy,
    /// Default REVM post-condition guard enforcement policy.
    pub postcondition_enforcement: PostConditionEnforcement,
    /// Default REVM `ContractRegistry` manifest enforcement policy.
    pub registry_enforcement: RegistryEnforcement,
    /// Incremental delta-sync & reorg-rollback parameters for `hpm-indexer`.
    pub delta_sync: DeltaSyncConfig,
    /// Default lot-ledger cost-basis accounting method (`Fifo` by default).
    pub cost_basis_method: CostBasisMethod,
    /// Maximum tolerated staleness in blocks when converting historical checkpoints.
    pub max_stale_blocks: u64,
    /// Maximum internal EVM call frames allowed per bundle simulation.
    pub max_call_frames: usize,
}

impl RuntimeConfig {
    /// Constructs the canonical fail-closed default [`RiskMandate`] (`MandateMode::Passive`,
    /// `BorrowAuthority::Forbidden`, `RawCalldataPolicy::Disallowed`,
    /// `MetamorphicPolicy::RejectSelfDestruct`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Domain`] if the canonical risk parameters fail validation.
    pub fn default_mandate() -> Result<RiskMandate, RuntimeError> {
        let mut chains = BTreeSet::new();
        chains.insert(Chain::EthereumMainnet);
        chains.insert(Chain::Base);

        let mut protocols = BTreeSet::new();
        protocols.insert(ProtocolId::Weth);
        protocols.insert(ProtocolId::UniswapV3);
        protocols.insert(ProtocolId::AerodromeSlipstream);
        protocols.insert(ProtocolId::AaveV3);

        let health = HealthBand::new(18_000, 2_000, 13_000, BorrowAuthority::Forbidden)?;
        Ok(RiskMandate {
            name: String::from("hpm-runtime-default"),
            chains,
            protocols,
            max_slippage_bps: Bps::new(100)?,
            max_drain_bps: Bps::new(150)?,
            health,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Disallowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        })
    }

    /// Constructs a fail-closed [`RuntimeConfig`] for `base_currency`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Domain`] if the canonical default risk parameters fail validation.
    pub fn strict_defaults(base_currency: AssetId) -> Result<Self, RuntimeError> {
        let mandate = Self::default_mandate()?;

        Ok(Self {
            default_target: ExecutionTarget::Multicall3,
            async_strategy: AsyncExecutionStrategy::ParallelPreAsync,
            base_currency,
            mandate,
            lowering_policy: LoweringPolicy::default(),
            postcondition_enforcement: PostConditionEnforcement::MandatoryForStateChanging,
            registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
            delta_sync: DeltaSyncConfig::default(),
            cost_basis_method: CostBasisMethod::Fifo,
            max_stale_blocks: DEFAULT_MAX_STALE_BLOCKS,
            max_call_frames: DEFAULT_MAX_CALL_FRAMES,
        })
    }
}
