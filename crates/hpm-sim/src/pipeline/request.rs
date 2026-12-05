//! Inputs of the simulation pipeline: the [`SimulationRequest`] and the policies, tracked
//! queries, prices and health probes it carries.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, Chain, ExecutionId, PlanId, RiskMandate};
use hpm_kernel::{Rounding, checked_mul_div_u256};
use hpm_registry::{ContractRegistry, MutableProxyPolicy, ProxyVerificationMode};
use hpm_rpc::SnapshotHeader;

use crate::chain_rules::{BaseL1FeeConfig, SimulationBlockMode};
use crate::error::SimError;
use crate::guards::{ExpectedOutputCheck, HealthReading};

/// Canonical Ethereum Mainnet USDT address (known legacy void-return ERC-20 token).
pub const MAINNET_USDT_ADDRESS: Address =
    alloy_primitives::address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");

/// Returns the default allowlist of known legacy void-returning ERC-20 tokens for `chain`
/// (currently Ethereum Mainnet USDT only; empty on Base).
#[must_use]
pub fn default_void_return_erc20_allowlist(chain: Chain) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    if chain == Chain::EthereumMainnet {
        set.insert(MAINNET_USDT_ADDRESS);
    }
    set
}

/// Onchain lending health probe evaluated directly against post-simulation REVM state overlay
/// (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed onchain lending health-probe ontology (Aave v3 and Compound v2 / Moonwell)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolHealthProbe {
    /// Calls Aave v3 `Pool.getUserAccountData(account)` on the post-simulation overlay and
    /// converts the returned risk-adjusted collateral, debt, and liquidation threshold into a
    /// [`HealthCheckStage::Final`] health reading.
    ///
    /// [`HealthCheckStage::Final`]: crate::guards::HealthCheckStage::Final
    AaveV3 {
        /// Protocol label (e.g., `"aave_v3"`).
        protocol: String,
        /// Aave v3 Pool contract address.
        pool: Address,
        /// Account address whose borrowing health is checked.
        account: Address,
    },
    /// Calls Compound v2 / Moonwell `Comptroller.getAccountLiquidity(account)` on the
    /// post-simulation overlay, failing closed if `error != 0` or `shortfall > 0`.
    CompoundV2 {
        /// Protocol label (e.g., `"moonwell_core"`).
        protocol: String,
        /// Comptroller / Unitroller proxy address.
        comptroller: Address,
        /// Account address whose liquidity/shortfall is checked.
        account: Address,
    },
}

/// Pre-state contract/proxy verification descriptor executed in Step 1 (`FC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractVerificationSpec {
    /// Target contract (or declared EIP-7702 EOA) address.
    pub address: Address,
    /// Expected runtime codehash at `address`.
    pub expected_codehash: B256,
    /// Proxy/EIP-7702 verification mode covering all 6 proxy kinds.
    pub mode: ProxyVerificationMode,
    /// Mutable proxy drift policy (`PinImplementationStrict` by default).
    pub proxy_policy: MutableProxyPolicy,
    /// Expected intermediate EIP-1967 Beacon address (REQUIRED when `mode` is
    /// [`ProxyVerificationMode::Eip1967Beacon`] unless supplied by `req.registry`).
    pub expected_beacon_address: Option<Address>,
    /// Expected `keccak256` of runtime bytecode at `expected_beacon_address` (REQUIRED when `mode`
    /// is [`ProxyVerificationMode::Eip1967Beacon`] unless supplied by `req.registry`).
    pub expected_beacon_codehash: Option<B256>,
}

/// Tracked `(account, token)` pair observed before and after REVM execution via `balanceOf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedBalanceQuery {
    /// Holder account address.
    pub account: Address,
    /// ERC-20 token contract address.
    pub token: Address,
}

/// Tracked `(owner, token, spender)` tuple observed before and after REVM execution via
/// `allowance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedAllowanceQuery {
    /// Token owner address.
    pub owner: Address,
    /// ERC-20 token contract address.
    pub token: Address,
    /// Approved spender address.
    pub spender: Address,
}

/// Rational price converting 1 unit of an asset into `base_currency` (`price_num / price_den`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetBasePrice {
    /// Numerator in smallest units of `base_currency`.
    pub num: U256,
    /// Strictly positive denominator in smallest units of the priced asset.
    pub den: U256,
}

impl AssetBasePrice {
    /// Identity 1:1 price (for `base_currency` itself).
    #[must_use]
    pub const fn one() -> Self {
        Self {
            num: U256::from_limbs([1, 0, 0, 0]),
            den: U256::from_limbs([1, 0, 0, 0]),
        }
    }

    /// Converts `amount` into smallest units of `base_currency` with explicit [`Rounding`].
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Math`] on zero denominator or 256-bit overflow.
    pub fn convert(&self, amount: U256, rounding: Rounding) -> Result<U256, SimError> {
        let limbs = checked_mul_div_u256(
            *amount.as_limbs(),
            *self.num.as_limbs(),
            *self.den.as_limbs(),
            rounding,
        )?;
        Ok(U256::from_limbs(limbs))
    }
}

/// Policy for enforcing a mandatory terminal `HpmPostConditionGuard` (`FC-10`).
///
/// Controls whether `LoweredBundle::postcondition_commitment` is required before issuing a
/// [`SimulationCertificate`].
///
/// [`SimulationCertificate`]: hpm_domain::SimulationCertificate
#[expect(
    clippy::exhaustive_enums,
    reason = "closed post-condition guard enforcement policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PostConditionEnforcement {
    /// Strict production default (`FC-10`): any state-changing bundle MUST seal a non-vacuous
    /// `PostConditionCommitment` inside a single atomic reverting transaction AND actually execute
    /// that guard successfully in local REVM before a [`SimulationCertificate`] can be issued.
    ///
    /// [`SimulationCertificate`]: hpm_domain::SimulationCertificate
    MandatoryForStateChanging,
    /// Permits unguarded dry-run certification (e.g., simple native ETH transfer tests or
    /// benchmarks without a deployed guard contract).
    AllowUnguardedDryRun,
}

/// Policy for enforcing manifest proxy validation via [`ContractRegistry`] (`FC-02`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed manifest registry enforcement policy ontology for FC-02 certification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegistryEnforcement {
    /// Strict certification default (`FC-02`): `req.registry` MUST be `Some(...)` so every pinned
    /// contract/proxy is validated against manifest proxy constraints before certification.
    RequireManifestForCertification,
    /// Permits dry-run simulation/testing without a loaded [`ContractRegistry`].
    AllowUnregisteredDryRun,
}

/// Controls whether committed EVM logs are ABI-decoded eagerly or deferred until winner selection.
///
/// When [`Self::Deferred`] is selected on `Simulator`, raw committed logs are retained inside
/// [`SimulationOutput`] until [`SimulationOutput::decode_deferred_events`] is called.
///
/// [`SimulationOutput`]: crate::SimulationOutput
/// [`SimulationOutput::decode_deferred_events`]: crate::SimulationOutput::decode_deferred_events
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state event decoding mode (eager vs deferred)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DecodeEventsMode {
    /// Decode every committed log immediately into `report.decoded_events` (default, 100%
    /// backward compatible).
    #[default]
    Eager,
    /// Skip per-log ABI decoding during multi-candidate screening; retain raw logs inside
    /// `SimulationOutput` so callers can decode ONLY the winning candidate via
    /// `SimulationOutput::decode_deferred_events`. `SimulationReport`'s digests and certificates
    /// are completely unaffected.
    Deferred,
}

/// Complete configuration for running the 7-step local REVM simulation pipeline on a
/// [`LoweredBundle`].
///
/// [`LoweredBundle`]: hpm_execution_ir::LoweredBundle
#[derive(Clone, Debug)]
pub struct SimulationRequest<'a> {
    /// Owning execution plan identifier.
    pub plan_id: PlanId,
    /// Pinned block header matching `bundle.block_ref`.
    pub header: SnapshotHeader,
    /// Hypothetical child block vs. historical pre-tx replay mode.
    pub block_mode: SimulationBlockMode,
    /// Block beneficiary / coinbase address.
    pub beneficiary: Address,
    /// Explicit block `PREVRANDAO` (`mix_hash`) value — NEVER silently substituted with
    /// `header.block_hash` (`FC-08`).
    pub prevrandao: B256,
    /// Base L1 data fee & operator fee source (ignored on Ethereum Mainnet).
    pub base_l1_fee_config: BaseL1FeeConfig,
    /// Governing operator [`RiskMandate`].
    pub mandate: RiskMandate,
    /// Accounting denominator currency for gas fees and net-drain valuation.
    pub base_currency: AssetId,
    /// Optional approved [`ExecutionId`] to assert byte-identity (`FC-01`).
    pub expected_execution_id: Option<ExecutionId>,
    /// Policy governing mandatory terminal onchain post-condition guard verification (`FC-10`).
    pub postcondition_enforcement: PostConditionEnforcement,
    /// Policy governing mandatory [`ContractRegistry`] manifest proxy validation (`FC-02`).
    pub registry_enforcement: RegistryEnforcement,
    /// Optional verified contract registry for manifest proxy enforcement & rich ABI decoding.
    pub registry: Option<&'a ContractRegistry>,
    /// Optional additional pre-state contract/proxy verification specs (`FC-02`, `E3031`..`E3034`).
    /// Cannot weaken, suppress, or contradict `bundle.sealed_code_pins`!
    pub contract_checks: Vec<ContractVerificationSpec>,
    /// Tracked `(account, token)` ERC-20 pairs observed pre/post via `balanceOf`.
    pub tracked_balances: Vec<TrackedBalanceQuery>,
    /// Tracked `(owner, token, spender)` ERC-20 tuples observed pre/post via `allowance`.
    pub tracked_allowances: Vec<TrackedAllowanceQuery>,
    /// Spenders allowed to retain non-zero bounded allowances.
    pub allowed_spenders: BTreeSet<Address>,
    /// Recipients allowed to receive positive token/ETH transfers.
    pub allowed_recipients: BTreeSet<Address>,
    /// Additional managed custody accounts (beyond `bundle.sender` and `bundle.executor`) whose
    /// native and ERC-20 balances are included in net base-value drain evaluation (`E5010`) and
    /// pre-state EIP-7702 checks (`E3034`).
    pub managed_accounts: BTreeSet<Address>,
    /// Explicit allowlist of legacy void-returning ERC-20 token contracts permitted to return
    /// empty bytes (`[]`) inside a `Multicall3` batch without failing boolean return verification.
    pub void_return_erc20_allowlist: BTreeSet<Address>,
    /// Optional expected Gnosis Safe module address for scoped Safe silent-failure attribution.
    pub expected_safe_module: Option<Address>,
    /// Asset -> `base_currency` conversion prices for net base-value drain & gas valuation.
    pub asset_prices: BTreeMap<AssetId, AssetBasePrice>,
    /// Optional override for post-simulation realizable unwind value (for exit-trap detection).
    pub realizable_unwind_override_base: Option<u128>,
    /// Optional pre-supplied lending health readings.
    pub health_readings: Vec<HealthReading>,
    /// Live post-simulation lending health probes executed directly against the REVM state
    /// overlay (`FC-10`).
    pub health_probes: Vec<ProtocolHealthProbe>,
    /// Optional expected output checks (slippage / post-condition deltas).
    pub expected_outputs: Vec<ExpectedOutputCheck>,
    /// Maximum call frames permitted before tripping [`SimError::ResourceBudgetExceeded`].
    pub max_call_frames: usize,
}
