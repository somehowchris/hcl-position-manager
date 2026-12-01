//! 7-Step Local REVM Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).

use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::AccessList;
use alloy_evm::{EthEvmFactory, Evm, EvmFactory};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, TxKind, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use base_common_evm::{BaseEvmFactory, BaseHaltReason};
use hpm_domain::{
    AnomalyAlert, ApprovalDeltaDto, AssetId, CanonicalWriter, Chain, DiagCode, DualValuation,
    ExecutionId, ExecutionTarget, FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId,
    ProtocolArchetype, RiskMandate, SCHEMA_VERSION, SimulationCertificate, SimulationReport,
    StateDiffSummary, TokenDeltaDto, ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::{
    LoweredBundle, LoweredPayload, Multicall3Call, PostConditionCommitment, SealedCodePin,
    SealedProxyExpectation,
};
use hpm_kernel::{
    ApprovalCheckResult, BPS_DENOMINATOR, ReceiptGate, Rounding, checked_mul_div_u256,
    evaluate_approval_gate, inefficiency_gap_bps_u128,
};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, ContractRegistry, DiamondFacetPin, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy, ObservedDiamondFacet,
    ProxyVerificationMode, eip7702_designator_codehash, extract_eip7702_delegate,
    verify_eip7702_designator_bytes, verify_live_contract,
};
use hpm_rpc::SnapshotHeader;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm::state::{AccountInfo, Bytecode, EvmState};
use revm::{Database, DatabaseCommit, DatabaseRef};
use revm_inspectors::access_list::AccessListInspector;

use crate::chain_rules::{
    BaseL1FeeConfig, ChainSimulator, EnvelopeFeeInput, SimulationBlockMode, build_base_transaction,
    encode_placeholder_eip1559_envelope,
};
use crate::db::SimBackendDb;
use crate::decode::{
    decode_log_event, decode_revert_data, extract_erc20_approvals, extract_erc20_transfers,
};
use crate::error::SimError;
use crate::guards::{
    BalanceReconciliationEntry, ExpectedOutputCheck, GuardEvalContext, HealthCheckStage,
    HealthReading, Multicall3SubcallFailure, WitnessPinningStatus, evaluate_all_guards,
};
use crate::inspector::{CallFrame, HpmInspector, SafeModuleFailure, SelfDestructRecord};

/// Exact canonical Solidity ABI definitions for `contracts/src/HpmPostConditionGuard.sol:114-286`
/// used to verify actual executed guard calldata against `PostConditionCommitment` (`FC-10`).
mod guard_abi {
    use alloy_sol_types::sol;

    sol! {
        struct CodehashCheck {
            address target;
            bytes32 expectedHash;
        }
        struct BeaconCodehashCheck {
            address proxy;
            bytes32 expectedProxyHash;
            bytes4 beaconLookupSelector;
            address expectedBeacon;
            bytes32 expectedBeaconHash;
            bytes32 expectedImplHash;
        }
        struct DiamondFacetCheck {
            address diamond;
            bytes4 selector;
            bytes32 expectedFacetHash;
        }
        struct BalanceFloorCheck {
            address token;
            address account;
            uint256 minPostBal;
        }
        struct MaxSpendCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 maxSpend;
        }
        struct BalanceDeltaCheck {
            address token;
            address account;
            uint256 preBalance;
            uint256 minIncrease;
            uint256 maxDecrease;
        }
        struct ZeroAllowanceCheck {
            address token;
            address owner;
            address spender;
        }
        struct AaveHealthCheck {
            address pool;
            address account;
            uint256 minHealthFactor;
            uint256 maxTotalDebtBase;
        }
        struct CompoundLiquidityCheck {
            address comptroller;
            address account;
            uint256 minLiquidity;
            uint256 maxShortfall;
        }
        struct DebtTokenCapCheck {
            address debtToken;
            address account;
            uint256 maxDebtBalance;
        }
        struct PostConditionBundle {
            uint256 deadline;
            CodehashCheck[] codeChecks;
            BeaconCodehashCheck[] beaconChecks;
            DiamondFacetCheck[] diamondChecks;
            BalanceFloorCheck[] balanceFloors;
            MaxSpendCheck[] maxSpends;
            BalanceDeltaCheck[] balanceDeltas;
            ZeroAllowanceCheck[] zeroAllowances;
            AaveHealthCheck[] aaveHealthChecks;
            CompoundLiquidityCheck[] compoundLiquidityChecks;
            DebtTokenCapCheck[] debtTokenCaps;
        }

        function assertDeadline(uint256 deadline) external view;
        function assertCodehashes(
            CodehashCheck[] calldata codeChecks,
            BeaconCodehashCheck[] calldata beaconChecks,
            DiamondFacetCheck[] calldata diamondChecks
        ) external view;
        function assertBalanceFloors(BalanceFloorCheck[] calldata checks) external view;
        function assertMaxSpends(MaxSpendCheck[] calldata checks) external view;
        function assertBalanceDeltas(BalanceDeltaCheck[] calldata checks) external view;
        function assertZeroAllowances(ZeroAllowanceCheck[] calldata checks) external view;
        function assertLendingInvariants(
            AaveHealthCheck[] calldata aaveChecks,
            CompoundLiquidityCheck[] calldata compoundChecks,
            DebtTokenCapCheck[] calldata debtCaps
        ) external view;
        function assertPostConditions(PostConditionBundle calldata bundle) external view;
    }
}

/// Exact 4-byte selector for `HpmPostConditionGuard.assertPostConditions(PostConditionBundle)`.
pub(crate) const ASSERT_POST_CONDITIONS_SELECTOR: [u8; 4] =
    guard_abi::assertPostConditionsCall::SELECTOR;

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

sol! {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);

    function getUserAccountData(address user)
        external
        view
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        );

    function getAccountLiquidity(address account)
        external
        view
        returns (uint256 error, uint256 liquidity, uint256 shortfall);

    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    struct Call3Value {
        address target;
        bool allowFailure;
        uint256 value;
        bytes callData;
    }

    struct Multicall3Result {
        bool success;
        bytes returnData;
    }

    function aggregate3(Call3[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function aggregate3Value(Call3Value[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function execute(bytes32[] calldata commands, bytes[] memory state)
        external
        payable
        returns (bytes[] memory);

    function executeAndReturnData11818653(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 bitmap,
        bytes32[] calldata proof
    ) external payable returns (bool, bytes memory);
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

/// Canonical runtime bytecode `keccak256` of the compiled `contracts/src/HpmPostConditionGuard.sol`
/// contract (`FC-10` / `B3`): a re-export of
/// `hpm_execution_ir::guard_artifact::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`, the one guard
/// artifact (design §11.5), kept for existing `hpm_sim::` users.
///
/// Used as the default trusted guard bytecode pin whenever `req.registry` pins no non-proxy
/// `ProtocolArchetype::PostConditionGuard` entry at `(chain, pc.guard_address)` (see
/// `resolve_trusted_guard_codehash`), preventing arbitrary bundle-supplied dummy contracts from
/// spoofing post-condition verification.
pub use hpm_execution_ir::guard_artifact::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;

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
#[expect(
    clippy::exhaustive_enums,
    reason = "closed post-condition guard enforcement policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PostConditionEnforcement {
    /// Strict production default (`FC-10`): any state-changing bundle MUST seal a non-vacuous
    /// `PostConditionCommitment` inside a single atomic reverting transaction AND actually execute
    /// that guard successfully in local REVM before a [`SimulationCertificate`] can be issued.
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

/// Complete configuration for running the 7-step local REVM simulation pipeline on a
/// [`LoweredBundle`].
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

/// Sealed cryptographic witness pairing a [`SimulationReport`]'s live `token_deltas`,
/// `approval_deltas`, gas breakdown, and `risk_alerts` directly to its [`SimulationCertificate`]
/// (`R2-B2` / `FC-01` / `FC-07`).
///
/// Fields are private to `hpm-sim` so callers cannot forge an unsimulated report against an
/// existing certificate; [`verify_report_matches_certificate`] live-recomputes `report_digest`
/// from `report` and checks that `combine(context_digest, report_digest)` equals
/// `certificate.simulation_outcome_digest` and reproduces `certificate.approval_digest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SimulationOutcomeEvidence {
    context_digest: B256,
    report_digest: B256,
}

impl SimulationOutcomeEvidence {
    /// Returns the committed simulation context leaf digest (`execution_id`, `block_mode`,
    /// `prevrandao`, concrete calls, and pre-state verification receipts).
    #[must_use]
    pub const fn context_digest(&self) -> B256 {
        self.context_digest
    }

    /// Returns the committed [`SimulationReport`] leaf digest (`token_deltas`, `approval_deltas`,
    /// gas breakdown, and `risk_alerts`).
    #[must_use]
    pub const fn report_digest(&self) -> B256 {
        self.report_digest
    }
}

/// Sealed REVM-authenticated wave spend attestation minted strictly by
/// [`SimulationOutput::certify_wave_spend_for_recipient`] (`R3-B2` / `R4-B1` / `FC-07`).
///
/// All fields are private so callers cannot fabricate a spend debit, custody account, bundle
/// envelope count, or `simulation_outcome_digest` when acquiring a `CrossChainSagaStore`
/// submission claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertifiedWaveSpendAttestation {
    execution_id: ExecutionId,
    chain: Chain,
    simulation_outcome_digest: B256,
    approval_digest: B256,
    expected_sender: Address,
    attested_custody_account: Address,
    total_bundle_txs: u32,
    sealed_bundle_digest: B256,
    target_asset: AssetId,
    certified_debit_amount: U256,
    attestation_digest: B256,
}

impl CertifiedWaveSpendAttestation {
    /// Exact sealed [`ExecutionId`] verified by local REVM 42.
    #[must_use]
    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    /// Target destination chain verified by REVM.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Authenticated `SimulationCertificate::simulation_outcome_digest`.
    #[must_use]
    pub const fn simulation_outcome_digest(&self) -> B256 {
        self.simulation_outcome_digest
    }

    /// Authenticated `SimulationCertificate::approval_digest`.
    #[must_use]
    pub const fn approval_digest(&self) -> B256 {
        self.approval_digest
    }

    /// Expected originating transaction sender (`bundle.sender`).
    #[must_use]
    pub const fn expected_sender(&self) -> Address {
        self.expected_sender
    }

    /// Mandatory non-zero custody account (`saga.recipient`) whose spend debit is attested (`R4-B1`).
    #[must_use]
    pub const fn attested_custody_account(&self) -> Address {
        self.attested_custody_account
    }

    /// Exact number of immutable envelopes in `bundle.transactions`.
    #[must_use]
    pub const fn total_bundle_txs(&self) -> u32 {
        self.total_bundle_txs
    }

    /// Canonical BLAKE3 digest of `bundle.transactions` (`bundle.transactions_digest()`).
    #[must_use]
    pub const fn sealed_bundle_digest(&self) -> B256 {
        self.sealed_bundle_digest
    }

    /// Target destination asset whose REVM-observed net debit was certified.
    #[must_use]
    pub const fn target_asset(&self) -> AssetId {
        self.target_asset
    }

    /// Exact REVM-verified spend debit amount in smallest units of `target_asset`.
    #[must_use]
    pub const fn certified_debit_amount(&self) -> U256 {
        self.certified_debit_amount
    }

    /// Domain-separated BLAKE3 digest sealing all attestation fields.
    #[must_use]
    pub const fn attestation_digest(&self) -> B256 {
        self.attestation_digest
    }

    /// Recomputes and verifies internal cryptographic integrity of this attestation.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        !self.execution_id.0.is_zero()
            && !self.simulation_outcome_digest.is_zero()
            && !self.approval_digest.is_zero()
            && !self.expected_sender.is_zero()
            && !self.attested_custody_account.is_zero()
            && self.total_bundle_txs > 0
            && !self.sealed_bundle_digest.is_zero()
            && !self.certified_debit_amount.is_zero()
            && self.target_asset.chain == self.chain
            && self.compute_attestation_digest() == self.attestation_digest
    }

    fn compute_attestation_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/certified-wave-spend-attestation");
        w.write_b256(self.execution_id.0)
            .write_u64(self.chain.chain_id().0)
            .write_b256(self.simulation_outcome_digest)
            .write_b256(self.approval_digest)
            .write_address(self.expected_sender)
            .write_address(self.attested_custody_account)
            .write_u32(self.total_bundle_txs)
            .write_b256(self.sealed_bundle_digest);
        write_asset_id(&mut w, self.target_asset);
        w.write_u256(self.certified_debit_amount);
        w.finalize()
    }
}

/// Rich simulation output pairing [`SimulationReport`] with local inspection artifacts and
/// cryptographic outcome evidence.
#[derive(Clone, Debug)]
pub struct SimulationOutput {
    /// Canonical JSON-serializable [`SimulationReport`] DTO (`SPEC-03 §3.3`).
    pub report: SimulationReport,
    /// Sealed cryptographic witness authenticating `report`'s live deltas against its certificate.
    pub outcome_evidence: SimulationOutcomeEvidence,
    /// Captured internal call frames across all transactions in the bundle.
    pub call_frames: Vec<CallFrame>,
    /// EIP-2930 access list recorded by `revm_inspectors::access_list::AccessListInspector`.
    pub access_list: AccessList,
    /// Pre-state contract & proxy verification receipts (`FC-02`).
    pub verification_receipts: Vec<LiveVerificationReceipt>,
}

impl SimulationOutput {
    /// Mints a sealed [`CertifiedWaveSpendAttestation`] bound to a mandatory non-zero
    /// `custody_account` (`saga.recipient`), measuring the REVM-verified net debit covering
    /// `bundle.sender`, `custody_account`, and `bundle.executor` (`R3-B2` / `R4-B1` / `FC-07`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ContextMismatch`] if `custody_account` is zero, `bundle` fails sealed
    /// invariant validation, `report` lacks an authentic matching [`SimulationCertificate`],
    /// `target_asset.chain` disagrees with `bundle.chain`, or REVM observed zero net debit for
    /// `target_asset`.
    pub fn certify_wave_spend_for_recipient(
        &self,
        bundle: &LoweredBundle,
        target_asset: AssetId,
        custody_account: Address,
    ) -> Result<CertifiedWaveSpendAttestation, SimError> {
        if custody_account.is_zero() {
            return Err(SimError::ContextMismatch(String::from(
                "R4-B1: custody_account must be non-zero when certifying Wave 1+ spend",
            )));
        }
        bundle.validate_sealed_invariants().map_err(|e| {
            SimError::ContextMismatch(format!(
                "R3-B2: cannot certify wave spend on invalid bundle: {e}"
            ))
        })?;
        if target_asset.chain != bundle.chain {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: target_asset chain disagrees with LoweredBundle chain",
            )));
        }
        let total_bundle_txs = u32::try_from(bundle.transactions.len()).map_err(|_| {
            SimError::ContextMismatch(String::from("R3-B2: bundle transaction count exceeds u32"))
        })?;
        if total_bundle_txs == 0 {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: Wave 1+ bundle must contain at least one sealed transaction",
            )));
        }
        let exec_id = bundle.compute_execution_id();
        let cert = self.report.certificate.as_ref().ok_or_else(|| {
            SimError::ContextMismatch(String::from(
                "R3-B2: cannot certify wave spend without an authentic SimulationCertificate",
            ))
        })?;
        if !cert.verify_against_metadata(
            exec_id.0,
            self.report.approval_digest,
            bundle.block_ref,
            bundle.mandate_hash,
            bundle.expires_at_unix_secs,
        ) {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: SimulationCertificate failed authenticated binding against LoweredBundle",
            )));
        }
        verify_report_matches_certificate(&self.report, cert, &self.outcome_evidence)?;

        let certified_debit_amount =
            derive_certified_wave_debit(bundle, &self.report, target_asset, custody_account)?;
        let mut att = CertifiedWaveSpendAttestation {
            execution_id: exec_id,
            chain: bundle.chain,
            simulation_outcome_digest: cert.simulation_outcome_digest,
            approval_digest: cert.approval_digest,
            expected_sender: bundle.sender,
            attested_custody_account: custody_account,
            total_bundle_txs,
            sealed_bundle_digest: bundle.transactions_digest(),
            target_asset,
            certified_debit_amount,
            attestation_digest: B256::ZERO,
        };
        att.attestation_digest = att.compute_attestation_digest();
        if !att.verify_integrity() {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: minted CertifiedWaveSpendAttestation failed integrity check",
            )));
        }
        Ok(att)
    }
}

fn observed_report_debit_for_account(
    report: &SimulationReport,
    account: Address,
    asset: AssetId,
) -> Result<U256, SimError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
        .ok_or_else(|| {
            SimError::ContextMismatch(format!(
                "R5-B1: certified SimulationReport lacks explicit REVM-observed balance entry for custody account {account} and asset {asset:?}"
            ))
        })?;
    let Some(neg) = delta.delta_raw_signed.as_str().strip_prefix('-') else {
        return Ok(U256::ZERO);
    };
    U256::from_str_radix(neg, 10).map_err(|_| {
        SimError::ContextMismatch(String::from(
            "R3-B2: malformed negative token_delta in certified SimulationReport",
        ))
    })
}

fn optional_negative_report_debit_for_account(
    report: &SimulationReport,
    account: Address,
    asset: AssetId,
) -> Result<U256, SimError> {
    let Some(delta) = report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
    else {
        return Ok(U256::ZERO);
    };
    let Some(neg) = delta.delta_raw_signed.as_str().strip_prefix('-') else {
        return Ok(U256::ZERO);
    };
    U256::from_str_radix(neg, 10).map_err(|_| {
        SimError::ContextMismatch(String::from(
            "R3-B2: malformed negative token_delta in certified SimulationReport",
        ))
    })
}

fn derive_certified_wave_debit(
    bundle: &LoweredBundle,
    report: &SimulationReport,
    target_asset: AssetId,
    custody_account: Address,
) -> Result<U256, SimError> {
    match target_asset.kind {
        hpm_domain::AssetKind::Native => {
            let mut tx_value_sum = U256::ZERO;
            for tx in &bundle.transactions {
                tx_value_sum = tx_value_sum.checked_add(tx.value).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ native tx value sum overflowed U256",
                    ))
                })?;
            }
            let gas_fee_wei = U256::from_str_radix(&report.gas_breakdown.total_native_fee_wei, 10)
                .map_err(|_| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: malformed total_native_fee_wei in SimulationReport",
                    ))
                })?;
            let sender_sim_debit =
                observed_report_debit_for_account(report, bundle.sender, target_asset)?
                    .saturating_sub(gas_fee_wei);
            // R5-B1: Always require explicit REVM-observed pre/post balance coverage for
            // `custody_account` (never silently treat a missing delta entry as 0).
            let custody_debit = if custody_account == bundle.sender {
                U256::ZERO
            } else {
                observed_report_debit_for_account(report, custody_account, target_asset)?
            };
            let exec_debit =
                if bundle.executor != bundle.sender && bundle.executor != custody_account {
                    observed_report_debit_for_account(report, bundle.executor, target_asset)?
                } else {
                    U256::ZERO
                };
            let actual = tx_value_sum
                .max(sender_sim_debit)
                .checked_add(custody_debit)
                .and_then(|v| v.checked_add(exec_debit))
                .ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ native spend debit overflowed U256",
                    ))
                })?;
            if actual.is_zero() {
                return Err(SimError::ContextMismatch(String::from(
                    "R3-B2: Wave 1+ bundle has zero REVM-verified native spend debit",
                )));
            }
            Ok(actual)
        }
        hpm_domain::AssetKind::Erc20(_) => {
            // R5-B1: Require explicit REVM-observed pre/post balance entry for `(custody_account,
            // target_asset)` (fail closed if unobserved — never silently treat missing delta as 0!).
            let mut total =
                observed_report_debit_for_account(report, custody_account, target_asset)?;
            if bundle.sender != custody_account {
                let sender_debit = optional_negative_report_debit_for_account(
                    report,
                    bundle.sender,
                    target_asset,
                )?;
                total = total.checked_add(sender_debit).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ ERC-20 sender spend debit overflowed U256",
                    ))
                })?;
            }
            if bundle.executor != bundle.sender && bundle.executor != custody_account {
                let exec_debit = optional_negative_report_debit_for_account(
                    report,
                    bundle.executor,
                    target_asset,
                )?;
                total = total.checked_add(exec_debit).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ ERC-20 executor spend debit overflowed U256",
                    ))
                })?;
            }
            if total.is_zero() {
                return Err(SimError::ContextMismatch(String::from(
                    "R3-B2: Wave 1+ bundle has zero REVM-verified ERC-20 spend debit",
                )));
            }
            Ok(total)
        }
    }
}

/// Concrete transaction call derived verbatim from `LoweredBundle::transactions` (`FC-01`).
struct ConcreteCall {
    to: Address,
    value: U256,
    nonce: u64,
    data: AlloyBytes,
}

/// Aggregated execution telemetry across 1..=N transactions in a [`LoweredBundle`].
struct ExecutedBundle {
    top_level_success: bool,
    reverted_target: Address,
    revert_bytes: AlloyBytes,
    tx_return_bytes: Vec<AlloyBytes>,
    total_gas_used: u64,
    total_l1_data_fee: U256,
    total_operator_fee: U256,
    committed_logs: Vec<Log>,
    call_frames: Vec<CallFrame>,
    selfdestructs: Vec<SelfDestructRecord>,
    touched_accounts: BTreeSet<Address>,
    storage_writes: u32,
    access_list: AccessList,
}

/// 100% local REVM simulation engine executing concrete [`LoweredBundle`] bytes over a static-
/// dispatch [`SimBackendDb`].
#[derive(Clone, Debug)]
pub struct Simulator {
    backend: SimBackendDb,
}

impl Simulator {
    /// Creates a new [`Simulator`] backed by `backend` (`OfflineWitness` or `ErpcFork`).
    #[must_use]
    pub const fn new(backend: SimBackendDb) -> Self {
        Self { backend }
    }

    /// Borrows the underlying [`SimBackendDb`].
    #[must_use]
    pub const fn backend(&self) -> &SimBackendDb {
        &self.backend
    }

    /// Runs the full 7-step local REVM simulation pipeline against `bundle` and `req`.
    ///
    /// Executes the exact lowered bytes inside an isolated per-candidate [`CacheDB`] write overlay
    /// without mutating the base witness/fork snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] on `ExecutionId` mismatch (`FC-01`), block/reorg mismatch, unsupported
    /// chain or hardfork (`FC-08`), pre-state contract/proxy verification failure (`FC-02`,
    /// `E3031`..`E3034`), missing witness / RPC unavailability, or resource budget exhaustion.
    pub fn simulate_bundle(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
    ) -> Result<SimulationOutput, SimError> {
        // Step 1: Context pinning (including DB header binding & rejecting caller nonce overrides),
        // ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        validate_bundle_context(bundle, req, &self.backend)?;
        let witness_pinning = if self.backend.pinned_header().is_some() {
            WitnessPinningStatus::Pinned
        } else {
            WitnessPinningStatus::Unpinned
        };
        let chain_sim = ChainSimulator::for_header(
            req.header,
            req.block_mode,
            req.beneficiary,
            req.base_l1_fee_config.clone(),
        )?
        .with_prevrandao(req.prevrandao);

        let mut overlay = self.backend.into_candidate_overlay();
        let verification_receipts = verify_pre_state_contracts(&chain_sim, &overlay, bundle, req)?;

        // Step 2: Pre-state observation (native ETH, ERC-20 balanceOf & allowance via REVM eth_call).
        let tracked_accounts = collect_tracked_accounts(bundle, req);
        let mut pre = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        let pre_overlay = overlay.clone();

        // Step 3: Execute exact immutable sealed transactions verbatim with (HpmInspector, AccessListInspector).
        let concrete_calls = materialize_exact_lowered_calls(bundle)?;
        let executed = execute_calls_on_overlay(
            &chain_sim,
            &mut overlay,
            bundle,
            &concrete_calls,
            req.max_call_frames,
        )?;

        // Step 4-7: Post-state diffing (including auto-discovery of EVERY custody ERC-20 token
        // touched by committed Transfer logs — M14!), revert/event decoding, scam/drain guards, &
        // cryptographic certificate.
        let mut post = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        let custody_accounts = collect_managed_custody_accounts(bundle, req);
        let committed_transfers = extract_erc20_transfers(&executed.committed_logs);
        let balance_of_failures = discover_custody_erc20_balances(
            &chain_sim,
            &pre_overlay,
            &overlay,
            &custody_accounts,
            &committed_transfers,
            &mut pre.erc20,
            &mut post.erc20,
        );
        let output = assemble_simulation_output(
            AssembleContext {
                bundle,
                req,
                chain_sim: &chain_sim,
                pre_overlay: &pre_overlay,
                post_overlay: &overlay,
                concrete_calls: &concrete_calls,
                observed: &ObservedStates { pre, post },
                balance_of_failures: &balance_of_failures,
                witness_pinning,
            },
            executed,
            verification_receipts,
        )?;

        // M15: Before issuing ANY live `ErpcForkDb` SimulationCertificate, live-revalidate that the
        // pinned block header is STILL canonical on upstream RPC (even on 100% cache hits!).
        if output.report.certificate.is_some() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(output)
    }
}

#[derive(Clone, Copy)]
struct AssembleContext<'a> {
    bundle: &'a LoweredBundle,
    req: &'a SimulationRequest<'a>,
    chain_sim: &'a ChainSimulator,
    pre_overlay: &'a CacheDB<SimBackendDb>,
    post_overlay: &'a CacheDB<SimBackendDb>,
    concrete_calls: &'a [ConcreteCall],
    observed: &'a ObservedStates,
    balance_of_failures: &'a [(Address, Address, String)],
    witness_pinning: WitnessPinningStatus,
}

fn discover_custody_erc20_balances(
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    post_overlay: &CacheDB<SimBackendDb>,
    custody_accounts: &BTreeSet<Address>,
    committed_transfers: &[crate::decode::DecodedErc20Transfer],
    pre_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &mut BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<(Address, Address, String)> {
    let mut discovered: BTreeSet<TrackedBalanceQuery> = BTreeSet::new();

    for xfer in committed_transfers {
        if xfer.amount.is_zero() {
            continue;
        }
        if custody_accounts.contains(&xfer.from) {
            let q = TrackedBalanceQuery {
                account: xfer.from,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
        if custody_accounts.contains(&xfer.to) {
            let q = TrackedBalanceQuery {
                account: xfer.to,
                token: xfer.token,
            };
            if !pre_erc20.contains_key(&q) {
                discovered.insert(q);
            }
        }
    }

    // M14: NEVER substitute `Transfer` log totals when `balanceOf` fails! Record a blocking
    // `E5010-BALANCEOF-FAILED` failure whenever pre- or post-state `balanceOf` reverts or returns
    // invalid data on any custody `(account, token)` touched by a committed `Transfer` log.
    let mut failures = Vec::new();
    for q in discovered {
        let calldata = balanceOfCall { account: q.account }.abi_encode();
        let pre_q = static_view_u256(chain_sim, pre_overlay, q.token, &calldata);
        let post_q = static_view_u256(chain_sim, post_overlay, q.token, &calldata);
        match (pre_q, post_q) {
            (Ok(pre_v), Ok(post_v)) => {
                pre_erc20.insert(q, pre_v);
                post_erc20.insert(q, post_v);
            }
            (Err(pre_err), _) => {
                failures.push((q.account, q.token, format!("pre-state: {pre_err}")));
            }
            (_, Err(post_err)) => {
                failures.push((q.account, q.token, format!("post-state: {post_err}")));
            }
        }
    }
    failures
}

struct ObservedState {
    eth: BTreeMap<Address, U256>,
    erc20: BTreeMap<TrackedBalanceQuery, U256>,
    allowances: BTreeMap<TrackedAllowanceQuery, U256>,
}

struct ObservedStates {
    pre: ObservedState,
    post: ObservedState,
}

fn observe_state_snapshot(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    tracked_accounts: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
) -> Result<ObservedState, SimError> {
    Ok(ObservedState {
        eth: observe_eth_balances(overlay, tracked_accounts)?,
        erc20: observe_erc20_balances(chain_sim, overlay, &req.tracked_balances)?,
        allowances: observe_erc20_allowances(chain_sim, overlay, &req.tracked_allowances)?,
    })
}

fn build_revert_reason(
    effective_outcome: EffectiveOutcome,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    safe_failures: &[SafeModuleFailure],
    multicall3_failures: &[Multicall3SubcallFailure],
    registry: Option<&ContractRegistry>,
) -> Option<hpm_domain::DecodedRevert> {
    if effective_outcome == EffectiveOutcome::Succeeded {
        return None;
    }
    if !executed.top_level_success {
        return Some(decode_revert_data(
            executed.reverted_target,
            &executed.revert_bytes,
            registry,
            bundle.chain.chain_id(),
            None,
        ));
    }
    if let Some(mc3_fail) = multicall3_failures.first() {
        return Some(hpm_domain::DecodedRevert {
            target: mc3_fail.target,
            selector: mc3_fail.selector.map(|s| format!("0x{}", hex::encode(s))),
            reason: mc3_fail.reason.clone(),
            raw_data_hex: "0x".to_owned(),
            source_span: None,
        });
    }
    let first_safe = safe_failures
        .first()
        .map_or(bundle.target_address, |f| f.safe_address);
    Some(hpm_domain::DecodedRevert {
        target: first_safe,
        selector: None,
        reason: "Gnosis Safe ExecutionFromModuleFailure emitted despite top-level success"
            .to_owned(),
        raw_data_hex: "0x".to_owned(),
        source_span: None,
    })
}

fn merge_verified_codehashes(
    bundle: &LoweredBundle,
    verification_receipts: &[LiveVerificationReceipt],
) -> Result<BTreeMap<Address, B256>, SimError> {
    let mut verified = bundle.verified_codehashes.clone();
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        if let Some(&prev) = verified.get(&addr)
            && prev != hash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: addr,
                detail: format!("contradictory bundle codehash pins for {addr}: {prev} vs {hash}"),
            });
        }
        verified.insert(addr, hash);
    }
    for receipt in verification_receipts {
        // FC-02: NEVER let a request-level receipt silently overwrite an already-sealed bundle pin!
        if let Some(&pinned) = verified.get(&receipt.address) {
            if pinned != receipt.verified_codehash {
                return Err(SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: receipt.address,
                    detail: format!(
                        "observed runtime codehash {} contradicts sealed bundle pin {pinned}",
                        receipt.verified_codehash
                    ),
                });
            }
        } else {
            verified.insert(receipt.address, receipt.verified_codehash);
        }
        if let (Some(impl_addr), Some(impl_hash)) = (
            receipt.verified_implementation,
            receipt.verified_impl_codehash,
        ) {
            if let Some(&pinned_impl) = verified.get(&impl_addr) {
                if pinned_impl != impl_hash {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: impl_addr,
                        detail: format!(
                            "observed proxy implementation codehash {impl_hash} contradicts sealed pin {pinned_impl}"
                        ),
                    });
                }
            } else {
                verified.insert(impl_addr, impl_hash);
            }
        }
        for receipt_facet in &receipt.verified_facets {
            if let Some(&pinned_facet) = verified.get(&receipt_facet.expected_facet_address) {
                if pinned_facet != receipt_facet.expected_facet_codehash {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: receipt_facet.expected_facet_address,
                        detail: format!(
                            "observed Diamond facet codehash {} contradicts sealed pin {pinned_facet}",
                            receipt_facet.expected_facet_codehash
                        ),
                    });
                }
            } else {
                verified.insert(
                    receipt_facet.expected_facet_address,
                    receipt_facet.expected_facet_codehash,
                );
            }
        }
    }
    Ok(verified)
}

struct EvaluatedEconomics {
    dual_valuation: DualValuation,
    risk_alerts: Vec<AnomalyAlert>,
    effective_outcome: EffectiveOutcome,
}

struct EconomicsInput<'a> {
    bundle: &'a LoweredBundle,
    req: &'a SimulationRequest<'a>,
    chain_sim: &'a ChainSimulator,
    pre_overlay: &'a CacheDB<SimBackendDb>,
    post_overlay: &'a CacheDB<SimBackendDb>,
    observed: &'a ObservedStates,
    executed: &'a ExecutedBundle,
    safe_failures: &'a [SafeModuleFailure],
    multicall3_failures: &'a [Multicall3SubcallFailure],
    gas_breakdown: &'a GasBreakdown,
    approval_deltas: &'a [ApprovalDeltaDto],
    verification_receipts: &'a [LiveVerificationReceipt],
    balance_of_failures: &'a [(Address, Address, String)],
    witness_pinning: WitnessPinningStatus,
}

struct CustodyValuationResult {
    custody_accounts: BTreeSet<Address>,
    pre_base_u128: u128,
    post_base_u128: u128,
    unpriced_custody_assets: Vec<AssetId>,
}

fn evaluate_custody_base_values(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    observed: &ObservedStates,
    erc20_transfers: &[crate::decode::DecodedErc20Transfer],
) -> Result<CustodyValuationResult, SimError> {
    let custody_accounts = collect_managed_custody_accounts(bundle, req);
    let mut unpriced_set = BTreeSet::new();
    let pre_base_u128 = compute_portfolio_base_u128(
        bundle.chain,
        req.base_currency,
        &custody_accounts,
        &observed.pre.eth,
        &observed.pre.erc20,
        &req.asset_prices,
        &mut unpriced_set,
    )?;
    let post_base_u128 = compute_portfolio_base_u128(
        bundle.chain,
        req.base_currency,
        &custody_accounts,
        &observed.post.eth,
        &observed.post.erc20,
        &req.asset_prices,
        &mut unpriced_set,
    )?;
    // M14 defense-in-depth: ANY non-zero outbound ERC-20 transfer from a managed custody account
    // whose token lacks a price MUST also trigger `E5010-UNPRICED`, even on non-standard tokens
    // whose `balanceOf` returns 0.
    for xfer in erc20_transfers {
        if !xfer.amount.is_zero() && custody_accounts.contains(&xfer.from) {
            let asset = AssetId::erc20(bundle.chain, xfer.token);
            if asset != req.base_currency && !req.asset_prices.contains_key(&asset) {
                unpriced_set.insert(asset);
            }
        }
    }
    Ok(CustodyValuationResult {
        custody_accounts,
        pre_base_u128,
        post_base_u128,
        unpriced_custody_assets: unpriced_set.into_iter().collect(),
    })
}

fn evaluate_economics_and_guards(
    input: &EconomicsInput<'_>,
) -> Result<EvaluatedEconomics, SimError> {
    let effective_outcome = if input.executed.top_level_success
        && input.safe_failures.is_empty()
        && input.multicall3_failures.is_empty()
    {
        EffectiveOutcome::Succeeded
    } else {
        EffectiveOutcome::Failed
    };
    let erc20_transfers = extract_erc20_transfers(&input.executed.committed_logs);
    let reconciliations = build_reconciliations(
        input.bundle.chain,
        &input.observed.pre.erc20,
        &input.observed.post.erc20,
        &erc20_transfers,
    );
    let custody_val =
        evaluate_custody_base_values(input.bundle, input.req, input.observed, &erc20_transfers)?;

    let dual_valuation = build_sim_dual_valuation(
        input.req.base_currency,
        custody_val.post_base_u128,
        input.req.realizable_unwind_override_base,
        input.gas_breakdown,
        effective_outcome,
        input.req.mandate.max_drain_bps.raw(),
    )?;
    let effective_verified_codehashes =
        merge_verified_codehashes(input.bundle, input.verification_receipts)?;
    let reapproval_required_addresses: Vec<Address> = input
        .verification_receipts
        .iter()
        .filter(|r| r.requires_reapproval)
        .map(|r| r.address)
        .collect();

    let mut combined_health_readings = input.req.health_readings.clone();
    let mut protocol_probe_failures = Vec::new();
    if effective_outcome == EffectiveOutcome::Succeeded {
        run_protocol_health_probes(
            input.chain_sim,
            input.post_overlay,
            &input.req.health_probes,
            &mut combined_health_readings,
            &mut protocol_probe_failures,
        );
    }

    let postcondition_failures = verify_mandatory_postcondition_guard(input, effective_outcome);

    let guard_ctx = GuardEvalContext {
        mandate: &input.req.mandate,
        pre_base_value: custody_val.pre_base_u128,
        post_base_value: custody_val.post_base_u128,
        dual_valuation: &dual_valuation,
        approval_deltas: input.approval_deltas,
        allowed_spenders: &input.req.allowed_spenders,
        allowed_recipients: &input.req.allowed_recipients,
        verified_codehashes: &effective_verified_codehashes,
        call_frames: &input.executed.call_frames,
        safe_module_failures: input.safe_failures,
        multicall3_failures: input.multicall3_failures,
        selfdestructs: &input.executed.selfdestructs,
        erc20_transfers: &erc20_transfers,
        reconciliations: &reconciliations,
        health_readings: &combined_health_readings,
        expected_outputs: &input.req.expected_outputs,
        chain: input.bundle.chain,
        sender: input.bundle.sender,
        executor: input.bundle.executor,
        custody_accounts: &custody_val.custody_accounts,
        unpriced_custody_assets: &custody_val.unpriced_custody_assets,
        reapproval_required_addresses: &reapproval_required_addresses,
        protocol_probe_failures: &protocol_probe_failures,
        postcondition_failures: &postcondition_failures,
        balance_of_failures: input.balance_of_failures,
        witness_pinning: input.witness_pinning,
    };
    let risk_alerts = evaluate_all_guards(&guard_ctx)?;
    Ok(EvaluatedEconomics {
        dual_valuation,
        risk_alerts,
        effective_outcome,
    })
}

fn assemble_simulation_output(
    ctx: AssembleContext<'_>,
    executed: ExecutedBundle,
    verification_receipts: Vec<LiveVerificationReceipt>,
) -> Result<SimulationOutput, SimError> {
    let mut verified_safes = collect_managed_custody_accounts(ctx.bundle, ctx.req);
    verified_safes.insert(ctx.bundle.target_address);
    let safe_failures = HpmInspector::detect_verified_safe_failures(
        &executed.committed_logs,
        &executed.call_frames,
        &verified_safes,
        ctx.req.expected_safe_module,
    );
    let multicall3_failures = if executed.top_level_success {
        inspect_multicall3_returns(
            ctx.bundle,
            ctx.concrete_calls,
            &executed.tx_return_bytes,
            &ctx.req.void_return_erc20_allowlist,
        )
    } else {
        Vec::new()
    };

    let managed_custody = collect_managed_custody_accounts(ctx.bundle, ctx.req);
    let token_deltas = build_token_deltas(
        ctx.bundle.chain,
        &managed_custody,
        &ctx.observed.pre.eth,
        &ctx.observed.post.eth,
        &ctx.observed.pre.erc20,
        &ctx.observed.post.erc20,
    );
    let erc20_approvals = extract_erc20_approvals(&executed.committed_logs);
    let approval_deltas = reconcile_approval_deltas(
        ctx.bundle.chain,
        ctx.chain_sim,
        ctx.pre_overlay,
        ctx.post_overlay,
        ctx.observed,
        &erc20_approvals,
    );
    let gas_breakdown = build_gas_breakdown(ctx.chain_sim, ctx.bundle, &executed, ctx.req)?;
    let econ = evaluate_economics_and_guards(&EconomicsInput {
        bundle: ctx.bundle,
        req: ctx.req,
        chain_sim: ctx.chain_sim,
        pre_overlay: ctx.pre_overlay,
        post_overlay: ctx.post_overlay,
        observed: ctx.observed,
        executed: &executed,
        safe_failures: &safe_failures,
        multicall3_failures: &multicall3_failures,
        gas_breakdown: &gas_breakdown,
        approval_deltas: &approval_deltas,
        verification_receipts: &verification_receipts,
        balance_of_failures: ctx.balance_of_failures,
        witness_pinning: ctx.witness_pinning,
    })?;

    let revert_reason = build_revert_reason(
        econ.effective_outcome,
        ctx.bundle,
        &executed,
        &safe_failures,
        &multicall3_failures,
        ctx.req.registry,
    );
    let (report, outcome_evidence) = finalize_simulation_report(
        ctx,
        &executed,
        &verification_receipts,
        ReportPayloadParts {
            econ,
            revert_reason,
            token_deltas,
            approval_deltas,
            gas_breakdown,
        },
    );

    Ok(SimulationOutput {
        report,
        outcome_evidence,
        call_frames: executed.call_frames,
        access_list: executed.access_list,
        verification_receipts,
    })
}

struct ReportPayloadParts {
    econ: EvaluatedEconomics,
    revert_reason: Option<hpm_domain::DecodedRevert>,
    token_deltas: Vec<TokenDeltaDto>,
    approval_deltas: Vec<ApprovalDeltaDto>,
    gas_breakdown: GasBreakdown,
}

fn finalize_simulation_report(
    ctx: AssembleContext<'_>,
    executed: &ExecutedBundle,
    verification_receipts: &[LiveVerificationReceipt],
    parts: ReportPayloadParts,
) -> (SimulationReport, SimulationOutcomeEvidence) {
    let effective_outcome = parts.econ.effective_outcome;
    let effective_success = effective_outcome == EffectiveOutcome::Succeeded;
    let decoded_events = executed
        .committed_logs
        .iter()
        .map(|log| decode_log_event(log, ctx.req.registry, ctx.bundle.chain.chain_id()))
        .collect();
    let state_diff_summary = StateDiffSummary {
        touched_accounts: u32::try_from(executed.touched_accounts.len()).unwrap_or(u32::MAX),
        storage_writes: executed.storage_writes,
        emitted_logs: u32::try_from(executed.committed_logs.len()).unwrap_or(u32::MAX),
    };
    let execution_id = ctx.bundle.compute_execution_id();
    let context_digest = compute_simulation_context_digest(&ApprovalDigestInput {
        execution_id,
        bundle: ctx.bundle,
        block_mode: ctx.req.block_mode,
        prevrandao: ctx.req.prevrandao,
        concrete_calls: ctx.concrete_calls,
        verification_receipts,
    });
    let report_digest = compute_simulation_report_digest_parts(&ReportDigestParts {
        plan_id: ctx.req.plan_id,
        bundle_id: ctx.bundle.bundle_id,
        block_ref: &ctx.bundle.block_ref,
        success: effective_success,
        gas_breakdown: &parts.gas_breakdown,
        token_deltas: &parts.token_deltas,
        approval_deltas: &parts.approval_deltas,
        alerts: &parts.econ.risk_alerts,
    });
    let simulation_outcome_digest =
        combine_simulation_outcome_digest(context_digest, report_digest);
    let approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        execution_id.0,
        &ctx.bundle.block_ref,
        ctx.bundle.mandate_hash,
        ctx.bundle.expires_at_unix_secs,
        simulation_outcome_digest,
    );
    let has_blocking_alert = parts.econ.risk_alerts.iter().any(|a| a.blocks_approval);
    // FC-02: Unregistered dry-run simulations (`AllowUnregisteredDryRun` or `registry == None`)
    // NEVER issue a `SimulationCertificate`!
    let registry_certified = ctx.req.registry_enforcement
        == RegistryEnforcement::RequireManifestForCertification
        && ctx.req.registry.is_some();
    let certificate = (effective_success && !has_blocking_alert && registry_certified).then(|| {
        SimulationCertificate::new_authenticated(
            execution_id.0,
            ctx.bundle.block_ref,
            ctx.bundle.mandate_hash,
            ctx.bundle.expires_at_unix_secs,
            simulation_outcome_digest,
        )
    });

    let report = SimulationReport {
        schema_version: SCHEMA_VERSION.to_owned(),
        plan_id: ctx.req.plan_id,
        bundle_id: ctx.bundle.bundle_id,
        block_ref: ctx.bundle.block_ref,
        success: effective_success,
        revert_reason: parts.revert_reason,
        token_deltas: parts.token_deltas,
        approval_deltas: parts.approval_deltas,
        dual_valuation: parts.econ.dual_valuation,
        gas_breakdown: parts.gas_breakdown,
        decoded_events,
        state_diff_summary,
        risk_alerts: parts.econ.risk_alerts,
        approval_digest,
        certificate,
    };
    let evidence = SimulationOutcomeEvidence {
        context_digest,
        report_digest,
    };
    (report, evidence)
}

/// Cryptographically authenticates a [`SimulationReport`] against its [`SimulationCertificate`]
/// (`R2-B2`).
///
/// Recomputes [`compute_simulation_report_digest`] over `report`'s live `token_deltas`,
/// `approval_deltas`, `gas_breakdown`, and `risk_alerts`, combines it with the sealed
/// [`SimulationOutcomeEvidence`] emitted by `Simulator::simulate_bundle`, and verifies the
/// resulting root matches BOTH `certificate.simulation_outcome_digest` AND
/// `certificate.approval_digest`. Rejects any 1-wei tampering of `report.token_deltas` or swapping
/// an uncertified/unrelated report onto a valid certificate.
///
/// # Errors
///
/// Returns [`SimError::ContextMismatch`] if any field of `report`, `certificate`, or `evidence`
/// fails cryptographic verification.
pub fn verify_report_matches_certificate(
    report: &SimulationReport,
    certificate: &SimulationCertificate,
    evidence: &SimulationOutcomeEvidence,
) -> Result<(), SimError> {
    if !report.success || report.risk_alerts.iter().any(|a| a.blocks_approval) {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-REPORT: simulation report did not succeed without blocking alerts",
        )));
    }
    if report.block_ref != certificate.block_ref {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-BLOCKREF: simulation report block_ref disagrees with certificate",
        )));
    }
    if report.approval_digest != certificate.approval_digest
        || report.certificate.as_ref() != Some(certificate)
    {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-CERT: simulation report approval_digest or embedded certificate mismatch",
        )));
    }
    if !certificate.verify_against_metadata(
        certificate.execution_id,
        certificate.approval_digest,
        certificate.block_ref,
        certificate.mandate_hash,
        certificate.expires_at_unix_secs,
    ) {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-META: simulation certificate failed self-authenticated BLAKE3 verification",
        )));
    }
    let live_report_digest = compute_simulation_report_digest(report);
    if live_report_digest != evidence.report_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-DELTA-TAMPER: simulation report fields diverge from sealed outcome evidence",
        )));
    }
    let recomputed_outcome =
        combine_simulation_outcome_digest(evidence.context_digest, live_report_digest);
    if recomputed_outcome != certificate.simulation_outcome_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-OUTCOME: recomputed report+context Merkle root disagrees with certificate",
        )));
    }
    let recomputed_approval = SimulationCertificate::compute_authenticated_digest_parts(
        certificate.execution_id,
        &report.block_ref,
        certificate.mandate_hash,
        certificate.expires_at_unix_secs,
        recomputed_outcome,
    );
    if recomputed_approval != certificate.approval_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-DIGEST: recomputed approval_digest disagrees with certificate",
        )));
    }
    Ok(())
}

/// Cryptographically verifies a [`SimulationCertificate`] (`FC-01`/`FC-07`).
///
/// Checks `candidate_bundle`, the independently authenticated `expected_approval_digest`,
/// wall-clock time, and [`ReceiptGate`] via `hpm-kernel::evaluate_approval_gate`.
///
/// Enforces:
/// - `candidate_bundle.validate_sealed_invariants()` MUST pass.
/// - `cert.verify_against_metadata(...)` cryptographically recomputes the authenticated BLAKE3
///   certificate digest over `(candidate_exec_id, block_ref, mandate_hash, expires_at_unix_secs,
///   cert.simulation_outcome_digest)` and verifies it equals `expected_approval_digest` AND
///   `cert.approval_digest` (impossible to decouple `approval_digest` from `execution_id` across
///   serialization boundaries!).
/// - Post-async bundles (`wave > 0` or non-empty `required_boundaries`) MUST NOT pass with
///   [`ReceiptGate::NotRequired`] (`FC-07`).
#[must_use]
pub fn verify_certificate_against_bundle(
    cert: &SimulationCertificate,
    candidate_bundle: &LoweredBundle,
    expected_approval_digest: B256,
    now_unix_secs: u64,
    receipt_gate: ReceiptGate,
) -> ApprovalCheckResult {
    if candidate_bundle.validate_sealed_invariants().is_err() {
        return ApprovalCheckResult::DigestMismatch;
    }
    let candidate_exec_id = candidate_bundle.compute_execution_id();
    if !cert.verify_against_metadata(
        candidate_exec_id.0,
        expected_approval_digest,
        candidate_bundle.block_ref,
        candidate_bundle.mandate_hash,
        candidate_bundle.expires_at_unix_secs,
    ) {
        return ApprovalCheckResult::DigestMismatch;
    }
    if (candidate_bundle.wave > 0 || !candidate_bundle.required_boundaries.is_empty())
        && receipt_gate == ReceiptGate::NotRequired
    {
        return ApprovalCheckResult::PendingReceipt;
    }
    evaluate_approval_gate(
        candidate_exec_id.0.0,
        cert.execution_id.0,
        now_unix_secs,
        cert.expires_at_unix_secs,
        receipt_gate,
    )
}

struct DecodedGuardCall {
    min_output_check_count: u32,
    health_check_count: u32,
    codehash_pin_count: u32,
    deadline: Option<U256>,
    /// `(token, account, min_post_bal)` from `BalanceFloorCheck` entries.
    balance_floors: Vec<(Address, Address, U256)>,
    /// `(token, account, pre_balance, min_increase, max_decrease)` from `BalanceDeltaCheck` entries.
    balance_deltas: Vec<(Address, Address, U256, U256, U256)>,
    aave_checks: Vec<(Address, Address, U256)>,
    compound_checks: Vec<(Address, Address, U256)>,
}

fn len_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn decode_assert_postconditions_bundle(calldata: &[u8]) -> Result<DecodedGuardCall, String> {
    let call = guard_abi::assertPostConditionsCall::abi_decode(calldata)
        .map_err(|e| format!("FC-10: failed to ABI-decode assertPostConditions: {e}"))?;
    let b = call.bundle;
    let balance_floors = b
        .balanceFloors
        .iter()
        .map(|c| (c.token, c.account, c.minPostBal))
        .collect();
    let balance_deltas = b
        .balanceDeltas
        .iter()
        .map(|c| {
            (
                c.token,
                c.account,
                c.preBalance,
                c.minIncrease,
                c.maxDecrease,
            )
        })
        .collect();
    let aave_checks = b
        .aaveHealthChecks
        .iter()
        .map(|c| (c.pool, c.account, c.minHealthFactor))
        .collect();
    let compound_checks = b
        .compoundLiquidityChecks
        .iter()
        .map(|c| (c.comptroller, c.account, c.maxShortfall))
        .collect();
    Ok(DecodedGuardCall {
        min_output_check_count: len_u32(b.balanceFloors.len())
            .saturating_add(len_u32(b.maxSpends.len()))
            .saturating_add(len_u32(b.balanceDeltas.len())),
        health_check_count: len_u32(b.aaveHealthChecks.len())
            .saturating_add(len_u32(b.compoundLiquidityChecks.len()))
            .saturating_add(len_u32(b.debtTokenCaps.len())),
        codehash_pin_count: len_u32(b.codeChecks.len())
            .saturating_add(len_u32(b.beaconChecks.len()))
            .saturating_add(len_u32(b.diamondChecks.len())),
        deadline: Some(b.deadline),
        balance_floors,
        balance_deltas,
        aave_checks,
        compound_checks,
    })
}

fn decode_guard_calldata(calldata: &[u8]) -> Result<DecodedGuardCall, String> {
    let sel = extract_selector(calldata)
        .ok_or_else(|| "FC-10: guard calldata shorter than 4-byte selector".to_owned())?;
    if sel == guard_abi::assertPostConditionsCall::SELECTOR {
        return decode_assert_postconditions_bundle(calldata);
    }
    let mut decoded = DecodedGuardCall {
        min_output_check_count: 0,
        health_check_count: 0,
        codehash_pin_count: 0,
        deadline: None,
        balance_floors: Vec::new(),
        balance_deltas: Vec::new(),
        aave_checks: Vec::new(),
        compound_checks: Vec::new(),
    };
    if sel == guard_abi::assertBalanceFloorsCall::SELECTOR {
        let call = guard_abi::assertBalanceFloorsCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertBalanceFloors: {e}"))?;
        decoded.min_output_check_count = len_u32(call.checks.len());
        for c in &call.checks {
            decoded
                .balance_floors
                .push((c.token, c.account, c.minPostBal));
        }
        return Ok(decoded);
    }
    if sel == guard_abi::assertMaxSpendsCall::SELECTOR {
        let call = guard_abi::assertMaxSpendsCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertMaxSpends: {e}"))?;
        decoded.min_output_check_count = len_u32(call.checks.len());
        return Ok(decoded);
    }
    if sel == guard_abi::assertBalanceDeltasCall::SELECTOR {
        let call = guard_abi::assertBalanceDeltasCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertBalanceDeltas: {e}"))?;
        decoded.min_output_check_count = len_u32(call.checks.len());
        for c in &call.checks {
            decoded.balance_deltas.push((
                c.token,
                c.account,
                c.preBalance,
                c.minIncrease,
                c.maxDecrease,
            ));
        }
        return Ok(decoded);
    }
    if sel == guard_abi::assertLendingInvariantsCall::SELECTOR {
        let call = guard_abi::assertLendingInvariantsCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertLendingInvariants: {e}"))?;
        decoded.health_check_count = len_u32(call.aaveChecks.len())
            .saturating_add(len_u32(call.compoundChecks.len()))
            .saturating_add(len_u32(call.debtCaps.len()));
        for c in &call.aaveChecks {
            decoded
                .aave_checks
                .push((c.pool, c.account, c.minHealthFactor));
        }
        for c in &call.compoundChecks {
            decoded
                .compound_checks
                .push((c.comptroller, c.account, c.maxShortfall));
        }
        return Ok(decoded);
    }
    if sel == guard_abi::assertCodehashesCall::SELECTOR {
        let call = guard_abi::assertCodehashesCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertCodehashes: {e}"))?;
        decoded.codehash_pin_count = len_u32(call.codeChecks.len())
            .saturating_add(len_u32(call.beaconChecks.len()))
            .saturating_add(len_u32(call.diamondChecks.len()));
        return Ok(decoded);
    }
    if sel == guard_abi::assertDeadlineCall::SELECTOR {
        let call = guard_abi::assertDeadlineCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertDeadline: {e}"))?;
        decoded.deadline = Some(call.deadline);
        return Ok(decoded);
    }
    if sel == guard_abi::assertZeroAllowancesCall::SELECTOR {
        let _call = guard_abi::assertZeroAllowancesCall::abi_decode(calldata)
            .map_err(|e| format!("FC-10: failed to ABI-decode assertZeroAllowances: {e}"))?;
        return Ok(decoded);
    }

    Err(format!(
        "FC-10: executed guard selector 0x{} is not an allowlisted HpmPostConditionGuard entrypoint",
        hex::encode(sel)
    ))
}

const fn asset_to_guard_token_address(asset: AssetId) -> Address {
    match asset.kind {
        hpm_domain::AssetKind::Native => Address::ZERO,
        hpm_domain::AssetKind::Erc20(address) => address,
    }
}

fn verify_guard_frame_calldata(
    guard_frame: &CallFrame,
    input: &EconomicsInput<'_>,
    pc: &PostConditionCommitment,
    failures: &mut Vec<String>,
) {
    let bundle = input.bundle;
    let req = input.req;
    // 1. Cryptographically verify executed guard calldata matches `pc.checks_digest` using the
    //    canonical `PostConditionCommitment::compute_checks_digest` shared with `hpm-lowering`.
    let observed_digest =
        PostConditionCommitment::compute_checks_digest(guard_frame.input.as_ref());
    if observed_digest != pc.checks_digest {
        failures.push(format!(
            "FC-10: executed guard calldata digest {observed_digest} != sealed checks_digest {}",
            pc.checks_digest
        ));
    }

    // 2. For Multicall3 payloads, confirm the executed guard frame bytes equal the sealed terminal call.
    if let LoweredPayload::Multicall3 { calls } = &bundle.payload
        && calls
            .last()
            .is_none_or(|c| c.call_data.as_ref() != guard_frame.input.as_ref())
    {
        failures.push(
            "FC-10: executed guard frame calldata diverges from sealed Multicall3 terminal call_data"
                .to_owned(),
        );
    }

    // 3. Decode actual HpmPostConditionGuard selector & arguments and reconcile exact check counts.
    let decoded = match decode_guard_calldata(guard_frame.input.as_ref()) {
        Ok(d) => d,
        Err(msg) => {
            failures.push(msg);
            return;
        }
    };
    let counts_match = decoded.min_output_check_count == pc.min_output_check_count
        && decoded.health_check_count == pc.health_check_count
        && decoded.codehash_pin_count == pc.codehash_pin_count;
    if !counts_match {
        failures.push(format!(
            "FC-10: executed guard check counts (output={}, health={}, codehash={}) != sealed commitment ({}, {}, {})",
            decoded.min_output_check_count,
            decoded.health_check_count,
            decoded.codehash_pin_count,
            pc.min_output_check_count,
            pc.health_check_count,
            pc.codehash_pin_count
        ));
    }
    if let Some(dl) = decoded.deadline
        && dl > U256::from(bundle.expires_at_unix_secs)
    {
        failures.push(format!(
            "FC-10: executed guard deadline {dl} exceeds bundle expiry {}",
            bundle.expires_at_unix_secs
        ));
    }

    // 4. Reconcile executed guard assertions against required expected outputs (using actual
    //    pre-state balances!) & live lending probes (`FC-10` / `B3`).
    verify_guard_coverage(
        &decoded,
        req,
        input.chain_sim,
        input.pre_overlay,
        input.observed,
        failures,
    );
}

fn lookup_pre_execution_balance(
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    observed: &ObservedStates,
    account: Address,
    asset: AssetId,
) -> Result<U256, String> {
    match asset.kind {
        hpm_domain::AssetKind::Native => {
            if let Some(&bal) = observed.pre.eth.get(&account) {
                return Ok(bal);
            }
            pre_overlay
                .basic_ref(account)
                .map(|opt| opt.map_or(U256::ZERO, |info| info.balance))
                .map_err(|e| format!("pre-state native balance lookup failed for {account}: {e}"))
        }
        hpm_domain::AssetKind::Erc20(token) => {
            let query = TrackedBalanceQuery { account, token };
            if let Some(&bal) = observed.pre.erc20.get(&query) {
                return Ok(bal);
            }
            let calldata = balanceOfCall { account }.abi_encode();
            static_view_u256(chain_sim, pre_overlay, token, &calldata).map_err(|e| {
                format!("pre-state ERC-20 balanceOf failed for ({account}, {token}): {e}")
            })
        }
    }
}

fn verify_guard_coverage(
    decoded: &DecodedGuardCall,
    req: &SimulationRequest<'_>,
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    observed: &ObservedStates,
    failures: &mut Vec<String>,
) {
    let slip_num = U256::from(BPS_DENOMINATOR.saturating_sub(req.mandate.max_slippage_bps.raw()));
    let bps_den = U256::from(BPS_DENOMINATOR);
    for exp in &req.expected_outputs {
        let token_addr = asset_to_guard_token_address(exp.asset);
        let min_gain = checked_mul_div_u256(
            *U256::from(exp.expected_output).as_limbs(),
            *slip_num.as_limbs(),
            *bps_den.as_limbs(),
            Rounding::Down,
        )
        .map_or(U256::MAX, U256::from_limbs);
        let pre_balance = match lookup_pre_execution_balance(
            chain_sim,
            pre_overlay,
            observed,
            exp.recipient,
            exp.asset,
        ) {
            Ok(bal) => bal,
            Err(err) => {
                failures.push(format!("FC-10: {err}"));
                continue;
            }
        };
        let Some(required_post) = pre_balance.checked_add(min_gain) else {
            failures.push(format!(
                "FC-10: pre_balance + min_gain overflows U256 for asset {} on recipient {}",
                exp.asset, exp.recipient
            ));
            continue;
        };
        let floor_covers = decoded.balance_floors.iter().any(|&(tok, acct, min_bal)| {
            tok == token_addr
                && acct == exp.recipient
                && !min_bal.is_zero()
                && min_bal >= required_post
        });
        let delta_covers =
            decoded
                .balance_deltas
                .iter()
                .any(|&(tok, acct, baseline, min_inc, max_dec)| {
                    tok == token_addr
                        && acct == exp.recipient
                        && max_dec.is_zero()
                        && !min_inc.is_zero()
                        && baseline >= pre_balance
                        && baseline
                            .checked_add(min_inc)
                            .is_some_and(|bound| bound >= required_post)
                });
        if !floor_covers && !delta_covers {
            failures.push(format!(
                "FC-10: executed guard does not enforce non-vacuous post-balance >= {required_post} (pre={pre_balance}, min_gain={min_gain}) for asset {} on recipient {}",
                exp.asset, exp.recipient
            ));
        }
    }
    let final_floor_bps = req
        .mandate
        .health
        .target_bps()
        .saturating_sub(req.mandate.health.tolerance_bps())
        .max(req.mandate.health.intermediate_floor_bps());
    let required_hf_wad =
        U256::from(final_floor_bps).saturating_mul(U256::from(100_000_000_000_000u64));
    for probe in &req.health_probes {
        match probe {
            ProtocolHealthProbe::AaveV3 { pool, account, .. } => {
                let covered = decoded.aave_checks.iter().any(|&(p, a, min_hf)| {
                    p == *pool && a == *account && min_hf >= required_hf_wad
                });
                if !covered {
                    failures.push(format!(
                        "FC-10: executed guard lacks AaveHealthCheck for pool {pool} account {account} with minHealthFactor >= {required_hf_wad} ({final_floor_bps} bps)"
                    ));
                }
            }
            ProtocolHealthProbe::CompoundV2 {
                comptroller,
                account,
                ..
            } => {
                let covered = decoded
                    .compound_checks
                    .iter()
                    .any(|&(c, a, max_sf)| c == *comptroller && a == *account && max_sf.is_zero());
                if !covered {
                    failures.push(format!(
                        "FC-10: executed guard lacks CompoundLiquidityCheck (maxShortfall == 0) for comptroller {comptroller} account {account}"
                    ));
                }
            }
        }
    }
}

fn verify_postcondition_terminal_index(
    bundle: &LoweredBundle,
    pc: &PostConditionCommitment,
) -> Option<String> {
    const WEIROLL_EXTENDED_FLAG: u8 = 0x40;
    const WEIROLL_CALLTYPE_MASK: u8 = 0x03;
    const WEIROLL_STATICCALL_FLAG: u8 = 0x02;

    let guard_idx = usize::try_from(pc.mandatory_guard_call_index).unwrap_or(usize::MAX);
    match &bundle.payload {
        LoweredPayload::Multicall3 { calls } => {
            let is_terminal = !calls.is_empty() && guard_idx.checked_add(1) == Some(calls.len());
            let last_targets_guard = calls
                .last()
                .is_some_and(|c| c.target == pc.guard_address && !c.allow_failure);
            if !is_terminal || !last_targets_guard {
                return Some(format!(
                    "FC-10: Multicall3 mandatory_guard_call_index {} must be the terminal non-allowFailure call targeting guard {} (calls.len() = {})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    calls.len()
                ));
            }
        }
        LoweredPayload::Weiroll { commands, .. } | LoweredPayload::Makina { commands, .. } => {
            let Some(cmd) = commands.get(guard_idx) else {
                return Some(format!(
                    "FC-10: Weiroll/Makina mandatory_guard_call_index {} out of bounds (commands.len() = {})",
                    pc.mandatory_guard_call_index,
                    commands.len()
                ));
            };
            let flags = cmd.as_slice().get(4).copied().unwrap_or(0);
            let is_extended = (flags & WEIROLL_EXTENDED_FLAG) != 0;
            let expected_len = if is_extended {
                guard_idx.checked_add(2)
            } else {
                guard_idx.checked_add(1)
            };
            let call_type = flags & WEIROLL_CALLTYPE_MASK;
            let target_addr = cmd.as_slice().get(12..32).map(Address::from_slice);
            if expected_len != Some(commands.len())
                || call_type != WEIROLL_STATICCALL_FLAG
                || target_addr != Some(pc.guard_address)
            {
                return Some(format!(
                    "FC-10: Weiroll/Makina mandatory_guard_call_index {} must be a terminal STATICCALL command targeting guard {} (extended={is_extended}, call_type={call_type}, target={target_addr:?}, commands.len()={})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    commands.len()
                ));
            }
        }
        LoweredPayload::RawCalldata { txs } => {
            let is_terminal = txs.len() == 1
                && guard_idx == 0
                && txs.first().is_some_and(|tx| tx.to == pc.guard_address);
            if !is_terminal {
                return Some(format!(
                    "FC-10: RawCalldata mandatory_guard_call_index {} must be a single terminal call targeting guard {} (txs.len() = {})",
                    pc.mandatory_guard_call_index,
                    pc.guard_address,
                    txs.len()
                ));
            }
        }
    }
    None
}

/// Resolves the canonical trusted `HpmPostConditionGuard` runtime codehash (`FC-10` / `B3`).
///
/// Prefers the manifest's non-proxy `ProtocolArchetype::PostConditionGuard` entry at
/// `(chain_id, guard_address)` (matched by archetype, never by id, design §5.9), falling back to
/// [`CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`]. Never trusts an arbitrary bundle-supplied
/// dummy bytecode hash!
fn resolve_trusted_guard_codehash(
    registry: Option<&ContractRegistry>,
    chain_id: hpm_domain::ChainId,
    guard_address: Address,
) -> B256 {
    registry
        .and_then(|r| r.get_by_address(chain_id, guard_address))
        .filter(|entry| {
            entry.archetype == ProtocolArchetype::PostConditionGuard
                && entry.proxy_kind == hpm_registry::ProxyKind::None
                && !entry.codehash.is_zero()
                && entry.codehash != revm::primitives::KECCAK_EMPTY
        })
        .map_or(CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, |entry| {
            entry.codehash
        })
}

fn verify_mandatory_postcondition_guard(
    input: &EconomicsInput<'_>,
    outcome: EffectiveOutcome,
) -> Vec<String> {
    let bundle = input.bundle;
    let req = input.req;
    let executed = input.executed;
    let mut failures = Vec::new();
    let is_state_changing = executed.storage_writes > 0
        || bundle.transactions.iter().any(|tx| !tx.value.is_zero())
        || !executed.committed_logs.is_empty()
        || HpmInspector::has_committed_state_changing_frames(
            &executed.call_frames,
            &executed.selfdestructs,
        );

    let Some(pc) = &bundle.postcondition_commitment else {
        if req.postcondition_enforcement == PostConditionEnforcement::MandatoryForStateChanging
            && is_state_changing
        {
            failures.push(
                "FC-10: state-changing bundle lacks mandatory sealed postcondition_commitment (terminal reverting HpmPostConditionGuard required)"
                    .to_owned(),
            );
        }
        return failures;
    };

    if bundle.transactions.len() != 1 {
        failures.push(format!(
            "FC-10: sealed postcondition_commitment requires a single atomic reverting transaction, found {} transactions",
            bundle.transactions.len()
        ));
    }
    let total_checks = pc
        .min_output_check_count
        .saturating_add(pc.health_check_count)
        .saturating_add(pc.codehash_pin_count);
    if total_checks == 0 {
        failures.push(
            "FC-10: sealed postcondition_commitment declares zero enforced checks (min_output/health/codehash)"
                .to_owned(),
        );
    }
    let trusted_guard_hash =
        resolve_trusted_guard_codehash(req.registry, bundle.chain.chain_id(), pc.guard_address);
    let expected_guard_hash = bundle
        .verified_codehashes
        .get(&pc.guard_address)
        .copied()
        .or_else(|| {
            bundle
                .sealed_code_pins
                .iter()
                .find(|p| p.address == pc.guard_address)
                .map(|p| p.expected_runtime_codehash)
        });
    if expected_guard_hash != Some(trusted_guard_hash) {
        failures.push(format!(
            "FC-10: postcondition guard {} pin {:?} must match trusted canonical HpmPostConditionGuard runtime codehash {trusted_guard_hash}",
            pc.guard_address, expected_guard_hash
        ));
    }
    if let Some(idx_err) = verify_postcondition_terminal_index(bundle, pc) {
        failures.push(idx_err);
    }
    if outcome == EffectiveOutcome::Succeeded {
        let last_guard_pos = executed.call_frames.iter().rposition(|f| {
            f.committed
                && f.target == pc.guard_address
                && f.bytecode_address == pc.guard_address
                && f.codehash == trusted_guard_hash
                && expected_guard_hash == Some(trusted_guard_hash)
        });
        match last_guard_pos {
            None => {
                failures.push(format!(
                    "FC-10: sealed postcondition guard {} did not execute committed canonical HpmPostConditionGuard bytecode ({trusted_guard_hash}) inside the atomic transaction",
                    pc.guard_address
                ));
            }
            Some(guard_pos) => {
                if let Some(guard_frame) = executed.call_frames.get(guard_pos) {
                    verify_guard_frame_calldata(guard_frame, input, pc, &mut failures);
                }
                let post_guard_mut = executed
                    .call_frames
                    .get(guard_pos.saturating_add(1)..)
                    .into_iter()
                    .flatten()
                    .find(|f| f.committed && !f.kind.is_read_only());
                if let Some(mut_frame) = post_guard_mut {
                    failures.push(format!(
                        "FC-10: committed non-read-only {} frame to {} started after terminal postcondition guard {}",
                        mut_frame.kind.as_str(),
                        mut_frame.target,
                        pc.guard_address
                    ));
                }
            }
        }
    }

    failures
}

fn validate_db_pinned_header(
    db_hdr: SnapshotHeader,
    req_hdr: SnapshotHeader,
) -> Result<(), SimError> {
    if db_hdr.chain != req_hdr.chain {
        return Err(SimError::ContextMismatch(format!(
            "state DB chain {} != request header chain {}",
            db_hdr.chain, req_hdr.chain
        )));
    }
    if db_hdr.block_hash != req_hdr.block_hash {
        return Err(SimError::ReorgDetected {
            expected: req_hdr.block_hash,
            observed: db_hdr.block_hash,
        });
    }
    if db_hdr.block_number != req_hdr.block_number
        || db_hdr.parent_hash != req_hdr.parent_hash
        || db_hdr.state_root != req_hdr.state_root
        || db_hdr.timestamp != req_hdr.timestamp
        || db_hdr.base_fee_per_gas != req_hdr.base_fee_per_gas
        || db_hdr.excess_blob_gas != req_hdr.excess_blob_gas
        || db_hdr.prevrandao != req_hdr.prevrandao
    {
        return Err(SimError::ContextMismatch(format!(
            "E5010-FC08-HEADER: state DB pinned header (block #{}, state_root {}, base_fee {}, excess_blob_gas {:?}, prevrandao {:?}) diverges from request header (block #{}, state_root {}, base_fee {}, excess_blob_gas {:?}, prevrandao {:?})",
            db_hdr.block_number,
            db_hdr.state_root,
            db_hdr.base_fee_per_gas,
            db_hdr.excess_blob_gas,
            db_hdr.prevrandao,
            req_hdr.block_number,
            req_hdr.state_root,
            req_hdr.base_fee_per_gas,
            req_hdr.excess_blob_gas,
            req_hdr.prevrandao
        )));
    }
    Ok(())
}

fn validate_bundle_context(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    backend: &SimBackendDb,
) -> Result<(), SimError> {
    // FC-01/FC-02/FC-07/FC-10: Validate all structural sealing invariants on the bundle FIRST!
    bundle.validate_sealed_invariants()?;

    if backend.has_nonce_overrides() {
        return Err(SimError::ContextMismatch(
            "FC-08: caller known_nonces override is forbidden on live ErpcForkDb; nonces must be fetched via EIP-1898 pinned eth_getTransactionCount".to_owned(),
        ));
    }
    if bundle.chain != req.header.chain {
        return Err(SimError::ContextMismatch(format!(
            "bundle chain {} != header chain {}",
            bundle.chain, req.header.chain
        )));
    }
    if bundle.block_ref.hash != req.header.block_hash {
        return Err(SimError::ReorgDetected {
            expected: bundle.block_ref.hash,
            observed: req.header.block_hash,
        });
    }
    let expected_block_ref = req.header.to_block_ref();
    if bundle.block_ref != expected_block_ref {
        return Err(SimError::ContextMismatch(format!(
            "bundle block_ref ({:?}) != request header block_ref ({expected_block_ref:?})",
            bundle.block_ref
        )));
    }
    // FC-08: Bind the simulation state backend's pinned header strictly to `req.header` so a DB
    // captured at block A can NEVER certify a bundle pinned to block B!
    if let Some(db_hdr) = backend.pinned_header() {
        validate_db_pinned_header(*db_hdr, req.header)?;
    }
    match req.block_mode {
        SimulationBlockMode::HistoricalReplay => {
            let Some(header_randao) = req.header.prevrandao else {
                return Err(SimError::ContextMismatch(
                    "FC-08: HistoricalReplay requires pinned SnapshotHeader.prevrandao (mix_hash)"
                        .to_owned(),
                ));
            };
            if req.prevrandao != header_randao {
                return Err(SimError::ContextMismatch(format!(
                    "FC-08: request prevrandao {} diverges from pinned SnapshotHeader.prevrandao {header_randao}",
                    req.prevrandao
                )));
            }
        }
        SimulationBlockMode::HypotheticalChildBlock {
            next_block_number,
            next_timestamp,
            ..
        } => {
            if next_block_number <= req.header.block_number || next_timestamp < req.header.timestamp
            {
                return Err(SimError::ContextMismatch(format!(
                    "HypotheticalChildBlock ({next_block_number} @ {next_timestamp}) must advance past pinned header ({} @ {})",
                    req.header.block_number, req.header.timestamp
                )));
            }
        }
    }
    let expected_mandate_hash = req.mandate.canonical_hash();
    if bundle.mandate_hash != expected_mandate_hash {
        return Err(SimError::ContextMismatch(format!(
            "bundle mandate_hash {} != request mandate hash {expected_mandate_hash}",
            bundle.mandate_hash
        )));
    }
    if let Some(expected_exec_id) = req.expected_execution_id {
        bundle.verify_byte_identity(expected_exec_id)?;
    }
    Ok(())
}

fn sealed_proxy_to_verification_mode(
    overlay: &CacheDB<SimBackendDb>,
    pin: &SealedCodePin,
) -> Result<ProxyVerificationMode, SimError> {
    match &pin.proxy {
        SealedProxyExpectation::None => Ok(ProxyVerificationMode::None),
        SealedProxyExpectation::Eip1967 {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip1967Beacon {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip1167Clone {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
            for sel in &pin.invoked_selectors {
                if !selector_facets.iter().any(|f| f.selector == *sel) {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: format!(
                            "sealed Diamond pin missing facet expectation for invoked selector 0x{}",
                            hex::encode(sel)
                        ),
                    });
                }
            }
            Ok(ProxyVerificationMode::Eip2535Diamond {
                selector_facets: selector_facets
                    .iter()
                    .map(|f| DiamondFacetPin {
                        selector: f.selector,
                        expected_facet_address: f.expected_facet_address,
                        expected_facet_codehash: f.expected_facet_codehash,
                    })
                    .collect(),
            })
        }
        SealedProxyExpectation::CompoundMTokenDelegator {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::CompoundUnitroller {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            expected_delegate_codehash,
        } => {
            let expected_designator_hash = eip7702_designator_codehash(*expected_delegate_address);
            if pin.expected_runtime_codehash != expected_designator_hash {
                return Err(SimError::VerificationFailed {
                    code: DiagCode::E3034,
                    address: pin.address,
                    detail: format!(
                        "sealed EIP-7702 expected_runtime_codehash {} != designator hash {expected_designator_hash} for delegate {expected_delegate_address}",
                        pin.expected_runtime_codehash
                    ),
                });
            }
            let raw = read_account_bytecode(overlay, pin.address)?;
            let _ = verify_eip7702_designator_bytes(pin.address, &raw, *expected_delegate_address)
                .map_err(|e| SimError::VerificationFailed {
                    code: DiagCode::E3034,
                    address: pin.address,
                    detail: e.to_string(),
                })?;
            Ok(ProxyVerificationMode::Eip7702DelegatedEoa {
                expected_delegate_codehash: *expected_delegate_codehash,
            })
        }
    }
}

const fn expected_sealed_impl_address(proxy: &SealedProxyExpectation) -> Option<Address> {
    match proxy {
        SealedProxyExpectation::Eip1967 {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::Eip1967Beacon {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::Eip1167Clone {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::CompoundMTokenDelegator {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::CompoundUnitroller {
            expected_impl_address,
            ..
        } => *expected_impl_address,
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            ..
        } => Some(*expected_delegate_address),
        SealedProxyExpectation::None | SealedProxyExpectation::Eip2535Diamond { .. } => None,
    }
}

/// Verifies intermediate EIP-1967 Beacon address and runtime bytecode for BOTH sealed pins and
/// request-level [`ContractVerificationSpec`] entries (`FC-02`).
fn verify_eip1967_beacon_contract(
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    proxy_address: Address,
    expected_beacon_address: Option<Address>,
    expected_beacon_codehash: Option<B256>,
    req: &SimulationRequest<'_>,
) -> Result<(), SimError> {
    let manifest_contract = req
        .registry
        .and_then(|r| r.get_by_address(chain_id, proxy_address))
        .filter(|c| c.proxy_kind == hpm_registry::ProxyKind::Eip1967Beacon);

    let resolved_beacon_addr =
        expected_beacon_address.or_else(|| manifest_contract.and_then(|c| c.beacon_address));
    let resolved_beacon_hash =
        expected_beacon_codehash.or_else(|| manifest_contract.and_then(|c| c.beacon_codehash));

    let (Some(exp_beacon), Some(exp_beacon_hash)) = (resolved_beacon_addr, resolved_beacon_hash)
    else {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: "FC-02: Eip1967Beacon verification MUST specify both expected_beacon_address and expected_beacon_codehash".to_owned(),
        });
    };

    if let Some(mc) = manifest_contract {
        mc.validate_beacon_pin(Some(exp_beacon), Some(exp_beacon_hash))
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: proxy_address,
                detail: e.to_string(),
            })?;
    }

    let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
    let beacon_val = overlay.storage_ref(proxy_address, beacon_slot)?;
    let actual_beacon = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
    let beacon_runtime = read_account_bytecode(overlay, actual_beacon)?;
    let _ = hpm_registry::verify_beacon_runtime_bytecode(
        proxy_address,
        actual_beacon,
        exp_beacon,
        exp_beacon_hash,
        &beacon_runtime,
        req.mandate.metamorphic,
    )
    .map_err(|e| SimError::VerificationFailed {
        code: DiagCode::E3032,
        address: proxy_address,
        detail: e.to_string(),
    })?;
    Ok(())
}

fn verify_sealed_code_pin(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    pin: &SealedCodePin,
    req: &SimulationRequest<'_>,
) -> Result<LiveVerificationReceipt, SimError> {
    let mode = sealed_proxy_to_verification_mode(overlay, pin)?;
    if let Some(registry) = req.registry {
        registry
            .validate_proxy_mode_for_address(chain_id, pin.address, &mode)
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: pin.address,
                detail: e.to_string(),
            })?;
    }

    let (expected_beacon_address, expected_beacon_codehash) =
        if let SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address,
            expected_beacon_codehash,
            ..
        } = &pin.proxy
        {
            verify_eip1967_beacon_contract(
                overlay,
                chain_id,
                pin.address,
                *expected_beacon_address,
                *expected_beacon_codehash,
                req,
            )?;
            (*expected_beacon_address, *expected_beacon_codehash)
        } else {
            (None, None)
        };

    let spec = ContractVerificationSpec {
        address: pin.address,
        expected_codehash: pin.expected_runtime_codehash,
        mode,
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
        expected_beacon_address,
        expected_beacon_codehash,
    };
    let receipt = run_single_contract_verification(chain_sim, overlay, &spec, req)?;

    if let Some(exp_addr) = expected_sealed_impl_address(&pin.proxy)
        && receipt.verified_implementation != Some(exp_addr)
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: pin.address,
            detail: format!(
                "sealed proxy implementation address mismatch: expected {exp_addr}, observed {:?}",
                receipt.verified_implementation
            ),
        });
    }

    Ok(receipt)
}

fn check_unexpected_eip7702_delegations(
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> Result<(), SimError> {
    let mut declared_7702: BTreeSet<Address> = bundle
        .sealed_code_pins
        .iter()
        .filter(|p| matches!(p.proxy, SealedProxyExpectation::Eip7702DelegatedEoa { .. }))
        .map(|p| p.address)
        .collect();
    for c in &req.contract_checks {
        if matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }) {
            declared_7702.insert(c.address);
        }
    }
    let mut eip7702_watch = collect_managed_custody_accounts(bundle, req);
    eip7702_watch.insert(bundle.target_address);
    for &recip in &req.allowed_recipients {
        eip7702_watch.insert(recip);
    }
    for addr in eip7702_watch {
        if declared_7702.contains(&addr) {
            continue;
        }
        let raw = read_account_bytecode(overlay, addr)?;
        if let Some(delegate) = extract_eip7702_delegate(&raw) {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3034,
                address: addr,
                detail: format!("unexpected EIP-7702 delegation to {delegate} on account {addr}"),
            });
        }
    }
    Ok(())
}

fn collect_bundle_code_pins(bundle: &LoweredBundle) -> Result<BTreeMap<Address, B256>, SimError> {
    let mut bundle_pins = bundle.verified_codehashes.clone();
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        if let Some(&prev) = bundle_pins.get(&addr)
            && prev != hash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: addr,
                detail: format!("contradictory bundle codehash pins for {addr}: {prev} vs {hash}"),
            });
        }
        bundle_pins.insert(addr, hash);
    }
    for pin in &bundle.sealed_code_pins {
        if let Some(&prev) = bundle_pins.get(&pin.address)
            && prev != pin.expected_runtime_codehash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: pin.address,
                detail: format!(
                    "sealed_code_pins runtime hash {} contradicts verified_codehashes pin {prev}",
                    pin.expected_runtime_codehash
                ),
            });
        }
        bundle_pins.insert(pin.address, pin.expected_runtime_codehash);
    }
    Ok(bundle_pins)
}

fn verify_pre_state_contracts(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> Result<Vec<LiveVerificationReceipt>, SimError> {
    if req.registry_enforcement == RegistryEnforcement::RequireManifestForCertification
        && req.registry.is_none()
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: bundle.target_address,
            detail: "FC-02: strict certification requires a loaded ContractRegistry (req.registry == None); set RegistryEnforcement::AllowUnregisteredDryRun for unregistered dry-runs".to_owned(),
        });
    }
    check_unexpected_eip7702_delegations(overlay, bundle, req)?;
    let bundle_pins = collect_bundle_code_pins(bundle)?;

    let mut receipts = Vec::new();
    let mut sealed_pin_addrs = BTreeSet::new();

    // 1. Verify EVERY sealed `SealedCodePin` first with strict policy (cannot be suppressed,
    //    and cannot downgrade manifest proxy constraints!).
    for pin in &bundle.sealed_code_pins {
        sealed_pin_addrs.insert(pin.address);
        let receipt =
            verify_sealed_code_pin(chain_sim, overlay, bundle.chain.chain_id(), pin, req)?;
        receipts.push(receipt);
    }

    // 2. Run every request-level verification spec, rejecting ANY contradiction against sealed
    //    bundle pins or manifest proxy constraints (`FC-02`).
    for spec in &req.contract_checks {
        if let Some(&pinned_hash) = bundle_pins.get(&spec.address)
            && spec.expected_codehash != pinned_hash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: spec.address,
                detail: format!(
                    "request contract_check expected_codehash {} contradicts sealed bundle pin {pinned_hash}",
                    spec.expected_codehash
                ),
            });
        }
        if sealed_pin_addrs.contains(&spec.address)
            && spec.proxy_policy != MutableProxyPolicy::PinImplementationStrict
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: spec.address,
                detail:
                    "request contract_check cannot weaken MutableProxyPolicy on a sealed_code_pin"
                        .to_owned(),
            });
        }
        if let Some(registry) = req.registry {
            registry
                .validate_proxy_mode_for_address(bundle.chain.chain_id(), spec.address, &spec.mode)
                .map_err(|e| SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: spec.address,
                    detail: e.to_string(),
                })?;
        }
        if matches!(spec.mode, ProxyVerificationMode::Eip1967Beacon { .. }) {
            verify_eip1967_beacon_contract(
                overlay,
                bundle.chain.chain_id(),
                spec.address,
                spec.expected_beacon_address,
                spec.expected_beacon_codehash,
                req,
            )?;
        }
        let receipt = run_single_contract_verification(chain_sim, overlay, spec, req)?;
        if let (Some(impl_addr), Some(impl_hash)) = (
            receipt.verified_implementation,
            receipt.verified_impl_codehash,
        ) && let Some(&pinned_impl) = bundle_pins.get(&impl_addr)
            && impl_hash != pinned_impl
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: impl_addr,
                detail: format!(
                    "resolved proxy implementation {impl_addr} codehash {impl_hash} contradicts sealed bundle pin {pinned_impl}"
                ),
            });
        }
        receipts.push(receipt);
    }

    // 3. INDEPENDENTLY verify remaining sealed bundle pins in `verified_codehashes` /
    //    `verified_impl_codehashes` directly against pre-state bytecode AND manifest proxy rules!
    verify_remaining_bundle_pins(
        chain_sim,
        overlay,
        bundle.chain.chain_id(),
        &bundle_pins,
        &sealed_pin_addrs,
        req,
        &mut receipts,
    )?;

    Ok(receipts)
}

fn verify_remaining_bundle_pins(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    bundle_pins: &BTreeMap<Address, B256>,
    sealed_pin_addrs: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
    receipts: &mut Vec<LiveVerificationReceipt>,
) -> Result<(), SimError> {
    let already_receipted: BTreeSet<Address> = receipts.iter().map(|r| r.address).collect();
    for (&addr, &expected_hash) in bundle_pins {
        if sealed_pin_addrs.contains(&addr) || already_receipted.contains(&addr) {
            continue;
        }
        if let Some(registry) = req.registry {
            registry
                .validate_proxy_mode_for_address(chain_id, addr, &ProxyVerificationMode::None)
                .map_err(|e| SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: addr,
                    detail: e.to_string(),
                })?;
        }
        let spec = ContractVerificationSpec {
            address: addr,
            expected_codehash: expected_hash,
            mode: ProxyVerificationMode::None,
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };
        let receipt = run_single_contract_verification(chain_sim, overlay, &spec, req)?;
        receipts.push(receipt);
    }
    Ok(())
}

struct ProxyProbeResult {
    observed_impl: Option<Address>,
    impl_bytes: Option<Vec<u8>>,
    unitroller_slot2: Option<Address>,
    diamond_facets: Vec<ObservedDiamondFacet>,
}

fn probe_proxy_state(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
) -> Result<ProxyProbeResult, SimError> {
    let mut res = ProxyProbeResult {
        observed_impl: None,
        impl_bytes: None,
        unitroller_slot2: None,
        diamond_facets: Vec::new(),
    };
    match &spec.mode {
        // Plain code, and an account the node runs natively: the code and address are the
        // whole identity.
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {}
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_u256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
            let slot_val = overlay.storage_ref(spec.address, slot_u256)?;
            let impl_addr = Address::from_word(B256::from(slot_val.to_be_bytes::<32>()));
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
            let beacon_val = overlay.storage_ref(spec.address, beacon_slot)?;
            let beacon_addr = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
            if !beacon_addr.is_zero() {
                let impl_addr =
                    static_view_address(chain_sim, overlay, beacon_addr, &IMPLEMENTATION_SELECTOR)?;
                res.observed_impl = Some(impl_addr);
                if !impl_addr.is_zero() {
                    res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
                }
            }
        }
        ProxyVerificationMode::Eip1167Clone { .. } => {
            if let Some(target) = hpm_registry::extract_eip1167_clone_target(runtime_bytes) {
                res.observed_impl = Some(target);
                res.impl_bytes = Some(read_account_bytecode(overlay, target)?);
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            let impl_addr =
                static_view_address(chain_sim, overlay, spec.address, &IMPLEMENTATION_SELECTOR)?;
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot2 = U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0);
            let slot2_val = overlay.storage_ref(spec.address, slot2)?;
            let slot2_addr = Address::from_word(B256::from(slot2_val.to_be_bytes::<32>()));
            res.unitroller_slot2 = Some(slot2_addr);
            let call_addr = static_view_address(
                chain_sim,
                overlay,
                spec.address,
                &hpm_registry::COMPTROLLER_IMPL_SELECTOR,
            )?;
            res.observed_impl = Some(call_addr);
            if !call_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, call_addr)?);
            }
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                let mut calldata = Vec::with_capacity(36);
                calldata.extend_from_slice(&FACET_ADDRESS_SELECTOR);
                calldata.extend_from_slice(&pin.selector);
                calldata.extend_from_slice(&[0u8; 28]);
                let facet_addr = static_view_address(chain_sim, overlay, spec.address, &calldata)?;
                let facet_code = read_account_bytecode(overlay, facet_addr)?;
                res.diamond_facets.push(ObservedDiamondFacet {
                    selector: pin.selector,
                    facet_address: facet_addr,
                    facet_runtime_bytecode: facet_code,
                });
            }
        }
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            if let Some(delegate) = extract_eip7702_delegate(runtime_bytes) {
                res.observed_impl = Some(delegate);
                res.impl_bytes = Some(read_account_bytecode(overlay, delegate)?);
            }
        }
    }
    Ok(res)
}

fn run_single_contract_verification(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
) -> Result<LiveVerificationReceipt, SimError> {
    let runtime_bytes = read_account_bytecode(overlay, spec.address)?;
    let probe = probe_proxy_state(chain_sim, overlay, spec, &runtime_bytes)?;

    let obs = LiveContractObservation {
        address: spec.address,
        expected_codehash: spec.expected_codehash,
        runtime_bytecode: &runtime_bytes,
        observed_implementation: probe.observed_impl,
        implementation_runtime_bytecode: probe.impl_bytes.as_deref(),
        unitroller_slot2_address: probe.unitroller_slot2,
        diamond_facets: &probe.diamond_facets,
    };

    verify_live_contract(&spec.mode, &obs, req.mandate.metamorphic, spec.proxy_policy).map_err(
        |err| match err {
            hpm_registry::RegistryError::VerificationFailed {
                code,
                address,
                detail,
            } => SimError::VerificationFailed {
                code,
                address,
                detail,
            },
            other => SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: spec.address,
                detail: other.to_string(),
            },
        },
    )
}

fn read_account_bytecode(
    overlay: &CacheDB<SimBackendDb>,
    address: Address,
) -> Result<Vec<u8>, SimError> {
    let Some(info) = overlay.basic_ref(address)? else {
        return Ok(Vec::new());
    };
    if let Some(code) = info.code {
        return Ok(code.original_byte_slice().to_vec());
    }
    if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
        return Ok(Vec::new());
    }
    let code = overlay.code_by_hash_ref(info.code_hash)?;
    Ok(code.original_byte_slice().to_vec())
}

/// Zero-clone read-only view wrapper borrowing `&CacheDB<SimBackendDb>` while supplying an
/// ephemeral funded `view_caller` EOA for `eth_call` observations (eliminates cloning the entire
/// overlay hash map on every `balanceOf` / `allowance` / proxy / health view!).
#[derive(Debug)]
struct ViewCallerOverlay<'a> {
    inner: &'a CacheDB<SimBackendDb>,
    caller: Address,
    caller_info: AccountInfo,
}

impl Database for ViewCallerOverlay<'_> {
    type Error = SimError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if address == self.caller {
            return Ok(Some(self.caller_info.clone()));
        }
        self.inner.basic_ref(address)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.inner.code_by_hash_ref(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.inner.storage_ref(address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.inner.block_hash_ref(number)
    }
}

fn static_view_call(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<AlloyBytes, SimError> {
    let view_caller = Address::repeat_byte(0xFE);
    let view_db = ViewCallerOverlay {
        inner: overlay,
        caller: view_caller,
        caller_info: AccountInfo::from_balance(U256::from(10_000_000_000_000_000_000u128)),
    };

    let tx = TxEnv::builder()
        .caller(view_caller)
        .kind(TxKind::Call(target))
        .data(AlloyBytes::copy_from_slice(calldata))
        .value(U256::ZERO)
        .gas_limit(2_000_000)
        .gas_price(u128::from(chain_sim.base_fee()))
        .max_fee_per_gas(u128::from(chain_sim.base_fee()).saturating_add(1))
        .gas_priority_fee(Some(0))
        .nonce(0)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("view tx build failed: {e:?}")))?;

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = EthEvmFactory::default().create_evm(view_db, env);
            let res = evm
                .transact(tx)
                .map_err(|e| SimError::EvmExecutionError(format!("view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
        ChainSimulator::BaseMainnet(ctx) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = BaseEvmFactory::default().create_evm(view_db, env);
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: Chain::Base.chain_id().0,
                nonce: 0,
                gas_limit: 2_000_000,
                max_fee_per_gas: u128::from(ctx.base_fee).saturating_add(1),
                max_priority_fee_per_gas: 0,
                to: target,
                value: U256::ZERO,
                input: AlloyBytes::copy_from_slice(calldata),
            });
            let base_tx = build_base_transaction(tx, envelope)?;
            let res = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("base view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
    }
}

fn run_protocol_health_probes(
    chain_sim: &ChainSimulator,
    post_overlay: &CacheDB<SimBackendDb>,
    probes: &[ProtocolHealthProbe],
    readings: &mut Vec<HealthReading>,
    failures: &mut Vec<(String, String)>,
) {
    for probe in probes {
        match probe {
            ProtocolHealthProbe::AaveV3 {
                protocol,
                pool,
                account,
            } => {
                let calldata = getUserAccountDataCall { user: *account }.abi_encode();
                match static_view_call(chain_sim, post_overlay, *pool, &calldata).and_then(|raw| {
                    getUserAccountDataCall::abi_decode_returns(&raw).map_err(|e| {
                        SimError::EvmExecutionError(format!(
                            "failed decoding Aave v3 getUserAccountData: {e}"
                        ))
                    })
                }) {
                    Ok(ret) => {
                        let collat = u128::try_from(ret.totalCollateralBase).ok();
                        let debt = u128::try_from(ret.totalDebtBase).ok();
                        let lt_bps = u32::try_from(ret.currentLiquidationThreshold).ok();
                        match (collat, debt, lt_bps) {
                            (Some(c), Some(d), Some(lt)) if lt <= BPS_DENOMINATOR => {
                                readings.push(HealthReading {
                                    protocol: protocol.clone(),
                                    collateral_base: c,
                                    debt_base: d,
                                    liquidation_threshold_bps: lt,
                                    stage: HealthCheckStage::Final,
                                });
                            }
                            _ => {
                                failures.push((
                                    protocol.clone(),
                                    format!(
                                        "Aave v3 getUserAccountData returned out-of-range values (collat={}, debt={}, lt={})",
                                        ret.totalCollateralBase,
                                        ret.totalDebtBase,
                                        ret.currentLiquidationThreshold
                                    ),
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        failures.push((protocol.clone(), err.to_string()));
                    }
                }
            }
            ProtocolHealthProbe::CompoundV2 {
                protocol,
                comptroller,
                account,
            } => {
                let calldata = getAccountLiquidityCall { account: *account }.abi_encode();
                match static_view_call(chain_sim, post_overlay, *comptroller, &calldata).and_then(
                    |raw| {
                        getAccountLiquidityCall::abi_decode_returns(&raw).map_err(|e| {
                            SimError::EvmExecutionError(format!(
                                "failed decoding Compound v2 getAccountLiquidity: {e}"
                            ))
                        })
                    },
                ) {
                    Ok(ret) => {
                        if !ret.error.is_zero() {
                            failures.push((
                                protocol.clone(),
                                format!(
                                    "Comptroller.getAccountLiquidity({account}) returned error code {}",
                                    ret.error
                                ),
                            ));
                        } else if !ret.shortfall.is_zero() {
                            failures.push((
                                protocol.clone(),
                                format!(
                                    "Comptroller.getAccountLiquidity({account}) reported underwater shortfall={}",
                                    ret.shortfall
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        failures.push((protocol.clone(), err.to_string()));
                    }
                }
            }
        }
    }
}

fn extract_output_bytes<H: core::fmt::Debug>(
    result: ExecutionResult<H>,
) -> Result<AlloyBytes, SimError> {
    match result {
        ExecutionResult::Success {
            output: Output::Call(bytes) | Output::Create(bytes, _),
            ..
        } => Ok(bytes),
        ExecutionResult::Revert { output, .. } => Err(SimError::EvmExecutionError(format!(
            "view call reverted: 0x{}",
            hex::encode(output)
        ))),
        ExecutionResult::Halt { reason, .. } => Err(SimError::EvmExecutionError(format!(
            "view call halted: {reason:?}"
        ))),
    }
}

fn static_view_address(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<Address, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(12..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(Address::from_slice(slice))
}

fn static_view_u256(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<U256, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(0..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(U256::from_be_slice(slice))
}

fn collect_managed_custody_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    set.insert(bundle.sender);
    set.insert(bundle.executor);
    for &addr in &req.managed_accounts {
        set.insert(addr);
    }
    set
}

fn collect_tracked_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = collect_managed_custody_accounts(bundle, req);
    set.insert(bundle.target_address);
    for &addr in &req.allowed_recipients {
        set.insert(addr);
    }
    for q in &req.tracked_balances {
        set.insert(q.account);
    }
    set
}

fn observe_eth_balances(
    overlay: &CacheDB<SimBackendDb>,
    accounts: &BTreeSet<Address>,
) -> Result<BTreeMap<Address, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &addr in accounts {
        let bal = overlay
            .basic_ref(addr)?
            .map_or(U256::ZERO, |info| info.balance);
        out.insert(addr, bal);
    }
    Ok(out)
}

fn observe_erc20_balances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedBalanceQuery],
) -> Result<BTreeMap<TrackedBalanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = balanceOfCall { account: q.account }.abi_encode();
        let bal = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, bal);
    }
    Ok(out)
}

fn observe_erc20_allowances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedAllowanceQuery],
) -> Result<BTreeMap<TrackedAllowanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let allow = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, allow);
    }
    Ok(out)
}

fn materialize_exact_lowered_calls(bundle: &LoweredBundle) -> Result<Vec<ConcreteCall>, SimError> {
    // FC-01: Execute the SINGLE immutable sealed `bundle.transactions` list verbatim (zero
    // external envelope override!), while cross-checking deterministically encodable payload
    // variants byte-for-byte against `bundle.transactions` so payload and envelope NEVER diverge!
    let expected_single_calldata: Option<Vec<u8>> = match &bundle.payload {
        LoweredPayload::RawCalldata { txs } => {
            if txs.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "RawCalldata bundle contains zero transactions".to_owned(),
                ));
            }
            None
        }
        LoweredPayload::Multicall3 { calls } => {
            if calls.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Multicall3 bundle contains zero calls".to_owned(),
                ));
            }
            Some(encode_multicall3_calldata(calls).to_vec())
        }
        LoweredPayload::Weiroll { commands, state } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Weiroll bundle contains zero commands".to_owned(),
                ));
            }
            let state_alloy: Vec<AlloyBytes> = state
                .iter()
                .map(|b| AlloyBytes::copy_from_slice(b))
                .collect();
            Some(
                executeCall {
                    commands: commands.clone(),
                    state: state_alloy,
                }
                .abi_encode(),
            )
        }
        LoweredPayload::Makina {
            dialect,
            commands,
            state,
            checked_bitmap,
            merkle_proof,
            ..
        } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Makina bundle contains zero commands".to_owned(),
                ));
            }
            match dialect {
                hpm_domain::MakinaDialect::MediciV1 => Some(encode_makina_medici_v1(
                    commands,
                    state,
                    *checked_bitmap,
                    merkle_proof,
                )),
                hpm_domain::MakinaDialect::MakinaCoreV2 | hpm_domain::MakinaDialect::MakinaX => {
                    // Sealed verbatim inside `bundle.transactions[0].data` by `hpm-lowering`!
                    if let Some(first) = bundle.transactions.first()
                        && first.data.len() < 4
                    {
                        return Err(SimError::InvalidTxEnv(
                            "MakinaCoreV2/MakinaX sealed transaction calldata must contain at least a 4-byte selector"
                                .to_owned(),
                        ));
                    }
                    None
                }
            }
        }
    };

    if let Some(expected_bytes) = expected_single_calldata {
        let [single] = bundle.transactions.as_slice() else {
            return Err(SimError::InvalidTxEnv(
                "atomic lowered bundle must seal exactly one transaction".to_owned(),
            ));
        };
        if single.data.as_ref() != expected_bytes.as_slice() {
            return Err(SimError::InvalidTxEnv(
                "sealed transaction calldata bytes diverge from canonical encoding of bundle.payload (FC-01)"
                    .to_owned(),
            ));
        }
    }

    Ok(bundle
        .transactions
        .iter()
        .map(|tx| ConcreteCall {
            to: tx.to,
            value: tx.value,
            nonce: tx.nonce,
            data: AlloyBytes::copy_from_slice(&tx.data),
        })
        .collect())
}

fn encode_makina_medici_v1(
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> Vec<u8> {
    let state_alloy: Vec<AlloyBytes> = state
        .iter()
        .map(|b| AlloyBytes::copy_from_slice(b))
        .collect();
    executeAndReturnData11818653Call {
        commands: commands.to_vec(),
        state: state_alloy,
        bitmap: checked_bitmap,
        proof: merkle_proof.to_vec(),
    }
    .abi_encode()
}

fn encode_multicall3_calldata(calls: &[Multicall3Call]) -> AlloyBytes {
    if calls.iter().all(|c| c.value.is_zero()) {
        let encoded_calls: Vec<Call3> = calls
            .iter()
            .map(|c| Call3 {
                target: c.target,
                allowFailure: c.allow_failure,
                callData: AlloyBytes::copy_from_slice(&c.call_data),
            })
            .collect();
        AlloyBytes::from(
            aggregate3Call {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    } else {
        let encoded_calls: Vec<Call3Value> = calls
            .iter()
            .map(|c| Call3Value {
                target: c.target,
                allowFailure: c.allow_failure,
                value: c.value,
                callData: AlloyBytes::copy_from_slice(&c.call_data),
            })
            .collect();
        AlloyBytes::from(
            aggregate3ValueCall {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    }
}

struct SingleTxExec {
    outcome: TxOutcome,
    state: EvmState,
    hpm_insp: HpmInspector,
    al_insp: AccessListInspector,
    l1_fee: U256,
    op_fee: U256,
}

fn execute_single_tx(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    call: &ConcreteCall,
    tx_nonce: u64,
    max_call_frames: usize,
) -> Result<SingleTxExec, SimError> {
    let tx_env = TxEnv::builder()
        .caller(bundle.sender)
        .kind(TxKind::Call(call.to))
        .value(call.value)
        .data(call.data.clone())
        .gas_limit(bundle.gas_limit)
        .max_fee_per_gas(bundle.max_fee_per_gas)
        .gas_priority_fee(Some(bundle.max_priority_fee_per_gas))
        .nonce(tx_nonce)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("failed building TxEnv: {e:?}")))?;

    let inspector = (
        HpmInspector::new(max_call_frames),
        AccessListInspector::default(),
    );

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm =
                EthEvmFactory::default().create_evm_with_inspector(overlay.clone(), env, inspector);
            let result_and_state = evm
                .transact(tx_env)
                .map_err(|e| SimError::EvmExecutionError(format!("Mainnet REVM error: {e}")))?;
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            Ok(SingleTxExec {
                outcome: classify_eth_result(result_and_state.result),
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee: U256::ZERO,
                op_fee: U256::ZERO,
            })
        }
        ChainSimulator::BaseMainnet(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm = BaseEvmFactory::default().create_evm_with_inspector(
                overlay.clone(),
                env,
                inspector,
            );
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: Chain::Base.chain_id().0,
                nonce: tx_nonce,
                gas_limit: bundle.gas_limit,
                max_fee_per_gas: bundle.max_fee_per_gas,
                max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
                to: call.to,
                value: call.value,
                input: call.data.clone(),
            });
            let base_tx = build_base_transaction(tx_env, envelope.clone())?;
            let result_and_state = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("Base REVM error: {e}")))?;
            let active_l1_info = evm.ctx().chain.clone();
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            let outcome = classify_base_result(result_and_state.result);
            let (l1_fee, op_fee) =
                ctx.compute_l1_and_operator_fees(&active_l1_info, &envelope, outcome.gas_used);
            Ok(SingleTxExec {
                outcome,
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee,
                op_fee,
            })
        }
    }
}

fn execute_calls_on_overlay(
    chain_sim: &ChainSimulator,
    overlay: &mut CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    calls: &[ConcreteCall],
    max_call_frames: usize,
) -> Result<ExecutedBundle, SimError> {
    let mut total_gas_used: u64 = 0;
    let mut total_l1_data_fee = U256::ZERO;
    let mut total_operator_fee = U256::ZERO;
    let mut tx_return_bytes = Vec::with_capacity(calls.len());
    let mut committed_logs = Vec::new();
    let mut all_frames = Vec::new();
    let mut all_selfdestructs = Vec::new();
    let mut touched_accounts = BTreeSet::new();
    let mut storage_writes: u32 = 0;
    let mut merged_access_items = Vec::new();

    for call in calls {
        let exec = execute_single_tx(
            chain_sim,
            overlay,
            bundle,
            call,
            call.nonce,
            max_call_frames,
        )?;
        if exec.hpm_insp.budget_exceeded() {
            return Err(SimError::ResourceBudgetExceeded);
        }

        total_gas_used = total_gas_used.saturating_add(exec.outcome.gas_used);
        total_l1_data_fee = total_l1_data_fee.saturating_add(exec.l1_fee);
        total_operator_fee = total_operator_fee.saturating_add(exec.op_fee);
        accumulate_state_diff(&exec.state, &mut touched_accounts, &mut storage_writes);
        overlay.commit(exec.state);

        let mut al = exec.al_insp.into_access_list();
        merged_access_items.append(&mut al.0);
        all_frames.extend_from_slice(exec.hpm_insp.frames());
        all_selfdestructs.extend_from_slice(exec.hpm_insp.selfdestructs());
        committed_logs.extend(exec.outcome.logs);
        tx_return_bytes.push(exec.outcome.return_bytes);

        if !exec.outcome.succeeded {
            let reverted_target = exec
                .hpm_insp
                .deepest_failed_frame()
                .map_or(call.to, |f| f.target);
            return Ok(ExecutedBundle {
                top_level_success: false,
                reverted_target,
                revert_bytes: exec.outcome.revert_bytes,
                tx_return_bytes,
                total_gas_used,
                total_l1_data_fee,
                total_operator_fee,
                committed_logs,
                call_frames: all_frames,
                selfdestructs: all_selfdestructs,
                touched_accounts,
                storage_writes,
                access_list: AccessList(merged_access_items),
            });
        }
    }

    Ok(ExecutedBundle {
        top_level_success: true,
        reverted_target: Address::ZERO,
        revert_bytes: AlloyBytes::new(),
        tx_return_bytes,
        total_gas_used,
        total_l1_data_fee,
        total_operator_fee,
        committed_logs,
        call_frames: all_frames,
        selfdestructs: all_selfdestructs,
        touched_accounts,
        storage_writes,
        access_list: AccessList(merged_access_items),
    })
}

/// Helper trait extracting our static `(HpmInspector, AccessListInspector)` tuple cleanly.
trait InspectorPairExtract {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector);
}

impl InspectorPairExtract for (HpmInspector, AccessListInspector) {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector) {
        (
            self.0.clone(),
            AccessListInspector::new(self.1.access_list()),
        )
    }
}

struct TxOutcome {
    succeeded: bool,
    gas_used: u64,
    logs: Vec<Log>,
    return_bytes: AlloyBytes,
    revert_bytes: AlloyBytes,
}

fn classify_eth_result(res: ExecutionResult<revm::context::result::HaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, output, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            return_bytes: match output {
                Output::Call(b) | Output::Create(b, _) => b,
            },
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

fn classify_base_result(res: ExecutionResult<BaseHaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, output, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            return_bytes: match output {
                Output::Call(b) | Output::Create(b, _) => b,
            },
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            return_bytes: AlloyBytes::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

/// 4-byte ERC-20 `transfer`, `transferFrom`, and `approve` selectors that may return `bool(false)`
/// without reverting inside a `Multicall3` batch.
const ERC20_TRANSFER_SEL: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_TRANSFER_FROM_SEL: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const ERC20_APPROVE_SEL: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

struct ExpectedMc3Subcall {
    target: Address,
    allow_failure: bool,
    selector: Option<[u8; 4]>,
}

fn decode_mc3_subcalls(
    bundle: &LoweredBundle,
    call: &ConcreteCall,
) -> Option<Vec<ExpectedMc3Subcall>> {
    let sel = extract_selector(call.data.as_ref())?;
    if sel == aggregate3Call::SELECTOR {
        if let Ok(decoded) = aggregate3Call::abi_decode(&call.data) {
            return Some(
                decoded
                    .calls
                    .into_iter()
                    .map(|c| ExpectedMc3Subcall {
                        target: c.target,
                        allow_failure: c.allowFailure,
                        selector: extract_selector(c.callData.as_ref()),
                    })
                    .collect(),
            );
        }
    } else if sel == aggregate3ValueCall::SELECTOR
        && let Ok(decoded) = aggregate3ValueCall::abi_decode(&call.data)
    {
        return Some(
            decoded
                .calls
                .into_iter()
                .map(|c| ExpectedMc3Subcall {
                    target: c.target,
                    allow_failure: c.allowFailure,
                    selector: extract_selector(c.callData.as_ref()),
                })
                .collect(),
        );
    }

    if let LoweredPayload::Multicall3 { calls } = &bundle.payload {
        return Some(
            calls
                .iter()
                .map(|c| ExpectedMc3Subcall {
                    target: c.target,
                    allow_failure: c.allow_failure,
                    selector: extract_selector(&c.call_data),
                })
                .collect(),
        );
    }
    None
}

fn extract_selector(data: &[u8]) -> Option<[u8; 4]> {
    <[u8; 4]>::try_from(data.get(0..4)?).ok()
}

fn is_valid_erc20_bool_return(
    token: Address,
    return_data: &[u8],
    void_return_allowlist: &BTreeSet<Address>,
) -> bool {
    if return_data.is_empty() {
        // Empty return bytes are ONLY accepted for explicitly allowlisted legacy void-returning
        // tokens (e.g., Mainnet USDT) — never for arbitrary ERC-20 contracts!
        return void_return_allowlist.contains(&token);
    }
    if return_data.len() == 32 {
        let prefix_zero = return_data
            .get(0..31)
            .is_some_and(|p| p.iter().all(|&b| b == 0));
        let last_one = return_data.get(31).copied() == Some(1);
        return prefix_zero && last_one;
    }
    false
}

/// Inspects `Multicall3` `aggregate3`/`aggregate3Value` return bytes on BOTH Mainnet and Base,
/// rejecting any sub-call with `success == false` OR any ERC-20 `transfer`/`transferFrom`/`approve`
/// sub-call that silently returns `false` (or empty bytes on a non-allowlisted token)!
fn inspect_multicall3_returns(
    bundle: &LoweredBundle,
    concrete_calls: &[ConcreteCall],
    tx_return_bytes: &[AlloyBytes],
    void_return_allowlist: &BTreeSet<Address>,
) -> Vec<Multicall3SubcallFailure> {
    let mut failures = Vec::new();
    for (call, ret) in concrete_calls.iter().zip(tx_return_bytes.iter()) {
        let is_mc3_call = bundle.target == ExecutionTarget::Multicall3
            || extract_selector(call.data.as_ref()).is_some_and(|s| {
                s == aggregate3Call::SELECTOR || s == aggregate3ValueCall::SELECTOR
            });
        if !is_mc3_call {
            continue;
        }
        let Some(subcalls) = decode_mc3_subcalls(bundle, call) else {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: "unable to decode Multicall3 sub-call list for return verification"
                    .to_owned(),
            });
            continue;
        };
        let Ok(results) = aggregate3Call::abi_decode_returns(ret) else {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: "Multicall3 return payload failed Result[] ABI decoding".to_owned(),
            });
            continue;
        };
        if results.len() != subcalls.len() {
            failures.push(Multicall3SubcallFailure {
                call_index: 0,
                target: call.to,
                selector: extract_selector(call.data.as_ref()),
                reason: format!(
                    "Multicall3 returned {} results for {} sub-calls",
                    results.len(),
                    subcalls.len()
                ),
            });
            continue;
        }
        for (idx, (sub, res)) in subcalls.iter().zip(results.iter()).enumerate() {
            if !res.success {
                // Respect explicitly optional sub-calls (e.g., optional reward claims with
                // `allow_failure: true`) while still blocking every mandatory sub-call failure!
                if !sub.allow_failure {
                    failures.push(Multicall3SubcallFailure {
                        call_index: idx,
                        target: sub.target,
                        selector: sub.selector,
                        reason: format!(
                            "Multicall3 mandatory sub-call #{idx} to {} returned success=false",
                            sub.target
                        ),
                    });
                }
                continue;
            }
            if let Some(sel) = sub.selector
                && matches!(
                    sel,
                    ERC20_TRANSFER_SEL | ERC20_TRANSFER_FROM_SEL | ERC20_APPROVE_SEL
                )
                && !is_valid_erc20_bool_return(
                    sub.target,
                    res.returnData.as_ref(),
                    void_return_allowlist,
                )
            {
                failures.push(Multicall3SubcallFailure {
                    call_index: idx,
                    target: sub.target,
                    selector: Some(sel),
                    reason: format!(
                        "Multicall3 ERC-20 sub-call #{idx} (0x{}) on {} silently returned false, non-allowlisted empty bytes, or malformed boolean",
                        hex::encode(sel),
                        sub.target
                    ),
                });
            }
        }
    }
    failures
}

fn accumulate_state_diff(
    state: &EvmState,
    touched_accounts: &mut BTreeSet<Address>,
    storage_writes: &mut u32,
) {
    for (&addr, account) in state {
        if account.is_touched() {
            touched_accounts.insert(addr);
        }
        for slot in account.storage.values() {
            if slot.is_changed() {
                *storage_writes = storage_writes.saturating_add(1);
            }
        }
    }
}

fn build_token_deltas(
    chain: Chain,
    managed_custody: &BTreeSet<Address>,
    pre_eth: &BTreeMap<Address, U256>,
    post_eth: &BTreeMap<Address, U256>,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<TokenDeltaDto> {
    let mut deltas = Vec::new();

    for (&addr, &pre) in pre_eth {
        let Some(&post) = post_eth.get(&addr) else {
            continue;
        };
        // R5-B1: Emit an explicit entry for every managed custody account (even when pre == post)
        // AND every non-zero native balance change so `certify_wave_spend_for_recipient` can
        // distinguish REVM-observed zero-delta custody accounts from unobserved accounts.
        if pre != post || managed_custody.contains(&addr) {
            let signed = format_u256_diff(pre, post);
            deltas.push(TokenDeltaDto {
                account: addr,
                asset: AssetId::native(chain),
                display: format!("{signed} wei"),
                delta_raw_signed: signed,
            });
        }
    }

    for (&q, &pre) in pre_erc20 {
        let Some(&post) = post_erc20.get(&q) else {
            continue;
        };
        // R5-B1: Always emit every explicitly observed pre/post ERC-20 `balanceOf` pair (even when
        // pre == post) so unobserved `(custody_account, token)` pairs fail closed.
        let signed = format_u256_diff(pre, post);
        deltas.push(TokenDeltaDto {
            account: q.account,
            asset: AssetId::erc20(chain, q.token),
            display: format!("{signed} raw"),
            delta_raw_signed: signed,
        });
    }

    deltas
}

fn reconcile_approval_deltas(
    chain: Chain,
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    post_overlay: &CacheDB<SimBackendDb>,
    observed: &ObservedStates,
    committed_approvals: &[crate::decode::DecodedErc20Approval],
) -> Vec<ApprovalDeltaDto> {
    let mut reconciled: BTreeMap<TrackedAllowanceQuery, (U256, U256)> = BTreeMap::new();
    for (&q, &before) in &observed.pre.allowances {
        let after = observed
            .post
            .allowances
            .get(&q)
            .copied()
            .unwrap_or(U256::ZERO);
        reconciled.insert(q, (before, after));
    }

    // Reconcile every committed ERC-20 `Approval(owner, spender, amount)` log even when the
    // `(owner, token, spender)` triple was NOT pre-declared in `req.tracked_allowances`!
    let mut untracked_last_logged: BTreeMap<TrackedAllowanceQuery, U256> = BTreeMap::new();
    for ev in committed_approvals {
        let q = TrackedAllowanceQuery {
            owner: ev.owner,
            token: ev.token,
            spender: ev.spender,
        };
        if !reconciled.contains_key(&q) {
            untracked_last_logged.insert(q, ev.amount);
        }
    }

    for (q, last_logged) in untracked_last_logged {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let before =
            static_view_u256(chain_sim, pre_overlay, q.token, &calldata).unwrap_or(U256::ZERO);
        let after =
            static_view_u256(chain_sim, post_overlay, q.token, &calldata).unwrap_or(last_logged);
        reconciled.insert(q, (before, after));
    }

    let mut out = Vec::new();
    for (q, (before, after)) in reconciled {
        if before != after || !after.is_zero() {
            out.push(ApprovalDeltaDto {
                token: AssetId::erc20(chain, q.token),
                owner: q.owner,
                spender: q.spender,
                previous_raw: before.to_string(),
                next_raw: after.to_string(),
            });
        }
    }
    out
}

fn build_reconciliations(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[crate::decode::DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    let mut logged_in: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    let mut logged_out: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        let entry_in = logged_in.entry(to_key).or_insert(U256::ZERO);
        *entry_in = entry_in.saturating_add(xfer.amount);

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        let entry_out = logged_out.entry(from_key).or_insert(U256::ZERO);
        *entry_out = entry_out.saturating_add(xfer.amount);
    }

    let mut out = Vec::new();
    for (&q, &pre) in pre_erc20 {
        let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
        let l_in = logged_in.get(&q).copied().unwrap_or(U256::ZERO);
        let l_out = logged_out.get(&q).copied().unwrap_or(U256::ZERO);
        if l_in > l_out {
            let logged_net_in = l_in.saturating_sub(l_out);
            let actual_net_in = post.saturating_sub(pre);
            out.push(BalanceReconciliationEntry {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                logged_net_in,
                actual_net_in,
            });
        }
    }
    out
}

fn build_gas_breakdown(
    chain_sim: &ChainSimulator,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    req: &SimulationRequest<'_>,
) -> Result<GasBreakdown, SimError> {
    let base_fee = u128::from(chain_sim.base_fee());
    let effective_gas_price = bundle
        .max_fee_per_gas
        .min(base_fee.saturating_add(bundle.max_priority_fee_per_gas));
    let priority_fee = effective_gas_price.saturating_sub(base_fee);
    let execution_fee =
        U256::from(executed.total_gas_used).saturating_mul(U256::from(effective_gas_price));
    let total_native_fee = execution_fee
        .saturating_add(executed.total_l1_data_fee)
        .saturating_add(executed.total_operator_fee);

    let native_asset = AssetId::native(bundle.chain);
    let total_fee_base = if req.base_currency == native_asset {
        total_native_fee
    } else if let Some(price) = req.asset_prices.get(&native_asset) {
        price.convert(total_native_fee, Rounding::Up)?
    } else {
        U256::ZERO
    };

    Ok(GasBreakdown {
        chain: bundle.chain,
        tx_gas_used: executed.total_gas_used,
        gas_limit: bundle.gas_limit,
        base_fee_wei: base_fee.to_string(),
        priority_fee_wei: priority_fee.to_string(),
        effective_gas_price_wei: effective_gas_price.to_string(),
        execution_fee_wei: execution_fee.to_string(),
        l1_data_fee_wei: executed.total_l1_data_fee.to_string(),
        operator_fee_wei: executed.total_operator_fee.to_string(),
        total_native_fee_wei: total_native_fee.to_string(),
        total_fee_base_raw: total_fee_base.to_string(),
    })
}

fn compute_portfolio_base_u128(
    chain: Chain,
    base_currency: AssetId,
    custody_accounts: &BTreeSet<Address>,
    eth_bals: &BTreeMap<Address, U256>,
    erc20_bals: &BTreeMap<TrackedBalanceQuery, U256>,
    prices: &BTreeMap<AssetId, AssetBasePrice>,
    unpriced_assets: &mut BTreeSet<AssetId>,
) -> Result<u128, SimError> {
    let mut total = U256::ZERO;

    let native_asset = AssetId::native(chain);
    let native_price = if native_asset == base_currency {
        Some(AssetBasePrice::one())
    } else {
        prices.get(&native_asset).copied()
    };
    for &acct in custody_accounts {
        if let Some(&bal) = eth_bals.get(&acct)
            && !bal.is_zero()
        {
            if let Some(price) = native_price {
                let converted = price.convert(bal, Rounding::Down)?;
                total = total
                    .checked_add(converted)
                    .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
            } else {
                unpriced_assets.insert(native_asset);
            }
        }
    }

    for (&q, &bal) in erc20_bals {
        if !custody_accounts.contains(&q.account) || bal.is_zero() {
            continue;
        }
        let asset = AssetId::erc20(chain, q.token);
        let token_price = if asset == base_currency {
            Some(AssetBasePrice::one())
        } else {
            prices.get(&asset).copied()
        };
        if let Some(price) = token_price {
            let converted = price.convert(bal, Rounding::Down)?;
            total = total
                .checked_add(converted)
                .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow))?;
        } else {
            unpriced_assets.insert(asset);
        }
    }

    u128::try_from(total).map_err(|_| SimError::Math(hpm_kernel::KernelMathError::Overflow))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectiveOutcome {
    Succeeded,
    Failed,
}

fn build_sim_dual_valuation(
    base_currency: AssetId,
    post_mark_base: u128,
    realizable_override: Option<u128>,
    gas: &GasBreakdown,
    outcome: EffectiveOutcome,
    max_drain_bps: u32,
) -> Result<DualValuation, SimError> {
    if outcome == EffectiveOutcome::Failed {
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::NoExecutableRoute,
            onchain_mark_base: Some(post_mark_base.to_string()),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: Some(BPS_DENOMINATOR),
            friction_breakdown: FrictionBreakdown {
                slippage_base: "0".to_owned(),
                protocol_exit_fees_base: "0".to_owned(),
                gas_cost_base: gas.total_fee_base_raw.clone(),
                unexplained_leak_base: post_mark_base.to_string(),
            },
            status: InefficiencyStatus::CriticalAnomalyOrTrap,
            completeness: ValuationCompleteness::Partial,
        });
    }

    let Some(realizable) = realizable_override else {
        // B1: Without verified realizable unwind evidence, NEVER treat `accounting_mark`
        // (`post_mark_base`) as `realizable_exit`. Report realizable exit honestly as
        // `Incomplete` / `None` until verified unwind exit proceeds are observed!
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Incomplete,
            onchain_mark_base: Some(post_mark_base.to_string()),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: None,
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("0"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from(gas.total_fee_base_raw.as_str()),
                unexplained_leak_base: String::from("0"),
            },
            status: InefficiencyStatus::Incomplete,
            completeness: ValuationCompleteness::Partial,
        });
    };

    let gap_bps = inefficiency_gap_bps_u128(post_mark_base, realizable)?;
    let gap_signed = format_u256_diff(U256::from(realizable), U256::from(post_mark_base));
    let gas_base_u128 = gas.total_fee_base_raw.parse::<u128>().unwrap_or(0);
    let raw_gap = post_mark_base.saturating_sub(realizable);
    let unexplained = raw_gap.saturating_sub(gas_base_u128);

    let status = if gap_bps > max_drain_bps || gap_bps > 500 {
        InefficiencyStatus::CriticalAnomalyOrTrap
    } else if gap_bps > 200 {
        InefficiencyStatus::HighIlliquidity
    } else if gap_bps > 50 {
        InefficiencyStatus::ElevatedFriction
    } else {
        InefficiencyStatus::Nominal
    };

    Ok(DualValuation {
        base_currency,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(post_mark_base.to_string()),
        swap_realizable_base: Some(realizable.to_string()),
        joint_realizable_base: Some(realizable.to_string()),
        inefficiency_gap_base: Some(gap_signed),
        inefficiency_gap_bps: Some(gap_bps),
        friction_breakdown: FrictionBreakdown {
            slippage_base: "0".to_owned(),
            protocol_exit_fees_base: "0".to_owned(),
            gas_cost_base: gas.total_fee_base_raw.clone(),
            unexplained_leak_base: unexplained.to_string(),
        },
        status,
        completeness: ValuationCompleteness::Complete,
    })
}

struct ApprovalDigestInput<'a> {
    execution_id: ExecutionId,
    bundle: &'a LoweredBundle,
    block_mode: SimulationBlockMode,
    prevrandao: B256,
    concrete_calls: &'a [ConcreteCall],
    verification_receipts: &'a [LiveVerificationReceipt],
}

fn write_asset_id(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_u64(asset.chain.chain_id().0);
    match asset.kind {
        hpm_domain::AssetKind::Native => {
            w.write_u8(0);
        }
        hpm_domain::AssetKind::Erc20(addr) => {
            w.write_u8(1).write_address(addr);
        }
    }
}

fn compute_simulation_context_digest(input: &ApprovalDigestInput<'_>) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-context-digest");
    w.write_b256(input.execution_id.0)
        .write_u64(input.bundle.block_ref.chain.chain_id().0)
        .write_u64(input.bundle.block_ref.number)
        .write_b256(input.bundle.block_ref.hash)
        .write_b256(input.bundle.mandate_hash)
        .write_u64(input.bundle.expires_at_unix_secs)
        .write_b256(input.prevrandao);

    // Commit explicit execution mode (`FC-08`: separates hypothetical child-block simulation from
    // exact historical replay certification!).
    match input.block_mode {
        SimulationBlockMode::HistoricalReplay => {
            w.write_u8(0);
        }
        SimulationBlockMode::HypotheticalChildBlock {
            next_block_number,
            next_timestamp,
            next_base_fee,
        } => {
            w.write_u8(1)
                .write_u64(next_block_number)
                .write_u64(next_timestamp)
                .write_u8(u8::from(next_base_fee.is_some()));
            if let Some(bf) = next_base_fee {
                w.write_u64(bf);
            }
        }
    }

    // Commit the exact executed transaction envelopes verbatim (to, value, nonce, data) and all
    // pre-state contract/proxy verification receipts (`FC-01`).
    w.write_u32(u32::try_from(input.concrete_calls.len()).unwrap_or(u32::MAX));
    for call in input.concrete_calls {
        w.write_address(call.to)
            .write_u256(call.value)
            .write_u64(call.nonce)
            .write_bytes(call.data.as_ref());
    }

    w.write_u32(u32::try_from(input.verification_receipts.len()).unwrap_or(u32::MAX));
    for receipt in input.verification_receipts {
        w.write_address(receipt.address)
            .write_b256(receipt.verified_codehash)
            .write_u8(u8::from(receipt.verified_implementation.is_some()));
        if let Some(impl_addr) = receipt.verified_implementation {
            w.write_address(impl_addr);
        }
        w.write_u8(u8::from(receipt.verified_impl_codehash.is_some()));
        if let Some(impl_hash) = receipt.verified_impl_codehash {
            w.write_b256(impl_hash);
        }
    }

    w.finalize()
}

struct ReportDigestParts<'a> {
    plan_id: PlanId,
    bundle_id: u32,
    block_ref: &'a hpm_domain::BlockRef,
    success: bool,
    gas_breakdown: &'a GasBreakdown,
    token_deltas: &'a [TokenDeltaDto],
    approval_deltas: &'a [ApprovalDeltaDto],
    alerts: &'a [AnomalyAlert],
}

fn compute_simulation_report_digest_parts(parts: &ReportDigestParts<'_>) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-report-digest");
    w.write_b256(parts.plan_id.0)
        .write_u32(parts.bundle_id)
        .write_u64(parts.block_ref.chain.chain_id().0)
        .write_u64(parts.block_ref.number)
        .write_b256(parts.block_ref.hash)
        .write_b256(parts.block_ref.parent_hash)
        .write_b256(parts.block_ref.state_root)
        .write_u64(parts.block_ref.timestamp)
        .write_u8(u8::from(parts.success))
        .write_u64(parts.gas_breakdown.tx_gas_used)
        .write_str(&parts.gas_breakdown.l1_data_fee_wei)
        .write_str(&parts.gas_breakdown.operator_fee_wei)
        .write_str(&parts.gas_breakdown.total_native_fee_wei);

    w.write_u32(u32::try_from(parts.token_deltas.len()).unwrap_or(u32::MAX));
    for d in parts.token_deltas {
        w.write_address(d.account);
        write_asset_id(&mut w, d.asset);
        w.write_str(&d.delta_raw_signed);
    }

    w.write_u32(u32::try_from(parts.approval_deltas.len()).unwrap_or(u32::MAX));
    for a in parts.approval_deltas {
        write_asset_id(&mut w, a.token);
        w.write_address(a.owner)
            .write_address(a.spender)
            .write_str(&a.next_raw);
    }

    w.write_u32(u32::try_from(parts.alerts.len()).unwrap_or(u32::MAX));
    for al in parts.alerts {
        w.write_str(&al.alert_id)
            .write_u8(u8::from(al.blocks_approval))
            .write_str(&al.summary);
    }

    w.finalize()
}

/// Computes the canonical BLAKE3 digest of a [`SimulationReport`]'s live outcome fields.
#[must_use]
pub fn compute_simulation_report_digest(report: &SimulationReport) -> B256 {
    compute_simulation_report_digest_parts(&ReportDigestParts {
        plan_id: report.plan_id,
        bundle_id: report.bundle_id,
        block_ref: &report.block_ref,
        success: report.success,
        gas_breakdown: &report.gas_breakdown,
        token_deltas: &report.token_deltas,
        approval_deltas: &report.approval_deltas,
        alerts: &report.risk_alerts,
    })
}

fn combine_simulation_outcome_digest(context_digest: B256, report_digest: B256) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-outcome-digest");
    w.write_b256(context_digest).write_b256(report_digest);
    w.finalize()
}

fn format_u256_diff(pre: U256, post: U256) -> String {
    if post >= pre {
        post.saturating_sub(pre).to_string()
    } else {
        format!("-{}", pre.saturating_sub(post))
    }
}

/// Computes `keccak256` over runtime bytecode (convenience helper for test fixtures & verification).
#[must_use]
pub fn runtime_codehash(bytecode: &[u8]) -> B256 {
    keccak256(bytecode)
}

#[cfg(test)]
mod dual_valuation_honesty_tests {
    use hpm_domain::{
        AssetId, Chain, GasBreakdown, InefficiencyStatus, ValuationCompleteness, ValuationOutcome,
    };

    use super::{EffectiveOutcome, build_sim_dual_valuation};

    fn sample_gas() -> GasBreakdown {
        GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 120_000,
            gas_limit: 500_000,
            base_fee_wei: "1000000".to_owned(),
            priority_fee_wei: "0".to_owned(),
            effective_gas_price_wei: "1000000".to_owned(),
            execution_fee_wei: "120000000000".to_owned(),
            l1_data_fee_wei: "0".to_owned(),
            operator_fee_wei: "0".to_owned(),
            total_native_fee_wei: "120000000000".to_owned(),
            total_fee_base_raw: "120000000000".to_owned(),
        }
    }

    #[test]
    fn absent_realizable_unwind_reports_incomplete_never_copies_accounting_mark() {
        let base = AssetId::native(Chain::Base);
        let dv = build_sim_dual_valuation(
            base,
            10_000_000_000_000_000_000u128,
            None,
            &sample_gas(),
            EffectiveOutcome::Succeeded,
            100,
        )
        .expect("build dual valuation");

        assert_eq!(dv.mark_outcome, ValuationOutcome::Valued);
        assert_eq!(
            dv.onchain_mark_base.as_deref(),
            Some("10000000000000000000")
        );
        assert_eq!(
            dv.unwind_outcome,
            ValuationOutcome::Incomplete,
            "absent unwind evidence MUST NOT claim ValuationOutcome::Valued"
        );
        assert_eq!(
            dv.swap_realizable_base, None,
            "absent unwind evidence MUST NOT copy accounting_mark into swap_realizable_base"
        );
        assert_eq!(dv.joint_realizable_base, None);
        assert_eq!(dv.inefficiency_gap_base, None);
        assert_eq!(dv.inefficiency_gap_bps, None);
        assert_eq!(dv.status, InefficiencyStatus::Incomplete);
        assert_eq!(dv.completeness, ValuationCompleteness::Partial);
    }

    #[test]
    fn verified_realizable_unwind_computes_exact_gap_and_complete_status() {
        let base = AssetId::native(Chain::Base);
        let dv = build_sim_dual_valuation(
            base,
            10_000_000_000u128,
            Some(9_970_000_000u128),
            &sample_gas(),
            EffectiveOutcome::Succeeded,
            100,
        )
        .expect("build dual valuation");

        assert_eq!(dv.mark_outcome, ValuationOutcome::Valued);
        assert_eq!(dv.unwind_outcome, ValuationOutcome::Valued);
        assert_eq!(dv.swap_realizable_base.as_deref(), Some("9970000000"));
        assert_eq!(dv.joint_realizable_base.as_deref(), Some("9970000000"));
        assert_eq!(dv.inefficiency_gap_bps, Some(30));
        assert_eq!(dv.status, InefficiencyStatus::Nominal);
        assert_eq!(dv.completeness, ValuationCompleteness::Complete);
    }
}

#[cfg(test)]
mod trusted_guard_tests {
    use std::path::Path;

    use alloy_primitives::{Address, B256, address, b256};
    use hpm_domain::{Chain, ChainId};
    use hpm_registry::{ContractRegistry, ManifestFile};

    use super::{CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, resolve_trusted_guard_codehash};

    const GUARD: Address = address!("1000000000000000000000000000000000000001");
    const LOOKALIKE: Address = address!("2000000000000000000000000000000000000002");
    const GUARD_HASH: B256 =
        b256!("1111111111111111111111111111111111111111111111111111111111111111");
    const LOOKALIKE_HASH: B256 =
        b256!("2222222222222222222222222222222222222222222222222222222222222222");

    fn entry(id: &str, archetype: &str, address: Address, codehash: B256) -> String {
        format!(
            r#"
[[contracts]]
id = "{id}"
protocol = "test"
version = "1"
tier = 1
archetype = "{archetype}"
chain_id = 8453
chain_name = "base"
address = "{address}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "fe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
abi_entries = 11
abi_source = "test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = 1
verified_rpc = "test"
source_repo = "test"
"#,
            address = address.to_checksum(None),
        )
    }

    /// A guard whose id says nothing about guards, and a batcher whose id looks like one.
    fn registry() -> ContractRegistry {
        let toml = format!(
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\
             codehash_algorithm = \"keccak256\"\n\
             verification_policy = \"rpc-only-codehash-plus-sourcify-abi\"\n\
             standards = []\nverified_blocks = {{}}\n{}{}",
            entry(
                "first_party_assertions_base",
                "PostConditionGuard",
                GUARD,
                GUARD_HASH
            ),
            entry(
                "hpm_post_condition_guard_lookalike_base",
                "ExecutionBatcher",
                LOOKALIKE,
                LOOKALIKE_HASH
            ),
        );
        let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::from_manifest(&contracts, &ManifestFile::from_toml_str(&toml).unwrap())
            .unwrap()
    }

    #[test]
    fn trusted_guard_codehash_is_resolved_by_archetype_not_by_id() {
        let registry = registry();
        let base = Chain::Base.chain_id();
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), base, GUARD),
            GUARD_HASH,
            "a PostConditionGuard entry is trusted whatever its id"
        );
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), base, LOOKALIKE),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "an id that names a guard does not make an entry one"
        );
    }

    #[test]
    fn trusted_guard_codehash_falls_back_to_the_artifact() {
        let registry = registry();
        assert_eq!(
            resolve_trusted_guard_codehash(Some(&registry), ChainId(1), GUARD),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "no entry on that chain"
        );
        assert_eq!(
            resolve_trusted_guard_codehash(None, Chain::Base.chain_id(), GUARD),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "no registry"
        );
    }

    #[test]
    fn trusted_guard_codehash_of_the_workspace_manifest_is_the_artifact() {
        let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&contracts).unwrap();
        let guards: Vec<_> = registry
            .iter_contracts()
            .filter(|c| c.archetype == hpm_domain::ProtocolArchetype::PostConditionGuard)
            .collect();
        assert!(!guards.is_empty(), "the manifest pins the guard");
        for guard in guards {
            assert_eq!(
                resolve_trusted_guard_codehash(Some(&registry), guard.chain_id, guard.address),
                CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                "{}",
                guard.id
            );
        }
    }
}
