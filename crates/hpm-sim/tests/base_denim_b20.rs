//! Base Denim rules and in-process B20 execution (design §5.9 SIM-01, owner decision D4).
//!
//! - Denim resolves one hour after its activation, and a Base simulation there certifies.
//! - Everest, Zenith and every upgrade the pinned mainnet schedule leaves unscheduled fail closed.
//! - A certifying run whose window (block time to approval expiry) reaches the horizon of the
//!   attested schedule read is refused, though the pin still resolves Denim there; a dry run
//!   still simulates (design §5.9, "Upgrades the pin does not know").
//! - B20 `createB20`, `transfer`, `balanceOf`, `totalSupply` and `decimals` run inside `hpm-sim`'s
//!   own EVM stack ([`base_evm_factory`], [`BaseSimContext::build_evm_env`], [`HpmInspector`],
//!   [`SimBackendDb`]) over a synthetic database whose activation flags are seeded the way
//!   `base-anvil` seeds them (`base_activation_seeds`), and are refused when the flags are absent.
//!   The EVM is a hand-built mirror of the pipeline's `execute_single_tx`, not the pipeline
//!   itself, because the pipeline reports gas for a whole bundle and these tests pin each step's
//!   gas. The B20 path through `Simulator::simulate_bundle` is proven on a fork by
//!   `hpm-fork-proofs`' `b20_read_parity`.

#![expect(
    clippy::expect_used,
    reason = "integration test fixtures assert their setup invariants with expect"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use alloy_evm::{Evm, EvmFactory};
use alloy_hardforks::{EthereumHardfork, EthereumHardforks, ForkCondition};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, b256, keccak256};
use alloy_sol_types::{SolCall, SolError, SolValue, sol};
use base_common_chains::{ChainUpgrades, Upgrades};
use base_common_evm::{BaseEvmFactory, BaseHaltReason, BaseSpecId, BaseUpgrade};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, DiagCode, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_registry::ContractRegistry;
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BASE_SCHEDULE_ATTESTED_TIMESTAMP, BASE_SCHEDULE_NOTICE_FLOOR_SECS,
    BaseL1FeeConfig, BaseSimContext, ChainSimulator, EnvelopeFeeInput, HpmInspector,
    OfflineWitnessDb, OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement,
    SimBackendDb, SimError, SimulationBlockMode, SimulationRequest, Simulator, WitnessMissPolicy,
    base_evm_factory, encode_placeholder_eip1559_envelope, is_supported_base_upgrade,
    resolve_base_spec,
};
use revm::DatabaseRef;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm_inspectors::access_list::AccessListInspector;

/// One hour after Denim activated on Base mainnet (`2026-11-05T19:00:00Z`).
const DENIM_PLUS_ONE_HOUR: u64 = BASE_DENIM_TIMESTAMP + 3_600;
/// A Base block number after Denim (only its ordering matters offline).
const DENIM_BLOCK: u64 = 64_000_000;

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
const B20_CREATOR: Address = address!("0x1111111111111111111111111111111111111111");
const B20_RECEIVER: Address = address!("0x2222222222222222222222222222222222222222");

/// Base B20 factory precompile (`B20FactoryStorage::ADDRESS` at the pinned base commit).
const B20_FACTORY: Address = address!("0xB20F000000000000000000000000000000000000");
/// Base activation registry precompile (`ActivationRegistryStorage::ADDRESS`).
const ACTIVATION_REGISTRY: Address = address!("0x8453000000000000000000000000000000000001");
/// Base policy registry precompile (`PolicyRegistryStorage::ADDRESS`).
const POLICY_REGISTRY: Address = address!("0x8453000000000000000000000000000000000002");
/// Code Base mainnet stores at a native precompile account (registries and B20 tokens alike).
const NATIVE_PRECOMPILE_CODE: [u8; 1] = [0xef];
/// The activation-gated features `base-anvil` marks active on a local Base node.
const ACTIVATION_FEATURES: [&str; 3] = [
    "base.b20_asset",
    "base.b20_stablecoin",
    "base.policy_registry",
];
/// `ActivationFeature::B20Asset.id()` at the pinned base commit.
const B20_ASSET_FEATURE_ID: B256 =
    b256!("0xcdcc772fe4cbdb1029f822861176d09e646db96723d4c1e82ddfdeb8163ef54c");
/// `IB20Factory.B20Variant.ASSET`; the ordinal is byte 10 of every token address it deploys.
const B20_VARIANT_ASSET: u8 = 0;
/// `B20AssetStorage::MAX_DECIMALS` at the pinned base commit.
const B20_ASSET_MAX_DECIMALS: u8 = 18;

const TX_GAS_LIMIT: u64 = 5_000_000;
const MAX_FEE_PER_GAS: u128 = 10_000_000;
const MAX_PRIORITY_FEE_PER_GAS: u128 = 1_000_000;
const MAX_CALL_FRAMES: usize = 64;

sol! {
    /// `IB20Factory.B20AssetCreateParams` (Beryl wire surface, unchanged through Denim).
    struct B20AssetCreateParams {
        uint8 version;
        string name;
        string symbol;
        address initialAdmin;
        uint8 decimals;
    }

    /// `IB20Factory.createB20`; `variant` is the `B20Variant` enum, which Solidity encodes as
    /// `uint8`.
    function createB20(uint8 variant, bytes32 salt, bytes calldata params, bytes[] calldata initCalls)
        external returns (address token);

    /// `IB20` calls these tests make.
    function decimals() external view returns (uint8);
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function mint(address to, uint256 amount) external;

    /// `IActivationRegistry` error raised while a feature flag is unset.
    error FeatureNotActivated(bytes32 feature);
}

type TestResult<T> = Result<T, String>;

/// The inspectors the pipeline's `execute_single_tx` attaches to every step.
type StepInspector = (HpmInspector, AccessListInspector);

/// A mirror of the EVM `execute_single_tx` builds for a Base step: the same factory, database
/// overlay type and inspector pair.
type SimBaseEvm = <BaseEvmFactory as EvmFactory>::Evm<CacheDB<SimBackendDb>, StepInspector>;

const fn denim_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number: DENIM_BLOCK,
        block_hash: B256::repeat_byte(0xD1),
        parent_hash: B256::repeat_byte(0xD0),
        state_root: B256::repeat_byte(0xD2),
        timestamp: DENIM_PLUS_ONE_HOUR,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0xD3)),
    }
}

fn denim_context() -> TestResult<BaseSimContext> {
    let header = denim_header();
    let chain_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
    )
    .map_err(|e| format!("Denim header must resolve: {e}"))?;
    match chain_sim {
        ChainSimulator::BaseMainnet(ctx) => Ok(ctx.with_prevrandao(B256::repeat_byte(0xD3))),
        ChainSimulator::EthereumMainnet(_) => {
            Err("a Base header built a Mainnet context".to_owned())
        }
    }
}

// ------------------------------------------------------------------ Denim resolution and refusal

fn test_registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::load_from_dir(&contracts_dir).expect("load workspace contracts manifest")
    })
}

fn transfer_mandate() -> TestResult<RiskMandate> {
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("health band: {e}"))?;
    Ok(RiskMandate {
        name: "denim-transfer-mandate".to_owned(),
        chains: BTreeSet::from([Chain::Base]),
        protocols: BTreeSet::from([ProtocolId::Weth]),
        max_slippage_bps: Bps::new(50).map_err(|e| format!("slippage bps: {e}"))?,
        max_drain_bps: Bps::new(1_000).map_err(|e| format!("drain bps: {e}"))?,
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

fn native_transfer_bundle(
    header: &SnapshotHeader,
    mandate: &RiskMandate,
    value: U256,
) -> LoweredBundle {
    let tx = RawCallTx {
        to: RECEIVER,
        value,
        call_data: bytes::Bytes::new(),
    };
    LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0x10)),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: RECEIVER,
        native_value: value,
        nonce: 0,
        max_fee_per_gas: MAX_FEE_PER_GAS,
        max_priority_fee_per_gas: MAX_PRIORITY_FEE_PER_GAS,
        gas_limit: 30_000,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: RECEIVER,
            value,
            nonce: 0,
            data: tx.call_data.clone(),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata { txs: vec![tx] },
    }
}

fn transfer_request(
    header: SnapshotHeader,
    mandate: RiskMandate,
    bundle: &LoweredBundle,
) -> SimulationRequest<'static> {
    SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0xDE)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: header.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
        mandate,
        base_currency: AssetId::native(Chain::Base),
        expected_execution_id: Some(bundle.compute_execution_id()),
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(test_registry()),
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::from([RECEIVER]),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: BTreeMap::from([(AssetId::native(Chain::Base), AssetBasePrice::one())]),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: MAX_CALL_FRAMES,
    }
}

#[test]
fn denim_resolves_one_hour_after_activation_and_certifies() {
    let ctx = denim_context().expect("Denim + 1 h is inside the supported ceiling");
    assert_eq!(
        ctx.spec_id.upgrade(),
        BaseUpgrade::Denim,
        "Denim + 1 h runs Denim rules"
    );
    assert_eq!(ctx.timestamp, DENIM_PLUS_ONE_HOUR);

    let header = denim_header();
    let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
    snapshot.insert_eoa(SENDER, U256::from(10u128.pow(18)), 0);
    snapshot.insert_eoa(RECEIVER, U256::from(7u64), 0);
    for vault in [
        COINBASE,
        BASE_FEE_VAULT,
        BASE_L1_FEE_VAULT,
        BASE_OPERATOR_FEE_VAULT,
    ] {
        snapshot.insert_empty_account(vault);
    }
    let simulator = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snapshot,
        WitnessMissPolicy::FailClosed,
    )));
    let mandate = transfer_mandate().expect("valid mandate");
    let value = U256::from(10u128.pow(16));
    let bundle = native_transfer_bundle(&header, &mandate, value);
    let request = transfer_request(header, mandate, &bundle);

    let output = simulator
        .simulate_bundle(&bundle, &request)
        .expect("a Denim block simulates under Base rules");
    assert!(output.report.success, "the Denim transfer must succeed");
    assert_eq!(output.report.gas_breakdown.tx_gas_used, 21_000);
    assert_ne!(
        output.report.gas_breakdown.l1_data_fee_wei, "0",
        "Denim keeps the Fjord L1 data fee"
    );
    let certificate = output
        .report
        .certificate
        .as_ref()
        .expect("a clean Denim simulation issues a SimulationCertificate");
    assert_eq!(certificate.block_ref, header.to_block_ref());
}

/// A Base header like [`denim_header`] at `timestamp`.
const fn base_header_at(timestamp: u64) -> SnapshotHeader {
    let mut header = denim_header();
    header.timestamp = timestamp;
    header
}

/// The offline simulator of the Denim transfer, pinned to `header`.
fn transfer_simulator(header: SnapshotHeader) -> Simulator {
    let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
    snapshot.insert_eoa(SENDER, U256::from(10u128.pow(18)), 0);
    snapshot.insert_eoa(RECEIVER, U256::from(7u64), 0);
    for vault in [
        COINBASE,
        BASE_FEE_VAULT,
        BASE_L1_FEE_VAULT,
        BASE_OPERATOR_FEE_VAULT,
    ] {
        snapshot.insert_empty_account(vault);
    }
    Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snapshot,
        WitnessMissPolicy::FailClosed,
    )))
}

/// Runs the Denim transfer at `header` under `enforcement` and `block_mode`, with the approval
/// expiring at the block time (so the certified window is the block alone).
fn run_transfer(
    header: SnapshotHeader,
    block_mode: SimulationBlockMode,
    enforcement: RegistryEnforcement,
) -> Result<hpm_sim::SimulationOutput, SimError> {
    let (_, timestamp, _) = block_mode.resolve_block_fields(&header);
    run_transfer_until(header, block_mode, enforcement, timestamp)
}

/// [`run_transfer`] with the approval expiring at `expires_at`.
fn run_transfer_until(
    header: SnapshotHeader,
    block_mode: SimulationBlockMode,
    enforcement: RegistryEnforcement,
    expires_at: u64,
) -> Result<hpm_sim::SimulationOutput, SimError> {
    let mandate = transfer_mandate().map_err(SimError::ContextMismatch)?;
    let mut bundle = native_transfer_bundle(&header, &mandate, U256::from(10u128.pow(16)));
    bundle.expires_at_unix_secs = expires_at;
    let mut request = transfer_request(header, mandate, &bundle);
    request.block_mode = block_mode;
    let (block_number, _, _) = block_mode.resolve_block_fields(&header);
    request.base_l1_fee_config = BaseL1FeeConfig::realistic_offline_post_jovian(block_number);
    request.registry_enforcement = enforcement;
    transfer_simulator(header).simulate_bundle(&bundle, &request)
}

/// The first L2 time the attested schedule read does not cover (design §5.9).
const ATTESTED_HORIZON: u64 = BASE_SCHEDULE_ATTESTED_TIMESTAMP + BASE_SCHEDULE_NOTICE_FLOOR_SECS;

/// Thirty days past the attested horizon: the pin still resolves Denim here, but no schedule
/// evidence covers it. Derived from the attestation, so a re-attestation moves it along.
const FAR_PAST_THE_EVIDENCE: u64 = ATTESTED_HORIZON + 30 * 86_400;

/// The horizon a refused certification reports, or `None` when it was not refused for want of
/// schedule evidence (`ScheduleUnverified` always carries one here: the attestation is valid).
const fn refused_horizon(result: &Result<hpm_sim::SimulationOutput, SimError>) -> Option<u64> {
    match result {
        Err(SimError::ScheduleUnverified {
            chain: Chain::Base,
            horizon,
            ..
        }) => *horizon,
        _ => None,
    }
}

#[test]
fn certifying_run_far_past_the_schedule_evidence_is_refused() {
    let header = base_header_at(FAR_PAST_THE_EVIDENCE);
    assert_eq!(
        resolve_base_spec(ChainUpgrades::mainnet(), FAR_PAST_THE_EVIDENCE)
            .map(BaseSpecId::upgrade)
            .ok(),
        Some(BaseUpgrade::Denim),
        "the pinned schedule alone still resolves Denim"
    );
    let refused = run_transfer(
        header,
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::RequireManifestForCertification,
    );
    assert_eq!(
        refused.as_ref().map_err(SimError::diag_code).err(),
        Some(DiagCode::E7001),
        "a certifying run with no schedule evidence for its block must be refused, got {:?}",
        refused
            .as_ref()
            .map(|output| output.report.certificate.is_some())
    );
    assert_eq!(refused_horizon(&refused), Some(ATTESTED_HORIZON));
    let dry_run = run_transfer(
        header,
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::AllowUnregisteredDryRun,
    )
    .expect("a dry run still simulates past the evidence");
    assert!(dry_run.report.success, "the dry-run transfer succeeds");
    assert!(
        dry_run.report.certificate.is_none(),
        "a dry run never certifies"
    );
}

#[test]
fn certifying_run_at_the_attested_horizon_is_refused() {
    let at_horizon = run_transfer(
        base_header_at(ATTESTED_HORIZON),
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::RequireManifestForCertification,
    );
    assert_eq!(refused_horizon(&at_horizon), Some(ATTESTED_HORIZON));
    assert_eq!(
        at_horizon.map_err(|err| err.diag_code()).err(),
        Some(DiagCode::E7001),
        "until E7103 exists (task 26.2) the refusal reports E7001"
    );

    let last_covered = run_transfer(
        base_header_at(ATTESTED_HORIZON - 1),
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::RequireManifestForCertification,
    )
    .expect("the last covered second certifies");
    assert!(
        last_covered.report.certificate.is_some(),
        "a clean run one second before the horizon, expiring then, issues a certificate"
    );

    let dry_run = run_transfer(
        base_header_at(ATTESTED_HORIZON),
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::AllowUnregisteredDryRun,
    )
    .expect("a dry run at the horizon still simulates");
    assert!(dry_run.report.success && dry_run.report.certificate.is_none());
}

#[test]
fn hypothetical_child_block_past_the_horizon_is_refused() {
    let header = base_header_at(ATTESTED_HORIZON - 2);
    let child = |next_timestamp| SimulationBlockMode::HypotheticalChildBlock {
        next_block_number: header.block_number + 1,
        next_timestamp,
        next_base_fee: None,
    };
    let refused = run_transfer(
        header,
        child(ATTESTED_HORIZON),
        RegistryEnforcement::RequireManifestForCertification,
    );
    assert_eq!(
        refused_horizon(&refused),
        Some(ATTESTED_HORIZON),
        "the child block's time, not the header's, is checked"
    );
    let covered = run_transfer(
        header,
        child(ATTESTED_HORIZON - 1),
        RegistryEnforcement::RequireManifestForCertification,
    )
    .expect("a child block before the horizon certifies");
    assert!(covered.report.certificate.is_some());
}

#[test]
fn certificate_whose_expiry_reaches_the_horizon_is_refused() {
    // Certification review I1: the wiring checked only the block time, so a block before the
    // horizon was certified however late its approval expired (probes P2 and P3: a pre-H block
    // with expiry H + 600, H + 30 days or `u64::MAX - 1`, and H - 1 with expiry H + 599), and
    // the certificate stayed signable after H.
    let early = base_header_at(BASE_SCHEDULE_ATTESTED_TIMESTAMP);
    let t = early.timestamp;
    for expires_at in [
        ATTESTED_HORIZON,
        ATTESTED_HORIZON + 600,
        ATTESTED_HORIZON + 30 * 86_400,
        u64::MAX - 1,
    ] {
        let refused = run_transfer_until(
            early,
            SimulationBlockMode::HistoricalReplay,
            RegistryEnforcement::RequireManifestForCertification,
            expires_at,
        );
        assert_eq!(
            refused_horizon(&refused),
            Some(ATTESTED_HORIZON),
            "expiry {expires_at} reaches the horizon"
        );
    }
    let late = run_transfer_until(
        base_header_at(ATTESTED_HORIZON - 1),
        SimulationBlockMode::HistoricalReplay,
        RegistryEnforcement::RequireManifestForCertification,
        ATTESTED_HORIZON + 599,
    );
    assert_eq!(refused_horizon(&late), Some(ATTESTED_HORIZON));

    // Probe P5: the windows v1 issues stay certifiable (the API's 120 s default, the CLI's
    // 600 s, an EOA's 30 min and a Safe's 24 h), and so does one ending one second before H.
    for expires_at in [
        t + 120,
        t + 600,
        t + 1_800,
        t + 86_400,
        ATTESTED_HORIZON - 1,
    ] {
        let certified = run_transfer_until(
            early,
            SimulationBlockMode::HistoricalReplay,
            RegistryEnforcement::RequireManifestForCertification,
            expires_at,
        )
        .expect("a window inside the evidence certifies");
        let certificate = certified.report.certificate.expect("a certificate");
        assert!(certificate.expires_at_unix_secs < ATTESTED_HORIZON);
    }
}

/// Base mainnet schedule with one extra upgrade activated at `at`, for upgrades `ChainUpgrades`
/// cannot schedule (Zenith is not on the execution ladder).
#[derive(Debug)]
struct MainnetPlus {
    mainnet: ChainUpgrades,
    extra: BaseUpgrade,
    at: u64,
}

impl EthereumHardforks for MainnetPlus {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.mainnet.ethereum_fork_activation(fork)
    }
}

impl Upgrades for MainnetPlus {
    fn fork_condition(&self, fork: BaseUpgrade) -> ForkCondition {
        if fork == self.extra {
            ForkCondition::Timestamp(self.at)
        } else {
            self.mainnet.fork_condition(fork)
        }
    }
}

#[test]
fn everest_zenith_and_unscheduled_upgrades_fail_closed() {
    let at = DENIM_PLUS_ONE_HOUR + 86_400;
    for extra in [BaseUpgrade::Everest, BaseUpgrade::Zenith] {
        assert!(
            !is_supported_base_upgrade(extra),
            "{extra:?} is above the ceiling"
        );
        let schedule = MainnetPlus {
            mainnet: ChainUpgrades::mainnet(),
            extra,
            at,
        };
        assert_eq!(
            resolve_base_spec(&schedule, at - 1)
                .map(BaseSpecId::upgrade)
                .ok(),
            Some(BaseUpgrade::Denim),
            "the second before {extra:?} still runs Denim"
        );
        let refused = resolve_base_spec(&schedule, at);
        assert!(
            matches!(
                refused,
                Err(SimError::UnsupportedFork { chain: Chain::Base, timestamp }) if timestamp == at
            ),
            "{extra:?} must fail closed, got {refused:?}"
        );
        // The spec delta (`revm-fork-verification`, "Unknown upgrade") wants `E7103` here. That
        // code does not exist yet (PR-12 adds it); remapping this refusal to it is planned work,
        // and must change this assertion when it lands.
        assert_eq!(
            refused.map_err(|err| err.diag_code()).err(),
            Some(DiagCode::E7001),
            "{extra:?}: an above-ceiling upgrade reports E7001 until E7103 exists"
        );
    }

    // Every upgrade the pinned mainnet schedule leaves unscheduled is refused, so a re-pin that
    // schedules one cannot be certified before the allowlist is extended on purpose.
    let mainnet = ChainUpgrades::mainnet();
    let unscheduled: Vec<BaseUpgrade> = BaseUpgrade::VARIANTS
        .iter()
        .copied()
        .filter(|upgrade| upgrade.is_execution() || *upgrade == BaseUpgrade::Zenith)
        .filter(|upgrade| mainnet.fork_condition(*upgrade) == ForkCondition::Never)
        .collect();
    assert!(
        unscheduled.contains(&BaseUpgrade::Everest),
        "Everest is unscheduled at the pinned base commit"
    );
    for upgrade in unscheduled {
        assert!(
            !is_supported_base_upgrade(upgrade),
            "unscheduled {upgrade:?} must fail closed"
        );
    }
}

// ------------------------------------------------------------------ B20 in-process

/// ERC-7201 slot of `features[feature]` in the activation registry, derived as `base-anvil`'s
/// `base_activation_seeds` derives it: `keccak256(feature_id ‖ root)` where `root` is the
/// ERC-7201 root of namespace `base.activation_registry`.
fn activation_feature_slot(feature: &str) -> TestResult<U256> {
    let namespace = U256::from_be_bytes(keccak256("base.activation_registry").0);
    let below = namespace
        .checked_sub(U256::from(1u8))
        .ok_or_else(|| "namespace hash is zero".to_owned())?;
    let root = U256::from_be_bytes(keccak256(below.to_be_bytes::<32>()).0) & !U256::from(0xffu8);
    let key = (keccak256(feature), B256::from(root.to_be_bytes::<32>())).abi_encode();
    Ok(U256::from_be_bytes(keccak256(key).0))
}

/// Whether the synthetic database marks the activation-gated features active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivationFlags {
    /// Seeded the way `base-anvil` seeds a local Base node.
    SeededAsBaseAnvil,
    /// Left unset: every gated precompile must refuse.
    Unset,
}

fn b20_database(flags: ActivationFlags) -> TestResult<CacheDB<SimBackendDb>> {
    let mut snapshot = OfflineWitnessSnapshot::pinned_to(denim_header());
    snapshot.insert_eoa(B20_CREATOR, U256::from(10u128.pow(20)), 0);
    // The registries hold `0xef` on mainnet (read at Base block 64,184,800); the factory holds
    // no code. An account the database reports as absent never reaches storage, so the registry
    // must exist for its flags to be read.
    for registry in [ACTIVATION_REGISTRY, POLICY_REGISTRY] {
        snapshot
            .try_insert_contract(registry, &NATIVE_PRECOMPILE_CODE, U256::ZERO, 0)
            .map_err(|e| format!("registry {registry}: {e}"))?;
    }
    if flags == ActivationFlags::SeededAsBaseAnvil {
        for feature in ACTIVATION_FEATURES {
            snapshot.insert_storage(
                ACTIVATION_REGISTRY,
                activation_feature_slot(feature)?,
                U256::from(1u8),
            );
        }
    }
    // A local Base node starts every other account empty, as `base-anvil` does without a fork.
    let db = OfflineWitnessDb::new(snapshot, WitnessMissPolicy::AllowEmptyAccountLookup);
    Ok(SimBackendDb::OfflineWitness(db).into_candidate_overlay())
}

/// Builds a mirror of the EVM `execute_single_tx` builds for a Denim step: the factory (equal to
/// the pipeline's `BaseEvmFactory::default()`), the context's env, the explicit L1 fee parameters
/// and the `(HpmInspector, AccessListInspector)` pair.
fn b20_evm(flags: ActivationFlags) -> TestResult<SimBaseEvm> {
    let ctx = denim_context()?;
    if ctx.spec_id.upgrade() != BaseUpgrade::Denim {
        return Err(format!(
            "expected Denim rules, got {:?}",
            ctx.spec_id.upgrade()
        ));
    }
    let mut evm = base_evm_factory().create_evm_with_inspector(
        b20_database(flags)?,
        ctx.build_evm_env(),
        (
            HpmInspector::new(MAX_CALL_FRAMES),
            AccessListInspector::default(),
        ),
    );
    if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
        evm.ctx_mut().chain = l1_info.as_ref().clone();
    }
    Ok(evm)
}

/// Outcome of one committed B20 step.
#[derive(Debug)]
enum StepOutcome {
    Returned { output: Bytes, gas_used: u64 },
    Reverted { output: Bytes },
}

/// Executes one call as the pipeline's `execute_single_tx` does: a Base transaction carrying an
/// EIP-1559 envelope for the L1 data fee. Its state is then committed to the overlay, as the
/// pipeline commits each step.
fn step(evm: &mut SimBaseEvm, nonce: u64, to: Address, input: Vec<u8>) -> TestResult<StepOutcome> {
    let input = Bytes::from(input);
    let tx_env = TxEnv::builder()
        .caller(B20_CREATOR)
        .kind(TxKind::Call(to))
        .data(input.clone())
        .gas_limit(TX_GAS_LIMIT)
        .max_fee_per_gas(MAX_FEE_PER_GAS)
        .gas_priority_fee(Some(MAX_PRIORITY_FEE_PER_GAS))
        .nonce(nonce)
        .chain_id(Some(Chain::Base.chain_id().0))
        .build()
        .map_err(|e| format!("tx env: {e:?}"))?;
    let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id: Chain::Base.chain_id().0,
        nonce,
        gas_limit: TX_GAS_LIMIT,
        max_fee_per_gas: MAX_FEE_PER_GAS,
        max_priority_fee_per_gas: MAX_PRIORITY_FEE_PER_GAS,
        to,
        value: U256::ZERO,
        input,
    });
    let base_tx = hpm_sim::chain_rules::build_base_transaction(tx_env, envelope)
        .map_err(|e| format!("base tx: {e}"))?;
    let result = evm
        .transact_commit(base_tx)
        .map_err(|e| format!("Base REVM error: {e}"))?;
    classify(result)
}

fn classify(result: ExecutionResult<BaseHaltReason>) -> TestResult<StepOutcome> {
    let gas_used = result.tx_gas_used();
    match result {
        ExecutionResult::Success {
            output: Output::Call(output),
            ..
        } => Ok(StepOutcome::Returned { output, gas_used }),
        ExecutionResult::Revert { output, .. } => Ok(StepOutcome::Reverted { output }),
        other => Err(format!("unexpected execution result: {other:?}")),
    }
}

fn returned(outcome: StepOutcome) -> TestResult<(Bytes, u64)> {
    match outcome {
        StepOutcome::Returned { output, gas_used } => Ok((output, gas_used)),
        StepOutcome::Reverted { output } => Err(format!("call reverted: 0x{output:x}")),
    }
}

fn read_u256(evm: &mut SimBaseEvm, nonce: u64, token: Address, input: Vec<u8>) -> TestResult<U256> {
    let (output, _) = returned(step(evm, nonce, token, input)?)?;
    U256::abi_decode(&output).map_err(|e| format!("decode uint256: {e}"))
}

/// Runtime code of `account` as committed to the overlay.
fn committed_code(evm: &SimBaseEvm, account: Address) -> TestResult<Bytes> {
    let db = evm.db();
    let info = db
        .basic_ref(account)
        .map_err(|e| format!("basic {account}: {e}"))?
        .ok_or_else(|| format!("{account} does not exist"))?;
    let code = match info.code {
        Some(code) => code,
        None => db
            .code_by_hash_ref(info.code_hash)
            .map_err(|e| format!("code {}: {e}", info.code_hash))?,
    };
    Ok(code.original_bytes())
}

fn create_b20_call(supply: U256) -> createB20Call {
    let params = B20AssetCreateParams {
        version: 1,
        name: "Probe Asset".to_owned(),
        symbol: "PRB".to_owned(),
        initialAdmin: B20_CREATOR,
        decimals: B20_ASSET_MAX_DECIMALS,
    };
    createB20Call {
        variant: B20_VARIANT_ASSET,
        salt: B256::repeat_byte(0x42),
        params: params.abi_encode().into(),
        initCalls: vec![
            mintCall {
                to: B20_CREATOR,
                amount: supply,
            }
            .abi_encode()
            .into(),
        ],
    }
}

#[test]
fn b20_create_transfer_and_balance_of_run_in_process_under_denim() {
    let mut evm = b20_evm(ActivationFlags::SeededAsBaseAnvil).expect("Denim B20 EVM");
    let supply = U256::from(10u64).pow(U256::from(24u8)); // 1,000,000 tokens of 18 decimals

    // 1. Create an asset token through the factory precompile, minting the supply in initCalls.
    let (output, create_gas) = step(
        &mut evm,
        0,
        B20_FACTORY,
        create_b20_call(supply).abi_encode(),
    )
    .and_then(returned)
    .expect("createB20 succeeds once the features are active");
    let token = createB20Call::abi_decode_returns(&output).expect("token address");
    assert_eq!(
        token.as_slice().first(),
        Some(&0xb2),
        "B20 tokens carry the 0xb2 prefix"
    );
    assert_eq!(
        committed_code(&evm, token).expect("token code").as_ref(),
        NATIVE_PRECOMPILE_CODE,
        "a B20 token's code is the single byte 0xef, as on mainnet"
    );

    // 2. Reads dispatched by the 0xb2 prefix lookup.
    let balance = read_u256(
        &mut evm,
        1,
        token,
        balanceOfCall {
            account: B20_CREATOR,
        }
        .abi_encode(),
    )
    .expect("balanceOf");
    let total_supply =
        read_u256(&mut evm, 2, token, totalSupplyCall {}.abi_encode()).expect("totalSupply");
    let (raw_decimals, _) = step(&mut evm, 3, token, decimalsCall {}.abi_encode())
        .and_then(returned)
        .expect("decimals");
    let decimals = decimalsCall::abi_decode_returns(&raw_decimals).expect("uint8 decimals");
    assert_eq!(balance, supply, "the creator holds the minted supply");
    assert_eq!(total_supply, supply);
    assert_eq!(decimals, B20_ASSET_MAX_DECIMALS);

    // 3. A state-changing transfer, then both balances again.
    let amount = U256::from(12_345u64);
    let (raw_ok, transfer_gas) = step(
        &mut evm,
        4,
        token,
        transferCall {
            to: B20_RECEIVER,
            amount,
        }
        .abi_encode(),
    )
    .and_then(returned)
    .expect("transfer succeeds");
    assert!(
        transferCall::abi_decode_returns(&raw_ok).expect("bool"),
        "transfer returns true"
    );
    let creator_after = read_u256(
        &mut evm,
        5,
        token,
        balanceOfCall {
            account: B20_CREATOR,
        }
        .abi_encode(),
    )
    .expect("creator balance after");
    let receiver_after = read_u256(
        &mut evm,
        6,
        token,
        balanceOfCall {
            account: B20_RECEIVER,
        }
        .abi_encode(),
    )
    .expect("receiver balance after");
    assert_eq!(receiver_after, amount);
    assert_eq!(Some(creator_after), supply.checked_sub(amount));

    // The same calls measured 252,941 and 54,758 gas in the D4 de-risk probe, on revm 42 with
    // base v1.5.6 and on revm 43 with base 990694f alike.
    assert_eq!(
        create_gas, 252_941,
        "createB20 gas drifted from the de-risk probe"
    );
    assert_eq!(
        transfer_gas, 54_758,
        "B20 transfer gas drifted from the de-risk probe"
    );

    // hpm-sim's inspector saw the precompile frames.
    let (hpm_inspector, _) = evm.inspector();
    let frames = hpm_inspector.frames();
    assert!(
        frames
            .iter()
            .any(|frame| frame.depth == 0 && frame.target == token && frame.succeeded),
        "HpmInspector records the top-level B20 call frames"
    );
}

#[test]
fn b20_factory_refuses_until_activation_flags_are_seeded() {
    let mut evm = b20_evm(ActivationFlags::Unset).expect("Denim B20 EVM");
    let supply = U256::from(1_000u64);
    let outcome = step(
        &mut evm,
        0,
        B20_FACTORY,
        create_b20_call(supply).abi_encode(),
    )
    .expect("the factory call executes");
    let revert = match outcome {
        StepOutcome::Reverted { output } => Some(output),
        StepOutcome::Returned { .. } => None,
    }
    .expect("createB20 must revert while the B20 asset feature is inactive");
    let error =
        FeatureNotActivated::abi_decode(&revert).expect("revert carries FeatureNotActivated");
    assert_eq!(error.feature, B20_ASSET_FEATURE_ID);
    assert_eq!(
        error.feature,
        keccak256("base.b20_asset"),
        "feature ids are keccak256 of their canonical names"
    );
}
