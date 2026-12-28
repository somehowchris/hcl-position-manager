//! Base Denim rules and in-process B20 execution (design §5.9 SIM-01, owner decision D4).
//!
//! - Denim resolves one hour after its activation, and a Base simulation there certifies.
//! - Everest, Zenith and every upgrade the pinned mainnet schedule leaves unscheduled fail closed.
//! - B20 `createB20`, `transfer`, `balanceOf`, `totalSupply` and `decimals` run inside `hpm-sim`'s
//!   own engine-agnostic [`Evm2ReplaySession`] stack over a synthetic [`SimBackendDb`] whose
//!   activation flags are seeded the way `base-anvil` seeds them (`base_activation_seeds`), and
//!   are refused when the flags are absent. Every step preserves the exact gas measured by the D4
//!   de-risk probe (`252,941` for `createB20`, `54,758` for `transfer`). The B20 path through
//!   `Simulator::simulate_bundle` is proven on a fork by `hpm-fork-proofs`' `b20_read_parity`.

#![expect(
    clippy::expect_used,
    reason = "integration test fixtures assert their setup invariants with expect"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
use alloy_sol_types::{SolCall, SolError, SolValue, sol};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, DiagCode, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_registry::{ContractRegistry, ManifestFile};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseActivationCondition, BaseL1FeeConfig, BaseSimContext,
    BaseUpgradeId, BaseUpgradeSchedule, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    Evm2ReplaySession, OfflineWitnessDb, OfflineWitnessSnapshot, PostConditionEnforcement,
    RegistryEnforcement, ReplayOptions, ReplayTxOutcome, ReplayTxRequest, SimBackendDb, SimError,
    SimStateRead, SimulationBlockMode, SimulationRequest, Simulator, WitnessMissPolicy,
    is_supported_base_upgrade, resolve_base_upgrade,
};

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
        _ => Err("a Base header built a Mainnet context".to_owned()),
    }
}

// ------------------------------------------------------------------ Denim resolution and refusal

fn test_registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        // `transfer_request` executes a native ETH transfer between synthetic test EOAs (`SENDER`
        // -> `RECEIVER`); 0 workspace manifest contracts match, so an empty manifest preserves
        // exact `RequireManifestForCertification` & `SimulationCertificate` behavior without
        // reading and hashing 201 unrelated ABI JSON files.
        let manifest = ManifestFile {
            schema_version: "1.0.0".to_owned(),
            hash_algorithm: "sha256".to_owned(),
            codehash_algorithm: "keccak256".to_owned(),
            verification_policy: "rpc-only-codehash-plus-sourcify-abi".to_owned(),
            verified_blocks: BTreeMap::new(),
            standards: Vec::new(),
            contracts: Vec::new(),
        };
        ContractRegistry::from_manifest(Path::new("."), &manifest)
            .expect("build empty test contract registry")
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
        ctx.upgrade,
        BaseUpgradeId::Denim,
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

#[test]
fn everest_zenith_and_unscheduled_upgrades_fail_closed() {
    let at = DENIM_PLUS_ONE_HOUR + 86_400;
    for extra in [BaseUpgradeId::Everest, BaseUpgradeId::Zenith] {
        assert!(
            !is_supported_base_upgrade(extra),
            "{extra:?} is above the ceiling"
        );
        let schedule = BaseUpgradeSchedule::mainnet().with_activation_timestamp(extra, Some(at));
        assert_eq!(
            resolve_base_upgrade(&schedule, at - 1).ok(),
            Some(BaseUpgradeId::Denim),
            "the second before {extra:?} still runs Denim"
        );
        let refused = resolve_base_upgrade(&schedule, at);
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
    let mainnet = BaseUpgradeSchedule::mainnet();
    let unscheduled: Vec<BaseUpgradeId> = BaseUpgradeId::VARIANTS
        .iter()
        .copied()
        .filter(|upgrade| upgrade.is_execution() || *upgrade == BaseUpgradeId::Zenith)
        .filter(|upgrade| mainnet.activation(*upgrade) == BaseActivationCondition::Never)
        .collect();
    assert!(
        unscheduled.contains(&BaseUpgradeId::Everest),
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

fn b20_backend(flags: ActivationFlags) -> TestResult<SimBackendDb> {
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
    Ok(SimBackendDb::OfflineWitness(db))
}

/// Outcome of one committed B20 step.
#[derive(Debug)]
enum StepOutcome {
    Returned {
        output: Bytes,
        gas_used: u64,
        outcome: Box<ReplayTxOutcome>,
    },
    Reverted {
        output: Bytes,
    },
}

/// Executes one call through [`Evm2ReplaySession::execute_tx`]: a Base transaction carrying an
/// EIP-1559 envelope for the L1 data fee, transparently dispatched to the quarantined Base B20
/// fallback and committed to the session overlay.
fn step(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    nonce: u64,
    to: Address,
    input: Vec<u8>,
) -> TestResult<StepOutcome> {
    let req = ReplayTxRequest::eip1559_call(
        B20_CREATOR,
        to,
        U256::ZERO,
        Bytes::from(input),
        nonce,
        TX_GAS_LIMIT,
        MAX_FEE_PER_GAS,
        MAX_PRIORITY_FEE_PER_GAS,
    );
    let outcome = session
        .execute_tx(
            &req,
            ReplayOptions::full_certification(MAX_CALL_FRAMES, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
        )
        .map_err(|e| format!("Base replay error: {e}"))?;
    if outcome.is_success() {
        let output = outcome.output.clone();
        let gas_used = outcome.gas_used;
        Ok(StepOutcome::Returned {
            output,
            gas_used,
            outcome: Box::new(outcome),
        })
    } else if outcome.is_revert() {
        Ok(StepOutcome::Reverted {
            output: outcome.output,
        })
    } else {
        Err(format!(
            "unexpected execution result: {:?}",
            outcome.stop_reason
        ))
    }
}

fn returned(outcome: StepOutcome) -> TestResult<(Bytes, u64, Box<ReplayTxOutcome>)> {
    match outcome {
        StepOutcome::Returned {
            output,
            gas_used,
            outcome,
        } => Ok((output, gas_used, outcome)),
        StepOutcome::Reverted { output } => Err(format!("call reverted: 0x{output:x}")),
    }
}

fn read_u256(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    nonce: u64,
    token: Address,
    input: Vec<u8>,
) -> TestResult<U256> {
    let (output, _, _) = returned(step(session, nonce, token, input)?)?;
    U256::abi_decode(&output).map_err(|e| format!("decode uint256: {e}"))
}

/// Runtime code of `account` as committed to the session overlay.
fn committed_code(
    session: &Evm2ReplaySession<'_, SimBackendDb>,
    account: Address,
) -> TestResult<Bytes> {
    let view = session.state_view();
    let info = view
        .basic_account(account)
        .map_err(|e| format!("basic {account}: {e}"))?
        .ok_or_else(|| format!("{account} does not exist"))?;
    let code = match info.code {
        Some(code) => code,
        None => view
            .code_by_hash(info.code_hash)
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

fn assert_b20_static_view_balance(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    token: Address,
    account: Address,
    expected: U256,
) {
    let view_out = session
        .static_view_call(token, Bytes::from(balanceOfCall { account }.abi_encode()))
        .expect("B20 static_view_call balanceOf");
    let view_bal = U256::abi_decode(&view_out.output).expect("decode static_view uint256");
    assert_eq!(
        view_bal, expected,
        "static_view_call on B20 token matches committed balance"
    );
}

#[test]
fn b20_create_transfer_and_balance_of_run_in_process_under_denim() {
    let ctx = denim_context().expect("Denim context");
    assert_eq!(ctx.upgrade, BaseUpgradeId::Denim);
    let backend = b20_backend(ActivationFlags::SeededAsBaseAnvil).expect("Denim B20 DB");
    let mut session = Evm2ReplaySession::new(ChainSimulator::BaseMainnet(ctx), &backend);
    let supply = U256::from(10u64).pow(U256::from(24u8)); // 1,000,000 tokens of 18 decimals

    // 1. Create an asset token through the factory precompile, minting the supply in initCalls.
    let (output, create_gas, _) = step(
        &mut session,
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
        committed_code(&session, token)
            .expect("token code")
            .as_ref(),
        NATIVE_PRECOMPILE_CODE,
        "a B20 token's code is the single byte 0xef, as on mainnet"
    );

    // 2. Reads dispatched by the 0xb2 prefix lookup (both tx execution and static_view_call).
    let bal_call = balanceOfCall {
        account: B20_CREATOR,
    }
    .abi_encode();
    let balance = read_u256(&mut session, 1, token, bal_call.clone()).expect("balanceOf");
    let total_supply =
        read_u256(&mut session, 2, token, totalSupplyCall {}.abi_encode()).expect("totalSupply");
    let (raw_decimals, _, _) = step(&mut session, 3, token, decimalsCall {}.abi_encode())
        .and_then(returned)
        .expect("decimals");
    let decimals = decimalsCall::abi_decode_returns(&raw_decimals).expect("uint8 decimals");
    assert_eq!(balance, supply, "the creator holds the minted supply");
    assert_eq!(total_supply, supply);
    assert_eq!(decimals, B20_ASSET_MAX_DECIMALS);

    // 3. A state-changing transfer, then both balances again.
    let amount = U256::from(12_345u64);
    let (raw_ok, transfer_gas, transfer_outcome) = step(
        &mut session,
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
    let creator_after = read_u256(&mut session, 5, token, bal_call).expect("creator balance after");
    let receiver_after = read_u256(
        &mut session,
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
    assert_b20_static_view_balance(&mut session, token, B20_RECEIVER, amount);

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
    assert!(
        transfer_outcome
            .call_frames
            .iter()
            .any(|frame| frame.depth == 0 && frame.target == token && frame.succeeded),
        "HpmInspector records the top-level B20 call frames"
    );
}

#[test]
fn b20_factory_refuses_until_activation_flags_are_seeded() {
    let ctx = denim_context().expect("Denim context");
    let backend = b20_backend(ActivationFlags::Unset).expect("Denim B20 DB");
    let mut session = Evm2ReplaySession::new(ChainSimulator::BaseMainnet(ctx), &backend);
    let supply = U256::from(1_000u64);
    let outcome = step(
        &mut session,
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
