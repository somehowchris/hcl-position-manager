//! Reproducible Criterion benchmarks for `hpm-sim` on `evm2 1.0.0`:
//!
//! 1. `multi_tx_erc20_multicall_guard`: 3-tx sequential bundle executing compiled `MockERC20`
//!    mutations, `Multicall3` forwarding, real compiled `HpmPostConditionGuard.assertPostConditions`,
//!    pre/post ERC-20 `balanceOf`/`allowance` views, `HpmAccessListInspector`, and certificate hashing.
//! 2. `top_n_candidates_10x_shared_bytecode`: 10-candidate `simulate_candidates_with_tx_balance_ranges`
//!    over ONE shared `SimBackendDb` (shared `Arc<SimBytecode>` + SIMD `JumpTable`, zero-clone overlays,
//!    default `AccessListMode::Disabled`).
//! 3. `exex_cow_overlay_*`: 3-layer `ExEx` `CoW` stack (`L0 -> L1 derive_subblock_overlay -> L2`)
//!    measuring counterfactual replay (`< 2 ms` SLO), warm `static_view_call` (`< 100 µs` SLO),
//!    and combined counterfactual + view execution.
//! 4. `base_denim_b20_fallback_parity/*`: Base Denim `createB20` (`252,941` gas) + `transfer`
//!    (`54,758` gas) + B20 `static_view_call` timing through the quarantined Base B20 fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::io::Write as _;
use std::ops::Range;

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{EthereumTxEnvelope, SignableTransaction, TxEip1559, TxEip4844};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, address, keccak256,
};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, ChainSimulator, CoWStateDelta,
    DEFAULT_SIM_MEMORY_LIMIT_BYTES, Evm2ReplaySession, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, ReplayOptions,
    ReplayTxRequest, SimBackendDb, SimulationBlockMode, SimulationRequest, Simulator,
    TrackedAllowanceQuery, TrackedBalanceQuery, WitnessMissPolicy, derive_subblock_overlay,
    runtime_codehash,
};

/// Compiled Solidity runtime bytecode hex for `MockERC20.json` (`setBalance`, `balanceOf`,
/// `setAllowance`, `allowance`, `transferWithTax`).
const MOCK_ERC20_HEX: &str = "608060405234801561000f575f5ffd5b5060043610610055575f3560e01c80630b0a49c81461005957806370a082311461006e578063da46098c146100a8578063dd62ed3e146100e1578063e30443bc146100f4575b5f5ffd5b61006c6100673660046101f2565b61011d565b005b61009661007c366004610231565b6001600160a01b03165f9081526020819052604090205490565b60405190815260200160405180910390f35b61006c6100b6366004610251565b6001600160a01b039283165f9081526001602090815260408083209490951682529290925291902055565b6100966100ef36600461028b565b6101ab565b61006c6101023660046102bc565b6001600160a01b039091165f90815260208190526040902055565b5f61271061012b83856102f8565b610135919061030f565b9050825f5f876001600160a01b03166001600160a01b031681526020019081526020015f205f828254610168919061032e565b909155506101789050818461032e565b6001600160a01b0385165f908152602081905260408120805490919061019f908490610341565b90915550505050505050565b6001600160a01b038083165f908152600160209081526040808320938516835292905220545b92915050565b80356001600160a01b03811681146101ed575f5ffd5b919050565b5f5f5f5f60808587031215610205575f5ffd5b61020e856101d7565b935061021c602086016101d7565b93969395505050506040820135916060013590565b5f60208284031215610241575f5ffd5b61024a826101d7565b9392505050565b5f5f5f60608486031215610263575f5ffd5b61026c846101d7565b925061027a602085016101d7565b929592945050506040919091013590565b5f5f6040838503121561029c575f5ffd5b6102a5836101d7565b91506102b3602084016101d7565b90509250929050565b5f5f604083850312156102cd575f5ffd5b6102d6836101d7565b946020939093013593505050565b634e487b7160e01b5f52601160045260245ffd5b80820281158282048414176101d1576101d16102e4565b5f8261032957634e487b7160e01b5f52601260045260245ffd5b500490565b818103818111156101d1576101d16102e4565b808201808211156101d1576101d16102e456fea2646970667358221220809c8f2bc9cae59657b52512b70612a49700bd1486b8cf7e983dde963dbf50ee64736f6c63430008270033";

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
const MULTICALL3: Address = address!("0x4000000000000000000000000000000000000004");
const TOKEN: Address = address!("0x5000000000000000000000000000000000000005");
const ALT_RECEIVER: Address = address!("0x6000000000000000000000000000000000000006");
const GUARD: Address = address!("0x7000000000000000000000000000000000000007");

const B20_CREATOR: Address = address!("0x1111111111111111111111111111111111111111");
const B20_RECEIVER: Address = address!("0x2222222222222222222222222222222222222222");
const B20_FACTORY: Address = address!("0xB20F000000000000000000000000000000000000");
const ACTIVATION_REGISTRY: Address = address!("0x8453000000000000000000000000000000000001");
const POLICY_REGISTRY: Address = address!("0x8453000000000000000000000000000000000002");
const NATIVE_PRECOMPILE_CODE: [u8; 1] = [0xef];
const ACTIVATION_FEATURES: [&str; 3] = [
    "base.b20_asset",
    "base.b20_stablecoin",
    "base.policy_registry",
];
const B20_VARIANT_ASSET: u8 = 0;
const B20_ASSET_MAX_DECIMALS: u8 = 18;
const DENIM_BLOCK: u64 = 64_000_000;
const DENIM_PLUS_ONE_HOUR: u64 = BASE_DENIM_TIMESTAMP + 3_600;
const EXPECTED_B20_CREATE_GAS: u64 = 252_941;
const EXPECTED_B20_TRANSFER_GAS: u64 = 54_758;

sol! {
    function setBalance(address account, uint256 amount) external;
    function balanceOf(address account) external view returns (uint256);
    function transferWithTax(address from, address to, uint256 amount, uint256 taxBps) external;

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
    function assertPostConditions(PostConditionBundle calldata bundle) external view;

    struct B20AssetCreateParams {
        uint8 version;
        string name;
        string symbol;
        address initialAdmin;
        uint8 decimals;
    }
    function createB20(uint8 variant, bytes32 salt, bytes calldata params, bytes[] calldata initCalls)
        external returns (address token);
    function transfer(address to, uint256 amount) external returns (bool);
    function mint(address to, uint256 amount) external;
}

fn abort_with(msg: &str) -> ! {
    let _ = writeln!(
        std::io::stderr().lock(),
        "bench setup invariant failed: {msg}"
    );
    std::process::abort();
}

fn must_ok<T, E: core::fmt::Debug>(res: Result<T, E>) -> T {
    match res {
        Ok(val) => val,
        Err(err) => abort_with(&format!("{err:?}")),
    }
}

fn must_some<T>(opt: Option<T>) -> T {
    opt.unwrap_or_else(|| abort_with("unexpected None"))
}

fn mock_erc20_bytecode() -> Vec<u8> {
    must_ok(hex::decode(MOCK_ERC20_HEX))
}

const fn mainnet_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_800_000,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0xA9),
        state_root: B256::repeat_byte(0xAB),
        timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(50_000_000),
        prevrandao: Some(B256::repeat_byte(0x77)),
    }
}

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

fn bench_mandate(chain: Chain) -> RiskMandate {
    let health = must_ok(HealthBand::new(
        15_000,
        500,
        12_000,
        BorrowAuthority::Forbidden,
    ));
    RiskMandate {
        name: String::from("evm2-bench-mandate"),
        chains: BTreeSet::from([chain]),
        protocols: BTreeSet::from([ProtocolId::Weth]),
        max_slippage_bps: Bps::new(100).unwrap_or(Bps::ZERO),
        max_drain_bps: Bps::new(1_000).unwrap_or(Bps::ZERO),
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

/// Builds a minimal forwarding Multicall3 contract that calls `target` with `calldata` and reverts
/// if the subcall fails, otherwise returning empty `STOP`.
fn build_mc3_forwarder_bytecode(target: Address, calldata: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(calldata.len().saturating_add(96));
    for (idx, chunk) in calldata.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        code.push(0x7F); // PUSH32
        code.extend_from_slice(&word);
        let offset = must_ok(u16::try_from(idx.saturating_mul(32)));
        code.push(0x61); // PUSH2
        code.extend_from_slice(&offset.to_be_bytes());
        code.push(0x52); // MSTORE
    }
    let args_len = must_ok(u16::try_from(calldata.len())).to_be_bytes();
    code.extend_from_slice(&[
        0x60,
        0x00, // retSize
        0x60,
        0x00, // retOffset
        0x61,
        args_len[0],
        args_len[1], // argsSize
        0x60,
        0x00, // argsOffset
        0x60,
        0x00, // value
        0x73, // PUSH20 target
    ]);
    code.extend_from_slice(target.as_slice());
    code.extend_from_slice(&[
        0x5A, // GAS
        0xF1, // CALL
        0x61, 0x00, 0x00, // PUSH2 ok_pc (patched below)
        0x57, // JUMPI
        0x60, 0x00, 0x60, 0x00, 0xFD, // REVERT(0, 0)
    ]);
    let patch_pos = code.len().saturating_sub(8);
    let ok_pc = must_ok(u16::try_from(code.len()));
    if let Some(slot) = code.get_mut(patch_pos..patch_pos.saturating_add(2)) {
        slot.copy_from_slice(&ok_pc.to_be_bytes());
    }
    code.extend_from_slice(&[0x5B, 0x00]); // JUMPDEST; STOP
    code
}

fn build_multi_tx_raw_bundle(
    header: &SnapshotHeader,
    mandate: &RiskMandate,
    bundle_id: u32,
    txs: Vec<RawCallTx>,
    verified_codehashes: BTreeMap<Address, B256>,
    gas_limit: u64,
) -> LoweredBundle {
    let target_address = txs.first().map_or(TOKEN, |tx| tx.to);
    let transactions = txs
        .iter()
        .enumerate()
        .map(|(idx, tx)| SealedTxEnvelope {
            to: tx.to,
            value: tx.value,
            nonce: must_ok(u64::try_from(idx)),
            data: tx.call_data.clone(),
        })
        .collect();
    LoweredBundle {
        bundle_id,
        program_id: ProgramId(B256::repeat_byte(0x41)),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit,
        block_ref: header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp.saturating_add(600),
        transactions,
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata { txs },
    }
}

fn build_mainnet_erc20_request(
    header: SnapshotHeader,
    mandate: RiskMandate,
    allowed_recipients: BTreeSet<Address>,
    tracked_balances: Vec<TrackedBalanceQuery>,
    tracked_allowances: Vec<TrackedAllowanceQuery>,
) -> SimulationRequest<'static> {
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(
        AssetId::native(Chain::EthereumMainnet),
        AssetBasePrice::one(),
    );
    asset_prices.insert(
        AssetId::erc20(Chain::EthereumMainnet, TOKEN),
        AssetBasePrice::one(),
    );
    SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x51)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: header.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::native(Chain::EthereumMainnet),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances,
        tracked_allowances,
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 256,
    }
}

// ============================================================================
// Benchmark 1: multi_tx_erc20_multicall_guard (3-tx ERC-20 + Multicall3 + Guard)
// ============================================================================

fn build_guard_assert_calldata(
    header: &SnapshotHeader,
    guard_hash: B256,
    erc20_hash: B256,
) -> Vec<u8> {
    assertPostConditionsCall {
        bundle: PostConditionBundle {
            deadline: U256::from(header.timestamp.saturating_add(120)),
            codeChecks: vec![
                CodehashCheck {
                    target: GUARD,
                    expectedHash: guard_hash,
                },
                CodehashCheck {
                    target: TOKEN,
                    expectedHash: erc20_hash,
                },
            ],
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: vec![
                BalanceFloorCheck {
                    token: TOKEN,
                    account: RECEIVER,
                    minPostBal: U256::from(250_000u64),
                },
                BalanceFloorCheck {
                    token: TOKEN,
                    account: SENDER,
                    minPostBal: U256::from(750_000u64),
                },
            ],
            maxSpends: Vec::new(),
            balanceDeltas: Vec::new(),
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode()
}

fn build_multi_tx_guard_fixture() -> (Simulator, LoweredBundle, SimulationRequest<'static>) {
    let header = mainnet_header();
    let mandate = bench_mandate(Chain::EthereumMainnet);
    let erc20_code = mock_erc20_bytecode();
    let erc20_hash = runtime_codehash(&erc20_code);
    let guard_code = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let guard_hash = runtime_codehash(&guard_code);
    let guard_calldata = build_guard_assert_calldata(&header, guard_hash, erc20_hash);
    let mc3_code = build_mc3_forwarder_bytecode(GUARD, &guard_calldata);
    let mc3_hash = runtime_codehash(&mc3_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(RECEIVER, U256::ZERO, 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    snap.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap.insert_contract(MULTICALL3, &mc3_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let txs = vec![
        RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from(
                setBalanceCall {
                    account: SENDER,
                    amount: U256::from(1_000_000u64),
                }
                .abi_encode(),
            ),
        },
        RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from(
                transferWithTaxCall {
                    from: SENDER,
                    to: RECEIVER,
                    amount: U256::from(250_000u64),
                    taxBps: U256::ZERO,
                }
                .abi_encode(),
            ),
        },
        RawCallTx {
            to: MULTICALL3,
            value: U256::ZERO,
            call_data: Bytes::new(),
        },
    ];
    let mut pins = BTreeMap::new();
    pins.insert(TOKEN, erc20_hash);
    pins.insert(GUARD, guard_hash);
    pins.insert(MULTICALL3, mc3_hash);
    let bundle = build_multi_tx_raw_bundle(&header, &mandate, 101, txs, pins, 500_000);
    let req = build_mainnet_erc20_request(
        header,
        mandate,
        BTreeSet::from([TOKEN, MULTICALL3, GUARD, RECEIVER]),
        vec![
            TrackedBalanceQuery {
                account: SENDER,
                token: TOKEN,
            },
            TrackedBalanceQuery {
                account: RECEIVER,
                token: TOKEN,
            },
        ],
        vec![TrackedAllowanceQuery {
            owner: SENDER,
            spender: RECEIVER,
            token: TOKEN,
        }],
    );

    // Verify once before timing that all 3 txs, Multicall3->Guard, views, and access list succeed.
    let probe = must_ok(sim.simulate_bundle(&bundle, &req));
    if !probe.report.success {
        abort_with(&format!(
            "guard probe success: {:?}",
            probe.report.revert_reason
        ));
    }
    if !probe.report.risk_alerts.is_empty() {
        abort_with(&format!(
            "guard probe alerts: {:?}",
            probe.report.risk_alerts
        ));
    }
    if !probe
        .call_frames
        .iter()
        .any(|f| f.target == GUARD && f.committed && f.succeeded)
    {
        abort_with("guard frame executed");
    }
    if probe.access_list.0.is_empty() {
        abort_with("guard access list non-empty");
    }

    (sim, bundle, req)
}

// ============================================================================
// Benchmark 2: top_n_candidates_10x_shared_bytecode
// ============================================================================

fn build_top_10_candidates_fixture() -> (
    Simulator,
    Vec<LoweredBundle>,
    SimulationRequest<'static>,
    Range<usize>,
) {
    let header = mainnet_header();
    let mandate = bench_mandate(Chain::EthereumMainnet);
    let erc20_code = mock_erc20_bytecode();
    let erc20_hash = runtime_codehash(&erc20_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(RECEIVER, U256::ZERO, 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let mut bundles = Vec::with_capacity(10);
    for idx in 0_u32..10 {
        let transfer_amount = 100_000_u64.saturating_add(u64::from(idx).saturating_mul(10_000));
        let txs = vec![
            RawCallTx {
                to: TOKEN,
                value: U256::ZERO,
                call_data: Bytes::from(
                    setBalanceCall {
                        account: SENDER,
                        amount: U256::from(1_000_000u64),
                    }
                    .abi_encode(),
                ),
            },
            RawCallTx {
                to: TOKEN,
                value: U256::ZERO,
                call_data: Bytes::from(
                    transferWithTaxCall {
                        from: SENDER,
                        to: RECEIVER,
                        amount: U256::from(transfer_amount),
                        taxBps: U256::ZERO,
                    }
                    .abi_encode(),
                ),
            },
        ];
        let mut pins = BTreeMap::new();
        pins.insert(TOKEN, erc20_hash);
        bundles.push(build_multi_tx_raw_bundle(
            &header,
            &mandate,
            200_u32.saturating_add(idx),
            txs,
            pins,
            300_000,
        ));
    }

    let req = build_mainnet_erc20_request(
        header,
        mandate,
        BTreeSet::from([TOKEN, RECEIVER]),
        vec![
            TrackedBalanceQuery {
                account: SENDER,
                token: TOKEN,
            },
            TrackedBalanceQuery {
                account: RECEIVER,
                token: TOKEN,
            },
        ],
        Vec::new(),
    );
    let tx_range = 0..2;

    // Verify all 10 candidates succeed cleanly with AccessListMode::Disabled default.
    let probe = must_ok(sim.simulate_candidates_with_tx_balance_ranges(
        bundles.iter().map(|b| (b, &req, Some(&tx_range))),
    ));
    if probe.len() != 10 {
        abort_with("expected 10 candidate outputs");
    }
    for res in probe {
        let out = must_ok(res);
        if !out.report.success {
            abort_with("candidate failed");
        }
        if !out.access_list.0.is_empty() {
            abort_with("candidate access list not empty");
        }
    }

    (sim, bundles, req, tx_range)
}

// ============================================================================
// Benchmark 3: exex_cow_overlay_counterfactual_and_view (L0/L1/L2 + view SLOs)
// ============================================================================

fn encode_signed_eip1559_token_tx(input: Vec<u8>) -> (Address, AlloyBytes) {
    let tx = TxEip1559 {
        chain_id: Chain::EthereumMainnet.chain_id().0,
        nonce: 0,
        gas_limit: 200_000,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(TOKEN),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input: AlloyBytes::from(input),
    };
    let sig = Signature::new(U256::from(1u64), U256::from(1u64), false);
    let envelope = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(sig));
    let recovered = must_ok(envelope.recover_signer());
    (recovered, AlloyBytes::from(envelope.encoded_2718()))
}

struct ExExCowFixture {
    chain_sim: ChainSimulator,
    l0: SimBackendDb,
    l1: CoWStateDelta,
    l2: CoWStateDelta,
    cf_req: ReplayTxRequest,
    view_calldata: AlloyBytes,
}

fn build_exex_l0_and_l1(header: SnapshotHeader) -> (ChainSimulator, SimBackendDb, CoWStateDelta) {
    let (signer0, raw_tx0) = encode_signed_eip1559_token_tx(
        setBalanceCall {
            account: RECEIVER,
            amount: U256::from(1_000u64),
        }
        .abi_encode(),
    );
    let (signer1, raw_tx1) = encode_signed_eip1559_token_tx(
        transferWithTaxCall {
            from: RECEIVER,
            to: ALT_RECEIVER,
            amount: U256::from(250u64),
            taxBps: U256::ZERO,
        }
        .abi_encode(),
    );

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    for acct in [SENDER, signer0, signer1] {
        snap.insert_eoa(acct, U256::from(10_000_000_000_000_000_000u128), 0);
    }
    for acct in [RECEIVER, ALT_RECEIVER] {
        snap.insert_eoa(acct, U256::ZERO, 0);
    }
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &mock_erc20_bytecode(), U256::ZERO, 1);

    let l0 =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));
    let chain_sim = must_ok(ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    ))
    .with_prevrandao(header.prevrandao.unwrap_or(B256::ZERO));

    let l1 = must_ok(derive_subblock_overlay(
        &chain_sim,
        &l0,
        &[raw_tx0, raw_tx1],
        DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    ));
    (chain_sim, l0, l1)
}

fn build_exex_cow_fixture() -> ExExCowFixture {
    let (chain_sim, l0, l1) = build_exex_l0_and_l1(mainnet_header());

    // L2: pending mempool tx over L0 + L1 -> RECEIVER=650, ALT_RECEIVER=350, SENDER nonce=1.
    let mut l2_session = Evm2ReplaySession::with_layers(chain_sim.clone(), &l0, Some(&l1), None);
    let l2_req = ReplayTxRequest::eip1559_call(
        SENDER,
        TOKEN,
        U256::ZERO,
        AlloyBytes::from(
            transferWithTaxCall {
                from: RECEIVER,
                to: ALT_RECEIVER,
                amount: U256::from(100u64),
                taxBps: U256::ZERO,
            }
            .abi_encode(),
        ),
        0,
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    let l2_out = must_ok(l2_session.execute_tx(
        &l2_req,
        ReplayOptions::candidate_screening(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
    ));
    if !l2_out.is_success() {
        abort_with("L2 tx failed");
    }
    let l2 = l2_session.into_delta();

    let cf_req = ReplayTxRequest::eip1559_call(
        SENDER,
        TOKEN,
        U256::ZERO,
        AlloyBytes::from(
            transferWithTaxCall {
                from: RECEIVER,
                to: ALT_RECEIVER,
                amount: U256::from(50u64),
                taxBps: U256::ZERO,
            }
            .abi_encode(),
        ),
        1,
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    let view_calldata = AlloyBytes::from(balanceOfCall { account: RECEIVER }.abi_encode());

    // Sanity check the 3-layer session before timing.
    let mut probe = Evm2ReplaySession::with_layers(chain_sim.clone(), &l0, Some(&l1), Some(&l2));
    let cf_probe = must_ok(probe.execute_tx(
        &cf_req,
        ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
    ));
    if !cf_probe.is_success() || !probe.committed_delta().is_empty() {
        abort_with("counterfactual replay invariant failed");
    }
    let view_probe = must_ok(probe.static_view_call(TOKEN, view_calldata.clone()));
    let recv_bal = must_ok(balanceOfCall::abi_decode_returns(&view_probe.output));
    if recv_bal != U256::from(650u64) {
        abort_with("exex view balance != 650");
    }
    drop(probe);

    ExExCowFixture {
        chain_sim,
        l0,
        l1,
        l2,
        cf_req,
        view_calldata,
    }
}

// ============================================================================
// Benchmark 4: base_denim_b20_fallback_parity (createB20 / transfer timing)
// ============================================================================

fn activation_feature_slot(feature: &str) -> U256 {
    let namespace = U256::from_be_bytes(keccak256("base.activation_registry").0);
    let below = must_some(namespace.checked_sub(U256::from(1u8)));
    let root = U256::from_be_bytes(keccak256(below.to_be_bytes::<32>()).0) & !U256::from(0xffu8);
    let key = (keccak256(feature), B256::from(root.to_be_bytes::<32>())).abi_encode();
    U256::from_be_bytes(keccak256(key).0)
}

struct BaseDenimB20Fixture {
    chain_sim: ChainSimulator,
    backend: SimBackendDb,
    create_req: ReplayTxRequest,
    token: Address,
    created_overlay: CoWStateDelta,
    transfer_req: ReplayTxRequest,
    view_calldata: AlloyBytes,
}

fn build_b20_backend(header: SnapshotHeader) -> (ChainSimulator, SimBackendDb) {
    let chain_sim = must_ok(ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
    ))
    .with_prevrandao(header.prevrandao.unwrap_or(B256::ZERO));

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(B20_CREATOR, U256::from(10u128.pow(20)), 0);
    for acct in [
        COINBASE,
        BASE_FEE_VAULT,
        BASE_L1_FEE_VAULT,
        BASE_OPERATOR_FEE_VAULT,
    ] {
        snap.insert_empty_account(acct);
    }
    for registry in [ACTIVATION_REGISTRY, POLICY_REGISTRY] {
        must_ok(snap.try_insert_contract(registry, &NATIVE_PRECOMPILE_CODE, U256::ZERO, 0));
    }
    for feature in ACTIVATION_FEATURES {
        snap.insert_storage(
            ACTIVATION_REGISTRY,
            activation_feature_slot(feature),
            U256::from(1u8),
        );
    }
    let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    (chain_sim, backend)
}

fn build_base_denim_b20_fixture() -> BaseDenimB20Fixture {
    let (chain_sim, backend) = build_b20_backend(denim_header());

    let supply = U256::from(10u64).pow(U256::from(24u8));
    let create_params = B20AssetCreateParams {
        version: 1,
        name: String::from("Bench Asset"),
        symbol: String::from("BNC"),
        initialAdmin: B20_CREATOR,
        decimals: B20_ASSET_MAX_DECIMALS,
    };
    let create_calldata = AlloyBytes::from(
        createB20Call {
            variant: B20_VARIANT_ASSET,
            salt: B256::repeat_byte(0x42),
            params: create_params.abi_encode().into(),
            initCalls: vec![
                mintCall {
                    to: B20_CREATOR,
                    amount: supply,
                }
                .abi_encode()
                .into(),
            ],
        }
        .abi_encode(),
    );
    let create_req = ReplayTxRequest::eip1559_call(
        B20_CREATOR,
        B20_FACTORY,
        U256::ZERO,
        create_calldata,
        0,
        5_000_000,
        10_000_000,
        1_000_000,
    );

    // Run createB20 once to capture the deterministic token address and verify exact D4 gas parity.
    let mut setup_session = Evm2ReplaySession::new(chain_sim.clone(), &backend);
    let full_opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
    let create_out = must_ok(setup_session.execute_tx(&create_req, full_opts));
    if !create_out.is_success() || create_out.gas_used != EXPECTED_B20_CREATE_GAS {
        abort_with("b20 create gas parity failed");
    }
    let token = must_ok(createB20Call::abi_decode_returns(&create_out.output));
    let created_overlay = setup_session.into_delta();

    let transfer_amount = U256::from(12_345u64);
    let transfer_req = ReplayTxRequest::eip1559_call(
        B20_CREATOR,
        token,
        U256::ZERO,
        AlloyBytes::from(
            transferCall {
                to: B20_RECEIVER,
                amount: transfer_amount,
            }
            .abi_encode(),
        ),
        1,
        5_000_000,
        10_000_000,
        1_000_000,
    );
    let view_calldata = AlloyBytes::from(
        balanceOfCall {
            account: B20_RECEIVER,
        }
        .abi_encode(),
    );

    // Verify transfer gas parity and static_view_call parity before timing.
    let mut probe =
        Evm2ReplaySession::with_layers(chain_sim.clone(), &backend, Some(&created_overlay), None);
    let xfer_out = must_ok(probe.execute_tx(&transfer_req, full_opts));
    if !xfer_out.is_success() || xfer_out.gas_used != EXPECTED_B20_TRANSFER_GAS {
        abort_with("b20 transfer gas parity failed");
    }
    let view_out = must_ok(probe.static_view_call(token, view_calldata.clone()));
    let recv_bal = must_ok(balanceOfCall::abi_decode_returns(&view_out.output));
    if recv_bal != transfer_amount {
        abort_with("b20 static_view balance parity failed");
    }
    drop(probe);

    BaseDenimB20Fixture {
        chain_sim,
        backend,
        create_req,
        token,
        created_overlay,
        transfer_req,
        view_calldata,
    }
}

fn bench_evm2_simulation_suite(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_sim/evm2");

    // 1. multi_tx_erc20_multicall_guard (3-tx ERC-20 + Multicall3 + HpmPostConditionGuard)
    let (guard_sim, guard_bundle, guard_req) = build_multi_tx_guard_fixture();
    group.bench_function("multi_tx_erc20_multicall_guard", |b| {
        b.iter(|| guard_sim.simulate_bundle(black_box(&guard_bundle), black_box(&guard_req)));
    });

    // 2. top_n_candidates_10x_shared_bytecode (10 candidates, shared SimBackendDb, AccessListMode::Disabled)
    let (cand_sim, cand_bundles, cand_req, tx_range) = build_top_10_candidates_fixture();
    group.bench_function("top_n_candidates_10x_shared_bytecode", |b| {
        b.iter(|| {
            cand_sim.simulate_candidates_with_tx_balance_ranges(
                black_box(&cand_bundles)
                    .iter()
                    .map(|bundle| (bundle, black_box(&cand_req), Some(black_box(&tx_range)))),
            )
        });
    });

    // 3. exex_cow_overlay_counterfactual_and_view (L0/L1/L2 replay < 2 ms & view < 100 us SLOs)
    let exex = build_exex_cow_fixture();
    let cf_opts = ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

    group.bench_function("exex_cow_overlay_counterfactual_replay", |b| {
        let mut session = Evm2ReplaySession::with_layers(
            exex.chain_sim.clone(),
            &exex.l0,
            Some(&exex.l1),
            Some(&exex.l2),
        );
        b.iter(|| session.execute_tx(black_box(&exex.cf_req), black_box(cf_opts)));
    });

    group.bench_function("exex_cow_overlay_static_view", |b| {
        let mut session = Evm2ReplaySession::with_layers(
            exex.chain_sim.clone(),
            &exex.l0,
            Some(&exex.l1),
            Some(&exex.l2),
        );
        b.iter(|| {
            session.static_view_call(black_box(TOKEN), black_box(exex.view_calldata.clone()))
        });
    });

    group.bench_function("exex_cow_overlay_counterfactual_and_view", |b| {
        let mut session = Evm2ReplaySession::with_layers(
            exex.chain_sim.clone(),
            &exex.l0,
            Some(&exex.l1),
            Some(&exex.l2),
        );
        b.iter(|| {
            let outcome = session.execute_tx(black_box(&exex.cf_req), black_box(cf_opts));
            let view =
                session.static_view_call(black_box(TOKEN), black_box(exex.view_calldata.clone()));
            (outcome, view)
        });
    });

    // 4. base_denim_b20_fallback_parity (createB20 / transfer timing)
    let b20 = build_base_denim_b20_fixture();
    let full_opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
    let b20_cf_opts = ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

    group.bench_function("base_denim_b20_fallback_parity/create_and_transfer", |b| {
        b.iter(|| {
            let mut session = Evm2ReplaySession::new(b20.chain_sim.clone(), &b20.backend);
            let created = session.execute_tx(black_box(&b20.create_req), black_box(full_opts));
            let transferred =
                session.execute_tx(black_box(&b20.transfer_req), black_box(full_opts));
            let viewed = session
                .static_view_call(black_box(b20.token), black_box(b20.view_calldata.clone()));
            (created, transferred, viewed)
        });
    });

    group.bench_function("base_denim_b20_fallback_parity/transfer_only", |b| {
        let mut session = Evm2ReplaySession::with_layers(
            b20.chain_sim.clone(),
            &b20.backend,
            Some(&b20.created_overlay),
            None,
        );
        b.iter(|| session.execute_tx(black_box(&b20.transfer_req), black_box(b20_cf_opts)));
    });

    group.finish();
}

criterion_group!(benches, bench_evm2_simulation_suite);
criterion_main!(benches);
