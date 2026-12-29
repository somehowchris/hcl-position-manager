//! Shared real `hpm-lowering` + `hpm-sim` (REVM 42) + compiled Solidity bytecode fixtures
//! for end-to-end `hpm-hcl -> hpm-flow -> hpm-lowering -> hpm-sim -> approval` tests (`B2`/`M7`).

#![expect(
    clippy::redundant_pub_crate,
    reason = "private integration-test fixture module uses pub(super) for workspace unreachable_pub"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use hpm_domain::{
    AssetId, AtomicBundle, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
    SimulationCertificate,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_execution_ir::{IrOp, NodeId, ProgramIr, ValueId};
use hpm_flow::FlowPlanOutput;
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BalanceFloorCheck, CallArg, CallArgRole, CallFailureMode,
    CallKind, CallerContextRequirement, CodehashCheck, LoweringCall, LoweringPolicy,
    LoweringRequest, PostConditionBundle, PostConditionGuardSpec, ReturnCaptureMode, SealedBundle,
    attach_sealed_to_atomic_bundle, build_post_condition_guard_spec, lower_bundle,
};
use hpm_registry::{ContractRegistry, ManifestFile};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot,
    PostConditionEnforcement, RegistryEnforcement, SimBackendDb, SimulationBlockMode,
    SimulationRequest, Simulator, WitnessMissPolicy, runtime_codehash,
};

/// Deployed immutable `HpmPostConditionGuard` test address.
pub(super) const GUARD_ADDR: Address = address!("9999999999999999999999999999999999999999");
/// Deployed real compiled Solidity `Multicall3` (`aggregate3` / `aggregate3Value`) test address
/// (distinct from mainnet manifest `0xcA11...CA11` so `ContractRegistry` manifest check passes).
pub(super) const MC3_STUB_ADDR: Address = address!("8000000000000000000000000000000000000008");
/// Deployed `TestActionReceiver` representing the on-chain swap router for compiled `IrOp::Swap`.
pub(super) const TEST_SWAP_ROUTER: Address = address!("6333333333333333333333333333333333333333");
/// Deployed `TestActionReceiver` representing the on-chain bridge spoke for compiled `IrOp::Bridge`.
pub(super) const TEST_BRIDGE_SPOKE: Address = address!("6444444444444444444444444444444444444444");
/// Default `TestActionReceiver` address for synthetic non-HCL DAG tests.
pub(super) const DEFAULT_ACTION_ADDR: Address =
    address!("7000000000000000000000000000000000000007");
/// 4-byte selector for `TestActionReceiver.dispatch(uint256)` (`0xf1389bae`).
pub(super) const DISPATCH_SELECTOR: [u8; 4] = [0xf1, 0x38, 0x9b, 0xae];
/// Block coinbase address seeded in `OfflineWitnessSnapshot`.
pub(super) const COINBASE: Address = address!("3333333333333333333333333333333333333333");

/// Compiled Solidity `0.8.28` (`cancun`, optimizer 200 runs) `Multicall3` runtime bytecode.
///
/// Implements exact `aggregate3(Call3[])` (`0x82ad56cb`) and `aggregate3Value(Call3Value[])`
/// (`0x174dea71`), genuinely ABI-decoding `tx.data` and executing every subcall target plus
/// `HpmPostConditionGuard` inside REVM 42.
pub(super) const REAL_MULTICALL3_HEX: &str = "608060405260043610610028575f3560e01c8063174dea711461002c57806382ad56cb14610055575b5f5ffd5b61003f61003a366004610406565b610068565b60405161004c9190610445565b60405180910390f35b61003f610063366004610406565b610248565b6060818067ffffffffffffffff811115610084576100846104e0565b6040519080825280602002602001820160405280156100c957816020015b604080518082019091525f8152606060208201528152602001906001900390816100a25790505b5091505f805b828110156101ec57368686838181106100ea576100ea6104f4565b90506020028101906100fc9190610508565b6040810135938401939091505f806101176020850185610526565b6001600160a01b03168361012e6060870187610553565b60405161013c929190610596565b5f6040518083038185875af1925050503d805f8114610176576040519150601f19603f3d011682016040523d82523d5f602084013e61017b565b606091505b50909250905061019160408501602086016105a5565b15801561019c575081155b156101a957805160208201fd5b60405180604001604052808315158152602001828152508886815181106101d2576101d26104f4565b6020026020010181905250846001019450505050506100cf565b508034146102405760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff811115610264576102646104e0565b6040519080825280602002602001820160405280156102a957816020015b604080518082019091525f8152606060208201528152602001906001900390816102825790505b5091505f5b8181101561024057368585838181106102c9576102c96104f4565b90506020028101906102db91906105c4565b90505f806102ec6020840184610526565b6001600160a01b03166103026040850185610553565b604051610310929190610596565b5f604051808303815f865af19150503d805f8114610349576040519150601f19603f3d011682016040523d82523d5f602084013e61034e565b606091505b50909250905061036460408401602085016105a5565b15801561036f575081155b1561037c57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103a5576103a56104f4565b60200260200101819052508360010193505050506102ae565b5f5f83601f8401126103ce575f5ffd5b50813567ffffffffffffffff8111156103e5575f5ffd5b6020830191508360208260051b85010111156103ff575f5ffd5b9250929050565b5f5f60208385031215610417575f5ffd5b823567ffffffffffffffff81111561042d575f5ffd5b610439858286016103be565b90969095509350505050565b5f602082016020835280845180835260408501915060408160051b8601019250602086015f5b828110156104d457603f198786030184528151805115158652602081015190506040602087015280518060408801528060208301606089015e5f606082890101526060601f19601f8301168801019650505060208201915060208401935060018101905061046b565b50929695505050505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261051c575f5ffd5b9190910192915050565b5f60208284031215610536575f5ffd5b81356001600160a01b038116811461054c575f5ffd5b9392505050565b5f5f8335601e19843603018112610568575f5ffd5b83018035915067ffffffffffffffff821115610582575f5ffd5b6020019150368190038213156103ff575f5ffd5b818382375f9101908152919050565b5f602082840312156105b5575f5ffd5b8135801515811461054c575f5ffd5b5f8235605e1983360301811261051c575f5ffdfea2646970667358221220b53e9c5e8ef0ebf782819a7fc98177b8a608de12108bf35fe88a8215204063d964736f6c634300081c0033";

/// Compiled Solidity `0.8.28` (`cancun`, optimizer 200 runs) runtime bytecode for
/// `TestActionReceiver` implementing `dispatch(uint256)` (`0xf1389bae`),
/// `join(uint256,uint256)` (`0x79e66b46`), state readers, and fallback storage mutation.
pub(super) const TEST_ACTION_RECEIVER_HEX: &str = "608060405260043610610048575f3560e01c80620d02cd1461006a5780634b28f9a21461009257806379e66b46146100a6578063abd1ccc1146100c5578063f1389bae146100f7575b5f805460019081018255805463ffffffff1916913560e081901c929092179055005b348015610075575f5ffd5b5061007f60025481565b6040519081526020015b60405180910390f35b34801561009d575f5ffd5b5061007f5f5481565b3480156100b1575f5ffd5b5061007f6100c036600461016a565b610137565b3480156100d0575f5ffd5b506001546100de9060e01b81565b6040516001600160e01b03199091168152602001610089565b348015610102575f5ffd5b5061007f61011136600461018a565b5f805460019081018255805463ffffffff1916913560e01c919091179055600281905590565b5f805460019081018255805463ffffffff1916823560e01c17905561015c82846101a1565b600281905590505b92915050565b5f5f6040838503121561017b575f5ffd5b50508035926020909101359150565b5f6020828403121561019a575f5ffd5b5035919050565b8082018082111561016457634e487b7160e01b5f52601160045260245ffdfea2646970667358221220241cec5965571f2beaeb3bbd5b34684c4defd8bdb165edc89d4e547d47c4c38364736f6c634300081c0033";

/// Compiled Solidity runtime bytecode hex for `MockERC20.json`.
pub(super) const MOCK_ERC20_HEX: &str = "608060405234801561000f575f5ffd5b5060043610610055575f3560e01c80630b0a49c81461005957806370a082311461006e578063da46098c146100a8578063dd62ed3e146100e1578063e30443bc146100f4575b5f5ffd5b61006c6100673660046101f2565b61011d565b005b61009661007c366004610231565b6001600160a01b03165f9081526020819052604090205490565b60405190815260200160405180910390f35b61006c6100b6366004610251565b6001600160a01b039283165f9081526001602090815260408083209490951682529290925291902055565b6100966100ef36600461028b565b6101ab565b61006c6101023660046102bc565b6001600160a01b039091165f90815260208190526040902055565b5f61271061012b83856102f8565b610135919061030f565b9050825f5f876001600160a01b03166001600160a01b031681526020019081526020015f205f828254610168919061032e565b909155506101789050818461032e565b6001600160a01b0385165f908152602081905260408120805490919061019f908490610341565b90915550505050505050565b6001600160a01b038083165f908152600160209081526040808320938516835292905220545b92915050565b80356001600160a01b03811681146101ed575f5ffd5b919050565b5f5f5f5f60808587031215610205575f5ffd5b61020e856101d7565b935061021c602086016101d7565b93969395505050506040820135916060013590565b5f60208284031215610241575f5ffd5b61024a826101d7565b9392505050565b5f5f5f60608486031215610263575f5ffd5b61026c846101d7565b925061027a602085016101d7565b929592945050506040919091013590565b5f5f6040838503121561029c575f5ffd5b6102a5836101d7565b91506102b3602084016101d7565b90509250929050565b5f5f604083850312156102cd575f5ffd5b6102d6836101d7565b946020939093013593505050565b634e487b7160e01b5f52601160045260245ffd5b80820281158282048414176101d1576101d16102e4565b5f8261032957634e487b7160e01b5f52601260045260245ffd5b500490565b818103818111156101d1576101d16102e4565b808201808211156101d1576101d16102e456fea2646970667358221220809c8f2bc9cae59657b52512b70612a49700bd1486b8cf7e983dde963dbf50ee64736f6c63430008270033";

pub(super) fn test_registry() -> Result<&'static ContractRegistry, String> {
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    let res = REGISTRY.get_or_init(|| {
        // Flow E2E REVM tests intentionally use synthetic contract addresses (`MC3_STUB_ADDR`,
        // `TEST_SWAP_ROUTER`, `TEST_BRIDGE_SPOKE`, `DEFAULT_ACTION_ADDR`, `GUARD_ADDR`) distinct
        // from mainnet/Base manifest entries (0 of 201 workspace manifest contracts match). An
        // empty manifest preserves exact `RequireManifestForCertification` and
        // `SimulationCertificate` behavior without parsing 201 unrelated ABI JSON files per
        // `nextest` process.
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
            .map_err(|e| format!("registry load: {e:?}"))
    });
    res.as_ref().map_err(Clone::clone)
}

pub(super) fn default_mandate() -> Result<RiskMandate, String> {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("{e:?}"))?;
    Ok(RiskMandate {
        name: "flow-e2e-mandate".to_owned(),
        chains,
        protocols,
        max_slippage_bps: Bps::new(50).map_err(|e| format!("{e:?}"))?,
        max_drain_bps: Bps::new(500).map_err(|e| format!("{e:?}"))?,
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

pub(super) const fn snapshot_header_for(chain: Chain) -> SnapshotHeader {
    match chain {
        Chain::Base => SnapshotHeader {
            chain: Chain::Base,
            block_number: 47_000_000,
            block_hash: B256::repeat_byte(0xBB),
            parent_hash: B256::repeat_byte(0xBA),
            state_root: B256::repeat_byte(0xBC),
            timestamp: BASE_BERYL_TIMESTAMP + 3_600,
            base_fee_per_gas: 5_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x88)),
        },
        _ => SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_800_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xA9),
            state_root: B256::repeat_byte(0xAB),
            timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(50_000_000),
            prevrandao: Some(B256::repeat_byte(0x77)),
        },
    }
}

pub(super) fn mapping_slot_address(key: Address, slot: u64) -> U256 {
    let mut preimage = [0u8; 64];
    if let Some(dst) = preimage.get_mut(12..32) {
        dst.copy_from_slice(key.as_slice());
    }
    if let Some(dst) = preimage.get_mut(56..64) {
        dst.copy_from_slice(&slot.to_be_bytes());
    }
    U256::from_be_bytes(keccak256(preimage).0)
}

fn decode_const_u256(canonical_bytes: &[u8]) -> Option<U256> {
    if canonical_bytes.len() == 33 && canonical_bytes.first().copied() == Some(2) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(canonical_bytes.get(1..33)?);
        return Some(U256::from_be_bytes(arr));
    }
    if canonical_bytes.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(canonical_bytes);
        return Some(U256::from_be_bytes(arr));
    }
    None
}

fn dispatch_call(target: Address, amount: U256) -> LoweringCall {
    LoweringCall {
        target,
        selector: Some(DISPATCH_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![CallArg::u256(
            amount,
            CallArgRole::BoundedAmount,
            ArgMutability::Pinned,
        )],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

/// Default single real `TestActionReceiver::dispatch(1)` call for synthetic non-HCL DAG tests.
pub(super) fn default_action_calls() -> (Vec<LoweringCall>, Vec<Address>) {
    (
        vec![dispatch_call(DEFAULT_ACTION_ADDR, U256::from(1u64))],
        vec![DEFAULT_ACTION_ADDR],
    )
}

/// Translates EVERY executable action node in `bundle.node_indices` directly from the compiled
/// HCL [`ProgramIr`] into concrete [`LoweringCall`]s (preserving compiled targets, selectors, and
/// concrete SSA amounts).
pub(super) fn build_lowering_calls_from_program_ir(
    ir: &ProgramIr,
    bundle: &AtomicBundle,
) -> Result<(Vec<LoweringCall>, Vec<Address>), String> {
    let mut val_map: BTreeMap<ValueId, U256> = BTreeMap::new();
    for node in ir.graph.nodes() {
        if let IrOp::ConstLiteral { canonical_bytes } = &node.op
            && let Some(v) = decode_const_u256(canonical_bytes)
            && let Some(&out_id) = node.outputs.first()
        {
            val_map.insert(out_id, v);
        }
    }
    for node in ir.graph.nodes() {
        if matches!(node.op, IrOp::Bridge { .. } | IrOp::Swap { .. })
            && let Some(amt) = node.inputs.iter().find_map(|id| val_map.get(id).copied())
        {
            for &out_id in &node.outputs {
                val_map.insert(out_id, amt);
            }
        }
    }

    let mut calls = Vec::new();
    let mut targets = BTreeSet::new();
    for idx in &bundle.node_indices {
        let node = ir
            .graph
            .get_node(NodeId(idx.0))
            .ok_or_else(|| format!("missing IR node {idx:?}"))?;
        let first_amt = node
            .inputs
            .iter()
            .find_map(|id| val_map.get(id).copied())
            .unwrap_or_else(|| U256::from(1u64));
        match &node.op {
            IrOp::ContractCall { target, selector } => {
                let args = node
                    .inputs
                    .iter()
                    .map(|id| {
                        CallArg::u256(
                            val_map.get(id).copied().unwrap_or_else(|| U256::from(1u64)),
                            CallArgRole::BoundedAmount,
                            ArgMutability::Pinned,
                        )
                    })
                    .collect();
                calls.push(LoweringCall {
                    target: *target,
                    selector: *selector,
                    raw_calldata_override: None,
                    call_kind: CallKind::Call,
                    native_value: U256::ZERO,
                    args,
                    return_mode: ReturnCaptureMode::Discard,
                    caller_context: CallerContextRequirement::ContextAgnostic,
                    failure_mode: CallFailureMode::MustSucceed,
                });
                targets.insert(*target);
            }
            IrOp::Swap { .. } => {
                calls.push(dispatch_call(TEST_SWAP_ROUTER, first_amt));
                targets.insert(TEST_SWAP_ROUTER);
            }
            IrOp::Bridge { .. } => {
                calls.push(dispatch_call(TEST_BRIDGE_SPOKE, first_amt));
                targets.insert(TEST_BRIDGE_SPOKE);
            }
            IrOp::Deposit { target, .. }
            | IrOp::Update { target, .. }
            | IrOp::Withdraw { target, .. }
            | IrOp::Claim { gauge: target, .. }
            | IrOp::Borrow { market: target, .. }
            | IrOp::Repay { market: target, .. } => {
                calls.push(dispatch_call(*target, first_amt));
                targets.insert(*target);
            }
            IrOp::ConstLiteral { .. }
            | IrOp::ParamHole { .. }
            | IrOp::CheckedMath { .. }
            | IrOp::OffchainRead { .. }
            | IrOp::Assert { .. } => {}
        }
    }
    if calls.is_empty() {
        return Err(format!(
            "bundle {} had zero translatable IR action calls",
            bundle.bundle_id
        ));
    }
    Ok((calls, targets.into_iter().collect()))
}

/// Real `hpm-lowering` + real `hpm-sim` (REVM 42) execution result for a planned `AtomicBundle`.
pub(super) struct RealSimulatedBundle {
    pub(super) sealed: SealedBundle,
    pub(super) certificate: SimulationCertificate,
    pub(super) expected_approval_digest: B256,
    pub(super) valid_now_secs: u64,
    pub(super) expires_at_unix_secs: u64,
    pub(super) executed_targets: BTreeSet<Address>,
}

/// Builds a default `assertPostConditions` guard spec for `bundle`.
pub(super) fn default_guard_spec(
    sender: Address,
    timestamp: u64,
    guard_hash: B256,
) -> PostConditionGuardSpec {
    let pc_bundle = PostConditionBundle {
        deadline: U256::from(timestamp.saturating_add(60)),
        codeChecks: vec![CodehashCheck {
            target: GUARD_ADDR,
            expectedHash: guard_hash,
        }],
        balanceFloors: vec![BalanceFloorCheck {
            token: Address::ZERO,
            account: sender,
            minPostBal: U256::from(1u64),
        }],
        ..PostConditionBundle::default()
    };
    build_post_condition_guard_spec(GUARD_ADDR, &pc_bundle)
}

fn build_witness_snapshot(
    sealed: &SealedBundle,
    hdr: SnapshotHeader,
    action_targets: &[Address],
    seeded_erc20: Option<(Address, Address, U256)>,
) -> Result<OfflineWitnessSnapshot, String> {
    let guard_code = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let mc3_code = hex::decode(REAL_MULTICALL3_HEX).map_err(|e| format!("{e:?}"))?;
    let action_code = hex::decode(TEST_ACTION_RECEIVER_HEX).map_err(|e| format!("{e:?}"))?;

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(
        sealed.bundle.sender,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap.insert_empty_account(COINBASE);
    if sealed.bundle.chain == Chain::Base {
        snap.insert_empty_account(BASE_FEE_VAULT);
        snap.insert_empty_account(BASE_L1_FEE_VAULT);
        snap.insert_empty_account(BASE_OPERATOR_FEE_VAULT);
    }
    for &target in action_targets {
        snap.insert_contract(target, &action_code, U256::ZERO, 1);
    }
    snap.insert_contract(GUARD_ADDR, &guard_code, U256::ZERO, 1);
    snap.insert_contract(sealed.bundle.executor, &mc3_code, U256::ZERO, 1);
    if let Some((tok_addr, holder, bal)) = seeded_erc20 {
        let erc20_code = hex::decode(MOCK_ERC20_HEX).map_err(|e| format!("{e:?}"))?;
        snap.insert_contract(tok_addr, &erc20_code, U256::ZERO, 1);
        snap.insert_storage(tok_addr, mapping_slot_address(holder, 0), bal);
    }
    Ok(snap)
}

fn simulate_sealed_in_revm(
    sealed: &SealedBundle,
    hdr: SnapshotHeader,
    mandate: RiskMandate,
    action_targets: &[Address],
    seeded_erc20: Option<(Address, Address, U256)>,
) -> Result<(SimulationCertificate, B256, BTreeSet<Address>), String> {
    let snap = build_witness_snapshot(sealed, hdr, action_targets, seeded_erc20)?;

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let base_l1_fee_config = if sealed.bundle.chain == Chain::Base {
        BaseL1FeeConfig::realistic_offline_post_jovian(hdr.block_number)
    } else {
        BaseL1FeeConfig::LoadFromPredeploy
    };
    let sim_req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x42)),
        header: hdr,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: hdr.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config,
        mandate,
        base_currency: AssetId::native(sealed.bundle.chain),
        expected_execution_id: Some(sealed.execution_id),
        postcondition_enforcement: PostConditionEnforcement::MandatoryForStateChanging,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(test_registry()?),
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 128,
    };
    let sim_out = sim
        .simulate_bundle(&sealed.bundle, &sim_req)
        .map_err(|e| format!("REVM simulate_bundle failed: {e:?}"))?;
    if !sim_out.report.success {
        return Err(format!(
            "REVM execution reverted: {:?}, alerts={:?}",
            sim_out.report.revert_reason, sim_out.report.risk_alerts
        ));
    }
    let executed_targets: BTreeSet<Address> = sim_out
        .call_frames
        .iter()
        .filter(|f| f.committed)
        .map(|f| f.target)
        .collect();
    for &target in action_targets {
        if !executed_targets.contains(&target) {
            return Err(format!(
                "real Multicall3 did not execute expected target {target}; frames={executed_targets:?}"
            ));
        }
    }
    if !executed_targets.contains(&GUARD_ADDR) {
        return Err("real Multicall3 did not execute HpmPostConditionGuard".to_owned());
    }
    let certificate = sim_out.report.certificate.ok_or_else(|| {
        format!(
            "REVM did not issue SimulationCertificate; alerts={:?}",
            sim_out.report.risk_alerts
        )
    })?;
    // Independently compute expected approval digest OUTSIDE `certificate.approval_digest` (B2)!
    let expected_approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        sealed.execution_id.0,
        &sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
        certificate.simulation_outcome_digest,
    );
    Ok((certificate, expected_approval_digest, executed_targets))
}

/// Lowers `bundle` via `hpm_lowering::lower_bundle` and simulates it in REVM 42 (`hpm_sim`).
///
/// Executes the exact sealed `tx.data` through real compiled `Multicall3` + `HpmPostConditionGuard`,
/// verifies every action target & guard executed, and computes `expected_approval_digest`.
pub(super) fn lower_and_simulate_bundle_in_revm(
    bundle: &mut AtomicBundle,
    program_id: ProgramId,
    calls: Vec<LoweringCall>,
    action_targets: &[Address],
    custom_guard: Option<PostConditionGuardSpec>,
    seeded_erc20: Option<(Address, Address, U256)>,
) -> Result<RealSimulatedBundle, String> {
    let mandate = default_mandate()?;
    let hdr = snapshot_header_for(bundle.chain);
    let expires_at_unix_secs = hdr.timestamp.saturating_add(600);
    let guard_code = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let mc3_code = hex::decode(REAL_MULTICALL3_HEX).map_err(|e| format!("{e:?}"))?;
    let action_code = hex::decode(TEST_ACTION_RECEIVER_HEX).map_err(|e| format!("{e:?}"))?;
    let guard_hash = runtime_codehash(&guard_code);
    let action_hash = runtime_codehash(&action_code);
    let guard_spec = custom_guard
        .unwrap_or_else(|| default_guard_spec(bundle.sender, hdr.timestamp, guard_hash));

    let mut pins = BTreeMap::new();
    for &target in action_targets {
        pins.insert(target, action_hash);
    }
    pins.insert(GUARD_ADDR, guard_hash);
    pins.insert(bundle.executor, runtime_codehash(&mc3_code));
    if let Some((tok_addr, _, _)) = seeded_erc20 {
        let erc20_code = hex::decode(MOCK_ERC20_HEX).map_err(|e| format!("{e:?}"))?;
        pins.insert(tok_addr, runtime_codehash(&erc20_code));
    }

    let req = LoweringRequest {
        bundle_id: bundle.bundle_id,
        program_id,
        wave: bundle.wave,
        required_boundaries: bundle.required_boundaries.clone(),
        chain: bundle.chain,
        target: ExecutionTarget::Multicall3,
        sender: bundle.sender,
        executor: bundle.executor,
        target_address: bundle.executor,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 1_500_000,
        block_ref: hdr.to_block_ref(),
        verified_codehashes: pins,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: Vec::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls,
        post_condition_guard: Some(guard_spec),
        makina: None,
    };
    let sealed = lower_bundle(&req, &LoweringPolicy::default())
        .map_err(|e| format!("lower_bundle failed: {e:?}"))?;
    attach_sealed_to_atomic_bundle(bundle, &sealed);
    let (certificate, expected_approval_digest, executed_targets) =
        simulate_sealed_in_revm(&sealed, hdr, mandate, action_targets, seeded_erc20)?;
    Ok(RealSimulatedBundle {
        sealed,
        certificate,
        expected_approval_digest,
        valid_now_secs: hdr.timestamp.saturating_add(10),
        expires_at_unix_secs,
        executed_targets,
    })
}

/// Lowers and REVM-simulates every planned `AtomicBundle` in `output` directly from the compiled
/// HCL [`ProgramIr`] (binding `output.program_id` and translating real IR actions).
pub(super) fn lower_and_simulate_program_bundles(
    ir: &ProgramIr,
    output: &mut FlowPlanOutput,
) -> Result<Vec<RealSimulatedBundle>, String> {
    let program_id = output.program_id;
    let mut sims = Vec::with_capacity(output.response.dag.atomic_bundles.len());
    for bundle in &mut output.response.dag.atomic_bundles {
        let (calls, targets) = build_lowering_calls_from_program_ir(ir, bundle)?;
        let sim =
            lower_and_simulate_bundle_in_revm(bundle, program_id, calls, &targets, None, None)?;
        output
            .response
            .simulations
            .push(hpm_domain::BundleSimulationRef {
                bundle_id: bundle.bundle_id,
                execution_id: sim.sealed.execution_id.0,
                passed: true,
            });
        sims.push(sim);
    }
    Ok(sims)
}

/// Lowers and REVM-simulates every planned `AtomicBundle` in a synthetic (non-HCL) `output`,
/// binding `output.program_id` and executing real compiled `Multicall3` + `TestActionReceiver`.
pub(super) fn lower_and_simulate_synthetic_plan_bundles(
    output: &mut FlowPlanOutput,
) -> Result<Vec<RealSimulatedBundle>, String> {
    let program_id = output.program_id;
    let mut sims = Vec::with_capacity(output.response.dag.atomic_bundles.len());
    for bundle in &mut output.response.dag.atomic_bundles {
        let (calls, targets) = default_action_calls();
        let sim =
            lower_and_simulate_bundle_in_revm(bundle, program_id, calls, &targets, None, None)?;
        output
            .response
            .simulations
            .push(hpm_domain::BundleSimulationRef {
                bundle_id: bundle.bundle_id,
                execution_id: sim.sealed.execution_id.0,
                passed: true,
            });
        sims.push(sim);
    }
    Ok(sims)
}

/// Clones `bundle` and flips 1 bit in its first sealed transaction calldata (`FC-01`/`B2`).
pub(super) fn clone_with_flipped_tx_byte(
    bundle: &hpm_execution_ir::LoweredBundle,
) -> hpm_execution_ir::LoweredBundle {
    let mut tampered = bundle.clone();
    if let Some(tx) = tampered.transactions.first_mut() {
        let mut raw = tx.data.to_vec();
        if let Some(last) = raw.last_mut() {
            *last ^= 0x01;
        }
        tx.data = bytes::Bytes::from(raw);
    }
    tampered
}

/// Builds `VerifiedBundleAttestation` slices referencing `sims`.
pub(super) fn attestations_for(
    sims: &[RealSimulatedBundle],
) -> Vec<hpm_flow::VerifiedBundleAttestation<'_>> {
    sims.iter()
        .map(|s| hpm_flow::VerifiedBundleAttestation {
            lowered_bundle: &s.sealed.bundle,
            expected_approval_digest: s.expected_approval_digest,
            certificate: &s.certificate,
        })
        .collect()
}
