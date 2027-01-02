//! Concrete `CompiledProgram` -> `LoweringRequest` + `HpmPostConditionGuard` + local REVM 43
//! simulation bridge (`SPEC-02 §3`, `SPEC-03`, `FC-01`, `FC-10`).
//!
//! Supports BOTH:
//! - Live EIP-1898 fork simulation (`SimBackendDb::ErpcFork`) when `--rpc-url` / `--live-fork` is
//!   supplied.
//! - Deterministic local offline REVM 43 witness simulation (`SimBackendDb::OfflineWitness`) loaded
//!   from real Solc-compiled `HpmPostConditionGuard`, `Multicall3`, and `WETH9` runtime bytecode so
//!   `hpm simulate <FILE>` and `hpm execute <FILE> --unsigned-out` run genuine local REVM 43
//!   certification with zero external dependencies!

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address, keccak256};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_flow::FlowPlanOutput;
use hpm_hcl::{CompiledCallArgValue, CompiledProgram};
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, CodehashCheck, LoweringCall, LoweringRequest, PostConditionBundle,
    ReturnCaptureMode, SafeErc20ReturnPolicy, build_post_condition_guard_spec,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::SnapshotHeader;
use hpm_runtime::{
    HpmRuntime, LowerAndSimulateOutput, LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput,
    RuntimeConfig,
};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BaseL1FeeConfig,
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationBlockMode, TrackedBalanceQuery, WitnessMissPolicy,
};

use crate::error::CliError;
use crate::rpc_bridge::{ManagedErpcClient, connect_chain_rpc, connect_chain_rpc_relayed};
use crate::workspace::{
    ARBITRUM_WETH, BASE_WETH, MAINNET_WETH, ResolvedBaseCurrency, canonical_weth_for_chain,
};

/// Returns the canonical wrapped-native WETH9 contract address for `chain`.
#[must_use]
pub const fn weth_for_chain(chain: Chain) -> Address {
    canonical_weth_for_chain(chain)
}

/// Canonical Multicall3 deployment address across Mainnet & Base.
pub const CANONICAL_MULTICALL3: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
/// Deterministic local `HpmPostConditionGuard` witness address for offline REVM 43 certification.
pub const OFFLINE_GUARD_ADDRESS: Address = address!("0x4444444444444444444444444444444444444444");
/// Default placeholder sender EOA used when a strategy omits `workspace.owner`.
pub const DEFAULT_PREVIEW_SENDER: Address = address!("0x1111111111111111111111111111111111111111");

/// Compiled runtime bytecode hex for standard `Multicall3`.
const MULTICALL3_RUNTIME_HEX: &str = "608060405260043610610033575f3560e01c8063174dea71146100375780634d2301cc1461006057806382ad56cb14610095575b5f80fd5b61004a610045366004610446565b6100a8565b6040516100579190610485565b60405180910390f35b34801561006b575f80fd5b5061008761007a366004610531565b6001600160a01b03163190565b604051908152602001610057565b61004a6100a3366004610446565b610288565b60605f828067ffffffffffffffff8111156100c5576100c561055e565b60405190808252806020026020018201604052801561010a57816020015b604080518082019091525f8152606060208201528152602001906001900390816100e35790505b5092505f5b8181101561022c573686868381811061012a5761012a610572565b905060200281019061013c9190610586565b6040810135948501949091505f806101576020850185610531565b6001600160a01b03168361016e60608701876105a4565b60405161017c9291906105e7565b5f6040518083038185875af1925050503d805f81146101b6576040519150601f19603f3d011682016040523d82523d5f602084013e6101bb565b606091505b5090925090506101d160408501602086016105f6565b1580156101dc575081155b156101e957805160208201fd5b604051806040016040528083151581526020018281525088868151811061021257610212610572565b60200260200101819052508460010194505050505061010f565b508134146102805760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff8111156102a4576102a461055e565b6040519080825280602002602001820160405280156102e957816020015b604080518082019091525f8152606060208201528152602001906001900390816102c25790505b5091505f5b81811015610280573685858381811061030957610309610572565b905060200281019061031b9190610615565b90505f8061032c6020840184610531565b6001600160a01b031661034260408501856105a4565b6040516103509291906105e7565b5f604051808303815f865af19150503d805f8114610389576040519150601f19603f3d011682016040523d82523d5f602084013e61038e565b606091505b5090925090506103a460408401602085016105f6565b1580156103af575081155b156103bc57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103e5576103e5610572565b60200260200101819052508360010193505050506102ee565b5f8083601f84011261040e575f80fd5b50813567ffffffffffffffff811115610425575f80fd5b6020830191508360208260051b850101111561043f575f80fd5b9250929050565b5f8060208385031215610457575f80fd5b823567ffffffffffffffff81111561046d575f80fd5b610479858286016103fe565b90969095509350505050565b5f60208083018184528085518083526040925060408601915060408160051b8701018488015f5b8381101561052357888303603f19018552815180511515845287015187840187905280518785018190525f5b818110156104f4578281018a01518682016060015289016104d8565b505f85820160609081019190915296890196601f909101601f19169094019093019250908601906001016104ac565b509098975050505050505050565b5f60208284031215610541575f80fd5b81356001600160a01b0381168114610557575f80fd5b9392505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261059a575f80fd5b9190910192915050565b5f808335601e198436030181126105b9575f80fd5b83018035915067ffffffffffffffff8211156105d3575f80fd5b60200191503681900382131561043f575f80fd5b818382375f9101908152919050565b5f60208284031215610606575f80fd5b81358015158114610557575f80fd5b5f8235605e1983360301811261059a575f80fdfea2646970667358221220880ab64ae54a3b6fd3b6834c95034089f28135202cca1e76d809086240921d5864736f6c63430008180033";

/// Compiled runtime bytecode hex for standard `WETH9`.
const WETH9_RUNTIME_HEX: &str = "60806040526004361061009d575f3560e01c8063313ce56711610062578063313ce5671461018757806370a08231146101ad57806395d89b41146101d8578063a9059cbb14610207578063d0e30db014610226578063dd62ed3e1461022e575f80fd5b806306fdde03146100b0578063095ea7b3146100fe57806318160ddd1461012d57806323b872dd146101495780632e1a7d4d14610168575f80fd5b366100ac576100aa610264565b005b5f80fd5b3480156100bb575f80fd5b506100e86040518060400160405280600d81526020016c2bb930b83832b21022ba3432b960991b81525081565b6040516100f5919061075b565b60405180910390f35b348015610109575f80fd5b5061011d6101183660046107c2565b6102f5565b60405190151581526020016100f5565b348015610138575f80fd5b50475b6040519081526020016100f5565b348015610154575f80fd5b5061011d6101633660046107ea565b610361565b348015610173575f80fd5b506100aa610182366004610823565b6105c2565b348015610192575f80fd5b5061019b601281565b60405160ff90911681526020016100f5565b3480156101b8575f80fd5b5061013b6101c736600461083a565b5f6020819052908152604090205481565b3480156101e3575f80fd5b506100e8604051806040016040528060048152602001630ae8aa8960e31b81525081565b348015610212575f80fd5b5061011d6102213660046107c2565b610748565b6100aa610264565b348015610239575f80fd5b5061013b610248366004610853565b600160209081525f928352604080842090915290825290205481565b335f9081526020819052604081208054349290610282908490610898565b909155505060405134815233907fe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c9060200160405180910390a260405134815233905f907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a3565b335f8181526001602090815260408083206001600160a01b038716808552925280832085905551919290917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9259061034f9086815260200190565b60405180910390a35060015b92915050565b6001600160a01b0383165f908152602081905260408120548211156103cd5760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064015b60405180910390fd5b6001600160a01b038416331480159061040957506001600160a01b0384165f9081526001602090815260408083203384529091529020545f1914155b15610511576001600160a01b0384165f9081526001602090815260408083203384529091529020548211156104805760405162461bcd60e51b815260206004820152601c60248201527f574554483a20696e73756666696369656e7420616c6c6f77616e63650000000060448201526064016103c4565b6001600160a01b0384165f908152600160209081526040808320338452909152812080548492906104b29084906108ab565b90915550506001600160a01b0384165f81815260016020908152604080832033808552908352928190205490519081529192917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925910160405180910390a35b6001600160a01b0384165f90815260208190526040812080548492906105389084906108ab565b90915550506001600160a01b0383165f9081526020819052604081208054849290610564908490610898565b92505081905550826001600160a01b0316846001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516105b091815260200190565b60405180910390a35060019392505050565b335f908152602081905260409020548111156106205760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064016103c4565b335f908152602081905260408120805483929061063e9084906108ab565b909155505060405181815233907f7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b659060200160405180910390a26040518181525f9033907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a36040515f90339083908381818185875af1925050503d805f81146106ee576040519150601f19603f3d011682016040523d82523d5f602084013e6106f3565b606091505b50509050806107445760405162461bcd60e51b815260206004820152601960248201527f574554483a20455448207472616e73666572206661696c65640000000000000060448201526064016103c4565b5050565b5f610754338484610361565b9392505050565b5f602080835283518060208501525f5b818110156107875785810183015185820160400152820161076b565b505f604082860101526040601f19601f8301168501019250505092915050565b80356001600160a01b03811681146107bd575f80fd5b919050565b5f80604083850312156107d3575f80fd5b6107dc836107a7565b946020939093013593505050565b5f805f606084860312156107fc575f80fd5b610805846107a7565b9250610813602085016107a7565b9150604084013590509250925092565b5f60208284031215610833575f80fd5b5035919050565b5f6020828403121561084a575f80fd5b610754826107a7565b5f8060408385031215610864575f80fd5b61086d836107a7565b915061087b602084016107a7565b90509250929050565b634e487b7160e01b5f52601160045260245ffd5b8082018082111561035b5761035b610884565b8181038181111561035b5761035b61088456fea2646970667358221220b50f36e54788d1d88fa2bb143e3a19dfadc406c4a893f51dcc33c63530cc701c64736f6c63430008180033";

struct CachedEmbeddedWitnessBytecodes {
    multicall3: Vec<u8>,
    weth9: Vec<u8>,
    multicall3_hash: B256,
    weth9_hash: B256,
}

static CACHED_EMBEDDED_WITNESS_BYTECODES: std::sync::LazyLock<
    Result<CachedEmbeddedWitnessBytecodes, String>,
> = std::sync::LazyLock::new(|| {
    let multicall3 = decode_hex_bytes(MULTICALL3_RUNTIME_HEX)
        .map_err(|err| format!("failed decoding embedded Multicall3 bytecode: {err}"))?;
    let weth9 = decode_hex_bytes(WETH9_RUNTIME_HEX)
        .map_err(|err| format!("failed decoding embedded WETH9 bytecode: {err}"))?;
    let multicall3_hash = keccak256(&multicall3);
    let weth9_hash = keccak256(&weth9);
    Ok(CachedEmbeddedWitnessBytecodes {
        multicall3,
        weth9,
        multicall3_hash,
        weth9_hash,
    })
});

fn cached_embedded_witness_bytecodes() -> Result<&'static CachedEmbeddedWitnessBytecodes, CliError>
{
    CACHED_EMBEDDED_WITNESS_BYTECODES
        .as_ref()
        .map_err(|detail| CliError::Codec {
            detail: String::from(detail.as_str()),
        })
}

fn cached_embedded_witness_codehash(bytes: &[u8]) -> B256 {
    if let Ok(cached) = CACHED_EMBEDDED_WITNESS_BYTECODES.as_ref() {
        if std::ptr::eq(bytes, cached.multicall3.as_slice()) {
            return cached.multicall3_hash;
        }
        if std::ptr::eq(bytes, cached.weth9.as_slice()) {
            return cached.weth9_hash;
        }
    }
    keccak256(bytes)
}

/// Execution backend provenance of a simulated strategy bundle (`FC-01`, `FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed simulation backend provenance preventing silent offline-to-live confusion"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationMode {
    /// Live EIP-1898 RPC fork simulation (`SimBackendDb::ErpcFork`) against pinned onchain state.
    LiveFork,
    /// Deterministic local offline witness simulation (NEVER permitted for `--keystore` live broadcast!).
    OfflineWitness,
}

/// Onchain verification status of the terminal `HpmPostConditionGuard` contract (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed guard verification status avoiding extra boolean fields on JSON structs"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardVerificationStatus {
    /// Guard bytecode fetched live from the pinned block and verified equal to
    /// `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`.
    VerifiedOnchain,
    /// Guard deployed only inside local `OfflineWitnessDb` (NOT verified onchain).
    OfflineWitnessOnly,
}

/// `FC-01` / `FC-10` verdict on whether a simulation's provenance permits `--keystore` signing and
/// live broadcast.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant FC-01/FC-10 live broadcast verdict"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveBroadcastVerdict {
    /// Live RPC fork simulation with the `HpmPostConditionGuard` verified onchain at the pinned
    /// block.
    Permitted,
    /// Offline-witness simulation and/or a guard not verified onchain: `--keystore` is refused.
    Refused,
}

impl LiveBroadcastVerdict {
    /// The one `FC-01` / `FC-10` rule, shared by the `hpm execute --keystore` gate and the safety
    /// screen so the two cannot disagree: only a live fork simulation whose guard was verified
    /// onchain may be signed and broadcast.
    #[must_use]
    pub const fn for_provenance(
        simulation_mode: SimulationMode,
        guard_status: GuardVerificationStatus,
    ) -> Self {
        match (simulation_mode, guard_status) {
            (SimulationMode::LiveFork, GuardVerificationStatus::VerifiedOnchain) => Self::Permitted,
            (SimulationMode::LiveFork, GuardVerificationStatus::OfflineWitnessOnly)
            | (SimulationMode::OfflineWitness, _) => Self::Refused,
        }
    }
}

/// Complete artifact bundle returned by [`plan_lower_and_simulate`].
#[derive(Debug)]
pub struct SimulatedStrategyBundle {
    /// Target EVM chain of the simulated bundle.
    pub chain: Chain,
    /// Active base accounting currency.
    pub base: ResolvedBaseCurrency,
    /// Whether local REVM 43 ran against live EIP-1898 fork state or an offline witness.
    pub simulation_mode: SimulationMode,
    /// Guard contract address pinned in the lowered bundle.
    pub guard_address: Address,
    /// Onchain verification status of `guard_address`.
    pub guard_status: GuardVerificationStatus,
    /// Planned 5-pass Flow DAG output (`can_approve` strictly stays `false` until externally attested).
    pub plan: FlowPlanOutput,
    /// Lowered concrete bundle + local REVM 43 simulation & certificate output.
    pub sim: LowerAndSimulateOutput,
}

/// Execution configuration shared by plan, simulate, and execute.
#[derive(clap::Args, Debug)]
pub struct ExecutionOptions {
    /// Maximum number of route finalists to validate (1–16).
    #[arg(long, default_value_t = hpm_routing::FinalistLimit::DEFAULT.get(), value_parser = clap::value_parser!(u8).range(1..=16))]
    pub finalists: u8,
    /// Deployed private Multicall3 executor, Weiroll VM, or Makina executor.
    #[arg(long)]
    pub executor: Option<Address>,
    /// JSON file containing the active Makina root, instruction metadata, and Merkle proof.
    #[arg(long)]
    pub makina_context: Option<std::path::PathBuf>,
    /// Verified pure subtraction contract for piping balance-delta outputs into VM swaps.
    #[arg(long)]
    pub delta_math: Option<Address>,
}

impl ExecutionOptions {
    pub(crate) fn finalist_limit(&self) -> Result<hpm_routing::FinalistLimit, CliError> {
        hpm_routing::FinalistLimit::new(self.finalists).map_err(|e| CliError::usage(e.to_string()))
    }

    pub(crate) fn load_makina_context(
        &self,
    ) -> Result<Option<hpm_lowering::MakinaContext>, CliError> {
        self.makina_context
            .as_deref()
            .map(|path| {
                let data =
                    std::fs::read(path).map_err(|e| CliError::io("read Makina context", e))?;
                serde_json::from_slice(&data)
                    .map_err(|e| CliError::usage(format!("invalid Makina context: {e}")))
            })
            .transpose()
    }
}

/// Parameters controlling [`plan_lower_and_simulate`].
#[derive(Debug)]
pub struct SimulateStrategyParams<'a> {
    /// Workspace root containing `contracts/out/` artifacts.
    pub workspace_root: &'a Path,
    /// Verified contract registry.
    pub contracts: Arc<ContractRegistry>,
    /// Stage-1 compiled HCL program.
    pub program: &'a CompiledProgram,
    /// Optional explicit execution backend override.
    pub backend_override: Option<ExecutionTarget>,
    /// Optional explicit sender EOA override.
    pub sender_override: Option<Address>,
    /// Optional explicit onchain `HpmPostConditionGuard` address (`--guard-address`).
    pub guard_address_override: Option<Address>,
    /// Optional explicit RPC URL for live EIP-1898 fork simulation.
    pub rpc_url: Option<&'a str>,
    /// Default eRPC gateway base URL.
    pub erpc_base_url: &'a str,
    /// Base currency symbol/address string.
    pub base_currency_raw: &'a str,
    /// Optional nonce override (queried live from RPC when live fork is used).
    pub nonce_override: Option<u64>,
    /// Backend deployment and routing options.
    pub execution: Option<&'a ExecutionOptions>,
}

/// Controls whether explicit RPC connections select direct-vs-relay automatically or force the
/// in-process loopback eRPC relay (used by live-fork relay lifetime regression tests).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant RPC relay connection mode"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcConnectMode {
    /// Direct for loopback URLs; loopback relay for external HTTPS endpoints.
    Auto,
    /// Unconditionally route the RPC endpoint through the in-process loopback relay.
    ForceLoopbackRelay,
}

/// Plans, lowers (with mandatory terminal `HpmPostConditionGuard`), and executes local REVM 43
/// simulation over a compiled HCL strategy.
///
/// # Errors
///
/// Returns [`CliError`] on planning, lowering, RPC, or simulation infrastructure failures.
pub async fn plan_lower_and_simulate(
    params: SimulateStrategyParams<'_>,
) -> Result<SimulatedStrategyBundle, CliError> {
    plan_lower_and_simulate_with_mode(params, RpcConnectMode::Auto).await
}

/// Same as [`plan_lower_and_simulate`] with an explicit [`RpcConnectMode`].
///
/// # Errors
///
/// Returns [`CliError`] on planning, lowering, RPC, or simulation infrastructure failures.
#[expect(
    clippy::too_many_lines,
    reason = "cohesive end-to-end plan -> lower with HpmPostConditionGuard -> local REVM 43 pipeline"
)]
pub async fn plan_lower_and_simulate_with_mode(
    params: SimulateStrategyParams<'_>,
    rpc_mode: RpcConnectMode,
) -> Result<SimulatedStrategyBundle, CliError> {
    let chain = infer_primary_chain(params.program);
    let base = crate::workspace::resolve_base_currency(params.base_currency_raw, chain)?;
    let sender = params
        .sender_override
        .or(params.program.workspace.default_owner)
        .filter(|a| !a.is_zero())
        .unwrap_or(DEFAULT_PREVIEW_SENDER);

    let configured_executor = params.execution.and_then(|options| options.executor);
    let effective_target = params
        .backend_override
        .or_else(|| configured_executor.map(|_| params.program.workspace.default_backend))
        .unwrap_or(ExecutionTarget::Multicall3);
    let has_swaps = params
        .program
        .ir
        .graph
        .nodes()
        .iter()
        .any(|node| matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }));
    if !has_swaps && params.program.contract_calls.is_empty() {
        return Err(CliError::policy_blocked(
            "INV-CLI-07: strategy declares zero concrete `call` blocks or routed swaps",
        ));
    }
    let executor = match effective_target {
        ExecutionTarget::RawCalldata => sender,
        ExecutionTarget::Multicall3 => configured_executor.unwrap_or(if has_swaps {
            sender
        } else {
            CANONICAL_MULTICALL3
        }),
        ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } => configured_executor
            .ok_or_else(|| CliError::usage("the selected VM backend requires --executor"))?,
    };
    let makina = params
        .execution
        .map(ExecutionOptions::load_makina_context)
        .transpose()?
        .flatten();
    let target_address = match makina.as_ref().map(|context| &context.metadata) {
        Some(hpm_lowering::MakinaInstructionMetadata::MakinaX { module_address, .. }) => {
            *module_address
        }
        _ => executor,
    };
    let direct = effective_target == ExecutionTarget::RawCalldata;
    let needs_guard = !(direct
        || has_swaps && effective_target == ExecutionTarget::Multicall3 && executor == sender);
    if has_swaps && params.rpc_url.is_none() {
        return Err(CliError::usage("routed strategy swaps require --rpc-url"));
    }
    if matches!(
        effective_target,
        ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. }
    ) && (params.rpc_url.is_none() || params.guard_address_override.is_none())
    {
        return Err(CliError::usage(
            "VM simulation requires a live --rpc-url and --guard-address",
        ));
    }

    // Build fail-closed runtime config with authorized mandate matching compiled strategy
    let mut rt_cfg = RuntimeConfig::strict_defaults(AssetId::native(chain))?;
    rt_cfg.default_target = effective_target;
    rt_cfg.async_strategy = params.program.workspace.async_strategy;
    rt_cfg.mandate = build_simulation_mandate(chain, params.program)?;
    rt_cfg.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;

    let runtime_base = HpmRuntime::new(rt_cfg, Arc::clone(&params.contracts));
    let mut planned = runtime_base.plan_and_route(PlanAndRouteRequest {
        input: PlanInput::for_backend(params.program, effective_target, sender, executor)?,
        planner_config: None,
        initial_diagnostics: Vec::new(),
        route_request: None,
        pool_snapshot: None,
    })?;

    let bundles = &planned.plan.response.dag.atomic_bundles;
    if bundles.iter().any(|bundle| bundle.chain != chain) {
        return Err(CliError::policy_blocked(
            "cross-chain bundles require separate pinned simulations",
        ));
    }
    let [bundle] = bundles.as_slice() else {
        return Err(CliError::policy_blocked(
            "simulation requires exactly one bundle on the target chain",
        ));
    };
    if bundle.chain != chain || bundle.wave != 0 || !bundle.required_boundaries.is_empty() {
        return Err(CliError::policy_blocked(
            "simulation requires a Wave 0 bundle without pending boundaries",
        ));
    }
    let bundle_id = bundle.bundle_id;
    let routed = hpm_runtime::compiled_bundle_swaps(params.program, bundle)
        .next()
        .is_some();

    let now_unix_secs = current_unix_secs();

    // The guard's runtime code is the one guard artifact; its codehash is
    // `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH` by construction (design §11.5).
    let guard_bytes = HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
    let guard_codehash = CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;

    // Translate compiled HCL `call` blocks 1:1 into LoweringCalls (strictly fail-closed on empty
    // call lists or cross-chain call mixing; pins ALL distinct target addresses).
    let translated = translate_compiled_calls(params.program, bundle)?;
    let lowering_calls = translated.calls;
    let mut target_selectors = translated.target_selectors;
    if needs_guard && target_address != CANONICAL_MULTICALL3 {
        target_selectors.entry(target_address).or_default();
    }
    if needs_guard && executor != CANONICAL_MULTICALL3 && executor != sender {
        target_selectors.entry(executor).or_default();
    }
    let total_native_value = translated.total_native_value;

    let guard_address = params
        .guard_address_override
        .unwrap_or(OFFLINE_GUARD_ADDRESS);

    // Keep any managed loopback RPC relay alive in outer scope until AFTER `lower_and_simulate`
    // finishes all lazy REVM fork state reads!
    let mut managed_rpc_guard: Option<ManagedErpcClient> = None;

    let (
        header,
        backend,
        nonce,
        verified_codehashes,
        sealed_code_pins,
        guard_code_checks,
        registry_enforcement,
        simulation_mode,
        guard_status,
    ) = if let Some(rpc_url) = params.rpc_url {
        let managed = match rpc_mode {
            RpcConnectMode::Auto => {
                connect_chain_rpc(chain, Some(rpc_url), params.erpc_base_url).await?
            }
            RpcConnectMode::ForceLoopbackRelay => connect_chain_rpc_relayed(chain, rpc_url).await?,
        };
        let erpc = managed.client();
        managed_rpc_guard = Some(managed);
        let live_header = erpc
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await?;
        let mut code_addrs = Vec::with_capacity(target_selectors.len().saturating_add(2));
        code_addrs.push(CANONICAL_MULTICALL3);
        if guard_address != CANONICAL_MULTICALL3 {
            code_addrs.push(guard_address);
        }
        for &target_addr in target_selectors.keys() {
            if target_addr != CANONICAL_MULTICALL3 && target_addr != guard_address {
                code_addrs.push(target_addr);
            }
        }
        let (live_nonce, code_map) = fetch_live_nonce_and_codes(
            erpc.as_ref(),
            &live_header,
            sender,
            params.nonce_override,
            &code_addrs,
        )
        .await?;
        let mc3_code = code_map.get(&CANONICAL_MULTICALL3).ok_or_else(|| {
            CliError::rpc_or_index(format!(
                "missing eth_getCode response for Multicall3 ({CANONICAL_MULTICALL3:#x})"
            ))
        })?;
        let guard_onchain = code_map.get(&guard_address).ok_or_else(|| {
            CliError::rpc_or_index(format!(
                "missing eth_getCode response for guard ({guard_address:#x})"
            ))
        })?;
        let guard_matches_onchain =
            !guard_onchain.is_empty() && keccak256(guard_onchain.as_ref()) == guard_codehash;

        if params.guard_address_override.is_some() && !guard_matches_onchain {
            return Err(CliError::policy_blocked(format!(
                "FC-10: explicit --guard-address {guard_address:#x} at block #{} does not match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH ({guard_codehash:#x})",
                live_header.block_number
            )));
        }

        let mut fetched_targets: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        let mut all_targets_have_live_code = true;
        for &target_addr in target_selectors.keys() {
            let code = code_map.get(&target_addr).ok_or_else(|| {
                CliError::rpc_or_index(format!(
                    "missing eth_getCode response for target contract ({target_addr:#x})"
                ))
            })?;
            if code.is_empty() {
                all_targets_have_live_code = false;
            }
            fetched_targets.insert(target_addr, code.to_vec());
        }

        if (!needs_guard || guard_matches_onchain)
            && (executor != CANONICAL_MULTICALL3 || !mc3_code.is_empty())
            && all_targets_have_live_code
        {
            let mc3_hash = keccak256(mc3_code.as_ref());
            let mut v_hashes = BTreeMap::new();
            if executor == CANONICAL_MULTICALL3 {
                v_hashes.insert(CANONICAL_MULTICALL3, mc3_hash);
            }
            if needs_guard {
                v_hashes.insert(guard_address, guard_codehash);
            }

            let mut pins = Vec::with_capacity(target_selectors.len().saturating_add(1));
            if executor == CANONICAL_MULTICALL3 {
                pins.push(SealedCodePin {
                    address: CANONICAL_MULTICALL3,
                    expected_runtime_codehash: mc3_hash,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                });
            }
            let mut checks = Vec::with_capacity(target_selectors.len());
            for (target_addr, selectors) in target_selectors {
                let code_bytes = fetched_targets
                    .get(&target_addr)
                    .map_or(&[][..], Vec::as_slice);
                let code_hash = keccak256(code_bytes);
                v_hashes.insert(target_addr, code_hash);
                pins.push(SealedCodePin {
                    address: target_addr,
                    expected_runtime_codehash: code_hash,
                    invoked_selectors: selectors,
                    proxy: SealedProxyExpectation::None,
                });
                checks.push(CodehashCheck {
                    target: target_addr,
                    expectedHash: code_hash,
                });
            }

            let live_rt = HpmRuntime::new(
                RuntimeConfig::strict_defaults(AssetId::native(chain))?,
                Arc::clone(&params.contracts),
            )
            .with_erpc(erpc);
            let db = live_rt.build_live_fork_db(live_header)?;
            (
                live_header,
                db,
                live_nonce,
                v_hashes,
                pins,
                checks,
                RegistryEnforcement::RequireManifestForCertification,
                SimulationMode::LiveFork,
                if needs_guard {
                    GuardVerificationStatus::VerifiedOnchain
                } else {
                    GuardVerificationStatus::OfflineWitnessOnly
                },
            )
        } else {
            // Live guard not deployed onchain at `guard_address` or target missing bytecode:
            // run explicitly marked `OfflineWitness` (blocked from `--keystore` live broadcast!).
            let cached = cached_embedded_witness_bytecodes()?;
            let (effective_mc3, mc3_hash) = if mc3_code.is_empty() {
                (cached.multicall3.as_slice(), cached.multicall3_hash)
            } else {
                (
                    mc3_code.as_ref(),
                    cached_embedded_witness_codehash(mc3_code.as_ref()),
                )
            };

            let mut witness_contracts: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
            let mut v_hashes = BTreeMap::new();
            v_hashes.insert(CANONICAL_MULTICALL3, mc3_hash);
            v_hashes.insert(guard_address, guard_codehash);

            let mut pins = Vec::with_capacity(target_selectors.len().saturating_add(1));
            pins.push(SealedCodePin {
                address: CANONICAL_MULTICALL3,
                expected_runtime_codehash: mc3_hash,
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::None,
            });
            let mut checks = Vec::with_capacity(target_selectors.len());

            for (target_addr, selectors) in target_selectors {
                let (code_bytes, code_hash) = match fetched_targets.remove(&target_addr) {
                    Some(live_bytes) if !live_bytes.is_empty() => {
                        let hash = cached_embedded_witness_codehash(&live_bytes);
                        (live_bytes, hash)
                    }
                    _ if target_addr == weth_for_chain(chain) => {
                        (Vec::from(cached.weth9.as_slice()), cached.weth9_hash)
                    }
                    _ => {
                        return Err(CliError::policy_blocked(format!(
                            "FC-02: target contract {target_addr:#x} has no deployed bytecode at pinned block #{}",
                            live_header.block_number
                        )));
                    }
                };
                v_hashes.insert(target_addr, code_hash);
                pins.push(SealedCodePin {
                    address: target_addr,
                    expected_runtime_codehash: code_hash,
                    invoked_selectors: selectors,
                    proxy: SealedProxyExpectation::None,
                });
                checks.push(CodehashCheck {
                    target: target_addr,
                    expectedHash: code_hash,
                });
                witness_contracts.insert(target_addr, code_bytes);
            }

            let db = build_offline_witness_db(
                live_header,
                sender,
                live_nonce,
                &witness_contracts,
                effective_mc3,
                guard_address,
                guard_bytes,
            )?;
            (
                live_header,
                db,
                live_nonce,
                v_hashes,
                pins,
                checks,
                RegistryEnforcement::RequireManifestForCertification,
                SimulationMode::OfflineWitness,
                GuardVerificationStatus::OfflineWitnessOnly,
            )
        }
    } else {
        let offline_header = deterministic_offline_header(chain, now_unix_secs);
        let cached = cached_embedded_witness_bytecodes()?;
        let mc3_hash = cached.multicall3_hash;
        let offline_nonce = params.nonce_override.unwrap_or(0);

        let mut witness_contracts: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        let mut v_hashes = BTreeMap::new();
        v_hashes.insert(CANONICAL_MULTICALL3, mc3_hash);
        v_hashes.insert(guard_address, guard_codehash);

        let mut pins = Vec::with_capacity(target_selectors.len().saturating_add(1));
        pins.push(SealedCodePin {
            address: CANONICAL_MULTICALL3,
            expected_runtime_codehash: mc3_hash,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        });
        let mut checks = Vec::with_capacity(target_selectors.len());

        let canonical_weth = weth_for_chain(chain);
        for (target_addr, selectors) in target_selectors {
            if target_addr != canonical_weth {
                return Err(CliError::usage(format!(
                    "offline local witness only bundles canonical WETH9 ({MAINNET_WETH:#x} / {BASE_WETH:#x} / {ARBITRUM_WETH:#x}); pass `--rpc-url <URL>` to simulate contract {target_addr:#x} against live fork state"
                )));
            }
            let code_hash = cached.weth9_hash;
            v_hashes.insert(target_addr, code_hash);
            pins.push(SealedCodePin {
                address: target_addr,
                expected_runtime_codehash: code_hash,
                invoked_selectors: selectors,
                proxy: SealedProxyExpectation::None,
            });
            checks.push(CodehashCheck {
                target: target_addr,
                expectedHash: code_hash,
            });
            witness_contracts.insert(target_addr, Vec::from(cached.weth9.as_slice()));
        }

        let db = build_offline_witness_db(
            offline_header,
            sender,
            offline_nonce,
            &witness_contracts,
            cached.multicall3.as_slice(),
            guard_address,
            guard_bytes,
        )?;
        (
            offline_header,
            db,
            offline_nonce,
            v_hashes,
            pins,
            checks,
            RegistryEnforcement::RequireManifestForCertification,
            SimulationMode::OfflineWitness,
            GuardVerificationStatus::OfflineWitnessOnly,
        )
    };

    let expires_at = header.timestamp.saturating_add(600);
    let weth_for_chain = weth_for_chain(chain);
    // Emit BalanceFloorChecks ONLY from explicit HCL post-conditions or swap min-outs — NEVER
    // inject a blanket `WETH >= total_native_value` floor on >=2-call bundles, which reverts any
    // wrap-and-supply/swap bundle that forwards its WETH (`#588` P0 #4).
    let guard_bundle = PostConditionBundle {
        deadline: U256::from(expires_at),
        codeChecks: guard_code_checks,
        balanceFloors: Vec::new(),
        ..PostConditionBundle::default()
    };

    let gas_quote = if !routed && simulation_mode == SimulationMode::LiveFork {
        if let Some(managed) = &managed_rpc_guard {
            Some(managed.client().fetch_pinned_gas_quote(&header).await?)
        } else {
            None
        }
    } else {
        None
    };
    let max_priority = gas_quote.map_or(0, |quote| quote.priority_fee_wei);
    let max_fee = header
        .base_fee_per_gas
        .saturating_mul(2)
        .saturating_add(max_priority);

    let mandate = build_simulation_mandate(chain, params.program)?;
    let mandate_hash = mandate.canonical_hash();

    let native_asset = AssetId::native(chain);
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(native_asset, AssetBasePrice::one());

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(sender);
    allowed_recipients.insert(executor);
    allowed_recipients.insert(guard_address);

    let mut tracked_balances = Vec::with_capacity(verified_codehashes.len().saturating_mul(2));
    for &addr in verified_codehashes.keys() {
        allowed_recipients.insert(addr);
        if addr != executor
            && addr != target_address
            && addr != CANONICAL_MULTICALL3
            && addr != guard_address
        {
            // Only canonical WETH on `chain` has exact mathematical 1:1 identity with native ETH;
            // non-WETH ERC-20 targets remain honestly unpriced unless priced by canonical oracle.
            if addr == weth_for_chain {
                asset_prices.insert(AssetId::erc20(chain, addr), AssetBasePrice::one());
            }
            tracked_balances.push(TrackedBalanceQuery {
                account: sender,
                token: addr,
            });
            tracked_balances.push(TrackedBalanceQuery {
                account: executor,
                token: addr,
            });
        }
    }

    let gas_limit = if routed {
        2_000_000
    } else {
        estimate_bundle_gas_limit(&lowering_calls)
    };
    let lowering_req = LoweringRequest {
        bundle_id,
        program_id: planned.plan.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain,
        target: effective_target,
        sender,
        executor,
        target_address,
        native_value: total_native_value,
        nonce,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_priority,
        gas_limit,
        block_ref: header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins,
        mandate_hash,
        expires_at_unix_secs: expires_at,
        atomicity: if direct {
            AtomicityRequirement::SequentialAllowed
        } else {
            AtomicityRequirement::AtomicSingleTx
        },
        calls: lowering_calls,
        post_condition_guard: (needs_guard && !routed)
            .then(|| build_post_condition_guard_spec(guard_address, &guard_bundle)),
        makina,
    };

    let next_block_number = header.block_number.saturating_add(1);
    let base_l1_fee_config = match chain {
        Chain::Base if simulation_mode == SimulationMode::LiveFork => {
            BaseL1FeeConfig::LoadFromPredeploy
        }
        Chain::Base => BaseL1FeeConfig::realistic_offline_post_jovian(next_block_number),
        Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => {
            BaseL1FeeConfig::LoadFromPredeploy
        }
    };

    let sim_ctx = hpm_runtime::SimulationContextInput {
        plan_id: planned.plan.response.plan_id,
        header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number,
            next_timestamp: header.timestamp.saturating_add(12),
            next_base_fee: None,
        },
        beneficiary: Address::ZERO,
        prevrandao: header
            .prevrandao
            .filter(|p| !p.is_zero())
            .unwrap_or_else(|| B256::repeat_byte(0x42)),
        base_l1_fee_config,
        mandate,
        base_currency: Some(native_asset),
        postcondition_enforcement: Some(if needs_guard {
            PostConditionEnforcement::MandatoryForStateChanging
        } else {
            PostConditionEnforcement::AllowUnguardedDryRun
        }),
        registry_enforcement: Some(registry_enforcement),
        contract_checks: Vec::new(),
        tracked_balances,
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(chain),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: None,
    };

    // Never self-approving: `expected_approval_digest: None` keeps `can_approve == false`!
    let sim = if routed {
        let managed = managed_rpc_guard
            .as_ref()
            .filter(|_| simulation_mode == SimulationMode::LiveFork)
            .ok_or_else(|| {
                CliError::policy_blocked("routed swaps require a live pinned witness")
            })?;
        let erpc = managed.client();
        let result = Box::pin(
            runtime_base.validate_live_routes(hpm_runtime::LiveRouteRequest {
                program: params.program,
                bundle: Some(bundle),
                route: None,
                snapshot: None,
                rpc: &erpc,
                backend,
                lowering: &lowering_req,
                holder: sender,
                vm: Some(hpm_lowering::SwapVmConfig {
                    guard: guard_address,
                    delta_math: params.execution.and_then(|options| options.delta_math),
                }),
                simulation: &sim_ctx,
                limit: params
                    .execution
                    .map(ExecutionOptions::finalist_limit)
                    .transpose()?
                    .unwrap_or_default(),
            }),
        )
        .await?;
        result.into_winner(&mut planned.plan, header.timestamp.saturating_add(1))?
    } else {
        let raw_policy = hpm_lowering::LoweringPolicy {
            post_condition_guard_policy:
                hpm_lowering::PostConditionGuardPolicy::AllowUnguardedSequential,
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            ..hpm_lowering::LoweringPolicy::default()
        };
        runtime_base.lower_and_simulate_with_gas_quote(
            LowerAndSimulateRequest {
                lowering_request: &lowering_req,
                lowering_policy: direct.then_some(&raw_policy),
                backend,
                sim_context: sim_ctx,
                accounting: None,
                plan_output: Some(&mut planned.plan),
                expected_approval_digest: None,
                now_unix_secs: header.timestamp.saturating_add(1),
            },
            gas_quote,
        )?
    };

    // Release the loopback RPC relay ONLY after REVM 43 has completed all lazy fork reads.
    drop(managed_rpc_guard);

    // Keep Zone 2 display denominator dimensionally identical to `sim_ctx.base_currency` (18-dec native ETH).
    let sim_base = ResolvedBaseCurrency {
        asset_id: native_asset,
        symbol: "ETH",
        decimals: 18,
    };
    let _ = base;

    Ok(SimulatedStrategyBundle {
        chain,
        base: sim_base,
        simulation_mode,
        guard_address,
        guard_status,
        plan: planned.plan,
        sim,
    })
}

/// Fetches sender nonce (unless overridden) and all deduplicated target runtime bytecodes
/// concurrently at the pinned EIP-1898 `header`.
pub(crate) async fn fetch_live_nonce_and_codes(
    erpc: &hpm_rpc::ErpcClient,
    header: &SnapshotHeader,
    sender: Address,
    nonce_override: Option<u64>,
    code_addrs: &[Address],
) -> Result<(u64, BTreeMap<Address, bytes::Bytes>), hpm_rpc::RpcError> {
    let nonce_fut = async {
        match nonce_override {
            Some(n) => Ok(n),
            None => erpc.get_transaction_count_pinned(header, sender).await,
        }
    };
    let codes_fut = erpc.get_codes_pinned_batch(header, code_addrs, 16);
    tokio::try_join!(nonce_fut, codes_fut)
}

pub(crate) struct TranslatedCalls {
    pub(crate) calls: Vec<LoweringCall>,
    pub(crate) target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
    pub(crate) total_native_value: U256,
}

const SMALL_SELECTOR_LIMIT: usize = 16;
const SMALL_TARGET_LIMIT: usize = 8;

/// Adaptive target-to-selector index preserving exact first-seen selector insertion order:
/// - 1-entry MRU `(last_target, last_slot)` avoids all target map lookups on single-target or
///   clustered call sequences.
/// - Linear scan for `<= 8` distinct targets; lazy open-addressed `Address` index past 8.
/// - Linear scan for `<= 16` selectors/target; lazy single shared open-addressed `(target, sel)`
///   table (`seen_pairs`) once any target exceeds 16 selectors, eliminating both `O(N*S)` linear
///   scans and per-target hash-table allocations.
struct TargetSelectorIndex {
    entries: Vec<(Address, Vec<[u8; 4]>)>,
    /// 1-based indices into `entries` (`0` = empty); allocated lazily once `entries.len() > 8`.
    index_table: Vec<u32>,
    /// Single shared power-of-2 open-addressed set of `(slot_idx + 1, selector)` keys (`0` = empty).
    seen_pairs: Vec<u64>,
    seen_count: usize,
    last_target: Address,
    last_slot: usize,
}

impl TargetSelectorIndex {
    #[inline]
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            index_table: Vec::new(),
            seen_pairs: Vec::new(),
            seen_count: 0,
            last_target: Address::ZERO,
            last_slot: 0,
        }
    }

    #[inline]
    fn new_selector_vec(sel: [u8; 4]) -> Vec<[u8; 4]> {
        let mut v = Vec::with_capacity(4);
        v.push(sel);
        v
    }

    #[inline]
    fn pair_key(slot_idx: usize, sel: [u8; 4]) -> Option<u64> {
        let hi = u32::try_from(slot_idx.saturating_add(1)).ok()?;
        let [b0, b1, b2, b3] = sel;
        let [h0, h1, h2, h3] = hi.to_le_bytes();
        Some(u64::from_le_bytes([b0, b1, b2, b3, h0, h1, h2, h3]))
    }

    #[inline]
    fn hash_u64(mut k: u64) -> usize {
        k ^= k >> 30;
        k = k.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        k ^= k >> 27;
        k = k.wrapping_mul(0x94D0_49BB_1331_11EB);
        k ^= k >> 31;
        usize::try_from(k & u64::from(u32::MAX)).unwrap_or(0)
    }

    #[inline]
    fn hash_address(addr: Address) -> usize {
        let &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
            b16,
            b17,
            b18,
            b19,
        ] = addr.as_ref();
        let a = u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let b = u64::from_ne_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        let c = u32::from_ne_bytes([b16, b17, b18, b19]);
        Self::hash_u64(a ^ b.rotate_left(17) ^ u64::from(c).rotate_left(33))
    }

    fn rebuild_index_table(entries: &[(Address, Vec<[u8; 4]>)], new_cap: usize) -> Vec<u32> {
        let mut table = vec![0u32; new_cap];
        let mask = new_cap.saturating_sub(1);
        for (slot_idx, (addr, _)) in entries.iter().enumerate() {
            let Ok(encoded) = u32::try_from(slot_idx.saturating_add(1)) else {
                continue;
            };
            let start = Self::hash_address(*addr) & mask;
            for step in 0..new_cap {
                let idx = start.wrapping_add(step) & mask;
                if let Some(cell) = table.get_mut(idx)
                    && *cell == 0
                {
                    *cell = encoded;
                    break;
                }
            }
        }
        table
    }

    fn insert_pair_into_table(table: &mut [u64], key: u64) -> bool {
        let len = table.len();
        let mask = len.saturating_sub(1);
        let start = Self::hash_u64(key) & mask;
        for step in 0..len {
            let idx = start.wrapping_add(step) & mask;
            if let Some(cell) = table.get_mut(idx) {
                if *cell == 0 {
                    *cell = key;
                    return true;
                }
                if *cell == key {
                    return false;
                }
            }
        }
        false
    }

    fn rebuild_seen_pairs(&mut self, new_cap: usize) {
        let mut table = vec![0u64; new_cap];
        let mut count = 0usize;
        for (slot_idx, (_, sels)) in self.entries.iter().enumerate() {
            for &sel in sels {
                if let Some(key) = Self::pair_key(slot_idx, sel)
                    && Self::insert_pair_into_table(&mut table, key)
                {
                    count = count.saturating_add(1);
                }
            }
        }
        self.seen_pairs = table;
        self.seen_count = count;
    }

    #[inline]
    fn record_selector_for_slot(&mut self, slot_idx: usize, sel: [u8; 4], remaining_calls: usize) {
        if self.seen_pairs.is_empty() {
            let should_promote = if let Some((_, sels)) = self.entries.get_mut(slot_idx) {
                if sels.contains(&sel) {
                    return;
                }
                if sels.len() < SMALL_SELECTOR_LIMIT {
                    sels.push(sel);
                    return;
                }
                true
            } else {
                false
            };
            if should_promote {
                let existing: usize = self.entries.iter().map(|(_, v)| v.len()).sum();
                let min_cap = existing.saturating_mul(2).max(64).next_power_of_two();
                let est = existing
                    .saturating_add(remaining_calls)
                    .saturating_mul(2)
                    .clamp(64, 1 << 20)
                    .next_power_of_two()
                    .max(min_cap);
                self.rebuild_seen_pairs(est);
                if self.entries.len() == 1
                    && let Some((_, sels)) = self.entries.get_mut(slot_idx)
                {
                    sels.reserve(remaining_calls.min(1 << 16));
                }
            }
        }

        if let Some(key) = Self::pair_key(slot_idx, sel) {
            if Self::insert_pair_into_table(&mut self.seen_pairs, key) {
                self.seen_count = self.seen_count.saturating_add(1);
                if let Some((_, sels)) = self.entries.get_mut(slot_idx) {
                    sels.push(sel);
                }
                if self.seen_count.saturating_mul(2) > self.seen_pairs.len() {
                    let next_cap = self.seen_pairs.len().saturating_mul(2).max(64);
                    self.rebuild_seen_pairs(next_cap);
                }
            }
        } else if let Some((_, sels)) = self.entries.get_mut(slot_idx)
            && !sels.contains(&sel)
        {
            sels.push(sel);
        }
    }

    #[inline]
    fn push_new_target(&mut self, target: Address, sel: [u8; 4]) -> usize {
        let slot_idx = self.entries.len();
        self.entries.push((target, Self::new_selector_vec(sel)));
        self.last_target = target;
        self.last_slot = slot_idx;
        if !self.seen_pairs.is_empty()
            && let Some(key) = Self::pair_key(slot_idx, sel)
            && Self::insert_pair_into_table(&mut self.seen_pairs, key)
        {
            self.seen_count = self.seen_count.saturating_add(1);
            if self.seen_count.saturating_mul(2) > self.seen_pairs.len() {
                let next_cap = self.seen_pairs.len().saturating_mul(2).max(64);
                self.rebuild_seen_pairs(next_cap);
            }
        }
        slot_idx
    }

    #[inline]
    fn record(&mut self, target: Address, sel: [u8; 4], remaining_calls: usize) {
        if !self.entries.is_empty() && self.last_target == target {
            self.record_selector_for_slot(self.last_slot, sel, remaining_calls);
            return;
        }
        if self.index_table.is_empty() {
            let found = self.entries.iter().position(|(addr, _)| *addr == target);
            if let Some(idx) = found {
                self.last_target = target;
                self.last_slot = idx;
                self.record_selector_for_slot(idx, sel, remaining_calls);
                return;
            }
            let _slot = self.push_new_target(target, sel);
            if self.entries.len() > SMALL_TARGET_LIMIT {
                self.index_table = Self::rebuild_index_table(&self.entries, 32);
            }
            return;
        }

        let len = self.index_table.len();
        let mask = len.saturating_sub(1);
        let start = Self::hash_address(target) & mask;
        for step in 0..len {
            let idx = start.wrapping_add(step) & mask;
            let Some(&cell) = self.index_table.get(idx) else {
                break;
            };
            if cell == 0 {
                let slot_idx = self.push_new_target(target, sel);
                if let (Ok(encoded), Some(dst)) = (
                    u32::try_from(slot_idx.saturating_add(1)),
                    self.index_table.get_mut(idx),
                ) {
                    *dst = encoded;
                }
                if self.entries.len().saturating_mul(2) > len {
                    let next_cap = len.saturating_mul(2).max(32);
                    self.index_table = Self::rebuild_index_table(&self.entries, next_cap);
                }
                return;
            }
            let entry_idx = usize::try_from(cell.saturating_sub(1)).unwrap_or(usize::MAX);
            if self
                .entries
                .get(entry_idx)
                .is_some_and(|(addr, _)| *addr == target)
            {
                self.last_target = target;
                self.last_slot = entry_idx;
                self.record_selector_for_slot(entry_idx, sel, remaining_calls);
                return;
            }
        }
    }

    fn into_btree_map(self) -> BTreeMap<Address, Vec<[u8; 4]>> {
        let mut out = BTreeMap::new();
        for (addr, sels) in self.entries {
            out.insert(addr, sels);
        }
        out
    }
}

/// Looks up the compiled call for `node_id` in `O(1)` when `bundle.node_indices` traverses
/// `program.contract_calls` in ascending `NodeId` order, falling back to `binary_search_by_key`
/// on gaps or out-of-order members.
#[inline]
fn lookup_compiled_call<'a>(
    program: &'a CompiledProgram,
    node_id: hpm_execution_ir::NodeId,
    cursor: &mut usize,
) -> Option<&'a hpm_hcl::CompiledContractCall> {
    let calls = program.contract_calls.as_slice();
    if let Some(cc) = calls.get(*cursor) {
        if cc.node_id == node_id {
            *cursor = cursor.saturating_add(1);
            return Some(cc);
        }
        if cc.node_id < node_id {
            let next = cursor.saturating_add(1);
            if let Some(cc_next) = calls.get(next)
                && cc_next.node_id == node_id
            {
                *cursor = next.saturating_add(1);
                return Some(cc_next);
            }
            if let Some(suffix) = calls.get(*cursor..) {
                if let Ok(rel) = suffix.binary_search_by_key(&node_id, |c| c.node_id) {
                    let found = cursor.saturating_add(rel);
                    *cursor = found.saturating_add(1);
                    return calls.get(found);
                }
                return None;
            }
        }
    }
    program.contract_call_for_node(node_id)
}

#[expect(
    clippy::too_many_lines,
    reason = "translates each compiled call argument and seals membership order"
)]
pub(crate) fn translate_compiled_calls(
    program: &CompiledProgram,
    bundle: &hpm_domain::AtomicBundle,
) -> Result<TranslatedCalls, CliError> {
    let mut routed_cache: Option<bool> = None;
    let chain = bundle.chain;
    let mut calls = Vec::with_capacity(bundle.node_indices.len());
    let mut target_selectors = TargetSelectorIndex::new();
    let mut total_value = U256::ZERO;
    let mut call_cursor = 0usize;

    let total_members = bundle.node_indices.len();
    for (member_pos, &member) in bundle.node_indices.iter().enumerate() {
        let node_id = hpm_execution_ir::NodeId(member.0);
        let Some(cc) = lookup_compiled_call(program, node_id, &mut call_cursor) else {
            let is_routed = *routed_cache.get_or_insert_with(|| {
                hpm_runtime::compiled_bundle_swaps(program, bundle)
                    .next()
                    .is_some()
            });
            if is_routed
                && program
                    .ir
                    .graph
                    .get_node(node_id)
                    .is_some_and(|node| matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }))
            {
                continue;
            }
            return Err(CliError::policy_blocked(format!(
                "bundle member {} has no concrete lowering",
                member.0
            )));
        };
        if cc.chain != chain {
            return Err(CliError::policy_blocked(format!(
                "call '{}' targets chain {:?} which disagrees with bundle chain {:?}; cross-chain calls cannot be mixed into a single-chain atomic bundle",
                cc.label, cc.chain, chain
            )));
        }
        let Some(sel) = cc.selector else {
            return Err(CliError::policy_blocked(format!(
                "call '{}' lacks a verified 4-byte ABI selector; raw unchecked calldata is disallowed",
                cc.label
            )));
        };
        target_selectors.record(cc.target, sel, total_members.saturating_sub(member_pos));
        total_value = total_value.checked_add(cc.native_value).ok_or_else(|| {
            CliError::usage("overflow summing payable native_value across compiled calls")
        })?;

        let mut mapped_args = Vec::with_capacity(cc.args.len());
        for arg in &cc.args {
            let mapped = match &arg.value {
                CompiledCallArgValue::Address(addr) => {
                    CallArg::pinned_address(*addr, CallArgRole::Recipient)
                }
                CompiledCallArgValue::Uint256(val) => {
                    CallArg::u256(*val, CallArgRole::BoundedAmount, ArgMutability::Pinned)
                }
                CompiledCallArgValue::Int256(val) => CallArg::StaticWord {
                    word: B256::from(val.to_be_bytes::<32>()),
                    role: CallArgRole::TickOrParam,
                    mutability: ArgMutability::Pinned,
                },
                CompiledCallArgValue::Bool(b) => {
                    let word_val = if *b { U256::from(1u64) } else { U256::ZERO };
                    CallArg::u256(
                        word_val,
                        CallArgRole::GenericStaticWord,
                        ArgMutability::Pinned,
                    )
                }
                CompiledCallArgValue::Bytes32(b32) => CallArg::StaticWord {
                    word: *b32,
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CompiledCallArgValue::Bytes(raw) => CallArg::DynamicBytes {
                    data: bytes::Bytes::copy_from_slice(raw),
                    role: CallArgRole::RawBytesPayload,
                    mutability: ArgMutability::Pinned,
                },
                CompiledCallArgValue::Dynamic(_) => {
                    return Err(CliError::usage(format!(
                        "call '{}' contains dynamic runtime SSA argument; specify a static value or lower via Weiroll",
                        cc.label
                    )));
                }
            };
            mapped_args.push(mapped);
        }

        calls.push(LoweringCall {
            target: cc.target,
            selector: Some(sel),
            raw_calldata_override: None,
            call_kind: if cc.native_value > U256::ZERO {
                CallKind::CallWithValue
            } else {
                CallKind::Call
            },
            native_value: cc.native_value,
            args: mapped_args,
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        });
    }

    Ok(TranslatedCalls {
        calls,
        target_selectors: target_selectors.into_btree_map(),
        total_native_value: total_value,
    })
}

/// Infers the primary EVM chain targeted by a compiled HCL strategy.
#[must_use]
pub fn infer_primary_chain(program: &CompiledProgram) -> Chain {
    if let Some(first_call) = program.contract_calls.first() {
        return first_call.chain;
    }
    if let Some(node) = program
        .ir
        .graph
        .nodes()
        .iter()
        .find(|node| matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }))
    {
        return node.chain;
    }
    if let Some(first_pos) = program.positions.first() {
        return first_pos.chain;
    }
    if let Some(base) = program.workspace.base_currency {
        return base.chain;
    }
    Chain::Base
}

pub(crate) fn estimate_bundle_gas_limit(calls: &[LoweringCall]) -> u64 {
    let per_call = 250_000u64.saturating_mul(u64::try_from(calls.len()).unwrap_or(1));
    250_000u64
        .saturating_add(per_call)
        .clamp(500_000, 15_000_000)
}

fn intersect_borrow_authority(a: BorrowAuthority, b: BorrowAuthority) -> BorrowAuthority {
    match (a, b) {
        (BorrowAuthority::Forbidden, _) | (_, BorrowAuthority::Forbidden) => {
            BorrowAuthority::Forbidden
        }
        (BorrowAuthority::Permitted { cap: cap_a }, BorrowAuthority::Permitted { cap: cap_b }) => {
            match (cap_a, cap_b) {
                (None, None) => BorrowAuthority::Permitted { cap: None },
                (Some(cap), None) | (None, Some(cap)) => {
                    BorrowAuthority::Permitted { cap: Some(cap) }
                }
                (Some(ca), Some(cb)) if ca.asset() == cb.asset() => BorrowAuthority::Permitted {
                    cap: Some(if ca.raw() <= cb.raw() { ca } else { cb }),
                },
                (Some(_), Some(_)) => BorrowAuthority::Forbidden,
            }
        }
    }
}

fn tighten_health_band(a: HealthBand, b: HealthBand) -> Result<HealthBand, CliError> {
    let intermediate_floor_bps = a.intermediate_floor_bps().max(b.intermediate_floor_bps());
    let target_bps = a
        .target_bps()
        .max(b.target_bps())
        .max(intermediate_floor_bps);
    let tolerance_bps = a.tolerance_bps().min(b.tolerance_bps()).min(target_bps);
    let borrow = intersect_borrow_authority(a.borrow(), b.borrow());
    Ok(HealthBand::new(
        target_bps,
        tolerance_bps,
        intermediate_floor_bps,
        borrow,
    )?)
}

#[inline]
const fn chain_bit(chain: Chain) -> u8 {
    match chain {
        Chain::EthereumMainnet => 1 << 0,
        Chain::Base => 1 << 1,
        Chain::Optimism => 1 << 2,
        Chain::ArbitrumOne => 1 << 3,
    }
}

#[inline]
fn chains_to_mask(chains: &BTreeSet<Chain>) -> u8 {
    let mut mask = 0u8;
    for &c in chains {
        mask |= chain_bit(c);
    }
    mask
}

fn mask_to_chains(mask: u8) -> BTreeSet<Chain> {
    let mut set = BTreeSet::new();
    for c in [
        Chain::EthereumMainnet,
        Chain::Base,
        Chain::Optimism,
        Chain::ArbitrumOne,
    ] {
        if (mask & chain_bit(c)) != 0 {
            set.insert(c);
        }
    }
    set
}

fn default_simulation_mandate(chain: Chain) -> Result<RiskMandate, CliError> {
    let mut chains = BTreeSet::new();
    chains.insert(chain);
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);

    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    protocols.insert(ProtocolId::UniswapV3);
    protocols.insert(ProtocolId::AerodromeSlipstream);
    protocols.insert(ProtocolId::BeefyClm);
    protocols.insert(ProtocolId::PendleV4);
    protocols.insert(ProtocolId::AaveV3);

    let health = HealthBand::new(18_000, 2_000, 13_000, BorrowAuthority::Forbidden)?;
    Ok(RiskMandate {
        name: String::from("hpm-cli-sim"),
        chains,
        protocols,
        max_slippage_bps: Bps::new(200)?,
        max_drain_bps: Bps::new(250)?,
        health,
        mode: MandateMode::Authorised,
        raw_calldata: RawCalldataPolicy::Disallowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

pub(crate) fn build_simulation_mandate(
    chain: Chain,
    program: &CompiledProgram,
) -> Result<RiskMandate, CliError> {
    let mut mandates_iter = program.mandates.values();
    let Some(first) = mandates_iter.next() else {
        return default_simulation_mandate(chain);
    };
    let total_name_len = program
        .mandates
        .values()
        .fold(0usize, |acc, m| acc.saturating_add(m.name.len()))
        .saturating_add(program.mandates.len().saturating_sub(1));
    let mut names = String::with_capacity(total_name_len);
    names.push_str(first.name.as_str());
    let mut chain_mask = chains_to_mask(&first.chains);
    let mut protocols: BTreeSet<ProtocolId> = first.protocols.iter().copied().collect();
    let mut max_slippage_bps = first.max_slippage_bps;
    let mut max_drain_bps = first.max_drain_bps;
    let mut health = first.health;
    let mut mode = first.mode;
    let mut raw_calldata = first.raw_calldata;
    let mut metamorphic = first.metamorphic;

    for next in mandates_iter {
        names.push('+');
        names.push_str(next.name.as_str());
        let next_mask = chains_to_mask(&next.chains);
        if next_mask != 0 {
            if chain_mask == 0 {
                chain_mask = next_mask;
            } else {
                chain_mask &= next_mask;
                if chain_mask == 0 {
                    return Err(CliError::policy_blocked(format!(
                        "HPM-E5001: risk_mandate `{}` has no chain overlap with preceding mandates",
                        next.name
                    )));
                }
            }
        }
        if !next.protocols.is_empty() {
            if protocols.is_empty() {
                protocols = next.protocols.iter().copied().collect();
            } else {
                protocols.retain(|p| next.protocols.contains(p));
                if protocols.is_empty() {
                    return Err(CliError::policy_blocked(format!(
                        "HPM-E5001: risk_mandate `{}` has no protocol overlap with preceding mandates",
                        next.name
                    )));
                }
            }
        }
        if next.max_slippage_bps.raw() < max_slippage_bps.raw() {
            max_slippage_bps = next.max_slippage_bps;
        }
        if next.max_drain_bps.raw() < max_drain_bps.raw() {
            max_drain_bps = next.max_drain_bps;
        }
        health = tighten_health_band(health, next.health)?;
        if next.mode == MandateMode::Passive {
            mode = MandateMode::Passive;
        }
        if next.raw_calldata == RawCalldataPolicy::Disallowed {
            raw_calldata = RawCalldataPolicy::Disallowed;
        }
        if next.metamorphic == MetamorphicPolicy::RejectSelfDestruct {
            metamorphic = MetamorphicPolicy::RejectSelfDestruct;
        }
    }

    if chain_mask != 0 && (chain_mask & chain_bit(chain)) == 0 {
        return Err(CliError::policy_blocked(format!(
            "HPM-E5001: target chain `{}` is disallowed by governing risk mandate `{names}`",
            chain.slug()
        )));
    }

    Ok(RiskMandate {
        name: names,
        chains: mask_to_chains(chain_mask),
        protocols,
        max_slippage_bps,
        max_drain_bps,
        health,
        mode,
        raw_calldata,
        metamorphic,
    })
}

fn deterministic_offline_header(chain: Chain, now_unix_secs: u64) -> SnapshotHeader {
    match chain {
        Chain::Base => SnapshotHeader {
            chain: Chain::Base,
            block_number: 63_456_538,
            block_hash: B256::repeat_byte(0xBA),
            parent_hash: B256::repeat_byte(0xB9),
            state_root: B256::repeat_byte(0xBC),
            timestamp: now_unix_secs.max(BASE_BERYL_TIMESTAMP.saturating_add(3_600)),
            base_fee_per_gas: 10_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x66)),
        },
        Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => SnapshotHeader {
            chain,
            block_number: 26_514_793,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: now_unix_secs.max(MAINNET_BPO2_TIMESTAMP.saturating_add(3_600)),
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x77)),
        },
    }
}

fn build_offline_witness_db(
    header: SnapshotHeader,
    sender: Address,
    nonce: u64,
    target_contracts: &BTreeMap<Address, Vec<u8>>,
    mc3_bytes: &[u8],
    guard_address: Address,
    guard_bytes: &[u8],
) -> Result<SimBackendDb, CliError> {
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    // Fund sender EOA with 100 ETH in offline witness so local REVM simulation covers payable calls + gas
    snap.insert_eoa(sender, U256::from(100_000_000_000_000_000_000u128), nonce);
    snap.insert_eoa(Address::ZERO, U256::ZERO, 0);
    let _ = snap.try_insert_contract(CANONICAL_MULTICALL3, mc3_bytes, U256::ZERO, 1)?;
    for (&addr, code) in target_contracts {
        let _ = snap.try_insert_contract(addr, code.as_slice(), U256::ZERO, 1)?;
    }
    let _ = snap.try_insert_contract(guard_address, guard_bytes, U256::ZERO, 1)?;
    Ok(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    )))
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, CliError> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw.trim());
    hex::decode(trimmed).map_err(|e| CliError::Codec {
        detail: format!("failed decoding hex bytecode: {e}"),
    })
}

/// Returns current wall-clock Unix seconds (`0` fallback only if system clock precedes 1970).
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::{Address, address};
    use hpm_domain::{FileId, SourceFile};
    use hpm_hcl::{CompileMode, compile_source};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::{
        CANONICAL_MULTICALL3, DEFAULT_PREVIEW_SENDER, GuardVerificationStatus,
        HPM_POST_CONDITION_GUARD_RUNTIME_CODE, MULTICALL3_RUNTIME_HEX, RpcConnectMode,
        SimulateStrategyParams, SimulationMode, WETH9_RUNTIME_HEX,
        plan_lower_and_simulate_with_mode,
    };
    use crate::workspace::{MAINNET_WETH, WorkspaceRegistries};

    fn repo_root() -> Result<PathBuf, String> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        manifest_dir
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .ok_or_else(|| String::from("failed resolving workspace root"))
    }

    async fn spawn_live_fork_mainnet_mock_rpc(
        guard_addr: Address,
        lazy_reads: Arc<AtomicUsize>,
    ) -> Result<(u16, oneshot::Sender<()>), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind mock live-fork rpc: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("mock live-fork local_addr: {e}"))?
            .port();
        let (tx, mut rx) = oneshot::channel::<()>();

        let mc3_hex = format!("0x{MULTICALL3_RUNTIME_HEX}");
        let weth_hex = format!("0x{WETH9_RUNTIME_HEX}");
        let guard_hex = format!("0x{}", hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mc3 = String::from(mc3_hex.as_str());
                        let weth = String::from(weth_hex.as_str());
                        let guard = String::from(guard_hex.as_str());
                        let counter = Arc::clone(&lazy_reads);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            let Ok(n) = stream.read(&mut buf).await else {
                                return;
                            };
                            let Some(raw) = buf.get(..n) else {
                                return;
                            };
                            let body = raw
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .and_then(|pos| raw.get(pos.saturating_add(4)..))
                                .unwrap_or(&[]);
                            let resp_body = handle_live_fork_rpc(
                                body,
                                guard_addr,
                                &mc3,
                                &weth,
                                &guard,
                                &counter,
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        });
                    }
                }
            }
        });

        Ok((port, tx))
    }

    fn handle_live_fork_rpc(
        body: &[u8],
        guard_addr: Address,
        mc3_hex: &str,
        weth_hex: &str,
        guard_hex: &str,
        lazy_reads: &AtomicUsize,
    ) -> String {
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
            return String::from(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32700,"message":"parse error"}}"#,
            );
        };
        if let Some(arr) = val.as_array() {
            let items: Vec<serde_json::Value> = arr
                .iter()
                .map(|req| {
                    build_live_fork_rpc_item(
                        req, guard_addr, mc3_hex, weth_hex, guard_hex, lazy_reads,
                    )
                })
                .collect();
            return serde_json::to_string(&items).unwrap_or_else(|_| String::from("[]"));
        }
        let single =
            build_live_fork_rpc_item(&val, guard_addr, mc3_hex, weth_hex, guard_hex, lazy_reads);
        serde_json::to_string(&single).unwrap_or_else(|_| String::from("{}"))
    }

    fn build_live_fork_rpc_item(
        req: &serde_json::Value,
        guard_addr: Address,
        mc3_hex: &str,
        weth_hex: &str,
        guard_hex: &str,
        lazy_reads: &AtomicUsize,
    ) -> serde_json::Value {
        let id = req.get("id").map_or_else(
            || serde_json::Value::Number(serde_json::Number::from(1u64)),
            |v| serde_json::from_str(&v.to_string()).unwrap_or(serde_json::Value::Null),
        );
        let method = req
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let params = req.get("params").and_then(serde_json::Value::as_array);
        let block_num: u64 = 24_000_000;
        let block_hash = format!("0x{:064x}", 0xAA01u64);
        let parent_hash = format!("0x{:064x}", 0xAA00u64);
        let zero32 = format!("0x{:064x}", 0u64);
        let zero_bloom = format!("0x{}", "00".repeat(256));

        let result = match method {
            "eth_chainId" => serde_json::Value::String(String::from("0x1")),
            "eth_blockNumber" => serde_json::Value::String(format!("0x{block_num:x}")),
            "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                "number": format!("0x{block_num:x}"),
                "hash": block_hash,
                "parentHash": parent_hash,
                "nonce": "0x0000000000000000",
                "sha3Uncles": zero32,
                "logsBloom": zero_bloom,
                "transactionsRoot": zero32,
                "stateRoot": format!("0x{:064x}", 0x55u64),
                "receiptsRoot": zero32,
                "miner": "0x0000000000000000000000000000000000000000",
                "difficulty": "0x0",
                "totalDifficulty": "0x0",
                "extraData": "0x",
                "size": "0x100",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "timestamp": "0x69200000",
                "baseFeePerGas": "0x3b9aca00",
                "blobGasUsed": "0x0",
                "excessBlobGas": "0x0",
                "mixHash": format!("0x{:064x}", 0x42u64),
                "transactions": [],
                "uncles": []
            }),
            "eth_getBalance" => {
                let _ = lazy_reads.fetch_add(1, Ordering::Relaxed);
                let addr_str = params
                    .and_then(|p| p.first())
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let sender_hex = format!("{DEFAULT_PREVIEW_SENDER:#x}");
                if addr_str.eq_ignore_ascii_case(&sender_hex) {
                    // 100 ETH in wei
                    serde_json::Value::String(String::from("0x56bc75e2d63100000"))
                } else {
                    serde_json::Value::String(String::from("0x0"))
                }
            }
            "eth_maxPriorityFeePerGas" => serde_json::json!("0x3b9aca00"),
            "eth_getTransactionCount" => serde_json::Value::String(String::from("0x0")),
            "eth_getStorageAt" => {
                let _ = lazy_reads.fetch_add(1, Ordering::Relaxed);
                serde_json::Value::String(zero32)
            }
            "eth_getCode" => {
                let addr_str = params
                    .and_then(|p| p.first())
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let mc3_addr = format!("{CANONICAL_MULTICALL3:#x}");
                let weth_addr = format!("{MAINNET_WETH:#x}");
                let guard_str = format!("{guard_addr:#x}");
                if addr_str.eq_ignore_ascii_case(&mc3_addr) {
                    serde_json::Value::String(String::from(mc3_hex))
                } else if addr_str.eq_ignore_ascii_case(&weth_addr) {
                    serde_json::Value::String(String::from(weth_hex))
                } else if addr_str.eq_ignore_ascii_case(&guard_str) {
                    serde_json::Value::String(String::from(guard_hex))
                } else {
                    serde_json::Value::String(String::from("0x"))
                }
            }
            _ => serde_json::Value::Null,
        };

        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end relayed live-fork REVM 43 regression test proving loopback RPC relay remains alive across lazy fork reads"
    )]
    async fn relayed_live_fork_simulation_keeps_loopback_relay_alive_across_revm_lazy_reads()
    -> Result<(), String> {
        let root = repo_root()?;
        let regs =
            WorkspaceRegistries::load(Some(&root)).map_err(|e| format!("load registries: {e}"))?;
        let weth_sha = regs
            .protocols
            .module_sha256("protocols/weth/protocol.hcl")
            .ok_or_else(|| String::from("missing weth protocol module sha256"))?;
        let hcl_src = format!(
            r#"
workspace "relay_live_fork_test" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "sequential_source_first"
  base_currency   = asset.usdc_eth
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "usdc_eth" {{
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
}}

use "wrap_eth" {{
  template = "weth.wrap_and_transfer_mainnet"
  params = {{
    amount    = 10000000000000000
    recipient = address("0x1111111111111111111111111111111111111111")
  }}
}}
"#
        );
        let source = SourceFile::new(FileId(0), "relay_live_fork.hcl", hcl_src.as_str())
            .map_err(|e| format!("SourceFile: {e}"))?;
        let opts = regs.protocols.build_compile_options(CompileMode::Plan);
        let outcome = compile_source(&source, Some(regs.contracts.as_ref()), &opts);
        if outcome.diagnostics.has_errors() {
            return Err(format!(
                "test HCL failed compiling: {:?}",
                outcome.diagnostics.diagnostics
            ));
        }
        let program = outcome
            .program
            .ok_or_else(|| String::from("missing CompiledProgram"))?;

        let mock_guard_addr = address!("0x0000000000000000000000000000000000009002");
        let lazy_reads = Arc::new(AtomicUsize::new(0));
        let (port, shutdown) =
            spawn_live_fork_mainnet_mock_rpc(mock_guard_addr, Arc::clone(&lazy_reads)).await?;
        let rpc_url = format!("http://127.0.0.1:{port}");

        let simulated = plan_lower_and_simulate_with_mode(
            SimulateStrategyParams {
                workspace_root: &regs.root,
                contracts: Arc::clone(&regs.contracts),
                program: &program,
                backend_override: None,
                sender_override: None,
                guard_address_override: Some(mock_guard_addr),
                rpc_url: Some(rpc_url.as_str()),
                erpc_base_url: hpm_rpc::DEFAULT_ERPC_BASE_URL,
                base_currency_raw: "USDC",
                nonce_override: None,
                execution: None,
            },
            RpcConnectMode::ForceLoopbackRelay,
        )
        .await
        .map_err(|e| format!("relayed live-fork simulation failed: {e}"))?;

        let _ = shutdown.send(());

        if simulated.simulation_mode != SimulationMode::LiveFork {
            return Err(format!(
                "expected SimulationMode::LiveFork, got {:?}",
                simulated.simulation_mode
            ));
        }
        if simulated.guard_status != GuardVerificationStatus::VerifiedOnchain {
            return Err(format!(
                "expected GuardVerificationStatus::VerifiedOnchain, got {:?}",
                simulated.guard_status
            ));
        }
        if simulated.guard_address != mock_guard_addr {
            return Err(format!(
                "expected guard address {mock_guard_addr:#x}, got {:#x}",
                simulated.guard_address
            ));
        }
        if !simulated.sim.simulation.report.success {
            return Err(format!(
                "expected relayed live-fork REVM execution to succeed, got revert: {:?}",
                simulated.sim.simulation.report.revert_reason
            ));
        }
        if simulated.sim.simulation.report.certificate.is_none() {
            return Err(String::from(
                "expected SimulationCertificate from relayed live-fork simulation",
            ));
        }
        let reads_observed = lazy_reads.load(Ordering::Relaxed);
        if reads_observed == 0 {
            return Err(String::from(
                "expected lazy REVM eth_getBalance/eth_getStorageAt reads over loopback relay",
            ));
        }
        Ok(())
    }

    #[test]
    fn canonical_weth_for_all_four_chains_matches_exact_deployments() -> Result<(), String> {
        use super::{AssetId, Chain, weth_for_chain};

        let cases: &[(Chain, Address)] = &[
            (
                Chain::EthereumMainnet,
                address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            ),
            (
                Chain::Base,
                address!("0x4200000000000000000000000000000000000006"),
            ),
            (
                Chain::Optimism,
                address!("0x4200000000000000000000000000000000000006"),
            ),
            (
                Chain::ArbitrumOne,
                address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"),
            ),
        ];
        for &(chain, expected) in cases {
            let actual = weth_for_chain(chain);
            if actual != expected {
                return Err(format!(
                    "weth_for_chain({chain:?}) returned {actual:#x}, expected {expected:#x}"
                ));
            }
            let resolved = crate::workspace::resolve_base_currency("WETH", chain)
                .map_err(|e| format!("resolve_base_currency(WETH, {chain:?}) failed: {e}"))?;
            if resolved.asset_id != AssetId::erc20(chain, expected) {
                return Err(format!(
                    "resolve_base_currency(WETH, {chain:?}) returned {:?}, expected {expected:#x}",
                    resolved.asset_id
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn cached_embedded_witness_bytecodes_match_fresh_decode_keccak_and_custom_fallback()
    -> Result<(), String> {
        let first = super::cached_embedded_witness_bytecodes()
            .map_err(|e| format!("first cached_embedded_witness_bytecodes: {e}"))?;
        let second = super::cached_embedded_witness_bytecodes()
            .map_err(|e| format!("second cached_embedded_witness_bytecodes: {e}"))?;
        let fresh_mc3 = super::decode_hex_bytes(MULTICALL3_RUNTIME_HEX)
            .map_err(|e| format!("fresh mc3 decode: {e}"))?;
        let fresh_weth = super::decode_hex_bytes(WETH9_RUNTIME_HEX)
            .map_err(|e| format!("fresh weth decode: {e}"))?;

        if first.multicall3 != fresh_mc3 || first.weth9 != fresh_weth {
            return Err(String::from(
                "cached witness bytecodes differ from fresh decode",
            ));
        }
        if !std::ptr::eq(first, second) {
            return Err(String::from(
                "LazyLock must return identical static reference",
            ));
        }
        if first.multicall3_hash != super::keccak256(&fresh_mc3)
            || first.weth9_hash != super::keccak256(&fresh_weth)
        {
            return Err(String::from(
                "cached witness codehashes differ from keccak256",
            ));
        }
        if super::cached_embedded_witness_codehash(first.multicall3.as_slice())
            != first.multicall3_hash
            || super::cached_embedded_witness_codehash(first.weth9.as_slice()) != first.weth9_hash
        {
            return Err(String::from("cached codehash fast-path mismatch"));
        }

        let custom = [0x60u8, 0x00, 0x60, 0x00, 0xf3];
        if super::cached_embedded_witness_codehash(&custom) != super::keccak256(custom) {
            return Err(String::from("custom slice fallback codehash mismatch"));
        }
        let prefix_len = first.weth9.len().saturating_sub(1);
        let prefix = first
            .weth9
            .get(..prefix_len)
            .ok_or_else(|| String::from("expected non-empty weth9 prefix"))?;
        if super::cached_embedded_witness_codehash(prefix) != super::keccak256(prefix) {
            return Err(String::from(
                "prefix slice sharing base pointer must NOT hit cached hash",
            ));
        }
        Ok(())
    }

    #[test]
    fn build_simulation_mandate_intersects_all_mandates_preserves_passive_and_never_widens()
    -> Result<(), String> {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("locate workspace root"))?;
        let regs = WorkspaceRegistries::load(Some(workspace_root))
            .map_err(|e| format!("load registries: {e}"))?;
        let weth_sha = regs
            .protocols
            .module_sha256("protocols/weth/protocol.hcl")
            .ok_or_else(|| String::from("weth sha"))?;

        let hcl = format!(
            r#"workspace "multi_mandate_check" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

risk_mandate "m_first" {{
  chains           = ["base", "mainnet"]
  protocols        = ["aave_v3", "uniswap_v3"]
  max_slippage_bps = 100
  max_drain_bps    = 150
}}

risk_mandate "m_second" {{
  chains           = ["base"]
  protocols        = ["aave_v3"]
  max_slippage_bps = 25
  max_drain_bps    = 40
  mode             = "passive"
}}
"#
        );

        let src = SourceFile::new(FileId(0), "multi_mandate.hcl", hcl.as_str())
            .map_err(|e| format!("source file: {e}"))?;
        let opts = regs.protocols.build_compile_options(CompileMode::Plan);
        let outcome = compile_source(&src, Some(regs.contracts.as_ref()), &opts);
        let program = outcome
            .program
            .ok_or_else(|| format!("compile failed: {:?}", outcome.diagnostics.diagnostics))?;

        let intersected = super::build_simulation_mandate(super::Chain::Base, &program)
            .map_err(|e| format!("expected valid intersection on Base: {e}"))?;
        if intersected.max_slippage_bps.raw() != 25 || intersected.max_drain_bps.raw() != 40 {
            return Err(format!(
                "expected tightest caps (25, 40), got ({}, {})",
                intersected.max_slippage_bps.raw(),
                intersected.max_drain_bps.raw()
            ));
        }
        if intersected.mode != super::MandateMode::Passive {
            return Err(format!(
                "Passive mode must be preserved, got {:?}",
                intersected.mode
            ));
        }
        if intersected.protocols.contains(&super::ProtocolId::Weth)
            || intersected.protocols.len() != 1
            || !intersected.protocols.contains(&super::ProtocolId::AaveV3)
        {
            return Err(format!(
                "protocol intersection must stay strictly {{AaveV3}} without injecting Weth, got {:?}",
                intersected.protocols
            ));
        }
        if super::build_simulation_mandate(super::Chain::EthereumMainnet, &program).is_ok() {
            return Err(String::from(
                "disallowed target chain EthereumMainnet must fail closed instead of widening mandate.chains",
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn fetch_live_nonce_and_codes_deduplicates_and_respects_nonce_override()
    -> Result<(), String> {
        let guard_addr = address!("0x0000000000000000000000000000000000009002");
        let missing_code_addr = address!("0x0000000000000000000000000000000000009999");
        let lazy_reads = Arc::new(AtomicUsize::new(0));
        let (port, shutdown) =
            spawn_live_fork_mainnet_mock_rpc(guard_addr, Arc::clone(&lazy_reads)).await?;
        let rpc_url = format!("http://127.0.0.1:{port}");

        let managed = super::connect_chain_rpc(
            super::Chain::EthereumMainnet,
            Some(rpc_url.as_str()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
        )
        .await
        .map_err(|e| format!("connect mock rpc: {e}"))?;
        let erpc = managed.client();
        let hdr = erpc
            .fetch_snapshot_header(
                super::Chain::EthereumMainnet,
                super::BlockNumberOrTag::Latest,
            )
            .await
            .map_err(|e| format!("fetch header: {e}"))?;

        let addrs = [
            CANONICAL_MULTICALL3,
            guard_addr,
            MAINNET_WETH,
            MAINNET_WETH,
            missing_code_addr,
        ];
        let (live_nonce, codes) = super::fetch_live_nonce_and_codes(
            erpc.as_ref(),
            &hdr,
            DEFAULT_PREVIEW_SENDER,
            None,
            &addrs,
        )
        .await
        .map_err(|e| format!("fetch_live_nonce_and_codes(None): {e}"))?;
        if live_nonce != 0 {
            return Err(format!("expected live nonce 0, got {live_nonce}"));
        }
        if codes.len() != 4 {
            return Err(format!(
                "expected 4 deduplicated code entries, got {}",
                codes.len()
            ));
        }
        if codes
            .get(&CANONICAL_MULTICALL3)
            .is_none_or(bytes::Bytes::is_empty)
        {
            return Err(String::from("expected non-empty Multicall3 bytecode"));
        }
        if codes.get(&guard_addr).is_none_or(bytes::Bytes::is_empty) {
            return Err(String::from("expected non-empty guard bytecode"));
        }
        if codes.get(&MAINNET_WETH).is_none_or(bytes::Bytes::is_empty) {
            return Err(String::from("expected non-empty WETH bytecode"));
        }
        if !codes
            .get(&missing_code_addr)
            .is_some_and(bytes::Bytes::is_empty)
        {
            return Err(String::from(
                "expected empty bytecode for undeployed address",
            ));
        }

        let (override_nonce, codes2) = super::fetch_live_nonce_and_codes(
            erpc.as_ref(),
            &hdr,
            DEFAULT_PREVIEW_SENDER,
            Some(42),
            &addrs,
        )
        .await
        .map_err(|e| format!("fetch_live_nonce_and_codes(Some(42)): {e}"))?;
        let _ = shutdown.send(());
        if override_nonce != 42 {
            return Err(format!("expected override nonce 42, got {override_nonce}"));
        }
        if codes2.len() != 4 {
            return Err(format!(
                "expected 4 code entries on second call, got {}",
                codes2.len()
            ));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "standalone reference translate_compiled_calls for bit-exact parity verification"
    )]
    fn reference_translate_compiled_calls(
        program: &hpm_hcl::CompiledProgram,
        bundle: &hpm_domain::AtomicBundle,
    ) -> Result<super::TranslatedCalls, crate::error::CliError> {
        let routed = hpm_runtime::compiled_bundle_swaps(program, bundle)
            .next()
            .is_some();
        let chain = bundle.chain;
        let mut calls = Vec::with_capacity(bundle.node_indices.len());
        let mut target_selectors: std::collections::BTreeMap<Address, Vec<[u8; 4]>> =
            std::collections::BTreeMap::new();
        let mut total_value = alloy_primitives::U256::ZERO;

        for &member in &bundle.node_indices {
            let Some(cc) = program.contract_call_for_node(hpm_execution_ir::NodeId(member.0))
            else {
                if routed
                    && program
                        .ir
                        .graph
                        .get_node(hpm_execution_ir::NodeId(member.0))
                        .is_some_and(|node| matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }))
                {
                    continue;
                }
                return Err(crate::error::CliError::policy_blocked(format!(
                    "bundle member {} has no concrete lowering",
                    member.0
                )));
            };
            if cc.chain != chain {
                return Err(crate::error::CliError::policy_blocked(format!(
                    "call '{}' targets chain {:?} which disagrees with bundle chain {:?}; cross-chain calls cannot be mixed into a single-chain atomic bundle",
                    cc.label, cc.chain, chain
                )));
            }
            let Some(sel) = cc.selector else {
                return Err(crate::error::CliError::policy_blocked(format!(
                    "call '{}' lacks a verified 4-byte ABI selector; raw unchecked calldata is disallowed",
                    cc.label
                )));
            };
            let entry = target_selectors.entry(cc.target).or_default();
            if !entry.contains(&sel) {
                entry.push(sel);
            }
            total_value = total_value.checked_add(cc.native_value).ok_or_else(|| {
                crate::error::CliError::usage(
                    "overflow summing payable native_value across compiled calls",
                )
            })?;
            let mut mapped_args = Vec::with_capacity(cc.args.len());
            for arg in &cc.args {
                let mapped = match &arg.value {
                    hpm_hcl::CompiledCallArgValue::Address(addr) => {
                        hpm_lowering::CallArg::pinned_address(
                            *addr,
                            hpm_lowering::CallArgRole::Recipient,
                        )
                    }
                    hpm_hcl::CompiledCallArgValue::Uint256(val) => hpm_lowering::CallArg::u256(
                        *val,
                        hpm_lowering::CallArgRole::BoundedAmount,
                        hpm_lowering::ArgMutability::Pinned,
                    ),
                    hpm_hcl::CompiledCallArgValue::Int256(val) => {
                        hpm_lowering::CallArg::StaticWord {
                            word: alloy_primitives::B256::from(val.to_be_bytes::<32>()),
                            role: hpm_lowering::CallArgRole::TickOrParam,
                            mutability: hpm_lowering::ArgMutability::Pinned,
                        }
                    }
                    hpm_hcl::CompiledCallArgValue::Bool(b) => {
                        let word_val = if *b {
                            alloy_primitives::U256::from(1u64)
                        } else {
                            alloy_primitives::U256::ZERO
                        };
                        hpm_lowering::CallArg::u256(
                            word_val,
                            hpm_lowering::CallArgRole::GenericStaticWord,
                            hpm_lowering::ArgMutability::Pinned,
                        )
                    }
                    hpm_hcl::CompiledCallArgValue::Bytes32(b32) => {
                        hpm_lowering::CallArg::StaticWord {
                            word: *b32,
                            role: hpm_lowering::CallArgRole::GenericStaticWord,
                            mutability: hpm_lowering::ArgMutability::Pinned,
                        }
                    }
                    hpm_hcl::CompiledCallArgValue::Bytes(raw) => {
                        hpm_lowering::CallArg::DynamicBytes {
                            data: bytes::Bytes::copy_from_slice(raw),
                            role: hpm_lowering::CallArgRole::RawBytesPayload,
                            mutability: hpm_lowering::ArgMutability::Pinned,
                        }
                    }
                    hpm_hcl::CompiledCallArgValue::Dynamic(_) => {
                        return Err(crate::error::CliError::usage(format!(
                            "call '{}' contains dynamic runtime SSA argument; specify a static value or lower via Weiroll",
                            cc.label
                        )));
                    }
                };
                mapped_args.push(mapped);
            }
            calls.push(hpm_lowering::LoweringCall {
                target: cc.target,
                selector: Some(sel),
                raw_calldata_override: None,
                call_kind: if cc.native_value > alloy_primitives::U256::ZERO {
                    hpm_lowering::CallKind::CallWithValue
                } else {
                    hpm_lowering::CallKind::Call
                },
                native_value: cc.native_value,
                args: mapped_args,
                return_mode: hpm_lowering::ReturnCaptureMode::Discard,
                caller_context: hpm_lowering::CallerContextRequirement::ContextAgnostic,
                failure_mode: hpm_lowering::CallFailureMode::MustSucceed,
            });
        }

        Ok(super::TranslatedCalls {
            calls,
            target_selectors,
            total_native_value: total_value,
        })
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all boundary promotions, sentinel selectors, orderings, and error paths"
    )]
    fn translate_compiled_calls_matches_reference_across_boundaries_orders_and_sentinels()
    -> Result<(), String> {
        let root = repo_root()?;
        let regs = WorkspaceRegistries::load(Some(&root)).map_err(|e| format!("regs: {e}"))?;
        let ex06 =
            std::fs::read_to_string(root.join("examples/06-base-weth-concrete-revm-call.hcl"))
                .map_err(|e| format!("read ex06: {e}"))?;
        let src = SourceFile::new(FileId(0), "ex06.hcl", &ex06).map_err(|e| format!("sf: {e}"))?;
        let opts = regs.protocols.build_compile_options(CompileMode::Plan);
        let base_prog = compile_source(&src, Some(regs.contracts.as_ref()), &opts)
            .program
            .ok_or_else(|| String::from("compile ex06 failed"))?;

        // Test crossing SMALL_SELECTOR_LIMIT (16) and SMALL_TARGET_LIMIT (8), sentinel selectors
        // (0x00000000 & 0xffffffff), duplicates, sparse gaps, and reversed node order.
        let configs: &[(usize, usize, bool)] = &[
            (1, 1, false),
            (16, 1, false),
            (17, 1, false),
            (128, 1, false),
            (128, 1, true),
            (8, 8, false),
            (9, 9, false),
            (160, 32, false),
            (160, 32, true),
        ];

        for &(n_calls, n_targets, reverse_order) in configs {
            let mut prog = base_prog.clone();
            prog.contract_calls.clear();
            let mut node_indices = Vec::with_capacity(n_calls);
            for i in 0..n_calls {
                // Use sparse node IDs (i * 3) to test gap cursor + binary_search paths.
                let nid =
                    u32::try_from(i.saturating_mul(3)).map_err(|e| format!("nid overflow: {e}"))?;
                let mut addr_bytes = [0u8; 20];
                let tgt_id = u16::try_from(i % n_targets).map_err(|e| format!("tgt: {e}"))?;
                addr_bytes[18..20].copy_from_slice(&tgt_id.to_be_bytes());
                // Include sentinel selectors 0x00000000, 0xffffffff, and periodic duplicates.
                let sel = match i {
                    0 => [0x00, 0x00, 0x00, 0x00],
                    1 => [0xff, 0xff, 0xff, 0xff],
                    k if k % 5 == 0 => [0x00, 0x00, 0x00, 0x00],
                    k if k % 7 == 0 => [0xff, 0xff, 0xff, 0xff],
                    k => u32::try_from(k).unwrap_or(0).to_be_bytes(),
                };
                prog.contract_calls.push(hpm_hcl::CompiledContractCall {
                    node_id: hpm_execution_ir::NodeId(nid),
                    label: format!("call_{i}"),
                    chain: super::Chain::Base,
                    target: Address::from(addr_bytes),
                    contract_alias: String::from("tgt"),
                    method_name: Some(String::from("exec")),
                    selector: Some(sel),
                    native_value: alloy_primitives::U256::from(u64::from(nid)),
                    native_value_input: None,
                    args: vec![hpm_hcl::CompiledCallArg {
                        abi_type: String::from("address"),
                        value_id: hpm_execution_ir::ValueId(0),
                        value: hpm_hcl::CompiledCallArgValue::Address(DEFAULT_PREVIEW_SENDER),
                    }],
                    encoded_calldata: None,
                });
                node_indices.push(hpm_domain::GraphIdx(nid));
            }
            if reverse_order {
                node_indices.reverse();
            }
            let bundle = hpm_domain::AtomicBundle {
                bundle_id: 0,
                execution_id: alloy_primitives::B256::ZERO,
                wave: 0,
                chain: super::Chain::Base,
                target: hpm_domain::ExecutionTarget::Multicall3,
                sender: DEFAULT_PREVIEW_SENDER,
                executor: CANONICAL_MULTICALL3,
                node_indices,
                required_boundaries: Vec::new(),
                calldata_hash: alloy_primitives::B256::ZERO,
                approval_digest: alloy_primitives::B256::ZERO,
                simulation: None,
            };

            let opt = super::translate_compiled_calls(&prog, &bundle).map_err(|e| {
                format!("opt translate ({n_calls},{n_targets},{reverse_order}): {e}")
            })?;
            let ref_out = reference_translate_compiled_calls(&prog, &bundle).map_err(|e| {
                format!("ref translate ({n_calls},{n_targets},{reverse_order}): {e}")
            })?;

            if opt.calls != ref_out.calls {
                return Err(format!(
                    "calls mismatch for ({n_calls},{n_targets},{reverse_order})"
                ));
            }
            if opt.target_selectors != ref_out.target_selectors {
                return Err(format!(
                    "target_selectors mismatch for ({n_calls},{n_targets},{reverse_order})"
                ));
            }
            if opt.total_native_value != ref_out.total_native_value {
                return Err(format!(
                    "total_native_value mismatch for ({n_calls},{n_targets},{reverse_order})"
                ));
            }
        }

        // Error-path parity: missing node member must fail with identical error.
        let bad_bundle = hpm_domain::AtomicBundle {
            bundle_id: 0,
            execution_id: alloy_primitives::B256::ZERO,
            wave: 0,
            chain: super::Chain::Base,
            target: hpm_domain::ExecutionTarget::Multicall3,
            sender: DEFAULT_PREVIEW_SENDER,
            executor: CANONICAL_MULTICALL3,
            node_indices: vec![hpm_domain::GraphIdx(999_999)],
            required_boundaries: Vec::new(),
            calldata_hash: alloy_primitives::B256::ZERO,
            approval_digest: alloy_primitives::B256::ZERO,
            simulation: None,
        };
        let err_opt = super::translate_compiled_calls(&base_prog, &bad_bundle)
            .err()
            .ok_or_else(|| String::from("expected missing member error from opt"))?;
        let err_ref = reference_translate_compiled_calls(&base_prog, &bad_bundle)
            .err()
            .ok_or_else(|| String::from("expected missing member error from ref"))?;
        if err_opt.to_string() != err_ref.to_string() {
            return Err(format!("error mismatch: {err_opt} vs {err_ref}"));
        }
        Ok(())
    }
}
