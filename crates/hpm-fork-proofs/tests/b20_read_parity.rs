//! B20 read parity on a Base fork (design §5.9 SIM-01 and "Upgrades the pin does not know";
//! Appendix A.5).
//!
//! At the design's pinned Base block 64,184,800 (Denim), `hpm-sim` reads the accounting token of
//! Makina's yNVDAc machine, a B20 precompile token, through its own RPC fork database
//! ([`ErpcForkDb`]) and its own Base EVM stack. The return bytes of `balanceOf` (the machine and
//! its redeemer), `totalSupply` and `decimals` must equal `eth_call` at the same block, both on
//! the chain itself and on the local `base-anvil` fork the simulator reads state through.
//!
//! The chain itself is read through eRPC (`ADR-001`): an [`ErpcClient`] on `HPM_ERPC_URL`
//! (default `http://127.0.0.1:4000`, the `infra/erpc` stack; any loopback or cluster eRPC whose
//! Base upstreams can serve the pinned block), held to the endpoint policy every `hpm` read is
//! held to, and independent of the fork node. The fork node forks from `HPM_BASE_FORK_URL`.
//!
//! Nothing is signed or sent: the reads run from a caller that holds no key, at a zero base fee,
//! so no account is funded and no cheat is used (`ADR-003`).
//!
//! Environment: `HPM_ERPC_URL` (a loopback or cluster eRPC with an archive-capable Base
//! upstream), `HPM_BASE_FORK_URL` (archive-capable; default `https://mainnet.base.org`, never
//! publicnode) and the pinned `base-anvil` build from `scripts/base-anvil/install.sh`
//! (`BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`).
//! The fork node is the harness's (`EphemeralAnvilHarness`, scenario
//! `ForkScenario::B20ReadParity`): it qualifies the build, waits for the child's own listener,
//! checks the pin, serves every read through its child-bound link, and the proof ends with
//! `finish`, which confirms that the node it started answered every call.

#![expect(
    clippy::expect_used,
    reason = "a live fork proof asserts its setup invariants loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_fork_proofs::pins::base;
use hpm_fork_proofs::{
    DEFAULT_BASE_FORK_URL, EphemeralAnvilHarness, ForkScenario, zero_l1_fee_base_config,
};
use hpm_rpc::{DEFAULT_ERPC_BASE_URL, ErpcClient, ErpcConfig, RpcError, SnapshotHeader};
use hpm_sim::{
    BaseL1FeeConfig, BaseUpgradeId, ChainSimulator, ErpcForkDb, PostConditionEnforcement,
    RegistryEnforcement, SimBackendDb, SimulationBlockMode, SimulationRequest, Simulator,
};
use url::Url;

/// The Base block every pin of the design was read at (design Appendix A).
const PIN_BLOCK: u64 = 64_184_800;
/// Makina yNVDAc machine on Base (design Appendix A.5).
const YNVDAC_MACHINE: Address = base::YNVDAC_MACHINE.address;
/// Makina yNVDAc redeemer on Base (design Appendix A.5).
const YNVDAC_REDEEMER: Address = base::YNVDAC_REDEEMER.address;
/// yNVDAc accounting token `NVDAc`, a B20 precompile token (design Appendix A.5).
const NVDAC: Address = base::NVDAC.address;

/// Names the eRPC gateway that serves the independent upstream reads.
const ERPC_URL_ENV: &str = "HPM_ERPC_URL";
const READ_GAS_LIMIT: u64 = 1_000_000;
const MAX_CALL_FRAMES: usize = 32;

sol! {
    function balanceOf(address account) external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function decimals() external view returns (uint8);
}

/// One B20 view read compared across the three executors.
#[derive(Debug)]
struct Read {
    label: &'static str,
    calldata: Bytes,
}

/// The reads, in the order the in-process bundle sends them: `balanceOf(machine)`,
/// `balanceOf(redeemer)`, `totalSupply()`, `decimals()`.
fn reads() -> [Read; 4] {
    [
        Read {
            label: "balanceOf(machine)",
            calldata: balanceOfCall {
                account: YNVDAC_MACHINE,
            }
            .abi_encode()
            .into(),
        },
        Read {
            label: "balanceOf(redeemer)",
            calldata: balanceOfCall {
                account: YNVDAC_REDEEMER,
            }
            .abi_encode()
            .into(),
        },
        Read {
            label: "totalSupply()",
            calldata: totalSupplyCall {}.abi_encode().into(),
        },
        Read {
            label: "decimals()",
            calldata: decimalsCall {}.abi_encode().into(),
        },
    ]
}

/// Caller of the in-process reads: an address nobody holds a key for, with no code, no balance
/// and nonce zero at the pinned block.
fn read_caller() -> Address {
    Address::from_word(keccak256("hpm.fork-proofs.b20_read_parity.caller"))
}

// ------------------------------------------------------------------ the chain itself, via eRPC

/// The ground truth: Base at [`PIN_BLOCK`], read through an eRPC gateway that `ErpcConfig`
/// accepts (`ADR-001`), never through the fork node.
struct Upstream {
    erpc: ErpcClient,
}

impl Upstream {
    /// An upstream on the eRPC gateway at `base_url` (`<base_url>/main/evm/8453`), held to the
    /// default endpoint policy (loopback or cluster-internal eRPC only).
    fn from_base_url(base_url: &str) -> Result<Self, RpcError> {
        let config = ErpcConfig::from_base_url(base_url, &[Chain::Base])?;
        Ok(Self {
            erpc: ErpcClient::new(config)?,
        })
    }

    /// The upstream on `HPM_ERPC_URL`, else the default local gateway.
    fn from_env() -> Self {
        let base_url = std::env::var(ERPC_URL_ENV).ok();
        let base_url = base_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .unwrap_or(DEFAULT_ERPC_BASE_URL);
        Self::from_base_url(base_url).expect("HPM_ERPC_URL is an approved eRPC gateway")
    }

    /// The header of [`PIN_BLOCK`].
    async fn header(&self) -> SnapshotHeader {
        self.erpc
            .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(PIN_BLOCK))
            .await
            .expect("eRPC serves the pinned Base block through an archive upstream")
    }

    /// `eth_call` at `header`'s block through eRPC's archive tier (`eth_call_archive`, SPEC-08
    /// §4.3), addressed by number as `hpm-rpc` addresses archive reads. The caller has checked
    /// `header`'s hash against the fork's, and a block this deep is final.
    async fn eth_call(&self, header: &SnapshotHeader, to: Address, calldata: &Bytes) -> Bytes {
        Bytes(
            self.erpc
                .eth_call_archive(Chain::Base, header.block_number, to, calldata.0.clone())
                .await
                .expect("eth_call through eRPC's archive tier at the pinned block"),
        )
    }
}

// ------------------------------------------------------------------ hpm-sim in process

fn read_mandate() -> RiskMandate {
    RiskMandate {
        name: "b20-read-parity".to_owned(),
        chains: BTreeSet::from([Chain::Base]),
        protocols: BTreeSet::from([ProtocolId::Weth]),
        max_slippage_bps: Bps::new(0).expect("bps"),
        max_drain_bps: Bps::new(0).expect("bps"),
        health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
            .expect("health band"),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

/// One read-only transaction per [`Read`], sent to `token` from [`read_caller`] at a zero fee.
fn read_bundle(header: &SnapshotHeader, mandate: &RiskMandate, token: Address) -> LoweredBundle {
    let txs: Vec<RawCallTx> = reads()
        .into_iter()
        .map(|read| RawCallTx {
            to: token,
            value: U256::ZERO,
            call_data: bytes::Bytes::copy_from_slice(&read.calldata),
        })
        .collect();
    let transactions = txs
        .iter()
        .zip(0_u64..)
        .map(|(tx, nonce)| SealedTxEnvelope {
            to: tx.to,
            value: tx.value,
            nonce,
            data: tx.call_data.clone(),
        })
        .collect();
    LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(keccak256("hpm.fork-proofs.b20_read_parity.program")),
        wave: 0,
        chain: Chain::Base,
        target: ExecutionTarget::RawCalldata,
        sender: read_caller(),
        executor: read_caller(),
        target_address: token,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        gas_limit: READ_GAS_LIMIT,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        transactions,
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata { txs },
    }
}

/// The reads execute on the post-state of [`PIN_BLOCK`], which is the state `eth_call` at that
/// block executes on. The block env is the child's with a zero base fee and zero L1 fee, so the
/// keyless caller needs no funds; no B20 view reads the block env.
fn read_request(header: SnapshotHeader, mandate: RiskMandate) -> SimulationRequest<'static> {
    let child_block = header.block_number + 1;
    SimulationRequest {
        plan_id: PlanId(keccak256("hpm.fork-proofs.b20_read_parity.plan")),
        header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: child_block,
            next_timestamp: header.timestamp + 2,
            next_base_fee: Some(0),
        },
        beneficiary: Address::ZERO,
        prevrandao: header.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config: zero_l1_fee_base_config(child_block),
        mandate,
        base_currency: AssetId::native(Chain::Base),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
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
        max_call_frames: MAX_CALL_FRAMES,
    }
}

/// Runs every [`Read`] through `hpm-sim` over its RPC fork database and returns the return bytes
/// of each top-level call, in the order of [`reads`].
fn simulate_reads(erpc: Arc<ErpcClient>, header: SnapshotHeader) -> [Bytes; 4] {
    let fork_db = ErpcForkDb::new(erpc, header, BTreeMap::new()).expect("hpm-sim fork database");
    let simulator = Simulator::new(SimBackendDb::ErpcFork(fork_db));
    let mandate = read_mandate();
    let bundle = read_bundle(&header, &mandate, NVDAC);
    let output = simulator
        .simulate_bundle(&bundle, &read_request(header, mandate))
        .expect("hpm-sim executes the B20 reads");
    assert!(
        output.report.success,
        "every B20 read succeeds in hpm-sim: {:?}",
        output.report.revert_reason
    );
    let outputs: Vec<Bytes> = output
        .call_frames
        .into_iter()
        .filter(|frame| frame.depth == 0)
        .map(|frame| {
            assert!(
                frame.target == NVDAC && frame.succeeded,
                "top-level frame {frame:?} is a successful call to the B20 token"
            );
            frame.output
        })
        .collect();
    <[Bytes; 4]>::try_from(outputs).expect("one top-level frame per read")
}

// ------------------------------------------------------------------ the proof

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn b20_reads_in_hpm_sim_equal_eth_call_at_the_pinned_block() {
    let scenario = ForkScenario::B20ReadParity;
    assert_eq!(scenario.block().number, PIN_BLOCK, "the design's pin");
    let upstream = Upstream::from_env();
    // Spawn qualifies the build, waits for the child's own listener and checks the pin;
    // overlap it with the independent upstream header read.
    let launch_cfg = scenario
        .launch_config()
        .expect("a base-anvil build directory and a cache directory");
    let (upstream_header, harness) =
        tokio::join!(upstream.header(), EphemeralAnvilHarness::spawn(launch_cfg));
    assert_eq!(upstream_header.block_number, PIN_BLOCK);
    let harness = harness.expect("the pinned base-anvil fork (run scripts/base-anvil/install.sh)");
    let erpc = harness.erpc();

    // The fork serves the chain's own block, and hpm-sim runs it under Denim rules.
    let header = harness
        .latest_header()
        .await
        .expect("pinned head from the fork");
    assert_eq!(
        (header.block_number, header.block_hash),
        (PIN_BLOCK, scenario.block().hash),
        "the fork's head is the pin"
    );
    assert_eq!(
        header.block_hash, upstream_header.block_hash,
        "the fork node serves the chain's block {PIN_BLOCK}"
    );
    let rules = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::ZERO,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("hpm-sim supports the pinned block");
    assert!(
        matches!(&rules, ChainSimulator::BaseMainnet(ctx) if ctx.upgrade == BaseUpgradeId::Denim),
        "block {PIN_BLOCK} runs under Denim rules in hpm-sim"
    );

    // Overlap hpm-sim's in-process RPC fork database run with all 8 independent eth_call reads
    // (4 upstream via eRPC + 4 on the local fork node), then verify parity in exact order.
    let sim_erpc = Arc::clone(&erpc);
    let all_reads = reads();
    let [r0, r1, r2, r3] = &all_reads;
    let fetch_pair = |read: &Read| {
        let upstream = &upstream;
        let erpc = &erpc;
        let calldata = read.calldata.clone();
        async move {
            let (on_chain, on_fork) = tokio::join!(
                upstream.eth_call(&upstream_header, NVDAC, &calldata),
                erpc.eth_call_pinned(&header, NVDAC, calldata.0.clone()),
            );
            (on_chain, Bytes(on_fork.expect("eth_call on the fork node")))
        }
    };
    let (in_process, (c0, f0), (c1, f1), (c2, f2), (c3, f3)) = tokio::join!(
        async move {
            tokio::task::spawn_blocking(move || simulate_reads(sim_erpc, header))
                .await
                .expect("simulation task joins")
        },
        fetch_pair(r0),
        fetch_pair(r1),
        fetch_pair(r2),
        fetch_pair(r3),
    );

    for ((read, sim_bytes), (on_chain, on_fork)) in
        all_reads
            .iter()
            .zip(&in_process)
            .zip([(c0, f0), (c1, f1), (c2, f2), (c3, f3)])
    {
        assert_eq!(
            sim_bytes, &on_chain,
            "{}: hpm-sim differs from eth_call on Base at block {PIN_BLOCK}",
            read.label
        );
        assert_eq!(
            on_fork, on_chain,
            "{}: base-anvil differs from eth_call on Base at block {PIN_BLOCK}",
            read.label
        );
    }

    // Equal zeros would prove nothing: the redeemer holds NVDAc, the supply is live and NVDAc
    // has 8 decimals. The machine's own balance is zero at the pin (its funds sit elsewhere).
    let [_machine, redeemer, supply, decimals] = &in_process;
    let redeemer = balanceOfCall::abi_decode_returns(redeemer).expect("uint256 balance");
    let supply = totalSupplyCall::abi_decode_returns(supply).expect("uint256 supply");
    let decimals = decimalsCall::abi_decode_returns(decimals).expect("uint8 decimals");
    assert!(
        redeemer > U256::ZERO,
        "the yNVDAc redeemer holds NVDAc at block {PIN_BLOCK}"
    );
    assert!(
        supply > U256::ZERO,
        "NVDAc has a live supply at block {PIN_BLOCK}"
    );
    assert_eq!(decimals, 8, "NVDAc has 8 decimals");
    // The node this proof started still runs, so it answered every call on its port.
    harness
        .finish()
        .await
        .expect("the node this proof started answered every call");
}

#[test]
fn upstream_oracle_is_held_to_the_erpc_endpoint_policy() {
    // ADR-001: every read goes through an eRPC endpoint `ErpcConfig` accepts. A public node URL
    // such as the default fork URL is not one; the local eRPC gateway is.
    assert!(
        Upstream::from_base_url(DEFAULT_BASE_FORK_URL).is_err(),
        "the upstream oracle must refuse {DEFAULT_BASE_FORK_URL}, which bypasses eRPC"
    );
    let gateway = Upstream::from_base_url(DEFAULT_ERPC_BASE_URL).expect("the local eRPC gateway");
    let endpoint = gateway
        .erpc
        .config()
        .endpoints()
        .get(&Chain::Base)
        .map(Url::as_str);
    assert_eq!(
        endpoint,
        Some("http://127.0.0.1:4000/main/evm/8453"),
        "Base reads go to the gateway's Base network"
    );
}
