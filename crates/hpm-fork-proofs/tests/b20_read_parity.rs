//! B20 read parity on a Base fork (design §5.9 SIM-01 and "Upgrades the pin does not know";
//! Appendix A.5).
//!
//! At the design's pinned Base block 64,184,800 (Denim), `hpm-sim` reads the accounting token of
//! Makina's yNVDAc machine, a B20 precompile token, through its own RPC fork database
//! ([`ErpcForkDb`]) and its own Base EVM stack. The return bytes of `balanceOf` (the machine and
//! its redeemer), `totalSupply` and `decimals` must equal `eth_call` at the same block, both on
//! the chain itself (`HPM_BASE_FORK_URL`) and on the local `base-anvil` fork the simulator reads
//! state through.
//!
//! Nothing is signed or sent: the reads run from a caller that holds no key, at a zero base fee,
//! so no account is funded and no cheat is used (`ADR-003`).
//!
//! Environment: `HPM_BASE_FORK_URL` (archive-capable; default `https://mainnet.base.org`, never
//! publicnode) and the pinned `base-anvil` build from `scripts/base-anvil/install.sh`
//! (`BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/<VERSION>`,
//! with `VERSION` read from that script at run time).

#![expect(
    clippy::expect_used,
    reason = "a live fork proof asserts its setup invariants loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use alloy_rpc_client::RpcClient;
use alloy_sol_types::{SolCall, sol};
use base_common_evm::BaseUpgrade;
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_fork_proofs::zero_l1_fee_base_config;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader,
    build_strict_erpc_http_client,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, ErpcForkDb, PostConditionEnforcement, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, SimulationRequest, Simulator,
};
use serde::Deserialize;
use url::Url;

/// The Base block every pin of the design was read at (design Appendix A).
const PIN_BLOCK: u64 = 64_184_800;
/// Makina yNVDAc machine on Base (design Appendix A.5).
const YNVDAC_MACHINE: Address = address!("0x473aD980F67487C03A8cf2A50C2a501C488bF9a3");
/// Makina yNVDAc redeemer on Base (design Appendix A.5).
const YNVDAC_REDEEMER: Address = address!("0x4026E6fBaB698F338046ef86007aE5936aDDa1a7");
/// yNVDAc accounting token `NVDAc`, a B20 precompile token (design Appendix A.5).
const NVDAC: Address = address!("0xb20000000000000000000078ee7ce2fE4908108C");

const DEFAULT_BASE_FORK_URL: &str = "https://mainnet.base.org";
/// The script that installs base-anvil; its `VERSION=` line names the build to launch.
const BASE_ANVIL_INSTALL_SCRIPT: &str = "scripts/base-anvil/install.sh";
const NODE_STARTUP_TIMEOUT: Duration = Duration::from_secs(90);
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

// ------------------------------------------------------------------ local base-anvil fork node

/// The base-anvil release the install script pins (its one `VERSION=` line), read at run time so
/// a re-pin of the script never leaves this proof launching an older build.
fn base_anvil_version() -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(BASE_ANVIL_INSTALL_SCRIPT);
    let text = std::fs::read_to_string(&script).expect("read scripts/base-anvil/install.sh");
    let mut versions = text
        .lines()
        .filter_map(|line| line.strip_prefix("VERSION="))
        .filter_map(|value| value.split_whitespace().next());
    let version = versions.next().expect("install.sh assigns VERSION");
    assert!(
        versions.next().is_none(),
        "install.sh assigns VERSION exactly once"
    );
    version.to_owned()
}

fn base_anvil_bin() -> PathBuf {
    if let Some(dir) = std::env::var_os("BASE_ANVIL_BIN_DIR") {
        return PathBuf::from(dir).join("anvil");
    }
    let home = std::env::var_os("BASE_ANVIL_HOME").map_or_else(
        || {
            let user_home = std::env::var_os("HOME").expect("HOME is set");
            PathBuf::from(user_home).join(".local/share/hpm/base-anvil")
        },
        PathBuf::from,
    );
    home.join(base_anvil_version()).join("anvil")
}

fn reserve_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral loopback port");
    listener
        .local_addr()
        .expect("read the ephemeral port")
        .port()
}

/// A `base-anvil` node forking Base at [`PIN_BLOCK`], killed and reaped on drop.
struct ForkNode {
    child: Child,
    erpc: Arc<ErpcClient>,
}

impl Drop for ForkNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ForkNode {
    async fn spawn(fork_url: &str) -> Self {
        let port = reserve_loopback_port();
        let bin = base_anvil_bin();
        let child = Command::new(&bin)
            .args(["--base", "--fork-url", fork_url, "--fork-block-number"])
            .arg(PIN_BLOCK.to_string())
            .args(["--chain-id", "8453", "--host", "127.0.0.1", "--port"])
            .arg(port.to_string())
            .arg("--silent")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                format!(
                    "cannot start {} (run scripts/base-anvil/install.sh): {e}",
                    bin.display()
                )
            })
            .expect("start the base-anvil fork node");
        let url = Url::parse(&format!("http://127.0.0.1:{port}")).expect("loopback url");
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("loopback eRPC config");
        let node = Self {
            child,
            erpc: Arc::new(ErpcClient::new(config).expect("loopback eRPC client")),
        };
        node.wait_until_serving().await;
        node
    }

    async fn wait_until_serving(&self) {
        let start = Instant::now();
        while self
            .erpc
            .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(PIN_BLOCK))
            .await
            .is_err()
        {
            assert!(
                start.elapsed() < NODE_STARTUP_TIMEOUT,
                "base-anvil did not serve block {PIN_BLOCK} within {NODE_STARTUP_TIMEOUT:?}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

// ------------------------------------------------------------------ eth_call on the chain itself

/// The one field of an `eth_getBlockByNumber` result the proof compares.
#[derive(Debug, Deserialize)]
struct BlockHash {
    hash: B256,
}

/// `eth_call` at [`PIN_BLOCK`] against the upstream Base node, the ground truth.
struct Upstream {
    client: RpcClient,
}

impl Upstream {
    fn new(fork_url: &str) -> Self {
        let url = Url::parse(fork_url).expect("HPM_BASE_FORK_URL is a URL");
        let http = build_strict_erpc_http_client().expect("hardened HTTP client");
        Self {
            client: RpcClient::new_http_with_client(http, url),
        }
    }

    async fn block_hash(&self) -> B256 {
        let block: BlockHash = self
            .client
            .request(
                "eth_getBlockByNumber",
                (BlockNumberOrTag::Number(PIN_BLOCK), false),
            )
            .await
            .expect("upstream eth_getBlockByNumber returns a block with a 32-byte hash");
        block.hash
    }

    async fn eth_call(&self, to: Address, calldata: &Bytes) -> Bytes {
        let call = serde_json::json!({ "to": to, "data": calldata });
        self.client
            .request("eth_call", (call, BlockNumberOrTag::Number(PIN_BLOCK)))
            .await
            .expect("upstream eth_call")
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
    let fork_url =
        std::env::var("HPM_BASE_FORK_URL").unwrap_or_else(|_| DEFAULT_BASE_FORK_URL.to_owned());
    let upstream = Upstream::new(&fork_url);
    let node = ForkNode::spawn(&fork_url).await;

    // The fork serves the chain's own block, and hpm-sim runs it under Denim rules.
    let header = node
        .erpc
        .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(PIN_BLOCK))
        .await
        .expect("pinned header from the fork");
    assert_eq!(header.block_number, PIN_BLOCK);
    assert_eq!(
        header.block_hash,
        upstream.block_hash().await,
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
        matches!(&rules, ChainSimulator::BaseMainnet(ctx) if ctx.spec_id.upgrade() == BaseUpgrade::Denim),
        "block {PIN_BLOCK} runs under Denim rules in hpm-sim"
    );

    // hpm-sim, in process, over its RPC fork database.
    let erpc = Arc::clone(&node.erpc);
    let in_process = tokio::task::spawn_blocking(move || simulate_reads(erpc, header))
        .await
        .expect("simulation task joins");

    for (read, sim_bytes) in reads().iter().zip(&in_process) {
        let on_chain = upstream.eth_call(NVDAC, &read.calldata).await;
        let on_fork = Bytes(
            node.erpc
                .eth_call_pinned(&header, NVDAC, read.calldata.0.clone())
                .await
                .expect("eth_call on the fork node"),
        );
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
}
