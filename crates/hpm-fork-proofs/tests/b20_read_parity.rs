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
//! Only the pinned base-anvil build runs: a private copy of its `anvil` whose SHA-256 equals the
//! digest pinned for this platform and which reports the pinned version and commit, whichever
//! directory it came from (a minimal copy of PR-05's harness qualification, design §11.1, which
//! replaces it).
//!
//! Nothing is signed or sent: the reads run from a caller that holds no key, at a zero base fee,
//! so no account is funded and no cheat is used (`ADR-003`).
//!
//! Environment: `HPM_ERPC_URL` (a loopback or cluster eRPC with an archive-capable Base
//! upstream), `HPM_BASE_FORK_URL` (archive-capable; default `https://mainnet.base.org`, never
//! publicnode) and the pinned `base-anvil` build from `scripts/base-anvil/install.sh`
//! (`BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`).

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a live fork proof asserts its setup invariants loudly, with the refusal in the message"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
use alloy_sol_types::{SolCall, sol};
use base_common_evm::BaseUpgrade;
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_fork_proofs::zero_l1_fee_base_config;
use hpm_rpc::{
    DEFAULT_ERPC_BASE_URL, ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode,
    RpcError, SnapshotHeader,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, ErpcForkDb, PostConditionEnforcement, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, SimulationRequest, Simulator,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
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
/// Names the eRPC gateway the upstream reads go through (as the `hpm` CLI does).
const ERPC_URL_ENV: &str = "HPM_ERPC_URL";
/// The script that installs base-anvil; a unit test holds the pins below to it.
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

// ------------------------------------------------------------------ the pinned base-anvil build
//
// A minimal copy of PR-05's node qualification (`hpm-fork-proofs` `pins.rs`, design §11.1), with
// its constants. PR-05 moves the proof onto the harness, which qualifies every node it launches;
// this block is then deleted.

/// The base-anvil release `install.sh` pins (`VERSION`), also its install subdirectory.
const BASE_ANVIL_RELEASE: &str = "v1.5.1";
/// The version the pinned `anvil --version` reports.
const BASE_ANVIL_VERSION: &str = "1.6.0-v1.5.1";
/// The source commit the pinned `anvil --version` reports (`install.sh`'s `SOURCE_COMMIT`).
const BASE_ANVIL_COMMIT: &str = "571865d16650580623d69a1eba4840badbaa1843";

/// One platform's pinned build: `std::env::consts` OS and arch, `install.sh`'s `uname` key, the
/// release archive's SHA-256 (`install.sh`'s `SHA`) and the SHA-256 of the `anvil` in it.
struct PlatformDigest {
    os: &'static str,
    arch: &'static str,
    uname: &'static str,
    archive_sha256: B256,
    anvil_sha256: B256,
}

/// base-anvil v1.5.1's `anvil` per platform, as PR-05 pins it (derived 2026-11-30 from the four
/// release archives `install.sh` pins).
const BASE_ANVIL_DIGESTS: [PlatformDigest; 4] = [
    PlatformDigest {
        os: "linux",
        arch: "x86_64",
        uname: "Linux-x86_64",
        archive_sha256: b256!("0x9fc087a687e48ec626bcac9d86e67737f7cf095d11bd2033227fe4ccbdcb14ff"),
        anvil_sha256: b256!("0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"),
    },
    PlatformDigest {
        os: "linux",
        arch: "aarch64",
        uname: "Linux-aarch64",
        archive_sha256: b256!("0xb8d4e274b7a1a96ac6c6aa1eaff61258da54edc37283e29134d5db3a231d42ab"),
        anvil_sha256: b256!("0x1a1aab32ec410f0b79c8c639ce69c1587de3b6865aa7db3c93624f0c93ddb819"),
    },
    PlatformDigest {
        os: "macos",
        arch: "aarch64",
        uname: "Darwin-arm64",
        archive_sha256: b256!("0x9078ca5bb8fb877a47cb3164714c87ffd50fe7f852d33319c3c0968215d71853"),
        anvil_sha256: b256!("0x25456925c3d9d2f960e6f4bbccf46606ae0e3f5b1fc822f5c55c29b2ddd1d352"),
    },
    PlatformDigest {
        os: "macos",
        arch: "x86_64",
        uname: "Darwin-x86_64",
        archive_sha256: b256!("0x5a583064bfbc3a5e72430091b83550d9e4b1fb8b6a1aecdc8230824d99ec726d"),
        anvil_sha256: b256!("0x56bec5f209a017a92da758bec496c56afd8526d7896726c60b5cdff4ef7cbe78"),
    },
];

/// Why a node binary was not run.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// No digest is pinned for this platform.
    UnpinnedPlatform,
    /// The installed binary cannot be opened.
    Unusable(io::ErrorKind),
    /// The private copy cannot be written or run.
    Staging(io::ErrorKind),
    /// The copy's SHA-256 differs from the pinned digest.
    Checksum { expected: B256, found: B256 },
    /// `anvil --version` failed or printed no version and commit.
    NoVersionReport,
    /// The copy reports another build.
    Build { version: String, commit: String },
}

/// A checked private copy of the pinned `anvil`; the bytes checked are the bytes that run.
/// Dropping it removes the copy.
#[derive(Debug)]
struct CheckedAnvil {
    _dir: TempDir,
    path: PathBuf,
}

/// The `anvil` digest pinned for the platform this test runs on.
fn pinned_anvil_digest() -> Result<B256, Refusal> {
    BASE_ANVIL_DIGESTS
        .iter()
        .find(|row| row.os == std::env::consts::OS && row.arch == std::env::consts::ARCH)
        .map(|row| row.anvil_sha256)
        .ok_or(Refusal::UnpinnedPlatform)
}

/// Copies `<bin_dir>/anvil` into a fresh private directory, makes the copy read-only, and admits
/// it only when its SHA-256 equals `expected` and it reports the pinned version and commit.
fn qualify_anvil(bin_dir: &Path, expected: B256) -> Result<CheckedAnvil, Refusal> {
    let mut source = File::open(bin_dir.join("anvil")).map_err(|e| Refusal::Unusable(e.kind()))?;
    let staging = |e: io::Error| Refusal::Staging(e.kind());
    let dir = tempfile::Builder::new()
        .prefix("hpm-b20-anvil-")
        .tempdir()
        .map_err(staging)?;
    let path = dir.path().join("anvil");
    {
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .map_err(staging)?;
        io::copy(&mut source, &mut copy).map_err(staging)?;
        copy.sync_all().map_err(staging)?;
    }
    std::fs::set_permissions(&path, Permissions::from_mode(0o500)).map_err(staging)?;
    let found = sha256_file(&path)?;
    if found != expected {
        return Err(Refusal::Checksum { expected, found });
    }
    check_build(&version_report(&path)?)?;
    Ok(CheckedAnvil { _dir: dir, path })
}

/// The SHA-256 of the file at `path`, computed in this process (as PR-05's `pins.rs` does), so
/// no program on `PATH` vouches for the bytes.
fn sha256_file(path: &Path) -> Result<B256, Refusal> {
    let mut file = File::open(path).map_err(|e| Refusal::Unusable(e.kind()))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(|e| Refusal::Unusable(e.kind()))?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(B256::from(digest))
}

/// What `binary --version` prints, retrying while a concurrently forked child still holds the
/// freshly written copy open (`ETXTBSY`).
fn version_report(binary: &Path) -> Result<String, Refusal> {
    let mut tries = 0_u32;
    let out: Output = loop {
        match Command::new(binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                tries = tries.saturating_add(1);
                std::thread::sleep(Duration::from_millis(10));
            }
            other => break other.map_err(|e| Refusal::Staging(e.kind()))?,
        }
    };
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|_| Refusal::NoVersionReport)
    } else {
        Err(Refusal::NoVersionReport)
    }
}

/// Checks an `anvil --version` report (`anvil Version:` and `Commit SHA:` lines) against the pin.
fn check_build(report: &str) -> Result<(), Refusal> {
    let field = |label: &str| {
        report
            .lines()
            .find_map(|line| line.trim().strip_prefix(label))
            .map(str::trim)
    };
    let (Some(version), Some(commit)) = (field("anvil Version:"), field("Commit SHA:")) else {
        return Err(Refusal::NoVersionReport);
    };
    if version == BASE_ANVIL_VERSION && commit == BASE_ANVIL_COMMIT {
        Ok(())
    } else {
        Err(Refusal::Build {
            version: version.to_owned(),
            commit: commit.to_owned(),
        })
    }
}

/// The directory holding the pinned build: `BASE_ANVIL_BIN_DIR`, else
/// `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/<release>`. Whichever it is, only a
/// qualified copy of its `anvil` runs.
fn base_anvil_bin_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("BASE_ANVIL_BIN_DIR").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("BASE_ANVIL_HOME")
        .filter(|home| !home.is_empty())
        .map_or_else(
            || {
                let user_home = std::env::var_os("HOME").expect("HOME is set");
                PathBuf::from(user_home).join(".local/share/hpm/base-anvil")
            },
            PathBuf::from,
        );
    home.join(BASE_ANVIL_RELEASE)
}

// ------------------------------------------------------------------ local base-anvil fork node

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
    /// The checked copy the node runs from; kept until the node is gone.
    _anvil: CheckedAnvil,
}

impl Drop for ForkNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ForkNode {
    async fn spawn(fork_url: &str) -> Self {
        let bin_dir = base_anvil_bin_dir();
        let expected =
            pinned_anvil_digest().expect("a base-anvil digest is pinned for this platform");
        let anvil = qualify_anvil(&bin_dir, expected).unwrap_or_else(|refusal| {
            panic!(
                "refusing to run {}/anvil, which is not the pinned base-anvil {BASE_ANVIL_RELEASE} \
                 ({refusal:?}); install it with scripts/base-anvil/install.sh",
                bin_dir.display()
            )
        });
        let port = reserve_loopback_port();
        let child = Command::new(&anvil.path)
            .args(["--base", "--fork-url", fork_url, "--fork-block-number"])
            .arg(PIN_BLOCK.to_string())
            .args(["--chain-id", "8453", "--host", "127.0.0.1", "--port"])
            .arg(port.to_string())
            .arg("--silent")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the checked base-anvil copy");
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
            _anvil: anvil,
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
        let base_url = std::env::var(ERPC_URL_ENV)
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| DEFAULT_ERPC_BASE_URL.to_owned());
        Self::from_base_url(&base_url).unwrap_or_else(|err| {
            panic!("{ERPC_URL_ENV}={base_url} is not an eRPC gateway hpm may read through: {err}")
        })
    }

    /// The header of [`PIN_BLOCK`].
    async fn header(&self) -> SnapshotHeader {
        self.erpc
            .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(PIN_BLOCK))
            .await
            .unwrap_or_else(|err| {
                panic!("eRPC serves Base block {PIN_BLOCK} (an archive upstream is needed): {err}")
            })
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
    let fork_url = std::env::var("HPM_BASE_FORK_URL")
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_FORK_URL.to_owned());
    let upstream = Upstream::from_env();
    let upstream_header = upstream.header().await;
    let node = ForkNode::spawn(&fork_url).await;

    // The fork serves the chain's own block, and hpm-sim runs it under Denim rules.
    let header = node
        .erpc
        .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Number(PIN_BLOCK))
        .await
        .expect("pinned header from the fork");
    assert_eq!(header.block_number, PIN_BLOCK);
    assert_eq!(upstream_header.block_number, PIN_BLOCK);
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
        matches!(&rules, ChainSimulator::BaseMainnet(ctx) if ctx.spec_id.upgrade() == BaseUpgrade::Denim),
        "block {PIN_BLOCK} runs under Denim rules in hpm-sim"
    );

    // hpm-sim, in process, over its RPC fork database.
    let erpc = Arc::clone(&node.erpc);
    let in_process = tokio::task::spawn_blocking(move || simulate_reads(erpc, header))
        .await
        .expect("simulation task joins");

    for (read, sim_bytes) in reads().iter().zip(&in_process) {
        let on_chain = upstream
            .eth_call(&upstream_header, NVDAC, &read.calldata)
            .await;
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

// ------------------------------------------------------------------ offline checks of the setup

#[test]
fn pinned_build_matches_install_sh() {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(BASE_ANVIL_INSTALL_SCRIPT),
    )
    .expect("read scripts/base-anvil/install.sh");
    let assigned = |var: &str| {
        assigned_value(&script, var).unwrap_or_else(|reason| panic!("install.sh: {reason}"))
    };
    assert_eq!(assigned("VERSION"), BASE_ANVIL_RELEASE);
    assert_eq!(assigned("SOURCE_COMMIT"), BASE_ANVIL_COMMIT);
    for row in &BASE_ANVIL_DIGESTS {
        let case = format!("{})", row.uname);
        let line = script
            .lines()
            .find(|line| line.trim_start().starts_with(&case))
            .unwrap_or_else(|| panic!("install.sh has a case for {}", row.uname));
        let sha = line
            .split("SHA=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_default();
        assert_eq!(
            format!("0x{sha}"),
            row.archive_sha256.to_string(),
            "{}: the archive digest drifted from install.sh; derive the anvil digest again",
            row.uname
        );
    }
}

/// The value the Bash script `script` assigns `var`, read with `xtask check-base-rev`'s rule:
/// lines split at `\n` only (a CRLF line keeps its `\r`), one line starting with `<var>=`, at
/// column 0, whose value is one plain word followed by the line end or by blanks and an optional
/// comment, and, outside full-line comments, no other mention of `var` than `$var` or `${var}`
/// (so `export var=…`, `var+=…`, `read var` and the like cannot change it unseen).
fn assigned_value(script: &str, var: &str) -> Result<String, String> {
    let prefix = format!("{var}=");
    let mut assignments = script
        .split('\n')
        .filter(|line| line.trim_start().starts_with(&prefix));
    let line = assignments
        .next()
        .ok_or_else(|| format!("no `{prefix}` line"))?;
    if assignments.next().is_some() {
        return Err(format!("more than one `{prefix}` line"));
    }
    let rest = line
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("`{line}` does not start its line"))?;
    let (value, after) = rest.split_at(rest.find([' ', '\t']).unwrap_or(rest.len()));
    let after = after.trim_start_matches([' ', '\t']);
    let plain = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !plain || !(after.is_empty() || after.starts_with('#')) {
        return Err(format!("`{line}` does not assign {var} one plain word"));
    }
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    for other in script
        .split('\n')
        .filter(|other| *other != line && !other.trim_start().starts_with('#'))
    {
        let expanded = other.match_indices(var).all(|(at, _)| {
            let before = other.get(..at).unwrap_or_default();
            let after = other.get(at + var.len()..).unwrap_or_default();
            let whole_word = !before.bytes().next_back().is_some_and(word)
                && !after.bytes().next().is_some_and(word);
            !whole_word
                || (before.ends_with("${") && after.starts_with('}'))
                || before.ends_with('$')
        });
        if !expanded {
            return Err(format!("`{other}` names {var} outside its assignment"));
        }
    }
    Ok(value.to_owned())
}

#[test]
fn install_sh_is_read_as_check_base_rev_reads_it() {
    // The PR-03 bypass review: this reader skipped lines that did not start with `<var>=` and
    // stripped `\r`, so a later `export SOURCE_COMMIT=…` or a CRLF line went unseen.
    let pin = "571865d16650580623d69a1eba4840badbaa1843";
    let script = |second: &str| {
        format!(
            "set -eu\nSOURCE_COMMIT={pin}     # base/base-anvil\n{second}\necho \"$SOURCE_COMMIT\"\n"
        )
    };
    assert_eq!(
        assigned_value(&script(""), "SOURCE_COMMIT").as_deref(),
        Ok(pin)
    );
    assert_eq!(
        assigned_value(
            &script("verify --source-digest \"${SOURCE_COMMIT}\" --also $SOURCE_COMMIT/x"),
            "SOURCE_COMMIT"
        )
        .as_deref(),
        Ok(pin),
        "expansions are fine"
    );
    for second in [
        "export SOURCE_COMMIT=0000000000000000000000000000000000000000",
        "SOURCE_COMMIT+=00",
        "read -r SOURCE_COMMIT <<< x",
        "true; SOURCE_COMMIT=x",
        "  SOURCE_COMMIT=x",
        "echo hi # SOURCE_COMMIT=x (a trailing comment fails closed, as in xtask)",
    ] {
        assert!(
            assigned_value(&script(second), "SOURCE_COMMIT").is_err(),
            "{second:?} could change the value"
        );
    }
    for glued in [
        format!("SOURCE_COMMIT={pin}#note"),
        format!("SOURCE_COMMIT={pin}\r"),
    ] {
        assert!(
            assigned_value(&format!("{glued}\n"), "SOURCE_COMMIT").is_err(),
            "{glued:?} assigns more than the commit in Bash"
        );
    }
}

/// A fake `anvil` that prints `report` for `--version`, in a fresh directory.
fn fake_anvil(report: &str) -> TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("anvil");
    std::fs::write(&path, format!("#!/bin/sh\nprintf '%s' '{report}'\n"))
        .expect("write the fake anvil");
    std::fs::set_permissions(&path, Permissions::from_mode(0o755)).expect("make it executable");
    dir
}

#[test]
fn only_the_pinned_anvil_bytes_run() {
    // A directory override (`BASE_ANVIL_BIN_DIR`) holding another binary is refused before it
    // runs, even when that binary claims the pinned version.
    let pinned_report = format!(
        "anvil Version: {BASE_ANVIL_VERSION}\nCommit SHA: {BASE_ANVIL_COMMIT}\nBuild Profile: dist\n"
    );
    let impostor = fake_anvil(&pinned_report);
    let pinned = pinned_anvil_digest().expect("this platform has a pinned digest");
    let refused = qualify_anvil(impostor.path(), pinned);
    assert!(
        matches!(refused, Err(Refusal::Checksum { expected, .. }) if expected == pinned),
        "the impostor is refused by its digest: {refused:?}"
    );

    // With its own digest admitted, the version report decides, and a private copy runs.
    let own = sha256_file(&impostor.path().join("anvil")).expect("hash the fake");
    let admitted = qualify_anvil(impostor.path(), own).expect("the pinned report passes");
    assert!(
        !admitted.path.starts_with(impostor.path()),
        "a private copy runs, not the file in the directory"
    );

    let stock = fake_anvil(
        "anvil Version: 1.10.0-stable\nCommit SHA: 0123456789abcdef0123456789abcdef01234567\n",
    );
    let stock_digest = sha256_file(&stock.path().join("anvil")).expect("hash the fake");
    assert_eq!(
        qualify_anvil(stock.path(), stock_digest).err(),
        Some(Refusal::Build {
            version: "1.10.0-stable".to_owned(),
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        })
    );
    let silent = fake_anvil("");
    let silent_digest = sha256_file(&silent.path().join("anvil")).expect("hash the fake");
    assert_eq!(
        qualify_anvil(silent.path(), silent_digest).err(),
        Some(Refusal::NoVersionReport)
    );
    let empty = tempfile::tempdir().expect("temp dir");
    assert_eq!(
        qualify_anvil(empty.path(), pinned).err(),
        Some(Refusal::Unusable(io::ErrorKind::NotFound))
    );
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
