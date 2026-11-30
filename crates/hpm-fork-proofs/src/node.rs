//! Fork-proof node launch (design §11.1, §11.3).
//!
//! This module decides which `anvil` build serves a proof ([`AnvilNode`]), what state it starts
//! from ([`ForkSource`]) and the exact command line ([`anvil_args`], a pure function). It also
//! owns the node process, which it stops with `SIGTERM` and kills with `SIGKILL` only after a
//! five-second grace period, because Foundry writes its fork RPC cache
//! (`~/.foundry/cache/rpc/<chain>/<block>`) only on a clean exit. What a pinned build must be,
//! and how the harness checks it, lives in [`crate::pins`].
//!
//! The harness never passes an impersonation or state-cheat flag: [`anvil_args`] emits only the
//! flags written out in it, and a unit test checks every node and source combination against a
//! closed flag allowlist (ADR-003).
//!
//! Finally it holds the anvil dev-account policy: dev account #0 only ever funds, and no other dev
//! account plays any role in a proof ([`admit_account`]).

use std::borrow::Cow;
use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, address};
use hpm_domain::Chain;
use hpm_sim::{BASE_BERYL_TIMESTAMP, MAINNET_BPO2_TIMESTAMP};
use parking_lot::{Mutex, MutexGuard};

use crate::error::ForkProofError;
use crate::pins::{
    BASE_ANVIL_BUILD, BinaryRefusal, NodeExecutable, qualify_build, run_retrying_busy,
};

/// How long a stopping node gets between `SIGTERM` and `SIGKILL`.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Startup timeout of a node without a remote upstream.
const LOCAL_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Startup timeout of stock `anvil` forking a remote RPC.
const STOCK_FORK_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Startup timeout of base-anvil forking a remote RPC (design §11.1).
const BASE_AWARE_STARTUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Upstream retries of a pinned fork for spurious network failures (DD-23).
const FORK_RPC_RETRIES: u32 = 10;

/// Initial upstream retry backoff of a pinned fork, in milliseconds (DD-23).
const FORK_RETRY_BACKOFF_MS: u64 = 1_000;

/// Compute units per second a pinned fork assumes of its upstream (DD-23).
const FORK_COMPUTE_UNITS_PER_SECOND: u64 = 300;

/// The node executable, inside a build directory or on `PATH`.
pub(crate) const ANVIL_EXECUTABLE: &str = "anvil";

/// Anvil's ten default dev accounts (mnemonic `test test … junk`, indices 0 to 9).
///
/// On Base mainnet dev accounts carry EIP-7702 delegations (dev #0 has code `0xef0100…`), and
/// base-anvil's default activation admin is dev #5, so none of them is a proof party; dev #0 only
/// funds fresh keys (ADR-003, design §11.3).
pub const ANVIL_DEV_ACCOUNTS: [Address; 10] = [
    address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"),
    address!("0x70997970C51812dc3A010C7d01b50e0d17dc79C8"),
    address!("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"),
    address!("0x90F79bf6EB2c4f870365E785982E1f101E93b906"),
    address!("0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"),
    address!("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc"),
    address!("0x976EA74026E726554dB657fA54763abd0C3a0aa9"),
    address!("0x14dC79964da2C08b23698B3D3cc7Ca32193d9955"),
    address!("0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f"),
    address!("0xa0Ee7A142d267C1f36714E4a8F75612F20a79720"),
];

/// Private key of anvil dev account #0, the one permitted funding source (public test-only
/// genesis scalar documented by Foundry).
pub(crate) const ANVIL_GENESIS_ACCOUNT0_KEY_HEX: &str =
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Which `anvil` build serves a proof.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of node builds the harness knows how to qualify (design §11.1)"
)]
pub enum AnvilNode {
    /// Stock Foundry `anvil`: Ethereum forks, local-mode proofs and the legacy live Base proofs
    /// (the legacy 0-wei parity proof fails on base-anvil).
    Stock {
        /// The executable; a bare `anvil` resolves through `PATH`.
        bin: PathBuf,
    },
    /// The pinned Base-aware build, run as `<bin_dir>/anvil --base <upgrade> --optimism`. The
    /// harness calls the binary directly, never the `base-anvil` wrapper, which hides the upgrade.
    BaseAware {
        /// Directory holding the pinned build's `anvil`.
        bin_dir: PathBuf,
        /// The Base upgrade the node runs.
        upgrade: BaseUpgradeName,
    },
}

impl AnvilNode {
    /// Stock `anvil` resolved through `PATH`.
    #[must_use]
    pub fn stock_on_path() -> Self {
        Self::Stock {
            bin: PathBuf::from(ANVIL_EXECUTABLE),
        }
    }

    /// The executable the harness launches.
    #[must_use]
    pub fn program(&self) -> Cow<'_, Path> {
        match self {
            Self::Stock { bin } => Cow::Borrowed(bin.as_path()),
            Self::BaseAware { bin_dir, .. } => Cow::Owned(bin_dir.join(ANVIL_EXECUTABLE)),
        }
    }

    /// The executable to launch. A Base-aware node must be the pinned build
    /// ([`BASE_ANVIL_BUILD`]): its `anvil` is copied into a private read-only run directory, the
    /// copy's SHA-256 (computed in process) must equal the digest compiled in for this platform,
    /// and only then does the copy run as `--version`, which must report the pinned version and
    /// commit. The node then runs from that same copy, in the cleared environment of
    /// [`NodeExecutable::command`] (design §11.1). Stock nodes are not pinned and run as
    /// configured.
    /// The harness qualifies once before it launches a node.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::NodeBinary`] with the check that failed ([`BinaryRefusal`]).
    pub fn qualify(&self) -> Result<NodeExecutable, ForkProofError> {
        match self {
            Self::Stock { .. } => Ok(NodeExecutable::unchecked(self.program().into_owned())),
            Self::BaseAware { bin_dir, .. } => {
                qualify_build(bin_dir, &BASE_ANVIL_BUILD).map_err(|reason| {
                    ForkProofError::NodeBinary {
                        path: self.program().into_owned(),
                        reason,
                    }
                })
            }
        }
    }

    /// The startup timeout this node needs when it starts from `source`.
    #[must_use]
    pub const fn startup_timeout(&self, source: &ForkSource) -> Duration {
        match (self, source) {
            (_, ForkSource::Local { .. }) => LOCAL_STARTUP_TIMEOUT,
            (Self::Stock { .. }, ForkSource::Remote { .. } | ForkSource::Unpinned { .. }) => {
                STOCK_FORK_STARTUP_TIMEOUT
            }
            (Self::BaseAware { .. }, ForkSource::Remote { .. } | ForkSource::Unpinned { .. }) => {
                BASE_AWARE_STARTUP_TIMEOUT
            }
        }
    }
}

/// A Base network upgrade base-anvil can be pinned to (`--base <upgrade>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed list of upgrades the pinned base-anvil build is qualified for (design §11.1)"
)]
pub enum BaseUpgradeName {
    /// Denim, the upgrade active on Base mainnet at the default pin block.
    Denim,
}

impl BaseUpgradeName {
    /// The value of base-anvil's `--base` flag.
    #[must_use]
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Denim => "denim",
        }
    }
}

/// A fork block fixed by number and hash. After spawn the node's head must be this block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PinnedForkBlock {
    /// Block number passed as `--fork-block-number`.
    pub number: u64,
    /// Canonical hash of that block on the upstream chain.
    pub hash: B256,
}

impl PinnedForkBlock {
    /// A pin of block `number` with canonical hash `hash`.
    #[must_use]
    pub const fn new(number: u64, hash: B256) -> Self {
        Self { number, hash }
    }
}

impl fmt::Display for PinnedForkBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block {} ({})", self.number, self.hash)
    }
}

/// The state a node starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of node start states; anvil_args matches on every one (design §11.1)"
)]
pub enum ForkSource {
    /// An unforked genesis (offline proofs, zero network calls).
    Local {
        /// Genesis block number.
        number: u64,
        /// Genesis block timestamp in Unix seconds.
        timestamp: u64,
        /// Genesis base fee in wei.
        base_fee_wei: u128,
    },
    /// A fork of `url` at a pinned block; the harness checks the head hash after spawn.
    Remote {
        /// Upstream RPC URL (archive-capable for old pins).
        url: String,
        /// The pinned fork block.
        block: PinnedForkBlock,
        /// Directory passed as `--cache-path` (anvil's persisted-states directory; Foundry's fork
        /// RPC cache is `~/.foundry/cache/rpc` regardless).
        cache_dir: PathBuf,
    },
    /// A fork of `url` at whatever block the upstream reports as latest. Legacy: only the live
    /// proofs that predate the desired-state change use it, on stock anvil
    /// ([`AnvilLaunchConfig::live_fork`]); every new proof pins its block.
    Unpinned {
        /// Upstream RPC URL.
        url: String,
    },
}

impl ForkSource {
    /// The pinned fork block, if this source has one.
    #[must_use]
    pub const fn pinned_block(&self) -> Option<PinnedForkBlock> {
        match self {
            Self::Remote { block, .. } => Some(*block),
            Self::Local { .. } | Self::Unpinned { .. } => None,
        }
    }
}

/// Why a launch configuration cannot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of launch configuration refusals (design §11.1)"
)]
pub enum LaunchRefusal {
    /// A Base-aware node serves only chain Base.
    BaseAwareOffBase,
    /// A Base-aware node runs only a pinned fork, whose head the harness checks (design §11.1).
    BaseAwareUnpinned,
    /// None of `BASE_ANVIL_BIN_DIR`, `BASE_ANVIL_HOME` and `HOME` is set.
    NoBuildDir,
    /// Neither `HPM_FORK_CACHE_DIR` nor `HOME` is set.
    NoCacheDir,
    /// `HPM_BASE_FORK_URL` is not valid UTF-8.
    ForkUrlNotUtf8,
}

impl fmt::Display for LaunchRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BaseAwareOffBase => "a Base-aware node serves only chain Base",
            Self::BaseAwareUnpinned => "a Base-aware node runs only a fork pinned to a block",
            Self::NoBuildDir => {
                "none of BASE_ANVIL_BIN_DIR, BASE_ANVIL_HOME and HOME is set, so the base-anvil build cannot be found"
            }
            Self::NoCacheDir => {
                "neither HPM_FORK_CACHE_DIR nor HOME is set, so the fork cache directory is unknown"
            }
            Self::ForkUrlNotUtf8 => "HPM_BASE_FORK_URL is not valid UTF-8",
        })
    }
}

/// Everything needed to launch one ephemeral node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnvilLaunchConfig {
    /// Chain the node serves (`--chain-id`).
    pub chain: Chain,
    /// The `anvil` build.
    pub node: AnvilNode,
    /// The start state.
    pub source: ForkSource,
    /// How long the harness waits for the node's JSON-RPC to answer.
    pub startup_timeout: Duration,
}

impl AnvilLaunchConfig {
    /// A launch of `node` from `source` on `chain`, with the startup timeout that pair needs.
    #[must_use]
    pub const fn new(chain: Chain, node: AnvilNode, source: ForkSource) -> Self {
        let startup_timeout = node.startup_timeout(&source);
        Self {
            chain,
            node,
            source,
            startup_timeout,
        }
    }

    /// Deterministic local stock Anvil for Ethereum Mainnet (`chain_id = 1`, Osaka/BPO2
    /// timestamp, post-Merge block number `25_000_000`, 1 gwei initial base fee, zero external
    /// network calls).
    #[must_use]
    pub fn local_mainnet() -> Self {
        Self::new(
            Chain::EthereumMainnet,
            AnvilNode::stock_on_path(),
            ForkSource::Local {
                number: 25_000_000,
                timestamp: MAINNET_BPO2_TIMESTAMP.saturating_add(3_600),
                base_fee_wei: 1_000_000_000,
            },
        )
    }

    /// Deterministic local stock Anvil for Base (`chain_id = 8453`, Beryl activation timestamp,
    /// block number `60_000_000`, 0.01 gwei initial base fee, zero external network calls).
    #[must_use]
    pub fn local_base() -> Self {
        Self::new(
            Chain::Base,
            AnvilNode::stock_on_path(),
            ForkSource::Local {
                number: 60_000_000,
                timestamp: BASE_BERYL_TIMESTAMP.saturating_add(3_600),
                base_fee_wei: 10_000_000,
            },
        )
    }

    /// Legacy live fork: stock Anvil forking `fork_url` at its latest block. Desired-state
    /// proofs use [`Self::base_denim_fork`] instead.
    #[must_use]
    pub fn live_fork(chain: Chain, fork_url: String) -> Self {
        Self::new(
            chain,
            AnvilNode::stock_on_path(),
            ForkSource::Unpinned { url: fork_url },
        )
    }

    /// A desired-state Base proof: base-anvil from `bin_dir` running Denim, forking `url` at the
    /// pinned `block`, with `cache_dir` as its `--cache-path` (design §11.1, DD-23).
    #[must_use]
    pub const fn base_denim_fork(
        bin_dir: PathBuf,
        url: String,
        block: PinnedForkBlock,
        cache_dir: PathBuf,
    ) -> Self {
        Self::new(
            Chain::Base,
            AnvilNode::BaseAware {
                bin_dir,
                upgrade: BaseUpgradeName::Denim,
            },
            ForkSource::Remote {
                url,
                block,
                cache_dir,
            },
        )
    }

    /// Checks that the node can serve the chain and the source: a Base-aware node runs only a
    /// pinned fork of Base (design §11.1); a stock node runs anything.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] with [`LaunchRefusal::BaseAwareOffBase`] or
    /// [`LaunchRefusal::BaseAwareUnpinned`].
    pub fn validate(&self) -> Result<(), ForkProofError> {
        let refusal = match (&self.node, &self.source) {
            (AnvilNode::BaseAware { .. }, _) if self.chain != Chain::Base => {
                Some(LaunchRefusal::BaseAwareOffBase)
            }
            (
                AnvilNode::BaseAware { .. },
                ForkSource::Local { .. } | ForkSource::Unpinned { .. },
            ) => Some(LaunchRefusal::BaseAwareUnpinned),
            (AnvilNode::Stock { .. }, _)
            | (AnvilNode::BaseAware { .. }, ForkSource::Remote { .. }) => None,
        };
        refusal.map_or(Ok(()), |reason| {
            Err(ForkProofError::LaunchConfig { reason })
        })
    }
}

/// Builds the exact `anvil` argument vector for `cfg` listening on `127.0.0.1:port`.
///
/// Pure and exhaustively unit-tested. A pinned Base proof yields
/// `--host 127.0.0.1 --port <p> --chain-id 8453 --base denim --optimism --fork-url <url>
/// --fork-block-number <n> --cache-path <dir> --retries 10 --fork-retry-backoff 1000
/// --compute-units-per-second 300`. There is no `--silent`: the harness waits for the node's own
/// `Listening on 127.0.0.1:<p>` line before it sends any RPC.
#[must_use]
pub fn anvil_args(cfg: &AnvilLaunchConfig, port: u16) -> Vec<OsString> {
    let mut args = Vec::with_capacity(24);
    push_flag(&mut args, "--host", "127.0.0.1");
    push_flag(&mut args, "--port", port.to_string());
    push_flag(&mut args, "--chain-id", cfg.chain.chain_id().0.to_string());
    if let AnvilNode::BaseAware { upgrade, .. } = &cfg.node {
        push_flag(&mut args, "--base", upgrade.as_flag());
        args.push(OsString::from("--optimism"));
    }
    match &cfg.source {
        ForkSource::Local {
            number,
            timestamp,
            base_fee_wei,
        } => {
            push_flag(&mut args, "--number", number.to_string());
            push_flag(&mut args, "--timestamp", timestamp.to_string());
            push_flag(&mut args, "--base-fee", base_fee_wei.to_string());
        }
        ForkSource::Remote {
            url,
            block,
            cache_dir,
        } => {
            push_flag(&mut args, "--fork-url", url);
            push_flag(&mut args, "--fork-block-number", block.number.to_string());
            push_flag(&mut args, "--cache-path", cache_dir);
            push_flag(&mut args, "--retries", FORK_RPC_RETRIES.to_string());
            push_flag(
                &mut args,
                "--fork-retry-backoff",
                FORK_RETRY_BACKOFF_MS.to_string(),
            );
            push_flag(
                &mut args,
                "--compute-units-per-second",
                FORK_COMPUTE_UNITS_PER_SECOND.to_string(),
            );
        }
        ForkSource::Unpinned { url } => push_flag(&mut args, "--fork-url", url),
    }
    args
}

fn push_flag(args: &mut Vec<OsString>, flag: &str, value: impl Into<OsString>) {
    args.push(OsString::from(flag));
    args.push(value.into());
}

/// How a node process ended when the harness stopped it.
#[derive(Debug)]
pub(crate) enum Stopped {
    /// The process had already exited.
    AlreadyExited(ExitStatus),
    /// The process exited after `SIGTERM`, within the grace period.
    Terminated(ExitStatus),
    /// The process ignored `SIGTERM` for the grace period and was killed.
    Killed(ExitStatus),
    /// `SIGTERM` could not be sent, or the process could not be polled, so it was killed at once.
    KilledWithoutSigterm(ExitStatus),
}

/// Stops `child`: `SIGTERM`, up to `grace` for it to exit, then `SIGKILL`. Every path that does
/// not see the process exit ends in `SIGKILL`, and the process is always reaped.
pub(crate) fn stop(child: &mut Child, grace: Duration) -> io::Result<Stopped> {
    stop_signalling(child, grace, send_signal)
}

/// [`stop`], sending `SIGTERM` through `signal`.
fn stop_signalling(
    child: &mut Child,
    grace: Duration,
    signal: impl Fn(u32, &str) -> io::Result<()>,
) -> io::Result<Stopped> {
    let pid = child.id();
    match child.try_wait() {
        Ok(Some(status)) => return Ok(Stopped::AlreadyExited(status)),
        Ok(None) => {}
        Err(e) => tracing::warn!(pid, error = %e, "cannot poll anvil; killing it"),
    }
    let terminated = match signal(pid, "TERM") {
        Ok(()) => wait_for_exit(child, grace),
        Err(e) => {
            tracing::warn!(pid, error = %e, "cannot send SIGTERM to anvil; killing it");
            Err(e)
        }
    };
    match terminated {
        Ok(Some(status)) => Ok(Stopped::Terminated(status)),
        Ok(None) => Ok(Stopped::Killed(kill_and_reap(child)?)),
        Err(_) => Ok(Stopped::KilledWithoutSigterm(kill_and_reap(child)?)),
    }
}

/// Waits up to `grace` for `child` to exit; `None` if it is still running.
fn wait_for_exit(child: &mut Child, grace: Duration) -> io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if start.elapsed() < grace => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => return Ok(None),
            Err(e) => {
                tracing::warn!(pid = child.id(), error = %e, "cannot poll anvil; killing it");
                return Err(e);
            }
        }
    }
}

/// `SIGKILL`, then reaps the process.
fn kill_and_reap(child: &mut Child) -> io::Result<ExitStatus> {
    child.kill()?;
    child.wait()
}

/// Runs `kill -<signal> <pid>` through the `kill` utility, so the crate needs no `unsafe` signal
/// call. `Ok(true)` when `kill` succeeded, `Ok(false)` when it reported failure (for `-0`: no
/// such process of ours), and an error when it could not be run.
pub(crate) fn kill_utility(pid: u32, signal: &str) -> io::Result<bool> {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

/// Sends `SIGTERM`, `SIGSTOP` or another named signal to `pid`.
fn send_signal(pid: u32, signal: &str) -> io::Result<()> {
    if kill_utility(pid, signal)? {
        Ok(())
    } else {
        Err(io::Error::other(format!("kill -{signal} {pid} failed")))
    }
}

/// How long [`NodeProcess::freeze`] waits for every thread of the node to stop.
const FREEZE_CONFIRM: Duration = Duration::from_secs(2);

/// What [`NodeProcess::freeze`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frozen {
    /// Every thread of the node is stopped; it keeps its port.
    Stopped,
    /// The stop could not be confirmed, so the node was killed and reaped.
    Killed,
    /// The node had already exited; nothing was signalled.
    AlreadyExited,
}

/// Waits up to [`FREEZE_CONFIRM`] until every thread of `pid` is stopped.
fn wait_until_stopped(pid: u32) -> io::Result<bool> {
    let start = Instant::now();
    loop {
        if all_threads_stopped(pid)? {
            return Ok(true);
        }
        if start.elapsed() >= FREEZE_CONFIRM {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether every thread of `pid` is stopped: the state of each `/proc/<pid>/task/<tid>/stat`
/// (the field after the command name) is `T` or `t`. A thread that exits meanwhile is skipped.
#[cfg(target_os = "linux")]
fn all_threads_stopped(pid: u32) -> io::Result<bool> {
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))? {
        let stat = match std::fs::read_to_string(task?.path().join("stat")) {
            Ok(stat) => stat,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next());
        if !matches!(state, Some('T' | 't')) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `pid` is stopped, as `ps` reports it (state `T`).
#[cfg(not(target_os = "linux"))]
fn all_threads_stopped(pid: u32) -> io::Result<bool> {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim_start()
        .starts_with('T'))
}

/// Bytes of the node's standard error kept for diagnostics.
const STDERR_TAIL_BYTES: u64 = 4_096;

/// What anvil prints on standard output once its JSON-RPC listener is bound, followed by the
/// bound addresses (`127.0.0.1:<port>`, comma-separated when there are several).
const LISTENING_PREFIX: &str = "Listening on ";

/// The node's child process. The [`NodeProcess`] that started it and the harness's transport to
/// it ([`crate::link::NodeLink`], which checks after every connect that the child still runs)
/// share it.
///
/// The child is reaped only through this value, so its pid stays this node's until then: every
/// signal it sends goes to the node it started, never to a process that reused the pid.
pub(crate) struct NodeChild {
    child: Mutex<Child>,
    pid: u32,
    /// The node was abandoned (an abandoned clock advance or a write that did not settle): it is
    /// frozen with `SIGSTOP`, or killed, and never runs again, so stopping it kills it at once.
    frozen: AtomicBool,
    /// An exit was already seen and reported by a check, so `Drop` need not warn about it.
    exit_seen: AtomicBool,
}

impl fmt::Debug for NodeChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeChild")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl NodeChild {
    /// The process id, for diagnostics.
    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    fn lock(&self) -> MutexGuard<'_, Child> {
        self.child.lock()
    }

    /// The process's exit status if it has exited, without blocking.
    pub(crate) fn exit_status(&self) -> Result<Option<ExitStatus>, ForkProofError> {
        let status = self
            .lock()
            .try_wait()
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("failed polling anvil pid {}: {e}", self.pid),
            })?;
        if status.is_some() {
            self.exit_seen.store(true, Ordering::SeqCst);
        }
        Ok(status)
    }

    /// Stops the node with `SIGSTOP` unless it already exited, and waits until every one of its
    /// threads has stopped (`kill` returns before a thread that is serving a request stops). A
    /// frozen node keeps its port, so no other process can take it, and answers nobody until it
    /// is killed. Every path that cannot confirm the stop (the node cannot be polled, `SIGSTOP`
    /// cannot be sent, or the threads do not all stop within [`FREEZE_CONFIRM`]) kills and reaps
    /// the node instead, which the reaping confirms. Nothing is signalled once the node has
    /// exited: its pid may be reused once reaped.
    pub(crate) fn freeze(&self) -> io::Result<Frozen> {
        self.freeze_signalling(send_signal)
    }

    /// [`Self::freeze`], sending `SIGSTOP` through `signal`.
    fn freeze_signalling(
        &self,
        signal: impl Fn(u32, &str) -> io::Result<()>,
    ) -> io::Result<Frozen> {
        let mut child = self.lock();
        // From here on the node never runs again: stopping it kills it at once.
        self.frozen.store(true, Ordering::SeqCst);
        match child.try_wait() {
            Ok(Some(_)) => {
                self.exit_seen.store(true, Ordering::SeqCst);
                return Ok(Frozen::AlreadyExited);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(pid = self.pid, error = %e, "cannot poll the abandoned anvil; killing it");
                return self.kill_abandoned(&mut child);
            }
        }
        // Still unreaped under the lock, so the pid is this node's.
        if let Err(e) = signal(self.pid, "STOP") {
            tracing::warn!(pid = self.pid, error = %e, "cannot send SIGSTOP to the abandoned anvil; killing it");
            return self.kill_abandoned(&mut child);
        }
        match wait_until_stopped(self.pid) {
            Ok(true) => Ok(Frozen::Stopped),
            Ok(false) => self.kill_abandoned(&mut child),
            Err(e) => {
                tracing::warn!(pid = self.pid, error = %e, "cannot confirm the abandoned anvil stopped; killing it");
                self.kill_abandoned(&mut child)
            }
        }
    }

    /// Kills and reaps an abandoned node whose stop could not be confirmed.
    fn kill_abandoned(&self, child: &mut Child) -> io::Result<Frozen> {
        kill_and_reap(child)?;
        self.exit_seen.store(true, Ordering::SeqCst);
        Ok(Frozen::Killed)
    }

    /// Stops and reaps the node now: `SIGKILL` at once when it is frozen (it never runs again),
    /// else [`stop`].
    fn shut_down(&self) -> io::Result<Stopped> {
        let frozen = self.frozen.load(Ordering::SeqCst);
        let mut child = self.lock();
        if frozen {
            return match child.try_wait() {
                Ok(Some(status)) => Ok(Stopped::AlreadyExited(status)),
                Ok(None) | Err(_) => Ok(Stopped::KilledWithoutSigterm(kill_and_reap(&mut child)?)),
            };
        }
        stop(&mut child, SHUTDOWN_GRACE)
    }
}

/// A running `anvil` process. Dropping it stops the node with `SIGTERM`, then `SIGKILL` after
/// [`SHUTDOWN_GRACE`] (at once for a frozen node), and reaps it, so no node outlives its harness;
/// only then is its executable released (a checked copy is removed with it).
pub(crate) struct NodeProcess {
    child: Arc<NodeChild>,
    /// [`Self::shut_down`] already stopped and reaped the node.
    stopped: bool,
    stderr: File,
    listening: Arc<OnceLock<String>>,
    _executable: Arc<NodeExecutable>,
}

impl NodeProcess {
    /// Launches `executable` (what [`AnvilNode::qualify`] returned for `cfg.node`) with
    /// [`anvil_args`] on `port`, through [`NodeExecutable::command`]. Standard error goes to an
    /// anonymous temporary file read back by [`Self::stderr_tail`]; standard output goes to a
    /// pipe that a thread drains and discards (the banner holds the dev keys), keeping only the
    /// node's `Listening on` line.
    pub(crate) fn start(
        cfg: &AnvilLaunchConfig,
        executable: &Arc<NodeExecutable>,
        port: u16,
    ) -> Result<Self, ForkProofError> {
        let program = executable.path();
        let stderr = tempfile::tempfile().map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("failed creating the node's stderr log: {e}"),
        })?;
        let child_stderr = stderr
            .try_clone()
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("failed sharing the node's stderr log: {e}"),
            })?;
        let mut command = executable
            .command()
            .map_err(|reason| ForkProofError::NodeBinary {
                path: program.to_path_buf(),
                reason,
            })?;
        command
            .args(anvil_args(cfg, port))
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut child = run_retrying_busy(|| {
            command.stderr(Stdio::from(child_stderr.try_clone()?));
            command.spawn()
        })
        .map_err(|e| spawn_error(program, &e))?;
        let stdout = child.stdout.take();
        let listening = Arc::new(OnceLock::new());
        let announce = Arc::clone(&listening);
        // From here on, dropping the process stops the child.
        let process = Self {
            child: Arc::new(NodeChild {
                pid: child.id(),
                child: Mutex::new(child),
                frozen: AtomicBool::new(false),
                exit_seen: AtomicBool::new(false),
            }),
            stopped: false,
            stderr,
            listening,
            _executable: Arc::clone(executable),
        };
        let stdout = stdout.ok_or_else(|| ForkProofError::AnvilProcess {
            detail: String::from("the node's standard output was not captured"),
        })?;
        std::thread::Builder::new()
            .name(String::from("anvil-stdout"))
            .spawn(move || drain_stdout(stdout, &announce))
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("failed starting the node's output reader: {e}"),
            })?;
        Ok(process)
    }

    /// The addresses the node reported in its own `Listening on` line, once it printed one. The
    /// line comes from this child's standard output and anvil prints it only after it bound its
    /// listener, so it proves the child itself holds those addresses.
    pub(crate) fn listening_on(&self) -> Option<&str> {
        self.listening.get().map(String::as_str)
    }

    /// The process id, for diagnostics.
    pub(crate) fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// The process's exit status if it has exited, without blocking.
    pub(crate) fn exit_status(&self) -> Result<Option<ExitStatus>, ForkProofError> {
        self.child.exit_status()
    }

    /// Refuses once the node has exited.
    ///
    /// While the node runs it holds the port it bound before it reported listening, and a bound
    /// port cannot be bound again, so an answer read on that port while the node is still running
    /// afterwards came from this node. Callers check after the answer, not before the request:
    /// a node that exits in between and a process that takes its port are then both caught.
    pub(crate) fn require_running(&self) -> Result<(), ForkProofError> {
        let Some(status) = self.exit_status()? else {
            return Ok(());
        };
        Err(ForkProofError::AnvilProcess {
            detail: format!(
                "anvil pid {} exited with {status} while the harness relied on it, so its port \
                 may answer for another process: {}",
                self.pid(),
                self.stderr_tail().trim()
            ),
        })
    }

    /// [`NodeChild::freeze`].
    pub(crate) fn freeze(&self) -> io::Result<Frozen> {
        self.child.freeze()
    }

    /// Stops and reaps the node now: `SIGKILL` at once when it is frozen (it never runs again),
    /// else [`stop`].
    pub(crate) fn shut_down(&mut self) -> io::Result<Stopped> {
        let stopped = self.child.shut_down()?;
        self.stopped = true;
        Ok(stopped)
    }

    /// The last few KiB the node wrote to standard error (lossy UTF-8; empty when unreadable).
    pub(crate) fn stderr_tail(&self) -> String {
        read_tail(&self.stderr, STDERR_TAIL_BYTES).unwrap_or_default()
    }
}

impl fmt::Debug for NodeProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeProcess")
            .field("pid", &self.pid())
            .finish_non_exhaustive()
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        let pid = self.pid();
        let frozen = self.child.frozen.load(Ordering::SeqCst);
        match self.shut_down() {
            Ok(Stopped::AlreadyExited(status)) if !self.child.exit_seen.load(Ordering::SeqCst) => {
                tracing::warn!(
                    pid,
                    %status,
                    "anvil had exited before the harness stopped it; a proof that did not call \
                     `finish` may have read another process on its port"
                );
            }
            Ok(Stopped::AlreadyExited(status) | Stopped::Terminated(status)) => {
                tracing::debug!(pid, %status, "anvil stopped");
            }
            Ok(Stopped::KilledWithoutSigterm(status)) if frozen => {
                tracing::debug!(pid, %status, "frozen anvil killed");
            }
            Ok(Stopped::Killed(status)) => tracing::warn!(
                pid,
                %status,
                "anvil ignored SIGTERM for {SHUTDOWN_GRACE:?} and was killed; its RPC cache was not written"
            ),
            Ok(Stopped::KilledWithoutSigterm(status)) => tracing::warn!(
                pid,
                %status,
                "anvil was killed without SIGTERM; its RPC cache was not written"
            ),
            Err(e) => tracing::warn!(pid, error = %e, "failed stopping anvil"),
        }
    }
}

/// Reads the node's standard output to its end, so the node never blocks on a full pipe, and
/// sends the addresses of its first `Listening on` line. Every other line, the dev keys of the
/// banner included, is discarded.
fn drain_stdout(stdout: ChildStdout, announce: &OnceLock<String>) {
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if announce.get().is_none()
                    && let Some(addresses) = listening_addresses(&line)
                {
                    // Only the first line counts; a later one cannot replace it.
                    let _first = announce.set(addresses);
                }
            }
        }
    }
}

/// The addresses of an anvil `Listening on <addresses>` line (anvil prints it at column 0).
fn listening_addresses(line: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(line);
    text.trim_end()
        .strip_prefix(LISTENING_PREFIX)
        .map(|addresses| String::from(addresses.trim()))
}

fn spawn_error(program: &Path, e: &io::Error) -> ForkProofError {
    match e.kind() {
        kind @ (io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => {
            ForkProofError::NodeBinary {
                path: program.to_path_buf(),
                reason: BinaryRefusal::Unusable { kind },
            }
        }
        _ => ForkProofError::AnvilProcess {
            detail: format!("failed spawning {}: {e}", program.display()),
        },
    }
}

/// The last `max` bytes of `file`, read at an absolute offset so the descriptor's shared offset
/// (the child writes through a duplicate of it) never moves.
fn read_tail(file: &File, max: u64) -> io::Result<String> {
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max);
    let size = usize::try_from(len.saturating_sub(start)).map_err(io::Error::other)?;
    let mut bytes = vec![0; size];
    file.read_exact_at(&mut bytes, start)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Whether a node's standard error says its port was taken between reservation and bind.
pub(crate) fn lost_port_race(stderr: &str) -> bool {
    stderr.contains("Address already in use")
}

/// The part an account plays in a fork proof (design §11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of proof roles that ADR-003's account rule ranges over"
)]
pub enum ProofRole {
    /// Sends the native funding transfer to a fresh key.
    Funder,
    /// Holds the positions a strategy manages.
    Holder,
    /// Owns a Safe holder.
    Owner,
    /// Signs and submits transactions.
    Submitter,
    /// Trades against pools to move prices and accrue fees.
    Trader,
    /// Receives a transfer leg, or is the account a transaction calls.
    Recipient,
    /// Deploys fixtures and the guard.
    Deployer,
}

impl ProofRole {
    const fn name(self) -> &'static str {
        match self {
            Self::Funder => "funder",
            Self::Holder => "holder",
            Self::Owner => "owner",
            Self::Submitter => "submitter",
            Self::Trader => "trader",
            Self::Recipient => "recipient",
            Self::Deployer => "deployer",
        }
    }
}

impl fmt::Display for ProofRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why [`admit_account`] refused an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of ADR-003 account refusals"
)]
pub enum AccountRefusal {
    /// The account is anvil dev account `index`, which never plays this role.
    DevAccount {
        /// Index of the account in [`ANVIL_DEV_ACCOUNTS`].
        index: u8,
    },
    /// Only anvil dev account #0 funds fresh keys.
    NotGenesisFunder,
}

impl fmt::Display for AccountRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DevAccount { index } => write!(
                f,
                "anvil dev account #{index} is never a proof party (EIP-7702-delegated on Base; #5 is base-anvil's activation admin)"
            ),
            Self::NotGenesisFunder => {
                f.write_str("only anvil dev account #0 funds fresh keys (ADR-003)")
            }
        }
    }
}

/// The index of `address` in [`ANVIL_DEV_ACCOUNTS`], if it is a dev account.
fn dev_account_index(address: Address) -> Option<u8> {
    ANVIL_DEV_ACCOUNTS
        .iter()
        .position(|dev| *dev == address)
        .and_then(|index| u8::try_from(index).ok())
}

/// Admits `address` to `role` under ADR-003: anvil dev account #0 only ever funds, every other
/// dev account is refused in every role, and any other account may play any role but funder.
///
/// The harness applies it to every signer and call target it submits for, so no dev account
/// signs, deploys or is called in a proof except dev #0 funding a fresh key.
///
/// # Errors
///
/// Returns [`ForkProofError::AccountRefused`] when the rule refuses the pair.
pub fn admit_account(address: Address, role: ProofRole) -> Result<(), ForkProofError> {
    let refusal = match (dev_account_index(address), role) {
        (Some(0), ProofRole::Funder) => None,
        (Some(index), _) => Some(AccountRefusal::DevAccount { index }),
        (None, ProofRole::Funder) => Some(AccountRefusal::NotGenesisFunder),
        (None, _) => None,
    };
    refusal.map_or(Ok(()), |reason| {
        Err(ForkProofError::AccountRefused {
            address,
            role,
            reason,
        })
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::process::ExitStatusExt;

    use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner};

    use super::*;

    impl Stopped {
        const fn status(&self) -> ExitStatus {
            match self {
                Self::AlreadyExited(status)
                | Self::Terminated(status)
                | Self::Killed(status)
                | Self::KilledWithoutSigterm(status) => *status,
            }
        }
    }

    /// Every role ADR-003's account rule ranges over.
    const ROLES: [ProofRole; 7] = [
        ProofRole::Funder,
        ProofRole::Holder,
        ProofRole::Owner,
        ProofRole::Submitter,
        ProofRole::Trader,
        ProofRole::Recipient,
        ProofRole::Deployer,
    ];

    /// Every flag the harness may pass. Impersonation and state-cheat flags are absent.
    const ALLOWED_FLAGS: &str = "--host --port --chain-id --base --optimism --number \
        --timestamp --base-fee --fork-url --fork-block-number --cache-path --retries \
        --fork-retry-backoff --compute-units-per-second";

    /// Flags that stand alone; every other allowed flag takes exactly one value.
    const SWITCHES: [&str; 1] = ["--optimism"];

    const URL: &str = "https://rpc.example.invalid/base";

    fn pin() -> PinnedForkBlock {
        PinnedForkBlock::new(64_184_800, B256::repeat_byte(0xfb))
    }

    fn remote() -> ForkSource {
        ForkSource::Remote {
            url: String::from(URL),
            block: pin(),
            cache_dir: PathBuf::from("/var/cache/hpm-anvil"),
        }
    }

    fn nodes() -> [AnvilNode; 2] {
        [
            AnvilNode::stock_on_path(),
            AnvilNode::BaseAware {
                bin_dir: PathBuf::from("/opt/base-anvil/v1.5.1"),
                upgrade: BaseUpgradeName::Denim,
            },
        ]
    }

    fn sources() -> [ForkSource; 3] {
        [
            ForkSource::Local {
                number: 7,
                timestamp: 1_800_000_000,
                base_fee_wei: 10_000_000,
            },
            remote(),
            ForkSource::Unpinned {
                url: String::from(URL),
            },
        ]
    }

    fn every_config() -> Vec<AnvilLaunchConfig> {
        let mut configs = Vec::new();
        for chain in [Chain::EthereumMainnet, Chain::Base] {
            for node in nodes() {
                for source in sources() {
                    configs.push(AnvilLaunchConfig::new(chain, node.clone(), source));
                }
            }
        }
        configs
    }

    /// An expected argv, written as one space-separated line.
    fn argv(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }

    fn strings(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter()
            .skip_while(|a| *a != flag)
            .nth(1)
            .map(String::as_str)
    }

    #[test]
    fn anvil_args_base_denim_fork_matches_the_design() {
        let cfg = AnvilLaunchConfig::base_denim_fork(
            PathBuf::from("/opt/base-anvil/v1.5.1"),
            String::from(URL),
            pin(),
            PathBuf::from("/var/cache/hpm-anvil"),
        );
        assert_eq!(
            strings(&anvil_args(&cfg, 18_545)),
            argv(&format!(
                "--host 127.0.0.1 --port 18545 --chain-id 8453 --base denim --optimism \
                 --fork-url {URL} --fork-block-number 64184800 --cache-path /var/cache/hpm-anvil \
                 --retries 10 --fork-retry-backoff 1000 --compute-units-per-second 300"
            )),
            "pinned base-anvil fork argv"
        );
        assert_eq!(
            cfg.node.program(),
            Path::new("/opt/base-anvil/v1.5.1/anvil"),
            "base-anvil runs the pinned binary, never the wrapper"
        );
        assert_eq!(cfg.startup_timeout, BASE_AWARE_STARTUP_TIMEOUT);
    }

    #[test]
    fn anvil_args_local_stock_matches_the_legacy_launch() {
        let cfg = AnvilLaunchConfig::local_mainnet();
        let timestamp = MAINNET_BPO2_TIMESTAMP.saturating_add(3_600);
        assert_eq!(
            strings(&anvil_args(&cfg, 4_000)),
            argv(&format!(
                "--host 127.0.0.1 --port 4000 --chain-id 1 --number 25000000 \
                 --timestamp {timestamp} --base-fee 1000000000"
            )),
            "local mainnet argv"
        );
        assert_eq!(cfg.node.program(), Path::new("anvil"));
        assert_eq!(cfg.startup_timeout, LOCAL_STARTUP_TIMEOUT);
    }

    #[test]
    fn anvil_args_unpinned_live_fork_stays_stock() {
        let cfg = AnvilLaunchConfig::live_fork(Chain::Base, String::from(URL));
        assert_eq!(
            cfg.node,
            AnvilNode::stock_on_path(),
            "live_fork stays Stock"
        );
        assert_eq!(
            strings(&anvil_args(&cfg, 9)),
            argv(&format!(
                "--host 127.0.0.1 --port 9 --chain-id 8453 --fork-url {URL}"
            )),
            "legacy unpinned live fork argv"
        );
        assert_eq!(cfg.startup_timeout, STOCK_FORK_STARTUP_TIMEOUT);
    }

    #[test]
    fn anvil_args_every_node_and_source_uses_only_allowed_flags() {
        for cfg in every_config() {
            let args = strings(&anvil_args(&cfg, 31_337));
            let mut rest = args.iter();
            while let Some(arg) = rest.next() {
                assert!(
                    ALLOWED_FLAGS.split_whitespace().any(|flag| flag == arg),
                    "{arg} is not an allowed flag in {args:?}"
                );
                assert!(
                    !arg.contains("impersonat"),
                    "impersonation flag in {args:?}"
                );
                if !SWITCHES.contains(&arg.as_str()) {
                    let value = rest.next();
                    assert!(
                        value.is_some_and(|v| !v.starts_with("--")),
                        "{arg} lacks a value in {args:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn anvil_args_every_node_and_source_sets_identity_flags_once() {
        for cfg in every_config() {
            let args = strings(&anvil_args(&cfg, 31_337));
            assert!(
                !args.iter().any(|a| a == "--silent"),
                "the node announces its listener: {args:?}"
            );
            for flag in ["--host", "--port", "--chain-id"] {
                assert_eq!(
                    args.iter().filter(|a| *a == flag).count(),
                    1,
                    "{flag} once in {args:?}"
                );
            }
            assert_eq!(flag_value(&args, "--host"), Some("127.0.0.1"), "loopback");
            assert_eq!(flag_value(&args, "--port"), Some("31337"), "port");
            assert_eq!(
                flag_value(&args, "--chain-id"),
                Some(cfg.chain.chain_id().0.to_string().as_str()),
                "chain id"
            );
        }
    }

    #[test]
    fn anvil_args_base_flags_iff_base_aware() {
        for cfg in every_config() {
            let args = strings(&anvil_args(&cfg, 1));
            let base_aware = matches!(cfg.node, AnvilNode::BaseAware { .. });
            assert_eq!(
                flag_value(&args, "--base"),
                base_aware.then_some("denim"),
                "--base in {args:?}"
            );
            assert_eq!(
                args.iter().any(|a| a == "--optimism"),
                base_aware,
                "--optimism in {args:?}"
            );
        }
    }

    #[test]
    fn anvil_args_source_flags_match_the_source() {
        for cfg in every_config() {
            let args = strings(&anvil_args(&cfg, 1));
            let has = |flag: &str| args.iter().any(|a| a == flag);
            match &cfg.source {
                ForkSource::Local {
                    number,
                    timestamp,
                    base_fee_wei,
                } => {
                    assert_eq!(
                        flag_value(&args, "--number"),
                        Some(number.to_string().as_str())
                    );
                    assert_eq!(
                        flag_value(&args, "--timestamp"),
                        Some(timestamp.to_string().as_str())
                    );
                    assert_eq!(
                        flag_value(&args, "--base-fee"),
                        Some(base_fee_wei.to_string().as_str())
                    );
                    assert!(!has("--fork-url"), "local never forks: {args:?}");
                    assert!(!has("--cache-path"), "local has no cache: {args:?}");
                }
                ForkSource::Remote {
                    url,
                    block,
                    cache_dir,
                } => {
                    assert_eq!(flag_value(&args, "--fork-url"), Some(url.as_str()));
                    assert_eq!(
                        flag_value(&args, "--fork-block-number"),
                        Some(block.number.to_string().as_str())
                    );
                    assert_eq!(
                        flag_value(&args, "--cache-path").map(Path::new),
                        Some(cache_dir.as_path())
                    );
                    assert_eq!(flag_value(&args, "--retries"), Some("10"));
                    assert_eq!(flag_value(&args, "--fork-retry-backoff"), Some("1000"));
                    assert_eq!(flag_value(&args, "--compute-units-per-second"), Some("300"));
                    assert!(!has("--number") && !has("--timestamp"), "{args:?}");
                }
                ForkSource::Unpinned { url } => {
                    assert_eq!(flag_value(&args, "--fork-url"), Some(url.as_str()));
                    assert!(!has("--fork-block-number"), "unpinned: {args:?}");
                    assert!(!has("--number") && !has("--timestamp"), "{args:?}");
                }
            }
        }
    }

    #[test]
    fn anvil_args_startup_timeouts_follow_node_and_source() {
        for cfg in every_config() {
            let expected = match (&cfg.node, &cfg.source) {
                (_, ForkSource::Local { .. }) => Duration::from_secs(15),
                (AnvilNode::Stock { .. }, _) => Duration::from_secs(30),
                (AnvilNode::BaseAware { .. }, _) => Duration::from_secs(60),
            };
            assert_eq!(cfg.startup_timeout, expected, "{cfg:?}");
        }
    }

    #[test]
    fn anvil_args_base_aware_node_runs_only_a_pinned_base_fork() {
        for cfg in every_config() {
            let base_aware = matches!(cfg.node, AnvilNode::BaseAware { .. });
            let pinned = matches!(cfg.source, ForkSource::Remote { .. });
            let expected = if !base_aware {
                None
            } else if cfg.chain != Chain::Base {
                Some(LaunchRefusal::BaseAwareOffBase)
            } else if pinned {
                None
            } else {
                Some(LaunchRefusal::BaseAwareUnpinned)
            };
            let refused = match cfg.validate() {
                Ok(()) => None,
                Err(ForkProofError::LaunchConfig { reason }) => Some(Ok(reason)),
                Err(other) => Some(Err(other.to_string())),
            };
            assert_eq!(refused, expected.map(Ok), "{cfg:?}");
        }
    }

    #[test]
    fn shutdown_grace_is_five_seconds() {
        assert_eq!(SHUTDOWN_GRACE, Duration::from_secs(5));
    }

    #[test]
    fn shutdown_sends_sigterm_first() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let stopped = stop(&mut child, SHUTDOWN_GRACE).unwrap();
        assert!(matches!(stopped, Stopped::Terminated(_)), "{stopped:?}");
        assert_eq!(stopped.status().signal(), Some(15), "terminated by SIGTERM");
        assert!(started.elapsed() < Duration::from_secs(2), "no grace wait");
    }

    #[test]
    fn shutdown_kills_after_the_grace_period() {
        // The shell says `ready` only once it ignores SIGTERM; `sleep` inherits the ignored signal.
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n", "the trap is installed");
        let grace = Duration::from_millis(300);
        let started = Instant::now();
        let stopped = stop(&mut child, grace).unwrap();
        assert!(matches!(stopped, Stopped::Killed(_)), "{stopped:?}");
        assert_eq!(stopped.status().signal(), Some(9), "killed by SIGKILL");
        assert!(started.elapsed() >= grace, "waited the grace period first");
    }

    #[test]
    fn shutdown_reports_an_already_exited_child() {
        let mut child = Command::new("true").spawn().unwrap();
        while child.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            stop(&mut child, SHUTDOWN_GRACE).unwrap(),
            Stopped::AlreadyExited(_)
        ));
    }

    #[test]
    fn spawn_reports_a_missing_binary_as_node_binary() {
        let cfg = AnvilLaunchConfig::new(
            Chain::Base,
            AnvilNode::BaseAware {
                bin_dir: PathBuf::from("/nonexistent/hpm/base-anvil"),
                upgrade: BaseUpgradeName::Denim,
            },
            remote(),
        );
        let err = cfg.node.qualify().unwrap_err();
        assert!(
            matches!(
                &err,
                ForkProofError::NodeBinary {
                    path,
                    reason: BinaryRefusal::Unusable { kind: io::ErrorKind::NotFound },
                } if path == Path::new("/nonexistent/hpm/base-anvil/anvil")
            ),
            "{err}"
        );
        let stock = AnvilLaunchConfig::new(
            Chain::Base,
            AnvilNode::Stock {
                bin: PathBuf::from("/nonexistent/hpm/anvil"),
            },
            remote(),
        );
        let executable = Arc::new(stock.node.qualify().unwrap());
        let err = NodeProcess::start(&stock, &executable, 1).unwrap_err();
        assert!(
            matches!(
                &err,
                ForkProofError::NodeBinary {
                    path,
                    reason: BinaryRefusal::Unusable { kind: io::ErrorKind::NotFound },
                } if path == Path::new("/nonexistent/hpm/anvil")
            ),
            "{err}"
        );
    }

    #[test]
    fn spawn_detects_a_lost_port_race() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = AnvilLaunchConfig::local_mainnet();
        let executable = Arc::new(cfg.node.qualify().unwrap());
        let node = NodeProcess::start(&cfg, &executable, port).unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(status) = node.exit_status().unwrap() {
                break status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "anvil kept running on a taken port"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(!status.success(), "anvil fails on a taken port");
        assert!(
            lost_port_race(&node.stderr_tail()),
            "stderr names EADDRINUSE: {}",
            node.stderr_tail()
        );
        drop(listener);
    }

    #[test]
    fn spawn_reads_the_listening_line() {
        assert_eq!(
            listening_addresses(b"Listening on 127.0.0.1:8545\n").as_deref(),
            Some("127.0.0.1:8545")
        );
        assert_eq!(
            listening_addresses(b"Listening on 127.0.0.1:1, [::1]:1\r\n").as_deref(),
            Some("127.0.0.1:1, [::1]:1")
        );
        for other in [
            &b"Available Accounts\n"[..],
            b"  Listening on 127.0.0.1:1 (quoted)\n",
            b"\xff\xfe\n",
            b"",
        ] {
            assert_eq!(listening_addresses(other), None, "{other:?}");
        }
    }

    /// A stock anvil, launched as the harness launches it, announces exactly its reserved
    /// address, and its whole banner is drained.
    #[test]
    fn spawn_waits_for_the_childs_own_listening_line() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = AnvilLaunchConfig::local_mainnet();
        let executable = Arc::new(cfg.node.qualify().unwrap());
        let node = NodeProcess::start(&cfg, &executable, port).unwrap();
        let started = Instant::now();
        while node.listening_on().is_none() {
            assert!(
                node.exit_status().unwrap().is_none(),
                "anvil exited: {}",
                node.stderr_tail()
            );
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "anvil never announced its listener"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            node.listening_on(),
            Some(format!("127.0.0.1:{port}").as_str())
        );
    }

    /// A stock local anvil as the harness starts it, once it listens. Like the harness, it
    /// tries another port when another process took the reserved one first.
    fn listening_node() -> (NodeProcess, u16) {
        let cfg = AnvilLaunchConfig::local_mainnet();
        let executable = Arc::new(cfg.node.qualify().unwrap());
        (0..5)
            .find_map(|_| {
                let port = TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                let node = NodeProcess::start(&cfg, &executable, port).unwrap();
                let started = Instant::now();
                while node.listening_on().is_none() && node.exit_status().unwrap().is_none() {
                    assert!(started.elapsed() < Duration::from_secs(15), "anvil listens");
                    std::thread::sleep(Duration::from_millis(20));
                }
                if node.listening_on().is_some() {
                    return Some((node, port));
                }
                assert!(
                    lost_port_race(&node.stderr_tail()),
                    "anvil exited: {}",
                    node.stderr_tail()
                );
                None
            })
            .expect("anvil lost the port race five times")
    }

    /// Whether anything answers a TCP request on `port` within `wait`.
    fn answers(port: u16, wait: Duration) -> bool {
        let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
            return false;
        };
        stream.set_read_timeout(Some(wait)).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut reply = [0_u8; 64];
        matches!(io::Read::read(&mut stream, &mut reply), Ok(n) if n > 0)
    }

    /// Integrity review ISSUE 2: a frozen node keeps its port and answers nobody, and dropping it
    /// kills it at once instead of waiting out the SIGTERM grace.
    #[test]
    fn shutdown_freezes_a_node_that_keeps_its_port_and_kills_it_at_once() {
        let (node, port) = listening_node();
        assert!(answers(port, Duration::from_secs(5)), "the node serves");
        assert_eq!(
            node.freeze().unwrap(),
            Frozen::Stopped,
            "a running node is frozen"
        );
        assert!(
            !answers(port, Duration::from_millis(300)),
            "a frozen node answers nobody"
        );
        assert!(
            TcpListener::bind(("127.0.0.1", port)).is_err(),
            "a frozen node keeps its port"
        );
        node.require_running().unwrap();
        let started = Instant::now();
        drop(node);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a frozen node is killed without the grace period"
        );
    }

    /// P2-1: when `SIGSTOP` cannot be sent, the abandoned node is killed and reaped instead of
    /// being left running and writable.
    #[test]
    fn shutdown_kills_a_node_whose_sigstop_fails() {
        let (node, port) = listening_node();
        assert!(answers(port, Duration::from_secs(5)), "the node serves");
        let frozen = node
            .child
            .freeze_signalling(|_, _| Err(io::Error::other("injected SIGSTOP failure")));
        assert!(
            matches!(frozen, Ok(Frozen::Killed)),
            "a node that cannot be stopped is killed: {frozen:?}"
        );
        let status = node.exit_status().unwrap();
        assert_eq!(
            status.and_then(|status| status.signal()),
            Some(9),
            "killed by SIGKILL and reaped: {status:?}"
        );
        assert!(
            !answers(port, Duration::from_millis(300)),
            "the killed node answers nobody"
        );
        assert!(node.require_running().is_err(), "the harness refuses it");
    }

    /// Integrity review ISSUE 3: once the node has exited, every check refuses, and nothing is
    /// signalled (its pid may belong to another process once reaped).
    #[test]
    fn shutdown_reports_a_node_that_exited_under_the_harness() {
        let (node, _port) = listening_node();
        assert!(kill_utility(node.pid(), "KILL").unwrap());
        let started = Instant::now();
        while node.exit_status().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "anvil exits");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            matches!(
                node.require_running(),
                Err(ForkProofError::AnvilProcess { detail }) if detail.contains("exited")
            ),
            "an exited node is refused"
        );
        assert_eq!(
            node.freeze().unwrap(),
            Frozen::AlreadyExited,
            "an exited node is never signalled"
        );
    }

    /// Races review nit: when SIGTERM cannot be sent (no `kill` utility, or it fails), the child
    /// is still killed, and the outcome says SIGTERM was never sent.
    #[test]
    fn shutdown_kills_a_child_when_sigterm_cannot_be_sent() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let stopped = stop_signalling(&mut child, SHUTDOWN_GRACE, |_, _| {
            Err(io::Error::from(io::ErrorKind::NotFound))
        })
        .unwrap();
        assert!(
            matches!(stopped, Stopped::KilledWithoutSigterm(_)),
            "{stopped:?}"
        );
        assert_eq!(stopped.status().signal(), Some(9), "killed by SIGKILL");
        assert!(started.elapsed() < Duration::from_secs(2), "no grace wait");
    }

    #[test]
    fn spawn_port_race_classifier_matches_only_eaddrinuse() {
        assert!(lost_port_race(
            "Error: Address already in use (os error 98)\n"
        ));
        assert!(lost_port_race(
            "Error: Address already in use (os error 48)"
        ));
        assert!(!lost_port_race("Error: failed to get fork block number"));
        assert!(!lost_port_race(""));
    }

    #[test]
    fn spawn_stderr_tail_keeps_the_last_bytes_without_moving_the_offset() {
        let file = tempfile::tempfile().unwrap();
        let mut writer = file.try_clone().unwrap();
        writer.write_all(b"0123456789").unwrap();
        assert_eq!(read_tail(&file, 4).unwrap(), "6789");
        assert_eq!(read_tail(&file, 64).unwrap(), "0123456789");
        writer.write_all(b"ab").unwrap();
        assert_eq!(
            read_tail(&file, 64).unwrap(),
            "0123456789ab",
            "appends stay in order"
        );
    }

    #[test]
    fn dev_accounts_table_starts_with_the_genesis_funder_key() {
        let mut key = String::from(ANVIL_GENESIS_ACCOUNT0_KEY_HEX);
        let signer = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_hex_zeroizing(&mut key).unwrap(),
        );
        assert_eq!(ANVIL_DEV_ACCOUNTS.first(), Some(&signer.address()));
        assert_eq!(dev_account_index(signer.address()), Some(0));
    }

    #[test]
    fn dev_accounts_zero_only_ever_funds() {
        let zero = ANVIL_DEV_ACCOUNTS.first().copied().unwrap();
        for role in ROLES {
            let admitted = admit_account(zero, role);
            if role == ProofRole::Funder {
                assert!(admitted.is_ok(), "dev #0 funds");
            } else {
                assert!(
                    matches!(
                        admitted,
                        Err(ForkProofError::AccountRefused {
                            reason: AccountRefusal::DevAccount { index: 0 },
                            ..
                        })
                    ),
                    "dev #0 refused as {role}"
                );
            }
        }
    }

    #[test]
    fn dev_accounts_others_are_refused_in_every_role() {
        for (index, dev) in ANVIL_DEV_ACCOUNTS.iter().enumerate().skip(1) {
            let index = u8::try_from(index).unwrap();
            for role in ROLES {
                let err = admit_account(*dev, role).unwrap_err();
                assert!(
                    matches!(
                        err,
                        ForkProofError::AccountRefused {
                            address,
                            role: refused_role,
                            reason: AccountRefusal::DevAccount { index: refused },
                        } if address == *dev && refused_role == role && refused == index
                    ),
                    "dev #{index} refused as {role}: {err}"
                );
            }
        }
    }

    #[test]
    fn dev_accounts_activation_admin_is_dev_five() {
        let activation_admin = address!("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc");
        assert_eq!(dev_account_index(activation_admin), Some(5));
        assert!(admit_account(activation_admin, ProofRole::Submitter).is_err());
    }

    #[test]
    fn dev_accounts_fresh_keys_play_every_role_but_funder() {
        let fresh =
            ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral().unwrap())
                .address();
        assert_eq!(dev_account_index(fresh), None);
        for role in ROLES {
            let admitted = admit_account(fresh, role);
            if role == ProofRole::Funder {
                assert!(
                    matches!(
                        admitted,
                        Err(ForkProofError::AccountRefused {
                            reason: AccountRefusal::NotGenesisFunder,
                            ..
                        })
                    ),
                    "only dev #0 funds"
                );
            } else {
                assert!(admitted.is_ok(), "fresh key admitted as {role}");
            }
        }
    }

    #[test]
    fn dev_accounts_roles_are_listed_once() {
        let mut roles = ROLES.to_vec();
        roles.sort_unstable();
        roles.dedup();
        assert_eq!(roles.len(), ROLES.len(), "ROLES has no duplicates");
    }
}
