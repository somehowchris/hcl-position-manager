//! Fork-proof node launch (design §11.1, §11.3).
//!
//! This module decides which `anvil` build serves a proof ([`AnvilNode`]), what state it starts
//! from ([`ForkSource`]) and the exact command line ([`anvil_args`], a pure function). It also
//! owns the node process, which it stops with `SIGTERM` and kills with `SIGKILL` only after
//! [`SHUTDOWN_GRACE`], because Foundry writes its fork RPC cache
//! (`~/.foundry/cache/rpc/<chain>/<block>`) only on a clean exit.
//!
//! It resolves the pinned base-anvil build as `scripts/base-anvil/verify.sh` does
//! ([`base_anvil_bin_dir`]) and qualifies it before every launch ([`AnvilNode::qualify`]): the
//! binary's SHA-256 must equal its line in the `SHA256SUMS` file `install.sh` wrote after verifying
//! the release, and only a binary that passes is run, as `anvil --version`, which must report the
//! pinned version and commit ([`BASE_ANVIL_BUILD`]).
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
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, address};
use hpm_domain::Chain;
use hpm_sim::{BASE_BERYL_TIMESTAMP, MAINNET_BPO2_TIMESTAMP};

use crate::error::ForkProofError;
use crate::pins::{BASE_ANVIL_BUILD, NodeBuildPin};

/// How long a stopping node gets between `SIGTERM` and `SIGKILL`.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Startup timeout of a node without a remote upstream.
pub const LOCAL_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Startup timeout of stock `anvil` forking a remote RPC.
pub const STOCK_FORK_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Startup timeout of base-anvil forking a remote RPC (design §11.1).
pub const BASE_AWARE_STARTUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Upstream retries of a pinned fork for spurious network failures (DD-23).
pub const FORK_RPC_RETRIES: u32 = 10;

/// Initial upstream retry backoff of a pinned fork, in milliseconds (DD-23).
pub const FORK_RETRY_BACKOFF_MS: u64 = 1_000;

/// Compute units per second a pinned fork assumes of its upstream (DD-23).
pub const FORK_COMPUTE_UNITS_PER_SECOND: u64 = 300;

/// Names the directory that holds the pinned base-anvil build (as `verify.sh`).
pub const BASE_ANVIL_BIN_DIR_ENV: &str = "BASE_ANVIL_BIN_DIR";

/// Names the root `install.sh` installs into; the build sits in its release subdirectory.
pub const BASE_ANVIL_HOME_ENV: &str = "BASE_ANVIL_HOME";

/// `install.sh`'s root under `$HOME` when [`BASE_ANVIL_HOME_ENV`] is unset.
pub const BASE_ANVIL_HOME_DEFAULT: &str = ".local/share/hpm/base-anvil";

/// Names the directory passed as `--cache-path`; the fork-proof workflow sets it.
pub const FORK_CACHE_DIR_ENV: &str = "HPM_FORK_CACHE_DIR";

/// The `--cache-path` directory under `$HOME` when [`FORK_CACHE_DIR_ENV`] is unset.
pub const FORK_CACHE_DIR_DEFAULT: &str = ".cache/hpm/anvil-states";

/// The checksum file `install.sh` writes next to the binaries it verified (`sha256sum -c` format).
pub const CHECKSUMS_FILE: &str = "SHA256SUMS";

/// The node executable inside a build directory.
const ANVIL_EXECUTABLE: &str = "anvil";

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
            bin: PathBuf::from("anvil"),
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

    /// Checks that a Base-aware node is the pinned build; the harness calls it before every
    /// launch (design §11.1).
    ///
    /// The binary's SHA-256 must equal its line in `SHA256SUMS`, which `install.sh` wrote after
    /// verifying the release. Only a binary that passes is run, as `anvil --version`, which must
    /// report [`BASE_ANVIL_BUILD`]'s version and commit. Stock nodes are not pinned.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::NodeBinary`] with the check that failed.
    pub fn qualify(&self) -> Result<(), ForkProofError> {
        match self {
            Self::Stock { .. } => Ok(()),
            Self::BaseAware { bin_dir, .. } => {
                qualify_build(bin_dir, &BASE_ANVIL_BUILD).map_err(|reason| {
                    ForkProofError::NodeBinary {
                        path: bin_dir.join(ANVIL_EXECUTABLE),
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
        /// Directory passed as `--cache-path`.
        cache_dir: PathBuf,
    },
    /// A fork of `url` at whatever block the upstream reports as latest. Legacy: only the live
    /// proofs that predate the desired-state change use it ([`AnvilLaunchConfig::live_fork`]);
    /// every new proof pins its block.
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

    /// Checks that the node can serve the chain.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] when a Base-aware node is configured for a chain
    /// other than Base.
    pub fn validate(&self) -> Result<(), ForkProofError> {
        match (&self.node, self.chain) {
            (AnvilNode::BaseAware { .. }, chain) if chain != Chain::Base => {
                Err(ForkProofError::LaunchConfig {
                    detail: "a Base-aware node serves only chain Base",
                })
            }
            _ => Ok(()),
        }
    }
}

/// Builds the exact `anvil` argument vector for `cfg` listening on `127.0.0.1:port`.
///
/// Pure and exhaustively unit-tested. A pinned Base proof yields
/// `--host 127.0.0.1 --port <p> --chain-id 8453 --silent --base denim --optimism --fork-url <url>
/// --fork-block-number <n> --cache-path <dir> --retries 10 --fork-retry-backoff 1000
/// --compute-units-per-second 300`.
#[must_use]
pub fn anvil_args(cfg: &AnvilLaunchConfig, port: u16) -> Vec<OsString> {
    let mut args = Vec::with_capacity(24);
    push_flag(&mut args, "--host", "127.0.0.1");
    push_flag(&mut args, "--port", port.to_string());
    push_flag(&mut args, "--chain-id", cfg.chain.chain_id().0.to_string());
    args.push(OsString::from("--silent"));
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
}

/// Stops `child`: `SIGTERM`, up to `grace` for it to exit, then `SIGKILL`. Always reaps it.
pub(crate) fn stop(child: &mut Child, grace: Duration) -> io::Result<Stopped> {
    if let Some(status) = child.try_wait()? {
        return Ok(Stopped::AlreadyExited(status));
    }
    if send_sigterm(child.id()).is_ok() {
        let start = Instant::now();
        while start.elapsed() < grace {
            if let Some(status) = child.try_wait()? {
                return Ok(Stopped::Terminated(status));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    child.kill()?;
    Ok(Stopped::Killed(child.wait()?))
}

/// Sends `SIGTERM` through the `kill` utility, so the crate needs no `unsafe` signal call.
fn send_sigterm(pid: u32) -> io::Result<()> {
    let status = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "kill -TERM {pid} exited with {status}"
        )))
    }
}

/// Bytes of the node's standard error kept for diagnostics.
const STDERR_TAIL_BYTES: u64 = 4_096;

/// A running `anvil` process. Dropping it stops the node with `SIGTERM`, then `SIGKILL` after
/// [`SHUTDOWN_GRACE`], and reaps it, so no node outlives its harness.
pub(crate) struct NodeProcess {
    child: Child,
    stderr: File,
}

impl NodeProcess {
    /// Qualifies `cfg.node` ([`AnvilNode::qualify`]), then launches it with [`anvil_args`] on
    /// `port`; standard error goes to an anonymous temporary file read back by
    /// [`Self::stderr_tail`].
    pub(crate) fn start(cfg: &AnvilLaunchConfig, port: u16) -> Result<Self, ForkProofError> {
        cfg.node.qualify()?;
        let program = cfg.node.program();
        let stderr = tempfile::tempfile().map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("failed creating the node's stderr log: {e}"),
        })?;
        let child_stderr = stderr
            .try_clone()
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("failed sharing the node's stderr log: {e}"),
            })?;
        let child = Command::new(program.as_ref())
            .args(anvil_args(cfg, port))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(child_stderr))
            .spawn()
            .map_err(|e| spawn_error(&program, &e))?;
        Ok(Self { child, stderr })
    }

    /// The process's exit status if it has exited, without blocking.
    pub(crate) fn exit_status(&mut self) -> Result<Option<ExitStatus>, ForkProofError> {
        self.child
            .try_wait()
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("failed polling anvil pid {}: {e}", self.child.id()),
            })
    }

    /// The last few KiB the node wrote to standard error (lossy UTF-8; empty when unreadable).
    pub(crate) fn stderr_tail(&self) -> String {
        read_tail(&self.stderr, STDERR_TAIL_BYTES).unwrap_or_default()
    }
}

impl fmt::Debug for NodeProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeProcess")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let pid = self.child.id();
        match stop(&mut self.child, SHUTDOWN_GRACE) {
            Ok(Stopped::AlreadyExited(status) | Stopped::Terminated(status)) => {
                tracing::debug!(pid, %status, "anvil stopped");
            }
            Ok(Stopped::Killed(status)) => tracing::warn!(
                pid,
                %status,
                "anvil ignored SIGTERM for {SHUTDOWN_GRACE:?} and was killed; its RPC cache was not written"
            ),
            Err(e) => tracing::warn!(pid, error = %e, "failed stopping anvil"),
        }
    }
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

fn read_tail(file: &File, max: u64) -> io::Result<String> {
    let mut reader = file;
    let len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(len.saturating_sub(max)))?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Whether a node's standard error says its port was taken between reservation and bind.
pub(crate) fn lost_port_race(stderr: &str) -> bool {
    stderr.contains("Address already in use")
}

/// The pinned base-anvil build directory, resolved as `scripts/base-anvil/verify.sh` does.
///
/// That is `$BASE_ANVIL_BIN_DIR`, else
/// `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/<release>`. An empty variable counts as
/// unset.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when none of the three variables is set.
pub fn base_anvil_bin_dir() -> Result<PathBuf, ForkProofError> {
    resolve_base_anvil_bin_dir(&process_env)
}

/// The directory passed as `--cache-path`.
///
/// That is `$HPM_FORK_CACHE_DIR`, else `$HOME/.cache/hpm/anvil-states`, the directory the
/// fork-proof workflow caches. An empty variable counts as unset.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when neither variable is set.
pub fn fork_cache_dir() -> Result<PathBuf, ForkProofError> {
    resolve_fork_cache_dir(&process_env)
}

pub(crate) fn resolve_base_anvil_bin_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    match non_empty_var(env, BASE_ANVIL_BIN_DIR_ENV) {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => Ok(var_or_under_home(
            env,
            BASE_ANVIL_HOME_ENV,
            BASE_ANVIL_HOME_DEFAULT,
            "none of BASE_ANVIL_BIN_DIR, BASE_ANVIL_HOME and HOME is set, so the base-anvil build cannot be found",
        )?
        .join(BASE_ANVIL_BUILD.release)),
    }
}

pub(crate) fn resolve_fork_cache_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    var_or_under_home(
        env,
        FORK_CACHE_DIR_ENV,
        FORK_CACHE_DIR_DEFAULT,
        "neither HPM_FORK_CACHE_DIR nor HOME is set, so the fork cache directory is unknown",
    )
}

/// `$key`, else `$HOME/<under_home>`.
fn var_or_under_home(
    env: &impl Fn(&str) -> Option<OsString>,
    key: &str,
    under_home: &str,
    unset: &'static str,
) -> Result<PathBuf, ForkProofError> {
    non_empty_var(env, key)
        .map(PathBuf::from)
        .or_else(|| non_empty_var(env, "HOME").map(|home| PathBuf::from(home).join(under_home)))
        .ok_or(ForkProofError::LaunchConfig { detail: unset })
}

/// The harness's environment lookup.
pub(crate) fn process_env(key: &str) -> Option<OsString> {
    std::env::var_os(key)
}

/// `key`'s value from `env`, with an empty value counted as unset (shell `${key:-…}`).
pub(crate) fn non_empty_var(
    env: &impl Fn(&str) -> Option<OsString>,
    key: &str,
) -> Option<OsString> {
    env(key).filter(|value| !value.is_empty())
}

/// Why the harness refused to run a node binary (design §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of the checks a pinned build must pass before it runs"
)]
pub enum BinaryRefusal {
    /// The binary cannot be opened or executed.
    Unusable {
        /// Why the operating system refused it.
        kind: io::ErrorKind,
    },
    /// No `SHA256SUMS` line vouches for the binary: the file is missing, unreadable, or lists
    /// no checksum for it. `install.sh` writes it.
    NoChecksum,
    /// `SHA256SUMS` has a malformed line or lists the binary twice.
    MalformedChecksums,
    /// Neither `sha256sum` nor `shasum` could hash the binary.
    NoDigest,
    /// The binary's SHA-256 differs from its `SHA256SUMS` line.
    Checksum {
        /// The digest `SHA256SUMS` lists.
        expected: B256,
        /// The binary's digest.
        found: B256,
    },
    /// `anvil --version` failed or printed no version and commit.
    NoVersionReport,
    /// The binary reports another build than the pin.
    Build {
        /// The pinned build.
        expected: &'static NodeBuildPin,
        /// The version the binary reports.
        version: String,
        /// The commit the binary reports.
        commit: String,
    },
}

impl fmt::Display for BinaryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unusable { kind } => write!(f, "cannot be opened or executed ({kind})"),
            Self::NoChecksum => write!(
                f,
                "no {CHECKSUMS_FILE} line vouches for it; install the build with scripts/base-anvil/install.sh, which writes that file"
            ),
            Self::MalformedChecksums => {
                write!(f, "{CHECKSUMS_FILE} has a malformed or repeated line")
            }
            Self::NoDigest => f.write_str("neither sha256sum nor shasum could hash it"),
            Self::Checksum { expected, found } => write!(
                f,
                "SHA-256 {found} differs from {CHECKSUMS_FILE} ({expected}); reinstall with scripts/base-anvil/install.sh"
            ),
            Self::NoVersionReport => {
                f.write_str("`anvil --version` failed or printed no version and commit")
            }
            Self::Build {
                expected,
                version,
                commit,
            } => write!(
                f,
                "reports build {version} ({commit}), not the pinned {} ({})",
                expected.version, expected.commit
            ),
        }
    }
}

/// Qualifies the build in `bin_dir` against `pin`. The checksum comes first, so a binary that
/// `install.sh` did not vouch for never runs.
fn qualify_build(bin_dir: &Path, pin: &'static NodeBuildPin) -> Result<(), BinaryRefusal> {
    let binary = bin_dir.join(ANVIL_EXECUTABLE);
    let found = sha256_file(&binary)?;
    let checksums = std::fs::read_to_string(bin_dir.join(CHECKSUMS_FILE))
        .map_err(|_| BinaryRefusal::NoChecksum)?;
    let expected = checksum_entry(&checksums, ANVIL_EXECUTABLE)?;
    if found != expected {
        return Err(BinaryRefusal::Checksum { expected, found });
    }
    check_build(&version_report(&binary)?, pin)
}

/// The digest `checksums` (`sha256sum` output) lists for `name`.
fn checksum_entry(checksums: &str, name: &str) -> Result<B256, BinaryRefusal> {
    let mut listed = None;
    for line in checksums.lines().filter(|line| !line.trim().is_empty()) {
        let (digest, file) = checksum_line(line).ok_or(BinaryRefusal::MalformedChecksums)?;
        if file == name && listed.replace(digest).is_some() {
            return Err(BinaryRefusal::MalformedChecksums);
        }
    }
    listed.ok_or(BinaryRefusal::NoChecksum)
}

/// One `sha256sum` line: `<digest>  <name>` (text mode) or `<digest> *<name>` (binary mode).
fn checksum_line(line: &str) -> Option<(B256, &str)> {
    let (digest, rest) = line.split_once(' ')?;
    let name = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'))?;
    Some((hex_digest(digest)?, name))
}

/// A SHA-256 digest written as exactly 64 hex digits.
fn hex_digest(hex: &str) -> Option<B256> {
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex.parse().ok()
    } else {
        None
    }
}

/// SHA-256 tools tried in order, as `install.sh` does: coreutils, then Perl's `shasum` (macOS).
const DIGEST_TOOLS: [(&str, &[&str]); 2] = [("sha256sum", &[]), ("shasum", &["-a", "256"])];

/// The SHA-256 of the file at `path`, fed to the first available [`DIGEST_TOOLS`] entry on
/// standard input (so no path is ever parsed back out of the tool's output).
fn sha256_file(path: &Path) -> Result<B256, BinaryRefusal> {
    for (tool, args) in DIGEST_TOOLS {
        let file = File::open(path).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })?;
        match Command::new(tool)
            .args(args)
            .stdin(file)
            .stderr(Stdio::null())
            .output()
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(out) if out.status.success() => {
                return digest_from_tool_output(&out.stdout).ok_or(BinaryRefusal::NoDigest);
            }
            Ok(_) | Err(_) => return Err(BinaryRefusal::NoDigest),
        }
    }
    Err(BinaryRefusal::NoDigest)
}

/// The digest a SHA-256 tool printed for its standard input (`<digest>  -`).
fn digest_from_tool_output(stdout: &[u8]) -> Option<B256> {
    let text = std::str::from_utf8(stdout).ok()?;
    hex_digest(text.split_whitespace().next()?)
}

/// What `<binary> --version` prints.
fn version_report(binary: &Path) -> Result<String, BinaryRefusal> {
    let out = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|_| BinaryRefusal::NoVersionReport)
    } else {
        Err(BinaryRefusal::NoVersionReport)
    }
}

/// Checks an `anvil --version` report (`anvil Version: <v>` and `Commit SHA: <c>` lines) against
/// `pin`.
fn check_build(report: &str, pin: &'static NodeBuildPin) -> Result<(), BinaryRefusal> {
    let field = |label: &str| {
        report
            .lines()
            .find_map(|line| line.trim().strip_prefix(label))
            .map(str::trim)
    };
    let (Some(version), Some(commit)) = (field("anvil Version:"), field("Commit SHA:")) else {
        return Err(BinaryRefusal::NoVersionReport);
    };
    if version == pin.version && commit == pin.commit {
        Ok(())
    } else {
        Err(BinaryRefusal::Build {
            expected: pin,
            version: String::from(version),
            commit: String::from(commit),
        })
    }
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
    /// Receives a transfer leg.
    Recipient,
    /// Deploys fixtures and the guard.
    Deployer,
}

impl ProofRole {
    /// Every role.
    pub const ALL: [Self; 7] = [
        Self::Funder,
        Self::Holder,
        Self::Owner,
        Self::Submitter,
        Self::Trader,
        Self::Recipient,
        Self::Deployer,
    ];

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
#[must_use]
pub fn dev_account_index(address: Address) -> Option<u8> {
    ANVIL_DEV_ACCOUNTS
        .iter()
        .position(|dev| *dev == address)
        .and_then(|index| u8::try_from(index).ok())
}

/// Admits `address` to `role` under ADR-003: anvil dev account #0 only ever funds, every other
/// dev account is refused in every role, and any other account may play any role but funder.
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
    use std::net::TcpListener;
    use std::os::unix::process::ExitStatusExt;

    use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner};

    use super::*;

    impl Stopped {
        const fn status(&self) -> ExitStatus {
            match self {
                Self::AlreadyExited(status) | Self::Terminated(status) | Self::Killed(status) => {
                    *status
                }
            }
        }
    }

    /// Every flag the harness may pass. Impersonation and state-cheat flags are absent.
    const ALLOWED_FLAGS: &str = "--host --port --chain-id --silent --base --optimism --number \
        --timestamp --base-fee --fork-url --fork-block-number --cache-path --retries \
        --fork-retry-backoff --compute-units-per-second";

    /// Flags that stand alone; every other allowed flag takes exactly one value.
    const SWITCHES: [&str; 2] = ["--silent", "--optimism"];

    const URL: &str = "https://rpc.example.invalid/base";

    fn pin() -> PinnedForkBlock {
        PinnedForkBlock::new(64_184_800, B256::repeat_byte(0xfb))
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
            ForkSource::Remote {
                url: String::from(URL),
                block: pin(),
                cache_dir: PathBuf::from("/var/cache/hpm-anvil"),
            },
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
                "--host 127.0.0.1 --port 18545 --chain-id 8453 --silent --base denim --optimism \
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
                "--host 127.0.0.1 --port 4000 --chain-id 1 --silent --number 25000000 \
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
                "--host 127.0.0.1 --port 9 --chain-id 8453 --silent --fork-url {URL}"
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
            for flag in ["--host", "--port", "--chain-id", "--silent"] {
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
    fn anvil_args_base_aware_node_refuses_other_chains() {
        for cfg in every_config() {
            let ok = cfg.validate().is_ok();
            let expected = matches!(cfg.node, AnvilNode::Stock { .. }) || cfg.chain == Chain::Base;
            assert_eq!(ok, expected, "{cfg:?}");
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
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; exec sleep 30"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Let the shell install the trap before signalling it.
        std::thread::sleep(Duration::from_millis(200));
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
            ForkSource::Unpinned {
                url: String::from(URL),
            },
        );
        let err = NodeProcess::start(&cfg, 1).unwrap_err();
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
    }

    #[test]
    fn spawn_detects_a_lost_port_race() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut node = NodeProcess::start(&AnvilLaunchConfig::local_mainnet(), port).unwrap();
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
        for role in ProofRole::ALL {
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
            for role in ProofRole::ALL {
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
        for role in ProofRole::ALL {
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
        let mut roles = ProofRole::ALL.to_vec();
        roles.sort_unstable();
        roles.dedup();
        assert_eq!(roles.len(), ProofRole::ALL.len(), "ALL has no duplicates");
        for role in ProofRole::ALL {
            // Exhaustive match: adding a role without listing it in ALL fails to compile here.
            let listed = match role {
                ProofRole::Funder
                | ProofRole::Holder
                | ProofRole::Owner
                | ProofRole::Submitter
                | ProofRole::Trader
                | ProofRole::Recipient
                | ProofRole::Deployer => true,
            };
            assert!(listed, "{role}");
        }
    }

    /// Resolution and qualification of the pinned base-anvil build (task 5.2).
    mod binary_pins {
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        /// The report the pinned build prints for `anvil --version`.
        const PINNED_REPORT: &str = "anvil Version: 1.6.0-v1.5.1\nCommit SHA: 571865d16650580623d69a1eba4840badbaa1843\nBuild Timestamp: 2026-10-23T21:05:48.264826845Z (1792789548)\nBuild Profile: dist\n";

        /// What stock Foundry 1.10 prints.
        const STOCK_REPORT: &str = "anvil Version: 1.10.0-stable\nCommit SHA: 0123456789abcdef0123456789abcdef01234567\nBuild Profile: maxperf\n";

        /// SHA-256 of `abc` (FIPS 180-2 test vector).
        const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
            let vars: BTreeMap<String, OsString> = vars
                .iter()
                .map(|(key, value)| (String::from(*key), OsString::from(value)))
                .collect();
            move |key| vars.get(key).cloned()
        }

        /// A build directory whose `anvil` prints `report`, exits with `exit` and leaves a `ran`
        /// marker next to itself, so a test can tell whether the harness executed it.
        fn fake_build(report: &str, exit: u8) -> tempfile::TempDir {
            let dir = tempfile::tempdir().unwrap();
            let script = format!(
                "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\nprintf '%s' '{report}'\nexit {exit}\n"
            );
            let anvil = dir.path().join("anvil");
            std::fs::write(&anvil, script).unwrap();
            std::fs::set_permissions(&anvil, std::fs::Permissions::from_mode(0o755)).unwrap();
            dir
        }

        /// Writes the `SHA256SUMS` line `install.sh` would write for the build's current `anvil`.
        fn vouch(dir: &Path) {
            let digest = sha256_file(&dir.join("anvil")).unwrap();
            std::fs::write(
                dir.join(CHECKSUMS_FILE),
                format!("{}  anvil\n{}  cast\n", hex::encode(digest), "0".repeat(64)),
            )
            .unwrap();
        }

        fn base_aware(dir: &Path) -> AnvilNode {
            AnvilNode::BaseAware {
                bin_dir: dir.to_path_buf(),
                upgrade: BaseUpgradeName::Denim,
            }
        }

        /// Why `node` failed to qualify, if it failed with a `NodeBinary` naming its binary.
        fn refusal(node: &AnvilNode) -> Option<BinaryRefusal> {
            match node.qualify() {
                Err(ForkProofError::NodeBinary { path, reason })
                    if path.as_path() == node.program().as_ref() =>
                {
                    Some(reason)
                }
                _ => None,
            }
        }

        fn ran(dir: &Path) -> bool {
            dir.join("ran").exists()
        }

        #[test]
        fn bin_dir_prefers_base_anvil_bin_dir() {
            let vars = env(&[
                (BASE_ANVIL_BIN_DIR_ENV, "/opt/base-anvil"),
                (BASE_ANVIL_HOME_ENV, "/srv/base-anvil"),
                ("HOME", "/home/proofs"),
            ]);
            assert_eq!(
                resolve_base_anvil_bin_dir(&vars).unwrap(),
                Path::new("/opt/base-anvil")
            );
        }

        #[test]
        fn bin_dir_then_base_anvil_home_then_home() {
            let home_root = env(&[
                (BASE_ANVIL_HOME_ENV, "/srv/base-anvil"),
                ("HOME", "/home/proofs"),
            ]);
            assert_eq!(
                resolve_base_anvil_bin_dir(&home_root).unwrap(),
                Path::new("/srv/base-anvil/v1.5.1")
            );
            assert_eq!(
                resolve_base_anvil_bin_dir(&env(&[("HOME", "/home/proofs")])).unwrap(),
                Path::new("/home/proofs/.local/share/hpm/base-anvil/v1.5.1")
            );
        }

        #[test]
        fn bin_dir_counts_empty_variables_as_unset() {
            let vars = env(&[
                (BASE_ANVIL_BIN_DIR_ENV, ""),
                (BASE_ANVIL_HOME_ENV, ""),
                ("HOME", "/home/proofs"),
            ]);
            assert_eq!(
                resolve_base_anvil_bin_dir(&vars).unwrap(),
                Path::new("/home/proofs/.local/share/hpm/base-anvil/v1.5.1")
            );
            let err = resolve_base_anvil_bin_dir(&env(&[("HOME", "")])).unwrap_err();
            assert!(matches!(err, ForkProofError::LaunchConfig { .. }), "{err}");
        }

        #[test]
        fn cache_dir_prefers_hpm_fork_cache_dir_then_home() {
            let vars = env(&[
                (FORK_CACHE_DIR_ENV, "/var/cache/hpm"),
                ("HOME", "/home/proofs"),
            ]);
            assert_eq!(
                resolve_fork_cache_dir(&vars).unwrap(),
                Path::new("/var/cache/hpm")
            );
            assert_eq!(
                resolve_fork_cache_dir(&env(&[("HOME", "/home/proofs")])).unwrap(),
                Path::new("/home/proofs/.cache/hpm/anvil-states")
            );
            let err = resolve_fork_cache_dir(&env(&[])).unwrap_err();
            assert!(matches!(err, ForkProofError::LaunchConfig { .. }), "{err}");
        }

        #[test]
        fn checksums_read_text_and_binary_mode_lines() {
            let text = format!("{ABC_SHA256}  anvil\n\n{}  cast\n", "1".repeat(64));
            assert_eq!(
                checksum_entry(&text, "anvil").unwrap().to_string(),
                format!("0x{ABC_SHA256}")
            );
            let binary = format!("{} *forge\n{ABC_SHA256} *anvil\n", "2".repeat(64));
            assert_eq!(
                checksum_entry(&binary, "anvil").unwrap().to_string(),
                format!("0x{ABC_SHA256}")
            );
        }

        #[test]
        fn checksums_refuse_missing_repeated_and_malformed_lines() {
            let other = format!("{ABC_SHA256}  cast\n");
            assert_eq!(
                checksum_entry(&other, "anvil"),
                Err(BinaryRefusal::NoChecksum)
            );
            assert_eq!(checksum_entry("", "anvil"), Err(BinaryRefusal::NoChecksum));
            let twice = format!("{ABC_SHA256}  anvil\n{ABC_SHA256}  anvil\n");
            assert_eq!(
                checksum_entry(&twice, "anvil"),
                Err(BinaryRefusal::MalformedChecksums)
            );
            for malformed in [
                format!("{ABC_SHA256} anvil"),
                format!("0x{ABC_SHA256}  anvil"),
                format!("{}  anvil", ABC_SHA256.trim_start_matches('b')),
                format!("{}g  anvil", ABC_SHA256.trim_start_matches('b')),
                String::from("anvil"),
            ] {
                assert_eq!(
                    checksum_entry(&malformed, "anvil"),
                    Err(BinaryRefusal::MalformedChecksums),
                    "{malformed}"
                );
            }
        }

        #[test]
        fn digest_tool_hashes_the_file_on_standard_input() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("abc");
            std::fs::write(&file, "abc").unwrap();
            assert_eq!(
                sha256_file(&file).unwrap().to_string(),
                format!("0x{ABC_SHA256}")
            );
            assert_eq!(
                sha256_file(&dir.path().join("missing")),
                Err(BinaryRefusal::Unusable {
                    kind: io::ErrorKind::NotFound
                })
            );
            assert_eq!(
                digest_from_tool_output(format!("{ABC_SHA256}  -\n").as_bytes())
                    .map(|d| d.to_string()),
                Some(format!("0x{ABC_SHA256}"))
            );
            assert_eq!(
                digest_from_tool_output(b"sha256sum: -: Is a directory\n"),
                None
            );
        }

        #[test]
        fn version_report_must_name_the_pinned_build() {
            assert_eq!(check_build(PINNED_REPORT, &BASE_ANVIL_BUILD), Ok(()));
            assert_eq!(
                check_build(STOCK_REPORT, &BASE_ANVIL_BUILD),
                Err(BinaryRefusal::Build {
                    expected: &BASE_ANVIL_BUILD,
                    version: String::from("1.10.0-stable"),
                    commit: String::from("0123456789abcdef0123456789abcdef01234567"),
                })
            );
            let other_commit = PINNED_REPORT.replace("571865d", "571865e");
            assert!(matches!(
                check_build(&other_commit, &BASE_ANVIL_BUILD),
                Err(BinaryRefusal::Build { .. })
            ));
            for unreadable in ["", "anvil Version: 1.6.0-v1.5.1\n", "Commit SHA: 571865d\n"] {
                assert_eq!(
                    check_build(unreadable, &BASE_ANVIL_BUILD),
                    Err(BinaryRefusal::NoVersionReport),
                    "{unreadable:?}"
                );
            }
        }

        #[test]
        fn qualify_accepts_the_vouched_pinned_build() {
            let build = fake_build(PINNED_REPORT, 0);
            vouch(build.path());
            assert!(base_aware(build.path()).qualify().is_ok());
            assert!(
                ran(build.path()),
                "the vouched build was asked for its version"
            );
        }

        #[test]
        fn qualify_never_runs_a_binary_its_checksum_does_not_vouch_for() {
            let build = fake_build(PINNED_REPORT, 0);
            vouch(build.path());
            let anvil = build.path().join("anvil");
            let mut tampered = std::fs::read_to_string(&anvil).unwrap();
            tampered.push_str("# tampered\n");
            std::fs::write(&anvil, tampered).unwrap();
            assert!(matches!(
                refusal(&base_aware(build.path())),
                Some(BinaryRefusal::Checksum { expected, found }) if expected != found
            ));
            assert!(!ran(build.path()), "a tampered binary never runs");
        }

        #[test]
        fn qualify_needs_the_checksum_file_install_sh_writes() {
            let build = fake_build(PINNED_REPORT, 0);
            assert_eq!(
                refusal(&base_aware(build.path())),
                Some(BinaryRefusal::NoChecksum)
            );
            assert!(!ran(build.path()), "an unvouched binary never runs");
        }

        #[test]
        fn qualify_refuses_another_build_or_no_report() {
            let stock = fake_build(STOCK_REPORT, 0);
            vouch(stock.path());
            assert!(matches!(
                refusal(&base_aware(stock.path())),
                Some(BinaryRefusal::Build { version, .. }) if version == "1.10.0-stable"
            ));
            let failing = fake_build(PINNED_REPORT, 3);
            vouch(failing.path());
            assert_eq!(
                refusal(&base_aware(failing.path())),
                Some(BinaryRefusal::NoVersionReport)
            );
        }

        #[test]
        fn qualify_reports_a_missing_binary_and_skips_stock_nodes() {
            let empty = tempfile::tempdir().unwrap();
            assert_eq!(
                refusal(&base_aware(empty.path())),
                Some(BinaryRefusal::Unusable {
                    kind: io::ErrorKind::NotFound
                })
            );
            let stock = AnvilNode::Stock {
                bin: empty.path().join("anvil"),
            };
            assert!(stock.qualify().is_ok(), "stock anvil has no pinned build");
        }

        #[test]
        fn qualify_runs_before_spawn() {
            let build = fake_build(STOCK_REPORT, 0);
            vouch(build.path());
            let cfg = AnvilLaunchConfig::new(
                Chain::Base,
                base_aware(build.path()),
                ForkSource::Unpinned {
                    url: String::from(URL),
                },
            );
            let err = NodeProcess::start(&cfg, 1).unwrap_err();
            assert!(
                matches!(
                    &err,
                    ForkProofError::NodeBinary {
                        reason: BinaryRefusal::Build { .. },
                        ..
                    }
                ),
                "{err}"
            );
        }
    }
}
