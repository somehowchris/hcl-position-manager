//! Fork-proof node launch (design §11.1, §11.3).
//!
//! This module decides which `anvil` build serves a proof ([`AnvilNode`]), what state it starts
//! from ([`ForkSource`]) and the exact command line ([`launch_args`], a pure function). It also
//! owns the node process, which it stops with `SIGTERM` and kills with `SIGKILL` only after a
//! five-second grace period, because Foundry writes its fork RPC cache
//! (`~/.foundry/cache/rpc/<chain>/<block>`) only on a clean exit. What a pinned build must be,
//! and how the harness checks it, lives in [`crate::pins`].
//!
//! The harness never passes an impersonation or state-cheat flag: [`launch_args`] emits only the
//! flags written out in it, and a unit test checks every node and source combination against a
//! closed flag allowlist (ADR-003).
//!
//! The anvil dev-account policy lives in [`crate::accounts`].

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

use alloy_primitives::B256;
use hpm_domain::Chain;
use hpm_sim::{BASE_BERYL_TIMESTAMP, MAINNET_BPO2_TIMESTAMP};
use parking_lot::{Mutex, MutexGuard};
use tokio::sync::Notify;

use crate::error::ForkProofError;
use crate::pins::{
    BASE_ANVIL_BUILD, BinaryRefusal, NodeExecutable, qualify_build, run_retrying_busy,
};

/// How long a stopping node gets between `SIGTERM` and `SIGKILL`.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Maximum polling interval when waiting for a stopping node to exit after `SIGTERM`.
const EXIT_POLL_CAP_MS: u64 = 20;

/// Capped exponential backoff for polling loops, always clamped to the remaining deadline so
/// callers wake promptly when a local node responds in ~1 ms without busy-spinning or
/// overshooting a timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PollBackoff {
    current_ms: u64,
    cap_ms: u64,
}

impl PollBackoff {
    /// Starts a backoff sequence at `initial_ms` (at least `1 ms`), doubling up to `cap_ms`.
    #[must_use]
    pub(crate) const fn new(initial_ms: u64, cap_ms: u64) -> Self {
        let cap = if cap_ms == 0 { 1 } else { cap_ms };
        let init = if initial_ms == 0 {
            1
        } else if initial_ms > cap {
            cap
        } else {
            initial_ms
        };
        Self {
            current_ms: init,
            cap_ms: cap,
        }
    }

    /// Returns the next sleep duration clamped to `remaining` and advances the schedule
    /// (`1 -> 2 -> 4 -> 8 -> 16 -> cap_ms`).
    pub(crate) fn next_delay(&mut self, remaining: Duration) -> Duration {
        let delay = Duration::from_millis(self.current_ms).min(remaining);
        let doubled = self.current_ms.saturating_mul(2);
        self.current_ms = if doubled > self.cap_ms {
            self.cap_ms
        } else {
            doubled
        };
        delay
    }
}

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

/// Default compute units per second a pinned fork assumes of a public archive upstream (DD-23).
const FORK_COMPUTE_UNITS_PER_SECOND: u64 = 300;

/// The node executable, inside a build directory or on `PATH`.
pub(crate) const ANVIL_EXECUTABLE: &str = "anvil";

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
    reason = "closed set of node start states; launch_args matches on every one (design §11.1)"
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
    /// `fork_compute_units_per_second` is zero or exceeds
    /// [`AnvilLaunchConfig::MAX_FORK_COMPUTE_UNITS_PER_SECOND`].
    InvalidComputeUnitsPerSecond,
    /// Elevated compute units (`> 300`) require a loopback or cluster-internal `erpc` upstream.
    ElevatedComputeUnitsOnPublicUpstream,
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
            Self::InvalidComputeUnitsPerSecond => {
                "fork_compute_units_per_second must be between 1 and 10000"
            }
            Self::ElevatedComputeUnitsOnPublicUpstream => {
                "fork_compute_units_per_second above 300 is permitted only for loopback or cluster-internal eRPC upstreams"
            }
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
    /// Compute-units-per-second passed to `--compute-units-per-second` for [`ForkSource::Remote`].
    /// Defaults to `300` for public archives; up to `3,000` (max `10,000`) is permitted when
    /// validated against a loopback or cluster-internal local `erpc` upstream.
    pub fork_compute_units_per_second: u64,
    /// When `true`, binds Foundry's RPC cache (`FOUNDRY_DIR` / `HOME`) under `cache_dir` for
    /// [`ForkSource::Remote`] so upstream fork caches never write to `~/.foundry` on rootfs.
    pub bind_foundry_rpc_cache: bool,
}

impl AnvilLaunchConfig {
    /// Default compute units per second a pinned fork assumes of a public archive upstream (DD-23).
    pub const DEFAULT_FORK_COMPUTE_UNITS_PER_SECOND: u64 = FORK_COMPUTE_UNITS_PER_SECOND;

    /// Validated compute-unit budget recommended for local `erpc` / local Reth fork upstreams.
    pub const LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND: u64 = 3_000;

    /// Hard upper bound for `--compute-units-per-second` on local upstreams.
    pub const MAX_FORK_COMPUTE_UNITS_PER_SECOND: u64 = 10_000;

    /// A launch of `node` from `source` on `chain`, with the startup timeout that pair needs.
    #[must_use]
    pub const fn new(chain: Chain, node: AnvilNode, source: ForkSource) -> Self {
        let startup_timeout = node.startup_timeout(&source);
        Self {
            chain,
            node,
            source,
            startup_timeout,
            fork_compute_units_per_second: Self::DEFAULT_FORK_COMPUTE_UNITS_PER_SECOND,
            bind_foundry_rpc_cache: false,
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

    /// A pinned stock Anvil fork of `url` at `block` (number and hash), writing `--cache-path`
    /// under `cache_dir`.
    #[must_use]
    pub fn pinned_stock_fork(
        chain: Chain,
        url: String,
        block: PinnedForkBlock,
        cache_dir: PathBuf,
    ) -> Self {
        Self::new(
            chain,
            AnvilNode::stock_on_path(),
            ForkSource::Remote {
                url,
                block,
                cache_dir,
            },
        )
    }

    /// Sets a validated `--compute-units-per-second` budget for [`ForkSource::Remote`].
    #[must_use]
    pub const fn with_fork_compute_units_per_second(mut self, cu_per_sec: u64) -> Self {
        self.fork_compute_units_per_second = cu_per_sec;
        self
    }

    /// Routes Foundry's fork RPC cache (`FOUNDRY_DIR` and `HOME`) into the configured `cache_dir`
    /// so cached RPC responses stay off the root filesystem.
    #[must_use]
    pub const fn with_bound_foundry_rpc_cache(mut self) -> Self {
        self.bind_foundry_rpc_cache = true;
        self
    }

    /// Checks that the node can serve the chain and the source: a Base-aware node runs only a
    /// pinned fork of Base (design §11.1); a stock node runs anything; elevated compute-unit
    /// budgets above `300` are permitted only for loopback or cluster-internal `erpc` upstreams.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] with the specific [`LaunchRefusal`].
    #[inline]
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
        if let Some(reason) = refusal {
            return refuse_launch(reason);
        }
        if self.fork_compute_units_per_second == 0
            || self.fork_compute_units_per_second > Self::MAX_FORK_COMPUTE_UNITS_PER_SECOND
        {
            return refuse_launch(LaunchRefusal::InvalidComputeUnitsPerSecond);
        }
        if self.fork_compute_units_per_second > Self::DEFAULT_FORK_COMPUTE_UNITS_PER_SECOND
            && let ForkSource::Remote { url, .. } = &self.source
            && !is_local_or_cluster_upstream(url)
        {
            return refuse_launch(LaunchRefusal::ElevatedComputeUnitsOnPublicUpstream);
        }
        Ok(())
    }
}

/// Out-of-line error builder so [`AnvilLaunchConfig::validate`] keeps its valid fast path compact.
#[cold]
#[inline(never)]
const fn refuse_launch(reason: LaunchRefusal) -> Result<(), ForkProofError> {
    Err(ForkProofError::LaunchConfig { reason })
}

/// Suffix identifying Kubernetes cluster-internal services eligible for elevated compute units.
const CLUSTER_LOCAL_SUFFIX: &[u8] = b".svc.cluster.local";

/// Whether `host` matches a loopback or cluster-internal `erpc` upstream without allocating.
#[inline]
fn is_local_or_cluster_host(host: &str) -> bool {
    match host.len() {
        3 => host == "::1",
        4 => host.eq_ignore_ascii_case("erpc"),
        5 => host == "[::1]",
        9 => host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"),
        len if len >= CLUSTER_LOCAL_SUFFIX.len() => host
            .as_bytes()
            .get(len.saturating_sub(CLUSTER_LOCAL_SUFFIX.len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(CLUSTER_LOCAL_SUFFIX)),
        _ => false,
    }
}

/// Strips a special URL scheme (`http://`, `https://`, `ws://`, `wss://`) ASCII case-insensitively.
#[inline]
fn strip_special_scheme(raw_url: &str) -> Option<&str> {
    if let Some(rest) = raw_url.strip_prefix("http://") {
        return Some(rest);
    }
    if let Some(rest) = raw_url.strip_prefix("https://") {
        return Some(rest);
    }
    let bytes = raw_url.as_bytes();
    if bytes
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        return raw_url.get(7..);
    }
    if bytes
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        return raw_url.get(8..);
    }
    if bytes
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"ws://"))
    {
        return raw_url.get(5..);
    }
    if bytes
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"wss://"))
    {
        return raw_url.get(6..);
    }
    None
}

/// True when `port` is either empty or an ASCII decimal `u16` accepted by WHATWG URL parsing.
#[inline]
fn is_valid_ascii_port(port: &str) -> bool {
    let bytes = port.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes.len() > 5 {
        return false;
    }
    let mut acc = 0_u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return false;
        }
        acc = acc
            .wrapping_mul(10)
            .wrapping_add(u32::from(b.wrapping_sub(b'0')));
    }
    u16::try_from(acc).is_ok()
}

/// True when every byte of `tail` (URL path/query/fragment) is printable non-space ASCII
/// (`0x21..=0x7e`) and not a backslash, checked 8 bytes at a time via safe SWAR.
#[inline]
fn tail_is_clean_ascii(tail: &[u8]) -> bool {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    const LO_BOUND: u64 = 0x2121_2121_2121_2121;
    const ONES: u64 = 0x0101_0101_0101_0101;
    const BACKSLASH: u64 = u64::from_le_bytes([b'\\'; 8]);

    let (chunks, rem) = tail.as_chunks::<8>();
    for &arr in chunks {
        let word = u64::from_le_bytes(arr);
        if (word & HIGH_BITS) != 0 {
            return false;
        }
        let has_le_space = word.wrapping_sub(LO_BOUND) & HIGH_BITS;
        let has_del = word.wrapping_add(ONES) & HIGH_BITS;
        let x = word ^ BACKSLASH;
        let has_bs = x.wrapping_sub(ONES) & !x & HIGH_BITS;
        if (has_le_space | has_del | has_bs) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b > 0x20 && b < 0x7f && b != b'\\')
}

/// Verifies an optional `:port` and clean printable-ASCII path/query/fragment immediately
/// following a matched literal host (`127.0.0.1`, `[::1]`, `localhost`, `erpc`).
#[inline]
fn validate_after_host(rest: &str) -> Option<bool> {
    let bytes = rest.as_bytes();
    let tail_start = match bytes.first() {
        None | Some(b'/' | b'?' | b'#') => 0_usize,
        Some(b':') => {
            let mut end = 1_usize;
            while let Some(&b) = bytes.get(end) {
                if matches!(b, b'/' | b'?' | b'#') {
                    break;
                }
                end = end.saturating_add(1);
            }
            if !is_valid_ascii_port(rest.get(1..end)?) {
                return None;
            }
            end
        }
        _ => return None,
    };
    if !tail_is_clean_ascii(bytes.get(tail_start..)?) {
        return None;
    }
    Some(true)
}

/// Zero-allocation single-pass fast path for [`is_local_or_cluster_upstream`] on canonical
/// printable-ASCII `http(s)://` and `ws(s)://` URLs. Returns `None` on any unusual or malformed
/// input so the caller falls back to `url::Url::parse` with exact WHATWG parity.
#[inline]
fn try_fast_local_or_cluster_upstream(raw_url: &str) -> Option<bool> {
    let after_scheme = strip_special_scheme(raw_url)?;
    let bytes = after_scheme.as_bytes();
    let first = *bytes.first()?;

    // Direct O(1) prefix fast paths for loopback and bare `erpc` hosts (skip authority scan).
    if first == b'1'
        && let Some(rest) = after_scheme.strip_prefix("127.0.0.1")
        && matches!(
            rest.as_bytes().first(),
            None | Some(b':' | b'/' | b'?' | b'#')
        )
    {
        return validate_after_host(rest);
    }
    if first == b'[' {
        let rest = after_scheme.strip_prefix("[::1]")?;
        return validate_after_host(rest);
    }
    if matches!(first, b'l' | b'L')
        && bytes
            .get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"localhost"))
        && let Some(rest) = after_scheme.get(9..)
        && matches!(
            rest.as_bytes().first(),
            None | Some(b':' | b'/' | b'?' | b'#')
        )
    {
        return validate_after_host(rest);
    }
    if matches!(first, b'e' | b'E')
        && bytes
            .get(..4)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"erpc"))
        && let Some(rest) = after_scheme.get(4..)
        && matches!(
            rest.as_bytes().first(),
            None | Some(b':' | b'/' | b'?' | b'#')
        )
    {
        return validate_after_host(rest);
    }

    // Domain authority path (`*.svc.cluster.local` and public hostnames): single pass validates
    // plain ASCII DNS labels (no punycode `--`, no leading/trailing `.`/`-`, alphabetic final
    // label so IPv4 shorthand falls back to `url::Url::parse`).
    let mut host_end = bytes.len();
    let mut prev: u8 = b'.';
    let mut last_label_start = 0_usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b':' | b'/' | b'?' | b'#') {
            host_end = idx;
            break;
        }
        if b == b'.' {
            if prev == b'.' || prev == b'-' {
                return None;
            }
            last_label_start = idx.saturating_add(1);
        } else if b == b'-' {
            if prev == b'.' || prev == b'-' {
                return None;
            }
        } else if !b.is_ascii_alphanumeric() {
            return None;
        }
        prev = b;
    }
    if host_end == 0
        || host_end > 253
        || prev == b'.'
        || prev == b'-'
        || !bytes
            .get(last_label_start)
            .is_some_and(u8::is_ascii_alphabetic)
    {
        return None;
    }
    let rest = after_scheme.get(host_end..)?;
    let _ = validate_after_host(rest)?;
    Some(
        host_end > CLUSTER_LOCAL_SUFFIX.len()
            && bytes
                .get(host_end.saturating_sub(CLUSTER_LOCAL_SUFFIX.len())..host_end)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(CLUSTER_LOCAL_SUFFIX)),
    )
}

/// Fallback to full WHATWG `url::Url::parse` when the zero-alloc ASCII fast path declines an
/// unusual or malformed upstream URL.
#[cold]
#[inline(never)]
fn is_local_or_cluster_upstream_fallback(raw_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return false;
    };
    parsed.host_str().is_some_and(is_local_or_cluster_host)
}

/// Whether `raw_url` targets a loopback or cluster-internal `erpc` upstream eligible for an
/// elevated `--compute-units-per-second` budget (`> 300`).
#[inline]
fn is_local_or_cluster_upstream(raw_url: &str) -> bool {
    if let Some(allowed) = try_fast_local_or_cluster_upstream(raw_url) {
        return allowed;
    }
    is_local_or_cluster_upstream_fallback(raw_url)
}

/// Formats `value` as ASCII decimal into `buf` for stack-only `/proc/<pid>/task` paths.
#[cfg(any(target_os = "linux", test))]
fn format_u64_into(mut value: u64, buf: &mut [u8; 20]) -> &str {
    let mut start = buf.len();
    for slot in buf.iter_mut().rev() {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        *slot = b'0'.wrapping_add(digit);
        start = start.saturating_sub(1);
        value /= 10;
        if value == 0 {
            break;
        }
    }
    buf.get(start..)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("0")
}

/// Builds the exact `anvil` argument vector for `cfg` listening on `127.0.0.1:port`.
///
/// Pure and exhaustively unit-tested. A pinned Base proof yields
/// `--host 127.0.0.1 --port <p> --chain-id 8453 --base denim --optimism --fork-url <url>
/// --fork-block-number <n> --cache-path <dir> --retries 10 --fork-retry-backoff 1000
/// --compute-units-per-second 300`. There is no `--silent`: the harness waits for the node's own
/// `Listening on 127.0.0.1:<p>` line before it sends any RPC.
#[must_use]
pub fn launch_args(cfg: &AnvilLaunchConfig, port: u16) -> Vec<OsString> {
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
                cfg.fork_compute_units_per_second.to_string(),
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
    let mut backoff = PollBackoff::new(1, EXIT_POLL_CAP_MS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) => {
                let Some(remaining) = grace.checked_sub(start.elapsed()) else {
                    return Ok(None);
                };
                std::thread::sleep(backoff.next_delay(remaining));
            }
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

/// Parses the process state field immediately following the final `)` in a Linux
/// `/proc/<pid>/task/<tid>/stat` payload, returning `true` for stopped states (`T` or `t`).
#[cfg(target_os = "linux")]
fn proc_stat_is_stopped(stat: &[u8]) -> bool {
    let Some(close) = stat.iter().rposition(|&b| b == b')') else {
        return false;
    };
    let rest = stat.get(close.saturating_add(1)..).unwrap_or(&[]);
    let state = rest
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    matches!(state, Some(b'T' | b't'))
}

/// Whether every thread of `pid` is stopped: the state of each `/proc/<pid>/task/<tid>/stat`
/// (the field after the command name) is `T` or `t`. A thread that exits meanwhile is skipped.
#[cfg(target_os = "linux")]
fn all_threads_stopped(pid: u32) -> io::Result<bool> {
    let mut pid_buf = [0_u8; 20];
    let pid_str = format_u64_into(u64::from(pid), &mut pid_buf);
    let mut dir_path = String::with_capacity(11_usize.saturating_add(pid_str.len()));
    dir_path.push_str("/proc/");
    dir_path.push_str(pid_str);
    dir_path.push_str("/task");

    let mut stat_path = PathBuf::with_capacity(dir_path.len().saturating_add(24));
    let mut buf = [0_u8; 512];
    for task in std::fs::read_dir(&dir_path)? {
        let task = task?;
        stat_path.clear();
        stat_path.push(&dir_path);
        stat_path.push(task.file_name());
        stat_path.push("stat");
        let mut file = match File::open(&stat_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let read_len = match io::Read::read(&mut file, &mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let is_stopped = if read_len < buf.len() {
            proc_stat_is_stopped(buf.get(..read_len).unwrap_or(&[]))
        } else {
            match std::fs::read(&stat_path) {
                Ok(full) => proc_stat_is_stopped(&full),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        };
        if !is_stopped {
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
    listening_notify: Arc<Notify>,
    _executable: Arc<NodeExecutable>,
}

impl NodeProcess {
    /// Launches `executable` (what [`AnvilNode::qualify`] returned for `cfg.node`) with
    /// [`launch_args`] on `port`, through [`NodeExecutable::command`]. Standard error goes to an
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
            .args(launch_args(cfg, port))
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        if cfg.bind_foundry_rpc_cache
            && let ForkSource::Remote { cache_dir, .. } = &cfg.source
        {
            let foundry_dir = cache_dir.join(".foundry");
            let _ = std::fs::create_dir_all(&foundry_dir);
            command.env("HOME", cache_dir);
            command.env("FOUNDRY_DIR", &foundry_dir);
        }
        let mut child = run_retrying_busy(|| {
            command.stderr(Stdio::from(child_stderr.try_clone()?));
            command.spawn()
        })
        .map_err(|e| spawn_error(program, &e))?;
        let stdout = child.stdout.take();
        let listening = Arc::new(OnceLock::new());
        let announce = Arc::clone(&listening);
        let listening_notify = Arc::new(Notify::new());
        let announce_notify = Arc::clone(&listening_notify);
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
            listening_notify,
            _executable: Arc::clone(executable),
        };
        let stdout = stdout.ok_or_else(|| ForkProofError::AnvilProcess {
            detail: String::from("the node's standard output was not captured"),
        })?;
        std::thread::Builder::new()
            .name(String::from("anvil-stdout"))
            .spawn(move || drain_stdout(stdout, &announce, &announce_notify))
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

    /// Signalled as soon as `drain_stdout` observes the child's `Listening on` line or stdout EOF.
    pub(crate) fn listening_notify(&self) -> &Notify {
        &self.listening_notify
    }

    /// The process id, for diagnostics.
    pub(crate) fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// The child, shared with the harness's transport to it.
    pub(crate) fn child(&self) -> Arc<NodeChild> {
        Arc::clone(&self.child)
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
fn drain_stdout(stdout: ChildStdout, announce: &OnceLock<String>, notify: &Notify) {
    drain_stdout_from(stdout, announce, notify);
}

/// Generic reader implementation of [`drain_stdout`] so unit tests can exercise arbitrary stdout
/// streams directly.
///
/// Once the first `Listening on` line has been recorded (or if `announce` is already populated),
/// the line buffer and `BufReader` are dropped and the remaining stream is drained directly into a
/// fixed stack buffer with zero heap allocations and zero newline scanning.
fn drain_stdout_from<R: io::Read>(stdout: R, announce: &OnceLock<String>, notify: &Notify) {
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    while announce.get().is_none() {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => {
                notify.notify_waiters();
                return;
            }
            Ok(_) => {
                if let Some(addresses) = listening_addresses(&line) {
                    // Only the first line counts; a later one cannot replace it.
                    let _first = announce.set(addresses);
                    notify.notify_waiters();
                    break;
                }
            }
        }
    }
    drop(line);
    let mut raw = reader.into_inner();
    let mut discard = [0_u8; 16 * 1024];
    loop {
        match io::Read::read(&mut raw, &mut discard) {
            Ok(0) => {
                notify.notify_waiters();
                return;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                notify.notify_waiters();
                return;
            }
        }
    }
}

/// The addresses of an anvil `Listening on <addresses>` line (anvil prints it at column 0).
fn listening_addresses(line: &[u8]) -> Option<String> {
    let rest = line.strip_prefix(LISTENING_PREFIX.as_bytes())?;
    if let Ok(text) = std::str::from_utf8(rest) {
        let trimmed = text.trim();
        return (!trimmed.is_empty()).then(|| String::from(trimmed));
    }
    let text = String::from_utf8_lossy(rest);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| String::from(trimmed))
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

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::process::ExitStatusExt;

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
    fn launch_args_base_denim_fork_matches_the_design() {
        let cfg = AnvilLaunchConfig::base_denim_fork(
            PathBuf::from("/opt/base-anvil/v1.5.1"),
            String::from(URL),
            pin(),
            PathBuf::from("/var/cache/hpm-anvil"),
        );
        assert_eq!(
            strings(&launch_args(&cfg, 18_545)),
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
    fn launch_args_local_stock_matches_the_legacy_launch() {
        let cfg = AnvilLaunchConfig::local_mainnet();
        let timestamp = MAINNET_BPO2_TIMESTAMP.saturating_add(3_600);
        assert_eq!(
            strings(&launch_args(&cfg, 4_000)),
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
    fn launch_args_unpinned_live_fork_stays_stock() {
        let cfg = AnvilLaunchConfig::live_fork(Chain::Base, String::from(URL));
        assert_eq!(
            cfg.node,
            AnvilNode::stock_on_path(),
            "live_fork stays Stock"
        );
        assert_eq!(
            strings(&launch_args(&cfg, 9)),
            argv(&format!(
                "--host 127.0.0.1 --port 9 --chain-id 8453 --fork-url {URL}"
            )),
            "legacy unpinned live fork argv"
        );
        assert_eq!(cfg.startup_timeout, STOCK_FORK_STARTUP_TIMEOUT);
    }

    #[test]
    fn launch_args_every_node_and_source_uses_only_allowed_flags() {
        for cfg in every_config() {
            let args = strings(&launch_args(&cfg, 31_337));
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
    fn launch_args_every_node_and_source_sets_identity_flags_once() {
        for cfg in every_config() {
            let args = strings(&launch_args(&cfg, 31_337));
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
    fn launch_args_base_flags_iff_base_aware() {
        for cfg in every_config() {
            let args = strings(&launch_args(&cfg, 1));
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
    fn launch_args_source_flags_match_the_source() {
        for cfg in every_config() {
            let args = strings(&launch_args(&cfg, 1));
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
    fn launch_args_startup_timeouts_follow_node_and_source() {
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
    fn launch_args_base_aware_node_runs_only_a_pinned_base_fork() {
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
        let ideographic_space_line = [&b"Listening on "[..], &[0xE3, 0x80, 0x80, b'\n']].concat();
        for other in [
            &b"Available Accounts\n"[..],
            b"  Listening on 127.0.0.1:1 (quoted)\n",
            b"Listening on\n",
            b"Listening on \n",
            b"Listening on   \t\r\n",
            ideographic_space_line.as_slice(),
            b"\xff\xfe\n",
            b"",
        ] {
            assert_eq!(listening_addresses(other), None, "{other:?}");
        }
        assert_eq!(
            listening_addresses(b"Listening on  127.0.0.1:8545  \r\n").as_deref(),
            Some("127.0.0.1:8545")
        );
        assert_eq!(
            listening_addresses(b"Listening on \xff\n").as_deref(),
            Some("\u{FFFD}")
        );
    }

    #[test]
    fn listening_addresses_matches_lossy_reference_across_edge_cases() {
        let reference = |line: &[u8]| -> Option<String> {
            let text = String::from_utf8_lossy(line);
            text.trim_end()
                .strip_prefix(LISTENING_PREFIX)
                .map(|addresses| String::from(addresses.trim()))
        };
        let ideographic_space_crlf =
            [&b"Listening on "[..], &[0xE3, 0x80, 0x80, b'\r', b'\n']].concat();
        let cases: &[&[u8]] = &[
            b"",
            b"\n",
            b"\xff\xfeListening on 127.0.0.1:8545\n",
            b"Listening on",
            b"Listening on ",
            b"Listening on \n",
            b"Listening on   \t\r\n",
            ideographic_space_crlf.as_slice(),
            b"Listening on 127.0.0.1:8545\n",
            b"Listening on  127.0.0.1:8545, [::1]:8545  \r\n",
            b"Listening on \xff\n",
            b"Listening on \n\0",
            b"Available Accounts\n",
            b"  Listening on 127.0.0.1:8545\n",
        ];
        for &case in cases {
            assert_eq!(
                listening_addresses(case),
                reference(case),
                "parity mismatch on {case:?}"
            );
        }
    }

    #[test]
    fn drain_stdout_from_records_first_announcement_and_drains_large_trailing_stream() {
        struct InterleavedRead {
            chunks: Vec<Result<Vec<u8>, io::ErrorKind>>,
            idx: usize,
        }

        impl io::Read for InterleavedRead {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Some(item) = self.chunks.get(self.idx) else {
                    return Ok(0);
                };
                self.idx = self.idx.saturating_add(1);
                match item {
                    Ok(bytes) => {
                        let n = bytes.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..n), bytes.get(..n)) {
                            dst.copy_from_slice(src);
                        }
                        Ok(n)
                    }
                    Err(kind) => Err(io::Error::from(*kind)),
                }
            }
        }

        let reader = InterleavedRead {
            chunks: vec![
                Ok(b"Available Accounts\n(0) 0x0000\n".to_vec()),
                Ok(b"Listening on 127.0.0.1:51234\n".to_vec()),
                // Second announcement must NOT overwrite the first; EINTR must be retried;
                // huge newline-free post-announcement chunk must drain completely.
                Ok(b"Listening on 127.0.0.1:99999\n".to_vec()),
                Err(io::ErrorKind::Interrupted),
                Ok(vec![b'x'; 16 * 1024]),
                Ok(vec![b'y'; 16 * 1024]),
            ],
            idx: 0,
        };
        let announce = OnceLock::new();
        let notify = Notify::new();
        drain_stdout_from(reader, &announce, &notify);
        assert_eq!(announce.get().map(String::as_str), Some("127.0.0.1:51234"));
    }

    /// P2-6: a stock anvil, launched as the harness launches it, announces exactly its reserved
    /// address. Another process may take the reserved port first, so the launch retries on a
    /// new port, as the harness does, and the address is checked on the node that bound it.
    #[test]
    fn spawn_waits_for_the_childs_own_listening_line() {
        let (node, port) = listening_node();
        assert_eq!(
            node.listening_on(),
            Some(format!("127.0.0.1:{port}").as_str()),
            "the child announces exactly its reserved address"
        );
        node.require_running().unwrap();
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
    fn compute_unit_budget_validates_local_vs_public_upstreams() {
        let local_cfg = AnvilLaunchConfig::pinned_stock_fork(
            Chain::EthereumMainnet,
            String::from("http://127.0.0.1:14000/main/evm/1"),
            pin(),
            PathBuf::from("/vol/md1/hpm/fork-cache"),
        )
        .with_fork_compute_units_per_second(
            AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND,
        )
        .with_bound_foundry_rpc_cache();
        assert!(local_cfg.validate().is_ok());
        assert!(local_cfg.bind_foundry_rpc_cache);
        let args = strings(&launch_args(&local_cfg, 18_547));
        assert_eq!(
            flag_value(&args, "--compute-units-per-second"),
            Some("3000"),
            "local eRPC upstream uses 3,000 CU/s"
        );

        let cluster_cfg = AnvilLaunchConfig::pinned_stock_fork(
            Chain::Base,
            String::from("http://erpc:4000/main/evm/8453"),
            pin(),
            PathBuf::from("/vol/md1/hpm/fork-cache"),
        )
        .with_fork_compute_units_per_second(
            AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND,
        );
        assert!(cluster_cfg.validate().is_ok());

        let public_default = AnvilLaunchConfig::pinned_stock_fork(
            Chain::EthereumMainnet,
            String::from(URL),
            pin(),
            PathBuf::from("/vol/md1/hpm/fork-cache"),
        );
        assert!(public_default.validate().is_ok());
        assert_eq!(
            flag_value(
                &strings(&launch_args(&public_default, 18_547)),
                "--compute-units-per-second"
            ),
            Some("300"),
            "public archive upstream keeps 300 CU/s default"
        );

        let public_elevated = public_default.with_fork_compute_units_per_second(
            AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND,
        );
        assert!(matches!(
            public_elevated.validate(),
            Err(ForkProofError::LaunchConfig {
                reason: LaunchRefusal::ElevatedComputeUnitsOnPublicUpstream
            })
        ));

        let zero_cu = AnvilLaunchConfig::local_mainnet().with_fork_compute_units_per_second(0);
        assert!(matches!(
            zero_cu.validate(),
            Err(ForkProofError::LaunchConfig {
                reason: LaunchRefusal::InvalidComputeUnitsPerSecond
            })
        ));

        let excessive_cu = AnvilLaunchConfig::local_mainnet().with_fork_compute_units_per_second(
            AnvilLaunchConfig::MAX_FORK_COMPUTE_UNITS_PER_SECOND + 1,
        );
        assert!(matches!(
            excessive_cu.validate(),
            Err(ForkProofError::LaunchConfig {
                reason: LaunchRefusal::InvalidComputeUnitsPerSecond
            })
        ));
    }

    #[test]
    fn poll_backoff_progresses_caps_and_clamps_to_remaining() {
        let mut receipt = PollBackoff::new(1, 25);
        let seq_25: Vec<u128> = (0..7)
            .map(|_| receipt.next_delay(Duration::from_secs(1)).as_millis())
            .collect();
        assert_eq!(seq_25, [1, 2, 4, 8, 16, 25, 25]);

        let mut exit = PollBackoff::new(1, EXIT_POLL_CAP_MS);
        let seq_20: Vec<u128> = (0..7)
            .map(|_| exit.next_delay(Duration::from_secs(1)).as_millis())
            .collect();
        assert_eq!(seq_20, [1, 2, 4, 8, 16, 20, 20]);

        // Clamping to remaining deadline never overshoots, even when remaining is 0.
        let mut clamped = PollBackoff::new(1, 25);
        assert_eq!(
            clamped.next_delay(Duration::from_millis(5)),
            Duration::from_millis(1)
        );
        assert_eq!(
            clamped.next_delay(Duration::from_millis(5)),
            Duration::from_millis(2)
        );
        assert_eq!(
            clamped.next_delay(Duration::from_millis(3)),
            Duration::from_millis(3)
        );
        assert_eq!(clamped.next_delay(Duration::ZERO), Duration::ZERO);

        // Degenerate zero or initial > cap bounds are normalized safely.
        let mut normalized = PollBackoff::new(0, 0);
        assert_eq!(
            normalized.next_delay(Duration::from_secs(1)),
            Duration::from_millis(1)
        );
        let mut capped_init = PollBackoff::new(50, 20);
        assert_eq!(
            capped_init.next_delay(Duration::from_secs(1)),
            Duration::from_millis(20)
        );
    }

    #[tokio::test]
    async fn drain_stdout_notifies_immediately_on_listening_and_eof() {
        use std::os::unix::fs::PermissionsExt;

        let make_script = |body: &str| {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("anvil");
            std::fs::write(&bin, body).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut cfg = AnvilLaunchConfig::local_mainnet();
            cfg.node = AnvilNode::Stock { bin };
            (dir, cfg)
        };

        // 1. Wakes promptly on `Listening on ...` line.
        let (_dir1, cfg1) =
            make_script("#!/bin/sh\necho 'Listening on 127.0.0.1:41234'\nexec sleep 5\n");
        let exe1 = Arc::new(cfg1.node.qualify().unwrap());
        let mut proc1 = NodeProcess::start(&cfg1, &exe1, 41_234).unwrap();
        let started = Instant::now();
        loop {
            let notified = proc1.listening_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if proc1.listening_on() == Some("127.0.0.1:41234") {
                break;
            }
            tokio::time::timeout(Duration::from_secs(2), notified)
                .await
                .expect("drain_stdout must wake waiter on Listening on line");
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expected prompt Notify wakeup, took {:?}",
            started.elapsed()
        );
        let _ = proc1.shut_down();

        // 2. Wakes promptly on stdout EOF when child exits early without listening.
        let (_dir2, cfg2) = make_script("#!/bin/sh\nexit 1\n");
        let exe2 = Arc::new(cfg2.node.qualify().unwrap());
        let proc2 = NodeProcess::start(&cfg2, &exe2, 41_235).unwrap();
        let eof_start = Instant::now();
        loop {
            let notified = proc2.listening_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if proc2.exit_status().unwrap().is_some() {
                break;
            }
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            assert!(
                eof_start.elapsed() < Duration::from_secs(2),
                "early-exiting child did not wake waiter promptly"
            );
        }
        assert_eq!(proc2.listening_on(), None);
    }

    #[test]
    fn fast_local_or_cluster_upstream_matches_url_crate_across_edge_cases() {
        let reference = |raw_url: &str| -> bool {
            let Ok(parsed) = url::Url::parse(raw_url) else {
                return false;
            };
            let Some(host) = parsed.host_str() else {
                return false;
            };
            let host_lower = host.to_ascii_lowercase();
            matches!(
                host_lower.as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]" | "erpc"
            ) || host_lower.ends_with(".svc.cluster.local")
        };

        let cases = [
            "http://127.0.0.1:4000/main/evm/8453",
            "https://127.0.0.1/rpc",
            "ws://127.0.0.1:8546",
            "wss://127.0.0.1:8546/ws?a=1#frag",
            "HTTP://LOCALHOST:4000/base",
            "http://localhost/path",
            "http://localhost:/path",
            "http://localhost:65535/",
            "http://localhost:65536/",
            "http://localhost:abc/",
            "http://localhost./",
            "http://[::1]:4000/rpc",
            "http://[::1]/rpc",
            "http://[::1]:/rpc",
            "http://[::1]:99999/rpc",
            "http://[0:0:0:0:0:0:0:1]:4000/rpc",
            "http://[::2]:4000/rpc",
            "http://erpc:4000/main/evm/1",
            "http://ERPC/rpc",
            "http://erpc.hpm-system.svc.cluster.local:4000/main/evm/8453",
            "https://ERPC.NS.SVC.CLUSTER.LOCAL/rpc",
            "http://erpc.ns.svc.cluster.local./rpc",
            "http://.svc.cluster.local/rpc",
            "http://svc.cluster.local/rpc",
            "https://mainnet.base.org",
            "https://eth-mainnet.g.alchemy.com/v2/demo",
            "http://127.1:8545",
            "http://0x7f000001:8545",
            "http://2130706433:8545",
            "http://0177.0.0.1:8545",
            "http://127.0.0.2:8545",
            "http://user:pass@127.0.0.1:4000/rpc",
            "http://user@mainnet.base.org/rpc",
            "http://%6cocalhost:4000/rpc",
            "http://127.0.0.1\\foo",
            "http://localhost\\@evil.com",
            " http://127.0.0.1:4000/rpc ",
            "http://127.0.0.1:4000/\trpc",
            "http://xn--localhost:4000/rpc",
            "http://-bad.svc.cluster.local/rpc",
            "http://bad-.svc.cluster.local/rpc",
            "http://a..b.svc.cluster.local/rpc",
            "ftp://localhost/file",
            "unix:///tmp/anvil.sock",
            "not a url",
            "",
            "http://",
            "http:///path",
        ];

        for raw in cases {
            assert_eq!(
                is_local_or_cluster_upstream(raw),
                reference(raw),
                "upstream classification mismatch for {raw:?}"
            );
        }
    }

    #[test]
    fn fast_decimal_formatters_and_helpers_match_display_and_lossy() {
        let mut b64 = [0_u8; 20];
        for v in [0_u64, 1, 9, 10, 99, 300, 3_000, 8_453, 65_535, u64::MAX] {
            assert_eq!(format_u64_into(v, &mut b64), v.to_string());
        }

        assert_eq!(
            listening_addresses(b"Listening on 127.0.0.1:8545\n"),
            Some(String::from("127.0.0.1:8545"))
        );
        assert_eq!(listening_addresses(b"Listening on    \r\n"), None);
        let replacement = format!("{}127.0.0.1:8545", char::REPLACEMENT_CHARACTER);
        assert_eq!(
            listening_addresses(b"Listening on \xff127.0.0.1:8545\n"),
            Some(replacement)
        );

        #[cfg(target_os = "linux")]
        {
            assert!(proc_stat_is_stopped(b"123 (anvil) T 1 2 3"));
            assert!(proc_stat_is_stopped(b"123 (an)vil) t 1 2 3"));
            assert!(!proc_stat_is_stopped(b"123 (anvil) S 1 2 3"));
            assert!(!proc_stat_is_stopped(b"123 (anvil) R 1 2 3"));
            assert!(!proc_stat_is_stopped(b"malformed"));
        }
    }
}
