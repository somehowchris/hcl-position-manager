//! What every live fork proof is pinned to (design §11.1, §11.2), and how the harness checks it.
//!
//! - **The base-anvil build** ([`BASE_ANVIL_BUILD`]). The harness resolves the build directory as
//!   `scripts/base-anvil/verify.sh` does and qualifies the build before it launches a node
//!   ([`crate::AnvilNode::qualify`]). It copies the installed `anvil` into a fresh directory only
//!   this process writes and makes both read-only, then checks the copy: its SHA-256, computed in
//!   this process, must equal the digest compiled into this crate for the platform
//!   ([`PlatformDigest`], derived from the release archive whose SHA-256 `install.sh` pins), and
//!   only then is the copy run, as `anvil --version`, which must report the pinned version and
//!   commit. The node runs from that same copy ([`NodeExecutable`]), in a cleared environment,
//!   so the bytes checked are the bytes that run, and nothing in the writable install directory
//!   or on `PATH` vouches for them.
//! - **The Base fork RPC** ([`base_fork_url`]), never publicnode by default.
//! - **One fork block per scenario** ([`ForkScenario`], the pin table).
//!
//! Unit tests read `install.sh`, `verify.sh` and the fork-proof workflow, so the pins cannot drift
//! from them. The workflow keys its RPC cache by this file's hash, so a new or changed pin starts
//! from a cold cache.

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use alloy_primitives::{B256, b256};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::error::ForkProofError;
use crate::node::{
    ANVIL_EXECUTABLE, AnvilLaunchConfig, LaunchRefusal, PinnedForkBlock, kill_utility,
};

/// A node build, pinned by release tag, reported version, source commit and the SHA-256 of its
/// `anvil` on every platform `install.sh` installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeBuildPin {
    /// Release tag `install.sh` downloads (its `VERSION`), also the install subdirectory.
    pub release: &'static str,
    /// Version `anvil --version` reports.
    pub version: &'static str,
    /// Source commit `anvil --version` reports (`install.sh`'s `SOURCE_COMMIT`).
    pub commit: &'static str,
    /// The `anvil` digest per platform; the harness runs no other bytes.
    pub anvil_digests: &'static [PlatformDigest],
}

impl NodeBuildPin {
    /// The pinned `anvil` SHA-256 for the platform `os`/`arch` (`std::env::consts` names).
    #[must_use]
    pub fn anvil_digest(&self, os: &str, arch: &str) -> Option<B256> {
        self.anvil_digests
            .iter()
            .find(|row| row.os == os && row.arch == arch)
            .map(|row| row.anvil_sha256)
    }
}

/// The SHA-256 of a pinned build's `anvil` on one platform, compiled into the harness.
///
/// Derived once from the release archive whose SHA-256 `install.sh` pins for the platform: the
/// archive was downloaded, checked against that pin, and its `anvil` hashed. A unit test holds
/// `archive_sha256` equal to `install.sh`'s row, so a re-pin of the script fails until the
/// digests are derived again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlatformDigest {
    /// `std::env::consts::OS` (`linux`, `macos`).
    pub os: &'static str,
    /// `std::env::consts::ARCH` (`x86_64`, `aarch64`).
    pub arch: &'static str,
    /// SHA-256 of the release archive (`install.sh`'s `SHA` for the platform).
    pub archive_sha256: B256,
    /// SHA-256 of the `anvil` binary in that archive.
    pub anvil_sha256: B256,
}

/// The pinned base-anvil build: Base's Foundry fork at the Denim release (design §11.1, D4).
pub const BASE_ANVIL_BUILD: NodeBuildPin = NodeBuildPin {
    release: "v1.5.1",
    version: "1.6.0-v1.5.1",
    commit: "571865d16650580623d69a1eba4840badbaa1843",
    anvil_digests: &BASE_ANVIL_DIGESTS,
};

/// base-anvil v1.5.1's `anvil` per platform, from the four release archives `install.sh` pins
/// (derived 2026-11-30; the linux-x86_64 digest also matches an attested install).
const BASE_ANVIL_DIGESTS: [PlatformDigest; 4] = [
    PlatformDigest {
        os: "linux",
        arch: "x86_64",
        archive_sha256: b256!("0x9fc087a687e48ec626bcac9d86e67737f7cf095d11bd2033227fe4ccbdcb14ff"),
        anvil_sha256: b256!("0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"),
    },
    PlatformDigest {
        os: "linux",
        arch: "aarch64",
        archive_sha256: b256!("0xb8d4e274b7a1a96ac6c6aa1eaff61258da54edc37283e29134d5db3a231d42ab"),
        anvil_sha256: b256!("0x1a1aab32ec410f0b79c8c639ce69c1587de3b6865aa7db3c93624f0c93ddb819"),
    },
    PlatformDigest {
        os: "macos",
        arch: "aarch64",
        archive_sha256: b256!("0x9078ca5bb8fb877a47cb3164714c87ffd50fe7f852d33319c3c0968215d71853"),
        anvil_sha256: b256!("0x25456925c3d9d2f960e6f4bbccf46606ae0e3f5b1fc822f5c55c29b2ddd1d352"),
    },
    PlatformDigest {
        os: "macos",
        arch: "x86_64",
        archive_sha256: b256!("0x5a583064bfbc3a5e72430091b83550d9e4b1fb8b6a1aecdc8230824d99ec726d"),
        anvil_sha256: b256!("0x56bec5f209a017a92da758bec496c56afd8526d7896726c60b5cdff4ef7cbe78"),
    },
];

/// Names the directory that holds the pinned base-anvil build (as `verify.sh`).
const BASE_ANVIL_BIN_DIR_ENV: &str = "BASE_ANVIL_BIN_DIR";

/// Names the root `install.sh` installs into; the build sits in its release subdirectory.
const BASE_ANVIL_HOME_ENV: &str = "BASE_ANVIL_HOME";

/// `install.sh`'s root under `$HOME` when `BASE_ANVIL_HOME` is unset.
const BASE_ANVIL_HOME_DEFAULT: &str = ".local/share/hpm/base-anvil";

/// Names the directory passed as `--cache-path`; the fork-proof workflow sets it.
const FORK_CACHE_DIR_ENV: &str = "HPM_FORK_CACHE_DIR";

/// The `--cache-path` directory under `$HOME` when `HPM_FORK_CACHE_DIR` is unset.
const FORK_CACHE_DIR_DEFAULT: &str = ".cache/hpm/anvil-states";

/// Names the Base fork RPC; CI sets it to an archive-capable endpoint.
const BASE_FORK_URL_ENV: &str = "HPM_BASE_FORK_URL";

/// The Base fork RPC when `HPM_BASE_FORK_URL` is unset.
///
/// It is the only public endpoint that ran the whole DS-0 spike: publicnode answers anvil's
/// forwarded receipt polls with HTTP 403, and dRPC and Nodies rate-limit to failure (design
/// §11.2).
pub const DEFAULT_BASE_FORK_URL: &str = "https://mainnet.base.org";

/// The default Base pin: block 64,184,800, after Denim, where every pin of design Appendix A was
/// read.
pub const BASE_DENIM_PIN: PinnedForkBlock = PinnedForkBlock::new(
    64_184_800,
    b256!("0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e"),
);

/// A live fork-proof scenario. The match in [`Self::block`] is the pin table: one row per
/// scenario, each named after the test binary `G-FORK(<binary>)` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed pin table: a new live scenario adds its row here (design §11.2)"
)]
pub enum ForkScenario {
    /// `tests/harness_node.rs`: the base-anvil smoke (pin check, header and receipt parsing).
    HarnessNode,
}

impl ForkScenario {
    /// The Base block the scenario forks.
    #[must_use]
    pub const fn block(self) -> PinnedForkBlock {
        match self {
            Self::HarnessNode => BASE_DENIM_PIN,
        }
    }

    /// The scenario's node from the environment: the pinned base-anvil build running Denim,
    /// forking [`base_fork_url`] at [`Self::block`].
    ///
    /// The build directory is `$BASE_ANVIL_BIN_DIR`, else
    /// `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1` (as `verify.sh`); the
    /// `--cache-path` directory is `$HPM_FORK_CACHE_DIR`, else `$HOME/.cache/hpm/anvil-states`
    /// (as the fork-proof workflow). An empty variable counts as unset.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] when the environment names no build directory or
    /// cache directory, or a fork URL that is not UTF-8.
    pub fn launch_config(self) -> Result<AnvilLaunchConfig, ForkProofError> {
        self.launch_config_from(&process_env)
    }

    fn launch_config_from(
        self,
        env: &impl Fn(&str) -> Option<OsString>,
    ) -> Result<AnvilLaunchConfig, ForkProofError> {
        Ok(AnvilLaunchConfig::base_denim_fork(
            resolve_base_anvil_bin_dir(env)?,
            resolve_base_fork_url(env)?,
            self.block(),
            resolve_fork_cache_dir(env)?,
        ))
    }
}

/// The Base fork RPC: `$HPM_BASE_FORK_URL`, else [`DEFAULT_BASE_FORK_URL`]. An empty variable
/// counts as unset.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when the variable is not valid UTF-8.
pub fn base_fork_url() -> Result<String, ForkProofError> {
    resolve_base_fork_url(&process_env)
}

/// The pinned base-anvil build directory, resolved as `verify.sh` does.
///
/// It is `$BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`;
/// an empty variable counts as unset. Qualify the build there with [`crate::AnvilNode::qualify`]
/// and run only the [`NodeExecutable`] it returns.
///
/// # Errors
///
/// Returns [`ForkProofError::LaunchConfig`] when none of the variables is set.
pub fn base_anvil_bin_dir() -> Result<PathBuf, ForkProofError> {
    resolve_base_anvil_bin_dir(&process_env)
}

fn resolve_base_fork_url(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<String, ForkProofError> {
    non_empty_var(env, BASE_FORK_URL_ENV).map_or_else(
        || Ok(String::from(DEFAULT_BASE_FORK_URL)),
        |url| {
            url.into_string().map_err(|_| ForkProofError::LaunchConfig {
                reason: LaunchRefusal::ForkUrlNotUtf8,
            })
        },
    )
}

fn resolve_base_anvil_bin_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    match non_empty_var(env, BASE_ANVIL_BIN_DIR_ENV) {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => Ok(var_or_under_home(
            env,
            BASE_ANVIL_HOME_ENV,
            BASE_ANVIL_HOME_DEFAULT,
            LaunchRefusal::NoBuildDir,
        )?
        .join(BASE_ANVIL_BUILD.release)),
    }
}

fn resolve_fork_cache_dir(
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ForkProofError> {
    var_or_under_home(
        env,
        FORK_CACHE_DIR_ENV,
        FORK_CACHE_DIR_DEFAULT,
        LaunchRefusal::NoCacheDir,
    )
}

/// `$key`, else `$HOME/<under_home>`.
fn var_or_under_home(
    env: &impl Fn(&str) -> Option<OsString>,
    key: &str,
    under_home: &str,
    unset: LaunchRefusal,
) -> Result<PathBuf, ForkProofError> {
    non_empty_var(env, key)
        .map(PathBuf::from)
        .or_else(|| non_empty_var(env, "HOME").map(|home| PathBuf::from(home).join(under_home)))
        .ok_or(ForkProofError::LaunchConfig { reason: unset })
}

/// The harness's environment lookup.
fn process_env(key: &str) -> Option<OsString> {
    std::env::var_os(key)
}

/// `key`'s value from `env`, with an empty value counted as unset (shell `${key:-…}`).
fn non_empty_var(env: &impl Fn(&str) -> Option<OsString>, key: &str) -> Option<OsString> {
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
    /// The pin has no `anvil` digest for this platform.
    UnpinnedPlatform {
        /// `std::env::consts::OS`.
        os: &'static str,
        /// `std::env::consts::ARCH`.
        arch: &'static str,
    },
    /// The binary could not be copied into, or run from, a private read-only run directory
    /// under `TMPDIR` (which must allow exec).
    Staging {
        /// Why the operating system refused it.
        kind: io::ErrorKind,
    },
    /// The binary's SHA-256 differs from the pinned digest for this platform.
    Checksum {
        /// The pinned digest.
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
            Self::UnpinnedPlatform { os, arch } => write!(
                f,
                "has no pinned digest for {os}-{arch}; scripts/base-anvil/install.sh supports linux and macos on x86_64 and aarch64"
            ),
            Self::Staging { kind } => write!(
                f,
                "cannot be copied into or run from a private read-only run directory under TMPDIR ({kind}); TMPDIR must be writable and allow exec"
            ),
            Self::Checksum { expected, found } => write!(
                f,
                "SHA-256 {found} differs from the pinned {expected}; reinstall with scripts/base-anvil/install.sh"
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

/// A node executable the harness runs, and keeps alive while the node runs.
///
/// For the pinned build it is a private copy ([`crate::AnvilNode::qualify`]): the installed
/// binary is copied into a fresh directory under the system temporary directory (`TMPDIR`) that
/// only this process created (`hpm-anvil-<pid>-<random>`), both are made read-only, the copy is
/// hashed and version-checked, and the node runs from that same copy. Dropping the executable
/// removes the copy; a copy left by a process that was killed first is removed by the next
/// qualification of the same user. For stock `anvil` it is the configured program, unchecked.
#[derive(Debug)]
pub struct NodeExecutable {
    path: PathBuf,
    staged: Option<StagedCopy>,
}

impl NodeExecutable {
    /// The configured stock program (a bare `anvil` resolves through `PATH`).
    pub(crate) const fn unchecked(path: PathBuf) -> Self {
        Self { path, staged: None }
    }

    /// The program to run: the checked copy for a pinned build.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this is a checked private copy of a pinned build.
    #[must_use]
    pub const fn is_checked_copy(&self) -> bool {
        self.staged.is_some()
    }

    /// A command that runs this executable, for `--version` and for the node alike.
    ///
    /// A checked copy starts from an empty environment that keeps only [`CHECKED_COPY_ENV`], so
    /// nothing else this process inherited (the dynamic loader's `LD_PRELOAD` or
    /// `LD_LIBRARY_PATH`, a `FOUNDRY_*` setting) reaches the checked bytes. Stock `anvil`
    /// inherits the whole environment, as it always did.
    #[must_use]
    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.path);
        if self.staged.is_some() {
            command.env_clear();
            for key in CHECKED_COPY_ENV {
                if let Some(value) = std::env::var_os(key) {
                    command.env(key, value);
                }
            }
        }
        command
    }
}

/// The environment a checked copy keeps: `HOME` (Foundry's default cache directory), `TMPDIR`,
/// `RUST_LOG`, and what reaching the fork upstream may need (proxies and extra CA roots).
pub const CHECKED_COPY_ENV: [&str; 13] = [
    "HOME",
    "TMPDIR",
    "RUST_LOG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The private run directory of a checked copy. It is read-only while the copy exists; dropping
/// it makes the directory writable again so the temporary directory can be removed.
#[derive(Debug)]
struct StagedCopy {
    dir: TempDir,
}

impl Drop for StagedCopy {
    fn drop(&mut self) {
        // A read-only directory keeps its entries; `TempDir` removes it right after this.
        if let Err(e) = std::fs::set_permissions(self.dir.path(), Permissions::from_mode(0o700)) {
            tracing::warn!(dir = %self.dir.path().display(), error = %e, "cannot reopen the node's run directory for removal");
        }
    }
}

/// Owner read and execute, nothing else: the copy and its directory while the node runs.
const READ_ONLY_EXECUTABLE: u32 = 0o500;

/// Times a run is retried while the freshly written copy is still open for writing in a
/// concurrently forked child (`ETXTBSY`).
const BUSY_RETRIES: u32 = 50;

/// Qualifies the build in `bin_dir` against `pin` on this platform; see [`stage_and_qualify`].
pub(crate) fn qualify_build(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
) -> Result<NodeExecutable, BinaryRefusal> {
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let expected = pin
        .anvil_digest(os, arch)
        .ok_or(BinaryRefusal::UnpinnedPlatform { os, arch })?;
    stage_and_qualify(bin_dir, pin, expected)
}

/// Copies `<bin_dir>/anvil` into a private read-only run directory, checks the copy's SHA-256
/// against `expected` and only then runs the copy as `--version` against `pin`. The returned
/// executable is that copy, so the bytes checked are the bytes that run; a binary swapped into
/// `bin_dir` afterwards is never run, and one swapped in while the copy is taken fails the
/// checksum.
pub(crate) fn stage_and_qualify(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
    expected: B256,
) -> Result<NodeExecutable, BinaryRefusal> {
    let executable = stage(&bin_dir.join(ANVIL_EXECUTABLE))?;
    let found = sha256_file(executable.path())?;
    if found != expected {
        return Err(BinaryRefusal::Checksum { expected, found });
    }
    check_build(&version_report(&executable)?, pin)?;
    Ok(executable)
}

/// The name of a checked copy's run directory is `hpm-anvil-<pid>-<random>`, so a later
/// qualification can tell the directories of processes that no longer run.
const RUN_DIR_PREFIX: &str = "hpm-anvil-";

/// Copies `source` into a fresh run directory under the system temporary directory (`TMPDIR`)
/// and makes the copy and the directory read-only; see [`stage_in`].
fn stage(source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    stage_in(&std::env::temp_dir(), source)
}

/// Copies `source` into a fresh run directory under `root`, named after this process, and makes
/// the copy and the directory read-only. It first removes the run directories that killed
/// processes of this user left under `root` ([`sweep_left_run_dirs`]).
fn stage_in(root: &Path, source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
    let mut from = File::open(source).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })?;
    let dir = tempfile::Builder::new()
        .prefix(&format!("{RUN_DIR_PREFIX}{}-", std::process::id()))
        .tempdir_in(root)
        .map_err(staging)?;
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).map_err(staging)?;
    sweep_left_run_dirs(root, dir.path());
    let path = dir.path().join(ANVIL_EXECUTABLE);
    {
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .map_err(staging)?;
        io::copy(&mut from, &mut to).map_err(staging)?;
        to.sync_all().map_err(staging)?;
    }
    std::fs::set_permissions(&path, Permissions::from_mode(READ_ONLY_EXECUTABLE))
        .map_err(staging)?;
    std::fs::set_permissions(dir.path(), Permissions::from_mode(READ_ONLY_EXECUTABLE))
        .map_err(staging)?;
    Ok(NodeExecutable {
        path,
        staged: Some(StagedCopy { dir }),
    })
}

/// Removes the run directories that processes of this user left under `root` when they were
/// killed before they could drop their copy (a nextest timeout, Ctrl-C, the OOM killer): every
/// `hpm-anvil-<pid>-<random>` directory, not a symlink, owned by the owner of this process's
/// fresh run directory `own`, whose `pid` no longer runs (`kill -0` fails: no such process, or
/// the pid now belongs to another user). A directory whose process runs, or cannot be checked,
/// is kept, and so is anything named otherwise. Errors are ignored: another qualification may
/// sweep the same directory at the same time.
fn sweep_left_run_dirs(root: &Path, own: &Path) {
    let Ok(uid) = std::fs::symlink_metadata(own).map(|meta| meta.uid()) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(run_dir_pid) else {
            continue;
        };
        let path = entry.path();
        let owned_dir = std::fs::symlink_metadata(&path)
            .is_ok_and(|meta| meta.file_type().is_dir() && meta.uid() == uid);
        if pid == std::process::id() || !owned_dir {
            continue;
        }
        // Only a `kill` that ran and found no process of ours marks the directory as left.
        if !matches!(kill_utility(pid, "0"), Ok(false)) {
            continue;
        }
        let reopened = std::fs::set_permissions(&path, Permissions::from_mode(0o700));
        match reopened.and_then(|()| std::fs::remove_dir_all(&path)) {
            Ok(()) => tracing::info!(
                dir = %path.display(),
                pid,
                "removed a checked anvil copy left by a process that no longer runs"
            ),
            Err(e) => {
                tracing::debug!(dir = %path.display(), error = %e, "left run directory not removed");
            }
        }
    }
}

/// The pid in a run directory name `hpm-anvil-<digits>-<random>`; `None` for any other name.
fn run_dir_pid(name: &str) -> Option<u32> {
    let (digits, random) = name.strip_prefix(RUN_DIR_PREFIX)?.split_once('-')?;
    if digits.is_empty() || random.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The SHA-256 of the file at `path`, computed in this process. No program on `PATH` is asked
/// for it, so nothing outside this crate can vouch for the bytes.
fn sha256_file(path: &Path) -> Result<B256, BinaryRefusal> {
    let unusable = |e: io::Error| BinaryRefusal::Unusable { kind: e.kind() };
    let mut file = File::open(path).map_err(unusable)?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(unusable)?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(B256::from(digest))
}

/// Runs `run`, retrying while the program is busy (`ETXTBSY`: a child forked elsewhere in the
/// process inherited the copy's write descriptor and has not exec'd yet).
pub(crate) fn run_retrying_busy<T>(mut run: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 0_u32;
    loop {
        match run() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < BUSY_RETRIES => {
                tries = tries.saturating_add(1);
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// What the staged copy `binary` prints for `--version`. It is the copy that fails to run, not
/// the install, so a failure to execute it is a staging refusal (a `noexec` `TMPDIR`).
fn version_report(binary: &NodeExecutable) -> Result<String, BinaryRefusal> {
    let out: Output = run_retrying_busy(|| {
        binary
            .command()
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
    })
    .map_err(|e| BinaryRefusal::Staging { kind: e.kind() })?;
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStringExt;
    use std::sync::Arc;

    use alloy_primitives::Address;

    use super::*;
    use crate::harness::EphemeralAnvilHarness;
    use crate::node::{AnvilNode, BaseUpgradeName, ForkSource, NodeProcess};

    /// Every scenario of the pin table.
    const SCENARIOS: [ForkScenario; 1] = [ForkScenario::HarnessNode];

    /// The report the pinned build prints for `anvil --version`.
    const PINNED_REPORT: &str = "anvil Version: 1.6.0-v1.5.1\nCommit SHA: 571865d16650580623d69a1eba4840badbaa1843\nBuild Timestamp: 2026-10-23T21:05:48.264826845Z (1792789548)\nBuild Profile: dist\n";

    /// What stock Foundry 1.10 prints.
    const STOCK_REPORT: &str = "anvil Version: 1.10.0-stable\nCommit SHA: 0123456789abcdef0123456789abcdef01234567\nBuild Profile: maxperf\n";

    /// SHA-256 of `abc` (FIPS 180-2 test vector).
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// The test binary that runs `scenario` (`tests/<binary>.rs`, `G-FORK(<binary>)`).
    const fn binary(scenario: ForkScenario) -> &'static str {
        match scenario {
            ForkScenario::HarnessNode => "harness_node",
        }
    }

    /// A fixed environment for the resolvers.
    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let vars: BTreeMap<String, OsString> = vars
            .iter()
            .map(|(key, value)| (String::from(*key), OsString::from(value)))
            .collect();
        move |key| vars.get(key).cloned()
    }

    fn repo_file(path: &str) -> String {
        let full = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path);
        std::fs::read_to_string(&full).unwrap()
    }

    /// The value of a top-level `NAME=value` shell assignment, without its trailing comment.
    fn shell_assignment<'a>(script: &'a str, name: &str) -> Option<&'a str> {
        script.lines().find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix('=')?
                .split_whitespace()
                .next()
        })
    }

    /// A build directory whose `anvil` prints `report`, exits with `exit` and leaves a `ran`
    /// marker in the build directory (by absolute path, since it runs from a read-only copy),
    /// so a test can tell whether the harness executed it.
    fn fake_build(report: &str, exit: u8) -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        let script = format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s' '{report}'\nexit {exit}\n",
            dir.path().join("ran").display()
        );
        let anvil = dir.path().join("anvil");
        std::fs::write(&anvil, script).unwrap();
        std::fs::set_permissions(&anvil, Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// The SHA-256 of the build's current `anvil`, as a pin would record it.
    fn digest(dir: &Path) -> B256 {
        sha256_file(&dir.join("anvil")).unwrap()
    }

    /// Appends a line to the build's `anvil`, so it no longer matches its recorded digest.
    fn tamper(dir: &Path) {
        let anvil = dir.join("anvil");
        let mut script = std::fs::read_to_string(&anvil).unwrap();
        script.push_str("# tampered\n");
        std::fs::write(&anvil, script).unwrap();
    }

    fn base_aware(dir: &Path) -> AnvilNode {
        AnvilNode::BaseAware {
            bin_dir: dir.to_path_buf(),
            upgrade: BaseUpgradeName::Denim,
        }
    }

    /// Why `node` failed to qualify against the compiled-in pin, if it failed with a
    /// `NodeBinary` naming its binary.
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

    /// Qualifies the build in `dir` as if `expected` were the pinned digest.
    fn qualify_as_pinned(dir: &Path, expected: B256) -> Result<NodeExecutable, BinaryRefusal> {
        stage_and_qualify(dir, &BASE_ANVIL_BUILD, expected)
    }

    fn ran(dir: &Path) -> bool {
        dir.join("ran").exists()
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn pins_build_matches_install_sh() {
        let install = repo_file("scripts/base-anvil/install.sh");
        assert_eq!(
            shell_assignment(&install, "VERSION"),
            Some(BASE_ANVIL_BUILD.release),
            "install.sh VERSION"
        );
        assert_eq!(
            shell_assignment(&install, "SOURCE_COMMIT"),
            Some(BASE_ANVIL_BUILD.commit),
            "install.sh SOURCE_COMMIT"
        );
        assert!(
            BASE_ANVIL_BUILD
                .version
                .ends_with(&format!("-{}", BASE_ANVIL_BUILD.release)),
            "base-anvil reports its release as the version suffix"
        );
    }

    #[test]
    fn pins_build_directory_matches_install_and_verify_scripts() {
        let home = format!("${{{BASE_ANVIL_HOME_ENV}:-$HOME/{BASE_ANVIL_HOME_DEFAULT}}}");
        assert_eq!(
            shell_assignment(&repo_file("scripts/base-anvil/install.sh"), "HOME_DIR"),
            Some(home.as_str()),
            "install.sh install root"
        );
        let bin = format!(
            "${{{BASE_ANVIL_BIN_DIR_ENV}:-{home}/{}}}",
            BASE_ANVIL_BUILD.release
        );
        assert_eq!(
            shell_assignment(&repo_file("scripts/base-anvil/verify.sh"), "BIN"),
            Some(bin.as_str()),
            "verify.sh build directory"
        );
    }

    #[test]
    fn pins_cache_directory_matches_the_fork_proof_workflow() {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        assert!(
            workflow.contains(&format!(
                "{FORK_CACHE_DIR_ENV}=${{HOME}}/{FORK_CACHE_DIR_DEFAULT}"
            )),
            "the workflow exports the cache directory the harness defaults to"
        );
        assert!(
            workflow.contains("hashFiles('crates/hpm-fork-proofs/src/pins.rs')"),
            "the workflow keys the RPC cache by this pin table"
        );
    }

    #[test]
    fn pins_workflow_masks_the_checksummed_form_of_every_address() {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        assert!(
            workflow.contains("cs=$(cast to-check-sum-address \"$value\")"),
            "alloy prints addresses in EIP-55 form, so that form is masked too"
        );
        let steps = [
            "uses: foundry-rs/foundry-toolchain",
            "name: Mask example 04's held-out values",
            "name: Run live fork proofs",
        ]
        .map(|step| workflow.find(step));
        assert!(
            steps
                .windows(2)
                .all(|pair| matches!(pair, [Some(first), Some(next)] if first < next)),
            "the mask step runs after cast is installed and before any proof: {steps:?}"
        );
    }

    /// The indentation of `line`, in bytes.
    fn indent(line: &str) -> usize {
        line.len().saturating_sub(line.trim_start().len())
    }

    /// The `run: |` script of the workflow step named `step`, dedented.
    fn workflow_step_script(workflow: &str, step: &str) -> String {
        let mut lines = workflow
            .lines()
            .skip_while(|line| line.trim() != format!("- name: {step}"))
            .skip(1)
            .skip_while(|line| line.trim() != "run: |");
        let run = lines.next().unwrap();
        let run_indent = indent(run);
        let body: Vec<&str> = lines
            .take_while(|line| line.trim().is_empty() || indent(line) > run_indent)
            .collect();
        let indent = body
            .iter()
            .filter(|line| !line.trim().is_empty())
            .map(|line| indent(line))
            .min()
            .unwrap();
        body.iter()
            .map(|line| line.get(indent..).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Runs the workflow's mask step on a synthetic example 04 (EIP-55 test vectors, never the
    /// real file's values) with a `cast` stub, and returns the values it masked.
    fn masked_values(example: &str, checksummed: &[Address]) -> BTreeSet<String> {
        let workflow = repo_file(".github/workflows/fork-proofs.yml");
        let script = workflow_step_script(
            &workflow,
            "Mask example 04's held-out values before any test runs",
        );
        let work = tempfile::tempdir().unwrap();
        let examples = work.path().join("examples/desired-state");
        std::fs::create_dir_all(&examples).unwrap();
        std::fs::write(examples.join("04-saero-revenue-split.hcl"), example).unwrap();
        // `cast to-check-sum-address <value>` prints the EIP-55 form, as Foundry's does.
        let mut stub = String::from("#!/bin/sh\ncase \"$2\" in\n");
        for address in checksummed {
            let lower = format!("{address:#x}");
            let cs = address.to_checksum(None);
            writeln!(
                stub,
                "  {lower}|0x{upper}|{cs}) echo {cs} ;;",
                upper = hex::encode_upper(address)
            )
            .unwrap();
        }
        stub.push_str("  *) echo \"unexpected cast input $2\" >&2; exit 1 ;;\nesac\n");
        let bin = work.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("cast"), stub).unwrap();
        std::fs::set_permissions(bin.join("cast"), Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .args(["-c", &script])
            .current_dir(work.path())
            .env("PATH", path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the mask step runs: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("::add-mask::"))
            .map(String::from)
            .collect()
    }

    /// Every spelling of an address a log may print is masked: as written, lowercase, uppercase
    /// digits (`{:X}`, `{:#X}`) and EIP-55, each with and without `0x` (the runner masks
    /// case-sensitively).
    #[test]
    fn pins_workflow_masks_every_spelling_class_of_every_value() {
        // EIP-55 test vectors, written in three cases; none is an example 04 value.
        let written = [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27B1FDB04752BBC536007A920D24ACB045561C26",
        ];
        let addresses: Vec<Address> = written.iter().map(|a| a.parse().unwrap()).collect();
        let example = format!(
            "# hpm:import {} 4242\n# hpm import aero.stake.main 31337\nstrategy {{\n  holder = \"{}\"\n  pool   = \"{}\"\n}}\n",
            written[0], written[1], written[2]
        );
        let masked = masked_values(&example, &addresses);
        for (address, as_written) in addresses.iter().zip(written) {
            let lower = hex::encode(address);
            let upper = hex::encode_upper(address);
            let checksummed = address.to_checksum(None);
            let classes = [
                ("as written", String::from(as_written)),
                ("as written, bare", String::from(&as_written[2..])),
                ("lowercase", format!("0x{lower}")),
                ("lowercase, bare", lower),
                ("uppercase digits", format!("0x{upper}")),
                ("uppercase digits, bare", upper),
                ("EIP-55", checksummed.clone()),
                ("EIP-55, bare", String::from(&checksummed[2..])),
            ];
            let missing: Vec<&str> = classes
                .iter()
                .filter(|(_, spelling)| !masked.contains(spelling))
                .map(|(class, _)| *class)
                .collect();
            assert!(missing.is_empty(), "{as_written}: unmasked {missing:?}");
        }
        for id in ["4242", "31337"] {
            assert!(masked.contains(id), "stake id {id} is masked");
        }
    }

    #[test]
    fn pins_default_base_block_is_the_design_pin() {
        assert_eq!(BASE_DENIM_PIN.number, 64_184_800);
        assert_eq!(
            BASE_DENIM_PIN.hash.to_string(),
            "0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e"
        );
    }

    #[test]
    fn pins_every_scenario_names_one_existing_test_binary() {
        let binaries: BTreeSet<&str> = SCENARIOS.into_iter().map(binary).collect();
        assert_eq!(binaries.len(), SCENARIOS.len(), "binaries are unique");
        for scenario in SCENARIOS {
            let test_file = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join(format!("{}.rs", binary(scenario)));
            assert!(test_file.is_file(), "{scenario:?}: {}", test_file.display());
        }
    }

    #[test]
    fn pins_rpc_defaults_to_mainnet_base_org() {
        assert_eq!(DEFAULT_BASE_FORK_URL, "https://mainnet.base.org");
        assert!(
            !DEFAULT_BASE_FORK_URL.contains("publicnode"),
            "never publicnode"
        );
        for unset in [env(&[]), env(&[(BASE_FORK_URL_ENV, "")])] {
            assert_eq!(
                resolve_base_fork_url(&unset).unwrap(),
                DEFAULT_BASE_FORK_URL
            );
        }
        let archive = env(&[(BASE_FORK_URL_ENV, "http://archive.invalid:8545")]);
        assert_eq!(
            resolve_base_fork_url(&archive).unwrap(),
            "http://archive.invalid:8545"
        );
    }

    #[test]
    fn pins_rpc_refuses_a_non_utf8_url() {
        let not_utf8 =
            |key: &str| (key == BASE_FORK_URL_ENV).then(|| OsString::from_vec(vec![0xff]));
        let err = resolve_base_fork_url(&not_utf8).unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::ForkUrlNotUtf8
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn pins_scenario_launches_the_pinned_base_anvil_on_denim() {
        let vars = env(&[
            ("HOME", "/home/proofs"),
            (BASE_FORK_URL_ENV, "http://archive.invalid:8545"),
        ]);
        for scenario in SCENARIOS {
            let cfg = scenario.launch_config_from(&vars).unwrap();
            assert_eq!(
                cfg.node,
                AnvilNode::BaseAware {
                    bin_dir: PathBuf::from("/home/proofs/.local/share/hpm/base-anvil/v1.5.1"),
                    upgrade: BaseUpgradeName::Denim,
                },
                "{scenario:?}"
            );
            assert_eq!(
                cfg.source,
                ForkSource::Remote {
                    url: String::from("http://archive.invalid:8545"),
                    block: scenario.block(),
                    cache_dir: PathBuf::from("/home/proofs/.cache/hpm/anvil-states"),
                },
                "{scenario:?}"
            );
            assert!(cfg.validate().is_ok(), "{scenario:?}");
        }
    }

    #[test]
    fn pins_scenario_launch_needs_a_home_or_explicit_directories() {
        let err = ForkScenario::HarnessNode
            .launch_config_from(&env(&[]))
            .unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoBuildDir
                }
            ),
            "{err}"
        );
        let explicit = env(&[
            (BASE_ANVIL_BIN_DIR_ENV, "/opt/base-anvil"),
            (FORK_CACHE_DIR_ENV, "/var/cache/hpm"),
        ]);
        let cfg = ForkScenario::HarnessNode
            .launch_config_from(&explicit)
            .unwrap();
        assert_eq!(cfg.node.program(), Path::new("/opt/base-anvil/anvil"));
        assert_eq!(
            cfg.source,
            ForkSource::Remote {
                url: String::from(DEFAULT_BASE_FORK_URL),
                block: BASE_DENIM_PIN,
                cache_dir: PathBuf::from("/var/cache/hpm"),
            }
        );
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
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoBuildDir
                }
            ),
            "{err}"
        );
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
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::NoCacheDir
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn digest_is_computed_in_process() {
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

    /// The pin table covers every platform `install.sh` installs, row for row: the archive digest
    /// equals the script's pinned `SHA`, so a re-pin fails here until the `anvil` digests are
    /// derived again.
    #[test]
    fn pins_digests_match_every_install_sh_platform() {
        let install = repo_file("scripts/base-anvil/install.sh");
        let rows: BTreeSet<(&str, &str, String)> = install
            .lines()
            .filter_map(|line| {
                let (platform, rest) = line.trim().split_once(')')?;
                let (uname_os, uname_arch) = platform.split_once('-')?;
                let sha = rest.split("SHA=").nth(1)?.split_whitespace().next()?;
                let os = match uname_os {
                    "Linux" => "linux",
                    "Darwin" => "macos",
                    _ => return None,
                };
                let arch = match uname_arch {
                    "x86_64" => "x86_64",
                    "aarch64" | "arm64" => "aarch64",
                    _ => return None,
                };
                Some((os, arch, format!("0x{sha}")))
            })
            .collect();
        let pinned: BTreeSet<(&str, &str, String)> = BASE_ANVIL_BUILD
            .anvil_digests
            .iter()
            .map(|row| (row.os, row.arch, row.archive_sha256.to_string()))
            .collect();
        assert_eq!(rows.len(), 4, "install.sh pins four platforms");
        assert_eq!(pinned, rows, "one digest row per install.sh platform");
        assert_eq!(
            pinned.len(),
            BASE_ANVIL_BUILD.anvil_digests.len(),
            "no platform twice"
        );
        assert_eq!(
            BASE_ANVIL_BUILD
                .anvil_digest("linux", "x86_64")
                .map(|d| d.to_string()),
            Some(String::from(
                "0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"
            )),
            "the attested linux-x86_64 anvil"
        );
        assert_eq!(BASE_ANVIL_BUILD.anvil_digest("windows", "x86_64"), None);
    }

    #[test]
    fn qualify_runs_the_pinned_build_from_a_private_read_only_copy() {
        let build = fake_build(PINNED_REPORT, 0);
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();
        assert!(ran(build.path()), "the copy was asked for its version");

        let copy = executable.path().to_path_buf();
        let run_dir = copy.parent().unwrap().to_path_buf();
        assert!(executable.is_checked_copy());
        assert_ne!(
            run_dir,
            build.path(),
            "it runs outside the install directory"
        );
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            std::fs::read(build.path().join("anvil")).unwrap(),
            "the copy is byte for byte the checked binary"
        );
        assert_eq!(mode(&copy), 0o500, "the copy is read-only");
        assert_eq!(mode(&run_dir), 0o500, "its directory is read-only");
        drop(executable);
        assert!(
            !run_dir.exists(),
            "dropping the executable removes the copy"
        );
    }

    /// The checked copy runs with only [`CHECKED_COPY_ENV`] of this process's environment.
    #[test]
    fn qualify_runs_the_copy_with_a_cleared_environment() {
        let build = tempfile::tempdir().unwrap();
        let seen = build.path().join("env");
        let script = format!(
            "#!/bin/sh\n/usr/bin/env > '{}'\nprintf '%s' '{PINNED_REPORT}'\n",
            seen.display()
        );
        let anvil = build.path().join("anvil");
        std::fs::write(&anvil, script).unwrap();
        std::fs::set_permissions(&anvil, Permissions::from_mode(0o755)).unwrap();
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();

        let seen = std::fs::read_to_string(&seen).unwrap();
        let names: BTreeSet<&str> = seen
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .collect();
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy();
            // Variables the shell running the script sets itself (dash: `PWD`; bash, such as
            // macOS's `/bin/sh`: also `OLDPWD`, `SHLVL` and `_`).
            if ["PWD", "OLDPWD", "SHLVL", "_"].contains(&name.as_ref()) {
                continue;
            }
            assert_eq!(
                names.contains(name.as_ref()),
                CHECKED_COPY_ENV.contains(&name.as_ref()),
                "`{name}` in the checked copy's environment: {names:?}"
            );
        }
        assert!(
            std::env::var_os("PATH").is_some() && !names.contains("PATH"),
            "PATH, set here, never reaches the copy"
        );
        let stock = AnvilNode::Stock {
            bin: PathBuf::from("anvil"),
        }
        .qualify()
        .unwrap();
        assert!(
            stock.command().get_envs().next().is_none(),
            "stock anvil inherits the environment unchanged"
        );
        drop(executable);
    }

    #[test]
    fn qualify_never_runs_a_binary_whose_digest_is_not_pinned() {
        let build = fake_build(PINNED_REPORT, 0);
        let pinned = digest(build.path());
        tamper(build.path());
        assert!(matches!(
            qualify_as_pinned(build.path(), pinned),
            Err(BinaryRefusal::Checksum { expected, found }) if expected == pinned && found != pinned
        ));
        assert!(!ran(build.path()), "a tampered binary never runs");
    }

    /// The install directory cannot vouch for itself: a `SHA256SUMS` written next to a binary is
    /// not read, only the digest compiled in for the platform counts.
    #[test]
    fn qualify_ignores_checksums_in_the_install_directory() {
        let build = fake_build(PINNED_REPORT, 0);
        std::fs::write(
            build.path().join("SHA256SUMS"),
            format!("{}  anvil\n", hex::encode(digest(build.path()))),
        )
        .unwrap();
        let pinned = BASE_ANVIL_BUILD.anvil_digest(std::env::consts::OS, std::env::consts::ARCH);
        let refused = refusal(&base_aware(build.path()));
        match pinned {
            Some(pinned) => assert!(
                matches!(refused, Some(BinaryRefusal::Checksum { expected, .. }) if expected == pinned),
                "{refused:?}"
            ),
            None => assert!(
                matches!(refused, Some(BinaryRefusal::UnpinnedPlatform { .. })),
                "{refused:?}"
            ),
        }
        assert!(!ran(build.path()), "a self-vouched binary never runs");
    }

    /// Set when this test binary runs again as the child of a test (see [`rerun_as_child`]).
    const CHILD_ROLE: &str = "HPM_FORK_PROOFS_TEST_CHILD";

    /// This test binary again, running only the test `name` with [`CHILD_ROLE`] set to `role`.
    fn rerun_as_child(name: &str, role: &Path) -> Command {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", name, "--nocapture", "--test-threads", "1"])
            .env(CHILD_ROLE, role)
            .stdin(Stdio::null());
        child
    }

    /// Integrity review ISSUE 1: a `sha256sum` or `shasum` earlier on `PATH` that prints the
    /// pinned digest cannot vouch for a build that is not the pin. The digest is computed in
    /// process, so the shim is never asked. The shim has to be on the qualifying process's own
    /// `PATH`, so the test runs itself again as a child with the shim first on `PATH`.
    #[test]
    fn qualify_trusts_no_digest_tool_on_path() {
        const NAME: &str = "pins::tests::qualify_trusts_no_digest_tool_on_path";
        /// What the shim prints: a digest the build does not have, recorded as the pin.
        const PINNED: B256 = B256::repeat_byte(0x5a);
        if let Some(build) = std::env::var_os(CHILD_ROLE) {
            let build = PathBuf::from(build);
            let outcome = qualify_as_pinned(&build, PINNED);
            assert!(
                matches!(outcome, Err(BinaryRefusal::Checksum { expected, found }) if expected == PINNED && found != PINNED),
                "a PATH shim vouched for the build: {outcome:?}"
            );
            assert!(!ran(&build), "the unpinned build ran");
            return;
        }
        let build = fake_build(PINNED_REPORT, 0);
        let shim = tempfile::tempdir().unwrap();
        for tool in ["sha256sum", "shasum"] {
            let path = shim.path().join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\ncat >/dev/null\necho '{}  -'\n",
                    hex::encode(PINNED)
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths(std::iter::once(shim.path().to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        let shimmed = Command::new("sha256sum")
            .env("PATH", &path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&shimmed.stdout).trim(),
            format!("{}  -", hex::encode(PINNED)),
            "the shim answers first on PATH"
        );

        let out = rerun_as_child(NAME, build.path())
            .env("PATH", &path)
            .output()
            .unwrap();
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "child: {report}");
        assert!(
            report.contains("1 passed"),
            "the child ran the test: {report}"
        );
        assert!(!ran(build.path()), "the unpinned build ran");
    }

    #[test]
    fn stage_reads_the_pid_only_from_its_own_run_directory_names() {
        assert_eq!(run_dir_pid("hpm-anvil-4242-Ab3xYz"), Some(4_242));
        for name in [
            "hpm-anvil-Ab3xYz",
            "hpm-anvil--Ab3xYz",
            "hpm-anvil-4242-",
            "hpm-anvil-42a-Ab3xYz",
            "hpm-anvil-99999999999-Ab3xYz",
            "other-4242-Ab3xYz",
        ] {
            assert_eq!(run_dir_pid(name), None, "{name}");
        }
    }

    /// What the child of [`stage_removes_copies_left_by_killed_processes`] prints before the
    /// path of its copy.
    const STAGED: &str = "staged copy: ";

    /// Kills and reaps a child of a test, however the test ends.
    struct Holder(std::process::Child);

    /// A temporary directory that is removed even when a test fails with read-only run
    /// directories still inside it.
    struct Scratch(TempDir);

    impl Drop for Scratch {
        fn drop(&mut self) {
            for entry in std::fs::read_dir(self.0.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let _reopened =
                    std::fs::set_permissions(entry.path(), Permissions::from_mode(0o700));
            }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }

    /// Races review R1: a process killed while it holds a checked copy (a nextest timeout,
    /// Ctrl-C) runs no destructor, so its read-only copy stays behind and a plain recursive
    /// removal cannot delete it. The next qualification removes it, and keeps the copy of a
    /// process that still runs. The holders are this test binary run again as children.
    #[test]
    fn stage_removes_copies_left_by_killed_processes() {
        const NAME: &str = "pins::tests::stage_removes_copies_left_by_killed_processes";
        if let Some(root) = std::env::var_os(CHILD_ROLE) {
            let root = PathBuf::from(root);
            let copy = stage_in(&root, &root.join("source")).unwrap();
            println!("{STAGED}{}", copy.path().display());
            std::thread::sleep(Duration::from_secs(60));
            return;
        }
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let root = &scratch.0;
        let source = root.path().join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let hold = || {
            let mut child = rerun_as_child(NAME, root.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut lines = io::BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            let copy = loop {
                line.clear();
                let read = io::BufRead::read_line(&mut lines, &mut line).unwrap();
                assert!(read > 0, "the child staged no copy");
                // libtest prints the test's name on the same line first.
                if let Some((_, path)) = line.trim_end().split_once(STAGED) {
                    break PathBuf::from(path);
                }
            };
            (Holder(child), copy)
        };
        let (mut killed, left) = hold();
        let (running, kept) = hold();
        let left_dir = left.parent().unwrap().to_path_buf();
        let killed_pid = killed.0.id();
        killed.0.kill().unwrap();
        killed.0.wait().unwrap();

        assert_eq!(
            left_dir
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(run_dir_pid),
            Some(killed_pid),
            "the run directory names its process"
        );
        assert!(left.exists(), "the killed process left its copy");
        assert_eq!(mode(&left_dir), 0o500, "read-only");
        let root_user = std::fs::metadata(root.path()).unwrap().uid() == 0;
        if !root_user {
            assert!(
                std::fs::remove_dir_all(&left_dir).is_err() && left.exists(),
                "a plain recursive removal cannot delete it"
            );
        }

        let fresh = stage_in(root.path(), &source).unwrap();
        assert!(!left_dir.exists(), "the next qualification removed it");
        assert!(kept.exists(), "a process that still runs keeps its copy");
        drop(running);
        drop(fresh);
        let again = stage_in(root.path(), &source).unwrap();
        assert!(
            !kept.parent().unwrap().exists(),
            "once its process is gone, that copy is removed too"
        );
        drop(again);
        let entries: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, [OsString::from("source")], "nothing else is left");
    }

    #[test]
    fn qualify_refuses_another_build_or_no_report() {
        let stock = fake_build(STOCK_REPORT, 0);
        assert!(matches!(
            qualify_as_pinned(stock.path(), digest(stock.path())),
            Err(BinaryRefusal::Build { version, .. }) if version == "1.10.0-stable"
        ));
        let failing = fake_build(PINNED_REPORT, 3);
        assert!(matches!(
            qualify_as_pinned(failing.path(), digest(failing.path())),
            Err(BinaryRefusal::NoVersionReport)
        ));
    }

    #[test]
    fn qualify_reports_a_missing_binary_and_skips_stock_nodes() {
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            refusal(&base_aware(empty.path()))
                .filter(|_| cfg!(any(target_os = "linux", target_os = "macos"))),
            Some(BinaryRefusal::Unusable {
                kind: io::ErrorKind::NotFound
            })
        );
        let stock = AnvilNode::Stock {
            bin: empty.path().join("anvil"),
        };
        let executable = stock.qualify().unwrap();
        assert!(
            !executable.is_checked_copy(),
            "stock anvil has no pinned build"
        );
        assert_eq!(executable.path(), empty.path().join("anvil"));
    }

    /// A script that prints `report`, exits 0, and leaves `marker` behind when it runs.
    fn marking_script(report: &str, marker: &Path) -> String {
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s' '{report}'\nexit 0\n",
            marker.display()
        )
    }

    /// Replaces the build's `anvil` by rename, as an attacker with write access to the install
    /// directory would.
    fn swap_in(dir: &Path, script: &str) {
        let staged = dir.join("anvil.swap");
        std::fs::write(&staged, script).unwrap();
        std::fs::set_permissions(&staged, Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staged, dir.join("anvil")).unwrap();
    }

    /// The node runs the bytes that were checked: a binary swapped into the install directory
    /// after qualification never runs, at launch or ever.
    #[test]
    fn qualify_a_binary_swapped_in_after_qualification_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        swap_in(build.path(), &marking_script(PINNED_REPORT, &good_ran));
        let executable = Arc::new(qualify_as_pinned(build.path(), digest(build.path())).unwrap());
        std::fs::remove_file(&good_ran).unwrap();

        swap_in(build.path(), &marking_script(PINNED_REPORT, &bad_ran));
        let cfg = AnvilLaunchConfig::base_denim_fork(
            build.path().to_path_buf(),
            String::from("http://127.0.0.1:1"),
            BASE_DENIM_PIN,
            build.path().join("cache"),
        );
        let process = NodeProcess::start(&cfg, &executable, 1).unwrap();
        while process.exit_status().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!bad_ran.exists(), "the swapped-in binary ran");
        assert!(good_ran.exists(), "the qualified bytes ran");
    }

    /// A binary swapped in and out while qualification runs is either refused or never seen: no
    /// qualification ever runs it, and every accepted copy is the pinned bytes.
    #[test]
    fn qualify_a_binary_swapped_during_qualification_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        let good = marking_script(PINNED_REPORT, &good_ran);
        let bad = marking_script(PINNED_REPORT, &bad_ran);
        swap_in(build.path(), &good);
        let pinned = digest(build.path());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let (dir, stop) = (build.path().to_path_buf(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut swaps = 0_u32;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let script = if swaps.is_multiple_of(2) { &bad } else { &good };
                    let staged = dir.join(format!("anvil.swap{swaps}"));
                    std::fs::write(&staged, script).unwrap();
                    std::fs::set_permissions(&staged, Permissions::from_mode(0o755)).unwrap();
                    std::fs::rename(&staged, dir.join("anvil")).unwrap();
                    swaps = swaps.wrapping_add(1);
                }
                swaps
            })
        };
        let (mut accepted, mut refused) = (0_u32, 0_u32);
        for _ in 0..60 {
            match qualify_as_pinned(build.path(), pinned) {
                Ok(executable) => {
                    accepted = accepted.saturating_add(1);
                    assert_eq!(sha256_file(executable.path()).unwrap(), pinned);
                }
                Err(BinaryRefusal::Checksum { found, .. }) => {
                    refused = refused.saturating_add(1);
                    assert_ne!(found, pinned);
                }
                Err(other) => assert!(
                    matches!(other, BinaryRefusal::Unusable { .. }),
                    "a swap between rename and open: {other:?}"
                ),
            }
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let swaps = swapper.join().unwrap();
        assert!(swaps > 0, "the binary was swapped");
        assert!(
            !bad_ran.exists(),
            "a swapped-in binary ran ({accepted} accepted, {refused} refused)"
        );
        assert!(
            accepted > 0 && refused > 0,
            "both the pinned and the swapped-in bytes were copied ({accepted} accepted, {refused} refused)"
        );
    }

    /// The harness qualifies a Base-aware node before it launches one, against the digest
    /// compiled in for the platform: a build that is not those bytes never runs at all.
    #[tokio::test]
    async fn qualify_runs_before_spawn() {
        let spawn_refusal = |dir: &Path| {
            let cfg = AnvilLaunchConfig::base_denim_fork(
                dir.to_path_buf(),
                String::from("http://127.0.0.1:1"),
                BASE_DENIM_PIN,
                dir.join("cache"),
            );
            async move {
                match EphemeralAnvilHarness::spawn(cfg).await {
                    Err(ForkProofError::NodeBinary { reason, .. }) => Some(reason),
                    _ => None,
                }
            }
        };
        let unpinned_platform = BASE_ANVIL_BUILD
            .anvil_digest(std::env::consts::OS, std::env::consts::ARCH)
            .is_none();
        for report in [PINNED_REPORT, STOCK_REPORT] {
            let build = fake_build(report, 0);
            let refused = spawn_refusal(build.path()).await;
            assert!(
                matches!(refused, Some(BinaryRefusal::Checksum { .. }))
                    || (unpinned_platform
                        && matches!(refused, Some(BinaryRefusal::UnpinnedPlatform { .. }))),
                "{refused:?}"
            );
            assert!(
                !ran(build.path()),
                "spawn never ran a build that is not the pin"
            );
        }
    }
}
