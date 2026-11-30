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
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use alloy_primitives::{B256, b256};
use sha2::{Digest, Sha256};

use crate::error::ForkProofError;
use crate::node::{ANVIL_EXECUTABLE, AnvilLaunchConfig, LaunchRefusal, PinnedForkBlock};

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
    pub fn digest_for_platform(&self, os: &str, arch: &str) -> Option<B256> {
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
    /// `tests/b20_read_parity.rs`: B20 reads in `hpm-sim` against `eth_call` (design §5.9,
    /// Appendix A.5).
    B20ReadParity,
}

impl ForkScenario {
    /// The Base block the scenario forks.
    #[must_use]
    pub const fn block(self) -> PinnedForkBlock {
        match self {
            Self::HarnessNode | Self::B20ReadParity => BASE_DENIM_PIN,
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
    /// under `TMPDIR` (which must allow exec), or the copy's path no longer names the checked
    /// file.
    Staging {
        /// Why the operating system refused it.
        kind: io::ErrorKind,
    },
    /// The user's private staging root under `TMPDIR` is not a directory of this user with mode
    /// 0700, so others could reach the checked copy; it is refused, never repaired.
    UnsafeStagingRoot {
        /// The staging root, `$TMPDIR/hpm-fork-proofs-<uid>`.
        root: PathBuf,
        /// What is wrong with it.
        problem: RootProblem,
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
            Self::UnsafeStagingRoot { root, problem } => write!(
                f,
                "cannot be staged: the private staging root {} {problem}; remove it while no fork proof runs",
                root.display()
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

/// What is wrong with a private staging root ([`BinaryRefusal::UnsafeStagingRoot`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of the checks a private staging root must pass"
)]
pub enum RootProblem {
    /// It is a symlink or another non-directory.
    NotADirectory,
    /// Another user owns it.
    Owner {
        /// Its owner.
        uid: u32,
    },
    /// Its mode is not exactly 0700.
    Mode {
        /// Its permission bits.
        mode: u32,
    },
}

impl fmt::Display for RootProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotADirectory => f.write_str("is not a directory (a symlink?)"),
            Self::Owner { uid } => write!(f, "is owned by uid {uid}, not this user"),
            Self::Mode { mode } => write!(f, "has mode {mode:#o}, not 0700"),
        }
    }
}

/// A node executable the harness runs, and keeps alive while the node runs.
///
/// For the pinned build it is a private copy ([`crate::AnvilNode::qualify`]). The installed binary
/// is copied into a fresh run directory (`hpm-anvil-<pid>-<random>`) inside the user's private
/// staging root (`$TMPDIR/hpm-fork-proofs-<uid>`, mode 0700, checked on every qualification).
/// The copy and its directory are made read-only, the copy is opened once, and that open file is
/// hashed and version-checked; the node runs from the same open file (on Linux through
/// `/proc/<pid>/fd/<n>`, elsewhere from the copy's path after its identity and digest are checked
/// again right before the spawn). Dropping the executable removes the copy; a copy left by a
/// process that was killed first is removed by the next qualification of the same user. For stock
/// `anvil` it is the configured program, unchecked.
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

    /// The program's path: the checked copy for a pinned build (diagnostics; a checked copy runs
    /// from the open file that was hashed, see [`Self::command`]).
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
    /// A checked copy runs from the open file that was hashed: on Linux the command executes
    /// `/proc/<pid>/fd/<n>` (with `argv[0]` set to `anvil`), so renaming another file onto the
    /// copy's path changes nothing; where that path is unavailable, the copy's path must still
    /// name the hashed file and hash to the pinned digest, checked right before the spawn. It
    /// starts from an empty environment that keeps only [`CHECKED_COPY_ENV`], so nothing else
    /// this process inherited (the dynamic loader's `LD_PRELOAD` or `LD_LIBRARY_PATH`, a
    /// `FOUNDRY_*` setting) reaches the checked bytes. Stock `anvil` runs from its configured
    /// path and inherits the whole environment, as it always did.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryRefusal::Checksum`] or [`BinaryRefusal::Staging`] when the copy's path no
    /// longer names the hashed file with the pinned digest (only where the open file cannot be
    /// executed directly).
    pub fn command(&self) -> Result<Command, BinaryRefusal> {
        let Some(staged) = &self.staged else {
            return Ok(Command::new(&self.path));
        };
        let mut command = if let Some(descriptor) = staged.descriptor_path() {
            let mut command = Command::new(descriptor);
            command.arg0(ANVIL_EXECUTABLE);
            command
        } else {
            staged.reverify(&self.path)?;
            Command::new(&self.path)
        };
        command.env_clear();
        for key in CHECKED_COPY_ENV {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        Ok(command)
    }

    /// The SHA-256 of the checked copy, read through the open file the node runs from.
    fn staged_digest(&self) -> Result<B256, BinaryRefusal> {
        let staged = self.staged.as_ref().ok_or(BinaryRefusal::Staging {
            kind: io::ErrorKind::NotFound,
        })?;
        let exe = staged.exe.as_ref().ok_or(BinaryRefusal::Staging {
            kind: io::ErrorKind::NotFound,
        })?;
        sha256_reader(exe).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })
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

/// The private run directory of a checked copy, inside the user's private staging root.
///
/// It holds the copy (`anvil`) and a lock file (`lock`) that this process holds locked (`flock`)
/// for as long as the copy exists; the kernel releases the lock when the process dies, however it
/// dies, so a later qualification can tell a copy that was left behind from one still in use.
/// The directory is read-only while the copy exists. Dropping it removes the copy, the lock file
/// and the then empty directory, one entry at a time.
#[derive(Debug)]
struct StagedCopy {
    dir: PathBuf,
    /// The locked lock file, held until the copy is removed.
    lock: Option<File>,
    /// The copy, opened read-only once it was written: hashed through this file, and run from it.
    exe: Option<File>,
    /// The digest the copy was checked against, once it matched.
    digest: Option<B256>,
}

impl StagedCopy {
    /// The path through which the open copy itself is executed, where the platform has one: on
    /// Linux `/proc/<pid>/fd/<n>`, if it resolves to the very file that was hashed.
    fn descriptor_path(&self) -> Option<PathBuf> {
        self.exe.as_ref().and_then(descriptor_path)
    }

    /// Where the open copy cannot be executed directly: checks right before the spawn that the
    /// copy's path still names the file that was hashed, owned by this user and read-only, and
    /// that it still hashes to the pinned digest.
    fn reverify(&self, path: &Path) -> Result<(), BinaryRefusal> {
        let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
        let (Some(exe), Some(expected)) = (self.exe.as_ref(), self.digest) else {
            return Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::NotFound,
            });
        };
        let held = exe.metadata().map_err(staging)?;
        let named = std::fs::symlink_metadata(path).map_err(staging)?;
        let same_file = named.file_type().is_file()
            && named.dev() == held.dev()
            && named.ino() == held.ino()
            && named.uid() == held.uid()
            && named.mode() & 0o7777 == READ_ONLY_EXECUTABLE;
        if !same_file {
            return Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::PermissionDenied,
            });
        }
        let found = sha256_file(path)?;
        if found == expected {
            Ok(())
        } else {
            Err(BinaryRefusal::Checksum { expected, found })
        }
    }
}

/// `/proc/<pid>/fd/<n>` for `exe` on Linux, if it resolves to the same file as `exe`.
#[cfg(target_os = "linux")]
fn descriptor_path(exe: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let path = PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        exe.as_raw_fd()
    ));
    let (via, held) = (std::fs::metadata(&path).ok()?, exe.metadata().ok()?);
    (via.dev() == held.dev() && via.ino() == held.ino()).then_some(path)
}

/// No descriptor path outside Linux: the copy runs from its path, checked right before the spawn.
#[cfg(not(target_os = "linux"))]
fn descriptor_path(_exe: &File) -> Option<PathBuf> {
    None
}

impl Drop for StagedCopy {
    fn drop(&mut self) {
        // Close the copy first, then remove it and the lock file while the lock is still held.
        self.exe = None;
        if let Err(e) = remove_run_dir_entries(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %e, "cannot remove the node's checked copy");
        }
        self.lock = None;
        if let Err(e) = std::fs::remove_dir(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %e, "cannot remove the node's run directory");
        }
    }
}

/// Reopens a run directory for writing and removes the two entries a qualification puts in it
/// (the copy, then the lock file), each on its own: anything else in it stays, and so does the
/// directory then.
fn remove_run_dir_entries(dir: &Path) -> io::Result<()> {
    std::fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    for entry in [ANVIL_EXECUTABLE, LOCK_FILE] {
        match std::fs::remove_file(dir.join(entry)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            Ok(()) | Err(_) => {}
        }
    }
    Ok(())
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
        .digest_for_platform(os, arch)
        .ok_or(BinaryRefusal::UnpinnedPlatform { os, arch })?;
    stage_and_qualify(bin_dir, pin, expected)
}

/// Copies `<bin_dir>/anvil` into a private read-only run directory, checks the copy's SHA-256
/// against `expected` and only then runs the copy as `--version` against `pin`. The returned
/// executable is that copy, and it runs from the very file that was hashed, so the bytes checked
/// are the bytes that run; a binary swapped into `bin_dir` afterwards is never run, and one
/// swapped in while the copy is taken fails the checksum.
pub(crate) fn stage_and_qualify(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
    expected: B256,
) -> Result<NodeExecutable, BinaryRefusal> {
    let mut executable = stage(&bin_dir.join(ANVIL_EXECUTABLE))?;
    let found = executable.staged_digest()?;
    if found != expected {
        return Err(BinaryRefusal::Checksum { expected, found });
    }
    if let Some(staged) = executable.staged.as_mut() {
        staged.digest = Some(found);
    }
    check_build(&version_report(&executable)?, pin)?;
    Ok(executable)
}

/// The name of the user's private staging root under `TMPDIR`: `hpm-fork-proofs-<uid>`.
const STAGING_ROOT_PREFIX: &str = "hpm-fork-proofs-";

/// The name of a checked copy's run directory is `hpm-anvil-<pid>-<random>` (the pid is for
/// people; the sweep goes by the lock file).
const RUN_DIR_PREFIX: &str = "hpm-anvil-";

/// The lock file of a run directory, locked for as long as its copy exists.
const LOCK_FILE: &str = "lock";

/// The lock file's name until it is locked: a sweep only ever opens [`LOCK_FILE`], so it never
/// sees a lock file that is not locked yet.
const LOCK_FILE_UNLOCKED: &str = "lock.new";

/// Copies `source` into a fresh run directory inside the private staging root under the system
/// temporary directory (`TMPDIR`); see [`stage_in`].
fn stage(source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    stage_in(&std::env::temp_dir(), source)
}

/// Copies `source` into a fresh run directory inside the private staging root under `tmpdir`
/// ([`private_root`]), and makes the copy and the directory read-only. It first removes the copies
/// that killed processes of this user left in that root ([`sweep_left_run_dirs`]).
fn stage_in(tmpdir: &Path, source: &Path) -> Result<NodeExecutable, BinaryRefusal> {
    let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
    let mut from = File::open(source).map_err(|e| BinaryRefusal::Unusable { kind: e.kind() })?;
    let root = private_root(tmpdir)?;
    sweep_left_run_dirs(&root);
    let dir = tempfile::Builder::new()
        .prefix(&format!("{RUN_DIR_PREFIX}{}-", std::process::id()))
        .tempdir_in(&root)
        .map_err(staging)?
        .keep();
    // From here on, dropping the staged copy removes the run directory.
    let mut staged = StagedCopy {
        dir,
        lock: None,
        exe: None,
        digest: None,
    };
    std::fs::set_permissions(&staged.dir, Permissions::from_mode(0o700)).map_err(staging)?;
    staged.lock = Some(lock_run_dir(&staged.dir).map_err(staging)?);
    let path = staged.dir.join(ANVIL_EXECUTABLE);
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
    staged.exe = Some(File::open(&path).map_err(staging)?);
    std::fs::set_permissions(&staged.dir, Permissions::from_mode(READ_ONLY_EXECUTABLE))
        .map_err(staging)?;
    Ok(NodeExecutable {
        path,
        staged: Some(staged),
    })
}

/// Creates the run directory's lock file under a name no sweep opens, locks it, and only then
/// gives it the name a sweep opens ([`LOCK_FILE`]). The lock is held until the file is dropped.
fn lock_run_dir(dir: &Path) -> io::Result<File> {
    let unlocked = dir.join(LOCK_FILE_UNLOCKED);
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&unlocked)?;
    lock.try_lock().map_err(io::Error::from)?;
    std::fs::rename(&unlocked, dir.join(LOCK_FILE))?;
    Ok(lock)
}

/// This user's id: the owner of a file this process creates.
fn current_uid(tmpdir: &Path) -> io::Result<u32> {
    Ok(tempfile::tempfile_in(tmpdir)?.metadata()?.uid())
}

/// The user's private staging root, `<tmpdir>/hpm-fork-proofs-<uid>`, created with mode 0700 if
/// it does not exist. It must be a real directory (not a symlink), owned by this user, with mode
/// exactly 0700, so no other user can list, replace or add anything inside it; otherwise it is
/// refused, never repaired.
fn private_root(tmpdir: &Path) -> Result<PathBuf, BinaryRefusal> {
    let staging = |e: io::Error| BinaryRefusal::Staging { kind: e.kind() };
    let uid = current_uid(tmpdir).map_err(staging)?;
    let root = tmpdir.join(format!("{STAGING_ROOT_PREFIX}{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(staging(e)),
    }
    let meta = std::fs::symlink_metadata(&root).map_err(staging)?;
    let problem = if !meta.file_type().is_dir() {
        Some(RootProblem::NotADirectory)
    } else if meta.uid() != uid {
        Some(RootProblem::Owner { uid: meta.uid() })
    } else if meta.mode() & 0o7777 != 0o700 {
        Some(RootProblem::Mode {
            mode: meta.mode() & 0o7777,
        })
    } else {
        None
    };
    match problem {
        None => Ok(root),
        Some(problem) => Err(BinaryRefusal::UnsafeStagingRoot { root, problem }),
    }
}

/// Removes the checked copies that processes of this user left in the private staging `root`
/// when they were killed before they could drop their copy (a nextest timeout, Ctrl-C, the OOM
/// killer).
///
/// Only a real `hpm-anvil-*` directory whose lock file ([`LOCK_FILE`]) can be locked is a left
/// copy: its process held that lock for as long as the copy existed, and the kernel released it
/// when the process died. From such a directory the sweep removes the copy and the lock file, each
/// on its own, and then the directory if that left it empty; anything else in it, and the
/// directory with it, stays. Nothing outside `root` is ever touched. Errors are ignored: another
/// qualification may sweep the same directory at the same time.
fn sweep_left_run_dirs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(RUN_DIR_PREFIX))
        {
            continue;
        }
        let dir = entry.path();
        let lock_path = dir.join(LOCK_FILE);
        let regular = |path: &Path, dir: bool| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| {
                if dir {
                    meta.file_type().is_dir()
                } else {
                    meta.file_type().is_file()
                }
            })
        };
        if !regular(&dir, true) || !regular(&lock_path, false) {
            continue;
        }
        let Ok(lock) = File::open(&lock_path) else {
            continue;
        };
        // Locked: its process still holds the copy (or another sweep is removing it).
        if lock.try_lock().is_err() {
            continue;
        }
        let removed = remove_run_dir_entries(&dir);
        drop(lock);
        match removed.and_then(|()| std::fs::remove_dir(&dir)) {
            Ok(()) => tracing::info!(
                dir = %dir.display(),
                "removed a checked anvil copy left by a process that no longer runs"
            ),
            Err(e) => {
                tracing::debug!(dir = %dir.display(), error = %e, "left run directory not removed");
            }
        }
    }
}

/// The SHA-256 of the file at `path`, computed in this process. No program on `PATH` is asked
/// for it, so nothing outside this crate can vouch for the bytes.
fn sha256_file(path: &Path) -> Result<B256, BinaryRefusal> {
    let unusable = |e: io::Error| BinaryRefusal::Unusable { kind: e.kind() };
    sha256_reader(&File::open(path).map_err(unusable)?).map_err(unusable)
}

/// The SHA-256 of everything `file` holds, read at absolute offsets (its own offset never moves).
fn sha256_reader(file: &File) -> io::Result<B256> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 16];
    let mut offset = 0_u64;
    loop {
        let read = file.read_at(&mut buf, offset)?;
        let Some(chunk) = buf.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        hasher.update(chunk);
        offset = offset.saturating_add(u64::try_from(read).map_err(io::Error::other)?);
    }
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
    let mut command = binary.command()?;
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out: Output = run_retrying_busy(|| command.output())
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
    use tempfile::TempDir;

    use super::*;
    use crate::harness::EphemeralAnvilHarness;
    use crate::node::{AnvilNode, BaseUpgradeName, ForkSource, NodeProcess};

    /// Every scenario of the pin table.
    const SCENARIOS: [ForkScenario; 2] = [ForkScenario::HarnessNode, ForkScenario::B20ReadParity];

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
            ForkScenario::B20ReadParity => "b20_read_parity",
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
                .digest_for_platform("linux", "x86_64")
                .map(|d| d.to_string()),
            Some(String::from(
                "0xd62576b709edf9a605b8d0d68707f1454c20f1e1c451db312951138ae46f05b8"
            )),
            "the attested linux-x86_64 anvil"
        );
        assert_eq!(
            BASE_ANVIL_BUILD.digest_for_platform("windows", "x86_64"),
            None
        );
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
            stock.command().unwrap().get_envs().next().is_none(),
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
        let pinned =
            BASE_ANVIL_BUILD.digest_for_platform(std::env::consts::OS, std::env::consts::ARCH);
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
            let entries = |dir: &Path| -> Vec<PathBuf> {
                std::fs::read_dir(dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.path())
                    .collect()
            };
            for entry in entries(self.0.path()) {
                for nested in entries(&entry) {
                    let _reopened = std::fs::set_permissions(nested, Permissions::from_mode(0o700));
                }
                let _reopened = std::fs::set_permissions(entry, Permissions::from_mode(0o700));
            }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }

    /// Races review R1 and P2-3: a process killed while it holds a checked copy (a nextest
    /// timeout, Ctrl-C) runs no destructor, so its read-only copy stays behind and a plain
    /// recursive removal cannot delete it. The kernel releases the copy's lock when the process
    /// dies, so the next qualification removes the copy, and keeps the copy of a process that
    /// still runs (its lock is held). The holders are this test binary run again as children.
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
        let private = left_dir.parent().unwrap().to_path_buf();
        killed.0.kill().unwrap();
        killed.0.wait().unwrap();

        assert_eq!(
            kept.parent().unwrap().parent(),
            Some(private.as_path()),
            "both copies sit in the one private root"
        );
        assert_eq!(private.parent(), Some(root.path()), "inside TMPDIR");
        assert_eq!(
            mode(&private),
            0o700,
            "the private root is the user's alone"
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
        let names = |dir: &Path| -> Vec<OsString> {
            let mut names: Vec<OsString> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            names(root.path()),
            [OsString::from("hpm-fork-proofs-"), OsString::from("source")].map(|name| {
                if name == "hpm-fork-proofs-" {
                    private.file_name().unwrap().to_os_string()
                } else {
                    name
                }
            }),
            "nothing else is left in TMPDIR"
        );
        assert!(names(&private).is_empty(), "nor in the private root");
    }

    /// A pid that no longer runs: a child that exited and was reaped.
    fn gone_pid() -> u32 {
        let mut gone = Command::new("true").spawn().unwrap();
        let pid = gone.id();
        gone.wait().unwrap();
        pid
    }

    /// P2-3: the sweep removes only copies it staged itself. A directory of this user whose name
    /// merely looks like a run directory of a process that no longer runs is never touched.
    #[test]
    fn stage_never_removes_a_directory_it_did_not_stage() {
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let tmp = scratch.0.path();
        let source = tmp.join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let unrelated = tmp.join(format!("hpm-anvil-{}-notes", gone_pid()));
        std::fs::create_dir(&unrelated).unwrap();
        std::fs::write(unrelated.join("notes.txt"), "keep me").unwrap();

        let copy = stage_in(tmp, &source).unwrap();

        assert!(
            unrelated.join("notes.txt").exists(),
            "the sweep deleted a directory it did not stage"
        );
        // Inside the private root, a left run directory (its lock file is not held) loses only
        // the copy and the lock file; anything else in it stays, and so does the directory.
        let private = copy
            .path()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let left = private.join("hpm-anvil-1-left");
        std::fs::create_dir(&left).unwrap();
        for entry in ["anvil", "lock", "notes.txt"] {
            std::fs::write(left.join(entry), entry).unwrap();
        }
        drop(copy);
        let again = stage_in(tmp, &source).unwrap();
        assert!(
            !left.join("anvil").exists() && !left.join("lock").exists(),
            "the left copy and its lock file are removed"
        );
        assert!(
            left.join("notes.txt").exists(),
            "nothing but the copy and its lock file is removed"
        );
        drop(again);
    }

    /// P1-3: copies are staged only under a private root this user owns with mode 0700; a root
    /// that others can write, or a symlink in its place, is refused.
    #[test]
    fn stage_refuses_a_staging_root_others_can_write_or_a_symlink() {
        let scratch = Scratch(tempfile::tempdir().unwrap());
        let tmp = scratch.0.path();
        let source = tmp.join("source");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        let uid = std::fs::metadata(tmp).unwrap().uid();
        let root = tmp.join(format!("hpm-fork-proofs-{uid}"));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, Permissions::from_mode(0o777)).unwrap();
        let staged = stage_in(tmp, &source);
        assert!(
            matches!(
                &staged,
                Err(BinaryRefusal::UnsafeStagingRoot { root: refused, problem: RootProblem::Mode { mode: 0o777 } })
                    if *refused == root
            ),
            "staged under a world-writable root: {staged:?}"
        );
        assert_eq!(mode(&root), 0o777, "refused, never repaired");

        std::fs::remove_dir(&root).unwrap();
        let elsewhere = tmp.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &root).unwrap();
        let staged = stage_in(tmp, &source);
        assert!(
            matches!(
                &staged,
                Err(BinaryRefusal::UnsafeStagingRoot {
                    problem: RootProblem::NotADirectory,
                    ..
                })
            ),
            "staged through a symlinked root: {staged:?}"
        );
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "nothing was staged where the symlink points"
        );
    }

    /// P1-3: the node runs the bytes that were hashed, even when the copy's own path is swapped
    /// after qualification (only this user can reach it; the test plays that user).
    #[test]
    fn qualify_a_copy_swapped_at_its_own_path_never_runs() {
        let build = tempfile::tempdir().unwrap();
        let good_ran = build.path().join("good-ran");
        let bad_ran = build.path().join("bad-ran");
        swap_in(build.path(), &marking_script(PINNED_REPORT, &good_ran));
        let executable = qualify_as_pinned(build.path(), digest(build.path())).unwrap();
        std::fs::remove_file(&good_ran).unwrap();

        let copy = executable.path().to_path_buf();
        let dir = copy.parent().unwrap();
        std::fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
        let swapped = dir.join("anvil.swap");
        std::fs::write(&swapped, marking_script(PINNED_REPORT, &bad_ran)).unwrap();
        std::fs::set_permissions(&swapped, Permissions::from_mode(0o500)).unwrap();
        std::fs::rename(&swapped, &copy).unwrap();
        std::fs::set_permissions(dir, Permissions::from_mode(0o500)).unwrap();

        match executable.command() {
            // Linux: the open file that was hashed runs, whatever the path now names.
            Ok(mut command) => {
                let out = command.stdin(Stdio::null()).output().unwrap();
                assert!(out.status.success(), "{out:?}");
                assert!(good_ran.exists(), "the hashed bytes ran");
            }
            // Elsewhere: the path no longer names the hashed file, so nothing runs.
            Err(refusal) => assert!(
                !cfg!(target_os = "linux")
                    && matches!(
                        refusal,
                        BinaryRefusal::Staging { .. } | BinaryRefusal::Checksum { .. }
                    ),
                "{refusal:?}"
            ),
        }
        assert!(
            !bad_ran.exists(),
            "the bytes swapped in at the copy's path ran"
        );
    }

    /// P1-3, the path without `/proc`: right before a spawn, the copy's path must still name the
    /// hashed file, owned by this user and read-only, with the pinned digest.
    #[test]
    fn qualify_reverifies_the_copy_path_where_it_cannot_run_the_open_file() {
        let build = fake_build(PINNED_REPORT, 0);
        let pinned = digest(build.path());
        let executable = qualify_as_pinned(build.path(), pinned).unwrap();
        let staged = executable.staged.as_ref().unwrap();
        let copy = executable.path().to_path_buf();
        let dir = copy.parent().unwrap().to_path_buf();
        assert_eq!(staged.reverify(&copy), Ok(()), "the untouched copy passes");

        // Rewritten in place (same file, read-only again): the digest no longer matches.
        std::fs::set_permissions(&copy, Permissions::from_mode(0o700)).unwrap();
        let mut bytes = std::fs::read(&copy).unwrap();
        bytes.extend_from_slice(b"# rewritten\n");
        std::fs::write(&copy, &bytes).unwrap();
        std::fs::set_permissions(&copy, Permissions::from_mode(0o500)).unwrap();
        assert!(
            matches!(staged.reverify(&copy), Err(BinaryRefusal::Checksum { expected, .. }) if expected == pinned),
            "a copy rewritten in place is refused"
        );

        // Another file renamed onto the path: not the file that was hashed.
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let swapped = dir.join("anvil.swap");
        std::fs::write(&swapped, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&swapped, Permissions::from_mode(0o500)).unwrap();
        std::fs::rename(&swapped, &copy).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            staged.reverify(&copy),
            Err(BinaryRefusal::Staging {
                kind: io::ErrorKind::PermissionDenied
            }),
            "a file swapped in at the path is refused"
        );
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
            .digest_for_platform(std::env::consts::OS, std::env::consts::ARCH)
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
