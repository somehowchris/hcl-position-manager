//! What every live fork proof is pinned to (design §11.1, §11.2), and how the harness checks it.
//!
//! - **The base-anvil build** ([`BASE_ANVIL_BUILD`]). The harness resolves the build directory as
//!   `scripts/base-anvil/verify.sh` does and qualifies the build before it launches a node
//!   ([`crate::AnvilNode::qualify`]): the binary's SHA-256 must equal its line in the
//!   `SHA256SUMS` file `install.sh` wrote after verifying the release, and only a binary that
//!   passes is run, as `anvil --version`, which must report the pinned version and commit.
//! - **The Base fork RPC** ([`base_fork_url`]), never publicnode by default.
//! - **One fork block per scenario** ([`ForkScenario`], the pin table).
//!
//! Unit tests read `install.sh`, `verify.sh` and the fork-proof workflow, so the pins cannot drift
//! from them. The workflow keys its RPC cache by this file's hash, so a new or changed pin starts
//! from a cold cache.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use alloy_primitives::{B256, b256};

use crate::error::ForkProofError;
use crate::node::{ANVIL_EXECUTABLE, AnvilLaunchConfig, LaunchRefusal, PinnedForkBlock};

/// A node build, pinned by release tag, reported version and source commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeBuildPin {
    /// Release tag `install.sh` downloads (its `VERSION`), also the install subdirectory.
    pub release: &'static str,
    /// Version `anvil --version` reports.
    pub version: &'static str,
    /// Source commit `anvil --version` reports (`install.sh`'s `SOURCE_COMMIT`).
    pub commit: &'static str,
}

/// The pinned base-anvil build: Base's Foundry fork at the Denim release (design §11.1, D4).
pub const BASE_ANVIL_BUILD: NodeBuildPin = NodeBuildPin {
    release: "v1.5.1",
    version: "1.6.0-v1.5.1",
    commit: "571865d16650580623d69a1eba4840badbaa1843",
};

/// The checksum file `install.sh` writes next to the binaries it verified (`sha256sum -c` format).
const CHECKSUMS_FILE: &str = "SHA256SUMS";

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
pub(crate) fn qualify_build(
    bin_dir: &Path,
    pin: &'static NodeBuildPin,
) -> Result<(), BinaryRefusal> {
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    use alloy_primitives::Address;

    use super::*;
    use crate::harness::EphemeralAnvilHarness;
    use crate::node::{AnvilNode, BaseUpgradeName, ForkSource};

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

    /// Appends a line to the build's `anvil`, so it no longer matches its `SHA256SUMS` line.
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
        std::fs::set_permissions(bin.join("cast"), std::fs::Permissions::from_mode(0o755)).unwrap();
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
            digest_from_tool_output(format!("{ABC_SHA256}  -\n").as_bytes()).map(|d| d.to_string()),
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
        tamper(build.path());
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

    /// The harness qualifies a Base-aware node before it launches one: a tampered build never
    /// runs at all, and another build runs only as `--version`.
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
        let tampered = fake_build(PINNED_REPORT, 0);
        vouch(tampered.path());
        tamper(tampered.path());
        assert!(matches!(
            spawn_refusal(tampered.path()).await,
            Some(BinaryRefusal::Checksum { .. })
        ));
        assert!(!ran(tampered.path()), "spawn never ran the tampered build");

        let stock = fake_build(STOCK_REPORT, 0);
        vouch(stock.path());
        assert!(matches!(
            spawn_refusal(stock.path()).await,
            Some(BinaryRefusal::Build { .. })
        ));
    }
}
