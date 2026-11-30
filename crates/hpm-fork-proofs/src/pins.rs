//! What every live fork proof is pinned to (design §11.1, §11.2): the base-anvil build the harness
//! qualifies before it launches a node, the Base fork RPC, and one fork block per scenario.
//!
//! The build pin must equal what `scripts/base-anvil/install.sh` installs, and a unit test reads
//! the script to keep the two in step. The fork-proof workflow keys its RPC cache by this file's
//! hash, so a new or changed pin starts from a cold cache.

use std::ffi::OsString;

use alloy_primitives::b256;

use crate::error::ForkProofError;
use crate::node::{
    AnvilLaunchConfig, PinnedForkBlock, non_empty_var, process_env, resolve_base_anvil_bin_dir,
    resolve_fork_cache_dir,
};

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

/// Names the Base fork RPC; CI sets it to an archive-capable endpoint.
pub const BASE_FORK_URL_ENV: &str = "HPM_BASE_FORK_URL";

/// The Base fork RPC when [`BASE_FORK_URL_ENV`] is unset.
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
/// scenario.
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
    /// Every scenario, in table order.
    pub const ALL: [Self; 1] = [Self::HarnessNode];

    /// The test binary that runs the scenario, as named in `G-FORK(<binary>)`.
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::HarnessNode => "harness_node",
        }
    }

    /// The Base block the scenario forks.
    #[must_use]
    pub const fn block(self) -> PinnedForkBlock {
        match self {
            Self::HarnessNode => BASE_DENIM_PIN,
        }
    }

    /// The scenario's node from the environment: the pinned base-anvil build
    /// ([`crate::node::base_anvil_bin_dir`]) running Denim, forking [`base_fork_url`] at
    /// [`Self::block`], with [`crate::node::fork_cache_dir`] as its `--cache-path`.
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
                detail: "HPM_BASE_FORK_URL is not valid UTF-8",
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::node::{
        AnvilNode, BASE_ANVIL_BIN_DIR_ENV, BASE_ANVIL_HOME_DEFAULT, BASE_ANVIL_HOME_ENV,
        BaseUpgradeName, FORK_CACHE_DIR_DEFAULT, FORK_CACHE_DIR_ENV, ForkSource,
    };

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
    fn pins_default_base_block_is_the_design_pin() {
        assert_eq!(BASE_DENIM_PIN.number, 64_184_800);
        assert_eq!(
            BASE_DENIM_PIN.hash.to_string(),
            "0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e"
        );
    }

    #[test]
    fn pins_every_scenario_names_one_existing_test_binary() {
        let binaries: BTreeSet<&str> = ForkScenario::ALL.iter().map(|s| s.binary()).collect();
        assert_eq!(
            binaries.len(),
            ForkScenario::ALL.len(),
            "binaries are unique"
        );
        for scenario in ForkScenario::ALL {
            let test_file = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join(format!("{}.rs", scenario.binary()));
            assert!(test_file.is_file(), "{scenario:?}: {}", test_file.display());
            // Exhaustive match: a scenario missing from ALL fails to compile here.
            let listed = match scenario {
                ForkScenario::HarnessNode => true,
            };
            assert!(listed, "{scenario:?}");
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
        assert!(matches!(err, ForkProofError::LaunchConfig { .. }), "{err}");
    }

    #[test]
    fn pins_scenario_launches_the_pinned_base_anvil_on_denim() {
        let vars = env(&[
            ("HOME", "/home/proofs"),
            (BASE_FORK_URL_ENV, "http://archive.invalid:8545"),
        ]);
        for scenario in ForkScenario::ALL {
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
        assert!(matches!(err, ForkProofError::LaunchConfig { .. }), "{err}");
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
}
