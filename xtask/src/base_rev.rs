//! `xtask check-base-rev`: `hpm-sim` and base-anvil run one `base/base` commit (design §5.9, D4).
//!
//! `hpm-sim` executes Base blocks with `base-common-{evm,chains}`, git dependencies on `base/base`.
//! The fork proofs run base-anvil, whose precompiles are compiled from `base/base` at the commit
//! that `BASE_NODE_COMMIT` names in `scripts/base-anvil/install.sh`. If the two drift apart, a fork
//! proof compares `hpm-sim` with a node that runs other Base rules, and its parity proves nothing.
//!
//! So this check reads `BASE_NODE_COMMIT` and requires:
//!
//! - every `base/base` git dependency of the root `Cargo.toml` and of each workspace member's
//!   `Cargo.toml` pins `rev` to that full commit, in any dependency table (workspace, package,
//!   dev, build, target-specific or patch) and under any spelling of the repository URL. A
//!   `branch`, a `tag`, a missing or an abbreviated `rev` is drift;
//! - no `[patch]` table in those manifests or in the tracked `.cargo/config.toml` replaces the
//!   `base/base` source;
//! - every `Cargo.lock` package resolved from `base/base` resolved to that commit, and every
//!   `base/base` dependency has such a package. A dependency without one was replaced (by a
//!   `[patch]` or source replacement outside the tree) or is unused, and either is drift.
//!
//! At least one `base/base` dependency must exist, so the check cannot pass on an empty tree.
//! Re-pin both sides together: the `rev`s in `Cargo.toml` and `BASE_NODE_COMMIT` with the
//! base-anvil release built from it.
//!
//! `BASE_NODE_COMMIT` is read with the grammar `.github/workflows/base-upgrade-watch.yml` uses
//! ([`WATCH_PIN_PATTERN`]), so a pin this check accepts is a pin the weekly watch can read.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use toml::{Table, Value};

/// The script that installs base-anvil and names the `base/base` commit it is built from.
const INSTALL_SCRIPT: &str = "scripts/base-anvil/install.sh";

/// The shell assignment in [`INSTALL_SCRIPT`] that names the commit.
const NODE_COMMIT_ASSIGNMENT: &str = "BASE_NODE_COMMIT=";

/// The `sed -E` pattern `base-upgrade-watch.yml` reads the pin with. [`node_commit`] accepts
/// exactly the lines it matches; a unit test holds the workflow to this text.
const WATCH_PIN_PATTERN: &str = "^BASE_NODE_COMMIT=([0-9a-f]{40})([[:space:]#].*)?$";

/// The workspace manifest; its `[workspace] members` name the other manifests.
const ROOT_MANIFEST: &str = "Cargo.toml";

/// The workspace lockfile.
const LOCKFILE: &str = "Cargo.lock";

/// The Cargo configuration files of the workspace root (current and legacy name) that may hold a
/// `[patch]` table.
const CARGO_CONFIGS: [&str; 2] = [".cargo/config.toml", ".cargo/config"];

/// The `base/base` repository as [`normalised_repo`] spells every URL of it.
const BASE_REPO: &str = "github.com/base/base";

/// Hex digits in a full git commit id.
const COMMIT_HEX_DIGITS: usize = 40;

/// A full `base/base` commit id: exactly 40 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CommitId<'a>(&'a str);

impl<'a> CommitId<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let full = raw.len() == COMMIT_HEX_DIGITS
            && raw
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        full.then_some(Self(raw))
    }
}

impl fmt::Display for CommitId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Why `BASE_NODE_COMMIT` could not be read from the install script.
#[derive(Debug, PartialEq, Eq)]
enum NodeCommitError {
    /// No line assigns it.
    Missing,
    /// More than one line assigns it, so which one the script uses depends on its control flow.
    Repeated,
    /// The one assignment (the whole line) does not match [`WATCH_PIN_PATTERN`].
    Malformed(String),
}

impl fmt::Display for NodeCommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "{INSTALL_SCRIPT} assigns no BASE_NODE_COMMIT"),
            Self::Repeated => write!(
                f,
                "{INSTALL_SCRIPT} assigns BASE_NODE_COMMIT more than once; keep one assignment"
            ),
            Self::Malformed(line) => write!(
                f,
                "{INSTALL_SCRIPT}: `{line}` is not an unquoted full lowercase commit id assigned \
                 at the start of the line and followed by whitespace, `#` or the line end \
                 (`{WATCH_PIN_PATTERN}`, the pattern base-upgrade-watch.yml reads)"
            ),
        }
    }
}

/// The commit `BASE_NODE_COMMIT` names in the text of `install.sh`.
///
/// Every line that starts with the assignment after leading whitespace counts, so a second one
/// is `Repeated`. The one assignment must match [`WATCH_PIN_PATTERN`]: at the start of the line,
/// an unquoted full commit id, then the line end, whitespace or `#`.
fn node_commit(script: &str) -> Result<CommitId<'_>, NodeCommitError> {
    let mut assignments = script
        .lines()
        .filter(|line| line.trim_start().starts_with(NODE_COMMIT_ASSIGNMENT));
    let line = assignments.next().ok_or(NodeCommitError::Missing)?;
    if assignments.next().is_some() {
        return Err(NodeCommitError::Repeated);
    }
    line.strip_prefix(NODE_COMMIT_ASSIGNMENT)
        .and_then(|value| value.split_at_checked(COMMIT_HEX_DIGITS))
        .filter(|(_, rest)| rest.chars().next().is_none_or(ends_the_pin))
        .and_then(|(commit, _)| CommitId::parse(commit))
        .ok_or_else(|| NodeCommitError::Malformed(String::from(line)))
}

/// Whether `c` may follow the commit: POSIX `[[:space:]]` or `#`, as in [`WATCH_PIN_PATTERN`].
const fn ends_the_pin(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\x0B' | '\x0C' | '\r' | '#')
}

/// A git URL reduced to `host/owner/repo`, lowercase: any scheme (`https`, `http`, `ssh`, `git`,
/// with `git+` stripped by the caller for lock sources) or the scp form `user@host:owner/repo`,
/// without a `user@` part, a port, a `www.` prefix, `.git` or a trailing `/`.
fn normalised_repo(url: &str) -> String {
    let url = url.to_ascii_lowercase();
    let (location, scp_form) = url
        .split_once("://")
        .map_or((url.as_str(), true), |(_, rest)| (rest, false));
    let split = if scp_form {
        location.split_once(':')
    } else {
        location.split_once('/')
    };
    let (authority, path) = split.unwrap_or((location, ""));
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split_once(':').map_or(host, |(host, _port)| host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    format!("{host}/{path}")
}

/// Whether a git URL names `base/base` on GitHub, in any spelling [`normalised_repo`] reduces.
fn is_base_repo(url: &str) -> bool {
    normalised_repo(url) == BASE_REPO
}

/// How a git dependency selects its commit.
#[derive(Clone, Debug, PartialEq, Eq)]
enum GitRef {
    Rev(String),
    Branch(String),
    Tag(String),
    /// No `rev`, `branch` or `tag`: whatever the default branch's head was at lock time.
    DefaultBranch,
}

impl GitRef {
    fn of(dependency: &Table) -> Self {
        let field = |key| string_at(dependency, key).map(String::from);
        field("rev")
            .map(Self::Rev)
            .or_else(|| field("branch").map(Self::Branch))
            .or_else(|| field("tag").map(Self::Tag))
            .unwrap_or(Self::DefaultBranch)
    }

    fn pins(&self, commit: CommitId<'_>) -> bool {
        matches!(self, Self::Rev(rev) if rev == commit.0)
    }
}

impl fmt::Display for GitRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rev(rev) => write!(f, "rev = \"{rev}\""),
            Self::Branch(branch) => write!(f, "branch = \"{branch}\""),
            Self::Tag(tag) => write!(f, "tag = \"{tag}\""),
            Self::DefaultBranch => f.write_str("no rev (the default branch)"),
        }
    }
}

/// One `base/base` git dependency of a manifest.
#[derive(Debug)]
struct BaseDependency {
    /// Dotted path of the dependency in its manifest.
    key: String,
    /// The package it names: its `package` field, else its key.
    package: String,
    reference: GitRef,
}

/// One way the workspace departs from `BASE_NODE_COMMIT`.
#[derive(Debug, PartialEq, Eq)]
enum Drift {
    /// A `base/base` git dependency that does not pin `rev` to the commit.
    Dependency {
        manifest: String,
        key: String,
        found: GitRef,
    },
    /// A `[patch]` table, in a manifest or a Cargo config file, that replaces the `base/base`
    /// source.
    Patch { file: String, key: String },
    /// A locked package resolved from another `base/base` commit.
    Locked { package: String, resolved: String },
    /// A `base/base` dependency with no lockfile package resolved from `base/base`.
    Unlocked {
        manifest: String,
        key: String,
        package: String,
    },
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dependency {
                manifest,
                key,
                found,
            } => write!(f, "{manifest}: `{key}` has {found}"),
            Self::Patch { file, key } => {
                write!(f, "{file}: `{key}` replaces the base/base source")
            }
            Self::Locked { package, resolved } => {
                write!(f, "{LOCKFILE}: `{package}` resolved to {resolved}")
            }
            Self::Unlocked {
                manifest,
                key,
                package,
            } => write!(
                f,
                "{manifest}: `{key}` names package `{package}`, which {LOCKFILE} does not resolve \
                 from base/base (a [patch] or source replacement outside the tree replaced it, or \
                 the dependency is unused)"
            ),
        }
    }
}

/// Failure of `check-base-rev`. `xtask` has no diagnostic-code namespace, so its errors carry none.
#[derive(Debug)]
enum BaseRevError {
    /// A file the check needs could not be read.
    Read { path: String, source: io::Error },
    /// A manifest, a Cargo config file or the lockfile is not valid TOML.
    Toml {
        path: String,
        source: toml::de::Error,
    },
    /// `BASE_NODE_COMMIT` could not be read.
    NodeCommit(NodeCommitError),
    /// A workspace member is a glob; the check reads only manifests it can name, so it refuses.
    GlobMember(String),
    /// No manifest depends on `base/base`, so there is nothing to compare.
    NoBaseDependency,
    /// The workspace departs from `BASE_NODE_COMMIT`.
    Drift { commit: String, drift: Vec<Drift> },
}

impl fmt::Display for BaseRevError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "failed reading {path}: {source}"),
            Self::Toml { path, source } => write!(f, "{path} is not valid TOML: {source}"),
            Self::NodeCommit(source) => source.fmt(f),
            Self::GlobMember(member) => write!(
                f,
                "workspace member `{member}` is a glob; list members by path so every manifest \
                 is checked"
            ),
            Self::NoBaseDependency => write!(
                f,
                "no manifest has a git dependency on {BASE_REPO}; the check would compare nothing"
            ),
            Self::Drift { commit, drift } => {
                writeln!(
                    f,
                    "{} base/base pin(s) differ from BASE_NODE_COMMIT {commit} ({INSTALL_SCRIPT}); \
                     re-pin Cargo.toml and base-anvil together:",
                    drift.len()
                )?;
                for entry in drift {
                    writeln!(f, "  - {entry}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for BaseRevError {}

/// What the check has seen so far.
#[derive(Debug, Default)]
struct Report {
    manifests: usize,
    /// Every `base/base` dependency seen, with the manifest that declares it.
    dependencies: Vec<(String, BaseDependency)>,
    /// Names of the lockfile packages resolved from `base/base`.
    locked_names: BTreeSet<String>,
    locked: usize,
    drift: Vec<Drift>,
}

impl Report {
    /// Records one manifest's `base/base` dependencies and `[patch]` tables.
    fn manifest(&mut self, path: &str, manifest: &Table, commit: CommitId<'_>) {
        self.manifests = self.manifests.saturating_add(1);
        let mut found = Vec::new();
        base_dependencies(manifest, "", &mut found);
        for dependency in found {
            if !dependency.reference.pins(commit) {
                self.drift.push(Drift::Dependency {
                    manifest: String::from(path),
                    key: dependency.key.clone(),
                    found: dependency.reference.clone(),
                });
            }
            self.dependencies.push((String::from(path), dependency));
        }
        self.patches(path, manifest);
    }

    /// Records the `[patch]` tables of a manifest or a Cargo config file that name `base/base`.
    fn patches(&mut self, path: &str, table: &Table) {
        self.drift
            .extend(base_patches(table).map(|source| Drift::Patch {
                file: String::from(path),
                key: format!("patch.\"{source}\""),
            }));
    }

    /// Records the lockfile's packages resolved from `base/base`.
    fn lock(&mut self, lock: &Table, commit: CommitId<'_>) {
        for (name, label, resolved) in locked_base_packages(lock) {
            self.locked = self.locked.saturating_add(1);
            self.locked_names.insert(String::from(name));
            if resolved != commit.0 {
                self.drift.push(Drift::Locked {
                    package: label,
                    resolved: String::from(resolved),
                });
            }
        }
    }

    fn verdict(mut self, commit: CommitId<'_>) -> Result<String, BaseRevError> {
        if self.dependencies.is_empty() {
            return Err(BaseRevError::NoBaseDependency);
        }
        let unlocked = self
            .dependencies
            .iter()
            .filter(|(_, dependency)| !self.locked_names.contains(&dependency.package))
            .map(|(manifest, dependency)| Drift::Unlocked {
                manifest: manifest.clone(),
                key: dependency.key.clone(),
                package: dependency.package.clone(),
            })
            .collect::<Vec<_>>();
        self.drift.extend(unlocked);
        if !self.drift.is_empty() {
            return Err(BaseRevError::Drift {
                commit: commit.to_string(),
                drift: self.drift,
            });
        }
        Ok(format!(
            "check-base-rev PASS: {} base/base dependencies in {} manifests and {} locked packages \
             pin {commit}, the BASE_NODE_COMMIT of {INSTALL_SCRIPT}",
            self.dependencies.len(),
            self.manifests,
            self.locked,
        ))
    }
}

/// Every `base/base` git dependency in `table` at any depth.
fn base_dependencies(table: &Table, prefix: &str, found: &mut Vec<BaseDependency>) {
    for (name, value) in table {
        let key = dotted(prefix, name);
        match value {
            Value::Table(inner) => {
                base_dependencies(inner, &key, found);
                if string_at(inner, "git").is_some_and(is_base_repo) {
                    found.push(BaseDependency {
                        package: String::from(string_at(inner, "package").unwrap_or(name)),
                        reference: GitRef::of(inner),
                        key,
                    });
                }
            }
            Value::Array(items) => {
                for item in items.iter().filter_map(Value::as_table) {
                    base_dependencies(item, &key, found);
                }
            }
            _ => {}
        }
    }
}

fn dotted(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        String::from(key)
    } else {
        format!("{prefix}.{key}")
    }
}

/// The `[patch.<source>]` keys of a manifest or Cargo config file that name `base/base`.
fn base_patches(table: &Table) -> impl Iterator<Item = &str> {
    table
        .get("patch")
        .and_then(Value::as_table)
        .into_iter()
        .flat_map(Table::keys)
        .map(String::as_str)
        .filter(|source| is_base_repo(source))
}

/// Every lockfile package resolved from `base/base`, as (name, `name version`, resolved commit).
fn locked_base_packages(lock: &Table) -> Vec<(&str, String, &str)> {
    lock.get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .filter_map(|package| {
            let source = string_at(package, "source")?;
            let (locator, resolved) = source.strip_prefix("git+")?.split_once('#')?;
            let url = locator.split('?').next().unwrap_or(locator);
            let name = string_at(package, "name")?;
            is_base_repo(url).then(|| (name, package_label(package), resolved))
        })
        .collect()
}

fn package_label(package: &Table) -> String {
    let field = |key| string_at(package, key).unwrap_or("?");
    format!("{} {}", field("name"), field("version"))
}

/// The string value of `key` in `table`, if it holds one.
fn string_at<'t>(table: &'t Table, key: &str) -> Option<&'t str> {
    table.get(key).and_then(Value::as_str)
}

/// The workspace members named by the root manifest, refusing globs.
fn members(root_manifest: &Table) -> Result<Vec<&str>, BaseRevError> {
    root_manifest
        .get("workspace")
        .and_then(Value::as_table)
        .and_then(|workspace| workspace.get("members"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|member| {
            if member.contains(['*', '?', '[']) {
                Err(BaseRevError::GlobMember(String::from(member)))
            } else {
                Ok(member)
            }
        })
        .collect()
}

/// The text of `path`, or `None` when the file does not exist.
fn read_optional(workspace_root: &Path, path: &str) -> Result<Option<String>, BaseRevError> {
    match fs::read_to_string(workspace_root.join(path)) {
        Ok(text) => Ok(Some(text)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(BaseRevError::Read {
            path: String::from(path),
            source,
        }),
    }
}

fn read(workspace_root: &Path, path: &str) -> Result<String, BaseRevError> {
    fs::read_to_string(workspace_root.join(path)).map_err(|source| BaseRevError::Read {
        path: String::from(path),
        source,
    })
}

fn parse_toml(path: &str, text: &str) -> Result<Table, BaseRevError> {
    toml::from_str(text).map_err(|source| BaseRevError::Toml {
        path: String::from(path),
        source,
    })
}

fn parse(workspace_root: &Path, path: &str) -> Result<Table, BaseRevError> {
    parse_toml(path, &read(workspace_root, path)?)
}

/// Runs the check on the workspace at `workspace_root`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    check_workspace(workspace_root).map_err(|err| err.to_string())
}

fn check_workspace(workspace_root: &Path) -> Result<String, BaseRevError> {
    let script = read(workspace_root, INSTALL_SCRIPT)?;
    let commit = node_commit(&script).map_err(BaseRevError::NodeCommit)?;
    let root_manifest = parse(workspace_root, ROOT_MANIFEST)?;
    let mut report = Report::default();
    report.manifest(ROOT_MANIFEST, &root_manifest, commit);
    for member in members(&root_manifest)? {
        let path = format!("{}/{ROOT_MANIFEST}", member.trim_end_matches('/'));
        report.manifest(&path, &parse(workspace_root, &path)?, commit);
    }
    for config in CARGO_CONFIGS {
        if let Some(text) = read_optional(workspace_root, config)? {
            report.patches(config, &parse_toml(config, &text)?);
        }
    }
    report.lock(&parse(workspace_root, LOCKFILE)?, commit);
    report.verdict(commit)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        BaseRevError, CommitId, Drift, GitRef, NodeCommitError, WATCH_PIN_PATTERN, check_workspace,
        is_base_repo, node_commit,
    };
    use crate::scratch::Scratch;

    /// Synthetic commit ids; the check compares strings, so any 40 lowercase hex digits serve.
    const PINNED: &str = "1111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222";

    /// The shape of `scripts/base-anvil/install.sh`: the commit sits among other pins, with a
    /// trailing comment, and a comment and a later expansion mention the variable again.
    fn install_script(commit: &str) -> String {
        format!(
            "#!/usr/bin/env bash\n\
             # BASE_NODE_COMMIT=0000000000000000000000000000000000000000 (a comment, not a pin)\n\
             set -euo pipefail\n\
             \n\
             VERSION=v1.5.1                                             # Base chain release\n\
             SOURCE_COMMIT=571865d16650580623d69a1eba4840badbaa1843     # base/base-anvil\n\
             BASE_NODE_COMMIT={commit}  # base/base commit the precompiles come from\n\
             echo \"precompiles from base/base ${{BASE_NODE_COMMIT}}\"\n"
        )
    }

    /// A root manifest with one member and the shape of the real `[workspace.dependencies]` pins.
    fn root_manifest(evm_pin: &str) -> String {
        format!(
            "[workspace]\n\
             resolver = \"3\"\n\
             members = [\"crates/sim\"]\n\
             \n\
             [workspace.dependencies]\n\
             revm = {{ version = \"=43.0.3\", default-features = false }}\n\
             base-common-evm = {{ git = \"https://github.com/base/base\", {evm_pin}, default-features = false }}\n\
             base-common-chains = {{ git = \"https://github.com/base/base\", rev = \"{PINNED}\", default-features = false }}\n\
             base-anvil-like = {{ git = \"https://github.com/base/base-anvil\", branch = \"main\" }}\n"
        )
    }

    const MEMBER_MANIFEST: &str = "[package]\n\
         name = \"sim\"\n\
         \n\
         [dependencies]\n\
         base-common-evm.workspace = true\n\
         base-common-chains.workspace = true\n";

    /// One `[[package]]` entry resolved from the git `url` at `resolved`.
    fn locked_git_package(name: &str, url: &str, resolved: &str) -> String {
        format!(
            "\n[[package]]\n\
             name = \"{name}\"\n\
             version = \"0.0.0\"\n\
             source = \"git+{url}?rev={resolved}#{resolved}\"\n"
        )
    }

    /// The lockfile of [`root_manifest`]: both base crates (`base-common-evm` at `resolved`), a
    /// registry crate and the member.
    fn lockfile(resolved: &str) -> String {
        format!(
            "version = 4\n\
             \n\
             [[package]]\n\
             name = \"base-common-chains\"\n\
             version = \"0.0.0\"\n\
             source = \"git+https://github.com/base/base?rev={PINNED}#{PINNED}\"\n\
             \n\
             [[package]]\n\
             name = \"base-common-evm\"\n\
             version = \"0.0.0\"\n\
             source = \"git+https://github.com/base/base?rev={PINNED}#{resolved}\"\n\
             \n\
             [[package]]\n\
             name = \"revm\"\n\
             version = \"43.0.3\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             \n\
             [[package]]\n\
             name = \"sim\"\n\
             version = \"0.1.0\"\n"
        )
    }

    /// A fixture workspace: `install.sh`, the root manifest, one member and the lockfile.
    fn workspace(script: &str, root: &str, member: &str, lock: &str) -> Scratch {
        let scratch = Scratch::new("base-rev");
        scratch.write("scripts/base-anvil/install.sh", script);
        scratch.write("Cargo.toml", root);
        scratch.write("crates/sim/Cargo.toml", member);
        scratch.write("Cargo.lock", lock);
        scratch
    }

    /// The fixture workspace whose pins all agree on [`PINNED`].
    fn pinned_workspace() -> Scratch {
        let rev = format!("rev = \"{PINNED}\"");
        workspace(
            &install_script(PINNED),
            &root_manifest(&rev),
            MEMBER_MANIFEST,
            &lockfile(PINNED),
        )
    }

    /// The reference commit and the drift of a failed check.
    fn reported(result: Result<String, BaseRevError>) -> (String, Vec<Drift>) {
        assert!(
            matches!(result, Err(BaseRevError::Drift { .. })),
            "expected drift, got {result:?}"
        );
        match result {
            Err(BaseRevError::Drift { commit, drift }) => (commit, drift),
            _ => (String::new(), Vec::new()),
        }
    }

    /// The drift of a check whose reference is [`PINNED`].
    fn drift_of(result: Result<String, BaseRevError>) -> Vec<Drift> {
        let (commit, drift) = reported(result);
        assert_eq!(commit, PINNED, "drift is reported against BASE_NODE_COMMIT");
        drift
    }

    fn unlocked(manifest: &str, key: &str, package: &str) -> Drift {
        Drift::Unlocked {
            manifest: String::from(manifest),
            key: String::from(key),
            package: String::from(package),
        }
    }

    #[test]
    fn base_rev_reads_node_commit_from_install_script() {
        assert_eq!(node_commit(&install_script(PINNED)), Ok(CommitId(PINNED)));
        for line in [
            format!("BASE_NODE_COMMIT={PINNED}"),
            format!("BASE_NODE_COMMIT={PINNED}# no space before the comment"),
            format!("BASE_NODE_COMMIT={PINNED}\t# tab"),
            format!("BASE_NODE_COMMIT={PINNED}\r"),
        ] {
            assert_eq!(node_commit(&line), Ok(CommitId(PINNED)), "{line:?}");
        }
    }

    #[test]
    fn base_rev_refuses_a_missing_repeated_or_malformed_node_commit() {
        assert_eq!(
            node_commit("VERSION=v1.5.1\n# BASE_NODE_COMMIT=abc\n"),
            Err(NodeCommitError::Missing)
        );
        assert_eq!(
            node_commit(&format!("export BASE_NODE_COMMIT={PINNED}\n")),
            Err(NodeCommitError::Missing),
            "the watch reads only a plain assignment"
        );
        let twice = format!("BASE_NODE_COMMIT={PINNED}\n  BASE_NODE_COMMIT={OTHER}\n");
        assert_eq!(node_commit(&twice), Err(NodeCommitError::Repeated));
        let upper = PINNED.replace('1', "A");
        let long = format!("{PINNED}0");
        // Each of these the weekly watch's `sed` would not read; the check must refuse them too.
        for line in [
            String::from("BASE_NODE_COMMIT=990694f"),
            format!("BASE_NODE_COMMIT={upper}"),
            format!("BASE_NODE_COMMIT={long}"),
            String::from("BASE_NODE_COMMIT="),
            format!("BASE_NODE_COMMIT=\"{PINNED}\""),
            format!("BASE_NODE_COMMIT='{PINNED}'"),
            format!("BASE_NODE_COMMIT={PINNED}; export BASE_NODE_COMMIT"),
            format!("  BASE_NODE_COMMIT={PINNED}"),
        ] {
            assert_eq!(
                node_commit(&line),
                Err(NodeCommitError::Malformed(line.clone())),
                "{line:?} does not match {WATCH_PIN_PATTERN}"
            );
        }
    }

    #[test]
    fn base_rev_node_commit_grammar_is_the_upgrade_watchs() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let watch = std::fs::read_to_string(root.join(".github/workflows/base-upgrade-watch.yml"))
            .expect("read base-upgrade-watch.yml");
        let sed = format!("sed -nE 's/{WATCH_PIN_PATTERN}/\\1/p' scripts/base-anvil/install.sh");
        assert!(
            watch.contains(&sed),
            "base-upgrade-watch.yml must read the pin with `{sed}`; change node_commit with it"
        );
    }

    #[test]
    fn base_rev_names_the_base_repository_in_any_spelling() {
        for url in [
            "https://github.com/base/base",
            "https://github.com/base/base.git",
            "https://github.com/base/base/",
            "https://GitHub.com/Base/Base",
            "http://github.com/base/base",
            "https://www.github.com/base/base",
            "git://github.com/base/base",
            "ssh://git@github.com/base/base.git",
            "ssh://git@github.com:22/base/base",
            "git@github.com:base/base.git",
        ] {
            assert!(is_base_repo(url), "{url}");
        }
        for url in [
            "https://github.com/base/base-anvil",
            "https://github.com/base/basex",
            "https://github.com/someone/base",
            "https://github.com/base/base/tree/main",
            "https://gitlab.com/base/base",
            "git@github.com:base/base-anvil.git",
            "../base",
        ] {
            assert!(!is_base_repo(url), "{url}");
        }
    }

    #[test]
    fn base_rev_passes_when_manifests_and_lock_pin_the_node_commit() {
        let ws = pinned_workspace();
        let summary = check_workspace(ws.root()).expect("pins agree");
        assert!(
            summary.contains("2 base/base dependencies in 2 manifests and 2 locked packages"),
            "{summary}"
        );
    }

    #[test]
    fn base_rev_fails_when_a_manifest_rev_differs_from_the_node_commit() {
        let rev = format!("rev = \"{OTHER}\"");
        let ws = workspace(
            &install_script(PINNED),
            &root_manifest(&rev),
            MEMBER_MANIFEST,
            &lockfile(PINNED),
        );
        let result = check_workspace(ws.root());
        let message = result.as_ref().map_err(ToString::to_string).err();
        assert_eq!(
            drift_of(result),
            [Drift::Dependency {
                manifest: String::from("Cargo.toml"),
                key: String::from("workspace.dependencies.base-common-evm"),
                found: GitRef::Rev(String::from(OTHER)),
            }]
        );
        let message = message.expect("a drift error renders");
        assert!(
            message.contains(&format!("differ from BASE_NODE_COMMIT {PINNED}")),
            "{message}"
        );
    }

    #[test]
    fn base_rev_fails_when_the_install_script_moves_alone() {
        let rev = format!("rev = \"{PINNED}\"");
        let ws = workspace(
            &install_script(OTHER),
            &root_manifest(&rev),
            MEMBER_MANIFEST,
            &lockfile(PINNED),
        );
        let (commit, drift) = reported(check_workspace(ws.root()));
        assert_eq!(commit, OTHER, "the script's commit is the reference");
        assert_eq!(
            drift.len(),
            4,
            "both pins and both locked packages: {drift:?}"
        );
    }

    #[test]
    fn base_rev_fails_on_a_branch_tag_missing_or_abbreviated_rev() {
        for (pin, found) in [
            ("branch = \"main\"", GitRef::Branch(String::from("main"))),
            ("tag = \"v1.5.1\"", GitRef::Tag(String::from("v1.5.1"))),
            ("features = []", GitRef::DefaultBranch),
            ("rev = \"1111111\"", GitRef::Rev(String::from("1111111"))),
        ] {
            let ws = workspace(
                &install_script(PINNED),
                &root_manifest(pin),
                MEMBER_MANIFEST,
                &lockfile(PINNED),
            );
            assert_eq!(
                drift_of(check_workspace(ws.root())),
                [Drift::Dependency {
                    manifest: String::from("Cargo.toml"),
                    key: String::from("workspace.dependencies.base-common-evm"),
                    found,
                }],
                "{pin}"
            );
        }
    }

    #[test]
    fn base_rev_checks_member_dependencies_and_patches() {
        let rev = format!("rev = \"{PINNED}\"");
        let member = format!(
            "{MEMBER_MANIFEST}\n\
             [target.'cfg(unix)'.dev-dependencies]\n\
             base-precompiles = {{ git = \"https://github.com/base/base.git\", rev = \"{OTHER}\" }}\n"
        );
        let root = format!(
            "{}\n\
             [patch.\"https://github.com/base/base\"]\n\
             base-common-evm = {{ path = \"../base/crates/common/evm\" }}\n",
            root_manifest(&rev)
        );
        let ws = workspace(&install_script(PINNED), &root, &member, &lockfile(PINNED));
        let key = "target.cfg(unix).dev-dependencies.base-precompiles";
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [
                Drift::Patch {
                    file: String::from("Cargo.toml"),
                    key: String::from("patch.\"https://github.com/base/base\""),
                },
                Drift::Dependency {
                    manifest: String::from("crates/sim/Cargo.toml"),
                    key: String::from(key),
                    found: GitRef::Rev(String::from(OTHER)),
                },
                unlocked("crates/sim/Cargo.toml", key, "base-precompiles"),
            ]
        );
    }

    #[test]
    fn base_rev_fails_on_a_patch_in_the_cargo_config() {
        let ws = pinned_workspace();
        let source = "ssh://git@github.com/base/base.git";
        ws.write(
            ".cargo/config.toml",
            &format!(
                "[alias]\nxtask = \"run -q -p xtask --\"\n\n\
                 [patch.\"{source}\"]\n\
                 base-common-evm = {{ path = \"../base/crates/common/evm\" }}\n"
            ),
        );
        // A path patch leaves the package without a `base/base` source in the lock.
        let lock = format!(
            "version = 4\n{}\n[[package]]\nname = \"base-common-evm\"\nversion = \"0.0.0\"\n",
            locked_git_package("base-common-chains", "https://github.com/base/base", PINNED)
        );
        ws.write("Cargo.lock", &lock);
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [
                Drift::Patch {
                    file: String::from(".cargo/config.toml"),
                    key: format!("patch.\"{source}\""),
                },
                unlocked(
                    "Cargo.toml",
                    "workspace.dependencies.base-common-evm",
                    "base-common-evm"
                ),
            ]
        );
    }

    #[test]
    fn base_rev_fails_on_another_url_spelling_in_manifest_and_lock() {
        let url = "ssh://git@github.com/base/base.git";
        let member = format!(
            "{MEMBER_MANIFEST}\n\
             [dependencies.base-precompiles]\n\
             git = \"{url}\"\n\
             rev = \"{OTHER}\"\n"
        );
        let lock = format!(
            "{}{}",
            lockfile(PINNED),
            locked_git_package("base-precompiles", url, OTHER)
        );
        let rev = format!("rev = \"{PINNED}\"");
        let ws = workspace(
            &install_script(PINNED),
            &root_manifest(&rev),
            &member,
            &lock,
        );
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [
                Drift::Dependency {
                    manifest: String::from("crates/sim/Cargo.toml"),
                    key: String::from("dependencies.base-precompiles"),
                    found: GitRef::Rev(String::from(OTHER)),
                },
                Drift::Locked {
                    package: String::from("base-precompiles 0.0.0"),
                    resolved: String::from(OTHER),
                },
            ]
        );
    }

    #[test]
    fn base_rev_fails_when_the_lock_resolved_another_commit() {
        let rev = format!("rev = \"{PINNED}\"");
        let ws = workspace(
            &install_script(PINNED),
            &root_manifest(&rev),
            MEMBER_MANIFEST,
            &lockfile(OTHER),
        );
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [Drift::Locked {
                package: String::from("base-common-evm 0.0.0"),
                resolved: String::from(OTHER),
            }]
        );
    }

    #[test]
    fn base_rev_fails_when_the_lock_resolves_no_base_package() {
        let ws = pinned_workspace();
        ws.write("Cargo.lock", "version = 4\n");
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [
                unlocked(
                    "Cargo.toml",
                    "workspace.dependencies.base-common-chains",
                    "base-common-chains"
                ),
                unlocked(
                    "Cargo.toml",
                    "workspace.dependencies.base-common-evm",
                    "base-common-evm"
                ),
            ],
            "an empty lock side never passes"
        );
    }

    #[test]
    fn base_rev_matches_a_renamed_dependency_by_its_package() {
        let rev = format!("rev = \"{PINNED}\"");
        let root = root_manifest(&rev).replace(
            "base-common-evm = {",
            "evm = { package = \"base-common-evm\",",
        );
        let ws = workspace(
            &install_script(PINNED),
            &root,
            MEMBER_MANIFEST,
            &lockfile(PINNED),
        );
        assert!(
            check_workspace(ws.root()).is_ok(),
            "`package` names the locked crate"
        );
    }

    #[test]
    fn base_rev_refuses_a_tree_without_base_dependencies_or_with_glob_members() {
        let bare = "[workspace]\nmembers = [\"crates/sim\"]\n";
        let ws = workspace(
            &install_script(PINNED),
            bare,
            "[package]\nname = \"sim\"\n",
            "version = 4\n",
        );
        assert!(
            matches!(
                check_workspace(ws.root()),
                Err(BaseRevError::NoBaseDependency)
            ),
            "an empty comparison never passes"
        );

        let globbed = "[workspace]\nmembers = [\"crates/*\"]\n";
        let ws = workspace(&install_script(PINNED), globbed, MEMBER_MANIFEST, "");
        assert!(
            matches!(
                check_workspace(ws.root()),
                Err(BaseRevError::GlobMember(member)) if member == "crates/*"
            ),
            "a glob member would hide manifests"
        );
    }

    #[test]
    fn base_rev_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = check_workspace(root);
        assert!(summary.is_ok(), "check-base-rev failed: {summary:?}");
    }
}
