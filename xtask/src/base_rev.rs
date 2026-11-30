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
//!   dev, build, target-specific or patch) and under any spelling of the repository URL that Cargo
//!   reads as `base/base` (scheme, case, `www.`, `.git`, a trailing `/`, dot segments). A
//!   `branch`, a `tag`, a missing or an abbreviated `rev` is drift. The members are the ones
//!   Cargo resolves (`cargo metadata`), so an implicit path member is checked too;
//! - no `[patch]` table in those manifests, and no `[patch]` table or `[source]` replacement in a
//!   Cargo config file Cargo reads for this workspace (`.cargo/config{,.toml}` in the root and its
//!   ancestors, and in `$CARGO_HOME`), replaces the `base/base` source;
//! - every `Cargo.lock` package resolved from `base/base` resolved to that commit from the request
//!   `rev = <that commit>`, and every `base/base` dependency has such a package. A dependency
//!   without one was replaced or is unused, and either is drift;
//! - every package `cargo metadata --locked` resolves from `base/base` has exactly the pinned
//!   source and is built from Cargo's own git checkout of that commit. A source replacement
//!   (`cargo vendor`), a `paths` override or a `[patch]` outside the tree leaves `Cargo.lock`
//!   unchanged but moves the manifest Cargo builds, so this is where they show.
//!
//! At least one `base/base` dependency must exist, so the check cannot pass on an empty tree.
//! Re-pin both sides together: the `rev`s in `Cargo.toml` and `BASE_NODE_COMMIT` with the
//! base-anvil release built from it.
//!
//! `BASE_NODE_COMMIT` is read with Bash's own word rule ([`pin_assignment`]); the weekly
//! `base-upgrade-watch.yml` reads it through `xtask base-watch pins`, the same parser.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde_json::Value as Json;
use toml::{Table, Value};

/// The script that installs base-anvil and names the `base/base` commit it is built from.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) const INSTALL_SCRIPT: &str = "scripts/base-anvil/install.sh";

/// The shell variable in [`INSTALL_SCRIPT`] that names the `base/base` commit.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) const NODE_COMMIT_VAR: &str = "BASE_NODE_COMMIT";

/// The workspace manifest; its `[workspace] members` name the other manifests.
const ROOT_MANIFEST: &str = "Cargo.toml";

/// The workspace lockfile.
const LOCKFILE: &str = "Cargo.lock";

/// The Cargo configuration files of a directory (current and legacy name) that may hold a
/// `[patch]` table or a `[source]` replacement.
const CARGO_CONFIGS: [&str; 2] = [".cargo/config.toml", ".cargo/config"];

/// The Cargo configuration files of `$CARGO_HOME`.
const CARGO_HOME_CONFIGS: [&str; 2] = ["config.toml", "config"];

/// The `base/base` repository as [`normalised_repo`] spells every URL of it.
const BASE_REPO: &str = "github.com/base/base";

/// Hex digits in a full git commit id.
const COMMIT_HEX_DIGITS: usize = 40;

/// The shortest name Cargo gives the checkout directory of a commit (git's default
/// abbreviation; longer when the short id is ambiguous in Cargo's git database).
const MIN_CHECKOUT_ID: usize = 7;

/// The prefix of Cargo's checkout directory for `base/base` (`<repo name>-<url hash>`).
const BASE_CHECKOUT_PREFIX: &str = "base-";

/// A full `base/base` commit id: exactly 40 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) struct CommitId<'a>(&'a str);

impl<'a> CommitId<'a> {
    pub(crate) fn parse(raw: &'a str) -> Option<Self> {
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

/// Why a commit pin could not be read from the install script.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) enum PinError {
    /// No line assigns the variable.
    Missing(&'static str),
    /// More than one line assigns it, so which one the script uses depends on its control flow.
    Repeated(&'static str),
    /// The one assignment (the whole line) is not a full commit id that Bash assigns alone.
    Malformed {
        /// The variable.
        var: &'static str,
        /// The whole line.
        line: String,
    },
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "{INSTALL_SCRIPT} assigns no {var}"),
            Self::Repeated(var) => write!(
                f,
                "{INSTALL_SCRIPT} assigns {var} more than once; keep one assignment"
            ),
            Self::Malformed { var, line } => write!(
                f,
                "{INSTALL_SCRIPT}: `{line}` does not assign {var} an unquoted full lowercase \
                 commit id at the start of the line, followed by the line end or by a space or \
                 tab (Bash joins any other character, `#` included, to the value)"
            ),
        }
    }
}

/// The commit the shell variable `var` is assigned in the text of `install.sh`.
///
/// Every line that starts with `<var>=` after leading whitespace counts, so a second one is
/// `Repeated`. The one assignment must sit at the start of the line and give an unquoted full
/// commit id, then the line end, or blanks and an optional `#` comment
/// ([`only_a_comment_follows`]). Bash ends an assignment word only at a blank (or an operator),
/// so `<sha>#note`, `<sha>\r` (a CRLF line) and `<sha>\f` assign more than the commit, and
/// `<sha> cmd` sets it for `cmd` alone.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn pin_assignment<'s>(
    script: &'s str,
    var: &'static str,
) -> Result<CommitId<'s>, PinError> {
    // Bash splits lines at `\n` only: a CRLF line keeps its `\r` in the value.
    let mut assignments = script.split('\n').filter(|line| {
        line.trim_start()
            .strip_prefix(var)
            .is_some_and(|rest| rest.starts_with('='))
    });
    let line = assignments.next().ok_or(PinError::Missing(var))?;
    if assignments.next().is_some() {
        return Err(PinError::Repeated(var));
    }
    line.strip_prefix(var)
        .and_then(|rest| rest.strip_prefix('='))
        .and_then(|value| value.split_at_checked(COMMIT_HEX_DIGITS))
        .filter(|(_, rest)| only_a_comment_follows(rest))
        .and_then(|(commit, _)| CommitId::parse(commit))
        .ok_or_else(|| PinError::Malformed {
            var,
            line: String::from(line),
        })
}

/// `BASE_NODE_COMMIT` in the text of `install.sh`.
fn node_commit(script: &str) -> Result<CommitId<'_>, PinError> {
    pin_assignment(script, NODE_COMMIT_VAR)
}

/// Whether `rest`, the text after the commit, leaves the line a plain assignment: nothing, or
/// blanks (space or tab, which end the word) optionally followed by a `#` comment. Any other
/// character glued to the commit joins the value, and a word after the blanks would make the
/// assignment a temporary environment for a command instead.
fn only_a_comment_follows(rest: &str) -> bool {
    let after_blanks = rest.trim_start_matches([' ', '\t']);
    rest.is_empty()
        || (after_blanks.len() < rest.len()
            && (after_blanks.is_empty() || after_blanks.starts_with('#')))
}

/// A git URL reduced to `host/owner/repo`, lowercase: any scheme (`https`, `http`, `ssh`, `git`,
/// with `git+` stripped by the caller for lock sources) or the scp form `user@host:owner/repo`,
/// without a `user@` part, a port, a `www.` prefix, `.git` or a trailing `/`, and with the dot
/// segments of the path resolved as Cargo's URL parser resolves them (`.`, `..`, `%2e`).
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
    let path = without_dot_segments(path);
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    format!("{host}/{path}")
}

/// `path` with its `.` and `..` segments resolved (RFC 3986 §5.2.4; `%2e` counts as `.`).
fn without_dot_segments(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "." | "%2e" => {}
            ".." | "%2e%2e" | ".%2e" | "%2e." => {
                kept.pop();
            }
            other => kept.push(other),
        }
    }
    kept.join("/")
}

/// Whether a git URL names `base/base` on GitHub, in any spelling [`normalised_repo`] reduces.
fn is_base_repo(url: &str) -> bool {
    normalised_repo(url) == BASE_REPO
}

/// A Cargo git source id of `base/base`: `git+<url>[?<request>][#<resolved commit>]`, as
/// `Cargo.lock` and `cargo metadata` print them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) struct BaseSource<'s> {
    request: Option<&'s str>,
    resolved: Option<&'s str>,
}

impl<'s> BaseSource<'s> {
    /// The parts of `source`, or `None` when it is not a git source of `base/base`.
    pub(crate) fn parse(source: &'s str) -> Option<Self> {
        let locator = source.strip_prefix("git+")?;
        let (locator, resolved) = locator
            .split_once('#')
            .map_or((locator, None), |(locator, commit)| (locator, Some(commit)));
        let (url, request) = locator
            .split_once('?')
            .map_or((locator, None), |(url, query)| (url, Some(query)));
        is_base_repo(url).then_some(Self { request, resolved })
    }

    /// The commit the source resolved to (its `#` part).
    pub(crate) const fn resolved(&self) -> Option<&'s str> {
        self.resolved
    }

    /// Whether the source was requested as `rev = <commit>`, the full id.
    fn requests(&self, commit: CommitId<'_>) -> bool {
        self.request.and_then(|query| query.strip_prefix("rev=")) == Some(commit.0)
    }

    /// Whether the source was requested as `rev = <commit>` and resolved to it.
    fn pins(&self, commit: CommitId<'_>) -> bool {
        self.requests(commit) && self.resolved == Some(commit.0)
    }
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
    /// A `[source]` table in a Cargo config file that replaces the `base/base` source (for
    /// example with the vendored copy `cargo vendor` writes).
    SourceReplacement { file: String, key: String },
    /// A locked package resolved from another `base/base` commit.
    Locked { package: String, resolved: String },
    /// A locked package resolved to the commit, but requested as something other than
    /// `rev = <the full commit>` (an abbreviated rev, a branch, a tag or no ref).
    LockedRequest { package: String, request: String },
    /// A `base/base` dependency with no lockfile package resolved from `base/base`.
    Unlocked {
        manifest: String,
        key: String,
        package: String,
    },
    /// A package `cargo metadata` resolves from a `base/base` source other than the pinned one.
    Resolved { package: String, source: String },
    /// A package `cargo metadata` resolves from `base/base` but builds from a manifest outside
    /// Cargo's git checkout of the commit.
    Replaced { package: String, manifest: String },
    /// A workspace member whose resolved dependency requests `base/base` other than as
    /// `rev = <the full commit>`.
    Requested {
        member: String,
        dependency: String,
        source: String,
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
            Self::SourceReplacement { file, key } => write!(
                f,
                "{file}: `{key}` replaces the base/base source (source replacement)"
            ),
            Self::Locked { package, resolved } => {
                write!(f, "{LOCKFILE}: `{package}` resolved to {resolved}")
            }
            Self::LockedRequest { package, request } => write!(
                f,
                "{LOCKFILE}: `{package}` was locked from the request `{request}`, not \
                 `rev=<the full commit>`"
            ),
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
            Self::Resolved { package, source } => write!(
                f,
                "cargo metadata: `{package}` resolves from `{source}`, not \
                 `git+https://github.com/base/base?rev=<commit>#<commit>`"
            ),
            Self::Replaced { package, manifest } => write!(
                f,
                "cargo metadata: Cargo builds `{package}` from {manifest}, outside its git \
                 checkout of the commit (a source replacement, a vendored copy or a `paths` \
                 override)"
            ),
            Self::Requested {
                member,
                dependency,
                source,
            } => write!(
                f,
                "cargo metadata: member `{member}` requests `{dependency}` from `{source}`, not \
                 `rev=<the full commit>`"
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
    NodeCommit(PinError),
    /// A workspace member is a glob; the check reads only manifests it can name, so it refuses.
    GlobMember(String),
    /// No manifest depends on `base/base`, so there is nothing to compare.
    NoBaseDependency,
    /// `cargo metadata` failed or printed something the check cannot read.
    Metadata(String),
    /// Neither `CARGO_HOME` nor `HOME` names Cargo's home, so its git checkouts cannot be found.
    NoCargoHome,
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
            Self::Metadata(reason) => write!(f, "cargo metadata --locked: {reason}"),
            Self::NoCargoHome => f.write_str(
                "neither CARGO_HOME nor HOME is set, so Cargo's git checkouts cannot be located",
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

/// A `base/base` package `cargo metadata` resolved.
#[derive(Debug)]
struct ResolvedPackage {
    /// `name version`.
    label: String,
    source: String,
    manifest_path: PathBuf,
}

/// A workspace member's resolved dependency on `base/base`.
#[derive(Debug)]
struct MemberRequest {
    member: String,
    dependency: String,
    source: String,
}

/// What Cargo resolved for the workspace (`cargo metadata --locked --format-version 1`).
#[derive(Debug)]
struct Resolved {
    /// Cargo's home; its `git/checkouts` holds the checkouts Cargo builds git packages from.
    cargo_home: PathBuf,
    /// Every workspace member's manifest, implicit path members included.
    members: Vec<PathBuf>,
    /// Every package resolved from a `base/base` source.
    packages: Vec<ResolvedPackage>,
    /// Every member dependency on a `base/base` source.
    requests: Vec<MemberRequest>,
}

impl Resolved {
    fn from_metadata(metadata: &Json, cargo_home: PathBuf) -> Result<Self, BaseRevError> {
        let malformed = |what: &str| BaseRevError::Metadata(format!("no {what} in its output"));
        let member_ids: BTreeSet<&str> = metadata
            .get("workspace_members")
            .and_then(Json::as_array)
            .ok_or_else(|| malformed("workspace_members"))?
            .iter()
            .filter_map(Json::as_str)
            .collect();
        let packages = metadata
            .get("packages")
            .and_then(Json::as_array)
            .ok_or_else(|| malformed("packages"))?;
        let mut resolved = Self {
            cargo_home,
            members: Vec::new(),
            packages: Vec::new(),
            requests: Vec::new(),
        };
        for package in packages {
            let text = |key: &str| package.get(key).and_then(Json::as_str);
            let name = text("name").ok_or_else(|| malformed("package name"))?;
            let manifest_path = text("manifest_path")
                .map(PathBuf::from)
                .ok_or_else(|| malformed("package manifest_path"))?;
            if text("id").is_some_and(|id| member_ids.contains(id)) {
                resolved.members.push(manifest_path.clone());
                let dependencies = package.get("dependencies").and_then(Json::as_array);
                for dependency in dependencies.into_iter().flatten() {
                    let field = |key: &str| dependency.get(key).and_then(Json::as_str);
                    if let Some(source) = field("source").filter(|s| BaseSource::parse(s).is_some())
                    {
                        resolved.requests.push(MemberRequest {
                            member: String::from(name),
                            dependency: String::from(field("name").unwrap_or("?")),
                            source: String::from(source),
                        });
                    }
                }
            }
            if let Some(source) = text("source").filter(|s| BaseSource::parse(s).is_some()) {
                resolved.packages.push(ResolvedPackage {
                    label: format!("{name} {}", text("version").unwrap_or("?")),
                    source: String::from(source),
                    manifest_path,
                });
            }
        }
        Ok(resolved)
    }
}

/// Whether `manifest` lies in Cargo's checkout of `commit` under `cargo_home`:
/// `<cargo_home>/git/checkouts/base-<hash>/<short id of commit>/…`.
fn in_cargo_checkout(manifest: &Path, cargo_home: &Path, commit: CommitId<'_>) -> bool {
    let Ok(inside) = manifest.strip_prefix(cargo_home.join("git").join("checkouts")) else {
        return false;
    };
    let plain = inside
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    let mut parts = inside.components().map(Component::as_os_str);
    let repo = parts.next().and_then(|part| part.to_str());
    let id = parts.next().and_then(|part| part.to_str());
    plain
        && repo.is_some_and(|repo| repo.starts_with(BASE_CHECKOUT_PREFIX))
        && id.is_some_and(|id| id.len() >= MIN_CHECKOUT_ID && commit.0.starts_with(id))
}

/// What the check has seen so far.
#[derive(Debug, Default)]
struct Report {
    manifests: usize,
    /// Every `base/base` dependency seen, with the manifest that declares it.
    dependencies: Vec<(String, BaseDependency)>,
    /// Names of the lockfile packages resolved from `base/base`.
    locked_names: BTreeSet<String>,
    locked: usize,
    /// Packages `cargo metadata` resolved from `base/base`, when it ran.
    resolved: Option<usize>,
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

    /// Records a Cargo config file's `[patch]` tables and `[source]` replacements of `base/base`.
    fn config(&mut self, path: &str, table: &Table) {
        self.patches(path, table);
        self.drift.extend(
            base_source_replacements(table).map(|name| Drift::SourceReplacement {
                file: String::from(path),
                key: format!("source.\"{name}\""),
            }),
        );
    }

    /// Records the lockfile's packages resolved from `base/base`.
    fn lock(&mut self, lock: &Table, commit: CommitId<'_>) {
        for (name, label, source) in locked_base_packages(lock) {
            self.locked = self.locked.saturating_add(1);
            self.locked_names.insert(String::from(name));
            if source.resolved() != Some(commit.0) {
                self.drift.push(Drift::Locked {
                    package: label,
                    resolved: String::from(source.resolved().unwrap_or("no commit")),
                });
            } else if !source.requests(commit) {
                self.drift.push(Drift::LockedRequest {
                    package: label,
                    request: String::from(source.request.unwrap_or("no ref")),
                });
            }
        }
    }

    /// Records what `cargo metadata` resolved.
    fn resolved(&mut self, resolved: &Resolved, commit: CommitId<'_>) {
        self.resolved = Some(resolved.packages.len());
        for package in &resolved.packages {
            if !BaseSource::parse(&package.source).is_some_and(|source| source.pins(commit)) {
                self.drift.push(Drift::Resolved {
                    package: package.label.clone(),
                    source: package.source.clone(),
                });
            }
            if !in_cargo_checkout(&package.manifest_path, &resolved.cargo_home, commit) {
                self.drift.push(Drift::Replaced {
                    package: package.label.clone(),
                    manifest: package.manifest_path.display().to_string(),
                });
            }
        }
        for request in &resolved.requests {
            if !BaseSource::parse(&request.source).is_some_and(|source| source.requests(commit)) {
                self.drift.push(Drift::Requested {
                    member: request.member.clone(),
                    dependency: request.dependency.clone(),
                    source: request.source.clone(),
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
        let resolved = self.resolved.map_or_else(String::new, |count| {
            format!("; Cargo builds {count} base/base packages from its checkout of it")
        });
        Ok(format!(
            "check-base-rev PASS: {} base/base dependencies in {} manifests and {} locked packages \
             pin {commit}, the BASE_NODE_COMMIT of {INSTALL_SCRIPT}{resolved}",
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

/// The `[source.<name>]` tables of a Cargo config file that replace a `base/base` source: a
/// `replace-with` in a table whose name (a source id such as `git+https://…?rev=…`, as
/// `cargo vendor` writes it) or whose `git` field names `base/base`.
fn base_source_replacements(table: &Table) -> impl Iterator<Item = &str> {
    table
        .get("source")
        .and_then(Value::as_table)
        .into_iter()
        .flatten()
        .filter(|(name, definition)| {
            definition.as_table().is_some_and(|definition| {
                definition.contains_key("replace-with")
                    && (names_base_source(name)
                        || string_at(definition, "git").is_some_and(is_base_repo))
            })
        })
        .map(|(name, _)| name.as_str())
}

/// Whether a `[source]` table name is a source id of `base/base`.
fn names_base_source(name: &str) -> bool {
    let locator = name.strip_prefix("git+").unwrap_or(name);
    let url = locator.split(['?', '#']).next().unwrap_or(locator);
    is_base_repo(url)
}

/// Every lockfile package resolved from `base/base`, as (name, `name version`, source).
fn locked_base_packages(lock: &Table) -> Vec<(&str, String, BaseSource<'_>)> {
    lock.get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .filter_map(|package| {
            let source = BaseSource::parse(string_at(package, "source")?)?;
            let name = string_at(package, "name")?;
            Some((name, package_label(package), source))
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
fn read_optional(path: &Path, shown: &str) -> Result<Option<String>, BaseRevError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(BaseRevError::Read {
            path: String::from(shown),
            source,
        }),
    }
}

fn read(path: &Path, shown: &str) -> Result<String, BaseRevError> {
    fs::read_to_string(path).map_err(|source| BaseRevError::Read {
        path: String::from(shown),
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
    parse_toml(path, &read(&workspace_root.join(path), path)?)
}

/// `path` relative to `root` when it lies inside it, else in full.
fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// Runs the check on the workspace at `workspace_root`: the files, then what Cargo resolves.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    check_resolved_workspace(workspace_root).map_err(|err| err.to_string())
}

fn check_resolved_workspace(workspace_root: &Path) -> Result<String, BaseRevError> {
    let root = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let cargo_home = cargo_home()?;
    let resolved = Resolved::from_metadata(&cargo_metadata(&root)?, cargo_home)?;
    let configs = configs_in_scope(&root, &resolved.cargo_home);
    check(&root, Some(&resolved), &configs)
}

/// Cargo's home as Cargo finds it: `$CARGO_HOME` (relative to the working directory), else
/// `$HOME/.cargo`.
fn cargo_home() -> Result<PathBuf, BaseRevError> {
    let non_empty = |key| env::var_os(key).filter(|value: &OsString| !value.is_empty());
    if let Some(home) = non_empty("CARGO_HOME").map(PathBuf::from) {
        return Ok(if home.is_absolute() {
            home
        } else {
            env::current_dir()
                .map_err(|_| BaseRevError::NoCargoHome)?
                .join(home)
        });
    }
    non_empty("HOME")
        .map(|home| PathBuf::from(home).join(".cargo"))
        .ok_or(BaseRevError::NoCargoHome)
}

/// `cargo metadata --locked --format-version 1` of the workspace, run with the Cargo that runs
/// `xtask` (`$CARGO`).
fn cargo_metadata(root: &Path) -> Result<Json, BaseRevError> {
    let cargo = env::var_os("CARGO")
        .filter(|cargo| !cargo.is_empty())
        .unwrap_or_else(|| OsString::from("cargo"));
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(root.join(ROOT_MANIFEST))
        .current_dir(root)
        .output()
        .map_err(|err| BaseRevError::Metadata(format!("cannot run cargo: {err}")))?;
    if !output.status.success() {
        return Err(BaseRevError::Metadata(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|err| BaseRevError::Metadata(format!("unreadable JSON: {err}")))
}

/// Every Cargo config file Cargo reads for a build in `root`: `.cargo/config{,.toml}` in `root`
/// and each ancestor, and `config{,.toml}` in `cargo_home`.
fn configs_in_scope(root: &Path, cargo_home: &Path) -> Vec<PathBuf> {
    let mut configs: Vec<PathBuf> = root
        .ancestors()
        .flat_map(|dir| CARGO_CONFIGS.map(|config| dir.join(config)))
        .collect();
    for config in CARGO_HOME_CONFIGS.map(|config| cargo_home.join(config)) {
        if !configs.contains(&config) {
            configs.push(config);
        }
    }
    configs
}

/// The file checks on `workspace_root` and its own Cargo configs, without `cargo metadata`.
#[cfg(test)]
fn check_workspace(workspace_root: &Path) -> Result<String, BaseRevError> {
    let configs = CARGO_CONFIGS.map(|config| workspace_root.join(config));
    check(workspace_root, None, &configs)
}

/// The check on `workspace_root` with the Cargo configs `configs` and, when given, what Cargo
/// resolved.
fn check(
    workspace_root: &Path,
    resolved: Option<&Resolved>,
    configs: &[PathBuf],
) -> Result<String, BaseRevError> {
    let script = read(&workspace_root.join(INSTALL_SCRIPT), INSTALL_SCRIPT)?;
    let commit = node_commit(&script).map_err(BaseRevError::NodeCommit)?;
    let root_manifest = parse(workspace_root, ROOT_MANIFEST)?;
    let mut report = Report::default();
    report.manifest(ROOT_MANIFEST, &root_manifest, commit);
    let root_manifest_path = workspace_root.join(ROOT_MANIFEST);
    let mut seen =
        BTreeSet::from([fs::canonicalize(&root_manifest_path).unwrap_or(root_manifest_path)]);
    for member in members(&root_manifest)? {
        let path = format!("{}/{ROOT_MANIFEST}", member.trim_end_matches('/'));
        let full = workspace_root.join(&path);
        let canonical = fs::canonicalize(&full).unwrap_or(full);
        if seen.insert(canonical) {
            report.manifest(&path, &parse(workspace_root, &path)?, commit);
        }
    }
    for member in resolved.iter().flat_map(|resolved| &resolved.members) {
        let canonical = fs::canonicalize(member).unwrap_or_else(|_| member.clone());
        if seen.insert(canonical) {
            let path = shown(workspace_root, member);
            report.manifest(&path, &parse_toml(&path, &read(member, &path)?)?, commit);
        }
    }
    for config in configs {
        let path = shown(workspace_root, config);
        if let Some(text) = read_optional(config, &path)? {
            report.config(&path, &parse_toml(&path, &text)?);
        }
    }
    report.lock(&parse(workspace_root, LOCKFILE)?, commit);
    if let Some(resolved) = resolved {
        report.resolved(resolved, commit);
    }
    report.verdict(commit)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use std::path::Path;

    use serde_json::{Value as Json, json};

    use super::{
        BaseRevError, CommitId, Drift, GitRef, NODE_COMMIT_VAR, PinError, Resolved, check,
        check_resolved_workspace, check_workspace, configs_in_scope, in_cargo_checkout,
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

    fn malformed(line: &str) -> PinError {
        PinError::Malformed {
            var: NODE_COMMIT_VAR,
            line: String::from(line),
        }
    }

    #[test]
    fn base_rev_reads_node_commit_from_install_script() {
        assert_eq!(node_commit(&install_script(PINNED)), Ok(CommitId(PINNED)));
        for line in [
            format!("BASE_NODE_COMMIT={PINNED}"),
            format!("BASE_NODE_COMMIT={PINNED} # one space"),
            format!("BASE_NODE_COMMIT={PINNED}\t# tab"),
            format!("BASE_NODE_COMMIT={PINNED}  "),
        ] {
            assert_eq!(node_commit(&line), Ok(CommitId(PINNED)), "{line:?}");
        }
    }

    #[test]
    fn base_rev_refuses_a_missing_repeated_or_malformed_node_commit() {
        assert_eq!(
            node_commit("VERSION=v1.5.1\n# BASE_NODE_COMMIT=abc\n"),
            Err(PinError::Missing(NODE_COMMIT_VAR))
        );
        assert_eq!(
            node_commit(&format!("export BASE_NODE_COMMIT={PINNED}\n")),
            Err(PinError::Missing(NODE_COMMIT_VAR)),
            "the watch reads only a plain assignment"
        );
        let twice = format!("BASE_NODE_COMMIT={PINNED}\n  BASE_NODE_COMMIT={OTHER}\n");
        assert_eq!(
            node_commit(&twice),
            Err(PinError::Repeated(NODE_COMMIT_VAR))
        );
        let upper = PINNED.replace('1', "A");
        let long = format!("{PINNED}0");
        // None of these assigns exactly the commit in Bash.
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
                Err(malformed(&line)),
                "{line:?} is not a Bash assignment of the commit alone"
            );
        }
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
    fn base_rev_pin_grammar_is_bash_s() {
        // Bash ends the assignment word only at a space or tab; anything else joins the value.
        for line in [
            format!("BASE_NODE_COMMIT={PINNED}#comment"),
            format!("BASE_NODE_COMMIT={PINNED}\r"),
            format!("BASE_NODE_COMMIT={PINNED}\x0b"),
            format!("BASE_NODE_COMMIT={PINNED}\x0c# form feed"),
            format!("BASE_NODE_COMMIT={PINNED} echo hi"),
            format!("BASE_NODE_COMMIT={PINNED}\t; echo hi"),
        ] {
            assert_eq!(
                node_commit(&line),
                Err(malformed(&line)),
                "{line:?}: Bash would assign more than the commit"
            );
        }
    }

    #[test]
    fn base_rev_pin_grammar_keeps_a_crlf_line_ending_in_the_value() {
        // Bash splits lines at `\n` only, so a CRLF script assigns `<sha>\r`.
        let line = format!("BASE_NODE_COMMIT={PINNED}\r");
        assert_eq!(
            node_commit(&format!("#!/bin/bash\r\n{line}\nVERSION=v1.5.1\r\n")),
            Err(malformed(&line)),
            "a CRLF line assigns more than the commit"
        );
    }

    #[test]
    fn base_rev_fails_on_an_abbreviated_rev_in_the_lock() {
        let ws = pinned_workspace();
        let lock = lockfile(PINNED).replace(&format!("?rev={PINNED}#"), "?rev=1111111#");
        ws.write("Cargo.lock", &lock);
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            ["base-common-chains 0.0.0", "base-common-evm 0.0.0"].map(|package| {
                Drift::LockedRequest {
                    package: String::from(package),
                    request: String::from("rev=1111111"),
                }
            }),
            "a lock entry that requested an abbreviated rev is drift"
        );
    }

    #[test]
    fn base_rev_reads_dot_segments_in_a_repository_url() {
        for url in [
            "https://github.com/base/./base",
            "https://github.com/base/x/../base",
            "https://github.com/./base/base.git",
            "https://github.com/base/%2e/base",
            "git@github.com:base/./base.git",
        ] {
            assert!(is_base_repo(url), "{url}");
        }
        assert!(
            !is_base_repo("https://github.com/base/base/.."),
            "`..` leaves the repo"
        );
    }

    #[test]
    fn base_rev_fails_on_a_vendored_source_replacement_in_the_cargo_config() {
        let ws = pinned_workspace();
        ws.write(
            ".cargo/config.toml",
            &format!(
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
                 [source.\"git+https://github.com/base/base?rev={PINNED}\"]\n\
                 git = \"https://github.com/base/base\"\n\
                 rev = \"{PINNED}\"\n\
                 replace-with = \"vendored-sources\"\n\n\
                 [source.vendored-sources]\ndirectory = \"vendor\"\n"
            ),
        );
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [Drift::SourceReplacement {
                file: String::from(".cargo/config.toml"),
                key: format!("source.\"git+https://github.com/base/base?rev={PINNED}\""),
            }],
            "cargo vendor keeps Cargo.lock identical; the replacement itself is drift"
        );
    }

    // ------------------------------------------------------------ what Cargo resolves

    /// A fake Cargo home; only paths under it are compared, nothing is read from it.
    const CARGO_HOME: &str = "/cargo-home";

    /// The manifest Cargo builds `crate_dir` of `base/base` from, in its checkout of `id`.
    fn checkout_manifest(id: &str, crate_dir: &str) -> String {
        format!(
            "{CARGO_HOME}/git/checkouts/base-802e34d283bf5a58/{id}/crates/{crate_dir}/Cargo.toml"
        )
    }

    /// The source id `cargo metadata` prints for a package resolved from `base/base`.
    fn resolved_source(request: &str, resolved: &str) -> String {
        format!("git+https://github.com/base/base?rev={request}#{resolved}")
    }

    /// One `packages` entry of `cargo metadata`.
    fn package(
        id: &str,
        name: &str,
        source: Option<&str>,
        manifest: &str,
        deps: &[(&str, &str)],
    ) -> Json {
        let dependencies: Vec<Json> = deps
            .iter()
            .map(|(dep, source)| json!({ "name": dep, "source": source, "kind": null }))
            .collect();
        json!({
            "id": id,
            "name": name,
            "version": "0.0.0",
            "source": source,
            "manifest_path": manifest,
            "dependencies": dependencies,
        })
    }

    /// `cargo metadata` for [`pinned_workspace`] at `root`: the member `sim` and both base
    /// crates, built from `evm_manifest` and the checkout of [`PINNED`].
    fn metadata(root: &Path, evm_source: &str, evm_manifest: &str, extra: Vec<Json>) -> Json {
        let request = format!("git+https://github.com/base/base?rev={PINNED}");
        let member = root.join("crates/sim/Cargo.toml");
        let mut packages = vec![
            package(
                "path+file:///ws/crates/sim#0.1.0",
                "sim",
                None,
                &member.to_string_lossy(),
                &[
                    ("base-common-evm", &request),
                    ("base-common-chains", &request),
                ],
            ),
            package(
                "chains-id",
                "base-common-chains",
                Some(&resolved_source(PINNED, PINNED)),
                &checkout_manifest(&PINNED[..7], "common/chains"),
                &[],
            ),
            package(
                "evm-id",
                "base-common-evm",
                Some(evm_source),
                evm_manifest,
                &[],
            ),
        ];
        let mut members = vec![json!("path+file:///ws/crates/sim#0.1.0")];
        for entry in extra {
            if let Some(id) = entry.get("id").cloned() {
                members.push(id);
            }
            packages.push(entry);
        }
        json!({ "packages": packages, "workspace_members": members })
    }

    fn resolved(metadata: &Json) -> Resolved {
        Resolved::from_metadata(metadata, PathBuf::from(CARGO_HOME)).expect("fixture metadata")
    }

    fn check_resolved(root: &Path, metadata: &Json) -> Result<String, BaseRevError> {
        let configs = [root.join(".cargo/config.toml")];
        check(root, Some(&resolved(metadata)), &configs)
    }

    #[test]
    fn base_rev_passes_when_cargo_builds_the_pinned_checkout() {
        let ws = pinned_workspace();
        let meta = metadata(
            ws.root(),
            &resolved_source(PINNED, PINNED),
            &checkout_manifest(&PINNED[..7], "common/evm"),
            Vec::new(),
        );
        let summary = check_resolved(ws.root(), &meta).expect("Cargo builds the pinned checkout");
        assert!(
            summary.contains("Cargo builds 2 base/base packages from its checkout"),
            "{summary}"
        );
    }

    #[test]
    fn base_rev_fails_when_cargo_builds_a_vendored_copy() {
        // `cargo vendor` plus its source replacement: Cargo.lock and the source id stay the
        // same, only the manifest Cargo builds moves (probed with cargo 1.100).
        let ws = pinned_workspace();
        let vendored = ws.root().join("vendor/base-common-evm/Cargo.toml");
        let meta = metadata(
            ws.root(),
            &resolved_source(PINNED, PINNED),
            &vendored.to_string_lossy(),
            Vec::new(),
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [Drift::Replaced {
                package: String::from("base-common-evm 0.0.0"),
                manifest: vendored.display().to_string(),
            }]
        );
    }

    #[test]
    fn base_rev_fails_when_cargo_resolves_another_source() {
        let ws = pinned_workspace();
        let source = resolved_source(OTHER, OTHER);
        let meta = metadata(
            ws.root(),
            &source,
            &checkout_manifest(&OTHER[..7], "common/evm"),
            Vec::new(),
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::Resolved {
                    package: String::from("base-common-evm 0.0.0"),
                    source,
                },
                Drift::Replaced {
                    package: String::from("base-common-evm 0.0.0"),
                    manifest: checkout_manifest(&OTHER[..7], "common/evm"),
                },
            ]
        );
    }

    #[test]
    fn base_rev_checks_an_implicit_path_member() {
        // A path dependency inside the workspace is a member although `members` omits it; its
        // abbreviated rev and dot-segment URL resolve to the pinned commit, so only the request
        // shows the drift (the shape of the probe in the PR-03 review).
        let ws = pinned_workspace();
        ws.write(
            "crates/imp/Cargo.toml",
            "[package]\nname = \"imp\"\n\n[dependencies]\n\
             base-common-chains = { git = \"https://github.com/base/./base\", rev = \"1111111\" }\n",
        );
        let abbreviated = String::from("git+https://github.com/base/base?rev=1111111");
        let implicit = package(
            "path+file:///ws/crates/imp#0.1.0",
            "imp",
            None,
            &ws.root().join("crates/imp/Cargo.toml").to_string_lossy(),
            &[("base-common-chains", &abbreviated)],
        );
        let meta = metadata(
            ws.root(),
            &resolved_source(PINNED, PINNED),
            &checkout_manifest(&PINNED[..7], "common/evm"),
            vec![implicit],
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::Dependency {
                    manifest: String::from("crates/imp/Cargo.toml"),
                    key: String::from("dependencies.base-common-chains"),
                    found: GitRef::Rev(String::from("1111111")),
                },
                Drift::Requested {
                    member: String::from("imp"),
                    dependency: String::from("base-common-chains"),
                    source: abbreviated,
                },
            ]
        );
    }

    #[test]
    fn base_rev_locates_cargo_s_checkout_of_the_commit() {
        let commit = CommitId(PINNED);
        let home = Path::new(CARGO_HOME);
        for id in [&PINNED[..7], &PINNED[..8], PINNED] {
            let manifest = checkout_manifest(id, "common/evm");
            assert!(
                in_cargo_checkout(Path::new(&manifest), home, commit),
                "{manifest}"
            );
        }
        for manifest in [
            checkout_manifest(&PINNED[..6], "common/evm"),
            checkout_manifest(&OTHER[..7], "common/evm"),
            format!(
                "{CARGO_HOME}/git/checkouts/basex/{}/Cargo.toml",
                &PINNED[..7]
            ),
            format!(
                "{CARGO_HOME}/git/checkouts/base-1/{}/../x/Cargo.toml",
                &PINNED[..7]
            ),
            format!("{CARGO_HOME}/git/db/base-1/{}/Cargo.toml", &PINNED[..7]),
            String::from("/elsewhere/vendor/base-common-evm/Cargo.toml"),
        ] {
            assert!(
                !in_cargo_checkout(Path::new(&manifest), home, commit),
                "{manifest}"
            );
        }
    }

    #[test]
    fn base_rev_reads_every_cargo_config_in_scope() {
        let configs = configs_in_scope(Path::new("/a/ws"), Path::new("/a/.cargo"));
        for expected in [
            "/a/ws/.cargo/config.toml",
            "/a/ws/.cargo/config",
            "/a/.cargo/config.toml",
            "/a/.cargo/config",
            "/.cargo/config.toml",
        ] {
            assert!(
                configs.iter().any(|config| config == Path::new(expected)),
                "{expected} is in scope: {configs:?}"
            );
        }
        let distinct: std::collections::BTreeSet<_> = configs.iter().collect();
        assert_eq!(distinct.len(), configs.len(), "no config is read twice");
    }

    #[test]
    fn base_rev_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = check_resolved_workspace(root);
        assert!(summary.is_ok(), "check-base-rev failed: {summary:?}");
        let summary = summary.unwrap_or_default();
        assert!(
            summary.contains("Cargo builds"),
            "the workspace check runs cargo metadata: {summary}"
        );
    }
}
