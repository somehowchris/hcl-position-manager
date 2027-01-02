//! `xtask check-base-rev`: `hpm-sim` and base-anvil run one `base/base` commit (design §5.9, D4).
//!
//! `hpm-sim` executes Base blocks with `base-common-{evm,chains}`, git dependencies on `base/base`.
//! The fork proofs run base-anvil, whose precompiles are compiled from `base/base` at the commit
//! that `BASE_NODE_COMMIT` names in `scripts/base-anvil/install.sh`. If the two drift apart, a fork
//! proof compares `hpm-sim` with a node that runs other Base rules, and its parity proves nothing.
//!
//! The check reads `BASE_NODE_COMMIT`, then what Cargo resolves (`cargo metadata --locked`), and
//! finds Cargo's own checkout of that commit: the one directory under `$CARGO_HOME/git/checkouts`
//! that every package resolved from exactly `git+https://github.com/base/base?rev=<C>#<C>` is
//! built from. That checkout must be at the commit with no local change, and its manifests name
//! the packages of the pinned tree. Then, by **name** rather than by source spelling:
//!
//! - every package Cargo resolves under one of those names has exactly the pinned source and is
//!   built from the checkout. A `[patch]` under any key spelling, a `[replace]`, a `paths`
//!   override, a vendored source replacement, or a GitHub alias of the repository (such as the
//!   renamed `base/node-reth`) moves a package off it, and that is drift;
//! - every `Cargo.lock` entry under one of those names was locked from exactly that source, has no
//!   `replace`, and is a package Cargo builds from the checkout (a `paths` override leaves the lock
//!   unchanged and shows only here);
//! - every workspace member's dependency whose crate name is one of those names resolves to a
//!   pinned package, so a fork renamed into place (`base-common-evm = { package = "x", … }`) is
//!   drift too;
//! - every dependency in the root `Cargo.toml` and in each member's manifest (the members Cargo
//!   resolves, implicit path members included) that names one of those packages, by key or by
//!   `package`, is a `base/base` git dependency pinning `rev` to the full commit, in any
//!   dependency table and under any URL spelling Cargo reads as `base/base`;
//! - no manifest has a `[replace]` table or a `[patch]` table for `base/base` (any spelling) or for
//!   one of those packages, and no Cargo config file Cargo reads for this workspace
//!   (`.cargo/config{,.toml}` in the root and its ancestors, in `$CARGO_HOME`, and every file they
//!   `include`) has such a `[patch]`, a `[source]` replacement of `base/base`, or `paths`;
//! - every `Cargo.lock` package resolved from `base/base` resolved to the commit from the request
//!   `rev = <the full commit>`, and every `base/base` dependency has such a package.
//!
//! At least one `base/base` dependency and one pinned package must exist, so the check cannot
//! pass on an empty tree or a full swap. Re-pin both sides together: the `rev`s in `Cargo.toml`
//! and `BASE_NODE_COMMIT` with the base-anvil release built from it.
//!
//! `BASE_NODE_COMMIT` is read with Bash's own word rule ([`pin_assignment`]); the daily
//! `base-upgrade-watch.yml` reads it through `xtask base-watch pins`, the same parser, and holds
//! base-anvil's lock, manifest and Cargo config to the names of the same checkout
//! ([`pinned_checkout`], [`overrides_in`]).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
#[cfg(test)]
use serde_json::Value as Json;
use toml::{Table, Value};
use url::Url;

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
/// `[patch]` table, a `[source]` replacement, `paths` or `include`.
const CARGO_CONFIGS: [&str; 2] = [".cargo/config.toml", ".cargo/config"];

/// The Cargo configuration files of `$CARGO_HOME`.
const CARGO_HOME_CONFIGS: [&str; 2] = ["config.toml", "config"];

/// How deep Cargo config files may `include` one another before the check refuses them.
const MAX_INCLUDE_DEPTH: usize = 8;

/// The `base/base` repository as [`normalised_repo`] spells every URL of it.
const BASE_REPO: &str = "github.com/base/base";

/// Hex digits in a full git commit id.
const COMMIT_HEX_DIGITS: usize = 40;

/// The shortest name Cargo gives the checkout directory of a commit (git's default
/// abbreviation; longer when the short id is ambiguous in Cargo's git database).
const MIN_CHECKOUT_ID: usize = 7;

/// The prefix of Cargo's checkout directory for `base/base` (`<repo name>-<url hash>`).
const BASE_CHECKOUT_PREFIX: &str = "base-";

/// Hex digits of the URL hash in the name of Cargo's checkout directory.
const CHECKOUT_HASH_DIGITS: usize = 16;

/// The one untracked file Cargo leaves in a checkout it completed.
const CHECKOUT_MARKER_STATUS: &str = "?? .cargo-ok";

/// The keys of Cargo's dependency tables (Cargo also reads the underscore spellings).
const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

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

    /// The source id Cargo gives a package resolved from `base/base` at this commit, requested
    /// as `rev = <this commit>` from the canonical URL.
    fn pinned_source(self) -> String {
        format!("git+https://{BASE_REPO}?rev={0}#{0}", self.0)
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
    /// Another line names the variable other than as `$VAR` or `${VAR}`, so it may change the
    /// value Bash ends up with (`export VAR=…`, `VAR+=…`, `read VAR`, `printf -v VAR`, …).
    Touched {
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
            Self::Touched { var, line } => write!(
                f,
                "{INSTALL_SCRIPT}: `{line}` names {var} outside its one assignment; elsewhere \
                 only `${var}` and `${{{var}}}` may, so no other command can change its value"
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
///
/// Outside full-line comments, every other mention of `var` must be the expansion `$var` or
/// `${var}` ([`only_expanded`]); any other one (`export var=…`, `var+=…`, `true; var=…`,
/// `read var`, `printf -v var`, `eval`, …) is `Touched`, because it could give the variable
/// another value than the line this parser reads.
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
    let commit = line
        .strip_prefix(var)
        .and_then(|rest| rest.strip_prefix('='))
        .and_then(|value| value.split_at_checked(COMMIT_HEX_DIGITS))
        .filter(|(_, rest)| only_a_comment_follows(rest))
        .and_then(|(commit, _)| CommitId::parse(commit))
        .ok_or_else(|| PinError::Malformed {
            var,
            line: String::from(line),
        })?;
    let touched = script
        .split('\n')
        .filter(|other| !other.trim_start().starts_with('#'))
        .find(|other| {
            // The assignment's own name is at column 0; its comment may mention anything.
            let checked = if *other == line {
                other
                    .get(
                        var.len()
                            .saturating_add(1)
                            .saturating_add(COMMIT_HEX_DIGITS)..,
                    )
                    .map_or("", |rest| {
                        rest.split_once('#').map_or(rest, |(code, _)| code)
                    })
            } else {
                other
            };
            !only_expanded(checked, var)
        });
    touched.map_or(Ok(commit), |other| {
        Err(PinError::Touched {
            var,
            line: String::from(other),
        })
    })
}

/// Whether every mention of the shell variable `var` in `line` (as a whole word) is the
/// expansion `$var` or `${var}`.
fn only_expanded(line: &str, var: &str) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    line.match_indices(var).all(|(at, _)| {
        let before = line.get(..at).unwrap_or_default();
        let after = line.get(at.saturating_add(var.len())..).unwrap_or_default();
        let whole_word = !before.bytes().next_back().is_some_and(word)
            && !after.bytes().next().is_some_and(word);
        !whole_word || (before.ends_with("${") && after.starts_with('}')) || before.ends_with('$')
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

/// A git URL reduced to `host/owner/repo`, lowercase, read the way Cargo's URL parser reads it:
/// any scheme, `https:host/…` and `https:///host/…`, `\` as `/`, tabs, newlines and surrounding
/// blanks dropped, an IDNA or percent-encoded host decoded, and dot segments (`.`, `..`, `%2e`)
/// resolved. Also dropped: a `user@` part, a port, a `www.` prefix, the host's trailing dot,
/// empty path segments, percent-encoding in the path, `.git` and a trailing `/`. The scp form
/// `user@host:owner/repo` is read too.
///
/// GitHub serves several of these spellings as one repository although Cargo treats some of them
/// as distinct sources; reading them all as `base/base` only makes the check refuse more. An
/// alias GitHub keeps for a renamed repository (`base/node-reth`) cannot be recognised from the
/// URL at all, which is why the check binds packages by name.
fn normalised_repo(url: &str) -> String {
    let trimmed = url.trim();
    Url::parse(trimmed)
        .ok()
        .and_then(|parsed| {
            let segments: Vec<String> = parsed
                .path_segments()
                .into_iter()
                .flatten()
                .map(percent_decoded)
                .collect();
            parsed.host_str().map(|host| repo_key(host, &segments))
        })
        .unwrap_or_else(|| scp_repo(trimmed))
}

/// [`normalised_repo`] of a URL the URL parser cannot place a host in, such as the scp form
/// `git@github.com:base/base.git`.
fn scp_repo(url: &str) -> String {
    let (location, scp_form) = url
        .split_once("://")
        .map_or((url, true), |(_, rest)| (rest, false));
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
    let segments: Vec<String> = without_dot_segments(&path.to_ascii_lowercase())
        .split('/')
        .map(percent_decoded)
        .collect();
    repo_key(host, &segments)
}

/// `host/owner/repo` from a host and decoded path segments (see [`normalised_repo`]).
fn repo_key(host: &str, segments: &[String]) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let mut path: Vec<String> = segments
        .iter()
        .map(|segment| segment.to_lowercase())
        .filter(|segment| !segment.is_empty())
        .collect();
    if let Some(last) = path.last_mut()
        && let Some(stem) = last.strip_suffix(".git")
    {
        *last = String::from(stem);
    }
    format!("{host}/{}", path.join("/"))
}

/// `segment` with its `%XX` escapes decoded (lossily, as UTF-8).
fn percent_decoded(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escaped = (byte == b'%')
            .then(|| segment.get(at.saturating_add(1)..at.saturating_add(3)))
            .flatten()
            .filter(|hex| hex.bytes().all(|digit| digit.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(value) = escaped {
            decoded.push(value);
            at = at.saturating_add(3);
        } else {
            decoded.push(byte);
            at = at.saturating_add(1);
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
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

/// Returns `Some(true)` if `authority` is a clean ASCII GitHub host (optional `user@`, valid
/// `:port`, optional `www.` and trailing `.`, no punycode), `Some(false)` if it is cleanly
/// another host, or `None` to defer to [`normalised_repo`].
fn is_github_authority_fast(authority: &str) -> Option<bool> {
    let host_port = match authority.rsplit_once('@') {
        Some((user, hp)) => {
            if user.is_empty()
                || !user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            hp
        }
        None => authority,
    };
    let host_raw = match host_port.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
            h
        }
        None => host_port,
    };
    if host_raw.is_empty()
        || !host_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || host_raw.contains("..")
        || host_raw.split('.').any(|label| {
            label
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        })
    {
        return None;
    }
    let host = host_raw.strip_suffix('.').unwrap_or(host_raw);
    let host = if host
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("www."))
    {
        host.get(4..).unwrap_or(host)
    } else {
        host
    };
    Some(host.eq_ignore_ascii_case("github.com"))
}

/// Zero-allocation single-pass fast path for clean ASCII URLs in standard `scheme://host/path`
/// form with no escapes, backslashes, whitespace, queries, fragments, punycode, or dot segments.
/// Returns `None` whenever anything non-trivial is present so [`normalised_repo`] handles it.
#[inline]
fn is_base_repo_ascii_fast(url: &str) -> Option<bool> {
    // Fast path for the canonical `https://github.com/<owner>/<repo>` prefix (~99% of URLs).
    if let Some((prefix, path)) = url.split_at_checked(19)
        && prefix.eq_ignore_ascii_case("https://github.com/")
    {
        if path
            .bytes()
            .any(|b| !b.is_ascii() || b <= b' ' || matches!(b, b'%' | b'\\' | b'?' | b'#'))
        {
            return None;
        }
        return is_base_path_fast(path);
    }
    is_base_repo_ascii_general(url)
}

/// Checks whether a clean ASCII path (already verified free of `%`, `\`, `?`, `#`, whitespace,
/// and non-ASCII) reduces to `base/base` or `base/base.git` without `.` or `..` segments.
#[inline]
fn is_base_path_fast(path: &str) -> Option<bool> {
    let (mut seg1, mut seg2, mut extra) = (None, None, false);
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        if seg1.is_none() {
            seg1 = Some(seg);
        } else if seg2.is_none() {
            seg2 = Some(seg);
        } else {
            extra = true;
        }
    }
    if extra {
        return Some(false);
    }
    let (Some(owner), Some(repo)) = (seg1, seg2) else {
        return Some(false);
    };
    Some(
        owner.eq_ignore_ascii_case("base")
            && (repo.eq_ignore_ascii_case("base") || repo.eq_ignore_ascii_case("base.git")),
    )
}

fn is_base_repo_ascii_general(url: &str) -> Option<bool> {
    let bytes = url.as_bytes();
    if bytes.is_empty() {
        return Some(false);
    }
    let scheme_end = bytes.iter().position(|&b| b == b':')?;
    let scheme = url.get(..scheme_end)?;
    if !(scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("http")
        || scheme.eq_ignore_ascii_case("ssh")
        || scheme.eq_ignore_ascii_case("git"))
    {
        return None;
    }
    let rest = url
        .get(scheme_end.saturating_add(1)..)?
        .strip_prefix("//")?;
    if rest.starts_with('/') {
        return None;
    }
    let mut slash_pos = None;
    for (idx, &b) in rest.as_bytes().iter().enumerate() {
        if !b.is_ascii() || b <= b' ' || matches!(b, b'%' | b'\\' | b'?' | b'#') {
            return None;
        }
        if b == b'/' && slash_pos.is_none() {
            slash_pos = Some(idx);
        }
    }
    let Some(slash_idx) = slash_pos else {
        return Some(false);
    };
    if !is_github_authority_fast(rest.get(..slash_idx)?)? {
        return Some(false);
    }
    is_base_path_fast(rest.get(slash_idx.saturating_add(1)..)?)
}

/// Whether a git URL names `base/base` on GitHub, in any spelling [`normalised_repo`] reduces.
fn is_base_repo(url: &str) -> bool {
    is_base_repo_ascii_fast(url).unwrap_or_else(|| normalised_repo(url) == BASE_REPO)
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
    pub(crate) fn pins(&self, commit: CommitId<'_>) -> bool {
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
#[derive(Clone, Debug, PartialEq, Eq)]
enum Drift {
    /// A `base/base` git dependency that does not pin `rev` to the commit.
    Dependency {
        manifest: String,
        key: String,
        found: GitRef,
    },
    /// A dependency that names a package of the pinned tree (by key or `package`) but is not a
    /// `base/base` git dependency.
    Substitute {
        manifest: String,
        key: String,
        found: String,
    },
    /// A `[patch]` table, in a manifest or a Cargo config file, that replaces the `base/base`
    /// source or a package of the pinned tree.
    Patch { file: String, key: String },
    /// A `[replace]` entry in a manifest.
    Replace { file: String, key: String },
    /// A `[source]` table in a Cargo config file that replaces the `base/base` source (for
    /// example with the vendored copy `cargo vendor` writes).
    SourceReplacement { file: String, key: String },
    /// A `paths` override in a Cargo config file.
    PathsOverride { file: String },
    /// A locked package resolved from another `base/base` commit.
    Locked { package: String, resolved: String },
    /// A locked package resolved to the commit, but requested as something other than
    /// `rev = <the full commit>` (an abbreviated rev, a branch, a tag or no ref).
    LockedRequest { package: String, request: String },
    /// A locked package named like a package of the pinned tree, locked from another source.
    LockedSubstitute { package: String, source: String },
    /// A locked package with a `replace` (written for a `[replace]` entry).
    LockedReplace { package: String, replace: String },
    /// A package locked from the pinned source that Cargo does not build from its checkout.
    NotBuilt { package: String },
    /// A `base/base` dependency with no lockfile package resolved from `base/base`.
    Unlocked {
        manifest: String,
        key: String,
        package: String,
    },
    /// A package `cargo metadata` resolves from a `base/base` source other than the pinned one.
    Resolved { package: String, source: String },
    /// A package `cargo metadata` resolves from `base/base` but builds from a manifest outside
    /// Cargo's git checkout of the commit (used when the checkout itself cannot be found).
    Replaced { package: String, manifest: String },
    /// A package `cargo metadata` resolves under a name of the pinned tree (or from the pinned
    /// source) that does not come from Cargo's checkout of the commit.
    Substituted {
        package: String,
        source: String,
        manifest: String,
    },
    /// A workspace member's dependency whose crate name is a package of the pinned tree, but
    /// which resolves to another package.
    Edge {
        member: String,
        dependency: String,
        package: String,
    },
    /// A workspace member whose resolved dependency requests `base/base` other than as
    /// `rev = <the full commit>`.
    Requested {
        member: String,
        dependency: String,
        source: String,
    },
    /// Cargo's checkout of the commit is missing, ambiguous, at another commit or changed.
    Checkout { reason: String },
}

impl fmt::Display for Drift {
    #[expect(clippy::too_many_lines, reason = "one message per kind of drift")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dependency {
                manifest,
                key,
                found,
            } => write!(f, "{manifest}: `{key}` has {found}"),
            Self::Substitute {
                manifest,
                key,
                found,
            } => write!(
                f,
                "{manifest}: `{key}` names a package of the pinned base/base tree but takes it \
                 from {found}, not from base/base at the commit"
            ),
            Self::Patch { file, key } => {
                write!(
                    f,
                    "{file}: `{key}` replaces the base/base source or one of its packages"
                )
            }
            Self::Replace { file, key } => write!(
                f,
                "{file}: `replace.\"{key}\"` replaces a package; [replace] is not allowed while \
                 base/base is pinned"
            ),
            Self::SourceReplacement { file, key } => write!(
                f,
                "{file}: `{key}` replaces the base/base source (source replacement)"
            ),
            Self::PathsOverride { file } => write!(
                f,
                "{file}: `paths` overrides packages by path; it is not allowed while base/base is \
                 pinned"
            ),
            Self::Locked { package, resolved } => {
                write!(f, "{LOCKFILE}: `{package}` resolved to {resolved}")
            }
            Self::LockedRequest { package, request } => write!(
                f,
                "{LOCKFILE}: `{package}` was locked from the request `{request}`, not \
                 `rev=<the full commit>`"
            ),
            Self::LockedSubstitute { package, source } => write!(
                f,
                "{LOCKFILE}: `{package}` is a package of the pinned base/base tree but was locked \
                 from `{source}`"
            ),
            Self::LockedReplace { package, replace } => write!(
                f,
                "{LOCKFILE}: `{package}` is replaced by `{replace}` ([replace])"
            ),
            Self::NotBuilt { package } => write!(
                f,
                "{LOCKFILE}: `{package}` is locked from the commit, but Cargo does not build it \
                 from its checkout (a `paths` override or [replace] moved it)"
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
            Self::Substituted {
                package,
                source,
                manifest,
            } => write!(
                f,
                "cargo metadata: `{package}` is a package of the pinned base/base tree, but Cargo \
                 builds it from {manifest} (source `{source}`), not from its checkout of the \
                 commit"
            ),
            Self::Edge {
                member,
                dependency,
                package,
            } => write!(
                f,
                "cargo metadata: member `{member}` takes `{dependency}` from `{package}`, not from \
                 the pinned base/base package of that name"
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
            Self::Checkout { reason } => write!(f, "Cargo's checkout of the commit: {reason}"),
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
    /// A Cargo config file's `include` is not one the check can follow.
    Include { file: String, reason: String },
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
            Self::Include { file, reason } => write!(f, "{file}: {reason}"),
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

/// A package `cargo metadata` resolved.
#[derive(Debug)]
struct MetaPackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: PathBuf,
}

impl MetaPackage {
    /// `name version`.
    fn label(&self) -> String {
        format!("{} {}", self.name, self.version)
    }
}

/// A workspace member's resolved dependency on `base/base`.
#[derive(Debug)]
struct MemberRequest {
    member: String,
    dependency: String,
    source: String,
}

/// A workspace member's dependency edge, as `resolve.nodes` records it.
#[derive(Debug)]
struct MemberEdge {
    member: String,
    /// The crate name the member uses (`-` written `_`, a rename applied).
    crate_name: String,
    /// The package id it resolves to.
    package_id: String,
}

/// What Cargo resolved for the workspace (`cargo metadata --locked --format-version 1`).
#[derive(Debug)]
struct Resolved {
    /// Cargo's home; its `git/checkouts` holds the checkouts Cargo builds git packages from.
    cargo_home: PathBuf,
    /// Every workspace member's manifest, implicit path members included.
    members: Vec<PathBuf>,
    /// Every package in the resolved graph.
    packages: Vec<MetaPackage>,
    /// Every member dependency on a `base/base` source.
    requests: Vec<MemberRequest>,
    /// Every member dependency edge.
    edges: Vec<MemberEdge>,
}

/// Maximum worker threads spawned for parallel checkout tree scanning.
const MAX_IO_WORKERS: usize = 8;

struct RawMetadata<'a> {
    workspace_members: Option<Vec<Cow<'a, str>>>,
    packages: Option<Vec<RawMetaPackage<'a>>>,
    resolve: Option<RawMetaResolve<'a>>,
}

impl<'de> Deserialize<'de> for RawMetadata<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MetaVisitor;

        impl<'de> Visitor<'de> for MetaVisitor {
            type Value = RawMetadata<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("cargo metadata root object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut workspace_members: Option<Option<Vec<Cow<'de, str>>>> = None;
                let mut packages: Option<Option<Vec<RawMetaPackage<'de>>>> = None;
                let mut resolve: Option<Option<RawMetaResolve<'de>>> = None;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match key.as_ref() {
                        "workspace_members" => {
                            if workspace_members.is_some() {
                                return Err(de::Error::duplicate_field("workspace_members"));
                            }
                            workspace_members = Some(map.next_value()?);
                        }
                        "packages" => {
                            if packages.is_some() {
                                return Err(de::Error::duplicate_field("packages"));
                            }
                            packages = Some(map.next_value()?);
                        }
                        "resolve" => {
                            if resolve.is_some() {
                                return Err(de::Error::duplicate_field("resolve"));
                            }
                            let members_filter = workspace_members
                                .as_ref()
                                .and_then(Option::as_deref)
                                .map(|m| m.iter().map(Cow::as_ref).collect::<HashSet<&str>>());
                            resolve = Some(match members_filter.as_ref() {
                                Some(filter) => {
                                    map.next_value_seed(OptSeed(ResolveSeed(filter)))?
                                }
                                None => map.next_value()?,
                            });
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(RawMetadata {
                    workspace_members: workspace_members.flatten(),
                    packages: packages.flatten(),
                    resolve: resolve.flatten(),
                })
            }
        }

        deserializer.deserialize_map(MetaVisitor)
    }
}

struct OptSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("optional value")
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_some<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(d).map(Some)
    }
}

struct ResolveSeed<'f>(&'f HashSet<&'f str>);

impl<'de> DeserializeSeed<'de> for ResolveSeed<'_> {
    type Value = RawMetaResolve<'de>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ResolveSeed<'_> {
    type Value = RawMetaResolve<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("resolve object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut nodes: Option<Option<Vec<RawMetaNode<'de>>>> = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            if key.as_ref() == "nodes" {
                if nodes.is_some() {
                    return Err(de::Error::duplicate_field("nodes"));
                }
                nodes = Some(map.next_value_seed(OptSeed(NodesSeed(self.0)))?);
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(RawMetaResolve {
            nodes: nodes.flatten(),
        })
    }
}

struct NodesSeed<'f>(&'f HashSet<&'f str>);

impl<'de> DeserializeSeed<'de> for NodesSeed<'_> {
    type Value = Vec<RawMetaNode<'de>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for NodesSeed<'_> {
    type Value = Vec<RawMetaNode<'de>>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("resolve nodes array")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(self.0.len().saturating_add(1));
        while let Some(node) = seq.next_element_seed(NodeSeed(self.0))? {
            if node.id.as_deref().is_none_or(|id| self.0.contains(id)) {
                out.push(node);
            }
        }
        Ok(out)
    }
}

struct NodeSeed<'f>(&'f HashSet<&'f str>);

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = RawMetaNode<'de>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for NodeSeed<'_> {
    type Value = RawMetaNode<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("resolve node object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut id: Option<Option<Cow<'de, str>>> = None;
        let mut deps: Option<Option<Vec<RawMetaNodeDep<'de>>>> = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "id" => {
                    if id.is_some() {
                        return Err(de::Error::duplicate_field("id"));
                    }
                    id = Some(map.next_value()?);
                }
                "deps" => {
                    if deps.is_some() {
                        return Err(de::Error::duplicate_field("deps"));
                    }
                    if id
                        .as_ref()
                        .and_then(Option::as_deref)
                        .is_some_and(|node_id| !self.0.contains(node_id))
                    {
                        let _ = map.next_value::<IgnoredAny>()?;
                        deps = Some(None);
                    } else {
                        deps = Some(map.next_value()?);
                    }
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(RawMetaNode {
            id: id.flatten(),
            deps: deps.flatten(),
        })
    }
}

#[derive(Deserialize)]
struct RawMetaPackage<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    version: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    source: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    manifest_path: Option<Cow<'a, str>>,
    /// Filters `packages[].dependencies` during deserialization to retain only `base/base` git
    /// dependencies, avoiding allocations for the other ~99.8% of workspace/transitive deps.
    #[serde(borrow, default, deserialize_with = "deserialize_base_deps_only")]
    dependencies: Vec<RawMetaDependency<'a>>,
}

#[derive(Deserialize)]
struct RawMetaDependency<'a> {
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    source: Option<Cow<'a, str>>,
}

/// Streams a package's optional `dependencies` JSON array and retains only `base/base` entries.
fn deserialize_base_deps_only<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<RawMetaDependency<'de>>, D::Error> {
    struct BaseDepsVisitor;

    impl<'de> Visitor<'de> for BaseDepsVisitor {
        type Value = Vec<RawMetaDependency<'de>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("optional package dependencies array")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_some<D: de::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_seq(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut kept = Vec::new();
            while let Some(dep) = seq.next_element::<RawMetaDependency<'de>>()? {
                if dep
                    .source
                    .as_deref()
                    .is_some_and(|s| BaseSource::parse(s).is_some())
                {
                    kept.push(dep);
                }
            }
            Ok(kept)
        }
    }

    deserializer.deserialize_option(BaseDepsVisitor)
}

#[derive(Deserialize)]
struct RawMetaResolve<'a> {
    #[serde(borrow, default)]
    nodes: Option<Vec<RawMetaNode<'a>>>,
}

#[derive(Deserialize)]
struct RawMetaNode<'a> {
    #[serde(borrow, default)]
    id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    deps: Option<Vec<RawMetaNodeDep<'a>>>,
}

#[derive(Deserialize)]
struct RawMetaNodeDep<'a> {
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pkg: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct ParsedLockFile {
    #[serde(default)]
    package: Vec<LockPackage>,
}

/// Zero-copy `(start, end)` byte spans for one `[[package]]` entry in a standard `Cargo.lock`.
#[derive(Clone, Copy, Debug, Default)]
struct LockSpan {
    name: Option<(usize, usize)>,
    version: Option<(usize, usize)>,
    source: Option<(usize, usize)>,
    replace: Option<(usize, usize)>,
}

enum LockFile {
    Spans { raw: String, entries: Vec<LockSpan> },
    Parsed(ParsedLockFile),
}

impl LockFile {
    fn for_each_package(
        &self,
        mut visit: impl FnMut(Option<&str>, Option<&str>, Option<&str>, Option<&str>),
    ) {
        match self {
            Self::Spans { raw, entries } => {
                for e in entries {
                    visit(
                        e.name.and_then(|(a, b)| raw.get(a..b)),
                        e.version.and_then(|(a, b)| raw.get(a..b)),
                        e.source.and_then(|(a, b)| raw.get(a..b)),
                        e.replace.and_then(|(a, b)| raw.get(a..b)),
                    );
                }
            }
            Self::Parsed(parsed) => {
                for p in &parsed.package {
                    visit(
                        p.name.as_deref(),
                        p.version.as_deref(),
                        p.source.as_deref(),
                        p.replace.as_deref(),
                    );
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct LockPackage {
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    replace: Option<String>,
}

const SWAR_LO: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
const SWAR_HI: u128 = 0x8080_8080_8080_8080_8080_8080_8080_8080;

#[inline]
fn swar_eq(v: u128, byte: u8) -> u128 {
    let x = v ^ SWAR_LO.wrapping_mul(u128::from(byte));
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
fn swar_lt(v: u128, limit: u8) -> u128 {
    v.wrapping_sub(SWAR_LO.wrapping_mul(u128::from(limit))) & !v & SWAR_HI
}

#[inline]
fn swar_first_lane(mask: u128) -> usize {
    usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

/// 16-byte SWAR scan from `pos` for the closing `"` of a plain TOML basic string, rejecting
/// backslash escapes (`\`), ASCII control bytes (`< 0x20`), and DEL (`0x7f`).
#[inline]
fn find_toml_str_end_swar(bytes: &[u8], mut pos: usize) -> Option<usize> {
    while let Some(chunk) = bytes.get(pos..pos.saturating_add(16)) {
        let Ok(arr) = <[u8; 16]>::try_from(chunk) else {
            break;
        };
        let v = u128::from_le_bytes(arr);
        let hit = swar_eq(v, b'"') | swar_eq(v, b'\\') | swar_lt(v, 0x20) | swar_eq(v, 0x7f);
        if hit != 0 {
            let stop = pos.saturating_add(swar_first_lane(hit));
            return (bytes.get(stop).copied() == Some(b'"')).then_some(stop);
        }
        pos = pos.saturating_add(16);
    }
    while let Some(&b) = bytes.get(pos) {
        if b == b'"' {
            return Some(pos);
        }
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return None;
        }
        pos = pos.saturating_add(1);
    }
    None
}

#[inline]
fn skip_to_next_line_swar(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(chunk) = bytes.get(pos..pos.saturating_add(16)) {
        let Ok(arr) = <[u8; 16]>::try_from(chunk) else {
            break;
        };
        let hit = swar_eq(u128::from_le_bytes(arr), b'\n');
        if hit != 0 {
            return pos.saturating_add(swar_first_lane(hit)).saturating_add(1);
        }
        pos = pos.saturating_add(16);
    }
    while let Some(&b) = bytes.get(pos) {
        pos = pos.saturating_add(1);
        if b == b'\n' {
            return pos;
        }
    }
    bytes.len()
}

#[inline]
fn skip_hws(bytes: &[u8], mut p: usize) -> usize {
    while matches!(bytes.get(p).copied(), Some(b' ' | b'\t')) {
        p = p.saturating_add(1);
    }
    p
}

/// Consumes optional horizontal whitespace, optional `# comment`, and `\r?\n` (or EOF).
#[inline]
fn finish_toml_line(bytes: &[u8], p: usize) -> Option<usize> {
    let p = skip_hws(bytes, p);
    match bytes.get(p).copied() {
        None => Some(p),
        Some(b'\n') => Some(p.saturating_add(1)),
        Some(b'\r') => {
            (bytes.get(p.saturating_add(1)).copied() == Some(b'\n')).then(|| p.saturating_add(2))
        }
        Some(b'#') => Some(skip_to_next_line_swar(bytes, p.saturating_add(1))),
        _ => None,
    }
}

#[inline]
fn consume_toml_eq(bytes: &[u8], after_key: usize) -> Option<usize> {
    let p = skip_hws(bytes, after_key);
    (bytes.get(p).copied() == Some(b'=')).then(|| skip_hws(bytes, p.saturating_add(1)))
}

#[inline]
fn scan_toml_plain_str_line(bytes: &[u8], val_pos: usize) -> Option<((usize, usize), usize)> {
    if bytes.get(val_pos).copied() != Some(b'"') {
        return None;
    }
    let start = val_pos.saturating_add(1);
    let stop = find_toml_str_end_swar(bytes, start)?;
    let next = finish_toml_line(bytes, stop.saturating_add(1))?;
    Some(((start, stop), next))
}

fn scan_toml_inline_deps(bytes: &[u8], mut p: usize) -> Option<usize> {
    let mut want_item = true;
    loop {
        p = skip_hws(bytes, p);
        match bytes.get(p).copied() {
            Some(b']') => return finish_toml_line(bytes, p.saturating_add(1)),
            Some(b'"') if want_item => {
                p = find_toml_str_end_swar(bytes, p.saturating_add(1))?.saturating_add(1);
                want_item = false;
            }
            Some(b',') if !want_item => {
                p = p.saturating_add(1);
                want_item = true;
            }
            _ => return None,
        }
    }
}

fn scan_toml_multiline_deps(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut need_comma = false;
    while pos < bytes.len() {
        let p = skip_hws(bytes, pos);
        match bytes.get(p).copied() {
            Some(b'\n') => pos = p.saturating_add(1),
            Some(b'\r') if bytes.get(p.saturating_add(1)).copied() == Some(b'\n') => {
                pos = p.saturating_add(2);
            }
            Some(b'#') => pos = skip_to_next_line_swar(bytes, p.saturating_add(1)),
            Some(b']') => return finish_toml_line(bytes, p.saturating_add(1)),
            Some(b'"') if !need_comma => {
                let stop = find_toml_str_end_swar(bytes, p.saturating_add(1))?;
                let mut tail = skip_hws(bytes, stop.saturating_add(1));
                if bytes.get(tail).copied() == Some(b',') {
                    tail = tail.saturating_add(1);
                } else {
                    need_comma = true;
                }
                pos = finish_toml_line(bytes, tail)?;
            }
            _ => return None,
        }
    }
    None
}

/// Single-pass zero-copy scanner for standard `Cargo.lock` files (scans each byte once via
/// 16-byte SWAR). Returns `None` on any non-standard construct, escape, duplicate key, or syntax
/// error so `toml::from_str::<ParsedLockFile>` handles it with identical diagnostics.
fn parse_lockfile_fast(raw: &str) -> Option<Vec<LockSpan>> {
    let bytes = raw.as_bytes();
    let mut entries = Vec::with_capacity(raw.len() / 220);
    let (mut pos, mut in_pkg, mut seen_ver, mut seen_fields) = (0usize, false, false, 0u8);
    let mut cur = LockSpan::default();
    while pos < bytes.len() {
        let p = skip_hws(bytes, pos);
        match bytes.get(p).copied() {
            None => break,
            Some(b'\n') => {
                pos = p.saturating_add(1);
                continue;
            }
            Some(b'\r') if bytes.get(p.saturating_add(1)).copied() == Some(b'\n') => {
                pos = p.saturating_add(2);
                continue;
            }
            Some(b'#') => {
                pos = skip_to_next_line_swar(bytes, p.saturating_add(1));
                continue;
            }
            Some(b'[') => {
                let rest = bytes.get(p..p.saturating_add(11))?;
                if rest != b"[[package]]" {
                    return None;
                }
                pos = finish_toml_line(bytes, p.saturating_add(11))?;
                if in_pkg {
                    entries.push(cur);
                }
                in_pkg = true;
                cur = LockSpan::default();
                seen_fields = 0;
                continue;
            }
            _ => {}
        }
        if !in_pkg {
            if seen_ver || bytes.get(p..p.saturating_add(7)) != Some(b"version") {
                return None;
            }
            let d0 = consume_toml_eq(bytes, p.saturating_add(7))?;
            let mut d1 = d0;
            while bytes.get(d1).is_some_and(u8::is_ascii_digit) {
                d1 = d1.saturating_add(1);
            }
            if d1 == d0 {
                return None;
            }
            pos = finish_toml_line(bytes, d1)?;
            seen_ver = true;
            continue;
        }
        let (key_len, bit): (usize, u8) = if bytes.get(p..p.saturating_add(4)) == Some(b"name") {
            (4, 1)
        } else if bytes.get(p..p.saturating_add(7)) == Some(b"version") {
            (7, 2)
        } else if bytes.get(p..p.saturating_add(6)) == Some(b"source") {
            (6, 4)
        } else if bytes.get(p..p.saturating_add(7)) == Some(b"replace") {
            (7, 8)
        } else if bytes.get(p..p.saturating_add(8)) == Some(b"checksum") {
            (8, 16)
        } else if bytes.get(p..p.saturating_add(12)) == Some(b"dependencies") {
            (12, 32)
        } else {
            return None;
        };
        if (seen_fields & bit) != 0 {
            return None;
        }
        seen_fields |= bit;
        let val_pos = consume_toml_eq(bytes, p.saturating_add(key_len))?;
        if bit == 32 {
            if bytes.get(val_pos).copied() != Some(b'[') {
                return None;
            }
            pos = match finish_toml_line(bytes, val_pos.saturating_add(1)) {
                Some(next_line) => scan_toml_multiline_deps(bytes, next_line)?,
                None => scan_toml_inline_deps(bytes, val_pos.saturating_add(1))?,
            };
            continue;
        }
        let (span, next) = scan_toml_plain_str_line(bytes, val_pos)?;
        pos = next;
        match bit {
            1 => cur.name = Some(span),
            2 => cur.version = Some(span),
            4 => cur.source = Some(span),
            8 => cur.replace = Some(span),
            16 => {}
            _ => return None,
        }
    }
    if in_pkg {
        entries.push(cur);
    }
    Some(entries)
}

#[derive(Deserialize)]
struct PackageNameManifest {
    package: Option<PackageNameSection>,
}

#[derive(Deserialize)]
struct PackageNameSection {
    name: Option<String>,
}

impl Resolved {
    #[cfg(test)]
    fn from_metadata(metadata: &Json, cargo_home: PathBuf) -> Result<Self, BaseRevError> {
        let bytes = serde_json::to_vec(metadata)
            .map_err(|err| BaseRevError::Metadata(format!("unreadable JSON: {err}")))?;
        Self::from_metadata_bytes(&bytes, cargo_home)
    }

    fn from_metadata_bytes(bytes: &[u8], cargo_home: PathBuf) -> Result<Self, BaseRevError> {
        let raw: RawMetadata<'_> = serde_json::from_slice(bytes)
            .map_err(|err| BaseRevError::Metadata(format!("unreadable JSON: {err}")))?;
        let malformed = |what: &str| BaseRevError::Metadata(format!("no {what} in its output"));
        let member_list = raw
            .workspace_members
            .as_deref()
            .ok_or_else(|| malformed("workspace_members"))?;
        let member_ids: HashSet<&str> = member_list.iter().map(Cow::as_ref).collect();
        let raw_packages = raw
            .packages
            .as_deref()
            .ok_or_else(|| malformed("packages"))?;
        let mut resolved = Self {
            cargo_home,
            members: Vec::with_capacity(member_ids.len()),
            packages: Vec::with_capacity(raw_packages.len()),
            requests: Vec::new(),
            edges: Vec::new(),
        };
        let mut id_to_name: HashMap<&str, &str> = HashMap::with_capacity(member_ids.len());
        for package in raw_packages {
            let id = package
                .id
                .as_deref()
                .ok_or_else(|| malformed("package id"))?;
            let name = package
                .name
                .as_deref()
                .ok_or_else(|| malformed("package name"))?;
            let manifest_path = package
                .manifest_path
                .as_deref()
                .map(PathBuf::from)
                .ok_or_else(|| malformed("package manifest_path"))?;
            if member_ids.contains(id) {
                id_to_name.insert(id, name);
                resolved.members.push(manifest_path.clone());
                for dependency in &package.dependencies {
                    if let Some(source) = dependency.source.as_deref() {
                        resolved.requests.push(MemberRequest {
                            member: String::from(name),
                            dependency: String::from(dependency.name.as_deref().unwrap_or("?")),
                            source: String::from(source),
                        });
                    }
                }
            }
            resolved.packages.push(MetaPackage {
                id: String::from(id),
                name: String::from(name),
                version: String::from(package.version.as_deref().unwrap_or("?")),
                source: package.source.as_deref().map(String::from),
                manifest_path,
            });
        }
        let nodes = raw
            .resolve
            .as_ref()
            .and_then(|resolve| resolve.nodes.as_deref())
            .ok_or_else(|| malformed("resolve.nodes"))?;
        for node in nodes {
            let Some(id) = node.id.as_deref() else {
                return Err(malformed("resolve node id"));
            };
            if !member_ids.contains(id) {
                continue;
            }
            let member = id_to_name.get(id).copied().unwrap_or(id);
            if let Some(deps) = node.deps.as_deref() {
                for dep in deps {
                    let (Some(crate_name), Some(package_id)) =
                        (dep.name.as_deref(), dep.pkg.as_deref())
                    else {
                        return Err(malformed("resolve dependency name or pkg"));
                    };
                    resolved.edges.push(MemberEdge {
                        member: String::from(member),
                        crate_name: String::from(crate_name),
                        package_id: String::from(package_id),
                    });
                }
            }
        }
        Ok(resolved)
    }
}

/// Cargo's checkout of the pinned commit, as found on disk.
#[derive(Debug)]
struct Checkout {
    root: PathBuf,
    /// The checkout's `HEAD`, when git could read it.
    head: Option<String>,
    /// What `git status` reports beyond Cargo's own completion marker.
    dirty: Vec<String>,
    /// The package name of every manifest in the checkout: the packages of the pinned tree.
    names: BTreeSet<String>,
}

/// The checkout directory `manifest` lies in, when it is one Cargo makes for `commit` of
/// `base/base`: `<cargo_home>/git/checkouts/base-<16 hex>/<7 to 40 hex of commit>/`.
fn checkout_root_of(manifest: &Path, cargo_home: &Path, commit: CommitId<'_>) -> Option<PathBuf> {
    let checkouts = cargo_home.join("git").join("checkouts");
    let inside = manifest.strip_prefix(&checkouts).ok()?;
    let plain = inside
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    let mut parts = inside.components().map(Component::as_os_str);
    let repo = parts.next().and_then(|part| part.to_str())?;
    let id = parts.next().and_then(|part| part.to_str())?;
    let hash = repo.strip_prefix(BASE_CHECKOUT_PREFIX)?;
    let base_repo = hash.len() == CHECKOUT_HASH_DIGITS
        && hash
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let at_commit = id.len() >= MIN_CHECKOUT_ID && commit.0.starts_with(id);
    (plain && base_repo && at_commit).then(|| checkouts.join(repo).join(id))
}

/// Whether `manifest` lies in Cargo's checkout of `commit` under `cargo_home`.
fn in_cargo_checkout(manifest: &Path, cargo_home: &Path, commit: CommitId<'_>) -> bool {
    checkout_root_of(manifest, cargo_home, commit).is_some()
}

/// Whether `path` lies under `root` without leaving it through `..`.
fn lies_under(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(|rest| {
        rest.components()
            .all(|part| matches!(part, Component::Normal(_)))
    })
}

/// The one checkout every package resolved from exactly the pinned source is built from.
///
/// At least one such package must exist, so a graph that swapped every `base/base` package for
/// another source cannot pass with an empty set, and they must share one checkout directory.
fn locate_checkout(resolved: &Resolved, commit: CommitId<'_>) -> Result<PathBuf, Drift> {
    let pinned = commit.pinned_source();
    let roots: BTreeSet<PathBuf> = resolved
        .packages
        .iter()
        .filter(|package| package.source.as_deref() == Some(pinned.as_str()))
        .filter_map(|package| {
            checkout_root_of(&package.manifest_path, &resolved.cargo_home, commit)
        })
        .collect();
    let mut roots = roots.into_iter();
    match (roots.next(), roots.next()) {
        (Some(root), None) => Ok(root),
        (None, _) => Err(Drift::Checkout {
            reason: format!(
                "no package resolves from `{pinned}` inside a checkout of it under {}",
                resolved.cargo_home.join("git").join("checkouts").display()
            ),
        }),
        (Some(first), Some(second)) => Err(Drift::Checkout {
            reason: format!(
                "packages of the commit are built from more than one checkout ({} and {})",
                first.display(),
                second.display()
            ),
        }),
    }
}

/// Reads the checkout at `root`: its `HEAD`, its `git status`, and its package names.
fn inspect_checkout(root: &Path) -> Result<Checkout, BaseRevError> {
    std::thread::scope(|scope| {
        let head_handle = scope.spawn(|| {
            git(root, &["rev-parse", "--verify", "HEAD^{commit}"])
                .ok()
                .map(|out| String::from(out.trim()))
        });
        let dirty_handle = scope.spawn(|| {
            match git(
                root,
                &[
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--ignored=matching",
                ],
            ) {
                Ok(status) => status
                    .lines()
                    .filter(|line| *line != CHECKOUT_MARKER_STATUS)
                    .map(String::from)
                    .collect(),
                Err(reason) => vec![format!("git status failed: {reason}")],
            }
        });
        let names = package_names(root)?;
        let head = head_handle.join().map_err(|_| {
            BaseRevError::Metadata(String::from("git rev-parse worker thread panicked"))
        })?;
        let dirty = dirty_handle.join().map_err(|_| {
            BaseRevError::Metadata(String::from("git status worker thread panicked"))
        })?;
        Ok(Checkout {
            root: root.to_path_buf(),
            head,
            dirty,
            names,
        })
    })
}

/// Runs git on the repository at `root` (its own `.git`, never a parent's) without taking locks.
fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("--git-dir")
        .arg(root.join(".git"))
        .arg("--work-tree")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// Parses `package.name` from one `Cargo.toml` file, ignoring manifests with invalid TOML.
fn parse_package_name_file(path: &Path) -> Result<Option<String>, BaseRevError> {
    let text = fs::read_to_string(path).map_err(|source| BaseRevError::Read {
        path: path.display().to_string(),
        source,
    })?;
    Ok(toml::from_str::<PackageNameManifest>(&text)
        .ok()
        .and_then(|manifest| manifest.package)
        .and_then(|package| package.name))
}

/// Scans one directory, pushing child subdirectories (skipping `.git`) and recording any direct
/// `Cargo.toml` path without reading or parsing it yet (so callers can fan TOML parsing across
/// workers).
fn collect_dir_entries(
    dir: &Path,
    subdirs: &mut Vec<PathBuf>,
    manifests: &mut Vec<PathBuf>,
) -> Result<(), BaseRevError> {
    let unreadable = |source| BaseRevError::Read {
        path: dir.display().to_string(),
        source,
    };
    for entry in fs::read_dir(dir).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let kind = entry.file_type().map_err(unreadable)?;
        let file_name = entry.file_name();
        if kind.is_dir() {
            if file_name != ".git" {
                subdirs.push(entry.path());
            }
        } else if kind.is_file() && file_name == ROOT_MANIFEST {
            manifests.push(entry.path());
        }
    }
    Ok(())
}

/// Recursively walks one subtree starting at `root`, parsing every `Cargo.toml`'s `package.name`.
fn scan_package_subtree(
    root: PathBuf,
    names: &mut Vec<String>,
    aborted: &AtomicBool,
) -> Result<(), BaseRevError> {
    let mut stack = vec![root];
    let mut manifests = Vec::new();
    while let Some(dir) = stack.pop() {
        if aborted.load(Ordering::Relaxed) {
            return Ok(());
        }
        manifests.clear();
        collect_dir_entries(&dir, &mut stack, &mut manifests)?;
        for path in &manifests {
            names.extend(parse_package_name_file(path)?);
        }
    }
    Ok(())
}

/// Expands up to two directory hops (root -> top-level groups -> crate roots, capped so huge
/// flat trees stay bounded) while deferring all `Cargo.toml` reads/parses to the worker pool.
fn collect_package_seeds(
    root: &Path,
    workers: usize,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), BaseRevError> {
    let mut pending_manifests = Vec::new();
    let mut level1 = Vec::new();
    collect_dir_entries(root, &mut level1, &mut pending_manifests)?;
    if workers <= 1 || level1.is_empty() {
        return Ok((pending_manifests, level1));
    }
    let mut level2 = Vec::new();
    for dir in level1 {
        collect_dir_entries(&dir, &mut level2, &mut pending_manifests)?;
    }
    let mut seeds = Vec::with_capacity(level2.len());
    let mut expanded = 0usize;
    for dir in level2 {
        if expanded < 64 {
            expanded = expanded.saturating_add(1);
            collect_dir_entries(&dir, &mut seeds, &mut pending_manifests)?;
        } else {
            seeds.push(dir);
        }
    }
    Ok((pending_manifests, seeds))
}

/// The `package.name` of every `Cargo.toml` under `root` (skipping `.git`, not following
/// symlinks). A manifest that is not valid TOML names nothing.
fn package_names(root: &Path) -> Result<BTreeSet<String>, BaseRevError> {
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_IO_WORKERS);
    let (pending_manifests, seeds) = collect_package_seeds(root, workers)?;
    let total_work = pending_manifests.len().saturating_add(seeds.len());
    if workers <= 1 || total_work <= 1 {
        let mut names = BTreeSet::new();
        for path in &pending_manifests {
            names.extend(parse_package_name_file(path)?);
        }
        let aborted = AtomicBool::new(false);
        let mut sub_names = Vec::new();
        for seed in seeds {
            scan_package_subtree(seed, &mut sub_names, &aborted)?;
        }
        names.extend(sub_names);
        return Ok(names);
    }

    let next_manifest = AtomicUsize::new(0);
    let next_seed = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let manifests_ref = &pending_manifests;
    let seeds_ref = &seeds;
    let next_manifest_ref = &next_manifest;
    let next_seed_ref = &next_seed;
    let aborted_ref = &aborted;
    let mut merged = BTreeSet::new();
    let mut first_error: Option<BaseRevError> = None;

    let run_worker = || -> Result<Vec<String>, BaseRevError> {
        let mut local = Vec::new();
        loop {
            if aborted_ref.load(Ordering::Relaxed) {
                break;
            }
            let idx = next_manifest_ref.fetch_add(1, Ordering::Relaxed);
            let Some(path) = manifests_ref.get(idx) else {
                break;
            };
            match parse_package_name_file(path) {
                Ok(name) => local.extend(name),
                Err(err) => {
                    aborted_ref.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        loop {
            if aborted_ref.load(Ordering::Relaxed) {
                break;
            }
            let idx = next_seed_ref.fetch_add(1, Ordering::Relaxed);
            let Some(seed) = seeds_ref.get(idx) else {
                break;
            };
            if let Err(err) = scan_package_subtree(seed.clone(), &mut local, aborted_ref) {
                aborted_ref.store(true, Ordering::Relaxed);
                return Err(err);
            }
        }
        Ok(local)
    };

    std::thread::scope(|scope| {
        let helper_count = workers.min(total_work).saturating_sub(1);
        let mut handles = Vec::with_capacity(helper_count);
        for _ in 0..helper_count {
            if let Ok(handle) = std::thread::Builder::new()
                .name(String::from("base-rev-scan"))
                .spawn_scoped(scope, run_worker)
            {
                handles.push(handle);
            }
        }
        match run_worker() {
            Ok(chunk) => merged.extend(chunk),
            Err(err) => first_error = Some(err),
        }
        for handle in handles {
            match handle.join() {
                Ok(Ok(chunk)) => merged.extend(chunk),
                Ok(Err(err)) if first_error.is_none() => first_error = Some(err),
                _ => {}
            }
        }
    });
    if let Some(err) = first_error {
        return Err(err);
    }
    Ok(merged)
}

/// What Cargo resolved and the checkout of the commit it builds from.
#[derive(Debug)]
struct Graph {
    resolved: Resolved,
    checkout: Result<Checkout, Drift>,
}

impl Graph {
    /// The package names of the pinned tree, when its checkout was found.
    fn names(&self) -> Option<&BTreeSet<String>> {
        self.checkout.as_ref().ok().map(|checkout| &checkout.names)
    }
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
    /// `(name, version)` of every lockfile package of the pinned tree locked from exactly the
    /// pinned source.
    locked_pinned: BTreeSet<(String, String)>,
    /// Packages Cargo builds from its checkout of the commit, and the tree's package count.
    built: Option<(usize, usize)>,
    drift: Vec<Drift>,
}

impl Report {
    /// Records one manifest's `base/base` dependencies, substitutes, `[patch]` and `[replace]`.
    fn manifest(
        &mut self,
        path: &str,
        manifest: &Table,
        commit: CommitId<'_>,
        names: Option<&BTreeSet<String>>,
    ) {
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
        if let Some(names) = names {
            substitutes(manifest, "", names, &mut |key, found| {
                self.drift.push(Drift::Substitute {
                    manifest: String::from(path),
                    key,
                    found,
                });
            });
        }
        self.patches(path, manifest, names);
        let replaced = manifest
            .get("replace")
            .and_then(Value::as_table)
            .into_iter()
            .flat_map(Table::keys);
        self.drift.extend(replaced.map(|key| Drift::Replace {
            file: String::from(path),
            key: key.clone(),
        }));
    }

    /// Records the `[patch]` tables of a manifest or a Cargo config file that name `base/base`
    /// (any spelling) or patch a package of the pinned tree.
    fn patches(&mut self, path: &str, table: &Table, names: Option<&BTreeSet<String>>) {
        let patches = table.get("patch").and_then(Value::as_table).into_iter();
        for (source, entries) in patches.flatten() {
            if is_base_repo(source) {
                self.drift.push(Drift::Patch {
                    file: String::from(path),
                    key: format!("patch.\"{source}\""),
                });
                continue;
            }
            let entries = entries.as_table().into_iter().flatten();
            for (key, entry) in entries {
                let package = entry
                    .as_table()
                    .and_then(|entry| string_at(entry, "package"))
                    .unwrap_or(key);
                if names.is_some_and(|names| names.contains(key) || names.contains(package)) {
                    self.drift.push(Drift::Patch {
                        file: String::from(path),
                        key: format!("patch.\"{source}\".{key}"),
                    });
                }
            }
        }
    }

    /// Records a Cargo config file's `[patch]` tables, `[source]` replacements of `base/base`
    /// and `paths` override.
    fn config(&mut self, path: &str, table: &Table, names: Option<&BTreeSet<String>>) {
        self.patches(path, table, names);
        self.drift.extend(
            base_source_replacements(table).map(|name| Drift::SourceReplacement {
                file: String::from(path),
                key: format!("source.\"{name}\""),
            }),
        );
        if table.contains_key("paths") {
            self.drift.push(Drift::PathsOverride {
                file: String::from(path),
            });
        }
    }

    /// Records the lockfile's packages resolved from `base/base` or named like a package of the
    /// pinned tree.
    fn lock(&mut self, lock: &LockFile, commit: CommitId<'_>, names: Option<&BTreeSet<String>>) {
        let pinned = commit.pinned_source();
        lock.for_each_package(|name, version, source, replace| {
            let Some(name) = name else {
                return;
            };
            let version = version.unwrap_or("?");
            let label = || format!("{name} {version}");
            let mut flagged = false;
            if let Some(base) = source.and_then(BaseSource::parse) {
                self.locked = self.locked.saturating_add(1);
                self.locked_names.insert(String::from(name));
                if base.resolved() != Some(commit.0) {
                    flagged = true;
                    self.drift.push(Drift::Locked {
                        package: label(),
                        resolved: String::from(base.resolved().unwrap_or("no commit")),
                    });
                } else if !base.requests(commit) {
                    flagged = true;
                    self.drift.push(Drift::LockedRequest {
                        package: label(),
                        request: String::from(base.request.unwrap_or("no ref")),
                    });
                }
            }
            if let Some(replace) = replace {
                self.drift.push(Drift::LockedReplace {
                    package: label(),
                    replace: String::from(replace),
                });
            }
            if names.is_some_and(|names| names.contains(name)) {
                if source == Some(pinned.as_str()) {
                    self.locked_pinned
                        .insert((String::from(name), String::from(version)));
                } else if !flagged {
                    self.drift.push(Drift::LockedSubstitute {
                        package: label(),
                        source: String::from(source.unwrap_or("no source (a path package)")),
                    });
                }
            }
        });
    }

    /// Records what `cargo metadata` resolved against Cargo's checkout of the commit.
    fn graph(&mut self, graph: &Graph, commit: CommitId<'_>) {
        let resolved = &graph.resolved;
        match &graph.checkout {
            Ok(checkout) => self.bound_by_name(resolved, checkout, commit),
            Err(drift) => {
                self.drift.push(drift.clone());
                for package in &resolved.packages {
                    let Some(source) = package.source.as_deref() else {
                        continue;
                    };
                    let Some(base) = BaseSource::parse(source) else {
                        continue;
                    };
                    if !base.pins(commit) {
                        self.drift.push(Drift::Resolved {
                            package: package.label(),
                            source: String::from(source),
                        });
                    }
                    if !in_cargo_checkout(&package.manifest_path, &resolved.cargo_home, commit) {
                        self.drift.push(Drift::Replaced {
                            package: package.label(),
                            manifest: package.manifest_path.display().to_string(),
                        });
                    }
                }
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

    /// The name rule: every package, lock entry and member edge named after a package of the
    /// pinned tree comes from exactly the pinned source and Cargo's checkout of it.
    fn bound_by_name(&mut self, resolved: &Resolved, checkout: &Checkout, commit: CommitId<'_>) {
        let root = checkout.root.display();
        if checkout.head.as_deref() != Some(commit.0) {
            self.drift.push(Drift::Checkout {
                reason: format!(
                    "{root} is at {}, not at the commit",
                    checkout.head.as_deref().unwrap_or("no readable HEAD")
                ),
            });
        }
        for line in &checkout.dirty {
            self.drift.push(Drift::Checkout {
                reason: format!("{root} differs from the commit: `{line}`"),
            });
        }
        let pinned = commit.pinned_source();
        let mut built: HashSet<(&str, &str)> = HashSet::with_capacity(self.locked_pinned.len());
        let mut pinned_ids: HashSet<&str> = HashSet::with_capacity(self.locked_pinned.len());
        for package in &resolved.packages {
            let in_tree = checkout.names.contains(&package.name);
            let exact = package.source.as_deref() == Some(pinned.as_str());
            if in_tree && exact && lies_under(&package.manifest_path, &checkout.root) {
                built.insert((package.name.as_str(), package.version.as_str()));
                pinned_ids.insert(package.id.as_str());
            } else if in_tree || exact {
                self.drift.push(Drift::Substituted {
                    package: package.label(),
                    source: package
                        .source
                        .clone()
                        .unwrap_or_else(|| String::from("none: a path package")),
                    manifest: package.manifest_path.display().to_string(),
                });
            } else if let Some(source) = package
                .source
                .as_deref()
                .filter(|source| BaseSource::parse(source).is_some())
            {
                self.drift.push(Drift::Resolved {
                    package: package.label(),
                    source: String::from(source),
                });
            }
        }
        for (name, version) in &self.locked_pinned {
            if !built.contains(&(name.as_str(), version.as_str())) {
                self.drift.push(Drift::NotBuilt {
                    package: format!("{name} {version}"),
                });
            }
        }
        let crate_names: HashSet<String> = checkout
            .names
            .iter()
            .map(|name| name.replace('-', "_"))
            .collect();
        for edge in &resolved.edges {
            if crate_names.contains(&edge.crate_name)
                && !pinned_ids.contains(edge.package_id.as_str())
            {
                self.drift.push(Drift::Edge {
                    member: edge.member.clone(),
                    dependency: edge.crate_name.clone(),
                    package: edge.package_id.clone(),
                });
            }
        }
        self.built = Some((built.len(), checkout.names.len()));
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
        let built = self.built.map_or_else(String::new, |(built, names)| {
            format!(
                "; Cargo builds {built} base/base packages from its checkout of it, and nothing \
                 named after one of the checkout's {names} packages comes from elsewhere"
            )
        });
        Ok(format!(
            "check-base-rev PASS: {} base/base dependencies in {} manifests and {} locked packages \
             pin {commit}, the BASE_NODE_COMMIT of {INSTALL_SCRIPT}{built}",
            self.dependencies.len(),
            self.manifests,
            self.locked,
        ))
    }
}

/// Every `base/base` git dependency in `table` at any depth.
fn base_dependencies(table: &Table, prefix: &str, found: &mut Vec<BaseDependency>) {
    let mut stack = Vec::with_capacity(6);
    if !prefix.is_empty() {
        stack.push(prefix);
    }
    base_dependencies_stack(table, &mut stack, found);
}

fn base_dependencies_stack<'a>(
    table: &'a Table,
    stack: &mut Vec<&'a str>,
    found: &mut Vec<BaseDependency>,
) {
    for (name, value) in table {
        stack.push(name.as_str());
        match value {
            Value::Table(inner) => {
                base_dependencies_stack(inner, stack, found);
                if string_at(inner, "git").is_some_and(is_base_repo) {
                    found.push(BaseDependency {
                        package: String::from(string_at(inner, "package").unwrap_or(name)),
                        reference: GitRef::of(inner),
                        key: stack.join("."),
                    });
                }
            }
            Value::Array(items) => {
                for item in items.iter().filter_map(Value::as_table) {
                    base_dependencies_stack(item, stack, found);
                }
            }
            _ => {}
        }
        stack.pop();
    }
}

/// Reports, through `report(key, found)`, every entry of a dependency table in `table` (at any
/// depth) that names a package of the pinned tree, by key or by `package`, without being a
/// `base/base` git dependency (`[patch]` and `[replace]` are reported on their own). An entry
/// inheriting from `[workspace.dependencies]` passes: the root's own entry is checked.
fn substitutes(
    table: &Table,
    prefix: &str,
    names: &BTreeSet<String>,
    report: &mut impl FnMut(String, String),
) {
    let mut stack = Vec::with_capacity(6);
    if !prefix.is_empty() {
        stack.push(prefix);
    }
    substitutes_stack(table, &mut stack, names, report);
}

fn substitutes_stack<'a>(
    table: &'a Table,
    stack: &mut Vec<&'a str>,
    names: &BTreeSet<String>,
    report: &mut impl FnMut(String, String),
) {
    for (key, value) in table {
        let Some(inner) = value.as_table() else {
            continue;
        };
        if stack.is_empty() && (key == "patch" || key == "replace") {
            continue;
        }
        stack.push(key.as_str());
        if !DEPENDENCY_TABLES.contains(&key.as_str()) {
            substitutes_stack(inner, stack, names, report);
            stack.pop();
            continue;
        }
        for (dependency, spec) in inner {
            let spec_table = spec.as_table();
            let field = |name| spec_table.and_then(|spec| string_at(spec, name));
            let package = field("package").unwrap_or(dependency);
            if !(names.contains(dependency) || names.contains(package)) {
                continue;
            }
            let inherited = spec_table
                .and_then(|spec| spec.get("workspace"))
                .and_then(Value::as_bool)
                == Some(true);
            let from_base = field("git").is_some_and(is_base_repo);
            if inherited || (from_base && names.contains(package)) {
                continue;
            }
            let found = field("git")
                .map(|git| format!("git `{git}`"))
                .or_else(|| field("path").map(|path| format!("path `{path}`")))
                .or_else(|| spec.as_str().map(|version| format!("version `{version}`")))
                .or_else(|| field("version").map(|version| format!("version `{version}`")))
                .map_or_else(
                    || String::from("an unpinned source"),
                    |found| {
                        if package == dependency {
                            found
                        } else {
                            format!("{found} as package `{package}`")
                        }
                    },
                );
            stack.push(dependency.as_str());
            report(stack.join("."), found);
            stack.pop();
        }
        stack.pop();
    }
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

/// Whether Cargo requires a config file to exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    /// A config file in scope, or an `include` marked `optional = true`.
    Optional,
    /// A plain `include`: Cargo fails when the file is missing.
    Required,
}

/// Every Cargo config file of `configs` that exists, followed by the files it `include`s
/// (relative to the including file's directory, as Cargo 1.100 resolves them), each read once.
fn load_configs(root: &Path, configs: &[PathBuf]) -> Result<Vec<(String, Table)>, BaseRevError> {
    let mut loaded = Vec::new();
    let mut seen = BTreeSet::new();
    for config in configs {
        load_config(root, config, Presence::Optional, 0, &mut seen, &mut loaded)?;
    }
    Ok(loaded)
}

fn load_config(
    root: &Path,
    path: &Path,
    presence: Presence,
    depth: usize,
    seen: &mut BTreeSet<PathBuf>,
    loaded: &mut Vec<(String, Table)>,
) -> Result<(), BaseRevError> {
    let file = shown(root, path);
    if depth > MAX_INCLUDE_DEPTH {
        return Err(BaseRevError::Include {
            file,
            reason: format!("includes nest deeper than {MAX_INCLUDE_DEPTH} files"),
        });
    }
    let Some(text) = read_optional(path, &file)? else {
        return match presence {
            Presence::Optional => Ok(()),
            Presence::Required => Err(BaseRevError::Read {
                path: file,
                source: io::Error::from(io::ErrorKind::NotFound),
            }),
        };
    };
    if !seen.insert(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())) {
        return Ok(());
    }
    let table = parse_toml(&file, &text)?;
    let includes = includes_of(&file, &table)?;
    loaded.push((file, table));
    let dir = path.parent().unwrap_or(root);
    for (include, presence) in includes {
        load_config(
            root,
            &dir.join(include),
            presence,
            depth.saturating_add(1),
            seen,
            loaded,
        )?;
    }
    Ok(())
}

/// The files a Cargo config file `include`s: an array of paths or of `{ path, optional }`.
fn includes_of(file: &str, table: &Table) -> Result<Vec<(String, Presence)>, BaseRevError> {
    let unsupported = |reason: &str| BaseRevError::Include {
        file: String::from(file),
        reason: String::from(reason),
    };
    let Some(include) = table.get("include") else {
        return Ok(Vec::new());
    };
    let Some(items) = include.as_array() else {
        return Err(unsupported(
            "`include` is not an array of paths (Cargo refuses it too)",
        ));
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(path) => Ok((path.clone(), Presence::Required)),
            Value::Table(entry) => {
                let path = string_at(entry, "path")
                    .ok_or_else(|| unsupported("an `include` entry without a `path`"))?;
                let presence = match entry.get("optional") {
                    None | Some(Value::Boolean(false)) => Presence::Required,
                    Some(Value::Boolean(true)) => Presence::Optional,
                    Some(_) => {
                        return Err(unsupported(
                            "an `include` entry whose `optional` is not a boolean",
                        ));
                    }
                };
                Ok((String::from(path), presence))
            }
            _ => Err(unsupported(
                "an `include` entry that is neither a path nor `{ path, optional }`",
            )),
        })
        .collect()
}

/// Runs the check on the workspace at `workspace_root`: the files, then what Cargo resolves.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    check_resolved_workspace(workspace_root).map_err(|err| err.to_string())
}

fn parse_lockfile(workspace_root: &Path) -> Result<LockFile, BaseRevError> {
    let text = read(&workspace_root.join(LOCKFILE), LOCKFILE)?;
    if let Some(entries) = parse_lockfile_fast(&text) {
        return Ok(LockFile::Spans { raw: text, entries });
    }
    toml::from_str::<ParsedLockFile>(&text)
        .map(LockFile::Parsed)
        .map_err(|source| BaseRevError::Toml {
            path: String::from(LOCKFILE),
            source,
        })
}

fn check_resolved_workspace(workspace_root: &Path) -> Result<String, BaseRevError> {
    let root = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let script = read(&root.join(INSTALL_SCRIPT), INSTALL_SCRIPT)?;
    let commit = node_commit(&script).map_err(BaseRevError::NodeCommit)?;
    let home = cargo_home()?;
    let configs = configs_in_scope(&root, &home);
    let (graph, preloaded) = std::thread::scope(|scope| {
        let graph_handle = scope.spawn(|| resolve_graph_with_home(&root, commit, home));
        let preloaded = preload_workspace(&root, &configs);
        let graph = graph_handle.join().map_err(|_| {
            BaseRevError::Metadata(String::from("resolve_graph worker thread panicked"))
        })?;
        Ok::<_, BaseRevError>((graph, preloaded))
    })?;
    let graph = graph?;
    let preloaded = preloaded?;
    check_preloaded(&root, commit, Some(&graph), preloaded)
}

/// What Cargo resolves for the workspace at `root`, and its checkout of `commit`.
fn resolve_graph(root: &Path, commit: CommitId<'_>) -> Result<Graph, BaseRevError> {
    resolve_graph_with_home(root, commit, cargo_home()?)
}

fn resolve_graph_with_home(
    root: &Path,
    commit: CommitId<'_>,
    home: PathBuf,
) -> Result<Graph, BaseRevError> {
    let metadata_bytes = cargo_metadata_bytes(root)?;
    let resolved = Resolved::from_metadata_bytes(&metadata_bytes, home)?;
    let checkout = match locate_checkout(&resolved, commit) {
        Ok(checkout_root) => Ok(inspect_checkout(&checkout_root)?),
        Err(drift) => Err(drift),
    };
    Ok(Graph { resolved, checkout })
}

/// The package names of the pinned `base/base` tree, read from Cargo's checkout of
/// `BASE_NODE_COMMIT` for the workspace at `workspace_root`, with that commit. The checkout must
/// be the one Cargo builds the workspace's pinned packages from, at the commit, unchanged.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn pinned_checkout(workspace_root: &Path) -> Result<(String, BTreeSet<String>), String> {
    pinned_checkout_names(workspace_root).map_err(|err| err.to_string())
}

fn pinned_checkout_names(
    workspace_root: &Path,
) -> Result<(String, BTreeSet<String>), BaseRevError> {
    let root = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let script = read(&root.join(INSTALL_SCRIPT), INSTALL_SCRIPT)?;
    let commit = node_commit(&script).map_err(BaseRevError::NodeCommit)?;
    let graph = resolve_graph(&root, commit)?;
    let mut report = Report::default();
    report.graph(&graph, commit);
    match graph.checkout {
        Ok(checkout) if report.drift.is_empty() => Ok((commit.to_string(), checkout.names)),
        _ => Err(BaseRevError::Drift {
            commit: commit.to_string(),
            drift: report.drift,
        }),
    }
}

/// What a manifest or Cargo config file of another workspace (base-anvil's) does to the pinned
/// tree, as one message per override: `[patch]` of `base/base` (any spelling) or of one of
/// `names`, `[replace]`, a `[source]` replacement of `base/base`, `paths`, and `include` (whose
/// files the caller has not read).
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn overrides_in(file: &str, table: &Table, names: &BTreeSet<String>) -> Vec<String> {
    let mut report = Report::default();
    report.config(file, table, Some(names));
    let replaced = table
        .get("replace")
        .and_then(Value::as_table)
        .into_iter()
        .flat_map(Table::keys);
    report.drift.extend(replaced.map(|key| Drift::Replace {
        file: String::from(file),
        key: key.clone(),
    }));
    let mut messages: Vec<String> = report.drift.iter().map(ToString::to_string).collect();
    if table.contains_key("include") {
        messages.push(format!(
            "{file}: `include` pulls in Cargo config the watch has not read"
        ));
    }
    messages
}

/// Inspects a manifest (e.g. `base-anvil`'s `Cargo.toml`) for renamed-fork substitutes targeting
/// any package name in `names` AND for `base/base` git dependencies pinned to a ref other than
/// `commit`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn manifest_substitutes_and_pins(
    file: &str,
    table: &Table,
    commit: CommitId<'_>,
    names: &BTreeSet<String>,
) -> Vec<String> {
    let mut messages = Vec::new();
    substitutes(table, "", names, &mut |key, detail| {
        messages.push(format!("{file}: {key} {detail}"));
    });
    let mut base_deps = Vec::new();
    base_dependencies(table, "", &mut base_deps);
    for dep in base_deps {
        if !dep.reference.pins(commit) {
            messages.push(format!(
                "{file}: {} (package `{}`) points to `base/base` with {:?} instead of rev `{commit}`",
                dep.key, dep.package, dep.reference
            ));
        }
    }
    messages
}

/// Cargo's home as Cargo finds it: `$CARGO_HOME` (relative to the working directory), else
/// `$HOME/.cargo`, canonicalized when it exists so symlinked `$CARGO_HOME` paths match
/// canonicalized checkout manifest paths.
fn cargo_home() -> Result<PathBuf, BaseRevError> {
    let non_empty = |key| env::var_os(key).filter(|value: &OsString| !value.is_empty());
    let raw = if let Some(home) = non_empty("CARGO_HOME").map(PathBuf::from) {
        if home.is_absolute() {
            home
        } else {
            env::current_dir()
                .map_err(|_| BaseRevError::NoCargoHome)?
                .join(home)
        }
    } else {
        non_empty("HOME")
            .map(|home| PathBuf::from(home).join(".cargo"))
            .ok_or(BaseRevError::NoCargoHome)?
    };
    Ok(raw.canonicalize().unwrap_or(raw))
}

/// `cargo metadata --locked --format-version 1` of the workspace, run with the Cargo that runs
/// `xtask` (`$CARGO`), returning raw UTF-8 JSON bytes for zero-copy deserialization.
fn cargo_metadata_bytes(root: &Path) -> Result<Vec<u8>, BaseRevError> {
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
    Ok(output.stdout)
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

/// Workspace manifests, Cargo configs, and lockfile preloaded concurrently with `cargo metadata`.
struct PreloadedWorkspace {
    manifests: Vec<(String, Table)>,
    seen: BTreeSet<PathBuf>,
    configs: Vec<(String, Table)>,
    lockfile: LockFile,
}

fn parse_member_manifests_parallel(
    workspace_root: &Path,
    paths: &[String],
) -> Result<Vec<(PathBuf, Table)>, BaseRevError> {
    let load_one = |p: &String| -> Result<(PathBuf, Table), BaseRevError> {
        let full = workspace_root.join(p);
        let canonical = fs::canonicalize(&full).unwrap_or(full);
        Ok((canonical, parse(workspace_root, p)?))
    };
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_IO_WORKERS)
        .min(paths.len());
    if workers <= 1 || paths.len() < 4 {
        return paths.iter().map(load_one).collect();
    }
    let next = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let run_worker = || -> Result<Vec<(usize, PathBuf, Table)>, BaseRevError> {
        let mut local = Vec::new();
        while !aborted.load(Ordering::Relaxed) {
            let idx = next.fetch_add(1, Ordering::Relaxed);
            let Some(path) = paths.get(idx) else { break };
            match load_one(path) {
                Ok((c, t)) => local.push((idx, c, t)),
                Err(err) => {
                    aborted.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        Ok(local)
    };
    let mut slots: Vec<Option<(PathBuf, Table)>> = (0..paths.len()).map(|_| None).collect();
    let mut first_err: Option<BaseRevError> = None;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 0..workers.saturating_sub(1) {
            if let Ok(h) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(h);
            }
        }
        let mut absorb = |res: Result<Vec<(usize, PathBuf, Table)>, BaseRevError>| match res {
            Ok(items) => {
                for (i, c, t) in items {
                    if let Some(s) = slots.get_mut(i) {
                        *s = Some((c, t));
                    }
                }
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        };
        absorb(run_worker());
        for h in handles {
            match h.join() {
                Ok(res) => absorb(res),
                Err(_) => absorb(Err(BaseRevError::Metadata(String::from(
                    "manifest parser thread panicked",
                )))),
            }
        }
    });
    if let Some(err) = first_err {
        return Err(err);
    }
    slots
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            s.map_or_else(
                || {
                    paths.get(i).map_or_else(
                        || {
                            Err(BaseRevError::Metadata(String::from(
                                "missing manifest slot",
                            )))
                        },
                        load_one,
                    )
                },
                Ok,
            )
        })
        .collect()
}

fn preload_workspace(
    workspace_root: &Path,
    configs: &[PathBuf],
) -> Result<PreloadedWorkspace, BaseRevError> {
    let root_manifest = parse(workspace_root, ROOT_MANIFEST)?;
    let root_manifest_path = workspace_root.join(ROOT_MANIFEST);
    let mut seen =
        BTreeSet::from([fs::canonicalize(&root_manifest_path).unwrap_or(root_manifest_path)]);
    let member_paths: Vec<String> = members(&root_manifest)?
        .into_iter()
        .map(|member| format!("{}/{ROOT_MANIFEST}", member.trim_end_matches('/')))
        .collect();
    let (members_res, aux_res) = std::thread::scope(|scope| {
        let aux = std::thread::Builder::new().spawn_scoped(scope, || {
            let cfgs = load_configs(workspace_root, configs)?;
            let lock = parse_lockfile(workspace_root)?;
            Ok::<_, BaseRevError>((cfgs, lock))
        });
        let members_res = parse_member_manifests_parallel(workspace_root, &member_paths);
        let aux_res = aux.map_or_else(
            |_| {
                load_configs(workspace_root, configs)
                    .and_then(|c| Ok((c, parse_lockfile(workspace_root)?)))
            },
            |h| {
                h.join().unwrap_or_else(|_| {
                    Err(BaseRevError::Metadata(String::from(
                        "lockfile preload thread panicked",
                    )))
                })
            },
        );
        (members_res, aux_res)
    });
    let parsed_members = members_res?;
    let (loaded_configs, lockfile) = aux_res?;
    let mut manifests = Vec::with_capacity(member_paths.len().saturating_add(1));
    manifests.push((String::from(ROOT_MANIFEST), root_manifest));
    for (path, (canonical, parsed)) in member_paths.into_iter().zip(parsed_members) {
        if seen.insert(canonical) {
            manifests.push((path, parsed));
        }
    }
    Ok(PreloadedWorkspace {
        manifests,
        seen,
        configs: loaded_configs,
        lockfile,
    })
}

/// The file checks on `workspace_root` and its own Cargo configs, without `cargo metadata`.
#[cfg(test)]
fn check_workspace(workspace_root: &Path) -> Result<String, BaseRevError> {
    let script = read(&workspace_root.join(INSTALL_SCRIPT), INSTALL_SCRIPT)?;
    let commit = node_commit(&script).map_err(BaseRevError::NodeCommit)?;
    let configs = CARGO_CONFIGS.map(|config| workspace_root.join(config));
    check(workspace_root, commit, None, &configs)
}

/// The check on `workspace_root` against `commit`, with the Cargo configs `configs` and, when
/// given, what Cargo resolved and the checkout it builds from.
#[cfg(test)]
fn check(
    workspace_root: &Path,
    commit: CommitId<'_>,
    graph: Option<&Graph>,
    configs: &[PathBuf],
) -> Result<String, BaseRevError> {
    let preloaded = preload_workspace(workspace_root, configs)?;
    check_preloaded(workspace_root, commit, graph, preloaded)
}

fn check_preloaded(
    workspace_root: &Path,
    commit: CommitId<'_>,
    graph: Option<&Graph>,
    mut preloaded: PreloadedWorkspace,
) -> Result<String, BaseRevError> {
    let names = graph.and_then(Graph::names);
    let mut report = Report::default();
    for (path, manifest) in &preloaded.manifests {
        report.manifest(path, manifest, commit, names);
    }
    for member in graph.iter().flat_map(|graph| &graph.resolved.members) {
        let canonical = fs::canonicalize(member).unwrap_or_else(|_| member.clone());
        if preloaded.seen.insert(canonical) {
            let path = shown(workspace_root, member);
            let manifest = parse_toml(&path, &read(member, &path)?)?;
            report.manifest(&path, &manifest, commit, names);
        }
    }
    for (path, table) in &preloaded.configs {
        report.config(path, table, names);
    }
    report.lock(&preloaded.lockfile, commit, names);
    if let Some(graph) = graph {
        report.graph(graph, commit);
    }
    report.verdict(commit)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use std::path::Path;

    use serde_json::{Value as Json, json};

    use std::collections::BTreeSet;

    use super::{
        BaseRevError, Checkout, CommitId, Drift, GitRef, Graph, NODE_COMMIT_VAR, PinError,
        Resolved, check, check_resolved_workspace, check_workspace, configs_in_scope,
        in_cargo_checkout, is_base_repo, locate_checkout, node_commit, package_names,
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
            // Spellings Cargo's URL parser reads as github.com/base/base, which the earlier
            // hand-written reader missed (the PR-03 review's `[patch]` key probes).
            "https:github.com/base/base",
            "https://%67ithub.com/base/base",
            "https://github.com\\base\\base",
            "https:///github.com/base/base",
            "https://github.com/ba\tse/base",
            "https://github.com/base/base ",
            "https://\u{ff47}\u{ff49}\u{ff54}\u{ff48}\u{ff55}\u{ff42}.com/base/base",
            // Spellings Cargo keeps apart but GitHub serves as base/base.
            "https://github.com/%62ase/base",
            "https://github.com/base//base",
            "https://github.com./base/base",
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
            // GitHub's alias of a renamed repository cannot be told from a URL; the name rule
            // (`base_rev_binds_a_github_alias_by_name`) catches it.
            "https://github.com/base/node-reth",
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
    fn base_rev_pin_is_touched_only_by_its_assignment_and_expansions() {
        // The PR-03 bypass review ran each second line after the pin through Bash: it ended
        // with `bbbb…` (or, for `+=`, an 80-character value) while the parser read `aaaa…`.
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let script = |second: &str| {
            format!(
                "#!/usr/bin/env bash\nset -euo pipefail\nBASE_NODE_COMMIT={pin}  # pin\n\
                 {second}\nprintf \"%s\" \"$BASE_NODE_COMMIT\"\n"
            )
        };
        let other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for second in [
            format!("export BASE_NODE_COMMIT={other}"),
            format!("readonly BASE_NODE_COMMIT={other}"),
            format!("declare BASE_NODE_COMMIT={other}"),
            format!("true; BASE_NODE_COMMIT={other}"),
            format!("[ -n x ] && BASE_NODE_COMMIT={other}"),
            format!("BASE_NODE_COMMIT+={other}"),
            format!("if true; then BASE_NODE_COMMIT={other}; fi"),
            format!("printf -v BASE_NODE_COMMIT %s {other}"),
            format!("read -r BASE_NODE_COMMIT <<< {other}"),
            format!("eval BASE_NODE_COMMIT={other}"),
            String::from("unset BASE_NODE_COMMIT"),
            String::from("echo \"${BASE_NODE_COMMIT:=x}\""),
            String::from("echo \"${#BASE_NODE_COMMIT}\""),
            String::from("echo hi # BASE_NODE_COMMIT=x in a trailing comment"),
        ] {
            assert_eq!(
                node_commit(&script(&second)),
                Err(PinError::Touched {
                    var: NODE_COMMIT_VAR,
                    line: second.clone(),
                }),
                "{second}"
            );
        }
        assert_eq!(
            node_commit(&script(&format!("  BASE_NODE_COMMIT={other}"))),
            Err(PinError::Repeated(NODE_COMMIT_VAR)),
            "an indented reassignment is a second assignment"
        );
        for second in [
            "echo \"$BASE_NODE_COMMIT ${BASE_NODE_COMMIT}\" $BASE_NODE_COMMIT/x",
            "# export BASE_NODE_COMMIT=b (a comment)",
            "   # BASE_NODE_COMMIT+=b (an indented comment)",
            "MY_BASE_NODE_COMMIT=1; BASE_NODE_COMMIT_URL=2; echo $BASE_NODE_COMMITS",
        ] {
            assert_eq!(node_commit(&script(second)), Ok(CommitId(pin)), "{second}");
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

    /// The fake checkout directory of `id` under [`CARGO_HOME`].
    fn checkout_dir(id: &str) -> String {
        format!("{CARGO_HOME}/git/checkouts/base-802e34d283bf5a58/{id}")
    }

    /// The manifest Cargo builds `crate_dir` of `base/base` from, in its checkout of `id`.
    fn checkout_manifest(id: &str, crate_dir: &str) -> String {
        format!("{}/crates/{crate_dir}/Cargo.toml", checkout_dir(id))
    }

    /// The source id `cargo metadata` prints for a package resolved from `base/base`.
    fn resolved_source(request: &str, resolved: &str) -> String {
        format!("git+https://github.com/base/base?rev={request}#{resolved}")
    }

    /// The package names of the fake pinned tree.
    const TREE: [&str; 3] = [
        "base-common-chains",
        "base-common-evm",
        "base-common-precompiles",
    ];

    /// One `packages` entry of `cargo metadata`; `deps` are (name, source) of its requests.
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

    /// The `cargo metadata` of a workspace whose members are `members` (each with the edges
    /// (crate name, package id) it resolves) and whose other packages are `others`.
    fn graph_metadata(members: &[(Json, &[(&str, &str)])], others: &[Json]) -> Json {
        let nodes: Vec<Json> = members
            .iter()
            .map(|(member, edges)| {
                let deps: Vec<Json> = edges
                    .iter()
                    .map(|(name, pkg)| json!({ "name": name, "pkg": pkg, "dep_kinds": [] }))
                    .collect();
                json!({ "id": member.get("id"), "deps": deps })
            })
            .collect();
        let ids: Vec<Json> = members
            .iter()
            .filter_map(|(member, _)| member.get("id").cloned())
            .collect();
        let mut packages: Vec<Json> = members.iter().map(|(member, _)| member.clone()).collect();
        packages.extend(others.iter().cloned());
        json!({
            "packages": packages,
            "workspace_members": ids,
            "resolve": { "nodes": nodes, "root": null },
        })
    }

    /// The pinned `base-common-chains`, built from the checkout of [`PINNED`].
    fn pinned_chains() -> Json {
        package(
            "chains-id",
            "base-common-chains",
            Some(&resolved_source(PINNED, PINNED)),
            &checkout_manifest(&PINNED[..7], "common/chains"),
            &[],
        )
    }

    /// The member `sim` of [`pinned_workspace`] at `root`, requesting both base crates.
    fn sim_member(root: &Path) -> Json {
        let request = format!("git+https://github.com/base/base?rev={PINNED}");
        package(
            "path+file:///ws/crates/sim#0.1.0",
            "sim",
            None,
            &root.join("crates/sim/Cargo.toml").to_string_lossy(),
            &[
                ("base-common-evm", &request),
                ("base-common-chains", &request),
            ],
        )
    }

    /// `cargo metadata` for [`pinned_workspace`] at `root`: the member `sim` and both base
    /// crates, `base-common-evm` with `evm_source` built from `evm_manifest`, plus `extra`
    /// members (each resolving `base_common_chains` to the pinned package).
    fn metadata(root: &Path, evm_source: &str, evm_manifest: &str, extra: Vec<Json>) -> Json {
        let sim_edges: &[(&str, &str)] = &[
            ("base_common_evm", "evm-id"),
            ("base_common_chains", "chains-id"),
        ];
        let extra_edges: &[(&str, &str)] = &[("base_common_chains", "chains-id")];
        let mut members = vec![(sim_member(root), sim_edges)];
        members.extend(extra.into_iter().map(|member| (member, extra_edges)));
        let evm = package(
            "evm-id",
            "base-common-evm",
            Some(evm_source),
            evm_manifest,
            &[],
        );
        graph_metadata(&members, &[pinned_chains(), evm])
    }

    fn resolved(metadata: &Json) -> Resolved {
        Resolved::from_metadata(metadata, PathBuf::from(CARGO_HOME)).expect("fixture metadata")
    }

    /// The checkout of [`PINNED`] as found on disk: clean, at the commit, naming [`TREE`].
    fn clean_checkout() -> Checkout {
        Checkout {
            root: PathBuf::from(checkout_dir(&PINNED[..7])),
            head: Some(String::from(PINNED)),
            dirty: Vec::new(),
            names: TREE.iter().map(|name| String::from(*name)).collect(),
        }
    }

    fn check_graph(root: &Path, graph: &Graph) -> Result<String, BaseRevError> {
        let configs = [root.join(".cargo/config.toml")];
        check(root, CommitId(PINNED), Some(graph), &configs)
    }

    fn check_resolved(root: &Path, metadata: &Json) -> Result<String, BaseRevError> {
        let graph = Graph {
            resolved: resolved(metadata),
            checkout: Ok(clean_checkout()),
        };
        check_graph(root, &graph)
    }

    /// The `cargo metadata` of [`pinned_workspace`] with both base crates in the checkout.
    fn pinned_metadata(root: &Path) -> Json {
        metadata(
            root,
            &resolved_source(PINNED, PINNED),
            &checkout_manifest(&PINNED[..7], "common/evm"),
            Vec::new(),
        )
    }

    fn substituted(package: &str, source: &str, manifest: &str) -> Drift {
        Drift::Substituted {
            package: String::from(package),
            source: String::from(source),
            manifest: String::from(manifest),
        }
    }

    fn not_built(package: &str) -> Drift {
        Drift::NotBuilt {
            package: String::from(package),
        }
    }

    fn edge(dependency: &str, package: &str) -> Drift {
        Drift::Edge {
            member: String::from("sim"),
            dependency: String::from(dependency),
            package: String::from(package),
        }
    }

    #[test]
    fn base_rev_passes_when_cargo_builds_the_pinned_checkout() {
        let ws = pinned_workspace();
        let summary = check_resolved(ws.root(), &pinned_metadata(ws.root()))
            .expect("Cargo builds the pinned checkout");
        assert!(
            summary.contains("Cargo builds 2 base/base packages from its checkout"),
            "{summary}"
        );
        assert!(
            summary.contains("one of the checkout's 3 packages"),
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
            [
                substituted(
                    "base-common-evm 0.0.0",
                    &resolved_source(PINNED, PINNED),
                    &vendored.to_string_lossy()
                ),
                not_built("base-common-evm 0.0.0"),
                edge("base_common_evm", "evm-id"),
            ]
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
                substituted(
                    "base-common-evm 0.0.0",
                    &source,
                    &checkout_manifest(&OTHER[..7], "common/evm")
                ),
                not_built("base-common-evm 0.0.0"),
                edge("base_common_evm", "evm-id"),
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
    fn base_rev_binds_packages_by_name_against_a_paths_override() {
        // Review route (a): `paths` in a tracked `.cargo/config.toml` moved seven base crates
        // onto a fork with no change to any manifest or to Cargo.lock ("10 locked … builds 3").
        let ws = pinned_workspace();
        ws.write(
            ".cargo/config.toml",
            "paths = [\"vendor/base-fork/crates/common/chains\"]\n",
        );
        let fork = ws
            .root()
            .join("vendor/base-fork/crates/common/chains/Cargo.toml");
        let chains = package(
            "path+file:///ws/vendor/base-fork/crates/common/chains#0.0.0",
            "base-common-chains",
            None,
            &fork.to_string_lossy(),
            &[],
        );
        let evm = package(
            "evm-id",
            "base-common-evm",
            Some(&resolved_source(PINNED, PINNED)),
            &checkout_manifest(&PINNED[..7], "common/evm"),
            &[],
        );
        let sim_edges: &[(&str, &str)] = &[
            ("base_common_evm", "evm-id"),
            (
                "base_common_chains",
                "path+file:///ws/vendor/base-fork/crates/common/chains#0.0.0",
            ),
        ];
        let meta = graph_metadata(&[(sim_member(ws.root()), sim_edges)], &[chains, evm]);
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::PathsOverride {
                    file: String::from(".cargo/config.toml"),
                },
                substituted(
                    "base-common-chains 0.0.0",
                    "none: a path package",
                    &fork.to_string_lossy()
                ),
                not_built("base-common-chains 0.0.0"),
                edge(
                    "base_common_chains",
                    "path+file:///ws/vendor/base-fork/crates/common/chains#0.0.0"
                ),
            ]
        );
    }

    #[test]
    fn base_rev_refuses_a_replace_table() {
        // Review route (b): `[replace]` keyed by the canonical URL is never a `[patch]`; Cargo
        // keeps the base entry in the lock, adds `replace`, and builds the fork.
        let ws = pinned_workspace();
        let rev = format!("rev = \"{PINNED}\"");
        let key = "https://github.com/base/base#base-common-evm@0.0.0";
        ws.write(
            "Cargo.toml",
            &format!(
                "{}\n[replace]\n\"{key}\" = {{ path = \"vendor/base-fork/crates/common/evm\" }}\n",
                root_manifest(&rev)
            ),
        );
        ws.write(
            "Cargo.lock",
            &lockfile(PINNED).replace(
                &format!("name = \"base-common-evm\"\nversion = \"0.0.0\"\nsource = \"git+https://github.com/base/base?rev={PINNED}#{PINNED}\"\n"),
                &format!("name = \"base-common-evm\"\nversion = \"0.0.0\"\nsource = \"git+https://github.com/base/base?rev={PINNED}#{PINNED}\"\nreplace = \"base-common-evm 0.0.0\"\n"),
            ),
        );
        let fork = ws
            .root()
            .join("vendor/base-fork/crates/common/evm/Cargo.toml");
        let meta = metadata(ws.root(), "", &fork.to_string_lossy(), Vec::new());
        let meta = serde_json::from_str::<Json>(
            &meta
                .to_string()
                .replace("\"source\":\"\"", "\"source\":null"),
        )
        .expect("fixture JSON");
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::Replace {
                    file: String::from("Cargo.toml"),
                    key: String::from(key),
                },
                Drift::LockedReplace {
                    package: String::from("base-common-evm 0.0.0"),
                    replace: String::from("base-common-evm 0.0.0"),
                },
                substituted(
                    "base-common-evm 0.0.0",
                    "none: a path package",
                    &fork.to_string_lossy()
                ),
                not_built("base-common-evm 0.0.0"),
                edge("base_common_evm", "evm-id"),
            ]
        );
    }

    #[test]
    fn base_rev_reads_every_patch_key_spelling_cargo_reads() {
        // Review route (c): each of these keys patched base/base for Cargo, and the earlier
        // reader passed all seven.
        let rev = format!("rev = \"{PINNED}\"");
        for key in [
            "https:github.com/base/base",
            "https://%67ithub.com/base/base",
            "https://github.com\\\\base\\\\base",
            "https:///github.com/base/base",
            "https://github.com/ba\\tse/base",
            "https://github.com/base/base ",
            "https://\u{ff47}\u{ff49}\u{ff54}\u{ff48}\u{ff55}\u{ff42}.com/base/base",
        ] {
            let ws = pinned_workspace();
            ws.write(
                "Cargo.toml",
                &format!(
                    "{}\n[patch.\"{key}\"]\nbase-common-precompiles = {{ path = \"vendor/p\" }}\n",
                    root_manifest(&rev)
                ),
            );
            let parsed: toml::Table = toml::from_str(
                &std::fs::read_to_string(ws.root().join("Cargo.toml")).expect("read"),
            )
            .expect("valid TOML");
            let written = parsed
                .get("patch")
                .and_then(toml::Value::as_table)
                .and_then(|patch| patch.keys().next().cloned())
                .unwrap_or_default();
            assert_eq!(
                drift_of(check_workspace(ws.root())),
                [Drift::Patch {
                    file: String::from("Cargo.toml"),
                    key: format!("patch.\"{written}\""),
                }],
                "{key}"
            );
        }
    }

    #[test]
    fn base_rev_refuses_a_patch_of_a_base_package_under_any_source() {
        // A `[patch]` keyed by another source that Cargo still applies (a GitHub alias) is
        // caught by the package it patches.
        let ws = pinned_workspace();
        let rev = format!("rev = \"{PINNED}\"");
        ws.write(
            "Cargo.toml",
            &format!(
                "{}\n[patch.\"https://github.com/base/node-reth\"]\n\
                 base-common-precompiles = {{ path = \"vendor/p\" }}\n\
                 unrelated = {{ path = \"vendor/u\" }}\n",
                root_manifest(&rev)
            ),
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &pinned_metadata(ws.root()))),
            [Drift::Patch {
                file: String::from("Cargo.toml"),
                key: String::from(
                    "patch.\"https://github.com/base/node-reth\".base-common-precompiles"
                ),
            }]
        );
    }

    #[test]
    fn base_rev_follows_cargo_config_includes() {
        // Review route (d): `include` in a tracked config pulled in a canonical `[patch]` that
        // the config scan never read.
        let ws = pinned_workspace();
        ws.write(".cargo/config.toml", "include = [\"extra.toml\"]\n");
        ws.write(
            ".cargo/extra.toml",
            "include = [{ path = \"nested/more.toml\" }, { path = \"absent.toml\", optional = true }]\n",
        );
        ws.write(
            ".cargo/nested/more.toml",
            "include = [\"../extra.toml\"]\n\
             [patch.\"https://github.com/base/base\"]\n\
             base-common-precompiles = { path = \"vendor/p\" }\n",
        );
        assert_eq!(
            drift_of(check_workspace(ws.root())),
            [Drift::Patch {
                file: String::from(".cargo/nested/more.toml"),
                key: String::from("patch.\"https://github.com/base/base\""),
            }],
            "nested includes resolve against the including file, and a cycle ends"
        );

        ws.write(".cargo/config.toml", "include = [\"missing.toml\"]\n");
        assert!(
            matches!(check_workspace(ws.root()), Err(BaseRevError::Read { path, .. }) if path == ".cargo/missing.toml"),
            "a required include that is missing fails, as it does in Cargo"
        );
        for include in [
            "include = \"extra.toml\"",
            "include = [1]",
            "include = [{ optional = true }]",
            "include = [{ path = \"extra.toml\", optional = \"yes\" }]",
        ] {
            ws.write(".cargo/config.toml", &format!("{include}\n"));
            assert!(
                matches!(
                    check_workspace(ws.root()),
                    Err(BaseRevError::Include { .. })
                ),
                "{include}: an include the check cannot follow is refused"
            );
        }
    }

    #[test]
    fn base_rev_binds_a_github_alias_by_name() {
        // Review route (e): `base/node-reth` is GitHub's alias of base/base. Taking
        // base-common-evm from it at the pre-Denim commit passed ("1 base/base dependencies").
        let alias = "https://github.com/base/node-reth";
        let old = "5034ef80bc90261ff6c4841fdf4baed34283abad";
        let ws = pinned_workspace();
        let rev = format!("rev = \"{PINNED}\"");
        ws.write(
            "Cargo.toml",
            &root_manifest(&rev).replace(
                &format!("base-common-evm = {{ git = \"https://github.com/base/base\", {rev}"),
                &format!("base-common-evm = {{ git = \"{alias}\", rev = \"{old}\""),
            ),
        );
        let alias_source = format!("git+{alias}?rev={old}#{old}");
        ws.write(
            "Cargo.lock",
            &lockfile(PINNED).replace(
                &format!("git+https://github.com/base/base?rev={PINNED}#{PINNED}\"\n\n[[package]]\nname = \"revm\""),
                &format!("{alias_source}\"\n\n[[package]]\nname = \"revm\""),
            ),
        );
        let alias_manifest = format!(
            "{CARGO_HOME}/git/checkouts/node-reth-2c980db029fb3372/5034ef8/crates/common/evm/Cargo.toml"
        );
        let meta = metadata(ws.root(), &alias_source, &alias_manifest, Vec::new());
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::Substitute {
                    manifest: String::from("Cargo.toml"),
                    key: String::from("workspace.dependencies.base-common-evm"),
                    found: format!("git `{alias}`"),
                },
                Drift::LockedSubstitute {
                    package: String::from("base-common-evm 0.0.0"),
                    source: alias_source.clone(),
                },
                substituted("base-common-evm 0.0.0", &alias_source, &alias_manifest),
                edge("base_common_evm", "evm-id"),
            ]
        );
    }

    #[test]
    fn base_rev_binds_a_renamed_fork_by_its_crate_name() {
        // A fork renamed into place keeps the crate name the code imports while its package
        // name is not one of the tree's; the member edge shows it.
        let ws = pinned_workspace();
        let rev = format!("rev = \"{PINNED}\"");
        let fork = "https://github.com/someone/fork";
        ws.write(
            "Cargo.toml",
            &root_manifest(&rev).replace(
                &format!("base-common-evm = {{ git = \"https://github.com/base/base\", {rev}"),
                &format!("base-common-evm = {{ package = \"evm-fork\", git = \"{fork}\", rev = \"{OTHER}\""),
            ),
        );
        ws.write(
            "Cargo.lock",
            &lockfile(PINNED).replace(
                &format!("name = \"base-common-evm\"\nversion = \"0.0.0\"\nsource = \"git+https://github.com/base/base?rev={PINNED}#{PINNED}\""),
                &format!("name = \"evm-fork\"\nversion = \"0.0.0\"\nsource = \"git+{fork}?rev={OTHER}#{OTHER}\""),
            ),
        );
        let fork_source = format!("git+{fork}?rev={OTHER}#{OTHER}");
        let fork_package = package(
            "evm-fork-id",
            "evm-fork",
            Some(&fork_source),
            "/cargo-home/git/checkouts/fork-0123456789abcdef/2222222/Cargo.toml",
            &[],
        );
        let sim_edges: &[(&str, &str)] = &[
            ("base_common_evm", "evm-fork-id"),
            ("base_common_chains", "chains-id"),
        ];
        let meta = graph_metadata(
            &[(sim_member(ws.root()), sim_edges)],
            &[pinned_chains(), fork_package],
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &meta)),
            [
                Drift::Substitute {
                    manifest: String::from("Cargo.toml"),
                    key: String::from("workspace.dependencies.base-common-evm"),
                    found: format!("git `{fork}` as package `evm-fork`"),
                },
                edge("base_common_evm", "evm-fork-id"),
            ]
        );
    }

    #[test]
    fn base_rev_requires_the_exact_pinned_source_in_the_lock() {
        // A `.git` spelling resolves the same commit but is another source id for Cargo.
        let ws = pinned_workspace();
        let spelled = format!("git+https://github.com/base/base.git?rev={PINNED}#{PINNED}");
        ws.write(
            "Cargo.lock",
            &lockfile(PINNED).replacen(
                &format!("git+https://github.com/base/base?rev={PINNED}#{PINNED}"),
                &spelled,
                1,
            ),
        );
        assert_eq!(
            drift_of(check_resolved(ws.root(), &pinned_metadata(ws.root()))),
            [Drift::LockedSubstitute {
                package: String::from("base-common-chains 0.0.0"),
                source: spelled,
            }]
        );
    }

    #[test]
    fn base_rev_requires_a_clean_checkout_at_the_commit() {
        let ws = pinned_workspace();
        let checkout = Checkout {
            head: Some(String::from(OTHER)),
            dirty: vec![String::from(" M crates/common/evm/src/lib.rs")],
            ..clean_checkout()
        };
        let graph = Graph {
            resolved: resolved(&pinned_metadata(ws.root())),
            checkout: Ok(checkout),
        };
        let root = checkout_dir(&PINNED[..7]);
        assert_eq!(
            drift_of(check_graph(ws.root(), &graph)),
            [
                Drift::Checkout {
                    reason: format!("{root} is at {OTHER}, not at the commit"),
                },
                Drift::Checkout {
                    reason: format!(
                        "{root} differs from the commit: ` M crates/common/evm/src/lib.rs`"
                    ),
                },
            ]
        );
    }

    #[test]
    fn base_rev_locates_exactly_one_checkout_of_the_pinned_packages() {
        let ws = pinned_workspace();
        let commit = CommitId(PINNED);
        let located = locate_checkout(&resolved(&pinned_metadata(ws.root())), commit);
        assert_eq!(located, Ok(PathBuf::from(checkout_dir(&PINNED[..7]))));

        // A full swap leaves no package with the pinned source: nothing to bind names to.
        let swapped = metadata(
            ws.root(),
            &resolved_source(OTHER, OTHER),
            &checkout_manifest(&OTHER[..7], "common/evm"),
            Vec::new(),
        );
        let swapped = serde_json::from_str::<Json>(&swapped.to_string().replace(
            &resolved_source(PINNED, PINNED),
            &resolved_source(OTHER, OTHER),
        ))
        .expect("fixture JSON");
        assert!(
            matches!(
                locate_checkout(&resolved(&swapped), commit),
                Err(Drift::Checkout { .. })
            ),
            "no pinned package, no checkout"
        );

        // Two checkout directories of the commit (one planted): ambiguous.
        let planted = metadata(
            ws.root(),
            &resolved_source(PINNED, PINNED),
            &format!(
                "{CARGO_HOME}/git/checkouts/base-0000000000000000/{}/crates/common/evm/Cargo.toml",
                &PINNED[..7]
            ),
            Vec::new(),
        );
        assert!(
            matches!(locate_checkout(&resolved(&planted), commit), Err(Drift::Checkout { reason }) if reason.contains("more than one checkout")),
            "two checkouts are refused"
        );
        let graph = Graph {
            resolved: resolved(&planted),
            checkout: locate_checkout(&resolved(&planted), commit).map(|_| clean_checkout()),
        };
        assert!(
            drift_of(check_graph(ws.root(), &graph))
                .iter()
                .any(|drift| matches!(drift, Drift::Checkout { .. })),
            "the check fails when the checkout cannot be located"
        );
    }

    #[test]
    fn base_rev_reads_the_package_names_of_a_tree() {
        let tree = Scratch::new("base-rev-names");
        tree.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        tree.write(
            "crates/common/evm/Cargo.toml",
            "[package]\nname = \"base-common-evm\"\nversion.workspace = true\n",
        );
        tree.write(
            "crates/common/chains/Cargo.toml",
            "[package]\nname = \"base-common-chains\"\n",
        );
        tree.write("crates/broken/Cargo.toml", "[package\nname = ");
        tree.write(
            ".git/modules/x/Cargo.toml",
            "[package]\nname = \"hidden\"\n",
        );
        let names = package_names(tree.root()).expect("walk the tree");
        assert_eq!(
            names,
            BTreeSet::from([
                String::from("base-common-chains"),
                String::from("base-common-evm")
            ])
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
                "{CARGO_HOME}/git/checkouts/base-anvil-802e34d283bf5a58/{}/Cargo.toml",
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
        let distinct: BTreeSet<_> = configs.iter().collect();
        assert_eq!(distinct.len(), configs.len(), "no config is read twice");
    }

    #[test]
    fn base_rev_from_metadata_bytes_rejects_malformed_and_missing_sections() {
        let home = PathBuf::from(CARGO_HOME);
        assert!(matches!(
            Resolved::from_metadata_bytes(b"{not-json", home.clone()),
            Err(BaseRevError::Metadata(msg)) if msg.contains("unreadable JSON")
        ));
        assert!(matches!(
            Resolved::from_metadata_bytes(b"{}", home.clone()),
            Err(BaseRevError::Metadata(msg)) if msg.contains("no workspace_members")
        ));
        assert!(matches!(
            Resolved::from_metadata_bytes(br#"{"workspace_members":[]}"#, home.clone()),
            Err(BaseRevError::Metadata(msg)) if msg.contains("no packages")
        ));
        assert!(matches!(
            Resolved::from_metadata_bytes(
                br#"{"workspace_members":[],"packages":[]}"#,
                home
            ),
            Err(BaseRevError::Metadata(msg)) if msg.contains("no resolve.nodes")
        ));
    }

    #[test]
    fn base_rev_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = check_resolved_workspace(root);
        assert!(summary.is_ok(), "check-base-rev failed: {summary:?}");
        let summary = summary.unwrap_or_default();
        assert!(
            summary.contains("Cargo builds") && summary.contains("checkout's"),
            "the workspace check runs cargo metadata and binds names: {summary}"
        );
    }

    #[test]
    fn base_rev_ascii_fast_path_matches_normalised_repo_across_edge_cases() {
        let cases = [
            "",
            "https://github.com/base/base",
            "https://github.com/base/base.git",
            "https://github.com/base/base.git/",
            "https://github.com/base/base/",
            "https://github.com/base//base///",
            "HTTPS://GITHUB.COM/BASE/BASE.GIT",
            "http://www.github.com./Base/Base",
            "http://www.www.github.com/base/base",
            "ssh://git@github.com:22/base/base.git",
            "ssh://user:pass@github.com/base/base",
            "git://github.com:443/base/base",
            "https://github.com:99999/base/base",
            "https://github.com:/base/base",
            "https://github.com",
            "https://github.com/",
            "https://github.com/base",
            "https://github.com/base/base/extra",
            "https://github.com/base/base/x/..",
            "https://github.com/base/./base",
            "https://github.com/base/base.git.git",
            "https://github.com/base/base.",
            "https://github.com/base/base?rev=123",
            "https://github.com/base/base#main",
            "https://github..com/base/base",
            "https://xn--github-abc.com/base/base",
            "https:///github.com/base/base",
            "https:github.com/base/base",
            "https://github.com\\base\\base",
            "https://github.com/base/base ",
            " https://github.com/base/base",
            "https://github.com/ba\tse/base",
            "https://127.0.0.1/base/base",
            "https://gitlab.com/base/base",
            "git@github.com:base/base.git",
            "git@github.com:base/base-anvil.git",
            "ftp://github.com/base/base",
        ];
        for url in cases {
            let expected = super::normalised_repo(url) == super::BASE_REPO;
            assert_eq!(is_base_repo(url), expected, "mismatch for URL {url:?}");
        }
    }

    #[test]
    fn base_rev_parallel_package_names_walks_deep_workspace_and_skips_git_and_broken_toml() {
        let tree = Scratch::new("base-rev-deep-names");
        tree.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*/*\"]\n");
        let mut expected = BTreeSet::new();
        for group in ["common", "execution", "proof", "consensus"] {
            for idx in 0..8usize {
                let crate_name = format!("base-{group}-c{idx}");
                tree.write(
                    &format!("crates/{group}/c{idx}/Cargo.toml"),
                    &format!("[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\n"),
                );
                tree.write(
                    &format!("crates/{group}/c{idx}/src/lib.rs"),
                    "pub fn ok() {}\n",
                );
                expected.insert(crate_name);
            }
        }
        tree.write(
            "bin/node/Cargo.toml",
            "[package]\nname = \"base-node-bin\"\n",
        );
        expected.insert(String::from("base-node-bin"));
        tree.write("crates/common/broken/Cargo.toml", "[package\nname = ");
        tree.write(
            ".git/worktrees/hidden/Cargo.toml",
            "[package]\nname = \"must-not-appear\"\n",
        );
        let found = package_names(tree.root()).expect("parallel walk succeeds");
        assert_eq!(found, expected);
    }

    #[test]
    fn base_rev_streaming_deps_filter_handles_null_and_mixed_sources() {
        let meta = json!({
            "workspace_members": ["m1"],
            "packages": [
                {
                    "id": "m1",
                    "name": "member-one",
                    "version": "0.1.0",
                    "source": null,
                    "manifest_path": "/ws/Cargo.toml",
                    "dependencies": [
                        { "name": "serde", "source": "registry+https://github.com/rust-lang/crates.io-index" },
                        { "name": "local-crate", "source": null },
                        { "name": "base-common-evm", "source": format!("git+https://github.com/base/base?rev={PINNED}") }
                    ]
                },
                {
                    "id": "dep1",
                    "name": "dep-null-deps",
                    "version": "0.1.0",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "manifest_path": "/reg/Cargo.toml",
                    "dependencies": null
                }
            ],
            "resolve": {
                "nodes": [
                    { "id": "m1", "deps": [{ "name": "dep_null_deps", "pkg": "dep1" }] },
                    { "id": "dep1", "deps": [] }
                ]
            }
        });
        let res = Resolved::from_metadata(&meta, PathBuf::from(CARGO_HOME)).expect("valid meta");
        assert_eq!(res.requests.len(), 1);
        assert_eq!(
            res.requests.first().map(|r| r.dependency.as_str()),
            Some("base-common-evm")
        );
        assert_eq!(res.edges.len(), 1);
        assert_eq!(
            res.edges.first().map(|e| e.crate_name.as_str()),
            Some("dep_null_deps")
        );
    }

    #[test]
    fn base_rev_fast_lockfile_scanner_matches_toml_across_edge_cases() {
        let standard = "\
# comment\r\n\
version = 4 # trailing\r\n\
\r\n\
[[package]]\r\n\
name = \"alpha\"\r\n\
version = \"0.1.0\"\r\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\r\n\
checksum = \"0123456789abcdef0123456789abcdef\"\r\n\
dependencies = [\r\n\
 \"beta\",\r\n\
 \"gamma 1.0.0\"\r\n\
]\r\n\
\r\n\
[[package]]\n\
name = \"beta\"\n\
version = \"0.2.0\"\n\
replace = \"alpha 0.1.0\"\n\
dependencies = [\"gamma\", \"delta\"]\n\
\n\
[[package]]\n\
name = \"gamma\"\n\
version = \"1.0.0\"\n\
dependencies = []\n";
        let spans =
            super::parse_lockfile_fast(standard).expect("standard lockfile takes fast path");
        let parsed: super::ParsedLockFile = toml::from_str(standard).expect("valid TOML");
        assert_eq!(spans.len(), parsed.package.len());
        let fast = super::LockFile::Spans {
            raw: String::from(standard),
            entries: spans,
        };
        let mut fast_rows = Vec::new();
        fast.for_each_package(|n, v, s, r| {
            fast_rows.push((
                n.map(str::to_owned),
                v.map(str::to_owned),
                s.map(str::to_owned),
                r.map(str::to_owned),
            ));
        });
        let dom_rows: Vec<_> = parsed
            .package
            .into_iter()
            .map(|p| (p.name, p.version, p.source, p.replace))
            .collect();
        assert_eq!(fast_rows, dom_rows);

        // Non-standard / malformed cases must return None so toml::from_str handles them.
        assert!(
            super::parse_lockfile_fast("[[package]]\nname = \"a\"\nname = \"b\"\n").is_none(),
            "duplicate field must fall back to TOML"
        );
        assert!(
            super::parse_lockfile_fast("[[package]]\nname = \"a\\nb\"\n").is_none(),
            "escaped string must fall back to TOML"
        );
        assert!(
            super::parse_lockfile_fast("[[package]]\nname = \"a\"\ndependencies = [\n \"b\"\n")
                .is_none(),
            "unclosed dependencies array must fall back to TOML"
        );
        assert!(
            super::parse_lockfile_fast("[[package]]\nunknown = \"x\"\n").is_none(),
            "unknown key must fall back to TOML"
        );
    }

    #[test]
    fn base_rev_streaming_resolve_filter_handles_any_field_order() {
        let meta = json!({
            "resolve": {
                "nodes": [
                    { "id": "other", "deps": [{ "name": "ignored", "pkg": "p0" }] },
                    { "deps": [{ "name": "kept_dep", "pkg": "other" }], "id": "m1" }
                ]
            },
            "workspace_members": ["m1"],
            "packages": [
                { "id": "m1", "name": "member", "version": "0.1.0", "manifest_path": "/ws/Cargo.toml" },
                { "id": "other", "name": "other", "version": "0.1.0", "manifest_path": "/reg/Cargo.toml" }
            ]
        });
        let res = Resolved::from_metadata(&meta, PathBuf::from(CARGO_HOME)).expect("valid meta");
        assert_eq!(res.edges.len(), 1);
        assert_eq!(
            res.edges.first().map(|e| e.crate_name.as_str()),
            Some("kept_dep")
        );
    }
}
