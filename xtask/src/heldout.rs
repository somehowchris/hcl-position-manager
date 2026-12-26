//! `xtask check-heldout`: held-out benchmark addresses stay in their allowlisted files (ADR-010, D6).
//!
//! The held-out benchmark accounts (`STATE.md` §5, `HO-01` to `HO-03`) are validation targets that
//! code, tests and public docs must never special-case. This check scans every tracked text file
//! (`git ls-files`) for 40-hex-digit candidates: standalone tokens with or without a `0x` prefix, in
//! any letter case, and every 40-digit window of a longer hex run, so an address embedded in an
//! ABI word, calldata or bytecode is found too. Each candidate is normalised to `0x` followed by
//! lowercase hex and hashed with SHA-256. A digest equal to a held-out digest is a violation unless
//! the file is one of the [`ALLOWLIST`] paths, matched exactly, and that path may name that account:
//! example 04 may name `HO-02` only (D6), the governance files any of the three.
//!
//! No file is skipped: one holding NUL bytes (UTF-16 or UTF-32 text, a stray NUL, an image) is read
//! with its NUL bytes removed ([`readable`]), so text in a wide encoding reads as ASCII.
//!
//! An address spelled in pieces is found too ([`sightings`]): hex pieces separated only by `0x`
//! prefixes, digit-group underscores, commas, whitespace, quotes, a backslash before a line break,
//! `+`, Markdown emphasis, zero-width characters or HTML tags (`<wbr/>`) are read as one run (a 20-byte array `[0xab, 0xcd, …]`, `uint!(0xabcd_ef01…_U160)`, a
//! string continued across lines, `concat!("abcd", "ef01…")`), and so is text behind a numeric
//! character reference or an escape that spells an ASCII letter or digit (`&#50;`, `&#x32;`,
//! `\x32`, `2`, `\u{32}`), which a page or a string literal turns back into the address. An
//! address computed by code (decimal bytes, arithmetic) is out of reach of a text scan; ADR-010
//! bans special-casing an account, and review owns what a scan cannot see.
//!
//! No symlink is followed, and none may be tracked: a link is a violation wherever it points, as is
//! a tracked file that the working tree replaces with one. The allowlist holds paths, and a link
//! would let an allowlisted file's content appear under a path the allowlist does not name (a link
//! under `crates/` to example 04). The index decides what is a link (`git ls-files --stage`, mode
//! `120000`), so a checkout without symlink support cannot hide one; no symlink is allowlisted, so
//! committing one needs a change to this policy. No submodule (mode `160000`) may be tracked
//! either: its files belong to another repository, this scan cannot read them, and code here could
//! still `include_str!` them.
//!
//! The scan reads the working tree, so no tracked file may set the `working-tree-encoding` or
//! `filter` attribute (`git check-attr`): either makes the checked-out text differ from the
//! committed text (an EBCDIC checkout of a UTF-8 blob, a smudge filter), and the commit is what is
//! published.
//!
//! `xtask` holds only the digests ([`HELD_OUT`]), never an address, so this file is not itself a
//! place the addresses live. A bare and a `0x`-prefixed token normalise to the same string, so one
//! digest per account covers both forms.
#![expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module shared with `docs::check`; plain `pub` trips unreachable_pub"
)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use alloy_primitives::{B256, b256};
use sha2::{Digest as _, Sha256};

/// Hex digits in an EVM address.
const ADDRESS_HEX_DIGITS: usize = 40;

/// The `0x` prefix every candidate is normalised to before hashing.
const HEX_PREFIX: &[u8; 2] = b"0x";

/// A held-out benchmark account, known to `xtask` only by the SHA-256 digest of its normal form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldOut {
    /// Registry id from `STATE.md` §5 (safe to print; the address is not).
    pub(crate) id: &'static str,
    /// `sha256("0x" ‖ lowercase 40-hex address)`.
    pub(crate) digest: B256,
}

/// Digests of the held-out benchmark addresses registered in `STATE.md` §5.
pub(crate) const HELD_OUT: [HeldOut; 3] = [
    HeldOut {
        id: "HO-01",
        digest: b256!("e7bbaf2cde89947b1669262e834784f3571c434497cdf4046e96e0fd6c724887"),
    },
    HeldOut {
        id: "HO-02",
        digest: b256!("312323003935d6dc2339a3ccd14816d8cdb55a26466d9c698adb0c776d38c12e"),
    },
    HeldOut {
        id: "HO-03",
        digest: b256!("07aefc70b3c07858eccbe5b1e0164f00aba4030dd58d35ea0d58b8dbaf55f596"),
    },
];

/// Which held-out accounts an allowlisted file may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    /// Any of [`HELD_OUT`]: the governance and policy files that already did on `main`.
    Any,
    /// Only the account with this id.
    Only(&'static str),
}

impl Names {
    fn permits(self, id: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Only(allowed) => allowed == id,
        }
    }
}

/// A tracked file that may carry held-out addresses, and which ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Holder {
    /// Workspace-relative path, matched exactly.
    path: &'static str,
    names: Names,
}

impl Holder {
    const fn any(path: &'static str) -> Self {
        Self {
            path,
            names: Names::Any,
        }
    }
}

/// The only tracked files that may carry a held-out address: example 04, for `HO-02` alone (owner
/// decision D6), and the thirteen governance and policy files that already did on `main` at
/// `6002a32`.
const ALLOWLIST: [Holder; 14] = [
    Holder::any(".opengrep/rules/hpm-rust-security.yaml"),
    Holder::any(".opengrep/rules/hpm-web-guards.yaml"),
    Holder::any("PLAN.md"),
    Holder::any("STATE.md"),
    Holder::any("docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md"),
    Holder::any("docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md"),
    Holder::any("docs/reviews/heldout-analytics-validation.md"),
    Holder::any("docs/reviews/phase1-verification.md"),
    Holder::any("docs/specs/04-position-accounting.md"),
    Holder::any("docs/specs/09-cli-and-api.md"),
    Holder::any("docs/specs/11-ux-validation-framework.md"),
    Holder {
        path: "examples/desired-state/04-saero-revenue-split.hcl",
        names: Names::Only("HO-02"),
    },
    Holder::any("openspec/config.yaml"),
    Holder::any("plan/MILESTONES.md"),
];

/// One held-out address found in a text, by line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Sighting {
    /// 1-based line of the first hex digit of the address.
    pub(crate) line: usize,
    /// Registry id of the account.
    pub(crate) id: &'static str,
}

/// A sighting in a file the allowlist does not let name that account.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Violation {
    /// Workspace-relative path as `git ls-files` prints it.
    path: String,
    /// What was found and where.
    sighting: Sighting,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: held-out benchmark address {}",
            self.path, self.sighting.line, self.sighting.id
        )
    }
}

/// The bytes a scanner reads: the file itself, or, when it holds NUL bytes, the file with every
/// NUL removed, so UTF-16 or UTF-32 text reads as ASCII and a stray NUL hides nothing.
pub(crate) fn readable(bytes: &[u8]) -> Cow<'_, [u8]> {
    if bytes.contains(&0) {
        Cow::Owned(bytes.iter().copied().filter(|&byte| byte != 0).collect())
    } else {
        Cow::Borrowed(bytes)
    }
}

/// How the index records a tracked path (`git ls-files --stage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    /// A regular file, `100644` or `100755`: scanned.
    File,
    /// A symlink, `120000`: never followed, always a violation.
    Symlink,
    /// A submodule, `160000`: another repository's commit, with no file content here.
    Gitlink,
}

/// A path in the index and how the index records it (with all staged blob object IDs).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Tracked {
    path: String,
    entry: Entry,
    blob_oids: Vec<String>,
}

/// The attributes that make the working tree differ from the commit, which `check-attr` reports.
const CONTENT_ATTRIBUTES: [&str; 2] = ["working-tree-encoding", "filter"];

/// All attributes that can make working-tree bytes differ from the staged index blob even when
/// `git diff-files` reports the path clean.
const TRANSFORM_ATTRIBUTES: [&str; 5] = ["working-tree-encoding", "filter", "ident", "text", "eol"];

/// Whether repository Git config (`core.autocrlf` / `core.eol`) may transform line endings on
/// checkout or clean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EolConfig {
    /// Default LF-preserving config (`core.autocrlf` unset/`false`, `core.eol` unset/`lf`/unix `native`).
    Clean,
    /// Config may rewrite line endings between index and working tree.
    MayTransform,
}

/// Cap worker concurrency to avoid SMT cache thrashing and per-thread allocator arena bloat.
const MAX_WORKERS: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TextAttr {
    #[default]
    SetOrUnspecified,
    Auto,
    Unset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileNulPresence {
    NoNul,
    HasNul,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileCrPresence {
    NoCr,
    HasCr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EolAttr {
    #[default]
    UnspecifiedOrUnset,
    Lf,
    Other,
}

/// Combined result of inspecting [`TRANSFORM_ATTRIBUTES`] across tracked regular files.
#[derive(Debug, Default)]
struct AttributeInspection {
    /// Hard policy violations (`working-tree-encoding` and `filter` set on a tracked path).
    forbidden: Vec<Attribute>,
    /// Tracked paths whose attributes or repo EOL config can make worktree bytes differ from the
    /// index blob even when `git diff-files` reports them clean.
    always_fetch_index: BTreeSet<String>,
    /// Tracked paths marked `-text` (such as `binary`) with no non-LF `eol` override, where Git
    /// never runs CRLF/LF normalization.
    text_unset: BTreeSet<String>,
    /// Tracked paths marked `text=auto` with no non-LF `eol` override, where Git skips EOL
    /// normalization whenever the file contains a NUL byte (`convert.c:is_binary`).
    text_auto: BTreeSet<String>,
}

impl AttributeInspection {
    /// Whether Git's clean filter may normalize CRLF in `path` when the worktree file holds CR.
    fn eol_may_normalize(&self, path: &str, nul: FileNulPresence) -> bool {
        if self.text_unset.contains(path) {
            return false;
        }
        if nul == FileNulPresence::HasNul && self.text_auto.contains(path) {
            return false;
        }
        true
    }
}

/// Per-file scan result returned from parallel workers.
struct FileScanResult {
    nul_presence: FileNulPresence,
    cr_presence: FileCrPresence,
    allowlisted_holders: BTreeSet<&'static str>,
    violations: Vec<Violation>,
    /// BLAKE3 digest of the raw working-tree bytes when pre-hashed in the worker so Phase 3 can
    /// skip re-scanning staged blobs that match the worktree byte-for-byte.
    worktree_hash: Option<blake3::Hash>,
}

/// Outcome of reading and scanning one tracked regular file in the working tree.
enum WorkOutcome {
    Symlink,
    Missing,
    Scanned(Box<FileScanResult>),
}

/// A tracked path whose working-tree text differs from its committed text by an attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Attribute {
    path: String,
    /// One of [`CONTENT_ATTRIBUTES`].
    name: String,
    /// Its value, as `git check-attr` prints it (`set` for a bare attribute).
    value: String,
}

/// What the working tree holds at a path the index records as a regular file.
#[derive(Debug)]
enum WorkTree {
    /// A regular file, read in full.
    Content(Vec<u8>),
    /// A symlink, which is not followed.
    Symlink,
    /// Nothing to read: the file is deleted, or replaced by a directory whose files are untracked.
    Missing,
}

/// Outcome of scanning a set of files.
#[derive(Debug, Default)]
struct Scan {
    files: usize,
    files_with_nul: usize,
    allowlisted_holders: BTreeSet<&'static str>,
    violations: Vec<Violation>,
    /// Tracked paths that are symlinks, in the index or in the working tree.
    symlinks: Vec<String>,
    /// Tracked submodules (gitlinks).
    submodules: Vec<String>,
}

impl Scan {
    /// Scans an additional byte buffer for `path` (e.g. a staged blob differing from worktree)
    /// without double-counting `self.files`.
    fn scan_bytes_only(
        &mut self,
        path: &str,
        bytes: &[u8],
        held_out: &[HeldOut],
        allowlist: &[Holder],
    ) {
        let text = readable(bytes);
        let holder = allowlist.iter().find(|holder| holder.path == path);
        for sighting in sightings(&text, held_out) {
            match holder {
                Some(holder) if holder.names.permits(sighting.id) => {
                    self.allowlisted_holders.insert(holder.path);
                }
                _ => self.violations.push(Violation {
                    path: String::from(path),
                    sighting,
                }),
            }
        }
    }

    /// Scans one file's bytes against `held_out`, honouring `allowlist` by exact path and account.
    fn file(&mut self, path: &str, bytes: &[u8], held_out: &[HeldOut], allowlist: &[Holder]) {
        self.files = self.files.saturating_add(1);
        let text = readable(bytes);
        if matches!(text, Cow::Owned(_)) {
            self.files_with_nul = self.files_with_nul.saturating_add(1);
        }
        let holder = allowlist.iter().find(|holder| holder.path == path);
        for sighting in sightings(&text, held_out) {
            match holder {
                Some(holder) if holder.names.permits(sighting.id) => {
                    self.allowlisted_holders.insert(holder.path);
                }
                _ => self.violations.push(Violation {
                    path: String::from(path),
                    sighting,
                }),
            }
        }
    }
}

/// Failure of `check-heldout`. `xtask` has no diagnostic-code namespace, so its errors carry none.
#[derive(Debug)]
enum HeldoutError {
    /// `git ls-files` could not be started.
    GitSpawn(io::Error),
    /// `git ls-files` ran and failed.
    GitFailed { status: String, stderr: String },
    /// A tracked path is not valid UTF-8, so it cannot be matched against the allowlist.
    NonUtf8Path(Vec<u8>),
    /// A `git ls-files --stage` record is not `<mode> <object> <stage>\t<path>` with a known mode.
    Index(String),
    /// A tracked file could not be read.
    Read { path: String, source: io::Error },
    /// Git could not be fed the tracked paths or object IDs.
    GitInput(io::Error),
    /// A `git check-attr -z` output is not `<path> NUL <attribute> NUL <value> NUL` records.
    AttrOutput(String),
    /// Held-out addresses where the allowlist does not permit them, tracked symlinks and
    /// submodules, and attributes that change a file's text on checkout.
    Found {
        violations: Vec<Violation>,
        symlinks: Vec<String>,
        submodules: Vec<String>,
        attributes: Vec<Attribute>,
    },
}

impl fmt::Display for HeldoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitSpawn(source) => write!(f, "cannot run git ls-files: {source}"),
            Self::GitFailed { status, stderr } => {
                write!(f, "git ls-files exited with {status}: {stderr}")
            }
            Self::NonUtf8Path(raw) => write!(
                f,
                "tracked path is not valid UTF-8: {}",
                String::from_utf8_lossy(raw)
            ),
            Self::Index(record) => {
                write!(f, "unexpected git ls-files --stage record: {record}")
            }
            Self::Read { path, source } => write!(f, "failed reading {path}: {source}"),
            Self::GitInput(source) => write!(f, "cannot write batch input to git: {source}"),
            Self::AttrOutput(output) => {
                write!(f, "unexpected git check-attr -z output: {output}")
            }
            Self::Found {
                violations,
                symlinks,
                submodules,
                attributes,
            } => {
                if !violations.is_empty() {
                    writeln!(
                        f,
                        "{} held-out benchmark address(es) where the allowlist does not permit \
                         them (ADR-010; by D6 examples/desired-state/04-saero-revenue-split.hcl \
                         may name HO-02 only, and no code, test or public doc may name any):",
                        violations.len()
                    )?;
                    for violation in violations {
                        writeln!(f, "  - {violation}")?;
                    }
                }
                if !symlinks.is_empty() {
                    writeln!(
                        f,
                        "{} tracked symlink(s); check-heldout follows no link and none is \
                         allowlisted, since a link would show an allowlisted file's content under \
                         another path (commit the file itself):",
                        symlinks.len()
                    )?;
                    for path in symlinks {
                        writeln!(f, "  - {path}: symlink")?;
                    }
                }
                if !submodules.is_empty() {
                    writeln!(
                        f,
                        "{} tracked submodule(s); their files belong to another repository, \
                         which check-heldout cannot read, yet code here could include them \
                         (vendor the files instead):",
                        submodules.len()
                    )?;
                    for path in submodules {
                        writeln!(f, "  - {path}: submodule")?;
                    }
                }
                if !attributes.is_empty() {
                    writeln!(
                        f,
                        "{} tracked file(s) whose checked-out text differs from the committed \
                         text, so the scan would read other text than is published (drop the \
                         attribute):",
                        attributes.len()
                    )?;
                    for Attribute { path, name, value } in attributes {
                        writeln!(f, "  - {path}: {name}={value}")?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for HeldoutError {}

/// Runs the check over every tracked file of the workspace.
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    check_workspace(workspace_root).map_err(|err| err.to_string())
}

fn check_workspace(workspace_root: &Path) -> Result<String, HeldoutError> {
    check_tree(workspace_root, &HELD_OUT, &ALLOWLIST)
}

/// Scans every tracked file under `root` against `held_out`, honouring `allowlist`.
fn check_tree(
    root: &Path,
    held_out: &[HeldOut],
    allowlist: &[Holder],
) -> Result<String, HeldoutError> {
    let git_meta = collect_git_metadata(root)?;

    // Phase 2: overlap `git check-attr` with parallel LPT worktree scanning so attribute
    // inspection finishes behind the file scan at zero wall-clock cost.
    let (attr_info, outcomes) = thread::scope(|scope| {
        let attr_h = scope.spawn(|| {
            inspect_attributes(
                root,
                git_meta
                    .tracked
                    .iter()
                    .filter(|item| item.entry == Entry::File)
                    .map(|item| item.path.as_str()),
                git_meta.eol_config,
            )
        });
        let outcomes = scan_worktree_parallel(
            root,
            &git_meta.tracked,
            &git_meta.dirty_paths,
            &git_meta.normal_index,
            held_out,
            allowlist,
        );
        let attr_info = join_git_task(attr_h, "inspect_attributes")?;
        Ok::<_, HeldoutError>((attr_info, outcomes))
    })?;

    let mut scan = Scan::default();
    let mut missing_indices: Vec<usize> = Vec::new();
    let mut extra_checks: Vec<(usize, Option<blake3::Hash>)> = Vec::new();
    let mut needed_blob_oids: BTreeSet<&str> = BTreeSet::new();

    for (idx, item) in git_meta.tracked.iter().enumerate() {
        match item.entry {
            Entry::Symlink => scan.symlinks.push(item.path.clone()),
            Entry::Gitlink => scan.submodules.push(item.path.clone()),
            Entry::File => {
                let outcome = outcomes
                    .get(idx)
                    .and_then(|slot| slot.as_ref())
                    .ok_or_else(|| HeldoutError::Read {
                        path: item.path.clone(),
                        source: io::Error::other("missing parallel worktree scan outcome"),
                    })?;
                match outcome {
                    Err(err) => return Err(clone_read_error(err)),
                    Ok(WorkOutcome::Symlink) => scan.symlinks.push(item.path.clone()),
                    Ok(WorkOutcome::Missing) => {
                        missing_indices.push(idx);
                        needed_blob_oids.extend(item.blob_oids.iter().map(String::as_str));
                    }
                    Ok(WorkOutcome::Scanned(res)) => {
                        scan.files = scan.files.saturating_add(1);
                        if res.nul_presence == FileNulPresence::HasNul {
                            scan.files_with_nul = scan.files_with_nul.saturating_add(1);
                        }
                        scan.allowlisted_holders
                            .extend(res.allowlisted_holders.iter().copied());
                        scan.violations.extend(res.violations.iter().cloned());
                        let path = item.path.as_str();
                        let needs_index_blob = item.blob_oids.len() != 1
                            || git_meta.dirty_paths.contains(path)
                            || !git_meta.normal_index.contains(path)
                            || attr_info.always_fetch_index.contains(path)
                            || (res.cr_presence == FileCrPresence::HasCr
                                && attr_info.eol_may_normalize(path, res.nul_presence));
                        if needs_index_blob {
                            extra_checks.push((idx, res.worktree_hash));
                            needed_blob_oids.extend(item.blob_oids.iter().map(String::as_str));
                        }
                    }
                }
            }
        }
    }

    // Phase 3: fetch and scan ONLY the staged index blobs for missing, dirty, non-normal-flag,
    // multi-stage, transform-attributed, or CR-containing text files.
    if !missing_indices.is_empty() || !extra_checks.is_empty() {
        let staged_blobs = read_staged_blobs(root, &needed_blob_oids)?;
        scan_staged_differences(
            &git_meta.tracked,
            &missing_indices,
            &extra_checks,
            &staged_blobs,
            held_out,
            allowlist,
            &mut scan,
        )?;
    }

    finish_check(scan, attr_info.forbidden, held_out.len(), allowlist.len())
}

struct GitMetadata {
    tracked: Vec<Tracked>,
    dirty_paths: BTreeSet<String>,
    normal_index: BTreeSet<String>,
    eol_config: EolConfig,
}

fn collect_git_metadata(root: &Path) -> Result<GitMetadata, HeldoutError> {
    thread::scope(|scope| {
        let tracked_h = scope.spawn(|| tracked_files(root));
        let dirty_h = scope.spawn(|| diff_files_paths(root));
        let normal_h = scope.spawn(|| normal_index_paths(root));
        let eol_h = scope.spawn(|| git_eol_config(root));
        let tracked = join_git_task(tracked_h, "tracked_files")?;
        let dirty_paths = join_git_task(dirty_h, "diff_files_paths")?;
        let normal_index = join_git_task(normal_h, "normal_index_paths")?;
        let eol_config = join_git_task(eol_h, "git_eol_config")?;
        Ok(GitMetadata {
            tracked,
            dirty_paths,
            normal_index,
            eol_config,
        })
    })
}

fn finish_check(
    mut scan: Scan,
    attributes: Vec<Attribute>,
    held_out_len: usize,
    allowlist_len: usize,
) -> Result<String, HeldoutError> {
    scan.violations.sort();
    scan.violations.dedup();
    if !scan.violations.is_empty()
        || !scan.symlinks.is_empty()
        || !scan.submodules.is_empty()
        || !attributes.is_empty()
    {
        return Err(HeldoutError::Found {
            violations: scan.violations,
            symlinks: scan.symlinks,
            submodules: scan.submodules,
            attributes,
        });
    }
    Ok(format!(
        "check-heldout PASS: {} tracked files scanned ({} with NUL bytes, read with the NULs removed), \
         no tracked symlink or submodule, no working-tree-encoding or filter attribute, against {} \
         held-out digests; held-out addresses only in {}/{} allowlisted files, each naming only the \
         accounts it may",
        scan.files,
        scan.files_with_nul,
        held_out_len,
        scan.allowlisted_holders.len(),
        allowlist_len,
    ))
}

fn join_git_task<T>(
    handle: thread::ScopedJoinHandle<'_, Result<T, HeldoutError>>,
    name: &str,
) -> Result<T, HeldoutError> {
    handle.join().unwrap_or_else(|_| {
        Err(HeldoutError::GitSpawn(io::Error::other(format!(
            "git worker thread `{name}` panicked"
        ))))
    })
}

fn clone_read_error(err: &HeldoutError) -> HeldoutError {
    match err {
        HeldoutError::Read { path, source } => HeldoutError::Read {
            path: path.clone(),
            source: io::Error::new(source.kind(), source.to_string()),
        },
        other => HeldoutError::GitSpawn(io::Error::other(other.to_string())),
    }
}

fn scan_readable_text(
    path: &str,
    text: &[u8],
    held_out: &[HeldOut],
    allowlist: &[Holder],
) -> (BTreeSet<&'static str>, Vec<Violation>) {
    let holder = allowlist.iter().find(|holder| holder.path == path);
    let mut allowlisted_holders = BTreeSet::new();
    let mut violations = Vec::new();
    for sighting in sightings(text, held_out) {
        match holder {
            Some(holder) if holder.names.permits(sighting.id) => {
                allowlisted_holders.insert(holder.path);
            }
            _ => violations.push(Violation {
                path: String::from(path),
                sighting,
            }),
        }
    }
    (allowlisted_holders, violations)
}

/// Scans all tracked regular files in the working tree in parallel using LPT (largest-file-first)
/// dynamic scheduling and returns results indexed by position in `tracked`.
fn scan_worktree_parallel(
    root: &Path,
    tracked: &[Tracked],
    dirty_paths: &BTreeSet<String>,
    normal_index: &BTreeSet<String>,
    held_out: &[HeldOut],
    allowlist: &[Holder],
) -> Vec<Option<Result<WorkOutcome, HeldoutError>>> {
    let mut jobs: Vec<(usize, u64)> = Vec::new();
    for (idx, item) in tracked.iter().enumerate() {
        if item.entry == Entry::File {
            let size = fs::symlink_metadata(root.join(&item.path)).map_or(0, |meta| meta.len());
            jobs.push((idx, size));
        }
    }
    // LPT: largest files first to minimize tail latency across CPU cores; break ties by index.
    jobs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let scan_one = |idx: usize| -> Result<WorkOutcome, HeldoutError> {
        let Some(item) = tracked.get(idx) else {
            return Ok(WorkOutcome::Missing);
        };
        match read_tracked(root, &item.path)? {
            WorkTree::Symlink => Ok(WorkOutcome::Symlink),
            WorkTree::Missing => Ok(WorkOutcome::Missing),
            WorkTree::Content(mut bytes) => {
                let path = item.path.as_str();
                let nul_presence = if bytes.contains(&0) {
                    FileNulPresence::HasNul
                } else {
                    FileNulPresence::NoNul
                };
                let cr_presence = if bytes.contains(&b'\r') {
                    FileCrPresence::HasCr
                } else {
                    FileCrPresence::NoCr
                };
                let should_prehash = item.blob_oids.len() != 1
                    || dirty_paths.contains(path)
                    || !normal_index.contains(path)
                    || (cr_presence == FileCrPresence::HasCr
                        && nul_presence == FileNulPresence::NoNul);
                let worktree_hash = should_prehash.then(|| blake3::hash(&bytes));
                // Strip NULs in place to avoid allocating a second multi-megabyte buffer for
                // wide-encoded or binary assets.
                if nul_presence == FileNulPresence::HasNul {
                    bytes.retain(|&byte| byte != 0);
                }
                let (allowlisted_holders, violations) =
                    scan_readable_text(path, &bytes, held_out, allowlist);
                Ok(WorkOutcome::Scanned(Box::new(FileScanResult {
                    nul_presence,
                    cr_presence,
                    allowlisted_holders,
                    violations,
                    worktree_hash,
                })))
            }
        }
    };

    let mut outcomes: Vec<Option<Result<WorkOutcome, HeldoutError>>> =
        (0..tracked.len()).map(|_| None).collect();

    if jobs.len() <= 1 {
        for (idx, _) in jobs {
            if let Some(slot) = outcomes.get_mut(idx) {
                *slot = Some(scan_one(idx));
            }
        }
        return outcomes;
    }

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(jobs.len());
    let next_job = AtomicUsize::new(0);
    let jobs_ref = jobs.as_slice();
    let scan_one_ref = &scan_one;

    let per_worker: Vec<Vec<(usize, Result<WorkOutcome, HeldoutError>)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let pos = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(&(idx, _)) = jobs_ref.get(pos) else {
                        break;
                    };
                    local.push((idx, scan_one_ref(idx)));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_default())
            .collect()
    });

    for batch in per_worker {
        for (idx, outcome) in batch {
            if let Some(slot) = outcomes.get_mut(idx) {
                *slot = Some(outcome);
            }
        }
    }
    outcomes
}

/// Scans staged blobs for missing working-tree files and for files whose staged index blob
/// differs from the already-scanned working-tree bytes.
fn scan_staged_differences(
    tracked: &[Tracked],
    missing_indices: &[usize],
    extra_checks: &[(usize, Option<blake3::Hash>)],
    staged_blobs: &BTreeMap<String, Vec<u8>>,
    held_out: &[HeldOut],
    allowlist: &[Holder],
    scan: &mut Scan,
) -> Result<(), HeldoutError> {
    for &idx in missing_indices {
        let Some(item) = tracked.get(idx) else {
            continue;
        };
        let mut scanned_staged = false;
        for oid in &item.blob_oids {
            if let Some(blob) = staged_blobs.get(oid.as_str()) {
                if scanned_staged {
                    scan.scan_bytes_only(&item.path, blob, held_out, allowlist);
                } else {
                    scan.file(&item.path, blob, held_out, allowlist);
                    scanned_staged = true;
                }
            }
        }
        if !scanned_staged {
            return Err(HeldoutError::Read {
                path: item.path.clone(),
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    "tracked file missing from working tree and staged object store",
                ),
            });
        }
    }

    let mut diff_blobs: Vec<(&str, &[u8])> = Vec::new();
    for &(idx, wt_hash) in extra_checks {
        let Some(item) = tracked.get(idx) else {
            continue;
        };
        for oid in &item.blob_oids {
            if let Some(blob) = staged_blobs.get(oid.as_str())
                && wt_hash.is_none_or(|hash| blake3::hash(blob) != hash)
            {
                diff_blobs.push((item.path.as_str(), blob.as_slice()));
            }
        }
    }

    if diff_blobs.len() <= 1 {
        for (path, blob) in diff_blobs {
            scan.scan_bytes_only(path, blob, held_out, allowlist);
        }
        return Ok(());
    }

    diff_blobs.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(diff_blobs.len());
    let next_job = AtomicUsize::new(0);
    let jobs_ref = diff_blobs.as_slice();
    let results: Vec<Vec<(BTreeSet<&'static str>, Vec<Violation>)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let pos = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(&(path, blob)) = jobs_ref.get(pos) else {
                        break;
                    };
                    let text = readable(blob);
                    local.push(scan_readable_text(path, &text, held_out, allowlist));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_default())
            .collect()
    });
    for batch in results {
        for (holders, violations) in batch {
            scan.allowlisted_holders.extend(holders);
            scan.violations.extend(violations);
        }
    }
    Ok(())
}

/// Inspects [`TRANSFORM_ATTRIBUTES`] via one `git check-attr -z --stdin` invocation.
fn inspect_attributes<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a str>,
    eol_config: EolConfig,
) -> Result<AttributeInspection, HeldoutError> {
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path.as_bytes());
        input.push(0);
    }
    if input.is_empty() {
        return Ok(AttributeInspection::default());
    }
    let output = git_batch(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["check-attr", "-z", "--stdin"])
            .args(TRANSFORM_ATTRIBUTES),
        &input,
    )?;
    parse_transform_attributes(&output, eol_config)
}

/// Parses `git check-attr -z` output for [`TRANSFORM_ATTRIBUTES`] into policy-forbidden
/// attributes (`working-tree-encoding`, `filter`) plus per-path transform classifications.
fn parse_transform_attributes(
    stdout: &[u8],
    eol_config: EolConfig,
) -> Result<AttributeInspection, HeldoutError> {
    let text = String::from_utf8(stdout.to_vec())
        .map_err(|err| HeldoutError::AttrOutput(String::from_utf8_lossy(err.as_bytes()).into()))?;
    if text.is_empty() {
        return Ok(AttributeInspection::default());
    }
    let fields: Vec<&str> = text
        .strip_suffix('\0')
        .unwrap_or(&text)
        .split('\0')
        .collect();
    let (records, remainder) = fields.as_chunks::<3>();
    if !remainder.is_empty() {
        return Err(HeldoutError::AttrOutput(text.replace('\0', "\\0")));
    }

    let mut inspection = AttributeInspection::default();
    let mut per_path: BTreeMap<&str, (TextAttr, EolAttr)> = BTreeMap::new();

    for &[path, name, value] in records {
        let is_set = !matches!(value, "unspecified" | "unset");
        if CONTENT_ATTRIBUTES.contains(&name) {
            if is_set {
                inspection.forbidden.push(Attribute {
                    path: String::from(path),
                    name: String::from(name),
                    value: String::from(value),
                });
                inspection.always_fetch_index.insert(String::from(path));
            }
        } else if name == "ident" {
            if is_set {
                inspection.always_fetch_index.insert(String::from(path));
            }
        } else if name == "text" {
            let entry = per_path.entry(path).or_default();
            entry.0 = match value {
                "unset" => TextAttr::Unset,
                "auto" => TextAttr::Auto,
                _ => TextAttr::SetOrUnspecified,
            };
        } else if name == "eol" {
            let entry = per_path.entry(path).or_default();
            entry.1 = match value {
                "unspecified" | "unset" => EolAttr::UnspecifiedOrUnset,
                "lf" => EolAttr::Lf,
                _ => {
                    inspection.always_fetch_index.insert(String::from(path));
                    EolAttr::Other
                }
            };
        }
    }

    for (path, (text_attr, eol_attr)) in per_path {
        if text_attr == TextAttr::Unset && eol_attr != EolAttr::Other {
            inspection.text_unset.insert(String::from(path));
        } else {
            if text_attr == TextAttr::Auto && eol_attr != EolAttr::Other {
                inspection.text_auto.insert(String::from(path));
            }
            if eol_config == EolConfig::MayTransform && eol_attr != EolAttr::Lf {
                inspection.always_fetch_index.insert(String::from(path));
            }
        }
    }
    Ok(inspection)
}

/// Paths where working-tree bytes differ from the staged index (or are deleted / unmerged),
/// queried with `fsmonitor` disabled and `trustctime`/`checkStat` enabled so stat shortcuts
/// cannot hide edits.
fn diff_files_paths(workspace_root: &Path) -> Result<BTreeSet<String>, HeldoutError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.trustctime=true",
            "-c",
            "core.checkStat=default",
            "diff-files",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
        ])
        .output()
        .map_err(HeldoutError::GitSpawn)?;
    if !output.status.success() {
        return Err(HeldoutError::GitFailed {
            status: output.status.to_string(),
            stderr: String::from(String::from_utf8_lossy(&output.stderr).trim()),
        });
    }
    let mut dirty = BTreeSet::new();
    for record in output.stdout.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let path = String::from_utf8(record.to_vec())
            .map_err(|err| HeldoutError::NonUtf8Path(err.into_bytes()))?;
        dirty.insert(path);
    }
    Ok(dirty)
}

/// Tracked paths that `git ls-files -z -v` reports exclusively with the normal cached tag `H`
/// (excluding `assume-unchanged` `h`, `skip-worktree` `S`, unmerged `M`, etc.). Fail-closed:
/// any path absent from this set is always fetched from the index via `git cat-file`.
fn normal_index_paths(workspace_root: &Path) -> Result<BTreeSet<String>, HeldoutError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["ls-files", "-z", "-v"])
        .output()
        .map_err(HeldoutError::GitSpawn)?;
    if !output.status.success() {
        return Err(HeldoutError::GitFailed {
            status: output.status.to_string(),
            stderr: String::from(String::from_utf8_lossy(&output.stderr).trim()),
        });
    }
    let mut normal = BTreeSet::new();
    let mut abnormal = BTreeSet::new();
    for record in output.stdout.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tag) = record.first().copied() else {
            continue;
        };
        if record.get(1) != Some(&b' ') {
            continue;
        }
        let path_bytes = record.get(2..).unwrap_or_default();
        let path = String::from_utf8(path_bytes.to_vec())
            .map_err(|err| HeldoutError::NonUtf8Path(err.into_bytes()))?;
        if tag == b'H' {
            normal.insert(path);
        } else {
            abnormal.insert(path);
        }
    }
    for path in &abnormal {
        normal.remove(path);
    }
    Ok(normal)
}

/// Checks `core.autocrlf` and `core.eol` in effective Git config; fails closed to
/// [`EolConfig::MayTransform`] on any unexpected value or error.
fn git_eol_config(workspace_root: &Path) -> Result<EolConfig, HeldoutError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args([
            "config",
            "--null",
            "--get-regexp",
            r"^core\.(autocrlf|eol)$",
        ])
        .output()
        .map_err(HeldoutError::GitSpawn)?;
    if output.status.code() == Some(1) && output.stdout.is_empty() {
        return Ok(if cfg!(unix) {
            EolConfig::Clean
        } else {
            EolConfig::MayTransform
        });
    }
    if !output.status.success() {
        return Ok(EolConfig::MayTransform);
    }
    Ok(parse_eol_config(&output.stdout))
}

fn parse_eol_config(stdout: &[u8]) -> EolConfig {
    let mut autocrlf: Option<&str> = None;
    let mut eol: Option<&str> = None;
    for record in stdout.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(record) else {
            return EolConfig::MayTransform;
        };
        let (key, val) = text.split_once('\n').unwrap_or((text, "true"));
        if key.eq_ignore_ascii_case("core.autocrlf") {
            autocrlf = Some(val.trim());
        } else if key.eq_ignore_ascii_case("core.eol") {
            eol = Some(val.trim());
        }
    }
    let autocrlf_clean = autocrlf.is_none_or(|val| val.eq_ignore_ascii_case("false"));
    let eol_clean = eol.map_or(cfg!(unix), |val| {
        val.eq_ignore_ascii_case("lf") || (cfg!(unix) && val.eq_ignore_ascii_case("native"))
    });
    if autocrlf_clean && eol_clean {
        EolConfig::Clean
    } else {
        EolConfig::MayTransform
    }
}

/// Both check-attr and cat-file answer while reading. Drain stdout and stderr
/// concurrently with stdin so large indexes cannot fill both pipes and deadlock.
fn git_batch(command: &mut Command, input: &[u8]) -> Result<Vec<u8>, HeldoutError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(HeldoutError::GitSpawn)?;
    let stdin = child.stdin.take();
    let output = thread::scope(|scope| {
        let writer = scope.spawn(move || {
            stdin.map_or_else(
                || Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                |mut stdin| stdin.write_all(input),
            )
        });
        let output = child.wait_with_output().map_err(HeldoutError::GitSpawn);
        let written = writer
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the git batch writer panicked")));
        written.map_err(HeldoutError::GitInput)?;
        output
    })?;
    if !output.status.success() {
        return Err(HeldoutError::GitFailed {
            status: output.status.to_string(),
            stderr: String::from(String::from_utf8_lossy(&output.stderr).trim()),
        });
    }
    Ok(output.stdout)
}

/// The set attributes in `git check-attr -z` output: `<path> NUL <attribute> NUL <value> NUL`
/// records, where `unspecified` and `unset` mean the attribute does not apply.
#[cfg(test)]
fn parse_check_attr(stdout: &[u8]) -> Result<Vec<Attribute>, HeldoutError> {
    let text = String::from_utf8(stdout.to_vec())
        .map_err(|err| HeldoutError::AttrOutput(String::from_utf8_lossy(err.as_bytes()).into()))?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let fields: Vec<&str> = text
        .strip_suffix('\0')
        .unwrap_or(&text)
        .split('\0')
        .collect();
    let (records, remainder) = fields.as_chunks::<3>();
    if !remainder.is_empty() {
        return Err(HeldoutError::AttrOutput(text.replace('\0', "\\0")));
    }
    Ok(records
        .iter()
        .filter(|[_, _, value]| !matches!(*value, "unspecified" | "unset"))
        .map(|[path, name, value]| Attribute {
            path: String::from(*path),
            name: String::from(*name),
            value: String::from(*value),
        })
        .collect())
}

/// Every path in the index with how it is recorded, from `git ls-files -z --stage`, once per path
/// (a path with merge-conflict stages is a symlink if any stage is).
fn tracked_files(workspace_root: &Path) -> Result<Vec<Tracked>, HeldoutError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["ls-files", "-z", "--cached", "--stage"])
        .output()
        .map_err(HeldoutError::GitSpawn)?;
    if !output.status.success() {
        return Err(HeldoutError::GitFailed {
            status: output.status.to_string(),
            stderr: String::from(String::from_utf8_lossy(&output.stderr).trim()),
        });
    }
    let mut tracked: BTreeMap<String, (Entry, Vec<String>)> = BTreeMap::new();
    for record in output.stdout.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let Tracked {
            path,
            entry,
            blob_oids,
        } = parse_stage_record(record)?;
        let slot = tracked.entry(path).or_insert((entry, Vec::new()));
        // Strict priority: Symlink > Gitlink > File so conflict stages never shadow symlinks or gitlinks.
        slot.0 = match (slot.0, entry) {
            (Entry::Symlink, _) | (_, Entry::Symlink) => Entry::Symlink,
            (Entry::Gitlink, _) | (_, Entry::Gitlink) => Entry::Gitlink,
            (Entry::File, Entry::File) => Entry::File,
        };
        for oid in blob_oids {
            if !slot.1.contains(&oid) {
                slot.1.push(oid);
            }
        }
    }
    Ok(tracked
        .into_iter()
        .map(|(path, (entry, blob_oids))| Tracked {
            path,
            entry,
            blob_oids,
        })
        .collect())
}

/// Reads all staged blob contents for `oids` in one `git cat-file --batch` invocation.
fn read_staged_blobs(
    workspace_root: &Path,
    oids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, Vec<u8>>, HeldoutError> {
    if oids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut input = Vec::new();
    for oid in oids {
        input.extend_from_slice(oid.as_bytes());
        input.push(b'\n');
    }
    let buf = git_batch(
        Command::new("git")
            .args(["cat-file", "--batch"])
            .current_dir(workspace_root),
        &input,
    )?;
    let mut blobs = BTreeMap::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(nl_rel) = buf
            .get(pos..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
        else {
            break;
        };
        let header =
            std::str::from_utf8(buf.get(pos..pos.saturating_add(nl_rel)).unwrap_or_default())
                .unwrap_or_default();
        pos = pos.saturating_add(nl_rel).saturating_add(1);
        let mut parts = header.split_whitespace();
        let Some(oid) = parts.next() else {
            continue;
        };
        let Some(kind_or_missing) = parts.next() else {
            continue;
        };
        if kind_or_missing == "missing" {
            continue;
        }
        let Some(size_str) = parts.next() else {
            continue;
        };
        let Ok(size) = size_str.parse::<usize>() else {
            continue;
        };
        let end = pos.saturating_add(size);
        let Some(content) = buf.get(pos..end) else {
            break;
        };
        if kind_or_missing == "blob" {
            blobs.insert(String::from(oid), content.to_vec());
        }
        // Each record is terminated by a trailing `\n`.
        pos = end.saturating_add(1);
    }
    Ok(blobs)
}

/// One `<mode> <object> <stage>\t<path>` record of `git ls-files --stage`.
fn parse_stage_record(record: &[u8]) -> Result<Tracked, HeldoutError> {
    let malformed = || HeldoutError::Index(String::from_utf8_lossy(record).into_owned());
    let tab = record
        .iter()
        .position(|&byte| byte == b'\t')
        .ok_or_else(malformed)?;
    let (meta, path) = record.split_at(tab);
    let path = path.get(1..).ok_or_else(malformed)?;
    let mut meta_parts = meta.split(|&byte| byte == b' ');
    let mode = meta_parts.next().ok_or_else(malformed)?;
    let oid_bytes = meta_parts.next().ok_or_else(malformed)?;
    let entry = match mode {
        b"100644" | b"100755" => Entry::File,
        b"120000" => Entry::Symlink,
        b"160000" => Entry::Gitlink,
        _ => return Err(malformed()),
    };
    let path = String::from_utf8(path.to_vec())
        .map_err(|err| HeldoutError::NonUtf8Path(err.into_bytes()))?;
    let blob_oids = if entry == Entry::File {
        let oid = String::from_utf8(oid_bytes.to_vec()).map_err(|_| malformed())?;
        vec![oid]
    } else {
        Vec::new()
    };
    Ok(Tracked {
        path,
        entry,
        blob_oids,
    })
}

/// What the working tree holds at a path the index records as a regular file. Every path
/// component is checked via `symlink_metadata` so symlinked parent directories are reported
/// rather than followed.
fn read_tracked(workspace_root: &Path, path: &str) -> Result<WorkTree, HeldoutError> {
    let read_err = |source: io::Error| HeldoutError::Read {
        path: String::from(path),
        source,
    };
    let mut cur = workspace_root.to_path_buf();
    for component in Path::new(path).components() {
        cur.push(component);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.is_symlink() => return Ok(WorkTree::Symlink),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(WorkTree::Missing),
            Err(source) => return Err(read_err(source)),
        }
    }
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.is_symlink() => Ok(WorkTree::Symlink),
        Ok(meta) if meta.is_file() => fs::read(&cur).map(WorkTree::Content).map_err(read_err),
        Ok(_) => Ok(WorkTree::Missing),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(WorkTree::Missing),
        Err(source) => Err(read_err(source)),
    }
}

/// Every held-out address in `text`, in order, at most once per line and account: in a hex run, in
/// hex pieces joined by separators ([`joined_sightings`]), and both again in the text with its
/// character references and escapes of ASCII letters and digits decoded ([`unescaped`]). Decoding
/// never yields a line break, so line numbers hold in the decoded text too.
pub(crate) fn sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    let mut found = run_sightings(text, held_out);
    found.extend(joined_sightings(text, held_out));
    if let Cow::Owned(decoded) = unescaped(text) {
        found.extend(run_sightings(&decoded, held_out));
        found.extend(joined_sightings(&decoded, held_out));
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Every held-out address a browser shows on the HTML page `html`, read as
/// [`crate::html_text::page_text`] reads it: in the page's rendered text, where pieces join across
/// tags of any length, comments and unrendered elements and every character reference is decoded,
/// and in each attribute value, unrendered element and CDATA section on its own; at the page's
/// lines. This is on top of [`sightings`] of the page's bytes, which a scan keeps.
pub(crate) fn page_sightings(html: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    let page = crate::html_text::page_text(html);
    let mut found = sightings(&page.visible, held_out);
    for (line, text) in &page.apart {
        found.extend(
            sightings(text, held_out)
                .into_iter()
                .map(|sighting| Sighting {
                    line: line.saturating_add(sighting.line).saturating_sub(1),
                    id: sighting.id,
                }),
        );
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Held-out addresses inside one hex run: a standalone token or any 40-digit window of a longer run.
fn run_sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    let mut found = Vec::new();
    let mut lines = LineCursor::new(text);
    let mut run_start = 0usize;
    for run in text.split(|byte| !byte.is_ascii_hexdigit()) {
        for (offset, window) in run.array_windows::<ADDRESS_HEX_DIGITS>().enumerate() {
            let digest = normalised_digest(window);
            if let Some(entry) = held_out.iter().find(|entry| entry.digest == digest) {
                let line = lines.line_at(run_start.saturating_add(offset));
                found.push(Sighting { line, id: entry.id });
            }
        }
        // `split` consumes exactly one separator byte after every run but the last.
        run_start = run_start.saturating_add(run.len()).saturating_add(1);
    }
    found
}

/// Whether `byte` may stand between two pieces of one address spelled in parts: a digit-group
/// underscore, a list comma, whitespace, a quote, a backslash (a string continued across lines),
/// `+` (concatenated strings), or Markdown's backtick and asterisk. A `0x` prefix before a piece
/// is skipped as well, and so are [`INVISIBLE`] spellings and HTML tags ([`separator_len`]).
const fn joins(byte: u8) -> bool {
    matches!(
        byte,
        b'_' | b',' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'\\' | b'+' | b'`' | b'*'
    )
}

/// Spellings that render as nothing between two pieces of an address on a page: zero-width
/// characters, a word joiner, a byte-order mark, a soft hyphen, and their HTML named references.
const INVISIBLE: [&[u8]; 16] = [
    "\u{200b}".as_bytes(),
    "\u{200c}".as_bytes(),
    "\u{200d}".as_bytes(),
    "\u{2060}".as_bytes(),
    "\u{feff}".as_bytes(),
    "\u{ad}".as_bytes(),
    b"&shy;",
    b"&ZeroWidthSpace;",
    b"&NoBreak;",
    b"&zwj;",
    b"&zwnj;",
    b"&NegativeVeryThinSpace;",
    b"&NegativeThinSpace;",
    b"&NegativeMediumSpace;",
    b"&NegativeThickSpace;",
    b"&ZeroWidthNonJoiner;",
];

/// Longest HTML/JSX tag read as a separator (`<wbr/>`, `<span class="...tailwind...">`).
const MAX_TAG: usize = 512;

/// Matches an HTML5 numeric character reference (`&#...;` or `&#x...;`, optional `;`, arbitrary
/// leading zeros) whose decoded code point is a zero-width / invisible separator character.
fn invisible_numeric_ref_len(rest: &[u8]) -> Option<usize> {
    let (prefix_len, radix) = if rest.starts_with(b"&#x") || rest.starts_with(b"&#X") {
        (3usize, 16u32)
    } else if rest.starts_with(b"&#") {
        (2usize, 10u32)
    } else {
        return None;
    };
    let body = rest.get(prefix_len..)?;
    let mut digits = 0usize;
    let mut val = 0u32;
    for &b in body {
        let Some(d) = char::from(b).to_digit(radix) else {
            break;
        };
        digits = digits.saturating_add(1);
        val = val.saturating_mul(radix).saturating_add(d);
    }
    if digits == 0 {
        return None;
    }
    if !matches!(val, 0x00ad | 0x200b | 0x200c | 0x200d | 0x2060 | 0xfeff) {
        return None;
    }
    let mut consumed = prefix_len.saturating_add(digits);
    if body.get(digits) == Some(&b';') {
        consumed = consumed.saturating_add(1);
    }
    Some(consumed)
}

/// The length of an [`INVISIBLE`] spelling, an invisible numeric HTML reference, or an HTML/JSX
/// tag (`<` up to [`MAX_TAG`] bytes on one line `>`, such as `<wbr/>`) at the start of `rest`.
fn separator_len(rest: &[u8]) -> Option<usize> {
    if let Some(invisible) = INVISIBLE
        .iter()
        .find(|invisible| rest.starts_with(invisible))
    {
        return Some(invisible.len());
    }
    if let Some(len) = invisible_numeric_ref_len(rest) {
        return Some(len);
    }
    let body = rest.strip_prefix(b"<")?;
    let close = body
        .iter()
        .take(MAX_TAG)
        .position(|&byte| matches!(byte, b'>' | b'<' | b'\n'))?;
    (body.get(close) == Some(&b'>')).then_some(close.saturating_add(2))
}

/// Held-out addresses spelled in hex pieces that only [`joins`] bytes, `0x` prefixes, invisible
/// characters and HTML tags separate (`[0xab, 0xcd, …]`, `0xabcd_ef01…`, `"abcd" + "ef01…"`,
/// `abcd<wbr/>ef01…`). Windows inside one run are left to
/// [`run_sightings`]; only windows across a piece boundary are hashed here.
fn joined_sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    let mut found = Vec::new();
    let mut lines = LineCursor::new(text);
    let mut pieces = Pieces::default();
    let mut index = 0usize;
    while let Some(&byte) = text.get(index) {
        let hex_prefix = byte == b'0'
            && matches!(text.get(index.saturating_add(1)), Some(b'x' | b'X'))
            && text
                .get(index.saturating_add(2))
                .is_some_and(u8::is_ascii_hexdigit);
        if hex_prefix {
            pieces.gap();
            index = index.saturating_add(2);
            continue;
        }
        // Only these bytes can start a separator; the check is skipped for every other byte.
        let may_separate = matches!(byte, b'<' | b'&' | 0xc2 | 0xe2 | 0xef);
        if let Some(len) = may_separate
            .then(|| text.get(index..).and_then(separator_len))
            .flatten()
        {
            pieces.gap();
            index = index.saturating_add(len);
            continue;
        }
        if byte.is_ascii_hexdigit() {
            pieces.push(byte, index);
        } else if joins(byte) {
            pieces.gap();
        } else {
            pieces.flush(held_out, &mut lines, &mut found);
        }
        index = index.saturating_add(1);
    }
    pieces.flush(held_out, &mut lines, &mut found);
    found
}

/// Hex digits of consecutive pieces, with the text offset of each and where each piece starts.
#[derive(Debug, Default)]
struct Pieces {
    digits: Vec<u8>,
    offsets: Vec<usize>,
    /// Indexes into `digits` where a piece after a separator starts.
    starts: Vec<usize>,
    /// A separator followed the last digit.
    gap: bool,
}

impl Pieces {
    const fn gap(&mut self) {
        if !self.digits.is_empty() {
            self.gap = true;
        }
    }

    fn push(&mut self, digit: u8, offset: usize) {
        if self.gap {
            self.starts.push(self.digits.len());
            self.gap = false;
        }
        self.digits.push(digit);
        self.offsets.push(offset);
    }

    /// Hashes every 40-digit window that crosses a piece boundary, then starts over.
    fn flush(
        &mut self,
        held_out: &[HeldOut],
        lines: &mut LineCursor<'_>,
        found: &mut Vec<Sighting>,
    ) {
        if !self.starts.is_empty() {
            for (start, window) in self
                .digits
                .array_windows::<ADDRESS_HEX_DIGITS>()
                .enumerate()
            {
                let next = self.starts.partition_point(|&boundary| boundary <= start);
                let crosses = self
                    .starts
                    .get(next)
                    .is_some_and(|&boundary| boundary < start.saturating_add(ADDRESS_HEX_DIGITS));
                if !crosses {
                    continue;
                }
                let digest = normalised_digest(window);
                if let Some(entry) = held_out.iter().find(|entry| entry.digest == digest) {
                    let offset = self.offsets.get(start).copied().unwrap_or_default();
                    found.push(Sighting {
                        line: lines.line_at(offset),
                        id: entry.id,
                    });
                }
            }
        }
        self.digits.clear();
        self.offsets.clear();
        self.starts.clear();
        self.gap = false;
    }
}

/// A character reference or escape that may spell an ASCII letter or digit.
struct Escape {
    prefix: &'static [u8],
    radix: u32,
    min_digits: usize,
    max_digits: usize,
    close: Option<u8>,
}

/// HTML numeric references (`&#50;`, `&#x32;`), `\x32`, `\u{32}`, `2` and URL `%32`.
const ESCAPES: [Escape; 7] = [
    Escape {
        prefix: b"&#x",
        radix: 16,
        min_digits: 1,
        max_digits: 8,
        close: Some(b';'),
    },
    Escape {
        prefix: b"&#X",
        radix: 16,
        min_digits: 1,
        max_digits: 8,
        close: Some(b';'),
    },
    Escape {
        prefix: b"&#",
        radix: 10,
        min_digits: 1,
        max_digits: 8,
        close: Some(b';'),
    },
    Escape {
        prefix: b"\\x",
        radix: 16,
        min_digits: 2,
        max_digits: 2,
        close: None,
    },
    Escape {
        prefix: b"\\u{",
        radix: 16,
        min_digits: 1,
        max_digits: 6,
        close: Some(b'}'),
    },
    Escape {
        prefix: b"\\u",
        radix: 16,
        min_digits: 4,
        max_digits: 4,
        close: None,
    },
    Escape {
        prefix: b"%",
        radix: 16,
        min_digits: 2,
        max_digits: 2,
        close: None,
    },
];

/// `text` with every [`ESCAPES`] form that spells an ASCII letter or digit replaced by that
/// character, or `text` itself when it holds none. No other byte changes, so no line break is
/// added or removed.
fn unescaped(text: &[u8]) -> Cow<'_, [u8]> {
    let mut decoded: Option<Vec<u8>> = None;
    let mut index = 0usize;
    while let Some(rest) = text.get(index..).filter(|rest| !rest.is_empty()) {
        // Every [`ESCAPES`] form starts with one of these bytes.
        let may_escape = matches!(rest.first(), Some(b'&' | b'\\' | b'%'));
        if let Some((byte, consumed)) = may_escape.then(|| decode_escape(rest)).flatten() {
            decoded
                .get_or_insert_with(|| text.get(..index).unwrap_or_default().to_vec())
                .push(byte);
            index = index.saturating_add(consumed);
        } else {
            if let (Some(out), Some(&byte)) = (decoded.as_mut(), rest.first()) {
                out.push(byte);
            }
            index = index.saturating_add(1);
        }
    }
    decoded.map_or(Cow::Borrowed(text), Cow::Owned)
}

/// The ASCII letter or digit an escape at the start of `rest` spells, and the escape's length.
///
/// Supports:
/// - Rust `\u{...}` with embedded `_` separators (`1..=6` hex digits, starting with a hex digit).
/// - HTML5 numeric character references `&#50`, `&#000000050;`, `&#x32`, `&#X00000032;` with
///   arbitrary leading zeros and optional trailing semicolon.
/// - `\xNN`, `\uNNNN`, and URL `%NN`.
fn decode_escape(rest: &[u8]) -> Option<(u8, usize)> {
    // 1. Rust `\u{...}` supporting `_` separators after the first hex digit.
    if let Some(body) = rest.strip_prefix(b"\\u{") {
        let mut idx = 0usize;
        let mut hex_count = 0usize;
        let mut val = 0u32;
        while let Some(&b) = body.get(idx) {
            if b == b'}' {
                break;
            }
            if b == b'_' {
                if hex_count == 0 {
                    return None;
                }
                idx = idx.saturating_add(1);
                continue;
            }
            let d = char::from(b).to_digit(16)?;
            hex_count = hex_count.saturating_add(1);
            if hex_count > 6 {
                return None;
            }
            val = val.saturating_mul(16).saturating_add(d);
            idx = idx.saturating_add(1);
        }
        if (1..=6).contains(&hex_count) && body.get(idx) == Some(&b'}') {
            let byte = u8::try_from(val).ok().filter(u8::is_ascii_alphanumeric)?;
            return Some((byte, 3usize.saturating_add(idx).saturating_add(1)));
        }
        return None;
    }

    // 2. HTML5 numeric character references (`&#...`, `&#x...`, `&#X...`) with arbitrary leading
    //    zeros and optional `;`.
    if rest.starts_with(b"&#") {
        let (prefix_len, radix) = if rest.starts_with(b"&#x") || rest.starts_with(b"&#X") {
            (3usize, 16u32)
        } else {
            (2usize, 10u32)
        };
        let body = rest.get(prefix_len..)?;
        let mut count = 0usize;
        let mut val = 0u32;
        for &b in body {
            let Some(d) = char::from(b).to_digit(radix) else {
                break;
            };
            count = count.saturating_add(1);
            val = val.saturating_mul(radix).saturating_add(d);
        }
        if count == 0 {
            return None;
        }
        let mut consumed = prefix_len.saturating_add(count);
        if body.get(count) == Some(&b';') {
            consumed = consumed.saturating_add(1);
        }
        let byte = u8::try_from(val).ok().filter(u8::is_ascii_alphanumeric)?;
        return Some((byte, consumed));
    }

    // 3. Fixed-width escapes: `\xNN`, `\uNNNN`, `%NN`.
    ESCAPES.iter().find_map(|escape| {
        if escape.prefix == b"\\u{" || escape.prefix.starts_with(b"&#") {
            return None;
        }
        let body = rest.strip_prefix(escape.prefix)?;
        let count = body
            .iter()
            .take(escape.max_digits)
            .take_while(|&&byte| char::from(byte).is_digit(escape.radix))
            .count();
        if count < escape.min_digits {
            return None;
        }
        let digits = std::str::from_utf8(body.get(..count)?).ok()?;
        let mut consumed = escape.prefix.len().saturating_add(count);
        if let Some(close) = escape.close {
            if body.get(count) != Some(&close) {
                return None;
            }
            consumed = consumed.saturating_add(1);
        }
        let value = u32::from_str_radix(digits, escape.radix).ok()?;
        let byte = u8::try_from(value).ok().filter(u8::is_ascii_alphanumeric)?;
        Some((byte, consumed))
    })
}

/// `sha256("0x" ‖ lowercase(window))` for a 40-hex-digit window.
fn normalised_digest(window: &[u8; ADDRESS_HEX_DIGITS]) -> B256 {
    let mut hasher = Sha256::new();
    hasher.update(HEX_PREFIX);
    hasher.update(window.map(|byte| byte.to_ascii_lowercase()));
    B256::new(hasher.finalize().into())
}

/// The digest [`HELD_OUT`] would hold for `address`, given with or without `0x`, in any case.
#[cfg(test)]
pub(crate) fn digest_of(address: &str) -> B256 {
    let hex = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address);
    let window = <[u8; ADDRESS_HEX_DIGITS]>::try_from(hex.as_bytes()).expect("40 hex digits");
    normalised_digest(&window)
}

/// Maps byte offsets to 1-based line numbers for offsets visited in increasing order.
struct LineCursor<'a> {
    text: &'a [u8],
    offset: usize,
    line: usize,
}

impl<'a> LineCursor<'a> {
    const fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            offset: 0,
            line: 1,
        }
    }

    fn line_at(&mut self, offset: usize) -> usize {
        let newlines = self
            .text
            .get(self.offset..offset)
            .unwrap_or_default()
            .iter()
            .fold(0usize, |count, &byte| {
                count.saturating_add(usize::from(byte == b'\n'))
            });
        self.line = self.line.saturating_add(newlines);
        self.offset = self.offset.max(offset);
        self.line
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{
        ALLOWLIST, Attribute, Entry, HELD_OUT, HeldOut, HeldoutError, Names, Scan, Sighting,
        Tracked, Violation, check_tree, check_workspace, digest_of, parse_check_attr,
        parse_stage_record, readable, sightings, unescaped,
    };
    use crate::scratch::Scratch;

    /// Synthetic stand-ins; the real held-out addresses never appear in `xtask`.
    const PLANTED: &str = "0x5eedc0de5eedc0de5eedc0de5eedc0de5eedc0de";
    const OTHER: &str = "0x00000000000000000000000000000000000000aa";

    fn injected() -> [HeldOut; 2] {
        [
            HeldOut {
                id: "HO-T1",
                digest: digest_of(PLANTED),
            },
            HeldOut {
                id: "HO-T2",
                digest: digest_of(OTHER),
            },
        ]
    }

    /// The same synthetic addresses under registry ids, for the per-account allowlist.
    fn registry() -> [HeldOut; 2] {
        [
            HeldOut {
                id: "HO-02",
                digest: digest_of(PLANTED),
            },
            HeldOut {
                id: "HO-01",
                digest: digest_of(OTHER),
            },
        ]
    }

    fn bare(address: &str) -> &str {
        address.trim_start_matches("0x")
    }

    fn utf16le(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    #[test]
    fn heldout_matches_prefixed_token_in_any_case() {
        let held_out = injected();
        for form in [
            String::from(PLANTED),
            PLANTED.to_uppercase().replacen("0X", "0x", 1),
            PLANTED.to_uppercase(),
            String::from("0x5EEDc0de5eedC0DE5eedc0de5EEDC0DE5eedc0DE"),
        ] {
            let text = format!("holder = \"{form}\"\n");
            assert_eq!(
                sightings(text.as_bytes(), &held_out),
                [Sighting {
                    line: 1,
                    id: "HO-T1"
                }],
                "form {form}"
            );
        }
    }

    #[test]
    fn heldout_matches_bare_token_without_prefix() {
        let held_out = injected();
        let text = format!(
            "# first\n# second\nowner: {}\n",
            bare(PLANTED).to_uppercase()
        );
        assert_eq!(
            sightings(text.as_bytes(), &held_out),
            [Sighting {
                line: 3,
                id: "HO-T1"
            }]
        );
    }

    #[test]
    fn heldout_matches_address_embedded_in_longer_hex_runs() {
        let held_out = injected();
        // An ABI word (left-padded) and a PUSH20 inside bytecode.
        let word = format!("{:0>64}", bare(PLANTED));
        let bytecode = format!("6080604052{}73{}5af1", "00".repeat(7), bare(OTHER));
        let text = format!("calldata 0xa9059cbb{word}\ncode 0x{bytecode}\n");
        assert_eq!(
            sightings(text.as_bytes(), &held_out),
            [
                Sighting {
                    line: 1,
                    id: "HO-T1"
                },
                Sighting {
                    line: 2,
                    id: "HO-T2"
                },
            ]
        );
    }

    #[test]
    fn heldout_ignores_short_runs_unrelated_addresses_and_other_digests() {
        let held_out = injected();
        let text = format!(
            "{}\n0x{}\n0x{}\n{}\n",
            bare(PLANTED).get(..39).expect("39 digits"),
            "1".repeat(40),
            "ab".repeat(32),
            PLANTED.replace('5', "6"),
        );
        assert_eq!(
            sightings(text.as_bytes(), &held_out),
            Vec::<Sighting>::new()
        );
        // The real digests never match the synthetic address, and vice versa.
        assert_eq!(
            sightings(PLANTED.as_bytes(), &HELD_OUT),
            Vec::<Sighting>::new()
        );
    }

    #[test]
    fn heldout_reports_each_account_once_per_line() {
        let held_out = injected();
        let text = format!("{PLANTED} {OTHER} {PLANTED}\n{PLANTED}\n");
        assert_eq!(
            sightings(text.as_bytes(), &held_out),
            [
                Sighting {
                    line: 1,
                    id: "HO-T1"
                },
                Sighting {
                    line: 1,
                    id: "HO-T2"
                },
                Sighting {
                    line: 2,
                    id: "HO-T1"
                },
            ]
        );
    }

    #[test]
    fn heldout_planted_address_under_crates_fails() {
        let held_out = injected();
        let mut scan = Scan::default();
        let source = format!("pub const X: &str = \"{PLANTED}\";\n");
        scan.file(
            "crates/hpm-domain/src/lib.rs",
            source.as_bytes(),
            &held_out,
            &ALLOWLIST,
        );
        assert_eq!(scan.violations.len(), 1, "{:?}", scan.violations);
        let violation = scan.violations.first().expect("one violation");
        assert_eq!(
            violation.to_string(),
            "crates/hpm-domain/src/lib.rs:1: held-out benchmark address HO-T1"
        );
        assert!(
            !violation.to_string().contains(bare(PLANTED)),
            "a report must never print the address"
        );
    }

    #[test]
    fn heldout_allowlist_matches_exact_paths_only() {
        let held_out = registry();
        let source = format!("address = \"{PLANTED}\"\n");
        let mut scan = Scan::default();
        scan.file(
            "examples/desired-state/04-saero-revenue-split.hcl",
            source.as_bytes(),
            &held_out,
            &ALLOWLIST,
        );
        assert_eq!(scan.violations, Vec::<Violation>::new());
        assert_eq!(scan.allowlisted_holders.len(), 1);

        for near_miss in [
            "examples/desired-state/04-saero-revenue-split.hcl.bak",
            "examples/04-saero-revenue-split.hcl",
            "./examples/desired-state/04-saero-revenue-split.hcl",
            "Examples/desired-state/04-saero-revenue-split.hcl",
            "crates/x/STATE.md",
            "docs/specs/04-position-accounting.md/extra",
        ] {
            let mut scan = Scan::default();
            scan.file(near_miss, source.as_bytes(), &held_out, &ALLOWLIST);
            assert_eq!(
                scan.violations.len(),
                1,
                "{near_miss} must not be allowlisted"
            );
        }
    }

    #[test]
    fn heldout_example_04_allows_only_ho_02() {
        let held_out = registry();
        let source = format!("owner = \"{PLANTED}\"\npayee = \"{OTHER}\"\n");
        let mut scan = Scan::default();
        scan.file(
            "examples/desired-state/04-saero-revenue-split.hcl",
            source.as_bytes(),
            &held_out,
            &ALLOWLIST,
        );
        assert_eq!(
            scan.violations,
            [Violation {
                path: String::from("examples/desired-state/04-saero-revenue-split.hcl"),
                sighting: Sighting {
                    line: 2,
                    id: "HO-01"
                },
            }],
            "example 04 may name HO-02 and nothing else"
        );

        let mut scan = Scan::default();
        scan.file("STATE.md", source.as_bytes(), &held_out, &ALLOWLIST);
        assert_eq!(
            scan.violations,
            Vec::<Violation>::new(),
            "a governance file may name every account"
        );
    }

    #[test]
    fn heldout_reads_files_with_nul_bytes() {
        let held_out = injected();
        let mut scan = Scan::default();
        let fixture = utf16le(&format!("{{\n  \"owner\": \"{PLANTED}\"\n}}\n"));
        scan.file(
            "crates/hpm-domain/tests/fixture.json",
            &fixture,
            &held_out,
            &ALLOWLIST,
        );
        let mut stray = b"// \0\n".to_vec();
        stray.extend_from_slice(format!("pub const X: &str = \"{OTHER}\";\n").as_bytes());
        scan.file(
            "crates/hpm-domain/src/lib.rs",
            &stray,
            &held_out,
            &ALLOWLIST,
        );
        scan.file(
            "crates/hpm-domain/src/clean.rs",
            b"fn f() {}\n",
            &held_out,
            &ALLOWLIST,
        );
        assert_eq!(
            scan.violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "crates/hpm-domain/tests/fixture.json:2: held-out benchmark address HO-T1",
                "crates/hpm-domain/src/lib.rs:2: held-out benchmark address HO-T2",
            ]
        );
        assert_eq!((scan.files, scan.files_with_nul), (3, 2));
        assert_eq!(&*readable(b"a\0b\0"), b"ab");
    }

    #[test]
    fn heldout_allowlist_is_the_fourteen_governance_paths() {
        assert_eq!(ALLOWLIST.len(), 14);
        assert!(
            ALLOWLIST
                .windows(2)
                .all(|pair| matches!(pair, [a, b] if a.path < b.path)),
            "allowlist must stay sorted and unique"
        );
        assert!(
            ALLOWLIST
                .iter()
                .all(|holder| !holder.path.starts_with("crates/")
                    && !holder.path.starts_with("bins/")),
            "code may never be allowlisted"
        );
        let restricted: Vec<_> = ALLOWLIST
            .iter()
            .filter(|holder| holder.names != Names::Any)
            .collect();
        assert_eq!(
            restricted
                .iter()
                .map(|holder| (holder.path, holder.names))
                .collect::<Vec<_>>(),
            [(
                "examples/desired-state/04-saero-revenue-split.hcl",
                Names::Only("HO-02")
            )],
            "only example 04 is restricted, to HO-02 (D6)"
        );
        assert!(
            restricted.iter().all(|holder| match holder.names {
                Names::Only(id) => HELD_OUT.iter().any(|entry| entry.id == id),
                Names::Any => false,
            }),
            "a restricted holder names a registered account"
        );
    }

    #[test]
    fn heldout_digests_are_distinct() {
        assert_eq!(HELD_OUT.len(), 3);
        assert!(HELD_OUT.iter().enumerate().all(|(i, a)| {
            HELD_OUT
                .iter()
                .skip(i + 1)
                .all(|b| a.digest != b.digest && a.id != b.id)
        }));
    }

    #[test]
    fn heldout_error_lists_every_violation() {
        let err = HeldoutError::Found {
            violations: vec![
                Violation {
                    path: String::from("a.rs"),
                    sighting: Sighting {
                        line: 3,
                        id: "HO-01",
                    },
                },
                Violation {
                    path: String::from("b.json"),
                    sighting: Sighting {
                        line: 9,
                        id: "HO-03",
                    },
                },
            ],
            symlinks: vec![String::from("crates/x/link.hcl")],
            submodules: vec![String::from("vendor/data")],
            attributes: vec![Attribute {
                path: String::from("crates/x/a.rs"),
                name: String::from("working-tree-encoding"),
                value: String::from("IBM037"),
            }],
        };
        let text = err.to_string();
        assert!(text.contains("  - vendor/data: submodule"), "{text}");
        assert!(
            text.contains("  - crates/x/a.rs: working-tree-encoding=IBM037"),
            "{text}"
        );
        assert!(text.contains("2 held-out benchmark address(es)"), "{text}");
        assert!(
            text.contains("a.rs:3: held-out benchmark address HO-01"),
            "{text}"
        );
        assert!(
            text.contains("b.json:9: held-out benchmark address HO-03"),
            "{text}"
        );
        assert!(text.contains("1 tracked symlink(s)"), "{text}");
        assert!(text.contains("  - crates/x/link.hcl: symlink"), "{text}");

        let only_links = HeldoutError::Found {
            violations: Vec::new(),
            symlinks: vec![String::from("l")],
            submodules: Vec::new(),
            attributes: Vec::new(),
        }
        .to_string();
        assert!(
            only_links.starts_with("1 tracked symlink(s)"),
            "no empty address section: {only_links}"
        );
    }

    /// `PLANTED` without its prefix, as 20 bytes in hex pairs.
    fn planted_pairs() -> Vec<String> {
        bare(PLANTED)
            .as_bytes()
            .chunks(2)
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect()
    }

    #[test]
    fn heldout_matches_address_spelled_in_pieces() {
        let held_out = injected();
        let hex = bare(PLANTED);
        let pairs = planted_pairs();
        let (head, tail) = hex.split_at(12);
        let byte_array = format!(
            "const A: [u8; 20] = [\n    {},\n];\n",
            pairs
                .iter()
                .map(|pair| format!("0x{pair}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let grouped = format!(
            "let a = uint!(0x{}_U160);\n",
            hex.as_bytes()
                .chunks(8)
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect::<Vec<_>>()
                .join("_")
        );
        for (form, line) in [
            (byte_array, 2),
            (grouped, 1),
            (format!("let a = concat!(\"0x{head}\", \"{tail}\");\n"), 1),
            (format!("let a = \"{head}\\\n             {tail}\";\n"), 1),
            (format!("x = '{head}' + '{tail}'\n"), 1),
            (
                format!("// first line\nlet a = \"{head}\"\n    + \"{tail}\";\n"),
                2,
            ),
        ] {
            assert_eq!(
                sightings(form.as_bytes(), &held_out),
                [Sighting { line, id: "HO-T1" }],
                "{form}"
            );
        }
    }

    #[test]
    fn heldout_matches_address_split_by_invisible_characters_and_tags() {
        let held_out = injected();
        let (head, tail) = bare(PLANTED).split_at(12);
        for split in [
            "\u{200b}",
            "\u{2060}",
            "\u{ad}",
            "&shy;",
            "&#8203;",
            "<wbr/>",
            "<wbr>",
            "</span><span class=\"x\">",
            "**",
            "``",
        ] {
            let page = format!("# Probe\n\nHolder `0x{head}{split}{tail}`\n");
            assert_eq!(
                sightings(page.as_bytes(), &held_out),
                [Sighting {
                    line: 3,
                    id: "HO-T1"
                }],
                "{split}"
            );
        }
    }

    #[test]
    fn heldout_pieces_stop_at_other_characters() {
        let held_out = injected();
        let (head, tail) = bare(PLANTED).split_at(12);
        for form in [
            format!("let a = \"{head}\"; let b = \"{tail}\";\n"),
            format!("a = {head}\nb = {tail}\n"),
            format!("[{head}] [{tail}]\n"),
        ] {
            assert_eq!(sightings(form.as_bytes(), &held_out), [], "{form}");
        }
    }

    #[test]
    fn heldout_matches_address_behind_references_and_escapes() {
        fn encode(spell: impl Fn(u8) -> String) -> String {
            bare(PLANTED).bytes().map(spell).collect()
        }
        let held_out = injected();
        for form in [
            encode(|byte| format!("&#{byte};")),
            encode(|byte| format!("&#x{byte:x};")),
            encode(|byte| format!("&#X{byte:X};")),
            encode(|byte| format!("\\x{byte:02x}")),
            encode(|byte| format!("\\u{byte:04x}")),
            encode(|byte| format!("\\\\u{byte:04x}")),
            encode(|byte| format!("\\u{{{byte:x}}}")),
            encode(|byte| format!("%{byte:02X}")),
        ] {
            let text = format!("<p>header</p>\n<p>{form}</p>\n");
            assert_eq!(
                sightings(text.as_bytes(), &held_out),
                [Sighting {
                    line: 2,
                    id: "HO-T1"
                }],
                "{form}"
            );
        }
    }

    #[test]
    fn heldout_decodes_only_ascii_letters_and_digits() {
        assert_eq!(
            unescaped(b"&#50;&#x41;\\x7a\\u0030\\u{5f}%20&#10;&#x1F600;\\x0a"),
            b"2Az0\\u{5f}%20&#10;&#x1F600;\\x0a".as_slice()
        );
        assert!(
            matches!(unescaped(b"plain text 0x12"), std::borrow::Cow::Borrowed(_)),
            "text without escapes is not copied"
        );
    }

    #[test]
    fn heldout_parses_check_attr_output() {
        let out = b"a.hcl\0working-tree-encoding\0IBM037\0a.hcl\0filter\0unspecified\0\
                    b.rs\0working-tree-encoding\0unset\0b.rs\0filter\0lfs\0";
        let set = parse_check_attr(out).expect("well-formed");
        assert_eq!(
            set,
            [
                Attribute {
                    path: String::from("a.hcl"),
                    name: String::from("working-tree-encoding"),
                    value: String::from("IBM037"),
                },
                Attribute {
                    path: String::from("b.rs"),
                    name: String::from("filter"),
                    value: String::from("lfs"),
                },
            ]
        );
        assert_eq!(parse_check_attr(b"").expect("empty"), []);
        assert!(
            parse_check_attr(b"a.hcl\0filter\0").is_err(),
            "a truncated record fails closed"
        );
    }

    #[test]
    fn heldout_parses_stage_records() {
        let object = "0".repeat(40);
        let parse = |mode: &str, path: &str| {
            parse_stage_record(format!("{mode} {object} 0\t{path}").as_bytes())
        };
        for (mode, entry) in [
            ("100644", Entry::File),
            ("100755", Entry::File),
            ("120000", Entry::Symlink),
            ("160000", Entry::Gitlink),
        ] {
            let expected_oids = if entry == Entry::File {
                vec![object.clone()]
            } else {
                Vec::new()
            };
            assert_eq!(
                parse(mode, "dir/a b\tc.rs").ok(),
                Some(Tracked {
                    path: String::from("dir/a b\tc.rs"),
                    entry,
                    blob_oids: expected_oids,
                }),
                "{mode}"
            );
        }
        assert!(
            parse("040000", "d").is_err(),
            "an unknown mode fails closed"
        );
        assert!(
            parse_stage_record(b"100644 no-tab").is_err(),
            "a record without a path fails closed"
        );
    }

    const EXAMPLE_04: &str = "examples/desired-state/04-saero-revenue-split.hcl";

    fn git(root: &Path, args: &[&str]) {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A git work tree whose index holds example 04 naming the planted `HO-02` and one clean
    /// source file; nothing else.
    fn tracked_tree(tag: &str) -> Scratch {
        let scratch = Scratch::new(tag);
        git(scratch.root(), &["init", "--quiet"]);
        scratch.write(EXAMPLE_04, &format!("owner = \"{PLANTED}\"\n"));
        scratch.write("crates/hpm-domain/src/lib.rs", "pub fn f() {}\n");
        scratch
    }

    #[test]
    fn heldout_traversal_passes_example_04_and_flags_a_tracked_copy() {
        let scratch = tracked_tree("heldout-copy");
        git(scratch.root(), &["add", "--all"]);
        let summary = check_tree(scratch.root(), &registry(), &ALLOWLIST);
        assert!(summary.is_ok(), "example 04 may name HO-02: {summary:?}");

        scratch.write(
            "crates/hpm-domain/src/heldout.hcl",
            &format!("owner = \"{PLANTED}\"\n"),
        );
        git(scratch.root(), &["add", "--all"]);
        let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("a copy under crates/ is no allowlisted file");
        assert_eq!(
            err.to_string().lines().nth(1),
            Some("  - crates/hpm-domain/src/heldout.hcl:1: held-out benchmark address HO-02")
        );
    }

    #[cfg(unix)]
    #[test]
    fn heldout_traversal_rejects_a_tracked_symlink() {
        let scratch = tracked_tree("heldout-symlink");
        // A link under crates/ to the allowlisted example 04: the same content a regular file
        // there is flagged for.
        std::os::unix::fs::symlink(
            "../../../examples/desired-state/04-saero-revenue-split.hcl",
            scratch.root().join("crates/hpm-domain/src/heldout.hcl"),
        )
        .expect("plant the symlink");
        git(scratch.root(), &["add", "--all"]);
        let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("a tracked symlink must not pass");
        let text = err.to_string();
        assert!(
            text.contains("crates/hpm-domain/src/heldout.hcl") && text.contains("symlink"),
            "{text}"
        );
    }

    #[test]
    fn heldout_traversal_rejects_a_symlink_staged_without_one_on_disk() {
        // The index says symlink (mode 120000) even where the work tree has no link, as on a
        // checkout with `core.symlinks = false`; the index decides.
        let scratch = tracked_tree("heldout-index-symlink");
        scratch.write("link-target.txt", EXAMPLE_04);
        let blob = Command::new("git")
            .arg("-C")
            .arg(scratch.root())
            .args(["hash-object", "-w", "link-target.txt"])
            .output()
            .expect("hash the link target");
        let blob = String::from_utf8(blob.stdout).expect("hex object id");
        git(scratch.root(), &["add", "--all"]);
        git(
            scratch.root(),
            &["rm", "--cached", "--quiet", "link-target.txt"],
        );
        git(
            scratch.root(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{},crates/hpm-domain/src/heldout.hcl", blob.trim()),
            ],
        );
        let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("an indexed symlink must not pass");
        assert!(
            err.to_string()
                .contains("crates/hpm-domain/src/heldout.hcl"),
            "{err}"
        );
    }

    #[test]
    fn heldout_traversal_rejects_a_submodule() {
        // A gitlink tracks another repository's commit; its files are never scanned here.
        let scratch = tracked_tree("heldout-submodule");
        git(scratch.root(), &["add", "--all"]);
        git(
            scratch.root(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{},vendor/heldout-data", "1".repeat(40)),
            ],
        );
        let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("a tracked submodule must not pass");
        assert!(
            err.to_string()
                .contains("  - vendor/heldout-data: submodule"),
            "{err}"
        );
    }

    #[test]
    fn heldout_traversal_rejects_attributes_that_change_the_checkout() {
        // With a filter or working-tree-encoding, the scanned checkout is not the committed text.
        for (attribute, shown) in [
            ("filter=probe", "filter=probe"),
            (
                "working-tree-encoding=ISO-8859-1",
                "working-tree-encoding=ISO-8859-1",
            ),
        ] {
            let scratch = tracked_tree("heldout-attributes");
            scratch.write(".gitattributes", &format!("crates/** {attribute}\n"));
            git(scratch.root(), &["add", "--all"]);
            let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
                .expect_err("a content attribute must not pass");
            assert!(
                err.to_string()
                    .contains(&format!("  - crates/hpm-domain/src/lib.rs: {shown}")),
                "{attribute}: {err}"
            );
        }
    }

    #[test]
    fn heldout_traversal_flags_an_address_in_byte_pieces() {
        let scratch = tracked_tree("heldout-pieces");
        let pairs = planted_pairs();
        scratch.write(
            "crates/hpm-domain/src/holder.rs",
            &format!(
                "pub const HOLDER: [u8; 20] = [{}];\n",
                pairs
                    .iter()
                    .map(|pair| format!("0x{pair}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        git(scratch.root(), &["add", "--all"]);
        let err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("an address split into bytes is still the address");
        assert!(
            err.to_string()
                .contains("crates/hpm-domain/src/holder.rs:1: held-out benchmark address HO-02"),
            "{err}"
        );
    }

    #[test]
    fn heldout_catches_underscore_unicode_long_html_refs_invisible_entities_and_noscript_html() {
        let reg = registry();
        let raw = format!("0x{}", planted_pairs().concat());
        let first_hex = raw.get(2..3).unwrap_or_default();
        let rest_hex = raw.get(3..).unwrap_or_default();
        let first_byte = raw.as_bytes().get(2).copied().unwrap_or_default();

        // 1. Rust `\u{3_2}` underscore escape inside unicode escape.
        let rust_u = format!(
            "0x\\u{{{:x}_{:x}}}{rest_hex}",
            first_byte >> 4,
            first_byte & 0x0f
        );
        assert!(
            !sightings(rust_u.as_bytes(), &reg).is_empty(),
            "Rust \\u{{x_y}} escape must be caught: {rust_u}"
        );

        // 2. HTML5 >8-digit padded numeric ref and semicolon-less numeric ref.
        let html_padded = format!("0x&#000000000{first_byte};{rest_hex}");
        assert!(
            !sightings(html_padded.as_bytes(), &reg).is_empty(),
            "HTML5 >8-digit padded numeric ref must be caught: {html_padded}"
        );
        let html_no_semi = format!("0x&#{first_byte}{rest_hex}");
        assert!(
            !sightings(html_no_semi.as_bytes(), &reg).is_empty(),
            "HTML5 semicolon-less numeric ref must be caught: {html_no_semi}"
        );

        // 3. Previously unlisted invisible entity `&NegativeVeryThinSpace;` and `&zwj;`.
        let with_zwj = format!("0x{first_hex}&zwj;&NegativeVeryThinSpace;{rest_hex}");
        assert!(
            !sightings(with_zwj.as_bytes(), &reg).is_empty(),
            "invisible HTML5 entities must not split heldout detection: {with_zwj}"
        );

        // 4. `<noscript>` with >64-byte Tailwind tag and entity split.
        let noscript = format!(
            "<html><body><noscript><span class=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\">0x{first_hex}</span>&NegativeVeryThinSpace;<span>{rest_hex}</span></noscript></body></html>"
        );
        assert!(
            !super::page_sightings(noscript.as_bytes(), &reg).is_empty(),
            "noscript HTML must be tokenized/decoded through page_text: {noscript}"
        );
    }

    #[test]
    fn heldout_parse_transform_attributes_and_eol_config() {
        use super::{EolConfig, FileNulPresence, parse_eol_config, parse_transform_attributes};

        assert_eq!(
            parse_eol_config(b""),
            if cfg!(unix) {
                EolConfig::Clean
            } else {
                EolConfig::MayTransform
            }
        );
        assert_eq!(
            parse_eol_config(b"core.autocrlf\nfalse\0core.eol\nlf\0"),
            EolConfig::Clean
        );
        assert_eq!(
            parse_eol_config(b"core.autocrlf\ntrue\0"),
            EolConfig::MayTransform
        );
        assert_eq!(
            parse_eol_config(b"core.autocrlf\ninput\0"),
            EolConfig::MayTransform
        );
        assert_eq!(
            parse_eol_config(b"core.autocrlf\ntrue\0core.autocrlf\nfalse\0core.eol\nlf\0"),
            EolConfig::Clean,
            "later git config entry overrides earlier one"
        );
        assert_eq!(
            parse_eol_config(b"core.eol\ncrlf\0"),
            EolConfig::MayTransform
        );

        let attr_out = b"\
a.rs\0working-tree-encoding\0unspecified\0a.rs\0filter\0unspecified\0a.rs\0ident\0unspecified\0a.rs\0text\0set\0a.rs\0eol\0lf\0\
b.png\0working-tree-encoding\0unspecified\0b.png\0filter\0unspecified\0b.png\0ident\0unspecified\0b.png\0text\0unset\0b.png\0eol\0lf\0\
c.txt\0working-tree-encoding\0unspecified\0c.txt\0filter\0unspecified\0c.txt\0ident\0set\0c.txt\0text\0auto\0c.txt\0eol\0lf\0\
d.bat\0working-tree-encoding\0unspecified\0d.bat\0filter\0unspecified\0d.bat\0ident\0unspecified\0d.bat\0text\0set\0d.bat\0eol\0crlf\0\
e.rs\0working-tree-encoding\0unspecified\0e.rs\0filter\0lfs\0e.rs\0ident\0unspecified\0e.rs\0text\0set\0e.rs\0eol\0lf\0\
f.txt\0working-tree-encoding\0unspecified\0f.txt\0filter\0unspecified\0f.txt\0ident\0unspecified\0f.txt\0text\0unspecified\0f.txt\0eol\0unspecified\0";

        let clean = parse_transform_attributes(attr_out, EolConfig::Clean).expect("valid attrs");
        assert_eq!(clean.forbidden.len(), 1);
        assert_eq!(
            clean.forbidden.first().map(|a| a.path.as_str()),
            Some("e.rs")
        );
        assert!(!clean.always_fetch_index.contains("a.rs"));
        assert!(!clean.always_fetch_index.contains("b.png"));
        assert!(clean.text_unset.contains("b.png"));
        assert!(!clean.text_unset.contains("a.rs"));
        assert!(
            clean.always_fetch_index.contains("c.txt"),
            "ident must force index fetch"
        );
        assert!(
            clean.always_fetch_index.contains("d.bat"),
            "eol=crlf must force index fetch"
        );
        assert!(
            clean.always_fetch_index.contains("e.rs"),
            "filter must force index fetch"
        );
        assert!(!clean.always_fetch_index.contains("f.txt"));
        assert!(
            !clean.eol_may_normalize("b.png", FileNulPresence::NoNul),
            "-text never normalizes"
        );
        assert!(
            !clean.eol_may_normalize("c.txt", FileNulPresence::HasNul),
            "text=auto with NUL is treated as binary by git"
        );
        assert!(
            clean.eol_may_normalize("c.txt", FileNulPresence::NoNul),
            "text=auto without NUL may normalize CRLF"
        );
        assert!(
            clean.eol_may_normalize("a.rs", FileNulPresence::HasNul),
            "explicit text=set may normalize even with NUL"
        );

        let transform =
            parse_transform_attributes(attr_out, EolConfig::MayTransform).expect("valid attrs");
        assert!(
            transform.always_fetch_index.contains("f.txt"),
            "MayTransform EOL config must force index fetch when eol != lf and text != unset"
        );
        assert!(
            !transform.always_fetch_index.contains("b.png"),
            "-text binary file with eol=lf does not transform"
        );
    }

    #[test]
    fn heldout_traversal_clean_dirty_staged_deleted_and_attr_parity() {
        // 1. Clean multi-file tree (exercises parallel LPT scanning with skipped clean blobs).
        let scratch = tracked_tree("heldout-parity-clean");
        for idx in 0..8usize {
            let pad = "a".repeat(idx.saturating_mul(512).saturating_add(64));
            scratch.write(
                &format!("crates/hpm-domain/src/f{idx}.rs"),
                &format!("pub const PAD_{idx}: &str = \"{pad}\";\n"),
            );
        }
        git(scratch.root(), &["add", "--all"]);
        let pass = check_tree(scratch.root(), &registry(), &ALLOWLIST);
        assert!(pass.is_ok(), "clean multi-file tree must pass: {pass:?}");

        // 2. Dirty worktree violation (staged index clean, worktree modified with heldout).
        scratch.write(
            "crates/hpm-domain/src/f3.rs",
            &format!("pub const LEAK: &str = \"{PLANTED}\";\n"),
        );
        let dirty_err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("dirty worktree violation must be caught");
        assert!(
            dirty_err
                .to_string()
                .contains("crates/hpm-domain/src/f3.rs:1: held-out benchmark address HO-02"),
            "{dirty_err}"
        );

        // 3. Staged-only violation (index has heldout, worktree overwritten with clean same-len text).
        git(scratch.root(), &["add", "crates/hpm-domain/src/f3.rs"]);
        let clean_same_len = format!("pub const LEAK: &str = \"0x{}\";\n", "0".repeat(40));
        scratch.write("crates/hpm-domain/src/f3.rs", &clean_same_len);
        let staged_err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("staged-only violation must be caught even when worktree is clean");
        assert!(
            staged_err
                .to_string()
                .contains("crates/hpm-domain/src/f3.rs:1: held-out benchmark address HO-02"),
            "{staged_err}"
        );

        // 4. `assume-unchanged` attempt hiding the staged-only violation from `git diff-files`.
        git(
            scratch.root(),
            &[
                "update-index",
                "--assume-unchanged",
                "crates/hpm-domain/src/f3.rs",
            ],
        );
        let assume_err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("assume-unchanged must not hide a staged-only violation");
        assert!(
            assume_err
                .to_string()
                .contains("crates/hpm-domain/src/f3.rs:1: held-out benchmark address HO-02"),
            "{assume_err}"
        );
        git(
            scratch.root(),
            &[
                "update-index",
                "--no-assume-unchanged",
                "crates/hpm-domain/src/f3.rs",
            ],
        );

        // 5. Deleted worktree file whose staged blob still holds the violation.
        std::fs::remove_file(scratch.root().join("crates/hpm-domain/src/f3.rs"))
            .expect("delete tracked file from worktree");
        let deleted_err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("deleted worktree file with staged violation must be caught");
        assert!(
            deleted_err
                .to_string()
                .contains("crates/hpm-domain/src/f3.rs:1: held-out benchmark address HO-02"),
            "{deleted_err}"
        );

        // Restore f3.rs cleanly and verify CRLF worktree + text attribute + ident + filter.
        scratch.write("crates/hpm-domain/src/f3.rs", "pub const OK: u8 = 1;\n");
        git(scratch.root(), &["add", "crates/hpm-domain/src/f3.rs"]);
        assert!(check_tree(scratch.root(), &registry(), &ALLOWLIST).is_ok());

        // 6. `.gitattributes` `filter=probe` alongside a staged-only heldout violation reports BOTH.
        scratch.write(
            ".gitattributes",
            "crates/hpm-domain/src/f3.rs filter=probe\n",
        );
        scratch.write(
            "crates/hpm-domain/src/f3.rs",
            &format!("pub const LEAK: &str = \"{PLANTED}\";\n"),
        );
        git(
            scratch.root(),
            &["add", ".gitattributes", "crates/hpm-domain/src/f3.rs"],
        );
        scratch.write("crates/hpm-domain/src/f3.rs", "pub const CLEAN: u8 = 0;\n");
        let filtered_err = check_tree(scratch.root(), &registry(), &ALLOWLIST)
            .expect_err("filtered path with staged violation must report both")
            .to_string();
        assert!(
            filtered_err
                .contains("crates/hpm-domain/src/f3.rs:1: held-out benchmark address HO-02")
                && filtered_err.contains("crates/hpm-domain/src/f3.rs: filter=probe"),
            "{filtered_err}"
        );
    }

    #[test]
    fn heldout_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = check_workspace(root);
        assert!(summary.is_ok(), "check-heldout failed: {summary:?}");
    }
}
