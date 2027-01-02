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
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use sha2::{Digest as _, Sha256};

/// Decodes one lowercase or uppercase ASCII hex digit at compile time.
const fn const_hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b.saturating_sub(b'0'),
        b'a'..=b'f' => b.saturating_sub(b'a').saturating_add(10),
        b'A'..=b'F' => b.saturating_sub(b'A').saturating_add(10),
        _ => 0,
    }
}

const fn const_hex_byte(hi: u8, lo: u8) -> u8 {
    (const_hex_nibble(hi) << 4) | const_hex_nibble(lo)
}

/// Decodes a 64-byte ASCII hex SHA-256 literal into `[u8; 32]` at compile time with zero
/// `alloy-primitives` dependency so `cargo policy check-heldout` builds in the lean policy profile.
const fn sha256_hex(hex: &[u8; 64]) -> [u8; 32] {
    let [
        h0,
        l0,
        h1,
        l1,
        h2,
        l2,
        h3,
        l3,
        h4,
        l4,
        h5,
        l5,
        h6,
        l6,
        h7,
        l7,
        h8,
        l8,
        h9,
        l9,
        h10,
        l10,
        h11,
        l11,
        h12,
        l12,
        h13,
        l13,
        h14,
        l14,
        h15,
        l15,
        h16,
        l16,
        h17,
        l17,
        h18,
        l18,
        h19,
        l19,
        h20,
        l20,
        h21,
        l21,
        h22,
        l22,
        h23,
        l23,
        h24,
        l24,
        h25,
        l25,
        h26,
        l26,
        h27,
        l27,
        h28,
        l28,
        h29,
        l29,
        h30,
        l30,
        h31,
        l31,
    ] = *hex;
    [
        const_hex_byte(h0, l0),
        const_hex_byte(h1, l1),
        const_hex_byte(h2, l2),
        const_hex_byte(h3, l3),
        const_hex_byte(h4, l4),
        const_hex_byte(h5, l5),
        const_hex_byte(h6, l6),
        const_hex_byte(h7, l7),
        const_hex_byte(h8, l8),
        const_hex_byte(h9, l9),
        const_hex_byte(h10, l10),
        const_hex_byte(h11, l11),
        const_hex_byte(h12, l12),
        const_hex_byte(h13, l13),
        const_hex_byte(h14, l14),
        const_hex_byte(h15, l15),
        const_hex_byte(h16, l16),
        const_hex_byte(h17, l17),
        const_hex_byte(h18, l18),
        const_hex_byte(h19, l19),
        const_hex_byte(h20, l20),
        const_hex_byte(h21, l21),
        const_hex_byte(h22, l22),
        const_hex_byte(h23, l23),
        const_hex_byte(h24, l24),
        const_hex_byte(h25, l25),
        const_hex_byte(h26, l26),
        const_hex_byte(h27, l27),
        const_hex_byte(h28, l28),
        const_hex_byte(h29, l29),
        const_hex_byte(h30, l30),
        const_hex_byte(h31, l31),
    ]
}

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
    pub(crate) digest: [u8; 32],
}

/// Digests of the held-out benchmark addresses registered in `STATE.md` §5.
pub(crate) const HELD_OUT: [HeldOut; 3] = [
    HeldOut {
        id: "HO-01",
        digest: sha256_hex(b"e7bbaf2cde89947b1669262e834784f3571c434497cdf4046e96e0fd6c724887"),
    },
    HeldOut {
        id: "HO-02",
        digest: sha256_hex(b"312323003935d6dc2339a3ccd14816d8cdb55a26466d9c698adb0c776d38c12e"),
    },
    HeldOut {
        id: "HO-03",
        digest: sha256_hex(b"07aefc70b3c07858eccbe5b1e0164f00aba4030dd58d35ea0d58b8dbaf55f596"),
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
    worktree_hash: Option<[u8; 32]>,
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
    let mut extra_checks: Vec<(usize, Option<[u8; 32]>)> = Vec::new();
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

/// Returns tracked ancestor directories that are NOT plain real directories (symlinks, missing,
/// or unreadable). Empty on normal checkouts so workers skip per-file ancestor `lstat` walks.
fn non_plain_parent_dirs<'a>(root: &Path, tracked: &'a [Tracked]) -> BTreeSet<&'a str> {
    let mut dirs: BTreeSet<&'a str> = BTreeSet::new();
    for item in tracked.iter().filter(|i| i.entry == Entry::File) {
        let mut s = item.path.as_str();
        while let Some(slash) = s.rfind('/') {
            let dir = s.get(..slash).unwrap_or_default();
            if dir.is_empty() || !dirs.insert(dir) {
                break;
            }
            s = dir;
        }
    }
    let mut bad: BTreeSet<&'a str> = BTreeSet::new();
    let mut full = root.to_path_buf();
    for dir in dirs {
        if dir
            .rfind('/')
            .and_then(|s| dir.get(..s))
            .is_some_and(|p| bad.contains(p))
        {
            bad.insert(dir);
            continue;
        }
        full.clear();
        full.push(root);
        full.push(dir);
        let is_plain_dir = fs::symlink_metadata(&full).is_ok_and(|m| !m.is_symlink() && m.is_dir());
        if !is_plain_dir {
            bad.insert(dir);
        }
    }
    bad
}

/// Reusable scanner state threading the SHA-256 miss cache and scratch vectors across scans.
struct Scanner<'a> {
    matcher: DigestMatcher<'a>,
    pieces: Pieces,
    pending_escapes: Vec<(usize, usize)>,
    escape_scratch: Vec<u8>,
    found: Vec<Sighting>,
}

impl<'a> Scanner<'a> {
    fn new(held_out: &'a [HeldOut], cache_size: usize) -> Self {
        Self {
            matcher: DigestMatcher::with_cache_size(held_out, cache_size),
            pieces: Pieces::default(),
            pending_escapes: Vec::new(),
            escape_scratch: Vec::new(),
            found: Vec::new(),
        }
    }

    fn scan_slice(&mut self, text: &[u8], base_line: usize, escape_mode: EscapeScanMode) {
        if self.matcher.held_out.is_empty() || text.len() < ADDRESS_HEX_DIGITS {
            return;
        }
        self.pending_escapes.clear();
        scan_unified_and_escapes(text, base_line, escape_mode, self);
        if !self.pending_escapes.is_empty() {
            let pending = std::mem::take(&mut self.pending_escapes);
            scan_pending_escapes(text, base_line, &pending, self);
            self.pending_escapes = pending;
        }
    }

    #[inline]
    fn flush_pieces(&mut self, text: &[u8], base_line: usize) {
        self.pieces
            .flush_if_candidate(text, base_line, &mut self.matcher, &mut self.found);
    }
}

fn classify_sightings(
    path: &str,
    found: &[Sighting],
    allowlist: &[Holder],
) -> (BTreeSet<&'static str>, Vec<Violation>) {
    if found.is_empty() {
        return (BTreeSet::new(), Vec::new());
    }
    let holder = allowlist.iter().find(|holder| holder.path == path);
    let mut allowlisted_holders = BTreeSet::new();
    let mut violations = Vec::new();
    for &sighting in found {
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

enum WorkReadStatus {
    Content,
    Symlink,
    Missing,
}

fn read_tracked_into(
    workspace_root: &Path,
    path: &str,
    bad_dirs: &BTreeSet<&str>,
    buf: &mut Vec<u8>,
) -> Result<WorkReadStatus, HeldoutError> {
    if !bad_dirs.is_empty()
        && path
            .rfind('/')
            .and_then(|s| path.get(..s))
            .is_some_and(|p| bad_dirs.contains(p))
    {
        return match read_tracked(workspace_root, path)? {
            WorkTree::Symlink => Ok(WorkReadStatus::Symlink),
            WorkTree::Missing => Ok(WorkReadStatus::Missing),
            WorkTree::Content(bytes) => {
                *buf = bytes;
                Ok(WorkReadStatus::Content)
            }
        };
    }
    let read_err = |source: io::Error| HeldoutError::Read {
        path: String::from(path),
        source,
    };
    let full = workspace_root.join(path);
    match fs::symlink_metadata(&full) {
        Ok(meta) if meta.is_symlink() => Ok(WorkReadStatus::Symlink),
        Ok(meta) if meta.is_file() => {
            buf.clear();
            let hint = usize::try_from(meta.len()).unwrap_or(0);
            buf.reserve(hint.saturating_sub(buf.capacity()));
            fs::File::open(&full)
                .and_then(|mut file| file.read_to_end(buf))
                .map_err(read_err)?;
            Ok(WorkReadStatus::Content)
        }
        Ok(_) => Ok(WorkReadStatus::Missing),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(WorkReadStatus::Missing),
        Err(source) => Err(read_err(source)),
    }
}

fn scan_readable_text(
    path: &str,
    text: &[u8],
    held_out: &[HeldOut],
    allowlist: &[Holder],
) -> (BTreeSet<&'static str>, Vec<Violation>) {
    let found = sightings(text, held_out);
    classify_sightings(path, &found, allowlist)
}

/// Scans all tracked regular files in the working tree in parallel using zero-syscall priority
/// ordering, deduplicated parent-directory symlink checks, and per-worker reusable buffers.
fn scan_worktree_parallel(
    root: &Path,
    tracked: &[Tracked],
    dirty_paths: &BTreeSet<String>,
    normal_index: &BTreeSet<String>,
    held_out: &[HeldOut],
    allowlist: &[Holder],
) -> Vec<Option<Result<WorkOutcome, HeldoutError>>> {
    let bad_dirs = non_plain_parent_dirs(root, tracked);
    let mut jobs: Vec<(usize, u8)> = Vec::new();
    for (idx, item) in tracked.iter().enumerate() {
        if item.entry == Entry::File {
            let p = match item.path.rsplit_once('.').map_or("", |(_, s)| s) {
                "wasm" | "png" | "gz" | "onnx" | "webp" | "PNG" => 3,
                "json" | "lock" | "svg" | "html" => 2,
                "rs" | "md" => 1,
                _ => 0,
            };
            jobs.push((idx, p));
        }
    }
    jobs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let scan_one = |idx: usize,
                    read_buf: &mut Vec<u8>,
                    scanner: &mut Scanner<'_>|
     -> Result<WorkOutcome, HeldoutError> {
        let Some(item) = tracked.get(idx) else {
            return Ok(WorkOutcome::Missing);
        };
        match read_tracked_into(root, &item.path, &bad_dirs, read_buf)? {
            WorkReadStatus::Symlink => Ok(WorkOutcome::Symlink),
            WorkReadStatus::Missing => Ok(WorkOutcome::Missing),
            WorkReadStatus::Content => {
                let path = item.path.as_str();
                let (nul_presence, cr_presence) = scan_nul_and_cr(read_buf);
                let should_prehash = item.blob_oids.len() != 1
                    || dirty_paths.contains(path)
                    || !normal_index.contains(path)
                    || (cr_presence == FileCrPresence::HasCr
                        && nul_presence == FileNulPresence::NoNul);
                let worktree_hash: Option<[u8; 32]> =
                    should_prehash.then(|| Sha256::digest(&*read_buf).into());
                if nul_presence == FileNulPresence::HasNul {
                    read_buf.retain(|&byte| byte != 0);
                }
                scanner.found.clear();
                scanner.scan_slice(read_buf, 1, EscapeScanMode::CollectEscapes);
                scanner.found.sort_unstable();
                scanner.found.dedup();
                let (allowlisted_holders, violations) =
                    classify_sightings(path, &scanner.found, allowlist);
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
        let (mut read_buf, mut scanner) =
            (Vec::new(), Scanner::new(held_out, WORKER_MISS_CACHE_SIZE));
        for (idx, _) in jobs {
            if let Some(slot) = outcomes.get_mut(idx) {
                *slot = Some(scan_one(idx, &mut read_buf, &mut scanner));
            }
        }
        return outcomes;
    }

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(jobs.len());
    let next_job = AtomicUsize::new(0);
    let (jobs_ref, scan_one_ref) = (jobs.as_slice(), &scan_one);

    let per_worker: Vec<Vec<(usize, Result<WorkOutcome, HeldoutError>)>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let (mut read_buf, mut scanner) =
                        (Vec::new(), Scanner::new(held_out, WORKER_MISS_CACHE_SIZE));
                    let mut local = Vec::new();
                    while let Some(&(idx, _)) =
                        jobs_ref.get(next_job.fetch_add(1, Ordering::Relaxed))
                    {
                        local.push((idx, scan_one_ref(idx, &mut read_buf, &mut scanner)));
                    }
                    local
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for (idx, outcome) in per_worker.into_iter().flatten() {
        if let Some(slot) = outcomes.get_mut(idx) {
            *slot = Some(outcome);
        }
    }
    outcomes
}

/// Scans staged blobs for missing working-tree files and for files whose staged index blob
/// differs from the already-scanned working-tree bytes.
fn scan_staged_differences(
    tracked: &[Tracked],
    missing_indices: &[usize],
    extra_checks: &[(usize, Option<[u8; 32]>)],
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
                && wt_hash.is_none_or(|hash| {
                    let blob_hash: [u8; 32] = Sha256::digest(blob).into();
                    blob_hash != hash
                })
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
    let text = std::str::from_utf8(stdout)
        .map_err(|_| HeldoutError::AttrOutput(String::from_utf8_lossy(stdout).into()))?;
    if text.is_empty() {
        return Ok(AttributeInspection::default());
    }
    let body = text.strip_suffix('\0').unwrap_or(text);
    let mut parts = body.split('\0');

    let mut inspection = AttributeInspection::default();
    let mut per_path: BTreeMap<&str, (TextAttr, EolAttr)> = BTreeMap::new();

    while let Some(path) = parts.next() {
        let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
            return Err(HeldoutError::AttrOutput(text.replace('\0', "\\0")));
        };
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
            per_path.entry(path).or_default().0 = match value {
                "unset" => TextAttr::Unset,
                "auto" => TextAttr::Auto,
                _ => TextAttr::SetOrUnspecified,
            };
        } else if name == "eol" {
            per_path.entry(path).or_default().1 = match value {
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
/// hex pieces joined by separators, and both again in the text with its character references and
/// escapes of ASCII letters and digits decoded. Decoding never yields a line break, so line numbers
/// hold in the decoded text too.
pub(crate) fn sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    if held_out.is_empty() || text.len() < ADDRESS_HEX_DIGITS {
        return Vec::new();
    }
    let mut scanner = Scanner::new(held_out, MISS_CACHE_SIZE);
    scanner.scan_slice(text, 1, EscapeScanMode::CollectEscapes);
    scanner.found.sort_unstable();
    scanner.found.dedup();
    scanner.found
}

/// Every held-out address a browser shows on the HTML page `html`, read as
/// [`crate::html_text::page_text`] reads it: in the page's rendered text, where pieces join across
/// tags of any length, comments and unrendered elements and every character reference is decoded,
/// and in each attribute value, unrendered element and CDATA section on its own; at the page's
/// lines. This is on top of [`sightings`] of the page's bytes, which a scan keeps.
#[cfg(any(feature = "full", test))]
pub(crate) fn page_sightings(html: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    if held_out.is_empty() || html.len() < ADDRESS_HEX_DIGITS {
        return Vec::new();
    }
    let mut scanner = Scanner::new(held_out, MISS_CACHE_SIZE);
    let visible = crate::html_text::scan_page_text(
        html,
        ADDRESS_HEX_DIGITS,
        &mut |line, text, escape_hint| {
            let mode = if escape_hint == crate::html_text::ApartEscapeHint::MayContainEscape {
                EscapeScanMode::CollectEscapes
            } else {
                EscapeScanMode::SkipEscapes
            };
            scanner.scan_slice(text, line, mode);
        },
    );
    scanner.scan_slice(&visible, 1, EscapeScanMode::CollectEscapes);
    scanner.found.sort_unstable();
    scanner.found.dedup();
    scanner.found
}

/// Byte classification for single-pass scanning:
/// - `0`: hard/normal breaker (neither hex, join, nor separator starter)
/// - `1`: joining punctuation/whitespace byte
/// - `2`: separator starter (`<`, `&`, `0xc2`, `0xe2`, `0xef`)
/// - `b'0'..=b'9' | b'a'..=b'f'`: lowercased ASCII hex digit
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time loop index 0..256 is strictly in bounds of 256-entry LUT"
)]
const BYTE_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i.to_le_bytes()[0];
        table[i] = match b {
            b'0'..=b'9' | b'a'..=b'f' => b,
            b'A'..=b'F' => b.to_ascii_lowercase(),
            b'_' | b',' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'\\' | b'+' | b'`'
            | b'*' => 1,
            b'<' | b'&' | 0xc2 | 0xe2 | 0xef => 2,
            _ => 0,
        };
        i += 1;
    }
    table
};

/// `true` iff `b` can NEVER participate in a hex digit, `0x` prefix, joining byte, escape
/// sequence, HTML entity, `<...>` tag boundary, or UTF-8 invisible byte sequence.
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time loop index 0..256 is strictly in bounds of 256-entry LUT"
)]
const HARD_BREAKER: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i.to_le_bytes()[0];
        let part_of_syntax = matches!(
            b,
            b'0'..=b'9'
                | b'a'..=b'z'
                | b'A'..=b'Z'
                | b'_'
                | b','
                | b' '
                | b'\t'
                | b'\r'
                | b'\n'
                | b'"'
                | b'\''
                | b'\\'
                | b'+'
                | b'`'
                | b'*'
                | b'<'
                | b'>'
                | b'&'
                | b'%'
                | b';'
                | b'#'
                | b'{'
                | b'}'
                | 0x80
                | 0x81
                | 0x8b
                | 0x8c
                | 0x8d
                | 0xa0
                | 0xad
                | 0xbb
                | 0xbf
                | 0xc2
                | 0xe2
                | 0xef
        );
        table[i] = !part_of_syntax;
        i += 1;
    }
    table
};

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

/// `true` iff `b` is a hard piece breaker (`BYTE_CLASS[b] == 0`), not `x`/`X`/`%`, and not
/// any continuation byte of a UTF-8 invisible separator (205/256 bytes = 80.1%).
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time loop index 0..256 is strictly in bounds of 256-entry LUT"
)]
const SUPER_SAFE_BREAKER: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i.to_le_bytes()[0];
        table[i] = BYTE_CLASS[i] == 0
            && !matches!(
                b,
                b'x' | b'X' | b'%' | 0x80 | 0x81 | 0x8b..=0x8d | 0xa0 | 0xad | 0xbb | 0xbf
            );
        i += 1;
    }
    table
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum EscapeScanMode {
    SkipEscapes,
    CollectEscapes,
}

#[inline]
const fn eq_mask_u64(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_ne_bytes([byte; 8]);
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
fn scan_nul_and_cr(bytes: &[u8]) -> (FileNulPresence, FileCrPresence) {
    let (mut nul, mut cr) = (false, false);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_ne_bytes(*chunk);
        nul |= (w.wrapping_sub(SWAR_LO) & !w & SWAR_HI) != 0;
        cr |= eq_mask_u64(w, b'\r') != 0;
        if nul && cr {
            return (FileNulPresence::HasNul, FileCrPresence::HasCr);
        }
    }
    for &b in rem {
        nul |= b == 0;
        cr |= b == b'\r';
    }
    (
        if nul {
            FileNulPresence::HasNul
        } else {
            FileNulPresence::NoNul
        },
        if cr {
            FileCrPresence::HasCr
        } else {
            FileCrPresence::NoCr
        },
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chunk16Class {
    Clean,
    NonLtSpecial,
    NoBrkClean,
    Stop,
}

#[inline]
fn count_hex16(chunk: &[u8; 16]) -> u8 {
    let mut c = 0u8;
    for &b in chunk {
        c = c.wrapping_add(
            u8::from(b.wrapping_sub(b'0') <= 9) | u8::from((b | 0x20).wrapping_sub(b'a') <= 5),
        );
    }
    c
}

#[inline]
fn classify_chunk16(chunk: &[u8; 16]) -> Chunk16Class {
    let mut has_lt = 0u8;
    let mut has_esc = 0u8;
    let mut breaker = 0u8;
    for &b in chunk {
        has_lt |= u8::from(b == b'<');
        has_esc |= u8::from(b == b'&') | u8::from(b == b'\\') | u8::from(b == b'%');
        let is_gw = u8::from((b | 0x20).wrapping_sub(b'g') <= 16);
        let is_punct = u8::from(b.wrapping_sub(b':') <= 6);
        let is_hi = u8::from(b.wrapping_sub(0xc3) <= 30);
        breaker |= is_gw | is_punct | is_hi;
    }
    if has_lt != 0 {
        Chunk16Class::Stop
    } else if breaker != 0 {
        if has_esc == 0 {
            Chunk16Class::Clean
        } else {
            Chunk16Class::NonLtSpecial
        }
    } else if has_esc == 0 {
        Chunk16Class::NoBrkClean
    } else {
        Chunk16Class::Stop
    }
}

/// Validates a 16-byte chunk containing `&`, `\`, or `%` (zero `<`): records any valid
/// [`decode_escape`] and returns `true` iff no `&` starts an actual invisible HTML separator,
/// allowing Rust `&self`/`&str`, JSON `\"`/`\n`, and random binary bytes to stream unbroken.
#[inline]
fn handle_non_lt_special_chunk16(
    text: &[u8],
    chunk_start: usize,
    chunk: &[u8; 16],
    escape_mode: EscapeScanMode,
    pending_escapes: &mut Vec<(usize, usize)>,
) -> bool {
    let ([lo, hi], _) = chunk.as_chunks::<8>() else {
        return false;
    };
    let masks = [
        escape_starter_mask_u64(u64::from_le_bytes(*lo)),
        escape_starter_mask_u64(u64::from_le_bytes(*hi)),
    ];
    let esc_base = pending_escapes.len();
    for (word_idx, mut mask) in masks.into_iter().enumerate() {
        while mask != 0 {
            let lane = usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0));
            mask &= mask.wrapping_sub(1);
            let rel = word_idx.saturating_mul(8).saturating_add(lane);
            let b = chunk.get(rel).copied().unwrap_or(0);
            let abs = chunk_start.saturating_add(rel);
            let rest = text.get(abs..).unwrap_or_default();
            if b == b'&'
                && rest
                    .get(1)
                    .is_some_and(|&b1| matches!(b1, b'#' | b's' | b'z' | b'Z' | b'N'))
                && separator_len(rest).is_some()
            {
                pending_escapes.truncate(esc_base);
                return false;
            }
            record_escape_at(text, abs, b, escape_mode, pending_escapes);
        }
    }
    true
}

/// Fast 8-byte SWAR mask locating `<`, `&`, `\`, and `%` in little-endian lane order.
#[inline]
const fn special_mask_u64(word: u64) -> u64 {
    eq_mask_u64(word, b'<')
        | eq_mask_u64(word, b'&')
        | eq_mask_u64(word, b'\\')
        | eq_mask_u64(word, b'%')
}

/// Fast 8-byte SWAR mask locating escape starters `&`, `\`, `%` in little-endian lane order.
#[inline]
const fn escape_starter_mask_u64(word: u64) -> u64 {
    eq_mask_u64(word, b'&') | eq_mask_u64(word, b'\\') | eq_mask_u64(word, b'%')
}

/// 1-byte pre-filter for [`decode_escape`]: rejects >99% of `&`/`\`/`%` without full decoding.
#[inline]
const fn is_potential_escape_second_byte(first: u8, second: u8) -> bool {
    match first {
        b'\\' => matches!(second, b'x' | b'u'),
        b'&' => second == b'#',
        b'%' => matches!(second, b'3'..=b'7'),
        _ => false,
    }
}

#[inline]
fn record_escape_at(
    text: &[u8],
    pos: usize,
    first: u8,
    escape_mode: EscapeScanMode,
    out: &mut Vec<(usize, usize)>,
) {
    if escape_mode == EscapeScanMode::CollectEscapes
        && let Some(rest) = text.get(pos..)
        && rest
            .get(1)
            .is_some_and(|&b1| is_potential_escape_second_byte(first, b1))
        && let Some((_, consumed)) = decode_escape(rest)
    {
        out.push((pos, consumed));
    }
}

/// Collects every valid `(escape_start, consumed)` in `start..limit`.
#[inline]
fn collect_escapes_in_range(
    text: &[u8],
    start: usize,
    limit: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let end = limit.min(text.len());
    let mut pos = start;
    while let Some(slice) = text.get(pos..end) {
        let Some(rel) = find_escape_starter(slice) else {
            break;
        };
        let esc_at = pos.saturating_add(rel);
        let first = slice.get(rel).copied().unwrap_or(0);
        record_escape_at(text, esc_at, first, EscapeScanMode::CollectEscapes, out);
        pos = esc_at.saturating_add(1);
    }
}

/// Returns the index of the first byte in `slice` that is `&`, `\`, or `%`, using 8-byte SWAR.
#[inline]
fn find_escape_starter(slice: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    let (chunks, remainder) = slice.as_chunks::<8>();
    for chunk in chunks {
        let mask = escape_starter_mask_u64(u64::from_le_bytes(*chunk));
        if mask != 0 {
            let lane = usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0));
            return Some(offset.saturating_add(lane));
        }
        offset = offset.saturating_add(8);
    }
    for (i, &byte) in remainder.iter().enumerate() {
        if matches!(byte, b'&' | b'\\' | b'%') {
            return Some(offset.saturating_add(i));
        }
    }
    None
}

const MISS_CACHE_SIZE: usize = 64;
const WORKER_MISS_CACHE_SIZE: usize = 4096;

#[inline]
fn miss_cache_slot(window: &[u8; ADDRESS_HEX_DIGITS], mask: usize) -> usize {
    let (chunks, _) = window.as_chunks::<8>();
    let w0 = chunks.first().map_or(0, |c| u64::from_ne_bytes(*c));
    let w4 = chunks.get(4).map_or(0, |c| u64::from_ne_bytes(*c));
    let h = (w0 ^ w4.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mix = u16::from_le_bytes([(h >> 48).to_le_bytes()[0], (h >> 56).to_le_bytes()[0]]);
    usize::from(mix) & mask
}

/// Reusable single-block SHA-256 matcher over pre-lowercased 40-hex windows with a lazy
/// direct-mapped L1/L2 miss cache (empty slots hold `[0; 40]`, disjoint from ASCII hex).
struct DigestMatcher<'a> {
    held_out: &'a [HeldOut],
    hasher: Sha256,
    buf: [u8; 2 + ADDRESS_HEX_DIGITS],
    last_miss: [u8; ADDRESS_HEX_DIGITS],
    has_last_miss: bool,
    cache_size: usize,
    miss_cache: Vec<[u8; ADDRESS_HEX_DIGITS]>,
}

impl<'a> DigestMatcher<'a> {
    fn with_cache_size(held_out: &'a [HeldOut], cache_size: usize) -> Self {
        let mut buf = [0u8; 2 + ADDRESS_HEX_DIGITS];
        if let Some(prefix) = buf.get_mut(..2) {
            prefix.copy_from_slice(HEX_PREFIX);
        }
        Self {
            held_out,
            hasher: Sha256::new(),
            buf,
            last_miss: [0u8; ADDRESS_HEX_DIGITS],
            has_last_miss: false,
            cache_size,
            miss_cache: Vec::new(),
        }
    }

    #[inline]
    fn match_lower(&mut self, window: &[u8; ADDRESS_HEX_DIGITS]) -> Option<&'static str> {
        if self.miss_cache.is_empty() {
            if self.has_last_miss && &self.last_miss == window {
                return None;
            }
            if let Some(id) = self.hash_and_check(window) {
                return Some(id);
            }
            if self.has_last_miss {
                let mask = self.cache_size.saturating_sub(1);
                self.miss_cache
                    .resize(self.cache_size, [0u8; ADDRESS_HEX_DIGITS]);
                for key in [self.last_miss, *window] {
                    if let Some(entry) = self.miss_cache.get_mut(miss_cache_slot(&key, mask)) {
                        *entry = key;
                    }
                }
            } else {
                self.last_miss = *window;
                self.has_last_miss = true;
            }
            return None;
        }
        let slot = miss_cache_slot(window, self.cache_size.saturating_sub(1));
        if self.miss_cache.get(slot) == Some(window) {
            return None;
        }
        if let Some(id) = self.hash_and_check(window) {
            return Some(id);
        }
        if let Some(entry) = self.miss_cache.get_mut(slot) {
            *entry = *window;
        }
        None
    }

    /// Sliding windows inside `> 40`-digit runs skip small per-file caches to avoid thrashing on
    /// unique lockfile/bytecode windows, while reusing the 4096-entry worker cache across files.
    #[inline]
    fn match_lower_sliding(&mut self, window: &[u8; ADDRESS_HEX_DIGITS]) -> Option<&'static str> {
        if self.cache_size >= WORKER_MISS_CACHE_SIZE {
            return self.match_lower(window);
        }
        if self.has_last_miss && &self.last_miss == window {
            return None;
        }
        let hit = self.hash_and_check(window);
        if hit.is_none() {
            self.last_miss = *window;
            self.has_last_miss = true;
        }
        hit
    }

    #[inline]
    fn hash_and_check(&mut self, window: &[u8; ADDRESS_HEX_DIGITS]) -> Option<&'static str> {
        if let Some(dst) = self.buf.get_mut(2..) {
            dst.copy_from_slice(window);
        }
        self.hasher.update(self.buf);
        let digest = self.hasher.finalize_reset();
        let digest_bytes: &[u8] = digest.as_ref();
        let first = digest_bytes.first().copied().unwrap_or(0);
        for entry in self.held_out {
            if entry.digest.first().copied() == Some(first)
                && entry.digest.as_slice() == digest_bytes
            {
                return Some(entry.id);
            }
        }
        None
    }
}

/// Longest HTML/JSX tag read as a separator (`<wbr/>`, `<span class="...tailwind...">`).
const MAX_TAG: usize = 512;

#[inline]
fn hex_nibble(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b.saturating_sub(b'0'))),
        b'a'..=b'f' => Some(u32::from(b.saturating_sub(b'a')).saturating_add(10)),
        b'A'..=b'F' => Some(u32::from(b.saturating_sub(b'A')).saturating_add(10)),
        _ => None,
    }
}

/// Matches an HTML5 numeric character reference (`&#...;` or `&#x...;`, optional `;`, arbitrary
/// leading zeros) whose decoded code point is a zero-width / invisible separator character.
#[inline]
fn invisible_numeric_ref_len(rest: &[u8]) -> Option<usize> {
    let (prefix_len, radix) = match rest.get(2) {
        Some(b'x' | b'X') => (3usize, 16u32),
        Some(_) => (2usize, 10u32),
        None => return None,
    };
    let body = rest.get(prefix_len..)?;
    let mut digits = 0usize;
    let mut val = 0u32;
    for &b in body {
        let d = match radix {
            16 => match hex_nibble(b) {
                Some(n) => n,
                None => break,
            },
            _ if b.is_ascii_digit() => u32::from(b.saturating_sub(b'0')),
            _ => break,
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

/// The length of an invisible spelling, an invisible numeric HTML reference, or an HTML/JSX
/// tag (`<` up to [`MAX_TAG`] bytes on one line `>`, such as `<wbr/>`) at the start of `rest`.
/// First-byte dispatched to avoid linear scans over all 16 invisible spellings.
#[inline]
fn separator_len(rest: &[u8]) -> Option<usize> {
    match *rest.first()? {
        b'<' => {
            let body = rest.get(1..)?;
            let limit = body.len().min(MAX_TAG);
            let slice = body.get(..limit)?;
            let (chunks, rem) = slice.as_chunks::<8>();
            let mut offset = 0usize;
            for chunk in chunks {
                let w = u64::from_le_bytes(*chunk);
                let hit = eq_mask_u64(w, b'>') | eq_mask_u64(w, b'<') | eq_mask_u64(w, b'\n');
                if hit != 0 {
                    let lane = usize::from(u8::try_from(hit.trailing_zeros() >> 3).unwrap_or(0));
                    let close = offset.saturating_add(lane);
                    return (slice.get(close) == Some(&b'>')).then_some(close.saturating_add(2));
                }
                offset = offset.saturating_add(8);
            }
            for (i, &byte) in rem.iter().enumerate() {
                if matches!(byte, b'>' | b'<' | b'\n') {
                    return (byte == b'>').then_some(offset.saturating_add(i).saturating_add(2));
                }
            }
            None
        }
        b'&' => match rest.get(1) {
            Some(b'#') => invisible_numeric_ref_len(rest),
            Some(b's') => rest.starts_with(b"&shy;").then_some(5),
            Some(b'z') => {
                if rest.starts_with(b"&zwj;") {
                    Some(5)
                } else if rest.starts_with(b"&zwnj;") {
                    Some(6)
                } else {
                    None
                }
            }
            Some(b'Z') => {
                if rest.starts_with(b"&ZeroWidthSpace;") {
                    Some(16)
                } else if rest.starts_with(b"&ZeroWidthNonJoiner;") {
                    Some(20)
                } else {
                    None
                }
            }
            Some(b'N') => {
                if rest.starts_with(b"&NoBreak;") {
                    Some(9)
                } else if rest.starts_with(b"&NegativeVeryThinSpace;") {
                    Some(23)
                } else if rest.starts_with(b"&NegativeThinSpace;") {
                    Some(19)
                } else if rest.starts_with(b"&NegativeMediumSpace;") {
                    Some(21)
                } else if rest.starts_with(b"&NegativeThickSpace;") {
                    Some(20)
                } else {
                    None
                }
            }
            _ => None,
        },
        0xc2 => (rest.get(1) == Some(&0xad)).then_some(2),
        0xe2 => match (rest.get(1), rest.get(2)) {
            (Some(&0x80), Some(&0x8b | &0x8c | &0x8d)) | (Some(&0x81), Some(&0xa0)) => Some(3),
            _ => None,
        },
        0xef => (rest.get(1) == Some(&0xbb) && rest.get(2) == Some(&0xbf)).then_some(3),
        _ => None,
    }
}

#[inline]
fn is_super_safe(b: u8) -> bool {
    SUPER_SAFE_BREAKER
        .get(usize::from(b))
        .copied()
        .unwrap_or(false)
}

#[inline]
fn find_rightmost_super_safe(slice: &[u8]) -> Option<usize> {
    let mut probe = slice.len();
    while probe > 0 {
        probe = probe.saturating_sub(1);
        if is_super_safe(slice.get(probe).copied().unwrap_or(0)) {
            return Some(probe);
        }
    }
    None
}

/// Scans contiguous 40-hex-digit runs inside `slice` (rare separators `>= 40` bytes).
fn scan_contiguous_runs(
    full_text: &[u8],
    base_offset: usize,
    len: usize,
    base_line: usize,
    matcher: &mut DigestMatcher<'_>,
    found: &mut Vec<Sighting>,
) {
    let Some(slice) = full_text.get(base_offset..base_offset.saturating_add(len)) else {
        return;
    };
    let mut buf = Vec::new();
    let mut run_start = 0usize;
    let mut flush_buf = |buf: &mut Vec<u8>, run_start: usize| {
        if buf.len() >= ADDRESS_HEX_DIGITS {
            for (off, window) in buf.array_windows::<ADDRESS_HEX_DIGITS>().enumerate() {
                if let Some(id) = matcher.match_lower(window) {
                    let abs_off = base_offset.saturating_add(run_start).saturating_add(off);
                    let line = base_line.saturating_add(count_newlines(
                        full_text.get(..abs_off).unwrap_or_default(),
                    ));
                    found.push(Sighting { line, id });
                }
            }
        }
        buf.clear();
    };
    for (idx, &b) in slice.iter().enumerate() {
        let cls = BYTE_CLASS.get(usize::from(b)).copied().unwrap_or(0);
        if cls >= b'0' {
            if buf.is_empty() {
                run_start = idx;
            }
            buf.push(cls);
        } else {
            flush_buf(&mut buf, run_start);
        }
    }
    flush_buf(&mut buf, run_start);
}

/// Returns `true` iff no ASCII hex digit exists in `slice` after its rightmost
/// [`SUPER_SAFE_BREAKER`], proving `pieces` is empty at `slice.len()`.
#[inline]
fn pieces_empty_at_end(slice: &[u8]) -> bool {
    let mut probe = slice.len();
    while probe > 0 {
        probe = probe.saturating_sub(1);
        let b = slice.get(probe).copied().unwrap_or(0);
        if is_super_safe(b) {
            return true;
        }
        if BYTE_CLASS.get(usize::from(b)).copied().unwrap_or(0) >= b'0' {
            return false;
        }
    }
    true
}

/// Slow path of the 40-byte fused stride skip when the 16-byte loop hits an actual `<...>`/`&...;`
/// separator or a breaker-free run. Consumes long/crossing `<...>` tags directly when `pieces` is
/// empty at `<`.
fn try_skip_special_window(
    text: &[u8],
    index: usize,
    window: &[u8; ADDRESS_HEX_DIGITS],
    base_line: usize,
    skip_resume_at: &mut usize,
    escape_mode: EscapeScanMode,
    scanner: &mut Scanner<'_>,
) -> Option<usize> {
    let k = find_rightmost_super_safe(window)?;
    let ([c0, c1, c2, c3, c4], _) = window.as_chunks::<8>() else {
        return None;
    };
    let mut masks = [c0, c1, c2, c3, c4].map(|c| special_mask_u64(u64::from_le_bytes(*c)));
    let (full_words, rem) = (k >> 3, k & 7);
    if let Some(tail) = masks.get_mut(full_words) {
        let shift = u32::try_from(8usize.saturating_sub(rem).saturating_mul(8)).unwrap_or(0);
        *tail = if rem == 0 {
            0
        } else {
            *tail & (u64::MAX >> shift)
        };
    }
    if let Some(after) = masks.get_mut(full_words.saturating_add(1)..) {
        after.fill(0);
    }
    if (masks[0] | masks[1] | masks[2] | masks[3] | masks[4]) == 0 {
        return Some(index.saturating_add(k).saturating_add(1));
    }

    let esc_base_len = scanner.pending_escapes.len();
    let (mut sep_end, mut first_sep_start) = (0usize, None);
    for (word_idx, mut mask) in masks.into_iter().enumerate() {
        while mask != 0 {
            let lane = usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0));
            mask &= mask.wrapping_sub(1);
            let s = word_idx.saturating_mul(8).saturating_add(lane);
            let b = window.get(s).copied().unwrap_or(0);
            let abs_s = index.saturating_add(s);
            let rest = text.get(abs_s..).unwrap_or_default();
            if matches!(b, b'&' | b'\\' | b'%') {
                record_escape_at(text, abs_s, b, escape_mode, &mut scanner.pending_escapes);
            }
            if s < sep_end || !matches!(b, b'<' | b'&') {
                continue;
            }
            if b == b'&'
                && !rest
                    .get(1)
                    .is_some_and(|&b1| matches!(b1, b'#' | b's' | b'z' | b'Z' | b'N'))
            {
                continue;
            }
            let Some(sep_len) = separator_len(rest) else {
                continue;
            };
            if sep_len < ADDRESS_HEX_DIGITS && s.saturating_add(sep_len) <= k {
                first_sep_start.get_or_insert(s);
                sep_end = s.saturating_add(sep_len);
            } else if first_sep_start.is_none()
                && pieces_empty_at_end(window.get(..s).unwrap_or_default())
            {
                if escape_mode == EscapeScanMode::CollectEscapes && sep_len > 1 {
                    collect_escapes_in_range(
                        text,
                        abs_s.saturating_add(1),
                        abs_s.saturating_add(sep_len),
                        &mut scanner.pending_escapes,
                    );
                }
                if sep_len >= ADDRESS_HEX_DIGITS {
                    scan_contiguous_runs(
                        text,
                        abs_s,
                        sep_len,
                        base_line,
                        &mut scanner.matcher,
                        &mut scanner.found,
                    );
                }
                return Some(abs_s.saturating_add(sep_len));
            } else {
                *skip_resume_at = abs_s.saturating_add(1);
                let next = window
                    .get(..first_sep_start.unwrap_or(s))
                    .and_then(find_rightmost_super_safe)
                    .map(|k2| index.saturating_add(k2).saturating_add(1));
                if let Some(next_pos) = next {
                    while scanner
                        .pending_escapes
                        .last()
                        .is_some_and(|&(pos, _)| pos >= next_pos)
                    {
                        scanner.pending_escapes.pop();
                    }
                    return Some(next_pos);
                }
                scanner.pending_escapes.truncate(esc_base_len);
                return None;
            }
        }
    }
    Some(index.saturating_add(k).saturating_add(1))
}

#[inline]
fn stream_clean_chunks16(
    text: &[u8],
    index: usize,
    escape_mode: EscapeScanMode,
    pending_escapes: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    let (chunks, _) = text.get(index..)?.as_chunks::<16>();
    let (mut last_brk_chunk, mut max_hex) = (None, 0u8);
    for (ci, chunk) in chunks.iter().enumerate() {
        match classify_chunk16(chunk) {
            Chunk16Class::Clean => {
                let next_hex = if max_hex <= 23 {
                    15
                } else {
                    let h = count_hex16(chunk);
                    if max_hex.saturating_add(h) >= 40 {
                        break;
                    }
                    h.min(15)
                };
                last_brk_chunk = Some(ci);
                max_hex = next_hex;
            }
            Chunk16Class::NonLtSpecial => {
                let next_hex = if max_hex <= 23 {
                    15
                } else {
                    let h = count_hex16(chunk);
                    if max_hex.saturating_add(h) >= 40 {
                        break;
                    }
                    h.min(15)
                };
                let start = index.saturating_add(ci.saturating_mul(16));
                if !handle_non_lt_special_chunk16(text, start, chunk, escape_mode, pending_escapes)
                {
                    break;
                }
                last_brk_chunk = Some(ci);
                max_hex = next_hex;
            }
            Chunk16Class::NoBrkClean => {
                let next_hex = max_hex.saturating_add(count_hex16(chunk));
                if next_hex >= 40 {
                    break;
                }
                max_hex = next_hex;
            }
            Chunk16Class::Stop => break,
        }
    }
    let last_start = index.saturating_add(last_brk_chunk?.saturating_mul(16));
    let k = text
        .get(last_start..last_start.saturating_add(16))
        .and_then(find_rightmost_super_safe)?;
    let next_pos = last_start.saturating_add(k).saturating_add(1);
    while pending_escapes
        .last()
        .is_some_and(|&(esc_pos, _)| esc_pos >= next_pos)
    {
        pending_escapes.pop();
    }
    Some(next_pos)
}

/// Tight inner fast-skip loop when `pieces` is empty.
#[inline]
fn advance_empty_pieces(
    text: &[u8],
    mut index: usize,
    base_line: usize,
    skip_resume_at: &mut usize,
    escape_mode: EscapeScanMode,
    scanner: &mut Scanner<'_>,
) -> usize {
    let len = text.len();
    loop {
        if len.saturating_sub(index) < ADDRESS_HEX_DIGITS {
            if escape_mode == EscapeScanMode::CollectEscapes {
                collect_escapes_in_range(text, index, len, &mut scanner.pending_escapes);
            }
            return len;
        }
        if index < *skip_resume_at {
            return index;
        }
        if let Some(next_pos) =
            stream_clean_chunks16(text, index, escape_mode, &mut scanner.pending_escapes)
        {
            index = next_pos;
            if len.saturating_sub(index) < ADDRESS_HEX_DIGITS {
                if escape_mode == EscapeScanMode::CollectEscapes {
                    collect_escapes_in_range(text, index, len, &mut scanner.pending_escapes);
                }
                return len;
            }
        }
        let Some(window) = text
            .get(index..index.saturating_add(ADDRESS_HEX_DIGITS))
            .and_then(|s| <&[u8; ADDRESS_HEX_DIGITS]>::try_from(s).ok())
        else {
            return index;
        };
        if let Some(next_index) = try_skip_special_window(
            text,
            index,
            window,
            base_line,
            skip_resume_at,
            escape_mode,
            scanner,
        ) {
            index = next_index;
            continue;
        }
        if index >= *skip_resume_at {
            while let Some(&b) = text.get(index) {
                if BYTE_CLASS.get(usize::from(b)).copied().unwrap_or(0) == 1 && b != b'\\' {
                    index = index.saturating_add(1);
                } else {
                    break;
                }
            }
        }
        return index;
    }
}

#[inline]
fn check_pre_prefix_window(
    text: &[u8],
    index: usize,
    contig_len: usize,
    base_line: usize,
    scanner: &mut Scanner<'_>,
) {
    if contig_len < ADDRESS_HEX_DIGITS.saturating_sub(1) {
        return;
    }
    let win_start = index.saturating_sub(ADDRESS_HEX_DIGITS.saturating_sub(1));
    if let Some(raw_win) = text.get(win_start..=index) {
        let mut lower_win = [0u8; ADDRESS_HEX_DIGITS];
        for (dst, &src) in lower_win.iter_mut().zip(raw_win.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(id) = scanner.matcher.match_lower(&lower_win) {
            let line =
                base_line.saturating_add(count_newlines(text.get(..win_start).unwrap_or_default()));
            scanner.found.push(Sighting { line, id });
        }
    }
}

/// Fused single-pass scanner equivalent to contiguous-run + separator-joined scanning while
/// simultaneously collecting every valid [`decode_escape`] offset in `text`.
fn scan_unified_and_escapes(
    text: &[u8],
    base_line: usize,
    escape_mode: EscapeScanMode,
    scanner: &mut Scanner<'_>,
) {
    scanner.pieces.clear();
    let mut index = 0usize;
    let mut contig_len = 0usize;
    let mut skip_resume_at = 0usize;
    let len = text.len();

    while index < len {
        if scanner.pieces.is_empty() {
            index = advance_empty_pieces(
                text,
                index,
                base_line,
                &mut skip_resume_at,
                escape_mode,
                scanner,
            );
            contig_len = 0;
            if index >= len {
                break;
            }
        }

        let Some(&byte) = text.get(index) else {
            break;
        };
        let cls = BYTE_CLASS.get(usize::from(byte)).copied().unwrap_or(0);
        if cls == 0 {
            if byte == b'%' {
                record_escape_at(text, index, b'%', escape_mode, &mut scanner.pending_escapes);
            }
            scanner.flush_pieces(text, base_line);
            contig_len = 0;
            index = index.saturating_add(1);
            continue;
        }
        if cls >= b'0' {
            if byte == b'0'
                && matches!(text.get(index.saturating_add(1)), Some(b'x' | b'X'))
                && text
                    .get(index.saturating_add(2))
                    .is_some_and(u8::is_ascii_hexdigit)
            {
                check_pre_prefix_window(text, index, contig_len, base_line, scanner);
                contig_len = 0;
                index = index.saturating_add(2);
                continue;
            }
            scanner.pieces.push(cls, index);
            contig_len = contig_len.saturating_add(1);
        } else if cls == 1 {
            if byte == b'\\' {
                record_escape_at(
                    text,
                    index,
                    b'\\',
                    escape_mode,
                    &mut scanner.pending_escapes,
                );
            }
            contig_len = 0;
        } else {
            if byte == b'&' {
                record_escape_at(text, index, b'&', escape_mode, &mut scanner.pending_escapes);
            }
            if scanner.pieces.is_empty()
                && (byte >= 0x80
                    || (byte == b'&' && text.get(index.saturating_add(1)) != Some(&b'#')))
            {
                contig_len = 0;
                index = index.saturating_add(1);
                continue;
            }
            if let Some(sep_len) = text.get(index..).and_then(separator_len) {
                if escape_mode == EscapeScanMode::CollectEscapes && sep_len > 1 {
                    collect_escapes_in_range(
                        text,
                        index.saturating_add(1),
                        index.saturating_add(sep_len),
                        &mut scanner.pending_escapes,
                    );
                }
                if sep_len >= ADDRESS_HEX_DIGITS {
                    scan_contiguous_runs(
                        text,
                        index,
                        sep_len,
                        base_line,
                        &mut scanner.matcher,
                        &mut scanner.found,
                    );
                }
                contig_len = 0;
                index = index.saturating_add(sep_len);
                continue;
            }
            scanner.flush_pieces(text, base_line);
            contig_len = 0;
        }
        index = index.saturating_add(1);
    }
    scanner.flush_pieces(text, base_line);
}

/// Reconstructs the exact byte offset of the `target_digit`-th hex piece digit starting from
/// `run_start` on the rare cold path where a 40-digit SHA-256 match is actually found.
fn nth_piece_digit_offset(text: &[u8], run_start: usize, target_digit: usize) -> usize {
    let mut pos = run_start;
    let mut seen = 0usize;
    while let Some(&byte) = text.get(pos) {
        let cls = BYTE_CLASS.get(usize::from(byte)).copied().unwrap_or(0);
        if cls >= b'0' {
            if byte == b'0'
                && matches!(text.get(pos.saturating_add(1)), Some(b'x' | b'X'))
                && text
                    .get(pos.saturating_add(2))
                    .is_some_and(u8::is_ascii_hexdigit)
            {
                pos = pos.saturating_add(2);
                continue;
            }
            if seen == target_digit {
                return pos;
            }
            seen = seen.saturating_add(1);
            pos = pos.saturating_add(1);
        } else if cls == 1 {
            pos = pos.saturating_add(1);
        } else if cls == 2 {
            if let Some(sep_len) = text.get(pos..).and_then(separator_len) {
                pos = pos.saturating_add(sep_len);
            } else {
                break;
            }
        } else {
            break;
        }
    }
    run_start
}

/// Inline-first hex piece accumulator: stays purely on the stack until a piece chain exceeds
/// 40 digits, storing only `run_start` (not per-digit offsets) so zero-match runs never write
/// 8-byte offset tables or allocate `Vec<usize>`.
struct Pieces {
    inline_digits: [u8; ADDRESS_HEX_DIGITS],
    inline_len: usize,
    run_start: usize,
    spilled: bool,
    digits: Vec<u8>,
}

impl Default for Pieces {
    fn default() -> Self {
        Self {
            inline_digits: [0u8; ADDRESS_HEX_DIGITS],
            inline_len: 0,
            run_start: 0,
            spilled: false,
            digits: Vec::new(),
        }
    }
}

impl Pieces {
    #[inline]
    const fn is_empty(&self) -> bool {
        !self.spilled && self.inline_len == 0
    }

    #[inline]
    const fn has_candidate(&self) -> bool {
        self.spilled || self.inline_len == ADDRESS_HEX_DIGITS
    }

    #[inline]
    fn clear(&mut self) {
        self.inline_len = 0;
        if self.spilled {
            self.digits.clear();
            self.spilled = false;
        }
    }

    #[inline]
    fn push(&mut self, digit: u8, offset: usize) {
        if !self.spilled {
            if self.inline_len == 0 {
                self.run_start = offset;
            }
            if let Some(d_slot) = self.inline_digits.get_mut(self.inline_len) {
                *d_slot = digit;
                self.inline_len = self.inline_len.saturating_add(1);
                return;
            }
            self.digits.clear();
            self.digits.extend_from_slice(&self.inline_digits);
            self.spilled = true;
        }
        self.digits.push(digit);
    }

    #[inline]
    fn flush_if_candidate(
        &mut self,
        text: &[u8],
        base_line: usize,
        matcher: &mut DigestMatcher<'_>,
        found: &mut Vec<Sighting>,
    ) {
        if self.has_candidate() {
            self.flush(text, base_line, matcher, found);
        } else {
            self.inline_len = 0;
        }
    }

    /// Hashes every 40-digit window in the accumulated piece chain, then resets.
    #[inline]
    fn flush(
        &mut self,
        text: &[u8],
        base_line: usize,
        matcher: &mut DigestMatcher<'_>,
        found: &mut Vec<Sighting>,
    ) {
        if !self.spilled {
            if self.inline_len == ADDRESS_HEX_DIGITS
                && let Some(id) = matcher.match_lower(&self.inline_digits)
            {
                let line = base_line.saturating_add(count_newlines(
                    text.get(..self.run_start).unwrap_or_default(),
                ));
                found.push(Sighting { line, id });
            }
            self.inline_len = 0;
            return;
        }
        let mut lines = LineCursor::new_at(text, base_line);
        for (start, window) in self
            .digits
            .array_windows::<ADDRESS_HEX_DIGITS>()
            .enumerate()
        {
            if let Some(id) = matcher.match_lower_sliding(window) {
                let offset = nth_piece_digit_offset(text, self.run_start, start);
                found.push(Sighting {
                    line: lines.line_at(offset),
                    id,
                });
            }
        }
        self.digits.clear();
        self.inline_len = 0;
        self.spilled = false;
    }
}

/// Finds a provably sound left hard-barrier cut `<= pos`: either `0` or `p + 1` where `text[p]`
/// is a [`HARD_BREAKER`] with no `<` earlier on its line, so neither escape decoding, `<...>` tags,
/// invisible references, `0x` prefixes, nor joining bytes can ever span across `p`.
fn sound_left_cut(text: &[u8], pos: usize) -> usize {
    let mut line_end = pos;
    let mut first_line = true;
    loop {
        let prefix = text.get(..line_end).unwrap_or_default();
        let line_start = prefix
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |nl| nl.saturating_add(1));
        let line_slice = text.get(line_start..line_end).unwrap_or_default();
        if first_line {
            first_line = false;
            if !line_slice.contains(&b'<')
                && let Some(rel) = line_slice
                    .iter()
                    .rposition(|&b| HARD_BREAKER.get(usize::from(b)).copied().unwrap_or(false))
            {
                return line_start.saturating_add(rel).saturating_add(1);
            }
        } else {
            let stop = line_slice
                .iter()
                .position(|&b| b == b'<')
                .unwrap_or(line_slice.len());
            if let Some(rel) = line_slice
                .get(..stop)
                .unwrap_or_default()
                .iter()
                .rposition(|&b| HARD_BREAKER.get(usize::from(b)).copied().unwrap_or(false))
            {
                return line_start.saturating_add(rel).saturating_add(1);
            }
        }
        if line_start == 0 {
            return 0;
        }
        line_end = line_start.saturating_sub(1);
    }
}

/// Finds a provably sound right hard-barrier cut `>= pos`: either `text.len()` or `q` where
/// `text[q]` is a [`HARD_BREAKER`] with no `<` earlier on its line.
fn sound_right_cut(text: &[u8], pos: usize) -> usize {
    let len = text.len();
    if pos >= len {
        return len;
    }
    let cur_line_start = text
        .get(..pos)
        .unwrap_or_default()
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |nl| nl.saturating_add(1));
    let mut scan_from = pos;
    let mut had_lt_before_scan = text
        .get(cur_line_start..pos)
        .unwrap_or_default()
        .contains(&b'<');

    loop {
        let rest = text.get(scan_from..).unwrap_or_default();
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line_tail = rest.get(..line_len).unwrap_or_default();
        if !had_lt_before_scan {
            let stop = line_tail
                .iter()
                .position(|&b| b == b'<')
                .unwrap_or(line_tail.len());
            if let Some(rel) = line_tail
                .get(..stop)
                .unwrap_or_default()
                .iter()
                .position(|&b| HARD_BREAKER.get(usize::from(b)).copied().unwrap_or(false))
            {
                return scan_from.saturating_add(rel);
            }
        }
        let next_start = scan_from.saturating_add(line_len).saturating_add(1);
        if next_start >= len {
            return len;
        }
        scan_from = next_start;
        had_lt_before_scan = false;
    }
}

/// Decodes and scans only the localized hard-barrier windows around valid [`decode_escape`]
/// positions collected during the primary pass, computing line numbers lazily only on a match.
fn scan_pending_escapes(
    text: &[u8],
    base_line: usize,
    pending_escapes: &[(usize, usize)],
    scanner: &mut Scanner<'_>,
) {
    let mut covered_until = 0usize;
    let mut line_cursor = LineCursor::new_at(text, base_line);
    let mut idx = 0usize;

    while let Some(&(esc_start, consumed)) = pending_escapes.get(idx) {
        idx = idx.saturating_add(1);
        if esc_start < covered_until {
            continue;
        }
        let win_start = sound_left_cut(text, esc_start);
        let mut win_end = sound_right_cut(text, esc_start.saturating_add(consumed));
        while let Some(&(next_pos, next_consumed)) = pending_escapes.get(idx) {
            if next_pos >= win_end {
                break;
            }
            let next_end = next_pos.saturating_add(next_consumed);
            if next_end > win_end {
                win_end = sound_right_cut(text, next_end);
            }
            idx = idx.saturating_add(1);
        }

        let slice = text.get(win_start..win_end).unwrap_or_default();
        if slice.len() >= ADDRESS_HEX_DIGITS {
            let mut scratch = std::mem::take(&mut scanner.escape_scratch);
            scratch.clear();
            decode_slice_into(slice, &mut scratch);
            if scratch.len() >= ADDRESS_HEX_DIGITS {
                let prev_len = scanner.found.len();
                scan_unified_and_escapes(&scratch, 0, EscapeScanMode::SkipEscapes, scanner);
                if scanner.found.len() > prev_len {
                    let win_line = if win_start >= line_cursor.offset {
                        line_cursor.line_at(win_start)
                    } else {
                        base_line.saturating_add(count_newlines(
                            text.get(..win_start).unwrap_or_default(),
                        ))
                    };
                    if let Some(new_hits) = scanner.found.get_mut(prev_len..) {
                        for hit in new_hits {
                            hit.line = hit.line.saturating_add(win_line);
                        }
                    }
                }
            }
            scanner.escape_scratch = scratch;
        }
        covered_until = win_end.max(esc_start.saturating_add(consumed));
    }
}

/// Decodes every [`decode_escape`] occurrence in `slice` into `out`.
fn decode_slice_into(slice: &[u8], out: &mut Vec<u8>) {
    let mut index = 0usize;
    while index < slice.len() {
        let Some(tail) = slice.get(index..) else {
            break;
        };
        let Some(rel) = find_escape_starter(tail) else {
            out.extend_from_slice(tail);
            break;
        };
        if rel > 0 {
            out.extend_from_slice(tail.get(..rel).unwrap_or_default());
        }
        let esc_at = index.saturating_add(rel);
        let rest = slice.get(esc_at..).unwrap_or_default();
        if let Some((byte, consumed)) = decode_escape(rest) {
            out.push(byte);
            index = esc_at.saturating_add(consumed);
        } else {
            if let Some(&b) = rest.first() {
                out.push(b);
            }
            index = esc_at.saturating_add(1);
        }
    }
}

/// `text` with every escape form that spells an ASCII letter or digit replaced by that
/// character, or `text` itself when it holds none. No other byte changes, so no line break is
/// added or removed.
#[cfg(test)]
fn unescaped(text: &[u8]) -> Cow<'_, [u8]> {
    let mut search_from = 0usize;
    while let Some(rel) = find_escape_starter(text.get(search_from..).unwrap_or_default()) {
        let esc_at = search_from.saturating_add(rel);
        let rest = text.get(esc_at..).unwrap_or_default();
        if let Some((byte, consumed)) = decode_escape(rest) {
            let mut out = Vec::with_capacity(text.len());
            out.extend_from_slice(text.get(..esc_at).unwrap_or_default());
            out.push(byte);
            decode_slice_into(
                text.get(esc_at.saturating_add(consumed)..)
                    .unwrap_or_default(),
                &mut out,
            );
            return Cow::Owned(out);
        }
        search_from = esc_at.saturating_add(1);
    }
    Cow::Borrowed(text)
}

/// The ASCII letter or digit an escape at the start of `rest` spells, and the escape's length.
///
/// Supports:
/// - Rust `\u{...}` with embedded `_` separators (`1..=6` hex digits, starting with a hex digit).
/// - HTML5 numeric character references `&#50`, `&#000000050;`, `&#x32`, `&#X00000032;` with
///   arbitrary leading zeros and optional trailing semicolon.
/// - `\xNN`, `\uNNNN`, and URL `%NN`.
#[inline]
fn decode_escape(rest: &[u8]) -> Option<(u8, usize)> {
    match *rest.first()? {
        b'%' => {
            let hi = hex_nibble(*rest.get(1)?)?;
            let lo = hex_nibble(*rest.get(2)?)?;
            let byte = u8::try_from((hi << 4) | lo)
                .ok()
                .filter(u8::is_ascii_alphanumeric)?;
            Some((byte, 3))
        }
        b'\\' => match *rest.get(1)? {
            b'x' => {
                let hi = hex_nibble(*rest.get(2)?)?;
                let lo = hex_nibble(*rest.get(3)?)?;
                let byte = u8::try_from((hi << 4) | lo)
                    .ok()
                    .filter(u8::is_ascii_alphanumeric)?;
                Some((byte, 4))
            }
            b'u' => {
                if rest.get(2) == Some(&b'{') {
                    let body = rest.get(3..)?;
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
                        let d = hex_nibble(b)?;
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
                    None
                } else {
                    let d0 = hex_nibble(*rest.get(2)?)?;
                    let d1 = hex_nibble(*rest.get(3)?)?;
                    let d2 = hex_nibble(*rest.get(4)?)?;
                    let d3 = hex_nibble(*rest.get(5)?)?;
                    let val = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
                    let byte = u8::try_from(val).ok().filter(u8::is_ascii_alphanumeric)?;
                    Some((byte, 6))
                }
            }
            _ => None,
        },
        b'&' => {
            if rest.get(1) != Some(&b'#') {
                return None;
            }
            let (prefix_len, radix) = match rest.get(2) {
                Some(b'x' | b'X') => (3usize, 16u32),
                Some(_) => (2usize, 10u32),
                None => return None,
            };
            let body = rest.get(prefix_len..)?;
            let mut count = 0usize;
            let mut val = 0u32;
            for &b in body {
                let d = match radix {
                    16 => match hex_nibble(b) {
                        Some(n) => n,
                        None => break,
                    },
                    _ if b.is_ascii_digit() => u32::from(b.saturating_sub(b'0')),
                    _ => break,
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
            Some((byte, consumed))
        }
        _ => None,
    }
}

/// `sha256("0x" ‖ lowercase(window))` for a 40-hex-digit window.
#[cfg(test)]
fn normalised_digest(window: &[u8; ADDRESS_HEX_DIGITS]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HEX_PREFIX);
    hasher.update(window.map(|byte| byte.to_ascii_lowercase()));
    hasher.finalize().into()
}

/// The digest [`HELD_OUT`] would hold for `address`, given with or without `0x`, in any case.
#[cfg(test)]
pub(crate) fn digest_of(address: &str) -> [u8; 32] {
    let hex = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address);
    let window = <[u8; ADDRESS_HEX_DIGITS]>::try_from(hex.as_bytes()).expect("40 hex digits");
    normalised_digest(&window)
}

#[inline]
fn count_newlines(slice: &[u8]) -> usize {
    slice
        .iter()
        .fold(0usize, |n, &b| n.saturating_add(usize::from(b == b'\n')))
}

/// Maps byte offsets to 1-based line numbers for offsets visited in increasing order.
struct LineCursor<'a> {
    text: &'a [u8],
    offset: usize,
    line: usize,
}

impl<'a> LineCursor<'a> {
    const fn new_at(text: &'a [u8], line: usize) -> Self {
        Self {
            text,
            offset: 0,
            line,
        }
    }

    fn line_at(&mut self, offset: usize) -> usize {
        let newlines = count_newlines(self.text.get(self.offset..offset).unwrap_or_default());
        self.line = self.line.saturating_add(newlines);
        self.offset = self.offset.max(offset);
        self.line
    }
}

#[cfg(test)]
mod singlepass_parity_tests {
    use std::path::PathBuf;

    use super::{
        ADDRESS_HEX_DIGITS, HELD_OUT, HeldOut, Sighting, count_newlines, digest_of,
        normalised_digest, page_sightings, readable, separator_len, sightings, unescaped,
    };

    const SYNTH_A: &str = "0x5eedc0de5eedc0de5eedc0de5eedc0de5eedc0de";
    const SYNTH_ZERO_END: &str = "0x111122223333444455556666777788889999aaa0";

    fn ref_run(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
        let mut found = Vec::new();
        let mut run_start = 0usize;
        for run in text.split(|byte| !byte.is_ascii_hexdigit()) {
            for (off, win) in run.array_windows::<ADDRESS_HEX_DIGITS>().enumerate() {
                let digest = normalised_digest(win);
                if let Some(entry) = held_out.iter().find(|entry| entry.digest == digest) {
                    let target = run_start.saturating_add(off);
                    let line = 1usize
                        .saturating_add(count_newlines(text.get(..target).unwrap_or_default()));
                    found.push(Sighting { line, id: entry.id });
                }
            }
            run_start = run_start.saturating_add(run.len()).saturating_add(1);
        }
        found
    }

    fn ref_flush_joined(
        text: &[u8],
        held_out: &[HeldOut],
        digits: &mut Vec<u8>,
        offsets: &mut Vec<usize>,
        starts: &mut Vec<usize>,
        gap: &mut bool,
        found: &mut Vec<Sighting>,
    ) {
        if !starts.is_empty() {
            for (start, win) in digits.array_windows::<ADDRESS_HEX_DIGITS>().enumerate() {
                let next = starts.partition_point(|&boundary| boundary <= start);
                if starts
                    .get(next)
                    .is_some_and(|&boundary| boundary < start.saturating_add(ADDRESS_HEX_DIGITS))
                {
                    let digest = normalised_digest(win);
                    if let Some(entry) = held_out.iter().find(|entry| entry.digest == digest) {
                        let off = offsets.get(start).copied().unwrap_or_default();
                        let line = 1usize
                            .saturating_add(count_newlines(text.get(..off).unwrap_or_default()));
                        found.push(Sighting { line, id: entry.id });
                    }
                }
            }
        }
        digits.clear();
        offsets.clear();
        starts.clear();
        *gap = false;
    }

    fn ref_joined(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
        let mut found = Vec::new();
        let mut digits = Vec::new();
        let mut offsets = Vec::new();
        let mut starts = Vec::new();
        let mut gap = false;
        let mut idx = 0usize;
        while let Some(&b) = text.get(idx) {
            if b == b'0'
                && matches!(text.get(idx.saturating_add(1)), Some(b'x' | b'X'))
                && text
                    .get(idx.saturating_add(2))
                    .is_some_and(u8::is_ascii_hexdigit)
            {
                if !digits.is_empty() {
                    gap = true;
                }
                idx = idx.saturating_add(2);
                continue;
            }
            let may_sep = matches!(b, b'<' | b'&' | 0xc2 | 0xe2 | 0xef);
            if let Some(len) = may_sep
                .then(|| text.get(idx..).and_then(separator_len))
                .flatten()
            {
                if !digits.is_empty() {
                    gap = true;
                }
                idx = idx.saturating_add(len);
                continue;
            }
            if b.is_ascii_hexdigit() {
                if gap {
                    starts.push(digits.len());
                    gap = false;
                }
                digits.push(b);
                offsets.push(idx);
            } else if matches!(
                b,
                b'_' | b','
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'"'
                    | b'\''
                    | b'\\'
                    | b'+'
                    | b'`'
                    | b'*'
            ) {
                if !digits.is_empty() {
                    gap = true;
                }
            } else {
                ref_flush_joined(
                    text,
                    held_out,
                    &mut digits,
                    &mut offsets,
                    &mut starts,
                    &mut gap,
                    &mut found,
                );
            }
            idx = idx.saturating_add(1);
        }
        ref_flush_joined(
            text,
            held_out,
            &mut digits,
            &mut offsets,
            &mut starts,
            &mut gap,
            &mut found,
        );
        found
    }

    /// Standalone reference oracle mirroring the original two-pass `run_sightings` +
    /// `joined_sightings` + full-buffer `unescaped` algorithm for differential parity proofs.
    fn ref_sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
        let mut found = ref_run(text, held_out);
        found.extend(ref_joined(text, held_out));
        if let std::borrow::Cow::Owned(decoded) = unescaped(text) {
            found.extend(ref_run(&decoded, held_out));
            found.extend(ref_joined(&decoded, held_out));
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn singlepass_matches_reference_oracle_across_adversarial_tags_and_boundaries() {
        let reg = [
            HeldOut {
                id: "HO-A",
                digest: digest_of(SYNTH_A),
            },
            HeldOut {
                id: "HO-Z",
                digest: digest_of(SYNTH_ZERO_END),
            },
        ];
        let a = SYNTH_A.strip_prefix("0x").expect("hex");
        let z = SYNTH_ZERO_END.strip_prefix("0x").expect("hex");

        let adversarial = [
            a.to_owned(),
            a.to_ascii_uppercase(),
            format!("0X{a}"),
            format!("deadbeef{a}cafebabe"),
            // 39 hex + `0x` where `0` is the 40th digit of `SYNTH_ZERO_END`
            format!("{}0xdeadbeef", z.get(..39).expect("39")),
            // 45 contiguous hex ending in `SYNTH_ZERO_END` followed by `0x`
            format!("abcdef{}0x1234", z.get(..39).expect("39")),
            // 8 hex + space + 31 hex + `0x` must NOT falsely match `SYNTH_ZERO_END`
            format!(
                "{} {}0x1234",
                z.get(..8).expect("8"),
                z.get(8..39).expect("31")
            ),
            // Intra-tag 40-hex run inside >=40B tag
            format!("<span data-addr=\"0x{a}\" class=\"x\">hello</span>"),
            // Tag splitting pieces (500B allowed vs 515B rejected)
            format!(
                "{}<span class=\"{}\"></span>{}",
                a.get(..15).expect("15"),
                "b".repeat(500),
                a.get(15..).expect("rest")
            ),
            format!(
                "{}<span class=\"{}\"></span>{}",
                a.get(..15).expect("15"),
                "b".repeat(515),
                a.get(15..).expect("rest")
            ),
            // Both accounts on same line and consecutive lines
            format!("0x{a} and 0x{z}\n0x{z}"),
        ];

        for (i, case) in adversarial.iter().enumerate() {
            assert_eq!(
                sightings(case.as_bytes(), &reg),
                ref_sightings(case.as_bytes(), &reg),
                "tag/boundary parity mismatch on case {i}: {case:?}"
            );
        }
    }

    #[test]
    fn singlepass_matches_reference_oracle_across_adversarial_escapes_and_invisible() {
        let reg = [
            HeldOut {
                id: "HO-A",
                digest: digest_of(SYNTH_A),
            },
            HeldOut {
                id: "HO-Z",
                digest: digest_of(SYNTH_ZERO_END),
            },
        ];
        let a = SYNTH_A.strip_prefix("0x").expect("hex");
        let z = SYNTH_ZERO_END.strip_prefix("0x").expect("hex");
        let first_a = a.as_bytes().first().copied().expect("first");
        let mid_a = a.as_bytes().get(10).copied().expect("mid");

        let adversarial = [
            // Tag that shrinks from >512B raw to <=512B after `%32` escape decoding
            format!(
                "{}<span a=\"{}\"></span>{}",
                a.get(..20).expect("20"),
                "%32".repeat(180),
                a.get(20..).expect("rest")
            ),
            // Escapes producing `0x` and `&shy;`
            format!(
                "{}0\\x78{}",
                a.get(..20).expect("20"),
                a.get(20..).expect("rest")
            ),
            format!(
                "{}&%73hy;{}",
                a.get(..20).expect("20"),
                a.get(20..).expect("rest")
            ),
            // HTML5 padded numeric ref, semicolon-less ref, Rust `\u{00_..}`, `\u00..`, URL `%NN`
            format!(
                "{}&#{:050};{}",
                a.get(..10).expect("10"),
                mid_a,
                a.get(11..).expect("rest")
            ),
            format!(
                "{}&#x{:02x}{}",
                a.get(..10).expect("10"),
                mid_a,
                a.get(11..).expect("rest")
            ),
            format!(
                "{}\\u{{00_{:02x}}}{}",
                a.get(..10).expect("10"),
                mid_a,
                a.get(11..).expect("rest")
            ),
            format!(
                "prefix)0x%{:02x}\\u00{:02x}{}",
                first_a,
                a.as_bytes().get(1).copied().expect("b1"),
                a.get(2..).expect("rest")
            ),
            // Multi-line escape clusters with hard breakers & `<` on same line
            format!(
                "line1\nfoo<tag>%{:02x}</tag>{}\nline3)0x{z}\n",
                first_a,
                a.get(1..).expect("rest")
            ),
            // UTF-8 invisible characters and named HTML invisible entities
            format!(
                "{}\u{200b}{}\u{200c}{}\u{200d}{}\u{2060}{}\u{feff}{}\u{ad}&ZeroWidthSpace;&NegativeVeryThinSpace;{}",
                a.get(..5).expect("5"),
                a.get(5..10).expect("5"),
                a.get(10..15).expect("5"),
                a.get(15..20).expect("5"),
                a.get(20..25).expect("5"),
                a.get(25..30).expect("5"),
                a.get(30..).expect("rest"),
            ),
        ];

        for (i, case) in adversarial.iter().enumerate() {
            assert_eq!(
                sightings(case.as_bytes(), &reg),
                ref_sightings(case.as_bytes(), &reg),
                "escape/invisible parity mismatch on case {i}: {case:?}"
            );
        }
    }

    #[test]
    fn singlepass_matches_reference_oracle_on_nul_binary_and_page_sightings() {
        let reg = [
            HeldOut {
                id: "HO-A",
                digest: digest_of(SYNTH_A),
            },
            HeldOut {
                id: "HO-Z",
                digest: digest_of(SYNTH_ZERO_END),
            },
        ];
        let a = SYNTH_A.strip_prefix("0x").expect("hex");
        let z = SYNTH_ZERO_END.strip_prefix("0x").expect("hex");
        let first_a = a.as_bytes().first().copied().expect("first");

        // Binary payload with NUL bytes (UTF-16 style) + embedded escapes
        let mut utf16_like = Vec::new();
        for &b in format!("hdr%30\n0x{a}\ntrl").as_bytes() {
            utf16_like.push(b);
            utf16_like.push(0);
        }
        let cleaned = readable(&utf16_like);
        assert_eq!(
            sightings(&cleaned, &reg),
            ref_sightings(&cleaned, &reg),
            "NUL-stripped binary parity mismatch"
        );
        assert_eq!(sightings(&cleaned, &reg).len(), 1);

        // `page_sightings` with `<noscript>` + escaped attributes across lines
        let html = format!(
            "<html>\n<body>\n<noscript data-k=\"0x%{:02x}{}\"><p>0x{z}</p></noscript>\n</body>\n</html>",
            first_a,
            a.get(1..).expect("rest")
        );
        let page_hits = page_sightings(html.as_bytes(), &reg);
        assert_eq!(
            page_hits,
            vec![
                Sighting {
                    line: 3,
                    id: "HO-A"
                },
                Sighting {
                    line: 3,
                    id: "HO-Z"
                },
            ],
            "page_sightings must preserve exact line numbers across apart attributes and noscript"
        );
    }

    #[test]
    fn singlepass_matches_reference_oracle_on_real_workspace_files() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let sample_paths = [
            "STATE.md",
            "crates/hpm-execution-ir/src/guard_artifact.rs",
            "apps/docs/docs/public/images/ui/01-review-desk-light-1440.png",
            "apps/docs/docs/public/schemas/contracts-manifest.json",
            "Cargo.lock",
        ];
        for rel in sample_paths {
            let full = root.join(rel);
            if let Ok(bytes) = std::fs::read(&full) {
                let text = readable(&bytes);
                let got = sightings(&text, &HELD_OUT);
                let expected = ref_sightings(&text, &HELD_OUT);
                assert_eq!(got, expected, "workspace file parity mismatch on {rel}");
            }
        }
    }

    #[test]
    fn singlepass_matches_reference_oracle_on_chunk16_hex_budget_and_non_sep_ampersands() {
        let reg = [
            HeldOut {
                id: "HO-A",
                digest: digest_of(SYNTH_A),
            },
            HeldOut {
                id: "HO-Z",
                digest: digest_of(SYNTH_ZERO_END),
            },
        ];
        let a = SYNTH_A.strip_prefix("0x").expect("hex");
        let z = SYNTH_ZERO_END.strip_prefix("0x").expect("hex");
        let first_a = a.as_bytes().first().copied().expect("first");
        let cases = [
            // Long indentation + sparse hex digits across multiple NoBrkClean chunks before match.
            format!(
                "prefix_w {}\n                \n                \n{}0x{a}",
                "                ", "    "
            ),
            // Exactly 39 hex digits across NoBrkClean chunks followed by a 40th digit and match.
            format!(
                "hdr:    {}    {}    {}\nline2: &self &str &slice &mut 0x{z}\n",
                a.get(..13).expect("p0"),
                a.get(13..26).expect("p1"),
                a.get(26..).expect("p2"),
            ),
            // Non-separator `&s`/`&z`/`&N` interspersed with valid percent escapes and lazy line offsets.
            format!(
                "line1 &self &str &zero &Node\nline2 &self %30x%{:02x}{}\nline3 &shy;0x{z}",
                first_a,
                a.get(1..).expect("rest"),
            ),
            // Sliding >40-hex run ending with a match across multi-line joining pieces.
            format!(
                "beef000011112222333344445555666677778888\n{}\n{}\n{}",
                a.get(..14).expect("q0"),
                a.get(14..28).expect("q1"),
                a.get(28..).expect("q2"),
            ),
        ];
        for (idx, sample) in cases.iter().enumerate() {
            assert_eq!(
                sightings(sample.as_bytes(), &reg),
                ref_sightings(sample.as_bytes(), &reg),
                "chunk16 hex-budget/non-sep parity mismatch on case {idx}"
            );
        }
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

    #[test]
    fn held_out_digests_match_canonical_sha256_hex() {
        let expected = [
            (
                "HO-01",
                "e7bbaf2cde89947b1669262e834784f3571c434497cdf4046e96e0fd6c724887",
            ),
            (
                "HO-02",
                "312323003935d6dc2339a3ccd14816d8cdb55a26466d9c698adb0c776d38c12e",
            ),
            (
                "HO-03",
                "07aefc70b3c07858eccbe5b1e0164f00aba4030dd58d35ea0d58b8dbaf55f596",
            ),
        ];
        assert_eq!(HELD_OUT.len(), expected.len());
        for (entry, (id, hex_str)) in HELD_OUT.iter().zip(expected) {
            assert_eq!(entry.id, id);
            assert_eq!(hex::encode(entry.digest), hex_str);
        }
    }

    #[test]
    fn swar_40_byte_skip_preserves_0x_prefix_and_separator_starter_boundaries() {
        let reg = registry();
        let bare = PLANTED
            .strip_prefix("0x")
            .expect("planted fixture starts with 0x");
        let (first_half, second_half) = bare.split_at(20);

        // `0x` / `0X` landing right on bytes 38..40 of a 40-byte window must never be skipped as
        // a breaker, even when preceded by contiguous hex pieces (`0x<hex>` joins pieces!).
        for prefix in ["0x", "0X"] {
            for pad_len in 0..=42 {
                let sample = format!("{}{first_half} {prefix}{second_half}", "z".repeat(pad_len));
                let hits = sightings(sample.as_bytes(), &reg);
                assert_eq!(
                    hits,
                    vec![Sighting {
                        line: 1,
                        id: "HO-02"
                    }],
                    "missed 0x-joined address with prefix={prefix} pad_len={pad_len}"
                );
            }
        }

        // Separator starters (`<wbr/>`, `&shy;`, U+200B) inside a 40-byte window ahead of a
        // held-out address must never break `skip_resume_at` parity.
        for sep in ["<wbr/>", "&shy;", "\u{200b}"] {
            for pad_len in 0..=42 {
                let sample = format!("{}z{first_half}{sep}{second_half}z", "q".repeat(pad_len));
                let hits = sightings(sample.as_bytes(), &reg);
                assert_eq!(
                    hits,
                    vec![Sighting {
                        line: 1,
                        id: "HO-02"
                    }],
                    "missed separator-joined address with sep={sep:?} pad_len={pad_len}"
                );
            }
        }

        // Verify `page_sightings` catches both plain `NoEscapeStarter` and escaped
        // `MayContainEscape` long attributes independently via the streaming fast path.
        let (first_char, rest_bare) = bare.split_at(1);
        let first_byte = first_char
            .as_bytes()
            .first()
            .copied()
            .expect("non-empty hex");
        let pct_first = format!("%{first_byte:02x}");
        let plain_html = format!("<div data-plain=\"prefix-{bare}-suffix\">ok</div>");
        let esc_html = format!("<div data-esc=\"prefix-{pct_first}{rest_bare}-suffix\">ok</div>");
        assert_eq!(
            super::page_sightings(plain_html.as_bytes(), &reg),
            vec![Sighting {
                line: 1,
                id: "HO-02"
            }]
        );
        assert_eq!(
            super::page_sightings(esc_html.as_bytes(), &reg),
            vec![Sighting {
                line: 1,
                id: "HO-02"
            }]
        );
    }
}
