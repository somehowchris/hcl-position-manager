//! `xtask check-heldout`: held-out benchmark addresses stay in their allowlisted files (ADR-010, D6).
//!
//! The held-out benchmark accounts (`STATE.md` §5, `HO-01` to `HO-03`) are validation targets that
//! code, tests and public docs must never special-case. This check scans every tracked text file
//! (`git ls-files`) for 40-hex-digit candidates: standalone tokens with or without a `0x` prefix, in
//! any letter case, and every 40-digit window of a longer hex run, so an address embedded in an
//! ABI word, calldata or bytecode is found too. Each candidate is normalised to `0x` followed by
//! lowercase hex and hashed with SHA-256. A digest equal to a held-out digest is a violation unless
//! the file is one of the [`ALLOWLIST`] paths, matched exactly.
//!
//! `xtask` holds only the digests ([`HELD_OUT`]), never an address, so this file is not itself a
//! place the addresses live. A bare and a `0x`-prefixed token normalise to the same string, so one
//! digest per account covers both forms.
#![expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module shared with `docs::check`; plain `pub` trips unreachable_pub"
)]

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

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

/// The only tracked files that may carry a held-out address: example 04 (owner decision D6) and
/// the thirteen governance and policy files that already did on `main` at `6002a32`.
pub(crate) const ALLOWLIST: [&str; 14] = [
    ".opengrep/rules/hpm-rust-security.yaml",
    ".opengrep/rules/hpm-web-guards.yaml",
    "PLAN.md",
    "STATE.md",
    "docs/research/evm-devsecops/OFFCHAIN_EVM_DEVSECOPS.md",
    "docs/research/skills-and-prior-art/DEVSECOPS_AND_TOOLING.md",
    "docs/reviews/heldout-analytics-validation.md",
    "docs/reviews/phase1-verification.md",
    "docs/specs/04-position-accounting.md",
    "docs/specs/09-cli-and-api.md",
    "docs/specs/11-ux-validation-framework.md",
    "examples/desired-state/04-saero-revenue-split.hcl",
    "openspec/config.yaml",
    "plan/MILESTONES.md",
];

/// One held-out address found in a text, by line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Sighting {
    /// 1-based line of the first hex digit of the address.
    pub(crate) line: usize,
    /// Registry id of the account.
    pub(crate) id: &'static str,
}

/// A sighting in a file outside the allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Violation {
    /// Workspace-relative path as `git ls-files` prints it.
    pub(crate) path: String,
    /// What was found and where.
    pub(crate) sighting: Sighting,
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

/// Whether a file is scanned: a file containing a NUL byte is treated as binary and skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Content {
    Text,
    Binary,
}

impl Content {
    fn of(bytes: &[u8]) -> Self {
        if bytes.contains(&0) {
            Self::Binary
        } else {
            Self::Text
        }
    }
}

/// Outcome of scanning a set of files.
#[derive(Debug, Default)]
struct Scan {
    text_files: usize,
    binary_files: usize,
    allowlisted_holders: BTreeSet<&'static str>,
    violations: Vec<Violation>,
}

impl Scan {
    /// Scans one file's bytes against `held_out`, honouring `allowlist` by exact path.
    fn file(&mut self, path: &str, bytes: &[u8], held_out: &[HeldOut], allowlist: &[&'static str]) {
        if Content::of(bytes) == Content::Binary {
            self.binary_files = self.binary_files.saturating_add(1);
            return;
        }
        self.text_files = self.text_files.saturating_add(1);
        let found = sightings(bytes, held_out);
        if found.is_empty() {
            return;
        }
        if let Some(&allowed) = allowlist.iter().find(|&&allowed| allowed == path) {
            self.allowlisted_holders.insert(allowed);
            return;
        }
        self.violations
            .extend(found.into_iter().map(|sighting| Violation {
                path: String::from(path),
                sighting,
            }));
    }
}

/// Failure of `check-heldout`.
#[derive(Debug)]
enum HeldoutError {
    /// `git ls-files` could not be run or failed.
    GitLsFiles(String),
    /// A tracked path is not valid UTF-8, so it cannot be matched against the allowlist.
    NonUtf8Path(Vec<u8>),
    /// A tracked file could not be read.
    Read { path: String, source: io::Error },
    /// Held-out addresses outside the allowlist.
    Found(Vec<Violation>),
}

impl fmt::Display for HeldoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitLsFiles(detail) => write!(f, "cannot list tracked files: {detail}"),
            Self::NonUtf8Path(raw) => write!(
                f,
                "tracked path is not valid UTF-8: {}",
                String::from_utf8_lossy(raw)
            ),
            Self::Read { path, source } => write!(f, "failed reading {path}: {source}"),
            Self::Found(violations) => {
                writeln!(
                    f,
                    "{} held-out benchmark address(es) outside the allowlist (ADR-010; only \
                     examples/desired-state/04-saero-revenue-split.hcl may name HO-02, by D6):",
                    violations.len()
                )?;
                for violation in violations {
                    writeln!(f, "  - {violation}")?;
                }
                Ok(())
            }
        }
    }
}

/// Runs the check over every tracked file of the workspace.
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    check_workspace(workspace_root).map_err(|err| err.to_string())
}

fn check_workspace(workspace_root: &Path) -> Result<String, HeldoutError> {
    let mut scan = Scan::default();
    for path in tracked_files(workspace_root)? {
        let Some(bytes) = read_tracked(workspace_root, &path)? else {
            continue;
        };
        scan.file(&path, &bytes, &HELD_OUT, &ALLOWLIST);
    }
    if !scan.violations.is_empty() {
        return Err(HeldoutError::Found(scan.violations));
    }
    Ok(format!(
        "check-heldout PASS: {} tracked text files scanned ({} binary skipped) against {} held-out digests; \
         held-out addresses only in {}/{} allowlisted files",
        scan.text_files,
        scan.binary_files,
        HELD_OUT.len(),
        scan.allowlisted_holders.len(),
        ALLOWLIST.len(),
    ))
}

/// Paths of every file in the index, as `git ls-files -z` prints them.
fn tracked_files(workspace_root: &Path) -> Result<Vec<String>, HeldoutError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["ls-files", "-z", "--cached"])
        .output()
        .map_err(|err| HeldoutError::GitLsFiles(err.to_string()))?;
    if !output.status.success() {
        return Err(HeldoutError::GitLsFiles(format!(
            "git ls-files exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|raw| !raw.is_empty())
        .map(|raw| {
            String::from_utf8(raw.to_vec())
                .map_err(|err| HeldoutError::NonUtf8Path(err.into_bytes()))
        })
        .collect()
}

/// Reads a tracked regular file; `None` for a symlink, a submodule or a file deleted in the
/// working tree (none of them has content of its own to scan).
fn read_tracked(workspace_root: &Path, path: &str) -> Result<Option<Vec<u8>>, HeldoutError> {
    let full = workspace_root.join(path);
    match fs::symlink_metadata(&full) {
        Ok(meta) if meta.is_file() => {
            fs::read(&full)
                .map(Some)
                .map_err(|source| HeldoutError::Read {
                    path: String::from(path),
                    source,
                })
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(HeldoutError::Read {
            path: String::from(path),
            source,
        }),
    }
}

/// Every held-out address in `text`, in order, at most once per line and account.
pub(crate) fn sightings(text: &[u8], held_out: &[HeldOut]) -> Vec<Sighting> {
    let mut found = Vec::new();
    let mut lines = LineCursor::new(text);
    let mut run_start = 0usize;
    for run in text.split(|byte| !byte.is_ascii_hexdigit()) {
        for (offset, window) in run.windows(ADDRESS_HEX_DIGITS).enumerate() {
            let digest = normalised_digest(window);
            if let Some(entry) = held_out.iter().find(|entry| entry.digest == digest) {
                let line = lines.line_at(run_start.saturating_add(offset));
                found.push(Sighting { line, id: entry.id });
            }
        }
        // `split` consumes exactly one separator byte after every run but the last.
        run_start = run_start.saturating_add(run.len()).saturating_add(1);
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// `sha256("0x" ‖ lowercase(window))` for a 40-hex-digit window.
fn normalised_digest(window: &[u8]) -> B256 {
    let mut hasher = Sha256::new();
    hasher.update(HEX_PREFIX);
    hasher.update(window.to_ascii_lowercase());
    B256::new(hasher.finalize().into())
}

/// The digest [`HELD_OUT`] would hold for `address`, given with or without `0x`, in any case.
#[cfg(test)]
pub(crate) fn digest_of(address: &str) -> B256 {
    let hex = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address);
    normalised_digest(hex.as_bytes())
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
    use std::path::PathBuf;

    use super::{
        ALLOWLIST, Content, HELD_OUT, HeldOut, HeldoutError, Scan, Sighting, Violation,
        check_workspace, digest_of, sightings,
    };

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

    fn bare(address: &str) -> &str {
        address.trim_start_matches("0x")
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
        let held_out = injected();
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
    fn heldout_skips_binary_files() {
        let held_out = injected();
        let mut bytes = PLANTED.as_bytes().to_vec();
        bytes.push(0);
        assert_eq!(Content::of(&bytes), Content::Binary);
        let mut scan = Scan::default();
        scan.file("apps/docs/image.png", &bytes, &held_out, &ALLOWLIST);
        assert_eq!(scan.violations, Vec::<Violation>::new());
        assert_eq!((scan.text_files, scan.binary_files), (0, 1));
    }

    #[test]
    fn heldout_allowlist_is_the_fourteen_governance_paths() {
        assert_eq!(ALLOWLIST.len(), 14);
        assert!(
            ALLOWLIST
                .windows(2)
                .all(|pair| matches!(pair, [a, b] if a < b)),
            "allowlist must stay sorted and unique"
        );
        assert!(ALLOWLIST.contains(&"examples/desired-state/04-saero-revenue-split.hcl"));
        assert!(
            ALLOWLIST
                .iter()
                .all(|path| !path.starts_with("crates/") && !path.starts_with("bins/")),
            "code may never be allowlisted"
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
        let err = HeldoutError::Found(vec![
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
        ]);
        let text = err.to_string();
        assert!(text.contains("2 held-out benchmark address(es)"), "{text}");
        assert!(
            text.contains("a.rs:3: held-out benchmark address HO-01"),
            "{text}"
        );
        assert!(
            text.contains("b.json:9: held-out benchmark address HO-03"),
            "{text}"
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
