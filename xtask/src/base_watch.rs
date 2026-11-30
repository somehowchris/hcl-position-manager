//! `xtask base-watch`: the parsing behind `.github/workflows/base-upgrade-watch.yml` (design
//! §5.9, "Upgrades the pin does not know").
//!
//! The weekly workflow fetches files from GitHub with `gh api` and hands them to these
//! subcommands, so every rule it applies is Rust with unit tests rather than `sed`, `awk` and
//! `grep`:
//!
//! - `pins`: prints `base_node_commit=<sha>` and `source_commit=<sha>` (for `$GITHUB_OUTPUT`),
//!   read from `scripts/base-anvil/install.sh` with `check-base-rev`'s parser, which follows Bash's
//!   word rule.
//! - `schedule <pinned config.rs> <released config.rs>`: resolves every `*_timestamp` and
//!   `*_block` field of `const MAINNET: ChainConfig` in each file to its value (integer literals,
//!   `Some(…)`, `None`, and constants of the same file, followed through) and prints `same`, or
//!   `drift` and one `- field: value` / `+ field: value` line per difference. A field it cannot
//!   evaluate is an error, so a schedule the watch cannot read fails the job instead of passing
//!   as unchanged.
//! - `anvil-lock <Cargo.lock> <commit>`: base-anvil's lockfile must resolve every `base/base`
//!   package, under any URL spelling (`https`, `ssh`, `.git`, case), to `<commit>`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use syn::{Expr, Item, Lit, Member};
use toml::{Table, Value};

use crate::base_rev::{
    BaseSource, CommitId, INSTALL_SCRIPT, NODE_COMMIT_VAR, PinError, pin_assignment,
};

/// The shell variable in `install.sh` that names the base-anvil source commit.
const SOURCE_COMMIT_VAR: &str = "SOURCE_COMMIT";

/// The `ChainConfig` constant holding Base mainnet's schedule.
const MAINNET_CONST: &str = "MAINNET";

/// How deep a chain of constants may go before it counts as a cycle.
const MAX_CONST_DEPTH: usize = 16;

const USAGE: &str = "usage: xtask base-watch <pins | schedule <pinned config.rs> <released config.rs> | anvil-lock <Cargo.lock> <commit>>";

/// One schedule field's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Activation {
    /// A plain integer (`regolith_timestamp: 1_686_789_347`).
    Value(u64),
    /// `Some(<integer>)`.
    Scheduled(u64),
    /// `None`.
    Unscheduled,
}

impl fmt::Display for Activation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(value) => write!(f, "{value}"),
            Self::Scheduled(value) => write!(f, "Some({value})"),
            Self::Unscheduled => f.write_str("None"),
        }
    }
}

/// Base mainnet's schedule in one `config.rs`, in field order.
type Schedule = Vec<(String, Activation)>;

/// Why a `base-watch` subcommand could not give an answer.
#[derive(Debug)]
enum WatchError {
    Usage,
    Read {
        path: String,
        source: io::Error,
    },
    Pin(PinError),
    /// A `config.rs` is not Rust `syn` can parse.
    Parse {
        file: String,
        reason: String,
    },
    /// No `const MAINNET: ChainConfig = ChainConfig { … }`, or no schedule field in it.
    NoSchedule {
        file: String,
    },
    /// A schedule field whose value the watch cannot evaluate.
    Unsupported {
        file: String,
        field: String,
        kind: &'static str,
    },
    /// A chain of constants deeper than [`MAX_CONST_DEPTH`].
    ConstCycle {
        file: String,
        field: String,
    },
    /// The commit argument is not a full commit id.
    Commit(String),
    Lock {
        reason: String,
    },
    /// base-anvil's lock resolves no `base/base` package.
    NoBasePackage,
    /// base-anvil's lock resolves `base/base` packages to other commits.
    Provenance {
        commit: String,
        found: Vec<(String, String)>,
    },
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => f.write_str(USAGE),
            Self::Read { path, source } => write!(f, "failed reading {path}: {source}"),
            Self::Pin(source) => source.fmt(f),
            Self::Parse { file, reason } => write!(f, "{file} is not parseable Rust: {reason}"),
            Self::NoSchedule { file } => write!(
                f,
                "{file} has no `const {MAINNET_CONST}: ChainConfig = ChainConfig {{ … }}` with \
                 `*_timestamp` or `*_block` fields; update xtask base-watch for the new layout"
            ),
            Self::Unsupported { file, field, kind } => write!(
                f,
                "{file}: `{MAINNET_CONST}.{field}` is {kind}, which base-watch cannot evaluate; \
                 extend xtask base-watch rather than compare it as text"
            ),
            Self::ConstCycle { file, field } => write!(
                f,
                "{file}: `{MAINNET_CONST}.{field}` follows more than {MAX_CONST_DEPTH} constants \
                 (a cycle?)"
            ),
            Self::Commit(raw) => write!(f, "`{raw}` is not a full lowercase commit id"),
            Self::Lock { reason } => {
                write!(f, "base-anvil's Cargo.lock is not valid TOML: {reason}")
            }
            Self::NoBasePackage => f.write_str(
                "base-anvil's Cargo.lock resolves no base/base package, so it shows no provenance",
            ),
            Self::Provenance { commit, found } => {
                write!(
                    f,
                    "base-anvil's Cargo.lock resolves base/base packages to other commits than \
                     BASE_NODE_COMMIT {commit}:"
                )?;
                for (package, resolved) in found {
                    write!(f, "\n  - {package}: {resolved}")?;
                }
                Ok(())
            }
        }
    }
}

/// Runs `xtask base-watch <args>` on the workspace at `workspace_root`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module; plain `pub` trips unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path, args: &[String]) -> Result<String, String> {
    dispatch(workspace_root, args).map_err(|err| err.to_string())
}

fn dispatch(workspace_root: &Path, args: &[String]) -> Result<String, WatchError> {
    match args {
        [command] if command == "pins" => {
            pins(&read(&workspace_root.join(INSTALL_SCRIPT), INSTALL_SCRIPT)?)
        }
        [command, pinned, released] if command == "schedule" => {
            let pinned = mainnet_schedule(pinned, &read(Path::new(pinned), pinned)?)?;
            let released = mainnet_schedule(released, &read(Path::new(released), released)?)?;
            Ok(compare(&pinned, &released))
        }
        [command, lock, commit] if command == "anvil-lock" => {
            anvil_lock(&read(Path::new(lock), lock)?, commit)
        }
        _ => Err(WatchError::Usage),
    }
}

fn read(path: &Path, shown: &str) -> Result<String, WatchError> {
    fs::read_to_string(path).map_err(|source| WatchError::Read {
        path: String::from(shown),
        source,
    })
}

/// The two commits `install.sh` pins, as `$GITHUB_OUTPUT` lines.
fn pins(script: &str) -> Result<String, WatchError> {
    let node = pin_assignment(script, NODE_COMMIT_VAR).map_err(WatchError::Pin)?;
    let source = pin_assignment(script, SOURCE_COMMIT_VAR).map_err(WatchError::Pin)?;
    Ok(format!("base_node_commit={node}\nsource_commit={source}"))
}

/// Base mainnet's schedule in the `config.rs` text `source` (named `file` in errors).
fn mainnet_schedule(file: &str, source: &str) -> Result<Schedule, WatchError> {
    let parsed = syn::parse_file(source).map_err(|err| WatchError::Parse {
        file: String::from(file),
        reason: err.to_string(),
    })?;
    let consts: BTreeMap<String, &Expr> = parsed
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Const(item) => Some((item.ident.to_string(), item.expr.as_ref())),
            _ => None,
        })
        .collect();
    let no_schedule = || WatchError::NoSchedule {
        file: String::from(file),
    };
    let mainnet = match consts.get(MAINNET_CONST) {
        Some(Expr::Struct(mainnet))
            if mainnet
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "ChainConfig") =>
        {
            mainnet
        }
        _ => return Err(no_schedule()),
    };
    if mainnet.rest.is_some() {
        return Err(WatchError::Unsupported {
            file: String::from(file),
            field: String::from(".."),
            kind: "a struct update (`..base`) that hides fields",
        });
    }
    let evaluator = Evaluator {
        file,
        consts: &consts,
    };
    let mut schedule = Schedule::new();
    for field in &mainnet.fields {
        let Member::Named(name) = &field.member else {
            continue;
        };
        let name = name.to_string();
        if name.ends_with("_timestamp") || name.ends_with("_block") {
            let value = evaluator.eval(&name, &field.expr, 0)?;
            schedule.push((name, value));
        }
    }
    if schedule.is_empty() {
        return Err(no_schedule());
    }
    Ok(schedule)
}

/// Evaluates schedule field expressions against the constants of one file.
struct Evaluator<'a> {
    file: &'a str,
    consts: &'a BTreeMap<String, &'a Expr>,
}

impl Evaluator<'_> {
    fn unsupported(&self, field: &str, kind: &'static str) -> WatchError {
        WatchError::Unsupported {
            file: String::from(self.file),
            field: String::from(field),
            kind,
        }
    }

    /// The value of `expr` in the `MAINNET` field `field`, `depth` constants deep.
    fn eval(&self, field: &str, expr: &Expr, depth: usize) -> Result<Activation, WatchError> {
        if depth > MAX_CONST_DEPTH {
            return Err(WatchError::ConstCycle {
                file: String::from(self.file),
                field: String::from(field),
            });
        }
        match expr {
            Expr::Lit(literal) => match &literal.lit {
                Lit::Int(int) => int
                    .base10_parse::<u64>()
                    .map(Activation::Value)
                    .map_err(|_| self.unsupported(field, "an integer that does not fit in u64")),
                _ => Err(self.unsupported(field, "a non-integer literal")),
            },
            Expr::Paren(inner) => self.eval(field, &inner.expr, depth),
            Expr::Group(inner) => self.eval(field, &inner.expr, depth),
            Expr::Path(path) => {
                let ident = (path.qself.is_none() && path.path.segments.len() == 1)
                    .then(|| path.path.get_ident())
                    .flatten()
                    .ok_or_else(|| {
                        self.unsupported(field, "a path to an item outside this file")
                    })?;
                if ident == "None" {
                    return Ok(Activation::Unscheduled);
                }
                let value = self.consts.get(&ident.to_string()).ok_or_else(|| {
                    self.unsupported(field, "a constant not defined in this file")
                })?;
                self.eval(field, value, depth.saturating_add(1))
            }
            Expr::Call(call) => {
                let is_some = matches!(call.func.as_ref(), Expr::Path(path) if path.qself.is_none() && path.path.is_ident("Some"));
                let mut args = call.args.iter();
                match (is_some, args.next(), args.next()) {
                    (true, Some(arg), None) => match self.eval(field, arg, depth)? {
                        Activation::Value(value) => Ok(Activation::Scheduled(value)),
                        Activation::Scheduled(_) | Activation::Unscheduled => {
                            Err(self.unsupported(field, "`Some` of an option"))
                        }
                    },
                    _ => Err(self.unsupported(field, "a function call")),
                }
            }
            Expr::Binary(_) => Err(self.unsupported(field, "an arithmetic expression")),
            Expr::MethodCall(_) => Err(self.unsupported(field, "a method call")),
            Expr::Macro(_) => Err(self.unsupported(field, "a macro")),
            Expr::Cast(_) => Err(self.unsupported(field, "a cast")),
            _ => Err(self.unsupported(field, "an unsupported expression")),
        }
    }
}

/// `same`, or `drift` and the fields whose values differ.
fn compare(pinned: &Schedule, released: &Schedule) -> String {
    let pinned_values: BTreeMap<&str, Activation> = pinned
        .iter()
        .map(|(field, value)| (field.as_str(), *value))
        .collect();
    let released_values: BTreeMap<&str, Activation> = released
        .iter()
        .map(|(field, value)| (field.as_str(), *value))
        .collect();
    let mut lines = Vec::new();
    for (field, value) in pinned {
        match released_values.get(field.as_str()) {
            Some(released) if released == value => {}
            Some(released) => {
                lines.push(format!("- {field}: {value}"));
                lines.push(format!("+ {field}: {released}"));
            }
            None => lines.push(format!("- {field}: {value}")),
        }
    }
    for (field, value) in released {
        if !pinned_values.contains_key(field.as_str()) {
            lines.push(format!("+ {field}: {value}"));
        }
    }
    if lines.is_empty() {
        String::from("same")
    } else {
        format!("drift\n{}", lines.join("\n"))
    }
}

/// Checks that base-anvil's lockfile `lock` resolves every `base/base` package to `commit`.
fn anvil_lock(lock: &str, commit: &str) -> Result<String, WatchError> {
    let commit = CommitId::parse(commit).ok_or_else(|| WatchError::Commit(String::from(commit)))?;
    let lock: Table = toml::from_str(lock).map_err(|err| WatchError::Lock {
        reason: err.to_string(),
    })?;
    let packages: Vec<(String, String)> = lock
        .get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .filter_map(|package| {
            let source = BaseSource::parse(package.get("source")?.as_str()?)?;
            let field = |key| package.get(key).and_then(Value::as_str).unwrap_or("?");
            Some((
                format!("{} {}", field("name"), field("version")),
                String::from(source.resolved().unwrap_or("no commit")),
            ))
        })
        .collect();
    if packages.is_empty() {
        return Err(WatchError::NoBasePackage);
    }
    let expected = commit.to_string();
    let found: Vec<(String, String)> = packages
        .iter()
        .filter(|(_, resolved)| *resolved != expected)
        .cloned()
        .collect();
    if found.is_empty() {
        Ok(format!(
            "base/base-anvil's Cargo.lock resolves {} base/base packages, every one to {commit}",
            packages.len()
        ))
    } else {
        Err(WatchError::Provenance {
            commit: expected,
            found,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Activation, WatchError, anvil_lock, compare, mainnet_schedule, pins};
    use crate::base_rev::{NODE_COMMIT_VAR, PinError};

    const PINNED: &str = "1111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222";

    /// The shape of base's `crates/common/chains/src/config.rs`: helper constants, other
    /// `ChainConfig`s, and the mainnet schedule with literals, `Some` and `None`.
    fn config_rs(denim: &str, extra_items: &str) -> String {
        format!(
            "use alloy_primitives::{{address, b256}};\n\
             {extra_items}\n\
             const SEPOLIA: ChainConfig = ChainConfig {{ chain_id: 84532, denim_timestamp: Some(1) }};\n\
             const MAINNET: ChainConfig = ChainConfig {{\n\
                 chain_id: 8453,\n\
                 block_time: 2,\n\
                 bedrock_block: 0,\n\
                 regolith_timestamp: 1_686_789_347,\n\
                 pectra_blob_schedule_timestamp: None,\n\
                 cobalt_timestamp: Some(1_790_791_200),\n\
                 denim_timestamp: {denim},\n\
                 everest_timestamp: None,\n\
                 genesis_l1_hash: b256!(\"5c13d307623a926cd31415036c8b7fa14572f9dac64528e857a470511fc30771\"),\n\
             }};\n"
        )
    }

    fn schedule_of(text: &str) -> Vec<(String, Activation)> {
        mainnet_schedule("config.rs", text).expect("a readable schedule")
    }

    #[test]
    fn base_watch_reads_the_mainnet_schedule() {
        let schedule = schedule_of(&config_rs("Some(1_793_901_600)", ""));
        let expected = [
            ("bedrock_block", Activation::Value(0)),
            ("regolith_timestamp", Activation::Value(1_686_789_347)),
            ("pectra_blob_schedule_timestamp", Activation::Unscheduled),
            ("cobalt_timestamp", Activation::Scheduled(1_790_791_200)),
            ("denim_timestamp", Activation::Scheduled(1_793_901_600)),
            ("everest_timestamp", Activation::Unscheduled),
        ]
        .map(|(field, value)| (String::from(field), value));
        assert_eq!(
            schedule, expected,
            "only MAINNET's schedule fields, in order"
        );
    }

    #[test]
    fn base_watch_sees_a_changed_constant_behind_an_unchanged_field() {
        // The PR-03 review's probe: the field text stays `Some(DENIM)` while the constant moves.
        let pinned = config_rs("Some(DENIM)", "const DENIM: u64 = 1_793_901_600;");
        let released = config_rs("Some(DENIM)", "const DENIM: u64 = 1_793_905_200;");
        assert_eq!(
            compare(&schedule_of(&pinned), &schedule_of(&released)),
            "drift\n- denim_timestamp: Some(1793901600)\n+ denim_timestamp: Some(1793905200)"
        );
        let chained = config_rs(
            "Some(DENIM)",
            "const DENIM: u64 = (ACTIVATION);\nconst ACTIVATION: u64 = 1_793_901_600;",
        );
        assert_eq!(
            compare(&schedule_of(&pinned), &schedule_of(&chained)),
            "same",
            "constants are followed through"
        );
    }

    #[test]
    fn base_watch_reports_scheduled_added_and_removed_fields() {
        let pinned = schedule_of(&config_rs("Some(1_793_901_600)", ""));
        let mut released = pinned.clone();
        if let Some(everest) = released
            .iter_mut()
            .find(|(field, _)| field == "everest_timestamp")
        {
            everest.1 = Activation::Scheduled(1_797_000_000);
        }
        released.retain(|(field, _)| field != "bedrock_block");
        released.push((String::from("zenith_timestamp"), Activation::Unscheduled));
        assert_eq!(
            compare(&pinned, &released),
            "drift\n- bedrock_block: 0\n- everest_timestamp: None\n+ everest_timestamp: \
             Some(1797000000)\n+ zenith_timestamp: None"
        );
        assert_eq!(compare(&pinned, &pinned), "same");
    }

    #[test]
    fn base_watch_fails_on_a_schedule_it_cannot_evaluate() {
        for (denim, extra, kind) in [
            (
                "Some(DENIM + 1)",
                "const DENIM: u64 = 1;",
                "an arithmetic expression",
            ),
            (
                "Some(upgrades::DENIM)",
                "",
                "a path to an item outside this file",
            ),
            ("Some(DENIM)", "", "a constant not defined in this file"),
            ("denim()", "", "a function call"),
            ("Some(\"soon\")", "", "a non-integer literal"),
            ("Some(Some(1))", "", "`Some` of an option"),
        ] {
            let result = mainnet_schedule("config.rs", &config_rs(denim, extra));
            assert!(
                matches!(
                    &result,
                    Err(WatchError::Unsupported { field, kind: found, .. })
                        if field == "denim_timestamp" && *found == kind
                ),
                "{denim}: expected {kind}, got {result:?}"
            );
        }
        let cycle = config_rs("Some(A)", "const A: u64 = B;\nconst B: u64 = A;");
        assert!(
            matches!(
                mainnet_schedule("config.rs", &cycle),
                Err(WatchError::ConstCycle { .. })
            ),
            "a constant cycle is an error"
        );
        for text in [
            String::from("const SEPOLIA: ChainConfig = ChainConfig { denim_timestamp: None };"),
            String::from("const MAINNET: ChainConfig = ChainConfig { chain_id: 8453 };"),
            String::from("const MAINNET: u64 = 1;"),
        ] {
            assert!(
                matches!(
                    mainnet_schedule("config.rs", &text),
                    Err(WatchError::NoSchedule { .. })
                ),
                "{text}"
            );
        }
        let hidden = "const MAINNET: ChainConfig = ChainConfig { bedrock_block: 0, ..DEFAULTS };";
        assert!(
            matches!(
                mainnet_schedule("config.rs", hidden),
                Err(WatchError::Unsupported { .. })
            ),
            "`..` could hide a schedule field"
        );
        assert!(
            matches!(
                mainnet_schedule("config.rs", "const MAINNET"),
                Err(WatchError::Parse { .. })
            ),
            "unparseable Rust is an error"
        );
    }

    #[test]
    fn base_watch_reads_both_pins_with_the_bash_word_rule() {
        let script = format!(
            "VERSION=v1.5.1\nSOURCE_COMMIT={OTHER}     # base/base-anvil\n\
             BASE_NODE_COMMIT={PINNED}  # base/base\n"
        );
        assert_eq!(
            pins(&script).ok().as_deref(),
            Some(format!("base_node_commit={PINNED}\nsource_commit={OTHER}").as_str())
        );
        let glued = script.replace(&format!("{PINNED}  #"), &format!("{PINNED}#"));
        assert!(
            matches!(
                pins(&glued),
                Err(WatchError::Pin(PinError::Malformed { var, .. })) if var == NODE_COMMIT_VAR
            ),
            "`<sha>#note` assigns more than the commit in Bash"
        );
        assert!(
            matches!(
                pins(&format!("BASE_NODE_COMMIT={PINNED}\n")),
                Err(WatchError::Pin(PinError::Missing("SOURCE_COMMIT")))
            ),
            "both pins are required"
        );
    }

    fn lock_entry(name: &str, source: &str) -> String {
        format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.0.0\"\nsource = \"{source}\"\n")
    }

    #[test]
    fn base_watch_checks_every_base_package_in_base_anvil_s_lock() {
        let https = lock_entry(
            "base-common-evm",
            &format!("git+https://github.com/base/base?rev={PINNED}#{PINNED}"),
        );
        let ssh_pinned = lock_entry(
            "base-precompiles",
            &format!("git+ssh://git@github.com/Base/base.git?branch=main#{PINNED}"),
        );
        let registry = lock_entry(
            "revm",
            "registry+https://github.com/rust-lang/crates.io-index",
        );
        let clean = format!("version = 4\n{https}{ssh_pinned}{registry}");
        assert_eq!(
            anvil_lock(&clean, PINNED).ok().as_deref(),
            Some(format!(
                "base/base-anvil's Cargo.lock resolves 2 base/base packages, every one to {PINNED}"
            ))
            .as_deref()
        );

        // The PR-03 review's probe: a conflicting SSH-form entry the old `grep` never saw.
        let ssh_other = lock_entry(
            "base-common-chains",
            &format!("git+ssh://git@github.com/base/base.git#{OTHER}"),
        );
        let conflicting = format!("{clean}{ssh_other}");
        assert!(
            matches!(
                anvil_lock(&conflicting, PINNED),
                Err(WatchError::Provenance { found, .. })
                    if found == [(String::from("base-common-chains 0.0.0"), String::from(OTHER))]
            ),
            "an SSH-form entry on another commit is caught"
        );
        assert!(
            matches!(
                anvil_lock(&format!("version = 4\n{registry}"), PINNED),
                Err(WatchError::NoBasePackage)
            ),
            "a lock without base/base proves nothing"
        );
        assert!(
            matches!(anvil_lock(&clean, "1111111"), Err(WatchError::Commit(_))),
            "the commit argument is a full id"
        );
        assert!(
            matches!(
                anvil_lock("[[package", PINNED),
                Err(WatchError::Lock { .. })
            ),
            "invalid TOML is an error"
        );
    }

    #[test]
    fn base_watch_is_what_the_upgrade_watch_runs() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let watch = std::fs::read_to_string(root.join(".github/workflows/base-upgrade-watch.yml"))
            .expect("read base-upgrade-watch.yml");
        for call in [
            "cargo run -q --locked -p xtask -- base-watch pins",
            "cargo run -q --locked -p xtask -- base-watch schedule",
            "cargo run -q --locked -p xtask -- base-watch anvil-lock",
        ] {
            assert!(watch.contains(call), "the workflow must run `{call}`");
        }
        for text_parser in ["sed -", "awk '", "grep -o"] {
            assert!(
                !watch.contains(text_parser),
                "the workflow parses with xtask, not `{text_parser}`"
            );
        }
    }
}
