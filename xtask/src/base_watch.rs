//! `xtask base-watch`: the parsing behind `.github/workflows/base-upgrade-watch.yml` (design
//! §5.9, "Upgrades the pin does not know").
//!
//! The daily workflow fetches files from GitHub with `gh api` and hands them to these
//! subcommands, so every rule it applies is Rust with unit tests rather than `sed`, `awk` and
//! `grep`:
//!
//! - `pins`: prints `base_node_commit=<sha>` and `source_commit=<sha>` (for `$GITHUB_OUTPUT`),
//!   read from `scripts/base-anvil/install.sh` with `check-base-rev`'s parser, which follows Bash's
//!   word rule.
//! - `schedule <pinned config.rs> <released config.rs> <pinned upgrade.rs> <released
//!   upgrade.rs>`: compares what `ChainUpgrades::mainnet()` is built from at the two commits and
//!   prints `same`, or `drift` and one `- item: value` / `+ item: value` line per difference:
//!   - every field of `const MAINNET: ChainConfig`. A `*_timestamp` or `*_block` field is
//!     resolved to its value (integer literals, `Some(…)`, `None`, and constants of the same
//!     file, followed through), and one it cannot evaluate is an error, so a schedule the watch
//!     cannot read fails the job instead of passing as unchanged. Any other field is compared by
//!     value when it evaluates, else by its tokens and those of the constants it names; a new
//!     field shows as drift;
//!   - the tokens (doc comments aside) of `ChainConfig::upgrade_config` and
//!     `ChainConfig::mainnet` in `config.rs`, and of `BaseUpgradeExt`'s `mainnet`, `forks_for`
//!     and `from_timestamp` in `upgrade.rs`, which map those fields onto the upgrade ladder. A
//!     missing function is an error.
//! - `anvil-lock <Cargo.lock> <commit> <Cargo.toml> [<Cargo config>…]`: base-anvil's build must
//!   take the pinned tree from `base/base` at `<commit>` (`BASE_NODE_COMMIT`). The names of the
//!   tree's packages come from Cargo's checkout of that commit for this workspace (the one
//!   `check-base-rev` verifies). Every lock entry under one of those names, and every entry under
//!   any `base/base` URL spelling, must be locked from `base/base` with `rev = <commit>` and
//!   resolved to it, with no `replace`; `base-common-precompiles` must be among them. Its root
//!   `Cargo.toml` and Cargo config files must not `[patch]` or `[replace]` the tree, replace the
//!   `base/base` source, set `paths` or `include` other files.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::{Attribute, Expr, ImplItem, Item, Lit, Member, TraitItem, Type};
use toml::{Table, Value};

use crate::base_rev::{
    BaseSource, CommitId, INSTALL_SCRIPT, NODE_COMMIT_VAR, PinError, overrides_in, pin_assignment,
    pinned_checkout,
};

/// The shell variable in `install.sh` that names the base-anvil source commit.
const SOURCE_COMMIT_VAR: &str = "SOURCE_COMMIT";

/// The `ChainConfig` constant holding Base mainnet's schedule.
const MAINNET_CONST: &str = "MAINNET";

/// How deep a chain of constants may go before it counts as a cycle.
const MAX_CONST_DEPTH: usize = 16;

/// The `ChainConfig` methods in `config.rs` that turn `MAINNET` into the upgrade ladder.
const CONFIG_FUNCTIONS: [&str; 2] = ["upgrade_config", "mainnet"];

/// The `BaseUpgradeExt` functions in `upgrade.rs` that build and read the upgrade ladder: the
/// trait's default `mainnet` and the implementation's `forks_for` and `from_timestamp`.
const LADDER_TRAIT: &str = "BaseUpgradeExt";
const LADDER_TRAIT_FUNCTIONS: [&str; 1] = ["mainnet"];
const LADDER_IMPL_FUNCTIONS: [&str; 2] = ["forks_for", "from_timestamp"];

/// The package base-anvil compiles Base's precompiles from; its build must contain it.
const PRECOMPILES_PACKAGE: &str = "base-common-precompiles";

const USAGE: &str = "usage: xtask base-watch <pins | schedule <pinned config.rs> <released config.rs> <pinned upgrade.rs> <released upgrade.rs> | anvil-lock <Cargo.lock> <commit> <Cargo.toml> [<Cargo config>...]>";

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

/// One compared item: a resolved schedule value, or tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    /// A `MAINNET` field resolved to its value.
    Value(Activation),
    /// A field that does not evaluate, or a function: its tokens.
    Tokens(String),
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(value) => value.fmt(f),
            Self::Tokens(tokens) => f.write_str(tokens),
        }
    }
}

/// What Base mainnet's schedule is built from, in file order: `MAINNET`'s fields, then the
/// functions (`fn <name>`).
type Schedule = Vec<(String, Entry)>;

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
    /// A function the schedule is built with is not where the watch looks for it.
    NoFunction {
        file: String,
        function: String,
    },
    /// The commit argument is not a full commit id.
    Commit(String),
    /// The commit argument is not the commit of this workspace's pinned checkout.
    NotTheCheckout {
        commit: String,
        checkout: String,
    },
    /// This workspace's checkout of the pinned commit could not be read or verified.
    Checkout(String),
    /// base-anvil's lockfile, manifest or Cargo config is not valid TOML.
    Toml {
        file: String,
        reason: String,
    },
    /// base-anvil's lock resolves no package of the pinned tree.
    NoBasePackage,
    /// base-anvil's build takes the pinned tree from somewhere else.
    Provenance {
        commit: String,
        found: Vec<String>,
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
            Self::NoFunction { file, function } => write!(
                f,
                "{file} has no `{function}`, which builds Base's upgrade ladder; update xtask \
                 base-watch for the new layout"
            ),
            Self::Commit(raw) => write!(f, "`{raw}` is not a full lowercase commit id"),
            Self::NotTheCheckout { commit, checkout } => write!(
                f,
                "the watch compares base-anvil with BASE_NODE_COMMIT {checkout}, the commit \
                 Cargo checks out for this workspace, not {commit}"
            ),
            Self::Checkout(reason) => write!(
                f,
                "cannot read the package names of the pinned base/base tree: {reason}"
            ),
            Self::Toml { file, reason } => write!(f, "{file} is not valid TOML: {reason}"),
            Self::NoBasePackage => f.write_str(
                "base-anvil's Cargo.lock resolves no package of the pinned base/base tree, so it \
                 shows no provenance",
            ),
            Self::Provenance { commit, found } => {
                write!(
                    f,
                    "base-anvil does not take the pinned base/base tree from BASE_NODE_COMMIT \
                     {commit}:"
                )?;
                for entry in found {
                    write!(f, "\n  - {entry}")?;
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
        [command, pinned, released, pinned_ladder, released_ladder] if command == "schedule" => {
            let (pinned_cfg, pinned_upg, released_cfg, released_upg) =
                std::thread::scope(|scope| {
                    let pinned_ladder_job = scope.spawn(|| {
                        let src = read(Path::new(pinned_ladder), pinned_ladder)?;
                        ladder_functions(pinned_ladder, &src)
                    });
                    let released_config_job = scope.spawn(|| {
                        let src = read(Path::new(released), released)?;
                        mainnet_schedule(released, &src)
                    });
                    let released_ladder_job = scope.spawn(|| {
                        let src = read(Path::new(released_ladder), released_ladder)?;
                        ladder_functions(released_ladder, &src)
                    });
                    let pinned_cfg = read(Path::new(pinned), pinned)
                        .and_then(|src| mainnet_schedule(pinned, &src));
                    let pinned_upg = pinned_ladder_job.join().unwrap_or_else(|_| {
                        Err(WatchError::Parse {
                            file: pinned_ladder.clone(),
                            reason: String::from("schedule worker thread panicked"),
                        })
                    });
                    let released_cfg = released_config_job.join().unwrap_or_else(|_| {
                        Err(WatchError::Parse {
                            file: released.clone(),
                            reason: String::from("schedule worker thread panicked"),
                        })
                    });
                    let released_upg = released_ladder_job.join().unwrap_or_else(|_| {
                        Err(WatchError::Parse {
                            file: released_ladder.clone(),
                            reason: String::from("schedule worker thread panicked"),
                        })
                    });
                    (pinned_cfg, pinned_upg, released_cfg, released_upg)
                });
            let mut pinned_schedule = pinned_cfg?;
            pinned_schedule.extend(pinned_upg?);
            let mut released_schedule = released_cfg?;
            released_schedule.extend(released_upg?);
            Ok(compare(&pinned_schedule, &released_schedule))
        }
        [command, lock, commit, manifest, configs @ ..] if command == "anvil-lock" => {
            let commit =
                CommitId::parse(commit).ok_or_else(|| WatchError::Commit(String::from(commit)))?;
            let (checkout, names) =
                pinned_checkout(workspace_root).map_err(WatchError::Checkout)?;
            if commit.to_string() != checkout {
                return Err(WatchError::NotTheCheckout {
                    commit: commit.to_string(),
                    checkout,
                });
            }
            let files = AnvilBuild {
                lock: read(Path::new(lock), lock)?,
                manifest: (manifest.clone(), read(Path::new(manifest), manifest)?),
                configs: configs
                    .iter()
                    .map(|config| Ok((config.clone(), read(Path::new(config), config)?)))
                    .collect::<Result<_, WatchError>>()?,
            };
            anvil_provenance(&files, commit, &names)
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

fn parse_rust(file: &str, source: &str) -> Result<syn::File, WatchError> {
    syn::parse_file(source).map_err(|err| WatchError::Parse {
        file: String::from(file),
        reason: err.to_string(),
    })
}

/// Base mainnet's schedule in the `config.rs` text `source` (named `file` in errors): every
/// `MAINNET` field, then the [`CONFIG_FUNCTIONS`] of `impl ChainConfig`.
fn mainnet_schedule(file: &str, source: &str) -> Result<Schedule, WatchError> {
    let parsed = parse_rust(file, source)?;
    let mut consts: BTreeMap<String, &Expr> = BTreeMap::new();
    for item in &parsed.items {
        if let Item::Const(c) = item {
            let name = c.ident.to_string();
            if consts.insert(name.clone(), c.expr.as_ref()).is_some() {
                return Err(WatchError::Unsupported {
                    file: String::from(file),
                    field: name,
                    kind: "duplicate `const` definition (e.g. conditional `#[cfg]` pair)",
                });
            }
        }
    }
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
    let mut activations = 0_usize;
    for field in &mainnet.fields {
        let Member::Named(name) = &field.member else {
            return Err(WatchError::Unsupported {
                file: String::from(file),
                field: field.member.to_token_stream().to_string(),
                kind: "an unnamed field",
            });
        };
        let name = name.to_string();
        let entry = if name.ends_with("_timestamp") || name.ends_with("_block") {
            activations = activations.saturating_add(1);
            Entry::Value(evaluator.eval(&name, &field.expr, 0)?)
        } else {
            match evaluator.eval(&name, &field.expr, 0) {
                Ok(val) => Entry::Value(val),
                Err(_) => Entry::Tokens(evaluator.tokens_with_consts(&name, &field.expr)?),
            }
        };
        schedule.push((name, entry));
    }
    if activations == 0 {
        return Err(no_schedule());
    }
    for function in CONFIG_FUNCTIONS {
        let mut matches: Vec<String> = Vec::new();
        for item in &parsed.items {
            if let Item::Impl(block) = item
                && block.trait_.is_none()
                && names_type(&block.self_ty, "ChainConfig")
            {
                matches.extend(impl_functions(&block.items, function));
            }
        }
        if matches.len() > 1 {
            return Err(WatchError::Unsupported {
                file: String::from(file),
                field: format!("ChainConfig::{function}"),
                kind: "duplicate method definition across impl blocks",
            });
        }
        schedule.push(function_entry(
            file,
            &format!("ChainConfig::{function}"),
            matches.into_iter().next(),
        )?);
    }
    Ok(schedule)
}

/// The [`LADDER_TRAIT_FUNCTIONS`] and [`LADDER_IMPL_FUNCTIONS`] of `BaseUpgradeExt` in the
/// `upgrade.rs` text `source` (named `file` in errors).
fn ladder_functions(file: &str, source: &str) -> Result<Schedule, WatchError> {
    let parsed = parse_rust(file, source)?;
    let mut functions = Schedule::new();
    for function in LADDER_TRAIT_FUNCTIONS {
        let mut matches: Vec<String> = Vec::new();
        for item in &parsed.items {
            if let Item::Trait(definition) = item
                && definition.ident == LADDER_TRAIT
            {
                for t_item in &definition.items {
                    if let TraitItem::Fn(method) = t_item
                        && method.sig.ident == function
                    {
                        let mut method = method.clone();
                        method.attrs.retain(not_doc);
                        matches.push(method.to_token_stream().to_string());
                    }
                }
            }
        }
        if matches.len() > 1 {
            return Err(WatchError::Unsupported {
                file: String::from(file),
                field: format!("{LADDER_TRAIT}::{function}"),
                kind: "duplicate trait method definition",
            });
        }
        functions.push(function_entry(
            file,
            &format!("{LADDER_TRAIT}::{function}"),
            matches.into_iter().next(),
        )?);
    }
    for function in LADDER_IMPL_FUNCTIONS {
        let mut matches: Vec<String> = Vec::new();
        for item in &parsed.items {
            if let Item::Impl(block) = item
                && block.trait_.as_ref().is_some_and(|(_, path, _)| {
                    path.segments
                        .last()
                        .is_some_and(|last| last.ident == LADDER_TRAIT)
                })
                && names_type(&block.self_ty, "BaseUpgrade")
            {
                matches.extend(impl_functions(&block.items, function));
            }
        }
        if matches.len() > 1 {
            return Err(WatchError::Unsupported {
                file: String::from(file),
                field: format!("BaseUpgrade::{function}"),
                kind: "duplicate impl method definition",
            });
        }
        functions.push(function_entry(
            file,
            &format!("BaseUpgrade::{function}"),
            matches.into_iter().next(),
        )?);
    }
    Ok(functions)
}

/// Whether `ty` is the path type `name` (any module prefix).
fn names_type(ty: &Type, name: &str) -> bool {
    matches!(ty, Type::Path(path) if path.path.segments.last().is_some_and(|last| last.ident == name))
}

/// All token definitions of `function` in an impl block, without doc comments.
fn impl_functions(items: &[ImplItem], function: &str) -> Vec<String> {
    items
        .iter()
        .filter_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == function => {
                let mut method = method.clone();
                method.attrs.retain(not_doc);
                Some(method.to_token_stream().to_string())
            }
            _ => None,
        })
        .collect()
}

/// Whether `attr` is anything but a doc comment (`///` or `#[doc = …]`).
fn not_doc(attr: &Attribute) -> bool {
    !attr.path().is_ident("doc")
}

/// `fn <name>` and its tokens, or [`WatchError::NoFunction`].
fn function_entry(
    file: &str,
    name: &str,
    tokens: Option<String>,
) -> Result<(String, Entry), WatchError> {
    tokens
        .map(|tokens| (format!("fn {name}"), Entry::Tokens(tokens)))
        .ok_or_else(|| WatchError::NoFunction {
            file: String::from(file),
            function: format!("fn {name}"),
        })
}

/// Evaluates schedule field expressions against the constants of one file.
struct Evaluator<'a> {
    file: &'a str,
    consts: &'a BTreeMap<String, &'a Expr>,
}

impl Evaluator<'_> {
    /// The tokens of `expr`, followed by ` where NAME = <tokens>` for every constant of the file
    /// it names (followed through, each once), so a change behind a name still shows. Fails closed
    /// with [`WatchError::ConstCycle`] if more than [`MAX_CONST_DEPTH`] referenced constants are
    /// encountered instead of silently truncating.
    fn tokens_with_consts(&self, field: &str, expr: &Expr) -> Result<String, WatchError> {
        let mut text = expr.to_token_stream().to_string();
        let mut named = Vec::new();
        let mut pending = vec![expr.to_token_stream()];
        while let Some(stream) = pending.pop() {
            for ident in idents(stream) {
                if named.contains(&ident) {
                    continue;
                }
                if let Some(value) = self.consts.get(&ident) {
                    if named.len() >= MAX_CONST_DEPTH {
                        return Err(WatchError::ConstCycle {
                            file: String::from(self.file),
                            field: String::from(field),
                        });
                    }
                    pending.push(value.to_token_stream());
                    named.push(ident);
                }
            }
        }
        for name in named {
            if let Some(value) = self.consts.get(&name) {
                text.push_str(" where ");
                text.push_str(&name);
                text.push_str(" = ");
                text.push_str(&value.to_token_stream().to_string());
            }
        }
        Ok(text)
    }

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

/// Every identifier in `stream`, in order, groups included.
fn idents(stream: TokenStream) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![stream];
    while let Some(stream) = pending.pop() {
        for tree in stream {
            match tree {
                TokenTree::Ident(ident) => found.push(ident.to_string()),
                TokenTree::Group(group) => pending.push(group.stream()),
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }
    found
}

/// `same`, or `drift` and the items whose values differ.
fn compare(pinned: &Schedule, released: &Schedule) -> String {
    let pinned_values: BTreeMap<&str, &Entry> = pinned
        .iter()
        .map(|(field, value)| (field.as_str(), value))
        .collect();
    let released_values: BTreeMap<&str, &Entry> = released
        .iter()
        .map(|(field, value)| (field.as_str(), value))
        .collect();
    let mut lines = Vec::new();
    for (field, value) in pinned {
        match released_values.get(field.as_str()) {
            Some(released) if *released == value => {}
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

/// The files of base-anvil's build the watch fetched at `SOURCE_COMMIT`.
struct AnvilBuild {
    lock: String,
    /// (file name, text) of the root `Cargo.toml`.
    manifest: (String, String),
    /// (file name, text) of each `.cargo/config{,.toml}` it has.
    configs: Vec<(String, String)>,
}

fn parse_toml(file: &str, text: &str) -> Result<Table, WatchError> {
    toml::from_str(text).map_err(|err| WatchError::Toml {
        file: String::from(file),
        reason: err.to_string(),
    })
}

/// Zero-copy slice view of one `[[package]]` entry scanned from a canonical `Cargo.lock`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LockPackageRef<'a> {
    name: Option<&'a str>,
    version: Option<&'a str>,
    source: Option<&'a str>,
    replace: Option<&'a str>,
}

const SEEN_NAME: u8 = 1 << 0;
const SEEN_VERSION: u8 = 1 << 1;
const SEEN_SOURCE: u8 = 1 << 2;
const SEEN_CHECKSUM: u8 = 1 << 3;
const SEEN_REPLACE: u8 = 1 << 4;
const SEEN_DEPS: u8 = 1 << 5;

/// Lookup table of bytes that terminate or reject a plain single-line TOML basic string:
/// closing `"`, escape `\`, forbidden control bytes (`< 0x20` except `\t`), and `0x7F`.
#[expect(
    clippy::indexing_slicing,
    reason = "256-entry const LUT populated strictly within 0..256"
)]
const fn build_plain_str_stop() -> [bool; 256] {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 32 {
        if b != 9 {
            table[b] = true;
        }
        b += 1;
    }
    table[34] = true; // `"`
    table[92] = true; // `\`
    table[127] = true; // DEL
    table
}

const PLAIN_STR_STOP: [bool; 256] = build_plain_str_stop();

/// True when `bytes` contain no TOML-forbidden ASCII control byte (`0x00..=0x08`, `0x0B..=0x1F`,
/// or `0x7F`; horizontal tab `0x09` is permitted).
fn has_only_valid_toml_line_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7F))
}

fn trim_toml_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// True when `rest` is empty or starts with `#` (with valid TOML comment bytes) after optional
/// spaces/tabs.
fn is_toml_trailing_ws_or_comment(rest: &str) -> bool {
    let trimmed = trim_toml_ws(rest);
    trimmed.is_empty()
        || (trimmed.starts_with('#') && has_only_valid_toml_line_bytes(trimmed.as_bytes()))
}

/// Parses a plain single-line TOML basic string `"..."` containing no backslash escapes, returning
/// `(inner_str, rest_after_closing_quote)`. Returns `None` on multiline `"""`, escapes, unclosed
/// quotes, or forbidden control bytes so callers fall back to `toml::from_str`.
fn parse_plain_basic_string(raw: &str) -> Option<(&str, &str)> {
    let body = raw.strip_prefix('"')?;
    if body.starts_with("\"\"") {
        return None;
    }
    let bytes = body.as_bytes();
    let idx = bytes
        .iter()
        .position(|&b| PLAIN_STR_STOP.get(usize::from(b)).copied().unwrap_or(true))?;
    if *bytes.get(idx)? != b'"' {
        return None;
    }
    let inner = body.get(..idx)?;
    let rest = body.get(idx.saturating_add(1)..)?;
    Some((inner, rest))
}

/// Advances the `dependencies = [ ... ]` line state machine by one trimmed non-empty line.
/// Returns `Some(())` on valid canonical syntax, or `None` to trigger `toml::from_str` fallback.
fn scan_deps_line(trimmed: &str, in_deps: &mut bool, expect_dep_close: &mut bool) -> Option<()> {
    if let Some(after_close) = trimmed.strip_prefix(']') {
        if !is_toml_trailing_ws_or_comment(after_close) {
            return None;
        }
        *in_deps = false;
        *expect_dep_close = false;
        return Some(());
    }
    if *expect_dep_close {
        return None;
    }
    let (_, after_str) = parse_plain_basic_string(trimmed)?;
    let after_ws = trim_toml_ws(after_str);
    if let Some(after_comma) = after_ws.strip_prefix(',') {
        is_toml_trailing_ws_or_comment(after_comma).then_some(())
    } else if let Some(after_close) = after_ws.strip_prefix(']') {
        if !is_toml_trailing_ws_or_comment(after_close) {
            return None;
        }
        *in_deps = false;
        *expect_dep_close = false;
        Some(())
    } else if is_toml_trailing_ws_or_comment(after_ws) {
        *expect_dep_close = true;
        Some(())
    } else {
        None
    }
}

/// Validates a canonical `version = <uint>` top-level Cargo.lock line.
fn is_valid_lockfile_version(val: &str) -> bool {
    let num_end = val
        .as_bytes()
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(val.len());
    let Some(digits) = val.get(..num_end) else {
        return false;
    };
    let Some(rest) = val.get(num_end..) else {
        return false;
    };
    !digits.is_empty()
        && (digits.len() == 1 || !digits.starts_with('0'))
        && digits.parse::<i64>().is_ok()
        && is_toml_trailing_ws_or_comment(rest)
}

/// Strips a trailing LF or CRLF from one `split_inclusive('\n')` segment when the file contains
/// `\r`, rejecting any standalone `\r` (mid-line or at EOF without a following `\n`) so
/// `toml::from_str` handles the malformed input.
fn strip_toml_eol_cr(raw_line: &str) -> Option<&str> {
    let stripped = raw_line.strip_suffix('\n').map_or(raw_line, |without_lf| {
        without_lf.strip_suffix('\r').unwrap_or(without_lf)
    });
    (!stripped.as_bytes().contains(&b'\r')).then_some(stripped)
}

/// Strict single-pass zero-copy scanner for canonical Cargo-emitted `Cargo.lock` files.
///
/// Accepts ONLY a provably valid canonical subset of TOML (`version = <uint>`, `[[package]]`
/// entries with plain double-quoted `name`/`version`/`source`/`checksum`/`replace` strings and
/// `dependencies = [ "..." ]` arrays, plus `#` comments). Any duplicate key, escape sequence,
/// literal/multiline string, inline table, `[metadata]`/`[patch]` section, BOM, control byte, or
/// syntax error returns `None`, transparently falling back to full `toml::from_str::<Table>`.
fn try_scan_canonical_lockfile(text: &str) -> Option<Vec<LockPackageRef<'_>>> {
    if text.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) {
        return None;
    }
    let mut packages: Vec<LockPackageRef<'_>> = Vec::with_capacity(text.len() / 220);
    let mut in_package = false;
    let mut in_deps = false;
    let mut expect_dep_close = false;
    let mut seen_top_version = false;
    let mut seen_mask: u8 = 0;

    let has_cr = text.as_bytes().contains(&b'\r');
    for raw_line in text.split_inclusive('\n') {
        let line = if has_cr {
            strip_toml_eol_cr(raw_line)?
        } else {
            raw_line.strip_suffix('\n').unwrap_or(raw_line)
        };
        let trimmed = trim_toml_ws(line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if !has_only_valid_toml_line_bytes(trimmed.as_bytes()) {
                return None;
            }
            continue;
        }
        if in_deps {
            scan_deps_line(trimmed, &mut in_deps, &mut expect_dep_close)?;
            continue;
        }
        if let Some(after_hdr) = trimmed.strip_prefix("[[package]]") {
            if !is_toml_trailing_ws_or_comment(after_hdr) {
                return None;
            }
            packages.push(LockPackageRef::default());
            in_package = true;
            seen_mask = 0;
            continue;
        }

        let (raw_key, raw_val) = trimmed.split_once('=')?;
        let key = trim_toml_ws(raw_key);
        let val = trim_toml_ws(raw_val);

        if !in_package {
            if key != "version" || seen_top_version || !is_valid_lockfile_version(val) {
                return None;
            }
            seen_top_version = true;
            continue;
        }

        let pkg = packages.last_mut()?;
        match key {
            "name" | "version" | "source" | "checksum" | "replace" => {
                let bit = match key {
                    "name" => SEEN_NAME,
                    "version" => SEEN_VERSION,
                    "source" => SEEN_SOURCE,
                    "checksum" => SEEN_CHECKSUM,
                    _ => SEEN_REPLACE,
                };
                if (seen_mask & bit) != 0 {
                    return None;
                }
                seen_mask |= bit;
                let (s, rest) = parse_plain_basic_string(val)?;
                if !is_toml_trailing_ws_or_comment(rest) {
                    return None;
                }
                match key {
                    "name" => pkg.name = Some(s),
                    "version" => pkg.version = Some(s),
                    "source" => pkg.source = Some(s),
                    "replace" => pkg.replace = Some(s),
                    _ => {}
                }
            }
            "dependencies" => {
                if (seen_mask & SEEN_DEPS) != 0 {
                    return None;
                }
                seen_mask |= SEEN_DEPS;
                let after_open = trim_toml_ws(val.strip_prefix('[')?);
                if let Some(after_close) = after_open.strip_prefix(']') {
                    if !is_toml_trailing_ws_or_comment(after_close) {
                        return None;
                    }
                } else if is_toml_trailing_ws_or_comment(after_open) {
                    in_deps = true;
                    expect_dep_close = false;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }

    (!in_deps).then_some(packages)
}

fn inspect_lock_package(
    pkg: LockPackageRef<'_>,
    commit: CommitId<'_>,
    pinned_canonical: &str,
    pinned_dot_git: &str,
    names: &BTreeSet<String>,
    tree: &mut BTreeSet<String>,
    found: &mut Vec<String>,
) {
    let Some(name) = pkg.name else {
        return;
    };
    let source = pkg.source;
    let in_tree = names.contains(name);
    let exact_pinned = source.is_some_and(|s| s == pinned_canonical || s == pinned_dot_git);
    if !exact_pinned {
        let base = source.and_then(BaseSource::parse);
        if base.is_none() && !in_tree {
            return;
        }
        let version = pkg.version.unwrap_or("?");
        match base {
            Some(base) if base.pins(commit) => {}
            Some(base) => found.push(format!(
                "{name} {version}: locked from `{}` (resolved {}), not `rev = {commit}`",
                source.unwrap_or_default(),
                base.resolved().unwrap_or("to no commit")
            )),
            None => found.push(format!(
                "{name} {version}: a package of the pinned tree locked from `{}`, not from base/base",
                source.unwrap_or("no source (a path package)")
            )),
        }
    }
    if let Some(replace) = pkg.replace {
        let version = pkg.version.unwrap_or("?");
        found.push(format!(
            "{name} {version}: replaced by `{replace}` ([replace])"
        ));
    }
    if in_tree {
        tree.insert(String::from(name));
    }
}

/// Checks that base-anvil's build takes the pinned tree (the packages `names`) from `base/base`
/// at `commit` and nowhere else.
fn anvil_provenance(
    build: &AnvilBuild,
    commit: CommitId<'_>,
    names: &BTreeSet<String>,
) -> Result<String, WatchError> {
    let mut found = Vec::new();
    let mut tree = BTreeSet::new();
    let pinned_canonical = format!("git+https://github.com/base/base?rev={commit}#{commit}");
    let pinned_dot_git = format!("git+https://github.com/base/base.git?rev={commit}#{commit}");
    if let Some(packages) = try_scan_canonical_lockfile(&build.lock) {
        for pkg in packages {
            inspect_lock_package(
                pkg,
                commit,
                &pinned_canonical,
                &pinned_dot_git,
                names,
                &mut tree,
                &mut found,
            );
        }
    } else {
        let lock = parse_toml("base-anvil's Cargo.lock", &build.lock)?;
        let packages = lock.get("package").and_then(Value::as_array).into_iter();
        for package in packages.flatten().filter_map(Value::as_table) {
            let field = |key| package.get(key).and_then(Value::as_str);
            inspect_lock_package(
                LockPackageRef {
                    name: field("name"),
                    version: field("version"),
                    source: field("source"),
                    replace: field("replace"),
                },
                commit,
                &pinned_canonical,
                &pinned_dot_git,
                names,
                &mut tree,
                &mut found,
            );
        }
    }
    if tree.is_empty() {
        return Err(WatchError::NoBasePackage);
    }
    if !tree.contains(PRECOMPILES_PACKAGE) {
        found.push(format!(
            "{PRECOMPILES_PACKAGE}: not in the lock, so the build shows no precompiles from \
             base/base"
        ));
    }
    let (manifest_file, manifest) = &build.manifest;
    let parsed_manifest = parse_toml(manifest_file, manifest)?;
    found.extend(overrides_in(manifest_file, &parsed_manifest, names));
    found.extend(crate::base_rev::manifest_substitutes_and_pins(
        manifest_file,
        &parsed_manifest,
        commit,
        names,
    ));
    for (file, text) in &build.configs {
        found.extend(overrides_in(file, &parse_toml(file, text)?, names));
    }
    if found.is_empty() {
        Ok(format!(
            "base/base-anvil's Cargo.lock takes {} packages of the pinned base/base tree \
             ({PRECOMPILES_PACKAGE} among them) from base/base at {commit}, and its Cargo.toml \
             and {} Cargo config file(s) replace none of them",
            tree.len(),
            build.configs.len()
        ))
    } else {
        Err(WatchError::Provenance {
            commit: commit.to_string(),
            found,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{
        Activation, AnvilBuild, Entry, WatchError, anvil_provenance, compare, dispatch,
        ladder_functions, mainnet_schedule, pins,
    };
    use crate::base_rev::CommitId;
    use crate::base_rev::{NODE_COMMIT_VAR, PinError};

    const PINNED: &str = "1111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222";

    /// The `impl ChainConfig` of base's `config.rs`: `mainnet` and `upgrade_config` (shortened).
    const CONFIG_IMPL: &str = "impl ChainConfig {\n\
         /// Base mainnet.\n\
         pub const fn mainnet() -> &'static Self { &MAINNET }\n\
         /// The upgrade activation timestamps.\n\
         pub const fn upgrade_config(&self) -> UpgradeConfig {\n\
             UpgradeConfig {\n\
                 regolith_time: Some(self.regolith_timestamp),\n\
                 base: BaseUpgradeConfig {\n\
                     denim: self.denim_timestamp,\n\
                     everest: self.everest_timestamp,\n\
                     // Zenith is a genesis-only testing gate.\n\
                     zenith: None,\n\
                 },\n\
             }\n\
         }\n\
     }\n";

    /// The shape of base's `crates/common/chains/src/config.rs`: helper constants, other
    /// `ChainConfig`s, the mainnet schedule with literals, `Some`, `None` and a macro, and the
    /// `impl ChainConfig` ([`CONFIG_IMPL`]).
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
             }};\n\
             {CONFIG_IMPL}"
        )
    }

    /// The shape of base's `crates/common/chains/src/upgrade.rs` (shortened), with
    /// `forks_for`'s body `ladder`.
    fn upgrade_rs(ladder: &str) -> String {
        format!(
            "pub trait BaseUpgradeExt: Sized {{\n\
                 fn forks_for(cfg: &ChainConfig) -> [(BaseUpgrade, ForkCondition); 14];\n\
                 /// Base mainnet list of execution upgrades.\n\
                 fn mainnet() -> [(BaseUpgrade, ForkCondition); 14] {{ Self::forks_for(ChainConfig::mainnet()) }}\n\
                 fn from_timestamp(chain_spec: impl Upgrades, timestamp: u64) -> BaseUpgrade;\n\
             }}\n\
             impl BaseUpgradeExt for BaseUpgrade {{\n\
                 fn forks_for(cfg: &ChainConfig) -> [(BaseUpgrade, ForkCondition); 14] {{ {ladder} }}\n\
                 fn from_timestamp(chain_spec: impl Upgrades, timestamp: u64) -> BaseUpgrade {{\n\
                     if chain_spec.is_denim_active_at_timestamp(timestamp) {{ Self::Denim }} else {{ Self::Bedrock }}\n\
                 }}\n\
             }}\n\
             #[cfg(test)]\n\
             mod tests {{}}\n"
        )
    }

    /// The `forks_for` body of [`upgrade_rs`] at the pin (shortened).
    const LADDER: &str = "let denim = cfg.denim_timestamp.map_or(ForkCondition::Never, ForkCondition::Timestamp); \
         let everest = cfg.everest_timestamp.map_or(ForkCondition::Never, ForkCondition::Timestamp); \
         [(Self::Denim, denim), (Self::Everest, everest)]";

    fn schedule_of(text: &str) -> Vec<(String, Entry)> {
        mainnet_schedule("config.rs", text).expect("a readable schedule")
    }

    /// The `MAINNET` activation fields of a schedule, as values.
    fn activations(schedule: &[(String, Entry)]) -> Vec<(String, Activation)> {
        schedule
            .iter()
            .filter_map(|(field, entry)| match entry {
                Entry::Value(value)
                    if field.ends_with("_timestamp") || field.ends_with("_block") =>
                {
                    Some((field.clone(), *value))
                }
                _ => None,
            })
            .collect()
    }

    /// Both files of one side, as `xtask base-watch schedule` reads them.
    fn side(config: &str, upgrade: &str) -> Vec<(String, Entry)> {
        let mut schedule = schedule_of(config);
        schedule.extend(ladder_functions("upgrade.rs", upgrade).expect("readable ladder"));
        schedule
    }

    #[test]
    fn base_watch_reads_the_mainnet_schedule() {
        let schedule = activations(&schedule_of(&config_rs("Some(1_793_901_600)", "")));
        let expected = [
            ("bedrock_block", Activation::Value(0)),
            ("regolith_timestamp", Activation::Value(1_686_789_347)),
            ("pectra_blob_schedule_timestamp", Activation::Unscheduled),
            ("cobalt_timestamp", Activation::Scheduled(1_790_791_200)),
            ("denim_timestamp", Activation::Scheduled(1_793_901_600)),
            ("everest_timestamp", Activation::Unscheduled),
        ]
        .map(|(field, value)| (String::from(field), value));
        assert_eq!(schedule, expected, "MAINNET's schedule fields, in order");
        let fields: Vec<String> = schedule_of(&config_rs("Some(1_793_901_600)", ""))
            .into_iter()
            .map(|(field, _)| field)
            .collect();
        assert_eq!(
            fields,
            [
                "chain_id",
                "block_time",
                "bedrock_block",
                "regolith_timestamp",
                "pectra_blob_schedule_timestamp",
                "cobalt_timestamp",
                "denim_timestamp",
                "everest_timestamp",
                "genesis_l1_hash",
                "fn ChainConfig::upgrade_config",
                "fn ChainConfig::mainnet",
            ],
            "every MAINNET field, then the functions that map them"
        );
    }

    #[test]
    fn base_watch_sees_every_mainnet_field_and_the_ladder_functions() {
        // The PR-03 bypass review's schedule probes, which the field-name filter called `same`.
        let pinned = side(&config_rs("Some(1_793_901_600)", ""), &upgrade_rs(LADDER));
        let drift = |config: String, upgrade: String| compare(&pinned, &side(&config, &upgrade));

        let new_field = config_rs("Some(1_793_901_600)", "").replace(
            "everest_timestamp: None,",
            "everest_timestamp: None,\nfusaka_activation: Some(1_800_000_000),",
        );
        assert_eq!(
            drift(new_field, upgrade_rs(LADDER)),
            "drift\n+ fusaka_activation: Some(1800000000)",
            "a field without a schedule-like name"
        );

        for (edit, what) in [
            ("zenith: None,", "zenith: Some(1_800_000_000),"),
            (
                "everest: self.everest_timestamp,",
                "everest: self.denim_timestamp,",
            ),
        ] {
            let config = config_rs("Some(1_793_901_600)", "").replace(edit, what);
            let result = drift(config, upgrade_rs(LADDER));
            assert!(
                result.starts_with("drift\n- fn ChainConfig::upgrade_config: ")
                    && result.contains("\n+ fn ChainConfig::upgrade_config: "),
                "{what}: {result}"
            );
        }

        let remapped = LADDER.replace("cfg.everest_timestamp.map_or", "cfg.denim_timestamp.map_or");
        let result = drift(config_rs("Some(1_793_901_600)", ""), upgrade_rs(&remapped));
        assert!(
            result.starts_with("drift\n- fn BaseUpgrade::forks_for: "),
            "a remapped ladder entry: {result}"
        );

        let reworded = config_rs("Some(1_793_901_600)", "")
            .replace("/// The upgrade activation timestamps.", "/// Activations.")
            .replace("// Zenith is a genesis-only testing gate.", "");
        assert_eq!(
            drift(reworded, upgrade_rs(LADDER)),
            "same",
            "comments and doc comments are not drift"
        );

        let hashed = |hash: &str| {
            config_rs("Some(1_793_901_600)", &format!("const GENESIS: B256 = b256!(\"{hash}\");"))
                .replace(
                    "genesis_l1_hash: b256!(\"5c13d307623a926cd31415036c8b7fa14572f9dac64528e857a470511fc30771\")",
                    "genesis_l1_hash: GENESIS",
                )
        };
        assert!(
            compare(&schedule_of(&hashed("aa")), &schedule_of(&hashed("bb")))
                .starts_with("drift\n- genesis_l1_hash: GENESIS where GENESIS = "),
            "a field that does not evaluate is compared with the constants it names"
        );

        assert!(
            matches!(
                ladder_functions("upgrade.rs", &upgrade_rs(LADDER).replace("fn forks_for(cfg: &ChainConfig) -> [(BaseUpgrade, ForkCondition); 14] {", "fn ladder(cfg: &ChainConfig) -> [(BaseUpgrade, ForkCondition); 14] {")),
                Err(WatchError::NoFunction { function, .. }) if function == "fn BaseUpgrade::forks_for"
            ),
            "a function the watch cannot find fails the job"
        );
        assert!(
            matches!(
                mainnet_schedule("config.rs", &config_rs("Some(1_793_901_600)", "").replace(CONFIG_IMPL, "")),
                Err(WatchError::NoFunction { function, .. }) if function == "fn ChainConfig::upgrade_config"
            ),
            "so does a missing `upgrade_config`"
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
        let pinned = activations(&schedule_of(&config_rs("Some(1_793_901_600)", "")))
            .into_iter()
            .map(|(field, value)| (field, Entry::Value(value)))
            .collect::<Vec<_>>();
        let mut released = pinned.clone();
        if let Some(everest) = released
            .iter_mut()
            .find(|(field, _)| field == "everest_timestamp")
        {
            everest.1 = Entry::Value(Activation::Scheduled(1_797_000_000));
        }
        released.retain(|(field, _)| field != "bedrock_block");
        released.push((
            String::from("zenith_timestamp"),
            Entry::Value(Activation::Unscheduled),
        ));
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

    /// The package names of a fake pinned tree.
    fn tree() -> BTreeSet<String> {
        [
            "base-common-chains",
            "base-common-evm",
            "base-common-precompiles",
        ]
        .map(String::from)
        .into()
    }

    /// base-anvil's root manifest at the reviewed `SOURCE_COMMIT`: the local patch it documents
    /// is commented out.
    const ANVIL_MANIFEST: &str = "[workspace]\nmembers = [\"crates/anvil\"]\n\n\
         # [patch.\"https://github.com/base/base.git\"]\n\
         # base-common-precompiles = { path = \"../base/crates/common/precompiles\" }\n";

    /// The lock of base-anvil's build: the tree from base/base at [`PINNED`] (in base-anvil's
    /// `.git` spelling) and a registry crate.
    fn anvil_lock(precompiles_source: &str) -> String {
        format!(
            "version = 4\n{}{}{}",
            lock_entry(
                "base-common-evm",
                &format!("git+https://github.com/base/base.git?rev={PINNED}#{PINNED}")
            ),
            lock_entry("base-common-precompiles", precompiles_source),
            lock_entry(
                "revm",
                "registry+https://github.com/rust-lang/crates.io-index"
            ),
        )
    }

    fn pinned_lock() -> String {
        anvil_lock(&format!(
            "git+https://github.com/base/base.git?rev={PINNED}#{PINNED}"
        ))
    }

    fn build(lock: &str, manifest: &str, configs: &[(&str, &str)]) -> AnvilBuild {
        AnvilBuild {
            lock: String::from(lock),
            manifest: (String::from("Cargo.toml"), String::from(manifest)),
            configs: configs
                .iter()
                .map(|(file, text)| (String::from(*file), String::from(*text)))
                .collect(),
        }
    }

    fn provenance(build: &AnvilBuild) -> Result<String, WatchError> {
        anvil_provenance(build, CommitId::parse(PINNED).expect("full id"), &tree())
    }

    /// The findings of a refused build.
    fn refused(build: &AnvilBuild) -> Vec<String> {
        let result = provenance(build);
        assert!(
            matches!(result, Err(WatchError::Provenance { .. })),
            "expected a provenance failure, got {result:?}"
        );
        match result {
            Err(WatchError::Provenance { found, .. }) => found,
            _ => Vec::new(),
        }
    }

    #[test]
    fn base_watch_checks_every_base_package_in_base_anvil_s_lock() {
        let ssh_pinned = lock_entry(
            "base-precompile-helpers",
            &format!("git+ssh://git@github.com/Base/base.git?rev={PINNED}#{PINNED}"),
        );
        let clean = format!("{}{ssh_pinned}", pinned_lock());
        assert_eq!(
            provenance(&build(&clean, ANVIL_MANIFEST, &[]))
                .ok()
                .as_deref(),
            Some(format!(
                "base/base-anvil's Cargo.lock takes 2 packages of the pinned base/base tree \
                 (base-common-precompiles among them) from base/base at {PINNED}, and its \
                 Cargo.toml and 0 Cargo config file(s) replace none of them"
            ))
            .as_deref()
        );

        // A conflicting SSH-form entry the old `grep` never saw.
        let ssh_other = lock_entry(
            "base-common-chains",
            &format!("git+ssh://git@github.com/base/base.git#{OTHER}"),
        );
        assert_eq!(
            refused(&build(&format!("{clean}{ssh_other}"), ANVIL_MANIFEST, &[])),
            [format!(
                "base-common-chains 0.0.0: locked from `git+ssh://git@github.com/base/base.git#{OTHER}` (resolved {OTHER}), not `rev = {PINNED}`"
            )]
        );
        let registry = lock_entry(
            "revm",
            "registry+https://github.com/rust-lang/crates.io-index",
        );
        assert!(
            matches!(
                provenance(&build(
                    &format!("version = 4\n{registry}"),
                    ANVIL_MANIFEST,
                    &[]
                )),
                Err(WatchError::NoBasePackage)
            ),
            "a lock without the tree proves nothing"
        );
        assert!(
            matches!(
                provenance(&build("[[package", ANVIL_MANIFEST, &[])),
                Err(WatchError::Toml { .. })
            ),
            "invalid TOML is an error"
        );
        assert!(
            matches!(
                dispatch(
                    Path::new("."),
                    &["anvil-lock", "Cargo.lock", "1111111", "Cargo.toml"].map(String::from)
                ),
                Err(WatchError::Commit(_))
            ),
            "the commit argument is a full id"
        );
    }

    #[test]
    fn base_watch_binds_base_anvil_s_lock_by_name() {
        // The PR-03 bypass review's probes on base-anvil's real lock: only
        // base-common-precompiles moved, and the old check passed all but the control.
        let old = "5034ef80bc90261ff6c4841fdf4baed34283abad";
        let cases = [
            (
                format!("git+https://github.com/base/base?rev={OTHER}#{OTHER}"),
                format!(
                    "base-common-precompiles 0.0.0: locked from `git+https://github.com/base/base?rev={OTHER}#{OTHER}` (resolved {OTHER}), not `rev = {PINNED}`"
                ),
            ),
            (
                format!("git+https://github.com/base/node-reth?rev={old}#{old}"),
                format!(
                    "base-common-precompiles 0.0.0: a package of the pinned tree locked from `git+https://github.com/base/node-reth?rev={old}#{old}`, not from base/base"
                ),
            ),
            (
                format!("git+https://github.com/%62ase/base?rev={old}#{old}"),
                format!(
                    "base-common-precompiles 0.0.0: locked from `git+https://github.com/%62ase/base?rev={old}#{old}` (resolved {old}), not `rev = {PINNED}`"
                ),
            ),
        ];
        for (source, finding) in cases {
            assert_eq!(
                refused(&build(&anvil_lock(&source), ANVIL_MANIFEST, &[])),
                [finding],
                "{source}"
            );
        }
        let path = pinned_lock().replace(
            &format!(
                "name = \"base-common-precompiles\"\nversion = \"0.0.0\"\nsource = \"git+https://github.com/base/base.git?rev={PINNED}#{PINNED}\"\n"
            ),
            "name = \"base-common-precompiles\"\nversion = \"0.0.0\"\n",
        );
        assert_eq!(
            refused(&build(&path, ANVIL_MANIFEST, &[])),
            [String::from(
                "base-common-precompiles 0.0.0: a package of the pinned tree locked from `no source (a path package)`, not from base/base"
            )]
        );
        let without = pinned_lock().replace("base-common-precompiles", "base-other-crate");
        assert_eq!(
            refused(&build(&without, ANVIL_MANIFEST, &[])),
            [String::from(
                "base-common-precompiles: not in the lock, so the build shows no precompiles from base/base"
            )]
        );
        let pinned_source =
            format!("source = \"git+https://github.com/base/base.git?rev={PINNED}#{PINNED}\"\n");
        let replaced = pinned_lock().replacen(
            &pinned_source,
            &format!("{pinned_source}replace = \"x 0.0.0\"\n"),
            1,
        );
        assert_eq!(
            refused(&build(&replaced, ANVIL_MANIFEST, &[])),
            [String::from(
                "base-common-evm 0.0.0: replaced by `x 0.0.0` ([replace])"
            )]
        );
    }

    #[test]
    fn base_watch_refuses_overrides_in_base_anvil_s_manifest_and_config() {
        let lock = pinned_lock();
        let patched = ANVIL_MANIFEST
            .replace("# [patch", "[patch")
            .replace("# base-common", "base-common");
        assert_eq!(
            refused(&build(&lock, &patched, &[])),
            [String::from(
                "Cargo.toml: `patch.\"https://github.com/base/base.git\"` replaces the base/base source or one of its packages"
            )],
            "the documented local patch, once enabled, is caught"
        );
        let aliased = format!(
            "{ANVIL_MANIFEST}\n[patch.\"https://github.com/base/node-reth\"]\n\
             base-common-precompiles = {{ path = \"../p\" }}\n\n\
             [replace]\n\"base-common-evm:0.0.0\" = {{ path = \"../e\" }}\n"
        );
        assert_eq!(
            refused(&build(&lock, &aliased, &[])).len(),
            2,
            "a patch by package name and a [replace]"
        );
        for (config, what) in [
            (
                "paths = [\"../base/crates/common/precompiles\"]\n",
                "`paths`",
            ),
            ("include = [\"local.toml\"]\n", "`include`"),
            (
                "[source.\"git+https://github.com/base/base.git?rev=1\"]\nreplace-with = \"vendored\"\n",
                "a source replacement",
            ),
            (
                "[patch.\"https:github.com/base/base\"]\nx = { path = \"../x\" }\n",
                "a patch key Cargo reads as base/base",
            ),
        ] {
            assert_eq!(
                refused(&build(
                    &lock,
                    ANVIL_MANIFEST,
                    &[(".cargo/config.toml", config)]
                ))
                .len(),
                1,
                "{what} in base-anvil's Cargo config is caught"
            );
        }
        assert!(
            provenance(&build(
                &lock,
                ANVIL_MANIFEST,
                &[(
                    ".cargo/config.toml",
                    "[alias]\nxtask = \"run\"\n[build]\nrustflags = []\n"
                )]
            ))
            .is_ok(),
            "aliases and rustflags are fine"
        );
    }

    #[test]
    fn base_watch_is_what_the_upgrade_watch_runs() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let watch = std::fs::read_to_string(root.join(".github/workflows/base-upgrade-watch.yml"))
            .expect("read base-upgrade-watch.yml");
        for call in [
            "cargo build --locked -p xtask --no-default-features --features base-watch",
            "cargo run -q --locked -p xtask --no-default-features --features base-watch -- base-watch pins",
            "cargo run -q --locked -p xtask --no-default-features --features base-watch -- base-watch schedule",
            "cargo run -q --locked -p xtask --no-default-features --features base-watch -- base-watch anvil-lock",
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

    #[test]
    fn canonical_lockfile_scanner_matches_toml_table_on_workspace_and_adversarial_edge_cases() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_lock =
            std::fs::read_to_string(root.join("../Cargo.lock")).expect("read workspace Cargo.lock");
        let fast = super::try_scan_canonical_lockfile(&workspace_lock)
            .expect("workspace Cargo.lock must hit canonical fast scanner");
        let table = super::parse_toml("Cargo.lock", &workspace_lock).expect("toml Table parse");
        let ref_pkgs: Vec<super::LockPackageRef<'_>> = table
            .get("package")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_table)
            .map(|p| super::LockPackageRef {
                name: p.get("name").and_then(toml::Value::as_str),
                version: p.get("version").and_then(toml::Value::as_str),
                source: p.get("source").and_then(toml::Value::as_str),
                replace: p.get("replace").and_then(toml::Value::as_str),
            })
            .collect();
        assert_eq!(fast, ref_pkgs, "zero-copy scan must match toml::Table 1:1");

        // CRLF canonical lockfile with comments, empty dependencies, and last dep without comma
        let crlf = "# comment\r\nversion = 4 # inline\r\n\r\n[[package]] # pkg\r\nname = \"a\"\r\nversion = \"1.0.0\"\r\ndependencies = []\r\n\r\n[[package]]\r\nname = \"b\"\r\nversion = \"2.0.0\"\r\ndependencies = [\r\n \"a\" # last without comma\r\n]\r\n";
        let crlf_fast = super::try_scan_canonical_lockfile(crlf).expect("CRLF canonical hits fast");
        assert_eq!(crlf_fast.len(), 2);
        assert_eq!(crlf_fast.first().and_then(|p| p.name), Some("a"));
        assert_eq!(crlf_fast.get(1).and_then(|p| p.name), Some("b"));

        // Adversarial / non-canonical inputs MUST return None from fast scanner so `toml::from_str`
        // handles them with 100% fidelity (rejecting invalid TOML and decoding exotic valid TOML).
        let bell_case = format!(
            "version = 4\n# bad {} bell\n[[package]]\nname = \"a\"\n",
            char::from(7u8)
        );
        let fallback_cases: [&str; 15] = [
            // Escaped string (valid TOML, must fall back so escapes decode)
            "version = 4\n[[package]]\nname = \"base-common-precompiles\"\nversion = \"0.0.0\"\nsource = \"git+https://github.com/base/base.git?rev=1\\n\"\n",
            // Single-quoted literal string (valid TOML)
            "version = 4\n[[package]]\nname = 'base-common-precompiles'\nversion = '0.0.0'\n",
            // Duplicate key inside [[package]] (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"0.0.0\"\n",
            // Duplicate top-level version (INVALID TOML!)
            "version = 4\nversion = 4\n[[package]]\nname = \"a\"\n",
            // Leading zero integer version (INVALID TOML!)
            "version = 04\n[[package]]\nname = \"a\"\n",
            // Missing comma in dependencies array (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\ndependencies = [\n \"b\"\n \"c\"\n]\n",
            // Unclosed dependencies array (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\ndependencies = [\n \"b\",\n",
            // Trailing junk after string (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\" junk\n",
            // Forbidden control character in comment (INVALID TOML!)
            bell_case.as_str(),
            // Standalone CR mid-line (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\rversion = \"1\"\n",
            // Standalone CR at EOF after valid newline-terminated content (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\n\r",
            // Standalone CR at EOF terminating final line without LF (INVALID TOML!)
            "version = 4\n[[package]]\nname = \"a\"\r",
            // UTF-8 BOM (must fall back)
            "\u{feff}version = 4\n[[package]]\nname = \"a\"\n",
            // Non-string version (valid TOML, must fall back)
            "version = 4\n[[package]]\nname = \"a\"\nversion = 123\n",
            // Unknown section `[metadata]` (valid TOML v2, must fall back)
            "[[package]]\nname = \"a\"\n[metadata]\n\"k\" = \"v\"\n",
        ];
        for (idx, case) in fallback_cases.iter().enumerate() {
            assert!(
                super::try_scan_canonical_lockfile(case).is_none(),
                "case #{idx} must fall back to toml::from_str: {case:?}"
            );
            // Verify anvil_provenance returns WatchError::Toml whenever toml::from_str rejects it.
            let is_toml_err = super::parse_toml("test.lock", case).is_err();
            let prov = provenance(&build(case, ANVIL_MANIFEST, &[]));
            assert_eq!(
                matches!(prov, Err(WatchError::Toml { .. })),
                is_toml_err,
                "case #{idx} Toml error parity mismatch: prov={prov:?}"
            );
        }
    }

    #[test]
    fn canonical_lockfile_scanner_rejects_trailing_standalone_cr_on_pinned_lockfile() {
        let valid = pinned_lock();
        assert!(
            provenance(&build(&valid, ANVIL_MANIFEST, &[])).is_ok(),
            "baseline pinned lockfile must pass"
        );
        // Valid CRLF pinned lockfile must still hit the fast scanner and succeed.
        let valid_crlf = valid.replace('\n', "\r\n");
        assert!(
            super::try_scan_canonical_lockfile(&valid_crlf).is_some(),
            "CRLF pinned lockfile must hit canonical fast scanner"
        );
        assert!(
            provenance(&build(&valid_crlf, ANVIL_MANIFEST, &[])).is_ok(),
            "CRLF pinned lockfile must pass provenance"
        );

        // Truncated CRLF / standalone trailing `\r` at EOF MUST return None from the fast scanner
        // and fail closed with WatchError::Toml, matching `toml::from_str`.
        let truncated_crlf = format!("{valid_crlf}\r");
        let trailing_cr_after_lf = format!("{valid}\r");
        let trailing_cr_on_value = format!("{}\r", valid.trim_end_matches('\n'));
        let trailing_cr_on_comment = format!("{valid}# eof comment\r");
        for (label, malformed) in [
            ("truncated CRLF at EOF", truncated_crlf),
            ("standalone CR after LF at EOF", trailing_cr_after_lf),
            ("standalone CR replacing final LF", trailing_cr_on_value),
            (
                "standalone CR after trailing comment",
                trailing_cr_on_comment,
            ),
        ] {
            assert!(
                super::parse_toml("Cargo.lock", &malformed).is_err(),
                "{label}: toml::from_str must reject standalone CR"
            );
            assert!(
                super::try_scan_canonical_lockfile(&malformed).is_none(),
                "{label}: fast scanner must reject standalone CR and fall back"
            );
            let err = provenance(&build(&malformed, ANVIL_MANIFEST, &[]))
                .expect_err("provenance must reject standalone CR at EOF");
            assert!(
                matches!(err, WatchError::Toml { .. }),
                "{label}: expected WatchError::Toml, got {err:?}"
            );
        }
    }

    #[test]
    fn parallel_schedule_dispatch_matches_sequential_parity_and_error_priority() {
        let scratch = crate::scratch::Scratch::new("base-watch-par-sched");
        let cfg_a = config_rs("Some(1_793_901_600)", "");
        let cfg_b = config_rs("Some(1_793_905_200)", "");
        let upg = upgrade_rs(LADDER);
        scratch.write("p_cfg.rs", &cfg_a);
        scratch.write("r_cfg.rs", &cfg_b);
        scratch.write("p_upg.rs", &upg);
        scratch.write("r_upg.rs", &upg);
        scratch.write("bad.rs", "const MAINNET");

        let p = |name: &str| scratch.root().join(name).to_string_lossy().into_owned();
        let same = dispatch(
            scratch.root(),
            &[
                String::from("schedule"),
                p("p_cfg.rs"),
                p("p_cfg.rs"),
                p("p_upg.rs"),
                p("r_upg.rs"),
            ],
        )
        .expect("identical schedules must return same");
        assert_eq!(same, "same");

        let drift = dispatch(
            scratch.root(),
            &[
                String::from("schedule"),
                p("p_cfg.rs"),
                p("r_cfg.rs"),
                p("p_upg.rs"),
                p("r_upg.rs"),
            ],
        )
        .expect("drifted schedules must return drift");
        assert_eq!(
            drift,
            "drift\n- denim_timestamp: Some(1793901600)\n+ denim_timestamp: Some(1793905200)"
        );

        // Error priority: pinned config failure beats released config failure.
        let err = dispatch(
            scratch.root(),
            &[
                String::from("schedule"),
                p("bad.rs"),
                p("missing_released.rs"),
                p("p_upg.rs"),
                p("r_upg.rs"),
            ],
        )
        .expect_err("pinned config error must win");
        assert!(
            matches!(err, WatchError::Parse { ref file, .. } if file.ends_with("bad.rs")),
            "expected pinned config Parse error first, got {err:?}"
        );
    }
}
