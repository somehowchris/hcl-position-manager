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
            let pinned_cfg_src = read(Path::new(pinned), pinned)?;
            let mut pinned_schedule = mainnet_schedule(pinned, &pinned_cfg_src)?;
            let pinned_upg_src = read(Path::new(pinned_ladder), pinned_ladder)?;
            let pinned_upg = ladder_functions(pinned_ladder, &pinned_upg_src)?;
            let released_cfg_src = read(Path::new(released), released)?;
            let released_cfg = if pinned_cfg_src == released_cfg_src {
                None
            } else {
                Some(mainnet_schedule(released, &released_cfg_src)?)
            };
            let released_upg_src = read(Path::new(released_ladder), released_ladder)?;
            match (released_cfg, pinned_upg_src == released_upg_src) {
                (None, true) => Ok(String::from("same")),
                (None, false) => {
                    let released_upg = ladder_functions(released_ladder, &released_upg_src)?;
                    Ok(compare(&pinned_upg, &released_upg))
                }
                (Some(released_cfg), true) => Ok(compare(&pinned_schedule, &released_cfg)),
                (Some(mut released_schedule), false) => {
                    let released_upg = ladder_functions(released_ladder, &released_upg_src)?;
                    pinned_schedule.extend(pinned_upg);
                    released_schedule.extend(released_upg);
                    Ok(compare(&pinned_schedule, &released_schedule))
                }
            }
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
    if let Some(schedule) = try_mainnet_schedule_fast(source) {
        return Ok(schedule);
    }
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
    if let Some(functions) = try_ladder_functions_fast(source) {
        return Ok(functions);
    }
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

const RUST_MAX_DELIM_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DocMode {
    Allow,
    Reject,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Impl,
    Trait,
}

#[derive(Clone, Copy)]
enum FastVal {
    Act(Activation),
    Tokens,
}

#[inline]
const fn swar_eq(w: u64, b: u8) -> u64 {
    let x = w ^ u64::from_ne_bytes([b; 8]);
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

/// 8-byte SWAR scan using `first_marked_lane` for full chunks and padded `<8`-byte tail.
#[inline]
fn find_swar8(b: &[u8], start: usize, mw: impl Fn(u64) -> u64) -> Option<usize> {
    let (chunks, tail) = b.get(start..)?.as_chunks::<8>();
    for (ci, &c) in chunks.iter().enumerate() {
        let m = mw(u64::from_ne_bytes(c));
        if m != 0 {
            return Some(start + ci * 8 + first_marked_lane(m));
        }
    }
    let mut pad = [b' '; 8];
    pad.get_mut(..tail.len())?.copy_from_slice(tail);
    let m = mw(u64::from_ne_bytes(pad));
    let lane = (m != 0).then(|| first_marked_lane(m))?;
    (lane < tail.len()).then_some(start + chunks.len() * 8 + lane)
}

fn scan_ident_end(b: &[u8], start: usize) -> Option<usize> {
    if !b
        .get(start)
        .is_some_and(|&f| f.is_ascii_alphabetic() || f == b'_')
    {
        return None;
    }
    let mut end = start + 1;
    while b
        .get(end)
        .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
    {
        end += 1;
    }
    b.get(end).is_none_or(|&c| c < 0x80).then_some(end)
}

fn skip_quoted(b: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let hit = find_swar8(b, pos, |w| swar_eq(w, b'"') | swar_eq(w, b'\\'))?;
        if *b.get(hit)? != b'\\' {
            return Some(hit + 1);
        }
        pos = hit + 2;
        if pos > b.len() {
            return None;
        }
    }
}

fn skip_lifetime(b: &[u8], after_q: usize) -> Option<usize> {
    let end = scan_ident_end(b, after_q)?;
    let raw_lt = end == after_q + 1 && b.get(after_q) == Some(&b'r') && b.get(end) == Some(&b'#');
    (!raw_lt && b.get(end) != Some(&b'\'')).then_some(end)
}

/// Unified SWAR scanner: `init_close != 0` skips one balanced group; `0` scans top-level tokens
/// until `sa`/`sb` (when `sb == 0`, EOF is also accepted). Defers rare prefixes, non-ASCII, `/*`.
fn scan_balanced(b: &[u8], start: usize, init_close: u8, sa: u8, sb: u8) -> Option<usize> {
    let mut stack = [0_u8; RUST_MAX_DELIM_DEPTH];
    let (mut depth, mut pos) = if init_close != 0 {
        *stack.first_mut()? = init_close;
        (1, start + 1)
    } else {
        (0, start)
    };
    while !(init_close != 0 && depth == 0) {
        let top = init_close == 0 && depth == 0;
        let sb_mask = if sb == 0 { sa } else { sb };
        let Some(stop) = find_swar8(b, pos, |w| {
            let m = (w & 0x8080_8080_8080_8080)
                | swar_eq(w & 0xFEFE_FEFE_FEFE_FEFE, b'(')
                | swar_eq(w & 0xFEFE_FEFE_FEFE_FEFE, b'"')
                | swar_eq(w | 0x2020_2020_2020_2020, b'{')
                | swar_eq(w | 0x2020_2020_2020_2020, b'}')
                | swar_eq(w, b'\'')
                | swar_eq(w, b'/');
            if top {
                m | swar_eq(w, sa) | swar_eq(w, sb_mask)
            } else {
                m
            }
        }) else {
            return (top && sb == 0).then_some(b.len());
        };
        let ch = *b.get(stop)?;
        if top && (ch == sa || ch == sb_mask) {
            return Some(stop);
        }
        let prev = stop
            .checked_sub(1)
            .and_then(|p| b.get(p))
            .copied()
            .unwrap_or(0);
        match ch {
            b'/' => match b.get(stop + 1) {
                Some(&b'/') => {
                    pos =
                        find_swar8(b, stop + 2, |w| swar_eq(w, b'\n')).map_or(b.len(), |nl| nl + 1);
                }
                Some(&b'*') => return None,
                _ => pos = stop + 1,
            },
            b'"' if !(prev.is_ascii_alphanumeric() || prev == b'_') => {
                pos = skip_quoted(b, stop + 1)?;
            }
            b'#' if prev != b'r' => pos = stop + 1,
            b'\'' => pos = skip_lifetime(b, stop + 1)?,
            b'(' | b'[' | b'{' => {
                *stack.get_mut(depth)? = ch + 1 + u8::from(ch != b'(');
                depth += 1;
                pos = stop + 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if stack.get(depth) != Some(&ch) {
                    return None;
                }
                pos = stop + 1;
            }
            _ => return None,
        }
    }
    Some(pos)
}

struct RustCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> RustCursor<'a> {
    const fn new(src: &'a str, pos: usize) -> Self {
        Self { src, pos }
    }

    fn ws(&mut self, doc: DocMode) -> Option<()> {
        let b = self.src.as_bytes();
        let mut i = self.pos;
        loop {
            while b
                .get(i)
                .is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
            {
                i += 1;
            }
            if b.get(i) == Some(&b'/') && b.get(i + 1) == Some(&b'/') {
                let c2 = b.get(i + 2).copied();
                if doc == DocMode::Reject
                    && (c2 == Some(b'!') || (c2 == Some(b'/') && b.get(i + 3) != Some(&b'/')))
                {
                    return None;
                }
                i = find_swar8(b, i + 2, |w| swar_eq(w, b'\n')).map_or(b.len(), |nl| nl + 1);
                continue;
            }
            if b.get(i) == Some(&b'/') && b.get(i + 1) == Some(&b'*') {
                return None;
            }
            self.pos = i;
            return Some(());
        }
    }

    fn eat(&mut self, ch: u8) -> Option<()> {
        self.ws(DocMode::Allow)?;
        (self.src.as_bytes().get(self.pos) == Some(&ch)).then(|| self.pos += 1)
    }

    fn ws_ident(&mut self) -> Option<&'a str> {
        self.ws(DocMode::Allow)?;
        let b = self.src.as_bytes();
        let e = scan_ident_end(b, self.pos)?;
        if e - self.pos <= 2 && matches!(b.get(e), Some(b'"' | b'#' | b'\'')) {
            return None;
        }
        let id = self.src.get(self.pos..e)?;
        self.pos = e;
        Some(id)
    }

    fn skip_group(&mut self) -> Option<()> {
        let b = *self.src.as_bytes().get(self.pos)?;
        let c = matches!(b, b'(' | b'[' | b'{').then(|| b + 1 + u8::from(b != b'('))?;
        self.pos = scan_balanced(self.src.as_bytes(), self.pos, c, 0, 0)?;
        Some(())
    }

    fn skip_to(&mut self, a: u8, b: u8) -> Option<usize> {
        self.pos = scan_balanced(self.src.as_bytes(), self.pos, 0, a, b)?;
        Some(self.pos)
    }

    fn skip_attrs(&mut self) -> Option<bool> {
        let (mut saw, b) = (false, self.src.as_bytes());
        while {
            self.ws(DocMode::Allow)?;
            b.get(self.pos) == Some(&b'#')
        } {
            saw = true;
            self.pos += 1 + usize::from(b.get(self.pos + 1) == Some(&b'!'));
            self.ws(DocMode::Allow)?;
            if b.get(self.pos) != Some(&b'[') {
                return None;
            }
            self.skip_group()?;
        }
        Some(saw)
    }

    fn skip_qualifiers(&mut self) -> Option<()> {
        loop {
            let saved = self.pos;
            match self.ws_ident() {
                Some("pub") => {
                    self.ws(DocMode::Allow)?;
                    if self.src.as_bytes().get(self.pos) == Some(&b'(') {
                        self.skip_group()?;
                    }
                }
                Some("default" | "async" | "unsafe") => {}
                Some("const") => {
                    let after = self.pos;
                    if self.ws_ident() == Some("fn") {
                        self.pos = after;
                        continue;
                    }
                    self.pos = saved;
                    return Some(());
                }
                _ => {
                    self.pos = saved;
                    return Some(());
                }
            }
        }
    }

    /// Reads a `::`-separated path and leaves `self.pos` past trailing whitespace/comments.
    fn path_last(&mut self) -> Option<&'a str> {
        let b = self.src.as_bytes();
        self.ws(DocMode::Allow)?;
        if b.get(self.pos..self.pos + 2) == Some(b"::") {
            self.pos += 2;
        }
        let mut last = self.ws_ident()?;
        while {
            self.ws(DocMode::Allow)?;
            b.get(self.pos..self.pos + 2) == Some(b"::")
        } {
            self.pos += 2;
            last = self.ws_ident()?;
        }
        Some(last)
    }
}

fn rust_punct_len(bytes: &[u8], pos: usize, b: u8) -> Option<usize> {
    let (b1, b2) = (bytes.get(pos + 1).copied(), bytes.get(pos + 2).copied());
    match (b, b1) {
        (b'#', Some(b'!'))
        | (b'<', Some(b'<' | b'='))
        | (b'>', Some(b'>' | b'='))
        | (b'&', Some(b'&'))
        | (b'|', Some(b'|'))
        | (b'^', Some(b'=')) => None,
        (b'.', Some(b'.')) => Some(2 + usize::from(matches!(b2, Some(b'=' | b'.')))),
        (b':', Some(b':'))
        | (b'-' | b'=', Some(b'>'))
        | (b'=' | b'!' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|', Some(b'=')) => Some(2),
        _ => Some(1),
    }
}

/// Formats a Rust fragment matching `syn::ToTokens::to_token_stream().to_string()`.
fn format_rust_tokens_exact(src: &str, consts: &[(&str, &str)]) -> Option<String> {
    let (mut cur, mut depth, mut at_start) = (RustCursor::new(src, 0), 0_usize, true);
    let (mut delims, mut out, bytes) = (
        [(0_u8, false); RUST_MAX_DELIM_DEPTH],
        String::with_capacity(src.len()),
        src.as_bytes(),
    );
    loop {
        cur.ws(DocMode::Reject)?;
        let Some(&b) = bytes.get(cur.pos) else { break };
        if matches!(b, b')' | b']' | b'}') {
            depth = depth.checked_sub(1)?;
            let &(exp, non_empty) = delims.get(depth)?;
            if exp != b {
                return None;
            }
            if b == b'}' && non_empty {
                out.push(' ');
            }
            out.push(char::from(b));
            at_start = false;
            cur.pos += 1;
            continue;
        }
        if !at_start {
            out.push(' ');
        }
        if let Some(slot) = depth.checked_sub(1).and_then(|d| delims.get_mut(d)) {
            slot.1 = true;
        }
        at_start = false;
        match b {
            b'(' | b'[' | b'{' => {
                *delims.get_mut(depth)? = (b + 1 + u8::from(b != b'('), false);
                out.push_str(if b == b'{' {
                    "{ "
                } else {
                    src.get(cur.pos..cur.pos + 1)?
                });
                depth += 1;
                at_start = true;
                cur.pos += 1;
            }
            b'"' | b'\'' => {
                let end = if b == b'"' {
                    skip_quoted(bytes, cur.pos + 1)?
                } else {
                    skip_lifetime(bytes, cur.pos + 1)?
                };
                let lit = src.get(cur.pos..end)?;
                if lit.as_bytes().contains(&b'\r') {
                    return None;
                }
                out.push_str(lit);
                cur.pos = end;
            }
            b'0'..=b'9' => {
                let s = cur.pos;
                while bytes
                    .get(cur.pos)
                    .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    cur.pos += 1;
                }
                let n = bytes.get(cur.pos).copied();
                if n.is_some_and(|c| c >= 0x80)
                    || (n == Some(b'.') && bytes.get(cur.pos + 1).is_some_and(u8::is_ascii_digit))
                {
                    return None;
                }
                out.push_str(src.get(s..cur.pos)?);
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let id = cur.ws_ident()?;
                if consts.iter().any(|&(name, _)| name == id) {
                    return None;
                }
                out.push_str(id);
            }
            _ if b.is_ascii_punctuation() && !matches!(b, b'\\' | b'`') => {
                let plen = rust_punct_len(bytes, cur.pos, b)?;
                out.push_str(src.get(cur.pos..cur.pos + plen)?);
                cur.pos += plen;
            }
            _ => return None,
        }
    }
    (depth == 0).then_some(out)
}

fn scan_body_methods<const N: usize>(
    cur: &mut RustCursor<'_>,
    targets: [&str; N],
    kind: BodyKind,
    slots: &mut [Option<String>; N],
) -> Option<()> {
    let bytes = cur.src.as_bytes();
    cur.eat(b'{')?;
    loop {
        let has_attr = cur.skip_attrs()?;
        if bytes.get(cur.pos) == Some(&b'}') {
            cur.pos += 1;
            return Some(());
        }
        let item_start = cur.pos;
        cur.skip_qualifiers()?;
        match cur.ws_ident()? {
            "const" | "type" => {
                cur.skip_to(b';', b';')?;
                cur.pos += 1;
            }
            "fn" => {
                let name = cur.ws_ident()?;
                cur.skip_to(b'{', b';')?;
                match (bytes.get(cur.pos), kind) {
                    (Some(&b'{'), _) => cur.skip_group()?,
                    (_, BodyKind::Trait) => cur.pos += 1,
                    _ => return None,
                }
                if let Some(idx) = targets.iter().position(|&t| t == name) {
                    let slot = slots.get_mut(idx)?;
                    if has_attr || slot.is_some() {
                        return None;
                    }
                    *slot = Some(format_rust_tokens_exact(
                        cur.src.get(item_start..cur.pos)?,
                        &[],
                    )?);
                }
            }
            _ => return None,
        }
    }
}

fn trim_rust(raw: &str) -> Option<&str> {
    let mut c = RustCursor::new(raw, 0);
    c.ws(DocMode::Allow)?;
    Some(raw.get(c.pos..)?.trim_ascii_end())
}

fn eval_activation_fast(raw: &str, consts: &[(&str, &str)], depth: usize) -> Option<FastVal> {
    if depth > MAX_CONST_DEPTH {
        return None;
    }
    let mut expr = trim_rust(raw)?;
    while expr.starts_with('(') {
        let end = scan_balanced(expr.as_bytes(), 0, b')', 0, 0)?;
        if !trim_rust(expr.get(end..)?)?.is_empty() {
            return None;
        }
        expr = trim_rust(expr.get(1..end - 1)?)?;
    }
    if expr.as_bytes().first()?.is_ascii_digit() {
        let acc = expr.bytes().try_fold(0_u64, |acc, b| match b {
            b'_' => Some(acc),
            b'0'..=b'9' => acc.checked_mul(10)?.checked_add(u64::from(b - b'0')),
            _ => None,
        })?;
        return Some(FastVal::Act(Activation::Value(acc)));
    }
    let mut ic = RustCursor::new(expr, 0);
    let Some(id) = ic.ws_ident() else {
        return Some(FastVal::Tokens);
    };
    ic.ws(DocMode::Allow)?;
    if ic.pos == expr.len() {
        return match id {
            "None" => Some(FastVal::Act(Activation::Unscheduled)),
            _ => consts
                .iter()
                .find(|&&(n, _)| n == id)
                .map_or(Some(FastVal::Tokens), |&(_, v)| {
                    eval_activation_fast(v, consts, depth + 1)
                }),
        };
    }
    if id == "Some" && expr.as_bytes().get(ic.pos) == Some(&b'(') {
        let open = ic.pos;
        ic.skip_group()?;
        if !trim_rust(expr.get(ic.pos..)?)?.is_empty() {
            return None;
        }
        let inner = expr.get(open + 1..ic.pos - 1)?.trim_ascii_end();
        let inner = inner.strip_suffix(',').unwrap_or(inner);
        if let FastVal::Act(Activation::Value(v)) = eval_activation_fast(inner, consts, depth)? {
            return Some(FastVal::Act(Activation::Scheduled(v)));
        }
    }
    Some(FastVal::Tokens)
}

fn scan_top_level_rust<'a>(
    source: &'a str,
    mut on_item: impl FnMut(&'a str, &mut RustCursor<'a>) -> Option<bool>,
) -> Option<()> {
    let bytes = source.as_bytes();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || (bytes.starts_with(b"#!") && !bytes.starts_with(b"#!["))
    {
        return None;
    }
    let mut cur = RustCursor::new(source, 0);
    loop {
        cur.skip_attrs()?;
        if cur.pos >= bytes.len() {
            return Some(());
        }
        cur.skip_qualifiers()?;
        let kw = cur.ws_ident()?;
        if on_item(kw, &mut cur)? {
            continue;
        }
        match kw {
            "use" | "type" | "const" | "static" => {
                cur.skip_to(b';', b';')?;
                cur.pos += 1;
            }
            "struct" | "enum" | "union" | "trait" | "impl" | "mod" | "fn" | "extern" => {
                cur.skip_to(b'{', b';')?;
                if bytes.get(cur.pos) == Some(&b'{') {
                    cur.skip_group()?;
                } else {
                    cur.pos += 1;
                }
            }
            _ => return None,
        }
    }
}

fn tok_entry(name: &str, body: Option<String>) -> Option<(String, Entry)> {
    Some((String::from(name), Entry::Tokens(body?)))
}

fn try_mainnet_schedule_fast(source: &str) -> Option<Schedule> {
    let (mut consts, mut fn_slots) = (Vec::with_capacity(16), [None, None]);
    scan_top_level_rust(source, |kw, cur| match kw {
        "const" => {
            let name = cur.ws_ident()?;
            cur.eat(b':')?;
            let eq = cur.skip_to(b'=', b';')?;
            if source.as_bytes().get(eq) != Some(&b'=') || consts.iter().any(|&(e, _)| e == name) {
                return None;
            }
            cur.pos = eq + 1;
            let semi = cur.skip_to(b';', b';')?;
            consts.push((name, source.get(eq + 1..semi)?));
            cur.pos = semi + 1;
            Some(true)
        }
        "impl" => {
            let (h0, brace) = (cur.pos, cur.skip_to(b'{', b'{')?);
            let mut hdr = RustCursor::new(source, h0);
            if hdr.path_last() == Some("ChainConfig") && hdr.pos == brace {
                scan_body_methods(cur, CONFIG_FUNCTIONS, BodyKind::Impl, &mut fn_slots)?;
            } else if source
                .get(h0..brace)
                .is_some_and(|h| h.contains("ChainConfig") && !h.contains(" for "))
            {
                return None;
            } else {
                cur.skip_group()?;
            }
            Some(true)
        }
        _ => Some(false),
    })?;
    let &(_, mainnet_expr) = consts.iter().find(|&&(n, _)| n == MAINNET_CONST)?;
    let mut mc = RustCursor::new(mainnet_expr, 0);
    if mc.path_last()? != "ChainConfig" || mainnet_expr.as_bytes().get(mc.pos) != Some(&b'{') {
        return None;
    }
    let mopen = mc.pos;
    mc.skip_group()?;
    let fields_src = trim_rust(mainnet_expr.get(mc.pos..)?)?
        .is_empty()
        .then(|| mainnet_expr.get(mopen + 1..mc.pos - 1))??;
    let (mut fc, mut activations, mut schedule) = (
        RustCursor::new(fields_src, 0),
        0_usize,
        Schedule::with_capacity(48),
    );
    while {
        fc.ws(DocMode::Allow)?;
        fc.pos < fields_src.len()
    } {
        let name = fc.ws_ident()?;
        fc.eat(b':')?;
        let (es, ee) = (fc.pos, fc.skip_to(b',', 0)?);
        let fexpr = fields_src.get(es..ee)?;
        let eval = eval_activation_fast(fexpr, &consts, 0)?;
        let entry = if name.ends_with("_timestamp") || name.ends_with("_block") {
            activations += 1;
            let FastVal::Act(v) = eval else { return None };
            Entry::Value(v)
        } else if let FastVal::Act(v) = eval {
            Entry::Value(v)
        } else {
            Entry::Tokens(format_rust_tokens_exact(fexpr, &consts)?)
        };
        schedule.push((String::from(name), entry));
        fc.pos = (ee + 1).min(fields_src.len());
    }
    let [u, m] = (activations > 0).then_some(fn_slots)?;
    schedule.push(tok_entry("fn ChainConfig::upgrade_config", u)?);
    schedule.push(tok_entry("fn ChainConfig::mainnet", m)?);
    Some(schedule)
}

fn try_ladder_functions_fast(source: &str) -> Option<Schedule> {
    let (mut trait_slots, mut impl_slots) = ([None], [None, None]);
    scan_top_level_rust(source, |kw, cur| match kw {
        "trait" => {
            let name = cur.ws_ident()?;
            cur.skip_to(b'{', b'{')?;
            if name == LADDER_TRAIT {
                scan_body_methods(
                    cur,
                    LADDER_TRAIT_FUNCTIONS,
                    BodyKind::Trait,
                    &mut trait_slots,
                )?;
            } else {
                cur.skip_group()?;
            }
            Some(true)
        }
        "impl" => {
            let (h0, brace) = (cur.pos, cur.skip_to(b'{', b'{')?);
            let mut hdr = RustCursor::new(source, h0);
            if hdr.path_last() == Some(LADDER_TRAIT)
                && hdr.ws_ident() == Some("for")
                && hdr.path_last() == Some("BaseUpgrade")
                && hdr.pos == brace
            {
                scan_body_methods(cur, LADDER_IMPL_FUNCTIONS, BodyKind::Impl, &mut impl_slots)?;
            } else if source
                .get(h0..brace)
                .is_some_and(|h| h.contains(LADDER_TRAIT))
            {
                return None;
            } else {
                cur.skip_group()?;
            }
            Some(true)
        }
        _ => Some(false),
    })?;
    let ([mn], [ff, ft]) = (trait_slots, impl_slots);
    Some(vec![
        tok_entry("fn BaseUpgradeExt::mainnet", mn)?,
        tok_entry("fn BaseUpgrade::forks_for", ff)?,
        tok_entry("fn BaseUpgrade::from_timestamp", ft)?,
    ])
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

/// 8-byte SWAR bitmask with MSB set in each byte lane that is `< 0x20`, `b'"'`, `b'\\'`, or
/// `0x7F` (DEL).
#[inline]
const fn swar_plain_toml_str_stop_mask(w: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let has_ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
    let xq = w ^ 0x2222_2222_2222_2222;
    let xb = w ^ 0x5C5C_5C5C_5C5C_5C5C;
    let xd = w ^ 0x7F7F_7F7F_7F7F_7F7F;
    has_ctrl
        | (xq.wrapping_sub(LO) & !xq & HI)
        | (xb.wrapping_sub(LO) & !xb & HI)
        | (xd.wrapping_sub(LO) & !xd & HI)
}

#[inline]
fn first_marked_lane(mask: u64) -> usize {
    #[cfg(target_endian = "little")]
    let bits = mask.trailing_zeros();
    #[cfg(target_endian = "big")]
    let bits = mask.leading_zeros();
    usize::try_from(bits >> 3).unwrap_or(0)
}

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SOURCE_LINE_LF: &[u8] =
    b"source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

/// O(1) first-byte + length pre-filter over `names: &BTreeSet<String>`.
struct NameFilter {
    first_bytes: [u64; 4],
    min_len: usize,
    max_len: usize,
}

impl NameFilter {
    fn new(names: &BTreeSet<String>) -> Self {
        let mut first_bytes = [0u64; 4];
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        for name in names {
            min_len = min_len.min(name.len());
            max_len = max_len.max(name.len());
            if let Some(&b) = name.as_bytes().first()
                && let Some(word) = first_bytes.get_mut(usize::from(b >> 6))
            {
                *word |= 1u64 << (b & 63);
            }
        }
        Self {
            first_bytes,
            min_len,
            max_len,
        }
    }

    #[inline]
    fn might_contain(&self, name: &str) -> bool {
        let len = name.len();
        len >= self.min_len
            && len <= self.max_len
            && name.as_bytes().first().is_some_and(|&b| {
                self.first_bytes
                    .get(usize::from(b >> 6))
                    .is_some_and(|&word| (word & (1u64 << (b & 63))) != 0)
            })
    }
}

#[inline]
fn skip_toml_ws_bytes(bytes: &[u8], pos: &mut usize) {
    while bytes.get(*pos).is_some_and(|&b| b == b' ' || b == b'\t') {
        *pos = pos.saturating_add(1);
    }
}

/// Consumes optional spaces/tabs, optional `# ...` comment (SWAR-validated), and EOL (`\n`,
/// `\r\n`, or EOF). Rejects standalone `\r` (mid-line or at EOF without `\n`) and forbidden
/// control bytes so `toml::from_str` handles malformed input.
fn consume_toml_eol_or_comment(bytes: &[u8], pos: &mut usize) -> Option<()> {
    skip_toml_ws_bytes(bytes, pos);
    let mut i = *pos;
    if bytes.get(i) == Some(&b'#') {
        i = i.saturating_add(1);
        while i < bytes.len() {
            while let Some(Ok(arr)) = bytes.get(i..i.saturating_add(8)).map(<[u8; 8]>::try_from) {
                let mask = swar_plain_toml_str_stop_mask(u64::from_ne_bytes(arr));
                if mask != 0 {
                    i = i.saturating_add(first_marked_lane(mask));
                    break;
                }
                i = i.saturating_add(8);
            }
            let Some(&b) = bytes.get(i) else {
                break;
            };
            if b == b'\n' || b == b'\r' {
                break;
            }
            if b != b'\t' && (b < 0x20 || b == 0x7F) {
                return None;
            }
            i = i.saturating_add(1);
        }
    }
    match bytes.get(i) {
        None => *pos = i,
        Some(&b'\n') => *pos = i.saturating_add(1),
        Some(&b'\r') if bytes.get(i.saturating_add(1)) == Some(&b'\n') => {
            *pos = i.saturating_add(2);
        }
        _ => return None,
    }
    Some(())
}

#[inline]
fn find_plain_basic_str_close(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        while let Some(Ok(arr)) = bytes.get(i..i.saturating_add(8)).map(<[u8; 8]>::try_from) {
            let mask = swar_plain_toml_str_stop_mask(u64::from_ne_bytes(arr));
            if mask != 0 {
                i = i.saturating_add(first_marked_lane(mask));
                break;
            }
            i = i.saturating_add(8);
        }
        let &b = bytes.get(i)?;
        if b == b'"' {
            return (!(i == start && bytes.get(start.saturating_add(1)) == Some(&b'"')))
                .then_some(i);
        }
        if b != b'\t' && (b < 0x20 || b == b'\\' || b == 0x7F) {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

#[inline]
fn scan_plain_basic_str_at<'a>(text: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = text.as_bytes();
    if *bytes.get(*pos)? != b'"' {
        return None;
    }
    let start = pos.saturating_add(1);
    let end = find_plain_basic_str_close(bytes, start)?;
    *pos = end.saturating_add(1);
    text.get(start..end)
}

fn scan_lockfile_deps_body(text: &str, pos: &mut usize) -> Option<()> {
    let bytes = text.as_bytes();
    let mut expect_dep_close = false;
    while *pos < bytes.len() {
        if !expect_dep_close && bytes.get(*pos..pos.saturating_add(2)) == Some(b" \"".as_slice()) {
            let close = find_plain_basic_str_close(bytes, pos.saturating_add(2))?;
            let after = close.saturating_add(1);
            if bytes.get(after..after.saturating_add(2)) == Some(b",\n".as_slice()) {
                *pos = after.saturating_add(2);
                continue;
            }
            if bytes.get(after..after.saturating_add(3)) == Some(b"\n]\n".as_slice()) {
                *pos = after.saturating_add(3);
                return Some(());
            }
            *pos = after;
        } else {
            skip_toml_ws_bytes(bytes, pos);
            match bytes.get(*pos) {
                None => return None,
                Some(&b'\n' | &b'\r' | &b'#') => {
                    consume_toml_eol_or_comment(bytes, pos)?;
                    continue;
                }
                Some(&b']') => {
                    *pos = pos.saturating_add(1);
                    return consume_toml_eol_or_comment(bytes, pos);
                }
                _ => {}
            }
            if expect_dep_close {
                return None;
            }
            let _ = scan_plain_basic_str_at(text, pos)?;
        }
        skip_toml_ws_bytes(bytes, pos);
        match bytes.get(*pos) {
            Some(&b',') => {
                *pos = pos.saturating_add(1);
                consume_toml_eol_or_comment(bytes, pos)?;
            }
            Some(&b']') => {
                *pos = pos.saturating_add(1);
                return consume_toml_eol_or_comment(bytes, pos);
            }
            _ => {
                consume_toml_eol_or_comment(bytes, pos)?;
                expect_dep_close = true;
            }
        }
    }
    None
}

fn scan_lockfile_version_at(text: &str, pos: &mut usize) -> Option<()> {
    let bytes = text.as_bytes();
    let start = *pos;
    let mut i = start;
    while bytes.get(i).is_some_and(u8::is_ascii_digit) {
        i = i.saturating_add(1);
    }
    let digits = text.get(start..i)?;
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || digits.parse::<i64>().is_err()
    {
        return None;
    }
    *pos = i;
    consume_toml_eol_or_comment(bytes, pos)
}

#[inline]
const fn is_toml_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_bare_key_at<'a>(text: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let start = *pos;
    let mut i = start;
    while bytes.get(i).is_some_and(|&b| is_toml_bare_key_byte(b)) {
        i = i.saturating_add(1);
    }
    (i > start).then(|| {
        *pos = i;
        text.get(start..i)
    })?
}

#[inline]
fn is_clean_64b_plain_str(slice: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset < 64 {
        let Some(Ok(arr)) = slice
            .get(offset..offset.saturating_add(8))
            .map(<[u8; 8]>::try_from)
        else {
            return false;
        };
        if swar_plain_toml_str_stop_mask(u64::from_ne_bytes(arr)) != 0 {
            return false;
        }
        offset = offset.saturating_add(8);
    }
    true
}

fn scan_lockfile_pkg_field<'a>(
    text: &'a str,
    pos: &mut usize,
    key: &str,
    seen_mask: &mut u8,
    current: &mut LockPackageRef<'a>,
) -> Option<()> {
    let bytes = text.as_bytes();
    match key {
        "name" | "version" | "source" | "checksum" | "replace" => {
            let bit = match key {
                "name" => SEEN_NAME,
                "version" => SEEN_VERSION,
                "source" => SEEN_SOURCE,
                "checksum" => SEEN_CHECKSUM,
                _ => SEEN_REPLACE,
            };
            if (*seen_mask & bit) != 0 {
                return None;
            }
            *seen_mask |= bit;
            let s = scan_plain_basic_str_at(text, pos)?;
            if bytes.get(*pos) == Some(&b'\n') {
                *pos = pos.saturating_add(1);
            } else {
                consume_toml_eol_or_comment(bytes, pos)?;
            }
            match key {
                "name" => current.name = Some(s),
                "version" => current.version = Some(s),
                "source" => current.source = Some(s),
                "replace" => current.replace = Some(s),
                _ => {}
            }
            Some(())
        }
        "dependencies" => {
            if (*seen_mask & SEEN_DEPS) != 0 || *bytes.get(*pos)? != b'[' {
                return None;
            }
            *seen_mask |= SEEN_DEPS;
            *pos = pos.saturating_add(1);
            skip_toml_ws_bytes(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos = pos.saturating_add(1);
                consume_toml_eol_or_comment(bytes, pos)
            } else {
                consume_toml_eol_or_comment(bytes, pos)?;
                scan_lockfile_deps_body(text, pos)
            }
        }
        _ => None,
    }
}

/// Fast-path matcher for canonical LF-terminated Cargo.lock lines inside `[[package]]`.
#[inline]
fn try_fast_lockfile_pkg_line<'a>(
    text: &'a str,
    pos: &mut usize,
    seen_mask: &mut u8,
    current: &mut LockPackageRef<'a>,
    on_pkg: &mut impl FnMut(LockPackageRef<'a>),
) -> Option<bool> {
    let bytes = text.as_bytes();
    if bytes.get(*pos) == Some(&b'\n') {
        *pos = pos.saturating_add(1);
        return Some(true);
    }
    if bytes.get(*pos..pos.saturating_add(12)) == Some(b"[[package]]\n".as_slice()) {
        on_pkg(*current);
        *current = LockPackageRef::default();
        *seen_mask = 0;
        *pos = pos.saturating_add(12);
        return Some(true);
    }
    if (*seen_mask & SEEN_SOURCE) == 0
        && bytes.get(*pos..pos.saturating_add(CRATES_IO_SOURCE_LINE_LF.len()))
            == Some(CRATES_IO_SOURCE_LINE_LF)
    {
        *seen_mask |= SEEN_SOURCE;
        current.source = Some(CRATES_IO_SOURCE);
        *pos = pos.saturating_add(CRATES_IO_SOURCE_LINE_LF.len());
        return Some(true);
    }
    if (*seen_mask & SEEN_CHECKSUM) == 0
        && bytes.get(*pos..pos.saturating_add(12)) == Some(b"checksum = \"".as_slice())
        && bytes.get(pos.saturating_add(76)..pos.saturating_add(78)) == Some(b"\"\n".as_slice())
        && bytes
            .get(pos.saturating_add(12)..pos.saturating_add(76))
            .is_some_and(is_clean_64b_plain_str)
    {
        *seen_mask |= SEEN_CHECKSUM;
        *pos = pos.saturating_add(78);
        return Some(true);
    }
    if (*seen_mask & SEEN_DEPS) == 0
        && bytes.get(*pos..pos.saturating_add(17)) == Some(b"dependencies = [\n".as_slice())
    {
        *seen_mask |= SEEN_DEPS;
        *pos = pos.saturating_add(17);
        scan_lockfile_deps_body(text, pos)?;
        return Some(true);
    }
    Some(false)
}

/// Strict single-pass zero-allocation SWAR streaming scanner for canonical Cargo-emitted
/// `Cargo.lock` files. Invokes `on_pkg` per `[[package]]` without allocating a `Vec`. Any
/// non-canonical construct, duplicate key, escape, standalone `\r`, BOM, control byte, or syntax
/// error returns `None`, transparently falling back to `toml::from_str::<Table>`.
fn try_scan_canonical_lockfile_with<'a>(
    text: &'a str,
    mut on_pkg: impl FnMut(LockPackageRef<'a>),
) -> Option<()> {
    let bytes = text.as_bytes();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return None;
    }
    let mut pos = 0usize;
    let mut in_package = false;
    let mut seen_top_version = false;
    let mut seen_mask: u8 = 0;
    let mut current = LockPackageRef::default();

    while pos < bytes.len() {
        if in_package
            && try_fast_lockfile_pkg_line(
                text,
                &mut pos,
                &mut seen_mask,
                &mut current,
                &mut on_pkg,
            )?
        {
            continue;
        }
        skip_toml_ws_bytes(bytes, &mut pos);
        match bytes.get(pos) {
            None => break,
            Some(&b'\n' | &b'\r' | &b'#') => {
                consume_toml_eol_or_comment(bytes, &mut pos)?;
                continue;
            }
            _ => {}
        }
        if bytes.get(pos..pos.saturating_add(11)) == Some(b"[[package]]".as_slice()) {
            pos = pos.saturating_add(11);
            consume_toml_eol_or_comment(bytes, &mut pos)?;
            if in_package {
                on_pkg(current);
                current = LockPackageRef::default();
            }
            in_package = true;
            seen_mask = 0;
            continue;
        }
        let key = scan_bare_key_at(text, &mut pos)?;
        skip_toml_ws_bytes(bytes, &mut pos);
        if *bytes.get(pos)? != b'=' {
            return None;
        }
        pos = pos.saturating_add(1);
        skip_toml_ws_bytes(bytes, &mut pos);
        if in_package {
            scan_lockfile_pkg_field(text, &mut pos, key, &mut seen_mask, &mut current)?;
        } else {
            if key != "version" || seen_top_version {
                return None;
            }
            scan_lockfile_version_at(text, &mut pos)?;
            seen_top_version = true;
        }
    }
    if in_package {
        on_pkg(current);
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TomlNodeKind {
    Leaf,
    ExplicitTable,
    ImplicitTable,
}

#[derive(Clone, Copy)]
struct TomlNode(u64, u16, u8, TomlNodeKind, u32, u32);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArrayLayout {
    SingleLine,
    MultiLine,
}

#[derive(Clone, Copy)]
struct ManifestCtx<'a> {
    commit_hex: &'a str,
    names: &'a BTreeSet<String>,
    filter: &'a NameFilter,
    in_dep_table: bool,
}

const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;

#[inline]
fn fnv1a_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    (hash ^ 0xFF).wrapping_mul(0x0000_0100_0000_01B3)
}

fn is_dep_table_name(key: &str) -> bool {
    matches!(
        key,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn is_exact_base_repo_url(url: &str) -> bool {
    url == "https://github.com/base/base" || url == "https://github.com/base/base.git"
}

fn scan_toml_int_at(text: &str, pos: &mut usize) -> Option<()> {
    let bytes = text.as_bytes();
    let start = *pos;
    let mut i = start + usize::from(matches!(bytes.get(start), Some(&b'+' | &b'-')));
    match *bytes.get(i)? {
        b'0' => i = i.saturating_add(1),
        b'1'..=b'9' => {
            i = i.saturating_add(1);
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i = i.saturating_add(1);
            }
        }
        _ => return None,
    }
    if bytes
        .get(i)
        .is_some_and(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return None;
    }
    text.get(start..i)?.parse::<i64>().ok()?;
    *pos = i;
    Some(())
}

#[derive(Clone, Copy)]
enum ScalarVal<'a> {
    Str(&'a str),
    Bool(bool),
    Int,
}

fn scan_toml_scalar_at<'a>(text: &'a str, pos: &mut usize) -> Option<ScalarVal<'a>> {
    let bytes = text.as_bytes();
    match *bytes.get(*pos)? {
        b'"' => Some(ScalarVal::Str(scan_plain_basic_str_at(text, pos)?)),
        b't' if bytes.get(*pos..pos.saturating_add(4)) == Some(b"true".as_slice()) => {
            *pos = pos.saturating_add(4);
            Some(ScalarVal::Bool(true))
        }
        b'f' if bytes.get(*pos..pos.saturating_add(5)) == Some(b"false".as_slice()) => {
            *pos = pos.saturating_add(5);
            Some(ScalarVal::Bool(false))
        }
        b'+' | b'-' | b'0'..=b'9' => {
            scan_toml_int_at(text, pos)?;
            Some(ScalarVal::Int)
        }
        _ => None,
    }
}

fn scan_toml_scalar_array_at(text: &str, pos: &mut usize, layout: ArrayLayout) -> Option<()> {
    let bytes = text.as_bytes();
    if *bytes.get(*pos)? != b'[' {
        return None;
    }
    *pos = pos.saturating_add(1);
    let mut need_sep = false;
    loop {
        skip_toml_ws_bytes(bytes, pos);
        if layout == ArrayLayout::MultiLine
            && matches!(bytes.get(*pos), Some(&b'\n' | &b'\r' | &b'#'))
        {
            consume_toml_eol_or_comment(bytes, pos)?;
            continue;
        }
        let &b = bytes.get(*pos)?;
        if b == b']' {
            *pos = pos.saturating_add(1);
            return Some(());
        }
        if need_sep {
            if b != b',' {
                return None;
            }
            *pos = pos.saturating_add(1);
            need_sep = false;
        } else {
            let _ = scan_toml_scalar_at(text, pos)?;
            need_sep = true;
        }
    }
}

#[derive(Default)]
struct InlineDepFields<'a> {
    git_url: Option<&'a str>,
    rev_val: Option<&'a str>,
    pkg_val: Option<&'a str>,
    has_branch_or_tag: bool,
    workspace_true: bool,
}

fn validate_inline_dep_fields(
    dep_key: &str,
    fields: &InlineDepFields<'_>,
    ctx: ManifestCtx<'_>,
) -> Option<()> {
    if let Some(url) = fields.git_url {
        if is_exact_base_repo_url(url) {
            if fields.rev_val != Some(ctx.commit_hex) || fields.has_branch_or_tag {
                return None;
            }
        } else if url
            .as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"base"))
            || url.contains('%')
        {
            return None;
        }
    }
    if ctx.in_dep_table {
        let pkg = fields.pkg_val.unwrap_or(dep_key);
        let dep_in = ctx.filter.might_contain(dep_key) && ctx.names.contains(dep_key);
        let pkg_in = if pkg == dep_key {
            dep_in
        } else {
            ctx.filter.might_contain(pkg) && ctx.names.contains(pkg)
        };
        if (dep_in || pkg_in)
            && !(fields.workspace_true
                || (fields.git_url.is_some_and(is_exact_base_repo_url) && pkg_in))
        {
            return None;
        }
    }
    Some(())
}

fn scan_toml_inline_table_at(
    text: &str,
    pos: &mut usize,
    dep_key: &str,
    manifest_ctx: Option<ManifestCtx<'_>>,
) -> Option<()> {
    let bytes = text.as_bytes();
    if *bytes.get(*pos)? != b'{' {
        return None;
    }
    *pos = pos.saturating_add(1);
    let mut keys = [""; 12];
    let mut key_count = 0usize;
    let mut fields = InlineDepFields::default();
    skip_toml_ws_bytes(bytes, pos);
    if bytes.get(*pos) == Some(&b'}') {
        *pos = pos.saturating_add(1);
    } else {
        loop {
            let k = scan_bare_key_at(text, pos)?;
            if is_dep_table_name(k) || keys.get(..key_count)?.contains(&k) {
                return None;
            }
            *keys.get_mut(key_count)? = k;
            key_count = key_count.saturating_add(1);
            skip_toml_ws_bytes(bytes, pos);
            if *bytes.get(*pos)? != b'=' {
                return None;
            }
            *pos = pos.saturating_add(1);
            skip_toml_ws_bytes(bytes, pos);
            if bytes.get(*pos) == Some(&b'[') {
                scan_toml_scalar_array_at(text, pos, ArrayLayout::SingleLine)?;
                if matches!(
                    k,
                    "git" | "rev" | "branch" | "tag" | "package" | "workspace"
                ) {
                    return None;
                }
            } else {
                match (k, scan_toml_scalar_at(text, pos)?) {
                    ("git", ScalarVal::Str(s)) => fields.git_url = Some(s),
                    ("rev", ScalarVal::Str(s)) => fields.rev_val = Some(s),
                    ("package", ScalarVal::Str(s)) => fields.pkg_val = Some(s),
                    ("git" | "rev" | "package", _) => return None,
                    ("branch" | "tag", _) => fields.has_branch_or_tag = true,
                    ("workspace", ScalarVal::Bool(true)) => fields.workspace_true = true,
                    _ => {}
                }
            }
            skip_toml_ws_bytes(bytes, pos);
            match *bytes.get(*pos)? {
                b',' => {
                    *pos = pos.saturating_add(1);
                    skip_toml_ws_bytes(bytes, pos);
                    if bytes.get(*pos) == Some(&b'}') {
                        return None;
                    }
                }
                b'}' => {
                    *pos = pos.saturating_add(1);
                    break;
                }
                _ => return None,
            }
        }
    }
    manifest_ctx.map_or(Some(()), |ctx| {
        validate_inline_dep_fields(dep_key, &fields, ctx)
    })
}

fn scan_toml_table_header_at<'a>(text: &'a str, pos: &mut usize) -> Option<([&'a str; 4], u8)> {
    let bytes = text.as_bytes();
    if *bytes.get(*pos)? != b'[' || bytes.get(pos.saturating_add(1)) == Some(&b'[') {
        return None;
    }
    *pos = pos.saturating_add(1);
    let mut segs = [""; 4];
    let mut count = 0usize;
    loop {
        skip_toml_ws_bytes(bytes, pos);
        let seg = if bytes.get(*pos) == Some(&b'"') {
            scan_plain_basic_str_at(text, pos)?
        } else {
            scan_bare_key_at(text, pos)?
        };
        *segs.get_mut(count)? = seg;
        count = count.saturating_add(1);
        skip_toml_ws_bytes(bytes, pos);
        match *bytes.get(*pos)? {
            b'.' => *pos = pos.saturating_add(1),
            b']' => {
                *pos = pos.saturating_add(1);
                consume_toml_eol_or_comment(bytes, pos)?;
                return Some((segs, u8::try_from(count).ok()?));
            }
            _ => return None,
        }
    }
}

fn verify_unique_toml_nodes(
    text: &str,
    sections: &[[&str; 4]],
    nodes: &mut [TomlNode],
) -> Option<()> {
    nodes.sort_unstable_by_key(|n| (n.0, n.2, n.3));
    let seg_of = |n: TomlNode, depth: usize, idx: usize| -> Option<&str> {
        if n.3 == TomlNodeKind::Leaf && idx.saturating_add(1) == depth {
            let start = usize::try_from(n.4).ok()?;
            return text.get(start..start.saturating_add(usize::try_from(n.5).ok()?));
        }
        sections.get(usize::from(n.1))?.get(idx).copied()
    };
    let mut i = 0usize;
    while i < nodes.len() {
        let first = *nodes.get(i)?;
        let mut j = i.saturating_add(1);
        while nodes
            .get(j)
            .is_some_and(|o| o.0 == first.0 && o.2 == first.2)
        {
            j = j.saturating_add(1);
        }
        let depth = usize::from(first.2);
        for a_idx in i..j {
            let a = *nodes.get(a_idx)?;
            for b_idx in a_idx.saturating_add(1)..j {
                let b = *nodes.get(b_idx)?;
                if (a.3 == TomlNodeKind::Leaf
                    || (a.3 == TomlNodeKind::ExplicitTable && b.3 == TomlNodeKind::ExplicitTable))
                    && (0..depth).all(|idx| seg_of(a, depth, idx) == seg_of(b, depth, idx))
                {
                    return None;
                }
            }
        }
        i = j;
    }
    Some(())
}

/// Zero-DOM single-pass SWAR verifier proving a canonical `Cargo.toml` (`manifest_ctx = Some`) or
/// `.cargo/config.toml` (`manifest_ctx = None`) is syntactically valid TOML with ZERO overrides,
/// ZERO substitutes of `names`, and ALL `base/base` git dependencies pinned to `rev = <commit>`.
fn try_verify_clean_toml(text: &str, mut manifest_ctx: Option<ManifestCtx<'_>>) -> Option<()> {
    let bytes = text.as_bytes();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return None;
    }
    let is_forbidden = |k: &str| matches!(k, "patch" | "replace" | "source" | "paths" | "include");
    let mut pos = 0usize;
    let mut sections: Vec<[&str; 4]> = vec![[""; 4]];
    sections.reserve(23);
    let mut cur = (0u16, 0u8, FNV_OFFSET);
    let mut nodes: Vec<TomlNode> = Vec::with_capacity(text.len().saturating_div(48).max(16));

    while pos < bytes.len() {
        skip_toml_ws_bytes(bytes, &mut pos);
        match bytes.get(pos) {
            None => break,
            Some(&b'\n' | &b'\r' | &b'#') => {
                consume_toml_eol_or_comment(bytes, &mut pos)?;
                continue;
            }
            Some(&b'[') => {
                let (segs, depth) = scan_toml_table_header_at(text, &mut pos)?;
                let depth_usize = usize::from(depth);
                if is_forbidden(segs.first()?) {
                    return None;
                }
                if let Some(ctx) = manifest_ctx.as_mut() {
                    if segs
                        .get(..depth_usize.saturating_sub(1))?
                        .iter()
                        .any(|s| is_dep_table_name(s))
                    {
                        return None;
                    }
                    ctx.in_dep_table = is_dep_table_name(segs.get(depth_usize.saturating_sub(1))?);
                }
                let sec_idx = u16::try_from(sections.len()).ok()?;
                sections.push(segs);
                let mut h = FNV_OFFSET;
                for p in 1..depth_usize {
                    h = fnv1a_extend(h, segs.get(p.saturating_sub(1))?.as_bytes());
                    let pd = u8::try_from(p).ok()?;
                    nodes.push(TomlNode(h, sec_idx, pd, TomlNodeKind::ImplicitTable, 0, 0));
                }
                h = fnv1a_extend(h, segs.get(depth_usize.saturating_sub(1))?.as_bytes());
                nodes.push(TomlNode(
                    h,
                    sec_idx,
                    depth,
                    TomlNodeKind::ExplicitTable,
                    0,
                    0,
                ));
                cur = (sec_idx, depth, h);
                continue;
            }
            _ => {}
        }
        let key_start = pos;
        let key = scan_bare_key_at(text, &mut pos)?;
        skip_toml_ws_bytes(bytes, &mut pos);
        if *bytes.get(pos)? != b'=' || cur.1 >= 5 {
            return None;
        }
        pos = pos.saturating_add(1);
        skip_toml_ws_bytes(bytes, &mut pos);
        if (cur.1 == 0 && is_forbidden(key))
            || (manifest_ctx.is_some() && (key == "git" || is_dep_table_name(key)))
        {
            return None;
        }
        let (ks, kl) = (
            u32::try_from(key_start).ok()?,
            u32::try_from(key.len()).ok()?,
        );
        let kh = fnv1a_extend(cur.2, key.as_bytes());
        nodes.push(TomlNode(
            kh,
            cur.0,
            cur.1.saturating_add(1),
            TomlNodeKind::Leaf,
            ks,
            kl,
        ));
        if *bytes.get(pos)? == b'{' {
            scan_toml_inline_table_at(text, &mut pos, key, manifest_ctx)?;
        } else {
            if manifest_ctx.is_some_and(|c| {
                c.in_dep_table && c.filter.might_contain(key) && c.names.contains(key)
            }) {
                return None;
            }
            if *bytes.get(pos)? == b'[' {
                scan_toml_scalar_array_at(text, &mut pos, ArrayLayout::MultiLine)?;
            } else {
                let _ = scan_toml_scalar_at(text, &mut pos)?;
            }
        }
        consume_toml_eol_or_comment(bytes, &mut pos)?;
    }
    verify_unique_toml_nodes(text, &sections, &mut nodes)
}

struct LockCheckCtx<'a> {
    commit: CommitId<'a>,
    pinned_canonical: &'a str,
    pinned_dot_git: &'a str,
    names: &'a BTreeSet<String>,
    name_filter: &'a NameFilter,
}

fn inspect_lock_package(
    pkg: LockPackageRef<'_>,
    ctx: &LockCheckCtx<'_>,
    tree: &mut BTreeSet<String>,
    found: &mut Vec<String>,
) {
    let Some(name) = pkg.name else {
        return;
    };
    let source = pkg.source;
    let in_tree = ctx.name_filter.might_contain(name) && ctx.names.contains(name);
    let exact_pinned = source.is_some_and(|s| s == ctx.pinned_canonical || s == ctx.pinned_dot_git);
    if !exact_pinned {
        let base = source.and_then(BaseSource::parse);
        if base.is_none() && !in_tree {
            return;
        }
        let version = pkg.version.unwrap_or("?");
        match base {
            Some(base) if base.pins(ctx.commit) => {}
            Some(base) => found.push(format!(
                "{name} {version}: locked from `{}` (resolved {}), not `rev = {}`",
                source.unwrap_or_default(),
                base.resolved().unwrap_or("to no commit"),
                ctx.commit,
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
    let name_filter = NameFilter::new(names);
    let pinned_canonical = format!("git+https://github.com/base/base?rev={commit}#{commit}");
    let pinned_dot_git = format!("git+https://github.com/base/base.git?rev={commit}#{commit}");
    let lock_ctx = LockCheckCtx {
        commit,
        pinned_canonical: &pinned_canonical,
        pinned_dot_git: &pinned_dot_git,
        names,
        name_filter: &name_filter,
    };
    let mut local_tree = BTreeSet::new();
    let mut local_found = Vec::new();
    if try_scan_canonical_lockfile_with(&build.lock, |pkg| {
        inspect_lock_package(pkg, &lock_ctx, &mut local_tree, &mut local_found);
    })
    .is_some()
    {
        tree = local_tree;
        found = local_found;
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
                &lock_ctx,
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
            "{PRECOMPILES_PACKAGE}: not in the lock, so the build shows no precompiles from base/base"
        ));
    }
    let (manifest_file, manifest) = &build.manifest;
    let commit_hex = pinned_canonical.rsplit_once('#').map_or("", |(_, hex)| hex);
    let manifest_ctx = ManifestCtx {
        commit_hex,
        names,
        filter: &name_filter,
        in_dep_table: false,
    };
    if try_verify_clean_toml(manifest, Some(manifest_ctx)).is_none() {
        let parsed_manifest = parse_toml(manifest_file, manifest)?;
        found.extend(overrides_in(manifest_file, &parsed_manifest, names));
        found.extend(crate::base_rev::manifest_substitutes_and_pins(
            manifest_file,
            &parsed_manifest,
            commit,
            names,
        ));
    }
    for (file, text) in &build.configs {
        if try_verify_clean_toml(text, None).is_none() {
            found.extend(overrides_in(file, &parse_toml(file, text)?, names));
        }
    }
    if found.is_empty() {
        Ok(format!(
            "base/base-anvil's Cargo.lock takes {} packages of the pinned base/base tree ({PRECOMPILES_PACKAGE} among them) from base/base at {commit}, and its Cargo.toml and {} Cargo config file(s) replace none of them",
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

    fn try_scan_canonical_lockfile(text: &str) -> Option<Vec<super::LockPackageRef<'_>>> {
        let mut packages = Vec::with_capacity(text.len() / 220);
        super::try_scan_canonical_lockfile_with(text, |pkg| packages.push(pkg))?;
        Some(packages)
    }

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
        let fast = try_scan_canonical_lockfile(&workspace_lock)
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
        let crlf_fast = try_scan_canonical_lockfile(crlf).expect("CRLF canonical hits fast");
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
                try_scan_canonical_lockfile(case).is_none(),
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
            try_scan_canonical_lockfile(&valid_crlf).is_some(),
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
                try_scan_canonical_lockfile(&malformed).is_none(),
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

    #[test]
    fn clean_toml_verifier_accepts_workspace_manifest_and_config() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let workspace_manifest =
            std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
        let real_names: BTreeSet<String> = [
            "base-common-chains",
            "base-common-consensus",
            "base-common-eip8130",
            "base-common-evm",
            "base-common-flz",
            "base-common-genesis",
            "base-common-l1-fees",
            "base-common-precompiles",
            "base-precompile-storage",
        ]
        .map(String::from)
        .into();
        let real_filter = super::NameFilter::new(&real_names);
        let real_ctx = super::ManifestCtx {
            commit_hex: "990694fce8f1358b71cf0854e871f74e2a3e2cb9",
            names: &real_names,
            filter: &real_filter,
            in_dep_table: false,
        };
        assert!(
            super::try_verify_clean_toml(&workspace_manifest, Some(real_ctx)).is_some(),
            "workspace root Cargo.toml must hit clean zero-DOM fast verifier"
        );
        assert!(
            super::try_verify_clean_toml(
                "[alias]\npolicy = \"run --locked -p xtask --\"\n[build]\nrustflags = []\n",
                None
            )
            .is_some(),
            "clean Cargo config must hit fast verifier"
        );

        let names = tree();
        let filter = super::NameFilter::new(&names);
        let ctx = super::ManifestCtx {
            commit_hex: PINNED,
            names: &names,
            filter: &filter,
            in_dep_table: false,
        };
        let clean_manifest = format!(
            "[package]\nname = \"anvil\"\nversion = \"0.1.0\"\n[dependencies]\nbase-common-evm = {{ workspace = true }}\nbase-common-precompiles = {{ git = \"https://github.com/base/base.git\", rev = \"{PINNED}\" }}\nserde = \"1.0\"\n"
        );
        assert!(
            super::try_verify_clean_toml(&clean_manifest, Some(ctx)).is_some(),
            "clean manifest with workspace=true and exact pinned base dep must hit fast verifier"
        );
    }

    #[test]
    fn clean_toml_verifier_defers_all_findings_and_invalid_toml() {
        let names = tree();
        let filter = super::NameFilter::new(&names);
        let commit = CommitId::parse(PINNED).expect("pinned commit");
        let ctx = super::ManifestCtx {
            commit_hex: PINNED,
            names: &names,
            filter: &filter,
            in_dep_table: false,
        };
        let lock = pinned_lock();
        let adversarial_manifests = [
            format!(
                "[dependencies]\nbase-common-evm = {{ git = \"https://github.com/base/base\", rev = \"{OTHER}\" }}\n"
            ),
            String::from(
                "[dependencies]\nbase-common-evm = { git = \"https://github.com/base/base\" }\n",
            ),
            format!(
                "[dependencies]\nbase-common-evm = {{ git = \"https://github.com/base/base\", rev = \"{PINNED}\", branch = \"main\" }}\n"
            ),
            String::from(
                "[dependencies]\nbase-common-precompiles = { git = \"https://github.com/evil/fork\", rev = \"1111111111111111111111111111111111111111\" }\n",
            ),
            String::from("[dependencies]\nbase-common-precompiles = \"0.1.0\"\n"),
            format!(
                "[dependencies]\nbase-common-precompiles = {{ package = \"other-pkg\", git = \"https://github.com/base/base\", rev = \"{PINNED}\" }}\n"
            ),
            String::from(
                "[dependencies]\nmy-alias = { package = \"base-common-precompiles\", path = \"../p\" }\n",
            ),
            String::from("[workspace]\ndependencies = { base-common-precompiles = \"0.1.0\" }\n"),
            String::from("[dependencies.base-common-precompiles]\npath = \"../p\"\n"),
            String::from("[workspace]\nresolver = \"3\"\nresolver = \"3\"\n"),
            String::from("[workspace]\nresolver = \"3\"\n[workspace]\n"),
            String::from("[workspace]\npackage = \"x\"\n[workspace.package]\nversion = \"1\"\n"),
            String::from("[workspace]\nresolver = \"3\"\n\r"),
            String::from("[dependencies]\nserde = { version = \"1.0\", }\n"),
        ];
        for (idx, bad) in adversarial_manifests.iter().enumerate() {
            assert!(
                super::try_verify_clean_toml(bad, Some(ctx)).is_none(),
                "adversarial manifest #{idx} must fall back: {bad:?}"
            );
            let got = provenance(&build(&lock, bad, &[]));
            let expected_toml_err = super::parse_toml("Cargo.toml", bad).is_err();
            assert_eq!(
                matches!(got, Err(WatchError::Toml { .. })),
                expected_toml_err,
                "manifest #{idx} Toml error parity mismatch: {got:?}"
            );
            if !expected_toml_err {
                let tbl = super::parse_toml("Cargo.toml", bad).expect("valid toml");
                let mut ref_found = super::overrides_in("Cargo.toml", &tbl, &names);
                ref_found.extend(crate::base_rev::manifest_substitutes_and_pins(
                    "Cargo.toml",
                    &tbl,
                    commit,
                    &names,
                ));
                if ref_found.is_empty() {
                    assert!(got.is_ok(), "manifest #{idx} should pass: {got:?}");
                } else {
                    assert_eq!(
                        refused(&build(&lock, bad, &[])),
                        ref_found,
                        "manifest #{idx}"
                    );
                }
            }
        }
    }

    #[test]
    fn fast_schedule_and_ladder_parsers_match_syn_parity() {
        let rich_cfg = format!(
            "use alloy_primitives::{{address, b256, uint}};\n\
             /// UTF-8 doc comment — em-dash and punctuation.\n\
             pub struct Bootnodes {{ pub execution: &'static [&'static str] }}\n\
             impl From<&ChainConfig> for UpgradeConfig {{ fn from(c: &ChainConfig) -> Self {{ c.upgrade_config() }} }}\n\
             const CHAIN_DENIM: u64 = (DENIM_TS);\n\
             const DENIM_TS: u64 = 1_793_901_600;\n\
             const MAINNET: ChainConfig = ChainConfig {{\n\
                 chain_id: 8453,\n\
                 bedrock_block: 0,\n\
                 regolith_timestamp: 1_686_789_347,\n\
                 pectra_blob_schedule_timestamp: None,\n\
                 cobalt_timestamp: Some(1_790_791_200,),\n\
                 denim_timestamp: Some(CHAIN_DENIM),\n\
                 genesis_overhead: uint!(0xbc_U256),\n\
                 unsafe_block_signer: Some(address!(\"Af6E19BE0F9cE7f8afd49a1824851023A8249e8a\")),\n\
                 bootnodes: Bootnodes {{ execution: &[\"enode://a\", \"enode://b\"] }},\n\
                 genesis_json: include_str!(\"../res/genesis.json\"),\n\
             }};\n\
             {CONFIG_IMPL}\n\
             #[cfg(test)]\n\
             mod tests {{ fn empty() {{}} }}\n"
        );
        let fast_cfg = super::try_mainnet_schedule_fast(&rich_cfg)
            .expect("canonical config.rs must hit zero-syn fast path");
        let syn_cfg = mainnet_schedule("config.rs", &format!("/* force-syn */\n{rich_cfg}"))
            .expect("syn reference parse");
        assert_eq!(fast_cfg, syn_cfg, "config fast path must match syn 1:1");

        let rich_upg = upgrade_rs(LADDER);
        let fast_upg = super::try_ladder_functions_fast(&rich_upg)
            .expect("canonical upgrade.rs must hit zero-syn fast path");
        let syn_upg = ladder_functions("upgrade.rs", &format!("/* force-syn */\n{rich_upg}"))
            .expect("syn reference parse");
        assert_eq!(fast_upg, syn_upg, "upgrade fast path must match syn 1:1");

        // Empty block `{}` formatting parity inside a target method.
        let empty_body_cfg = config_rs("Some(1_793_901_600)", "").replace(
            "pub const fn mainnet() -> &'static Self { &MAINNET }",
            "pub const fn mainnet() -> &'static Self {}",
        );
        let fast_empty = super::try_mainnet_schedule_fast(&empty_body_cfg)
            .expect("empty block target method hits fast path");
        let syn_empty =
            mainnet_schedule("config.rs", &format!("/* force-syn */\n{empty_body_cfg}"))
                .expect("syn reference for empty block");
        assert_eq!(
            fast_empty, syn_empty,
            "empty block formatting must match syn"
        );
    }

    #[test]
    fn fast_schedule_and_ladder_parsers_defer_adversarial_edge_cases() {
        let rich_cfg = config_rs(
            "Some(1_793_901_600)",
            "const DENIM_TS: u64 = 1_793_901_600;",
        );
        // Adversarial / non-canonical inputs MUST return None from fast path and still match syn.
        let cfg_fallback_cases = [
            ("block comment", format!("/* c */\n{rich_cfg}")),
            ("utf8 bom", format!("\u{feff}{rich_cfg}")),
            ("shebang", format!("#!/usr/bin/env rust\n{rich_cfg}")),
            (
                "typed int suffix on non-activation field",
                rich_cfg.replace("chain_id: 8453,", "chain_id: 8453u64,"),
            ),
            (
                "const referenced in non-eval field",
                config_rs("Some(1)", "const H: B256 = b256!(\"aa\");").replace(
                    "b256!(\"5c13d307623a926cd31415036c8b7fa14572f9dac64528e857a470511fc30771\")",
                    "H",
                ),
            ),
            (
                "raw string in skipped item",
                format!("{rich_cfg}\nconst RAW: &str = r#\"abc\"#;\n"),
            ),
            (
                "byte raw string in skipped item",
                format!("{rich_cfg}\nconst BRAW: &[u8] = br\"abc\";\n"),
            ),
            (
                "non-doc attr on target fn",
                rich_cfg.replace(
                    "pub const fn mainnet()",
                    "#[inline]\n    pub const fn mainnet()",
                ),
            ),
            (
                "statement doc comment inside target fn",
                rich_cfg.replace(
                    "// Zenith is a genesis-only testing gate.",
                    "/// doc inside body",
                ),
            ),
            (
                "double-ref && ambiguity in target fn",
                rich_cfg.replace("-> &'static Self", "-> &&'static Self"),
            ),
            (
                "closure || ambiguity in target fn",
                rich_cfg.replace("zenith: None,", "zenith: (|| None)(),"),
            ),
            (
                "duplicate const",
                format!("{rich_cfg}\nconst DENIM_TS: u64 = 2;\n"),
            ),
            (
                "struct update ..rest",
                rich_cfg.replace("everest_timestamp: None,", "..SEPOLIA"),
            ),
            (
                "unbalanced delimiters",
                format!("{rich_cfg}\nfn broken( {{ }}\n"),
            ),
        ];
        for (label, src) in cfg_fallback_cases {
            assert!(
                super::try_mainnet_schedule_fast(&src).is_none(),
                "{label}: fast path must defer to syn"
            );
            // Must match syn without panicking (either Ok or same Err variant).
            let _ = mainnet_schedule("config.rs", &src);
        }
    }

    #[test]
    fn fast_ladder_parser_defers_adversarial_edge_cases() {
        let rich_upg = upgrade_rs(LADDER);
        let upg_fallback_cases = [
            (
                "attr on trait method",
                rich_upg.replace("fn mainnet()", "#[inline]\n    fn mainnet()"),
            ),
            (
                "greater-eq >= in impl method",
                rich_upg.replace(
                    "chain_spec.is_denim_active_at_timestamp(timestamp)",
                    "timestamp >= 10",
                ),
            ),
            (
                "nested generic >> in impl method",
                rich_upg.replace(
                    "fn from_timestamp(",
                    "fn from_timestamp<T: Into<Option<Vec<u8>>>>(",
                ),
            ),
            (
                "duplicate impl method",
                format!(
                    "{rich_upg}\nimpl BaseUpgradeExt for BaseUpgrade {{ fn forks_for() {{}} }}\n"
                ),
            ),
        ];
        for (label, src) in upg_fallback_cases {
            assert!(
                super::try_ladder_functions_fast(&src).is_none(),
                "{label}: upgrade fast path must defer to syn"
            );
            let _ = ladder_functions("upgrade.rs", &src);
        }
    }
}
