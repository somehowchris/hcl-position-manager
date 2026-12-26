//! The pure recipe evaluator (design §3.4, §5.1 "Recipe IR").
//!
//! [`eval`] interprets a [`TypedExpr`] against a [`Scope`] of concrete values. It does no I/O
//! and never wraps: integer arithmetic is checked (`+ - * /` on `U256`, `/` floors), a negative
//! intermediate is an error, a comprehension over more than [`MAX_COLLECTION`] elements is an
//! error, an evaluation that produces more than [`MAX_WORK`] elements in all is an error, and a
//! read that is unavailable at the pinned block fails the expression with `E6001` instead of
//! reading as zero. Maps iterate in ascending key order, so a result never depends
//! on the order values were built in. An ABI call site evaluates to its calldata.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use hpm_domain::{AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode};
use hpm_execution_ir::model::{
    AbiValue, InitialFunding, Observed, ReadEntry, ReadValues, Reversibility,
};
use smallvec::SmallVec;

use super::{
    BinaryOp, COLLECTION_CODE, Coercion, Literal, MAX_COLLECTION, MAX_WORK, Node, PlanVar, Slot,
    TypedExpr, TypedFor, builtins,
};
use crate::abi_shape::{AbiShapeError, encode_call};

/// A recipe value.
#[expect(clippy::exhaustive_enums, reason = "closed recipe value kinds")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipeValue {
    /// A `bool`.
    Bool(bool),
    /// A `uint`, `quantity` or `bps`.
    Uint(U256),
    /// An `int`.
    Int(I256),
    /// An `address`.
    Address(Address),
    /// `bytes`.
    Bytes(Bytes),
    /// `bytesN`, left-aligned, with its width.
    FixedBytes(B256, u8),
    /// A `string`.
    Text(String),
    /// An `asset`.
    Asset(AssetId),
    /// A list.
    List(Vec<Self>),
    /// A map, in ascending key order.
    Map(BTreeMap<MapKey, Self>),
    /// A tuple, with each field's name if it has one.
    Tuple(Vec<(Option<String>, Self)>),
    /// A reversibility, from `reversible()`, `permanent()`, `locked_until()` or
    /// `queued_exit()`.
    Reversibility(Reversibility),
    /// The calldata of an ABI call site.
    Call(Bytes),
}

impl RecipeValue {
    /// The recipe value of a decoded ABI value.
    #[must_use]
    pub fn from_abi(value: &AbiValue) -> Self {
        match value {
            AbiValue::Bool(flag) => Self::Bool(*flag),
            AbiValue::Uint(number, _) => Self::Uint(*number),
            AbiValue::Int(number, _) => Self::Int(*number),
            AbiValue::Address(address) => Self::Address(*address),
            AbiValue::FixedBytes(word, len) => Self::FixedBytes(*word, *len),
            AbiValue::Bytes(raw) => Self::Bytes(Bytes::clone(raw)),
            AbiValue::Text(text) => Self::Text(String::from(text.as_str())),
            AbiValue::Array(items) => Self::List(items.iter().map(Self::from_abi).collect()),
            AbiValue::Tuple(fields) => Self::Tuple(
                fields
                    .iter()
                    .map(|(name, field)| (name.as_deref().map(String::from), Self::from_abi(field)))
                    .collect(),
            ),
        }
    }

    /// The ABI value of a call argument. Widths are the widest; encoding checks the value
    /// fits its parameter.
    ///
    /// # Errors
    ///
    /// Returns [`RecipeError::Kind`] for an asset, map, reversibility or call value, which
    /// have no ABI form.
    pub fn into_abi(self) -> Result<AbiValue, RecipeError> {
        Ok(match self {
            Self::Bool(flag) => AbiValue::Bool(flag),
            Self::Uint(number) => AbiValue::Uint(number, 256),
            Self::Int(number) => AbiValue::Int(number, 256),
            Self::Address(address) => AbiValue::Address(address),
            Self::Bytes(raw) => AbiValue::Bytes(raw),
            Self::FixedBytes(word, len) => AbiValue::FixedBytes(word, len),
            Self::Text(text) => AbiValue::Text(text),
            Self::List(items) => AbiValue::Array(
                items
                    .into_iter()
                    .map(Self::into_abi)
                    .collect::<Result<_, _>>()?,
            ),
            Self::Tuple(fields) => AbiValue::Tuple(
                fields
                    .into_iter()
                    .map(|(name, field)| Ok((name, field.into_abi()?)))
                    .collect::<Result<_, RecipeError>>()?,
            ),
            Self::Asset(_) | Self::Map(_) | Self::Reversibility(_) | Self::Call(_) => {
                return Err(RecipeError::Kind {
                    expected: "a value with an ABI encoding",
                });
            }
        })
    }
}

/// A map key: a `string`, an `address` or a `uint`. A map holds keys of one kind, so the
/// derived order is ascending text bytes, address bytes or number.
#[expect(clippy::exhaustive_enums, reason = "closed map key kinds")]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MapKey {
    /// A `string` key.
    Text(String),
    /// An `address` key.
    Address(Address),
    /// A `uint` key.
    Uint(U256),
}

impl MapKey {
    /// The key of a value.
    ///
    /// # Errors
    ///
    /// Returns [`RecipeError::Kind`] for a value that is not a string, address or uint.
    pub fn from_value(value: RecipeValue) -> Result<Self, RecipeError> {
        match value {
            RecipeValue::Text(text) => Ok(Self::Text(text)),
            RecipeValue::Address(address) => Ok(Self::Address(address)),
            RecipeValue::Uint(number) => Ok(Self::Uint(number)),
            _ => Err(RecipeError::Kind {
                expected: "a string, address or uint key",
            }),
        }
    }

    /// The key of a borrowed value.
    ///
    /// # Errors
    ///
    /// As [`MapKey::from_value`].
    pub fn from_ref(value: &RecipeValue) -> Result<Self, RecipeError> {
        match value {
            RecipeValue::Text(text) => Ok(Self::Text(String::from(text.as_str()))),
            RecipeValue::Address(address) => Ok(Self::Address(*address)),
            RecipeValue::Uint(number) => Ok(Self::Uint(*number)),
            _ => Err(RecipeError::Kind {
                expected: "a string, address or uint key",
            }),
        }
    }

    /// The key as a value.
    #[must_use]
    pub fn into_value(self) -> RecipeValue {
        match self {
            Self::Text(text) => RecipeValue::Text(text),
            Self::Address(address) => RecipeValue::Address(address),
            Self::Uint(number) => RecipeValue::Uint(number),
        }
    }
}

impl fmt::Display for MapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Address(address) => f.write_str(&address.to_checksum(None)),
            Self::Uint(number) => write!(f, "{number}"),
        }
    }
}

/// Why a recipe could not be evaluated.
#[expect(clippy::exhaustive_enums, reason = "closed recipe evaluation failures")]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecipeError {
    /// A value the expression needs was not read at the pinned block.
    #[error("`{what}` is unavailable at the pinned block")]
    Unavailable {
        /// The read or quote.
        what: String,
    },
    /// Checked arithmetic overflowed.
    #[error("`{op}` overflows 256 bits")]
    Overflow {
        /// The operator or builtin.
        op: &'static str,
    },
    /// A subtraction went below zero.
    #[error("`{op}` has a negative intermediate")]
    Negative {
        /// The operator or builtin.
        op: &'static str,
    },
    /// A division by zero.
    #[error("division by zero")]
    DivisionByZero,
    /// A comprehension or `range` over [`MAX_COLLECTION`] elements.
    #[error("a recipe collection of {len} elements exceeds {max}")]
    TooLarge {
        /// Elements it would hold.
        len: usize,
        /// The bound, [`MAX_COLLECTION`].
        max: usize,
    },
    /// An evaluation that produces more than [`MAX_WORK`] elements in all.
    #[error("a recipe evaluation produces more than {max} elements")]
    OverBudget {
        /// The bound, [`MAX_WORK`].
        max: usize,
    },
    /// A map has no such key.
    #[error("no key `{key}`")]
    MissingKey {
        /// The key.
        key: String,
    },
    /// A list has no such index.
    #[error("index {index} is past the end of a list of {len}")]
    OutOfRange {
        /// The index.
        index: U256,
        /// The list length.
        len: usize,
    },
    /// A map comprehension or `merge` produced a key twice.
    #[error("key `{key}` occurs twice")]
    DuplicateKey {
        /// The key.
        key: String,
    },
    /// A native asset where a token address is needed.
    #[error("a native asset has no token address")]
    NativeAsset,
    /// A root the type checker accepted has no value in this scope.
    #[error("`{name}` has no value in this scope")]
    Unbound {
        /// The root.
        name: String,
    },
    /// A builtin argument outside its domain.
    #[error("`{builtin}`: {reason}")]
    Invalid {
        /// The builtin.
        builtin: &'static str,
        /// What is wrong.
        reason: &'static str,
    },
    /// A value of another kind than the type checker promised.
    #[error("expected {expected}")]
    Kind {
        /// What was expected.
        expected: &'static str,
    },
    /// Encoding a call failed.
    #[error(transparent)]
    Abi(#[from] AbiShapeError),
}

impl RecipeError {
    /// Stable diagnostic code.
    ///
    /// An unavailable read blocks the intent with `E6001` (design §4.2 "Observation"); a
    /// collection over 256 elements or an evaluation over its work budget is `E2112` (design
    /// §3.4; `E2013` on this branch's base until the registry has `E2112`); a native asset where a token
    /// address is needed is `E3101` (§3.4 "Coercions"); a root without a value is `E2110`; an
    /// encoding failure keeps its own code. Every other failure is a value outside its type's
    /// domain (overflow, a negative intermediate, division by zero, a missing key or index, a
    /// duplicate key, an invalid builtin argument), for which §3.7 has `E3107`.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Unavailable { .. } => DiagCode::E6001,
            Self::TooLarge { .. } | Self::OverBudget { .. } => COLLECTION_CODE,
            Self::NativeAsset => DiagCode::E3101,
            Self::Unbound { .. } => DiagCode::E2110,
            Self::Abi(err) => err.diag_code(),
            Self::Overflow { .. }
            | Self::Negative { .. }
            | Self::DivisionByZero
            | Self::MissingKey { .. }
            | Self::OutOfRange { .. }
            | Self::DuplicateKey { .. }
            | Self::Invalid { .. }
            | Self::Kind { .. } => DiagCode::E3107,
        }
    }

    pub(super) const fn invalid(builtin: &'static str, reason: &'static str) -> Self {
        Self::Invalid { builtin, reason }
    }
}

/// The plan variables of one action (design §3.3); `None` where the action kind has none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanValues {
    /// `plan.amount`.
    pub amount: Option<U256>,
    /// `plan.amount0`.
    pub amount0: Option<U256>,
    /// `plan.amount1`.
    pub amount1: Option<U256>,
    /// `plan.coupled_increase`.
    pub coupled_increase: Option<U256>,
    /// `plan.observed`.
    pub observed: Option<U256>,
    /// `plan.deadline`.
    pub deadline: Option<u64>,
}

impl PlanValues {
    fn get(&self, var: PlanVar) -> Option<U256> {
        match var {
            PlanVar::Amount => self.amount,
            PlanVar::Amount0 => self.amount0,
            PlanVar::Amount1 => self.amount1,
            PlanVar::CoupledIncrease => self.coupled_increase,
            PlanVar::Observed => self.observed,
            PlanVar::Deadline => self.deadline.map(U256::from),
        }
    }
}

/// The first step of a deferred action, for `pending.*` in its `settle` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingValues {
    /// `pending.id`.
    pub id: U256,
    /// `pending.included_at`.
    pub included_at: u64,
}

/// The matched event, for `log.*` in a `yields_discovered` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogValues {
    /// Decoded event fields by name.
    pub fields: BTreeMap<String, RecipeValue>,
    /// `log.emitter`.
    pub emitter: Address,
    /// `log.origin`: the origin key the emitter maps to.
    pub origin: String,
}

/// The candidate pool, for `pool.*` in a venue's eligibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolValues {
    /// `pool.address`.
    pub address: Address,
    /// `pool.family`.
    pub family: String,
}

static NO_VALUES: BTreeMap<String, RecipeValue> = BTreeMap::new();
static NO_ADDRESSES: BTreeMap<String, Address> = BTreeMap::new();

/// Borrowed view over either an opaque [`ReadValues`] or a live session's
/// `BTreeMap<String, ReadEntry>`, allowing recipe evaluation with zero map cloning.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReadMapRef<'a> {
    Values(&'a ReadValues),
    Map(&'a BTreeMap<String, ReadEntry>),
}

impl<'a> ReadMapRef<'a> {
    #[must_use]
    pub(crate) fn get(self, name: &str) -> Option<&'a ReadEntry> {
        match self {
            Self::Values(values) => values.get(name),
            Self::Map(map) => map.get(name),
        }
    }
}

/// The concrete values of a recipe's roots for one resource instance.
///
/// Built with [`Scope::new`] and the `with_*` methods; a root the scope was not given has no
/// value, and evaluating it is [`RecipeError::Unbound`].
#[derive(Clone, Debug)]
pub struct Scope<'a> {
    account: Address,
    block: &'a BlockRef,
    max_slippage_bps: Bps,
    id: Option<U256>,
    initial: Option<InitialFunding>,
    attrs: &'a BTreeMap<String, RecipeValue>,
    reads: Option<ReadMapRef<'a>>,
    contracts: &'a BTreeMap<String, Address>,
    deployments: &'a BTreeMap<String, Address>,
    each: Option<(&'a str, &'a RecipeValue)>,
    quotes: Option<ReadMapRef<'a>>,
    plan: PlanValues,
    vars: &'a BTreeMap<String, RecipeValue>,
    pending: Option<PendingValues>,
    log: Option<&'a LogValues>,
    pool: Option<&'a PoolValues>,
}

impl<'a> Scope<'a> {
    /// A scope for the holder `account` at the pinned `block`, under a mandate allowing
    /// `max_slippage_bps` (for `min_out` and `max_in`).
    #[must_use]
    pub const fn new(account: Address, block: &'a BlockRef, max_slippage_bps: Bps) -> Self {
        Self {
            account,
            block,
            max_slippage_bps,
            id: None,
            initial: None,
            attrs: &NO_VALUES,
            reads: None,
            contracts: &NO_ADDRESSES,
            deployments: &NO_ADDRESSES,
            each: None,
            quotes: None,
            plan: PlanValues {
                amount: None,
                amount0: None,
                amount1: None,
                coupled_increase: None,
                observed: None,
                deadline: None,
            },
            vars: &NO_VALUES,
            pending: None,
            log: None,
            pool: None,
        }
    }

    /// With `self.id`.
    #[must_use]
    pub const fn with_id(mut self, id: U256) -> Self {
        self.id = Some(id);
        self
    }

    /// With `self.initial`.
    #[must_use]
    pub const fn with_initial(mut self, initial: InitialFunding) -> Self {
        self.initial = Some(initial);
        self
    }

    /// With `self.<attr>` values.
    #[must_use]
    pub const fn with_attrs(mut self, attrs: &'a BTreeMap<String, RecipeValue>) -> Self {
        self.attrs = attrs;
        self
    }

    /// With `read.<name>` values.
    #[must_use]
    pub const fn with_reads(mut self, reads: &'a ReadValues) -> Self {
        self.reads = Some(ReadMapRef::Values(reads));
        self
    }

    /// With borrowed `read.<name>` values from a [`ReadMapRef`].
    #[must_use]
    pub(crate) const fn with_reads_ref(mut self, reads: ReadMapRef<'a>) -> Self {
        self.reads = Some(reads);
        self
    }

    /// With `contract.<c>` addresses on the position's chain.
    #[must_use]
    pub const fn with_contracts(mut self, contracts: &'a BTreeMap<String, Address>) -> Self {
        self.contracts = contracts;
        self
    }

    /// With `deployment.<d>` addresses on the position's chain.
    #[must_use]
    pub const fn with_deployments(mut self, deployments: &'a BTreeMap<String, Address>) -> Self {
        self.deployments = deployments;
        self
    }

    /// With the current `for_each` element.
    #[must_use]
    pub const fn with_each(mut self, key: &'a str, value: &'a RecipeValue) -> Self {
        self.each = Some((key, value));
        self
    }

    /// With `quote.<name>` values.
    #[must_use]
    pub const fn with_quotes(mut self, quotes: &'a ReadValues) -> Self {
        self.quotes = Some(ReadMapRef::Values(quotes));
        self
    }

    /// With borrowed `quote.<name>` values from a [`ReadMapRef`].
    #[must_use]
    pub(crate) const fn with_quotes_ref(mut self, quotes: ReadMapRef<'a>) -> Self {
        self.quotes = Some(quotes);
        self
    }

    /// With `plan.*` values.
    #[must_use]
    pub const fn with_plan(mut self, plan: PlanValues) -> Self {
        self.plan = plan;
        self
    }

    /// With `vars.<name>` values.
    #[must_use]
    pub const fn with_vars(mut self, vars: &'a BTreeMap<String, RecipeValue>) -> Self {
        self.vars = vars;
        self
    }

    /// With `pending.*`.
    #[must_use]
    pub const fn with_pending(mut self, pending: PendingValues) -> Self {
        self.pending = Some(pending);
        self
    }

    /// With `log.*`.
    #[must_use]
    pub const fn with_log(mut self, log: &'a LogValues) -> Self {
        self.log = Some(log);
        self
    }

    /// With `pool.*`.
    #[must_use]
    pub const fn with_pool(mut self, pool: &'a PoolValues) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The position's chain (the pinned block's).
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.block.chain
    }

    /// The mandate's slippage bound.
    #[must_use]
    pub const fn max_slippage_bps(&self) -> Bps {
        self.max_slippage_bps
    }
}

/// Evaluates `expr` in `scope`.
///
/// # Errors
///
/// Returns the first [`RecipeError`]; [`RecipeError::diag_code`] gives its code.
pub fn eval(expr: &TypedExpr, scope: &Scope<'_>) -> Result<RecipeValue, RecipeError> {
    Evaluator {
        scope,
        locals: Vec::new(),
        verified_keyed_reads: Vec::new(),
        work: 0,
    }
    .value(expr)
}

/// A local comprehension binding, borrowing `'s`-lifetime scope values or keys directly
/// whenever possible to avoid per-iteration deep clones.
enum LocalVal<'s> {
    Owned(RecipeValue),
    Borrowed(&'s RecipeValue),
    BorrowedKey(&'s MapKey),
    BorrowedTextKey(&'s str),
    BorrowedAbi(&'s AbiValue),
    UintKey(U256),
}

impl<'s> LocalVal<'s> {
    const fn as_ref(&self) -> RefVal<'_> {
        match self {
            Self::Owned(value) => RefVal::Recipe(value),
            Self::Borrowed(value) => RefVal::Recipe(value),
            Self::BorrowedKey(key) => RefVal::MapKey(key),
            Self::BorrowedTextKey(text) => RefVal::Text(text),
            Self::BorrowedAbi(abi) => RefVal::Abi(abi),
            Self::UintKey(number) => RefVal::Uint(*number),
        }
    }

    const fn as_scope_ref(&self) -> Option<RefVal<'s>> {
        match self {
            Self::Owned(_) => None,
            Self::Borrowed(value) => Some(RefVal::Recipe(value)),
            Self::BorrowedKey(key) => Some(RefVal::MapKey(key)),
            Self::BorrowedTextKey(text) => Some(RefVal::Text(text)),
            Self::BorrowedAbi(abi) => Some(RefVal::Abi(abi)),
            Self::UintKey(number) => Some(RefVal::Uint(*number)),
        }
    }
}

/// A zero-copy borrowed recipe value view.
#[derive(Clone, Copy)]
enum RefVal<'a> {
    Recipe(&'a RecipeValue),
    Abi(&'a AbiValue),
    MapKey(&'a MapKey),
    Text(&'a str),
    Uint(U256),
}

/// Either a `'s`-borrowed value or a newly materialized owned value.
enum MaybeRef<'s> {
    Ref(RefVal<'s>),
    Owned(RecipeValue),
}

impl MaybeRef<'_> {
    const fn as_ref(&self) -> RefVal<'_> {
        match self {
            Self::Ref(value) => *value,
            Self::Owned(value) => RefVal::Recipe(value),
        }
    }
}

/// Borrowed reference to a keyed read/quote entry in `Scope`.
#[derive(Clone, Copy)]
struct KeyedReadRef<'e, 's> {
    root: &'static str,
    name: &'e str,
    entries: &'s BTreeMap<String, Observed<AbiValue>>,
}

struct Evaluator<'e, 's> {
    scope: &'s Scope<'s>,
    locals: Vec<(&'e str, LocalVal<'s>)>,
    /// Keyed reads/quotes already verified free of `Observed::Unavailable` (`E6001`) during this
    /// evaluation (sound because `scope` is immutable for the lifetime of `eval`).
    verified_keyed_reads: Vec<(&'static str, &'e str)>,
    /// Elements produced so far, against [`MAX_WORK`].
    work: usize,
}

impl<'e, 's> Evaluator<'e, 's> {
    fn keyed_read_of(&self, expr: &'e TypedExpr) -> Option<KeyedReadRef<'e, 's>> {
        let (reads, root, name) = match &expr.node {
            Node::Slot(Slot::Read(name)) => (self.scope.reads, "read", name.as_str()),
            Node::Slot(Slot::Quote(name)) => (self.scope.quotes, "quote", name.as_str()),
            _ => return None,
        };
        match reads.and_then(|map| map.get(name)) {
            Some(ReadEntry::Keyed(entries)) => Some(KeyedReadRef {
                root,
                name,
                entries,
            }),
            _ => None,
        }
    }

    fn ensure_keyed_all_known(
        &mut self,
        root: &'static str,
        name: &'e str,
        entries: &BTreeMap<String, Observed<AbiValue>>,
    ) -> Result<(), RecipeError> {
        if self
            .verified_keyed_reads
            .iter()
            .any(|&(r, n)| r == root && n == name)
        {
            return Ok(());
        }
        for observed in entries.values() {
            let _ = known(observed, root, name)?;
        }
        self.verified_keyed_reads.push((root, name));
        Ok(())
    }

    /// Whether `expr` can be resolved purely into a `'s`-lifetime [`RefVal`] without cloning
    /// any enclosing collection. Used inside [`Self::resolve_scope_ref`] for `Node::Index` so
    /// key-before-base evaluation order is strictly preserved.
    fn is_scope_borrowable(&self, expr: &'e TypedExpr) -> bool {
        match &expr.node {
            Node::Slot(
                Slot::Attr(_)
                | Slot::Var(_)
                | Slot::EachValue
                | Slot::EachKey
                | Slot::LogField(_)
                | Slot::LogOrigin
                | Slot::PoolFamily,
            ) => true,
            Node::Slot(Slot::Read(name)) => matches!(
                self.scope.reads.and_then(|map| map.get(name)),
                Some(ReadEntry::Single(_))
            ),
            Node::Slot(Slot::Quote(name)) => matches!(
                self.scope.quotes.and_then(|map| map.get(name)),
                Some(ReadEntry::Single(_))
            ),
            Node::Local(name) => self
                .locals
                .iter()
                .rev()
                .find(|(local, _)| *local == name)
                .is_some_and(|(_, val)| val.as_scope_ref().is_some()),
            Node::Field { base, .. } => self.is_scope_borrowable(base),
            Node::Index { base, .. } => {
                self.keyed_read_of(base).is_some() || self.is_scope_borrowable(base)
            }
            _ => false,
        }
    }

    /// Attempts a single-pass zero-copy resolution of `expr` into a `'s`-lifetime [`RefVal`],
    /// disjoint from `&mut self`. Returns `Ok(None)` without side effects when `expr` is not
    /// scope-borrowable.
    fn resolve_scope_ref(
        &mut self,
        expr: &'e TypedExpr,
    ) -> Result<Option<RefVal<'s>>, RecipeError> {
        match &expr.node {
            Node::Slot(Slot::Attr(name)) => {
                fetch_ref(self.scope.attrs, name, "self").map(|v| Some(RefVal::Recipe(v)))
            }
            Node::Slot(Slot::Var(name)) => {
                fetch_ref(self.scope.vars, name, "vars").map(|v| Some(RefVal::Recipe(v)))
            }
            Node::Slot(Slot::EachValue) => self
                .scope
                .each
                .map(|(_, value)| Some(RefVal::Recipe(value)))
                .ok_or_else(|| unbound("each")),
            Node::Slot(Slot::EachKey) => self
                .scope
                .each
                .map(|(key, _)| Some(RefVal::Text(key)))
                .ok_or_else(|| unbound("each")),
            Node::Slot(Slot::LogField(name)) => self
                .scope
                .log
                .ok_or_else(|| unbound("log"))
                .and_then(|log| fetch_ref(&log.fields, name, "log"))
                .map(|v| Some(RefVal::Recipe(v))),
            Node::Slot(Slot::LogOrigin) => self
                .scope
                .log
                .map(|log| Some(RefVal::Text(log.origin.as_str())))
                .ok_or_else(|| unbound("log")),
            Node::Slot(Slot::PoolFamily) => self
                .scope
                .pool
                .map(|pool| Some(RefVal::Text(pool.family.as_str())))
                .ok_or_else(|| unbound("pool")),
            Node::Slot(Slot::Read(name)) => match self.scope.reads.and_then(|map| map.get(name)) {
                Some(ReadEntry::Single(observed)) => {
                    known(observed, "read", name).map(|abi| Some(RefVal::Abi(abi)))
                }
                _ => Ok(None),
            },
            Node::Slot(Slot::Quote(name)) => {
                match self.scope.quotes.and_then(|map| map.get(name)) {
                    Some(ReadEntry::Single(observed)) => {
                        known(observed, "quote", name).map(|abi| Some(RefVal::Abi(abi)))
                    }
                    _ => Ok(None),
                }
            }
            Node::Local(name) => match self.locals.iter().rev().find(|(local, _)| *local == name) {
                Some((_, val)) => Ok(val.as_scope_ref()),
                None => Err(unbound(name)),
            },
            Node::Field {
                base,
                position,
                name,
            } => self.resolve_scope_ref(base)?.map_or(Ok(None), |base_ref| {
                ref_field(base_ref, *position, name.as_deref()).map(Some)
            }),
            Node::Index { base, key } => {
                // Fast path: `read.<x>[key]` / `quote.<x>[key]` with a single map lookup.
                if let Some(KeyedReadRef {
                    root,
                    name,
                    entries,
                }) = self.keyed_read_of(base)
                {
                    if matches!(&key.node, Node::Slot(Slot::EachKey)) {
                        let (each_key, _) = self.scope.each.ok_or_else(|| unbound("each"))?;
                        let entry =
                            entries
                                .get(each_key)
                                .ok_or_else(|| RecipeError::MissingKey {
                                    key: String::from(each_key),
                                })?;
                        return known(entry, root, name).map(|abi| Some(RefVal::Abi(abi)));
                    }
                    if let Some(key_ref) = self.resolve_scope_ref(key)? {
                        return keyed_index_ref_borrowed(entries, key_ref, root, name)
                            .map(|abi| Some(RefVal::Abi(abi)));
                    }
                    if let Some(local_key) = self.resolve_local_ref(key) {
                        return keyed_index_ref_borrowed(entries, local_key?, root, name)
                            .map(|abi| Some(RefVal::Abi(abi)));
                    }
                    let key_val = self.value(key)?;
                    return keyed_index_ref(entries, MaybeRef::Owned(key_val), root, name)
                        .map(|abi| Some(RefVal::Abi(abi)));
                }
                if !self.is_scope_borrowable(base) {
                    return Ok(None);
                }
                // Preserve exact key-before-base evaluation order.
                let key_val = self.eval_maybe_ref(key)?;
                self.resolve_scope_ref(base)?
                    .map_or(Ok(None), |base_ref| ref_index(base_ref, key_val).map(Some))
            }
            _ => Ok(None),
        }
    }

    /// Borrows a `Node::Local` + `Node::Field` chain directly from `self.locals` (covering
    /// `LocalVal::Owned` bindings as well as borrowed ones) with zero mutation.
    fn resolve_local_ref<'r>(
        &'r self,
        expr: &TypedExpr,
    ) -> Option<Result<RefVal<'r>, RecipeError>> {
        match &expr.node {
            Node::Local(name) => Some(
                self.locals
                    .iter()
                    .rev()
                    .find(|(local, _)| *local == name)
                    .map(|(_, value)| value.as_ref())
                    .ok_or_else(|| unbound(name)),
            ),
            Node::Field {
                base,
                position,
                name,
            } => self
                .resolve_local_ref(base)
                .map(|res| res.and_then(|val| ref_field(val, *position, name.as_deref()))),
            _ => None,
        }
    }

    fn eval_maybe_ref(&mut self, expr: &'e TypedExpr) -> Result<MaybeRef<'s>, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return Ok(MaybeRef::Ref(borrowed));
        }
        self.value(expr).map(MaybeRef::Owned)
    }

    fn eval_map_key(&mut self, expr: &'e TypedExpr) -> Result<MapKey, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return ref_to_map_key(borrowed);
        }
        if let Some(res) = self.resolve_local_ref(expr) {
            return ref_to_map_key(res?);
        }
        MapKey::from_value(self.value(expr)?)
    }

    fn value(&mut self, expr: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return Ok(ref_to_owned(borrowed));
        }
        if let Some(borrowed) = self.resolve_local_ref(expr) {
            return borrowed.map(ref_to_owned);
        }
        match &expr.node {
            Node::Literal(literal) => Ok(literal_value(literal)),
            Node::Slot(slot) => self.slot(slot),
            Node::Field {
                base,
                position,
                name,
            } => field(self.value(base)?, *position, name.as_deref()),
            Node::Index { base, key } => self.index_non_scope(base, key),
            Node::Not(operand) => Ok(RecipeValue::Bool(!self.bool(operand)?)),
            Node::Binary { op, lhs, rhs } => self.binary(*op, lhs, rhs),
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                if self.bool(condition)? {
                    self.value(then)
                } else {
                    self.value(otherwise)
                }
            }
            Node::List(items) => self.values(items).map(RecipeValue::List),
            Node::Tuple(fields) => fields
                .iter()
                .map(|(name, field)| Ok((name.as_deref().map(String::from), self.value(field)?)))
                .collect::<Result<_, RecipeError>>()
                .map(RecipeValue::Tuple),
            Node::For(comprehension) => self.comprehension(comprehension),
            Node::Builtin { id, args } => self.eval_builtin(*id, args),
            Node::Call { function, args } => {
                let mut abi_args: SmallVec<[AbiValue; 8]> = SmallVec::with_capacity(args.len());
                for arg in args {
                    abi_args.push(self.value(arg)?.into_abi()?);
                }
                Ok(RecipeValue::Call(encode_call(
                    function.selector,
                    &abi_args,
                    &function.inputs,
                )?))
            }
            Node::Coerce { coercion, inner } => {
                if let Some(borrowed) = self.resolve_scope_ref(inner)? {
                    coerce_ref(*coercion, borrowed, self.scope.chain())
                } else if let Some(res) = self.resolve_local_ref(inner) {
                    coerce_ref(*coercion, res?, self.scope.chain())
                } else {
                    coerce(*coercion, self.value(inner)?, self.scope.chain())
                }
            }
            Node::Local(name) => Err(unbound(name)),
        }
    }

    /// Counts `elements` against the evaluation's work budget.
    fn spend(&mut self, elements: usize) -> Result<(), RecipeError> {
        self.work = self
            .work
            .checked_add(elements)
            .filter(|work| *work <= MAX_WORK)
            .ok_or(RecipeError::OverBudget { max: MAX_WORK })?;
        Ok(())
    }

    fn values(&mut self, exprs: &'e [TypedExpr]) -> Result<Vec<RecipeValue>, RecipeError> {
        let mut out = Vec::with_capacity(exprs.len());
        for expr in exprs {
            out.push(self.value(expr)?);
        }
        Ok(out)
    }

    fn bool(&mut self, expr: &'e TypedExpr) -> Result<bool, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return ref_as_bool(borrowed);
        }
        if let Some(borrowed) = self.resolve_local_ref(expr) {
            return ref_as_bool(borrowed?);
        }
        match self.value(expr)? {
            RecipeValue::Bool(flag) => Ok(flag),
            _ => Err(RecipeError::Kind { expected: "a bool" }),
        }
    }

    fn uint(&mut self, expr: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return ref_as_uint(borrowed);
        }
        if let Some(borrowed) = self.resolve_local_ref(expr) {
            return ref_as_uint(borrowed?);
        }
        match self.value(expr)? {
            RecipeValue::Uint(number) => Ok(number),
            _ => Err(RecipeError::Kind { expected: "a uint" }),
        }
    }

    fn slot(&self, slot: &Slot) -> Result<RecipeValue, RecipeError> {
        let scope = self.scope;
        Ok(match slot {
            Slot::Account => RecipeValue::Address(scope.account),
            Slot::Chain => RecipeValue::Uint(U256::from(scope.chain().chain_id().0)),
            Slot::Id => RecipeValue::Uint(scope.id.ok_or_else(|| unbound("self.id"))?),
            Slot::Initial => {
                let initial = scope.initial.ok_or_else(|| unbound("self.initial"))?;
                RecipeValue::Tuple(vec![
                    (
                        Some(String::from("asset")),
                        RecipeValue::Asset(initial.asset),
                    ),
                    (
                        Some(String::from("amount")),
                        RecipeValue::Uint(initial.amount),
                    ),
                ])
            }
            Slot::Read(name) => read_value(scope.reads, name, "read")?,
            Slot::Timestamp => RecipeValue::Uint(U256::from(scope.block.timestamp)),
            Slot::Number => RecipeValue::Uint(U256::from(scope.block.number)),
            Slot::Contract(name) => {
                RecipeValue::Address(address(scope.contracts, name, "contract")?)
            }
            Slot::Deployment(name) => {
                RecipeValue::Address(address(scope.deployments, name, "deployment")?)
            }
            Slot::EachKey => {
                let (key, _) = scope.each.ok_or_else(|| unbound("each"))?;
                RecipeValue::Text(String::from(key))
            }
            Slot::Quote(name) => read_value(scope.quotes, name, "quote")?,
            Slot::Plan(var) => RecipeValue::Uint(
                scope
                    .plan
                    .get(*var)
                    .ok_or_else(|| unbound("a plan variable"))?,
            ),
            Slot::PendingId => {
                RecipeValue::Uint(scope.pending.ok_or_else(|| unbound("pending"))?.id)
            }
            Slot::PendingIncludedAt => RecipeValue::Uint(U256::from(
                scope.pending.ok_or_else(|| unbound("pending"))?.included_at,
            )),
            Slot::LogEmitter => {
                RecipeValue::Address(scope.log.ok_or_else(|| unbound("log"))?.emitter)
            }
            Slot::LogOrigin => RecipeValue::Text(String::from(
                scope.log.ok_or_else(|| unbound("log"))?.origin.as_str(),
            )),
            Slot::PoolAddress => {
                RecipeValue::Address(scope.pool.ok_or_else(|| unbound("pool"))?.address)
            }
            Slot::PoolFamily => RecipeValue::Text(String::from(
                scope.pool.ok_or_else(|| unbound("pool"))?.family.as_str(),
            )),
            Slot::Attr(name) => return Err(unbound(&format!("self.{name}"))),
            Slot::Var(name) => return Err(unbound(&format!("vars.{name}"))),
            Slot::EachValue => return Err(unbound("each")),
            Slot::LogField(name) => return Err(unbound(&format!("log.{name}"))),
        })
    }

    fn index_non_scope(
        &mut self,
        base: &'e TypedExpr,
        key: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        // Borrow `LocalVal::Owned` collections without cloning the whole collection.
        if self.resolve_local_ref(base).is_some() {
            if let Some(key_res) = self.resolve_local_ref(key) {
                let key_ref = key_res?;
                let base_ref = match self.resolve_local_ref(base) {
                    Some(res) => res?,
                    None => return Err(unbound("local")),
                };
                return ref_index_borrowed(base_ref, key_ref).map(ref_to_owned);
            }
            let key_val = self.eval_maybe_ref(key)?;
            let base_ref = match self.resolve_local_ref(base) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            return ref_index(base_ref, key_val).map(ref_to_owned);
        }
        let key_val = self.value(key)?;
        index_value(self.value(base)?, key_val)
    }

    fn binary(
        &mut self,
        op: BinaryOp,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        Ok(RecipeValue::Bool(match op {
            BinaryOp::And => self.bool(lhs)? && self.bool(rhs)?,
            BinaryOp::Or => self.bool(lhs)? || self.bool(rhs)?,
            BinaryOp::Eq | BinaryOp::NotEq => {
                let equal = self.eval_eq(lhs, rhs)?;
                if op == BinaryOp::Eq { equal } else { !equal }
            }
            BinaryOp::Less | BinaryOp::LessEq | BinaryOp::Greater | BinaryOp::GreaterEq => {
                let order = self.eval_cmp(lhs, rhs)?;
                match op {
                    BinaryOp::Less => order.is_lt(),
                    BinaryOp::LessEq => order.is_le(),
                    BinaryOp::Greater => order.is_gt(),
                    _ => order.is_ge(),
                }
            }
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                let lhs = self.uint(lhs)?;
                let rhs = self.uint(rhs)?;
                return arithmetic(op, lhs, rhs).map(RecipeValue::Uint);
            }
        }))
    }

    fn eval_eq(&mut self, lhs: &'e TypedExpr, rhs: &'e TypedExpr) -> Result<bool, RecipeError> {
        if let Some(left) = self.resolve_scope_ref(lhs)? {
            if let Some(right) = self.resolve_scope_ref(rhs)? {
                return Ok(ref_eq(left, right));
            }
            if let Some(right_res) = self.resolve_local_ref(rhs) {
                return Ok(ref_eq(left, right_res?));
            }
            let right = self.value(rhs)?;
            return Ok(ref_eq(left, RefVal::Recipe(&right)));
        }
        if let Some(left_res) = self.resolve_local_ref(lhs) {
            if let Some(right_res) = self.resolve_local_ref(rhs) {
                return Ok(ref_eq(left_res?, right_res?));
            }
            let _ = left_res?;
            let right = self.eval_maybe_ref(rhs)?;
            let left = match self.resolve_local_ref(lhs) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            return Ok(ref_eq(left, right.as_ref()));
        }
        let left = self.value(lhs)?;
        if let Some(right) = self.resolve_scope_ref(rhs)? {
            return Ok(ref_eq(RefVal::Recipe(&left), right));
        }
        if let Some(right_res) = self.resolve_local_ref(rhs) {
            return Ok(ref_eq(RefVal::Recipe(&left), right_res?));
        }
        Ok(left == self.value(rhs)?)
    }

    fn eval_cmp(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<std::cmp::Ordering, RecipeError> {
        if let Some(left) = self.resolve_scope_ref(lhs)? {
            if let Some(right) = self.resolve_scope_ref(rhs)? {
                return compare_ref(left, right);
            }
            if let Some(right_res) = self.resolve_local_ref(rhs) {
                return compare_ref(left, right_res?);
            }
            let right = self.value(rhs)?;
            return compare_ref(left, RefVal::Recipe(&right));
        }
        if let Some(left_res) = self.resolve_local_ref(lhs) {
            if let Some(right_res) = self.resolve_local_ref(rhs) {
                return compare_ref(left_res?, right_res?);
            }
            let _ = left_res?;
            let right = self.eval_maybe_ref(rhs)?;
            let left = match self.resolve_local_ref(lhs) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            return compare_ref(left, right.as_ref());
        }
        let left = self.value(lhs)?;
        if let Some(right) = self.resolve_scope_ref(rhs)? {
            return compare_ref(RefVal::Recipe(&left), right);
        }
        if let Some(right_res) = self.resolve_local_ref(rhs) {
            return compare_ref(RefVal::Recipe(&left), right_res?);
        }
        compare(left, self.value(rhs)?)
    }

    fn eval_builtin(
        &mut self,
        id: builtins::BuiltinId,
        args: &'e [TypedExpr],
    ) -> Result<RecipeValue, RecipeError> {
        match (id, args) {
            (builtins::BuiltinId::Len, [coll]) => return self.builtin_len(coll),
            (builtins::BuiltinId::Sum, [list]) => return self.builtin_sum(list),
            (builtins::BuiltinId::Keys, [coll]) => return self.builtin_keys(coll),
            (builtins::BuiltinId::Values, [coll]) => return self.builtin_values(coll),
            (builtins::BuiltinId::Contains, [coll, needle]) => {
                return self.builtin_contains(coll, needle);
            }
            (builtins::BuiltinId::Get, [map, key, default]) => {
                return self.builtin_get(map, key, default);
            }
            _ => {}
        }
        let evaluated = self.values(args)?;
        let value = builtins::apply(id, evaluated, self.scope)?;
        self.spend(builtins::produced(id, &value))?;
        Ok(value)
    }

    fn builtin_len(&mut self, coll: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        let len = if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(coll)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            entries.len()
        } else if let Some(borrowed) = self.resolve_scope_ref(coll)? {
            ref_len(borrowed)?
        } else if let Some(res) = self.resolve_local_ref(coll) {
            ref_len(res?)?
        } else {
            match self.value(coll)? {
                RecipeValue::List(items) => items.len(),
                RecipeValue::Map(entries) => entries.len(),
                _ => {
                    return Err(RecipeError::Kind {
                        expected: "a list or a map",
                    });
                }
            }
        };
        Ok(RecipeValue::Uint(U256::from(len)))
    }

    fn builtin_sum(&mut self, list: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        let total = if let Some(borrowed) = self.resolve_scope_ref(list)? {
            ref_sum(borrowed)?
        } else if let Some(res) = self.resolve_local_ref(list) {
            ref_sum(res?)?
        } else {
            let val = self.value(list)?;
            ref_sum(RefVal::Recipe(&val))?
        };
        Ok(RecipeValue::Uint(total))
    }

    fn builtin_keys(&mut self, coll: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(coll)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let mut out = Vec::with_capacity(entries.len());
            for key in entries.keys() {
                out.push(RecipeValue::Text(String::from(key.as_str())));
            }
            return Ok(RecipeValue::List(out));
        }
        if let Some(borrowed) = self.resolve_scope_ref(coll)? {
            return ref_keys(borrowed);
        }
        if let Some(res) = self.resolve_local_ref(coll) {
            return ref_keys(res?);
        }
        match self.value(coll)? {
            RecipeValue::Map(entries) => Ok(RecipeValue::List(
                entries.into_keys().map(MapKey::into_value).collect(),
            )),
            RecipeValue::List(items) => Ok(RecipeValue::List(
                (0..items.len())
                    .map(|index| RecipeValue::Uint(U256::from(index)))
                    .collect(),
            )),
            _ => Err(RecipeError::Kind {
                expected: "a list or a map",
            }),
        }
    }

    fn builtin_values(&mut self, coll: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(coll)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let mut out = Vec::with_capacity(entries.len());
            for observed in entries.values() {
                out.push(RecipeValue::from_abi(known(observed, root, name)?));
            }
            return Ok(RecipeValue::List(out));
        }
        if let Some(borrowed) = self.resolve_scope_ref(coll)? {
            return ref_values(borrowed);
        }
        if let Some(res) = self.resolve_local_ref(coll) {
            return ref_values(res?);
        }
        match self.value(coll)? {
            RecipeValue::Map(entries) => Ok(RecipeValue::List(entries.into_values().collect())),
            RecipeValue::List(items) => Ok(RecipeValue::List(items)),
            _ => Err(RecipeError::Kind {
                expected: "a list or a map",
            }),
        }
    }

    fn builtin_contains(
        &mut self,
        coll: &'e TypedExpr,
        needle: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(coll)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let found = if let Some(borrowed) = self.resolve_scope_ref(needle)? {
                keyed_contains_ref(entries, borrowed)?
            } else if let Some(res) = self.resolve_local_ref(needle) {
                keyed_contains_ref(entries, res?)?
            } else {
                let needle_val = self.value(needle)?;
                keyed_contains_ref(entries, RefVal::Recipe(&needle_val))?
            };
            return Ok(RecipeValue::Bool(found));
        }
        if let Some(coll_ref) = self.resolve_scope_ref(coll)? {
            let found = if let Some(borrowed) = self.resolve_scope_ref(needle)? {
                ref_contains_borrowed(coll_ref, borrowed)?
            } else if let Some(res) = self.resolve_local_ref(needle) {
                ref_contains_borrowed(coll_ref, res?)?
            } else {
                let needle_val = self.value(needle)?;
                ref_contains(coll_ref, MaybeRef::Owned(needle_val))?
            };
            return Ok(RecipeValue::Bool(found));
        }
        if let Some(coll_res) = self.resolve_local_ref(coll) {
            if let Some(needle_res) = self.resolve_local_ref(needle) {
                return ref_contains_borrowed(coll_res?, needle_res?).map(RecipeValue::Bool);
            }
            let _ = coll_res?;
            let needle_val = self.eval_maybe_ref(needle)?;
            let coll_ref = match self.resolve_local_ref(coll) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            return ref_contains(coll_ref, needle_val).map(RecipeValue::Bool);
        }
        let coll_val = self.value(coll)?;
        let found = if let Some(borrowed) = self.resolve_scope_ref(needle)? {
            ref_contains_borrowed(RefVal::Recipe(&coll_val), borrowed)?
        } else if let Some(res) = self.resolve_local_ref(needle) {
            ref_contains_borrowed(RefVal::Recipe(&coll_val), res?)?
        } else {
            let needle_val = self.value(needle)?;
            ref_contains(RefVal::Recipe(&coll_val), MaybeRef::Owned(needle_val))?
        };
        Ok(RecipeValue::Bool(found))
    }

    fn finish_get(
        &mut self,
        hit: Option<RecipeValue>,
        eager_default: Option<RecipeValue>,
        default: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        if let Some(val) = hit {
            return Ok(val);
        }
        eager_default.map_or_else(|| self.value(default), Ok)
    }

    fn builtin_get(
        &mut self,
        map: &'e TypedExpr,
        key: &'e TypedExpr,
        default: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        let lazy_default = is_infallible_zero_work(default);
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(map)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let key_val = self.eval_maybe_ref(key)?;
            let eager_default = if lazy_default {
                None
            } else {
                Some(self.value(default)?)
            };
            let hit =
                keyed_get_ref(entries, key_val.as_ref(), root, name)?.map(RecipeValue::from_abi);
            return self.finish_get(hit, eager_default, default);
        }
        if let Some(map_ref) = self.resolve_scope_ref(map)? {
            let key_val = self.eval_maybe_ref(key)?;
            let eager_default = if lazy_default {
                None
            } else {
                Some(self.value(default)?)
            };
            let RefVal::Recipe(RecipeValue::Map(entries)) = map_ref else {
                return Err(RecipeError::Kind { expected: "a map" });
            };
            let hit = map_get_opt(entries, key_val)?.map(clone_recipe_value);
            return self.finish_get(hit, eager_default, default);
        }
        if let Some(map_res) = self.resolve_local_ref(map) {
            let _ = map_res?;
            let key_val = self.eval_maybe_ref(key)?;
            let eager_default = if lazy_default {
                None
            } else {
                Some(self.value(default)?)
            };
            let map_ref = match self.resolve_local_ref(map) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            let RefVal::Recipe(RecipeValue::Map(entries)) = map_ref else {
                return Err(RecipeError::Kind { expected: "a map" });
            };
            let hit = map_get_opt(entries, key_val)?.map(clone_recipe_value);
            return self.finish_get(hit, eager_default, default);
        }
        let map_val = self.value(map)?;
        let key_val = self.value(key)?;
        let default_val = self.value(default)?;
        let RecipeValue::Map(mut entries) = map_val else {
            return Err(RecipeError::Kind { expected: "a map" });
        };
        let key = MapKey::from_value(key_val)?;
        Ok(entries.remove(&key).unwrap_or(default_val))
    }

    fn comprehension(&mut self, c: &'e TypedFor) -> Result<RecipeValue, RecipeError> {
        let mut list = Vec::new();
        let mut map = BTreeMap::new();
        let prealloc_list = c.key.is_none() && c.filter.is_none();

        // Source 1: direct `range(n)` streaming (exact dual work-budget accounting, 0 range Vec).
        if let Node::Builtin {
            id: builtins::BuiltinId::Range,
            args,
        } = &c.collection.node
            && let [end_expr] = args.as_slice()
        {
            let end = self.uint(end_expr)?;
            let len = usize::try_from(end).unwrap_or(usize::MAX);
            if len > MAX_COLLECTION {
                return Err(RecipeError::TooLarge {
                    len,
                    max: MAX_COLLECTION,
                });
            }
            self.spend(len)?;
            self.spend(len)?;
            if prealloc_list {
                list.reserve_exact(len);
            }
            let depth = self.locals.len();
            for index in 0..len {
                let idx = U256::from(index);
                if let Some(key_var) = &c.key_var {
                    self.locals.push((key_var, LocalVal::UintKey(idx)));
                }
                self.locals.push((&c.value_var, LocalVal::UintKey(idx)));
                self.comprehension_step(c, depth, &mut list, &mut map)?;
            }
            return Ok(finish_comprehension(c, list, map));
        }

        // Source 2: direct `ReadEntry::Keyed` streaming with cached `E6001` check.
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(&c.collection)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let len = entries.len();
            if len > MAX_COLLECTION {
                return Err(RecipeError::TooLarge {
                    len,
                    max: MAX_COLLECTION,
                });
            }
            self.spend(len)?;
            if prealloc_list {
                list.reserve_exact(len);
            }
            let depth = self.locals.len();
            for (key, observed) in entries {
                let abi = known(observed, root, name)?;
                if let Some(key_var) = &c.key_var {
                    self.locals
                        .push((key_var, LocalVal::BorrowedTextKey(key.as_str())));
                }
                self.locals.push((&c.value_var, LocalVal::BorrowedAbi(abi)));
                self.comprehension_step(c, depth, &mut list, &mut map)?;
            }
            return Ok(finish_comprehension(c, list, map));
        }

        // Source 3: borrowed `'s`-lifetime scope collection (zero collection & element clones).
        if let Some(coll) = self.resolve_scope_ref(&c.collection)? {
            self.comprehension_borrowed(c, coll, &mut list, &mut map)?;
            return Ok(finish_comprehension(c, list, map));
        }

        // Source 4: owned collection streamed directly without an intermediate pair `Vec`.
        self.comprehension_owned(c, &mut list, &mut map)?;
        Ok(finish_comprehension(c, list, map))
    }

    fn comprehension_borrowed(
        &mut self,
        c: &'e TypedFor,
        coll: RefVal<'s>,
        list: &mut Vec<RecipeValue>,
        map: &mut BTreeMap<MapKey, RecipeValue>,
    ) -> Result<(), RecipeError> {
        let prealloc_list = c.key.is_none() && c.filter.is_none();
        let depth = self.locals.len();
        match coll {
            RefVal::Recipe(RecipeValue::List(items)) => {
                let len = items.len();
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                if prealloc_list {
                    list.reserve_exact(len);
                }
                for (index, item) in items.iter().enumerate() {
                    if let Some(key_var) = &c.key_var {
                        self.locals
                            .push((key_var, LocalVal::UintKey(U256::from(index))));
                    }
                    self.locals.push((&c.value_var, LocalVal::Borrowed(item)));
                    self.comprehension_step(c, depth, list, map)?;
                }
            }
            RefVal::Recipe(RecipeValue::Map(entries)) => {
                let len = entries.len();
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                if prealloc_list {
                    list.reserve_exact(len);
                }
                for (key, value) in entries {
                    if let Some(key_var) = &c.key_var {
                        self.locals.push((key_var, LocalVal::BorrowedKey(key)));
                    }
                    self.locals.push((&c.value_var, LocalVal::Borrowed(value)));
                    self.comprehension_step(c, depth, list, map)?;
                }
            }
            RefVal::Abi(AbiValue::Array(items)) => {
                let len = items.len();
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                if prealloc_list {
                    list.reserve_exact(len);
                }
                for (index, item) in items.iter().enumerate() {
                    if let Some(key_var) = &c.key_var {
                        self.locals
                            .push((key_var, LocalVal::UintKey(U256::from(index))));
                    }
                    self.locals
                        .push((&c.value_var, LocalVal::BorrowedAbi(item)));
                    self.comprehension_step(c, depth, list, map)?;
                }
            }
            _ => {
                return Err(RecipeError::Kind {
                    expected: "a list or a map",
                });
            }
        }
        Ok(())
    }

    fn comprehension_owned(
        &mut self,
        c: &'e TypedFor,
        list: &mut Vec<RecipeValue>,
        map: &mut BTreeMap<MapKey, RecipeValue>,
    ) -> Result<(), RecipeError> {
        let prealloc_list = c.key.is_none() && c.filter.is_none();
        let depth = self.locals.len();
        match self.value(&c.collection)? {
            RecipeValue::List(items) => {
                let len = items.len();
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                if prealloc_list {
                    list.reserve_exact(len);
                }
                for (index, item) in items.into_iter().enumerate() {
                    if let Some(key_var) = &c.key_var {
                        self.locals
                            .push((key_var, LocalVal::UintKey(U256::from(index))));
                    }
                    self.locals.push((&c.value_var, LocalVal::Owned(item)));
                    self.comprehension_step(c, depth, list, map)?;
                }
            }
            RecipeValue::Map(entries) => {
                let len = entries.len();
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                if prealloc_list {
                    list.reserve_exact(len);
                }
                for (key, value) in entries {
                    if let Some(key_var) = &c.key_var {
                        self.locals
                            .push((key_var, LocalVal::Owned(key.into_value())));
                    }
                    self.locals.push((&c.value_var, LocalVal::Owned(value)));
                    self.comprehension_step(c, depth, list, map)?;
                }
            }
            _ => {
                return Err(RecipeError::Kind {
                    expected: "a list or a map",
                });
            }
        }
        Ok(())
    }

    fn comprehension_step(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        list: &mut Vec<RecipeValue>,
        map: &mut BTreeMap<MapKey, RecipeValue>,
    ) -> Result<(), RecipeError> {
        let kept = self.comprehension_entry(c);
        self.locals.truncate(depth);
        match kept? {
            Some((Some(key), item)) => match map.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(item);
                }
                Entry::Occupied(slot) => {
                    return Err(RecipeError::DuplicateKey {
                        key: slot.key().to_string(),
                    });
                }
            },
            Some((None, item)) => list.push(item),
            None => {}
        }
        Ok(())
    }

    /// One iteration with its variables bound: the key (of a map comprehension) and the
    /// element, or `None` where the filter drops it.
    fn comprehension_entry(
        &mut self,
        c: &'e TypedFor,
    ) -> Result<Option<(Option<MapKey>, RecipeValue)>, RecipeError> {
        if let Some(filter) = &c.filter
            && !self.bool(filter)?
        {
            return Ok(None);
        }
        let item = self.value(&c.value)?;
        let key = c
            .key
            .as_ref()
            .map(|key| self.eval_map_key(key))
            .transpose()?;
        Ok(Some((key, item)))
    }
}

fn finish_comprehension(
    c: &TypedFor,
    list: Vec<RecipeValue>,
    map: BTreeMap<MapKey, RecipeValue>,
) -> RecipeValue {
    if c.key.is_some() {
        RecipeValue::Map(map)
    } else {
        RecipeValue::List(list)
    }
}

fn clone_recipe_value(value: &RecipeValue) -> RecipeValue {
    value.clone()
}

fn clone_map_key(key: &MapKey) -> MapKey {
    match key {
        MapKey::Text(text) => MapKey::Text(String::from(text.as_str())),
        MapKey::Address(address) => MapKey::Address(*address),
        MapKey::Uint(number) => MapKey::Uint(*number),
    }
}

fn map_key_to_value(key: &MapKey) -> RecipeValue {
    match key {
        MapKey::Text(text) => RecipeValue::Text(String::from(text.as_str())),
        MapKey::Address(address) => RecipeValue::Address(*address),
        MapKey::Uint(number) => RecipeValue::Uint(*number),
    }
}

fn ref_to_owned(value: RefVal<'_>) -> RecipeValue {
    match value {
        RefVal::Recipe(val) => clone_recipe_value(val),
        RefVal::Abi(abi) => RecipeValue::from_abi(abi),
        RefVal::MapKey(key) => map_key_to_value(key),
        RefVal::Text(text) => RecipeValue::Text(String::from(text)),
        RefVal::Uint(number) => RecipeValue::Uint(number),
    }
}

const fn ref_as_bool(value: RefVal<'_>) -> Result<bool, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::Bool(flag)) | RefVal::Abi(AbiValue::Bool(flag)) => Ok(*flag),
        _ => Err(RecipeError::Kind { expected: "a bool" }),
    }
}

const fn ref_as_uint(value: RefVal<'_>) -> Result<U256, RecipeError> {
    match value {
        RefVal::Uint(number) => Ok(number),
        RefVal::Recipe(RecipeValue::Uint(number))
        | RefVal::MapKey(MapKey::Uint(number))
        | RefVal::Abi(AbiValue::Uint(number, _)) => Ok(*number),
        _ => Err(RecipeError::Kind { expected: "a uint" }),
    }
}

const fn ref_as_uint_index(value: RefVal<'_>) -> Result<U256, RecipeError> {
    match value {
        RefVal::Uint(number) => Ok(number),
        RefVal::Recipe(RecipeValue::Uint(number))
        | RefVal::MapKey(MapKey::Uint(number))
        | RefVal::Abi(AbiValue::Uint(number, _)) => Ok(*number),
        _ => Err(RecipeError::Kind {
            expected: "a uint index",
        }),
    }
}

fn ref_to_map_key(value: RefVal<'_>) -> Result<MapKey, RecipeError> {
    match value {
        RefVal::MapKey(key) => Ok(clone_map_key(key)),
        RefVal::Text(text) => Ok(MapKey::Text(String::from(text))),
        RefVal::Uint(number) => Ok(MapKey::Uint(number)),
        RefVal::Recipe(val) => MapKey::from_ref(val),
        RefVal::Abi(AbiValue::Text(text)) => Ok(MapKey::Text(String::from(text.as_str()))),
        RefVal::Abi(AbiValue::Address(address)) => Ok(MapKey::Address(*address)),
        RefVal::Abi(AbiValue::Uint(number, _)) => Ok(MapKey::Uint(*number)),
        RefVal::Abi(_) => Err(RecipeError::Kind {
            expected: "a string, address or uint key",
        }),
    }
}

fn ref_field<'v>(
    base: RefVal<'v>,
    position: usize,
    name: Option<&str>,
) -> Result<RefVal<'v>, RecipeError> {
    match base {
        RefVal::Recipe(val) => field_ref(val, position, name).map(RefVal::Recipe),
        RefVal::Abi(abi) => abi_field_ref(abi, position, name).map(RefVal::Abi),
        RefVal::MapKey(_) | RefVal::Text(_) | RefVal::Uint(_) => Err(RecipeError::Kind {
            expected: "a tuple",
        }),
    }
}

fn abi_field_ref<'v>(
    base: &'v AbiValue,
    position: usize,
    name: Option<&str>,
) -> Result<&'v AbiValue, RecipeError> {
    let AbiValue::Tuple(fields) = base else {
        return Err(RecipeError::Kind {
            expected: "a tuple",
        });
    };
    match fields.get(position) {
        Some((found, value)) if name.is_none() || found.as_deref() == name => Ok(value),
        _ => Err(RecipeError::Kind {
            expected: "a tuple with that component at that position",
        }),
    }
}

fn ref_index<'v>(base: RefVal<'v>, key: MaybeRef<'_>) -> Result<RefVal<'v>, RecipeError> {
    match base {
        RefVal::Recipe(RecipeValue::List(items)) => {
            let index = ref_as_uint_index(key.as_ref())?;
            let len = items.len();
            usize::try_from(index)
                .ok()
                .and_then(|position| items.get(position))
                .map(RefVal::Recipe)
                .ok_or(RecipeError::OutOfRange { index, len })
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            let index = ref_as_uint_index(key.as_ref())?;
            let len = items.len();
            usize::try_from(index)
                .ok()
                .and_then(|position| items.get(position))
                .map(RefVal::Abi)
                .ok_or(RecipeError::OutOfRange { index, len })
        }
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            map_get_or_missing(entries, key).map(RefVal::Recipe)
        }
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_index_borrowed<'v>(base: RefVal<'v>, key: RefVal<'_>) -> Result<RefVal<'v>, RecipeError> {
    match base {
        RefVal::Recipe(RecipeValue::List(items)) => {
            let index = ref_as_uint_index(key)?;
            let len = items.len();
            usize::try_from(index)
                .ok()
                .and_then(|position| items.get(position))
                .map(RefVal::Recipe)
                .ok_or(RecipeError::OutOfRange { index, len })
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            let index = ref_as_uint_index(key)?;
            let len = items.len();
            usize::try_from(index)
                .ok()
                .and_then(|position| items.get(position))
                .map(RefVal::Abi)
                .ok_or(RecipeError::OutOfRange { index, len })
        }
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            map_get_borrowed_or_missing(entries, key).map(RefVal::Recipe)
        }
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn map_get_opt<'v>(
    entries: &'v BTreeMap<MapKey, RecipeValue>,
    key: MaybeRef<'_>,
) -> Result<Option<&'v RecipeValue>, RecipeError> {
    match key {
        MaybeRef::Ref(r) => map_get_borrowed_opt(entries, r),
        MaybeRef::Owned(val) => {
            let mk = MapKey::from_value(val)?;
            Ok(entries.get(&mk))
        }
    }
}

fn map_get_borrowed_opt<'v>(
    entries: &'v BTreeMap<MapKey, RecipeValue>,
    key: RefVal<'_>,
) -> Result<Option<&'v RecipeValue>, RecipeError> {
    match key {
        RefVal::MapKey(mk) => Ok(entries.get(mk)),
        RefVal::Uint(number) => Ok(entries.get(&MapKey::Uint(number))),
        RefVal::Recipe(RecipeValue::Uint(number)) | RefVal::Abi(AbiValue::Uint(number, _)) => {
            Ok(entries.get(&MapKey::Uint(*number)))
        }
        RefVal::Recipe(RecipeValue::Address(address)) | RefVal::Abi(AbiValue::Address(address)) => {
            Ok(entries.get(&MapKey::Address(*address)))
        }
        RefVal::Text(text) => Ok(entries.get(&MapKey::Text(String::from(text)))),
        RefVal::Recipe(RecipeValue::Text(text)) | RefVal::Abi(AbiValue::Text(text)) => {
            Ok(entries.get(&MapKey::Text(String::from(text.as_str()))))
        }
        _ => Err(RecipeError::Kind {
            expected: "a string, address or uint key",
        }),
    }
}

fn map_get_or_missing<'v>(
    entries: &'v BTreeMap<MapKey, RecipeValue>,
    key: MaybeRef<'_>,
) -> Result<&'v RecipeValue, RecipeError> {
    match key {
        MaybeRef::Ref(r) => map_get_borrowed_or_missing(entries, r),
        MaybeRef::Owned(val) => {
            let mk = MapKey::from_value(val)?;
            entries.get(&mk).ok_or_else(|| RecipeError::MissingKey {
                key: mk.to_string(),
            })
        }
    }
}

fn map_get_borrowed_or_missing<'v>(
    entries: &'v BTreeMap<MapKey, RecipeValue>,
    key: RefVal<'_>,
) -> Result<&'v RecipeValue, RecipeError> {
    if let Some(hit) = map_get_borrowed_opt(entries, key)? {
        return Ok(hit);
    }
    Err(RecipeError::MissingKey {
        key: ref_to_map_key(key)?.to_string(),
    })
}

fn keyed_index_ref<'v>(
    entries: &'v BTreeMap<String, Observed<AbiValue>>,
    key: MaybeRef<'_>,
    root: &str,
    name: &str,
) -> Result<&'v AbiValue, RecipeError> {
    match key {
        MaybeRef::Ref(r) => keyed_index_ref_borrowed(entries, r, root, name),
        MaybeRef::Owned(RecipeValue::Text(text)) => {
            let entry = entries
                .get(text.as_str())
                .ok_or(RecipeError::MissingKey { key: text })?;
            known(entry, root, name)
        }
        MaybeRef::Owned(other) => {
            let key_str = MapKey::from_value(other)?.to_string();
            let entry = entries
                .get(key_str.as_str())
                .ok_or(RecipeError::MissingKey { key: key_str })?;
            known(entry, root, name)
        }
    }
}

fn keyed_index_ref_borrowed<'v>(
    entries: &'v BTreeMap<String, Observed<AbiValue>>,
    key: RefVal<'_>,
    root: &str,
    name: &str,
) -> Result<&'v AbiValue, RecipeError> {
    let text_key = match key {
        RefVal::Text(text) => Some(text),
        RefVal::MapKey(MapKey::Text(text))
        | RefVal::Recipe(RecipeValue::Text(text))
        | RefVal::Abi(AbiValue::Text(text)) => Some(text.as_str()),
        _ => None,
    };
    if let Some(text) = text_key {
        let entry = entries.get(text).ok_or_else(|| RecipeError::MissingKey {
            key: String::from(text),
        })?;
        return known(entry, root, name);
    }
    let key_str = ref_to_map_key(key)?.to_string();
    let entry = entries
        .get(key_str.as_str())
        .ok_or(RecipeError::MissingKey { key: key_str })?;
    known(entry, root, name)
}

fn keyed_contains_ref(
    entries: &BTreeMap<String, Observed<AbiValue>>,
    needle: RefVal<'_>,
) -> Result<bool, RecipeError> {
    match needle {
        RefVal::Text(text) => Ok(entries.contains_key(text)),
        RefVal::MapKey(MapKey::Text(text))
        | RefVal::Recipe(RecipeValue::Text(text))
        | RefVal::Abi(AbiValue::Text(text)) => Ok(entries.contains_key(text.as_str())),
        RefVal::Uint(_)
        | RefVal::MapKey(MapKey::Address(_) | MapKey::Uint(_))
        | RefVal::Recipe(RecipeValue::Address(_) | RecipeValue::Uint(_))
        | RefVal::Abi(AbiValue::Address(_) | AbiValue::Uint(_, _)) => Ok(false),
        _ => Err(RecipeError::Kind {
            expected: "a string, address or uint key",
        }),
    }
}

fn keyed_get_ref<'v>(
    entries: &'v BTreeMap<String, Observed<AbiValue>>,
    key: RefVal<'_>,
    root: &str,
    name: &str,
) -> Result<Option<&'v AbiValue>, RecipeError> {
    match key {
        RefVal::Text(text) => entries
            .get(text)
            .map(|obs| known(obs, root, name))
            .transpose(),
        RefVal::MapKey(MapKey::Text(text))
        | RefVal::Recipe(RecipeValue::Text(text))
        | RefVal::Abi(AbiValue::Text(text)) => entries
            .get(text.as_str())
            .map(|obs| known(obs, root, name))
            .transpose(),
        RefVal::Uint(_)
        | RefVal::MapKey(MapKey::Address(_) | MapKey::Uint(_))
        | RefVal::Recipe(RecipeValue::Address(_) | RecipeValue::Uint(_))
        | RefVal::Abi(AbiValue::Address(_) | AbiValue::Uint(_, _)) => Ok(None),
        _ => Err(RecipeError::Kind {
            expected: "a string, address or uint key",
        }),
    }
}

fn ref_len(value: RefVal<'_>) -> Result<usize, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::List(items)) => Ok(items.len()),
        RefVal::Recipe(RecipeValue::Map(entries)) => Ok(entries.len()),
        RefVal::Abi(AbiValue::Array(items)) => Ok(items.len()),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_sum(value: RefVal<'_>) -> Result<U256, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::List(items)) => {
            items.iter().try_fold(U256::ZERO, |total, item| match item {
                RecipeValue::Uint(number) => total
                    .checked_add(*number)
                    .ok_or(RecipeError::Overflow { op: "sum" }),
                _ => Err(RecipeError::Kind { expected: "a uint" }),
            })
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            items.iter().try_fold(U256::ZERO, |total, item| match item {
                AbiValue::Uint(number, _) => total
                    .checked_add(*number)
                    .ok_or(RecipeError::Overflow { op: "sum" }),
                _ => Err(RecipeError::Kind { expected: "a uint" }),
            })
        }
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn ref_keys(value: RefVal<'_>) -> Result<RecipeValue, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            let mut out = Vec::with_capacity(entries.len());
            for key in entries.keys() {
                out.push(map_key_to_value(key));
            }
            Ok(RecipeValue::List(out))
        }
        RefVal::Recipe(RecipeValue::List(items)) => Ok(RecipeValue::List(
            (0..items.len())
                .map(|index| RecipeValue::Uint(U256::from(index)))
                .collect(),
        )),
        RefVal::Abi(AbiValue::Array(items)) => Ok(RecipeValue::List(
            (0..items.len())
                .map(|index| RecipeValue::Uint(U256::from(index)))
                .collect(),
        )),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_values(value: RefVal<'_>) -> Result<RecipeValue, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            let mut out = Vec::with_capacity(entries.len());
            for item in entries.values() {
                out.push(clone_recipe_value(item));
            }
            Ok(RecipeValue::List(out))
        }
        RefVal::Recipe(RecipeValue::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(clone_recipe_value(item));
            }
            Ok(RecipeValue::List(out))
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(RecipeValue::from_abi(item));
            }
            Ok(RecipeValue::List(out))
        }
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_contains(coll: RefVal<'_>, needle: MaybeRef<'_>) -> Result<bool, RecipeError> {
    match coll {
        RefVal::Recipe(RecipeValue::List(items)) => Ok(list_contains_ref(items, needle.as_ref())),
        RefVal::Abi(AbiValue::Array(items)) => Ok(abi_list_contains_ref(items, needle.as_ref())),
        RefVal::Recipe(RecipeValue::Map(entries)) => Ok(map_get_opt(entries, needle)?.is_some()),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_contains_borrowed(coll: RefVal<'_>, needle: RefVal<'_>) -> Result<bool, RecipeError> {
    match coll {
        RefVal::Recipe(RecipeValue::List(items)) => Ok(list_contains_ref(items, needle)),
        RefVal::Abi(AbiValue::Array(items)) => Ok(abi_list_contains_ref(items, needle)),
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            Ok(map_get_borrowed_opt(entries, needle)?.is_some())
        }
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn list_contains_ref(items: &[RecipeValue], needle: RefVal<'_>) -> bool {
    match needle {
        RefVal::Recipe(RecipeValue::Address(target))
        | RefVal::MapKey(MapKey::Address(target))
        | RefVal::Abi(AbiValue::Address(target)) => items
            .iter()
            .any(|item| matches!(item, RecipeValue::Address(val) if val == target)),
        RefVal::Uint(target) => items
            .iter()
            .any(|item| matches!(item, RecipeValue::Uint(val) if *val == target)),
        RefVal::Recipe(RecipeValue::Uint(target))
        | RefVal::MapKey(MapKey::Uint(target))
        | RefVal::Abi(AbiValue::Uint(target, _)) => items
            .iter()
            .any(|item| matches!(item, RecipeValue::Uint(val) if val == target)),
        RefVal::Text(target) => items
            .iter()
            .any(|item| matches!(item, RecipeValue::Text(val) if val.as_str() == target)),
        RefVal::Recipe(RecipeValue::Text(target))
        | RefVal::MapKey(MapKey::Text(target))
        | RefVal::Abi(AbiValue::Text(target)) => items
            .iter()
            .any(|item| matches!(item, RecipeValue::Text(val) if val == target)),
        RefVal::Recipe(target) => items.iter().any(|item| item == target),
        RefVal::Abi(target) => items.iter().any(|item| recipe_eq_abi(item, target)),
    }
}

fn abi_list_contains_ref(items: &[AbiValue], needle: RefVal<'_>) -> bool {
    match needle {
        RefVal::Recipe(RecipeValue::Address(target))
        | RefVal::MapKey(MapKey::Address(target))
        | RefVal::Abi(AbiValue::Address(target)) => items
            .iter()
            .any(|item| matches!(item, AbiValue::Address(val) if val == target)),
        RefVal::Uint(target) => items
            .iter()
            .any(|item| matches!(item, AbiValue::Uint(val, _) if *val == target)),
        RefVal::Recipe(RecipeValue::Uint(target))
        | RefVal::MapKey(MapKey::Uint(target))
        | RefVal::Abi(AbiValue::Uint(target, _)) => items
            .iter()
            .any(|item| matches!(item, AbiValue::Uint(val, _) if val == target)),
        RefVal::Text(target) => items
            .iter()
            .any(|item| matches!(item, AbiValue::Text(val) if val.as_str() == target)),
        RefVal::Recipe(RecipeValue::Text(target))
        | RefVal::MapKey(MapKey::Text(target))
        | RefVal::Abi(AbiValue::Text(target)) => items
            .iter()
            .any(|item| matches!(item, AbiValue::Text(val) if val == target)),
        RefVal::Recipe(target) => items.iter().any(|item| recipe_eq_abi(target, item)),
        RefVal::Abi(target) => items.iter().any(|item| abi_eq_as_recipe(item, target)),
    }
}

fn ref_eq(lhs: RefVal<'_>, rhs: RefVal<'_>) -> bool {
    match (lhs, rhs) {
        (RefVal::Recipe(a), RefVal::Recipe(b)) => a == b,
        (RefVal::Abi(a), RefVal::Abi(b)) => abi_eq_as_recipe(a, b),
        (RefVal::Recipe(a), RefVal::Abi(b)) | (RefVal::Abi(b), RefVal::Recipe(a)) => {
            recipe_eq_abi(a, b)
        }
        (RefVal::MapKey(a), RefVal::MapKey(b)) => a == b,
        (RefVal::Text(a), RefVal::Text(b)) => a == b,
        (RefVal::Uint(a), RefVal::Uint(b)) => a == b,
        (RefVal::Uint(a), other) | (other, RefVal::Uint(a)) => match other {
            RefVal::Recipe(RecipeValue::Uint(b))
            | RefVal::MapKey(MapKey::Uint(b))
            | RefVal::Abi(AbiValue::Uint(b, _)) => a == *b,
            _ => false,
        },
        (RefVal::Text(a), other) | (other, RefVal::Text(a)) => match other {
            RefVal::Recipe(RecipeValue::Text(b))
            | RefVal::MapKey(MapKey::Text(b))
            | RefVal::Abi(AbiValue::Text(b)) => a == b.as_str(),
            _ => false,
        },
        (RefVal::MapKey(key), other) | (other, RefVal::MapKey(key)) => match (key, other) {
            (
                MapKey::Text(a),
                RefVal::Recipe(RecipeValue::Text(b)) | RefVal::Abi(AbiValue::Text(b)),
            ) => a == b,
            (
                MapKey::Address(a),
                RefVal::Recipe(RecipeValue::Address(b)) | RefVal::Abi(AbiValue::Address(b)),
            ) => a == b,
            (
                MapKey::Uint(a),
                RefVal::Recipe(RecipeValue::Uint(b)) | RefVal::Abi(AbiValue::Uint(b, _)),
            ) => a == b,
            _ => false,
        },
    }
}

fn recipe_eq_abi(lhs: &RecipeValue, rhs: &AbiValue) -> bool {
    match (lhs, rhs) {
        (RecipeValue::Bool(a), AbiValue::Bool(b)) => a == b,
        (RecipeValue::Uint(a), AbiValue::Uint(b, _)) => a == b,
        (RecipeValue::Int(a), AbiValue::Int(b, _)) => a == b,
        (RecipeValue::Address(a), AbiValue::Address(b)) => a == b,
        (RecipeValue::FixedBytes(a, al), AbiValue::FixedBytes(b, bl)) => a == b && al == bl,
        (RecipeValue::Bytes(a), AbiValue::Bytes(b)) => a == b,
        (RecipeValue::Text(a), AbiValue::Text(b)) => a == b,
        (RecipeValue::List(a), AbiValue::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| recipe_eq_abi(x, y))
        }
        (RecipeValue::Tuple(a), AbiValue::Tuple(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|((an, av), (bn, bv))| an == bn && recipe_eq_abi(av, bv))
        }
        _ => false,
    }
}

fn abi_eq_as_recipe(lhs: &AbiValue, rhs: &AbiValue) -> bool {
    match (lhs, rhs) {
        (AbiValue::Bool(a), AbiValue::Bool(b)) => a == b,
        (AbiValue::Uint(a, _), AbiValue::Uint(b, _)) => a == b,
        (AbiValue::Int(a, _), AbiValue::Int(b, _)) => a == b,
        (AbiValue::Address(a), AbiValue::Address(b)) => a == b,
        (AbiValue::FixedBytes(a, al), AbiValue::FixedBytes(b, bl)) => a == b && al == bl,
        (AbiValue::Bytes(a), AbiValue::Bytes(b)) => a == b,
        (AbiValue::Text(a), AbiValue::Text(b)) => a == b,
        (AbiValue::Array(a), AbiValue::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| abi_eq_as_recipe(x, y))
        }
        (AbiValue::Tuple(a), AbiValue::Tuple(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|((an, av), (bn, bv))| an == bn && abi_eq_as_recipe(av, bv))
        }
        _ => false,
    }
}

fn compare_ref(lhs: RefVal<'_>, rhs: RefVal<'_>) -> Result<std::cmp::Ordering, RecipeError> {
    match (ref_as_ordered(lhs), ref_as_ordered(rhs)) {
        (Some(OrderedScalar::Uint(a)), Some(OrderedScalar::Uint(b))) => Ok(a.cmp(&b)),
        (Some(OrderedScalar::Int(a)), Some(OrderedScalar::Int(b))) => Ok(a.cmp(&b)),
        _ => Err(RecipeError::Kind {
            expected: "two uints or two ints",
        }),
    }
}

enum OrderedScalar {
    Uint(U256),
    Int(I256),
}

const fn ref_as_ordered(value: RefVal<'_>) -> Option<OrderedScalar> {
    match value {
        RefVal::Uint(n) => Some(OrderedScalar::Uint(n)),
        RefVal::Recipe(RecipeValue::Uint(n))
        | RefVal::MapKey(MapKey::Uint(n))
        | RefVal::Abi(AbiValue::Uint(n, _)) => Some(OrderedScalar::Uint(*n)),
        RefVal::Recipe(RecipeValue::Int(n)) | RefVal::Abi(AbiValue::Int(n, _)) => {
            Some(OrderedScalar::Int(*n))
        }
        _ => None,
    }
}

fn coerce_ref(
    coercion: Coercion,
    value: RefVal<'_>,
    chain: Chain,
) -> Result<RecipeValue, RecipeError> {
    match (coercion, value) {
        (Coercion::AssetToAddress, RefVal::Recipe(RecipeValue::Asset(asset))) => match asset.kind {
            AssetKind::Erc20(token) => Ok(RecipeValue::Address(token)),
            AssetKind::Native => Err(RecipeError::NativeAsset),
        },
        (
            Coercion::AddressToAsset,
            RefVal::Recipe(RecipeValue::Address(token))
            | RefVal::MapKey(MapKey::Address(token))
            | RefVal::Abi(AbiValue::Address(token)),
        ) => Ok(RecipeValue::Asset(AssetId::erc20(chain, *token))),
        (
            Coercion::AddressToText,
            RefVal::Recipe(RecipeValue::Address(address))
            | RefVal::MapKey(MapKey::Address(address))
            | RefVal::Abi(AbiValue::Address(address)),
        ) => Ok(RecipeValue::Text(address.to_checksum(None))),
        _ => Err(RecipeError::Kind {
            expected: "a value the coercion converts",
        }),
    }
}

/// Whether evaluating `expr` is guaranteed to succeed with zero work-budget spend, allowing
/// `get(map, key, default)` to skip materializing `default` on a map hit while preserving
/// exact eager error and work-budget parity for arbitrary default expressions.
fn is_infallible_zero_work(expr: &TypedExpr) -> bool {
    match &expr.node {
        Node::Literal(_)
        | Node::Slot(Slot::Account | Slot::Chain | Slot::Timestamp | Slot::Number) => true,
        Node::Builtin { id, args } => {
            args.is_empty()
                && matches!(
                    id,
                    builtins::BuiltinId::ZeroAddress
                        | builtins::BuiltinId::Bytes32Zero
                        | builtins::BuiltinId::MaxUint256
                        | builtins::BuiltinId::Reversible
                        | builtins::BuiltinId::Permanent
                )
        }
        Node::List(items) => items.iter().all(is_infallible_zero_work),
        Node::Tuple(fields) => fields
            .iter()
            .all(|(_, field)| is_infallible_zero_work(field)),
        _ => false,
    }
}

fn literal_value(literal: &Literal) -> RecipeValue {
    match literal {
        Literal::Bool(flag) => RecipeValue::Bool(*flag),
        Literal::Uint(number) => RecipeValue::Uint(*number),
        Literal::Text(text) => RecipeValue::Text(String::from(text.as_str())),
        Literal::Address(address) => RecipeValue::Address(*address),
    }
}

fn unbound(name: &str) -> RecipeError {
    RecipeError::Unbound {
        name: String::from(name),
    }
}

fn fetch_ref<'v>(
    values: &'v BTreeMap<String, RecipeValue>,
    name: &str,
    root: &str,
) -> Result<&'v RecipeValue, RecipeError> {
    values
        .get(name)
        .ok_or_else(|| unbound(&format!("{root}.{name}")))
}

fn address(
    addresses: &BTreeMap<String, Address>,
    name: &str,
    root: &str,
) -> Result<Address, RecipeError> {
    addresses
        .get(name)
        .copied()
        .ok_or_else(|| unbound(&format!("{root}.{name}")))
}

fn known<'v>(
    observed: &'v Observed<AbiValue>,
    root: &str,
    name: &str,
) -> Result<&'v AbiValue, RecipeError> {
    observed.known().ok_or_else(|| RecipeError::Unavailable {
        what: format!("{root}.{name}"),
    })
}

/// The value of a read or quote: a single value, or a `for_each` read's map keyed by text.
fn read_value(
    reads: Option<ReadMapRef<'_>>,
    name: &str,
    root: &str,
) -> Result<RecipeValue, RecipeError> {
    match reads.and_then(|reads| reads.get(name)) {
        Some(ReadEntry::Single(observed)) => known(observed, root, name).map(RecipeValue::from_abi),
        Some(ReadEntry::Keyed(entries)) => entries
            .iter()
            .map(|(key, observed)| {
                Ok((
                    MapKey::Text(String::from(key.as_str())),
                    RecipeValue::from_abi(known(observed, root, name)?),
                ))
            })
            .collect::<Result<_, RecipeError>>()
            .map(RecipeValue::Map),
        None => Err(unbound(&format!("{root}.{name}"))),
    }
}

/// Borrowed field projection mirroring [`field`].
fn field_ref<'v>(
    base: &'v RecipeValue,
    position: usize,
    name: Option<&str>,
) -> Result<&'v RecipeValue, RecipeError> {
    let RecipeValue::Tuple(fields) = base else {
        return Err(RecipeError::Kind {
            expected: "a tuple",
        });
    };
    match fields.get(position) {
        Some((found, value)) if name.is_none() || found.as_deref() == name => Ok(value),
        _ => Err(RecipeError::Kind {
            expected: "a tuple with that component at that position",
        }),
    }
}

/// The field at `position` of a tuple value, which must be named `name` when the type names it:
/// a value laid out in another order than its type fails instead of yielding another field.
fn field(
    base: RecipeValue,
    position: usize,
    name: Option<&str>,
) -> Result<RecipeValue, RecipeError> {
    let RecipeValue::Tuple(fields) = base else {
        return Err(RecipeError::Kind {
            expected: "a tuple",
        });
    };
    match fields.into_iter().nth(position) {
        Some((found, value)) if name.is_none() || found.as_deref() == name => Ok(value),
        _ => Err(RecipeError::Kind {
            expected: "a tuple with that component at that position",
        }),
    }
}

fn index_value(base: RecipeValue, key: RecipeValue) -> Result<RecipeValue, RecipeError> {
    match base {
        RecipeValue::List(items) => {
            let RecipeValue::Uint(index) = key else {
                return Err(RecipeError::Kind {
                    expected: "a uint index",
                });
            };
            let len = items.len();
            usize::try_from(index)
                .ok()
                .and_then(|position| items.into_iter().nth(position))
                .ok_or(RecipeError::OutOfRange { index, len })
        }
        RecipeValue::Map(mut entries) => {
            let key = MapKey::from_value(key)?;
            entries.remove(&key).ok_or_else(|| RecipeError::MissingKey {
                key: key.to_string(),
            })
        }
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn compare(lhs: RecipeValue, rhs: RecipeValue) -> Result<std::cmp::Ordering, RecipeError> {
    match (lhs, rhs) {
        (RecipeValue::Uint(lhs), RecipeValue::Uint(rhs)) => Ok(lhs.cmp(&rhs)),
        (RecipeValue::Int(lhs), RecipeValue::Int(rhs)) => Ok(lhs.cmp(&rhs)),
        _ => Err(RecipeError::Kind {
            expected: "two uints or two ints",
        }),
    }
}

fn arithmetic(op: BinaryOp, lhs: U256, rhs: U256) -> Result<U256, RecipeError> {
    match op {
        BinaryOp::Add => lhs
            .checked_add(rhs)
            .ok_or(RecipeError::Overflow { op: "+" }),
        BinaryOp::Sub => lhs
            .checked_sub(rhs)
            .ok_or(RecipeError::Negative { op: "-" }),
        BinaryOp::Mul => lhs
            .checked_mul(rhs)
            .ok_or(RecipeError::Overflow { op: "*" }),
        BinaryOp::Div => lhs.checked_div(rhs).ok_or(RecipeError::DivisionByZero),
        BinaryOp::Eq
        | BinaryOp::NotEq
        | BinaryOp::Less
        | BinaryOp::LessEq
        | BinaryOp::Greater
        | BinaryOp::GreaterEq
        | BinaryOp::And
        | BinaryOp::Or => Err(RecipeError::Kind {
            expected: "an arithmetic operator",
        }),
    }
}

fn coerce(
    coercion: Coercion,
    value: RecipeValue,
    chain: Chain,
) -> Result<RecipeValue, RecipeError> {
    match (coercion, value) {
        (Coercion::AssetToAddress, RecipeValue::Asset(asset)) => match asset.kind {
            AssetKind::Erc20(token) => Ok(RecipeValue::Address(token)),
            AssetKind::Native => Err(RecipeError::NativeAsset),
        },
        (Coercion::AddressToAsset, RecipeValue::Address(token)) => {
            Ok(RecipeValue::Asset(AssetId::erc20(chain, token)))
        }
        (Coercion::AddressToText, RecipeValue::Address(address)) => {
            Ok(RecipeValue::Text(address.to_checksum(None)))
        }
        _ => Err(RecipeError::Kind {
            expected: "a value the coercion converts",
        }),
    }
}

#[cfg(test)]
mod tests {
    use hpm_domain::{AssetId, Chain};
    use hpm_execution_ir::model::TransitionKey;
    use proptest::prelude::*;

    use super::*;
    use crate::abi_shape::encode_call;
    use crate::recipe::typecheck::{Fixture, HOLDER, POOL, TOKEN, action, checked, env, observe};
    use crate::recipe::{ActionPart, RecipeType, Site};

    fn uint(value: u64) -> RecipeValue {
        RecipeValue::Uint(U256::from(value))
    }

    fn create() -> crate::recipe::Env {
        action(TransitionKey::Create)
    }

    #[track_caller]
    fn value(expr: &str) -> RecipeValue {
        Fixture::new().eval(expr, &create()).expect(expr)
    }

    #[track_caller]
    fn failure(expr: &str) -> RecipeError {
        Fixture::new().eval(expr, &create()).expect_err(expr)
    }

    #[test]
    fn checked_u256_arithmetic() {
        assert_eq!(value("7 / 2"), uint(3));
        assert_eq!(value("5 - 5"), uint(0));
        assert_eq!(value("\"10\" * 3 + 500"), uint(530));
        assert_eq!(value("plan.amount + \"30\""), uint(530));
        assert_eq!(
            failure("max_uint256() + 1"),
            RecipeError::Overflow { op: "+" }
        );
        assert_eq!(
            failure("max_uint256() * 2"),
            RecipeError::Overflow { op: "*" }
        );
        assert_eq!(failure("2 - 3"), RecipeError::Negative { op: "-" });
        assert_eq!(failure("(1 - 2) + 5"), RecipeError::Negative { op: "-" });
        assert_eq!(failure("7 / 0"), RecipeError::DivisionByZero);
        for expr in ["max_uint256() + 1", "2 - 3", "7 / 0"] {
            assert_eq!(failure(expr).diag_code(), DiagCode::E3107, "{expr}");
        }
    }

    #[test]
    fn logic_short_circuits() {
        assert_eq!(value("false && 1 / 0 == 0"), RecipeValue::Bool(false));
        assert_eq!(value("true || 1 / 0 == 0"), RecipeValue::Bool(true));
        assert_eq!(value("true ? 1 : 1 / 0"), uint(1));
        assert_eq!(value("!(plan.amount > 2) ? 1 : plan.amount - 2"), uint(498));
        assert_eq!(
            value("read.reserve.liquidityIndex <= 7"),
            RecipeValue::Bool(true)
        );
    }

    #[test]
    fn comprehensions_are_capped_at_256() {
        let mut fixture = Fixture::new();
        for (len, capped) in [(256, false), (257, true)] {
            fixture.attrs.insert(
                String::from("big"),
                RecipeValue::List((0..len).map(uint).collect()),
            );
            for expr in [
                "[for x in self.big : x + 1]",
                "{ for i, x in self.big : i => x }",
            ] {
                let result = fixture.eval(expr, &create());
                if capped {
                    let err = result.expect_err(expr);
                    assert_eq!(err, RecipeError::TooLarge { len: 257, max: 256 });
                    assert_eq!(err.diag_code(), COLLECTION_CODE);
                    assert_eq!(
                        err.to_string(),
                        "a recipe collection of 257 elements exceeds 256"
                    );
                } else {
                    assert!(
                        matches!(result, Ok(RecipeValue::List(items)) if items.len() == 256)
                            || matches!(
                                fixture.eval(expr, &create()),
                                Ok(RecipeValue::Map(entries)) if entries.len() == 256
                            ),
                        "{expr}"
                    );
                }
            }
        }
    }

    #[test]
    fn collection_code_is_the_design_code() {
        assert_eq!(COLLECTION_CODE, DiagCode::E2112);
    }

    #[test]
    fn nested_comprehensions_are_bounded_by_the_work_budget() {
        // A full two-level nest over `range` (131,584 elements) is within the budget.
        assert_eq!(
            value("sum([for a in range(256) : sum([for b in range(256) : 1])])"),
            uint(65_536)
        );
        // Three levels would be 2²⁴ body evaluations; the budget stops them at 2¹⁸.
        let err = failure(
            "sum([for a in range(256) : sum([for b in range(256) : sum([for c in range(256) : 1])])])",
        );
        assert_eq!(err, RecipeError::OverBudget { max: MAX_WORK });
        assert_eq!(err.diag_code(), COLLECTION_CODE);
        // What `range`, `flatten`, `concat` and `merge` build counts too: two flattened sets of
        // 256 `range`s of 256 (131,584 elements each), then their concatenation.
        let err = failure(
            "len(concat(flatten([for a in range(256) : range(256)]), flatten([for a in range(256) : range(256)])))",
        );
        assert_eq!(err, RecipeError::OverBudget { max: MAX_WORK });
    }

    #[test]
    fn flatten_concat_and_merge_outputs_are_not_capped_at_256() {
        // Design §3.4 caps comprehension inputs and `range`, not what the list builtins build
        // (§9.4's `programs` and harvest `yields` may exceed 256 in all).
        assert_eq!(
            value("len(flatten([for a in range(3) : range(200)]))"),
            uint(600)
        );
        assert_eq!(value("len(concat(range(200), range(200)))"), uint(400));
        assert_eq!(
            value("len(merge([for a in range(2) : { for b in range(200) : a * 1000 + b => b }]))"),
            uint(400)
        );
        // A comprehension over such a result is still capped.
        assert_eq!(
            failure("[for x in concat(range(200), range(57)) : x]"),
            RecipeError::TooLarge { len: 257, max: 256 }
        );
    }

    #[test]
    fn a_value_laid_out_against_its_type_fails_its_projection() {
        let mut env = create();
        env.attrs.insert(
            String::from("cfg"),
            RecipeType::Tuple(vec![
                (Some(String::from("a")), RecipeType::Uint),
                (Some(String::from("b")), RecipeType::Uint),
            ]),
        );
        let mut fixture = Fixture::new();
        let cfg = |first: &str, second: &str| {
            RecipeValue::Tuple(vec![
                (Some(String::from(first)), uint(1)),
                (Some(String::from(second)), uint(2)),
            ])
        };
        fixture.attrs.insert(String::from("cfg"), cfg("a", "b"));
        assert_eq!(fixture.eval("self.cfg.b", &env), Ok(uint(2)));
        fixture.attrs.insert(String::from("cfg"), cfg("b", "a"));
        assert_eq!(
            fixture
                .eval("self.cfg.b", &env)
                .map_err(|err| err.diag_code()),
            Err(DiagCode::E3107)
        );
        assert_eq!(
            fixture
                .eval("self.cfg.0", &env)
                .map_err(|err| err.diag_code()),
            Err(DiagCode::E3107)
        );
    }

    #[test]
    fn maps_iterate_in_ascending_key_order() {
        let text = |text: &str| RecipeValue::Text(String::from(text));
        assert_eq!(
            value("keys({ for n in self.names : n => 1 })"),
            RecipeValue::List(vec![text("a"), text("b"), text("c")])
        );
        assert_eq!(
            value("[for k, v in { for i, n in self.names : n => i } : v]"),
            RecipeValue::List(vec![uint(1), uint(2), uint(0)])
        );
        assert_eq!(
            value("keys({ for i in [3, 1, 2] : i => i })"),
            RecipeValue::List(vec![uint(1), uint(2), uint(3)])
        );
    }

    proptest! {
        #[test]
        fn map_results_do_not_depend_on_input_order(
            names in proptest::sample::subsequence(vec!["a", "b", "c", "d", "e", "f"], 0..6)
                .prop_shuffle()
        ) {
            let mut fixture = Fixture::new();
            let list = |names: &[&str]| {
                RecipeValue::List(names.iter().map(|name| RecipeValue::Text(String::from(*name))).collect())
            };
            fixture.attrs.insert(String::from("names"), list(&names));
            let expr = "{ for n in self.names : n => len(self.names) }";
            let shuffled = fixture.eval(expr, &create()).expect("evaluates");
            let mut sorted = names.clone();
            sorted.sort_unstable();
            fixture.attrs.insert(String::from("names"), list(&sorted));
            prop_assert_eq!(fixture.eval(expr, &create()).expect("evaluates"), shuffled);
        }
    }

    #[test]
    fn projections_follow_each_value_s_own_field_order() {
        assert_eq!(
            value("[for x in [{ a = 1, b = 2 }, { a = 3, b = 4 }] : x.b]"),
            RecipeValue::List(vec![uint(2), uint(4)])
        );
        assert_eq!(
            checked(
                "[for x in [{ a = 1, b = 2 }, { b = 3, a = 4 }] : x.b]",
                &create()
            )
            .map_err(|diag| diag.code),
            Err(DiagCode::E3107)
        );
        assert_eq!(
            checked("(true ? { a = 1, b = 2 } : { b = 3, a = 4 }).b", &create())
                .map_err(|diag| diag.code),
            Err(DiagCode::E3107)
        );
    }

    #[test]
    fn duplicate_map_keys_are_refused() {
        let err = failure("{ for n in self.names : \"k\" => n }");
        assert_eq!(
            err,
            RecipeError::DuplicateKey {
                key: String::from("k")
            }
        );
        assert_eq!(err.diag_code(), DiagCode::E3107);
    }

    #[test]
    fn unavailable_reads_fail_closed() {
        assert_eq!(value("read.gauge[\"a\"]"), RecipeValue::Address(POOL));
        for expr in ["read.gauge[\"b\"]", "read.gauge", "len(read.gauge)"] {
            let err = failure(expr);
            assert!(matches!(err, RecipeError::Unavailable { .. }), "{expr}");
            assert_eq!(err.diag_code(), DiagCode::E6001, "{expr}");
        }
        assert_eq!(failure("read.gauge[\"zz\"]").diag_code(), DiagCode::E3107);
        assert_eq!(failure("self.names[5]").diag_code(), DiagCode::E3107);
        let typed = checked("read.balance", &observe()).expect("types");
        let fixture = Fixture::new();
        let bare = Scope::new(HOLDER, &fixture.block, Bps::ZERO);
        let err = eval(&typed, &bare).expect_err("no reads in scope");
        assert_eq!(err.diag_code(), DiagCode::E2110);
    }

    #[test]
    fn roots_evaluate() {
        let fixture = Fixture::new();
        let create = create();
        let eval = |expr: &str| fixture.eval(expr, &create).expect(expr);
        assert_eq!(eval("self.account"), RecipeValue::Address(HOLDER));
        assert_eq!(eval("self.chain"), uint(8453));
        assert_eq!(eval("self.amount"), uint(500));
        assert_eq!(
            eval("read.reserve.receiptTokenAddress"),
            RecipeValue::Address(TOKEN)
        );
        assert_eq!(eval("read.reserve.0"), uint(7));
        assert_eq!(eval("snapshot.timestamp"), uint(1_700_000_000));
        assert_eq!(eval("snapshot.number"), uint(100));
        assert_eq!(eval("contract.token"), RecipeValue::Address(TOKEN));
        assert_eq!(eval("deployment.pool"), RecipeValue::Address(POOL));
        assert_eq!(eval("plan.amount"), uint(500));
        assert_eq!(eval("plan.deadline"), uint(1_700_000_600));
        assert_eq!(eval("quote.shares"), uint(9));
        assert_eq!(eval("vars.weeks"), uint(4));

        let mut each_env = observe();
        each_env.each = Some(RecipeType::Uint);
        let element = uint(77);
        let scope = fixture.scope().with_each("k1", &element);
        let typed = checked("each.value + 1", &each_env).expect("types");
        assert_eq!(super::eval(&typed, &scope), Ok(uint(78)));
        let typed = checked("each.key", &each_env).expect("types");
        assert_eq!(
            super::eval(&typed, &scope),
            Ok(RecipeValue::Text(String::from("k1")))
        );

        let settle = env(Site::Action {
            transition: TransitionKey::Create,
            part: ActionPart::Settle,
        });
        let scope = fixture.scope().with_pending(PendingValues {
            id: U256::from(5),
            included_at: 9,
        });
        let typed = checked("pending.id + pending.included_at", &settle).expect("types");
        assert_eq!(super::eval(&typed, &scope), Ok(uint(14)));

        let yields = env(Site::Action {
            transition: TransitionKey::Harvest,
            part: ActionPart::YieldsDiscovered,
        });
        let log = LogValues {
            fields: BTreeMap::from([(String::from("amount"), uint(3))]),
            emitter: POOL,
            origin: String::from("origin-key"),
        };
        let scope = fixture.scope().with_log(&log);
        for (expr, expected) in [
            ("log.amount", uint(3)),
            ("log.emitter", RecipeValue::Address(POOL)),
            ("log.origin", RecipeValue::Text(String::from("origin-key"))),
        ] {
            let typed = checked(expr, &yields).expect(expr);
            assert_eq!(super::eval(&typed, &scope), Ok(expected), "{expr}");
        }

        let pool = PoolValues {
            address: POOL,
            family: String::from("cl"),
        };
        let scope = fixture.scope().with_pool(&pool);
        let typed = checked("pool.family", &env(Site::Eligibility)).expect("types");
        assert_eq!(
            super::eval(&typed, &scope),
            Ok(RecipeValue::Text(String::from("cl")))
        );
    }

    #[test]
    fn coercions_convert_at_run_time() {
        assert_eq!(
            value("self.asset == read.reserve.receiptTokenAddress"),
            RecipeValue::Bool(true)
        );
        assert_eq!(value("read.gauge[self.vault]"), RecipeValue::Address(TOKEN));
        let mut fixture = Fixture::new();
        fixture.attrs.insert(
            String::from("asset"),
            RecipeValue::Asset(AssetId::native(Chain::Base)),
        );
        let err = fixture
            .eval(
                "pool::supply(self.asset, plan.amount, self.account, 0)",
                &create(),
            )
            .expect_err("a native asset has no token address");
        assert_eq!(err, RecipeError::NativeAsset);
        assert_eq!(err.diag_code(), DiagCode::E3101);
        for expr in [
            "self.asset == contract.token",
            "contract.token == self.asset",
        ] {
            assert_eq!(
                fixture.eval(expr, &create()),
                Ok(RecipeValue::Bool(false)),
                "{expr}"
            );
        }
        for expr in [
            "self.asset != contract.token",
            "contract.token != self.asset",
        ] {
            assert_eq!(
                Fixture::new().eval(expr, &create()),
                Ok(RecipeValue::Bool(false)),
                "{expr}"
            );
        }
    }

    #[test]
    fn call_sites_evaluate_to_calldata() {
        let create = create();
        let typed = checked(
            "pool::supply(self.asset, plan.amount, self.account, 0)",
            &create,
        )
        .expect("types");
        let expected = match &typed.node {
            Node::Call { function, .. } => encode_call(
                function.selector,
                &[
                    AbiValue::Address(TOKEN),
                    AbiValue::Uint(U256::from(500), 256),
                    AbiValue::Address(HOLDER),
                    AbiValue::Uint(U256::ZERO, 256),
                ],
                &function.inputs,
            ),
            other => Err(AbiShapeError::UnsupportedType {
                ty: format!("{other:?}"),
            }),
        }
        .expect("a call that encodes");
        assert_eq!(
            Fixture::new().eval(
                "pool::supply(self.asset, plan.amount, self.account, 0)",
                &create
            ),
            Ok(RecipeValue::Call(expected))
        );
        let ordered = value(
            "allocator::allocate(1, [{ chainId = 8453, recipient = self.account, data = bytes(\"0x01\") }], 0)",
        );
        let shuffled = value(
            "allocator::allocate(1, [{ data = bytes(\"0x01\"), chainId = 8453, recipient = self.account }], 0)",
        );
        assert_eq!(ordered, shuffled);
        let err = failure(
            "allocator::allocate(1, [{ chainId = 1, recipient = self.account, data = bytes(\"\") }], 256)",
        );
        assert_eq!(err.diag_code(), DiagCode::E3101);
    }

    #[test]
    fn borrowed_read_map_ref_matches_owned_read_values() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_750_000_000,
        };
        let mut raw_reads = BTreeMap::new();
        raw_reads.insert(
            String::from("shares"),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(500_u64), 256))),
        );
        raw_reads.insert(
            String::from("reserve"),
            ReadEntry::Single(Observed::Known(AbiValue::Tuple(vec![
                (Some(String::from("aToken")), AbiValue::Address(TOKEN)),
                (
                    Some(String::from("liquidityIndex")),
                    AbiValue::Uint(U256::from(1_000_u64), 128),
                ),
            ]))),
        );
        raw_reads.insert(
            String::from("per_id"),
            ReadEntry::Keyed(BTreeMap::from([
                (
                    String::from("0"),
                    Observed::Known(AbiValue::Uint(U256::from(11_u64), 256)),
                ),
                (
                    String::from("1"),
                    Observed::Unavailable(hpm_domain::UnavailableReason::CodePin),
                ),
            ])),
        );
        let owned_reads = ReadValues::from(raw_reads.clone());

        let mut env = observe();
        env.reads.insert(String::from("shares"), RecipeType::Uint);
        env.reads.insert(
            String::from("reserve"),
            RecipeType::Tuple(vec![
                (
                    Some(String::from("aToken")),
                    RecipeType::Address(crate::recipe::Provenance::PinnedRead),
                ),
                (Some(String::from("liquidityIndex")), RecipeType::Uint),
            ]),
        );
        env.reads.insert(
            String::from("per_id"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        env.each = Some(RecipeType::Uint);
        let each_val = RecipeValue::Uint(U256::from(7_u64));

        for expr in [
            "read.shares + each.value",
            "read.reserve.aToken",
            "read.per_id[each.key] + 1",
            "read.per_id[\"0\"] * 2",
            "read.per_id[\"1\"]",
            "read.per_id[\"missing\"]",
        ] {
            let typed = checked(expr, &env).expect(expr);
            let scope_owned = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
                .with_reads(&owned_reads)
                .with_each("0", &each_val);
            let scope_borrowed = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
                .with_reads_ref(ReadMapRef::Map(&raw_reads))
                .with_each("0", &each_val);
            assert_eq!(
                eval(&typed, &scope_borrowed),
                eval(&typed, &scope_owned),
                "parity for `{expr}`"
            );
        }
    }

    struct ParityFixture {
        block: BlockRef,
        env: crate::recipe::Env,
        vars: BTreeMap<String, RecipeValue>,
        reads: ReadValues,
    }

    impl ParityFixture {
        fn new() -> Self {
            let block = BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::ZERO,
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_750_000_000,
            };
            let item_ty = RecipeType::Tuple(vec![
                (Some(String::from("id")), RecipeType::Uint),
                (Some(String::from("amount")), RecipeType::Uint),
                (
                    Some(String::from("token")),
                    RecipeType::Address(crate::recipe::Provenance::PinnedRead),
                ),
                (Some(String::from("tag")), RecipeType::Text),
            ]);
            let meta_ty = RecipeType::Tuple(vec![
                (Some(String::from("weight")), RecipeType::Uint),
                (Some(String::from("label")), RecipeType::Text),
            ]);

            let mut env = observe();
            env.vars.insert(
                String::from("items"),
                RecipeType::List(Box::new(item_ty.clone())),
            );
            env.vars.insert(
                String::from("allowed"),
                RecipeType::List(Box::new(RecipeType::Address(
                    crate::recipe::Provenance::PinnedRead,
                ))),
            );
            env.vars.insert(
                String::from("primary"),
                RecipeType::Map(Box::new(RecipeType::Text), Box::new(item_ty.clone())),
            );
            env.vars.insert(
                String::from("meta"),
                RecipeType::Map(Box::new(RecipeType::Text), Box::new(meta_ty)),
            );
            env.vars.insert(
                String::from("amounts"),
                RecipeType::List(Box::new(RecipeType::Uint)),
            );
            env.vars.insert(
                String::from("matrix"),
                RecipeType::List(Box::new(RecipeType::List(Box::new(item_ty.clone())))),
            );
            env.reads.insert(
                String::from("positions"),
                RecipeType::Map(Box::new(RecipeType::Text), Box::new(item_ty)),
            );
            env.reads.insert(
                String::from("rewards"),
                RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
            );
            env.reads.insert(
                String::from("single_arr"),
                RecipeType::List(Box::new(RecipeType::Uint)),
            );
            env.reads.insert(String::from("u128_val"), RecipeType::Uint);
            env.reads.insert(String::from("u256_val"), RecipeType::Uint);

            let vars = Self::build_vars();
            let reads = Self::build_reads();
            Self {
                block,
                env,
                vars,
                reads,
            }
        }

        fn mk_item(id: u64, amount: u64, token: Address, tag: &str) -> RecipeValue {
            RecipeValue::Tuple(vec![
                (Some(String::from("id")), uint(id)),
                (Some(String::from("amount")), uint(amount)),
                (Some(String::from("token")), RecipeValue::Address(token)),
                (
                    Some(String::from("tag")),
                    RecipeValue::Text(String::from(tag)),
                ),
            ])
        }

        fn mk_abi_item(id: u64, amount: u64, token: Address, tag: &str) -> AbiValue {
            AbiValue::Tuple(vec![
                (
                    Some(String::from("id")),
                    AbiValue::Uint(U256::from(id), 256),
                ),
                (
                    Some(String::from("amount")),
                    AbiValue::Uint(U256::from(amount), 128),
                ),
                (Some(String::from("token")), AbiValue::Address(token)),
                (Some(String::from("tag")), AbiValue::Text(String::from(tag))),
            ])
        }

        fn build_vars() -> BTreeMap<String, RecipeValue> {
            let items = vec![
                Self::mk_item(0, 100, TOKEN, "t0"),
                Self::mk_item(1, 250, POOL, "t1"),
                Self::mk_item(2, 400, HOLDER, "t2"),
            ];
            let primary = BTreeMap::from([
                (
                    MapKey::Text(String::from("k0")),
                    Self::mk_item(0, 100, TOKEN, "t0"),
                ),
                (
                    MapKey::Text(String::from("k1")),
                    Self::mk_item(1, 250, POOL, "t1"),
                ),
                (
                    MapKey::Text(String::from("k2")),
                    Self::mk_item(2, 400, HOLDER, "t2"),
                ),
            ]);
            let meta = BTreeMap::from([
                (
                    MapKey::Text(String::from("k0")),
                    RecipeValue::Tuple(vec![
                        (Some(String::from("weight")), uint(5)),
                        (
                            Some(String::from("label")),
                            RecipeValue::Text(String::from("m0")),
                        ),
                    ]),
                ),
                (
                    MapKey::Text(String::from("k1")),
                    RecipeValue::Tuple(vec![
                        (Some(String::from("weight")), uint(7)),
                        (
                            Some(String::from("label")),
                            RecipeValue::Text(String::from("m1")),
                        ),
                    ]),
                ),
                (
                    MapKey::Text(String::from("k2")),
                    RecipeValue::Tuple(vec![
                        (Some(String::from("weight")), uint(11)),
                        (
                            Some(String::from("label")),
                            RecipeValue::Text(String::from("m2")),
                        ),
                    ]),
                ),
            ]);
            let matrix = vec![
                RecipeValue::List(vec![
                    Self::mk_item(0, 10, TOKEN, "r0c0"),
                    Self::mk_item(1, 20, POOL, "r0c1"),
                ]),
                RecipeValue::List(vec![
                    Self::mk_item(2, 30, HOLDER, "r1c0"),
                    Self::mk_item(3, 40, TOKEN, "r1c1"),
                ]),
            ];
            BTreeMap::from([
                (String::from("items"), RecipeValue::List(items)),
                (
                    String::from("allowed"),
                    RecipeValue::List(vec![
                        RecipeValue::Address(TOKEN),
                        RecipeValue::Address(HOLDER),
                    ]),
                ),
                (String::from("primary"), RecipeValue::Map(primary)),
                (String::from("meta"), RecipeValue::Map(meta)),
                (
                    String::from("amounts"),
                    RecipeValue::List(vec![uint(10), uint(20), uint(30)]),
                ),
                (String::from("matrix"), RecipeValue::List(matrix)),
            ])
        }

        fn build_reads() -> ReadValues {
            ReadValues::from(BTreeMap::from([
                (
                    String::from("positions"),
                    ReadEntry::Keyed(BTreeMap::from([
                        (
                            String::from("k0"),
                            Observed::Known(Self::mk_abi_item(0, 100, TOKEN, "t0")),
                        ),
                        (
                            String::from("k1"),
                            Observed::Known(Self::mk_abi_item(1, 250, POOL, "t1")),
                        ),
                        (
                            String::from("k2"),
                            Observed::Known(Self::mk_abi_item(2, 400, HOLDER, "t2")),
                        ),
                    ])),
                ),
                (
                    String::from("rewards"),
                    ReadEntry::Keyed(BTreeMap::from([
                        (
                            String::from("k0"),
                            Observed::Known(AbiValue::Uint(U256::from(15_u64), 256)),
                        ),
                        (
                            String::from("k2"),
                            Observed::Known(AbiValue::Uint(U256::from(35_u64), 128)),
                        ),
                    ])),
                ),
                (
                    String::from("single_arr"),
                    ReadEntry::Single(Observed::Known(AbiValue::Array(vec![
                        AbiValue::Uint(U256::from(3_u64), 128),
                        AbiValue::Uint(U256::from(7_u64), 128),
                        AbiValue::Uint(U256::from(11_u64), 128),
                    ]))),
                ),
                (
                    String::from("u128_val"),
                    ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(10_u64), 128))),
                ),
                (
                    String::from("u256_val"),
                    ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(10_u64), 256))),
                ),
            ]))
        }

        #[track_caller]
        fn ok(&self, expr: &str) -> RecipeValue {
            let typed = checked(expr, &self.env).expect(expr);
            let scope = Scope::new(HOLDER, &self.block, Bps::new(50).expect("bps"))
                .with_vars(&self.vars)
                .with_reads(&self.reads);
            eval(&typed, &scope).expect(expr)
        }

        #[track_caller]
        fn err(&self, expr: &str) -> RecipeError {
            let typed = checked(expr, &self.env).expect(expr);
            let scope = Scope::new(HOLDER, &self.block, Bps::new(50).expect("bps"))
                .with_vars(&self.vars)
                .with_reads(&self.reads);
            eval(&typed, &scope).expect_err(expr)
        }
    }

    #[test]
    fn borrowed_list_projection_and_map_join_parity() {
        let fx = ParityFixture::new();
        assert_eq!(
            fx.ok("[for i in range(3) : vars.items[i].amount]"),
            RecipeValue::List(vec![uint(100), uint(250), uint(400)])
        );
        assert_eq!(
            fx.ok("[for i, x in vars.items : i + x.amount]"),
            RecipeValue::List(vec![uint(100), uint(251), uint(402)])
        );
        assert_eq!(
            fx.ok("{ for k, v in vars.primary : k => v.amount + vars.meta[k].weight }"),
            RecipeValue::Map(BTreeMap::from([
                (MapKey::Text(String::from("k0")), uint(105)),
                (MapKey::Text(String::from("k1")), uint(257)),
                (MapKey::Text(String::from("k2")), uint(411)),
            ]))
        );
        assert_eq!(
            fx.err("vars.items[9].amount"),
            RecipeError::OutOfRange {
                index: U256::from(9_u64),
                len: 3,
            }
        );
    }

    #[test]
    fn borrowed_builtins_contains_get_sum_keys_values_parity() {
        let fx = ParityFixture::new();
        assert_eq!(
            fx.ok("[for x in vars.items : x.amount if contains(vars.allowed, x.token)]"),
            RecipeValue::List(vec![uint(100), uint(400)])
        );
        assert_eq!(
            fx.ok("contains(read.single_arr, 7) && !contains(read.single_arr, 9)"),
            RecipeValue::Bool(true)
        );
        assert_eq!(
            fx.ok(
                "[for k, p in read.positions : get(read.rewards, k, 0) + p.amount if contains(read.rewards, k) && len(read.rewards) > 0]"
            ),
            RecipeValue::List(vec![uint(115), uint(435)])
        );
        assert_eq!(
            fx.ok("[for k, p in read.positions : get(read.rewards, k, 999)]"),
            RecipeValue::List(vec![uint(15), uint(999), uint(35)])
        );
        assert_eq!(fx.ok("sum(vars.amounts)"), uint(60));
        assert_eq!(fx.ok("sum(read.single_arr)"), uint(21));
        assert_eq!(
            fx.ok("keys(vars.meta)"),
            RecipeValue::List(vec![
                RecipeValue::Text(String::from("k0")),
                RecipeValue::Text(String::from("k1")),
                RecipeValue::Text(String::from("k2")),
            ])
        );
        assert_eq!(
            fx.ok("keys(vars.amounts)"),
            RecipeValue::List(vec![uint(0), uint(1), uint(2)])
        );
        assert_eq!(
            fx.ok("keys(read.rewards)"),
            RecipeValue::List(vec![
                RecipeValue::Text(String::from("k0")),
                RecipeValue::Text(String::from("k2")),
            ])
        );
        assert_eq!(
            fx.ok("values(read.rewards)"),
            RecipeValue::List(vec![uint(15), uint(35)])
        );
        assert_eq!(fx.ok("len(values(vars.meta))"), uint(3));
        assert_eq!(
            fx.ok("[for xs in [concat(vars.amounts, [40])] : sum(xs) + len(xs) + xs[3]]"),
            RecipeValue::List(vec![uint(144)])
        );
    }

    #[test]
    fn nested_comprehensions_shadowing_and_eager_error_parity() {
        let fx = ParityFixture::new();
        assert_eq!(
            fx.ok("[for row in vars.matrix : [for cell in row : cell.amount]]"),
            RecipeValue::List(vec![
                RecipeValue::List(vec![uint(10), uint(20)]),
                RecipeValue::List(vec![uint(30), uint(40)]),
            ])
        );
        assert_eq!(
            fx.ok("[for i in range(2) : vars.matrix[i][1].amount]"),
            RecipeValue::List(vec![uint(20), uint(40)])
        );
        assert_eq!(
            fx.ok("[for x in vars.amounts : sum([for x in [x, x + 1] : x])]"),
            RecipeValue::List(vec![uint(21), uint(41), uint(61)])
        );
        assert_eq!(
            fx.ok("read.u128_val == read.u256_val && read.u128_val == vars.amounts[0]"),
            RecipeValue::Bool(true)
        );
        assert_eq!(
            fx.err("get(read.rewards, \"k0\", 1 / 0)"),
            RecipeError::DivisionByZero
        );
        assert_eq!(
            fx.err("get(vars.meta, \"k0\", { weight = 1 / 0, label = \"x\" }).weight"),
            RecipeError::DivisionByZero
        );
    }

    fn build_e6001_reads_and_quotes() -> (ReadValues, ReadValues) {
        let mut oversized_bad = BTreeMap::new();
        for idx in 0_u64..257_u64 {
            let entry = if idx == 256 {
                Observed::Unavailable(hpm_domain::UnavailableReason::CodePin)
            } else {
                Observed::Known(AbiValue::Uint(U256::from(idx), 256))
            };
            oversized_bad.insert(format!("k{idx:03}"), entry);
        }
        let reads = ReadValues::from(BTreeMap::from([
            (
                String::from("partial"),
                ReadEntry::Keyed(BTreeMap::from([
                    (
                        String::from("ok"),
                        Observed::Known(AbiValue::Uint(U256::from(42_u64), 256)),
                    ),
                    (
                        String::from("bad"),
                        Observed::Unavailable(hpm_domain::UnavailableReason::CodePin),
                    ),
                ])),
            ),
            (
                String::from("shared"),
                ReadEntry::Keyed(BTreeMap::from([(
                    String::from("a"),
                    Observed::Known(AbiValue::Uint(U256::from(1_u64), 256)),
                )])),
            ),
            (
                String::from("oversized_bad"),
                ReadEntry::Keyed(oversized_bad),
            ),
        ]));
        let quotes = ReadValues::from(BTreeMap::from([(
            String::from("shared"),
            ReadEntry::Keyed(BTreeMap::from([(
                String::from("a"),
                Observed::Unavailable(hpm_domain::UnavailableReason::CodePin),
            )])),
        )]));
        (reads, quotes)
    }

    #[test]
    fn keyed_read_e6001_fail_closed_and_root_cache_isolation() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_750_000_000,
        };
        let mut env = create();
        let map_ty = RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint));
        env.reads.insert(String::from("partial"), map_ty.clone());
        env.reads.insert(String::from("shared"), map_ty.clone());
        env.quotes.insert(String::from("shared"), map_ty.clone());
        env.reads.insert(String::from("oversized_bad"), map_ty);

        let (reads, quotes) = build_e6001_reads_and_quotes();
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_reads(&reads)
            .with_quotes(&quotes);

        let run = |expr: &str| {
            let typed = checked(expr, &env).expect(expr);
            eval(&typed, &scope)
        };

        assert_eq!(run("read.partial[\"ok\"]"), Ok(uint(42)));
        assert_eq!(
            run("read.partial[\"bad\"]"),
            Err(RecipeError::Unavailable {
                what: String::from("read.partial"),
            })
        );
        assert_eq!(
            run("read.partial[\"none\"]"),
            Err(RecipeError::MissingKey {
                key: String::from("none"),
            })
        );

        for expr in [
            "len(read.partial)",
            "contains(read.partial, \"ok\")",
            "get(read.partial, \"ok\", 0)",
            "keys(read.partial)",
            "values(read.partial)",
            "[for k, v in read.partial : v]",
        ] {
            let err = run(expr).expect_err(expr);
            assert_eq!(
                err,
                RecipeError::Unavailable {
                    what: String::from("read.partial"),
                },
                "{expr}"
            );
            assert_eq!(err.diag_code(), DiagCode::E6001, "{expr}");
        }

        assert_eq!(
            run("[for k, v in read.oversized_bad : v]"),
            Err(RecipeError::Unavailable {
                what: String::from("read.oversized_bad"),
            })
        );
        assert_eq!(
            run("len(read.shared) + len(quote.shared)"),
            Err(RecipeError::Unavailable {
                what: String::from("quote.shared"),
            })
        );
    }
}
