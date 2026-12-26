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
        work: 0,
    }
    .value(expr)
}

struct Evaluator<'e, 's> {
    scope: &'s Scope<'s>,
    locals: Vec<(&'e str, RecipeValue)>,
    /// Elements produced so far, against [`MAX_WORK`].
    work: usize,
}

impl<'e> Evaluator<'e, '_> {
    fn borrow_value<'r>(
        &'r self,
        expr: &TypedExpr,
    ) -> Option<Result<&'r RecipeValue, RecipeError>> {
        match &expr.node {
            Node::Local(name) => Some(
                self.locals
                    .iter()
                    .rev()
                    .find(|(local, _)| *local == name)
                    .map(|(_, value)| value)
                    .ok_or_else(|| unbound(name)),
            ),
            Node::Slot(Slot::Attr(name)) => Some(fetch_ref(self.scope.attrs, name, "self")),
            Node::Slot(Slot::Var(name)) => Some(fetch_ref(self.scope.vars, name, "vars")),
            Node::Slot(Slot::EachValue) => Some(
                self.scope
                    .each
                    .map(|(_, value)| value)
                    .ok_or_else(|| unbound("each")),
            ),
            Node::Slot(Slot::LogField(name)) => Some(
                self.scope
                    .log
                    .ok_or_else(|| unbound("log"))
                    .and_then(|log| fetch_ref(&log.fields, name, "log")),
            ),
            Node::Field {
                base,
                position,
                name,
            } => self
                .borrow_value(base)
                .map(|res| res.and_then(|val| field_ref(val, *position, name.as_deref()))),
            _ => None,
        }
    }

    fn value(&mut self, expr: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        if let Some(borrowed) = self.borrow_value(expr) {
            return borrowed.cloned();
        }
        match &expr.node {
            Node::Literal(literal) => Ok(literal_value(literal)),
            Node::Slot(slot) => self.slot(slot),
            Node::Field {
                base,
                position,
                name,
            } => field(self.value(base)?, *position, name.as_deref()),
            Node::Index { base, key } => self.index(base, key),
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
            Node::Builtin { id, args } => {
                let args = self.values(args)?;
                let value = builtins::apply(*id, args, self.scope)?;
                self.spend(builtins::produced(*id, &value))?;
                Ok(value)
            }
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
                coerce(*coercion, self.value(inner)?, self.scope.chain())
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
        exprs.iter().map(|expr| self.value(expr)).collect()
    }

    fn bool(&mut self, expr: &'e TypedExpr) -> Result<bool, RecipeError> {
        if let Some(borrowed) = self.borrow_value(expr) {
            return match borrowed? {
                RecipeValue::Bool(flag) => Ok(*flag),
                _ => Err(RecipeError::Kind { expected: "a bool" }),
            };
        }
        match self.value(expr)? {
            RecipeValue::Bool(flag) => Ok(flag),
            _ => Err(RecipeError::Kind { expected: "a bool" }),
        }
    }

    fn uint(&mut self, expr: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Some(borrowed) = self.borrow_value(expr) {
            return match borrowed? {
                RecipeValue::Uint(number) => Ok(*number),
                _ => Err(RecipeError::Kind { expected: "a uint" }),
            };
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

    fn index(
        &mut self,
        base: &'e TypedExpr,
        key: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        let keyed_reads = match &base.node {
            Node::Slot(Slot::Read(name)) => Some((self.scope.reads, "read", name)),
            Node::Slot(Slot::Quote(name)) => Some((self.scope.quotes, "quote", name)),
            _ => None,
        };
        if let Some((reads, root, name)) = keyed_reads
            && let Some(ReadEntry::Keyed(entries)) = reads.and_then(|reads| reads.get(name))
        {
            // Fast path: `read.<x>[each.key]` borrows `&str` directly with zero String allocation.
            if matches!(&key.node, Node::Slot(Slot::EachKey)) {
                let (each_key, _) = self.scope.each.ok_or_else(|| unbound("each"))?;
                let entry = entries
                    .get(each_key)
                    .ok_or_else(|| RecipeError::MissingKey {
                        key: String::from(each_key),
                    })?;
                return known(entry, root, name).map(RecipeValue::from_abi);
            }
            let key_val = self.value(key)?;
            let entry = match key_val {
                RecipeValue::Text(text) => entries
                    .get(text.as_str())
                    .ok_or(RecipeError::MissingKey { key: text })?,
                other => {
                    let key_str = MapKey::from_value(other)?.to_string();
                    entries
                        .get(key_str.as_str())
                        .ok_or(RecipeError::MissingKey { key: key_str })?
                }
            };
            return known(entry, root, name).map(RecipeValue::from_abi);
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
            BinaryOp::Eq => self.value(lhs)? == self.value(rhs)?,
            BinaryOp::NotEq => self.value(lhs)? != self.value(rhs)?,
            BinaryOp::Less | BinaryOp::LessEq | BinaryOp::Greater | BinaryOp::GreaterEq => {
                let order = compare(self.value(lhs)?, self.value(rhs)?)?;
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

    fn comprehension(&mut self, c: &'e TypedFor) -> Result<RecipeValue, RecipeError> {
        let entries: Vec<(RecipeValue, RecipeValue)> = match self.value(&c.collection)? {
            RecipeValue::List(items) => items
                .into_iter()
                .enumerate()
                .map(|(index, item)| (RecipeValue::Uint(U256::from(index)), item))
                .collect(),
            RecipeValue::Map(entries) => entries
                .into_iter()
                .map(|(key, value)| (key.into_value(), value))
                .collect(),
            _ => {
                return Err(RecipeError::Kind {
                    expected: "a list or a map",
                });
            }
        };
        if entries.len() > MAX_COLLECTION {
            return Err(RecipeError::TooLarge {
                len: entries.len(),
                max: MAX_COLLECTION,
            });
        }
        self.spend(entries.len())?;
        let mut list = Vec::new();
        let mut map = BTreeMap::new();
        let depth = self.locals.len();
        for (key, value) in entries {
            if let Some(key_var) = &c.key_var {
                self.locals.push((key_var, key));
            }
            self.locals.push((&c.value_var, value));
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
        }
        Ok(if c.key.is_some() {
            RecipeValue::Map(map)
        } else {
            RecipeValue::List(list)
        })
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
            .map(|key| MapKey::from_value(self.value(key)?))
            .transpose()?;
        Ok(Some((key, item)))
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
}
