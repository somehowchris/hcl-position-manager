//! The pure recipe evaluator (design §3.4, §5.1 "Recipe IR").
//!
//! [`eval`] interprets a [`TypedExpr`] against a [`Scope`] of concrete values. It does no I/O
//! and never wraps: integer arithmetic is checked (`+ - * /` on `U256`, `/` floors), a negative
//! intermediate is an error, a comprehension over more than [`MAX_COLLECTION`] elements is an
//! error, an evaluation that produces more than [`MAX_WORK`] elements in all is an error, and a
//! read that is unavailable at the pinned block fails the expression with `E6001` instead of
//! reading as zero. Maps iterate in ascending key order, so a result never depends
//! on the order values were built in. An ABI call site evaluates to its calldata.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};

use alloy_primitives::{Address, B256, Bytes, I256, U256, keccak256};
use hpm_domain::{AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, InitialFunding, Observed, ReadEntry, ReadValues, Reversibility,
};
use hpm_kernel::Rounding;
use smallvec::SmallVec;

use super::{
    BinaryOp, COLLECTION_CODE, Coercion, Literal, MAX_COLLECTION, MAX_WORK, Node, PlanVar, Slot,
    TypedExpr, TypedFor, builtins,
};
use crate::abi_shape::{AbiFunction, AbiShapeError, encode_call};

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
        locals: SmallVec::new(),
        verified_keyed_reads: SmallVec::new(),
        checksum_cache: ChecksumCache::default(),
        caches: None,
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

/// Stack-resident 8-entry ring cache of EIP-55 checksummed addresses (`0x` + 40 ASCII bytes),
/// eliminating repeated Keccak-256 hashing and `String` allocations across comprehensions.
#[derive(Default)]
struct ChecksumCache {
    entries: SmallVec<[(Address, [u8; 42]); 8]>,
    next_evict: usize,
}

impl ChecksumCache {
    fn get_or_insert(&mut self, addr: Address) -> [u8; 42] {
        for &(cached_addr, bytes) in &self.entries {
            if cached_addr == addr {
                return bytes;
            }
        }
        let formatted = format_eip55_stack(addr);
        if self.entries.len() < 8 {
            self.entries.push((addr, formatted));
        } else {
            let slot = self.next_evict & 7;
            self.next_evict = self.next_evict.wrapping_add(1) & 7;
            if let Some(entry) = self.entries.get_mut(slot) {
                *entry = (addr, formatted);
            }
        }
        formatted
    }
}

const CONTAINS_INDEX_MIN_LEN: usize = 12;

#[derive(Clone, Copy)]
enum ContainsTarget<'s> {
    RecipeList(&'s [RecipeValue]),
    AbiArray(&'s [AbiValue]),
    RecipeMapValues(&'s BTreeMap<MapKey, RecipeValue>),
    KeyedReadValues(&'s BTreeMap<String, Observed<AbiValue>>),
}

impl<'s> ContainsTarget<'s> {
    #[inline]
    fn len(self) -> usize {
        match self {
            Self::RecipeList(items) => items.len(),
            Self::AbiArray(items) => items.len(),
            Self::RecipeMapValues(entries) => entries.len(),
            Self::KeyedReadValues(entries) => entries.len(),
        }
    }

    #[inline]
    fn same_source(self, other: Self) -> bool {
        match (self, other) {
            (Self::RecipeList(a), Self::RecipeList(b)) => std::ptr::eq(a, b),
            (Self::AbiArray(a), Self::AbiArray(b)) => std::ptr::eq(a, b),
            (Self::RecipeMapValues(a), Self::RecipeMapValues(b)) => std::ptr::eq(a, b),
            (Self::KeyedReadValues(a), Self::KeyedReadValues(b)) => std::ptr::eq(a, b),
            _ => false,
        }
    }

    fn linear_contains(self, needle: RefVal<'_>) -> bool {
        match self {
            Self::RecipeList(items) => list_contains_ref(items, needle),
            Self::AbiArray(items) => abi_list_contains_ref(items, needle),
            Self::RecipeMapValues(entries) => {
                entries.values().any(|v| ref_eq(RefVal::Recipe(v), needle))
            }
            Self::KeyedReadValues(entries) => entries.values().any(|obs| match obs {
                Observed::Known(v) => ref_eq(RefVal::Abi(v), needle),
                Observed::Unavailable(_) => false,
            }),
        }
    }

    fn build_index(self) -> ContainsIndex<'s> {
        let len = self.len();
        match self {
            Self::RecipeList(items) => {
                build_contains_index_from_refs(items.iter().map(RefVal::Recipe), len)
            }
            Self::RecipeMapValues(entries) => {
                build_contains_index_from_refs(entries.values().map(RefVal::Recipe), len)
            }
            Self::AbiArray(items) => {
                build_contains_index_from_refs(items.iter().map(RefVal::Abi), len)
            }
            Self::KeyedReadValues(entries) => build_contains_index_from_refs(
                entries.values().filter_map(|o| match o {
                    Observed::Known(v) => Some(RefVal::Abi(v)),
                    Observed::Unavailable(_) => None,
                }),
                len,
            ),
        }
    }
}

enum ContainsIndex<'s> {
    Probing,
    Addresses(HashSet<Address, EvalAddressBuildHasher>),
    Uints(HashSet<U256, EvalAddressBuildHasher>),
    Texts(HashSet<&'s str, EvalAddressBuildHasher>),
    Unsupported,
}

#[derive(Clone, Copy)]
enum ScalarRef<'s> {
    Address(Address),
    Uint(U256),
    Text(&'s str),
}

#[inline]
const fn ref_as_index_scalar(val: RefVal<'_>) -> Option<ScalarRef<'_>> {
    match val {
        RefVal::Recipe(RecipeValue::Address(a))
        | RefVal::MapKey(MapKey::Address(a))
        | RefVal::Abi(AbiValue::Address(a)) => Some(ScalarRef::Address(*a)),
        RefVal::Uint(n) => Some(ScalarRef::Uint(n)),
        RefVal::Recipe(RecipeValue::Uint(n))
        | RefVal::MapKey(MapKey::Uint(n))
        | RefVal::Abi(AbiValue::Uint(n, _)) => Some(ScalarRef::Uint(*n)),
        RefVal::Text(s) => Some(ScalarRef::Text(s)),
        RefVal::Recipe(RecipeValue::Text(s))
        | RefVal::MapKey(MapKey::Text(s))
        | RefVal::Abi(AbiValue::Text(s)) => Some(ScalarRef::Text(s.as_str())),
        _ => None,
    }
}

impl ContainsIndex<'_> {
    #[inline]
    fn lookup(&self, needle: RefVal<'_>) -> Option<bool> {
        let key = ref_as_index_scalar(needle);
        match self {
            Self::Addresses(set) => {
                Some(matches!(key, Some(ScalarRef::Address(a)) if set.contains(&a)))
            }
            Self::Uints(set) => Some(matches!(key, Some(ScalarRef::Uint(u)) if set.contains(&u))),
            Self::Texts(set) => Some(matches!(key, Some(ScalarRef::Text(s)) if set.contains(s))),
            Self::Probing | Self::Unsupported => None,
        }
    }
}

fn build_typed_set<T: Eq + std::hash::Hash, I>(
    first: T,
    iter: impl Iterator<Item = I>,
    len: usize,
    mut extract: impl FnMut(I) -> Option<T>,
) -> Option<HashSet<T, EvalAddressBuildHasher>> {
    let mut set = HashSet::with_capacity_and_hasher(len, EvalAddressBuildHasher);
    set.insert(first);
    for item in iter {
        set.insert(extract(item)?);
    }
    Some(set)
}

fn build_contains_index_from_refs<'s>(
    mut iter: impl Iterator<Item = RefVal<'s>>,
    len: usize,
) -> ContainsIndex<'s> {
    match iter.next().and_then(ref_as_index_scalar) {
        Some(ScalarRef::Address(a0)) => {
            build_typed_set(a0, iter, len, |r| match ref_as_index_scalar(r) {
                Some(ScalarRef::Address(a)) => Some(a),
                _ => None,
            })
            .map_or(ContainsIndex::Unsupported, ContainsIndex::Addresses)
        }
        Some(ScalarRef::Uint(u0)) => {
            build_typed_set(u0, iter, len, |r| match ref_as_index_scalar(r) {
                Some(ScalarRef::Uint(u)) => Some(u),
                _ => None,
            })
            .map_or(ContainsIndex::Unsupported, ContainsIndex::Uints)
        }
        Some(ScalarRef::Text(s0)) => {
            build_typed_set(s0, iter, len, |r| match ref_as_index_scalar(r) {
                Some(ScalarRef::Text(s)) => Some(s),
                _ => None,
            })
            .map_or(ContainsIndex::Unsupported, ContainsIndex::Texts)
        }
        None => ContainsIndex::Unsupported,
    }
}

const fn is_static_contains_coll(expr: &TypedExpr) -> bool {
    match &expr.node {
        Node::Slot(Slot::Read(_) | Slot::Var(_) | Slot::Attr(_) | Slot::Quote(_)) => true,
        Node::Builtin {
            id: builtins::BuiltinId::Values,
            args,
        } => matches!(
            args.as_slice(),
            [TypedExpr {
                node: Node::Slot(Slot::Read(_) | Slot::Var(_) | Slot::Attr(_) | Slot::Quote(_)),
                ..
            }]
        ),
        _ => false,
    }
}

fn probe_contains_entry<'s>(
    target: ContainsTarget<'s>,
    index: &mut ContainsIndex<'s>,
    needle: RefVal<'_>,
) -> bool {
    if let Some(hit) = index.lookup(needle) {
        return hit;
    }
    if matches!(index, ContainsIndex::Probing) {
        *index = target.build_index();
        if let Some(hit) = index.lookup(needle) {
            return hit;
        }
    }
    target.linear_contains(needle)
}

fn lookup_contains_cache<'e, 's>(
    caches: &mut Option<Box<EvalCaches<'e, 's>>>,
    coll_expr: Option<&'e TypedExpr>,
    target: ContainsTarget<'s>,
    needle: RefVal<'_>,
) -> bool {
    if target.len() < CONTAINS_INDEX_MIN_LEN {
        return target.linear_contains(needle);
    }
    let cache = &mut caches.get_or_insert_with(Box::default).contains;
    for (cached_expr, cached_target, index) in cache.iter_mut() {
        if cached_target.same_source(target) {
            if cached_expr.is_none() {
                *cached_expr = coll_expr;
            }
            return probe_contains_entry(target, index, needle);
        }
    }
    if cache.len() < 4 {
        cache.push((coll_expr, target, ContainsIndex::Probing));
    }
    target.linear_contains(needle)
}

struct StaticTuplePlan {
    slots: SmallVec<[(u8, AbiScalar); 16]>,
    dynamic: SmallVec<[(u8, u8, AbiScalar); 8]>,
    template: Option<Vec<u8>>,
}

enum StaticTuplePlanState {
    Plan(Box<StaticTuplePlan>),
    Unsupported,
}

fn is_pure_static_tuple_invariant(expr: &TypedExpr) -> bool {
    match &expr.node {
        Node::Literal(_)
        | Node::Slot(
            Slot::Account
            | Slot::Chain
            | Slot::Timestamp
            | Slot::Number
            | Slot::Contract(_)
            | Slot::Deployment(_)
            | Slot::Attr(_)
            | Slot::Var(_),
        ) => true,
        Node::Coerce {
            coercion: Coercion::AssetToAddress,
            inner,
        } => is_pure_static_tuple_invariant(inner),
        _ => false,
    }
}

fn compile_static_tuple_plan(
    inputs: &AbiShape,
    expr_fields: &[(Option<String>, TypedExpr)],
) -> StaticTuplePlanState {
    let AbiShape::Tuple(params) = inputs else {
        return StaticTuplePlanState::Unsupported;
    };
    let [(_, AbiShape::Tuple(components))] = params.as_slice() else {
        return StaticTuplePlanState::Unsupported;
    };
    let len = components.len();
    if len == 0 || len > 32 || expr_fields.len() != len {
        return StaticTuplePlanState::Unsupported;
    }
    let static_scalar = |shape: &AbiShape| -> Option<AbiScalar> {
        let AbiShape::Scalar(s) = *shape else {
            return None;
        };
        (matches!(
            s,
            AbiScalar::Bool
                | AbiScalar::Address
                | AbiScalar::Uint(_)
                | AbiScalar::Int(_)
                | AbiScalar::FixedBytes(_)
        ) && valid_scalar_shape(s))
        .then_some(s)
    };
    let mut slots: SmallVec<[(u8, AbiScalar); 16]> = SmallVec::with_capacity(len);
    let mut dynamic: SmallVec<[(u8, u8, AbiScalar); 8]> = SmallVec::new();
    let positional = expr_fields.iter().all(|(n, _)| n.is_none());
    let mut used_mask = 0_u32;
    for (expr_idx, (expr_name, expr)) in expr_fields.iter().enumerate() {
        let pos = if positional {
            expr_idx
        } else {
            let Some(name) = expr_name.as_deref() else {
                return StaticTuplePlanState::Unsupported;
            };
            let Some(p) = components
                .iter()
                .position(|(cn, _)| cn.as_deref() == Some(name))
            else {
                return StaticTuplePlanState::Unsupported;
            };
            if (used_mask & (1_u32 << p)) != 0 {
                return StaticTuplePlanState::Unsupported;
            }
            used_mask |= 1_u32 << p;
            p
        };
        let (Ok(pos_u8), Ok(idx_u8), Some(scalar)) = (
            u8::try_from(pos),
            u8::try_from(expr_idx),
            components.get(pos).and_then(|(_, sh)| static_scalar(sh)),
        ) else {
            return StaticTuplePlanState::Unsupported;
        };
        slots.push((pos_u8, scalar));
        if !is_pure_static_tuple_invariant(expr) {
            dynamic.push((idx_u8, pos_u8, scalar));
        }
    }
    StaticTuplePlanState::Plan(Box::new(StaticTuplePlan {
        slots,
        dynamic,
        template: None,
    }))
}

fn encode_static_tuple_full(
    function: &AbiFunction,
    expr_fields: &[(Option<String>, TypedExpr)],
    slots: &[(u8, AbiScalar)],
    vals: SmallVec<[MaybeRef<'_>; 16]>,
) -> Result<(RecipeValue, Option<Vec<u8>>), RecipeError> {
    let total_len = 4_usize.saturating_add(slots.len().saturating_mul(ABI_WORD));
    let mut out = bytes::BytesMut::zeroed(total_len);
    if let Some(head) = out.get_mut(..4) {
        head.copy_from_slice(&function.selector);
    }
    let ok = vals.iter().zip(slots.iter()).all(|(val, &(slot, scalar))| {
        let offset = 4_usize.saturating_add(usize::from(slot).saturating_mul(ABI_WORD));
        write_validated_ref_static_scalar(&mut out, offset, val.as_ref(), scalar)
    });
    if ok {
        let tpl = out.to_vec();
        return Ok((RecipeValue::Call(Bytes::from(out.freeze())), Some(tpl)));
    }
    let mut abi_fields = Vec::with_capacity(vals.len());
    for ((name, _), val) in expr_fields.iter().zip(vals) {
        abi_fields.push((name.as_deref().map(String::from), maybe_ref_into_abi(val)?));
    }
    Ok((
        RecipeValue::Call(encode_call(
            function.selector,
            &[AbiValue::Tuple(abi_fields)],
            &function.inputs,
        )?),
        None,
    ))
}

#[derive(Default)]
struct EvalCaches<'e, 's> {
    contains: SmallVec<[(Option<&'e TypedExpr>, ContainsTarget<'s>, ContainsIndex<'s>); 4]>,
    static_tuples: SmallVec<[(&'e AbiFunction, &'e TypedExpr, StaticTuplePlanState); 4]>,
}

fn resolve_local_ref_from<'r>(
    locals: &'r [(&str, LocalVal<'_>)],
    expr: &TypedExpr,
) -> Option<Result<RefVal<'r>, RecipeError>> {
    match &expr.node {
        Node::Local(name) => Some(
            locals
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
        } => resolve_local_ref_from(locals, base)
            .map(|res| res.and_then(|val| ref_field(val, *position, name.as_deref()))),
        _ => None,
    }
}

struct Evaluator<'e, 's> {
    scope: &'s Scope<'s>,
    locals: SmallVec<[(&'e str, LocalVal<'s>); 8]>,
    /// Keyed reads/quotes already verified free of `Observed::Unavailable` (`E6001`) during this
    /// evaluation (sound because `scope` is immutable for the lifetime of `eval`).
    verified_keyed_reads: SmallVec<[(&'static str, &'e str); 4]>,
    checksum_cache: ChecksumCache,
    caches: Option<Box<EvalCaches<'e, 's>>>,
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
                if let Some(kr) = self.keyed_read_of(base) {
                    return self.resolve_keyed_read_index(kr, key).map(Some);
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

    fn resolve_keyed_read_index(
        &mut self,
        kr: KeyedReadRef<'e, 's>,
        key: &'e TypedExpr,
    ) -> Result<RefVal<'s>, RecipeError> {
        let KeyedReadRef {
            root,
            name,
            entries,
        } = kr;
        if matches!(&key.node, Node::Slot(Slot::EachKey)) {
            let (each_key, _) = self.scope.each.ok_or_else(|| unbound("each"))?;
            let entry = entries
                .get(each_key)
                .ok_or_else(|| RecipeError::MissingKey {
                    key: String::from(each_key),
                })?;
            return known(entry, root, name).map(RefVal::Abi);
        }
        if let Some(bytes) = self.eval_coerced_address_key(key)? {
            let key_str = std::str::from_utf8(&bytes).unwrap_or("");
            let entry = entries
                .get(key_str)
                .ok_or_else(|| RecipeError::MissingKey {
                    key: String::from(key_str),
                })?;
            return known(entry, root, name).map(RefVal::Abi);
        }
        if let Some(key_ref) = self.resolve_scope_ref(key)? {
            return keyed_index_ref_borrowed(entries, key_ref, root, name).map(RefVal::Abi);
        }
        if let Some(local_key) = self.resolve_local_ref(key) {
            return keyed_index_ref_borrowed(entries, local_key?, root, name).map(RefVal::Abi);
        }
        let key_val = self.value(key)?;
        keyed_index_ref(entries, MaybeRef::Owned(key_val), root, name).map(RefVal::Abi)
    }

    /// Borrows a `Node::Local` + `Node::Field` chain directly from `self.locals` (covering
    /// `LocalVal::Owned` bindings as well as borrowed ones) with zero mutation.
    fn resolve_local_ref<'r>(
        &'r self,
        expr: &TypedExpr,
    ) -> Option<Result<RefVal<'r>, RecipeError>> {
        resolve_local_ref_from(&self.locals, expr)
    }

    fn eval_coerced_address_key(
        &mut self,
        expr: &'e TypedExpr,
    ) -> Result<Option<[u8; 42]>, RecipeError> {
        let Node::Coerce {
            coercion: Coercion::AddressToText,
            inner,
        } = &expr.node
        else {
            return Ok(None);
        };
        let addr = self.eval_address_for_coerce(inner)?;
        Ok(Some(self.checksum_cache.get_or_insert(addr)))
    }

    fn eval_address_for_coerce(&mut self, expr: &'e TypedExpr) -> Result<Address, RecipeError> {
        self.eval_address::<true>(expr)
    }

    fn eval_maybe_ref(&mut self, expr: &'e TypedExpr) -> Result<MaybeRef<'s>, RecipeError> {
        if let Node::Literal(Literal::Uint(number)) = &expr.node {
            return Ok(MaybeRef::Ref(RefVal::Uint(*number)));
        }
        if is_ref_candidate(expr)
            && let Some(borrowed) = self.resolve_scope_ref(expr)?
        {
            return Ok(MaybeRef::Ref(borrowed));
        }
        self.value(expr).map(MaybeRef::Owned)
    }

    fn eval_map_key(&mut self, expr: &'e TypedExpr) -> Result<MapKey, RecipeError> {
        if is_ref_candidate(expr) {
            if let Some(borrowed) = self.resolve_scope_ref(expr)? {
                return ref_to_map_key(borrowed);
            }
            if let Some(res) = self.resolve_local_ref(expr) {
                return ref_to_map_key(res?);
            }
        }
        MapKey::from_value(self.value(expr)?)
    }

    fn value(&mut self, expr: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        if is_ref_candidate(expr) {
            if let Some(borrowed) = self.resolve_scope_ref(expr)? {
                return Ok(ref_to_owned(borrowed));
            }
            if let Some(borrowed) = self.resolve_local_ref(expr) {
                return borrowed.map(ref_to_owned);
            }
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
            Node::Call { function, args } => self.eval_call(function, args),
            Node::Coerce {
                coercion: Coercion::AddressToText,
                inner,
            } => {
                let addr = self.eval_address_for_coerce(inner)?;
                let bytes = self.checksum_cache.get_or_insert(addr);
                Ok(RecipeValue::Text(String::from(
                    std::str::from_utf8(&bytes).unwrap_or(""),
                )))
            }
            Node::Coerce { coercion, inner } => {
                if is_ref_candidate(inner) {
                    if let Some(borrowed) = self.resolve_scope_ref(inner)? {
                        return coerce_ref(*coercion, borrowed, self.scope.chain());
                    }
                    if let Some(res) = self.resolve_local_ref(inner) {
                        return coerce_ref(*coercion, res?, self.scope.chain());
                    }
                }
                coerce(*coercion, self.value(inner)?, self.scope.chain())
            }
            Node::Local(name) => Err(unbound(name)),
        }
    }

    fn eval_needle_contains_target(
        &mut self,
        coll_expr: Option<&'e TypedExpr>,
        target: ContainsTarget<'s>,
        needle: &'e TypedExpr,
    ) -> Result<bool, RecipeError> {
        if let Some(borrowed) = self.resolve_scope_ref(needle)? {
            return Ok(lookup_contains_cache(
                &mut self.caches,
                coll_expr,
                target,
                borrowed,
            ));
        }
        if self.resolve_local_ref(needle).is_some() {
            let Self { locals, caches, .. } = self;
            let needle_ref =
                resolve_local_ref_from(locals, needle).ok_or_else(|| unbound("local"))??;
            return Ok(lookup_contains_cache(caches, coll_expr, target, needle_ref));
        }
        let owned = self.value(needle)?;
        Ok(lookup_contains_cache(
            &mut self.caches,
            coll_expr,
            target,
            RefVal::Recipe(&owned),
        ))
    }

    fn try_cached_contains(
        &mut self,
        coll: &'e TypedExpr,
        needle: &'e TypedExpr,
    ) -> Result<Option<bool>, RecipeError> {
        let Some(idx) = self.caches.as_deref().and_then(|c| {
            c.contains
                .iter()
                .position(|(expr, _, _)| expr.is_some_and(|e| std::ptr::eq(e, coll)))
        }) else {
            return Ok(None);
        };
        if let Some(borrowed) = self.resolve_scope_ref(needle)? {
            return Ok(self
                .caches
                .as_deref_mut()
                .and_then(|c| c.contains.get_mut(idx))
                .map(|(_, t, i)| probe_contains_entry(*t, i, borrowed)));
        }
        if self.resolve_local_ref(needle).is_some() {
            let Self { locals, caches, .. } = self;
            let needle_ref =
                resolve_local_ref_from(locals, needle).ok_or_else(|| unbound("local"))??;
            return Ok(caches
                .as_deref_mut()
                .and_then(|c| c.contains.get_mut(idx))
                .map(|(_, t, i)| probe_contains_entry(*t, i, needle_ref)));
        }
        let owned = self.value(needle)?;
        Ok(self
            .caches
            .as_deref_mut()
            .and_then(|c| c.contains.get_mut(idx))
            .map(|(_, t, i)| probe_contains_entry(*t, i, RefVal::Recipe(&owned))))
    }

    fn eval_call(
        &mut self,
        function: &'e AbiFunction,
        args: &'e [TypedExpr],
    ) -> Result<RecipeValue, RecipeError> {
        if let [single] = args {
            if let Node::Tuple(expr_fields) = &single.node
                && let Some(res) = self.try_eval_static_tuple_call(function, single, expr_fields)?
            {
                return Ok(res);
            }
            if let Some(local_res) = self.resolve_local_ref(single) {
                let local_ref = local_res?;
                if let Some(calldata) =
                    try_encode_ref_call_slice(function.selector, &[local_ref], &function.inputs)
                {
                    return Ok(RecipeValue::Call(calldata));
                }
            }
        }
        let mut arg_vals: SmallVec<[MaybeRef<'s>; 8]> = SmallVec::with_capacity(args.len());
        for arg in args {
            arg_vals.push(self.eval_maybe_ref(arg)?);
        }
        {
            let refs: SmallVec<[RefVal<'_>; 8]> = arg_vals.iter().map(MaybeRef::as_ref).collect();
            if let Some(calldata) =
                try_encode_ref_call_slice(function.selector, &refs, &function.inputs)
            {
                return Ok(RecipeValue::Call(calldata));
            }
        }
        let mut abi_args: SmallVec<[AbiValue; 8]> = SmallVec::with_capacity(arg_vals.len());
        for val in arg_vals {
            abi_args.push(maybe_ref_into_abi(val)?);
        }
        Ok(RecipeValue::Call(encode_call(
            function.selector,
            &abi_args,
            &function.inputs,
        )?))
    }

    fn try_eval_static_tuple_call(
        &mut self,
        function: &'e AbiFunction,
        arg_expr: &'e TypedExpr,
        expr_fields: &'e [(Option<String>, TypedExpr)],
    ) -> Result<Option<RecipeValue>, RecipeError> {
        let caches = self.caches.get_or_insert_with(Box::default);
        let plan_idx = if let Some(idx) = caches
            .static_tuples
            .iter()
            .position(|(f, e, _)| std::ptr::eq(*f, function) && std::ptr::eq(*e, arg_expr))
        {
            idx
        } else if caches.static_tuples.len() < 4 {
            let idx = caches.static_tuples.len();
            caches.static_tuples.push((
                function,
                arg_expr,
                compile_static_tuple_plan(&function.inputs, expr_fields),
            ));
            idx
        } else {
            return Ok(None);
        };
        let (has_tpl, dyn_specs) = match self
            .caches
            .as_deref()
            .and_then(|c| c.static_tuples.get(plan_idx))
        {
            Some((_, _, StaticTuplePlanState::Plan(p))) => (
                p.template.is_some(),
                SmallVec::<[(u8, u8, AbiScalar); 8]>::from_slice(&p.dynamic),
            ),
            _ => return Ok(None),
        };
        if has_tpl {
            let mut dyn_vals: SmallVec<[MaybeRef<'s>; 8]> =
                SmallVec::with_capacity(dyn_specs.len());
            for &(expr_idx, _, _) in &dyn_specs {
                let Some((_, field_expr)) = expr_fields.get(usize::from(expr_idx)) else {
                    return Ok(None);
                };
                dyn_vals.push(self.eval_maybe_ref(field_expr)?);
            }
            if let Some((_, _, StaticTuplePlanState::Plan(plan))) = self
                .caches
                .as_deref()
                .and_then(|c| c.static_tuples.get(plan_idx))
                && let Some(template) = plan.template.as_deref()
            {
                let mut out = bytes::BytesMut::from(template);
                if dyn_vals
                    .iter()
                    .zip(&dyn_specs)
                    .all(|(val, &(_, slot, sc))| {
                        let off =
                            4_usize.saturating_add(usize::from(slot).saturating_mul(ABI_WORD));
                        write_validated_ref_static_scalar(&mut out, off, val.as_ref(), sc)
                    })
                {
                    return Ok(Some(RecipeValue::Call(Bytes::from(out.freeze()))));
                }
            }
        }
        let mut vals: SmallVec<[MaybeRef<'s>; 16]> = SmallVec::with_capacity(expr_fields.len());
        for (_, field_expr) in expr_fields {
            vals.push(self.eval_maybe_ref(field_expr)?);
        }
        let slots = match self
            .caches
            .as_deref()
            .and_then(|c| c.static_tuples.get(plan_idx))
        {
            Some((_, _, StaticTuplePlanState::Plan(p))) => {
                SmallVec::<[(u8, AbiScalar); 16]>::from_slice(&p.slots)
            }
            _ => return Ok(None),
        };
        let (call_val, maybe_tpl) = encode_static_tuple_full(function, expr_fields, &slots, vals)?;
        if let Some(tpl) = maybe_tpl
            && let Some((_, _, StaticTuplePlanState::Plan(plan))) = self
                .caches
                .as_deref_mut()
                .and_then(|c| c.static_tuples.get_mut(plan_idx))
            && plan.dynamic.len() < plan.slots.len()
        {
            plan.template = Some(tpl);
        }
        Ok(Some(call_val))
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

    #[inline]
    fn find_local(&self, name: &str) -> Result<RefVal<'_>, RecipeError> {
        self.locals
            .iter()
            .rev()
            .find(|(local, _)| *local == name)
            .map(|(_, value)| value.as_ref())
            .ok_or_else(|| unbound(name))
    }

    #[inline]
    fn eval_scalar_ref<T>(
        &mut self,
        expr: &'e TypedExpr,
        extract: impl FnOnce(RefVal<'_>) -> Result<T, RecipeError>,
    ) -> Result<Option<T>, RecipeError> {
        if let Node::Field {
            base,
            position,
            name,
        } = &expr.node
            && let Node::Local(local_name) = &base.node
        {
            let val = self.find_local(local_name)?;
            return ref_field(val, *position, name.as_deref())
                .and_then(extract)
                .map(Some);
        }
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return extract(borrowed).map(Some);
        }
        if let Some(borrowed) = self.resolve_local_ref(expr) {
            return extract(borrowed?).map(Some);
        }
        Ok(None)
    }

    fn bool(&mut self, expr: &'e TypedExpr) -> Result<bool, RecipeError> {
        match &expr.node {
            Node::Literal(Literal::Bool(flag)) => return Ok(*flag),
            Node::Not(operand) => return Ok(!self.bool(operand)?),
            Node::Binary { op, lhs, rhs } => match *op {
                BinaryOp::And => return Ok(self.bool(lhs)? && self.bool(rhs)?),
                BinaryOp::Or => return Ok(self.bool(lhs)? || self.bool(rhs)?),
                BinaryOp::Eq => return self.eval_eq(lhs, rhs),
                BinaryOp::NotEq => return Ok(!self.eval_eq(lhs, rhs)?),
                BinaryOp::Less => return Ok(self.eval_cmp(lhs, rhs)?.is_lt()),
                BinaryOp::LessEq => return Ok(self.eval_cmp(lhs, rhs)?.is_le()),
                BinaryOp::Greater => return Ok(self.eval_cmp(lhs, rhs)?.is_gt()),
                BinaryOp::GreaterEq => return Ok(self.eval_cmp(lhs, rhs)?.is_ge()),
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {}
            },
            Node::Local(name) => return ref_as_bool(self.find_local(name)?),
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                return if self.bool(condition)? {
                    self.bool(then)
                } else {
                    self.bool(otherwise)
                };
            }
            Node::Builtin {
                id: builtins::BuiltinId::Contains,
                args,
            } => {
                if let [coll, needle] = args.as_slice() {
                    return match self.builtin_contains(coll, needle)? {
                        RecipeValue::Bool(flag) => Ok(flag),
                        _ => Err(RecipeError::Kind { expected: "a bool" }),
                    };
                }
            }
            Node::Field { .. } | Node::Slot(_) | Node::Index { .. } => {
                if let Some(flag) = self.eval_scalar_ref(expr, ref_as_bool)? {
                    return Ok(flag);
                }
            }
            _ => {}
        }
        match self.value(expr)? {
            RecipeValue::Bool(flag) => Ok(flag),
            _ => Err(RecipeError::Kind { expected: "a bool" }),
        }
    }

    fn uint(&mut self, expr: &'e TypedExpr) -> Result<U256, RecipeError> {
        match &expr.node {
            Node::Literal(Literal::Uint(number)) => return Ok(*number),
            Node::Local(name) => return ref_as_uint(self.find_local(name)?),
            Node::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div),
                lhs,
                rhs,
            } => {
                let left = self.uint(lhs)?;
                let right = self.uint(rhs)?;
                return arithmetic(*op, left, right);
            }
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                return if self.bool(condition)? {
                    self.uint(then)
                } else {
                    self.uint(otherwise)
                };
            }
            Node::Builtin { id, args } => {
                if let Some(u) = self.eval_uint_builtin(*id, args)? {
                    return Ok(u);
                }
            }
            Node::Slot(Slot::Chain) => return Ok(U256::from(self.scope.chain().chain_id().0)),
            Node::Slot(Slot::Timestamp) => return Ok(U256::from(self.scope.block.timestamp)),
            Node::Slot(Slot::Number) => return Ok(U256::from(self.scope.block.number)),
            Node::Slot(Slot::Plan(var)) => {
                return self
                    .scope
                    .plan
                    .get(*var)
                    .ok_or_else(|| unbound("a plan variable"));
            }
            Node::Field { .. } | Node::Slot(_) | Node::Index { .. } => {
                if let Some(number) = self.eval_scalar_ref(expr, ref_as_uint)? {
                    return Ok(number);
                }
            }
            _ => {}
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

    #[inline]
    fn address(&mut self, expr: &'e TypedExpr) -> Result<Address, RecipeError> {
        self.eval_address::<false>(expr)
    }

    #[inline]
    fn eval_address<const COERCE: bool>(
        &mut self,
        expr: &'e TypedExpr,
    ) -> Result<Address, RecipeError> {
        let expected = if COERCE {
            "a value the coercion converts"
        } else {
            "an address"
        };
        match &expr.node {
            Node::Literal(Literal::Address(addr)) => return Ok(*addr),
            Node::Local(name) => return ref_as_address_mode::<COERCE>(self.find_local(name)?),
            Node::Slot(Slot::Account) => return Ok(self.scope.account),
            Node::Slot(Slot::Contract(name)) => {
                return address(self.scope.contracts, name, "contract");
            }
            Node::Slot(Slot::Deployment(name)) => {
                return address(self.scope.deployments, name, "deployment");
            }
            Node::Slot(Slot::LogEmitter) => {
                return Ok(self.scope.log.ok_or_else(|| unbound("log"))?.emitter);
            }
            Node::Slot(Slot::PoolAddress) => {
                return Ok(self.scope.pool.ok_or_else(|| unbound("pool"))?.address);
            }
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                return if self.bool(condition)? {
                    self.eval_address::<COERCE>(then)
                } else {
                    self.eval_address::<COERCE>(otherwise)
                };
            }
            Node::Field { .. } | Node::Slot(_) | Node::Index { .. } => {
                if let Some(addr) = self.eval_scalar_ref(expr, ref_as_address_mode::<COERCE>)? {
                    return Ok(addr);
                }
            }
            _ => {}
        }
        match self.value(expr)? {
            RecipeValue::Address(addr) => Ok(addr),
            _ => Err(RecipeError::Kind { expected }),
        }
    }

    fn eval_text_then<R, F>(&mut self, expr: &'e TypedExpr, f: F) -> Result<R, RecipeError>
    where
        F: FnOnce(&str) -> Result<R, RecipeError>,
    {
        if let Node::Literal(Literal::Text(text)) = &expr.node {
            return f(text.as_str());
        }
        if is_ref_candidate(expr) {
            if let Some(borrowed) = self.resolve_scope_ref(expr)? {
                return f(ref_as_str(borrowed)?);
            }
            if let Some(borrowed) = self.resolve_local_ref(expr) {
                return f(ref_as_str(borrowed?)?);
            }
        }
        match self.value(expr)? {
            RecipeValue::Text(text) => f(text.as_str()),
            _ => Err(RecipeError::Kind {
                expected: "a string",
            }),
        }
    }

    #[inline]
    fn eval_uint_builtin(
        &mut self,
        id: builtins::BuiltinId,
        args: &'e [TypedExpr],
    ) -> Result<Option<U256>, RecipeError> {
        match (id, args) {
            (builtins::BuiltinId::Min, [a, b]) => Ok(Some(self.uint(a)?.min(self.uint(b)?))),
            (builtins::BuiltinId::Max, [a, b]) => Ok(Some(self.uint(a)?.max(self.uint(b)?))),
            (builtins::BuiltinId::MulDiv, [a, b, d]) => {
                let (va, vb, vd) = (self.uint(a)?, self.uint(b)?, self.uint(d)?);
                builtins::mul_div_u256(id.name(), va, vb, vd, Rounding::Down).map(Some)
            }
            (builtins::BuiltinId::MulDivUp, [a, b, d]) => {
                let (va, vb, vd) = (self.uint(a)?, self.uint(b)?, self.uint(d)?);
                builtins::mul_div_u256(id.name(), va, vb, vd, Rounding::Up).map(Some)
            }
            (builtins::BuiltinId::ApplyBps, [amount, bps]) => {
                let (va, vb) = (self.uint(amount)?, self.uint(bps)?);
                builtins::apply_bps_u256(id.name(), va, vb).map(Some)
            }
            (builtins::BuiltinId::MinOut, [x]) => {
                let vx = self.uint(x)?;
                builtins::min_out_u256(id.name(), vx, self.scope.max_slippage_bps()).map(Some)
            }
            (builtins::BuiltinId::MaxIn, [x]) => {
                let vx = self.uint(x)?;
                builtins::max_in_u256(id.name(), vx, self.scope.max_slippage_bps()).map(Some)
            }
            (builtins::BuiltinId::MaxUint256, []) => Ok(Some(U256::MAX)),
            (builtins::BuiltinId::Uint, [text]) => {
                let name = id.name();
                self.eval_text_then(text, |raw| {
                    super::decimal(raw)
                        .ok_or_else(|| RecipeError::invalid(name, "not canonical decimal text"))
                })
                .map(Some)
            }
            (builtins::BuiltinId::Len, [coll]) => self.builtin_len_u256(coll).map(Some),
            (builtins::BuiltinId::Sum, [list]) => self.builtin_sum_u256(list).map(Some),
            _ => Ok(None),
        }
    }

    fn eval_builtin(
        &mut self,
        id: builtins::BuiltinId,
        args: &'e [TypedExpr],
    ) -> Result<RecipeValue, RecipeError> {
        if let Some(number) = self.eval_uint_builtin(id, args)? {
            return Ok(RecipeValue::Uint(number));
        }
        match (id, args) {
            (builtins::BuiltinId::NativeIf, [cond, token]) => {
                let native = self.bool(cond)?;
                let addr = self.address(token)?;
                let chain = self.scope.chain();
                Ok(RecipeValue::Asset(if native {
                    AssetId::native(chain)
                } else {
                    AssetId::erc20(chain, addr)
                }))
            }
            (builtins::BuiltinId::Keys, [coll]) => self.builtin_keys(coll),
            (builtins::BuiltinId::Values, [coll]) => self.builtin_values(coll),
            (builtins::BuiltinId::Contains, [coll, needle]) => self.builtin_contains(coll, needle),
            (builtins::BuiltinId::Get, [map, key, default]) => self.builtin_get(map, key, default),
            (builtins::BuiltinId::JoinKey, [lhs, rhs]) => self.builtin_join_key(lhs, rhs),
            (builtins::BuiltinId::SameSet, [lhs, rhs]) => self.builtin_same_set(lhs, rhs),
            (builtins::BuiltinId::Concat, [lhs, rhs]) => self.builtin_concat(lhs, rhs),
            (builtins::BuiltinId::Flatten, [lists]) => self.builtin_flatten(lists),
            (builtins::BuiltinId::Merge, [maps]) => self.builtin_merge(maps),
            _ => self.eval_other_builtin(id, args),
        }
    }

    fn eval_other_builtin(
        &mut self,
        id: builtins::BuiltinId,
        args: &'e [TypedExpr],
    ) -> Result<RecipeValue, RecipeError> {
        match (id, args) {
            (builtins::BuiltinId::ZeroAddress, []) => Ok(RecipeValue::Address(Address::ZERO)),
            (builtins::BuiltinId::Bytes32Zero, []) => Ok(RecipeValue::FixedBytes(B256::ZERO, 32)),
            (builtins::BuiltinId::Bytes, [text]) => {
                let name = id.name();
                self.eval_text_then(text, |raw| {
                    builtins::decode_hex(raw)
                        .map(RecipeValue::Bytes)
                        .ok_or_else(|| RecipeError::invalid(name, "not hex text"))
                })
            }
            (builtins::BuiltinId::Range, [end]) => {
                let len = usize::try_from(self.uint(end)?).unwrap_or(usize::MAX);
                if len > MAX_COLLECTION {
                    return Err(RecipeError::TooLarge {
                        len,
                        max: MAX_COLLECTION,
                    });
                }
                self.spend(len)?;
                Ok(RecipeValue::List(
                    (0..len)
                        .map(|index| RecipeValue::Uint(U256::from(index)))
                        .collect(),
                ))
            }
            (builtins::BuiltinId::Reversible, []) => {
                Ok(RecipeValue::Reversibility(Reversibility::Reversible))
            }
            (builtins::BuiltinId::Permanent, []) => {
                Ok(RecipeValue::Reversibility(Reversibility::Permanent))
            }
            (builtins::BuiltinId::LockedUntil, [ts]) => {
                let secs = u64::try_from(self.uint(ts)?)
                    .map_err(|_| RecipeError::Overflow { op: id.name() })?;
                Ok(RecipeValue::Reversibility(Reversibility::LockedUntil(secs)))
            }
            (builtins::BuiltinId::QueuedExit, [delay]) => {
                let delay_secs = u64::try_from(self.uint(delay)?)
                    .map_err(|_| RecipeError::Overflow { op: id.name() })?;
                Ok(RecipeValue::Reversibility(Reversibility::QueuedExit {
                    delay_secs,
                }))
            }
            _ => {
                let evaluated = self.values(args)?;
                let value = builtins::apply(id, evaluated, self.scope)?;
                self.spend(builtins::produced(id, &value))?;
                Ok(value)
            }
        }
    }

    fn builtin_len_u256(&mut self, coll: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Node::For(comp) = &coll.node
            && comp.key.is_none()
        {
            let mut count = 0_usize;
            self.for_each_comprehension_step(comp, |ev| {
                match &comp.value.node {
                    Node::Local(name) => {
                        let _ = ev.find_local(name)?;
                    }
                    _ => {
                        let _ = ev.eval_maybe_ref(&comp.value)?;
                    }
                }
                count = count.saturating_add(1);
                Ok(())
            })?;
            return Ok(U256::from(count));
        }
        // Zero-alloc `len(concat(a, b))`, `len(flatten(lists))`, `len(keys(c))`, and
        // `len(values(c))` preserving exact evaluation order, type checks, and work-budget
        // accounting.
        if let Node::Builtin { id, args } = &coll.node {
            match (id, args.as_slice()) {
                (builtins::BuiltinId::Concat, [lhs, rhs]) => {
                    return self.builtin_len_concat(lhs, rhs);
                }
                (builtins::BuiltinId::Flatten, [lists]) => {
                    return self.builtin_len_flatten(lists);
                }
                (builtins::BuiltinId::Keys | builtins::BuiltinId::Values, [inner]) => {
                    return self.builtin_len_u256(inner);
                }
                _ => {}
            }
        }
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
        Ok(U256::from(len))
    }

    fn eval_list_len_arg(
        &mut self,
        expr: &'e TypedExpr,
    ) -> Result<Result<usize, RecipeError>, RecipeError> {
        if let Node::List(items) = &expr.node {
            for item in items {
                let _ = self.eval_maybe_ref(item)?;
            }
            return Ok(Ok(items.len()));
        }
        if is_ref_candidate(expr) {
            if let Some(r) = self.resolve_scope_ref(expr)? {
                return Ok(ref_list_len(r));
            }
            if let Some(r_res) = self.resolve_local_ref(expr) {
                return Ok(ref_list_len(r_res?));
            }
        }
        Ok(match self.value(expr)? {
            RecipeValue::List(items) => Ok(items.len()),
            _ => Err(RecipeError::Kind { expected: "a list" }),
        })
    }

    fn builtin_len_concat(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<U256, RecipeError> {
        // Evaluate both arguments left-to-right before type-checking, matching `self.values(args)`.
        let left_res = self.eval_list_len_arg(lhs)?;
        let right_res = self.eval_list_len_arg(rhs)?;
        let total = left_res?.saturating_add(right_res?);
        self.spend(total)?;
        Ok(U256::from(total))
    }

    fn builtin_len_flatten(&mut self, lists: &'e TypedExpr) -> Result<U256, RecipeError> {
        let total = if let Some(borrowed) = self.resolve_scope_ref(lists)? {
            ref_flatten_total_len(borrowed)?
        } else if let Some(res) = self.resolve_local_ref(lists) {
            ref_flatten_total_len(res?)?
        } else {
            let val = self.value(lists)?;
            ref_flatten_total_len(RefVal::Recipe(&val))?
        };
        self.spend(total)?;
        Ok(U256::from(total))
    }

    fn builtin_sum_u256(&mut self, list: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Node::For(comp) = &list.node
            && comp.key.is_none()
        {
            let mut acc = SumAcc::default();
            self.eval_sum_comprehension(comp, &mut acc)?;
            return acc.finish();
        }
        if let Node::Builtin { id, args } = &list.node {
            match (id, args.as_slice()) {
                (builtins::BuiltinId::Range, [end_expr]) => {
                    let len = usize::try_from(self.uint(end_expr)?).unwrap_or(usize::MAX);
                    self.check_and_spend_collection(len)?;
                    return Ok(sum_0_to_n(len));
                }
                (builtins::BuiltinId::Values, [inner]) => return self.builtin_sum_values(inner),
                (builtins::BuiltinId::Keys, [inner]) => return self.builtin_sum_keys(inner),
                (builtins::BuiltinId::Concat, [lhs, rhs]) => {
                    return self.builtin_sum_concat(lhs, rhs);
                }
                (builtins::BuiltinId::Flatten, [inner_expr]) => {
                    if let Node::For(outer) = &inner_expr.node
                        && outer.key.is_none()
                        && let Node::For(inner) = &outer.value.node
                        && inner.key.is_none()
                    {
                        let mut acc = SumAcc::default();
                        self.for_each_comprehension_step(outer, |ev| {
                            ev.eval_sum_comprehension(inner, &mut acc)
                        })?;
                        self.spend(acc.count)?;
                        return acc.finish();
                    }
                    if is_ref_candidate(inner_expr) {
                        if let Some(borrowed) = self.resolve_scope_ref(inner_expr)? {
                            let mut acc = SumAcc::default();
                            ref_flatten_sum(borrowed, &mut acc)?;
                            self.spend(acc.count)?;
                            return acc.finish();
                        }
                        if let Some(res) = self.resolve_local_ref(inner_expr) {
                            let mut acc = SumAcc::default();
                            ref_flatten_sum(res?, &mut acc)?;
                            self.spend(acc.count)?;
                            return acc.finish();
                        }
                    }
                }
                _ => {}
            }
        }
        if is_ref_candidate(list) {
            if let Some(borrowed) = self.resolve_scope_ref(list)? {
                return ref_sum(borrowed);
            }
            if let Some(res) = self.resolve_local_ref(list) {
                return ref_sum(res?);
            }
        }
        let val = self.value(list)?;
        ref_sum(RefVal::Recipe(&val))
    }

    fn builtin_sum_values(&mut self, inner: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(inner)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let mut acc = SumAcc::default();
            for observed in entries.values() {
                acc.push_ref(RefVal::Abi(known(observed, root, name)?));
            }
            return acc.finish();
        }
        self.with_ref(inner, ref_values_sum)
    }

    fn builtin_sum_keys(&mut self, inner: &'e TypedExpr) -> Result<U256, RecipeError> {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(inner)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            return if entries.is_empty() {
                Ok(U256::ZERO)
            } else {
                Err(RecipeError::Kind { expected: "a uint" })
            };
        }
        self.with_ref(inner, ref_keys_sum)
    }

    fn builtin_sum_concat(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<U256, RecipeError> {
        let left = self.eval_maybe_ref(lhs)?;
        let right = self.eval_maybe_ref(rhs)?;
        let r_len = ref_list_len(right.as_ref())?;
        let l_len = ref_list_len(left.as_ref())?;
        self.spend(l_len.saturating_add(r_len))?;
        let mut acc = SumAcc::default();
        ref_sum_into(left.as_ref(), &mut acc)?;
        ref_sum_into(right.as_ref(), &mut acc)?;
        acc.finish()
    }

    fn eval_sum_comprehension(
        &mut self,
        c: &'e TypedFor,
        acc: &mut SumAcc,
    ) -> Result<(), RecipeError> {
        self.for_each_comprehension_step(c, |ev| ev.eval_sum_for_item(&c.value, acc))
    }

    fn eval_sum_for_item(
        &mut self,
        expr: &'e TypedExpr,
        acc: &mut SumAcc,
    ) -> Result<(), RecipeError> {
        match &expr.node {
            Node::Literal(Literal::Uint(number)) => {
                acc.push_uint(*number);
                return Ok(());
            }
            Node::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div),
                lhs,
                rhs,
            } => {
                let left = self.uint(lhs)?;
                let right = self.uint(rhs)?;
                acc.push_uint(arithmetic(*op, left, right)?);
                return Ok(());
            }
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                return if self.bool(condition)? {
                    self.eval_sum_for_item(then, acc)
                } else {
                    self.eval_sum_for_item(otherwise, acc)
                };
            }
            Node::Builtin { id, args } => {
                if let Some(number) = self.eval_uint_builtin(*id, args)? {
                    acc.push_uint(number);
                    return Ok(());
                }
            }
            Node::Local(name) => {
                acc.push_ref(self.find_local(name)?);
                return Ok(());
            }
            Node::Slot(_) | Node::Field { .. } | Node::Index { .. }
                if self
                    .eval_scalar_ref(expr, |val| {
                        acc.push_ref(val);
                        Ok(())
                    })?
                    .is_some() =>
            {
                return Ok(());
            }
            _ => {}
        }
        let val = self.value(expr)?;
        acc.push_ref(RefVal::Recipe(&val));
        Ok(())
    }

    #[inline]
    fn check_and_spend_collection(&mut self, len: usize) -> Result<(), RecipeError> {
        if len > MAX_COLLECTION {
            return Err(RecipeError::TooLarge {
                len,
                max: MAX_COLLECTION,
            });
        }
        self.spend(len)
    }

    fn with_ref<R>(
        &mut self,
        expr: &'e TypedExpr,
        f: impl FnOnce(RefVal<'_>) -> Result<R, RecipeError>,
    ) -> Result<R, RecipeError> {
        match &expr.node {
            Node::Literal(Literal::Uint(number)) => return f(RefVal::Uint(*number)),
            Node::Literal(Literal::Text(text)) => return f(RefVal::Text(text.as_str())),
            _ => {}
        }
        if let Some(borrowed) = self.resolve_scope_ref(expr)? {
            return f(borrowed);
        }
        if let Some(res) = self.resolve_local_ref(expr) {
            return f(res?);
        }
        let owned = self.value(expr)?;
        f(RefVal::Recipe(&owned))
    }

    fn for_each_comprehension_step<F>(
        &mut self,
        c: &'e TypedFor,
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        let mut unit = ();
        self.for_each_comprehension_step_with_len(c, &mut unit, |(), _| {}, |ev, ()| on_kept(ev))
    }

    fn for_each_comprehension_step_with_len<S, F>(
        &mut self,
        c: &'e TypedFor,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        let depth = self.locals.len();
        if let Node::Builtin { id, args } = &c.collection.node {
            match (id, args.as_slice()) {
                (builtins::BuiltinId::Range, [end_expr]) => {
                    let len = usize::try_from(self.uint(end_expr)?).unwrap_or(usize::MAX);
                    self.check_and_spend_collection(len)?;
                    self.spend(len)?;
                    on_len(state, len);
                    let mut step = |ev: &mut Self| on_kept(ev, state);
                    for index in 0..len {
                        let idx = U256::from(index);
                        self.bind_indexed_step(c, depth, index, LocalVal::UintKey(idx), &mut step)?;
                    }
                    return Ok(());
                }
                (builtins::BuiltinId::Keys, [inner]) => {
                    return self.for_each_streamed_keys(c, inner, depth, state, on_len, on_kept);
                }
                (builtins::BuiltinId::Values, [inner]) => {
                    return self.for_each_streamed_values(c, inner, depth, state, on_len, on_kept);
                }
                (builtins::BuiltinId::Concat, [lhs, rhs]) => {
                    return self
                        .for_each_streamed_concat(c, lhs, rhs, depth, state, on_len, on_kept);
                }
                (builtins::BuiltinId::Flatten, [lists]) => {
                    return self.for_each_streamed_flatten(c, lists, depth, state, on_len, on_kept);
                }
                _ => {}
            }
        }
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(&c.collection)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let len = entries.len();
            self.check_and_spend_collection(len)?;
            on_len(state, len);
            let mut step = |ev: &mut Self| on_kept(ev, state);
            for (key, observed) in entries {
                let abi = known(observed, root, name)?;
                if let Some(key_var) = &c.key_var {
                    self.locals
                        .push((key_var, LocalVal::BorrowedTextKey(key.as_str())));
                }
                self.locals.push((&c.value_var, LocalVal::BorrowedAbi(abi)));
                let res = self.run_filtered_step(c, &mut step);
                self.locals.truncate(depth);
                res?;
            }
            return Ok(());
        }
        if let Some(coll) = self.resolve_scope_ref(&c.collection)? {
            return self.for_each_borrowed_step(c, coll, depth, state, on_len, on_kept);
        }
        self.for_each_owned_step(c, depth, state, on_len, on_kept)
    }

    #[inline]
    fn run_filtered_step<F>(&mut self, c: &'e TypedFor, on_kept: &mut F) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        if let Some(filter) = &c.filter
            && !self.bool(filter)?
        {
            return Ok(());
        }
        on_kept(self)
    }

    #[inline]
    fn bind_indexed_step<F>(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        index: usize,
        val: LocalVal<'s>,
        on_kept: &mut F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        if let Some(key_var) = &c.key_var {
            self.locals
                .push((key_var, LocalVal::UintKey(U256::from(index))));
        }
        self.locals.push((&c.value_var, val));
        let res = self.run_filtered_step(c, on_kept);
        self.locals.truncate(depth);
        res
    }

    #[inline]
    fn for_each_inplace_local<T, F>(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        items: &'s [T],
        mut wrap: impl FnMut(&'s T) -> LocalVal<'s>,
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        self.locals
            .push((&c.value_var, LocalVal::UintKey(U256::ZERO)));
        let res = if let Some(filter) = &c.filter {
            items.iter().try_for_each(|item| {
                if let Some((_, slot)) = self.locals.get_mut(depth) {
                    *slot = wrap(item);
                }
                if self.bool(filter)? {
                    on_kept(self)
                } else {
                    Ok(())
                }
            })
        } else {
            items.iter().try_for_each(|item| {
                if let Some((_, slot)) = self.locals.get_mut(depth) {
                    *slot = wrap(item);
                }
                on_kept(self)
            })
        };
        self.locals.truncate(depth);
        res
    }

    fn for_each_indexed_iter<F>(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        iter: impl Iterator<Item = Result<LocalVal<'s>, RecipeError>>,
        on_kept: &mut F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        if c.key_var.is_none() {
            self.locals
                .push((&c.value_var, LocalVal::UintKey(U256::ZERO)));
            let res = iter.into_iter().try_for_each(|val| {
                let bound = val?;
                if let Some((_, slot)) = self.locals.get_mut(depth) {
                    *slot = bound;
                }
                self.run_filtered_step(c, on_kept)
            });
            self.locals.truncate(depth);
            return res;
        }
        for (index, val) in iter.enumerate() {
            self.bind_indexed_step(c, depth, index, val?, on_kept)?;
        }
        Ok(())
    }

    fn for_each_list_part<F>(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        part: MaybeRef<'s>,
        index: &mut usize,
        on_kept: &mut F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self) -> Result<(), RecipeError>,
    {
        match part {
            MaybeRef::Ref(RefVal::Recipe(RecipeValue::List(items))) => {
                if c.key_var.is_none() {
                    self.for_each_inplace_local(c, depth, items, LocalVal::Borrowed, |ev| {
                        on_kept(ev)
                    })?;
                    *index = index.saturating_add(items.len());
                    return Ok(());
                }
                for item in items {
                    let cur = *index;
                    *index = index.saturating_add(1);
                    self.bind_indexed_step(c, depth, cur, LocalVal::Borrowed(item), on_kept)?;
                }
            }
            MaybeRef::Ref(RefVal::Abi(AbiValue::Array(items))) => {
                if c.key_var.is_none() {
                    self.for_each_inplace_local(c, depth, items, LocalVal::BorrowedAbi, |ev| {
                        on_kept(ev)
                    })?;
                    *index = index.saturating_add(items.len());
                    return Ok(());
                }
                for item in items {
                    let cur = *index;
                    *index = index.saturating_add(1);
                    self.bind_indexed_step(c, depth, cur, LocalVal::BorrowedAbi(item), on_kept)?;
                }
            }
            MaybeRef::Owned(RecipeValue::List(items)) => {
                for item in items {
                    let cur = *index;
                    *index = index.saturating_add(1);
                    self.bind_indexed_step(c, depth, cur, LocalVal::Owned(item), on_kept)?;
                }
            }
            _ => return Err(RecipeError::Kind { expected: "a list" }),
        }
        Ok(())
    }

    fn for_each_streamed_values<S, F>(
        &mut self,
        c: &'e TypedFor,
        inner: &'e TypedExpr,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(inner)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let len = entries.len();
            self.check_and_spend_collection(len)?;
            on_len(state, len);
            let mut step = |ev: &mut Self| on_kept(ev, state);
            return self.for_each_indexed_iter(
                c,
                depth,
                entries
                    .values()
                    .map(|obs| known(obs, root, name).map(LocalVal::BorrowedAbi)),
                &mut step,
            );
        }
        let val = self.eval_maybe_ref(inner)?;
        let len = ref_len(val.as_ref())?;
        self.check_and_spend_collection(len)?;
        on_len(state, len);
        let mut step = |ev: &mut Self| on_kept(ev, state);
        match val {
            MaybeRef::Ref(RefVal::Recipe(RecipeValue::Map(entries))) => self.for_each_indexed_iter(
                c,
                depth,
                entries.values().map(|v| Ok(LocalVal::Borrowed(v))),
                &mut step,
            ),
            MaybeRef::Owned(RecipeValue::Map(entries)) => self.for_each_indexed_iter(
                c,
                depth,
                entries.into_values().map(|v| Ok(LocalVal::Owned(v))),
                &mut step,
            ),
            list_part => {
                let mut index = 0_usize;
                self.for_each_list_part(c, depth, list_part, &mut index, &mut step)
            }
        }
    }

    fn for_each_streamed_keys<S, F>(
        &mut self,
        c: &'e TypedFor,
        inner: &'e TypedExpr,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(inner)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            let len = entries.len();
            self.check_and_spend_collection(len)?;
            on_len(state, len);
            let mut step = |ev: &mut Self| on_kept(ev, state);
            return self.for_each_indexed_iter(
                c,
                depth,
                entries
                    .keys()
                    .map(|k| Ok(LocalVal::BorrowedTextKey(k.as_str()))),
                &mut step,
            );
        }
        let val = self.eval_maybe_ref(inner)?;
        let len = ref_len(val.as_ref())?;
        self.check_and_spend_collection(len)?;
        on_len(state, len);
        let mut step = |ev: &mut Self| on_kept(ev, state);
        match val {
            MaybeRef::Ref(RefVal::Recipe(RecipeValue::Map(entries))) => self.for_each_indexed_iter(
                c,
                depth,
                entries.keys().map(|k| Ok(LocalVal::BorrowedKey(k))),
                &mut step,
            ),
            MaybeRef::Owned(RecipeValue::Map(entries)) => self.for_each_indexed_iter(
                c,
                depth,
                entries
                    .into_keys()
                    .map(|k| Ok(LocalVal::Owned(k.into_value()))),
                &mut step,
            ),
            MaybeRef::Ref(
                RefVal::Recipe(RecipeValue::List(_)) | RefVal::Abi(AbiValue::Array(_)),
            )
            | MaybeRef::Owned(RecipeValue::List(_)) => self.for_each_indexed_iter(
                c,
                depth,
                (0..len).map(|i| Ok(LocalVal::UintKey(U256::from(i)))),
                &mut step,
            ),
            _ => Err(RecipeError::Kind {
                expected: "a list or a map",
            }),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "streamed concat forwards comprehension context and state callback"
    )]
    fn for_each_streamed_concat<S, F>(
        &mut self,
        c: &'e TypedFor,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        let left = self.eval_maybe_ref(lhs)?;
        let right = self.eval_maybe_ref(rhs)?;
        let r_len = ref_list_len(right.as_ref())?;
        let l_len = ref_list_len(left.as_ref())?;
        let total = l_len.saturating_add(r_len);
        self.spend(total)?;
        self.check_and_spend_collection(total)?;
        on_len(state, total);
        let mut step = |ev: &mut Self| on_kept(ev, state);
        let mut index = 0_usize;
        self.for_each_list_part(c, depth, left, &mut index, &mut step)?;
        self.for_each_list_part(c, depth, right, &mut index, &mut step)
    }

    fn for_each_streamed_flatten<S, F>(
        &mut self,
        c: &'e TypedFor,
        lists: &'e TypedExpr,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        let outer = self.eval_maybe_ref(lists)?;
        let total = ref_flatten_total_len(outer.as_ref())?;
        self.spend(total)?;
        self.check_and_spend_collection(total)?;
        on_len(state, total);
        let mut step = |ev: &mut Self| on_kept(ev, state);
        let mut index = 0_usize;
        match outer {
            MaybeRef::Ref(RefVal::Recipe(RecipeValue::List(inners))) => {
                for inner in inners {
                    self.for_each_list_part(
                        c,
                        depth,
                        MaybeRef::Ref(RefVal::Recipe(inner)),
                        &mut index,
                        &mut step,
                    )?;
                }
            }
            MaybeRef::Ref(RefVal::Abi(AbiValue::Array(inners))) => {
                for inner in inners {
                    self.for_each_list_part(
                        c,
                        depth,
                        MaybeRef::Ref(RefVal::Abi(inner)),
                        &mut index,
                        &mut step,
                    )?;
                }
            }
            MaybeRef::Owned(RecipeValue::List(inners)) => {
                for inner in inners {
                    self.for_each_list_part(
                        c,
                        depth,
                        MaybeRef::Owned(inner),
                        &mut index,
                        &mut step,
                    )?;
                }
            }
            _ => return Err(RecipeError::Kind { expected: "a list" }),
        }
        Ok(())
    }

    fn for_each_borrowed_step<S, F>(
        &mut self,
        c: &'e TypedFor,
        coll: RefVal<'s>,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        match coll {
            RefVal::Recipe(RecipeValue::List(items)) => {
                let len = items.len();
                self.check_and_spend_collection(len)?;
                on_len(state, len);
                let mut step = |ev: &mut Self| on_kept(ev, state);
                let mut index = 0_usize;
                self.for_each_list_part(c, depth, MaybeRef::Ref(coll), &mut index, &mut step)?;
            }
            RefVal::Recipe(RecipeValue::Map(entries)) => {
                let len = entries.len();
                self.check_and_spend_collection(len)?;
                on_len(state, len);
                let mut step = |ev: &mut Self| on_kept(ev, state);
                for (key, value) in entries {
                    if let Some(key_var) = &c.key_var {
                        self.locals.push((key_var, LocalVal::BorrowedKey(key)));
                    }
                    self.locals.push((&c.value_var, LocalVal::Borrowed(value)));
                    let res = self.run_filtered_step(c, &mut step);
                    self.locals.truncate(depth);
                    res?;
                }
            }
            RefVal::Abi(AbiValue::Array(items)) => {
                let len = items.len();
                self.check_and_spend_collection(len)?;
                on_len(state, len);
                let mut step = |ev: &mut Self| on_kept(ev, state);
                let mut index = 0_usize;
                self.for_each_list_part(c, depth, MaybeRef::Ref(coll), &mut index, &mut step)?;
            }
            _ => {
                return Err(RecipeError::Kind {
                    expected: "a list or a map",
                });
            }
        }
        Ok(())
    }

    fn for_each_owned_step<S, F>(
        &mut self,
        c: &'e TypedFor,
        depth: usize,
        state: &mut S,
        on_len: impl FnOnce(&mut S, usize),
        mut on_kept: F,
    ) -> Result<(), RecipeError>
    where
        F: FnMut(&mut Self, &mut S) -> Result<(), RecipeError>,
    {
        match self.value(&c.collection)? {
            RecipeValue::List(items) => {
                let len = items.len();
                self.check_and_spend_collection(len)?;
                on_len(state, len);
                let mut step = |ev: &mut Self| on_kept(ev, state);
                let mut index = 0_usize;
                self.for_each_list_part(
                    c,
                    depth,
                    MaybeRef::Owned(RecipeValue::List(items)),
                    &mut index,
                    &mut step,
                )?;
            }
            RecipeValue::Map(entries) => {
                let len = entries.len();
                self.check_and_spend_collection(len)?;
                on_len(state, len);
                let mut step = |ev: &mut Self| on_kept(ev, state);
                for (key, value) in entries {
                    if let Some(key_var) = &c.key_var {
                        self.locals
                            .push((key_var, LocalVal::Owned(key.into_value())));
                    }
                    self.locals.push((&c.value_var, LocalVal::Owned(value)));
                    let res = self.run_filtered_step(c, &mut step);
                    self.locals.truncate(depth);
                    res?;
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

    fn builtin_join_key(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        let left = self.eval_join_part(lhs)?;
        let right = self.eval_join_part(rhs)?;
        let mut l_u256_buf = [0_u8; 78];
        let mut r_u256_buf = [0_u8; 78];
        let l_str = left.as_str(&mut l_u256_buf);
        let r_str = right.as_str(&mut r_u256_buf);
        let mut out =
            String::with_capacity(l_str.len().saturating_add(1).saturating_add(r_str.len()));
        out.push_str(l_str);
        out.push('/');
        out.push_str(r_str);
        Ok(RecipeValue::Text(out))
    }

    fn eval_join_part(&mut self, expr: &'e TypedExpr) -> Result<JoinPart<'s>, RecipeError> {
        match &expr.node {
            Node::Slot(Slot::Account) => {
                return Ok(JoinPart::Addr(
                    self.checksum_cache.get_or_insert(self.scope.account),
                ));
            }
            Node::Slot(Slot::Contract(name)) => {
                let addr = address(self.scope.contracts, name, "contract")?;
                return Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(addr)));
            }
            Node::Slot(Slot::Deployment(name)) => {
                let addr = address(self.scope.deployments, name, "deployment")?;
                return Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(addr)));
            }
            Node::Literal(Literal::Uint(number)) => return Ok(JoinPart::Uint(*number)),
            Node::Literal(Literal::Address(addr)) => {
                return Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(*addr)));
            }
            _ => {}
        }
        if is_ref_candidate(expr) {
            if let Some(borrowed) = self.resolve_scope_ref(expr)? {
                return self.ref_to_join_part(borrowed);
            }
            if let Some(res) = self.resolve_local_ref(expr) {
                return match res? {
                    RefVal::Uint(n) => Ok(JoinPart::Uint(n)),
                    RefVal::Recipe(RecipeValue::Uint(n))
                    | RefVal::MapKey(MapKey::Uint(n))
                    | RefVal::Abi(AbiValue::Uint(n, _)) => Ok(JoinPart::Uint(*n)),
                    RefVal::Recipe(RecipeValue::Address(a))
                    | RefVal::MapKey(MapKey::Address(a))
                    | RefVal::Abi(AbiValue::Address(a)) => {
                        let addr = *a;
                        Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(addr)))
                    }
                    RefVal::Text(t) => Ok(JoinPart::Owned(String::from(t))),
                    RefVal::Recipe(RecipeValue::Text(t))
                    | RefVal::MapKey(MapKey::Text(t))
                    | RefVal::Abi(AbiValue::Text(t)) => {
                        Ok(JoinPart::Owned(String::from(t.as_str())))
                    }
                    _ => Err(RecipeError::Kind {
                        expected: "a string, an address or a uint",
                    }),
                };
            }
        }
        match self.value(expr)? {
            RecipeValue::Text(text) => Ok(JoinPart::Owned(text)),
            RecipeValue::Address(addr) => {
                Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(addr)))
            }
            RecipeValue::Uint(number) => Ok(JoinPart::Uint(number)),
            _ => Err(RecipeError::Kind {
                expected: "a string, an address or a uint",
            }),
        }
    }

    fn ref_to_join_part(&mut self, val: RefVal<'s>) -> Result<JoinPart<'s>, RecipeError> {
        match val {
            RefVal::Text(text) => Ok(JoinPart::Borrowed(text)),
            RefVal::Recipe(RecipeValue::Text(text))
            | RefVal::MapKey(MapKey::Text(text))
            | RefVal::Abi(AbiValue::Text(text)) => Ok(JoinPart::Borrowed(text.as_str())),
            RefVal::Uint(number) => Ok(JoinPart::Uint(number)),
            RefVal::Recipe(RecipeValue::Uint(number))
            | RefVal::MapKey(MapKey::Uint(number))
            | RefVal::Abi(AbiValue::Uint(number, _)) => Ok(JoinPart::Uint(*number)),
            RefVal::Recipe(RecipeValue::Address(addr))
            | RefVal::MapKey(MapKey::Address(addr))
            | RefVal::Abi(AbiValue::Address(addr)) => {
                Ok(JoinPart::Addr(self.checksum_cache.get_or_insert(*addr)))
            }
            _ => Err(RecipeError::Kind {
                expected: "a string, an address or a uint",
            }),
        }
    }

    fn builtin_same_set(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        let left = self.eval_maybe_ref(lhs)?;
        let right = self.eval_maybe_ref(rhs)?;
        same_address_set_ref(left.as_ref(), right.as_ref()).map(RecipeValue::Bool)
    }

    fn builtin_concat(
        &mut self,
        lhs: &'e TypedExpr,
        rhs: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        let left = self.eval_maybe_ref(lhs)?;
        let right = self.eval_maybe_ref(rhs)?;
        let r_len = ref_list_len(right.as_ref())?;
        let mut out = match left {
            MaybeRef::Owned(RecipeValue::List(mut items)) => {
                items.reserve_exact(r_len);
                items
            }
            MaybeRef::Owned(_) => return Err(RecipeError::Kind { expected: "a list" }),
            MaybeRef::Ref(l_ref) => {
                let l_len = ref_list_len(l_ref)?;
                let mut vec = Vec::with_capacity(l_len.saturating_add(r_len));
                push_ref_list(&mut vec, l_ref)?;
                vec
            }
        };
        match right {
            MaybeRef::Owned(RecipeValue::List(items)) => out.extend(items),
            MaybeRef::Owned(_) => return Err(RecipeError::Kind { expected: "a list" }),
            MaybeRef::Ref(r_ref) => push_ref_list(&mut out, r_ref)?,
        }
        self.spend(out.len())?;
        Ok(RecipeValue::List(out))
    }

    fn builtin_flatten(&mut self, lists: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        let val = self.eval_maybe_ref(lists)?;
        let flat = match val {
            MaybeRef::Owned(RecipeValue::List(items)) => {
                let mut total = 0_usize;
                for item in &items {
                    let RecipeValue::List(inner) = item else {
                        return Err(RecipeError::Kind { expected: "a list" });
                    };
                    total = total.saturating_add(inner.len());
                }
                let mut out = Vec::with_capacity(total);
                for item in items {
                    if let RecipeValue::List(inner) = item {
                        out.extend(inner);
                    }
                }
                out
            }
            MaybeRef::Owned(_) => return Err(RecipeError::Kind { expected: "a list" }),
            MaybeRef::Ref(r) => {
                let total = ref_flatten_total_len(r)?;
                let mut out = Vec::with_capacity(total);
                match r {
                    RefVal::Recipe(RecipeValue::List(outer)) => {
                        for item in outer {
                            push_ref_list(&mut out, RefVal::Recipe(item))?;
                        }
                    }
                    RefVal::Abi(AbiValue::Array(outer)) => {
                        for item in outer {
                            push_ref_list(&mut out, RefVal::Abi(item))?;
                        }
                    }
                    _ => return Err(RecipeError::Kind { expected: "a list" }),
                }
                out
            }
        };
        self.spend(flat.len())?;
        Ok(RecipeValue::List(flat))
    }

    fn builtin_merge(&mut self, maps: &'e TypedExpr) -> Result<RecipeValue, RecipeError> {
        let val = self.eval_maybe_ref(maps)?;
        let mut merged = BTreeMap::new();
        match val {
            MaybeRef::Owned(RecipeValue::List(items)) => {
                for map in items {
                    let RecipeValue::Map(entries) = map else {
                        return Err(RecipeError::Kind { expected: "a map" });
                    };
                    for (key, value) in entries {
                        match merged.entry(key) {
                            Entry::Vacant(slot) => {
                                slot.insert(value);
                            }
                            Entry::Occupied(slot) => {
                                return Err(RecipeError::DuplicateKey {
                                    key: slot.key().to_string(),
                                });
                            }
                        }
                    }
                }
            }
            MaybeRef::Ref(RefVal::Recipe(RecipeValue::List(items))) => {
                for map in items {
                    let RecipeValue::Map(entries) = map else {
                        return Err(RecipeError::Kind { expected: "a map" });
                    };
                    for (key, value) in entries {
                        match merged.entry(clone_map_key(key)) {
                            Entry::Vacant(slot) => {
                                slot.insert(clone_recipe_value(value));
                            }
                            Entry::Occupied(slot) => {
                                return Err(RecipeError::DuplicateKey {
                                    key: slot.key().to_string(),
                                });
                            }
                        }
                    }
                }
            }
            MaybeRef::Ref(RefVal::Abi(AbiValue::Array(items))) => {
                if !items.is_empty() {
                    return Err(RecipeError::Kind { expected: "a map" });
                }
            }
            MaybeRef::Owned(_) | MaybeRef::Ref(_) => {
                return Err(RecipeError::Kind { expected: "a list" });
            }
        }
        self.spend(merged.len())?;
        Ok(RecipeValue::Map(merged))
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

    fn eval_coll_contains_with(
        &mut self,
        inner: &'e TypedExpr,
        needle: &'e TypedExpr,
        check: fn(RefVal<'_>, RefVal<'_>) -> Result<bool, RecipeError>,
    ) -> Result<RecipeValue, RecipeError> {
        if let Some(coll_ref) = self.resolve_scope_ref(inner)? {
            let _ = ref_len(coll_ref)?;
            return self
                .with_ref(needle, |nr| check(coll_ref, nr))
                .map(RecipeValue::Bool);
        }
        if let Some(coll_res) = self.resolve_local_ref(inner) {
            let _ = ref_len(coll_res?)?;
            let needle_val = self.eval_maybe_ref(needle)?;
            let coll_ref = match self.resolve_local_ref(inner) {
                Some(res) => res?,
                None => return Err(unbound("local")),
            };
            return check(coll_ref, needle_val.as_ref()).map(RecipeValue::Bool);
        }
        let coll_val = self.value(inner)?;
        let _ = ref_len(RefVal::Recipe(&coll_val))?;
        self.with_ref(needle, |nr| check(RefVal::Recipe(&coll_val), nr))
            .map(RecipeValue::Bool)
    }

    fn builtin_contains_streamed(
        &mut self,
        coll_expr: &'e TypedExpr,
        id: builtins::BuiltinId,
        args: &'e [TypedExpr],
        needle: &'e TypedExpr,
    ) -> Result<Option<RecipeValue>, RecipeError> {
        let static_expr = is_static_contains_coll(coll_expr).then_some(coll_expr);
        match (id, args) {
            (builtins::BuiltinId::Keys, [inner]) => {
                if let Some(KeyedReadRef {
                    root,
                    name,
                    entries,
                }) = self.keyed_read_of(inner)
                {
                    self.ensure_keyed_all_known(root, name, entries)?;
                    if let Some(bytes) = self.eval_coerced_address_key(needle)? {
                        let key_str = std::str::from_utf8(&bytes).unwrap_or("");
                        return Ok(Some(RecipeValue::Bool(entries.contains_key(key_str))));
                    }
                    return self
                        .with_ref(needle, |nr| Ok(keyed_keys_contains_ref(entries, nr)))
                        .map(|hit| Some(RecipeValue::Bool(hit)));
                }
                self.eval_coll_contains_with(inner, needle, ref_keys_contains)
                    .map(Some)
            }
            (builtins::BuiltinId::Values, [inner]) => {
                if let Some(KeyedReadRef {
                    root,
                    name,
                    entries,
                }) = self.keyed_read_of(inner)
                {
                    self.ensure_keyed_all_known(root, name, entries)?;
                    return self
                        .eval_needle_contains_target(
                            static_expr,
                            ContainsTarget::KeyedReadValues(entries),
                            needle,
                        )
                        .map(|hit| Some(RecipeValue::Bool(hit)));
                }
                if let Some(coll_ref) = self.resolve_scope_ref(inner)? {
                    let target = match coll_ref {
                        RefVal::Recipe(RecipeValue::Map(entries)) => {
                            ContainsTarget::RecipeMapValues(entries)
                        }
                        RefVal::Recipe(RecipeValue::List(items)) => {
                            ContainsTarget::RecipeList(items)
                        }
                        RefVal::Abi(AbiValue::Array(items)) => ContainsTarget::AbiArray(items),
                        _ => {
                            return Err(RecipeError::Kind {
                                expected: "a list or a map",
                            });
                        }
                    };
                    return self
                        .eval_needle_contains_target(static_expr, target, needle)
                        .map(|hit| Some(RecipeValue::Bool(hit)));
                }
                self.eval_coll_contains_with(inner, needle, ref_values_contains)
                    .map(Some)
            }
            (builtins::BuiltinId::Concat, [lhs, rhs]) => {
                let left = self.eval_maybe_ref(lhs)?;
                let right = self.eval_maybe_ref(rhs)?;
                let r_len = ref_list_len(right.as_ref())?;
                let l_len = ref_list_len(left.as_ref())?;
                self.spend(l_len.saturating_add(r_len))?;
                self.with_ref(needle, |nr| {
                    Ok(ref_list_contains(left.as_ref(), nr)?
                        || ref_list_contains(right.as_ref(), nr)?)
                })
                .map(|hit| Some(RecipeValue::Bool(hit)))
            }
            (builtins::BuiltinId::Flatten, [lists]) => {
                let outer = self.eval_maybe_ref(lists)?;
                let total = ref_flatten_total_len(outer.as_ref())?;
                self.spend(total)?;
                self.with_ref(needle, |nr| ref_flatten_contains(outer.as_ref(), nr))
                    .map(|hit| Some(RecipeValue::Bool(hit)))
            }
            _ => Ok(None),
        }
    }

    fn builtin_contains(
        &mut self,
        coll: &'e TypedExpr,
        needle: &'e TypedExpr,
    ) -> Result<RecipeValue, RecipeError> {
        if let Some(hit) = self.try_cached_contains(coll, needle)? {
            return Ok(RecipeValue::Bool(hit));
        }
        if let Node::Builtin { id, args } = &coll.node
            && let Some(val) = self.builtin_contains_streamed(coll, *id, args, needle)?
        {
            return Ok(val);
        }
        if let Some(KeyedReadRef {
            root,
            name,
            entries,
        }) = self.keyed_read_of(coll)
        {
            self.ensure_keyed_all_known(root, name, entries)?;
            if let Some(bytes) = self.eval_coerced_address_key(needle)? {
                let key_str = std::str::from_utf8(&bytes).unwrap_or("");
                return Ok(RecipeValue::Bool(entries.contains_key(key_str)));
            }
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
            let static_expr = is_static_contains_coll(coll).then_some(coll);
            let found = match coll_ref {
                RefVal::Recipe(RecipeValue::List(items)) => self.eval_needle_contains_target(
                    static_expr,
                    ContainsTarget::RecipeList(items),
                    needle,
                )?,
                RefVal::Abi(AbiValue::Array(items)) => self.eval_needle_contains_target(
                    static_expr,
                    ContainsTarget::AbiArray(items),
                    needle,
                )?,
                RefVal::Recipe(RecipeValue::Map(entries)) => {
                    let needle_val = self.eval_maybe_ref(needle)?;
                    map_get_opt(entries, needle_val)?.is_some()
                }
                _ => {
                    let _ = self.eval_maybe_ref(needle)?;
                    return Err(RecipeError::Kind {
                        expected: "a list or a map",
                    });
                }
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
            if let Some(bytes) = self.eval_coerced_address_key(key)? {
                let eager_default = if lazy_default {
                    None
                } else {
                    Some(self.value(default)?)
                };
                let key_str = std::str::from_utf8(&bytes).unwrap_or("");
                let hit = entries
                    .get(key_str)
                    .map(|obs| known(obs, root, name))
                    .transpose()?
                    .map(RecipeValue::from_abi);
                return self.finish_get(hit, eager_default, default);
            }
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
        let mut acc = (Vec::new(), BTreeMap::new());
        let prealloc_list = c.key.is_none() && c.filter.is_none();
        self.for_each_comprehension_step_with_len(
            c,
            &mut acc,
            |(list, _), len| {
                if prealloc_list {
                    list.reserve_exact(len);
                }
            },
            |ev, (list, map)| {
                let item = ev.value(&c.value)?;
                if let Some(key_expr) = &c.key {
                    let key = ev.eval_map_key(key_expr)?;
                    match map.entry(key) {
                        Entry::Vacant(slot) => {
                            slot.insert(item);
                        }
                        Entry::Occupied(slot) => {
                            return Err(RecipeError::DuplicateKey {
                                key: slot.key().to_string(),
                            });
                        }
                    }
                } else {
                    list.push(item);
                }
                Ok(())
            },
        )?;
        Ok(finish_comprehension(c, acc.0, acc.1))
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

#[inline]
const fn is_ref_candidate(expr: &TypedExpr) -> bool {
    matches!(
        expr.node,
        Node::Slot(_) | Node::Local(_) | Node::Field { .. } | Node::Index { .. }
    )
}

fn format_eip55_stack(address: Address) -> [u8; 42] {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut lower = [0_u8; 40];
    let raw = address.as_slice();
    for i in 0..20 {
        let byte = raw.get(i).copied().unwrap_or(0);
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(slot) = lower.get_mut(i.saturating_mul(2)) {
            *slot = HEX_LOWER.get(hi).copied().unwrap_or(b'0');
        }
        if let Some(slot) = lower.get_mut(i.saturating_mul(2).saturating_add(1)) {
            *slot = HEX_LOWER.get(lo).copied().unwrap_or(b'0');
        }
    }
    let hash = keccak256(lower);
    let h_slice = hash.as_slice();
    let mut out = [0_u8; 42];
    if let Some(prefix) = out.get_mut(..2) {
        prefix.copy_from_slice(b"0x");
    }
    for i in 0..20 {
        let byte = raw.get(i).copied().unwrap_or(0);
        let h_byte = h_slice.get(i).copied().unwrap_or(0);
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        let hi_tbl = if hi >= 10 && (h_byte >> 4) >= 8 {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let lo_tbl = if lo >= 10 && (h_byte & 0x0f) >= 8 {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let base = 2_usize.saturating_add(i.saturating_mul(2));
        if let Some(slot) = out.get_mut(base) {
            *slot = hi_tbl.get(hi).copied().unwrap_or(b'0');
        }
        if let Some(slot) = out.get_mut(base.saturating_add(1)) {
            *slot = lo_tbl.get(lo).copied().unwrap_or(b'0');
        }
    }
    out
}

fn format_u256_stack(val: U256, buf: &mut [u8; 78]) -> &str {
    if val.is_zero() {
        return "0";
    }
    let mut pos = buf.len();
    let limbs = val.as_limbs();
    if limbs.get(1).copied() == Some(0)
        && limbs.get(2).copied() == Some(0)
        && limbs.get(3).copied() == Some(0)
    {
        let mut n = limbs.first().copied().unwrap_or(0);
        while n > 0 {
            let rem = u8::try_from(n % 10).unwrap_or(0);
            n /= 10;
            pos = pos.saturating_sub(1);
            if let Some(slot) = buf.get_mut(pos) {
                *slot = b'0'.saturating_add(rem);
            }
        }
        return std::str::from_utf8(buf.get(pos..).unwrap_or(&[])).unwrap_or("0");
    }
    let base = U256::from(10_000_000_000_000_000_000_u64);
    let mut rem_val = val;
    while !rem_val.is_zero() {
        let (quot, rem) = rem_val.div_rem(base);
        let mut chunk = rem.as_limbs().first().copied().unwrap_or(0);
        rem_val = quot;
        if rem_val.is_zero() {
            while chunk > 0 {
                let d = u8::try_from(chunk % 10).unwrap_or(0);
                chunk /= 10;
                pos = pos.saturating_sub(1);
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'0'.saturating_add(d);
                }
            }
        } else {
            for _ in 0..19 {
                let d = u8::try_from(chunk % 10).unwrap_or(0);
                chunk /= 10;
                pos = pos.saturating_sub(1);
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'0'.saturating_add(d);
                }
            }
        }
    }
    std::str::from_utf8(buf.get(pos..).unwrap_or(&[])).unwrap_or("0")
}

enum JoinPart<'s> {
    Borrowed(&'s str),
    Owned(String),
    Addr([u8; 42]),
    Uint(U256),
}

impl JoinPart<'_> {
    fn as_str<'a>(&'a self, u256_buf: &'a mut [u8; 78]) -> &'a str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
            Self::Addr(bytes) => std::str::from_utf8(bytes).unwrap_or(""),
            Self::Uint(n) => format_u256_stack(*n, u256_buf),
        }
    }
}

#[derive(Default)]
struct SumAcc {
    total: U256,
    count: usize,
    first_err: Option<RecipeError>,
}

impl SumAcc {
    #[inline]
    fn push_uint(&mut self, number: U256) {
        self.count = self.count.saturating_add(1);
        if self.first_err.is_none() {
            if let Some(next) = self.total.checked_add(number) {
                self.total = next;
            } else {
                self.first_err = Some(RecipeError::Overflow { op: "sum" });
            }
        }
    }

    #[inline]
    fn push_ref(&mut self, value: RefVal<'_>) {
        match value {
            RefVal::Uint(n) => self.push_uint(n),
            RefVal::Recipe(RecipeValue::Uint(n))
            | RefVal::MapKey(MapKey::Uint(n))
            | RefVal::Abi(AbiValue::Uint(n, _)) => self.push_uint(*n),
            _ => {
                self.count = self.count.saturating_add(1);
                if self.first_err.is_none() {
                    self.first_err = Some(RecipeError::Kind { expected: "a uint" });
                }
            }
        }
    }

    fn finish(self) -> Result<U256, RecipeError> {
        if let Some(err) = self.first_err {
            return Err(err);
        }
        Ok(self.total)
    }
}

const fn ref_list_len(val: RefVal<'_>) -> Result<usize, RecipeError> {
    match val {
        RefVal::Recipe(RecipeValue::List(items)) => Ok(items.len()),
        RefVal::Abi(AbiValue::Array(items)) => Ok(items.len()),
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn push_ref_list(out: &mut Vec<RecipeValue>, val: RefVal<'_>) -> Result<(), RecipeError> {
    match val {
        RefVal::Recipe(RecipeValue::List(items)) => {
            for item in items {
                out.push(clone_recipe_value(item));
            }
            Ok(())
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            for item in items {
                out.push(RecipeValue::from_abi(item));
            }
            Ok(())
        }
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn sum_0_to_n(len: usize) -> U256 {
    if len <= 1 {
        return U256::ZERO;
    }
    let n = U256::from(len);
    let n_minus_1 = U256::from(len.saturating_sub(1));
    n.saturating_mul(n_minus_1).wrapping_shr(1)
}

fn ref_sum_into(value: RefVal<'_>, acc: &mut SumAcc) -> Result<(), RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::List(items)) => {
            for item in items {
                acc.push_ref(RefVal::Recipe(item));
            }
            Ok(())
        }
        RefVal::Abi(AbiValue::Array(items)) => {
            for item in items {
                acc.push_ref(RefVal::Abi(item));
            }
            Ok(())
        }
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn ref_values_sum(value: RefVal<'_>) -> Result<U256, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            let mut acc = SumAcc::default();
            for item in entries.values() {
                acc.push_ref(RefVal::Recipe(item));
            }
            acc.finish()
        }
        RefVal::Recipe(RecipeValue::List(_)) | RefVal::Abi(AbiValue::Array(_)) => ref_sum(value),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_keys_sum(value: RefVal<'_>) -> Result<U256, RecipeError> {
    match value {
        RefVal::Recipe(RecipeValue::Map(entries)) => {
            let mut acc = SumAcc::default();
            for key in entries.keys() {
                acc.push_ref(RefVal::MapKey(key));
            }
            acc.finish()
        }
        RefVal::Recipe(RecipeValue::List(items)) => Ok(sum_0_to_n(items.len())),
        RefVal::Abi(AbiValue::Array(items)) => Ok(sum_0_to_n(items.len())),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn keyed_keys_contains_ref(
    entries: &BTreeMap<String, Observed<AbiValue>>,
    needle: RefVal<'_>,
) -> bool {
    match needle {
        RefVal::Text(text) => entries.contains_key(text),
        RefVal::MapKey(MapKey::Text(text))
        | RefVal::Recipe(RecipeValue::Text(text))
        | RefVal::Abi(AbiValue::Text(text)) => entries.contains_key(text.as_str()),
        _ => false,
    }
}

fn list_index_contains(len: usize, needle: RefVal<'_>) -> bool {
    let idx = match needle {
        RefVal::Uint(number) => number,
        RefVal::MapKey(MapKey::Uint(number))
        | RefVal::Recipe(RecipeValue::Uint(number))
        | RefVal::Abi(AbiValue::Uint(number, _)) => *number,
        _ => return false,
    };
    usize::try_from(idx).is_ok_and(|pos| pos < len)
}

fn ref_keys_contains(coll: RefVal<'_>, needle: RefVal<'_>) -> Result<bool, RecipeError> {
    match coll {
        RefVal::Recipe(RecipeValue::Map(entries)) => Ok(match needle {
            RefVal::MapKey(mk) => entries.contains_key(mk),
            RefVal::Uint(number) => entries.contains_key(&MapKey::Uint(number)),
            RefVal::Recipe(RecipeValue::Uint(number)) | RefVal::Abi(AbiValue::Uint(number, _)) => {
                entries.contains_key(&MapKey::Uint(*number))
            }
            RefVal::Recipe(RecipeValue::Address(address))
            | RefVal::Abi(AbiValue::Address(address)) => {
                entries.contains_key(&MapKey::Address(*address))
            }
            RefVal::Text(text) => entries.contains_key(&MapKey::Text(String::from(text))),
            RefVal::Recipe(RecipeValue::Text(text)) | RefVal::Abi(AbiValue::Text(text)) => {
                entries.contains_key(&MapKey::Text(String::from(text.as_str())))
            }
            _ => false,
        }),
        RefVal::Recipe(RecipeValue::List(items)) => Ok(list_index_contains(items.len(), needle)),
        RefVal::Abi(AbiValue::Array(items)) => Ok(list_index_contains(items.len(), needle)),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_values_contains(coll: RefVal<'_>, needle: RefVal<'_>) -> Result<bool, RecipeError> {
    match coll {
        RefVal::Recipe(RecipeValue::Map(entries)) => Ok(entries
            .values()
            .any(|value| ref_eq(RefVal::Recipe(value), needle))),
        RefVal::Recipe(RecipeValue::List(items)) => Ok(list_contains_ref(items, needle)),
        RefVal::Abi(AbiValue::Array(items)) => Ok(abi_list_contains_ref(items, needle)),
        _ => Err(RecipeError::Kind {
            expected: "a list or a map",
        }),
    }
}

fn ref_list_contains(coll: RefVal<'_>, needle: RefVal<'_>) -> Result<bool, RecipeError> {
    match coll {
        RefVal::Recipe(RecipeValue::List(items)) => Ok(list_contains_ref(items, needle)),
        RefVal::Abi(AbiValue::Array(items)) => Ok(abi_list_contains_ref(items, needle)),
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn ref_flatten_contains(outer: RefVal<'_>, needle: RefVal<'_>) -> Result<bool, RecipeError> {
    match outer {
        RefVal::Recipe(RecipeValue::List(inners)) => {
            for inner in inners {
                if ref_list_contains(RefVal::Recipe(inner), needle)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        RefVal::Abi(AbiValue::Array(inners)) => {
            for inner in inners {
                if ref_list_contains(RefVal::Abi(inner), needle)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Err(RecipeError::Kind { expected: "a list" }),
    }
}

fn ref_flatten_total_len(val: RefVal<'_>) -> Result<usize, RecipeError> {
    let mut total = 0_usize;
    match val {
        RefVal::Recipe(RecipeValue::List(outer)) => {
            for item in outer {
                let RecipeValue::List(inner) = item else {
                    return Err(RecipeError::Kind { expected: "a list" });
                };
                total = total.saturating_add(inner.len());
            }
        }
        RefVal::Abi(AbiValue::Array(outer)) => {
            for item in outer {
                let AbiValue::Array(inner) = item else {
                    return Err(RecipeError::Kind { expected: "a list" });
                };
                total = total.saturating_add(inner.len());
            }
        }
        _ => return Err(RecipeError::Kind { expected: "a list" }),
    }
    Ok(total)
}

fn ref_flatten_sum(val: RefVal<'_>, acc: &mut SumAcc) -> Result<(), RecipeError> {
    match val {
        RefVal::Recipe(RecipeValue::List(outer)) => {
            for item in outer {
                let RecipeValue::List(inner) = item else {
                    return Err(RecipeError::Kind { expected: "a list" });
                };
                for elem in inner {
                    acc.push_ref(RefVal::Recipe(elem));
                }
            }
        }
        RefVal::Abi(AbiValue::Array(outer)) => {
            for item in outer {
                let AbiValue::Array(inner) = item else {
                    return Err(RecipeError::Kind { expected: "a list" });
                };
                for elem in inner {
                    acc.push_ref(RefVal::Abi(elem));
                }
            }
        }
        _ => return Err(RecipeError::Kind { expected: "a list" }),
    }
    Ok(())
}

#[derive(Default)]
struct EvalAddressHasher(u64);

impl Hasher for EvalAddressHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^ (h >> 31)
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0 ^ i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(u64::try_from(i).unwrap_or(u64::MAX));
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            h = (h ^ u64::from_ne_bytes(chunk)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        for &byte in remainder {
            h = (h ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

#[derive(Clone, Copy, Default)]
struct EvalAddressBuildHasher;

impl BuildHasher for EvalAddressBuildHasher {
    type Hasher = EvalAddressHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        EvalAddressHasher(0xcbf2_9ce4_8422_2325)
    }
}

const fn ref_as_address_mode<const COERCE: bool>(val: RefVal<'_>) -> Result<Address, RecipeError> {
    match val {
        RefVal::Recipe(RecipeValue::Address(a))
        | RefVal::MapKey(MapKey::Address(a))
        | RefVal::Abi(AbiValue::Address(a)) => Ok(*a),
        _ => Err(RecipeError::Kind {
            expected: if COERCE {
                "a value the coercion converts"
            } else {
                "an address"
            },
        }),
    }
}

const fn ref_as_address(val: RefVal<'_>) -> Result<Address, RecipeError> {
    ref_as_address_mode::<false>(val)
}

const fn ref_as_str(val: RefVal<'_>) -> Result<&str, RecipeError> {
    match val {
        RefVal::Text(s) => Ok(s),
        RefVal::Recipe(RecipeValue::Text(s))
        | RefVal::MapKey(MapKey::Text(s))
        | RefVal::Abi(AbiValue::Text(s)) => Ok(s.as_str()),
        _ => Err(RecipeError::Kind {
            expected: "a string",
        }),
    }
}

fn same_address_set_ref(left: RefVal<'_>, right: RefVal<'_>) -> Result<bool, RecipeError> {
    let left_arr = RefArray::from_ref(left).ok_or(RecipeError::Kind { expected: "a list" })?;
    let right_arr = RefArray::from_ref(right).ok_or(RecipeError::Kind { expected: "a list" })?;
    if left_arr.len() <= 32 && right_arr.len() <= 32 {
        let mut left_addrs: SmallVec<[Address; 32]> = SmallVec::with_capacity(left_arr.len());
        for i in 0..left_arr.len() {
            if let Some(item) = left_arr.get(i) {
                left_addrs.push(ref_as_address(item)?);
            }
        }
        let mut right_addrs: SmallVec<[Address; 32]> = SmallVec::with_capacity(right_arr.len());
        for i in 0..right_arr.len() {
            if let Some(item) = right_arr.get(i) {
                right_addrs.push(ref_as_address(item)?);
            }
        }
        left_addrs.sort_unstable();
        left_addrs.dedup();
        right_addrs.sort_unstable();
        right_addrs.dedup();
        return Ok(left_addrs.as_slice() == right_addrs.as_slice());
    }
    let mut seen: HashMap<Address, bool, EvalAddressBuildHasher> =
        HashMap::with_capacity_and_hasher(left_arr.len(), EvalAddressBuildHasher);
    for i in 0..left_arr.len() {
        if let Some(item) = left_arr.get(i) {
            seen.insert(ref_as_address(item)?, false);
        }
    }
    let mut unmatched = seen.len();
    for i in 0..right_arr.len() {
        let Some(item) = right_arr.get(i) else {
            continue;
        };
        let addr = ref_as_address(item)?;
        let Some(matched) = seen.get_mut(&addr) else {
            for j in i.saturating_add(1)..right_arr.len() {
                if let Some(rest) = right_arr.get(j) {
                    let _ = ref_as_address(rest)?;
                }
            }
            return Ok(false);
        };
        if !*matched {
            *matched = true;
            unmatched = unmatched.saturating_sub(1);
        }
    }
    Ok(unmatched == 0)
}

fn maybe_ref_into_abi(val: MaybeRef<'_>) -> Result<AbiValue, RecipeError> {
    match val {
        MaybeRef::Owned(v) => v.into_abi(),
        MaybeRef::Ref(r) => ref_to_owned(r).into_abi(),
    }
}

// ---------------------------------------------------------------------------------------------
// Zero-clone direct ABI call encoder over borrowed `RefVal` arguments
// ---------------------------------------------------------------------------------------------

const ABI_WORD: usize = 32;
const CALL_POS_ORDER: usize = usize::MAX;
const CALL_PENDING_ORDER: usize = usize::MAX.saturating_sub(1);

#[derive(Clone, Copy)]
enum RefArray<'a> {
    Recipe(&'a [RecipeValue]),
    Abi(&'a [AbiValue]),
}

impl<'a> RefArray<'a> {
    fn from_ref(val: RefVal<'a>) -> Option<Self> {
        match val {
            RefVal::Recipe(RecipeValue::List(items)) => Some(Self::Recipe(items)),
            RefVal::Abi(AbiValue::Array(items)) => Some(Self::Abi(items)),
            _ => None,
        }
    }

    const fn len(self) -> usize {
        match self {
            Self::Recipe(s) => s.len(),
            Self::Abi(s) => s.len(),
        }
    }

    fn get(self, idx: usize) -> Option<RefVal<'a>> {
        match self {
            Self::Recipe(s) => s.get(idx).map(RefVal::Recipe),
            Self::Abi(s) => s.get(idx).map(RefVal::Abi),
        }
    }
}

#[derive(Clone, Copy)]
enum RefTuple<'a> {
    Recipe(&'a [(Option<String>, RecipeValue)]),
    Abi(&'a [(Option<String>, AbiValue)]),
}

impl<'a> RefTuple<'a> {
    fn from_ref(val: RefVal<'a>) -> Option<Self> {
        match val {
            RefVal::Recipe(RecipeValue::Tuple(fields)) => Some(Self::Recipe(fields)),
            RefVal::Abi(AbiValue::Tuple(fields)) => Some(Self::Abi(fields)),
            _ => None,
        }
    }

    const fn len(self) -> usize {
        match self {
            Self::Recipe(s) => s.len(),
            Self::Abi(s) => s.len(),
        }
    }

    fn get(self, idx: usize) -> Option<(Option<&'a str>, RefVal<'a>)> {
        match self {
            Self::Recipe(s) => s.get(idx).map(|(n, v)| (n.as_deref(), RefVal::Recipe(v))),
            Self::Abi(s) => s.get(idx).map(|(n, v)| (n.as_deref(), RefVal::Abi(v))),
        }
    }

    fn name_at(self, idx: usize) -> Option<&'a str> {
        match self {
            Self::Recipe(s) => s.get(idx).and_then(|(n, _)| n.as_deref()),
            Self::Abi(s) => s.get(idx).and_then(|(n, _)| n.as_deref()),
        }
    }

    fn all_unnamed(self) -> bool {
        match self {
            Self::Recipe(s) => s.iter().all(|(n, _)| n.is_none()),
            Self::Abi(s) => s.iter().all(|(n, _)| n.is_none()),
        }
    }
}

#[inline]
fn valid_scalar_shape(scalar: AbiScalar) -> bool {
    match scalar {
        AbiScalar::Bool | AbiScalar::Address | AbiScalar::Bytes | AbiScalar::String => true,
        AbiScalar::Uint(bits) | AbiScalar::Int(bits) => (8..=256).contains(&bits) && bits % 8 == 0,
        AbiScalar::FixedBytes(len) => (1..=32).contains(&len),
    }
}

fn fits_signed_ref(value: I256, bits: u16) -> bool {
    if bits >= 256 {
        return true;
    }
    let Some(half) = usize::from(bits)
        .checked_sub(1)
        .and_then(|shift| U256::from(1_u8).checked_shl(shift))
    else {
        return false;
    };
    if value.is_negative() {
        value.unsigned_abs() <= half
    } else {
        value.into_raw() < half
    }
}

fn tail_is_zero_ref(word: &B256, len: u8) -> bool {
    word.as_slice()
        .get(usize::from(len)..)
        .is_some_and(|tail| tail.iter().all(|byte| *byte == 0))
}

#[inline]
fn padded_abi_bytes(len: usize) -> Option<usize> {
    ABI_WORD.checked_add(len.div_ceil(ABI_WORD).checked_mul(ABI_WORD)?)
}

#[inline]
fn write_abi_word(out: &mut [u8], pos: usize, bytes: &[u8; ABI_WORD]) {
    if let Some(slot) = out.get_mut(pos..pos.saturating_add(ABI_WORD)) {
        slot.copy_from_slice(bytes);
    }
}

#[inline]
fn write_abi_usize(out: &mut [u8], pos: usize, value: usize) {
    const USIZE_BYTES: usize = size_of::<usize>();
    const OFFSET: usize = ABI_WORD.saturating_sub(USIZE_BYTES);
    let start = pos.saturating_add(OFFSET);
    if let Some(slot) = out.get_mut(start..pos.saturating_add(ABI_WORD)) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
}

#[inline]
fn write_abi_dyn_bytes(out: &mut [u8], pos: usize, raw: &[u8]) -> usize {
    write_abi_usize(out, pos, raw.len());
    let data_start = pos.saturating_add(ABI_WORD);
    if let Some(slot) = out.get_mut(data_start..data_start.saturating_add(raw.len())) {
        slot.copy_from_slice(raw);
    }
    ABI_WORD.saturating_add(raw.len().div_ceil(ABI_WORD).saturating_mul(ABI_WORD))
}

#[inline]
fn write_validated_ref_static_scalar(
    out: &mut [u8],
    pos: usize,
    value: RefVal<'_>,
    scalar: AbiScalar,
) -> bool {
    match (scalar, value) {
        (
            AbiScalar::Bool,
            RefVal::Recipe(RecipeValue::Bool(flag)) | RefVal::Abi(AbiValue::Bool(flag)),
        ) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(31)) {
                *slot = u8::from(*flag);
            }
            true
        }
        (
            AbiScalar::Address,
            RefVal::Recipe(RecipeValue::Address(addr))
            | RefVal::MapKey(MapKey::Address(addr))
            | RefVal::Abi(AbiValue::Address(addr)),
        ) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(12)..pos.saturating_add(ABI_WORD)) {
                slot.copy_from_slice(addr.as_slice());
            }
            true
        }
        (AbiScalar::Uint(bits), RefVal::Uint(word)) => {
            if word.bit_len() > usize::from(bits) {
                return false;
            }
            write_abi_word(out, pos, &word.to_be_bytes::<ABI_WORD>());
            true
        }
        (
            AbiScalar::Uint(bits),
            RefVal::Recipe(RecipeValue::Uint(word))
            | RefVal::MapKey(MapKey::Uint(word))
            | RefVal::Abi(AbiValue::Uint(word, _)),
        ) => {
            if word.bit_len() > usize::from(bits) {
                return false;
            }
            write_abi_word(out, pos, &word.to_be_bytes::<ABI_WORD>());
            true
        }
        (
            AbiScalar::Int(bits),
            RefVal::Recipe(RecipeValue::Int(word)) | RefVal::Abi(AbiValue::Int(word, _)),
        ) => {
            if !fits_signed_ref(*word, bits) {
                return false;
            }
            write_abi_word(out, pos, &word.into_raw().to_be_bytes::<ABI_WORD>());
            true
        }
        (
            AbiScalar::FixedBytes(len),
            RefVal::Recipe(RecipeValue::FixedBytes(word, vl))
            | RefVal::Abi(AbiValue::FixedBytes(word, vl)),
        ) => {
            if *vl != len || !tail_is_zero_ref(word, len) {
                return false;
            }
            write_abi_word(out, pos, &word.0);
            true
        }
        _ => false,
    }
}

#[inline]
fn measure_ref_scalar(value: RefVal<'_>, scalar: AbiScalar) -> Option<usize> {
    match (scalar, value) {
        (
            AbiScalar::Bool,
            RefVal::Recipe(RecipeValue::Bool(_)) | RefVal::Abi(AbiValue::Bool(_)),
        )
        | (
            AbiScalar::Address,
            RefVal::Recipe(RecipeValue::Address(_))
            | RefVal::MapKey(MapKey::Address(_))
            | RefVal::Abi(AbiValue::Address(_)),
        ) => Some(ABI_WORD),
        (AbiScalar::Uint(bits), RefVal::Uint(word)) => {
            (word.bit_len() <= usize::from(bits)).then_some(ABI_WORD)
        }
        (
            AbiScalar::Uint(bits),
            RefVal::Recipe(RecipeValue::Uint(word))
            | RefVal::MapKey(MapKey::Uint(word))
            | RefVal::Abi(AbiValue::Uint(word, _)),
        ) => (word.bit_len() <= usize::from(bits)).then_some(ABI_WORD),
        (
            AbiScalar::Int(bits),
            RefVal::Recipe(RecipeValue::Int(word)) | RefVal::Abi(AbiValue::Int(word, _)),
        ) => fits_signed_ref(*word, bits).then_some(ABI_WORD),
        (
            AbiScalar::FixedBytes(len),
            RefVal::Recipe(RecipeValue::FixedBytes(word, vl))
            | RefVal::Abi(AbiValue::FixedBytes(word, vl)),
        ) => (*vl == len && tail_is_zero_ref(word, len)).then_some(ABI_WORD),
        (
            AbiScalar::Bytes,
            RefVal::Recipe(RecipeValue::Bytes(raw)) | RefVal::Abi(AbiValue::Bytes(raw)),
        ) => padded_abi_bytes(raw.len()),
        (AbiScalar::String, RefVal::Text(text)) => padded_abi_bytes(text.len()),
        (
            AbiScalar::String,
            RefVal::Recipe(RecipeValue::Text(text))
            | RefVal::MapKey(MapKey::Text(text))
            | RefVal::Abi(AbiValue::Text(text)),
        ) => padded_abi_bytes(text.len()),
        _ => None,
    }
}

struct CallShapePlan<'a> {
    nodes: SmallVec<[CallPlanNode; 16]>,
    children: SmallVec<[CallPlanChild<'a>; 16]>,
}

struct CallPlanNode {
    is_dynamic: bool,
    static_size: Option<usize>,
    kind: CallPlanKind,
}

#[derive(Clone, Copy)]
struct CallPlanChild<'a> {
    name: Option<&'a str>,
    node: usize,
}

#[derive(Clone, Copy)]
enum CallPlanKind {
    Scalar(AbiScalar),
    Array {
        elem: usize,
    },
    FixedArray {
        elem: usize,
        len: u16,
    },
    Tuple {
        start: usize,
        len: usize,
        heads_len: usize,
        any_dynamic: bool,
        cached_perm_start: usize,
    },
}

impl<'a> CallShapePlan<'a> {
    fn compile(params: &'a [(Option<String>, AbiShape)]) -> Option<Self> {
        let mut plan = Self {
            nodes: SmallVec::new(),
            children: SmallVec::new(),
        };
        plan.nodes.push(CallPlanNode {
            is_dynamic: false,
            static_size: Some(0),
            kind: CallPlanKind::Tuple {
                start: 0,
                len: 0,
                heads_len: 0,
                any_dynamic: false,
                cached_perm_start: usize::MAX,
            },
        });
        let mut child_ids: SmallVec<[CallPlanChild<'a>; 16]> =
            SmallVec::with_capacity(params.len());
        let mut any_dynamic = false;
        let mut heads_len = 0_usize;
        for (name, param) in params {
            let child_node = plan.compile_node(param)?;
            let node = plan.nodes.get(child_node)?;
            if node.is_dynamic {
                any_dynamic = true;
                heads_len = heads_len.checked_add(ABI_WORD)?;
            } else {
                heads_len = heads_len.checked_add(node.static_size?)?;
            }
            child_ids.push(CallPlanChild {
                name: name.as_deref(),
                node: child_node,
            });
        }
        let start = plan.children.len();
        plan.children.extend(child_ids);
        let root = plan.nodes.get_mut(0)?;
        root.is_dynamic = any_dynamic;
        root.static_size = (!any_dynamic).then_some(heads_len);
        root.kind = CallPlanKind::Tuple {
            start,
            len: params.len(),
            heads_len,
            any_dynamic,
            cached_perm_start: usize::MAX,
        };
        Some(plan)
    }

    fn compile_node(&mut self, shape: &'a AbiShape) -> Option<usize> {
        match shape {
            AbiShape::Scalar(scalar) => {
                if !valid_scalar_shape(*scalar) {
                    return None;
                }
                let is_dyn = matches!(scalar, AbiScalar::Bytes | AbiScalar::String);
                let idx = self.nodes.len();
                self.nodes.push(CallPlanNode {
                    is_dynamic: is_dyn,
                    static_size: (!is_dyn).then_some(ABI_WORD),
                    kind: CallPlanKind::Scalar(*scalar),
                });
                Some(idx)
            }
            AbiShape::Array(element) => {
                let elem = self.compile_node(element)?;
                let idx = self.nodes.len();
                self.nodes.push(CallPlanNode {
                    is_dynamic: true,
                    static_size: None,
                    kind: CallPlanKind::Array { elem },
                });
                Some(idx)
            }
            AbiShape::FixedArray(element, len) => {
                if *len == 0 {
                    return None;
                }
                let elem = self.compile_node(element)?;
                let elem_node = self.nodes.get(elem)?;
                let elem_dyn = elem_node.is_dynamic;
                let static_size = if elem_dyn {
                    None
                } else {
                    Some(elem_node.static_size?.checked_mul(usize::from(*len))?)
                };
                let idx = self.nodes.len();
                self.nodes.push(CallPlanNode {
                    is_dynamic: elem_dyn,
                    static_size,
                    kind: CallPlanKind::FixedArray { elem, len: *len },
                });
                Some(idx)
            }
            AbiShape::Tuple(components) => {
                if components.is_empty() {
                    return None;
                }
                let idx = self.nodes.len();
                self.nodes.push(CallPlanNode {
                    is_dynamic: false,
                    static_size: None,
                    kind: CallPlanKind::Tuple {
                        start: 0,
                        len: 0,
                        heads_len: 0,
                        any_dynamic: false,
                        cached_perm_start: usize::MAX,
                    },
                });
                let mut child_ids: SmallVec<[CallPlanChild<'a>; 16]> =
                    SmallVec::with_capacity(components.len());
                let mut any_dynamic = false;
                let mut heads_len = 0_usize;
                for (name, component) in components {
                    let child_node = self.compile_node(component)?;
                    let node = self.nodes.get(child_node)?;
                    if node.is_dynamic {
                        any_dynamic = true;
                        heads_len = heads_len.checked_add(ABI_WORD)?;
                    } else {
                        heads_len = heads_len.checked_add(node.static_size?)?;
                    }
                    child_ids.push(CallPlanChild {
                        name: name.as_deref(),
                        node: child_node,
                    });
                }
                let start = self.children.len();
                self.children.extend(child_ids);
                let slot = self.nodes.get_mut(idx)?;
                slot.is_dynamic = any_dynamic;
                slot.static_size = (!any_dynamic).then_some(heads_len);
                slot.kind = CallPlanKind::Tuple {
                    start,
                    len: components.len(),
                    heads_len,
                    any_dynamic,
                    cached_perm_start: usize::MAX,
                };
                Some(idx)
            }
        }
    }

    #[inline]
    fn children_slice(&self, start: usize, len: usize) -> &[CallPlanChild<'a>] {
        self.children
            .get(start..start.saturating_add(len))
            .unwrap_or(&[])
    }
}

#[derive(Default)]
struct CallOrderLog {
    runs: SmallVec<[(usize, usize); 8]>,
    indices: SmallVec<[usize; 32]>,
}

impl CallOrderLog {
    #[inline]
    fn push_run(&mut self, perm_start: usize) {
        if let Some((last_perm, count)) = self.runs.last_mut()
            && *last_perm == perm_start
        {
            *count = count.saturating_add(1);
        } else {
            self.runs.push((perm_start, 1));
        }
    }

    #[inline]
    fn reserve_fresh(&mut self) -> usize {
        let idx = self.runs.len();
        self.runs.push((CALL_PENDING_ORDER, 1));
        idx
    }

    #[inline]
    fn patch_reserved(&mut self, idx: usize, perm_start: usize) {
        if let Some((slot, _)) = self.runs.get_mut(idx) {
            *slot = perm_start;
        }
    }
}

struct CallOrderCursor<'a> {
    log: &'a CallOrderLog,
    run_idx: usize,
    remaining: usize,
    current_perm: usize,
}

impl<'a> CallOrderCursor<'a> {
    const fn new(log: &'a CallOrderLog) -> Self {
        Self {
            log,
            run_idx: 0,
            remaining: 0,
            current_perm: CALL_POS_ORDER,
        }
    }

    #[inline]
    fn next_order(&mut self, len: usize) -> Option<&'a [usize]> {
        if self.remaining == 0 {
            let &(perm, count) = self.log.runs.get(self.run_idx)?;
            self.run_idx = self.run_idx.saturating_add(1);
            self.current_perm = perm;
            self.remaining = count;
        }
        self.remaining = self.remaining.saturating_sub(1);
        if self.current_perm == CALL_POS_ORDER {
            None
        } else {
            self.log
                .indices
                .get(self.current_perm..self.current_perm.saturating_add(len))
        }
    }
}

#[inline]
fn fnv1a_field32(text: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in text.as_bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn try_encode_ref_call_slice(
    selector: [u8; 4],
    args: &[RefVal<'_>],
    inputs: &AbiShape,
) -> Option<Bytes> {
    let AbiShape::Tuple(params) = inputs else {
        return None;
    };
    if params.len() != args.len() {
        return None;
    }
    // Fast path: flat static-scalar signatures (`approve`, `transfer`, `balanceOf`, ...).
    let all_static_scalars = params.iter().all(|(_, shape)| {
        matches!(
            shape,
            AbiShape::Scalar(
                AbiScalar::Bool
                    | AbiScalar::Address
                    | AbiScalar::Uint(_)
                    | AbiScalar::Int(_)
                    | AbiScalar::FixedBytes(_)
            )
        )
    });
    if all_static_scalars {
        for (_, shape) in params {
            if let AbiShape::Scalar(scalar) = *shape
                && !valid_scalar_shape(scalar)
            {
                return None;
            }
        }
        let body_size = params.len().checked_mul(ABI_WORD)?;
        let total_len = 4_usize.checked_add(body_size)?;
        let mut out = vec![0_u8; total_len];
        if let Some(head) = out.get_mut(..4) {
            head.copy_from_slice(&selector);
        }
        let mut pos = 4_usize;
        for ((_, shape), &arg) in params.iter().zip(args) {
            let AbiShape::Scalar(scalar) = *shape else {
                return None;
            };
            if !write_validated_ref_static_scalar(&mut out, pos, arg, scalar) {
                return None;
            }
            pos = pos.saturating_add(ABI_WORD);
        }
        return Some(Bytes::from(out));
    }

    let mut plan = CallShapePlan::compile(params)?;
    let mut orders = CallOrderLog::default();
    let (body_size, any_dynamic) = measure_call_sequence(&mut plan, args, &mut orders)?;
    let total_len = 4_usize.checked_add(body_size)?;
    let mut out = vec![0_u8; total_len];
    if let Some(head) = out.get_mut(..4) {
        head.copy_from_slice(&selector);
    }
    let mut cursor = CallOrderCursor::new(&orders);
    if any_dynamic {
        write_call_sequence(&mut out, 4, &plan, args, &mut cursor);
    } else {
        write_call_static_sequence(&mut out, 4, &plan, args, &mut cursor);
    }
    Some(Bytes::from(out))
}

fn measure_call_sequence(
    plan: &mut CallShapePlan<'_>,
    args: &[RefVal<'_>],
    orders: &mut CallOrderLog,
) -> Option<(usize, bool)> {
    let CallPlanKind::Tuple {
        start,
        len,
        any_dynamic,
        ..
    } = plan.nodes.first()?.kind
    else {
        return None;
    };
    let mut total = 0_usize;
    for pos in 0..len {
        let child = *plan.children.get(start.saturating_add(pos))?;
        let arg = *args.get(pos)?;
        let (bytes, child_dyn) = measure_call_child(plan, child.node, arg, orders)?;
        let slot = if child_dyn {
            ABI_WORD.checked_add(bytes)?
        } else {
            bytes
        };
        total = total.checked_add(slot)?;
    }
    Some((total, any_dynamic))
}

#[inline]
fn measure_call_child(
    plan: &mut CallShapePlan<'_>,
    node_id: usize,
    value: RefVal<'_>,
    orders: &mut CallOrderLog,
) -> Option<(usize, bool)> {
    let node = plan.nodes.get(node_id)?;
    let is_dyn = node.is_dynamic;
    if let CallPlanKind::Scalar(scalar) = node.kind {
        return Some((measure_ref_scalar(value, scalar)?, is_dyn));
    }
    Some((measure_call_value(plan, node_id, value, orders)?, is_dyn))
}

fn measure_call_value(
    plan: &mut CallShapePlan<'_>,
    node_id: usize,
    value: RefVal<'_>,
    orders: &mut CallOrderLog,
) -> Option<usize> {
    match plan.nodes.get(node_id)?.kind {
        CallPlanKind::Scalar(scalar) => measure_ref_scalar(value, scalar),
        CallPlanKind::Array { elem } => {
            let items = RefArray::from_ref(value)?;
            let body = measure_call_array(plan, elem, items, orders)?;
            ABI_WORD.checked_add(body)
        }
        CallPlanKind::FixedArray { elem, len } => {
            let items = RefArray::from_ref(value)?;
            if items.len() != usize::from(len) {
                return None;
            }
            measure_call_array(plan, elem, items, orders)
        }
        CallPlanKind::Tuple { .. } => {
            let fields = RefTuple::from_ref(value)?;
            measure_call_tuple(plan, node_id, fields, orders)
        }
    }
}

fn measure_call_array(
    plan: &mut CallShapePlan<'_>,
    elem_id: usize,
    items: RefArray<'_>,
    orders: &mut CallOrderLog,
) -> Option<usize> {
    let elem_node = plan.nodes.get(elem_id)?;
    let elem_dyn = elem_node.is_dynamic;
    let elem_scalar = match elem_node.kind {
        CallPlanKind::Scalar(s) => Some(s),
        _ => None,
    };
    let mut total = 0_usize;
    if let Some(scalar) = elem_scalar {
        for i in 0..items.len() {
            let bytes = measure_ref_scalar(items.get(i)?, scalar)?;
            let slot = if elem_dyn {
                ABI_WORD.checked_add(bytes)?
            } else {
                bytes
            };
            total = total.checked_add(slot)?;
        }
        return Some(total);
    }
    for i in 0..items.len() {
        let bytes = measure_call_value(plan, elem_id, items.get(i)?, orders)?;
        let slot = if elem_dyn {
            ABI_WORD.checked_add(bytes)?
        } else {
            bytes
        };
        total = total.checked_add(slot)?;
    }
    Some(total)
}

fn measure_call_tuple(
    plan: &mut CallShapePlan<'_>,
    node_id: usize,
    fields: RefTuple<'_>,
    orders: &mut CallOrderLog,
) -> Option<usize> {
    let CallPlanKind::Tuple {
        start,
        len,
        cached_perm_start,
        ..
    } = plan.nodes.get(node_id)?.kind
    else {
        return None;
    };
    let children = plan.children_slice(start, len);
    let positional = fields.all_unnamed()
        || (fields.len() == len
            && children
                .iter()
                .enumerate()
                .all(|(i, child)| fields.name_at(i) == child.name));
    if positional {
        if fields.len() != len {
            return None;
        }
        orders.push_run(CALL_POS_ORDER);
        let mut total = 0_usize;
        for pos in 0..len {
            let child = *plan.children.get(start.saturating_add(pos))?;
            let (_, val) = fields.get(pos)?;
            let (bytes, child_dyn) = measure_call_child(plan, child.node, val, orders)?;
            let slot = if child_dyn {
                ABI_WORD.checked_add(bytes)?
            } else {
                bytes
            };
            total = total.checked_add(slot)?;
        }
        return Some(total);
    }
    if cached_perm_start != usize::MAX
        && fields.len() == len
        && orders
            .indices
            .get(cached_perm_start..cached_perm_start.saturating_add(len))
            .is_some_and(|perm| {
                perm.iter()
                    .zip(children)
                    .all(|(&f_idx, child)| fields.name_at(f_idx) == child.name)
            })
    {
        orders.push_run(cached_perm_start);
        let mut total = 0_usize;
        for pos in 0..len {
            let child = *plan.children.get(start.saturating_add(pos))?;
            let f_idx = *orders.indices.get(cached_perm_start.saturating_add(pos))?;
            let (_, val) = fields.get(f_idx)?;
            let (bytes, child_dyn) = measure_call_child(plan, child.node, val, orders)?;
            let slot = if child_dyn {
                ABI_WORD.checked_add(bytes)?
            } else {
                bytes
            };
            total = total.checked_add(slot)?;
        }
        return Some(total);
    }
    measure_call_tuple_named(plan, node_id, start, len, fields, orders)
}

fn measure_call_tuple_named(
    plan: &mut CallShapePlan<'_>,
    node_id: usize,
    start: usize,
    len: usize,
    fields: RefTuple<'_>,
    orders: &mut CallOrderLog,
) -> Option<usize> {
    if fields.len() != len || len > 32 {
        return None;
    }
    let mut table = [u8::MAX; 64];
    let mut hashes = [0_u32; 32];
    for idx in 0..len {
        let name = fields.name_at(idx)?;
        let hash = fnv1a_field32(name);
        let mut slot = usize::try_from(hash & 63).unwrap_or(0);
        loop {
            let entry = table.get(slot).copied().unwrap_or(u8::MAX);
            if entry == u8::MAX {
                if let Some(cell) = table.get_mut(slot) {
                    *cell = u8::try_from(idx).ok()?;
                }
                if let Some(h_slot) = hashes.get_mut(idx) {
                    *h_slot = hash;
                }
                break;
            }
            let existing = usize::from(entry);
            if hashes.get(existing).copied() == Some(hash) && fields.name_at(existing) == Some(name)
            {
                return None;
            }
            slot = slot.wrapping_add(1) & 63;
        }
    }
    let run_idx = orders.reserve_fresh();
    let mut matched: SmallVec<[usize; 32]> = SmallVec::with_capacity(len);
    let mut used_mask = 0_u32;
    let mut total = 0_usize;
    for pos in 0..len {
        let child = *plan.children.get(start.saturating_add(pos))?;
        let name = child.name?;
        let hash = fnv1a_field32(name);
        let mut slot = usize::try_from(hash & 63).unwrap_or(0);
        let f_idx = loop {
            let entry = table.get(slot).copied().unwrap_or(u8::MAX);
            if entry == u8::MAX {
                return None;
            }
            let idx = usize::from(entry);
            if hashes.get(idx).copied() == Some(hash) && fields.name_at(idx) == Some(name) {
                let bit = 1_u32.checked_shl(u32::try_from(idx).ok()?)?;
                if (used_mask & bit) != 0 {
                    return None;
                }
                used_mask |= bit;
                break idx;
            }
            slot = slot.wrapping_add(1) & 63;
        };
        matched.push(f_idx);
        let (_, val) = fields.get(f_idx)?;
        let (bytes, child_dyn) = measure_call_child(plan, child.node, val, orders)?;
        let slot_bytes = if child_dyn {
            ABI_WORD.checked_add(bytes)?
        } else {
            bytes
        };
        total = total.checked_add(slot_bytes)?;
    }
    let order_start = orders.indices.len();
    orders.indices.extend_from_slice(&matched);
    orders.patch_reserved(run_idx, order_start);
    if let Some(CallPlanNode {
        kind: CallPlanKind::Tuple {
            cached_perm_start: slot,
            ..
        },
        ..
    }) = plan.nodes.get_mut(node_id)
    {
        *slot = order_start;
    }
    Some(total)
}

fn write_call_sequence(
    out: &mut [u8],
    base: usize,
    plan: &CallShapePlan<'_>,
    args: &[RefVal<'_>],
    orders: &mut CallOrderCursor<'_>,
) {
    let Some(CallPlanKind::Tuple {
        start,
        len,
        heads_len,
        ..
    }) = plan.nodes.first().map(|n| n.kind)
    else {
        return;
    };
    let mut head_cursor = base;
    let mut tail_cursor = base.saturating_add(heads_len);
    for (child, &arg) in plan.children_slice(start, len).iter().zip(args) {
        let Some(child_node) = plan.nodes.get(child.node) else {
            continue;
        };
        if child_node.is_dynamic {
            write_abi_usize(out, head_cursor, tail_cursor.saturating_sub(base));
            head_cursor = head_cursor.saturating_add(ABI_WORD);
            let written = write_call_dynamic(out, tail_cursor, plan, child.node, arg, orders);
            tail_cursor = tail_cursor.saturating_add(written);
        } else {
            let written = write_call_static(out, head_cursor, plan, child.node, arg, orders);
            head_cursor = head_cursor.saturating_add(written);
        }
    }
}

fn write_call_static_sequence(
    out: &mut [u8],
    base: usize,
    plan: &CallShapePlan<'_>,
    args: &[RefVal<'_>],
    orders: &mut CallOrderCursor<'_>,
) {
    let Some(CallPlanKind::Tuple { start, len, .. }) = plan.nodes.first().map(|n| n.kind) else {
        return;
    };
    let mut cursor = base;
    for (child, &arg) in plan.children_slice(start, len).iter().zip(args) {
        let written = write_call_static(out, cursor, plan, child.node, arg, orders);
        cursor = cursor.saturating_add(written);
    }
}

fn write_call_tuple_fields(
    out: &mut [u8],
    base: usize,
    plan: &CallShapePlan<'_>,
    node_id: usize,
    fields: RefTuple<'_>,
    orders: &mut CallOrderCursor<'_>,
) -> usize {
    let Some(CallPlanKind::Tuple {
        start,
        len,
        heads_len,
        ..
    }) = plan.nodes.get(node_id).map(|n| n.kind)
    else {
        return 0;
    };
    let children = plan.children_slice(start, len);
    let mut head_cursor = base;
    let mut tail_cursor = base.saturating_add(heads_len);
    if let Some(order) = orders.next_order(len) {
        for (child, &f_idx) in children.iter().zip(order) {
            let Some((_, val)) = fields.get(f_idx) else {
                continue;
            };
            let Some(child_node) = plan.nodes.get(child.node) else {
                continue;
            };
            if child_node.is_dynamic {
                write_abi_usize(out, head_cursor, tail_cursor.saturating_sub(base));
                head_cursor = head_cursor.saturating_add(ABI_WORD);
                let written = write_call_dynamic(out, tail_cursor, plan, child.node, val, orders);
                tail_cursor = tail_cursor.saturating_add(written);
            } else {
                let written = write_call_static(out, head_cursor, plan, child.node, val, orders);
                head_cursor = head_cursor.saturating_add(written);
            }
        }
    } else {
        for (pos, child) in children.iter().enumerate() {
            let Some((_, val)) = fields.get(pos) else {
                continue;
            };
            let Some(child_node) = plan.nodes.get(child.node) else {
                continue;
            };
            if child_node.is_dynamic {
                write_abi_usize(out, head_cursor, tail_cursor.saturating_sub(base));
                head_cursor = head_cursor.saturating_add(ABI_WORD);
                let written = write_call_dynamic(out, tail_cursor, plan, child.node, val, orders);
                tail_cursor = tail_cursor.saturating_add(written);
            } else {
                let written = write_call_static(out, head_cursor, plan, child.node, val, orders);
                head_cursor = head_cursor.saturating_add(written);
            }
        }
    }
    tail_cursor.saturating_sub(base)
}

fn write_call_array_body(
    out: &mut [u8],
    base: usize,
    plan: &CallShapePlan<'_>,
    elem_id: usize,
    items: RefArray<'_>,
    orders: &mut CallOrderCursor<'_>,
) -> usize {
    if items.len() == 0 {
        return 0;
    }
    let Some(elem_node) = plan.nodes.get(elem_id) else {
        return 0;
    };
    if elem_node.is_dynamic {
        let heads_len = items.len().saturating_mul(ABI_WORD);
        let mut head_cursor = base;
        let mut tail_cursor = base.saturating_add(heads_len);
        for i in 0..items.len() {
            let Some(item) = items.get(i) else {
                continue;
            };
            write_abi_usize(out, head_cursor, tail_cursor.saturating_sub(base));
            head_cursor = head_cursor.saturating_add(ABI_WORD);
            let written = write_call_dynamic(out, tail_cursor, plan, elem_id, item, orders);
            tail_cursor = tail_cursor.saturating_add(written);
        }
        tail_cursor.saturating_sub(base)
    } else {
        let mut cursor = base;
        for i in 0..items.len() {
            let Some(item) = items.get(i) else {
                continue;
            };
            let written = write_call_static(out, cursor, plan, elem_id, item, orders);
            cursor = cursor.saturating_add(written);
        }
        cursor.saturating_sub(base)
    }
}

fn write_call_dynamic(
    out: &mut [u8],
    pos: usize,
    plan: &CallShapePlan<'_>,
    node_id: usize,
    value: RefVal<'_>,
    orders: &mut CallOrderCursor<'_>,
) -> usize {
    let Some(node) = plan.nodes.get(node_id) else {
        return 0;
    };
    match node.kind {
        CallPlanKind::Scalar(AbiScalar::Bytes) => match value {
            RefVal::Recipe(RecipeValue::Bytes(raw)) | RefVal::Abi(AbiValue::Bytes(raw)) => {
                write_abi_dyn_bytes(out, pos, raw.as_ref())
            }
            _ => 0,
        },
        CallPlanKind::Scalar(AbiScalar::String) => match value {
            RefVal::Text(text) => write_abi_dyn_bytes(out, pos, text.as_bytes()),
            RefVal::Recipe(RecipeValue::Text(text))
            | RefVal::MapKey(MapKey::Text(text))
            | RefVal::Abi(AbiValue::Text(text)) => write_abi_dyn_bytes(out, pos, text.as_bytes()),
            _ => 0,
        },
        CallPlanKind::Array { elem } => {
            let Some(items) = RefArray::from_ref(value) else {
                return 0;
            };
            write_abi_usize(out, pos, items.len());
            let body =
                write_call_array_body(out, pos.saturating_add(ABI_WORD), plan, elem, items, orders);
            ABI_WORD.saturating_add(body)
        }
        CallPlanKind::FixedArray { elem, .. } => {
            let Some(items) = RefArray::from_ref(value) else {
                return 0;
            };
            write_call_array_body(out, pos, plan, elem, items, orders)
        }
        CallPlanKind::Tuple { .. } => {
            let Some(fields) = RefTuple::from_ref(value) else {
                return 0;
            };
            write_call_tuple_fields(out, pos, plan, node_id, fields, orders)
        }
        CallPlanKind::Scalar(_) => 0,
    }
}

fn write_call_static(
    out: &mut [u8],
    pos: usize,
    plan: &CallShapePlan<'_>,
    node_id: usize,
    value: RefVal<'_>,
    orders: &mut CallOrderCursor<'_>,
) -> usize {
    let Some(node) = plan.nodes.get(node_id) else {
        return 0;
    };
    match node.kind {
        CallPlanKind::Scalar(scalar) => {
            let _ = write_validated_ref_static_scalar(out, pos, value, scalar);
            ABI_WORD
        }
        CallPlanKind::FixedArray { elem, .. } => {
            let Some(items) = RefArray::from_ref(value) else {
                return 0;
            };
            let mut cursor = pos;
            for i in 0..items.len() {
                if let Some(item) = items.get(i) {
                    let written = write_call_static(out, cursor, plan, elem, item, orders);
                    cursor = cursor.saturating_add(written);
                }
            }
            cursor.saturating_sub(pos)
        }
        CallPlanKind::Tuple { start, len, .. } => {
            let Some(fields) = RefTuple::from_ref(value) else {
                return 0;
            };
            let children = plan.children_slice(start, len);
            let mut cursor = pos;
            if let Some(order) = orders.next_order(len) {
                for (child, &f_idx) in children.iter().zip(order) {
                    if let Some((_, val)) = fields.get(f_idx) {
                        let written = write_call_static(out, cursor, plan, child.node, val, orders);
                        cursor = cursor.saturating_add(written);
                    }
                }
            } else {
                for (idx, child) in children.iter().enumerate() {
                    if let Some((_, val)) = fields.get(idx) {
                        let written = write_call_static(out, cursor, plan, child.node, val, orders);
                        cursor = cursor.saturating_add(written);
                    }
                }
            }
            cursor.saturating_sub(pos)
        }
        CallPlanKind::Array { .. } => 0,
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

    #[test]
    fn direct_scalar_builtins_preserve_semantics() {
        assert_eq!(value("uint(\"123456\")"), uint(123_456));
        assert_eq!(
            failure("uint(\"01\")"),
            RecipeError::invalid("uint", "not canonical decimal text")
        );
        assert_eq!(
            value("bytes(\"0xabcd\")"),
            RecipeValue::Bytes(Bytes::from_static(&[0xab, 0xcd]))
        );
        assert_eq!(value("zero_address()"), RecipeValue::Address(Address::ZERO));
        assert_eq!(
            value("bytes32_zero()"),
            RecipeValue::FixedBytes(B256::ZERO, 32)
        );
        assert_eq!(value("max_uint256()"), RecipeValue::Uint(U256::MAX));
        assert_eq!(
            value("range(3)"),
            RecipeValue::List(vec![uint(0), uint(1), uint(2)])
        );
        assert_eq!(
            value("reversible()"),
            RecipeValue::Reversibility(Reversibility::Reversible)
        );
        assert_eq!(
            value("permanent()"),
            RecipeValue::Reversibility(Reversibility::Permanent)
        );
        assert_eq!(
            value("locked_until(99)"),
            RecipeValue::Reversibility(Reversibility::LockedUntil(99))
        );
        assert_eq!(
            value("queued_exit(60)"),
            RecipeValue::Reversibility(Reversibility::QueuedExit { delay_secs: 60 })
        );
        assert_eq!(
            failure("locked_until(max_uint256())"),
            RecipeError::Overflow { op: "locked_until" }
        );
    }

    fn make_scalar_test_row(amt: u64, cap: u64, bps: u64, token: Address) -> AbiValue {
        AbiValue::Tuple(vec![
            (
                Some(String::from("amt")),
                AbiValue::Uint(U256::from(amt), 256),
            ),
            (
                Some(String::from("cap")),
                AbiValue::Uint(U256::from(cap), 256),
            ),
            (
                Some(String::from("bps")),
                AbiValue::Uint(U256::from(bps), 256),
            ),
            (
                Some(String::from("bad_bps")),
                AbiValue::Uint(U256::from(10_001_u64), 256),
            ),
            (Some(String::from("active")), AbiValue::Bool(amt > cap)),
            (Some(String::from("token")), AbiValue::Address(token)),
        ])
    }

    #[test]
    fn inplace_comprehensions_preserve_semantics_and_unwind_on_error() {
        let block = Fixture::new().block;
        let row_ty = RecipeType::Tuple(vec![
            (Some(String::from("amt")), RecipeType::Uint),
            (Some(String::from("cap")), RecipeType::Uint),
            (Some(String::from("bps")), RecipeType::Bps),
            (Some(String::from("bad_bps")), RecipeType::Bps),
            (Some(String::from("active")), RecipeType::Bool),
            (Some(String::from("token")), RecipeType::address()),
        ]);
        let mut env = create();
        env.reads.insert(
            String::from("abi_rows"),
            RecipeType::List(Box::new(row_ty.clone())),
        );
        env.vars.insert(
            String::from("list_rows"),
            RecipeType::List(Box::new(row_ty)),
        );

        let abi_rows = AbiValue::Array(vec![
            make_scalar_test_row(10_000, 8_000, 2_500, TOKEN),
            make_scalar_test_row(5_000, 9_000, 5_000, POOL),
        ]);
        let vars = BTreeMap::from([(String::from("list_rows"), RecipeValue::from_abi(&abi_rows))]);
        let reads = ReadValues::from(BTreeMap::from([(
            String::from("abi_rows"),
            ReadEntry::Single(Observed::Known(abi_rows)),
        )]));
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_reads(&reads)
            .with_vars(&vars);
        let run = |expr: &str| eval(&checked(expr, &env).expect(expr), &scope);

        for src in ["read.abi_rows", "vars.list_rows"] {
            assert_eq!(
                run(&format!(
                    "sum([for r in {src} : r.active ? min(r.amt, r.cap) : max(r.amt, r.cap)])"
                )),
                Ok(uint(8_000 + 9_000)),
                "{src}"
            );
            assert_eq!(
                run(&format!(
                    "sum([for r in {src} : mul_div(r.amt, 2500, 10000) + mul_div_up(r.cap, 1, 3)])"
                )),
                Ok(uint(2_500 + 2_667 + 1_250 + 3_000)),
                "{src}"
            );
            assert_eq!(
                run(&format!(
                    "[for r in {src} : apply_bps(r.amt, r.bps) + min_out(r.amt) + max_in(r.cap)]"
                )),
                Ok(RecipeValue::List(vec![
                    uint(2_500 + 9_950 + 8_040),
                    uint(2_500 + 4_975 + 9_045),
                ])),
                "{src}"
            );
            assert_eq!(
                run(&format!(
                    "[for r in {src} : native_if(!r.active, r.active ? r.token : self.account)]"
                )),
                Ok(RecipeValue::List(vec![
                    RecipeValue::Asset(AssetId::erc20(block.chain, TOKEN)),
                    RecipeValue::Asset(AssetId::native(block.chain)),
                ])),
                "{src}"
            );
            assert_eq!(
                run(&format!("[for r in {src} : mul_div(r.amt, 1, 0)]")),
                Err(RecipeError::DivisionByZero),
                "{src}"
            );
            assert_eq!(
                run(&format!(
                    "sum([for r in {src} : apply_bps(r.amt, r.bad_bps)])"
                )),
                Err(RecipeError::invalid(
                    "apply_bps",
                    "basis points exceed 10000"
                )),
                "{src}"
            );
        }
    }

    fn build_streaming_test_env() -> crate::recipe::Env {
        let row_ty = RecipeType::Tuple(vec![
            (Some(String::from("liq")), RecipeType::Uint),
            (Some(String::from("active")), RecipeType::Bool),
        ]);
        let mut env = create();
        env.reads.insert(
            String::from("cand_pos"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(row_ty)),
        );
        env.reads.insert(
            String::from("balances"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        env.reads.insert(
            String::from("partial"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        env.reads.insert(
            String::from("abi_a"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.reads.insert(
            String::from("abi_nested"),
            RecipeType::List(Box::new(RecipeType::List(Box::new(RecipeType::Uint)))),
        );
        env.vars.insert(
            String::from("map_u"),
            RecipeType::Map(Box::new(RecipeType::Uint), Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("list_a"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("list_b"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("nested"),
            RecipeType::List(Box::new(RecipeType::List(Box::new(RecipeType::Uint)))),
        );
        env
    }

    fn build_streaming_test_fixture() -> (
        BlockRef,
        crate::recipe::Env,
        ReadValues,
        BTreeMap<String, RecipeValue>,
    ) {
        let block = Fixture::new().block;
        let env = build_streaming_test_env();

        let mut cand_pos = BTreeMap::new();
        let mut balances = BTreeMap::new();
        for i in 0u64..8 {
            let key = format!("k{i}");
            cand_pos.insert(
                key.clone(),
                Observed::Known(AbiValue::Tuple(vec![
                    (
                        Some(String::from("liq")),
                        AbiValue::Uint(U256::from(i.saturating_mul(100)), 128),
                    ),
                    (
                        Some(String::from("active")),
                        AbiValue::Bool(i.is_multiple_of(2)),
                    ),
                ])),
            );
            balances.insert(
                key,
                Observed::Known(AbiValue::Uint(U256::from(i.saturating_add(1)), 256)),
            );
        }
        let partial = BTreeMap::from([
            (
                String::from("ok"),
                Observed::Known(AbiValue::Uint(U256::from(5), 256)),
            ),
            (
                String::from("missing"),
                Observed::Unavailable(hpm_domain::UnavailableReason::CodePin),
            ),
        ]);
        let abi_a = AbiValue::Array(vec![
            AbiValue::Uint(U256::from(10), 256),
            AbiValue::Uint(U256::from(20), 256),
        ]);
        let abi_nested = AbiValue::Array(vec![
            AbiValue::Array(vec![AbiValue::Uint(U256::from(3), 256)]),
            AbiValue::Array(vec![
                AbiValue::Uint(U256::from(4), 256),
                AbiValue::Uint(U256::from(5), 256),
            ]),
        ]);
        let reads = ReadValues::from(BTreeMap::from([
            (String::from("cand_pos"), ReadEntry::Keyed(cand_pos)),
            (String::from("balances"), ReadEntry::Keyed(balances)),
            (String::from("partial"), ReadEntry::Keyed(partial)),
            (
                String::from("abi_a"),
                ReadEntry::Single(Observed::Known(abi_a)),
            ),
            (
                String::from("abi_nested"),
                ReadEntry::Single(Observed::Known(abi_nested)),
            ),
        ]));
        let vars = BTreeMap::from([
            (
                String::from("map_u"),
                RecipeValue::Map(BTreeMap::from([
                    (MapKey::Uint(U256::from(10)), uint(100)),
                    (MapKey::Uint(U256::from(20)), uint(200)),
                    (MapKey::Uint(U256::from(30)), uint(300)),
                ])),
            ),
            (
                String::from("list_a"),
                RecipeValue::List(vec![uint(1), uint(2)]),
            ),
            (
                String::from("list_b"),
                RecipeValue::List(vec![uint(3), uint(4), uint(5)]),
            ),
            (
                String::from("nested"),
                RecipeValue::List(vec![
                    RecipeValue::List(vec![uint(7), uint(8)]),
                    RecipeValue::List(vec![uint(9)]),
                ]),
            ),
        ]);
        (block, env, reads, vars)
    }

    #[test]
    fn streaming_scalar_builtins_over_keys_values_concat_flatten_match_semantics() {
        let (block, env, reads, vars) = build_streaming_test_fixture();
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_reads(&reads)
            .with_vars(&vars);
        let run = |expr: &str| eval(&checked(expr, &env).expect(expr), &scope);

        assert_eq!(run("len(values(read.cand_pos))"), Ok(uint(8)));
        assert_eq!(run("len(keys(read.cand_pos))"), Ok(uint(8)));
        assert_eq!(run("len(values(vars.map_u))"), Ok(uint(3)));
        assert_eq!(run("len(keys(vars.list_b))"), Ok(uint(3)));

        assert_eq!(run("sum(values(read.balances))"), Ok(uint(36)));
        assert_eq!(run("sum(values(vars.map_u))"), Ok(uint(600)));
        assert_eq!(run("sum(keys(vars.map_u))"), Ok(uint(60)));
        assert_eq!(run("sum(keys(vars.list_b))"), Ok(uint(3)));
        assert_eq!(run("sum(concat(vars.list_a, vars.list_b))"), Ok(uint(15)));
        assert_eq!(run("sum(concat(read.abi_a, vars.list_a))"), Ok(uint(33)));
        assert_eq!(run("sum(range(10))"), Ok(uint(45)));

        assert_eq!(
            run("contains(keys(read.cand_pos), \"k5\")"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(keys(read.cand_pos), \"k99\")"),
            Ok(RecipeValue::Bool(false))
        );
        assert_eq!(
            run("contains(keys(vars.map_u), 20)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(keys(vars.map_u), 25)"),
            Ok(RecipeValue::Bool(false))
        );
        assert_eq!(
            run("contains(keys(vars.list_b), 2)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(keys(vars.list_b), 3)"),
            Ok(RecipeValue::Bool(false))
        );
        assert_eq!(
            run("contains(values(read.balances), 7)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(values(read.balances), 99)"),
            Ok(RecipeValue::Bool(false))
        );
        assert_eq!(
            run("contains(values(vars.map_u), 200)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(concat(vars.list_a, vars.list_b), 4)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(concat(vars.list_a, vars.list_b), 99)"),
            Ok(RecipeValue::Bool(false))
        );
        assert_eq!(
            run("contains(flatten(vars.nested), 8)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(flatten(read.abi_nested), 5)"),
            Ok(RecipeValue::Bool(true))
        );
        assert_eq!(
            run("contains(flatten(read.abi_nested), 99)"),
            Ok(RecipeValue::Bool(false))
        );
    }

    #[test]
    fn streaming_comprehensions_and_error_precedence_match_semantics() {
        let (block, env, reads, vars) = build_streaming_test_fixture();
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_reads(&reads)
            .with_vars(&vars);
        let run = |expr: &str| eval(&checked(expr, &env).expect(expr), &scope);

        assert_eq!(
            run("sum([for v in values(read.cand_pos) : v.liq if v.active])"),
            Ok(uint(200 + 400 + 600))
        );
        assert_eq!(
            run("[for i, v in values(vars.map_u) : i + v]"),
            Ok(RecipeValue::List(vec![uint(100), uint(201), uint(302)]))
        );
        assert_eq!(
            run("[for i, k in keys(vars.map_u) : i * 100 + k]"),
            Ok(RecipeValue::List(vec![uint(10), uint(120), uint(230)]))
        );
        assert_eq!(
            run("[for k in keys(read.cand_pos) : k if k == \"k3\" || k == \"k7\"]"),
            Ok(RecipeValue::List(vec![
                RecipeValue::Text(String::from("k3")),
                RecipeValue::Text(String::from("k7")),
            ]))
        );
        assert_eq!(
            run("sum([for i, x in concat(vars.list_a, vars.list_b) : i + x])"),
            Ok(uint(25))
        );
        assert_eq!(
            run("sum([for i, x in flatten(vars.nested) : i + x])"),
            Ok(uint(27))
        );
        assert_eq!(
            run("sum([for x in flatten(read.abi_nested) : x])"),
            Ok(uint(12))
        );
        assert_eq!(
            run("{for i, v in values(vars.map_u) : i => v}"),
            Ok(RecipeValue::Map(BTreeMap::from([
                (MapKey::Uint(U256::from(0)), uint(100)),
                (MapKey::Uint(U256::from(1)), uint(200)),
                (MapKey::Uint(U256::from(2)), uint(300)),
            ])))
        );

        for partial_expr in [
            "len(values(read.partial))",
            "len(keys(read.partial))",
            "sum(values(read.partial))",
            "contains(keys(read.partial), \"ok\")",
            "contains(values(read.partial), 5)",
            "[for v in values(read.partial) : v]",
            "[for k in keys(read.partial) : k]",
        ] {
            assert!(
                matches!(run(partial_expr), Err(RecipeError::Unavailable { .. })),
                "expected E6001 Unavailable for {partial_expr}"
            );
        }

        assert_eq!(
            run("[for x in concat(range(200), range(57)) : x]"),
            Err(RecipeError::TooLarge {
                len: 257,
                max: MAX_COLLECTION
            })
        );
        assert_eq!(
            run("contains(concat(vars.list_a, [1 / 0]), 1)"),
            Err(RecipeError::DivisionByZero)
        );
        assert_eq!(
            run("contains(concat(vars.list_a, vars.list_b), 1 / 0)"),
            Err(RecipeError::DivisionByZero)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies lazy contains index across address/uint/text/values/mixed lists and len([for ...]) error order"
    )]
    fn contains_index_matches_linear_across_addresses_uints_texts_values_and_mixed() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp: 1_700_000_000,
        };
        let make_addr = |i: u64| {
            let mut b = [0_u8; 20];
            b[0] = 0xbb;
            b[12..20].copy_from_slice(&i.to_be_bytes());
            Address::from(b)
        };
        let mut env = observe();
        env.reads.insert(
            String::from("all_addrs"),
            RecipeType::List(Box::new(RecipeType::Address(
                crate::recipe::Provenance::PinnedRead,
            ))),
        );
        env.reads.insert(
            String::from("allowed_addrs"),
            RecipeType::List(Box::new(RecipeType::Address(
                crate::recipe::Provenance::PinnedRead,
            ))),
        );
        env.reads.insert(
            String::from("keyed_u"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        env.reads.insert(
            String::from("partial_u"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("probe_u"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("probe_s"),
            RecipeType::List(Box::new(RecipeType::Text)),
        );
        env.vars.insert(
            String::from("allowed_s"),
            RecipeType::List(Box::new(RecipeType::Text)),
        );
        env.vars.insert(
            String::from("map_vals"),
            RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
        );
        let pair_ty = RecipeType::Tuple(vec![
            (Some(String::from("a")), RecipeType::Uint),
            (Some(String::from("b")), RecipeType::Uint),
        ]);
        env.vars
            .insert(String::from("pairs"), RecipeType::List(Box::new(pair_ty)));

        let all_addrs: Vec<AbiValue> = (0..24_u64)
            .map(|i| AbiValue::Address(make_addr(i)))
            .collect();
        let allowed_addrs: Vec<AbiValue> = (12..36_u64)
            .map(|i| AbiValue::Address(make_addr(i)))
            .collect();
        let mut keyed_u = BTreeMap::new();
        for i in 0..24_u64 {
            keyed_u.insert(
                format!("k{i:02}"),
                Observed::Known(AbiValue::Uint(U256::from(100 + i * 2), 256)),
            );
        }
        let mut partial_u = keyed_u.clone();
        partial_u.insert(
            String::from("k99"),
            Observed::Unavailable(hpm_domain::UnavailableReason::MissingWitness),
        );
        let reads = ReadValues::from(BTreeMap::from([
            (
                String::from("all_addrs"),
                ReadEntry::Single(Observed::Known(AbiValue::Array(all_addrs))),
            ),
            (
                String::from("allowed_addrs"),
                ReadEntry::Single(Observed::Known(AbiValue::Array(allowed_addrs))),
            ),
            (String::from("keyed_u"), ReadEntry::Keyed(keyed_u)),
            (String::from("partial_u"), ReadEntry::Keyed(partial_u)),
        ]));
        let probe_u: Vec<RecipeValue> = (0..24_u64).map(|i| uint(100 + i)).collect();
        let probe_s: Vec<RecipeValue> = (0..24_u64)
            .map(|i| RecipeValue::Text(format!("sym_{i:02}")))
            .collect();
        let allowed_s: Vec<RecipeValue> = (8..32_u64)
            .map(|i| RecipeValue::Text(format!("sym_{i:02}")))
            .collect();
        let mut map_vals = BTreeMap::new();
        for i in 0..24_u64 {
            map_vals.insert(MapKey::Text(format!("m{i:02}")), uint(100 + i * 2));
        }
        let pairs: Vec<RecipeValue> = (0..20_u64)
            .map(|i| {
                RecipeValue::Tuple(vec![
                    (Some(String::from("a")), uint(i)),
                    (Some(String::from("b")), uint(i + 1)),
                ])
            })
            .collect();
        let vars = BTreeMap::from([
            (String::from("probe_u"), RecipeValue::List(probe_u)),
            (String::from("probe_s"), RecipeValue::List(probe_s)),
            (String::from("allowed_s"), RecipeValue::List(allowed_s)),
            (String::from("map_vals"), RecipeValue::Map(map_vals)),
            (String::from("pairs"), RecipeValue::List(pairs)),
        ]);
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_reads(&reads)
            .with_vars(&vars);
        let run = |expr: &str| eval(&checked(expr, &env).expect(expr), &scope);

        // Exercises AbiArray(Address), KeyedReadValues(Uint), RecipeMapValues(Uint),
        // RecipeList(Text), and unsupported Tuple list fallback across >=12 elements.
        assert_eq!(
            run("len([for a in read.all_addrs : a if contains(read.allowed_addrs, a)])"),
            Ok(uint(12))
        );
        assert_eq!(
            run("len([for u in vars.probe_u : u if contains(values(read.keyed_u), u)])"),
            Ok(uint(12))
        );
        assert_eq!(
            run("len([for u in vars.probe_u : u if contains(values(vars.map_vals), u)])"),
            Ok(uint(12))
        );
        assert_eq!(
            run("len([for s in vars.probe_s : s if contains(vars.allowed_s, s)])"),
            Ok(uint(16))
        );
        assert_eq!(
            run("len([for p in vars.pairs : p if contains(vars.pairs, p)])"),
            Ok(uint(20))
        );
        // Unavailable keyed read still fails closed with E6001 even inside contains(values(...)).
        assert!(matches!(
            run("len([for u in vars.probe_u : u if contains(values(read.partial_u), u)])"),
            Err(RecipeError::Unavailable { .. })
        ));
        // Streaming len([for ...]) still evaluates kept body expressions and skips filtered ones.
        assert_eq!(
            run("len([for i in range(10) : 1 / (i - 5) if i < 3])"),
            Err(RecipeError::Negative { op: "-" })
        );
        assert_eq!(
            run("len([for i in range(10) : 1 / (i - 5) if i > 5])"),
            Ok(uint(4))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies static-tuple template encoding parity, overflow fallback, and error precedence"
    )]
    fn static_tuple_call_template_matches_encode_call_and_preserves_error_order() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(0x22),
            parent_hash: B256::repeat_byte(0x21),
            state_root: B256::repeat_byte(0x23),
            timestamp: 1_700_000_000,
        };
        let abi_json = r#"[{
          "type": "function",
          "name": "exactInputSingle",
          "stateMutability": "payable",
          "inputs": [{
            "name": "params",
            "type": "tuple",
            "components": [
              {"name": "tokenIn", "type": "address"},
              {"name": "tokenOut", "type": "address"},
              {"name": "fee", "type": "uint24"},
              {"name": "recipient", "type": "address"},
              {"name": "deadline", "type": "uint256"},
              {"name": "amountIn", "type": "uint256"}
            ]
          }],
          "outputs": [{"name": "amountOut", "type": "uint256"}]
        }]"#;
        let abi: alloy_json_abi::JsonAbi = serde_json::from_str(abi_json).expect("abi");
        let ns = crate::recipe::Namespace::from_abi(&abi);
        let abi_fn =
            AbiFunction::from_function(abi.functions().next().expect("fn")).expect("shape");

        let mut env = create();
        env.namespaces.insert(String::from("router"), ns);
        env.vars.insert(
            String::from("amounts"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.vars.insert(
            String::from("fees"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );

        let amounts: Vec<RecipeValue> = (0..16_u64).map(|i| uint(1_000 + i * 7)).collect();
        let mut fees: Vec<RecipeValue> = (0..16_u64).map(|_| uint(3000)).collect();
        if let Some(slot) = fees.get_mut(5) {
            // Overflows uint24 (> 2^24 - 1) on iteration 5 AFTER template was cached on iteration 0.
            *slot = uint(20_000_000);
        }
        let vars = BTreeMap::from([
            (String::from("amounts"), RecipeValue::List(amounts)),
            (String::from("fees"), RecipeValue::List(fees)),
        ]);
        let attrs = BTreeMap::from([(
            String::from("asset"),
            RecipeValue::Asset(AssetId::erc20(Chain::Base, TOKEN)),
        )]);
        let contracts = BTreeMap::from([(String::from("token"), TOKEN)]);
        let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
            .with_attrs(&attrs)
            .with_contracts(&contracts)
            .with_vars(&vars);
        let run = |expr: &str| eval(&checked(expr, &env).expect(expr), &scope);

        // Named & reordered fields inside a comprehension match encode_call byte-for-byte.
        let got = run(
            "[for i in range(16) : router::exactInputSingle({ amountIn = vars.amounts[i], deadline = snapshot.timestamp, recipient = self.account, fee = 3000, tokenOut = contract.token, tokenIn = self.asset })]",
        )
        .expect("reordered named tuple loop");
        let RecipeValue::List(calls) = got else {
            return;
        };
        assert_eq!(calls.len(), 16);
        for (i, call) in calls.iter().enumerate() {
            let expected = encode_call(
                abi_fn.selector,
                &[AbiValue::Tuple(vec![
                    (Some(String::from("tokenIn")), AbiValue::Address(TOKEN)),
                    (Some(String::from("tokenOut")), AbiValue::Address(TOKEN)),
                    (
                        Some(String::from("fee")),
                        AbiValue::Uint(U256::from(3000), 256),
                    ),
                    (Some(String::from("recipient")), AbiValue::Address(HOLDER)),
                    (
                        Some(String::from("deadline")),
                        AbiValue::Uint(U256::from(block.timestamp), 256),
                    ),
                    (
                        Some(String::from("amountIn")),
                        AbiValue::Uint(
                            U256::from(1_000_u64 + (u64::try_from(i).unwrap_or(0) * 7)),
                            256,
                        ),
                    ),
                ])],
                &abi_fn.inputs,
            )
            .expect("encode_call");
            assert_eq!(*call, RecipeValue::Call(expected));
        }

        // Dynamic field ABI overflow on iteration 5 (after template cache warmed) fails cleanly.
        assert!(matches!(
            run(
                "[for i in range(16) : router::exactInputSingle({ tokenIn = self.asset, tokenOut = contract.token, fee = vars.fees[i], recipient = self.account, deadline = snapshot.timestamp, amountIn = vars.amounts[i] })]"
            ),
            Err(RecipeError::Abi(_))
        ));

        // Dynamic field runtime error on iteration 3 propagates cleanly.
        assert_eq!(
            run(
                "[for i in range(16) : router::exactInputSingle({ tokenIn = self.asset, tokenOut = contract.token, fee = 3000, recipient = self.account, deadline = snapshot.timestamp, amountIn = 100 / (3 - i) })]"
            ),
            Err(RecipeError::DivisionByZero)
        );
    }
}
