//! Core recipe builtins (design §3.4 builtin table): each builtin's type rule and evaluation,
//! dispatched by a `match` on [`BuiltinId`].
//!
//! The kernel-backed builtins (`weights_to_amounts`, `weights_observed`, `week_floor`,
//! `ve_extension_weeks`, `ve_end_for_weeks`, `term_weeks`) land in PR-50; until then they are
//! [`RESERVED_BUILTINS`], refused with `E1212`. `erc721_minted` is a receipt expression allowed
//! only inside a `binds` block (`E4102` elsewhere). Numeric builtins call `hpm-kernel`.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{AssetId, Bps, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::Reversibility;
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u256};
use smallvec::SmallVec;

use super::eval::{MapKey, RecipeError, RecipeValue, Scope};
use super::{
    Literal, MAX_COLLECTION, Node, Provenance, RecipeType, TypedExpr, coerce, error, map_key,
};

/// A core recipe builtin.
#[expect(clippy::exhaustive_enums, reason = "closed core builtin set (§3.4)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BuiltinId {
    /// `min(uint, uint) -> uint`.
    Min,
    /// `max(uint, uint) -> uint`.
    Max,
    /// `mul_div(a, b, d) -> uint`: `⌊a·b/d⌋` with an exact 512-bit product.
    MulDiv,
    /// `mul_div_up(a, b, d) -> uint`: `⌈a·b/d⌉`.
    MulDivUp,
    /// `apply_bps(uint, bps) -> uint`: `⌊x·bps/10000⌋`.
    ApplyBps,
    /// `sum(list<uint>) -> uint`.
    Sum,
    /// `len(list or map) -> uint`.
    Len,
    /// `keys(map) -> list` in ascending key order; `keys(list)` is its indexes.
    Keys,
    /// `values(map) -> list` in ascending key order; `values(list)` is the list.
    Values,
    /// `contains(list, value)` or `contains(map, key) -> bool`.
    Contains,
    /// `range(n) -> list<uint>`: `0..n`, at most 256.
    Range,
    /// `zero_address() -> address`.
    ZeroAddress,
    /// `bytes32_zero() -> bytes32`.
    Bytes32Zero,
    /// `max_uint256() -> uint`.
    MaxUint256,
    /// `bytes(string hex) -> bytes`; `bytes("")` is empty.
    Bytes,
    /// `merge(list<map>) -> map`; a key in two maps is an error.
    Merge,
    /// `flatten(list<list>) -> list`.
    Flatten,
    /// `concat(list, list) -> list`.
    Concat,
    /// `get(map, key, default)`: the value, or `default` when the key is absent.
    Get,
    /// `join_key(a, b) -> string`: the canonical texts of `a` and `b` joined by `/`.
    JoinKey,
    /// `sort_by(list<tuple>, "field") -> list`: stable, ascending by an address or uint field.
    SortBy,
    /// `same_set(list<address>, list<address>) -> bool`.
    SameSet,
    /// `uint(string) -> uint`: canonical decimal text only.
    Uint,
    /// `min_out(uint) -> uint`: `⌊x·(10000 − slippage)/10000⌋` under the scoped mandate.
    MinOut,
    /// `max_in(uint) -> uint`: `⌈x·(10000 + slippage)/10000⌉` under the scoped mandate.
    MaxIn,
    /// `native_if(bool, address) -> asset`: the native asset when true, else the ERC-20.
    NativeIf,
    /// `reversible()`.
    Reversible,
    /// `permanent()`.
    Permanent,
    /// `locked_until(unix)`.
    LockedUntil,
    /// `queued_exit(seconds)`.
    QueuedExit,
}

/// Builtins of the design's table that later PRs implement; a recipe naming one is `E1212`.
pub const RESERVED_BUILTINS: [&str; 6] = [
    "term_weeks",
    "weights_to_amounts",
    "weights_observed",
    "week_floor",
    "ve_extension_weeks",
    "ve_end_for_weeks",
];

impl BuiltinId {
    /// Every core builtin.
    pub const ALL: [Self; 30] = [
        Self::Min,
        Self::Max,
        Self::MulDiv,
        Self::MulDivUp,
        Self::ApplyBps,
        Self::Sum,
        Self::Len,
        Self::Keys,
        Self::Values,
        Self::Contains,
        Self::Range,
        Self::ZeroAddress,
        Self::Bytes32Zero,
        Self::MaxUint256,
        Self::Bytes,
        Self::Merge,
        Self::Flatten,
        Self::Concat,
        Self::Get,
        Self::JoinKey,
        Self::SortBy,
        Self::SameSet,
        Self::Uint,
        Self::MinOut,
        Self::MaxIn,
        Self::NativeIf,
        Self::Reversible,
        Self::Permanent,
        Self::LockedUntil,
        Self::QueuedExit,
    ];

    /// The name a recipe calls it by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Max => "max",
            Self::MulDiv => "mul_div",
            Self::MulDivUp => "mul_div_up",
            Self::ApplyBps => "apply_bps",
            Self::Sum => "sum",
            Self::Len => "len",
            Self::Keys => "keys",
            Self::Values => "values",
            Self::Contains => "contains",
            Self::Range => "range",
            Self::ZeroAddress => "zero_address",
            Self::Bytes32Zero => "bytes32_zero",
            Self::MaxUint256 => "max_uint256",
            Self::Bytes => "bytes",
            Self::Merge => "merge",
            Self::Flatten => "flatten",
            Self::Concat => "concat",
            Self::Get => "get",
            Self::JoinKey => "join_key",
            Self::SortBy => "sort_by",
            Self::SameSet => "same_set",
            Self::Uint => "uint",
            Self::MinOut => "min_out",
            Self::MaxIn => "max_in",
            Self::NativeIf => "native_if",
            Self::Reversible => "reversible",
            Self::Permanent => "permanent",
            Self::LockedUntil => "locked_until",
            Self::QueuedExit => "queued_exit",
        }
    }

    /// The builtin a recipe name calls.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "min" => Some(Self::Min),
            "max" => Some(Self::Max),
            "mul_div" => Some(Self::MulDiv),
            "mul_div_up" => Some(Self::MulDivUp),
            "apply_bps" => Some(Self::ApplyBps),
            "sum" => Some(Self::Sum),
            "len" => Some(Self::Len),
            "keys" => Some(Self::Keys),
            "values" => Some(Self::Values),
            "contains" => Some(Self::Contains),
            "range" => Some(Self::Range),
            "zero_address" => Some(Self::ZeroAddress),
            "bytes32_zero" => Some(Self::Bytes32Zero),
            "max_uint256" => Some(Self::MaxUint256),
            "bytes" => Some(Self::Bytes),
            "merge" => Some(Self::Merge),
            "flatten" => Some(Self::Flatten),
            "concat" => Some(Self::Concat),
            "get" => Some(Self::Get),
            "join_key" => Some(Self::JoinKey),
            "sort_by" => Some(Self::SortBy),
            "same_set" => Some(Self::SameSet),
            "uint" => Some(Self::Uint),
            "min_out" => Some(Self::MinOut),
            "max_in" => Some(Self::MaxIn),
            "native_if" => Some(Self::NativeIf),
            "reversible" => Some(Self::Reversible),
            "permanent" => Some(Self::Permanent),
            "locked_until" => Some(Self::LockedUntil),
            "queued_exit" => Some(Self::QueuedExit),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Type rules
// ---------------------------------------------------------------------------------------------

/// Types a call of `id`, coercing its arguments to the builtin's parameters.
pub(super) fn check(
    id: BuiltinId,
    args: Vec<TypedExpr>,
    span: SourceSpan,
) -> Result<TypedExpr, Diagnostic> {
    let call = BuiltinCall { id, span };
    let (args, ty) = match id {
        BuiltinId::Min | BuiltinId::Max => call.min_max(args)?,
        BuiltinId::MulDiv | BuiltinId::MulDivUp => call.mul_div(args)?,
        BuiltinId::ApplyBps => call.apply_bps(args)?,
        BuiltinId::MinOut | BuiltinId::MaxIn => call.slippage_scale(args)?,
        BuiltinId::Range => (call.uints::<1>(args)?, list_of(RecipeType::Uint)),
        BuiltinId::LockedUntil | BuiltinId::QueuedExit => {
            (call.uints::<1>(args)?, RecipeType::Reversibility)
        }
        BuiltinId::ZeroAddress => (call.none(args)?, RecipeType::Address(Provenance::Zero)),
        BuiltinId::Bytes32Zero => (call.none(args)?, RecipeType::FixedBytes(32)),
        BuiltinId::MaxUint256 => (call.none(args)?, RecipeType::Uint),
        BuiltinId::Reversible | BuiltinId::Permanent => {
            (call.none(args)?, RecipeType::Reversibility)
        }
        BuiltinId::Sum => call.sum(args)?,
        BuiltinId::Len => call.len(args)?,
        BuiltinId::Keys | BuiltinId::Values => call.keys_values(args)?,
        BuiltinId::Contains => call.contains(args)?,
        BuiltinId::Bytes => call.bytes(args)?,
        BuiltinId::Uint => (call.typed(args, [RecipeType::Text])?, RecipeType::Uint),
        BuiltinId::Merge => call.merge(args)?,
        BuiltinId::Flatten => call.flatten(args)?,
        BuiltinId::Concat => call.concat(args)?,
        BuiltinId::Get => call.get(args)?,
        BuiltinId::JoinKey => call.join_key(args)?,
        BuiltinId::SortBy => call.sort_by(args)?,
        BuiltinId::SameSet => (
            call.typed(
                args,
                [
                    list_of(RecipeType::address()),
                    list_of(RecipeType::address()),
                ],
            )?,
            RecipeType::Bool,
        ),
        BuiltinId::NativeIf => call.native_if(args)?,
    };
    Ok(TypedExpr {
        ty,
        span,
        node: Node::Builtin { id, args },
    })
}

fn list_of(item: RecipeType) -> RecipeType {
    RecipeType::List(Box::new(item))
}

type Typed = (Vec<TypedExpr>, RecipeType);

/// One builtin call being typed.
#[derive(Clone, Copy, Debug)]
struct BuiltinCall {
    id: BuiltinId,
    span: SourceSpan,
}

impl BuiltinCall {
    fn arity<const N: usize>(self, args: Vec<TypedExpr>) -> Result<[TypedExpr; N], Diagnostic> {
        let found = args.len();
        args.try_into().map_err(|_| {
            error(
                DiagCode::E3101,
                self.span,
                format!("`{}` takes {N} argument(s), found {found}", self.id.name()),
            )
        })
    }

    fn mismatch(self, arg: &TypedExpr, expected: &str) -> Diagnostic {
        error(
            DiagCode::E3101,
            arg.span,
            format!(
                "`{}` expects {expected}, found `{}`",
                self.id.name(),
                arg.ty
            ),
        )
    }

    fn none(self, args: Vec<TypedExpr>) -> Result<Vec<TypedExpr>, Diagnostic> {
        let [] = self.arity::<0>(args)?;
        Ok(Vec::new())
    }

    fn typed<const N: usize>(
        self,
        args: Vec<TypedExpr>,
        params: [RecipeType; N],
    ) -> Result<Vec<TypedExpr>, Diagnostic> {
        self.arity::<N>(args)?
            .into_iter()
            .zip(params)
            .map(|(arg, param)| coerce(arg, &param, DiagCode::E3101))
            .collect()
    }

    fn uints<const N: usize>(self, args: Vec<TypedExpr>) -> Result<Vec<TypedExpr>, Diagnostic> {
        self.typed(args, [const { RecipeType::Uint }; N])
    }

    fn min_max(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [left, right] = self.arity::<2>(args)?;
        let want = if left.ty == RecipeType::Quantity || right.ty == RecipeType::Quantity {
            RecipeType::Quantity
        } else {
            RecipeType::Uint
        };
        let left = coerce(left, &want, DiagCode::E3101)?;
        let right = coerce(right, &want, DiagCode::E3101)?;
        Ok((vec![left, right], want))
    }

    fn mul_div(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [value, num, den] = self.arity::<3>(args)?;
        let out_ty = match value.ty {
            RecipeType::Quantity => RecipeType::Quantity,
            RecipeType::Uint => RecipeType::Uint,
            _ => return Err(self.mismatch(&value, "a uint or quantity")),
        };
        let num = coerce(num, &RecipeType::Uint, DiagCode::E3101)?;
        let den = coerce(den, &RecipeType::Uint, DiagCode::E3101)?;
        Ok((vec![value, num, den], out_ty))
    }

    fn slippage_scale(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [value] = self.arity::<1>(args)?;
        let out_ty = match value.ty {
            RecipeType::Quantity => RecipeType::Quantity,
            RecipeType::Uint => RecipeType::Uint,
            _ => return Err(self.mismatch(&value, "a uint or quantity")),
        };
        Ok((vec![value], out_ty))
    }

    fn apply_bps(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [value, bps] = self.arity::<2>(args)?;
        let out_ty = match value.ty {
            RecipeType::Quantity => RecipeType::Quantity,
            RecipeType::Uint => RecipeType::Uint,
            _ => return Err(self.mismatch(&value, "a uint or quantity")),
        };
        let bps = coerce(bps, &RecipeType::Bps, DiagCode::E3101)?;
        if let Node::Literal(Literal::Uint(number)) = &bps.node
            && *number > U256::from(BPS_DENOMINATOR)
        {
            return Err(self.mismatch(&bps, "basis points in 0..=10000"));
        }
        Ok((vec![value, bps], out_ty))
    }

    /// The asset keeps the origin of the token address it is built from.
    fn native_if(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let args = self.typed(args, [RecipeType::Bool, RecipeType::address()])?;
        let provenance = match args.get(1).map(|token| &token.ty) {
            Some(RecipeType::Address(provenance)) => *provenance,
            _ => Provenance::Literal,
        };
        Ok((args, RecipeType::Asset(provenance)))
    }

    fn sum(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [list] = self.arity::<1>(args)?;
        let (want, out_ty) = match list.ty.item() {
            Some(RecipeType::Quantity) => (list_of(RecipeType::Quantity), RecipeType::Quantity),
            _ => (list_of(RecipeType::Uint), RecipeType::Uint),
        };
        Ok((vec![coerce(list, &want, DiagCode::E3101)?], out_ty))
    }

    fn len(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [collection] = self.arity::<1>(args)?;
        if !matches!(collection.ty, RecipeType::List(_) | RecipeType::Map(..)) {
            return Err(self.mismatch(&collection, "a list or a map"));
        }
        Ok((vec![collection], RecipeType::Uint))
    }

    fn keys_values(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [collection] = self.arity::<1>(args)?;
        let item = if self.id == BuiltinId::Keys {
            collection.ty.key()
        } else {
            collection.ty.item()
        }
        .ok_or_else(|| self.mismatch(&collection, "a list or a map"))?;
        Ok((vec![collection], list_of(item)))
    }

    fn contains(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [collection, needle] = self.arity::<2>(args)?;
        let needle = match &collection.ty {
            RecipeType::List(item) => {
                let needle = coerce(needle, item, DiagCode::E3101)?;
                // Elements are compared field by field in order, so a tuple needle must have
                // the elements' layout, not just their field names.
                if item.unify(&needle.ty).is_none() {
                    return Err(self.mismatch(
                        &needle,
                        &format!("an element laid out as `{item}` (same fields, same order)"),
                    ));
                }
                needle
            }
            RecipeType::Map(key, _) => map_key(needle, key)?,
            _ => return Err(self.mismatch(&collection, "a list or a map")),
        };
        Ok((vec![collection, needle], RecipeType::Bool))
    }

    fn bytes(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [text] = self.arity::<1>(args)?;
        let text = coerce(text, &RecipeType::Text, DiagCode::E3101)?;
        if let Node::Literal(Literal::Text(hex)) = &text.node
            && decode_hex(hex).is_none()
        {
            return Err(self.mismatch(&text, "hex text"));
        }
        Ok((vec![text], RecipeType::Bytes))
    }

    fn merge(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [maps] = self.arity::<1>(args)?;
        let ty = match (&maps.ty, maps.ty.item()) {
            (RecipeType::List(_), Some(map @ RecipeType::Map(..))) => map,
            (RecipeType::List(_), Some(RecipeType::Nothing)) => {
                RecipeType::Map(Box::new(RecipeType::Nothing), Box::new(RecipeType::Nothing))
            }
            _ => return Err(self.mismatch(&maps, "a list of maps")),
        };
        Ok((vec![maps], ty))
    }

    fn flatten(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [lists] = self.arity::<1>(args)?;
        let ty = match (&lists.ty, lists.ty.item()) {
            (RecipeType::List(_), Some(inner @ RecipeType::List(_))) => inner,
            (RecipeType::List(_), Some(RecipeType::Nothing)) => list_of(RecipeType::Nothing),
            _ => return Err(self.mismatch(&lists, "a list of lists")),
        };
        Ok((vec![lists], ty))
    }

    fn concat(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [left, right] = self.arity::<2>(args)?;
        let ty = match (&left.ty, &right.ty) {
            (RecipeType::List(_), RecipeType::List(_)) => left
                .ty
                .unify(&right.ty)
                .ok_or_else(|| self.mismatch(&right, &format!("a list like `{}`", left.ty)))?,
            (RecipeType::List(_), _) => return Err(self.mismatch(&right, "a list")),
            _ => return Err(self.mismatch(&left, "a list")),
        };
        Ok((vec![left, right], ty))
    }

    fn get(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [map, key, default] = self.arity::<3>(args)?;
        let RecipeType::Map(key_ty, value) = &map.ty else {
            return Err(self.mismatch(&map, "a map"));
        };
        let key = map_key(key, key_ty)?;
        let default = coerce(default, value, DiagCode::E3101)?;
        let ty = value
            .unify(&default.ty)
            .ok_or_else(|| self.mismatch(&default, &format!("a `{value}` default")))?;
        Ok((vec![map, key, default], ty))
    }

    fn join_key(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let parts = self.arity::<2>(args)?;
        for part in &parts {
            let canonical = matches!(
                part.ty,
                RecipeType::Text | RecipeType::Address(_) | RecipeType::Uint | RecipeType::Quantity
            );
            if !canonical {
                return Err(self.mismatch(part, "a string, an address or a uint"));
            }
        }
        Ok((parts.into(), RecipeType::Text))
    }

    fn sort_by(self, args: Vec<TypedExpr>) -> Result<Typed, Diagnostic> {
        let [list, field] = self.arity::<2>(args)?;
        let Node::Literal(Literal::Text(name)) = &field.node else {
            return Err(self.mismatch(&field, "a field name as a string literal"));
        };
        let RecipeType::List(item) = &list.ty else {
            return Err(self.mismatch(&list, "a list of tuples"));
        };
        let ty = list_of(
            list.ty
                .item()
                .ok_or_else(|| self.mismatch(&list, "a list of tuples"))?,
        );
        let key = match &**item {
            RecipeType::Tuple(fields) => fields
                .iter()
                .find(|(field, _)| field.as_deref() == Some(name.as_str()))
                .map(|(_, ty)| ty),
            RecipeType::Nothing => Some(&RecipeType::Uint),
            _ => return Err(self.mismatch(&list, "a list of tuples")),
        };
        match key {
            Some(
                RecipeType::Address(_) | RecipeType::Uint | RecipeType::Quantity | RecipeType::Bps,
            ) => {}
            Some(other) => {
                return Err(
                    self.mismatch(&field, &format!("an address or uint field, not `{other}`"))
                );
            }
            None => {
                return Err(error(
                    DiagCode::E3100,
                    field.span,
                    format!("`{}` has no field `{name}`", list.ty),
                ));
            }
        }
        Ok((vec![list, field], ty))
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------------------------

/// Evaluates `id` on its evaluated arguments: one arm per builtin, so a builtin added to
/// [`BuiltinId`] does not compile until it is evaluated here.
pub(super) fn apply(
    id: BuiltinId,
    args: Vec<RecipeValue>,
    scope: &Scope<'_>,
) -> Result<RecipeValue, RecipeError> {
    let mut args = Args {
        name: id.name(),
        args: args.into_iter(),
    };
    let name = args.name;
    let uint = RecipeValue::Uint;
    match id {
        BuiltinId::Min => Ok(uint(args.uint()?.min(args.uint()?))),
        BuiltinId::Max => Ok(uint(args.uint()?.max(args.uint()?))),
        BuiltinId::MulDiv => {
            let [a, b, d] = args.uints()?;
            mul_div_u256(name, a, b, d, Rounding::Down).map(uint)
        }
        BuiltinId::MulDivUp => {
            let [a, b, d] = args.uints()?;
            mul_div_u256(name, a, b, d, Rounding::Up).map(uint)
        }
        BuiltinId::ApplyBps => apply_bps_u256(name, args.uint()?, args.uint()?).map(uint),
        BuiltinId::MinOut => min_out_u256(name, args.uint()?, scope.max_slippage_bps()).map(uint),
        BuiltinId::MaxIn => max_in_u256(name, args.uint()?, scope.max_slippage_bps()).map(uint),
        BuiltinId::Sum => sum(name, args.list()?).map(uint),
        BuiltinId::Uint => super::decimal(&args.text()?)
            .map(uint)
            .ok_or_else(|| RecipeError::invalid(name, "not canonical decimal text")),
        BuiltinId::Len => Ok(uint(U256::from(args.collection_len()?))),
        BuiltinId::Keys => keys(args.next()?),
        BuiltinId::Values => values(args.next()?),
        BuiltinId::Contains => contains(args.next()?, &args.next()?).map(RecipeValue::Bool),
        BuiltinId::Range => range(args.uint()?),
        BuiltinId::Merge => merge(args.list()?),
        BuiltinId::Flatten => flatten(args.list()?),
        BuiltinId::Concat => {
            let mut left = args.list()?;
            left.extend(args.list()?);
            Ok(RecipeValue::List(left))
        }
        BuiltinId::Get => {
            let mut map = args.map()?;
            let key = MapKey::from_value(args.next()?)?;
            let default = args.next()?;
            Ok(map.remove(&key).unwrap_or(default))
        }
        BuiltinId::SortBy => {
            let list = args.list()?;
            sort_by(list, &args.text()?)
        }
        BuiltinId::SameSet => {
            let left = args.list()?;
            let right = args.list()?;
            Ok(RecipeValue::Bool(same_address_set(left, right)?))
        }
        BuiltinId::ZeroAddress => Ok(RecipeValue::Address(Address::ZERO)),
        BuiltinId::Bytes32Zero => Ok(RecipeValue::FixedBytes(B256::ZERO, 32)),
        BuiltinId::MaxUint256 => Ok(uint(U256::MAX)),
        BuiltinId::Bytes => decode_hex(&args.text()?)
            .map(RecipeValue::Bytes)
            .ok_or_else(|| RecipeError::invalid(name, "not hex text")),
        BuiltinId::JoinKey => {
            let left = args.next()?;
            let right = args.next()?;
            join_key(left, &right)
        }
        BuiltinId::NativeIf => {
            let native = args.bool()?;
            let token = args.address()?;
            let chain = scope.chain();
            Ok(RecipeValue::Asset(if native {
                AssetId::native(chain)
            } else {
                AssetId::erc20(chain, token)
            }))
        }
        BuiltinId::Reversible => Ok(RecipeValue::Reversibility(Reversibility::Reversible)),
        BuiltinId::Permanent => Ok(RecipeValue::Reversibility(Reversibility::Permanent)),
        BuiltinId::LockedUntil => Ok(RecipeValue::Reversibility(Reversibility::LockedUntil(
            args.u64()?,
        ))),
        BuiltinId::QueuedExit => Ok(RecipeValue::Reversibility(Reversibility::QueuedExit {
            delay_secs: args.u64()?,
        })),
    }
}

/// Elements a call of `id` produced, for the evaluation's work budget
/// ([`MAX_WORK`](super::MAX_WORK)): the length of what `range`, `flatten`, `concat` and `merge`
/// build, and nothing for the builtins that return a scalar or an argument's own elements.
pub(super) fn produced(id: BuiltinId, value: &RecipeValue) -> usize {
    let builds = match id {
        BuiltinId::Range | BuiltinId::Flatten | BuiltinId::Concat | BuiltinId::Merge => true,
        BuiltinId::Min
        | BuiltinId::Max
        | BuiltinId::MulDiv
        | BuiltinId::MulDivUp
        | BuiltinId::ApplyBps
        | BuiltinId::Sum
        | BuiltinId::Len
        | BuiltinId::Keys
        | BuiltinId::Values
        | BuiltinId::Contains
        | BuiltinId::ZeroAddress
        | BuiltinId::Bytes32Zero
        | BuiltinId::MaxUint256
        | BuiltinId::Bytes
        | BuiltinId::Get
        | BuiltinId::JoinKey
        | BuiltinId::SortBy
        | BuiltinId::SameSet
        | BuiltinId::Uint
        | BuiltinId::MinOut
        | BuiltinId::MaxIn
        | BuiltinId::NativeIf
        | BuiltinId::Reversible
        | BuiltinId::Permanent
        | BuiltinId::LockedUntil
        | BuiltinId::QueuedExit => false,
    };
    match value {
        RecipeValue::List(items) if builds => items.len(),
        RecipeValue::Map(entries) if builds => entries.len(),
        _ => 0,
    }
}

/// Evaluated arguments, taken in order.
struct Args {
    name: &'static str,
    args: std::vec::IntoIter<RecipeValue>,
}

impl Args {
    fn next(&mut self) -> Result<RecipeValue, RecipeError> {
        self.args.next().ok_or(RecipeError::Kind {
            expected: "another argument",
        })
    }

    fn uint(&mut self) -> Result<U256, RecipeError> {
        match self.next()? {
            RecipeValue::Uint(value) => Ok(value),
            _ => Err(RecipeError::Kind { expected: "a uint" }),
        }
    }

    fn uints(&mut self) -> Result<[U256; 3], RecipeError> {
        Ok([self.uint()?, self.uint()?, self.uint()?])
    }

    fn u64(&mut self) -> Result<u64, RecipeError> {
        u64::try_from(self.uint()?).map_err(|_| RecipeError::Overflow { op: self.name })
    }

    fn bool(&mut self) -> Result<bool, RecipeError> {
        match self.next()? {
            RecipeValue::Bool(value) => Ok(value),
            _ => Err(RecipeError::Kind { expected: "a bool" }),
        }
    }

    fn address(&mut self) -> Result<Address, RecipeError> {
        match self.next()? {
            RecipeValue::Address(value) => Ok(value),
            _ => Err(RecipeError::Kind {
                expected: "an address",
            }),
        }
    }

    fn text(&mut self) -> Result<String, RecipeError> {
        match self.next()? {
            RecipeValue::Text(value) => Ok(value),
            _ => Err(RecipeError::Kind {
                expected: "a string",
            }),
        }
    }

    fn list(&mut self) -> Result<Vec<RecipeValue>, RecipeError> {
        match self.next()? {
            RecipeValue::List(items) => Ok(items),
            _ => Err(RecipeError::Kind { expected: "a list" }),
        }
    }

    fn map(&mut self) -> Result<BTreeMap<MapKey, RecipeValue>, RecipeError> {
        match self.next()? {
            RecipeValue::Map(entries) => Ok(entries),
            _ => Err(RecipeError::Kind { expected: "a map" }),
        }
    }

    fn collection_len(&mut self) -> Result<usize, RecipeError> {
        match self.next()? {
            RecipeValue::List(items) => Ok(items.len()),
            RecipeValue::Map(entries) => Ok(entries.len()),
            _ => Err(RecipeError::Kind {
                expected: "a list or a map",
            }),
        }
    }
}

const BPS_DENOM_U64: u64 = 10_000;
const BPS_DENOM_U128: u128 = 10_000;
const _: () = assert!(
    BPS_DENOMINATOR == 10_000,
    "BPS_DENOMINATOR must remain 10_000"
);

#[inline]
fn u256_as_u128(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128::from(l0) | (u128::from(l1) << 64))
    } else {
        None
    }
}

#[inline]
fn low_u64(v: u128) -> u64 {
    u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0)
}

#[inline]
fn high_u64(v: u128) -> u64 {
    u64::try_from(v >> 64).unwrap_or(0)
}

#[inline]
fn mul_add_carry(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = u128::from(a)
        .wrapping_mul(u128::from(b))
        .wrapping_add(u128::from(acc))
        .wrapping_add(u128::from(carry));
    (low_u64(sum), high_u64(sum))
}

#[inline]
fn mul_u256_by_u64(a: [u64; 4], b: u64) -> ([u64; 4], u64) {
    let [a0, a1, a2, a3] = a;
    let (p0, c0) = mul_add_carry(0, a0, b, 0);
    let (p1, c1) = mul_add_carry(0, a1, b, c0);
    let (p2, c2) = mul_add_carry(0, a2, b, c1);
    let (p3, c3) = mul_add_carry(0, a3, b, c2);
    ([p0, p1, p2, p3], c3)
}

#[inline]
fn mul_u256_wide(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    let [a0, a1, a2, a3] = a;
    let [b0, b1, b2, b3] = b;
    let (p0, c0) = mul_add_carry(0, a0, b0, 0);
    let (p1, c1) = mul_add_carry(0, a1, b0, c0);
    if (a2 | a3 | b2 | b3) == 0 {
        let (p1, c0) = mul_add_carry(p1, a0, b1, 0);
        let (p2, p3) = mul_add_carry(c1, a1, b1, c0);
        return [p0, p1, p2, p3, 0, 0, 0, 0];
    }
    let (p2, c2) = mul_add_carry(0, a2, b0, c1);
    let (p3, p4) = mul_add_carry(0, a3, b0, c2);

    let (p1, c0) = mul_add_carry(p1, a0, b1, 0);
    let (p2, c1) = mul_add_carry(p2, a1, b1, c0);
    let (p3, c2) = mul_add_carry(p3, a2, b1, c1);
    let (p4, p5) = mul_add_carry(p4, a3, b1, c2);

    let (p2, c0) = mul_add_carry(p2, a0, b2, 0);
    let (p3, c1) = mul_add_carry(p3, a1, b2, c0);
    let (p4, c2) = mul_add_carry(p4, a2, b2, c1);
    let (p5, p6) = mul_add_carry(p5, a3, b2, c2);

    if (a3 | b3) == 0 {
        return [p0, p1, p2, p3, p4, p5, p6, 0];
    }
    let (p3, c0) = mul_add_carry(p3, a0, b3, 0);
    let (p4, c1) = mul_add_carry(p4, a1, b3, c0);
    let (p5, c2) = mul_add_carry(p5, a2, b3, c1);
    let (p6, p7) = mul_add_carry(p6, a3, b3, c2);
    [p0, p1, p2, p3, p4, p5, p6, p7]
}

#[inline]
fn mul_div_pow2(
    name: &'static str,
    lhs: U256,
    rhs: U256,
    denom: U256,
    rounding: Rounding,
) -> Result<U256, RecipeError> {
    let shift = denom.trailing_zeros();
    if shift == 0 {
        return lhs
            .checked_mul(rhs)
            .ok_or(RecipeError::Overflow { op: name });
    }
    if let (Some(lhs128), Some(rhs128)) = (u256_as_u128(lhs), u256_as_u128(rhs))
        && let Some(prod) = lhs128.checked_mul(rhs128)
    {
        if shift >= 128 {
            return Ok(if matches!(rounding, Rounding::Up) {
                U256::from(1_u64)
            } else {
                U256::ZERO
            });
        }
        let quot = prod >> shift;
        let mask = (1_u128 << shift).wrapping_sub(1);
        let res = if matches!(rounding, Rounding::Up) && (prod & mask) != 0 {
            quot.saturating_add(1)
        } else {
            quot
        };
        return Ok(U256::from(res));
    }
    if let Some(prod) = lhs.checked_mul(rhs) {
        let quot = prod.wrapping_shr(shift);
        let mask = denom.wrapping_sub(U256::from(1_u64));
        return Ok(
            if matches!(rounding, Rounding::Up) && !(prod & mask).is_zero() {
                quot.saturating_add(U256::from(1_u64))
            } else {
                quot
            },
        );
    }

    let [p0, p1, p2, p3, p4, p5, p6, p7] = mul_u256_wide(*lhs.as_limbs(), *rhs.as_limbs());
    let w = shift >> 6;
    let b = u32::try_from(shift & 63).unwrap_or(0);
    let (lo_rem, [s0, s1, s2, s3, s4], hi_rem) = match w {
        0 => (0, [p0, p1, p2, p3, p4], p5 | p6 | p7),
        1 => (p0, [p1, p2, p3, p4, p5], p6 | p7),
        2 => (p0 | p1, [p2, p3, p4, p5, p6], p7),
        _ => (p0 | p1 | p2, [p3, p4, p5, p6, p7], 0),
    };

    let (q, has_rem) = if b == 0 {
        if (hi_rem | s4) != 0 {
            return Err(RecipeError::Overflow { op: name });
        }
        (U256::from_limbs([s0, s1, s2, s3]), lo_rem != 0)
    } else {
        if hi_rem != 0 || (s4 >> b) != 0 {
            return Err(RecipeError::Overflow { op: name });
        }
        let inv_b = 64_u32.saturating_sub(b);
        let q0 = (s0 >> b) | (s1 << inv_b);
        let q1 = (s1 >> b) | (s2 << inv_b);
        let q2 = (s2 >> b) | (s3 << inv_b);
        let q3 = (s3 >> b) | (s4 << inv_b);
        let mask = (1_u64 << b).wrapping_sub(1);
        (
            U256::from_limbs([q0, q1, q2, q3]),
            lo_rem != 0 || (s0 & mask) != 0,
        )
    };

    if matches!(rounding, Rounding::Up) && has_rem {
        q.checked_add(U256::from(1_u64))
            .ok_or(RecipeError::Overflow { op: name })
    } else {
        Ok(q)
    }
}

/// Granlund-Möller normalized 2-by-1 limb division (`d >= 2^63`, `u1 < d`,
/// `v = floor((2^128 - 1) / d) - 2^64`).
#[inline]
fn div_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let q = u128::from(v)
        .wrapping_mul(u128::from(u1))
        .wrapping_add((u128::from(u1) << 64) | u128::from(u0));
    let mut q1 = high_u64(q).wrapping_add(1);
    let q0 = low_u64(q);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d);
    }
    if r >= d {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d);
    }
    (q1, r)
}

/// Precomputed Granlund-Möller `(shift, dn, v)` constants for `BPS_DENOMINATOR = 10_000`.
const GM_1E4_SHIFT: u32 = 50;
const GM_1E4_DN: u64 = 0x9c40_0000_0000_0000;
const GM_1E4_V: u64 = 0xa36e_2eb1_c432_ca57;

#[inline]
fn div_320_by_10000(
    name: &'static str,
    lo: [u64; 4],
    hi: u64,
    rounding: Rounding,
) -> Result<U256, RecipeError> {
    if hi >= BPS_DENOM_U64 {
        return Err(RecipeError::Overflow { op: name });
    }
    let [l0, l1, l2, l3] = lo;
    let inv = 64_u32.saturating_sub(GM_1E4_SHIFT);
    let s4 = (hi << GM_1E4_SHIFT) | (l3 >> inv);
    let s3 = (l3 << GM_1E4_SHIFT) | (l2 >> inv);
    let s2 = (l2 << GM_1E4_SHIFT) | (l1 >> inv);
    let s1 = (l1 << GM_1E4_SHIFT) | (l0 >> inv);
    let s0 = l0 << GM_1E4_SHIFT;

    let (q3, r3) = div_2by1_norm(s4, s3, GM_1E4_DN, GM_1E4_V);
    let (q2, r2) = div_2by1_norm(r3, s2, GM_1E4_DN, GM_1E4_V);
    let (q1, r1) = div_2by1_norm(r2, s1, GM_1E4_DN, GM_1E4_V);
    let (q0, r0) = div_2by1_norm(r1, s0, GM_1E4_DN, GM_1E4_V);
    let q = U256::from_limbs([q0, q1, q2, q3]);
    if matches!(rounding, Rounding::Up) && r0 != 0 {
        q.checked_add(U256::from(1_u64))
            .ok_or(RecipeError::Overflow { op: name })
    } else {
        Ok(q)
    }
}

#[inline]
fn mul_div_512(
    name: &'static str,
    lhs: U256,
    rhs: U256,
    denom: U256,
    rounding: Rounding,
) -> Result<U256, RecipeError> {
    checked_mul_div_u256(
        *lhs.as_limbs(),
        *rhs.as_limbs(),
        *denom.as_limbs(),
        rounding,
    )
    .map(U256::from_limbs)
    .map_err(|err| match err {
        KernelMathError::DivisionByZero => RecipeError::DivisionByZero,
        KernelMathError::Underflow => RecipeError::Negative { op: name },
        KernelMathError::Overflow | KernelMathError::InvalidBps | KernelMathError::InvalidInput => {
            RecipeError::Overflow { op: name }
        }
    })
}

/// `⌊lhs·rhs/denom⌋` or `⌈lhs·rhs/denom⌉` with an exact 512-bit product (kernel
/// `checked_mul_div_u256`), accelerating power-of-two shifts and non-overflowing `u128`/`U256`
/// products with bit-exact arithmetic.
#[inline]
pub(super) fn mul_div_u256(
    name: &'static str,
    lhs: U256,
    rhs: U256,
    denom: U256,
    rounding: Rounding,
) -> Result<U256, RecipeError> {
    if denom.is_zero() {
        return Err(RecipeError::DivisionByZero);
    }
    if lhs.is_zero() || rhs.is_zero() {
        return Ok(U256::ZERO);
    }
    if denom.is_power_of_two() {
        return mul_div_pow2(name, lhs, rhs, denom, rounding);
    }
    if let (Some(lhs128), Some(rhs128), Some(denom128)) =
        (u256_as_u128(lhs), u256_as_u128(rhs), u256_as_u128(denom))
        && let Some(prod) = lhs128.checked_mul(rhs128)
    {
        let quot = prod.checked_div(denom128).unwrap_or(0);
        let res = if matches!(rounding, Rounding::Up) && prod != quot.saturating_mul(denom128) {
            quot.saturating_add(1)
        } else {
            quot
        };
        return Ok(U256::from(res));
    }
    let [d0, d1, d2, d3] = *denom.as_limbs();
    if (d1 | d2 | d3) == 0 && d0 == BPS_DENOM_U64 {
        let a @ [a0, a1, a2, a3] = *lhs.as_limbs();
        let b @ [b0, b1, b2, b3] = *rhs.as_limbs();
        if (b1 | b2 | b3) == 0 {
            let (lo, hi) = mul_u256_by_u64(a, b0);
            return div_320_by_10000(name, lo, hi, rounding);
        }
        if (a1 | a2 | a3) == 0 {
            let (lo, hi) = mul_u256_by_u64(b, a0);
            return div_320_by_10000(name, lo, hi, rounding);
        }
    }
    if let Some(prod) = lhs.checked_mul(rhs)
        && (d1 | d2 | d3) != 0
    {
        let (quot, rem) = prod.div_rem(denom);
        return Ok(if matches!(rounding, Rounding::Up) && !rem.is_zero() {
            quot.saturating_add(U256::from(1_u64))
        } else {
            quot
        });
    }
    mul_div_512(name, lhs, rhs, denom, rounding)
}

#[inline]
fn bps_scale_u256(
    name: &'static str,
    x: U256,
    factor: u64,
    rounding: Rounding,
) -> Result<U256, RecipeError> {
    if x.is_zero() || factor == 0 {
        return Ok(U256::ZERO);
    }
    if let Some(x128) = u256_as_u128(x)
        && let Some(prod) = x128.checked_mul(u128::from(factor))
    {
        let res = match rounding {
            Rounding::Down => prod / BPS_DENOM_U128,
            Rounding::Up => prod
                .checked_add(BPS_DENOM_U128.saturating_sub(1))
                .map_or_else(
                    || {
                        let q = prod / BPS_DENOM_U128;
                        if prod == q.saturating_mul(BPS_DENOM_U128) {
                            q
                        } else {
                            q.saturating_add(1)
                        }
                    },
                    |num| num / BPS_DENOM_U128,
                ),
        };
        return Ok(U256::from(res));
    }
    let (lo, p4) = mul_u256_by_u64(*x.as_limbs(), factor);
    div_320_by_10000(name, lo, p4, rounding)
}

/// `⌊amount·bps/10000⌋`; basis points over 10000 are refused.
#[inline]
pub(super) fn apply_bps_u256(
    name: &'static str,
    amount: U256,
    bps: U256,
) -> Result<U256, RecipeError> {
    let Ok(bps_u64) = u64::try_from(bps) else {
        return Err(RecipeError::invalid(name, "basis points exceed 10000"));
    };
    if bps_u64 > u64::from(BPS_DENOMINATOR) {
        return Err(RecipeError::invalid(name, "basis points exceed 10000"));
    }
    bps_scale_u256(name, amount, bps_u64, Rounding::Down)
}

/// `⌊x·(10000 − slippage)/10000⌋`.
#[inline]
pub(super) fn min_out_u256(
    name: &'static str,
    x: U256,
    slippage: Bps,
) -> Result<U256, RecipeError> {
    let keep = u64::from(BPS_DENOMINATOR)
        .checked_sub(u64::from(slippage.raw()))
        .ok_or(RecipeError::Negative { op: name })?;
    bps_scale_u256(name, x, keep, Rounding::Down)
}

/// `⌈x·(10000 + slippage)/10000⌉`.
#[inline]
pub(super) fn max_in_u256(name: &'static str, x: U256, slippage: Bps) -> Result<U256, RecipeError> {
    let pay = u64::from(BPS_DENOMINATOR)
        .checked_add(u64::from(slippage.raw()))
        .ok_or(RecipeError::Overflow { op: name })?;
    bps_scale_u256(name, x, pay, Rounding::Up)
}

fn sum(name: &'static str, items: Vec<RecipeValue>) -> Result<U256, RecipeError> {
    items
        .into_iter()
        .try_fold(U256::ZERO, |total, item| match item {
            RecipeValue::Uint(value) => total
                .checked_add(value)
                .ok_or(RecipeError::Overflow { op: name }),
            _ => Err(RecipeError::Kind { expected: "a uint" }),
        })
}

/// `0..end`, at most [`MAX_COLLECTION`] elements (design §3.4).
fn range(end: U256) -> Result<RecipeValue, RecipeError> {
    let len = usize::try_from(end).unwrap_or(usize::MAX);
    if len > MAX_COLLECTION {
        return Err(RecipeError::TooLarge {
            len,
            max: MAX_COLLECTION,
        });
    }
    Ok(RecipeValue::List(
        (0..len)
            .map(|index| RecipeValue::Uint(U256::from(index)))
            .collect(),
    ))
}

/// A map's keys in ascending order, or a list's indexes.
fn keys(collection: RecipeValue) -> Result<RecipeValue, RecipeError> {
    Ok(RecipeValue::List(match collection {
        RecipeValue::Map(entries) => entries.into_keys().map(MapKey::into_value).collect(),
        RecipeValue::List(items) => (0..items.len())
            .map(|index| RecipeValue::Uint(U256::from(index)))
            .collect(),
        _ => return Err(not_a_collection()),
    }))
}

/// A map's values in ascending key order, or a list itself.
fn values(collection: RecipeValue) -> Result<RecipeValue, RecipeError> {
    match collection {
        RecipeValue::Map(entries) => Ok(RecipeValue::List(entries.into_values().collect())),
        RecipeValue::List(items) => Ok(RecipeValue::List(items)),
        _ => Err(not_a_collection()),
    }
}

const fn not_a_collection() -> RecipeError {
    RecipeError::Kind {
        expected: "a list or a map",
    }
}

/// Whether a list holds `needle` (the type checker made it the list's element layout), or a
/// map has it as a key.
fn contains(collection: RecipeValue, needle: &RecipeValue) -> Result<bool, RecipeError> {
    match collection {
        RecipeValue::List(items) => Ok(items.iter().any(|item| item == needle)),
        RecipeValue::Map(entries) => Ok(entries.contains_key(&MapKey::from_ref(needle)?)),
        _ => Err(not_a_collection()),
    }
}

/// One map of every entry of `maps`; a key in two maps is refused.
///
/// Adopts the largest map in-place (`small-to-large` merge): since both `BTreeMap`s iterate in
/// strict ascending key order, swapping preserves both the exact union and the lexicographically
/// smallest colliding key for `DuplicateKey` errors while remaining left-to-right across `maps`.
fn merge(maps: Vec<RecipeValue>) -> Result<RecipeValue, RecipeError> {
    let mut merged = BTreeMap::new();
    for map in maps {
        let RecipeValue::Map(mut entries) = map else {
            return Err(RecipeError::Kind { expected: "a map" });
        };
        if entries.len() > merged.len() {
            core::mem::swap(&mut merged, &mut entries);
        }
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
    Ok(RecipeValue::Map(merged))
}

/// The elements of `lists`, in order.
fn flatten(lists: Vec<RecipeValue>) -> Result<RecipeValue, RecipeError> {
    let mut total = 0usize;
    let mut first_non_empty: Option<usize> = None;
    for (idx, list) in lists.iter().enumerate() {
        let RecipeValue::List(items) = list else {
            return Err(RecipeError::Kind { expected: "a list" });
        };
        if !items.is_empty() && first_non_empty.is_none() {
            first_non_empty = Some(idx);
        }
        total = total.saturating_add(items.len());
    }
    let Some(start_idx) = first_non_empty else {
        return Ok(RecipeValue::List(Vec::new()));
    };
    let mut iter = lists.into_iter().skip(start_idx);
    let mut flat = match iter.next() {
        Some(RecipeValue::List(items)) => items,
        _ => Vec::new(),
    };
    let remaining = total.saturating_sub(flat.len());
    if remaining > 0 {
        flat.reserve(remaining);
        for list in iter {
            if let RecipeValue::List(items) = list {
                flat.extend(items);
            }
        }
    }
    Ok(RecipeValue::List(flat))
}

const DEC_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_dec_into(buf: &mut [u8], mut pos: usize, mut v: u64) -> usize {
    while v >= 100 {
        let q = v / 100;
        let rem = usize::try_from(v.wrapping_sub(q.wrapping_mul(100))).unwrap_or(0);
        let pair_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_PAIRS.get(pair_idx..pair_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
        v = q;
    }
    if v >= 10 {
        let pair_idx = usize::try_from(v).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_PAIRS.get(pair_idx..pair_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.wrapping_add(u8::try_from(v).unwrap_or(0));
        }
    }
    pos
}

fn push_u128_decimal(out: &mut String, v: u128) {
    if let Ok(v64) = u64::try_from(v) {
        let mut buf = [0_u8; 20];
        let end = buf.len();
        let pos = write_u64_dec_into(&mut buf, end, v64);
        if let Some(slice) = buf.get(pos..)
            && let Ok(text) = core::str::from_utf8(slice)
        {
            out.push_str(text);
        }
        return;
    }
    let _ = write!(out, "{v}");
}

fn push_canonical_part(out: &mut String, part: &RecipeValue) -> Result<(), RecipeError> {
    match part {
        RecipeValue::Text(text) => out.push_str(text),
        RecipeValue::Address(address) => {
            let buf = address.to_checksum_buffer(None);
            out.push_str(buf.as_str());
        }
        RecipeValue::Uint(value) => {
            if let Some(v128) = u256_as_u128(*value) {
                push_u128_decimal(out, v128);
            } else {
                let _ = write!(out, "{value}");
            }
        }
        _ => {
            return Err(RecipeError::Kind {
                expected: "a string, an address or a uint",
            });
        }
    }
    Ok(())
}

fn canonical_part_capacity(part: &RecipeValue) -> Result<usize, RecipeError> {
    match part {
        RecipeValue::Text(text) => Ok(text.len()),
        RecipeValue::Address(_) => Ok(42),
        RecipeValue::Uint(value) => Ok(if u256_as_u128(*value).is_some() {
            39
        } else {
            78
        }),
        _ => Err(RecipeError::Kind {
            expected: "a string, an address or a uint",
        }),
    }
}

fn join_key(left: RecipeValue, right: &RecipeValue) -> Result<RecipeValue, RecipeError> {
    let left_cap = canonical_part_capacity(&left)?;
    let right_cap = canonical_part_capacity(right)?;
    if let RecipeValue::Text(mut out) = left {
        out.reserve(right_cap.saturating_add(1));
        out.push('/');
        push_canonical_part(&mut out, right)?;
        return Ok(RecipeValue::Text(out));
    }
    let mut out = String::with_capacity(left_cap.saturating_add(right_cap).saturating_add(1));
    push_canonical_part(&mut out, &left)?;
    out.push('/');
    push_canonical_part(&mut out, right)?;
    Ok(RecipeValue::Text(out))
}

fn extract_sort_field<'a>(
    item: &'a RecipeValue,
    field: &str,
    cached_pos: &mut Option<usize>,
) -> Result<&'a RecipeValue, RecipeError> {
    let RecipeValue::Tuple(fields) = item else {
        return Err(RecipeError::Kind {
            expected: "a tuple",
        });
    };
    let value = if let Some(pos) = *cached_pos
        && let Some((name, value)) = fields.get(pos)
        && name.as_deref() == Some(field)
    {
        value
    } else {
        let (pos, (_, value)) = fields
            .iter()
            .enumerate()
            .find(|(_, (name, _))| name.as_deref() == Some(field))
            .ok_or_else(|| RecipeError::MissingKey {
                key: String::from(field),
            })?;
        *cached_pos = Some(pos);
        value
    };
    match value {
        RecipeValue::Address(_) | RecipeValue::Uint(_) => Ok(value),
        _ => Err(RecipeError::Kind {
            expected: "an address or uint field",
        }),
    }
}

/// Applies permutation `order` (`result[dst] = list[order[dst]]`) in-place via cycle chasing
/// with zero secondary `Vec<RecipeValue>` allocation.
fn apply_permutation_in_place(list: &mut [RecipeValue], order: &mut [usize]) {
    let len = order.len().min(list.len());
    for start in 0..len {
        let Some(&first_src) = order.get(start) else {
            continue;
        };
        if first_src == start {
            continue;
        }
        let mut cur = start;
        let mut next = first_src;
        while next != start {
            list.swap(cur, next);
            if let Some(slot) = order.get_mut(cur) {
                *slot = cur;
            }
            cur = next;
            let Some(&n) = order.get(cur) else {
                break;
            };
            next = n;
        }
        if let Some(slot) = order.get_mut(cur) {
            *slot = cur;
        }
    }
}

/// Single stable 256-bucket counting-sort pass returning per-bucket `(starts, counts)`.
fn radix_scatter_256<K: Copy>(
    src: &[(K, u32)],
    dst: &mut [(K, u32)],
    bucket_of: impl Fn(K) -> usize,
) -> ([usize; 256], [usize; 256]) {
    let mut counts = [0_usize; 256];
    for &(k, _) in src {
        if let Some(c) = counts.get_mut(bucket_of(k)) {
            *c = c.saturating_add(1);
        }
    }
    let mut starts = [0_usize; 256];
    let mut off = 0_usize;
    for (s, &c) in starts.iter_mut().zip(counts.iter()) {
        *s = off;
        off = off.saturating_add(c);
    }
    let mut cursors = starts;
    for &entry in src {
        if let Some(pos) = cursors.get_mut(bucket_of(entry.0)) {
            let out_idx = *pos;
            *pos = out_idx.saturating_add(1);
            if let Some(slot) = dst.get_mut(out_idx) {
                *slot = entry;
            }
        }
    }
    (starts, counts)
}

/// Stable 8-bit LSD radix sort on `(u64, u32)`, skipping invariant byte positions via `xor_mask`.
fn radix_sort_u64_pairs(pairs: &mut Vec<(u64, u32)>, xor_mask: u64) {
    let mut scratch = vec![(0_u64, 0_u32); pairs.len()];
    for byte_idx in 0_u32..8 {
        let shift = byte_idx.saturating_mul(8);
        if (xor_mask >> shift).trailing_zeros() >= 8 {
            continue;
        }
        radix_scatter_256(pairs, &mut scratch, |k| {
            usize::try_from((k >> shift) & 0xff).unwrap_or(0)
        });
        core::mem::swap(pairs, &mut scratch);
    }
}

/// Stable 8-bit LSD radix sort on `(u128, u32)`, skipping invariant byte positions via `xor_mask`.
fn radix_sort_u128_pairs(pairs: &mut Vec<(u128, u32)>, xor_mask: u128) {
    let mut scratch = vec![(0_u128, 0_u32); pairs.len()];
    for byte_idx in 0_u32..16 {
        let shift = byte_idx.saturating_mul(8);
        if (xor_mask >> shift).trailing_zeros() >= 8 {
            continue;
        }
        radix_scatter_256(pairs, &mut scratch, |k| {
            usize::try_from((k >> shift) & 0xff).unwrap_or(0)
        });
        core::mem::swap(pairs, &mut scratch);
    }
}

fn sort_by_mixed(list: Vec<RecipeValue>, field: &str) -> Result<RecipeValue, RecipeError> {
    let mut keyed = Vec::with_capacity(list.len());
    let mut cached_pos: Option<usize> = None;
    for item in list {
        let val = extract_sort_field(&item, field, &mut cached_pos)?;
        let key = MapKey::from_ref(val)?;
        keyed.push((key, item));
    }
    keyed.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(RecipeValue::List(
        keyed.into_iter().map(|(_, item)| item).collect(),
    ))
}

fn sort_by_uint(
    mut list: Vec<RecipeValue>,
    field: &str,
    first_u: U256,
    cached_pos: &mut Option<usize>,
) -> Result<RecipeValue, RecipeError> {
    let n = list.len();
    let mut is_sorted = true;
    let mut prev = first_u;
    let [f0, f1, f2, f3] = *first_u.as_limbs();
    let mut hi_or = f2 | f3;
    let mut l1_or = f1;
    let mut xor_lo: u64 = 0;
    let mut xor_hi: u64 = 0;
    let initial_pos = *cached_pos;
    let mut uniform_pos = initial_pos.is_some();

    for item in list.iter().skip(1) {
        let prev_pos = *cached_pos;
        let val = extract_sort_field(item, field, cached_pos)?;
        if *cached_pos != prev_pos {
            uniform_pos = false;
        }
        let RecipeValue::Uint(u) = *val else {
            return sort_by_mixed(list, field);
        };
        if u < prev {
            is_sorted = false;
        }
        prev = u;
        let [u0, u1, u2, u3] = *u.as_limbs();
        hi_or |= u2 | u3;
        l1_or |= u1;
        xor_lo |= u0 ^ f0;
        xor_hi |= u1 ^ f1;
    }
    if is_sorted {
        return Ok(RecipeValue::List(list));
    }

    let fast_pos = uniform_pos.then_some(initial_pos).flatten();
    let read_uint = |item: &RecipeValue, pos_cache: &mut Option<usize>| -> U256 {
        if let Some(pos) = fast_pos
            && let RecipeValue::Tuple(fields) = item
            && let Some((_, RecipeValue::Uint(u))) = fields.get(pos)
        {
            return *u;
        }
        match extract_sort_field(item, field, pos_cache) {
            Ok(RecipeValue::Uint(u)) => *u,
            _ => U256::ZERO,
        }
    };

    let fits_u32 = u32::try_from(n).is_ok();
    let mut order: Vec<usize> = if hi_or == 0 && l1_or == 0 && fits_u32 {
        let mut pairs: Vec<(u64, u32)> = Vec::with_capacity(n);
        for (idx, item) in list.iter().enumerate() {
            let [u0, _, _, _] = *read_uint(item, cached_pos).as_limbs();
            pairs.push((u0, u32::try_from(idx).unwrap_or(0)));
        }
        if n >= 64 {
            radix_sort_u64_pairs(&mut pairs, xor_lo);
        } else {
            pairs.sort_unstable();
        }
        pairs
            .into_iter()
            .map(|(_, idx)| usize::try_from(idx).unwrap_or(0))
            .collect()
    } else if hi_or == 0 && fits_u32 {
        let mut pairs: Vec<(u128, u32)> = Vec::with_capacity(n);
        for (idx, item) in list.iter().enumerate() {
            let [u0, u1, _, _] = *read_uint(item, cached_pos).as_limbs();
            pairs.push((
                u128::from(u0) | (u128::from(u1) << 64),
                u32::try_from(idx).unwrap_or(0),
            ));
        }
        let xor_u128 = u128::from(xor_lo) | (u128::from(xor_hi) << 64);
        if n >= 128 {
            radix_sort_u128_pairs(&mut pairs, xor_u128);
        } else {
            pairs.sort_unstable();
        }
        pairs
            .into_iter()
            .map(|(_, idx)| usize::try_from(idx).unwrap_or(0))
            .collect()
    } else {
        let mut pairs: Vec<(U256, usize)> = Vec::with_capacity(n);
        for (idx, item) in list.iter().enumerate() {
            pairs.push((read_uint(item, cached_pos), idx));
        }
        pairs.sort_unstable();
        pairs.into_iter().map(|(_, idx)| idx).collect()
    };

    apply_permutation_in_place(&mut list, &mut order);
    Ok(RecipeValue::List(list))
}

fn sort_by_address(
    mut list: Vec<RecipeValue>,
    field: &str,
    first_a: Address,
    cached_pos: &mut Option<usize>,
) -> Result<RecipeValue, RecipeError> {
    let n = list.len();
    let mut is_sorted = true;
    let mut prev = first_a;
    let initial_pos = *cached_pos;
    let mut uniform_pos = initial_pos.is_some();
    for item in list.iter().skip(1) {
        let prev_pos = *cached_pos;
        let val = extract_sort_field(item, field, cached_pos)?;
        if *cached_pos != prev_pos {
            uniform_pos = false;
        }
        let RecipeValue::Address(a) = *val else {
            return sort_by_mixed(list, field);
        };
        if a < prev {
            is_sorted = false;
        }
        prev = a;
    }
    if is_sorted {
        return Ok(RecipeValue::List(list));
    }

    let fast_pos = uniform_pos.then_some(initial_pos).flatten();
    let read_addr = |item: &RecipeValue, pos_cache: &mut Option<usize>| -> Address {
        if let Some(pos) = fast_pos
            && let RecipeValue::Tuple(fields) = item
            && let Some((_, RecipeValue::Address(a))) = fields.get(pos)
        {
            return *a;
        }
        match extract_sort_field(item, field, pos_cache) {
            Ok(RecipeValue::Address(a)) => *a,
            _ => Address::ZERO,
        }
    };

    let mut order: Vec<usize> = if u32::try_from(n).is_ok() {
        let mut pairs: Vec<(Address, u32)> = Vec::with_capacity(n);
        for (idx, item) in list.iter().enumerate() {
            pairs.push((read_addr(item, cached_pos), u32::try_from(idx).unwrap_or(0)));
        }
        if n >= 256 {
            let mut bucketed = vec![(Address::ZERO, 0_u32); n];
            let (starts, counts) = radix_scatter_256(&pairs, &mut bucketed, |a| {
                usize::from(a.as_slice().first().copied().unwrap_or(0))
            });
            for (&start, &len) in starts.iter().zip(counts.iter()) {
                if len > 1
                    && let Some(slice) = bucketed.get_mut(start..start.saturating_add(len))
                {
                    slice.sort_unstable();
                }
            }
            bucketed
                .into_iter()
                .map(|(_, idx)| usize::try_from(idx).unwrap_or(0))
                .collect()
        } else {
            pairs.sort_unstable();
            pairs
                .into_iter()
                .map(|(_, idx)| usize::try_from(idx).unwrap_or(0))
                .collect()
        }
    } else {
        let mut pairs: Vec<(Address, usize)> = Vec::with_capacity(n);
        for (idx, item) in list.iter().enumerate() {
            pairs.push((read_addr(item, cached_pos), idx));
        }
        pairs.sort_unstable();
        pairs.into_iter().map(|(_, idx)| idx).collect()
    };
    apply_permutation_in_place(&mut list, &mut order);
    Ok(RecipeValue::List(list))
}

fn sort_by(list: Vec<RecipeValue>, field: &str) -> Result<RecipeValue, RecipeError> {
    enum FirstKey {
        Uint(U256),
        Address(Address),
        Other,
    }
    let Some(first) = list.first() else {
        return Ok(RecipeValue::List(list));
    };
    let mut cached_pos: Option<usize> = None;
    let first_key = match *extract_sort_field(first, field, &mut cached_pos)? {
        RecipeValue::Uint(u) => FirstKey::Uint(u),
        RecipeValue::Address(a) => FirstKey::Address(a),
        _ => FirstKey::Other,
    };
    if list.len() == 1 {
        return Ok(RecipeValue::List(list));
    }
    match first_key {
        FirstKey::Uint(first_u) => sort_by_uint(list, field, first_u, &mut cached_pos),
        FirstKey::Address(first_a) => sort_by_address(list, field, first_a, &mut cached_pos),
        FirstKey::Other => sort_by_mixed(list, field),
    }
}

/// Fast deterministic 64-bit FNV-1a hasher for bounded recipe address sets (`<= MAX_WORK`).
#[derive(Default)]
struct AddressHasher(u64);

impl Hasher for AddressHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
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
        self.0 = h ^ (h >> 33);
    }
}

#[derive(Clone, Copy, Default)]
struct AddressBuildHasher;

impl BuildHasher for AddressBuildHasher {
    type Hasher = AddressHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        AddressHasher(0xcbf2_9ce4_8422_2325)
    }
}

fn same_address_set(left: Vec<RecipeValue>, right: Vec<RecipeValue>) -> Result<bool, RecipeError> {
    if left.len() <= 32 && right.len() <= 32 {
        let mut left_addrs: SmallVec<[Address; 32]> = SmallVec::new();
        for item in left {
            let RecipeValue::Address(address) = item else {
                return Err(RecipeError::Kind {
                    expected: "an address",
                });
            };
            left_addrs.push(address);
        }
        let mut right_addrs: SmallVec<[Address; 32]> = SmallVec::new();
        for item in right {
            let RecipeValue::Address(address) = item else {
                return Err(RecipeError::Kind {
                    expected: "an address",
                });
            };
            right_addrs.push(address);
        }
        left_addrs.sort_unstable();
        left_addrs.dedup();
        right_addrs.sort_unstable();
        right_addrs.dedup();
        return Ok(left_addrs.as_slice() == right_addrs.as_slice());
    }

    let mut seen: HashMap<Address, bool, AddressBuildHasher> =
        HashMap::with_capacity_and_hasher(left.len(), AddressBuildHasher);
    for item in left {
        let RecipeValue::Address(address) = item else {
            return Err(RecipeError::Kind {
                expected: "an address",
            });
        };
        seen.insert(address, false);
    }
    let mut unmatched = seen.len();
    let mut right_iter = right.into_iter();
    for item in &mut right_iter {
        let RecipeValue::Address(address) = item else {
            return Err(RecipeError::Kind {
                expected: "an address",
            });
        };
        let Some(matched) = seen.get_mut(&address) else {
            for rest in right_iter {
                if !matches!(rest, RecipeValue::Address(_)) {
                    return Err(RecipeError::Kind {
                        expected: "an address",
                    });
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

/// Decodes hex text with an optional `0x` prefix; the empty text is empty bytes.
pub(super) fn decode_hex(text: &str) -> Option<Bytes> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    hex::decode(digits).ok().map(Bytes::from)
}

#[cfg(test)]
mod tests {
    //! One test per core builtin (task 15.4), and properties of `sort_by` and `merge`.

    use hpm_domain::{AssetId, Chain};
    use hpm_execution_ir::model::TransitionKey;
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::recipe::typecheck::{Fixture, HOLDER, POOL, TOKEN, action, checked};
    use crate::recipe::{COLLECTION_CODE, Env};

    fn create() -> Env {
        action(TransitionKey::Create)
    }

    #[track_caller]
    fn value(expr: &str) -> RecipeValue {
        Fixture::new().eval(expr, &create()).expect(expr)
    }

    #[track_caller]
    fn run_code(expr: &str) -> DiagCode {
        Fixture::new()
            .eval(expr, &create())
            .expect_err(expr)
            .diag_code()
    }

    #[track_caller]
    fn type_code(expr: &str) -> DiagCode {
        checked(expr, &create()).expect_err(expr).code
    }

    fn uint(value: u64) -> RecipeValue {
        RecipeValue::Uint(U256::from(value))
    }

    fn uints(values: &[u64]) -> RecipeValue {
        RecipeValue::List(values.iter().copied().map(uint).collect())
    }

    fn text(value: &str) -> RecipeValue {
        RecipeValue::Text(String::from(value))
    }

    /// `{ a = 1, b = 2, c = 3 }` as a map.
    const ABC: &str = "{ for i, n in [\"a\", \"b\", \"c\"] : n => i + 1 }";

    #[test]
    fn builtin_names_round_trip() {
        for id in BuiltinId::ALL {
            assert_eq!(BuiltinId::from_name(id.name()), Some(id));
            assert!(!RESERVED_BUILTINS.contains(&id.name()));
        }
        assert_eq!(BuiltinId::from_name("frobnicate"), None);
    }

    #[test]
    fn min() {
        assert_eq!(value("min(3, 5)"), uint(3));
        assert_eq!(type_code("min(3)"), DiagCode::E3101);
    }

    #[test]
    fn max() {
        assert_eq!(value("max(3, \"5\")"), uint(5));
        assert_eq!(type_code("max(3, true)"), DiagCode::E3101);
    }

    #[test]
    fn mul_div() {
        assert_eq!(value("mul_div(10, 3, 4)"), uint(7));
        assert_eq!(
            value("mul_div(max_uint256(), 2, 2)"),
            RecipeValue::Uint(U256::MAX)
        );
        assert_eq!(run_code("mul_div(1, 1, 0)"), DiagCode::E3107);
        assert_eq!(run_code("mul_div(max_uint256(), 2, 1)"), DiagCode::E3107);
    }

    #[test]
    fn mul_div_up() {
        assert_eq!(value("mul_div_up(10, 3, 4)"), uint(8));
        assert_eq!(value("mul_div_up(8, 3, 4)"), uint(6));
        assert_eq!(run_code("mul_div_up(1, 1, 0)"), DiagCode::E3107);
    }

    #[test]
    fn apply_bps() {
        assert_eq!(value("apply_bps(10000, 50)"), uint(50));
        assert_eq!(value("apply_bps(3, 5000)"), uint(1));
        assert_eq!(type_code("apply_bps(1, 10001)"), DiagCode::E3101);
        assert_eq!(type_code("apply_bps(1, 10000 + 1)"), DiagCode::E3101);
        assert_eq!(type_code("apply_bps(1, read.balance)"), DiagCode::E3101);
    }

    #[test]
    fn sum() {
        assert_eq!(value("sum([1, 2, self.amount])"), uint(503));
        assert_eq!(value("sum([])"), uint(0));
        assert_eq!(run_code("sum([max_uint256(), 1])"), DiagCode::E3107);
        assert_eq!(type_code("sum([\"x\"])"), DiagCode::E3101);
    }

    #[test]
    fn len() {
        assert_eq!(value("len([1, 2])"), uint(2));
        assert_eq!(value(&format!("len({ABC})")), uint(3));
        assert_eq!(type_code("len(self.asset)"), DiagCode::E3101);
    }

    #[test]
    fn keys() {
        assert_eq!(
            value(&format!("keys({ABC})")),
            RecipeValue::List(vec![text("a"), text("b"), text("c")])
        );
        assert_eq!(value("keys([5, 6])"), uints(&[0, 1]));
        assert_eq!(type_code("keys(1)"), DiagCode::E3101);
    }

    #[test]
    fn values() {
        assert_eq!(value(&format!("values({ABC})")), uints(&[1, 2, 3]));
        assert_eq!(value("values([5, 6])"), uints(&[5, 6]));
        assert_eq!(type_code("values(true)"), DiagCode::E3101);
        // A value the type checker would have refused fails instead of reading as empty.
        for builtin in [super::keys, super::values] {
            assert_eq!(
                builtin(RecipeValue::Bool(true)).map_err(|err| err.diag_code()),
                Err(DiagCode::E3107)
            );
        }
    }

    #[test]
    fn contains() {
        assert_eq!(value("contains([1, 2], 2)"), RecipeValue::Bool(true));
        assert_eq!(value("contains([1, 2], 3)"), RecipeValue::Bool(false));
        assert_eq!(
            value(&format!("contains({ABC}, \"a\")")),
            RecipeValue::Bool(true)
        );
        assert_eq!(
            value(&format!("contains({ABC}, \"z\")")),
            RecipeValue::Bool(false)
        );
        assert_eq!(
            value("contains(read.pools, self.vault)"),
            RecipeValue::Bool(true)
        );
        assert_eq!(type_code("contains([1], \"a\")"), DiagCode::E3101);
        // Tuples are compared field by field in order, so a needle must have the elements'
        // layout: a reordered one is refused rather than silently not found.
        assert_eq!(
            value("contains([{ a = 1, b = 2 }], { a = 1, b = 2 })"),
            RecipeValue::Bool(true)
        );
        assert_eq!(
            type_code("contains([{ a = 1, b = 2 }], { b = 2, a = 1 })"),
            DiagCode::E3101
        );
    }

    #[test]
    fn range() {
        assert_eq!(value("range(3)"), uints(&[0, 1, 2]));
        assert_eq!(value("range(0)"), uints(&[]));
        assert!(matches!(value("range(256)"), RecipeValue::List(items) if items.len() == 256));
        assert_eq!(run_code("range(257)"), COLLECTION_CODE);
    }

    #[test]
    fn zero_address() {
        assert_eq!(value("zero_address()"), RecipeValue::Address(Address::ZERO));
        assert_eq!(type_code("zero_address(1)"), DiagCode::E3101);
    }

    #[test]
    fn bytes32_zero() {
        assert_eq!(
            value("bytes32_zero()"),
            RecipeValue::FixedBytes(B256::ZERO, 32)
        );
    }

    #[test]
    fn max_uint256() {
        assert_eq!(value("max_uint256()"), RecipeValue::Uint(U256::MAX));
    }

    #[test]
    fn bytes() {
        assert_eq!(
            value("bytes(\"0x0102\")"),
            RecipeValue::Bytes(Bytes::from_static(&[1, 2]))
        );
        assert_eq!(value("bytes(\"\")"), RecipeValue::Bytes(Bytes::new()));
        assert_eq!(type_code("bytes(\"0xzz\")"), DiagCode::E3101);
        assert_eq!(type_code("bytes(1)"), DiagCode::E3101);
    }

    #[test]
    fn merge() {
        let merged =
            value("merge([{ for n in [\"a\"] : n => 1 }, { for n in [\"b\", \"c\"] : n => 2 }])");
        assert_eq!(
            merged,
            value(&format!("{{ for k, v in {ABC} : k => v == 1 ? 1 : 2 }}"))
        );
        assert_eq!(
            run_code("merge([{ for n in [\"a\"] : n => 1 }, { for n in [\"a\"] : n => 2 }])"),
            DiagCode::E3107
        );
        assert_eq!(value("merge([])"), RecipeValue::Map(BTreeMap::new()));
        assert_eq!(type_code("merge([1])"), DiagCode::E3101);
    }

    #[test]
    fn flatten() {
        assert_eq!(value("flatten([[1], [2, 3], []])"), uints(&[1, 2, 3]));
        assert_eq!(type_code("flatten([1])"), DiagCode::E3101);
    }

    #[test]
    fn concat() {
        assert_eq!(value("concat([1], [2, 3])"), uints(&[1, 2, 3]));
        assert_eq!(value("concat([], [2])"), uints(&[2]));
        assert_eq!(type_code("concat([1], [\"a\"])"), DiagCode::E3101);
    }

    #[test]
    fn get() {
        assert_eq!(value(&format!("get({ABC}, \"b\", 0)")), uint(2));
        assert_eq!(value(&format!("get({ABC}, \"z\", 9)")), uint(9));
        assert_eq!(
            value("get(read.pools, self.vault, zero_address())"),
            RecipeValue::Address(TOKEN)
        );
        assert_eq!(
            value("get(read.pools, contract.token, zero_address())"),
            RecipeValue::Address(Address::ZERO)
        );
        assert_eq!(
            type_code(&format!("get({ABC}, \"b\", \"x\")")),
            DiagCode::E3101
        );
    }

    #[test]
    fn join_key() {
        assert_eq!(
            value("join_key(self.account, 7)"),
            text(&format!("{}/7", HOLDER.to_checksum(None)))
        );
        assert_eq!(value("join_key(\"a\", \"b\")"), text("a/b"));
        assert_eq!(type_code("join_key(true, 1)"), DiagCode::E3101);
    }

    #[test]
    fn sort_by() {
        let sorted =
            value("sort_by([{ k = 3, v = 0 }, { k = 1, v = 1 }, { k = 3, v = 2 }], \"k\")");
        let order = match sorted {
            RecipeValue::List(items) => items
                .into_iter()
                .filter_map(|item| match item {
                    RecipeValue::Tuple(fields) => fields.into_iter().nth(1).map(|(_, v)| v),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        assert_eq!(order, vec![uint(1), uint(0), uint(2)]);
        assert_eq!(
            value("sort_by([{ gauge = contract.token }, { gauge = deployment.pool }], \"gauge\")"),
            value("[{ gauge = contract.token }, { gauge = deployment.pool }]")
        );
        assert_eq!(type_code("sort_by([{ k = 1 }], \"j\")"), DiagCode::E3100);
        assert_eq!(type_code("sort_by([{ k = true }], \"k\")"), DiagCode::E3101);
        assert_eq!(
            type_code("sort_by([{ k = 1 }], self.names[0])"),
            DiagCode::E3101
        );
    }

    #[test]
    fn same_set() {
        assert_eq!(
            value(
                "same_set([contract.token, deployment.pool], [deployment.pool, contract.token, contract.token])"
            ),
            RecipeValue::Bool(true)
        );
        assert_eq!(
            value("same_set([contract.token], [deployment.pool])"),
            RecipeValue::Bool(false)
        );
        assert_eq!(type_code("same_set([1], [2])"), DiagCode::E3101);
    }

    #[test]
    fn uint_parses_canonical_decimal_text() {
        assert_eq!(value("uint(\"42\")"), uint(42));
        assert_eq!(value("uint(\"0\")"), uint(0));
        for bad in [
            "uint(\"042\")",
            "uint(\"\")",
            "uint(\"0x2a\")",
            "uint(\"-1\")",
        ] {
            assert_eq!(run_code(bad), DiagCode::E3107, "{bad}");
        }
        assert_eq!(type_code("uint(1)"), DiagCode::E3101);
    }

    #[test]
    fn min_out() {
        assert_eq!(value("min_out(10000)"), uint(9950));
        assert_eq!(value("min_out(1)"), uint(0));
    }

    #[test]
    fn max_in() {
        assert_eq!(value("max_in(10000)"), uint(10050));
        assert_eq!(value("max_in(1)"), uint(2));
        assert_eq!(run_code("max_in(max_uint256())"), DiagCode::E3107);
    }

    #[test]
    fn native_if() {
        assert_eq!(
            value("native_if(true, contract.token)"),
            RecipeValue::Asset(AssetId::native(Chain::Base))
        );
        assert_eq!(
            value("native_if(false, contract.token)"),
            RecipeValue::Asset(AssetId::erc20(Chain::Base, TOKEN))
        );
        assert_eq!(type_code("native_if(1, contract.token)"), DiagCode::E3101);
    }

    #[test]
    fn reversible() {
        assert_eq!(
            value("reversible()"),
            RecipeValue::Reversibility(Reversibility::Reversible)
        );
    }

    #[test]
    fn permanent() {
        assert_eq!(
            value("permanent()"),
            RecipeValue::Reversibility(Reversibility::Permanent)
        );
    }

    #[test]
    fn locked_until() {
        assert_eq!(
            value("locked_until(snapshot.timestamp + 5)"),
            RecipeValue::Reversibility(Reversibility::LockedUntil(1_700_000_005))
        );
        assert_eq!(
            run_code("locked_until(\"18446744073709551616\")"),
            DiagCode::E3107
        );
    }

    #[test]
    fn queued_exit() {
        assert_eq!(
            value("queued_exit(7)"),
            RecipeValue::Reversibility(Reversibility::QueuedExit { delay_secs: 7 })
        );
        assert_eq!(type_code("queued_exit()"), DiagCode::E3101);
    }

    fn tagged(key: u8, tag: usize) -> RecipeValue {
        RecipeValue::Tuple(vec![
            (Some(String::from("k")), uint(u64::from(key))),
            (
                Some(String::from("tag")),
                uint(u64::try_from(tag).expect("small")),
            ),
        ])
    }

    fn keyed_map(keys: &[u8]) -> RecipeValue {
        RecipeValue::Map(
            keys.iter()
                .map(|key| (MapKey::Uint(U256::from(*key)), uint(u64::from(*key))))
                .collect(),
        )
    }

    proptest! {
        #[test]
        fn sort_by_is_stable(keys in vec(0u8..4, 0..40)) {
            let fixture = Fixture::new();
            let items = keys.iter().enumerate().map(|(tag, key)| tagged(*key, tag)).collect();
            let sorted = apply(
                BuiltinId::SortBy,
                vec![RecipeValue::List(items), text("k")],
                &fixture.scope(),
            )
            .expect("sorts");
            let mut expected: Vec<(u8, usize)> = keys.iter().copied().zip(0..).collect();
            expected.sort_by_key(|(key, _)| *key);
            let expected = expected.into_iter().map(|(key, tag)| tagged(key, tag)).collect();
            prop_assert_eq!(sorted, RecipeValue::List(expected));
        }

        #[test]
        fn merge_rejects_duplicate_keys(
            left in proptest::collection::btree_set(0u8..12, 0..6),
            right in proptest::collection::btree_set(0u8..12, 0..6),
        ) {
            let fixture = Fixture::new();
            let left: Vec<u8> = left.into_iter().collect();
            let right: Vec<u8> = right.into_iter().collect();
            let merged = apply(
                BuiltinId::Merge,
                vec![RecipeValue::List(vec![keyed_map(&left), keyed_map(&right)])],
                &fixture.scope(),
            );
            let disjoint = left.iter().all(|key| !right.contains(key));
            if disjoint {
                let mut all = left;
                all.extend(&right);
                prop_assert_eq!(merged, Ok(keyed_map(&all)));
            } else {
                let duplicate = matches!(merged, Err(RecipeError::DuplicateKey { .. }));
                prop_assert!(duplicate, "{:?}", merged);
            }
        }
    }

    #[test]
    fn fixture_addresses_are_distinct() {
        assert_ne!(POOL, TOKEN);
    }

    #[test]
    fn builtin_from_name_round_trips_all_variants() {
        for id in BuiltinId::ALL {
            assert_eq!(BuiltinId::from_name(id.name()), Some(id));
        }
        for reserved in RESERVED_BUILTINS {
            assert_eq!(BuiltinId::from_name(reserved), None);
        }
        assert_eq!(BuiltinId::from_name(""), None);
        assert_eq!(BuiltinId::from_name("not_a_builtin"), None);
    }

    #[test]
    fn same_set_handles_inline_and_spilled_lists_with_duplicates() {
        let fixture = Fixture::new();
        let make_addr = |idx: u16| {
            let mut bytes = [0u8; 20];
            let hi_lo = idx.to_be_bytes();
            bytes[18] = hi_lo[0];
            bytes[19] = hi_lo[1];
            RecipeValue::Address(Address::from(bytes))
        };

        for distinct_count in [12u16, 48u16] {
            let mut left = Vec::new();
            let mut right = Vec::new();
            for i in 0..distinct_count {
                left.push(make_addr(i));
                if i % 3 == 0 {
                    left.push(make_addr(i));
                }
            }
            for i in (0..distinct_count).rev() {
                right.push(make_addr(i));
                if i % 4 == 0 {
                    right.push(make_addr(i));
                }
            }
            assert_eq!(
                apply(
                    BuiltinId::SameSet,
                    vec![
                        RecipeValue::List(left.clone()),
                        RecipeValue::List(right.clone()),
                    ],
                    &fixture.scope(),
                ),
                Ok(RecipeValue::Bool(true)),
            );

            right.push(make_addr(distinct_count));
            assert_eq!(
                apply(
                    BuiltinId::SameSet,
                    vec![
                        RecipeValue::List(left.clone()),
                        RecipeValue::List(right.clone()),
                    ],
                    &fixture.scope(),
                ),
                Ok(RecipeValue::Bool(false)),
            );

            // Trailing non-address after an unmatched address must still return Kind error.
            let mut bad_right = right;
            bad_right.push(uint(99));
            assert_eq!(
                apply(
                    BuiltinId::SameSet,
                    vec![RecipeValue::List(left), RecipeValue::List(bad_right)],
                    &fixture.scope(),
                ),
                Err(RecipeError::Kind {
                    expected: "an address",
                }),
            );
        }

        assert_eq!(
            apply(
                BuiltinId::SameSet,
                vec![
                    RecipeValue::List(vec![uint(1)]),
                    RecipeValue::List(Vec::new()),
                ],
                &fixture.scope(),
            ),
            Err(RecipeError::Kind {
                expected: "an address",
            }),
        );
    }

    #[test]
    fn sort_by_handles_heterogeneous_tuple_field_orderings() {
        let fixture = Fixture::new();
        let row0 = RecipeValue::Tuple(vec![
            (Some(String::from("a")), uint(100)),
            (Some(String::from("k")), uint(30)),
        ]);
        let row1 = RecipeValue::Tuple(vec![
            (Some(String::from("k")), uint(10)),
            (Some(String::from("a")), uint(200)),
        ]);
        let row2 = RecipeValue::Tuple(vec![
            (Some(String::from("x")), uint(1)),
            (Some(String::from("y")), uint(2)),
            (Some(String::from("k")), uint(20)),
        ]);
        let sorted = apply(
            BuiltinId::SortBy,
            vec![
                RecipeValue::List(vec![row0.clone(), row1.clone(), row2.clone()]),
                text("k"),
            ],
            &fixture.scope(),
        )
        .expect("heterogeneous field order sorts");
        assert_eq!(sorted, RecipeValue::List(vec![row1, row2, row0]));

        let missing = apply(
            BuiltinId::SortBy,
            vec![
                RecipeValue::List(vec![RecipeValue::Tuple(vec![(
                    Some(String::from("other")),
                    uint(1),
                )])]),
                text("k"),
            ],
            &fixture.scope(),
        );
        assert_eq!(
            missing,
            Err(RecipeError::MissingKey {
                key: String::from("k"),
            }),
        );
    }

    #[test]
    fn flatten_rejects_non_list_inner_items() {
        let fixture = Fixture::new();
        assert_eq!(
            apply(
                BuiltinId::Flatten,
                vec![RecipeValue::List(vec![
                    RecipeValue::List(vec![uint(1), uint(2)]),
                    RecipeValue::List(vec![uint(3)]),
                ])],
                &fixture.scope(),
            ),
            Ok(RecipeValue::List(vec![uint(1), uint(2), uint(3)])),
        );
        assert_eq!(
            apply(
                BuiltinId::Flatten,
                vec![RecipeValue::List(vec![
                    RecipeValue::List(vec![uint(1)]),
                    uint(2),
                ])],
                &fixture.scope(),
            ),
            Err(RecipeError::Kind { expected: "a list" }),
        );
    }

    #[test]
    fn fast_mul_div_and_bps_math_matches_kernel_across_all_tiers() {
        let e18 = U256::from(1_000_000_000_000_000_000_u128);
        let samples = [
            U256::ZERO,
            U256::from(1_u64),
            U256::from(9_999_u64),
            U256::from(10_000_u64),
            U256::from(10_001_u64),
            e18,
            e18 * U256::from(1_234_567_891_u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX / 10_000),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1_u64),
            U256::from_limbs([0x1234_5678, 0x9abc_def0, 0x0fed_cba9, 0]),
            U256::MAX / U256::from(20_000_u64),
            U256::MAX / U256::from(2_u64),
            U256::MAX - U256::from(1_u64),
            U256::MAX,
        ];
        let denoms = [
            U256::ZERO,
            U256::from(1_u64),
            U256::from(3_u64),
            U256::from(10_000_u64),
            U256::from(u64::MAX),
            e18,
            U256::from(u128::MAX),
            U256::from_limbs([7, 0, 1, 0]),
            U256::MAX,
        ];

        for &lhs in &samples {
            for &rhs in &samples {
                for &denom in &denoms {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        let got = mul_div_u256("mul_div", lhs, rhs, denom, rounding);
                        let want = mul_div_512("mul_div", lhs, rhs, denom, rounding);
                        assert_eq!(got, want, "lhs={lhs} rhs={rhs} d={denom} r={rounding:?}");
                    }
                }
            }
        }

        for &amount in &samples {
            for bps_raw in [0_u32, 1, 33, 50, 250, 9_999, 10_000] {
                let bps = Bps::new(bps_raw).expect("valid bps");
                assert_eq!(
                    apply_bps_u256("apply_bps", amount, U256::from(bps_raw)),
                    mul_div_512(
                        "apply_bps",
                        amount,
                        U256::from(bps_raw),
                        U256::from(BPS_DENOMINATOR),
                        Rounding::Down,
                    ),
                    "apply_bps amount={amount} bps={bps_raw}"
                );
                assert_eq!(
                    min_out_u256("min_out", amount, bps),
                    mul_div_512(
                        "min_out",
                        amount,
                        U256::from(BPS_DENOMINATOR - bps_raw),
                        U256::from(BPS_DENOMINATOR),
                        Rounding::Down,
                    ),
                    "min_out amount={amount} bps={bps_raw}"
                );
                assert_eq!(
                    max_in_u256("max_in", amount, bps),
                    mul_div_512(
                        "max_in",
                        amount,
                        U256::from(BPS_DENOMINATOR + bps_raw),
                        U256::from(BPS_DENOMINATOR),
                        Rounding::Up,
                    ),
                    "max_in amount={amount} bps={bps_raw}"
                );
            }
            assert_eq!(
                apply_bps_u256("apply_bps", amount, U256::from(10_001_u64)),
                Err(RecipeError::invalid(
                    "apply_bps",
                    "basis points exceed 10000"
                ))
            );
            assert_eq!(
                apply_bps_u256("apply_bps", amount, U256::MAX),
                Err(RecipeError::invalid(
                    "apply_bps",
                    "basis points exceed 10000"
                ))
            );
        }
    }

    #[test]
    fn mul_div_pow2_matches_kernel_across_all_256_shifts_and_overflow_edges() {
        let edge_vals = [
            U256::ZERO,
            U256::from(1_u64),
            U256::from(2_u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::from_limbs([1, u64::MAX, 0xffff_ffff, 0]),
            U256::from(1_u64).wrapping_shl(255),
            U256::MAX.wrapping_sub(U256::from(1_u64)),
            U256::MAX,
        ];
        for shift in [
            0_usize, 1, 2, 31, 32, 63, 64, 65, 96, 127, 128, 129, 192, 254, 255,
        ] {
            let denom = U256::from(1_u64).wrapping_shl(shift);
            for &a in &edge_vals {
                for &b in &edge_vals {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        assert_eq!(
                            mul_div_u256("mul_div", a, b, denom, rounding),
                            mul_div_512("mul_div", a, b, denom, rounding),
                            "pow2 mismatch shift={shift} a={a} b={b} rounding={rounding:?}"
                        );
                    }
                }
            }
        }
        // Exhaustively verify every shift 0..256 on non-trivial 256-bit operands.
        let big_a = U256::from_limbs([
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0011_2233_4455_6677,
            0x0000_0000_0000_0003,
        ]);
        let big_b = U256::from_limbs([
            0xaaaa_bbbb_cccc_dddd,
            0x1111_2222_3333_4444,
            0x0000_ffff_0000_ffff,
            0x0000_0000_0000_0001,
        ]);
        for shift in 0_usize..256 {
            let denom = U256::from(1_u64).wrapping_shl(shift);
            for rounding in [Rounding::Down, Rounding::Up] {
                assert_eq!(
                    mul_div_u256("mul_div", big_a, big_b, denom, rounding),
                    mul_div_512("mul_div", big_a, big_b, denom, rounding),
                    "shift={shift} rounding={rounding:?}"
                );
            }
        }
    }

    #[test]
    fn merge_small_to_large_preserves_union_and_smallest_duplicate_key_error_order() {
        let make = |keys: &[u64]| -> RecipeValue {
            let mut m = BTreeMap::new();
            for &k in keys {
                m.insert(
                    MapKey::Uint(U256::from(k)),
                    RecipeValue::Uint(U256::from(k.saturating_mul(10))),
                );
            }
            RecipeValue::Map(m)
        };
        let big: Vec<u64> = (100_u64..300).collect();
        let small = [1_u64, 50, 500];
        let ab = super::merge(vec![make(&big), make(&small)]).expect("big+small");
        let ba = super::merge(vec![make(&small), make(&big)]).expect("small+big");
        assert_eq!(ab, ba);

        // Lexicographically smallest colliding key must win regardless of map size order,
        // and duplicate error in earlier map pair must trigger before a trailing non-map error.
        let dup_small = [5_u64, 150, 200];
        let err_ab = super::merge(vec![
            make(&big),
            make(&dup_small),
            RecipeValue::Uint(U256::ZERO),
        ])
        .expect_err("dup big+small");
        let err_ba = super::merge(vec![
            make(&dup_small),
            make(&big),
            RecipeValue::Uint(U256::ZERO),
        ])
        .expect_err("dup small+big");
        assert_eq!(
            err_ab,
            RecipeError::DuplicateKey {
                key: String::from("150")
            }
        );
        assert_eq!(err_ba, err_ab);
    }

    #[test]
    fn sort_by_radix_msd_sorted_and_mixed_paths_are_stable_and_exact() {
        let make_uint_tuple = |k: U256, id: u64| -> RecipeValue {
            RecipeValue::Tuple(vec![
                (Some(String::from("k")), RecipeValue::Uint(k)),
                (Some(String::from("id")), RecipeValue::Uint(U256::from(id))),
            ])
        };
        let as_list = |v: RecipeValue| -> Vec<RecipeValue> {
            match v {
                RecipeValue::List(items) => Some(items),
                _ => None,
            }
            .expect("expected list")
        };
        let extract_uint_pair = |v: &RecipeValue| -> (U256, U256) {
            match v {
                RecipeValue::Tuple(fs) => match (fs.first(), fs.get(1)) {
                    (Some((_, RecipeValue::Uint(k))), Some((_, RecipeValue::Uint(id)))) => {
                        Some((*k, *id))
                    }
                    _ => None,
                },
                _ => None,
            }
            .expect("expected uint tuple")
        };
        let extract_addr_pair = |v: &RecipeValue| -> (Address, U256) {
            match v {
                RecipeValue::Tuple(fs) => match (fs.first(), fs.get(1)) {
                    (Some((_, RecipeValue::Address(a))), Some((_, RecipeValue::Uint(id)))) => {
                        Some((*a, *id))
                    }
                    _ => None,
                },
                _ => None,
            }
            .expect("expected addr tuple")
        };

        // u64 radix (>= 64 items) with ties to verify stability
        let u64_items: Vec<RecipeValue> = (0_u64..96)
            .map(|i| make_uint_tuple(U256::from((i.wrapping_mul(37)) % 17), i))
            .collect();
        let out = as_list(super::sort_by(u64_items, "k").expect("u64 radix sort"));
        assert_eq!(out.len(), 96);
        for [a, b] in out.array_windows() {
            assert!(extract_uint_pair(a) < extract_uint_pair(b));
        }

        // u128 radix (>= 128 items) with ties
        let u128_items: Vec<RecipeValue> = (0_u64..160)
            .map(|i| {
                let hi = (i.wrapping_mul(13)) % 5;
                let lo = (i.wrapping_mul(29)) % 11;
                make_uint_tuple(U256::from_limbs([lo, hi, 0, 0]), i)
            })
            .collect();
        let out128 = as_list(super::sort_by(u128_items, "k").expect("u128 radix sort"));
        assert_eq!(out128.len(), 160);
        for [a, b] in out128.array_windows() {
            assert!(extract_uint_pair(a) < extract_uint_pair(b));
        }

        // Address MSD bucketed (>= 256 items) with ties
        let addr_items: Vec<RecipeValue> = (0_u64..300)
            .map(|i| {
                let b0 = u8::try_from((i.wrapping_mul(73)) % 256).unwrap_or(0);
                let b19 = u8::try_from(i % 7).unwrap_or(0);
                let mut bytes = [0_u8; 20];
                bytes[0] = b0;
                bytes[19] = b19;
                RecipeValue::Tuple(vec![
                    (
                        Some(String::from("a")),
                        RecipeValue::Address(Address::new(bytes)),
                    ),
                    (Some(String::from("id")), RecipeValue::Uint(U256::from(i))),
                ])
            })
            .collect();
        let out_a = as_list(super::sort_by(addr_items, "a").expect("addr msd sort"));
        assert_eq!(out_a.len(), 300);
        for [a, b] in out_a.array_windows() {
            assert!(extract_addr_pair(a) < extract_addr_pair(b));
        }

        // Mixed Address + Uint falls back cleanly to MapKey order (Address < Uint)
        let mixed = vec![
            RecipeValue::Tuple(vec![(
                Some(String::from("k")),
                RecipeValue::Uint(U256::from(1_u64)),
            )]),
            RecipeValue::Tuple(vec![(
                Some(String::from("k")),
                RecipeValue::Address(Address::repeat_byte(0xff)),
            )]),
        ];
        let out_m = as_list(super::sort_by(mixed, "k").expect("mixed sort"));
        assert!(matches!(
            out_m.first(),
            Some(RecipeValue::Tuple(fs)) if matches!(fs.first(), Some((_, RecipeValue::Address(_))))
        ));
    }

    #[test]
    fn join_key_and_flatten_fast_paths_match_canonical_formatting() {
        let addr = Address::repeat_byte(0xab);
        for v in [
            U256::ZERO,
            U256::from(7_u64),
            U256::from(42_u64),
            U256::from(999_u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::MAX,
        ] {
            let got =
                super::join_key(RecipeValue::Address(addr), &RecipeValue::Uint(v)).expect("jk");
            assert_eq!(
                got,
                RecipeValue::Text(format!("{}/{v}", addr.to_checksum(None)))
            );
            let got_text =
                super::join_key(RecipeValue::Text(String::from("p")), &RecipeValue::Uint(v))
                    .expect("jk text");
            assert_eq!(got_text, RecipeValue::Text(format!("p/{v}")));
        }

        // flatten skips leading empty lists and adopts first non-empty list cleanly
        let flat = super::flatten(vec![
            RecipeValue::List(Vec::new()),
            RecipeValue::List(vec![RecipeValue::Uint(U256::from(1_u64))]),
            RecipeValue::List(vec![RecipeValue::Uint(U256::from(2_u64))]),
        ])
        .expect("flatten");
        assert_eq!(
            flat,
            RecipeValue::List(vec![
                RecipeValue::Uint(U256::from(1_u64)),
                RecipeValue::Uint(U256::from(2_u64)),
            ])
        );
    }
}
