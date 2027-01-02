//! Provider recipes: the typed expression language of provider bodies (design §3.4, §3.5,
//! §5.1 "Recipe IR"; DD-03).
//!
//! A recipe goes through three pure steps:
//!
//! 1. [`lower`] turns a parsed HCL expression into a closed [`RecipeExpr`] tree. Builtins are
//!    resolved to a [`BuiltinId`]; a builtin a later phase adds is refused with `E1212`.
//! 2. [`typecheck`] types the tree against an [`Env`], which says where the expression sits
//!    ([`Site`]) and what each root holds, and returns a [`TypedExpr`] whose roots are resolved
//!    and whose implicit coercions are explicit [`Coercion`] nodes. Every `address` type
//!    carries its [`Provenance`]; [`check_call_provenance`] refuses a call argument of
//!    unproven origin (`E3108`, DD-44).
//! 3. [`eval()`] evaluates a typed tree against a [`Scope`] of concrete values. It does no I/O:
//!    an ABI call site evaluates to its calldata.
//!
//! The recipe IR never enters a digest or a file, so it has no serde form.

#![deny(clippy::arithmetic_side_effects)]

pub mod builtins;
pub mod eval;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use alloy_json_abi::JsonAbi;
use alloy_primitives::{Address, U256};
use hpm_domain::{DiagCode, Diagnostic, FileId, SourceSpan, Sym};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, ArgPath, ArgStep, FundingMode, IdentityKind, InitialPolicy, TransitionKey,
};
use smallvec::SmallVec;

pub use builtins::{BuiltinId, RESERVED_BUILTINS};
pub use eval::{
    LogValues, MapKey, PendingValues, PlanValues, PoolValues, RecipeError, RecipeValue, Scope, eval,
};

use crate::abi_shape::{AbiFunction, AbiShapeError, canonical_digits, output_value_shape};
use crate::ast::{AstArena, BinaryOpKind, ExprId, ExprKind, ObjectKeyKind, RangeSlice};
use crate::ast::{TraversalOpKind, UnaryOpKind};
use crate::observe::FastBytesBuildHasher;

type FastHashMap<K, V> = HashMap<K, V, FastBytesBuildHasher>;
type FastHashSet<K> = HashSet<K, FastBytesBuildHasher>;

/// Most elements a comprehension may iterate, and most a `range` may produce (design §3.4,
/// `E2112`).
pub const MAX_COLLECTION: usize = 256;

/// Most elements one evaluation may produce in all: one per comprehension iteration and one per
/// element a `range`, `flatten`, `concat` or `merge` returns.
///
/// Each comprehension is capped at [`MAX_COLLECTION`], but nesting multiplies the caps (three
/// levels are 2²⁴ body evaluations); this budget bounds the whole evaluation instead. A full
/// two-level nest over `range` produces 131,584 elements (each level's `range` and its
/// iterations), so the budget, 2¹⁸, admits it twice over and stops a third level early. The
/// outputs of `flatten`, `concat` and `merge` are not capped on their own (design §3.4 caps
/// none of them), only counted here.
pub const MAX_WORK: usize = 262_144;

/// Code of [`MAX_COLLECTION`] and [`MAX_WORK`] overruns.
///
pub(crate) const COLLECTION_CODE: DiagCode = DiagCode::E2112;

// ---------------------------------------------------------------------------------------------
// The untyped tree
// ---------------------------------------------------------------------------------------------

/// A recipe expression as written (design §5.1 "Recipe IR").
#[expect(
    clippy::exhaustive_enums,
    reason = "closed recipe expression forms (§3.4)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipeExpr {
    /// A literal.
    Literal {
        /// The value.
        value: Literal,
        /// Source span.
        span: SourceSpan,
    },
    /// A root and its first field: `self.asset`, `read.reserve`, `plan.amount`.
    Root {
        /// The root keyword.
        root: Root,
        /// The field after it.
        field: String,
        /// Source span.
        span: SourceSpan,
    },
    /// A comprehension variable.
    Local {
        /// Its name.
        name: String,
        /// Source span.
        span: SourceSpan,
    },
    /// `base.name`: a tuple component by name.
    Field {
        /// The tuple.
        base: Box<Self>,
        /// Component name.
        name: String,
        /// Source span.
        span: SourceSpan,
    },
    /// `base.0`: a tuple component by position.
    Position {
        /// The tuple.
        base: Box<Self>,
        /// Component position.
        index: u32,
        /// Source span.
        span: SourceSpan,
    },
    /// `base[key]`: a list element, a map value or a tuple component.
    Index {
        /// The collection.
        base: Box<Self>,
        /// The index or key.
        key: Box<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// `!x` or `-x`.
    Unary {
        /// The operator.
        op: UnaryOp,
        /// The operand.
        operand: Box<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// `a op b`.
    Binary {
        /// The operator.
        op: BinaryOp,
        /// Left operand.
        lhs: Box<Self>,
        /// Right operand.
        rhs: Box<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// `cond ? then : otherwise`.
    Conditional {
        /// The condition.
        condition: Box<Self>,
        /// Value when true.
        then: Box<Self>,
        /// Value when false.
        otherwise: Box<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// `[a, b]`.
    List {
        /// The elements.
        items: Vec<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// `{ name = value }`: a tuple with named fields.
    Object {
        /// The fields, in source order.
        fields: Vec<(String, Self)>,
        /// Source span.
        span: SourceSpan,
    },
    /// A list or map `for` comprehension.
    For(Box<Comprehension>),
    /// A builtin call.
    Builtin {
        /// The builtin.
        id: BuiltinId,
        /// Its arguments.
        args: Vec<Self>,
        /// Source span.
        span: SourceSpan,
    },
    /// An ABI call site `namespace::function(args)`.
    Call {
        /// The contract, deployment or interface namespace.
        namespace: String,
        /// The function name.
        function: String,
        /// Its arguments.
        args: Vec<Self>,
        /// Source span.
        span: SourceSpan,
    },
}

impl RecipeExpr {
    /// Source span of the whole expression.
    #[must_use]
    pub fn span(&self) -> SourceSpan {
        match self {
            Self::Literal { span, .. }
            | Self::Root { span, .. }
            | Self::Local { span, .. }
            | Self::Field { span, .. }
            | Self::Position { span, .. }
            | Self::Index { span, .. }
            | Self::Unary { span, .. }
            | Self::Binary { span, .. }
            | Self::Conditional { span, .. }
            | Self::List { span, .. }
            | Self::Object { span, .. }
            | Self::Builtin { span, .. }
            | Self::Call { span, .. } => *span,
            Self::For(comprehension) => comprehension.span,
        }
    }
}

/// `[for k, v in collection : value if filter]` or `{ for k, v in collection : key => value }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comprehension {
    /// The key variable (`k`): a list index or a map key.
    pub key_var: Option<String>,
    /// The value variable (`v`).
    pub value_var: String,
    /// The collection iterated.
    pub collection: RecipeExpr,
    /// The key of a map comprehension; `None` builds a list.
    pub key: Option<RecipeExpr>,
    /// The element or value built.
    pub value: RecipeExpr,
    /// Elements are kept only where this holds.
    pub filter: Option<RecipeExpr>,
    /// Source span.
    pub span: SourceSpan,
}

/// A literal value.
#[expect(clippy::exhaustive_enums, reason = "closed recipe literal kinds")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    /// `true` or `false`.
    Bool(bool),
    /// An unsigned integer.
    Uint(U256),
    /// A string.
    Text(String),
    /// An address constant. HCL has no address literal; the provider compiler builds one for a
    /// constant it resolves (for example an exported object's field), and its provenance is
    /// [`Provenance::Literal`].
    Address(Address),
}

/// A root of the recipe language (design §3.4 "Roots").
#[expect(clippy::exhaustive_enums, reason = "closed recipe roots (§3.4)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Root {
    /// `self.<attr>`, `self.account`, `self.chain`, `self.id`, `self.initial`.
    SelfRef,
    /// `read.<name>`.
    Read,
    /// `snapshot.timestamp`, `snapshot.number`.
    Snapshot,
    /// `contract.<c>`.
    Contract,
    /// `deployment.<d>`.
    Deployment,
    /// `each.key`, `each.value`.
    Each,
    /// `quote.<name>`.
    Quote,
    /// `plan.<v>`.
    Plan,
    /// `vars.<name>`.
    Vars,
    /// `pending.id`, `pending.included_at`.
    Pending,
    /// `log.<field>`, `log.emitter`, `log.origin`.
    Log,
    /// `pool.address`, `pool.family`.
    Pool,
}

impl Root {
    /// Every root.
    pub const ALL: [Self; 12] = [
        Self::SelfRef,
        Self::Read,
        Self::Snapshot,
        Self::Contract,
        Self::Deployment,
        Self::Each,
        Self::Quote,
        Self::Plan,
        Self::Vars,
        Self::Pending,
        Self::Log,
        Self::Pool,
    ];

    /// The keyword that names this root.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::SelfRef => "self",
            Self::Read => "read",
            Self::Snapshot => "snapshot",
            Self::Contract => "contract",
            Self::Deployment => "deployment",
            Self::Each => "each",
            Self::Quote => "quote",
            Self::Plan => "plan",
            Self::Vars => "vars",
            Self::Pending => "pending",
            Self::Log => "log",
            Self::Pool => "pool",
        }
    }

    /// The root a keyword names.
    #[must_use]
    pub fn from_keyword(keyword: &str) -> Option<Self> {
        match keyword {
            "self" => Some(Self::SelfRef),
            "read" => Some(Self::Read),
            "snapshot" => Some(Self::Snapshot),
            "contract" => Some(Self::Contract),
            "deployment" => Some(Self::Deployment),
            "each" => Some(Self::Each),
            "quote" => Some(Self::Quote),
            "plan" => Some(Self::Plan),
            "vars" => Some(Self::Vars),
            "pending" => Some(Self::Pending),
            "log" => Some(Self::Log),
            "pool" => Some(Self::Pool),
            _ => None,
        }
    }
}

/// A unary operator.
#[expect(clippy::exhaustive_enums, reason = "closed HCL unary operators")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// `!x`.
    Not,
    /// `-x` (refused by the type checker: recipe integers are unsigned).
    Neg,
}

/// A binary operator (design §3.4 "Operators").
#[expect(clippy::exhaustive_enums, reason = "closed recipe binary operators")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    /// `==`.
    Eq,
    /// `!=`.
    NotEq,
    /// `<`.
    Less,
    /// `<=`.
    LessEq,
    /// `>`.
    Greater,
    /// `>=`.
    GreaterEq,
    /// `+`.
    Add,
    /// `-` (a negative result is an error, never a wrap).
    Sub,
    /// `*`.
    Mul,
    /// `/` (floors).
    Div,
    /// `&&`.
    And,
    /// `||`.
    Or,
}

impl BinaryOp {
    const fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::NotEq => "!=",
            Self::Less => "<",
            Self::LessEq => "<=",
            Self::Greater => ">",
            Self::GreaterEq => ">=",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::And => "&&",
            Self::Or => "||",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lowering from the HCL AST
// ---------------------------------------------------------------------------------------------

/// Lowers the parsed expression `expr` of `arena` into a [`RecipeExpr`].
///
/// # Errors
///
/// Returns a diagnostic for a construct the recipe language does not have: `null`, string
/// interpolation, `%`, a splat or a computed object key (`E3107`), a float (`E0104`), a root
/// keyword without a field (`E2110`), an unknown builtin (`E2002`) or a builtin a later phase
/// adds (`E1212`).
pub fn lower(arena: &AstArena, expr: ExprId) -> Result<RecipeExpr, Diagnostic> {
    Lowering { arena }.expr(expr)
}

struct Lowering<'a> {
    arena: &'a AstArena,
}

impl Lowering<'_> {
    fn expr(&self, id: ExprId) -> Result<RecipeExpr, Diagnostic> {
        let node = self.arena.get_expr(id).ok_or_else(|| {
            error(
                DiagCode::E0001,
                SourceSpan::new(FileId(0), 0, 0),
                "malformed expression tree",
            )
        })?;
        let span = node.span;
        match node.kind {
            ExprKind::Null => Err(type_error(span, "`null` has no recipe type")),
            ExprKind::Bool(value) => Ok(literal(Literal::Bool(value), span)),
            ExprKind::Int { value, .. } => Ok(literal(Literal::Uint(U256::from(value)), span)),
            ExprKind::Float { .. } => Err(error(
                DiagCode::E0104,
                span,
                "a recipe has no floating-point numbers",
            )),
            ExprKind::String(sym) => Ok(literal(Literal::Text(self.text(sym, span)?), span)),
            ExprKind::TemplateString(_) | ExprKind::TemplateParts(_) => Err(type_error(
                span,
                "string interpolation is not part of the recipe language",
            )),
            ExprKind::Array(items) => Ok(RecipeExpr::List {
                items: self.exprs(items)?,
                span,
            }),
            ExprKind::Object(entries) => self.object(entries, span),
            ExprKind::Var(sym) => self.var(sym, span),
            ExprKind::Traversal { root, ops } => self.traversal(root, ops, span),
            ExprKind::FuncCall { ns, name, args, .. } => self.call(ns, name, args, span),
            ExprKind::Conditional {
                cond,
                then_expr,
                else_expr,
            } => Ok(RecipeExpr::Conditional {
                condition: Box::new(self.expr(cond)?),
                then: Box::new(self.expr(then_expr)?),
                otherwise: Box::new(self.expr(else_expr)?),
                span,
            }),
            ExprKind::Unary { op, expr } => Ok(RecipeExpr::Unary {
                op: match op {
                    UnaryOpKind::Not => UnaryOp::Not,
                    UnaryOpKind::Neg => UnaryOp::Neg,
                },
                operand: Box::new(self.expr(expr)?),
                span,
            }),
            ExprKind::Binary { op, lhs, rhs } => Ok(RecipeExpr::Binary {
                op: binary_op(op, span)?,
                lhs: Box::new(self.expr(lhs)?),
                rhs: Box::new(self.expr(rhs)?),
                span,
            }),
            ExprKind::ForExpr {
                key_var,
                value_var,
                collection,
                key_expr,
                value_expr,
                cond,
            } => {
                let key_var = key_var.map(|sym| self.local_name(sym, span)).transpose()?;
                let value_var = self.local_name(value_var, span)?;
                if key_var.as_deref() == Some(value_var.as_str()) {
                    return Err(type_error(span, format!("`for` binds `{value_var}` twice")));
                }
                Ok(RecipeExpr::For(Box::new(Comprehension {
                    key_var,
                    value_var,
                    collection: self.expr(collection)?,
                    key: key_expr.map(|key| self.expr(key)).transpose()?,
                    value: self.expr(value_expr)?,
                    filter: cond.map(|filter| self.expr(filter)).transpose()?,
                    span,
                })))
            }
        }
    }

    fn exprs(&self, range: RangeSlice) -> Result<Vec<RecipeExpr>, Diagnostic> {
        self.arena
            .expr_list(range)
            .iter()
            .map(|id| self.expr(*id))
            .collect()
    }

    fn text(&self, sym: Sym, span: SourceSpan) -> Result<String, Diagnostic> {
        self.arena
            .resolve(sym)
            .map(String::from)
            .ok_or_else(|| error(DiagCode::E0001, span, "unresolved symbol"))
    }

    fn local_name(&self, sym: Sym, span: SourceSpan) -> Result<String, Diagnostic> {
        let name = self.text(sym, span)?;
        if Root::from_keyword(&name).is_some() {
            return Err(type_error(
                span,
                format!("`{name}` is a recipe root and cannot name a `for` variable"),
            ));
        }
        Ok(name)
    }

    fn object(&self, entries: RangeSlice, span: SourceSpan) -> Result<RecipeExpr, Diagnostic> {
        let entry_slice = self.arena.object_entries(entries);
        let mut fields: Vec<(String, RecipeExpr)> = Vec::with_capacity(entry_slice.len());
        let mut seen_by_hash: Option<FastHashMap<u64, SmallVec<[usize; 2]>>> =
            (entry_slice.len() > 16).then(|| {
                FastHashMap::with_capacity_and_hasher(entry_slice.len(), FastBytesBuildHasher)
            });
        for entry in entry_slice {
            let name = match entry.key {
                ObjectKeyKind::Ident(sym) => self.text(sym, entry.key_span)?,
                ObjectKeyKind::Expr(key) => match self.expr(key)? {
                    RecipeExpr::Literal {
                        value: Literal::Text(name),
                        ..
                    } => name,
                    _ => {
                        return Err(type_error(
                            entry.key_span,
                            "a tuple field is named by an identifier; build a keyed map with a `for` comprehension",
                        ));
                    }
                },
            };
            let name_hash = if seen_by_hash.is_some() {
                fnv1a_hash(&name)
            } else {
                0
            };
            let is_duplicate = seen_by_hash.as_ref().map_or_else(
                || fields.iter().any(|(existing, _)| *existing == name),
                |seen| has_duplicate_field(&fields, seen, name_hash, &name),
            );
            if is_duplicate {
                return Err(type_error(
                    entry.key_span,
                    format!("field `{name}` is set twice"),
                ));
            }
            let value = self.expr(entry.value)?;
            let new_idx = fields.len();
            if let Some(seen) = seen_by_hash.as_mut() {
                seen.entry(name_hash).or_default().push(new_idx);
            }
            fields.push((name, value));
        }
        Ok(RecipeExpr::Object { fields, span })
    }

    fn var(&self, sym: Sym, span: SourceSpan) -> Result<RecipeExpr, Diagnostic> {
        let name = self.text(sym, span)?;
        if Root::from_keyword(&name).is_some() {
            return Err(error(
                DiagCode::E2110,
                span,
                format!("`{name}` needs a field, as in `{name}.<name>`"),
            ));
        }
        Ok(RecipeExpr::Local { name, span })
    }

    fn root_keyword(&self, root: ExprId) -> Option<(Root, SourceSpan)> {
        let node = self.arena.get_expr(root)?;
        let ExprKind::Var(sym) = node.kind else {
            return None;
        };
        Root::from_keyword(self.arena.resolve(sym)?).map(|keyword| (keyword, node.span))
    }

    fn traversal(
        &self,
        root: ExprId,
        ops: RangeSlice,
        span: SourceSpan,
    ) -> Result<RecipeExpr, Diagnostic> {
        let ops = self.arena.traversal_ops(ops);
        let through = |end: u32| SourceSpan::new(span.file_id, span.start, end);
        let (mut current, rest) = match self.root_keyword(root) {
            Some((keyword, root_span)) => {
                let named = ops
                    .split_first()
                    .and_then(|(first, rest)| match first.kind {
                        TraversalOpKind::GetAttr(field) => Some((field, first.span, rest)),
                        TraversalOpKind::Index(_)
                        | TraversalOpKind::LegacyIndex(_)
                        | TraversalOpKind::Splat => None,
                    });
                let Some((field, field_span, rest)) = named else {
                    let name = keyword.keyword();
                    return Err(error(
                        DiagCode::E2110,
                        root_span,
                        format!("`{name}` needs a field, as in `{name}.<name>`"),
                    ));
                };
                let root = RecipeExpr::Root {
                    root: keyword,
                    field: self.text(field, field_span)?,
                    span: through(field_span.end),
                };
                (root, rest)
            }
            None => (self.expr(root)?, ops),
        };
        for op in rest {
            let span = through(op.span.end);
            current = match op.kind {
                TraversalOpKind::GetAttr(name) => RecipeExpr::Field {
                    base: Box::new(current),
                    name: self.text(name, op.span)?,
                    span,
                },
                TraversalOpKind::Index(key) => RecipeExpr::Index {
                    base: Box::new(current),
                    key: Box::new(self.expr(key)?),
                    span,
                },
                TraversalOpKind::LegacyIndex(index) => RecipeExpr::Position {
                    base: Box::new(current),
                    index: u32::try_from(index)
                        .map_err(|_| error(DiagCode::E3100, op.span, "tuple position too large"))?,
                    span,
                },
                TraversalOpKind::Splat => {
                    return Err(type_error(
                        op.span,
                        "splat is not part of the recipe language; use a `for` comprehension",
                    ));
                }
            };
        }
        Ok(current)
    }

    fn call(
        &self,
        ns: Option<Sym>,
        name: Sym,
        args: RangeSlice,
        span: SourceSpan,
    ) -> Result<RecipeExpr, Diagnostic> {
        let function = self.text(name, span)?;
        let args = self.exprs(args)?;
        if let Some(ns) = ns {
            return Ok(RecipeExpr::Call {
                namespace: self.text(ns, span)?,
                function,
                args,
                span,
            });
        }
        if let Some(id) = BuiltinId::from_name(&function) {
            return Ok(RecipeExpr::Builtin { id, args, span });
        }
        if function == "erc721_minted" {
            return Err(error(
                DiagCode::E4102,
                span,
                "`erc721_minted` is a receipt expression and may only appear inside a `binds` block",
            ));
        }
        if RESERVED_BUILTINS.contains(&function.as_str()) {
            return Err(error(
                DiagCode::E1212,
                span,
                format!("builtin `{function}` is not supported in this release"),
            ));
        }
        Err(error(
            DiagCode::E2002,
            span,
            format!("unknown recipe builtin `{function}`"),
        ))
    }
}

fn binary_op(op: BinaryOpKind, span: SourceSpan) -> Result<BinaryOp, Diagnostic> {
    Ok(match op {
        BinaryOpKind::Eq => BinaryOp::Eq,
        BinaryOpKind::NotEq => BinaryOp::NotEq,
        BinaryOpKind::Less => BinaryOp::Less,
        BinaryOpKind::LessEq => BinaryOp::LessEq,
        BinaryOpKind::Greater => BinaryOp::Greater,
        BinaryOpKind::GreaterEq => BinaryOp::GreaterEq,
        BinaryOpKind::Plus => BinaryOp::Add,
        BinaryOpKind::Minus => BinaryOp::Sub,
        BinaryOpKind::Mul => BinaryOp::Mul,
        BinaryOpKind::Div => BinaryOp::Div,
        BinaryOpKind::And => BinaryOp::And,
        BinaryOpKind::Or => BinaryOp::Or,
        BinaryOpKind::Mod => {
            return Err(type_error(
                span,
                "operator `%` is not part of the recipe language",
            ));
        }
    })
}

const fn literal(value: Literal, span: SourceSpan) -> RecipeExpr {
    RecipeExpr::Literal { value, span }
}

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// Where an `address` value came from (design §3.5 "Address provenance", DD-44).
#[expect(clippy::exhaustive_enums, reason = "closed address origins")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provenance {
    /// `self.account`: the holder.
    Holder,
    /// `contract.<c>` or `deployment.<d>`: a manifest-pinned contract.
    Contract,
    /// A value read from a manifest-pinned contract (`manifest`, `clone_of`, `b20`, or
    /// transitively `attested_by` a manifest-pinned read).
    PinnedRead,
    /// A value read from an unpinned `observed()` target: not proven for call arguments or
    /// `attested_by` witnesses (`E3102` / `E3108`).
    ObservedRead,
    /// `zero_address()`.
    Zero,
    /// The token of a strategy-declared asset (`self.<asset attr>`, `self.initial.asset`).
    /// Strategy-declared tokens are pinned by `observed()` (design §3.3), and the call they are
    /// passed to has a pinned target. An asset built from an address (`native_if`, the
    /// address-to-asset coercion) keeps that address's origin instead.
    Asset,
    /// A strategy-declared `address` attribute: what the strategy file says, not proven.
    Declared,
    /// An address constant.
    Literal,
    /// A field of a matched event log.
    Event,
    /// A venue's candidate pool (`pool.address`).
    Candidate,
}

impl Provenance {
    /// Whether an address of this origin may be passed to a `call` (design §3.5).
    #[must_use]
    pub const fn is_proven(self) -> bool {
        matches!(
            self,
            Self::Holder | Self::Contract | Self::PinnedRead | Self::Zero | Self::Asset
        )
    }

    /// Origin of a value that is either `self` or `other`: the unproven one if either is.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        if self.is_proven() && !other.is_proven() {
            other
        } else {
            self
        }
    }

    const fn describe(self) -> &'static str {
        match self {
            Self::Holder => "the holder",
            Self::Contract => "a pinned contract",
            Self::PinnedRead => "a pinned read",
            Self::ObservedRead => "an unpinned observed() read",
            Self::Zero => "zero_address()",
            Self::Asset => "an asset's token",
            Self::Declared => "a strategy-declared address",
            Self::Literal => "an address constant",
            Self::Event => "an event field",
            Self::Candidate => "a candidate pool",
        }
    }
}

/// The type of a recipe value (design §3.4 "Types").
#[expect(clippy::exhaustive_enums, reason = "closed recipe types (§3.4)")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipeType {
    /// `bool`.
    Bool,
    /// `uint`: a `U256`.
    Uint,
    /// `int`: an `I256` (read from an ABI; recipes compare and pass it, never compute with it).
    Int,
    /// `address`, with where it came from.
    Address(Provenance),
    /// `bytes`.
    Bytes,
    /// `bytesN` (`bytes32` is `FixedBytes(32)`).
    FixedBytes(u8),
    /// `string`.
    Text,
    /// `asset`: native or an ERC-20 on `self.chain`, with the origin of its token address.
    Asset(Provenance),
    /// `quantity`: an amount in an asset's smallest units; usable as a `uint`.
    Quantity,
    /// `bps`: a basis-point share; usable as a `uint`.
    Bps,
    /// `list<T>`.
    List(Box<Self>),
    /// `map<K, V>`; keys are `string`, `address` or `uint`.
    Map(Box<Self>, Box<Self>),
    /// `tuple{…}`, with each field's name if it has one.
    Tuple(Vec<(Option<String>, Self)>),
    /// What `reversible()`, `permanent()`, `locked_until(t)` and `queued_exit(s)` build.
    Reversibility,
    /// An ABI call site whose result has this type. It is not a value: it only stands as the
    /// `call` of a read, quote, call or verify block.
    Call(Box<Self>),
    /// The element type of an empty list literal; it fits any type.
    Nothing,
}

impl RecipeType {
    /// An `address` as an expected type; provenance is not part of assignability.
    #[must_use]
    pub const fn address() -> Self {
        Self::Address(Provenance::Literal)
    }

    /// The recipe type of an ABI shape, with `provenance` on every address in it.
    #[must_use]
    pub fn of_shape(shape: &AbiShape, provenance: Provenance) -> Self {
        match shape {
            AbiShape::Scalar(scalar) => match *scalar {
                AbiScalar::Bool => Self::Bool,
                AbiScalar::Uint(_) => Self::Uint,
                AbiScalar::Int(_) => Self::Int,
                AbiScalar::Address => Self::Address(provenance),
                AbiScalar::FixedBytes(len) => Self::FixedBytes(len),
                AbiScalar::Bytes => Self::Bytes,
                AbiScalar::String => Self::Text,
            },
            AbiShape::Tuple(components) => Self::Tuple(
                components
                    .iter()
                    .map(|(name, component)| {
                        (
                            name.as_deref().map(String::from),
                            Self::of_shape(component, provenance),
                        )
                    })
                    .collect(),
            ),
            AbiShape::Array(element) | AbiShape::FixedArray(element, _) => {
                Self::List(Box::new(Self::of_shape(element, provenance)))
            }
        }
    }

    /// Rewrites every [`Provenance::PinnedRead`] leaf inside `self` to `provenance` (used when
    /// stamping the return type of a provider read according to its [`crate::provider::ProviderPin`]).
    #[must_use]
    pub fn with_read_provenance(self, provenance: Provenance) -> Self {
        match self {
            Self::Address(Provenance::PinnedRead) => Self::Address(provenance),
            Self::Asset(Provenance::PinnedRead) => Self::Asset(provenance),
            Self::List(item) => Self::List(Box::new(item.with_read_provenance(provenance))),
            Self::Map(key, value) => Self::Map(
                Box::new(key.with_read_provenance(provenance)),
                Box::new(value.with_read_provenance(provenance)),
            ),
            Self::Tuple(fields) => Self::Tuple(
                fields
                    .into_iter()
                    .map(|(name, ty)| (name, ty.with_read_provenance(provenance)))
                    .collect(),
            ),
            Self::Call(result) => Self::Call(Box::new(result.with_read_provenance(provenance))),
            other => other,
        }
    }

    /// Whether a value of this type may stand where `expected` is wanted, without conversion.
    ///
    /// Provenance is ignored; `uint`, `quantity` and `bps` are distinct numeric units and do NOT
    /// implicitly fit one another; [`RecipeType::Nothing`] fits anything; two fully named tuples
    /// fit when they have the same field names, in any order.
    #[must_use]
    pub fn fits(&self, expected: &Self) -> bool {
        match (self, expected) {
            (Self::Nothing, _)
            | (Self::Address(_), Self::Address(_))
            | (Self::Asset(_), Self::Asset(_)) => true,
            (Self::List(item), Self::List(want)) => item.fits(want),
            (Self::Map(key, value), Self::Map(want_key, want_value)) => {
                key.fits(want_key) && value.fits(want_value)
            }
            (Self::Tuple(fields), Self::Tuple(want)) => tuple_types_match(fields, want, Self::fits),
            _ => self == expected,
        }
    }

    /// The type of a value that is either a `self` or an `other` value, if they are compatible.
    ///
    /// Two tuples unify only with the same field names in the same order: a projection reads a
    /// field by position, so one type must describe both values' layouts.
    #[must_use]
    pub fn unify(&self, other: &Self) -> Option<Self> {
        Some(match (self, other) {
            (Self::Call(_), _) | (_, Self::Call(_)) => return None,
            (Self::Nothing, any) | (any, Self::Nothing) => any.clone(),
            (Self::Bool, Self::Bool) => Self::Bool,
            (Self::Uint, Self::Uint) => Self::Uint,
            (Self::Int, Self::Int) => Self::Int,
            (Self::Quantity, Self::Quantity) => Self::Quantity,
            (Self::Bps, Self::Bps) => Self::Bps,
            (Self::Bytes, Self::Bytes) => Self::Bytes,
            (Self::FixedBytes(left), Self::FixedBytes(right)) if left == right => {
                Self::FixedBytes(*left)
            }
            (Self::Text, Self::Text) => Self::Text,
            (Self::Reversibility, Self::Reversibility) => Self::Reversibility,
            (Self::Address(left), Self::Address(right)) => Self::Address(left.join(*right)),
            (Self::Asset(left), Self::Asset(right)) => Self::Asset(left.join(*right)),
            (Self::List(left), Self::List(right)) => Self::List(Box::new(left.unify(right)?)),
            (Self::Map(left_key, left), Self::Map(right_key, right)) => Self::Map(
                Box::new(left_key.unify(right_key)?),
                Box::new(left.unify(right)?),
            ),
            (Self::Tuple(left), Self::Tuple(right)) if left.len() == right.len() => Self::Tuple(
                left.iter()
                    .zip(right)
                    .map(|((name, field), (other_name, other))| {
                        (name == other_name).then_some(())?;
                        Some((name.as_deref().map(String::from), field.unify(other)?))
                    })
                    .collect::<Option<_>>()?,
            ),
            _ => return None,
        })
    }

    /// The element type of a list or the value type of a map.
    #[must_use]
    pub fn item(&self) -> Option<Self> {
        match self {
            Self::List(item) | Self::Map(_, item) => Some((**item).clone()),
            _ => None,
        }
    }

    /// The type of what indexes a list (`uint`) or a map (its key type).
    #[must_use]
    pub fn key(&self) -> Option<Self> {
        match self {
            Self::List(_) => Some(Self::Uint),
            Self::Map(key, _) => Some((**key).clone()),
            _ => None,
        }
    }

    /// The type of a tuple's component at `position`.
    #[must_use]
    pub fn component(&self, position: usize) -> Option<Self> {
        match self {
            Self::Tuple(fields) => fields.get(position).map(|(_, field)| field.clone()),
            _ => None,
        }
    }

    /// The key type a map keyed by values of this type has, if any.
    const fn as_map_key(&self) -> Option<Self> {
        match self {
            Self::Text => Some(Self::Text),
            Self::Address(provenance) => Some(Self::Address(*provenance)),
            Self::Uint => Some(Self::Uint),
            _ => None,
        }
    }

    const fn is_arithmetic_numeric(&self) -> bool {
        matches!(self, Self::Uint | Self::Quantity | Self::Nothing)
    }
}

/// Deterministic 64-bit FNV-1a hash used for large object/tuple field deduplication.
fn fnv1a_hash(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in text.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Checks whether `name` already exists in `fields` using a hash-bucket index with exact string
/// verification to handle hash collisions soundly.
fn has_duplicate_field<T, S: std::hash::BuildHasher>(
    fields: &[(String, T)],
    seen: &HashMap<u64, SmallVec<[usize; 2]>, S>,
    hash: u64,
    name: &str,
) -> bool {
    seen.get(&hash).is_some_and(|bucket| {
        bucket.iter().any(|&idx| {
            fields
                .get(idx)
                .is_some_and(|(existing, _)| existing == name)
        })
    })
}

/// Checks whether every paired field of `fields` and `want` satisfies `pred`, without allocating
/// an intermediate pair vector. Uses O(F) positional matching when names align, zero-alloc scans
/// for small tuples (`<= 16`), and an O(F) hash lookup for larger reordered named tuples.
fn tuple_types_match<R>(
    fields: &[(Option<String>, RecipeType)],
    want: &[(Option<String>, R)],
    pred: impl Fn(&RecipeType, &R) -> bool,
) -> bool {
    if fields.len() != want.len() {
        return false;
    }
    if fields
        .iter()
        .zip(want)
        .all(|((left, _), (right, _))| left == right)
    {
        return fields
            .iter()
            .zip(want)
            .all(|((_, field), (_, want_ty))| pred(field, want_ty));
    }
    let all_named =
        fields.iter().all(|(n, _)| n.is_some()) && want.iter().all(|(n, _)| n.is_some());
    if !all_named {
        return false;
    }
    if fields.len() <= 16 {
        return fields.iter().all(|(name, field)| {
            want.iter()
                .find(|(other, _)| other == name)
                .is_some_and(|(_, other)| pred(field, other))
        });
    }
    let mut want_by_name: FastHashMap<&str, &R> =
        FastHashMap::with_capacity_and_hasher(want.len(), FastBytesBuildHasher);
    for (name, want_ty) in want {
        if let Some(name) = name.as_deref() {
            want_by_name.entry(name).or_insert(want_ty);
        }
    }
    fields.iter().all(|(name, field)| {
        name.as_deref()
            .and_then(|n| want_by_name.get(n).copied())
            .is_some_and(|other| pred(field, other))
    })
}

impl fmt::Display for RecipeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool => f.write_str("bool"),
            Self::Uint => f.write_str("uint"),
            Self::Int => f.write_str("int"),
            Self::Address(_) => f.write_str("address"),
            Self::Bytes => f.write_str("bytes"),
            Self::FixedBytes(len) => write!(f, "bytes{len}"),
            Self::Text => f.write_str("string"),
            Self::Asset(_) => f.write_str("asset"),
            Self::Quantity => f.write_str("quantity"),
            Self::Bps => f.write_str("bps"),
            Self::List(item) => write!(f, "list<{item}>"),
            Self::Map(key, value) => write!(f, "map<{key}, {value}>"),
            Self::Tuple(fields) => {
                f.write_str("tuple{")?;
                for (position, (name, field)) in fields.iter().enumerate() {
                    if position > 0 {
                        f.write_str(", ")?;
                    }
                    match name {
                        Some(name) => write!(f, "{name}: {field}")?,
                        None => write!(f, "{position}: {field}")?,
                    }
                }
                f.write_str("}")
            }
            Self::Reversibility => f.write_str("reversibility"),
            Self::Call(result) => write!(f, "call -> {result}"),
            Self::Nothing => f.write_str("nothing"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The environment
// ---------------------------------------------------------------------------------------------

/// Where in a provider an expression sits; it decides which roots exist (design §3.4, §3.5).
#[expect(clippy::exhaustive_enums, reason = "closed recipe sites")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Site {
    /// `observe`, `import` and `valuation`: reads only.
    Observe,
    /// An action of this kind.
    Action {
        /// The action (its attribute, for `update`, is not consulted).
        transition: TransitionKey,
        /// Which part of the action.
        part: ActionPart,
    },
    /// A venue's `eligibility` read template.
    Eligibility,
}

/// Part of an action, for the roots that exist in one block only.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed action parts with their own roots"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionPart {
    /// The action body.
    Body,
    /// A deferred action's `settle` block: `pending.*` exists.
    Settle,
    /// A `yields_discovered` block: `log.*` exists.
    YieldsDiscovered,
}

/// The functions of one contract, deployment or interface namespace, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Namespace {
    functions: BTreeMap<String, Vec<Arc<AbiFunction>>>,
    unsupported: BTreeMap<String, AbiShapeError>,
}

impl Namespace {
    /// Builds the namespace of every function of `abi`.
    ///
    /// A function whose parameters a recipe cannot use (a `function`-typed or `fixedMxN`
    /// parameter) does not make the namespace unusable: it is recorded, and only a recipe that
    /// calls a function of that name with no usable overload is refused with its error.
    #[must_use]
    pub fn from_abi(abi: &JsonAbi) -> Self {
        let mut namespace = Self::default();
        for function in abi.functions() {
            match AbiFunction::from_function(function) {
                Ok(function) => namespace.insert(function),
                Err(err) => {
                    namespace
                        .unsupported
                        .entry(String::from(function.name.as_str()))
                        .or_insert(err);
                }
            }
        }
        namespace
    }

    /// Builds a namespace containing only the overloads of `fn_name` from `abi`.
    ///
    /// Queries only `abi.functions.get(fn_name)` (`O(log F)` in the number of functions) rather
    /// than hashing and parsing every function in a large ABI when type-checking a single call.
    #[must_use]
    pub fn from_abi_for_function(abi: &JsonAbi, fn_name: &str) -> Self {
        let mut namespace = Self::default();
        namespace.insert_abi_function(abi, fn_name);
        namespace
    }

    /// Inserts all overloads of `fn_name` from `abi` if not already loaded into this namespace.
    pub(crate) fn insert_abi_function(&mut self, abi: &JsonAbi, fn_name: &str) {
        if self.functions.contains_key(fn_name) || self.unsupported.contains_key(fn_name) {
            return;
        }
        let Some(overloads) = abi.functions.get(fn_name) else {
            return;
        };
        for function in overloads {
            match AbiFunction::from_function(function) {
                Ok(function) => self.insert(function),
                Err(err) => {
                    self.unsupported
                        .entry(String::from(function.name.as_str()))
                        .or_insert(err);
                }
            }
        }
    }

    /// Builds a namespace containing only the functions referenced under `target_ns` inside `expr`.
    #[must_use]
    pub(crate) fn from_abi_for_expr(abi: &JsonAbi, target_ns: &str, expr: &RecipeExpr) -> Self {
        let mut namespace = Self::default();
        namespace.collect_abi_functions_for_expr(abi, target_ns, expr);
        namespace
    }

    fn collect_abi_functions_for_expr(
        &mut self,
        abi: &JsonAbi,
        target_ns: &str,
        expr: &RecipeExpr,
    ) {
        match expr {
            RecipeExpr::Literal { .. } | RecipeExpr::Root { .. } | RecipeExpr::Local { .. } => {}
            RecipeExpr::Field { base, .. }
            | RecipeExpr::Position { base, .. }
            | RecipeExpr::Unary { operand: base, .. } => {
                self.collect_abi_functions_for_expr(abi, target_ns, base);
            }
            RecipeExpr::Index { base, key, .. } => {
                self.collect_abi_functions_for_expr(abi, target_ns, base);
                self.collect_abi_functions_for_expr(abi, target_ns, key);
            }
            RecipeExpr::Binary { lhs, rhs, .. } => {
                self.collect_abi_functions_for_expr(abi, target_ns, lhs);
                self.collect_abi_functions_for_expr(abi, target_ns, rhs);
            }
            RecipeExpr::Conditional {
                condition,
                then,
                otherwise,
                ..
            } => {
                self.collect_abi_functions_for_expr(abi, target_ns, condition);
                self.collect_abi_functions_for_expr(abi, target_ns, then);
                self.collect_abi_functions_for_expr(abi, target_ns, otherwise);
            }
            RecipeExpr::List { items, .. } | RecipeExpr::Builtin { args: items, .. } => {
                for item in items {
                    self.collect_abi_functions_for_expr(abi, target_ns, item);
                }
            }
            RecipeExpr::Object { fields, .. } => {
                for (_, val) in fields {
                    self.collect_abi_functions_for_expr(abi, target_ns, val);
                }
            }
            RecipeExpr::For(comprehension) => {
                self.collect_abi_functions_for_expr(abi, target_ns, &comprehension.collection);
                if let Some(key) = &comprehension.key {
                    self.collect_abi_functions_for_expr(abi, target_ns, key);
                }
                self.collect_abi_functions_for_expr(abi, target_ns, &comprehension.value);
                if let Some(filter) = &comprehension.filter {
                    self.collect_abi_functions_for_expr(abi, target_ns, filter);
                }
            }
            RecipeExpr::Call {
                namespace,
                function,
                args,
                ..
            } => {
                if namespace == target_ns {
                    self.insert_abi_function(abi, function);
                }
                for arg in args {
                    self.collect_abi_functions_for_expr(abi, target_ns, arg);
                }
            }
        }
    }

    /// Adds one function (an overload when the name exists).
    pub fn insert(&mut self, function: AbiFunction) {
        self.functions
            .entry(String::from(function.name.as_str()))
            .or_default()
            .push(Arc::new(function));
    }

    /// The overloads of `name`.
    #[must_use]
    pub fn overloads(&self, name: &str) -> &[Arc<AbiFunction>] {
        self.functions.get(name).map_or(&[], Vec::as_slice)
    }

    /// Why an overload of `name` could not be built, if one could not.
    #[must_use]
    pub fn unsupported(&self, name: &str) -> Option<&AbiShapeError> {
        self.unsupported.get(name)
    }
}

/// What the type checker knows about an expression's surroundings.
///
/// Built by the provider compiler per expression. Maps hold the types of what is visible
/// there: `reads` holds only the reads an expression may see (earlier reads for a read's
/// `target` and `pin`), `vars` only the vars declared before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Env {
    /// Where the expression sits.
    pub site: Site,
    /// Whether `self.id` exists (bound identity).
    pub identity: IdentityKind,
    /// Whether `self.initial` exists.
    pub initial: InitialPolicy,
    /// Whether `plan.amount0` and `plan.amount1` exist.
    pub funding: FundingMode,
    /// `self.<attr>` types.
    pub attrs: BTreeMap<String, RecipeType>,
    /// `read.<name>` types.
    pub reads: BTreeMap<String, RecipeType>,
    /// `contract.<c>` names.
    pub contracts: BTreeSet<String>,
    /// `deployment.<d>` names.
    pub deployments: BTreeSet<String>,
    /// ABI call namespaces.
    pub namespaces: BTreeMap<String, Namespace>,
    /// The element type of the enclosing `for_each`, if any (`each.key` is a `string`).
    pub each: Option<RecipeType>,
    /// `quote.<name>` types.
    pub quotes: BTreeMap<String, RecipeType>,
    /// `vars.<name>` types.
    pub vars: BTreeMap<String, RecipeType>,
    /// `log.<field>` types of the matched event.
    pub log: BTreeMap<String, RecipeType>,
}

impl Env {
    /// An environment at `site` with nothing declared: derived identity, no `initial`, single
    /// funding.
    #[must_use]
    pub const fn new(site: Site) -> Self {
        Self {
            site,
            identity: IdentityKind::Derived,
            initial: InitialPolicy::Refused,
            funding: FundingMode::Single,
            attrs: BTreeMap::new(),
            reads: BTreeMap::new(),
            contracts: BTreeSet::new(),
            deployments: BTreeSet::new(),
            namespaces: BTreeMap::new(),
            each: None,
            quotes: BTreeMap::new(),
            vars: BTreeMap::new(),
            log: BTreeMap::new(),
        }
    }

    const fn action(&self) -> Option<(&TransitionKey, ActionPart)> {
        match &self.site {
            Site::Action { transition, part } => Some((transition, *part)),
            Site::Observe | Site::Eligibility => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The typed tree
// ---------------------------------------------------------------------------------------------

/// A type-checked recipe expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedExpr {
    /// Its type.
    pub ty: RecipeType,
    /// Source span.
    pub span: SourceSpan,
    /// The resolved expression.
    pub node: Node,
}

/// A resolved recipe expression.
#[expect(clippy::exhaustive_enums, reason = "closed typed recipe forms")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A literal.
    Literal(Literal),
    /// A resolved root.
    Slot(Slot),
    /// A comprehension variable.
    Local(String),
    /// A tuple component, by position.
    Field {
        /// The tuple.
        base: Box<TypedExpr>,
        /// Component position.
        position: usize,
        /// The component's name in the tuple's type, if it has one. Evaluation checks that the
        /// value's field at `position` has this name, so a value built in another field order
        /// than its type fails instead of yielding the wrong field.
        name: Option<String>,
    },
    /// A list element or a map value.
    Index {
        /// The collection.
        base: Box<TypedExpr>,
        /// The index or key.
        key: Box<TypedExpr>,
    },
    /// `!x`.
    Not(Box<TypedExpr>),
    /// `a op b`.
    Binary {
        /// The operator.
        op: BinaryOp,
        /// Left operand.
        lhs: Box<TypedExpr>,
        /// Right operand.
        rhs: Box<TypedExpr>,
    },
    /// `cond ? then : otherwise`.
    Conditional {
        /// The condition.
        condition: Box<TypedExpr>,
        /// Value when true.
        then: Box<TypedExpr>,
        /// Value when false.
        otherwise: Box<TypedExpr>,
    },
    /// A list literal.
    List(Vec<TypedExpr>),
    /// A tuple literal.
    Tuple(Vec<(Option<String>, TypedExpr)>),
    /// A comprehension.
    For(Box<TypedFor>),
    /// A builtin call.
    Builtin {
        /// The builtin.
        id: BuiltinId,
        /// Its arguments, coerced to its parameters.
        args: Vec<TypedExpr>,
    },
    /// An ABI call site.
    Call {
        /// The selected overload.
        function: Arc<AbiFunction>,
        /// Its arguments, coerced to its parameters.
        args: Vec<TypedExpr>,
    },
    /// An implicit conversion (design §3.4 "Coercions").
    Coerce {
        /// The conversion.
        coercion: Coercion,
        /// The converted expression.
        inner: Box<TypedExpr>,
    },
}

/// A typed comprehension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedFor {
    /// The key variable.
    pub key_var: Option<String>,
    /// The value variable.
    pub value_var: String,
    /// The collection iterated.
    pub collection: TypedExpr,
    /// The key of a map comprehension.
    pub key: Option<TypedExpr>,
    /// The element or value built.
    pub value: TypedExpr,
    /// The filter.
    pub filter: Option<TypedExpr>,
}

/// A resolved root.
#[expect(clippy::exhaustive_enums, reason = "closed resolved roots (§3.4)")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// `self.account`.
    Account,
    /// `self.chain`: the numeric chain id.
    Chain,
    /// `self.id`.
    Id,
    /// `self.initial`: `tuple{asset, amount}`.
    Initial,
    /// `self.<attr>`.
    Attr(String),
    /// `read.<name>`.
    Read(String),
    /// `snapshot.timestamp`.
    Timestamp,
    /// `snapshot.number`.
    Number,
    /// `contract.<c>`.
    Contract(String),
    /// `deployment.<d>`.
    Deployment(String),
    /// `each.key`.
    EachKey,
    /// `each.value`.
    EachValue,
    /// `quote.<name>`.
    Quote(String),
    /// `plan.<v>`.
    Plan(PlanVar),
    /// `vars.<name>`.
    Var(String),
    /// `pending.id`.
    PendingId,
    /// `pending.included_at`.
    PendingIncludedAt,
    /// `log.<field>`.
    LogField(String),
    /// `log.emitter`.
    LogEmitter,
    /// `log.origin`.
    LogOrigin,
    /// `pool.address`.
    PoolAddress,
    /// `pool.family`.
    PoolFamily,
}

/// A plan variable (design §3.3 "Action kinds and plan variables").
#[expect(clippy::exhaustive_enums, reason = "closed plan variables (§3.3)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanVar {
    /// `plan.amount`: `create`, `increase`, `decrease`.
    Amount,
    /// `plan.amount0`: `create`, `increase` with `funding = clmm_pair`.
    Amount0,
    /// `plan.amount1`: `create`, `increase` with `funding = clmm_pair`.
    Amount1,
    /// `plan.coupled_increase`: `update`.
    CoupledIncrease,
    /// `plan.observed`: `destroy`.
    Observed,
    /// `plan.deadline`: every action.
    Deadline,
}

impl PlanVar {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "amount" => Self::Amount,
            "amount0" => Self::Amount0,
            "amount1" => Self::Amount1,
            "coupled_increase" => Self::CoupledIncrease,
            "observed" => Self::Observed,
            "deadline" => Self::Deadline,
            _ => return None,
        })
    }

    /// Whether an action of kind `transition` with `funding` gets this variable.
    #[must_use]
    pub const fn available(self, transition: &TransitionKey, funding: FundingMode) -> bool {
        match self {
            Self::Amount => matches!(
                transition,
                TransitionKey::Create | TransitionKey::Increase | TransitionKey::Decrease
            ),
            Self::Amount0 | Self::Amount1 => {
                matches!(transition, TransitionKey::Create | TransitionKey::Increase)
                    && matches!(funding, FundingMode::ClmmPair)
            }
            Self::CoupledIncrease => matches!(transition, TransitionKey::Update(_)),
            Self::Observed => matches!(transition, TransitionKey::Destroy),
            Self::Deadline => true,
        }
    }
}

/// An implicit conversion (design §3.4 "Coercions").
#[expect(clippy::exhaustive_enums, reason = "closed implicit coercions (§3.4)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Coercion {
    /// An asset where an address is expected: its token address (a native asset is `E3101`).
    AssetToAddress,
    /// An address where an asset is expected: the ERC-20 at that address on `self.chain`.
    AddressToAsset,
    /// An address used as a key of a `string`-keyed map: its checksummed text.
    AddressToText,
}

// ---------------------------------------------------------------------------------------------
// The type checker
// ---------------------------------------------------------------------------------------------

/// Types `expr` in `env` (design §3.5).
///
/// # Errors
///
/// Returns the first diagnostic: an unknown root or field (`E2110`), a plan-stage value in an
/// observe expression (`E4100`), a plan variable the action kind does not get (`E4101`), a
/// `log` or `pending` expression outside its block (`E4102`), an unknown projection (`E3100`),
/// a call or builtin argument that does not fit (`E3101`), an unknown ABI function (`E3002`) or
/// any other type error (`E3107`).
pub fn typecheck(expr: &RecipeExpr, env: &Env) -> Result<TypedExpr, Diagnostic> {
    Checker {
        env,
        locals: Vec::new(),
        abi_override: None,
    }
    .check(expr)
}

pub(crate) fn typecheck_with_abi(
    expr: &RecipeExpr,
    env: &Env,
    name: &str,
    abi: &Namespace,
) -> Result<TypedExpr, Diagnostic> {
    Checker {
        env,
        locals: Vec::new(),
        abi_override: Some((name, abi)),
    }
    .check(expr)
}

struct Checker<'e> {
    env: &'e Env,
    locals: Vec<(String, RecipeType)>,
    abi_override: Option<(&'e str, &'e Namespace)>,
}

impl Checker<'_> {
    fn check(&mut self, expr: &RecipeExpr) -> Result<TypedExpr, Diagnostic> {
        match expr {
            RecipeExpr::Literal { value, span } => Ok(typed_literal(value, *span)),
            RecipeExpr::Root { root, field, span } => self.root(*root, field, *span),
            RecipeExpr::Local { name, span } => self.local(name, *span),
            RecipeExpr::Field { base, name, span } => field(self.check(base)?, name, *span),
            RecipeExpr::Position { base, index, span } => {
                position(self.check(base)?, *index, *span)
            }
            RecipeExpr::Index { base, key, span } => {
                index(self.check(base)?, self.check(key)?, *span)
            }
            RecipeExpr::Unary { op, operand, span } => unary(*op, self.check(operand)?, *span),
            RecipeExpr::Binary { op, lhs, rhs, span } => {
                binary(*op, self.check(lhs)?, self.check(rhs)?, *span)
            }
            RecipeExpr::Conditional {
                condition,
                then,
                otherwise,
                span,
            } => conditional(
                self.check(condition)?,
                self.check(then)?,
                self.check(otherwise)?,
                *span,
            ),
            RecipeExpr::List { items, span } => list(self.checks(items)?, *span),
            RecipeExpr::Object { fields, span } => {
                let mut typed = Vec::with_capacity(fields.len());
                for (name, value) in fields {
                    typed.push((Some(String::from(name.as_str())), self.check(value)?));
                }
                Ok(tuple(typed, *span))
            }
            RecipeExpr::For(comprehension) => self.comprehension(comprehension),
            RecipeExpr::Builtin { id, args, span } => {
                builtins::check(*id, self.checks(args)?, *span)
            }
            RecipeExpr::Call {
                namespace,
                function,
                args,
                span,
            } => {
                let args = self.checks(args)?;
                self.call(namespace, function, args, *span)
            }
        }
    }

    fn checks(&mut self, exprs: &[RecipeExpr]) -> Result<Vec<TypedExpr>, Diagnostic> {
        let mut out = Vec::with_capacity(exprs.len());
        for expr in exprs {
            out.push(self.check(expr)?);
        }
        Ok(out)
    }

    fn local(&self, name: &str, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
        let ty = self
            .locals
            .iter()
            .rev()
            .find(|(local, _)| local == name)
            .map(|(_, ty)| ty.clone())
            .ok_or_else(|| {
                error(
                    DiagCode::E2110,
                    span,
                    format!("unknown name `{name}`: not a recipe root or a `for` variable"),
                )
            })?;
        Ok(TypedExpr {
            ty,
            span,
            node: Node::Local(String::from(name)),
        })
    }

    fn root(&self, root: Root, field: &str, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
        let env = self.env;
        let unknown = || unknown_field(root, field, span);
        let named = |map: &BTreeMap<String, RecipeType>, slot: fn(String) -> Slot| {
            declared(map, field)
                .map(|ty| (slot(String::from(field)), ty))
                .ok_or_else(unknown)
        };
        if env.site == Site::Eligibility
            && matches!(root, Root::SelfRef | Root::Read | Root::Each | Root::Vars)
        {
            return Err(error(
                DiagCode::E2110,
                span,
                format!(
                    "`{}` does not exist in a venue's `eligibility`; it sees `pool`, `contract`, `deployment` and `snapshot`",
                    root.keyword()
                ),
            ));
        }
        let (slot, ty) = match root {
            Root::SelfRef => self.self_field(field).ok_or_else(unknown)?,
            Root::Read => named(&env.reads, Slot::Read)?,
            Root::Snapshot => match field {
                "timestamp" => (Slot::Timestamp, RecipeType::Uint),
                "number" => (Slot::Number, RecipeType::Uint),
                _ => return Err(unknown()),
            },
            Root::Contract | Root::Deployment => {
                let (declared, slot): (_, fn(String) -> Slot) = if root == Root::Contract {
                    (&env.contracts, Slot::Contract)
                } else {
                    (&env.deployments, Slot::Deployment)
                };
                if !declared.contains(field) {
                    return Err(unknown());
                }
                (
                    slot(String::from(field)),
                    RecipeType::Address(Provenance::Contract),
                )
            }
            Root::Each => match (&env.each, field) {
                (Some(_), "key") => (Slot::EachKey, RecipeType::Text),
                (Some(value), "value") => (Slot::EachValue, value.clone()),
                (Some(_), _) => return Err(unknown()),
                (None, _) => {
                    return Err(error(
                        DiagCode::E2110,
                        span,
                        "`each` exists only inside a block with `for_each`",
                    ));
                }
            },
            Root::Quote | Root::Plan => self.plan_stage(root, field, span)?,
            Root::Vars => named(&env.vars, Slot::Var)?,
            Root::Pending => self.pending_root(field, span)?,
            Root::Log => self.log_root(field, span)?,
            Root::Pool => self.pool_root(field, span)?,
        };
        Ok(TypedExpr {
            ty,
            span,
            node: Node::Slot(slot),
        })
    }

    /// `pending.id` and `pending.included_at`: a deferred action's `settle` block only.
    fn pending_root(
        &self,
        field: &str,
        span: SourceSpan,
    ) -> Result<(Slot, RecipeType), Diagnostic> {
        let Some((_, ActionPart::Settle)) = self.env.action() else {
            return Err(error(
                DiagCode::E4102,
                span,
                "`pending` exists only inside a `settle` block",
            ));
        };
        match field {
            "id" => Ok((Slot::PendingId, RecipeType::Uint)),
            "included_at" => Ok((Slot::PendingIncludedAt, RecipeType::Uint)),
            _ => Err(unknown_field(Root::Pending, field, span)),
        }
    }

    /// `log.<field>`, `log.emitter` and `log.origin`: a `yields_discovered` block only.
    fn log_root(&self, field: &str, span: SourceSpan) -> Result<(Slot, RecipeType), Diagnostic> {
        let Some((_, ActionPart::YieldsDiscovered)) = self.env.action() else {
            return Err(error(
                DiagCode::E4102,
                span,
                "`log` exists only inside a `yields_discovered` block",
            ));
        };
        match field {
            "emitter" => Ok((Slot::LogEmitter, RecipeType::Address(Provenance::Event))),
            "origin" => Ok((Slot::LogOrigin, RecipeType::Text)),
            _ => declared(&self.env.log, field)
                .map(|ty| (Slot::LogField(String::from(field)), ty))
                .ok_or_else(|| unknown_field(Root::Log, field, span)),
        }
    }

    /// `pool.address` and `pool.family`: a venue's `eligibility` only.
    fn pool_root(&self, field: &str, span: SourceSpan) -> Result<(Slot, RecipeType), Diagnostic> {
        if self.env.site != Site::Eligibility {
            return Err(error(
                DiagCode::E2110,
                span,
                "`pool` exists only in a venue's `eligibility`",
            ));
        }
        match field {
            "address" => Ok((
                Slot::PoolAddress,
                RecipeType::Address(Provenance::Candidate),
            )),
            "family" => Ok((Slot::PoolFamily, RecipeType::Text)),
            _ => Err(unknown_field(Root::Pool, field, span)),
        }
    }

    fn self_field(&self, field: &str) -> Option<(Slot, RecipeType)> {
        let env = self.env;
        Some(match field {
            "account" => (Slot::Account, RecipeType::Address(Provenance::Holder)),
            "chain" => (Slot::Chain, RecipeType::Uint),
            "id" => match env.identity {
                IdentityKind::Bound => (Slot::Id, RecipeType::Uint),
                IdentityKind::Derived => return None,
            },
            "initial" => match env.initial {
                InitialPolicy::Accepted => (
                    Slot::Initial,
                    RecipeType::Tuple(vec![
                        (
                            Some(String::from("asset")),
                            RecipeType::Asset(Provenance::Asset),
                        ),
                        (Some(String::from("amount")), RecipeType::Quantity),
                    ]),
                ),
                InitialPolicy::Refused => return None,
            },
            attr => (Slot::Attr(String::from(attr)), declared(&env.attrs, attr)?),
        })
    }

    fn plan_stage(
        &self,
        root: Root,
        field: &str,
        span: SourceSpan,
    ) -> Result<(Slot, RecipeType), Diagnostic> {
        let env = self.env;
        let Some((transition, _)) = env.action() else {
            return Err(error(
                DiagCode::E4100,
                span,
                format!(
                    "`{}.{field}` is a plan-stage value; an observe expression sees reads only",
                    root.keyword()
                ),
            ));
        };
        if root == Root::Quote {
            return declared(&env.quotes, field)
                .map(|ty| (Slot::Quote(String::from(field)), ty))
                .ok_or_else(|| {
                    error(
                        DiagCode::E2110,
                        span,
                        format!("unknown `quote.{field}` here"),
                    )
                });
        }
        let var = PlanVar::from_name(field).ok_or_else(|| {
            error(
                DiagCode::E2110,
                span,
                format!("unknown plan variable `plan.{field}`"),
            )
        })?;
        if !var.available(transition, env.funding) {
            return Err(error(
                DiagCode::E4101,
                span,
                format!("`plan.{field}` is not available to this action kind"),
            ));
        }
        let ty = match var {
            PlanVar::Amount
            | PlanVar::Amount0
            | PlanVar::Amount1
            | PlanVar::CoupledIncrease
            | PlanVar::Observed => RecipeType::Quantity,
            PlanVar::Deadline => RecipeType::Uint,
        };
        Ok((Slot::Plan(var), ty))
    }

    fn comprehension(&mut self, c: &Comprehension) -> Result<TypedExpr, Diagnostic> {
        let collection = self.check(&c.collection)?;
        let (Some(key_ty), Some(value_ty)) = (collection.ty.key(), collection.ty.item()) else {
            return Err(type_error(
                collection.span,
                format!("`for` iterates a list or a map, not `{}`", collection.ty),
            ));
        };
        let depth = self.locals.len();
        if let Some(key_var) = &c.key_var {
            self.locals.push((String::from(key_var.as_str()), key_ty));
        }
        self.locals
            .push((String::from(c.value_var.as_str()), value_ty));
        let body = self.comprehension_body(c);
        self.locals.truncate(depth);
        let (key, value, filter) = body?;
        let item = Box::new(value.ty.clone());
        let ty = match &key {
            Some(key) => RecipeType::Map(
                Box::new(key.ty.as_map_key().ok_or_else(|| {
                    type_error(
                        key.span,
                        format!("a map key is a string, address or uint, not `{}`", key.ty),
                    )
                })?),
                item,
            ),
            None => RecipeType::List(item),
        };
        Ok(TypedExpr {
            ty,
            span: c.span,
            node: Node::For(Box::new(TypedFor {
                key_var: c.key_var.as_deref().map(String::from),
                value_var: String::from(c.value_var.as_str()),
                collection,
                key,
                value,
                filter,
            })),
        })
    }

    fn comprehension_body(
        &mut self,
        c: &Comprehension,
    ) -> Result<(Option<TypedExpr>, TypedExpr, Option<TypedExpr>), Diagnostic> {
        let key = c.key.as_ref().map(|key| self.check(key)).transpose()?;
        let value = self.check(&c.value)?;
        let filter = c
            .filter
            .as_ref()
            .map(|filter| {
                self.check(filter)
                    .and_then(|filter| expect_bool(filter, "a `for` filter"))
            })
            .transpose()?;
        Ok((key, value, filter))
    }

    fn call(
        &self,
        namespace: &str,
        function: &str,
        args: Vec<TypedExpr>,
        span: SourceSpan,
    ) -> Result<TypedExpr, Diagnostic> {
        let functions = match self.abi_override {
            Some((name, abi)) if name == namespace => Some(abi),
            Some(_) => None,
            None => self.env.namespaces.get(namespace),
        }
        .ok_or_else(|| {
            error(
                DiagCode::E2110,
                span,
                format!("unknown namespace `{namespace}`"),
            )
        })?;
        let overloads = functions.overloads(function);
        if overloads.is_empty() {
            return Err(functions.unsupported(function).map_or_else(
                || {
                    error(
                        DiagCode::E3002,
                        span,
                        format!("`{namespace}` has no function `{function}`"),
                    )
                },
                |err| {
                    error(
                        err.diag_code(),
                        span,
                        format!("`{namespace}::{function}` cannot be called from a recipe: {err}"),
                    )
                },
            ));
        }
        let mut selected: Option<&Arc<AbiFunction>> = None;
        let mut selected_caches: SmallVec<[TupleOrderCache; 4]> = SmallVec::new();
        let mut probe_caches: SmallVec<[TupleOrderCache; 4]> = SmallVec::new();
        let mut ambiguous = false;
        for candidate in overloads {
            let caches = if selected.is_none() {
                &mut selected_caches
            } else {
                &mut probe_caches
            };
            if accepts_with_caches(candidate, &args, Some(caches)) {
                if selected.is_some() {
                    ambiguous = true;
                    break;
                }
                selected = Some(candidate);
            }
        }
        let selected = match (selected, ambiguous) {
            (Some(selected), false) => selected,
            (None, _) => {
                return Err(error(
                    DiagCode::E3101,
                    span,
                    format!(
                        "no overload of `{namespace}::{function}` accepts ({})",
                        args.iter()
                            .map(|arg| arg.ty.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
            (Some(_), true) => {
                return Err(error(
                    DiagCode::E3101,
                    span,
                    format!(
                        "ambiguous call: several overloads of `{namespace}::{function}` accept these arguments"
                    ),
                ));
            }
        };
        let AbiShape::Tuple(params) = &selected.inputs else {
            return Err(type_error(span, "function parameters are not a tuple"));
        };
        let mut coerced_args = Vec::with_capacity(params.len());
        for (idx, ((_, param), arg)) in params.iter().zip(args).enumerate() {
            coerced_args.push(coerce_abi_shape_cached(
                arg,
                param,
                DiagCode::E3101,
                selected_caches.get_mut(idx),
            )?);
        }
        let args = coerced_args;
        let result = RecipeType::of_shape(
            output_value_shape(&selected.outputs),
            Provenance::PinnedRead,
        );
        Ok(TypedExpr {
            ty: RecipeType::Call(Box::new(result)),
            span,
            node: Node::Call {
                function: Arc::clone(selected),
                args,
            },
        })
    }
}

/// Controls whether ABI-boundary unit conversions (`quantity`/`bps` -> `uint`) are admitted
/// during direct [`AbiShape`] checking and coercion.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShapeCoerceMode {
    /// Standard recipe coercions only (also used inside list elements below depth 1).
    Strict,
    /// ABI call boundary: also admits `quantity`/`bps` -> `uint`, `list<quantity|bps>` -> `uint[]`,
    /// and recurses into struct tuple fields.
    AbiBoundary,
}

/// Controls whether a coercion check should attempt an `O(|type|)` whole-type `fits` shortcut
/// before walking literal children (`Check` at the root, `AlreadyChecked` inside non-fitting lists
/// so homogeneous list elements do not redundantly re-run `tuple_types_match`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum RootFitsCheck {
    Check,
    AlreadyChecked,
}

#[inline]
const fn is_compound_arg(expr: &TypedExpr) -> bool {
    matches!(expr.node, Node::List(_) | Node::Tuple(_))
        || matches!(expr.ty, RecipeType::List(_) | RecipeType::Tuple(_))
}

/// Cheap `O(1)` top-level shape kind & tuple arity compatibility pre-check for compound arguments.
#[inline]
fn compound_top_kind_matches(arg: &TypedExpr, param: &AbiShape) -> bool {
    if arg.ty == RecipeType::Nothing {
        return true;
    }
    match (&arg.node, &arg.ty, param) {
        (Node::List(_), _, AbiShape::Array(_) | AbiShape::FixedArray(_, _))
        | (_, RecipeType::List(_), AbiShape::Array(_) | AbiShape::FixedArray(_, _)) => true,
        (Node::Tuple(items), _, AbiShape::Tuple(want)) => items.len() == want.len(),
        (Node::List(_) | Node::Tuple(_), _, _) => false,
        (_, RecipeType::Tuple(fields), AbiShape::Tuple(want)) => fields.len() == want.len(),
        _ => false,
    }
}

/// Overload acceptance with two-pass scalar/kind pre-filtering (rejecting mismatched overloads
/// before traversing large `List`/`Tuple` arguments) and optional reusable [`TupleOrderCache`]
/// population for the winning overload's subsequent [`coerce_abi_shape_cached`] pass.
fn accepts_with_caches(
    function: &AbiFunction,
    args: &[TypedExpr],
    mut caches: Option<&mut SmallVec<[TupleOrderCache; 4]>>,
) -> bool {
    let AbiShape::Tuple(params) = &function.inputs else {
        return false;
    };
    if params.len() != args.len() {
        return false;
    }
    // Pass 1: O(1) checks on all scalar arguments and top-level kind/arity checks on compounds.
    let mut has_compound = false;
    for ((_, param), arg) in params.iter().zip(args) {
        if is_compound_arg(arg) {
            if !compound_top_kind_matches(arg, param) {
                return false;
            }
            has_compound = true;
        } else if !can_coerce_shape_cached(
            arg,
            param,
            ShapeCoerceMode::AbiBoundary,
            RootFitsCheck::Check,
            None,
        ) {
            return false;
        }
    }
    if !has_compound {
        return true;
    }
    if let Some(cache_vec) = caches.as_deref_mut()
        && cache_vec.len() < args.len()
    {
        cache_vec.resize_with(args.len(), TupleOrderCache::default);
    }
    // Pass 2: validate compound arguments, short-circuiting fitting types in O(|type|) and
    // sharing computed tuple field permutations with the coercion pass.
    for (idx, ((_, param), arg)) in params.iter().zip(args).enumerate() {
        if !is_compound_arg(arg) {
            continue;
        }
        let arg_cache = caches.as_deref_mut().and_then(|v| v.get_mut(idx));
        if !can_coerce_shape_cached(
            arg,
            param,
            ShapeCoerceMode::AbiBoundary,
            RootFitsCheck::Check,
            arg_cache,
        ) {
            return false;
        }
    }
    true
}

/// Whether `ty` fits `shape` directly (equivalent to `ty.fits(&RecipeType::of_shape(shape, ..))`).
fn ty_fits_shape(ty: &RecipeType, shape: &AbiShape) -> bool {
    if *ty == RecipeType::Nothing {
        return true;
    }
    match (ty, shape) {
        (RecipeType::Bool, AbiShape::Scalar(AbiScalar::Bool))
        | (RecipeType::Uint, AbiShape::Scalar(AbiScalar::Uint(_)))
        | (RecipeType::Int, AbiShape::Scalar(AbiScalar::Int(_)))
        | (RecipeType::Address(_), AbiShape::Scalar(AbiScalar::Address))
        | (RecipeType::Bytes, AbiShape::Scalar(AbiScalar::Bytes))
        | (RecipeType::Text, AbiShape::Scalar(AbiScalar::String)) => true,
        (RecipeType::FixedBytes(have), AbiShape::Scalar(AbiScalar::FixedBytes(want))) => {
            have == want
        }
        (RecipeType::List(item), AbiShape::Array(elem) | AbiShape::FixedArray(elem, _)) => {
            ty_fits_shape(item, elem)
        }
        (RecipeType::Tuple(fields), AbiShape::Tuple(want)) => {
            tuple_types_match(fields, want, ty_fits_shape)
        }
        _ => false,
    }
}

fn can_coerce_shape_cached(
    expr: &TypedExpr,
    shape: &AbiShape,
    mode: ShapeCoerceMode,
    root_fits: RootFitsCheck,
    order_cache: Option<&mut TupleOrderCache>,
) -> bool {
    if expr.ty == RecipeType::Nothing {
        return true;
    }
    if root_fits == RootFitsCheck::Check && ty_fits_shape(&expr.ty, shape) {
        return true;
    }
    if mode == ShapeCoerceMode::AbiBoundary
        && matches!(
            (&expr.ty, shape),
            (
                RecipeType::Quantity | RecipeType::Bps,
                AbiShape::Scalar(AbiScalar::Uint(_))
            )
        )
    {
        return true;
    }
    match (&expr.node, shape) {
        (Node::List(items), AbiShape::Array(elem) | AbiShape::FixedArray(elem, _)) => {
            if items.is_empty() {
                return true;
            }
            if mode == ShapeCoerceMode::AbiBoundary
                && matches!(
                    (&expr.ty, elem.as_ref()),
                    (
                        RecipeType::List(item),
                        AbiShape::Scalar(AbiScalar::Uint(_))
                    ) if matches!(**item, RecipeType::Quantity | RecipeType::Bps)
                )
            {
                return true;
            }
            let mut local_cache = TupleOrderCache::default();
            let elem_cache = order_cache
                .and_then(TupleOrderCache::child_for_list)
                .unwrap_or(&mut local_cache);
            items.iter().all(|item| {
                can_coerce_shape_cached(
                    item,
                    elem,
                    ShapeCoerceMode::Strict,
                    RootFitsCheck::AlreadyChecked,
                    Some(elem_cache),
                )
            })
        }
        (Node::Tuple(items), AbiShape::Tuple(want)) => {
            if items.len() != want.len() {
                return false;
            }
            if want.iter().all(|(name, _)| name.is_some()) {
                literal_fields_match_cached(
                    items,
                    want,
                    order_cache,
                    |field, want_shape, child_cache| {
                        let next_fits = if matches!(field.node, Node::Tuple(_) | Node::List(_)) {
                            RootFitsCheck::AlreadyChecked
                        } else {
                            RootFitsCheck::Check
                        };
                        can_coerce_shape_cached(field, want_shape, mode, next_fits, child_cache)
                    },
                )
            } else {
                ty_fits_shape(&expr.ty, shape)
            }
        }
        _ => can_coerce_non_literal_shape(expr, shape, mode),
    }
}

fn can_coerce_non_literal_shape(expr: &TypedExpr, shape: &AbiShape, mode: ShapeCoerceMode) -> bool {
    if ty_fits_shape(&expr.ty, shape) {
        return true;
    }
    match (&expr.node, &expr.ty, shape) {
        (_, RecipeType::Asset(_), AbiShape::Scalar(AbiScalar::Address)) => true,
        (Node::Literal(Literal::Text(text)), _, AbiShape::Scalar(AbiScalar::Uint(_))) => {
            decimal(text).is_some()
        }
        (_, RecipeType::List(item), AbiShape::Array(elem) | AbiShape::FixedArray(elem, _))
            if mode == ShapeCoerceMode::AbiBoundary =>
        {
            matches!(
                (&**item, elem.as_ref()),
                (
                    RecipeType::Quantity | RecipeType::Bps,
                    AbiShape::Scalar(AbiScalar::Uint(_))
                )
            )
        }
        (_, RecipeType::Tuple(fields), AbiShape::Tuple(want))
            if mode == ShapeCoerceMode::AbiBoundary =>
        {
            tuple_types_match(fields, want, |field, want_shape| {
                ty_fits_shape(field, want_shape)
                    || matches!(
                        (field, want_shape),
                        (
                            RecipeType::Quantity | RecipeType::Bps,
                            AbiShape::Scalar(AbiScalar::Uint(_))
                        )
                    )
            })
        }
        _ => false,
    }
}

fn expected_shape_error(
    code: DiagCode,
    span: SourceSpan,
    shape: &AbiShape,
    found: &RecipeType,
) -> Diagnostic {
    let target = RecipeType::of_shape(shape, Provenance::PinnedRead);
    error(code, span, format!("expected `{target}`, found `{found}`"))
}

fn coerce_abi_shape_cached(
    expr: TypedExpr,
    shape: &AbiShape,
    code: DiagCode,
    order_cache: Option<&mut TupleOrderCache>,
) -> Result<TypedExpr, Diagnostic> {
    if ty_fits_shape(&expr.ty, shape) {
        return Ok(expr);
    }
    let (typed, _) =
        coerce_shape_inner(expr, shape, ShapeCoerceMode::AbiBoundary, code, order_cache)?;
    Ok(typed)
}

/// Single-pass bottom-up coercion against [`AbiShape`], returning `(coerced, already_fit)`.
/// When `already_fit` is `true`, no node in the subtree required coercion and original named
/// tuple field ordering is preserved identically to `if expr.ty.fits(target) { return Ok(expr); }`.
fn coerce_shape_inner(
    expr: TypedExpr,
    shape: &AbiShape,
    mode: ShapeCoerceMode,
    code: DiagCode,
    order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), Diagnostic> {
    let span = expr.span;
    if expr.ty == RecipeType::Nothing {
        return Ok((expr, true));
    }
    match (expr.node, shape) {
        (Node::List(items), AbiShape::Array(elem) | AbiShape::FixedArray(elem, _)) => {
            coerce_list_shape(items, expr.ty, span, shape, elem, mode, code, order_cache)
        }
        (Node::Tuple(fields), AbiShape::Tuple(want)) => {
            coerce_tuple_shape(fields, expr.ty, span, shape, want, mode, code, order_cache)
        }
        (node, _) => coerce_leaf_shape(
            TypedExpr {
                ty: expr.ty,
                span,
                node,
            },
            shape,
            mode,
            code,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper mirrors coerce_shape_inner fields without allocating a wrapper struct"
)]
fn coerce_list_shape(
    mut items: Vec<TypedExpr>,
    ty: RecipeType,
    span: SourceSpan,
    shape: &AbiShape,
    elem: &AbiShape,
    mode: ShapeCoerceMode,
    code: DiagCode,
    order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), Diagnostic> {
    if items.is_empty() {
        return Ok((
            TypedExpr {
                ty,
                span,
                node: Node::List(items),
            },
            true,
        ));
    }
    let abi_unit_list = mode == ShapeCoerceMode::AbiBoundary
        && matches!(
            (&ty, elem),
            (
                RecipeType::List(item),
                AbiShape::Scalar(AbiScalar::Uint(_))
            ) if matches!(**item, RecipeType::Quantity | RecipeType::Bps)
        );
    let elem_mode = if abi_unit_list {
        ShapeCoerceMode::AbiBoundary
    } else {
        ShapeCoerceMode::Strict
    };
    let mut all_fit = !abi_unit_list;
    let mut local_cache = TupleOrderCache::default();
    let elem_cache = order_cache
        .and_then(TupleOrderCache::child_for_list)
        .unwrap_or(&mut local_cache);
    for slot in &mut items {
        let placeholder = TypedExpr {
            ty: RecipeType::Nothing,
            span,
            node: Node::List(Vec::new()),
        };
        let item = core::mem::replace(slot, placeholder);
        let (coerced, fit) = coerce_shape_inner(item, elem, elem_mode, code, Some(elem_cache))
            .map_err(|_| expected_shape_error(code, span, shape, &ty))?;
        *slot = coerced;
        all_fit &= fit;
    }
    if all_fit {
        Ok((
            TypedExpr {
                ty,
                span,
                node: Node::List(items),
            },
            true,
        ))
    } else {
        Ok((list(items, span)?, false))
    }
}

fn coerce_tuple_shape_field(
    field_expr: &mut TypedExpr,
    want_shape: &AbiShape,
    span: SourceSpan,
    mode: ShapeCoerceMode,
    code: DiagCode,
    child_cache: Option<&mut TupleOrderCache>,
) -> Result<bool, Diagnostic> {
    let placeholder = TypedExpr {
        ty: RecipeType::Nothing,
        span,
        node: Node::List(Vec::new()),
    };
    let current = core::mem::replace(field_expr, placeholder);
    let (coerced, fit) = coerce_shape_inner(current, want_shape, mode, code, child_cache)?;
    *field_expr = coerced;
    Ok(fit)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper mirrors coerce_shape_inner fields without allocating a wrapper struct"
)]
fn coerce_tuple_shape(
    mut fields: Vec<(Option<String>, TypedExpr)>,
    ty: RecipeType,
    span: SourceSpan,
    shape: &AbiShape,
    want: &[(Option<String>, AbiShape)],
    mode: ShapeCoerceMode,
    code: DiagCode,
    mut order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), Diagnostic> {
    if fields.len() != want.len() {
        return Err(expected_shape_error(code, span, shape, &ty));
    }
    if !want.iter().all(|(name, _)| name.is_some()) {
        return if ty_fits_shape(&ty, shape) {
            Ok((
                TypedExpr {
                    ty,
                    span,
                    node: Node::Tuple(fields),
                },
                true,
            ))
        } else {
            Err(expected_shape_error(code, span, shape, &ty))
        };
    }
    let want_len = want.len();
    let same_order = fields
        .iter()
        .zip(want)
        .all(|((left, _), (right, _))| left == right);
    if same_order {
        let mut all_fit = true;
        for (want_idx, ((_, field_expr), (_, want_shape))) in
            fields.iter_mut().zip(want).enumerate()
        {
            let child_cache = TupleOrderCache::child_for_expr(
                order_cache.as_deref_mut(),
                field_expr,
                want_idx,
                want_len,
            );
            let fit =
                coerce_tuple_shape_field(field_expr, want_shape, span, mode, code, child_cache)
                    .map_err(|_| expected_shape_error(code, span, shape, &ty))?;
            all_fit &= fit;
        }
        return Ok(if all_fit {
            (
                TypedExpr {
                    ty,
                    span,
                    node: Node::Tuple(fields),
                },
                true,
            )
        } else {
            (tuple(fields, span), false)
        });
    }
    let mut local_cache = TupleOrderCache::default();
    let cache = order_cache.unwrap_or(&mut local_cache);
    if !resolve_literal_order_into(&fields, want, cache) {
        return Err(expected_shape_error(code, span, shape, &ty));
    }
    let mut all_fit = true;
    for want_idx in 0..want_len {
        let (Some(&field_pos), Some((_, want_shape))) =
            (cache.last_order.get(want_idx), want.get(want_idx))
        else {
            return Err(expected_shape_error(code, span, shape, &ty));
        };
        let Some((_, field_expr)) = fields.get_mut(field_pos) else {
            return Err(expected_shape_error(code, span, shape, &ty));
        };
        let child_cache =
            TupleOrderCache::child_for_expr(Some(cache), field_expr, want_idx, want_len);
        let fit = coerce_tuple_shape_field(field_expr, want_shape, span, mode, code, child_cache)
            .map_err(|_| expected_shape_error(code, span, shape, &ty))?;
        all_fit &= fit;
    }
    if all_fit {
        return Ok((
            TypedExpr {
                ty,
                span,
                node: Node::Tuple(fields),
            },
            true,
        ));
    }
    Ok((
        tuple(
            reorder_tuple_fields(fields, cache.last_order.as_slice()),
            span,
        ),
        false,
    ))
}

fn coerce_leaf_shape(
    expr: TypedExpr,
    shape: &AbiShape,
    mode: ShapeCoerceMode,
    code: DiagCode,
) -> Result<(TypedExpr, bool), Diagnostic> {
    if ty_fits_shape(&expr.ty, shape) {
        return Ok((expr, true));
    }
    let span = expr.span;
    if mode == ShapeCoerceMode::AbiBoundary
        && matches!(
            (&expr.ty, shape),
            (
                RecipeType::Quantity | RecipeType::Bps,
                AbiShape::Scalar(AbiScalar::Uint(_))
            )
        )
    {
        return Ok((
            TypedExpr {
                ty: RecipeType::Uint,
                ..expr
            },
            false,
        ));
    }
    match (expr.node, expr.ty, shape) {
        (Node::Literal(Literal::Text(text)), found_ty, AbiShape::Scalar(AbiScalar::Uint(_))) => {
            let Some(number) = decimal(&text) else {
                return Err(expected_shape_error(code, span, shape, &found_ty));
            };
            Ok((
                TypedExpr {
                    ty: RecipeType::Uint,
                    span,
                    node: Node::Literal(Literal::Uint(number)),
                },
                false,
            ))
        }
        (node, RecipeType::Asset(provenance), AbiShape::Scalar(AbiScalar::Address)) => Ok((
            TypedExpr {
                ty: RecipeType::Address(provenance),
                span,
                node: Node::Coerce {
                    coercion: Coercion::AssetToAddress,
                    inner: Box::new(TypedExpr {
                        ty: RecipeType::Asset(provenance),
                        span,
                        node,
                    }),
                },
            },
            false,
        )),
        (node, RecipeType::List(item), AbiShape::Array(elem) | AbiShape::FixedArray(elem, _))
            if mode == ShapeCoerceMode::AbiBoundary
                && matches!(
                    (&*item, elem.as_ref()),
                    (
                        RecipeType::Quantity | RecipeType::Bps,
                        AbiShape::Scalar(AbiScalar::Uint(_))
                    )
                ) =>
        {
            Ok((
                TypedExpr {
                    ty: RecipeType::List(Box::new(RecipeType::Uint)),
                    span,
                    node,
                },
                false,
            ))
        }
        (node, RecipeType::Tuple(fields), AbiShape::Tuple(want))
            if mode == ShapeCoerceMode::AbiBoundary
                && tuple_types_match(&fields, want, |field, want_shape| {
                    ty_fits_shape(field, want_shape)
                        || matches!(
                            (field, want_shape),
                            (
                                RecipeType::Quantity | RecipeType::Bps,
                                AbiShape::Scalar(AbiScalar::Uint(_))
                            )
                        )
                }) =>
        {
            Ok((
                TypedExpr {
                    ty: RecipeType::Tuple(fields),
                    span,
                    node,
                },
                false,
            ))
        }
        (_, found_ty, _) => Err(expected_shape_error(code, span, shape, &found_ty)),
    }
}

fn typed_literal(value: &Literal, span: SourceSpan) -> TypedExpr {
    let (ty, value) = match value {
        Literal::Bool(flag) => (RecipeType::Bool, Literal::Bool(*flag)),
        Literal::Uint(number) => (RecipeType::Uint, Literal::Uint(*number)),
        Literal::Text(text) => (RecipeType::Text, Literal::Text(String::from(text.as_str()))),
        Literal::Address(address) => (
            RecipeType::Address(Provenance::Literal),
            Literal::Address(*address),
        ),
    };
    TypedExpr {
        ty,
        span,
        node: Node::Literal(value),
    }
}

fn field(base: TypedExpr, name: &str, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    let found = match &base.ty {
        RecipeType::Tuple(fields) => fields
            .iter()
            .position(|(field, _)| field.as_deref() == Some(name)),
        _ => None,
    };
    let Some(position) = found else {
        return Err(error(
            DiagCode::E3100,
            span,
            format!("`{}` has no field `{name}`", base.ty),
        ));
    };
    component(base, position, span)
}

fn position(base: TypedExpr, index: u32, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    let position = usize::try_from(index).unwrap_or(usize::MAX);
    match &base.ty {
        RecipeType::Tuple(fields) if position < fields.len() => component(base, position, span),
        _ => Err(error(
            DiagCode::E3100,
            span,
            format!("`{}` has no component {index}", base.ty),
        )),
    }
}

/// The `position`th component of the tuple `base` (the caller checked it exists).
fn component(base: TypedExpr, position: usize, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    let missing = || error(DiagCode::E3100, span, "no such component");
    let RecipeType::Tuple(fields) = &base.ty else {
        return Err(missing());
    };
    let name = fields
        .get(position)
        .ok_or_else(missing)?
        .0
        .as_deref()
        .map(String::from);
    let ty = base.ty.component(position).ok_or_else(missing)?;
    Ok(TypedExpr {
        ty,
        span,
        node: Node::Field {
            base: Box::new(base),
            position,
            name,
        },
    })
}

fn index(base: TypedExpr, key: TypedExpr, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    let key = match &base.ty {
        RecipeType::List(_) => coerce(key, &RecipeType::Uint, DiagCode::E3107)?,
        RecipeType::Map(key_ty, _) => map_key(key, key_ty)?,
        RecipeType::Tuple(_) => {
            let Node::Literal(Literal::Uint(index)) = key.node else {
                return Err(type_error(
                    key.span,
                    "a tuple is indexed by a constant position",
                ));
            };
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            return position(base, index, span);
        }
        other => {
            return Err(type_error(
                base.span,
                format!("`{other}` cannot be indexed"),
            ));
        }
    };
    let ty = base
        .ty
        .item()
        .ok_or_else(|| type_error(base.span, format!("`{}` cannot be indexed", base.ty)))?;
    Ok(TypedExpr {
        ty,
        span,
        node: Node::Index {
            base: Box::new(base),
            key: Box::new(key),
        },
    })
}

/// Coerces `key` to a key of a map keyed by `key_ty`: an address indexes a `string`-keyed map
/// by its checksummed text (design §3.4 "Coercions").
fn map_key(key: TypedExpr, key_ty: &RecipeType) -> Result<TypedExpr, Diagnostic> {
    match (&key.ty, key_ty) {
        (RecipeType::Address(_), RecipeType::Text) => Ok(TypedExpr {
            ty: RecipeType::Text,
            span: key.span,
            node: Node::Coerce {
                coercion: Coercion::AddressToText,
                inner: Box::new(key),
            },
        }),
        _ => coerce(key, key_ty, DiagCode::E3107),
    }
}

fn unary(op: UnaryOp, operand: TypedExpr, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    match op {
        UnaryOp::Not => Ok(TypedExpr {
            ty: RecipeType::Bool,
            span,
            node: Node::Not(Box::new(expect_bool(operand, "`!`")?)),
        }),
        UnaryOp::Neg => Err(type_error(
            span,
            "recipe integers are unsigned; unary `-` is not supported",
        )),
    }
}

fn binary(
    op: BinaryOp,
    lhs: TypedExpr,
    rhs: TypedExpr,
    span: SourceSpan,
) -> Result<TypedExpr, Diagnostic> {
    let (lhs, rhs, ty) = match op {
        BinaryOp::And | BinaryOp::Or => (
            expect_bool(lhs, op.symbol())?,
            expect_bool(rhs, op.symbol())?,
            RecipeType::Bool,
        ),
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
            let (lhs, rhs, out_ty) = match_numeric_pair(lhs, rhs, op)?;
            if op == BinaryOp::Div && out_ty == RecipeType::Quantity {
                return Err(type_error(
                    span,
                    "implicit `/` on `quantity` is forbidden; use `mul_div` or `mul_div_up`",
                ));
            }
            (lhs, rhs, out_ty)
        }
        BinaryOp::Less | BinaryOp::LessEq | BinaryOp::Greater | BinaryOp::GreaterEq => {
            if lhs.ty == RecipeType::Int && rhs.ty == RecipeType::Int {
                (lhs, rhs, RecipeType::Bool)
            } else if lhs.ty == RecipeType::Bps || rhs.ty == RecipeType::Bps {
                let (lhs, rhs) = match_bps_pair(lhs, rhs, op)?;
                (lhs, rhs, RecipeType::Bool)
            } else {
                let (lhs, rhs, _) = match_numeric_pair(lhs, rhs, op)?;
                (lhs, rhs, RecipeType::Bool)
            }
        }
        BinaryOp::Eq | BinaryOp::NotEq => {
            let (lhs, rhs) = comparable(lhs, rhs, op)?;
            (lhs, rhs, RecipeType::Bool)
        }
    };
    Ok(TypedExpr {
        ty,
        span,
        node: Node::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        },
    })
}

fn match_bps_pair(
    lhs: TypedExpr,
    rhs: TypedExpr,
    op: BinaryOp,
) -> Result<(TypedExpr, TypedExpr), Diagnostic> {
    if can_coerce(&lhs, &RecipeType::Bps) && can_coerce(&rhs, &RecipeType::Bps) {
        return Ok((
            coerce(lhs, &RecipeType::Bps, DiagCode::E3107)?,
            coerce(rhs, &RecipeType::Bps, DiagCode::E3107)?,
        ));
    }
    Err(type_error(
        lhs.span,
        format!(
            "cannot apply `{}` across `{}` and `{}` (basis points cannot mix with other units)",
            op.symbol(),
            lhs.ty,
            rhs.ty
        ),
    ))
}

fn match_numeric_pair(
    lhs: TypedExpr,
    rhs: TypedExpr,
    op: BinaryOp,
) -> Result<(TypedExpr, TypedExpr, RecipeType), Diagnostic> {
    let want = if lhs.ty == RecipeType::Quantity || rhs.ty == RecipeType::Quantity {
        RecipeType::Quantity
    } else {
        RecipeType::Uint
    };
    if (lhs.ty.is_arithmetic_numeric() || can_coerce(&lhs, &want))
        && (rhs.ty.is_arithmetic_numeric() || can_coerce(&rhs, &want))
        && can_coerce(&lhs, &want)
        && can_coerce(&rhs, &want)
    {
        let lhs = coerce(lhs, &want, DiagCode::E3107)?;
        let rhs = coerce(rhs, &want, DiagCode::E3107)?;
        return Ok((lhs, rhs, want));
    }
    Err(type_error(
        lhs.span,
        format!(
            "`{}` needs matching numeric operands (`uint` or `quantity`), not `{}` and `{}`",
            op.symbol(),
            lhs.ty,
            rhs.ty
        ),
    ))
}

/// Makes the operands of `==` or `!=` the same scalar type.
fn comparable(
    lhs: TypedExpr,
    rhs: TypedExpr,
    op: BinaryOp,
) -> Result<(TypedExpr, TypedExpr), Diagnostic> {
    let scalar = |ty: &RecipeType| {
        !matches!(
            ty,
            RecipeType::List(_)
                | RecipeType::Map(..)
                | RecipeType::Tuple(_)
                | RecipeType::Call(_)
                | RecipeType::Reversibility
                | RecipeType::Nothing
        )
    };
    if scalar(&lhs.ty) && scalar(&rhs.ty) {
        if lhs.ty.fits(&rhs.ty) || rhs.ty.fits(&lhs.ty) {
            return Ok((lhs, rhs));
        }
        // An asset meets an address as an asset, in either order, so a native asset compares
        // unequal instead of failing to convert.
        if let (RecipeType::Address(_), RecipeType::Asset(provenance)) = (&lhs.ty, &rhs.ty) {
            let lhs = coerce(lhs, &RecipeType::Asset(*provenance), DiagCode::E3107)?;
            return Ok((lhs, rhs));
        }
        if can_coerce(&rhs, &lhs.ty) {
            let rhs = coerce(rhs, &lhs.ty, DiagCode::E3107)?;
            return Ok((lhs, rhs));
        }
        if can_coerce(&lhs, &rhs.ty) {
            let lhs = coerce(lhs, &rhs.ty, DiagCode::E3107)?;
            return Ok((lhs, rhs));
        }
    }
    Err(type_error(
        lhs.span,
        format!("cannot compare `{}` {} `{}`", lhs.ty, op.symbol(), rhs.ty),
    ))
}

fn is_numeric_literal_coercible(expr: &TypedExpr, target: &RecipeType) -> bool {
    matches!(target, RecipeType::Quantity | RecipeType::Bps)
        && matches!(
            &expr.node,
            Node::Literal(Literal::Uint(_) | Literal::Text(_))
        )
        && can_coerce(expr, target)
}

fn conditional(
    condition: TypedExpr,
    then: TypedExpr,
    otherwise: TypedExpr,
    span: SourceSpan,
) -> Result<TypedExpr, Diagnostic> {
    let condition = expect_bool(condition, "a condition")?;
    let (then, otherwise, ty) = if let Some(ty) = then.ty.unify(&otherwise.ty) {
        (then, otherwise, ty)
    } else if is_numeric_literal_coercible(&otherwise, &then.ty) {
        let otherwise = coerce(otherwise, &then.ty, DiagCode::E3107)?;
        let ty = then.ty.unify(&otherwise.ty).ok_or_else(|| {
            type_error(
                span,
                format!(
                    "the branches have different types: `{}` and `{}`",
                    then.ty, otherwise.ty
                ),
            )
        })?;
        (then, otherwise, ty)
    } else if is_numeric_literal_coercible(&then, &otherwise.ty) {
        let then = coerce(then, &otherwise.ty, DiagCode::E3107)?;
        let ty = then.ty.unify(&otherwise.ty).ok_or_else(|| {
            type_error(
                span,
                format!(
                    "the branches have different types: `{}` and `{}`",
                    then.ty, otherwise.ty
                ),
            )
        })?;
        (then, otherwise, ty)
    } else {
        return Err(type_error(
            span,
            format!(
                "the branches have different types: `{}` and `{}`",
                then.ty, otherwise.ty
            ),
        ));
    };
    Ok(TypedExpr {
        ty,
        span,
        node: Node::Conditional {
            condition: Box::new(condition),
            then: Box::new(then),
            otherwise: Box::new(otherwise),
        },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InPlaceUnify {
    /// `dst` already subsumes `src` (identical types or provenance already at least as wide).
    Unchanged,
    /// `dst` can absorb `src` via in-place provenance joins with zero allocations.
    NeedsJoin,
    /// `dst` (or a nested slot) is `Nothing` while `src` is non-`Nothing`; fall back to `unify`.
    NeedsNothingReplace,
    /// Incompatible types; `dst` must remain unmodified for exact diagnostics.
    Mismatch,
}

#[inline]
const fn combine_in_place_unify(a: InPlaceUnify, b: InPlaceUnify) -> InPlaceUnify {
    match (a, b) {
        (InPlaceUnify::Mismatch, _) | (_, InPlaceUnify::Mismatch) => InPlaceUnify::Mismatch,
        (InPlaceUnify::NeedsNothingReplace, _) | (_, InPlaceUnify::NeedsNothingReplace) => {
            InPlaceUnify::NeedsNothingReplace
        }
        (InPlaceUnify::NeedsJoin, _) | (_, InPlaceUnify::NeedsJoin) => InPlaceUnify::NeedsJoin,
        (InPlaceUnify::Unchanged, InPlaceUnify::Unchanged) => InPlaceUnify::Unchanged,
    }
}

fn can_unify_without_replace(dst: &RecipeType, src: &RecipeType) -> InPlaceUnify {
    match (dst, src) {
        (RecipeType::Call(_), _) | (_, RecipeType::Call(_)) => InPlaceUnify::Mismatch,
        (_, RecipeType::Nothing) => InPlaceUnify::Unchanged,
        (RecipeType::Nothing, _) => InPlaceUnify::NeedsNothingReplace,
        (RecipeType::Address(left), RecipeType::Address(right))
        | (RecipeType::Asset(left), RecipeType::Asset(right)) => {
            if left.join(*right) == *left {
                InPlaceUnify::Unchanged
            } else {
                InPlaceUnify::NeedsJoin
            }
        }
        (RecipeType::List(left), RecipeType::List(right)) => can_unify_without_replace(left, right),
        (RecipeType::Map(lk, lv), RecipeType::Map(rk, rv)) => combine_in_place_unify(
            can_unify_without_replace(lk, rk),
            can_unify_without_replace(lv, rv),
        ),
        (RecipeType::Tuple(left), RecipeType::Tuple(right)) if left.len() == right.len() => {
            let mut status = InPlaceUnify::Unchanged;
            for ((ln, lt), (rn, rt)) in left.iter().zip(right) {
                if ln != rn {
                    return InPlaceUnify::Mismatch;
                }
                status = combine_in_place_unify(status, can_unify_without_replace(lt, rt));
                if status == InPlaceUnify::Mismatch {
                    return InPlaceUnify::Mismatch;
                }
            }
            status
        }
        _ if dst == src => InPlaceUnify::Unchanged,
        _ => InPlaceUnify::Mismatch,
    }
}

fn join_provenance_in_place(dst: &mut RecipeType, src: &RecipeType) {
    match (dst, src) {
        (RecipeType::Address(left), RecipeType::Address(right))
        | (RecipeType::Asset(left), RecipeType::Asset(right)) => {
            *left = left.join(*right);
        }
        (RecipeType::List(left), RecipeType::List(right)) => {
            join_provenance_in_place(left, right);
        }
        (RecipeType::Map(lk, lv), RecipeType::Map(rk, rv)) => {
            join_provenance_in_place(lk, rk);
            join_provenance_in_place(lv, rv);
        }
        (RecipeType::Tuple(left), RecipeType::Tuple(right)) => {
            for ((_, lt), (_, rt)) in left.iter_mut().zip(right) {
                join_provenance_in_place(lt, rt);
            }
        }
        _ => {}
    }
}

fn fill_nothing_and_join_in_place(dst: &mut RecipeType, src: &RecipeType) {
    match (dst, src) {
        (_, RecipeType::Nothing) => {}
        (slot @ RecipeType::Nothing, other) => {
            if let Some(filled) = RecipeType::Nothing.unify(other) {
                *slot = filled;
            }
        }
        (RecipeType::Address(left), RecipeType::Address(right))
        | (RecipeType::Asset(left), RecipeType::Asset(right)) => {
            *left = left.join(*right);
        }
        (RecipeType::List(left), RecipeType::List(right)) => {
            fill_nothing_and_join_in_place(left, right);
        }
        (RecipeType::Map(lk, lv), RecipeType::Map(rk, rv)) => {
            fill_nothing_and_join_in_place(lk, rk);
            fill_nothing_and_join_in_place(lv, rv);
        }
        (RecipeType::Tuple(left), RecipeType::Tuple(right)) => {
            for ((_, lt), (_, rt)) in left.iter_mut().zip(right) {
                fill_nothing_and_join_in_place(lt, rt);
            }
        }
        _ => {}
    }
}

fn list(mut items: Vec<TypedExpr>, span: SourceSpan) -> Result<TypedExpr, Diagnostic> {
    // Allow untyped integer literals (`1`, `"100"`) inside a list literal containing `quantity`
    // or `bps` elements to adopt that unit, while still refusing non-literal unit mismatches
    // (such as mixing `snapshot.timestamp` with `self.amount`).
    let unit_target = items.iter().find_map(|item| match item.ty {
        RecipeType::Quantity => Some(RecipeType::Quantity),
        RecipeType::Bps => Some(RecipeType::Bps),
        _ => None,
    });
    if let Some(target) = unit_target {
        for slot in &mut items {
            if is_numeric_literal_coercible(slot, &target) {
                let placeholder = TypedExpr {
                    ty: RecipeType::Nothing,
                    span,
                    node: Node::List(Vec::new()),
                };
                let current = core::mem::replace(slot, placeholder);
                *slot = coerce(current, &target, DiagCode::E3107)?;
            }
        }
    }
    let mut element = RecipeType::Nothing;
    for item in &items {
        match can_unify_without_replace(&element, &item.ty) {
            InPlaceUnify::Unchanged => {}
            InPlaceUnify::NeedsJoin => join_provenance_in_place(&mut element, &item.ty),
            InPlaceUnify::NeedsNothingReplace => {
                fill_nothing_and_join_in_place(&mut element, &item.ty);
            }
            InPlaceUnify::Mismatch => {
                return Err(type_error(
                    item.span,
                    format!("a list element of type `{}` among `{element}`", item.ty),
                ));
            }
        }
    }
    Ok(TypedExpr {
        ty: RecipeType::List(Box::new(element)),
        span,
        node: Node::List(items),
    })
}

fn tuple(fields: Vec<(Option<String>, TypedExpr)>, span: SourceSpan) -> TypedExpr {
    let ty = RecipeType::Tuple(
        fields
            .iter()
            .map(|(name, field)| (name.as_deref().map(String::from), field.ty.clone()))
            .collect(),
    );
    TypedExpr {
        ty,
        span,
        node: Node::Tuple(fields),
    }
}

fn expect_bool(expr: TypedExpr, what: &str) -> Result<TypedExpr, Diagnostic> {
    if expr.ty == RecipeType::Bool {
        return Ok(expr);
    }
    Err(type_error(
        expr.span,
        format!("{what} needs a bool, not `{}`", expr.ty),
    ))
}

type NamedFieldSlot = Option<(Option<String>, TypedExpr)>;

fn reorder_tuple_fields(
    fields: Vec<(Option<String>, TypedExpr)>,
    order: &[usize],
) -> Vec<(Option<String>, TypedExpr)> {
    let mut slots: SmallVec<[NamedFieldSlot; 16]> = fields.into_iter().map(Some).collect();
    let mut reordered = Vec::with_capacity(order.len());
    for &position in order {
        if let Some(entry) = slots.get_mut(position).and_then(Option::take) {
            reordered.push(entry);
        }
    }
    reordered
}

/// Reusable tree-structured permutation cache across homogeneous elements of `Node::List`
/// (including nested structs and 2D lists). Flat scalar tuples never allocate `children`.
#[derive(Default)]
struct TupleOrderCache {
    last_order: SmallVec<[usize; 16]>,
    children: Vec<Self>,
}

impl TupleOrderCache {
    #[inline]
    fn child_for_list(&mut self) -> Option<&mut Self> {
        if self.children.is_empty() {
            self.children.push(Self::default());
        }
        self.children.first_mut()
    }

    #[inline]
    fn child_for_field(&mut self, want_idx: usize, want_len: usize) -> Option<&mut Self> {
        if self.children.len() < want_len {
            self.children.resize_with(want_len, Self::default);
        }
        self.children.get_mut(want_idx)
    }

    #[inline]
    fn child_for_expr<'a>(
        parent: Option<&'a mut Self>,
        field_expr: &TypedExpr,
        want_idx: usize,
        want_len: usize,
    ) -> Option<&'a mut Self> {
        if matches!(field_expr.node, Node::Tuple(_) | Node::List(_)) {
            parent.and_then(|c| c.child_for_field(want_idx, want_len))
        } else {
            None
        }
    }
}

/// Whether [`coerce`] turns `expr` into a `target`.
pub(crate) fn can_coerce(expr: &TypedExpr, target: &RecipeType) -> bool {
    can_coerce_cached(expr, target, RootFitsCheck::Check, None)
}

fn can_coerce_cached(
    expr: &TypedExpr,
    target: &RecipeType,
    root_fits: RootFitsCheck,
    order_cache: Option<&mut TupleOrderCache>,
) -> bool {
    if expr.ty == RecipeType::Nothing {
        return true;
    }
    if root_fits == RootFitsCheck::Check && expr.ty.fits(target) {
        return true;
    }
    match (&expr.node, &expr.ty, target) {
        (Node::List(items), _, RecipeType::List(item)) => {
            if items.is_empty() {
                return true;
            }
            let mut local_cache = TupleOrderCache::default();
            let elem_cache = order_cache
                .and_then(TupleOrderCache::child_for_list)
                .unwrap_or(&mut local_cache);
            items.iter().all(|element| {
                can_coerce_cached(
                    element,
                    item,
                    RootFitsCheck::AlreadyChecked,
                    Some(elem_cache),
                )
            })
        }
        (Node::Tuple(fields), _, RecipeType::Tuple(want)) => {
            if fields.len() != want.len() {
                return false;
            }
            if want.iter().all(|(name, _)| name.is_some()) {
                literal_fields_match_cached(
                    fields,
                    want,
                    order_cache,
                    |field, want_ty, child_cache| {
                        let next_fits = if matches!(field.node, Node::Tuple(_) | Node::List(_)) {
                            RootFitsCheck::AlreadyChecked
                        } else {
                            RootFitsCheck::Check
                        };
                        can_coerce_cached(field, want_ty, next_fits, child_cache)
                    },
                )
            } else {
                expr.ty.fits(target)
            }
        }
        (_, RecipeType::Asset(_), RecipeType::Address(_))
        | (_, RecipeType::Address(_), RecipeType::Asset(_))
        | (Node::Literal(Literal::Uint(_)), RecipeType::Uint, RecipeType::Quantity) => true,
        (Node::Literal(Literal::Uint(value)), RecipeType::Uint, RecipeType::Bps) => {
            *value <= U256::from(10_000u64)
        }
        (Node::Literal(Literal::Text(text)), _, RecipeType::Uint | RecipeType::Quantity) => {
            decimal(text).is_some()
        }
        _ => root_fits == RootFitsCheck::AlreadyChecked && expr.ty.fits(target),
    }
}

/// Checks whether every named field of `want` exists in `fields` and satisfies `pred`, reusing a
/// tree-structured permutation cache across homogeneous list elements and nested structs.
fn literal_fields_match_cached<R>(
    fields: &[(Option<String>, TypedExpr)],
    want: &[(Option<String>, R)],
    mut order_cache: Option<&mut TupleOrderCache>,
    pred: impl Fn(&TypedExpr, &R, Option<&mut TupleOrderCache>) -> bool,
) -> bool {
    if fields.len() != want.len() {
        return false;
    }
    let want_len = want.len();
    if fields
        .iter()
        .zip(want)
        .all(|((left, _), (right, _))| right.is_some() && left == right)
    {
        return fields.iter().zip(want).enumerate().all(
            |(want_idx, ((_, field), (_, want_ty)))| {
                let child_cache = if matches!(field.node, Node::Tuple(_) | Node::List(_)) {
                    order_cache
                        .as_deref_mut()
                        .and_then(|c| c.child_for_field(want_idx, want_len))
                } else {
                    None
                };
                pred(field, want_ty, child_cache)
            },
        );
    }
    let mut local_cache = TupleOrderCache::default();
    let cache = order_cache.unwrap_or(&mut local_cache);
    if !resolve_literal_order_into(fields, want, cache) {
        return false;
    }
    for want_idx in 0..want_len {
        let Some(&field_pos) = cache.last_order.get(want_idx) else {
            return false;
        };
        let (Some((_, field)), Some((_, want_ty))) = (fields.get(field_pos), want.get(want_idx))
        else {
            return false;
        };
        let child_cache = if matches!(field.node, Node::Tuple(_) | Node::List(_)) {
            cache.child_for_field(want_idx, want_len)
        } else {
            None
        };
        if !pred(field, want_ty, child_cache) {
            return false;
        }
    }
    true
}

/// Populates `cache.last_order` with the field position in `fields` for each entry of `want`.
/// Verifies any previously cached permutation in O(F) before falling back to linear (`<= 16`) or
/// fast hash (`> 16`) lookup; returns `false` unless every wanted field is named and present.
fn resolve_literal_order_into<R>(
    fields: &[(Option<String>, TypedExpr)],
    want: &[(Option<String>, R)],
    cache: &mut TupleOrderCache,
) -> bool {
    if fields.len() != want.len() {
        return false;
    }
    if cache.last_order.len() == want.len()
        && cache
            .last_order
            .iter()
            .zip(want)
            .all(|(&field_pos, (want_name, _))| {
                want_name.as_deref().is_some_and(|wname| {
                    fields
                        .get(field_pos)
                        .and_then(|(fname, _)| fname.as_deref())
                        == Some(wname)
                })
            })
    {
        return true;
    }
    cache.last_order.clear();
    if fields.len() <= 16 {
        for (name, _) in want {
            let Some(name) = name.as_deref() else {
                return false;
            };
            let Some(pos) = fields
                .iter()
                .position(|(field_name, _)| field_name.as_deref() == Some(name))
            else {
                return false;
            };
            cache.last_order.push(pos);
        }
        return true;
    }
    let mut by_name: FastHashMap<&str, usize> =
        FastHashMap::with_capacity_and_hasher(fields.len(), FastBytesBuildHasher);
    for (pos, (name, _)) in fields.iter().enumerate() {
        if let Some(name) = name.as_deref() {
            by_name.entry(name).or_insert(pos);
        }
    }
    for (name, _) in want {
        let Some(name) = name.as_deref() else {
            return false;
        };
        let Some(&pos) = by_name.get(name) else {
            return false;
        };
        cache.last_order.push(pos);
    }
    true
}

enum CoerceFail {
    /// Mismatch carrying the original `RecipeType` back out for root diagnostics (zero clones).
    Mismatch(RecipeType),
    /// Concrete diagnostic (such as list unification failure) to propagate verbatim.
    Diag(Diagnostic),
}

/// Inserts the implicit conversions that make `expr` a `target` (design §3.4 "Coercions"):
/// asset and address in either direction, a decimal string literal to a `uint`, an integer literal
/// to `quantity` or validated `bps` (`0..=10000`), and list and tuple literals element by element
/// (tuple fields by name). Anything else is refused with `code`.
pub(crate) fn coerce(
    expr: TypedExpr,
    target: &RecipeType,
    code: DiagCode,
) -> Result<TypedExpr, Diagnostic> {
    if expr.ty.fits(target) {
        return Ok(expr);
    }
    let span = expr.span;
    match coerce_inner(expr, target, code, None) {
        Ok((typed, _)) => Ok(typed),
        Err(CoerceFail::Mismatch(found_ty)) => Err(error(
            code,
            span,
            format!("expected `{target}`, found `{found_ty}`"),
        )),
        Err(CoerceFail::Diag(diag)) => Err(diag),
    }
}

/// Single-pass bottom-up coercion against [`RecipeType`], returning `(coerced, already_fit)`.
fn coerce_inner(
    expr: TypedExpr,
    target: &RecipeType,
    code: DiagCode,
    order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), CoerceFail> {
    let span = expr.span;
    if expr.ty == RecipeType::Nothing {
        return Ok((expr, true));
    }
    match (expr.node, target) {
        (Node::List(items), RecipeType::List(item_ty)) => {
            coerce_list_inner(items, expr.ty, span, item_ty, code, order_cache)
        }
        (Node::Tuple(fields), RecipeType::Tuple(want)) => {
            coerce_tuple_inner(fields, expr.ty, span, target, want, code, order_cache)
        }
        (node, _) => coerce_leaf_inner(
            TypedExpr {
                ty: expr.ty,
                span,
                node,
            },
            target,
        ),
    }
}

fn coerce_list_inner(
    mut items: Vec<TypedExpr>,
    orig_ty: RecipeType,
    span: SourceSpan,
    item_ty: &RecipeType,
    code: DiagCode,
    order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), CoerceFail> {
    if items.is_empty() {
        return if matches!(&orig_ty, RecipeType::List(orig_item) if orig_item.fits(item_ty)) {
            Ok((
                TypedExpr {
                    ty: orig_ty,
                    span,
                    node: Node::List(items),
                },
                true,
            ))
        } else {
            Err(CoerceFail::Mismatch(orig_ty))
        };
    }
    let mut all_fit = true;
    let mut local_cache = TupleOrderCache::default();
    let elem_cache = order_cache
        .and_then(TupleOrderCache::child_for_list)
        .unwrap_or(&mut local_cache);
    for slot in &mut items {
        let placeholder = TypedExpr {
            ty: RecipeType::Nothing,
            span,
            node: Node::List(Vec::new()),
        };
        let element = core::mem::replace(slot, placeholder);
        match coerce_inner(element, item_ty, code, Some(elem_cache)) {
            Ok((coerced, fit)) => {
                *slot = coerced;
                all_fit &= fit;
            }
            Err(CoerceFail::Mismatch(_)) => return Err(CoerceFail::Mismatch(orig_ty)),
            Err(CoerceFail::Diag(diag)) => return Err(CoerceFail::Diag(diag)),
        }
    }
    if all_fit {
        Ok((
            TypedExpr {
                ty: orig_ty,
                span,
                node: Node::List(items),
            },
            true,
        ))
    } else {
        let coerced = list(items, span).map_err(CoerceFail::Diag)?;
        Ok((coerced, false))
    }
}

fn coerce_tuple_in_place_field(
    field_expr: &mut TypedExpr,
    want_ty: &RecipeType,
    span: SourceSpan,
    code: DiagCode,
    child_cache: Option<&mut TupleOrderCache>,
) -> Result<bool, CoerceFail> {
    let placeholder = TypedExpr {
        ty: RecipeType::Nothing,
        span,
        node: Node::List(Vec::new()),
    };
    let current = core::mem::replace(field_expr, placeholder);
    let (coerced, fit) = coerce_inner(current, want_ty, code, child_cache)?;
    *field_expr = coerced;
    Ok(fit)
}

fn tuple_fit_or_mismatch(
    fields: Vec<(Option<String>, TypedExpr)>,
    orig_ty: RecipeType,
    span: SourceSpan,
    target: &RecipeType,
) -> Result<(TypedExpr, bool), CoerceFail> {
    if orig_ty.fits(target) {
        Ok((
            TypedExpr {
                ty: orig_ty,
                span,
                node: Node::Tuple(fields),
            },
            true,
        ))
    } else {
        Err(CoerceFail::Mismatch(orig_ty))
    }
}

fn coerce_tuple_inner(
    mut fields: Vec<(Option<String>, TypedExpr)>,
    orig_ty: RecipeType,
    span: SourceSpan,
    target: &RecipeType,
    want: &[(Option<String>, RecipeType)],
    code: DiagCode,
    mut order_cache: Option<&mut TupleOrderCache>,
) -> Result<(TypedExpr, bool), CoerceFail> {
    if fields.len() != want.len() {
        return Err(CoerceFail::Mismatch(orig_ty));
    }
    if !want.iter().all(|(name, _)| name.is_some()) {
        return tuple_fit_or_mismatch(fields, orig_ty, span, target);
    }
    let want_len = want.len();
    let same_order = fields
        .iter()
        .zip(want)
        .all(|((left, _), (right, _))| left == right);
    if same_order {
        let mut all_fit = true;
        for (want_idx, ((_, field_expr), (_, want_ty))) in fields.iter_mut().zip(want).enumerate() {
            let child_cache = TupleOrderCache::child_for_expr(
                order_cache.as_deref_mut(),
                field_expr,
                want_idx,
                want_len,
            );
            match coerce_tuple_in_place_field(field_expr, want_ty, span, code, child_cache) {
                Ok(fit) => all_fit &= fit,
                Err(CoerceFail::Mismatch(_)) => return Err(CoerceFail::Mismatch(orig_ty)),
                Err(CoerceFail::Diag(diag)) => return Err(CoerceFail::Diag(diag)),
            }
        }
        return Ok(if all_fit {
            (
                TypedExpr {
                    ty: orig_ty,
                    span,
                    node: Node::Tuple(fields),
                },
                true,
            )
        } else {
            (tuple(fields, span), false)
        });
    }
    let mut local_cache = TupleOrderCache::default();
    let cache = order_cache.unwrap_or(&mut local_cache);
    if !resolve_literal_order_into(&fields, want, cache) {
        return if orig_ty.fits(target) {
            Ok((
                TypedExpr {
                    ty: orig_ty,
                    span,
                    node: Node::Tuple(fields),
                },
                true,
            ))
        } else {
            Err(CoerceFail::Mismatch(orig_ty))
        };
    }
    let mut all_fit = true;
    for want_idx in 0..want_len {
        let (Some(&field_pos), Some((_, want_ty))) =
            (cache.last_order.get(want_idx), want.get(want_idx))
        else {
            return Err(CoerceFail::Mismatch(orig_ty));
        };
        let Some((_, field_expr)) = fields.get_mut(field_pos) else {
            return Err(CoerceFail::Mismatch(orig_ty));
        };
        let child_cache =
            TupleOrderCache::child_for_expr(Some(cache), field_expr, want_idx, want_len);
        match coerce_tuple_in_place_field(field_expr, want_ty, span, code, child_cache) {
            Ok(fit) => all_fit &= fit,
            Err(CoerceFail::Mismatch(_)) => return Err(CoerceFail::Mismatch(orig_ty)),
            Err(CoerceFail::Diag(diag)) => return Err(CoerceFail::Diag(diag)),
        }
    }
    Ok(if all_fit {
        (
            TypedExpr {
                ty: orig_ty,
                span,
                node: Node::Tuple(fields),
            },
            true,
        )
    } else {
        (
            tuple(
                reorder_tuple_fields(fields, cache.last_order.as_slice()),
                span,
            ),
            false,
        )
    })
}

fn coerce_leaf_inner(
    expr: TypedExpr,
    target: &RecipeType,
) -> Result<(TypedExpr, bool), CoerceFail> {
    if expr.ty.fits(target) {
        return Ok((expr, true));
    }
    let span = expr.span;
    match (expr.node, expr.ty, target) {
        (Node::Literal(Literal::Uint(number)), RecipeType::Uint, RecipeType::Quantity) => Ok((
            TypedExpr {
                ty: RecipeType::Quantity,
                span,
                node: Node::Literal(Literal::Uint(number)),
            },
            false,
        )),
        (Node::Literal(Literal::Uint(number)), RecipeType::Uint, RecipeType::Bps)
            if number <= U256::from(10_000u64) =>
        {
            Ok((
                TypedExpr {
                    ty: RecipeType::Bps,
                    span,
                    node: Node::Literal(Literal::Uint(number)),
                },
                false,
            ))
        }
        (Node::Literal(Literal::Text(text)), orig_ty, RecipeType::Uint | RecipeType::Quantity) => {
            let Some(number) = decimal(&text) else {
                return Err(CoerceFail::Mismatch(orig_ty));
            };
            Ok((
                TypedExpr {
                    ty: if *target == RecipeType::Quantity {
                        RecipeType::Quantity
                    } else {
                        RecipeType::Uint
                    },
                    span,
                    node: Node::Literal(Literal::Uint(number)),
                },
                false,
            ))
        }
        (node, RecipeType::Asset(provenance), RecipeType::Address(_)) => Ok((
            TypedExpr {
                ty: RecipeType::Address(provenance),
                span,
                node: Node::Coerce {
                    coercion: Coercion::AssetToAddress,
                    inner: Box::new(TypedExpr {
                        ty: RecipeType::Asset(provenance),
                        span,
                        node,
                    }),
                },
            },
            false,
        )),
        (node, RecipeType::Address(provenance), RecipeType::Asset(_)) => Ok((
            TypedExpr {
                ty: RecipeType::Asset(provenance),
                span,
                node: Node::Coerce {
                    coercion: Coercion::AddressToAsset,
                    inner: Box::new(TypedExpr {
                        ty: RecipeType::Address(provenance),
                        span,
                        node,
                    }),
                },
            },
            false,
        )),
        (_, orig_ty, _) => Err(CoerceFail::Mismatch(orig_ty)),
    }
}

/// Parses canonical decimal text ([`canonical_digits`]) into a `U256`.
fn decimal(text: &str) -> Option<U256> {
    U256::from_str_radix(canonical_digits(text)?, 10).ok()
}

// ---------------------------------------------------------------------------------------------
// Address provenance of call arguments
// ---------------------------------------------------------------------------------------------

enum ExemptRecipients<'r> {
    Small(&'r [ArgPath]),
    Indexed(FastHashSet<&'r [u8]>),
}

impl<'r> ExemptRecipients<'r> {
    fn from_slice(recipients: &'r [ArgPath]) -> Self {
        if recipients.len() <= 8 {
            Self::Small(recipients)
        } else {
            let mut set =
                FastHashSet::with_capacity_and_hasher(recipients.len(), FastBytesBuildHasher);
            for path in recipients {
                set.insert(path.as_str().as_bytes());
            }
            Self::Indexed(set)
        }
    }

    #[cfg(test)]
    fn contains(&self, path: &[PathStep<'_>]) -> bool {
        match self {
            Self::Small(slice) => {
                !slice.is_empty() && slice.iter().any(|exempt| matches_path(exempt, path))
            }
            Self::Indexed(set) => {
                let mut buf = [0u8; ArgPath::MAX_LEN];
                render_path_stack(path, &mut buf).is_some_and(|rendered| set.contains(rendered))
            }
        }
    }

    #[inline]
    fn contains_cursor(&self, cursor: &ProvenancePath<'_>) -> bool {
        match self {
            Self::Small(slice) => {
                !slice.is_empty()
                    && slice
                        .iter()
                        .any(|exempt| matches_path(exempt, &cursor.steps))
            }
            Self::Indexed(set) => cursor
                .rendered()
                .is_some_and(|rendered| set.contains(rendered)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathTrackMode {
    StepsOnly,
    WithAscii,
}

/// Incremental argument-path stack tracking both symbolic [`PathStep`]s (for error rendering and
/// small exempt slices) and a canonical ASCII [`ArgPath`] prefix buffer so indexed provenance
/// checks avoid re-validating and re-formatting ancestor segments at every leaf.
struct ProvenancePath<'a> {
    steps: SmallVec<[PathStep<'a>; 8]>,
    buf: [u8; ArgPath::MAX_LEN],
    len: usize,
    invalid_depth: usize,
    mode: PathTrackMode,
}

impl<'a> ProvenancePath<'a> {
    fn new(mode: PathTrackMode) -> Self {
        Self {
            steps: SmallVec::new(),
            buf: [0u8; ArgPath::MAX_LEN],
            len: 0,
            invalid_depth: 0,
            mode,
        }
    }

    fn reset(&mut self, mode: PathTrackMode) {
        self.steps.clear();
        self.len = 0;
        self.invalid_depth = 0;
        self.mode = mode;
    }

    #[inline]
    fn append_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return false;
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        true
    }

    #[inline]
    fn push(&mut self, step: PathStep<'a>) -> (usize, usize) {
        let saved = (self.len, self.invalid_depth);
        let is_root = self.steps.is_empty();
        self.steps.push(step);
        if self.mode == PathTrackMode::StepsOnly {
            return saved;
        }
        if self.invalid_depth > 0 {
            self.invalid_depth = self.invalid_depth.saturating_add(1);
            return saved;
        }
        let ok = match step {
            PathStep::Field(name) => {
                is_arg_path_ident(name)
                    && (is_root || self.append_bytes(b"."))
                    && self.append_bytes(name.as_bytes())
            }
            PathStep::Index(Some(index)) if !is_root => u32::try_from(index).is_ok_and(|mut n| {
                let mut digits = [0u8; 10];
                let mut pos = digits.len();
                let mut fmt_ok = true;
                loop {
                    let Some(next_pos) = pos.checked_sub(1) else {
                        fmt_ok = false;
                        break;
                    };
                    pos = next_pos;
                    let digit = u8::try_from(n.checked_rem(10).unwrap_or(0)).unwrap_or(0);
                    if let Some(slot) = digits.get_mut(pos) {
                        *slot = b'0'.wrapping_add(digit);
                    }
                    n = n.checked_div(10).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                }
                fmt_ok
                    && self.append_bytes(b"[")
                    && digits
                        .get(pos..)
                        .is_some_and(|slice| self.append_bytes(slice))
                    && self.append_bytes(b"]")
            }),
            PathStep::Index(_) => false,
        };
        if !ok {
            self.len = saved.0;
            self.invalid_depth = 1;
        }
        saved
    }

    #[inline]
    fn pop(&mut self, saved: (usize, usize)) {
        self.steps.pop();
        self.len = saved.0;
        self.invalid_depth = saved.1;
    }

    #[inline]
    fn rendered(&self) -> Option<&[u8]> {
        if self.invalid_depth > 0 || self.len == 0 {
            return None;
        }
        self.buf.get(..self.len)
    }
}

fn is_arg_path_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Formats `path` into `buf` using canonical [`ArgPath`] ASCII syntax (`field(.field|[u32])*`).
/// Returns `None` if `path` cannot match any valid [`ArgPath`] (empty, leading non-field,
/// invalid identifier characters, `Index(None)`, `index > u32::MAX`, or longer than `buf.len()`).
#[cfg(test)]
fn render_path_stack<'b>(
    path: &[PathStep<'_>],
    buf: &'b mut [u8; ArgPath::MAX_LEN],
) -> Option<&'b [u8]> {
    let (first, rest) = path.split_first()?;
    let PathStep::Field(root) = *first else {
        return None;
    };
    if !is_arg_path_ident(root) {
        return None;
    }
    let mut len = 0usize;
    let push_bytes =
        |buf: &mut [u8; ArgPath::MAX_LEN], len: &mut usize, bytes: &[u8]| -> Option<()> {
            let end = len.checked_add(bytes.len())?;
            buf.get_mut(*len..end)?.copy_from_slice(bytes);
            *len = end;
            Some(())
        };
    push_bytes(buf, &mut len, root.as_bytes())?;
    let mut digits = [0u8; 10];
    for step in rest {
        match *step {
            PathStep::Field(name) => {
                if !is_arg_path_ident(name) {
                    return None;
                }
                push_bytes(buf, &mut len, b".")?;
                push_bytes(buf, &mut len, name.as_bytes())?;
            }
            PathStep::Index(Some(index)) => {
                let mut n = u32::try_from(index).ok()?;
                push_bytes(buf, &mut len, b"[")?;
                let mut pos = digits.len();
                loop {
                    pos = pos.checked_sub(1)?;
                    let digit = u8::try_from(n.checked_rem(10)?).ok()?;
                    *digits.get_mut(pos)? = b'0'.wrapping_add(digit);
                    n = n.checked_div(10)?;
                    if n == 0 {
                        break;
                    }
                }
                push_bytes(buf, &mut len, digits.get(pos..)?)?;
                push_bytes(buf, &mut len, b"]")?;
            }
            PathStep::Index(None) => return None,
        }
    }
    buf.get(..len)
}

/// Refuses an address argument of `call` whose origin is not proven (design §3.5 "Address
/// provenance", DD-44, `E3108`).
///
/// Every address in the arguments must come from the holder, a pinned contract, a pinned read,
/// `zero_address()` or an asset's token. An argument whose path is in `recipients` (the
/// `arg(…)` paths of the call's `bound "recipient"` blocks) is exempt: the bound itself checks
/// it against the declared recipient. List literal elements have exact paths
/// (`params[0].recipient`); elements of a computed list never match an exempt index.
///
/// # Errors
///
/// Returns `E3108` naming the first unproven address, or `E3107` if `call` is not a call site.
pub fn check_call_provenance(call: &TypedExpr, recipients: &[ArgPath]) -> Result<(), Diagnostic> {
    let Node::Call { function, args } = &call.node else {
        return Err(type_error(call.span, "an ABI call is expected here"));
    };
    let AbiShape::Tuple(params) = &function.inputs else {
        return Err(type_error(call.span, "function parameters are not a tuple"));
    };
    let mut path = ProvenancePath::new(PathTrackMode::StepsOnly);
    let mut exempt: Option<ExemptRecipients<'_>> = None;
    for (position, ((name, _), arg)) in params.iter().zip(args).enumerate() {
        if !type_has_unproven_address(&arg.ty) {
            continue;
        }
        let exempt_ref = exempt.get_or_insert_with(|| ExemptRecipients::from_slice(recipients));
        let first = name
            .as_deref()
            .map_or(PathStep::Index(Some(position)), PathStep::Field);
        path.reset(match exempt_ref {
            ExemptRecipients::Indexed(_) => PathTrackMode::WithAscii,
            ExemptRecipients::Small(_) => PathTrackMode::StepsOnly,
        });
        let _ = path.push(first);
        check_arg(arg, &mut path, exempt_ref)?;
    }
    Ok(())
}

/// Fast zero-alloc check for whether `ty` contains any unproven `address` leaf.
fn type_has_unproven_address(ty: &RecipeType) -> bool {
    match ty {
        RecipeType::Address(provenance) => !provenance.is_proven(),
        RecipeType::List(item) => type_has_unproven_address(item),
        RecipeType::Tuple(fields) => fields
            .iter()
            .any(|(_, field)| type_has_unproven_address(field)),
        _ => false,
    }
}

/// One step of an argument path; `Index(None)` is an element of a computed list.
#[derive(Clone, Copy, Debug)]
enum PathStep<'a> {
    Field(&'a str),
    Index(Option<usize>),
}

#[inline]
const fn may_contain_unproven_address(ty: &RecipeType) -> bool {
    match ty {
        RecipeType::Address(provenance) => !provenance.is_proven(),
        RecipeType::List(_) | RecipeType::Tuple(_) => true,
        _ => false,
    }
}

fn check_arg<'a>(
    arg: &'a TypedExpr,
    path: &mut ProvenancePath<'a>,
    exempt: &ExemptRecipients<'_>,
) -> Result<(), Diagnostic> {
    match &arg.node {
        Node::List(items) => {
            if items.len() >= 2 && !type_has_unproven_address(&arg.ty) {
                return Ok(());
            }
            items.iter().enumerate().try_for_each(|(index, item)| {
                if !may_contain_unproven_address(&item.ty) {
                    return Ok(());
                }
                let saved = path.push(PathStep::Index(Some(index)));
                let result = check_arg(item, path, exempt);
                path.pop(saved);
                result
            })
        }
        Node::Tuple(fields) => {
            fields
                .iter()
                .enumerate()
                .try_for_each(|(position, (name, field))| {
                    if !may_contain_unproven_address(&field.ty) {
                        return Ok(());
                    }
                    let saved = path.push(
                        name.as_deref()
                            .map_or(PathStep::Index(Some(position)), PathStep::Field),
                    );
                    let result = check_arg(field, path, exempt);
                    path.pop(saved);
                    result
                })
        }
        _ => check_type(&arg.ty, path, arg.span, exempt),
    }
}

fn check_type<'a>(
    ty: &'a RecipeType,
    path: &mut ProvenancePath<'a>,
    span: SourceSpan,
    exempt: &ExemptRecipients<'_>,
) -> Result<(), Diagnostic> {
    match ty {
        RecipeType::Address(provenance)
            if !(provenance.is_proven()
                || (*provenance == Provenance::Declared && exempt.contains_cursor(path))) =>
        {
            Err(error(
                DiagCode::E3108,
                span,
                format!(
                    "argument `{}` is {}; a call takes only the holder, a pinned contract, a pinned read, zero_address() or a declared recipient",
                    render_path(&path.steps),
                    provenance.describe()
                ),
            ))
        }
        RecipeType::List(item) => {
            if !may_contain_unproven_address(item) {
                return Ok(());
            }
            let saved = path.push(PathStep::Index(None));
            let result = check_type(item, path, span, exempt);
            path.pop(saved);
            result
        }
        RecipeType::Tuple(fields) => {
            fields
                .iter()
                .enumerate()
                .try_for_each(|(position, (name, field))| {
                    if !may_contain_unproven_address(field) {
                        return Ok(());
                    }
                    let saved = path.push(
                        name.as_deref()
                            .map_or(PathStep::Index(Some(position)), PathStep::Field),
                    );
                    let result = check_type(field, path, span, exempt);
                    path.pop(saved);
                    result
                })
        }
        _ => Ok(()),
    }
}

fn matches_path(exempt: &ArgPath, path: &[PathStep<'_>]) -> bool {
    let mut steps = exempt.steps();
    path.iter().all(|step| match (step, steps.next()) {
        (PathStep::Field(name), Some(ArgStep::Field(exempt))) => *name == exempt,
        (PathStep::Index(Some(index)), Some(ArgStep::Index(exempt))) => {
            u32::try_from(*index).is_ok_and(|index| index == exempt)
        }
        _ => false,
    }) && steps.next().is_none()
}

fn render_path(path: &[PathStep<'_>]) -> String {
    let mut out = String::new();
    for step in path {
        match step {
            PathStep::Field(name) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(name);
            }
            PathStep::Index(Some(index)) => {
                out.push('[');
                out.push_str(&index.to_string());
                out.push(']');
            }
            PathStep::Index(None) => out.push_str("[*]"),
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------------------------

/// `E2110` for a field `root` does not have here.
fn unknown_field(root: Root, field: &str, span: SourceSpan) -> Diagnostic {
    error(
        DiagCode::E2110,
        span,
        format!("unknown `{}.{field}` here", root.keyword()),
    )
}

/// The type `map` declares for `name`.
fn declared(map: &BTreeMap<String, RecipeType>, name: &str) -> Option<RecipeType> {
    map.get(name).cloned()
}

fn error(code: DiagCode, span: SourceSpan, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(code, message).with_span(span)
}

fn type_error(span: SourceSpan, message: impl Into<String>) -> Diagnostic {
    error(DiagCode::E3107, span, message)
}

#[cfg(test)]
mod typecheck {
    //! Type checker tests (task 15.2): every root of §3.4 positive and negative, every
    //! coercion positive and negative, `E3107`, and address provenance (`E3108`).

    use alloy_primitives::address;
    use hpm_domain::SourceFile;
    use hpm_execution_ir::model::AttrName;

    use super::*;
    use crate::parser::parse_source;

    /// A pool-shaped namespace: a reserve view and two value-moving calls.
    const POOL_ABI: &str = r#"[
        { "type": "function", "name": "getReserveData", "stateMutability": "view",
          "inputs": [{ "name": "asset", "type": "address" }],
          "outputs": [{ "name": "", "type": "tuple", "components": [
              { "name": "liquidityIndex", "type": "uint128" },
              { "name": "receiptTokenAddress", "type": "address" } ] }] },
        { "type": "function", "name": "supply", "stateMutability": "nonpayable",
          "inputs": [{ "name": "asset", "type": "address" }, { "name": "amount", "type": "uint256" },
                     { "name": "onBehalfOf", "type": "address" }, { "name": "referralCode", "type": "uint16" }],
          "outputs": [] },
        { "type": "function", "name": "withdraw", "stateMutability": "nonpayable",
          "inputs": [{ "name": "asset", "type": "address" }, { "name": "amount", "type": "uint256" },
                     { "name": "to", "type": "address" }],
          "outputs": [{ "name": "", "type": "uint256" }] }
    ]"#;

    /// An ERC-20-shaped namespace with an overloaded `transfer`.
    const TOKEN_ABI: &str = r#"[
        { "type": "function", "name": "balanceOf", "stateMutability": "view",
          "inputs": [{ "name": "account", "type": "address" }],
          "outputs": [{ "name": "", "type": "uint256" }] },
        { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
          "inputs": [{ "name": "to", "type": "address" }, { "name": "amount", "type": "uint256" }],
          "outputs": [{ "name": "", "type": "bool" }] },
        { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
          "inputs": [{ "name": "to", "type": "address" }, { "name": "amount", "type": "uint256" },
                     { "name": "memo", "type": "bytes" }],
          "outputs": [{ "name": "", "type": "bool" }] }
    ]"#;

    /// A call taking a tuple array.
    const ALLOCATOR_ABI: &str = r#"[
        { "type": "function", "name": "allocate", "stateMutability": "nonpayable",
          "inputs": [
              { "name": "id", "type": "uint256" },
              { "name": "params", "type": "tuple[]", "components": [
                  { "name": "chainId", "type": "uint256" },
                  { "name": "recipient", "type": "address" },
                  { "name": "data", "type": "bytes" } ] },
              { "name": "small", "type": "uint8" } ],
          "outputs": [] }
    ]"#;

    pub(in crate::recipe) const HOLDER: Address =
        address!("0x1111111111111111111111111111111111111111");
    pub(in crate::recipe) const TOKEN: Address =
        address!("0x2222222222222222222222222222222222222222");
    pub(in crate::recipe) const POOL: Address =
        address!("0x3333333333333333333333333333333333333333");

    /// Parses one HCL expression and lowers it.
    pub(in crate::recipe) fn parse(expr: &str) -> Result<RecipeExpr, Diagnostic> {
        let source = SourceFile::new(FileId(0), "recipe.hcl", format!("x = {expr}\n"))
            .map_err(|err| Diagnostic::new(DiagCode::E8003, err.to_string()))?;
        let parsed = parse_source(&source);
        if let Some(diag) = parsed.diagnostics.diagnostics.into_iter().next() {
            return Err(diag);
        }
        let attr = parsed
            .arena
            .top_attrs
            .first()
            .and_then(|id| parsed.arena.get_attr(*id))
            .ok_or_else(|| Diagnostic::new(DiagCode::E0001, "no attribute"))?;
        lower(&parsed.arena, attr.value)
    }

    fn namespace(abi: &str) -> Namespace {
        Namespace::from_abi(&serde_json::from_str(abi).expect("ABI parses"))
    }

    fn named_tuple(fields: Vec<(&str, RecipeType)>) -> RecipeType {
        RecipeType::Tuple(
            fields
                .into_iter()
                .map(|(name, ty)| (Some(String::from(name)), ty))
                .collect(),
        )
    }

    /// An environment declaring one of everything the tests use.
    pub(in crate::recipe) fn env(site: Site) -> Env {
        let mut env = Env::new(site);
        env.attrs = BTreeMap::from([
            (String::from("asset"), RecipeType::Asset(Provenance::Asset)),
            (String::from("amount"), RecipeType::Quantity),
            (
                String::from("vault"),
                RecipeType::Address(Provenance::Declared),
            ),
            (
                String::from("big"),
                RecipeType::List(Box::new(RecipeType::Uint)),
            ),
            (
                String::from("names"),
                RecipeType::List(Box::new(RecipeType::Text)),
            ),
        ]);
        env.reads = BTreeMap::from([
            (
                String::from("reserve"),
                named_tuple(vec![
                    ("liquidityIndex", RecipeType::Uint),
                    (
                        "receiptTokenAddress",
                        RecipeType::Address(Provenance::PinnedRead),
                    ),
                ]),
            ),
            (String::from("balance"), RecipeType::Uint),
            (
                String::from("gauge"),
                RecipeType::Map(
                    Box::new(RecipeType::Text),
                    Box::new(RecipeType::Address(Provenance::PinnedRead)),
                ),
            ),
            (
                String::from("pools"),
                RecipeType::Map(
                    Box::new(RecipeType::Text),
                    Box::new(RecipeType::Address(Provenance::PinnedRead)),
                ),
            ),
        ]);
        env.contracts = BTreeSet::from([String::from("token")]);
        env.deployments = BTreeSet::from([String::from("pool")]);
        env.namespaces = BTreeMap::from([
            (String::from("pool"), namespace(POOL_ABI)),
            (String::from("erc20"), namespace(TOKEN_ABI)),
            (String::from("allocator"), namespace(ALLOCATOR_ABI)),
        ]);
        env.quotes = BTreeMap::from([(String::from("shares"), RecipeType::Uint)]);
        env.vars = BTreeMap::from([(String::from("weeks"), RecipeType::Uint)]);
        env.log = BTreeMap::from([
            (String::from("amount"), RecipeType::Uint),
            (
                String::from("token"),
                RecipeType::Address(Provenance::Event),
            ),
        ]);
        env
    }

    pub(in crate::recipe) fn observe() -> Env {
        env(Site::Observe)
    }

    /// Concrete values for every root [`env`] declares.
    pub(in crate::recipe) struct Fixture {
        pub(in crate::recipe) block: hpm_domain::BlockRef,
        pub(in crate::recipe) attrs: BTreeMap<String, RecipeValue>,
        pub(in crate::recipe) reads: hpm_execution_ir::model::ReadValues,
        pub(in crate::recipe) quotes: hpm_execution_ir::model::ReadValues,
        pub(in crate::recipe) contracts: BTreeMap<String, Address>,
        pub(in crate::recipe) deployments: BTreeMap<String, Address>,
        pub(in crate::recipe) vars: BTreeMap<String, RecipeValue>,
        pub(in crate::recipe) plan: PlanValues,
    }

    impl Fixture {
        pub(in crate::recipe) fn new() -> Self {
            use hpm_domain::{AssetId, BlockRef, Chain, UnavailableReason};
            use hpm_execution_ir::model::{AbiValue, Observed, ReadEntry};

            let reserve = AbiValue::Tuple(vec![
                (
                    Some(String::from("liquidityIndex")),
                    AbiValue::Uint(U256::from(7), 128),
                ),
                (
                    Some(String::from("receiptTokenAddress")),
                    AbiValue::Address(TOKEN),
                ),
            ]);
            let gauge = BTreeMap::from([
                (String::from("a"), Observed::Known(AbiValue::Address(POOL))),
                (
                    POOL.to_checksum(None),
                    Observed::Known(AbiValue::Address(TOKEN)),
                ),
                (
                    String::from("b"),
                    Observed::Unavailable(UnavailableReason::ViewCallReverted),
                ),
            ]);
            Self {
                block: BlockRef {
                    chain: Chain::Base,
                    number: 100,
                    hash: alloy_primitives::B256::ZERO,
                    parent_hash: alloy_primitives::B256::ZERO,
                    state_root: alloy_primitives::B256::ZERO,
                    timestamp: 1_700_000_000,
                },
                attrs: BTreeMap::from([
                    (
                        String::from("asset"),
                        RecipeValue::Asset(AssetId::erc20(Chain::Base, TOKEN)),
                    ),
                    (String::from("amount"), RecipeValue::Uint(U256::from(500))),
                    (String::from("vault"), RecipeValue::Address(POOL)),
                    (String::from("big"), RecipeValue::List(Vec::new())),
                    (
                        String::from("names"),
                        RecipeValue::List(
                            ["c", "a", "b"]
                                .into_iter()
                                .map(|name| RecipeValue::Text(String::from(name)))
                                .collect(),
                        ),
                    ),
                ]),
                reads: hpm_execution_ir::model::ReadValues::from(BTreeMap::from([
                    (
                        String::from("reserve"),
                        ReadEntry::Single(Observed::Known(reserve)),
                    ),
                    (
                        String::from("balance"),
                        ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(42), 256))),
                    ),
                    (String::from("gauge"), ReadEntry::Keyed(gauge)),
                    (
                        String::from("pools"),
                        ReadEntry::Keyed(BTreeMap::from([(
                            POOL.to_checksum(None),
                            Observed::Known(AbiValue::Address(TOKEN)),
                        )])),
                    ),
                ])),
                quotes: hpm_execution_ir::model::ReadValues::from(BTreeMap::from([(
                    String::from("shares"),
                    ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(9), 256))),
                )])),
                contracts: BTreeMap::from([(String::from("token"), TOKEN)]),
                deployments: BTreeMap::from([(String::from("pool"), POOL)]),
                vars: BTreeMap::from([(String::from("weeks"), RecipeValue::Uint(U256::from(4)))]),
                plan: PlanValues {
                    amount: Some(U256::from(500)),
                    deadline: Some(1_700_000_600),
                    ..PlanValues::default()
                },
            }
        }

        /// A scope over every value, under a 50 bps slippage mandate.
        pub(in crate::recipe) fn scope(&self) -> Scope<'_> {
            Scope::new(
                HOLDER,
                &self.block,
                hpm_domain::Bps::new(50).expect("valid bps"),
            )
            .with_attrs(&self.attrs)
            .with_reads(&self.reads)
            .with_quotes(&self.quotes)
            .with_contracts(&self.contracts)
            .with_deployments(&self.deployments)
            .with_vars(&self.vars)
            .with_plan(self.plan)
        }

        /// Types `expr` in `env` and evaluates it in [`Fixture::scope`].
        #[expect(
            clippy::unwrap_in_result,
            reason = "test helper: an expression that does not type is a bug in the test"
        )]
        pub(in crate::recipe) fn eval(
            &self,
            expr: &str,
            env: &Env,
        ) -> Result<RecipeValue, RecipeError> {
            eval(&checked(expr, env).expect(expr), &self.scope())
        }
    }

    pub(in crate::recipe) fn action(transition: TransitionKey) -> Env {
        env(Site::Action {
            transition,
            part: ActionPart::Body,
        })
    }

    fn part(part: ActionPart) -> Env {
        env(Site::Action {
            transition: TransitionKey::Harvest,
            part,
        })
    }

    fn update() -> TransitionKey {
        TransitionKey::Update(AttrName::new("term").expect("valid name"))
    }

    /// Parses and types `expr` in `env`.
    pub(in crate::recipe) fn checked(expr: &str, env: &Env) -> Result<TypedExpr, Diagnostic> {
        typecheck(&parse(expr)?, env)
    }

    #[track_caller]
    fn ty(expr: &str, env: &Env) -> RecipeType {
        checked(expr, env).expect(expr).ty
    }

    #[track_caller]
    fn code(expr: &str, env: &Env) -> DiagCode {
        checked(expr, env).expect_err(expr).code
    }

    fn call_args(typed: &TypedExpr) -> &[TypedExpr] {
        match &typed.node {
            Node::Call { args, .. } => args,
            _ => &[],
        }
    }

    fn rhs(typed: &TypedExpr) -> Option<&TypedExpr> {
        match &typed.node {
            Node::Binary { rhs, .. } => Some(rhs),
            _ => None,
        }
    }

    fn span() -> SourceSpan {
        SourceSpan::new(FileId(0), 0, 0)
    }

    #[test]
    fn self_root() {
        let observe = observe();
        assert_eq!(
            ty("self.asset", &observe),
            RecipeType::Asset(Provenance::Asset)
        );
        assert_eq!(ty("self.amount", &observe), RecipeType::Quantity);
        assert_eq!(
            ty("self.account", &observe),
            RecipeType::Address(Provenance::Holder)
        );
        assert_eq!(ty("self.chain", &observe), RecipeType::Uint);
        assert_eq!(code("self.nope", &observe), DiagCode::E2110);
        assert_eq!(code("self.id", &observe), DiagCode::E2110);
        assert_eq!(code("self.initial", &observe), DiagCode::E2110);
        assert_eq!(code("self", &observe), DiagCode::E2110);

        let mut bound = observe;
        bound.identity = IdentityKind::Bound;
        bound.initial = InitialPolicy::Accepted;
        assert_eq!(ty("self.id", &bound), RecipeType::Uint);
        assert_eq!(ty("self.initial.amount", &bound), RecipeType::Quantity);
        assert_eq!(
            ty("self.initial.asset", &bound),
            RecipeType::Asset(Provenance::Asset)
        );
    }

    #[test]
    fn read_root() {
        let observe = observe();
        assert_eq!(
            ty("read.reserve.receiptTokenAddress", &observe),
            RecipeType::Address(Provenance::PinnedRead)
        );
        assert_eq!(ty("read.reserve.0", &observe), RecipeType::Uint);
        assert_eq!(
            ty("read.reserve[1]", &observe),
            RecipeType::Address(Provenance::PinnedRead)
        );
        assert_eq!(ty("read.balance > 0", &observe), RecipeType::Bool);
        assert_eq!(code("read.missing", &observe), DiagCode::E2110);
        assert_eq!(code("read.reserve.nope", &observe), DiagCode::E3100);
        assert_eq!(code("read.reserve.2", &observe), DiagCode::E3100);
        assert_eq!(code("read.balance.field", &observe), DiagCode::E3100);
        assert_eq!(code("read", &observe), DiagCode::E2110);
        assert_eq!(
            code("read.balance", &env(Site::Eligibility)),
            DiagCode::E2110
        );
    }

    #[test]
    fn snapshot_contract_and_deployment_roots() {
        let observe = observe();
        assert_eq!(ty("snapshot.timestamp", &observe), RecipeType::Uint);
        assert_eq!(ty("snapshot.number", &observe), RecipeType::Uint);
        assert_eq!(code("snapshot.hash", &observe), DiagCode::E2110);
        assert_eq!(
            ty("contract.token", &observe),
            RecipeType::Address(Provenance::Contract)
        );
        assert_eq!(code("contract.pool", &observe), DiagCode::E2110);
        assert_eq!(
            ty("deployment.pool", &observe),
            RecipeType::Address(Provenance::Contract)
        );
        assert_eq!(code("deployment.token", &observe), DiagCode::E2110);
    }

    #[test]
    fn each_root() {
        let mut inside = observe();
        inside.each = Some(named_tuple(vec![
            ("pool", RecipeType::Address(Provenance::Declared)),
            ("share", RecipeType::Bps),
        ]));
        assert_eq!(ty("each.key", &inside), RecipeType::Text);
        assert_eq!(
            ty("each.value.pool", &inside),
            RecipeType::Address(Provenance::Declared)
        );
        assert_eq!(code("each.index", &inside), DiagCode::E2110);
        assert_eq!(code("each.value", &observe()), DiagCode::E2110);
    }

    #[test]
    fn quote_and_plan_roots() {
        let create = action(TransitionKey::Create);
        assert_eq!(ty("plan.amount", &create), RecipeType::Quantity);
        assert_eq!(ty("plan.deadline", &create), RecipeType::Uint);
        assert_eq!(ty("quote.shares", &create), RecipeType::Uint);
        assert_eq!(code("quote.nope", &create), DiagCode::E2110);
        assert_eq!(code("plan.bogus", &create), DiagCode::E2110);
        for expr in ["plan.amount", "quote.shares", "plan.deadline"] {
            assert_eq!(code(expr, &observe()), DiagCode::E4100, "{expr}");
            assert_eq!(
                code(expr, &env(Site::Eligibility)),
                DiagCode::E4100,
                "{expr}"
            );
        }
    }

    #[test]
    fn plan_variables_per_action_kind() {
        let kinds = [
            TransitionKey::Create,
            TransitionKey::Increase,
            TransitionKey::Decrease,
            update(),
            TransitionKey::Harvest,
            TransitionKey::Destroy,
        ];
        let table = [
            (
                "amount",
                RecipeType::Quantity,
                [true, true, true, false, false, false],
            ),
            ("amount0", RecipeType::Quantity, [false; 6]),
            (
                "coupled_increase",
                RecipeType::Quantity,
                [false, false, false, true, false, false],
            ),
            (
                "observed",
                RecipeType::Quantity,
                [false, false, false, false, false, true],
            ),
            ("deadline", RecipeType::Uint, [true; 6]),
        ];
        for (var, expected_ty, available) in table {
            for (kind, available) in kinds.iter().zip(available) {
                let result = checked(&format!("plan.{var}"), &action(kind.clone()));
                assert_eq!(
                    result.map(|typed| typed.ty).map_err(|diag| diag.code),
                    if available {
                        Ok(expected_ty.clone())
                    } else {
                        Err(DiagCode::E4101)
                    },
                    "plan.{var} in {kind:?}"
                );
            }
        }
        let mut pair = action(TransitionKey::Increase);
        pair.funding = FundingMode::ClmmPair;
        assert_eq!(
            ty("plan.amount0 + plan.amount1", &pair),
            RecipeType::Quantity
        );
        let mut pair_decrease = action(TransitionKey::Decrease);
        pair_decrease.funding = FundingMode::ClmmPair;
        assert_eq!(code("plan.amount1", &pair_decrease), DiagCode::E4101);
    }

    #[test]
    fn vars_root() {
        assert_eq!(
            ty("vars.weeks", &action(TransitionKey::Create)),
            RecipeType::Uint
        );
        assert_eq!(
            code("vars.days", &action(TransitionKey::Create)),
            DiagCode::E2110
        );
    }

    #[test]
    fn pending_root() {
        let settle = part(ActionPart::Settle);
        assert_eq!(ty("pending.id", &settle), RecipeType::Uint);
        assert_eq!(ty("pending.included_at", &settle), RecipeType::Uint);
        assert_eq!(code("pending.hash", &settle), DiagCode::E2110);
        assert_eq!(code("pending.id", &part(ActionPart::Body)), DiagCode::E4102);
        assert_eq!(code("pending.id", &observe()), DiagCode::E4102);
    }

    #[test]
    fn log_root() {
        let yields = part(ActionPart::YieldsDiscovered);
        assert_eq!(ty("log.amount", &yields), RecipeType::Uint);
        assert_eq!(
            ty("log.emitter", &yields),
            RecipeType::Address(Provenance::Event)
        );
        assert_eq!(ty("log.origin", &yields), RecipeType::Text);
        assert_eq!(code("log.topic", &yields), DiagCode::E2110);
        assert_eq!(code("log.amount", &part(ActionPart::Body)), DiagCode::E4102);
        assert_eq!(
            code("log.amount", &part(ActionPart::Settle)),
            DiagCode::E4102
        );
        assert_eq!(code("log.amount", &observe()), DiagCode::E4102);
    }

    #[test]
    fn pool_root() {
        let eligibility = env(Site::Eligibility);
        assert_eq!(
            ty("pool.address", &eligibility),
            RecipeType::Address(Provenance::Candidate)
        );
        assert_eq!(ty("pool.family", &eligibility), RecipeType::Text);
        assert_eq!(code("pool.fee", &eligibility), DiagCode::E2110);
        assert_eq!(code("pool.address", &observe()), DiagCode::E2110);
        for root in ["self.account", "read.balance", "vars.weeks", "each.key"] {
            assert_eq!(code(root, &eligibility), DiagCode::E2110, "{root}");
        }
        assert_eq!(
            ty("contract.token == pool.address", &eligibility),
            RecipeType::Bool
        );
    }

    #[test]
    fn unknown_names_and_locals() {
        let observe = observe();
        assert_eq!(code("nope", &observe), DiagCode::E2110);
        assert_eq!(
            ty("[for i, n in self.names : i]", &observe),
            RecipeType::List(Box::new(RecipeType::Uint))
        );
        assert_eq!(
            ty(
                "{ for k, g in read.gauge : g => k if k != \"x\" }",
                &observe
            ),
            RecipeType::Map(
                Box::new(RecipeType::Address(Provenance::PinnedRead)),
                Box::new(RecipeType::Text)
            )
        );
        assert_eq!(
            code("[for n in self.names : n] == i", &observe),
            DiagCode::E2110
        );
        assert_eq!(
            code("[for n in self.names : n if 1]", &observe),
            DiagCode::E3107
        );
        assert_eq!(code("[for n in self.asset : n]", &observe), DiagCode::E3107);
        assert_eq!(
            code("[for self in self.names : 1]", &observe),
            DiagCode::E3107
        );
        assert_eq!(
            code("{ for n in self.names : true => n }", &observe),
            DiagCode::E3107
        );
    }

    #[test]
    fn asset_to_address_coercion() {
        let create = action(TransitionKey::Create);
        let call = checked(
            "pool::supply(self.asset, plan.amount, self.account, 0)",
            &create,
        )
        .expect("types");
        assert!(matches!(
            call_args(&call).first().map(|arg| &arg.node),
            Some(Node::Coerce {
                coercion: Coercion::AssetToAddress,
                ..
            })
        ));
        assert_eq!(call.ty, RecipeType::Call(Box::new(named_tuple(vec![]))));
        assert_eq!(
            code("pool::supply(true, plan.amount, self.account, 0)", &create),
            DiagCode::E3101
        );
    }

    #[test]
    fn address_to_asset_coercion() {
        let observe = observe();
        let typed =
            checked("self.asset == read.reserve.receiptTokenAddress", &observe).expect("types");
        assert!(matches!(
            rhs(&typed),
            Some(TypedExpr {
                ty: RecipeType::Asset(Provenance::PinnedRead),
                node: Node::Coerce {
                    coercion: Coercion::AddressToAsset,
                    ..
                },
                ..
            })
        ));
        assert_eq!(code("self.asset == 5", &observe), DiagCode::E3107);
        assert_eq!(code("self.asset == [1]", &observe), DiagCode::E3107);
    }

    #[test]
    fn contract_and_deployment_coerce_to_addresses() {
        let observe = observe();
        assert_eq!(
            ty("erc20::balanceOf(deployment.pool)", &observe),
            RecipeType::Call(Box::new(RecipeType::Uint))
        );
        assert_eq!(
            ty(
                "contract.token == read.reserve.receiptTokenAddress",
                &observe
            ),
            RecipeType::Bool
        );
        assert_eq!(
            code("erc20::balanceOf(self.chain)", &observe),
            DiagCode::E3101
        );
    }

    #[test]
    fn decimal_string_coercion() {
        let create = action(TransitionKey::Create);
        let typed = checked("plan.amount + \"1000\"", &create).expect("types");
        assert_eq!(
            rhs(&typed).map(|rhs| &rhs.node),
            Some(&Node::Literal(Literal::Uint(U256::from(1000))))
        );
        assert_eq!(
            ty(
                "pool::supply(self.asset, \"5\", self.account, \"0\")",
                &create
            ),
            RecipeType::Call(Box::new(named_tuple(vec![])))
        );
        for bad in [
            "plan.amount + \"1.5\"",
            "plan.amount + \"0x10\"",
            "plan.amount + \"01\"",
        ] {
            assert_eq!(code(bad, &create), DiagCode::E3107, "{bad}");
        }
        assert_eq!(
            code("pool::supply(self.asset, \"-5\", self.account, 0)", &create),
            DiagCode::E3101
        );
    }

    #[test]
    fn address_map_key_coercion() {
        let observe = observe();
        let typed = checked("read.gauge[self.vault]", &observe).expect("types");
        assert!(matches!(
            &typed.node,
            Node::Index { key, .. }
                if matches!(key.node, Node::Coerce { coercion: Coercion::AddressToText, .. })
        ));
        assert_eq!(
            ty("read.gauge[\"0xabc\"]", &observe),
            RecipeType::Address(Provenance::PinnedRead)
        );
        assert_eq!(code("read.gauge[true]", &observe), DiagCode::E3107);
        assert_eq!(code("self.names[self.vault]", &observe), DiagCode::E3107);
    }

    #[test]
    fn type_errors() {
        let create = action(TransitionKey::Create);
        for bad in [
            "1 + true",
            "self.asset > 1",
            "!plan.amount",
            "-1",
            "1 % 2",
            "null",
            "[1, true]",
            "true ? 1 : \"a\"",
            "true ? self.asset : self.account",
            "erc20::balanceOf(self.account) + 1",
            "read.reserve == read.reserve",
            "self.big.length",
            "self.asset[0]",
            "read.reserve[plan.amount]",
            "read.gauge[*]",
            "\"${self.asset}\"",
        ] {
            let found = checked(bad, &create).map_err(|diag| diag.code);
            assert!(
                matches!(found, Err(DiagCode::E3107 | DiagCode::E3100)),
                "{bad}: {found:?}"
            );
        }
        assert_eq!(code("1.5", &create), DiagCode::E0104);
        assert_eq!(code("frobnicate(1)", &create), DiagCode::E2002);
        assert_eq!(code("week_floor(1)", &create), DiagCode::E1212);
        assert_eq!(
            code("erc721_minted(contract.token)", &create),
            DiagCode::E4102
        );
        assert_eq!(
            code("vault::balanceOf(self.account)", &create),
            DiagCode::E2110
        );
        assert_eq!(code("erc20::burn(1)", &create), DiagCode::E3002);
        assert_eq!(
            code("erc20::transfer(self.account)", &create),
            DiagCode::E3101
        );
    }

    #[test]
    fn conditionals_lists_and_objects_unify() {
        let create = action(TransitionKey::Create);
        assert_eq!(
            ty("plan.amount > 2 ? plan.amount - 2 : 0", &create),
            RecipeType::Quantity
        );
        assert_eq!(
            ty(
                "true ? self.account : read.reserve.receiptTokenAddress",
                &create
            ),
            RecipeType::Address(Provenance::Holder)
        );
        assert_eq!(
            ty("true ? self.account : self.vault", &create),
            RecipeType::Address(Provenance::Declared)
        );
        assert_eq!(
            ty("true ? [{ a = 1 }] : []", &create),
            RecipeType::List(Box::new(named_tuple(vec![("a", RecipeType::Uint)])))
        );
        assert_eq!(
            ty("[self.amount, 1]", &create),
            RecipeType::List(Box::new(RecipeType::Quantity))
        );
        assert_eq!(ty("reversible()", &create), RecipeType::Reversibility);
        assert_eq!(
            ty(
                "true ? permanent() : locked_until(snapshot.timestamp)",
                &create
            ),
            RecipeType::Reversibility
        );
    }

    #[test]
    fn numeric_units_stay_separated() {
        let mut create = action(TransitionKey::Create);
        create.initial = InitialPolicy::Accepted;
        create.attrs.extend([
            (String::from("share"), RecipeType::Bps),
            (
                String::from("amounts"),
                RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Quantity)),
            ),
            (
                String::from("quantities"),
                RecipeType::List(Box::new(RecipeType::Quantity)),
            ),
        ]);
        // Valid same-unit and literal comparisons:
        for expr in [
            "self.amount != 0",
            "0 == self.share",
            "self.share <= 10000",
            "contains(self.quantities, 0)",
            "contains([self.initial.amount], 5)",
            "plan.amount > 2 ? plan.amount - 2 : 0",
        ] {
            assert!(
                matches!(ty(expr, &create), RecipeType::Bool | RecipeType::Quantity),
                "{expr}"
            );
        }
        assert_eq!(
            ty("get(self.amounts, \"k\", 0)", &create),
            RecipeType::Quantity
        );
        assert_eq!(
            ty("get(self.amounts, \"k\", self.amount)", &create),
            RecipeType::Quantity
        );
        // Unit violations MUST fail:
        for bad in [
            "self.amount == self.share",
            "self.amount < self.share",
            "self.share + plan.amount",
            "self.amount + snapshot.timestamp",
            "self.amount / 2",
            "true ? self.share : 20000",
        ] {
            assert_eq!(
                code(bad, &create),
                DiagCode::E3107,
                "expected E3107 for {bad}"
            );
        }
        assert!(!RecipeType::Uint.fits(&RecipeType::Bps));
        assert!(!RecipeType::Bps.fits(&RecipeType::Uint));
        assert!(!RecipeType::Quantity.fits(&RecipeType::Bps));
        assert!(!RecipeType::Uint.fits(&RecipeType::Quantity));
        assert!(!RecipeType::Quantity.fits(&RecipeType::Uint));
    }

    #[test]
    fn unusable_functions_do_not_poison_their_namespace() {
        let abi = r#"[
            { "type": "function", "name": "balanceOf", "stateMutability": "view",
              "inputs": [{ "name": "account", "type": "address" }],
              "outputs": [{ "name": "", "type": "uint256" }] },
            { "type": "function", "name": "hook", "stateMutability": "nonpayable",
              "inputs": [{ "name": "callback", "type": "function" }], "outputs": [] }
        ]"#;
        let mut create = action(TransitionKey::Create);
        create
            .namespaces
            .insert(String::from("odd"), namespace(abi));
        assert_eq!(
            ty("odd::balanceOf(self.account)", &create),
            RecipeType::Call(Box::new(RecipeType::Uint))
        );
        assert_eq!(code("odd::hook(self.account)", &create), DiagCode::E3001);
        assert_eq!(code("odd::burn(1)", &create), DiagCode::E3002);
    }

    #[test]
    fn the_empty_list_s_element_type_is_named_nothing() {
        let create = action(TransitionKey::Create);
        assert_eq!(ty("[]", &create).to_string(), "list<nothing>");
    }

    #[test]
    fn overloads_are_chosen_by_arity_and_tuples_by_name() {
        let create = action(TransitionKey::Create);
        let short = checked("erc20::transfer(self.account, 1)", &create).expect("types");
        let long =
            checked("erc20::transfer(self.account, 1, bytes(\"\"))", &create).expect("types");
        let selector = |typed: &TypedExpr| match &typed.node {
            Node::Call { function, .. } => Some(function.selector),
            _ => None,
        };
        assert_ne!(selector(&short), selector(&long));
        let shuffled = checked(
            "allocator::allocate(1, [{ data = bytes(\"\"), recipient = self.account, chainId = 8453 }], 0)",
            &create,
        )
        .expect("types");
        let params = RecipeType::List(Box::new(named_tuple(vec![
            ("chainId", RecipeType::Uint),
            ("recipient", RecipeType::address()),
            ("data", RecipeType::Bytes),
        ])));
        assert!(
            call_args(&shuffled)
                .get(1)
                .is_some_and(|arg| arg.ty.fits(&params))
        );
        for bad in [
            "allocator::allocate(1, [{ chainId = 1, recipient = self.account }], 0)",
            "allocator::allocate(1, [{ chainId = 1, recipient = self.account, data = bytes(\"\"), extra = 1 }], 0)",
            "allocator::allocate(1, [{ chainId = 1, recipient = 2, data = bytes(\"\") }], 0)",
        ] {
            assert_eq!(code(bad, &create), DiagCode::E3101, "{bad}");
        }
    }

    fn provenance(expr: &str, recipients: &[&str]) -> Result<(), DiagCode> {
        let create = action(TransitionKey::Create);
        let call = checked(expr, &create).map_err(|diag| diag.code)?;
        let recipients: Vec<ArgPath> = recipients
            .iter()
            .map(|path| ArgPath::new(path).expect("valid path"))
            .collect();
        check_call_provenance(&call, &recipients).map_err(|diag| diag.code)
    }

    #[test]
    fn provenance_accepts_the_holder_pinned_contracts_pinned_reads_and_zero() {
        for expr in [
            "erc20::transfer(self.account, 1)",
            "erc20::transfer(contract.token, 1)",
            "erc20::transfer(deployment.pool, 1)",
            "erc20::transfer(read.reserve.receiptTokenAddress, 1)",
            "erc20::transfer(zero_address(), 1)",
            "pool::supply(self.asset, plan.amount, self.account, 0)",
            "erc20::transfer(true ? self.account : contract.token, 1)",
            "allocator::allocate(1, [for k, g in read.gauge : { chainId = 1, recipient = g, data = bytes(\"\") }], 0)",
        ] {
            assert_eq!(provenance(expr, &[]), Ok(()), "{expr}");
        }
    }

    /// Pins the breadth of [`Provenance::Asset`] on purpose while the owner decides the
    /// design §3.5 / DD-44 erratum (PR-15 `DEFECTS.md` 5): a strategy-declared asset's token
    /// passes `E3108` in every address position, not only where a token is expected, while a
    /// strategy-declared `address` attribute does not. If the owner keeps §3.5 as written, the
    /// `Ok` rows below become `E3108` and §9.1's `pool::supply(self.asset, …)` needs another
    /// form.
    #[test]
    fn provenance_accepts_a_declared_asset_s_token_in_any_address_position() {
        let mut bound = action(TransitionKey::Create);
        bound.initial = InitialPolicy::Accepted;
        let check = |expr: &str| {
            let call = checked(expr, &bound).map_err(|diag| diag.code)?;
            check_call_provenance(&call, &[]).map_err(|diag| diag.code)
        };
        for expr in [
            "pool::supply(self.asset, plan.amount, self.account, 0)",
            "pool::supply(self.asset, plan.amount, self.asset, 0)",
            "erc20::transfer(self.asset, 1)",
            "erc20::transfer(self.initial.asset, 1)",
        ] {
            assert_eq!(check(expr), Ok(()), "{expr}");
        }
        assert_eq!(
            check("erc20::transfer(self.vault, 1)"),
            Err(DiagCode::E3108)
        );
    }

    #[test]
    fn provenance_refuses_a_literal_address_argument() {
        let create = action(TransitionKey::Create);
        let call = RecipeExpr::Call {
            namespace: String::from("erc20"),
            function: String::from("transfer"),
            args: vec![
                RecipeExpr::Literal {
                    value: Literal::Address(TOKEN),
                    span: span(),
                },
                RecipeExpr::Literal {
                    value: Literal::Uint(U256::from(1)),
                    span: span(),
                },
            ],
            span: span(),
        };
        let typed = typecheck(&call, &create).expect("a literal address types");
        assert_eq!(
            check_call_provenance(&typed, &[]).map_err(|diag| diag.code),
            Err(DiagCode::E3108)
        );
    }

    #[test]
    fn provenance_survives_branches_over_reordered_tuples() {
        assert_eq!(
            provenance(
                "erc20::transfer((false ? { a = self.account, b = self.vault } : { b = self.vault, a = self.account }).a, 1)",
                &[]
            ),
            Err(DiagCode::E3107)
        );
        assert_eq!(
            provenance(
                "erc20::transfer((false ? { a = self.account, b = self.vault } : { a = self.vault, b = self.account }).a, 1)",
                &[]
            ),
            Err(DiagCode::E3108)
        );
    }

    #[test]
    fn provenance_survives_a_round_trip_through_an_asset() {
        assert_eq!(
            provenance("erc20::transfer(native_if(false, self.vault), 1)", &[]),
            Err(DiagCode::E3108)
        );
        assert_eq!(
            provenance("erc20::transfer(native_if(false, contract.token), 1)", &[]),
            Ok(())
        );
        assert_eq!(
            provenance(
                "erc20::transfer(true ? self.asset : native_if(false, self.vault), 1)",
                &[]
            ),
            Err(DiagCode::E3108)
        );
        let create = action(TransitionKey::Create);
        let laundered = RecipeExpr::Call {
            namespace: String::from("erc20"),
            function: String::from("transfer"),
            args: vec![
                RecipeExpr::Builtin {
                    id: BuiltinId::NativeIf,
                    args: vec![
                        RecipeExpr::Literal {
                            value: Literal::Bool(false),
                            span: span(),
                        },
                        RecipeExpr::Literal {
                            value: Literal::Address(TOKEN),
                            span: span(),
                        },
                    ],
                    span: span(),
                },
                RecipeExpr::Literal {
                    value: Literal::Uint(U256::from(1)),
                    span: span(),
                },
            ],
            span: span(),
        };
        let typed = typecheck(&laundered, &create).expect("types");
        assert_eq!(
            check_call_provenance(&typed, &[]).map_err(|diag| diag.code),
            Err(DiagCode::E3108)
        );
    }

    #[test]
    fn provenance_refuses_declared_and_event_addresses() {
        assert_eq!(
            provenance("erc20::transfer(self.vault, 1)", &[]),
            Err(DiagCode::E3108)
        );
        assert_eq!(
            provenance("erc20::transfer(true ? self.account : self.vault, 1)", &[]),
            Err(DiagCode::E3108)
        );
        assert_eq!(
            provenance(
                "allocator::allocate(1, [{ chainId = 1, recipient = self.vault, data = bytes(\"\") }], 0)",
                &[]
            ),
            Err(DiagCode::E3108)
        );
        assert_eq!(
            provenance(
                "allocator::allocate(1, [for n in self.names : { chainId = 1, recipient = self.vault, data = bytes(\"\") }], 0)",
                &["params[0].recipient"]
            ),
            Err(DiagCode::E3108)
        );
    }

    #[test]
    fn provenance_exempts_a_bound_recipient_argument() {
        assert_eq!(
            provenance("erc20::transfer(self.vault, 1)", &["to"]),
            Ok(())
        );
        assert_eq!(
            provenance("erc20::transfer(self.vault, 1)", &["amount"]),
            Err(DiagCode::E3108)
        );
        assert_eq!(
            provenance(
                "allocator::allocate(1, [{ chainId = 1, recipient = self.vault, data = bytes(\"\") }], 0)",
                &["params[0].recipient"]
            ),
            Ok(())
        );
        assert_eq!(
            provenance(
                "allocator::allocate(1, [{ chainId = 1, recipient = self.vault, data = bytes(\"\") }], 0)",
                &["params[1].recipient"]
            ),
            Err(DiagCode::E3108)
        );
        let observe = observe();
        let not_a_call = checked("self.account", &observe).expect("types");
        assert_eq!(
            check_call_provenance(&not_a_call, &[]).map_err(|diag| diag.code),
            Err(DiagCode::E3107)
        );
    }

    #[test]
    fn from_abi_for_function_loads_only_requested_function_with_exact_parity() {
        let abi: JsonAbi = serde_json::from_str(
            r#"[
              {"type":"function","name":"transfer","stateMutability":"nonpayable",
               "inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"}],
               "outputs":[{"name":"","type":"bool"}]},
              {"type":"function","name":"transfer","stateMutability":"nonpayable",
               "inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"},{"name":"memo","type":"bytes"}],
               "outputs":[{"name":"","type":"bool"}]},
              {"type":"function","name":"balanceOf","stateMutability":"view",
               "inputs":[{"name":"account","type":"address"}],
               "outputs":[{"name":"","type":"uint256"}]},
              {"type":"function","name":"badShape","stateMutability":"view",
               "inputs":[{"name":"x","type":"fixed128x18"}],
               "outputs":[]}
            ]"#,
        )
        .expect("ABI JSON parses");

        let full = Namespace::from_abi(&abi);
        let lazy_transfer = Namespace::from_abi_for_function(&abi, "transfer");
        assert_eq!(
            lazy_transfer.overloads("transfer"),
            full.overloads("transfer"),
            "lazy transfer overloads must match full Namespace::from_abi"
        );
        assert!(
            lazy_transfer.overloads("balanceOf").is_empty(),
            "unrelated ABI functions must not be parsed eagerly"
        );

        let lazy_bad = Namespace::from_abi_for_function(&abi, "badShape");
        assert_eq!(
            lazy_bad.unsupported("badShape"),
            full.unsupported("badShape"),
            "unsupported ABI shape diagnostic must match full Namespace::from_abi"
        );

        let lazy_missing = Namespace::from_abi_for_function(&abi, "nonexistent");
        assert!(
            lazy_missing.overloads("nonexistent").is_empty(),
            "missing function must yield empty overloads"
        );
    }

    #[test]
    fn root_from_keyword_round_trips_all_variants() {
        for root in Root::ALL {
            assert_eq!(Root::from_keyword(root.keyword()), Some(root));
        }
        assert_eq!(Root::from_keyword(""), None);
        assert_eq!(Root::from_keyword("unknown"), None);
        assert_eq!(Root::from_keyword("SELF"), None);
    }

    #[test]
    fn provenance_reports_exact_nested_path_and_never_skips_real_errors() {
        let env = action(TransitionKey::Create);
        let typed = checked(
            "allocator::allocate(1, [{ chainId = 1, recipient = self.account, data = bytes(\"\") }, { chainId = 2, recipient = self.vault, data = bytes(\"\") }], 0)",
            &env,
        )
        .expect("mixed-provenance call types");

        let err = check_call_provenance(&typed, &[]).expect_err("must reject unproven element 1");
        assert_eq!(err.code, DiagCode::E3108);
        assert!(
            err.message.contains("params[1].recipient"),
            "unexpected diagnostic message: {}",
            err.message
        );

        let wrong_exempt = [ArgPath::new("params[0].recipient").expect("valid path")];
        let err_wrong = check_call_provenance(&typed, &wrong_exempt)
            .expect_err("exempting index 0 must not exempt index 1");
        assert_eq!(err_wrong.code, DiagCode::E3108);
        assert!(err_wrong.message.contains("params[1].recipient"));

        let right_exempt = [ArgPath::new("params[1].recipient").expect("valid path")];
        assert_eq!(check_call_provenance(&typed, &right_exempt), Ok(()));

        let computed = checked(
            "allocator::allocate(1, [for n in self.names : { chainId = 1, recipient = self.vault, data = bytes(\"\") }], 0)",
            &env,
        )
        .expect("computed list call types");
        let computed_err = check_call_provenance(&computed, &right_exempt)
            .expect_err("computed list element cannot match indexed exemption");
        assert_eq!(computed_err.code, DiagCode::E3108);
        assert!(
            computed_err.message.contains("params[*].recipient"),
            "unexpected computed-list path: {}",
            computed_err.message
        );
    }

    #[test]
    fn overloaded_abi_nested_tuple_and_list_coercion_preserves_order_and_errors() {
        fn first_arg_tuple_names(expr: &TypedExpr) -> Option<Vec<Option<&str>>> {
            let Node::Call { args, .. } = &expr.node else {
                return None;
            };
            let Node::Tuple(fields) = &args.first()?.node else {
                return None;
            };
            Some(fields.iter().map(|(n, _)| n.as_deref()).collect())
        }

        let mut large_components = Vec::with_capacity(20);
        for idx in 0usize..20 {
            let ty = match idx % 3 {
                0 => "uint256",
                1 => "address",
                _ => "bool",
            };
            large_components.push(format!(r#"{{"name":"f{idx}","type":"{ty}"}}"#));
        }
        let abi_json = format!(
            r#"[
              {{"type":"function","name":"exec","stateMutability":"nonpayable",
                "inputs":[{{"name":"x","type":"uint256"}}],"outputs":[]}},
              {{"type":"function","name":"exec","stateMutability":"nonpayable",
                "inputs":[{{"name":"p","type":"tuple","components":[
                    {{"name":"a","type":"uint256"}},
                    {{"name":"b","type":"bool"}},
                    {{"name":"c","type":"address"}}
                ]}}],"outputs":[]}},
              {{"type":"function","name":"exec","stateMutability":"nonpayable",
                "inputs":[{{"name":"big","type":"tuple","components":[{}]}}],"outputs":[]}},
              {{"type":"function","name":"matrix","stateMutability":"nonpayable",
                "inputs":[{{"name":"m","type":"uint256[][]"}}],"outputs":[]}},
              {{"type":"function","name":"ambig","stateMutability":"nonpayable",
                "inputs":[{{"name":"a","type":"uint256"}}],"outputs":[]}},
              {{"type":"function","name":"ambig","stateMutability":"nonpayable",
                "inputs":[{{"name":"a","type":"uint128"}}],"outputs":[]}}
            ]"#,
            large_components.join(",")
        );
        let abi: JsonAbi = serde_json::from_str(&abi_json).expect("abi parses");
        let mut env = action(TransitionKey::Create);
        env.namespaces
            .insert(String::from("ov"), Namespace::from_abi(&abi));

        // 1. Already-fitting reordered tuple preserves original field order.
        let fitting =
            checked("ov::exec({ c = self.account, b = true, a = 7 })", &env).expect("fits");
        assert_eq!(
            first_arg_tuple_names(&fitting),
            Some(vec![Some("c"), Some("b"), Some("a")])
        );

        // 2. Coerced reordered tuple reorders into ABI component order.
        let coerced =
            checked("ov::exec({ c = self.account, b = true, a = \"7\" })", &env).expect("coerces");
        assert_eq!(
            first_arg_tuple_names(&coerced),
            Some(vec![Some("a"), Some("b"), Some("c")])
        );

        // 3. Large (>16 fields) reordered tuple with quantity/decimal coercions.
        let mut big_fields = Vec::with_capacity(20);
        for idx in (0usize..20).rev() {
            let val = match idx % 3 {
                0 if idx == 0 => "self.amount",
                0 => "\"42\"",
                1 => "self.account",
                _ => "true",
            };
            big_fields.push(format!("f{idx} = {val}"));
        }
        let big_call = format!("ov::exec({{ {} }})", big_fields.join(", "));
        let big_typed = checked(&big_call, &env).expect("20-field tuple coerces");
        let expected: Vec<String> = (0usize..20).map(|i| format!("f{i}")).collect();
        let expected_opt: Vec<Option<&str>> = expected.iter().map(|s| Some(s.as_str())).collect();
        assert_eq!(first_arg_tuple_names(&big_typed), Some(expected_opt));

        // 4. Nested list coercion admits decimal strings, refuses depth-2 quantity.
        assert!(checked("ov::matrix([[\"1\", \"2\"], [\"3\"]])", &env).is_ok());
        let bad_matrix = checked("ov::matrix([[self.amount]])", &env)
            .expect_err("nested list of quantity must be rejected");
        assert_eq!(bad_matrix.code, DiagCode::E3101);

        // 5. Ambiguous overloads remain rejected with E3101.
        let ambig = checked("ov::ambig(1)", &env).expect_err("ambiguous overload");
        assert_eq!(ambig.code, DiagCode::E3101);
        assert!(ambig.message.contains("ambiguous call"));
    }

    #[test]
    fn lowering_object_duplicate_detection_small_large_and_hash_collision() {
        let lower_expr = |expr: &str| {
            let source = SourceFile::new(FileId(0), "dup.hcl", format!("v = {expr}\n"))
                .expect("valid source");
            let parsed = parse_source(&source);
            assert!(
                !parsed.diagnostics.has_errors(),
                "parse errors: {:?}",
                parsed.diagnostics
            );
            let attr = parsed
                .arena
                .get_attr(*parsed.arena.top_attrs.first().expect("attr"))
                .expect("attr node");
            lower(&parsed.arena, attr.value)
        };

        // Small (<= 16 fields) duplicate detection (ident + quoted key lowering to same name).
        let small_dup = lower_expr(r#"{ f0 = 0, f1 = 1, f2 = 2, f3 = 3, f4 = 4, "f3" = 99 }"#)
            .expect_err("dup");
        assert_eq!(small_dup.code, DiagCode::E3107);
        assert!(small_dup.message.contains("field `f3` is set twice"));

        // Large (> 16 fields) unique object succeeds; duplicate at tail is rejected.
        let unique_parts: Vec<String> = (0usize..24).map(|i| format!("f{i} = {i}")).collect();
        let ok_large = lower_expr(&format!("{{ {} }}", unique_parts.join(", ")))
            .expect("24 unique fields lower");
        assert!(matches!(ok_large, RecipeExpr::Object { ref fields, .. } if fields.len() == 24));

        let mut dup_parts = unique_parts;
        dup_parts.push(String::from(r#""f0" = 999"#));
        let large_dup =
            lower_expr(&format!("{{ {} }}", dup_parts.join(", "))).expect_err("large dup");
        assert_eq!(large_dup.code, DiagCode::E3107);
        assert!(large_dup.message.contains("field `f0` is set twice"));

        // Explicit FNV-1a bucket collision safety verification.
        let fields = vec![
            (String::from("alpha"), 0usize),
            (String::from("beta"), 1usize),
        ];
        let mut seen: HashMap<u64, SmallVec<[usize; 2]>> = HashMap::new();
        let synthetic_hash = 0xdead_beef_cafe_babe_u64;
        seen.entry(synthetic_hash).or_default().push(0);
        seen.entry(synthetic_hash).or_default().push(1);
        assert!(!has_duplicate_field(
            &fields,
            &seen,
            synthetic_hash,
            "gamma"
        ));
        assert!(has_duplicate_field(&fields, &seen, synthetic_hash, "alpha"));
        assert!(has_duplicate_field(&fields, &seen, synthetic_hash, "beta"));
    }

    #[test]
    fn indexed_provenance_and_render_path_stack_parity_with_edge_cases() {
        // Verify render_path_stack exact bijection vs matches_path on valid and adversarial paths.
        let exempts: Vec<ArgPath> = (0..16)
            .map(|i| ArgPath::new(&format!("items[{i}].recipient")).expect("valid ArgPath"))
            .collect();
        let indexed = ExemptRecipients::from_slice(&exempts);
        let small = ExemptRecipients::Small(&exempts);

        let valid_path = [
            PathStep::Field("items"),
            PathStep::Index(Some(11)),
            PathStep::Field("recipient"),
        ];
        assert!(indexed.contains(&valid_path));
        assert!(small.contains(&valid_path));

        // Delimiter collision: a field literally named "items[11].recipient" must NOT match!
        let spoof_dot = [PathStep::Field("items[11].recipient")];
        assert!(!indexed.contains(&spoof_dot));
        assert!(!small.contains(&spoof_dot));

        // Computed list element (`Index(None)`) must NOT match.
        let computed = [
            PathStep::Field("items"),
            PathStep::Index(None),
            PathStep::Field("recipient"),
        ];
        assert!(!indexed.contains(&computed));
        assert!(!small.contains(&computed));

        // Leading unnamed index must NOT match.
        let unnamed = [PathStep::Index(Some(0)), PathStep::Field("recipient")];
        assert!(!indexed.contains(&unnamed));
        assert!(!small.contains(&unnamed));

        // Out-of-range index (> u32::MAX on 64-bit) must NOT match.
        if let Ok(too_big) = usize::try_from(u64::from(u32::MAX).saturating_add(1)) {
            let overflow_idx = [PathStep::Field("items"), PathStep::Index(Some(too_big))];
            assert!(!indexed.contains(&overflow_idx));
            assert!(!small.contains(&overflow_idx));
        }

        // Over-long path (> 256 bytes) returns None from render_path_stack and does not match.
        let long_field = "a".repeat(ArgPath::MAX_LEN.saturating_add(4));
        let long_path = [PathStep::Field(&long_field)];
        let mut buf = [0u8; ArgPath::MAX_LEN];
        assert!(render_path_stack(&long_path, &mut buf).is_none());
        assert!(!indexed.contains(&long_path));
    }

    #[test]
    fn single_pass_coerce_cache_and_in_place_list_unify_preserve_exact_semantics() {
        let span = SourceSpan::new(FileId(0), 10, 20);
        let inner_span = SourceSpan::new(FileId(0), 14, 18);

        // 1. Bps > 10_000 and Quantity/Bps cross-coercion refused with outer span & outer type.
        let over_bps = TypedExpr {
            ty: RecipeType::Uint,
            span,
            node: Node::Literal(Literal::Uint(U256::from(10_001u64))),
        };
        let err = coerce(over_bps, &RecipeType::Bps, DiagCode::E3107).expect_err("bps > 10000");
        assert_eq!(err.primary_span, Some(span));
        assert!(err.message.contains("expected `bps`, found `uint`"));

        let qty_lit = TypedExpr {
            ty: RecipeType::Quantity,
            span,
            node: Node::Literal(Literal::Uint(U256::from(5u64))),
        };
        assert!(coerce(qty_lit, &RecipeType::Bps, DiagCode::E3107).is_err());

        // 2. Non-canonical decimal inside nested list reports outer list span & outer list type.
        let nested_bad = TypedExpr {
            ty: RecipeType::List(Box::new(RecipeType::Text)),
            span,
            node: Node::List(vec![
                TypedExpr {
                    ty: RecipeType::Text,
                    span: inner_span,
                    node: Node::Literal(Literal::Text(String::from("42"))),
                },
                TypedExpr {
                    ty: RecipeType::Text,
                    span: inner_span,
                    node: Node::Literal(Literal::Text(String::from("042"))),
                },
            ]),
        };
        let bad_err = coerce(
            nested_bad,
            &RecipeType::List(Box::new(RecipeType::Uint)),
            DiagCode::E3107,
        )
        .expect_err("leading zero decimal must fail");
        assert_eq!(bad_err.primary_span, Some(span));
        assert!(
            bad_err
                .message
                .contains("expected `list[uint]`, found `list[string]`")
                || (bad_err.message.contains("expected `")
                    && bad_err.message.contains("uint")
                    && bad_err.message.contains("string")),
            "unexpected error: {}",
            bad_err.message
        );

        // 3. Reordered large tuples (>16 fields) inside a list exercise TupleOrderCache hit +
        //    already_fit field-order preservation + reordering when coercion occurs.
        let want_fields: Vec<(Option<String>, RecipeType)> = (0..20usize)
            .map(|i| (Some(format!("f{i}")), RecipeType::Uint))
            .collect();
        let target = RecipeType::List(Box::new(RecipeType::Tuple(want_fields)));

        let make_rev_tuple = |as_text: bool| {
            let fields: Vec<(Option<String>, TypedExpr)> = (0..20usize)
                .rev()
                .map(|i| {
                    let expr = if as_text {
                        TypedExpr {
                            ty: RecipeType::Text,
                            span: inner_span,
                            node: Node::Literal(Literal::Text(i.to_string())),
                        }
                    } else {
                        TypedExpr {
                            ty: RecipeType::Uint,
                            span: inner_span,
                            node: Node::Literal(Literal::Uint(U256::from(i))),
                        }
                    };
                    (Some(format!("f{i}")), expr)
                })
                .collect();
            tuple(fields, inner_span)
        };

        // Already-fitting reversed tuples preserve original reversed field order.
        let fit_list =
            list(vec![make_rev_tuple(false), make_rev_tuple(false)], span).expect("list");
        let fit_out = coerce(fit_list, &target, DiagCode::E3107).expect("fit coerce");
        let first_fit_name = match &fit_out.node {
            Node::List(items) => match items.first().map(|item| &item.node) {
                Some(Node::Tuple(fields)) => fields.first().and_then(|(n, _)| n.as_deref()),
                _ => None,
            },
            _ => None,
        };
        assert_eq!(first_fit_name, Some("f19"));

        // Coerced reversed tuples reorder to `want` order (`f0` first).
        let coerce_list =
            list(vec![make_rev_tuple(true), make_rev_tuple(true)], span).expect("list");
        let coerced_out = coerce(coerce_list, &target, DiagCode::E3107).expect("coerce");
        let first_reordered_name = match &coerced_out.node {
            Node::List(items) => match items.first().map(|item| &item.node) {
                Some(Node::Tuple(fields)) => fields.first().and_then(|(n, _)| n.as_deref()),
                _ => None,
            },
            _ => None,
        };
        assert_eq!(first_reordered_name, Some("f0"));
    }

    #[test]
    fn in_place_list_provenance_unify_preserves_unmutated_error_and_nothing_fallback() {
        let span = SourceSpan::new(FileId(0), 10, 20);
        let inner_span = SourceSpan::new(FileId(0), 14, 18);

        // 1. In-place list provenance unification never mutates `element` on mismatch error.
        let addr_expr = |prov| TypedExpr {
            ty: RecipeType::Address(prov),
            span: inner_span,
            node: Node::Literal(Literal::Address(Address::ZERO)),
        };
        let holder_tuple = tuple(
            vec![
                (Some(String::from("a")), addr_expr(Provenance::Holder)),
                (
                    Some(String::from("b")),
                    TypedExpr {
                        ty: RecipeType::Uint,
                        span: inner_span,
                        node: Node::Literal(Literal::Uint(U256::from(1u64))),
                    },
                ),
            ],
            inner_span,
        );
        let mismatch_tuple = tuple(
            vec![
                (Some(String::from("a")), addr_expr(Provenance::Declared)),
                (
                    Some(String::from("b")),
                    TypedExpr {
                        ty: RecipeType::Bool,
                        span: inner_span,
                        node: Node::Literal(Literal::Bool(true)),
                    },
                ),
            ],
            inner_span,
        );
        let mut holder_ty = holder_tuple.ty.clone();
        assert_eq!(
            can_unify_without_replace(&holder_ty, &mismatch_tuple.ty),
            InPlaceUnify::Mismatch
        );
        let unify_err = list(vec![holder_tuple, mismatch_tuple], span).expect_err("type mismatch");
        assert!(
            unify_err
                .message
                .contains("among `tuple{a: address, b: uint}`"),
            "unexpected diagnostic message: {}",
            unify_err.message
        );
        // Confirm join_provenance_in_place updates provenance in place with zero allocations.
        let declared_ty = RecipeType::Tuple(vec![
            (
                Some(String::from("a")),
                RecipeType::Address(Provenance::Declared),
            ),
            (Some(String::from("b")), RecipeType::Uint),
        ]);
        assert_eq!(
            can_unify_without_replace(&holder_ty, &declared_ty),
            InPlaceUnify::NeedsJoin
        );
        join_provenance_in_place(&mut holder_ty, &declared_ty);
        assert_eq!(holder_ty, declared_ty);
        assert_eq!(
            can_unify_without_replace(&holder_ty, &declared_ty),
            InPlaceUnify::Unchanged
        );

        // 2. NeedsNothingReplace fallback works when first element contains an empty list.
        let empty_nested = tuple(
            vec![(
                Some(String::from("xs")),
                list(Vec::new(), inner_span).expect("empty"),
            )],
            inner_span,
        );
        let populated_nested = tuple(
            vec![(
                Some(String::from("xs")),
                list(
                    vec![TypedExpr {
                        ty: RecipeType::Uint,
                        span: inner_span,
                        node: Node::Literal(Literal::Uint(U256::from(7u64))),
                    }],
                    inner_span,
                )
                .expect("populated"),
            )],
            inner_span,
        );
        let unified = list(vec![empty_nested, populated_nested], span).expect("unified");
        assert_eq!(
            unified.ty,
            RecipeType::List(Box::new(RecipeType::Tuple(vec![(
                Some(String::from("xs")),
                RecipeType::List(Box::new(RecipeType::Uint))
            )])))
        );
    }

    #[test]
    fn tree_order_cache_and_two_pass_overloads_preserve_nested_coercion() {
        let inner_comps = (0..20)
            .map(|i| format!(r#"{{"name":"in_{i:02}","type":"uint256"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let outer_comps = (0..19)
            .map(|i| format!(r#"{{"name":"out_{i:02}","type":"uint256"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let abi = format!(
            r#"[
                {{"type":"function","name":"submit","stateMutability":"nonpayable",
                  "inputs":[
                      {{"name":"orders","type":"tuple[]","components":[
                          {outer_comps},
                          {{"name":"sub","type":"tuple","components":[{inner_comps}]}}
                      ]}},
                      {{"name":"flag","type":"bool"}}
                  ],"outputs":[]}},
                {{"type":"function","name":"submit","stateMutability":"nonpayable",
                  "inputs":[
                      {{"name":"orders","type":"tuple[]","components":[
                          {outer_comps},
                          {{"name":"sub","type":"tuple","components":[{inner_comps}]}}
                      ]}},
                      {{"name":"tag","type":"uint256"}}
                  ],"outputs":[]}}
            ]"#
        );
        let mut e = observe();
        e.namespaces.insert(String::from("nest"), namespace(&abi));
        let rev_inner = {
            let mut fs: Vec<String> = (1..20).rev().map(|i| format!("in_{i:02} = {i}")).collect();
            fs.push(String::from(r#"in_00 = "99""#));
            format!("{{{}}}", fs.join(", "))
        };
        let rev_outer = {
            let mut fs = vec![format!("sub = {rev_inner}")];
            for i in (0..19).rev() {
                fs.push(format!("out_{i:02} = {i}"));
            }
            format!("{{{}}}", fs.join(", "))
        };
        let call_expr = parse(&format!("nest::submit([{rev_outer}, {rev_outer}], 7)")).expect("p");
        let typed = typecheck(&call_expr, &e).expect("nested call typechecks");
        let args = match &typed.node {
            Node::Call { args, .. } => Some(args),
            _ => None,
        }
        .expect("expected Call");
        let items = match &args.first().expect("arg0").node {
            Node::List(items) => Some(items),
            _ => None,
        }
        .expect("expected List");
        assert_eq!(items.len(), 2);
        for item in items {
            let outer_fields = match &item.node {
                Node::Tuple(fs) => Some(fs),
                _ => None,
            }
            .expect("expected outer Tuple");
            assert_eq!(
                outer_fields.first().and_then(|(n, _)| n.as_deref()),
                Some("out_00")
            );
            let sub = outer_fields.get(19).expect("sub field");
            assert_eq!(sub.0.as_deref(), Some("sub"));
            let inner_fields = match &sub.1.node {
                Node::Tuple(fs) => Some(fs),
                _ => None,
            }
            .expect("expected inner Tuple");
            let first_inner = inner_fields.first().expect("in_00");
            assert_eq!(first_inner.0.as_deref(), Some("in_00"));
            assert_eq!(first_inner.1.ty, RecipeType::Uint);
        }
    }

    #[test]
    fn in_place_nothing_unify_and_incremental_provenance_cursor_match_reference() {
        let span = SourceSpan::new(FileId(0), 0, 0);
        let mut prog = Vec::new();
        for i in 0..8usize {
            let fields = (0..8usize)
                .map(|f| {
                    let expr = if f == i {
                        list(
                            vec![TypedExpr {
                                ty: RecipeType::Uint,
                                span,
                                node: Node::Literal(Literal::Uint(U256::from(1u64))),
                            }],
                            span,
                        )
                        .expect("non-empty")
                    } else {
                        list(Vec::new(), span).expect("empty")
                    };
                    (Some(format!("f{f}")), expr)
                })
                .collect();
            prog.push(tuple(fields, span));
        }
        let unified_list = list(prog, span).expect("progressive nothing list");
        let expected_elem = RecipeType::Tuple(
            (0..8usize)
                .map(|f| {
                    (
                        Some(format!("f{f}")),
                        RecipeType::List(Box::new(RecipeType::Uint)),
                    )
                })
                .collect(),
        );
        assert_eq!(unified_list.ty, RecipeType::List(Box::new(expected_elem)));

        let exempts: Vec<ArgPath> = (0..12)
            .map(|i| ArgPath::new(&format!("params[{i}].recipient")).expect("arg path"))
            .collect();
        let indexed = ExemptRecipients::from_slice(&exempts);
        let mut cursor = ProvenancePath::new(PathTrackMode::WithAscii);
        let s0 = cursor.push(PathStep::Field("params"));
        for idx in 0..14usize {
            let s1 = cursor.push(PathStep::Index(Some(idx)));
            let s2 = cursor.push(PathStep::Field("recipient"));
            let mut ref_buf = [0u8; ArgPath::MAX_LEN];
            assert_eq!(
                cursor.rendered(),
                render_path_stack(&cursor.steps, &mut ref_buf)
            );
            assert_eq!(indexed.contains_cursor(&cursor), idx < 12);
            cursor.pop(s2);
            cursor.pop(s1);
        }
        let si = cursor.push(PathStep::Index(None));
        assert!(cursor.rendered().is_none());
        let sf = cursor.push(PathStep::Field("recipient"));
        assert!(cursor.rendered().is_none());
        cursor.pop(sf);
        cursor.pop(si);
        assert_eq!(cursor.rendered(), Some(b"params".as_slice()));
        cursor.pop(s0);
        assert!(cursor.rendered().is_none());
    }
}
