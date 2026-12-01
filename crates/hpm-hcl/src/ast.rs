//! Flat-arena AST with compact `u32` handles, zero `Box` per node, and single-buffer
//! `StringPool` interning (`SPEC-01 §8.2`).

use hpm_domain::{DomainError, SourceSpan, StringPool, Sym};

/// Dense 4-byte block handle resolved via [`AstArena::get_block`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);

/// Dense 4-byte attribute handle resolved via [`AstArena::get_attr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttrId(pub u32);

/// Dense 4-byte expression handle resolved via [`AstArena::get_expr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExprId(pub u32);

/// Contiguous slice range `(start, len)` inside an arena backing vector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RangeSlice {
    /// Starting element index.
    pub start: u32,
    /// Element count.
    pub len: u32,
}

impl RangeSlice {
    /// Empty slice range.
    pub const EMPTY: Self = Self { start: 0, len: 0 };

    /// Converts this range to a checked `usize` `start..end` slice index pair.
    #[must_use]
    pub fn to_usize_range(self) -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(self.start).ok()?;
        let len = usize::try_from(self.len).ok()?;
        let end = start.checked_add(len)?;
        Some(start..end)
    }

    /// Returns `true` iff `len == 0`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Closed enum of first-class HCL `DeFi` action primitives (`SPEC-01 §6`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-verb DeFi action ontology matching SPEC-01 §6"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionKind {
    /// Create or increase a protocol position (`deposit "<id>"`).
    Deposit,
    /// Modify parameters of an active position in place (`update "<id>"`).
    Update,
    /// Partial or full exit from a position (`withdraw "<id>"`).
    Withdraw,
    /// Token exchange via convex router or opt-in external quote (`swap "<id>"`).
    Swap,
    /// Harvest accrued yield or protocol incentive emissions (`claim "<id>"`).
    Claim,
    /// Draw debt against collateral (`borrow "<id>"`).
    Borrow,
    /// Repay debt liability (`repay "<id>"`).
    Repay,
    /// Cross-chain asset transfer (`bridge "<id>"`).
    Bridge,
    /// Low-level typed ABI call or policy-gated raw calldata (`call "<id>"`).
    Call,
}

impl ActionKind {
    /// Canonical HCL keyword for this action verb.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Update => "update",
            Self::Withdraw => "withdraw",
            Self::Swap => "swap",
            Self::Claim => "claim",
            Self::Borrow => "borrow",
            Self::Repay => "repay",
            Self::Bridge => "bridge",
            Self::Call => "call",
        }
    }
}

/// Closed enum of recognized HCL top-level and nested block kinds (`SPEC-01 §2.1`, design §3.1).
///
/// A kind is resolved from the block keyword *and its parent block* ([`BlockKind::resolve`]): `call`
/// inside a provider `action` is [`BlockKind::Call`], while `call` at the top of a schema 1.x
/// strategy stays `Action(Call)` ([`BlockKind::Action`] with [`ActionKind::Call`]). A keyword its
/// parent does not hold resolves to [`BlockKind::Unknown`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL block taxonomy for static dispatch without dyn"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockKind {
    /// `workspace "<name>" { ... }`
    Workspace,
    /// `portfolio "<name>" { ... }`
    Portfolio,
    /// `module "<name>" { ... }`
    Module,
    /// `input "<name>" { ... }`
    Input,
    /// `var "<name>" { ... }` (canonical alias for `input`)
    Var,
    /// `locals { ... }`
    Locals,
    /// `asset "<name>" { ... }`
    Asset,
    /// `contract "<name>" { ... }`
    Contract,
    /// `protocol "<slug>" { ... }` declarative protocol metadata & discovery descriptor.
    Protocol,
    /// Nested `discovery { ... }` block inside `protocol`.
    Discovery,
    /// `risk_mandate "<name>" { ... }`
    RiskMandate,
    /// `read "<name>" { ... }` at the top of a schema 1.x strategy or module.
    Read,
    /// `position "<name>" { ... }`
    Position,
    /// `template "<name>" { ... }`
    Template,
    /// `use "<instance>" { template = ... }`
    Use,
    /// `output "<name>" { ... }`
    Output,
    /// First-class action primitive (`deposit`, `update`, `withdraw`, `swap`, `claim`, `borrow`,
    /// `repay`, `bridge`, `call`).
    Action(ActionKind),
    /// Nested `health { ... }` block inside `risk_mandate`.
    Health,
    /// Nested `params { ... }` block inside `use`, `module`, `update` or `template`.
    Params,
    /// Nested `facet { ... }` block inside `contract` for EIP-2535 Diamond selector pins.
    Facet,
    /// `account "<name>" { ... }`: a holder account of a schema 2.0.0 strategy.
    Account,
    /// `recipient "<name>" { ... }`: an external address a policy may pay (schema 2.0.0).
    Recipient,
    /// `policy "<kind>" "<name>" { ... }` (schema 2.0.0).
    Policy,
    /// Nested `compound { ... }` block inside `position`.
    Compound,
    /// Nested `trigger { ... }` block inside `policy` or `compound`.
    Trigger,
    /// Nested `distribute { ... }` block inside `policy` or `compound`.
    Distribute,
    /// Nested `outflow_cap { ... }` block inside `risk_mandate` (schema 2.0.0).
    OutflowCap,
    /// `resource "<name>" { ... }` in a provider module.
    Resource,
    /// Nested `schema { ... }` block inside `resource`.
    Schema,
    /// Nested `observe { ... }` block inside `resource`.
    Observe,
    /// `read "<name>" { ... }` inside a provider `observe` block.
    ReadV2,
    /// Nested `state { ... }` block inside `observe`.
    State,
    /// Nested `drift "<attr>" { ... }` block inside `observe`.
    Drift,
    /// Nested `discover { ... }` block inside `observe`.
    Discover,
    /// Nested `import { ... }` block inside `resource`.
    Import,
    /// Nested `refuse "<name>" { ... }` block inside `import`.
    Refuse,
    /// `action "<kind>" ["<attr>"] { ... }`: a provider resource transition.
    Transition,
    /// `call "<name>" { ... }` inside a provider `action` or `settle` block.
    Call,
    /// Nested `bound "<kind>" { ... }` block inside a provider `call` or `per_leg` block.
    Bound,
    /// Nested `precondition "<name>" { ... }` block inside `action`.
    Precondition,
    /// Nested `gate "<name>" { ... }` block inside `action` or `settle`.
    Gate,
    /// Nested `vars { ... }` block inside `observe` or `action`.
    Vars,
    /// Nested `quote "<name>" { ... }` block inside `action`.
    Quote,
    /// Nested `yields_discovered "<name>" { ... }` block inside `action`.
    YieldsDiscovered,
    /// Nested `binds { ... }` block inside `action`.
    Binds,
    /// Nested `verify "<name>" { ... }` block inside `action`.
    Verify,
    /// Nested `settle "<name>" { ... }` block inside `action`: the second step of a deferred
    /// action.
    Settle,
    /// Nested `estimate { ... }` block inside a `harvest` action.
    Estimate,
    /// Nested `valuation { ... }` block inside `resource`.
    Valuation,
    /// `interface "<name>" { ... }` in a provider module.
    Interface,
    /// `deployment "<name>" { ... }` in a provider module.
    Deployment,
    /// `object "<kind>" "<name>" { ... }` in a provider module.
    Object,
    /// `venue "<name>" { ... }` in a provider module.
    Venue,
    /// Nested `eligibility { ... }` block inside `venue`.
    Eligibility,
    /// Nested `twap { ... }` block inside `venue`.
    Twap,
    /// Nested `batch { ... }` block inside `venue`.
    Batch,
    /// Nested `per_leg { ... }` block inside `venue`.
    PerLeg,
    /// Nested `command "<name>" { ... }` block inside a venue `batch`.
    Command,
    /// Unrecognized block identifier, or one its parent does not hold (triggers `E1001`).
    Unknown(Sym),
}

/// A `template` body is expanded in place of its `use`, so it holds what a file's top level holds
/// ([`TOP_LEVEL_KINDS`]), plus `params`, which comes last.
const TEMPLATE_BODY_KINDS: &[BlockKind] = &[
    BlockKind::Workspace,
    BlockKind::Portfolio,
    BlockKind::Module,
    BlockKind::Input,
    BlockKind::Var,
    BlockKind::Locals,
    BlockKind::Asset,
    BlockKind::Contract,
    BlockKind::Protocol,
    BlockKind::RiskMandate,
    BlockKind::Read,
    BlockKind::Position,
    BlockKind::Template,
    BlockKind::Use,
    BlockKind::Output,
    BlockKind::Action(ActionKind::Deposit),
    BlockKind::Action(ActionKind::Update),
    BlockKind::Action(ActionKind::Withdraw),
    BlockKind::Action(ActionKind::Swap),
    BlockKind::Action(ActionKind::Claim),
    BlockKind::Action(ActionKind::Borrow),
    BlockKind::Action(ActionKind::Repay),
    BlockKind::Action(ActionKind::Bridge),
    BlockKind::Action(ActionKind::Call),
    BlockKind::Account,
    BlockKind::Recipient,
    BlockKind::Policy,
    BlockKind::Interface,
    BlockKind::Deployment,
    BlockKind::Object,
    BlockKind::Resource,
    BlockKind::Venue,
    BlockKind::Params,
];

/// Kinds that may appear at the top of a file: a template body without its trailing `params`.
/// Which of them a given file accepts is a schema rule (a schema 1.x strategy or module, a schema
/// 2.0.0 strategy, or a provider module).
const TOP_LEVEL_KINDS: &[BlockKind] = match TEMPLATE_BODY_KINDS.split_last() {
    Some((_params, top_level)) => top_level,
    None => &[],
};

impl BlockKind {
    /// Resolves a block keyword by its parent block (`None` at the top of a file).
    ///
    /// A keyword resolves to the kind its parent holds under that name (see
    /// [`BlockKind::nested_kinds`]); anything else is [`BlockKind::Unknown`] carrying `sym`. The
    /// file kind does not change a keyword's meaning once its parent is known; it decides which
    /// top-level kinds a file accepts ([`crate::schema::check_block_tree`]).
    #[must_use]
    pub fn resolve(ident: &str, sym: Sym, parent: Option<Self>) -> Self {
        let candidates = parent.map_or(TOP_LEVEL_KINDS, Self::nested_kinds);
        candidates
            .iter()
            .copied()
            .find(|kind| kind.keyword() == Some(ident))
            .unwrap_or(Self::Unknown(sym))
    }

    /// The kind some parent holds under `ident`, for a keyword found where its parent does not
    /// hold it (a nested-only keyword at the top of a file, say). `None` if no block kind has
    /// that keyword.
    #[must_use]
    pub(crate) fn misplaced(ident: &str) -> Option<Self> {
        ALL_KNOWN_KINDS
            .iter()
            .copied()
            .find(|kind| kind.keyword() == Some(ident))
    }

    /// The kinds this block may hold as nested blocks.
    #[must_use]
    pub const fn nested_kinds(self) -> &'static [Self] {
        match self {
            Self::Template => TEMPLATE_BODY_KINDS,
            Self::Module | Self::Use | Self::Action(ActionKind::Update) => &[Self::Params],
            Self::Contract => &[Self::Facet],
            Self::Protocol => &[Self::Discovery],
            Self::RiskMandate => &[Self::Health, Self::OutflowCap],
            Self::Position => &[Self::Compound],
            Self::Policy | Self::Compound => &[Self::Trigger, Self::Distribute],
            Self::Resource => &[
                Self::Schema,
                Self::Observe,
                Self::Import,
                Self::Transition,
                Self::Valuation,
            ],
            Self::Observe => &[
                Self::ReadV2,
                Self::Vars,
                Self::Discover,
                Self::State,
                Self::Drift,
            ],
            Self::Import => &[Self::Refuse],
            Self::Transition => &[
                Self::Vars,
                Self::Quote,
                Self::Call,
                Self::Precondition,
                Self::Gate,
                Self::YieldsDiscovered,
                Self::Binds,
                Self::Verify,
                Self::Settle,
                Self::Estimate,
            ],
            Self::Settle => &[Self::Gate, Self::Call],
            Self::Call | Self::PerLeg => &[Self::Bound],
            Self::Venue => &[Self::Eligibility, Self::Twap, Self::Batch, Self::PerLeg],
            Self::Batch => &[Self::Command],
            Self::Workspace
            | Self::Portfolio
            | Self::Input
            | Self::Var
            | Self::Locals
            | Self::Asset
            | Self::Discovery
            | Self::Read
            | Self::Output
            | Self::Action(_)
            | Self::Health
            | Self::Params
            | Self::Facet
            | Self::Account
            | Self::Recipient
            | Self::Trigger
            | Self::Distribute
            | Self::OutflowCap
            | Self::Schema
            | Self::ReadV2
            | Self::State
            | Self::Drift
            | Self::Discover
            | Self::Refuse
            | Self::Bound
            | Self::Precondition
            | Self::Gate
            | Self::Vars
            | Self::Quote
            | Self::YieldsDiscovered
            | Self::Binds
            | Self::Verify
            | Self::Estimate
            | Self::Valuation
            | Self::Interface
            | Self::Deployment
            | Self::Object
            | Self::Eligibility
            | Self::Twap
            | Self::Command
            | Self::Unknown(_) => &[],
        }
    }

    /// The HCL keyword of this kind (`None` for [`BlockKind::Unknown`]). Several kinds share a
    /// keyword and differ by parent: `read` ([`BlockKind::Read`], [`BlockKind::ReadV2`]) and `call`
    /// (`Action(Call)` and [`BlockKind::Call`]).
    #[must_use]
    pub const fn keyword(self) -> Option<&'static str> {
        let keyword = match self {
            Self::Workspace => "workspace",
            Self::Portfolio => "portfolio",
            Self::Module => "module",
            Self::Input => "input",
            Self::Var => "var",
            Self::Locals => "locals",
            Self::Asset => "asset",
            Self::Contract => "contract",
            Self::Protocol => "protocol",
            Self::Discovery => "discovery",
            Self::RiskMandate => "risk_mandate",
            Self::Read | Self::ReadV2 => "read",
            Self::Position => "position",
            Self::Template => "template",
            Self::Use => "use",
            Self::Output => "output",
            Self::Action(action) => action.keyword(),
            Self::Health => "health",
            Self::Params => "params",
            Self::Facet => "facet",
            Self::Account => "account",
            Self::Recipient => "recipient",
            Self::Policy => "policy",
            Self::Compound => "compound",
            Self::Trigger => "trigger",
            Self::Distribute => "distribute",
            Self::OutflowCap => "outflow_cap",
            Self::Resource => "resource",
            Self::Schema => "schema",
            Self::Observe => "observe",
            Self::State => "state",
            Self::Drift => "drift",
            Self::Discover => "discover",
            Self::Import => "import",
            Self::Refuse => "refuse",
            Self::Transition => "action",
            Self::Call => "call",
            Self::Bound => "bound",
            Self::Precondition => "precondition",
            Self::Gate => "gate",
            Self::Vars => "vars",
            Self::Quote => "quote",
            Self::YieldsDiscovered => "yields_discovered",
            Self::Binds => "binds",
            Self::Verify => "verify",
            Self::Settle => "settle",
            Self::Estimate => "estimate",
            Self::Valuation => "valuation",
            Self::Interface => "interface",
            Self::Deployment => "deployment",
            Self::Object => "object",
            Self::Venue => "venue",
            Self::Eligibility => "eligibility",
            Self::Twap => "twap",
            Self::Batch => "batch",
            Self::PerLeg => "per_leg",
            Self::Command => "command",
            Self::Unknown(_) => return None,
        };
        Some(keyword)
    }
}

/// Block label kind (quoted string vs. bare identifier).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL2 block label representation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LabelKind {
    /// Quoted string label (`"usdc"`).
    String,
    /// Bare identifier label (`usdc`).
    Ident,
}

/// Interned block label with exact source span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabelNode {
    /// Interned label value.
    pub value: Sym,
    /// Quoted vs. bare label syntax.
    pub kind: LabelKind,
    /// Exact UTF-8 byte span.
    pub span: SourceSpan,
}

/// Arena-allocated HCL block node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockNode {
    /// Classified block kind.
    pub kind: BlockKind,
    /// Interned raw block identifier.
    pub ident: Sym,
    /// Span of the block identifier.
    pub ident_span: SourceSpan,
    /// Range into `AstArena::labels`.
    pub labels: RangeSlice,
    /// Range into `AstArena::child_attrs`.
    pub attrs: RangeSlice,
    /// Range into `AstArena::child_blocks`.
    pub blocks: RangeSlice,
    /// Full span covering the block header through closing `}`.
    pub span: SourceSpan,
}

/// Arena-allocated HCL attribute node (`key = value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrNode {
    /// Interned attribute key.
    pub key: Sym,
    /// Span of the attribute key.
    pub key_span: SourceSpan,
    /// Value expression handle.
    pub value: ExprId,
    /// Full span covering `key = value`.
    pub span: SourceSpan,
}

/// Unary operator kind.
#[expect(clippy::exhaustive_enums, reason = "closed HCL unary operator set")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnaryOpKind {
    /// Arithmetic negation (`-x`).
    Neg,
    /// Logical negation (`!x`).
    Not,
}

/// Binary operator kind.
#[expect(clippy::exhaustive_enums, reason = "closed HCL binary operator set")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinaryOpKind {
    /// `==`
    Eq,
    /// `!=`
    NotEq,
    /// `<`
    Less,
    /// `<=`
    LessEq,
    /// `>`
    Greater,
    /// `>=`
    GreaterEq,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Mod,
    /// `&&`
    And,
    /// `||`
    Or,
}

/// Key form inside an HCL object literal (`{ k = v }` or `{ (expr) = v }`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL object key representation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKeyKind {
    /// Bare identifier key.
    Ident(Sym),
    /// Parenthesized or arbitrary expression key (e.g., `(asset.weth_base)`).
    Expr(ExprId),
}

/// Single entry inside an HCL object literal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectEntry {
    /// Object key.
    pub key: ObjectKeyKind,
    /// Key source span.
    pub key_span: SourceSpan,
    /// Value expression handle.
    pub value: ExprId,
}

/// Single step in an HCL traversal expression (`a.b[0].c`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL traversal operator representation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TraversalOpKind {
    /// `.attr`
    GetAttr(Sym),
    /// `[index_expr]`
    Index(ExprId),
    /// `.0` legacy index
    LegacyIndex(u64),
    /// `.*` / `[*]` splat (unsupported in pure typed expressions; reported cleanly)
    Splat,
}

/// Traversal step with exact source span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraversalOpNode {
    /// Traversal operation.
    pub kind: TraversalOpKind,
    /// Exact source span.
    pub span: SourceSpan,
}

/// Compact arena-allocated expression node kind (zero `Box`, zero `f64`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL expression AST ontology with zero trait objects"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExprKind {
    /// `null` literal.
    Null,
    /// Boolean literal.
    Bool(bool),
    /// `u64`-bounded integer literal preserving raw lexeme text.
    Int {
        /// Parsed unsigned integer value.
        value: u64,
        /// Raw source lexeme.
        raw: Sym,
    },
    /// Floating-point literal preserving raw lexeme text (forbidden in monetary expressions: `E0104`).
    Float {
        /// Raw source lexeme.
        raw: Sym,
    },
    /// Plain UTF-8 string literal (unescaped).
    String(Sym),
    /// Plain literal heredoc text (unescaped, without heredoc markers).
    TemplateString(Sym),
    /// Interpolated string or heredoc template parts (`ExprKind::String` literals and lowered
    /// `${...}` interpolation expressions evaluated and concatenated in Stage 0).
    TemplateParts(RangeSlice),
    /// Array literal `[e0, e1, ...]`.
    Array(RangeSlice),
    /// Object literal `{ k = v, ... }`.
    Object(RangeSlice),
    /// Bare variable identifier.
    Var(Sym),
    /// Attribute/index traversal `root.a.b[c]`.
    Traversal {
        /// Base expression.
        root: ExprId,
        /// Contiguous slice of traversal steps.
        ops: RangeSlice,
    },
    /// Function or namespaced contract call `name(args...)` or `ns::method(args...)`.
    FuncCall {
        /// Optional namespace prefix (e.g., `Some(weth9_mainnet)` in `weth9_mainnet::balanceOf(...)`).
        ns: Option<Sym>,
        /// Function or method name.
        name: Sym,
        /// Span of the function/namespace header.
        name_span: SourceSpan,
        /// Contiguous slice of argument expressions.
        args: RangeSlice,
    },
    /// Ternary conditional `cond ? then_expr : else_expr`.
    Conditional {
        /// Condition expression.
        cond: ExprId,
        /// True branch expression.
        then_expr: ExprId,
        /// False branch expression.
        else_expr: ExprId,
    },
    /// Unary operation (`-x`, `!x`).
    Unary {
        /// Operator kind.
        op: UnaryOpKind,
        /// Operand expression.
        expr: ExprId,
    },
    /// Binary operation (`a + b`, `a == b`, ...).
    Binary {
        /// Operator kind.
        op: BinaryOpKind,
        /// Left-hand operand.
        lhs: ExprId,
        /// Right-hand operand.
        rhs: ExprId,
    },
    /// Bounded collection comprehension `[for k, v in coll : val if cond]`.
    ForExpr {
        /// Optional key loop variable.
        key_var: Option<Sym>,
        /// Value loop variable.
        value_var: Sym,
        /// Source collection expression.
        collection: ExprId,
        /// Optional object-comprehension key expression.
        key_expr: Option<ExprId>,
        /// Projected value expression.
        value_expr: ExprId,
        /// Optional filter predicate expression.
        cond: Option<ExprId>,
    },
}

/// Arena-allocated expression node with exact source span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExprNode {
    /// Expression payload.
    pub kind: ExprKind,
    /// Exact UTF-8 byte span.
    pub span: SourceSpan,
}

/// Flat contiguous arena storing an entire parsed HCL document with zero per-node heap boxing.
#[derive(Debug, Default)]
pub struct AstArena {
    /// Interned identifier, label, and literal string pool.
    pub strings: StringPool,
    /// Top-level blocks in source order.
    pub top_blocks: Vec<BlockId>,
    /// Unexpected top-level attributes (reported as schema errors in semantic passes).
    pub top_attrs: Vec<AttrId>,
    blocks: Vec<BlockNode>,
    attrs: Vec<AttrNode>,
    exprs: Vec<ExprNode>,
    expr_ids: Vec<ExprId>,
    object_entries: Vec<ObjectEntry>,
    traversal_ops: Vec<TraversalOpNode>,
    labels: Vec<LabelNode>,
    child_blocks: Vec<BlockId>,
    child_attrs: Vec<AttrId>,
}

impl AstArena {
    /// Creates an empty [`AstArena`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns `s` into the embedded [`StringPool`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the string pool exceeds `u32::MAX` bytes.
    pub fn intern(&mut self, s: &str) -> Result<Sym, DomainError> {
        self.strings.intern(s)
    }

    /// Resolves an interned [`Sym`] without allocation.
    #[must_use]
    pub fn resolve(&self, sym: Sym) -> Option<&str> {
        self.strings.resolve(sym)
    }

    /// Allocates a [`BlockNode`] and returns its compact [`BlockId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the block arena exceeds `u32::MAX`.
    pub fn push_block(&mut self, node: BlockNode) -> Result<BlockId, DomainError> {
        let id = u32::try_from(self.blocks.len()).map_err(|_| DomainError::CapacityExceeded)?;
        self.blocks.push(node);
        Ok(BlockId(id))
    }

    /// Allocates an [`AttrNode`] and returns its compact [`AttrId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the attribute arena exceeds `u32::MAX`.
    pub fn push_attr(&mut self, node: AttrNode) -> Result<AttrId, DomainError> {
        let id = u32::try_from(self.attrs.len()).map_err(|_| DomainError::CapacityExceeded)?;
        self.attrs.push(node);
        Ok(AttrId(id))
    }

    /// Allocates an [`ExprNode`] and returns its compact [`ExprId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the expression arena exceeds `u32::MAX`.
    pub fn push_expr(&mut self, node: ExprNode) -> Result<ExprId, DomainError> {
        let id = u32::try_from(self.exprs.len()).map_err(|_| DomainError::CapacityExceeded)?;
        self.exprs.push(node);
        Ok(ExprId(id))
    }

    /// Appends a contiguous slice of [`ExprId`] handles.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the index table exceeds `u32::MAX`.
    pub fn push_expr_list(&mut self, items: &[ExprId]) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.expr_ids, items)
    }

    /// Appends a contiguous slice of [`ObjectEntry`] items.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the entry table exceeds `u32::MAX`.
    pub fn push_object_entries(
        &mut self,
        items: &[ObjectEntry],
    ) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.object_entries, items)
    }

    /// Appends a contiguous slice of [`TraversalOpNode`] items.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the traversal table exceeds `u32::MAX`.
    pub fn push_traversal_ops(
        &mut self,
        items: &[TraversalOpNode],
    ) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.traversal_ops, items)
    }

    /// Appends a contiguous slice of [`LabelNode`] items.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the label table exceeds `u32::MAX`.
    pub fn push_labels(&mut self, items: &[LabelNode]) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.labels, items)
    }

    /// Appends a contiguous slice of child [`BlockId`] handles.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the child-block table exceeds `u32::MAX`.
    pub fn push_child_blocks(&mut self, items: &[BlockId]) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.child_blocks, items)
    }

    /// Appends a contiguous slice of child [`AttrId`] handles.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the child-attribute table exceeds `u32::MAX`.
    pub fn push_child_attrs(&mut self, items: &[AttrId]) -> Result<RangeSlice, DomainError> {
        push_range(&mut self.child_attrs, items)
    }

    /// Checked lookup of a [`BlockNode`].
    #[must_use]
    pub fn get_block(&self, id: BlockId) -> Option<&BlockNode> {
        usize::try_from(id.0).ok().and_then(|i| self.blocks.get(i))
    }

    /// Checked lookup of an [`AttrNode`].
    #[must_use]
    pub fn get_attr(&self, id: AttrId) -> Option<&AttrNode> {
        usize::try_from(id.0).ok().and_then(|i| self.attrs.get(i))
    }

    /// Checked lookup of an [`ExprNode`].
    #[must_use]
    pub fn get_expr(&self, id: ExprId) -> Option<&ExprNode> {
        usize::try_from(id.0).ok().and_then(|i| self.exprs.get(i))
    }

    /// Checked slice of [`ExprId`] handles.
    #[must_use]
    pub fn expr_list(&self, range: RangeSlice) -> &[ExprId] {
        range
            .to_usize_range()
            .and_then(|r| self.expr_ids.get(r))
            .unwrap_or(&[])
    }

    /// Checked slice of [`ObjectEntry`] items.
    #[must_use]
    pub fn object_entries(&self, range: RangeSlice) -> &[ObjectEntry] {
        range
            .to_usize_range()
            .and_then(|r| self.object_entries.get(r))
            .unwrap_or(&[])
    }

    /// Checked slice of [`TraversalOpNode`] items.
    #[must_use]
    pub fn traversal_ops(&self, range: RangeSlice) -> &[TraversalOpNode] {
        range
            .to_usize_range()
            .and_then(|r| self.traversal_ops.get(r))
            .unwrap_or(&[])
    }

    /// Checked slice of [`LabelNode`] items.
    #[must_use]
    pub fn labels(&self, range: RangeSlice) -> &[LabelNode] {
        range
            .to_usize_range()
            .and_then(|r| self.labels.get(r))
            .unwrap_or(&[])
    }

    /// Checked slice of child [`BlockId`] handles.
    #[must_use]
    pub fn child_blocks(&self, range: RangeSlice) -> &[BlockId] {
        range
            .to_usize_range()
            .and_then(|r| self.child_blocks.get(r))
            .unwrap_or(&[])
    }

    /// The blocks behind `ids` (top-level or child handles), skipping any stale handle.
    pub(crate) fn blocks<'a>(&'a self, ids: &'a [BlockId]) -> impl Iterator<Item = &'a BlockNode> {
        ids.iter().filter_map(|&id| self.get_block(id))
    }

    /// Checked slice of child [`AttrId`] handles.
    #[must_use]
    pub fn child_attrs(&self, range: RangeSlice) -> &[AttrId] {
        range
            .to_usize_range()
            .and_then(|r| self.child_attrs.get(r))
            .unwrap_or(&[])
    }

    /// Finds an attribute by key name on a [`BlockNode`].
    #[must_use]
    pub fn find_attr(&self, block: &BlockNode, name: &str) -> Option<&AttrNode> {
        for &attr_id in self.child_attrs(block.attrs) {
            if let Some(attr) = self.get_attr(attr_id)
                && self.resolve(attr.key) == Some(name)
            {
                return Some(attr);
            }
        }
        None
    }

    /// Total number of allocated AST expression nodes.
    #[must_use]
    pub const fn expr_count(&self) -> usize {
        self.exprs.len()
    }

    /// Total number of allocated AST block nodes.
    #[must_use]
    pub const fn block_count(&self) -> usize {
        self.blocks.len()
    }
}

fn push_range<T: Copy>(dest: &mut Vec<T>, items: &[T]) -> Result<RangeSlice, DomainError> {
    if items.is_empty() {
        return Ok(RangeSlice::EMPTY);
    }
    let start = u32::try_from(dest.len()).map_err(|_| DomainError::CapacityExceeded)?;
    let len = u32::try_from(items.len()).map_err(|_| DomainError::CapacityExceeded)?;
    let _check = start
        .checked_add(len)
        .ok_or(DomainError::CapacityExceeded)?;
    dest.extend_from_slice(items);
    Ok(RangeSlice { start, len })
}

/// Every known block kind. `tests::exhaustive` fails to compile when a variant is added, until it
/// is listed here too.
pub(crate) const ALL_KNOWN_KINDS: [BlockKind; 66] = [
    BlockKind::Workspace,
    BlockKind::Portfolio,
    BlockKind::Module,
    BlockKind::Input,
    BlockKind::Var,
    BlockKind::Locals,
    BlockKind::Asset,
    BlockKind::Contract,
    BlockKind::Protocol,
    BlockKind::Discovery,
    BlockKind::RiskMandate,
    BlockKind::Read,
    BlockKind::Position,
    BlockKind::Template,
    BlockKind::Use,
    BlockKind::Output,
    BlockKind::Action(ActionKind::Deposit),
    BlockKind::Action(ActionKind::Update),
    BlockKind::Action(ActionKind::Withdraw),
    BlockKind::Action(ActionKind::Swap),
    BlockKind::Action(ActionKind::Claim),
    BlockKind::Action(ActionKind::Borrow),
    BlockKind::Action(ActionKind::Repay),
    BlockKind::Action(ActionKind::Bridge),
    BlockKind::Action(ActionKind::Call),
    BlockKind::Health,
    BlockKind::Params,
    BlockKind::Facet,
    BlockKind::Account,
    BlockKind::Recipient,
    BlockKind::Policy,
    BlockKind::Compound,
    BlockKind::Trigger,
    BlockKind::Distribute,
    BlockKind::OutflowCap,
    BlockKind::Resource,
    BlockKind::Schema,
    BlockKind::Observe,
    BlockKind::ReadV2,
    BlockKind::State,
    BlockKind::Drift,
    BlockKind::Discover,
    BlockKind::Import,
    BlockKind::Refuse,
    BlockKind::Transition,
    BlockKind::Call,
    BlockKind::Bound,
    BlockKind::Precondition,
    BlockKind::Gate,
    BlockKind::Vars,
    BlockKind::Quote,
    BlockKind::YieldsDiscovered,
    BlockKind::Binds,
    BlockKind::Verify,
    BlockKind::Settle,
    BlockKind::Estimate,
    BlockKind::Valuation,
    BlockKind::Interface,
    BlockKind::Deployment,
    BlockKind::Object,
    BlockKind::Venue,
    BlockKind::Eligibility,
    BlockKind::Twap,
    BlockKind::Batch,
    BlockKind::PerLeg,
    BlockKind::Command,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ALL_KNOWN_KINDS, ActionKind, BlockKind, TEMPLATE_BODY_KINDS, TOP_LEVEL_KINDS};

    /// Compile-time guard for [`ALL_KNOWN_KINDS`]: no wildcard, so a new variant lands here first.
    const fn exhaustive(kind: BlockKind) {
        match kind {
            BlockKind::Workspace
            | BlockKind::Portfolio
            | BlockKind::Module
            | BlockKind::Input
            | BlockKind::Var
            | BlockKind::Locals
            | BlockKind::Asset
            | BlockKind::Contract
            | BlockKind::Protocol
            | BlockKind::Discovery
            | BlockKind::RiskMandate
            | BlockKind::Read
            | BlockKind::Position
            | BlockKind::Template
            | BlockKind::Use
            | BlockKind::Output
            | BlockKind::Action(
                ActionKind::Deposit
                | ActionKind::Update
                | ActionKind::Withdraw
                | ActionKind::Swap
                | ActionKind::Claim
                | ActionKind::Borrow
                | ActionKind::Repay
                | ActionKind::Bridge
                | ActionKind::Call,
            )
            | BlockKind::Health
            | BlockKind::Params
            | BlockKind::Facet
            | BlockKind::Account
            | BlockKind::Recipient
            | BlockKind::Policy
            | BlockKind::Compound
            | BlockKind::Trigger
            | BlockKind::Distribute
            | BlockKind::OutflowCap
            | BlockKind::Resource
            | BlockKind::Schema
            | BlockKind::Observe
            | BlockKind::ReadV2
            | BlockKind::State
            | BlockKind::Drift
            | BlockKind::Discover
            | BlockKind::Import
            | BlockKind::Refuse
            | BlockKind::Transition
            | BlockKind::Call
            | BlockKind::Bound
            | BlockKind::Precondition
            | BlockKind::Gate
            | BlockKind::Vars
            | BlockKind::Quote
            | BlockKind::YieldsDiscovered
            | BlockKind::Binds
            | BlockKind::Verify
            | BlockKind::Settle
            | BlockKind::Estimate
            | BlockKind::Valuation
            | BlockKind::Interface
            | BlockKind::Deployment
            | BlockKind::Object
            | BlockKind::Venue
            | BlockKind::Eligibility
            | BlockKind::Twap
            | BlockKind::Batch
            | BlockKind::PerLeg
            | BlockKind::Command
            | BlockKind::Unknown(_) => {}
        }
    }

    fn key(kind: BlockKind) -> String {
        format!("{kind:?}")
    }

    fn unknown() -> BlockKind {
        BlockKind::Unknown(hpm_domain::Sym(0))
    }

    #[test]
    fn every_known_kind_is_listed_once_and_reachable_from_the_top_level() {
        let listed: BTreeSet<String> = ALL_KNOWN_KINDS.iter().map(|&k| key(k)).collect();
        assert_eq!(
            listed.len(),
            ALL_KNOWN_KINDS.len(),
            "ALL_KNOWN_KINDS repeats a kind"
        );
        for kind in ALL_KNOWN_KINDS {
            exhaustive(kind);
        }

        let mut reached: BTreeSet<String> = BTreeSet::new();
        let mut frontier: Vec<BlockKind> = TOP_LEVEL_KINDS.to_vec();
        while let Some(kind) = frontier.pop() {
            if reached.insert(key(kind)) {
                frontier.extend_from_slice(kind.nested_kinds());
            }
        }
        assert_eq!(
            reached, listed,
            "every kind must be reachable from a file's top level, and nothing else"
        );
    }

    #[test]
    fn keywords_are_unambiguous_under_every_parent() {
        let parents = ALL_KNOWN_KINDS.iter().map(|&k| Some(k)).chain([None]);
        for parent in parents {
            let held = parent.map_or(TOP_LEVEL_KINDS, BlockKind::nested_kinds);
            let keywords: BTreeSet<&str> = held.iter().filter_map(|k| k.keyword()).collect();
            assert_eq!(
                keywords.len(),
                held.len(),
                "two kinds under {parent:?} share a keyword"
            );
            for &kind in held {
                let keyword = kind.keyword().unwrap_or_default();
                assert_eq!(
                    BlockKind::resolve(keyword, hpm_domain::Sym(0), parent),
                    kind,
                    "`{keyword}` under {parent:?}"
                );
            }
        }
    }

    #[test]
    fn a_keyword_its_parent_does_not_hold_is_unknown() {
        let sym = hpm_domain::Sym(7);
        assert_eq!(
            BlockKind::resolve("health", sym, None),
            BlockKind::Unknown(sym),
            "nested-only kinds do not resolve at the top level"
        );
        assert_eq!(
            BlockKind::resolve("rewards", sym, Some(BlockKind::Position)),
            BlockKind::Unknown(sym),
            "a position holds no nested blocks"
        );
        assert_eq!(
            BlockKind::resolve("action", sym, None),
            BlockKind::Unknown(sym),
            "`action` is a provider resource transition only"
        );
        assert_eq!(unknown().keyword(), None, "an unknown kind has no keyword");
    }

    #[test]
    fn shared_keywords_resolve_by_parent() {
        let sym = hpm_domain::Sym(0);
        let cases = [
            ("call", None, BlockKind::Action(ActionKind::Call)),
            (
                "call",
                Some(BlockKind::Template),
                BlockKind::Action(ActionKind::Call),
            ),
            ("call", Some(BlockKind::Transition), BlockKind::Call),
            ("call", Some(BlockKind::Settle), BlockKind::Call),
            ("read", None, BlockKind::Read),
            ("read", Some(BlockKind::Observe), BlockKind::ReadV2),
            ("action", Some(BlockKind::Resource), BlockKind::Transition),
            ("update", None, BlockKind::Action(ActionKind::Update)),
            ("bound", Some(BlockKind::PerLeg), BlockKind::Bound),
            ("gate", Some(BlockKind::Settle), BlockKind::Gate),
        ];
        for (keyword, parent, expected) in cases {
            assert_eq!(
                BlockKind::resolve(keyword, sym, parent),
                expected,
                "`{keyword}` under {parent:?}"
            );
        }
    }

    #[test]
    fn a_template_body_ends_with_params() {
        assert_eq!(
            TEMPLATE_BODY_KINDS.split_last(),
            Some((&BlockKind::Params, TOP_LEVEL_KINDS)),
            "the top-level kinds are the template body without its trailing `params`"
        );
    }
}
