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

/// Closed enum of recognized HCL top-level and nested block kinds (`SPEC-01 §2.1`).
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
    /// `read "<name>" { ... }`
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
    /// Nested `params { ... }` block inside `update` or `template`.
    Params,
    /// Nested `facet { ... }` block inside `contract` for EIP-2535 Diamond selector pins.
    Facet,
    /// Unrecognized block identifier (triggers `E1001`).
    Unknown(Sym),
}

impl BlockKind {
    /// Classifies an HCL block identifier string.
    #[must_use]
    pub fn from_ident(ident: &str, sym: Sym) -> Self {
        match ident {
            "workspace" => Self::Workspace,
            "portfolio" => Self::Portfolio,
            "module" => Self::Module,
            "input" => Self::Input,
            "var" => Self::Var,
            "locals" => Self::Locals,
            "asset" => Self::Asset,
            "contract" => Self::Contract,
            "protocol" => Self::Protocol,
            "discovery" => Self::Discovery,
            "risk_mandate" => Self::RiskMandate,
            "read" => Self::Read,
            "position" => Self::Position,
            "template" => Self::Template,
            "use" => Self::Use,
            "output" => Self::Output,
            "deposit" => Self::Action(ActionKind::Deposit),
            "update" => Self::Action(ActionKind::Update),
            "withdraw" => Self::Action(ActionKind::Withdraw),
            "swap" => Self::Action(ActionKind::Swap),
            "claim" => Self::Action(ActionKind::Claim),
            "borrow" => Self::Action(ActionKind::Borrow),
            "repay" => Self::Action(ActionKind::Repay),
            "bridge" => Self::Action(ActionKind::Bridge),
            "call" => Self::Action(ActionKind::Call),
            "health" => Self::Health,
            "params" => Self::Params,
            "facet" => Self::Facet,
            _ => Self::Unknown(sym),
        }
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
    /// Interpolated or heredoc string template raw representation.
    TemplateString(Sym),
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
