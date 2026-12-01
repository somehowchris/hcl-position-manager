//! Concrete error taxonomy for `hpm-flow` DAG construction, optimization passes, and planning.

use std::collections::BTreeSet;
use std::fmt;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, Chain, DiagCode, DomainError, GraphIdx, ResourceAddress, ResourceTypeRef,
};
use hpm_execution_ir::IrError;
use hpm_execution_ir::model::AttrName;
use hpm_kernel::KernelMathError;

/// Concrete, zero-`dyn` error enum for all `hpm-flow` graph and optimization operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FlowGraphError {
    /// Arena node or edge capacity exceeded `u32::MAX`.
    #[error("flow graph capacity exceeded u32::MAX")]
    CapacityExceeded,
    /// Out-of-bounds [`GraphIdx`] handle lookup.
    #[error("flow node index {0:?} out of bounds (len {1})")]
    InvalidNode(GraphIdx, usize),
    /// Dependency cycle detected during topological ordering (`E2003`).
    #[error("dependency cycle detected through {node_count} nodes: {cycle_path:?}")]
    CycleDetected {
        /// Total number of nodes participating in or blocked by cycles.
        node_count: usize,
        /// Minimal canonical strongly-connected cycle path (sorted smallest `GraphIdx` first).
        cycle_path: Vec<GraphIdx>,
    },
    /// Kernel topological rank certificate check failed (`hpm_kernel::verify_topo_order`).
    #[error("topological rank verification failed in hpm-kernel")]
    TopoVerificationFailed,
    /// Attempted to mutate, fuse, or reorder a node locked inside an approved Makina Merkle leaf.
    #[error("cannot mutate or reorder Makina-locked node {0:?}")]
    MakinaImmutableViolation(GraphIdx),
    /// Proposed flow rewrite failed `hpm_kernel::verify_flow_rewrite` conservation or fairness.
    #[error("rewrite witness rejected for {asset}: {reason}")]
    RewriteWitnessRejected {
        /// Affected asset.
        asset: AssetId,
        /// Structured rejection detail.
        reason: String,
    },
    /// Parallel wallet balance reservations exceeded observed balance (`E6005`).
    #[error(
        "insufficient balance reservation on {chain} for {owner} ({asset}): reserved {reserved}, available {available}"
    )]
    InsufficientBalanceReservation {
        /// Chain where deficit occurred.
        chain: Chain,
        /// Wallet owner.
        owner: Address,
        /// Reserved asset.
        asset: AssetId,
        /// Total reserved spend in smallest units.
        reserved: u128,
        /// Observed available balance in smallest units.
        available: u128,
    },
    /// Illegal availability epoch crossing (`E4007`).
    #[error("[{code}] invalid availability transition on node {node:?}: {detail}")]
    InvalidAvailability {
        /// Canonical diagnostic code (`E4007`).
        code: DiagCode,
        /// Offending node index.
        node: GraphIdx,
        /// Detailed reason.
        detail: String,
    },
    /// Invalid planner input or malformed specification.
    #[error("invalid flow planner input: {0}")]
    InvalidInput(String),
    /// Borrow-cap assertion failed lowered `HpmPostConditionGuard` verification (`M7`).
    #[error("borrow-cap guard verification failed for node {node:?}: {detail}")]
    BorrowCapGuardVerificationFailed {
        /// Borrow-cap assertion vertex index.
        node: GraphIdx,
        /// Actionable verification failure detail.
        detail: String,
    },
    /// Checked kernel math error.
    #[error("kernel math error: {0}")]
    Kernel(KernelMathError),
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    /// Underlying execution-IR error.
    #[error("execution IR error: {0}")]
    Ir(#[from] IrError),
}

impl From<KernelMathError> for FlowGraphError {
    fn from(value: KernelMathError) -> Self {
        Self::Kernel(value)
    }
}

/// Why the typed diff blocks a position or some of its actions (design §5.4.1).
///
/// Each variant is one row of the lifecycle table or one per-attribute rule. Its
/// [`diag_code`](Self::diag_code) and its `Display` text are the code and the reason a plan
/// shows for the position.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DiffError {
    /// A non-terminal pending record or an active run touches the position (`E6106`).
    #[error("an outstanding transaction or an active run touches this position")]
    Pending,
    /// A value the lifecycle row needs was not read at the pinned block (`E6001`).
    #[error("{0} is not known at the pinned block")]
    Unobserved(Unobserved),
    /// The position's presence read failed its code pin (`E6101`).
    #[error("whether the position exists failed its code pin at the pinned block")]
    CodePin,
    /// The position must be imported before `hpm` manages it (`E6104`).
    #[error("import required: {0}")]
    ImportRequired(ImportReason),
    /// A managed position that cannot be re-created is gone from the chain (`E6102`).
    #[error("the position is absent or no longer owned by the holder")]
    Absent,
    /// Someone besides the holder may move or claim the position's NFT, so its harvest and
    /// every transition of it are blocked (`E6113`, or `E6001` while custody is unknown).
    #[error("{0}: its harvest and transitions are blocked")]
    Exposed(Exposure),
    /// No provider spec describes the position's resource type (`E2100`).
    #[error(
        "no provider spec for resource `{}` of {} at digest {}",
        .0.resource,
        .0.module_source,
        .0.module_sha256
    )]
    UnknownType(ResourceTypeRef),
    /// A per-attribute rule cannot decide, or the provider blocks the update.
    #[error("`{attr}`: {problem}")]
    Attr {
        /// The attribute.
        attr: AttrName,
        /// What is wrong with it.
        problem: AttrProblem,
    },
}

impl DiffError {
    /// Stable diagnostic code for this block.
    #[must_use]
    pub(crate) const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Pending => DiagCode::E6106,
            Self::Unobserved(_) => DiagCode::E6001,
            Self::CodePin => DiagCode::E6101,
            Self::ImportRequired(_) => DiagCode::E6104,
            Self::Absent => DiagCode::E6102,
            Self::Exposed(exposure) => exposure.diag_code(),
            Self::UnknownType(_) => DiagCode::E2100,
            Self::Attr { problem, .. } => problem.diag_code(),
        }
    }
}

/// What keeps a per-attribute rule from deciding, or what the provider says blocks the update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AttrProblem {
    /// The observed value is missing or unavailable (`E6001`).
    Unobserved,
    /// A dynamic target for this attribute failed its code pin (`E6101`).
    CodePin,
    /// An action whose `followed_by` names an unavailable attribute (`E6101` or `E6001`).
    FollowedByUnavailable {
        /// The unavailable attribute named by `followed_by`.
        dependency: AttrName,
        /// Whether the dependency failed a code pin (`E6101`) vs other unavailability (`E6001`).
        code_pin: bool,
    },
    /// The provider's `drift` verdict blocks the update, for the reason given (`E6103`).
    DriftBlocked(String),
    /// The amount does not fit the 128-bit range of the tolerance math (`E6112`).
    OutOfRange(Amount),
    /// A declared or observed value does not have the shape the rule needs (`E3107`).
    Shape(ShapeProblem),
    /// Kernel D refused the tolerance math's inputs (`E6112` for an overflow, else `E3107`).
    Kernel(KernelMathError),
}

impl AttrProblem {
    /// Stable diagnostic code for this problem.
    #[must_use]
    pub(crate) const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Unobserved
            | Self::FollowedByUnavailable {
                code_pin: false, ..
            } => DiagCode::E6001,
            Self::CodePin | Self::FollowedByUnavailable { code_pin: true, .. } => DiagCode::E6101,
            Self::DriftBlocked(_) => DiagCode::E6103,
            Self::OutOfRange(_)
            | Self::Kernel(KernelMathError::Overflow | KernelMathError::Underflow) => {
                DiagCode::E6112
            }
            Self::Shape(_)
            | Self::Kernel(
                KernelMathError::DivisionByZero
                | KernelMathError::InvalidBps
                | KernelMathError::InvalidInput,
            ) => DiagCode::E3107,
        }
    }
}

impl fmt::Display for AttrProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unobserved => f.write_str("the observed value is not known at the pinned block"),
            Self::CodePin => f.write_str("code pin failed at the pinned block"),
            Self::FollowedByUnavailable {
                dependency,
                code_pin: true,
            } => write!(
                f,
                "blocked because `followed_by` attribute `{dependency}` failed its code pin"
            ),
            Self::FollowedByUnavailable {
                dependency,
                code_pin: false,
            } => write!(
                f,
                "blocked because `followed_by` attribute `{dependency}` is not known at the pinned block"
            ),
            Self::DriftBlocked(reason) => write!(f, "cannot be updated: {reason}"),
            Self::OutOfRange(amount) => write!(f, "{amount} exceeds the 128-bit planning range"),
            Self::Shape(problem) => problem.fmt(f),
            Self::Kernel(error) => write!(f, "the tolerance math failed: {error}"),
        }
    }
}

/// An amount the tolerance math narrows to `u128`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Amount {
    /// The observed amount of a quantity target.
    Observed,
    /// The principal basis of an accruing quantity target (DD-30).
    Basis,
    /// The declared amount of a quantity target.
    Target,
    /// The total a weights target splits.
    WeightsTotal,
    /// The observed amount of one weight key.
    Weight,
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Observed => "the observed amount",
            Self::Basis => "the basis",
            Self::Target => "the target",
            Self::WeightsTotal => "the weights total",
            Self::Weight => "a weight amount",
        })
    }
}

/// How a declared or observed value, or the schema itself, departs from what a rule needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShapeProblem {
    /// A quantity target is declared as something other than an amount.
    DeclaredNotQuantity,
    /// A quantity target is observed as something other than an amount.
    ObservedNotQuantity,
    /// An identity attribute is observed as something other than an exact value.
    IdentityNotExact,
    /// A weights, exact or term target is declared or observed as another kind.
    KindMismatch,
    /// The schema declares a second quantity target; each action has one `plan.amount`.
    SecondQuantityTarget,
    /// A decimal `min_change` threshold could not be scaled because the desired resource lacks
    /// asset decimals (or scaling overflowed).
    MissingQuantityDecimals,
}

impl fmt::Display for ShapeProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DeclaredNotQuantity => "a quantity target must be declared as an amount",
            Self::ObservedNotQuantity => "a quantity target must be observed as an amount",
            Self::IdentityNotExact => "an identity attribute must be observed as an exact value",
            Self::KindMismatch => "the declared and observed values must have the attribute's kind",
            Self::SecondQuantityTarget => "a resource declares at most one quantity target",
            Self::MissingQuantityDecimals => {
                "a decimal min_change threshold requires valid asset decimals on the desired resource"
            }
        })
    }
}

/// A value the lifecycle table needs that the observation does not hold as known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unobserved {
    /// Whether the position exists.
    Presence,
    /// The ids discovery finds for a bound position (DD-40).
    Discovery,
}

impl fmt::Display for Unobserved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Presence => f.write_str("whether the position exists"),
            Self::Discovery => f.write_str("the ids discovery finds for the position"),
        }
    }
}

/// Why a desired position must be imported before `hpm` manages it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ImportReason {
    /// The holder already holds the position and no binding exists.
    Held,
    /// The binding is unmanaged.
    Unmanaged,
    /// The binding does not describe the declared position.
    Mismatched(Mismatch),
    /// Discovery found ids the holder owns that no binding of this type claims (DD-40).
    Unbound(BTreeSet<U256>),
    /// Discovery is empty and the position declares no `initial` (DD-40).
    NothingToManage,
    /// The provider declares no discovery, so `hpm` never creates the position (DD-40).
    NoDiscovery,
    /// The named identity attribute changed and nothing funds the new bound position, so it
    /// cannot be replaced.
    ReplaceUnfunded(AttrName),
    /// Several managed positions of one resource type and chain record the same NFT id.
    SharedId {
        /// The NFT id.
        id: U256,
        /// The positions whose bindings record it, in address order.
        positions: Vec<ResourceAddress>,
    },
}

impl fmt::Display for ImportReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held => {
                f.write_str("the holder already holds this position and no binding exists")
            }
            Self::Unmanaged => f.write_str("the binding is unmanaged"),
            Self::Mismatched(mismatch) => mismatch.fmt(f),
            Self::Unbound(ids) => {
                f.write_str("the holder owns matching ids that no binding claims:")?;
                ids.iter().try_for_each(|id| write!(f, " {id}"))
            }
            Self::NothingToManage => f.write_str("nothing to manage: declare `initial` or import"),
            Self::NoDiscovery => {
                f.write_str("the provider declares no discovery, so the position is only imported")
            }
            Self::ReplaceUnfunded(attr) => write!(
                f,
                "identity `{attr}` changed and nothing funds the new position: declare \
                 `initial`, or remove the block and import the new position"
            ),
            Self::SharedId { id, positions } => {
                write!(
                    f,
                    "NFT id {id} is bound to more than one managed position ("
                )?;
                for (index, position) in positions.iter().enumerate() {
                    let separator = if index == 0 { "" } else { ", " };
                    write!(f, "{separator}{position}")?;
                }
                f.write_str("); keep one binding and forget the others")
            }
        }
    }
}

/// The first of a binding's chain, provider file, resource name and provider file digest that
/// differs from the declared position's (design §5.3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mismatch {
    /// The binding records another chain.
    Chain {
        /// Chain the binding records.
        recorded: Chain,
        /// Chain the strategy declares.
        declared: Chain,
    },
    /// The binding records another provider file (`module_source`).
    ModuleSource(String),
    /// The binding records another resource of the provider file.
    Resource(String),
    /// The binding records another digest of the same provider file, as after a protocol pin
    /// changes it.
    ModuleDigest {
        /// Digest the binding records.
        recorded: B256,
        /// Digest the strategy declares.
        declared: B256,
    },
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain { recorded, declared } => write!(
                f,
                "the binding records chain {recorded}, not the declared {declared}"
            ),
            Self::ModuleSource(recorded) => write!(
                f,
                "the binding records provider file {recorded}, not the declared one"
            ),
            Self::Resource(recorded) => write!(
                f,
                "the binding records resource `{recorded}`, not the declared one"
            ),
            Self::ModuleDigest { recorded, declared } => write!(
                f,
                "the binding records provider file digest {recorded}, not the declared {declared}"
            ),
        }
    }
}

/// Why someone besides the holder may move or claim a bound NFT (DD-45).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Exposure {
    /// An approved address or operator is set (`E6113`).
    Approved {
        /// `getApproved(id)`, if not zero.
        approved: Option<Address>,
        /// Operators approved for all of the holder's tokens on the collection.
        operators: BTreeSet<Address>,
    },
    /// The binding records no operator scan, so the NFT's collection is not known (`E6001`).
    NoCollection,
    /// The approved address or the operators could not be read (`E6001`).
    Unknown,
}

impl Exposure {
    /// Stable diagnostic code for this exposure.
    #[must_use]
    pub(crate) const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Approved { .. } => DiagCode::E6113,
            Self::NoCollection | Self::Unknown => DiagCode::E6001,
        }
    }
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Approved {
                approved,
                operators,
            } => {
                f.write_str(
                    "an approved address or operator can move or claim this NFT (approved: ",
                )?;
                match approved {
                    Some(approved) => write!(f, "{approved}")?,
                    None => f.write_str("none")?,
                }
                f.write_str("; operators:")?;
                if operators.is_empty() {
                    f.write_str(" none")?;
                }
                operators
                    .iter()
                    .try_for_each(|operator| write!(f, " {operator}"))?;
                f.write_str(")")
            }
            Self::NoCollection => f.write_str(
                "the binding records no operator scan, so the NFT's collection is unknown; \
                 re-import the position",
            ),
            Self::Unknown => f.write_str(
                "the NFT's approved address and operators are not known at the pinned block",
            ),
        }
    }
}
