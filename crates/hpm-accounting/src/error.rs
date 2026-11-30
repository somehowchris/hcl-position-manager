//! Concrete error taxonomy for `hpm-accounting` (zero `anyhow`, zero panics).

use alloy_primitives::{B256, U256};
use hpm_domain::{AssetId, DomainError, PositionId};
use hpm_kernel::KernelMathError;

use crate::ledger::{CashFlowKind, LedgerOperation};

/// Concrete error enum returned by claim-graph, dual-valuation, lot-ledger, and historical
/// time-series operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AccountingError {
    /// Checked kernel fixed-point or conservation math failure.
    #[error("kernel math error: {0}")]
    Math(KernelMathError),
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    /// Attempted to register the same unique custody root twice with conflicting claim data.
    #[error("conflicting duplicate custody root: {root_hash}")]
    DuplicateCustodyRoot {
        /// Canonical BLAKE3 hash of the conflicting custody root.
        root_hash: B256,
    },
    /// Sum of position attributions exceeded the observed onchain entitlement (`SPEC-04 §2.1`).
    #[error(
        "claim attribution overflow on {root_hash}: attributed {attributed} > observed {observed}"
    )]
    AttributionExceedsClaim {
        /// Custody root hash.
        root_hash: B256,
        /// Observed onchain claim balance.
        observed: U256,
        /// Sum of attributed quantities.
        attributed: U256,
    },
    /// Attempted to combine or compare monetary values denominated in different `base_currency`
    /// assets without an explicit conversion bridge.
    #[error("base currency mismatch: expected {expected}, actual {actual}")]
    DenominationMismatch {
        /// Expected denominator asset.
        expected: AssetId,
        /// Conflicting denominator asset.
        actual: AssetId,
    },
    /// Cycle detected in nested position hierarchy or pledged custody-root graph.
    #[error("cycle detected in position or custody graph at {label}")]
    CycleDetected {
        /// Cycle locus label.
        label: String,
    },
    /// Referenced lot identifier does not exist under `CostBasisMethod::SpecificId`.
    #[error("unknown cost-basis lot id: {0}")]
    UnknownLotId(String),
    /// Disposal quantity exceeded available lot inventory for `(position_id, asset)`.
    #[error(
        "insufficient lot quantity for {position_id} ({asset}): requested {requested}, available {available}"
    )]
    InsufficientLotQuantity {
        /// Logical position ID.
        position_id: PositionId,
        /// Disposed asset.
        asset: AssetId,
        /// Requested disposal quantity.
        requested: U256,
        /// Available open lot quantity.
        available: U256,
    },
    /// Historical checkpoint timestamps were not monotonically non-decreasing.
    #[error("non-monotonic checkpoint timestamp: {current} < previous {previous}")]
    NonMonotonicTimestamp {
        /// Previous checkpoint timestamp (Unix seconds).
        previous: u64,
        /// Out-of-order checkpoint timestamp (Unix seconds).
        current: u64,
    },
    /// Attempted to compute historical analytics over an empty checkpoint series.
    #[error("historical checkpoint series cannot be empty")]
    EmptySeries,
    /// Invalid or malformed input configuration.
    #[error("invalid accounting input: {0}")]
    InvalidInput(String),
    /// A distribution or internal-transfer id was booked before; a replay is refused, never
    /// booked twice.
    #[error("duplicate ledger entry id: {0}")]
    DuplicateEntryId(String),
    /// A lot id is already used for this `(position, asset)`: a replayed acquisition (such as a
    /// claim lot `txhash:logIndex` recorded twice) or a transferred lot whose derived id is taken.
    /// The lot is refused, never booked twice.
    #[error("duplicate lot id `{lot_id}` for position {position_id} ({asset})")]
    DuplicateLotId {
        /// Position that already holds the lot id.
        position_id: PositionId,
        /// Asset of the lot.
        asset: AssetId,
        /// Refused lot id.
        lot_id: String,
    },
    /// An internal transfer named the same position as source and destination.
    #[error("internal transfer from position {0} to itself")]
    SelfTransfer(PositionId),
    /// A ledger operation was given a cash-flow kind it cannot book (a distribution is booked only
    /// by `LotLedger::record_distribution`, which carries the recipient).
    #[error("cash-flow kind {kind:?} cannot be booked by a {operation:?}")]
    UnsupportedCashFlowKind {
        /// Operation that refused the kind.
        operation: LedgerOperation,
        /// Refused cash-flow kind.
        kind: CashFlowKind,
    },
    /// Canonical JSON serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<KernelMathError> for AccountingError {
    fn from(value: KernelMathError) -> Self {
        Self::Math(value)
    }
}
