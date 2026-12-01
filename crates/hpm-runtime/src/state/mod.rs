//! The desired-state store, `<data-dir>/state.redb` (design §5.3.4, §8).
//!
//! The chain stays the source of truth. The store keeps only what the chain cannot tell:
//!
//! - `bindings`: which on-chain instance each desired position is, keyed by chain, holder and
//!   resource address (DD-40), so renaming a workspace keeps its bindings;
//! - `pending`: every executable from the moment it is written, before it is signed or exported
//!   (INV-DS-09), until its receipt settles;
//! - `earmarks`: receipt-backed proceeds that a policy has set aside, with their reservations
//!   and spends;
//! - `runs`: the approved artefact and the next step of every `hpm apply`, keyed by the
//!   approval digest (DD-38), so a run resumes after a crash;
//! - `meta`: the store's schema version and the workspaces that wrote bindings.
//!
//! Values are `serde_json` records that carry their `schema_version`; a store or record of
//! another version is refused with `E8105`. Every write transaction commits with
//! `Durability::Immediate`, so each arrow of §8.1's write order is durable before the next one
//! starts, and one `hpm` process holds the file at a time (a second gets
//! [`StateError::Locked`]).
//!
//! [`StateStore`] is the seam; [`codec`] gives the byte layout of every key.

pub mod codec;
mod recover;
mod store;
mod tables;

use core::fmt;
use std::path::PathBuf;

use alloy_primitives::Address;
use hpm_domain::{Chain, DiagCode, EarmarkKey, ExecutableId, RunId};
use hpm_execution_ir::model::PendingState;

pub use store::{PendingMove, SettleOutcome, StateStore, is_open, pending_move, remaining};
pub use tables::Table;

/// What [`StateStore`] refuses, and why.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed store failure ontology; each variant maps to one diagnostic code"
)]
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Another process holds the store file.
    #[error("state store {} is held by another hpm process", path.display())]
    Locked {
        /// The store file.
        path: PathBuf,
    },
    /// The store, or one of its records, was written by another schema version (`E8105`). A
    /// store without a version reports version 0.
    #[error("{item} has schema version {found}; this hpm reads version {expected}")]
    VersionMismatch {
        /// The store itself or the table of the record.
        item: StoreItem,
        /// The version found.
        found: u16,
        /// The version this build reads and writes.
        expected: u16,
    },
    /// The storage engine failed.
    #[error("state store I/O failed: {0}")]
    Storage(#[from] redb::Error),
    /// A stored value does not decode.
    #[error("corrupt {table} record: {source}")]
    Corrupt {
        /// The table.
        table: Table,
        /// The decoding failure.
        source: serde_json::Error,
    },
    /// A value does not encode.
    #[error("cannot encode a {table} record: {source}")]
    Encode {
        /// The table.
        table: Table,
        /// The encoding failure.
        source: serde_json::Error,
    },
    /// A stored record is not under its own key.
    #[error("a {table} record is not stored under its own key")]
    Misfiled {
        /// The table.
        table: Table,
    },
    /// A record handed to the store contradicts its run, its receipt or the records it extends.
    #[error("{} record refused: {reason}", reason.table())]
    InvalidRecord {
        /// What it contradicts.
        reason: RecordRefusal,
    },
    /// §8.2 has no transition between these pending states, or the store owns it.
    #[error("pending record {executable} cannot go from {from} to {to}")]
    PendingTransition {
        /// The executable.
        executable: ExecutableId,
        /// The stored state.
        from: PendingStateKind,
        /// The state asked for.
        to: PendingStateKind,
    },
    /// A reorg returns a pending record to `Broadcast`, but the store never saw its transaction
    /// hash and nonce, nor an export to return it to.
    #[error(
        "pending record {executable} cannot return to broadcast: its transaction was never recorded"
    )]
    ReorgUntracked {
        /// The executable.
        executable: ExecutableId,
    },
    /// The executable has no pending record.
    #[error("no pending record for executable {0}")]
    PendingNotFound(ExecutableId),
    /// The executable already has a different pending record.
    #[error("executable {0} already has a pending record")]
    PendingExists(ExecutableId),
    /// The run is not in the store.
    #[error("run {0} is not in the store")]
    RunNotFound(RunId),
    /// A different run is stored under this run id.
    #[error("run {0} is already stored with other content")]
    RunExists(RunId),
    /// The holder already has a run that has not finished or aborted.
    #[error("holder {holder} already has an active run {active}")]
    RunActive {
        /// The holder.
        holder: Address,
        /// Its unfinished run.
        active: RunId,
    },
    /// The run cannot move to the step or state asked for.
    #[error("run {run} refused the update: {reason}")]
    RunTransition {
        /// The run.
        run: RunId,
        /// Why.
        reason: RunRefusal,
    },
    /// The position has no binding.
    #[error("no binding for {address} of {holder} on {chain}")]
    BindingNotFound {
        /// Its chain.
        chain: Chain,
        /// Its holder.
        holder: Address,
        /// The position's address text.
        address: String,
    },
    /// An executable in flight may still settle the position, so its binding is kept.
    #[error("{address} of {holder} on {chain} has executable {executable} in flight")]
    BindingInFlight {
        /// Its chain.
        chain: Chain,
        /// Its holder.
        holder: Address,
        /// The position's address text.
        address: String,
        /// The executable.
        executable: ExecutableId,
    },
    /// The position is already bound to something else.
    #[error("{address} of {holder} on {chain} is already bound")]
    BindingExists {
        /// Its chain.
        chain: Chain,
        /// Its holder.
        holder: Address,
        /// The position's address text.
        address: String,
    },
    /// The earmark is not in the store, or belongs to another holder.
    #[error("no earmark {}", ShowKey(.0))]
    EarmarkNotFound(EarmarkKey),
    /// The earmark's receipt is not yet `settle_confirmations` deep, so it cannot be reserved
    /// or spent.
    #[error("earmark {} is not settled yet", ShowKey(.0))]
    EarmarkUnsettled(EarmarkKey),
    /// An earmark is already stored under this key.
    #[error("earmark {} already exists", ShowKey(.0))]
    EarmarkExists(EarmarkKey),
    /// The earmark cannot give the amount asked for.
    #[error("earmark {} has {available} left, not {wanted}", ShowKey(.key))]
    EarmarkOvercommitted {
        /// The earmark.
        key: EarmarkKey,
        /// The amount asked for.
        wanted: u128,
        /// The amount it can give.
        available: u128,
    },
    /// Another run, or another amount of the same run, holds the earmark's reservation.
    #[error("earmark {} is reserved by run {by}", ShowKey(.key))]
    EarmarkReserved {
        /// The earmark.
        key: EarmarkKey,
        /// The run holding it.
        by: RunId,
    },
    /// An earmark breaks `received = remaining + reserved + Σ spent`, its state contradicts
    /// what remains, its reservation has no open run, or its re-split children did not receive
    /// what it re-split.
    #[error("earmark {} breaks conservation: {reason}", ShowKey(.key))]
    Conservation {
        /// The earmark.
        key: EarmarkKey,
        /// The broken rule.
        reason: ConservationBreach,
    },
    /// A policy operation contradicts the desired policies: a re-split to a version they do not
    /// hold, or a release whose reason they contradict.
    #[error("policy `{policy}` refused the operation: {reason}")]
    PolicyOp {
        /// The policy name.
        policy: String,
        /// Why.
        reason: PolicyRefusal,
    },
}

impl StateError {
    /// The diagnostic code of this failure.
    ///
    /// `E8105` is the store's own code (version mismatch). Storage, lock, encoding and decoding
    /// failures and misfiled records use `E8020`, the code `hpm-exec`'s journal and
    /// `hpm-bridge`'s saga store give their durable-store failures. Out-of-order writes are
    /// `E8103`, records that contradict their approved run or receipt `E8100`, overcommitted or
    /// broken earmarks `E6105`, a second active run or a binding an executable in flight may
    /// settle `E6106`, a missing binding `E6102`, an import over a bound position `E6108`, and a
    /// policy operation the desired policies contradict `E5038`.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::VersionMismatch { .. } => DiagCode::E8105,
            Self::Locked { .. }
            | Self::Storage(_)
            | Self::Corrupt { .. }
            | Self::Encode { .. }
            | Self::Misfiled { .. } => DiagCode::E8020,
            Self::InvalidRecord { .. } => DiagCode::E8100,
            Self::PendingTransition { .. }
            | Self::ReorgUntracked { .. }
            | Self::PendingNotFound(_)
            | Self::PendingExists(_)
            | Self::RunNotFound(_)
            | Self::RunExists(_)
            | Self::RunTransition { .. }
            | Self::EarmarkNotFound(_)
            | Self::EarmarkUnsettled(_)
            | Self::EarmarkExists(_) => DiagCode::E8103,
            Self::RunActive { .. } | Self::BindingInFlight { .. } => DiagCode::E6106,
            Self::BindingNotFound { .. } => DiagCode::E6102,
            Self::BindingExists { .. } => DiagCode::E6108,
            Self::EarmarkOvercommitted { .. }
            | Self::EarmarkReserved { .. }
            | Self::Conservation { .. } => DiagCode::E6105,
            Self::PolicyOp { .. } => DiagCode::E5038,
        }
    }
}

/// What a [`StateError::VersionMismatch`] was found in.
#[expect(clippy::exhaustive_enums, reason = "the store or one of its tables")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreItem {
    /// The store's `meta.schema_version`.
    Store,
    /// A record of a table.
    Record(Table),
}

impl fmt::Display for StoreItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("the state store"),
            Self::Record(table) => write!(f, "a {table} record"),
        }
    }
}

/// Shows an earmark key as `chain:tx_hash#log_index/leg.part`.
#[derive(Clone, Copy, Debug)]
pub struct ShowKey<'a>(pub &'a EarmarkKey);

impl fmt::Display for ShowKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = self.0;
        write!(
            f,
            "{}:{}#{}/{}.{}",
            key.chain, key.tx_hash, key.log_index, key.leg, key.part
        )
    }
}

/// Writes the reason enums: each variant with the sentence it displays.
macro_rules! reasons {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[expect(clippy::exhaustive_enums, reason = "closed refusal reasons of the store")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$doc])* $variant,)+
        }

        impl $name {
            /// The sentence this reason displays.
            #[must_use]
            pub const fn text(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.text())
            }
        }
    };
}

reasons! {
    /// Why the store refused a record handed to it ([`StateError::InvalidRecord`], `E8100`).
    RecordRefusal {
        /// A pending record names an executable its run did not seal.
        NotInRun => "the executable is not in its run",
        /// A pending record's intent id is not its run's.
        IntentDiffers => "the intent id differs from its run's",
        /// A pending record's step or chain is not its executable's.
        StepOrChainDiffers => "the step or chain differs from the run's executable",
        /// A pending record's holder is not its run's account.
        HolderDiffers => "the holder differs from its run's account",
        /// A new run is not keyed by its approval digest.
        RunNotKeyedByDigest => "a run is keyed by its approval digest (DD-38)",
        /// A new run is not open at step 0.
        RunNotNew => "a run begins open, at step 0",
        /// A state operation's run pins no chain.
        NoPinnedChain => "the run pins no chain",
        /// A state operation's run has no pinned block on an earmark's chain.
        NoPinnedBlock => "the run has no pinned block on the earmark's chain",
        /// An imported binding does not have an imported origin.
        NotImported => "an imported binding has an imported origin",
        /// A settled binding is for another chain or holder.
        OtherAccount => "the binding is for another chain or holder than its executable",
        /// A settled binding is of a position its executable does not name.
        BindingNotNamed => "the executable does not name the binding's position",
        /// A settled basis is of a position its executable does not name.
        BasisNotNamed => "the executable does not name the position whose basis it settles",
        /// A new binding is not settled in its receipt's block.
        NewBindingElsewhere => "a new binding is settled in its receipt's block",
        /// A new binding is not created by its executable's transaction.
        NewBindingNotCreated => "a new binding is created by its executable's transaction",
        /// An updated binding changes its identity, origin or finality.
        BindingChanged => "an updated binding keeps its identity, origin and finality",
        /// A reservation lists an earmark twice or takes nothing.
        ReservationShape => "a reservation takes a positive amount of each earmark once",
        /// A receipt's spend is not its executable's, or not towards a bucket.
        SpendNotOwned => "a receipt's spend names its executable, run and transaction, and a bucket",
        /// A new earmark is not keyed by its receipt.
        EarmarkNotOfReceipt => "an earmark is keyed by its receipt's chain and transaction",
        /// A new earmark does not carry its receipt's block.
        EarmarkNotInBlock => "an earmark carries its receipt's block",
        /// A new earmark is reserved.
        NewEarmarkReserved => "a new earmark is not reserved",
        /// A new earmark is spent by another receipt.
        NewEarmarkSpentElsewhere => "a new earmark is spent only by its own receipt (DD-32)",
        /// A re-split finds no free part on a leg.
        LegFull => "every part of the leg is taken",
    }
}

impl RecordRefusal {
    /// The table the refused record was meant for.
    #[must_use]
    pub const fn table(self) -> Table {
        match self {
            Self::NotInRun
            | Self::IntentDiffers
            | Self::StepOrChainDiffers
            | Self::HolderDiffers => Table::Pending,
            Self::RunNotKeyedByDigest | Self::RunNotNew | Self::NoPinnedChain => Table::Runs,
            Self::NotImported
            | Self::OtherAccount
            | Self::BindingNotNamed
            | Self::BasisNotNamed
            | Self::NewBindingElsewhere
            | Self::NewBindingNotCreated
            | Self::BindingChanged => Table::Bindings,
            Self::NoPinnedBlock
            | Self::ReservationShape
            | Self::SpendNotOwned
            | Self::EarmarkNotOfReceipt
            | Self::EarmarkNotInBlock
            | Self::NewEarmarkReserved
            | Self::NewEarmarkSpentElsewhere
            | Self::LegFull => Table::Earmarks,
        }
    }
}

reasons! {
    /// Why a run cannot move ([`StateError::RunTransition`], `E8103`).
    RunRefusal {
        /// The run has finished or aborted.
        Ended => "the run has ended",
        /// The step goes back.
        Backwards => "a run never goes back a step",
        /// The step is past the last executable.
        PastLastStep => "the step is past the run's last executable",
        /// The run finishes before its last step.
        FinishBeforeLast => "a run finishes after its last executable",
        /// A step it passes has no included executable.
        StepNotIncluded => "a run passes a step once its executable is included",
        /// It finishes before every executable has settled.
        NotAllSettled => "a run finishes once every executable has settled",
        /// A pending record is written for another step than the run's next.
        NotNextStep => "a pending record is written for the run's next step only",
    }
}

reasons! {
    /// Which earmark rule is broken ([`StateError::Conservation`], `E6105`).
    ConservationBreach {
        /// Its reservation and spends exceed what it received.
        ClaimsExceedReceived => "reserved and spent exceed received",
        /// The kernel's round conservation fails.
        KernelMismatch => "received differs from remaining, reserved and spent",
        /// It holds a reservation of zero.
        EmptyReservation => "a reservation holds a positive amount",
        /// Its state contradicts what remains.
        StateMismatch => "an earmark is exhausted exactly when nothing remains or is reserved",
        /// Its reservation is held by a run that is not open.
        ReservedByEndedRun => "its reservation is held by no open run",
        /// Its re-split spends overflow 128 bits.
        ResplitOverflow => "its re-split spends exceed 128 bits",
        /// Its re-split children did not receive what it re-split.
        ResplitChildren => "its re-split children did not receive what it re-split",
        /// It has re-split children of a version it never re-split to.
        OrphanChildren => "it has re-split children of a version it never re-split to",
    }
}

reasons! {
    /// Why a policy operation contradicts the desired policies ([`StateError::PolicyOp`],
    /// `E5038`).
    PolicyRefusal {
        /// The desired state has no policy of that name.
        NotDesired => "the desired state has no such policy",
        /// The desired policy is not the re-split's target version.
        OtherVersion => "the desired policy is another version",
        /// A re-split names the same version on both sides.
        SameVersion => "an earmark is re-split into another version",
        /// The policy's legs cannot split an earmark.
        SharesCannotSplit => "the policy's leg shares cannot split the earmark",
        /// A policy released as removed is still desired.
        StillDesired => "a removed policy is not in the desired state",
        /// A source released as removed is still attached to the desired policy.
        SourceStillAttached => "the source is still attached to the policy",
    }
}

reasons! {
    /// The kind of a pending state, as [`StateError::PendingTransition`] names it.
    PendingStateKind {
        /// No record yet.
        Absent => "none",
        /// `Written`.
        Written => "written",
        /// `Exported`.
        Exported => "exported",
        /// `Broadcast`.
        Broadcast => "broadcast",
        /// `Included`.
        Included => "included",
        /// `Settled`.
        Settled => "settled",
        /// `Reverted`.
        Reverted => "reverted",
        /// `Dropped`.
        Dropped => "dropped",
        /// `Abandoned`.
        Abandoned => "abandoned",
    }
}

impl PendingStateKind {
    /// The kind of `state`.
    #[must_use]
    pub const fn of(state: &PendingState) -> Self {
        match state {
            PendingState::Written { .. } => Self::Written,
            PendingState::Exported { .. } => Self::Exported,
            PendingState::Broadcast { .. } => Self::Broadcast,
            PendingState::Included { .. } => Self::Included,
            PendingState::Settled { .. } => Self::Settled,
            PendingState::Reverted { .. } => Self::Reverted,
            PendingState::Dropped { .. } => Self::Dropped,
            PendingState::Abandoned => Self::Abandoned,
        }
    }
}

/// Maps every redb error type into [`StateError::Storage`], so `?` works on any of them.
macro_rules! storage_errors {
    ($($error:ty),+ $(,)?) => {
        $(
            impl From<$error> for StateError {
                fn from(error: $error) -> Self {
                    Self::Storage(error.into())
                }
            }
        )+
    };
}

storage_errors!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError,
);

#[cfg(test)]
mod tests {
    use super::PolicyRefusal;

    #[test]
    fn source_still_attached_refusal_message_is_accurate() {
        assert_eq!(
            PolicyRefusal::SourceStillAttached.to_string(),
            "the source is still attached to the policy"
        );
    }
}
