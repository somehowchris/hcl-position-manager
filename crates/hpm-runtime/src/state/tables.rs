//! The five tables of `state.redb` (DD-13) and their key types (design §5.3.4).
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `meta` | `"schema_version"`, `"workspace:<name>"`, `"final:<chain_id>"` | JSON |
//! | `bindings` | `chain_id u64 BE ‖ holder[20] ‖ address utf-8` | `BindingRecord` |
//! | `pending` | `executable_id[32]` | `PendingRecord` and its trail ([`super::codec`]) |
//! | `earmarks` | `chain_id u64 BE ‖ tx_hash[32] ‖ log_index u32 BE ‖ leg u16 BE ‖ part u16 BE` | `EarmarkRecord`, its holder and the earmark it was re-split from |
//! | `runs` | `run_id[32]` | `ApplyRun` |
//!
//! redb compares byte keys lexicographically, so the fixed-width big-endian prefixes sort
//! bindings by chain id, holder and address text, and earmarks in `EarmarkKey` order.

use core::fmt;

use redb::{TableDefinition, WriteTransaction};

use super::StateError;
use super::codec::{EARMARK_KEY_LEN, ID_KEY_LEN};

/// `meta`: the store's schema version and the workspaces that wrote bindings.
pub(super) const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(Table::Meta.name());

/// `bindings`: one binding per chain, holder and resource address (DD-40).
pub(super) const BINDINGS: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new(Table::Bindings.name());

/// `pending`: one record per executable id.
pub(super) const PENDING: TableDefinition<'_, &[u8; ID_KEY_LEN], &[u8]> =
    TableDefinition::new(Table::Pending.name());

/// `earmarks`: one record per leg part of a proceed.
pub(super) const EARMARKS: TableDefinition<'_, &[u8; EARMARK_KEY_LEN], &[u8]> =
    TableDefinition::new(Table::Earmarks.name());

/// `runs`: one approved run per approval digest (DD-38).
pub(super) const RUNS: TableDefinition<'_, &[u8; ID_KEY_LEN], &[u8]> =
    TableDefinition::new(Table::Runs.name());

/// Opens every table once, so a new store holds all five from its first transaction.
pub(super) fn create_all(txn: &WriteTransaction) -> Result<(), StateError> {
    txn.open_table(META)?;
    txn.open_table(BINDINGS)?;
    txn.open_table(PENDING)?;
    txn.open_table(EARMARKS)?;
    txn.open_table(RUNS)?;
    Ok(())
}

/// A table of the store, as errors name it.
#[expect(clippy::exhaustive_enums, reason = "the five tables of DD-13")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Table {
    /// `meta`.
    Meta,
    /// `bindings`.
    Bindings,
    /// `pending`.
    Pending,
    /// `earmarks`.
    Earmarks,
    /// `runs`.
    Runs,
}

impl Table {
    /// Every table, in the order of design §5.3.4.
    pub const ALL: [Self; 5] = [
        Self::Meta,
        Self::Bindings,
        Self::Pending,
        Self::Earmarks,
        Self::Runs,
    ];

    /// The table's name in the redb file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Meta => "meta",
            Self::Bindings => "bindings",
            Self::Pending => "pending",
            Self::Earmarks => "earmarks",
            Self::Runs => "runs",
        }
    }
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
