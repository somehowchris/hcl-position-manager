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
use super::codec::{
    ACTIVE_RUN_KEY_LEN, CHAIN_PREFIX_LEN, EARMARK_KEY_LEN, HOLDER_EARMARK_KEY_LEN,
    HOLDER_ID_KEY_LEN, ID_KEY_LEN, LANDED_PENDING_KEY_LEN, RESERVED_EARMARK_KEY_LEN,
};

/// Length of a landed-pending by-block index key: `chain_id[8] ‖ block[8] ‖ block_hash[32] ‖ exec_id[32]`.
pub(super) const LANDED_PENDING_BLOCK_KEY_LEN: usize =
    CHAIN_PREFIX_LEN + size_of::<u64>() + 32 + ID_KEY_LEN;

/// Length of an earmark block/spend-tx index key: `chain_id[8] ‖ hash[32] ‖ earmark_key[48]`.
pub(super) const EARMARK_BLOCK_KEY_LEN: usize = CHAIN_PREFIX_LEN + 32 + EARMARK_KEY_LEN;

/// Length of an active-earmark by-block index key: `chain_id[8] ‖ block[8] ‖ block_hash[32] ‖ earmark_key[48]`.
pub(super) const ACTIVE_EARMARK_BLOCK_KEY_LEN: usize =
    CHAIN_PREFIX_LEN + size_of::<u64>() + 32 + EARMARK_KEY_LEN;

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

/// Secondary index: currently open runs (`holder[20] ‖ run_id[32] -> ()`).
pub(super) const IDX_ACTIVE_RUNS: TableDefinition<'_, &[u8; ACTIVE_RUN_KEY_LEN], ()> =
    TableDefinition::new("idx_active_runs");

/// Secondary index: runs by `(chain, holder)` (`chain[8] ‖ holder[20] ‖ run_id[32] -> ()`).
pub(super) const IDX_HOLDER_RUNS: TableDefinition<'_, &[u8; HOLDER_ID_KEY_LEN], ()> =
    TableDefinition::new("idx_holder_runs");

/// Secondary index: pending records by `(chain, holder)` (`chain[8] ‖ holder[20] ‖ exec_id[32] -> ()`).
pub(super) const IDX_HOLDER_PENDING: TableDefinition<'_, &[u8; HOLDER_ID_KEY_LEN], ()> =
    TableDefinition::new("idx_holder_pending");

/// Secondary index: in-flight pending records by `(chain, holder)` with owning `run_id[32]` value.
pub(super) const IDX_INFLIGHT_PENDING: TableDefinition<
    '_,
    &[u8; HOLDER_ID_KEY_LEN],
    &[u8; ID_KEY_LEN],
> = TableDefinition::new("idx_inflight_pending");

/// Secondary index: included/settled pending records by `(chain, block_hash)` with `block_number`.
pub(super) const IDX_LANDED_PENDING: TableDefinition<'_, &[u8; LANDED_PENDING_KEY_LEN], u64> =
    TableDefinition::new("idx_landed_pending");

/// Secondary index: earmarks by `(chain, holder)` (`chain[8] ‖ holder[20] ‖ earmark_key[48] -> ()`).
pub(super) const IDX_HOLDER_EARMARKS: TableDefinition<'_, &[u8; HOLDER_EARMARK_KEY_LEN], ()> =
    TableDefinition::new("idx_holder_earmarks");

/// Secondary index: non-exhausted earmarks by `(chain, holder)`.
pub(super) const IDX_ACTIVE_EARMARKS: TableDefinition<'_, &[u8; HOLDER_EARMARK_KEY_LEN], ()> =
    TableDefinition::new("idx_active_earmarks");

/// Secondary index: reserved earmarks by owning run (`run_id[32] ‖ earmark_key[48] -> ()`).
pub(super) const IDX_RESERVED_EARMARKS: TableDefinition<'_, &[u8; RESERVED_EARMARK_KEY_LEN], ()> =
    TableDefinition::new("idx_reserved_earmarks");

/// Secondary index: non-final (`Finality::Settled`) bindings by `(chain, block_hash, binding_key)` -> `block`.
pub(super) const IDX_UNSETTLED_BINDINGS: TableDefinition<'_, &[u8], u64> =
    TableDefinition::new("idx_unsettled_bindings");

/// Secondary index: landed pending records ordered by `(chain, block, block_hash, exec_id) -> ()`.
pub(super) const IDX_LANDED_PENDING_BY_BLOCK: TableDefinition<
    '_,
    &[u8; LANDED_PENDING_BLOCK_KEY_LEN],
    (),
> = TableDefinition::new("idx_landed_pending_by_block");

/// Secondary index: earmarks created in `(chain, block_hash, earmark_key) -> ()`.
pub(super) const IDX_EARMARKS_BY_BLOCK: TableDefinition<'_, &[u8; EARMARK_BLOCK_KEY_LEN], ()> =
    TableDefinition::new("idx_earmarks_by_block");

/// Secondary index: earmarks spent by `(chain, spend_tx_hash, earmark_key) -> ()`.
pub(super) const IDX_EARMARKS_BY_SPEND_TX: TableDefinition<'_, &[u8; EARMARK_BLOCK_KEY_LEN], ()> =
    TableDefinition::new("idx_earmarks_by_spend_tx");

/// Secondary index: non-exhausted earmarks ordered by `(chain, block, block_hash, earmark_key) -> ()`.
pub(super) const IDX_ACTIVE_EARMARK_BLOCKS: TableDefinition<
    '_,
    &[u8; ACTIVE_EARMARK_BLOCK_KEY_LEN],
    (),
> = TableDefinition::new("idx_active_earmark_blocks");

/// Opens every primary and secondary-index table once, so a new store holds them all from its
/// first transaction.
pub(super) fn create_all(txn: &WriteTransaction) -> Result<(), StateError> {
    txn.open_table(META)?;
    txn.open_table(BINDINGS)?;
    txn.open_table(PENDING)?;
    txn.open_table(EARMARKS)?;
    txn.open_table(RUNS)?;
    txn.open_table(IDX_ACTIVE_RUNS)?;
    txn.open_table(IDX_HOLDER_RUNS)?;
    txn.open_table(IDX_HOLDER_PENDING)?;
    txn.open_table(IDX_INFLIGHT_PENDING)?;
    txn.open_table(IDX_LANDED_PENDING)?;
    txn.open_table(IDX_HOLDER_EARMARKS)?;
    txn.open_table(IDX_ACTIVE_EARMARKS)?;
    txn.open_table(IDX_RESERVED_EARMARKS)?;
    txn.open_table(IDX_UNSETTLED_BINDINGS)?;
    txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
    txn.open_table(IDX_EARMARKS_BY_BLOCK)?;
    txn.open_table(IDX_EARMARKS_BY_SPEND_TX)?;
    txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?;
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

    /// Names of the derived secondary-index tables maintained atomically alongside [`Self::ALL`].
    pub const INDEX_NAMES: [&'static str; 13] = [
        "idx_active_runs",
        "idx_holder_runs",
        "idx_holder_pending",
        "idx_inflight_pending",
        "idx_landed_pending",
        "idx_holder_earmarks",
        "idx_active_earmarks",
        "idx_reserved_earmarks",
        "idx_unsettled_bindings",
        "idx_landed_pending_by_block",
        "idx_earmarks_by_block",
        "idx_earmarks_by_spend_tx",
        "idx_active_earmark_blocks",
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
