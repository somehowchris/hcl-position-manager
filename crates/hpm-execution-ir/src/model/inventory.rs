//! Inventory: what each account can spend at the pinned block, computed by `hpm-runtime` and
//! consumed by `hpm-flow` (design §4.2 "Inventory", §5.3.3).
//!
//! `free = observed − reserved − held − earmarked`, per key and with checked math. A key whose
//! claims exceed its balance is [`Free::Overcommitted`] and a key whose balance could not be
//! read is [`Free::Unavailable`], so one bad key never fails the whole inventory.
//!
//! Neither [`InventoryEntry`] nor [`Inventory`] can be deserialised, so a `free` amount is
//! always the one [`InventoryEntry::new`] computed. Keys and free amounts read back like any
//! other model value:
//!
//! ```
//! fn read_back<T: serde::de::DeserializeOwned>() {}
//! read_back::<hpm_execution_ir::model::InventoryKey>();
//! read_back::<hpm_execution_ir::model::Free>();
//! ```
//!
//! Both are `Serialize` at exactly the paths the `compile_fail` proofs on [`InventoryEntry`] and
//! [`Inventory`] name, so those proofs fail only on the missing `Deserialize`, never on a path:
//!
//! ```
//! fn write_out<T: serde::Serialize>() {}
//! write_out::<hpm_execution_ir::model::InventoryEntry>();
//! write_out::<hpm_execution_ir::model::Inventory>();
//! ```

use std::collections::{BTreeMap, btree_map};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, Chain, ExecutableId, RunId};
use serde::{Deserialize, Serialize};

use super::{Observed, serde_pairs};

/// One account's balance of one asset on one chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryKey {
    /// The chain.
    pub chain: Chain,
    /// The account.
    pub account: Address,
    /// The asset (on `chain`).
    pub asset: AssetId,
}

/// The balance of one key and the claims on it; built only by [`Self::new`].
///
/// ```compile_fail
/// fn read_back<T: serde::de::DeserializeOwned>() {}
/// read_back::<hpm_execution_ir::model::InventoryEntry>();
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryEntry {
    observed: Observed<U256>,
    reserved: U256,
    held: U256,
    earmarked: U256,
    free: Free,
}

impl InventoryEntry {
    /// An entry whose free amount is `observed − reserved − held − earmarked`.
    #[must_use]
    pub fn new(observed: Observed<U256>, reserved: U256, held: U256, earmarked: U256) -> Self {
        let free = free_amount(&observed, [reserved, held, earmarked]);
        Self {
            observed,
            reserved,
            held,
            earmarked,
            free,
        }
    }

    /// The balance read at the pinned block.
    #[must_use]
    pub const fn observed(&self) -> &Observed<U256> {
        &self.observed
    }

    /// Amount kept out by the account's reserves and its gas reserve.
    #[must_use]
    pub const fn reserved(&self) -> U256 {
        self.reserved
    }

    /// Amount held by transactions in flight, active runs and outstanding Safe transactions.
    #[must_use]
    pub const fn held(&self) -> U256 {
        self.held
    }

    /// Remaining amount of the unsettled and spendable earmarks.
    #[must_use]
    pub const fn earmarked(&self) -> U256 {
        self.earmarked
    }

    /// What is left for the plan.
    #[must_use]
    pub const fn free(&self) -> &Free {
        &self.free
    }
}

/// The free amount of `observed` after `claims`.
fn free_amount(observed: &Observed<U256>, claims: [U256; 3]) -> Free {
    let Observed::Known(balance) = *observed else {
        return Free::Unavailable;
    };
    let Some(claimed) = claims.into_iter().try_fold(U256::ZERO, U256::checked_add) else {
        return Free::Overcommitted { deficit: U256::MAX };
    };
    balance.checked_sub(claimed).map_or_else(
        || Free::Overcommitted {
            deficit: claimed.saturating_sub(balance),
        },
        Free::Available,
    )
}

/// What an inventory key leaves for the plan.
#[expect(
    clippy::exhaustive_enums,
    reason = "a free amount is available, overcommitted or unknown"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Free {
    /// `observed − reserved − held − earmarked`.
    Available(U256),
    /// The claims exceed the balance by `deficit`; a sum of claims above `U256::MAX` saturates
    /// the deficit at `U256::MAX` (design §4.2). `hpm-flow` blocks the key's intents with
    /// `E6105`.
    Overcommitted {
        /// Claims minus balance, or `U256::MAX` when the sum of the claims overflows 256 bits,
        /// even if claims minus balance would fit.
        deficit: U256,
    },
    /// The balance read is unavailable; `hpm-flow` blocks the key's intents with `E6001`.
    Unavailable,
}

/// Every account's inventory at the pinned block, one entry per key.
///
/// Built by `hpm-runtime`'s `compute_inventory` from entries [`InventoryEntry::new`] computed.
///
/// ```compile_fail
/// fn read_back<T: serde::de::DeserializeOwned>() {}
/// read_back::<hpm_execution_ir::model::Inventory>();
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Inventory {
    #[serde(serialize_with = "serde_pairs::serialize")]
    entries: BTreeMap<InventoryKey, InventoryEntry>,
}

impl Inventory {
    /// The entry of `key`, if the inventory has one.
    #[must_use]
    pub fn get(&self, key: &InventoryKey) -> Option<&InventoryEntry> {
        self.entries.get(key)
    }

    /// Entries in key order.
    pub fn iter(&self) -> btree_map::Iter<'_, InventoryKey, InventoryEntry> {
        self.entries.iter()
    }

    /// Number of keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the inventory has no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<'a> IntoIterator for &'a Inventory {
    type Item = (&'a InventoryKey, &'a InventoryEntry);
    type IntoIter = btree_map::Iter<'a, InventoryKey, InventoryEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// Every entry was computed by [`InventoryEntry::new`], so any map of entries is an inventory.
impl From<BTreeMap<InventoryKey, InventoryEntry>> for Inventory {
    fn from(entries: BTreeMap<InventoryKey, InventoryEntry>) -> Self {
        Self { entries }
    }
}

/// An amount of a key held back from free inventory until its cause resolves.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed hold causes (design §5.3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InventoryHold {
    /// A broadcast transaction not yet included at or below the observed block.
    InFlight {
        /// Its executable.
        executable: ExecutableId,
        /// The key it spends from.
        key: InventoryKey,
        /// The amount it may spend.
        amount: U256,
        /// The block it was broadcast at.
        broadcast_block: u64,
    },
    /// The spend ceiling of an active run's executable that has no pending record yet.
    ActiveRun {
        /// The run.
        run: RunId,
        /// The key it spends from.
        key: InventoryKey,
        /// The amount it may spend.
        amount: U256,
    },
    /// A Safe transaction signed or exported but not executed.
    OutstandingSafeTx {
        /// Its EIP-712 hash.
        safe_tx_hash: B256,
        /// The key it spends from.
        key: InventoryKey,
        /// The amount it may spend.
        amount: U256,
    },
}

/// Amounts kept out of free inventory: the gas reserve and the accounts' declared reserves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservePolicy {
    /// Reserved amount per key.
    #[serde(with = "serde_pairs")]
    pub reserves: BTreeMap<InventoryKey, U256>,
}

// The unit tests are in `state.rs` (`tests::inventory`), where task 13.4's Verify filter
// (`test(model::state)`) selects them.
