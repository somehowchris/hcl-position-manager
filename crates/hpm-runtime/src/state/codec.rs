//! Key encodings and value rows of `state.redb` (design §5.3.4).
//!
//! Keys are fixed-width big-endian prefixes, so redb's byte order is the order the design asks
//! for: bindings by numeric chain id, holder and address text (which is `ResourceAddress`'s
//! order, design §4.1), earmarks in `EarmarkKey` order (numeric chain id, then transaction hash,
//! log index, leg and part), and pending records and runs by their 32-byte ids.
//!
//! Values are `serde_json` with a top-level `schema_version`. A value is decoded strictly, and
//! its version checked; one that does not decode is probed for its version, so a record of
//! another version is refused as `E8105` with the version it carries rather than as corrupt. Two
//! rows wrap their model record with what the store needs and the model does not keep (design
//! errata in the PR notes):
//!
//! - a pending row keeps the record's *trail*: the last transaction hash, account nonce and
//!   inclusion block hash it was seen with, and the export it was handed out as, because
//!   `Included` drops the nonce and `Settled` drops all three, while §8.2's two reorg rows
//!   return the record to `Broadcast { tx_hash, nonce }` (or, for a Safe transaction exported
//!   without an account nonce, to its `Exported` state); it also keeps the binding a settled
//!   destroy removed, so a reorg of the destroy can restore it;
//! - an earmark row keeps the earmark's holder, because `EarmarkRecord` has none, yet a
//!   snapshot is per holder and an inventory key names the account; a re-split child also keeps
//!   the key of the earmark it was re-split from, so conservation is checked across the split.

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, EarmarkKey, ExecutableId, ResourceAddress, RunId};
use hpm_execution_ir::model::{
    BindingRecord, EarmarkRecord, ExportNonce, PendingRecord, PendingState, RECORD_SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{StateError, StoreItem, Table};

/// Length of a pending or run key: the 32-byte id.
pub const ID_KEY_LEN: usize = B256::len_bytes();

/// Length of the chain prefix that every chain-scoped key starts with: a `u64` chain id.
pub const CHAIN_PREFIX_LEN: usize = size_of::<u64>();

/// Length of the chain-and-holder prefix of a binding key.
pub const BINDING_PREFIX_LEN: usize = CHAIN_PREFIX_LEN + Address::len_bytes();

/// Length of an earmark key: chain, transaction hash, `u32` log index, `u16` leg and `u16` part.
pub const EARMARK_KEY_LEN: usize =
    CHAIN_PREFIX_LEN + B256::len_bytes() + size_of::<u32>() + size_of::<u16>() + size_of::<u16>();

/// The `meta` key of the store's schema version.
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

/// The schema version of the store file; equal to the records' version.
pub const STORE_SCHEMA_VERSION: u16 = RECORD_SCHEMA_VERSION;

/// Copies `bytes` into a fixed-width key; `bytes` yields exactly `N` bytes at every call site,
/// which the key-layout tests pin.
fn fixed<const N: usize>(bytes: impl Iterator<Item = u8>) -> [u8; N] {
    let mut key = [0_u8; N];
    key.iter_mut()
        .zip(bytes)
        .for_each(|(slot, byte)| *slot = byte);
    key
}

/// `chain_id u64 BE`.
#[must_use]
pub const fn chain_prefix(chain: Chain) -> [u8; CHAIN_PREFIX_LEN] {
    chain.chain_id().0.to_be_bytes()
}

/// `chain_id u64 BE ‖ holder[20]`: every binding of one holder on one chain starts with it.
#[must_use]
pub fn binding_prefix(chain: Chain, holder: Address) -> [u8; BINDING_PREFIX_LEN] {
    fixed(chain_prefix(chain).into_iter().chain(holder.0.0))
}

/// `chain_id u64 BE ‖ holder[20] ‖ address utf-8` (DD-40: no workspace in the key).
#[must_use]
pub fn binding_key(chain: Chain, holder: Address, address: &ResourceAddress) -> Vec<u8> {
    let mut key = binding_prefix(chain, holder).to_vec();
    key.extend_from_slice(address.to_string().as_bytes());
    key
}

/// `chain_id u64 BE ‖ tx_hash[32] ‖ log_index u32 BE ‖ leg u16 BE ‖ part u16 BE`.
#[must_use]
pub fn earmark_key(key: &EarmarkKey) -> [u8; EARMARK_KEY_LEN] {
    fixed(
        chain_prefix(key.chain)
            .into_iter()
            .chain(key.tx_hash.0)
            .chain(key.log_index.to_be_bytes())
            .chain(key.leg.to_be_bytes())
            .chain(key.part.to_be_bytes()),
    )
}

/// The first and last earmark key of `chain`.
#[must_use]
pub fn earmark_chain_bounds(chain: Chain) -> ([u8; EARMARK_KEY_LEN], [u8; EARMARK_KEY_LEN]) {
    let filler = |byte: u8| {
        chain_prefix(chain)
            .into_iter()
            .chain(core::iter::repeat(byte))
    };
    (fixed(filler(0x00)), fixed(filler(0xff)))
}

/// `executable_id[32]`.
#[must_use]
pub const fn pending_key(executable: &ExecutableId) -> [u8; ID_KEY_LEN] {
    executable.0.0
}

/// `run_id[32]`: the approval digest (DD-38).
#[must_use]
pub const fn run_key(run: &RunId) -> [u8; ID_KEY_LEN] {
    run.0.0
}

/// `workspace:<name>`.
#[must_use]
pub fn workspace_key(name: &str) -> String {
    format!("workspace:{name}")
}

/// `final:<chain_id>`: the highest block of the chain that [`StateStore::mark_final`] was told
/// is at or below its `safe` head.
///
/// [`StateStore::mark_final`]: super::StateStore::mark_final
#[must_use]
pub fn final_key(chain: Chain) -> String {
    format!("final:{}", chain.chain_id().0)
}

/// A pending record and its trail; written from a borrowed record, read into an owned one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingRow<R = PendingRecord> {
    /// [`STORE_SCHEMA_VERSION`].
    pub(super) schema_version: u16,
    /// The record.
    pub(super) record: R,
    /// What earlier states said that the current one may not.
    pub(super) trail: Trail,
    /// The binding a settled destroy removed; written back if the destroy's block is reorganised.
    pub(super) destroyed: Option<BindingRecord>,
}

impl<'a> PendingRow<&'a PendingRecord> {
    /// A new row for `record`, its trail started from its state.
    pub(super) fn new(record: &'a PendingRecord) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            record,
            trail: Trail::default().follow(&record.state),
            destroyed: None,
        }
    }
}

/// The last transaction hash, account nonce and inclusion block hash a pending record was seen
/// with, and the export it was handed out as.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Trail {
    /// Hash of the transaction last signed, sent or included.
    pub(super) tx_hash: Option<B256>,
    /// The account nonce it was exported or sent at.
    pub(super) nonce: Option<u64>,
    /// The block it is included or settled in; cleared when it returns to `Broadcast` or
    /// `Exported`.
    pub(super) block_hash: Option<B256>,
    /// The `Exported` state it was handed out in, if it was exported.
    pub(super) export: Option<Export>,
}

/// The nonce and block an executable was exported at (`PendingState::Exported`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Export {
    /// The account or Safe nonce.
    pub(super) nonce: ExportNonce,
    /// The block it was exported at.
    pub(super) at_block: u64,
}

impl Export {
    /// The `Exported` state of this export.
    pub(super) const fn state(self) -> PendingState {
        PendingState::Exported {
            nonce: self.nonce,
            exported_at_block: self.at_block,
        }
    }
}

impl Trail {
    /// The trail after the record enters `state`.
    pub(super) const fn follow(self, state: &PendingState) -> Self {
        match *state {
            PendingState::Written {
                signed_tx_hash: Some(tx_hash),
            } => Self {
                tx_hash: Some(tx_hash),
                ..self
            },
            PendingState::Exported {
                nonce,
                exported_at_block,
            } => Self {
                nonce: match nonce {
                    ExportNonce::Eoa(nonce) => Some(nonce),
                    ExportNonce::Safe(_) => self.nonce,
                },
                block_hash: None,
                export: Some(Export {
                    nonce,
                    at_block: exported_at_block,
                }),
                ..self
            },
            PendingState::Broadcast { tx_hash, nonce } => Self {
                tx_hash: Some(tx_hash),
                nonce: Some(nonce),
                block_hash: None,
                ..self
            },
            PendingState::Included {
                tx_hash,
                block_hash,
                ..
            } => Self {
                tx_hash: Some(tx_hash),
                block_hash: Some(block_hash),
                ..self
            },
            PendingState::Written { .. }
            | PendingState::Settled { .. }
            | PendingState::Reverted { .. }
            | PendingState::Dropped { .. }
            | PendingState::Abandoned => self,
        }
    }
}

/// An earmark, its holder and the earmark it was re-split from; written from a borrowed or an
/// owned record, read into an owned one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EarmarkRow<R = EarmarkRecord> {
    /// [`STORE_SCHEMA_VERSION`].
    pub(super) schema_version: u16,
    /// The account the proceed was paid to.
    pub(super) holder: Address,
    /// The earmark a `ResplitEarmarks` split this one from; `None` for a receipt's earmark.
    pub(super) resplit_from: Option<EarmarkKey>,
    /// The earmark.
    pub(super) record: R,
}

impl<R> EarmarkRow<R> {
    /// A row for `record` of `holder`, re-split from `resplit_from` if any.
    pub(super) const fn new(holder: Address, resplit_from: Option<EarmarkKey>, record: R) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            holder,
            resplit_from,
            record,
        }
    }
}

/// The `meta` value of a workspace that wrote a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkspaceEntry {
    /// [`STORE_SCHEMA_VERSION`].
    pub(super) schema_version: u16,
}

impl WorkspaceEntry {
    /// The entry of this version.
    pub(super) const CURRENT: Self = Self {
        schema_version: STORE_SCHEMA_VERSION,
    };
}

/// The `meta` value under [`final_key`]: every record of the chain at or below `block` is final
/// and no longer re-verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FinalEntry {
    /// [`STORE_SCHEMA_VERSION`].
    pub(super) schema_version: u16,
    /// The highest final block.
    pub(super) block: u64,
}

/// Only the version of a value; every other field is ignored.
#[derive(Deserialize)]
struct VersionProbe {
    schema_version: u16,
}

/// Encodes a value of `table`.
pub(super) fn encode<T: Serialize>(table: Table, value: &T) -> Result<Vec<u8>, StateError> {
    serde_json::to_vec(value).map_err(|source| StateError::Encode { table, source })
}

/// Decodes a value of `table` strictly. A value that does not decode but carries another
/// schema version is refused as that version (`E8105`); any other failure is corruption. The
/// caller checks the version of a value that does decode.
pub(super) fn decode<T: DeserializeOwned>(table: Table, bytes: &[u8]) -> Result<T, StateError> {
    serde_json::from_slice(bytes).map_err(|source| {
        serde_json::from_slice::<VersionProbe>(bytes)
            .ok()
            .and_then(|probe| check_version(StoreItem::Record(table), probe.schema_version).err())
            .unwrap_or(StateError::Corrupt { table, source })
    })
}

/// Refuses `found` unless it is [`STORE_SCHEMA_VERSION`] (`E8105`).
pub(super) const fn check_version(item: StoreItem, found: u16) -> Result<(), StateError> {
    if found == STORE_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(StateError::VersionMismatch {
            item,
            found,
            expected: STORE_SCHEMA_VERSION,
        })
    }
}
