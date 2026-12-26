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

/// Length of an active-run index key: `holder[20] ‖ run_id[32]`.
pub(super) const ACTIVE_RUN_KEY_LEN: usize = Address::len_bytes() + ID_KEY_LEN;

/// Length of a holder-scoped id index key: `chain_id[8] ‖ holder[20] ‖ id[32]`.
pub(super) const HOLDER_ID_KEY_LEN: usize = BINDING_PREFIX_LEN + ID_KEY_LEN;

/// Length of a landed-pending index key: `chain_id[8] ‖ block_hash[32] ‖ executable_id[32]`.
pub(super) const LANDED_PENDING_KEY_LEN: usize = CHAIN_PREFIX_LEN + B256::len_bytes() + ID_KEY_LEN;

/// Length of a holder-scoped earmark index key: `chain_id[8] ‖ holder[20] ‖ earmark_key[48]`.
pub(super) const HOLDER_EARMARK_KEY_LEN: usize = BINDING_PREFIX_LEN + EARMARK_KEY_LEN;

/// Length of a reserved-earmark index key: `run_id[32] ‖ earmark_key[48]`.
pub(super) const RESERVED_EARMARK_KEY_LEN: usize = ID_KEY_LEN + EARMARK_KEY_LEN;

/// The `meta` key of the store's schema version.
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

/// The `meta` key recording the schema version of the derived secondary indexes.
pub(super) const INDEX_VERSION_KEY: &str = "index_version";

/// The schema version of the store file; equal to the records' version.
pub const STORE_SCHEMA_VERSION: u16 = RECORD_SCHEMA_VERSION;

/// Current schema version of the store's derived secondary index tables.
pub(super) const INDEX_SCHEMA_VERSION: u16 = 1;

/// Text prefix shared by every [`ResourceAddress`] display representation (`position.`).
const RESOURCE_ADDRESS_PREFIX: &[u8] = b"position.";

/// Copies `parts` sequentially into a fixed-width `[u8; N]` key initialized with `fill`.
///
/// Call sites pass slices whose combined length is `<= N` (exact length `N` for keys, or a
/// prefix with `fill` = `0x00`/`0xff` for inclusive range bounds), which the key-layout tests pin.
fn copy_parts<const N: usize>(fill: u8, parts: &[&[u8]]) -> [u8; N] {
    let mut key = [fill; N];
    let mut offset: usize = 0;
    for part in parts {
        let Some(end) = offset.checked_add(part.len()) else {
            break;
        };
        let Some(slot) = key.get_mut(offset..end) else {
            break;
        };
        slot.copy_from_slice(part);
        offset = end;
    }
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
    copy_parts(0, &[&chain_prefix(chain), holder.as_slice()])
}

/// `chain_id u64 BE ‖ holder[20] ‖ address utf-8` (DD-40: no workspace in the key).
#[must_use]
pub fn binding_key(chain: Chain, holder: Address, address: &ResourceAddress) -> Vec<u8> {
    let name = address.name().as_bytes();
    let key_bytes = address.key().map(str::as_bytes);
    // Matches `ResourceAddress::fmt` byte-for-byte: `position.<name>` or
    // `position.<name>["<key>"]` (validated at `ResourceAddress::new` with zero escaping).
    let key_extra = key_bytes.map_or(0, |k| k.len().saturating_add(4));
    let total = BINDING_PREFIX_LEN
        .saturating_add(RESOURCE_ADDRESS_PREFIX.len())
        .saturating_add(name.len())
        .saturating_add(key_extra);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&chain_prefix(chain));
    out.extend_from_slice(holder.as_slice());
    out.extend_from_slice(RESOURCE_ADDRESS_PREFIX);
    out.extend_from_slice(name);
    if let Some(k) = key_bytes {
        out.extend_from_slice(b"[\"");
        out.extend_from_slice(k);
        out.extend_from_slice(b"\"]");
    }
    out
}

/// `chain_id u64 BE ‖ tx_hash[32] ‖ log_index u32 BE ‖ leg u16 BE ‖ part u16 BE`.
#[must_use]
pub fn earmark_key(key: &EarmarkKey) -> [u8; EARMARK_KEY_LEN] {
    copy_parts(
        0,
        &[
            &chain_prefix(key.chain),
            key.tx_hash.as_slice(),
            &key.log_index.to_be_bytes(),
            &key.leg.to_be_bytes(),
            &key.part.to_be_bytes(),
        ],
    )
}

/// The first and last earmark key of `chain`.
#[must_use]
pub fn earmark_chain_bounds(chain: Chain) -> ([u8; EARMARK_KEY_LEN], [u8; EARMARK_KEY_LEN]) {
    let prefix = chain_prefix(chain);
    (copy_parts(0x00, &[&prefix]), copy_parts(0xff, &[&prefix]))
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

/// `holder[20] ‖ run_id[32]`.
pub(super) fn active_run_key(holder: Address, run: RunId) -> [u8; ACTIVE_RUN_KEY_LEN] {
    copy_parts(0, &[holder.as_slice(), run.0.as_slice()])
}

/// Inclusive range bounds of all open runs of `holder`.
pub(super) fn active_run_holder_bounds(
    holder: Address,
) -> ([u8; ACTIVE_RUN_KEY_LEN], [u8; ACTIVE_RUN_KEY_LEN]) {
    (
        copy_parts(0x00, &[holder.as_slice()]),
        copy_parts(0xff, &[holder.as_slice()]),
    )
}

/// Extracts `RunId` from an active-run index key.
pub(super) fn active_run_id_from_key(key: &[u8; ACTIVE_RUN_KEY_LEN]) -> Option<RunId> {
    let raw: [u8; ID_KEY_LEN] = key.get(Address::len_bytes()..)?.try_into().ok()?;
    Some(RunId(B256::from(raw)))
}

/// `chain_id[8] ‖ holder[20] ‖ id[32]`.
pub(super) fn holder_id_key(
    chain: Chain,
    holder: Address,
    id: [u8; ID_KEY_LEN],
) -> [u8; HOLDER_ID_KEY_LEN] {
    copy_parts(0, &[&chain_prefix(chain), holder.as_slice(), &id])
}

/// Inclusive range bounds of all records of `(chain, holder)` in a holder-id index.
pub(super) fn holder_id_bounds(
    chain: Chain,
    holder: Address,
) -> ([u8; HOLDER_ID_KEY_LEN], [u8; HOLDER_ID_KEY_LEN]) {
    let prefix = binding_prefix(chain, holder);
    (copy_parts(0x00, &[&prefix]), copy_parts(0xff, &[&prefix]))
}

/// Extracts the 32-byte primary key from a holder-id index key.
pub(super) fn id_from_holder_id_key(key: &[u8; HOLDER_ID_KEY_LEN]) -> Option<[u8; ID_KEY_LEN]> {
    key.get(BINDING_PREFIX_LEN..)?.try_into().ok()
}

/// `chain_id[8] ‖ block_hash[32] ‖ executable_id[32]`.
pub(super) fn landed_pending_key(
    chain: Chain,
    block_hash: B256,
    executable: ExecutableId,
) -> [u8; LANDED_PENDING_KEY_LEN] {
    copy_parts(
        0,
        &[
            &chain_prefix(chain),
            block_hash.as_slice(),
            executable.0.as_slice(),
        ],
    )
}

/// Inclusive range bounds of all pending records landed in `(chain, block_hash)`.
pub(super) fn landed_pending_block_bounds(
    chain: Chain,
    block_hash: B256,
) -> ([u8; LANDED_PENDING_KEY_LEN], [u8; LANDED_PENDING_KEY_LEN]) {
    let prefix = chain_prefix(chain);
    (
        copy_parts(0x00, &[&prefix, block_hash.as_slice()]),
        copy_parts(0xff, &[&prefix, block_hash.as_slice()]),
    )
}

/// Parses `(chain, block_hash, executable_key)` from a landed-pending index key.
pub(super) fn parse_landed_pending_key(
    key: &[u8; LANDED_PENDING_KEY_LEN],
) -> Option<(Chain, B256, [u8; ID_KEY_LEN])> {
    let chain_raw: [u8; CHAIN_PREFIX_LEN] = key.get(..CHAIN_PREFIX_LEN)?.try_into().ok()?;
    let chain = Chain::from_chain_id(u64::from_be_bytes(chain_raw)).ok()?;
    let hash_end = CHAIN_PREFIX_LEN.saturating_add(B256::len_bytes());
    let hash_raw: [u8; B256::len_bytes()] = key.get(CHAIN_PREFIX_LEN..hash_end)?.try_into().ok()?;
    let exec_raw: [u8; ID_KEY_LEN] = key.get(hash_end..)?.try_into().ok()?;
    Some((chain, B256::from(hash_raw), exec_raw))
}

/// `chain_id[8] ‖ holder[20] ‖ earmark_key[48]`.
pub(super) fn holder_earmark_key(
    holder: Address,
    key: &EarmarkKey,
) -> [u8; HOLDER_EARMARK_KEY_LEN] {
    let prefix = binding_prefix(key.chain, holder);
    let earmark = earmark_key(key);
    copy_parts(0, &[&prefix, &earmark])
}

/// Inclusive range bounds of all earmarks of `(chain, holder)`.
pub(super) fn holder_earmark_bounds(
    chain: Chain,
    holder: Address,
) -> ([u8; HOLDER_EARMARK_KEY_LEN], [u8; HOLDER_EARMARK_KEY_LEN]) {
    let prefix = binding_prefix(chain, holder);
    (copy_parts(0x00, &[&prefix]), copy_parts(0xff, &[&prefix]))
}

/// Extracts the 48-byte primary earmark key from a holder-earmark index key.
pub(super) fn earmark_key_from_holder_index(
    key: &[u8; HOLDER_EARMARK_KEY_LEN],
) -> Option<[u8; EARMARK_KEY_LEN]> {
    key.get(BINDING_PREFIX_LEN..)?.try_into().ok()
}

/// `run_id[32] ‖ earmark_key[48]`.
pub(super) fn reserved_earmark_key(run: RunId, key: &EarmarkKey) -> [u8; RESERVED_EARMARK_KEY_LEN] {
    let earmark = earmark_key(key);
    copy_parts(0, &[run.0.as_slice(), &earmark])
}

/// Inclusive range bounds of all earmarks reserved by `run`.
pub(super) fn reserved_earmark_bounds(
    run: RunId,
) -> (
    [u8; RESERVED_EARMARK_KEY_LEN],
    [u8; RESERVED_EARMARK_KEY_LEN],
) {
    (
        copy_parts(0x00, &[run.0.as_slice()]),
        copy_parts(0xff, &[run.0.as_slice()]),
    )
}

/// Extracts the 48-byte primary earmark key from a reserved-earmark index key.
pub(super) fn earmark_key_from_reserved_index(
    key: &[u8; RESERVED_EARMARK_KEY_LEN],
) -> Option<[u8; EARMARK_KEY_LEN]> {
    key.get(ID_KEY_LEN..)?.try_into().ok()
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

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use hpm_domain::MAX_INSTANCE_KEY_LEN;

    use super::*;

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");

    #[test]
    fn binding_key_matches_display_formatting_and_allocates_exact_capacity() {
        let max_key = "a".repeat(MAX_INSTANCE_KEY_LEN);
        let valid_cases = [
            ("a", None),
            ("_vault_0", None),
            ("AaveV3_WETH_USDC", None),
            ("pool", Some("0")),
            ("pool", Some("weth-usdc_01")),
            ("pool", Some("A-Z_0-9")),
            ("vault_max", Some(max_key.as_str())),
        ];

        for chain in [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::Optimism,
            Chain::ArbitrumOne,
        ] {
            for (name, key) in valid_cases {
                let addr = ResourceAddress::new(name, key).expect("valid ResourceAddress");
                let encoded = binding_key(chain, HOLDER, &addr);

                let mut expected = Vec::new();
                expected.extend_from_slice(&chain.chain_id().0.to_be_bytes());
                expected.extend_from_slice(HOLDER.as_slice());
                expected.extend_from_slice(format!("{addr}").as_bytes());

                assert_eq!(encoded, expected, "parity mismatch for {addr} on {chain:?}");
                assert_eq!(
                    encoded.len(),
                    encoded.capacity(),
                    "single exact allocation expected for {addr}"
                );
            }
        }

        // Confirm `ResourceAddress::new` refuses empty, special-character, and Unicode keys,
        // proving `ResourceAddress::fmt` never escapes or diverges from raw key bytes.
        for rejected_key in ["", "a\"b", "a\\b", "a/b", "a]b", "a b", "café", "🦀"] {
            assert!(
                ResourceAddress::new("pool", Some(rejected_key)).is_err(),
                "expected invalid ResourceAddress key to be rejected: {rejected_key:?}"
            );
        }
    }

    #[test]
    fn primary_and_active_run_key_encoders_match_byte_layout() {
        let chain = Chain::Base;
        let run = RunId(B256::repeat_byte(0xab));
        let earmark = EarmarkKey {
            chain,
            tx_hash: B256::repeat_byte(0x34),
            log_index: 0x0102_0304,
            leg: 0x0506,
            part: 0x0708,
        };

        let prefix = binding_prefix(chain, HOLDER);
        assert_eq!(
            prefix.as_slice(),
            [
                chain.chain_id().0.to_be_bytes().as_slice(),
                HOLDER.as_slice()
            ]
            .concat()
            .as_slice()
        );

        let ek = earmark_key(&earmark);
        let ek_expected = [
            chain.chain_id().0.to_be_bytes().as_slice(),
            earmark.tx_hash.as_slice(),
            &earmark.log_index.to_be_bytes(),
            &earmark.leg.to_be_bytes(),
            &earmark.part.to_be_bytes(),
        ]
        .concat();
        assert_eq!(ek.as_slice(), ek_expected.as_slice());

        let (ek_lo, ek_hi) = earmark_chain_bounds(chain);
        assert_eq!(
            ek_lo.get(..CHAIN_PREFIX_LEN),
            Some(chain_prefix(chain).as_slice())
        );
        assert_eq!(
            ek_lo.get(CHAIN_PREFIX_LEN..),
            Some([0x00_u8; EARMARK_KEY_LEN - CHAIN_PREFIX_LEN].as_slice())
        );
        assert_eq!(
            ek_hi.get(..CHAIN_PREFIX_LEN),
            Some(chain_prefix(chain).as_slice())
        );
        assert_eq!(
            ek_hi.get(CHAIN_PREFIX_LEN..),
            Some([0xff_u8; EARMARK_KEY_LEN - CHAIN_PREFIX_LEN].as_slice())
        );
        assert!(ek_lo <= ek && ek <= ek_hi);

        let ark = active_run_key(HOLDER, run);
        assert_eq!(
            ark.as_slice(),
            [HOLDER.as_slice(), run.0.as_slice()].concat().as_slice()
        );
        assert_eq!(active_run_id_from_key(&ark), Some(run));
        let (ark_lo, ark_hi) = active_run_holder_bounds(HOLDER);
        assert!(ark_lo <= ark && ark <= ark_hi);
        assert_eq!(
            ark_lo.get(Address::len_bytes()..),
            Some([0x00_u8; ID_KEY_LEN].as_slice())
        );
        assert_eq!(
            ark_hi.get(Address::len_bytes()..),
            Some([0xff_u8; ID_KEY_LEN].as_slice())
        );
    }

    #[test]
    fn secondary_index_key_and_bound_encoders_match_byte_layout() {
        let chain = Chain::Base;
        let run = RunId(B256::repeat_byte(0xab));
        let exec = ExecutableId(B256::repeat_byte(0xcd));
        let block_hash = B256::repeat_byte(0xef);
        let earmark = EarmarkKey {
            chain,
            tx_hash: B256::repeat_byte(0x34),
            log_index: 0x0102_0304,
            leg: 0x0506,
            part: 0x0708,
        };
        let prefix = binding_prefix(chain, HOLDER);
        let ek = earmark_key(&earmark);

        let hik = holder_id_key(chain, HOLDER, exec.0.0);
        assert_eq!(
            hik.as_slice(),
            [prefix.as_slice(), exec.0.as_slice()].concat().as_slice()
        );
        assert_eq!(id_from_holder_id_key(&hik), Some(exec.0.0));
        let (hik_lo, hik_hi) = holder_id_bounds(chain, HOLDER);
        assert!(hik_lo <= hik && hik <= hik_hi);
        assert_eq!(
            hik_lo.get(BINDING_PREFIX_LEN..),
            Some([0x00_u8; ID_KEY_LEN].as_slice())
        );
        assert_eq!(
            hik_hi.get(BINDING_PREFIX_LEN..),
            Some([0xff_u8; ID_KEY_LEN].as_slice())
        );

        let lpk = landed_pending_key(chain, block_hash, exec);
        assert_eq!(
            lpk.as_slice(),
            [
                chain_prefix(chain).as_slice(),
                block_hash.as_slice(),
                exec.0.as_slice()
            ]
            .concat()
            .as_slice()
        );
        assert_eq!(
            parse_landed_pending_key(&lpk),
            Some((chain, block_hash, exec.0.0))
        );
        let (lpk_lo, lpk_hi) = landed_pending_block_bounds(chain, block_hash);
        assert!(lpk_lo <= lpk && lpk <= lpk_hi);
        assert_eq!(
            lpk_lo.get(CHAIN_PREFIX_LEN + B256::len_bytes()..),
            Some([0x00_u8; ID_KEY_LEN].as_slice())
        );
        assert_eq!(
            lpk_hi.get(CHAIN_PREFIX_LEN + B256::len_bytes()..),
            Some([0xff_u8; ID_KEY_LEN].as_slice())
        );

        let hek = holder_earmark_key(HOLDER, &earmark);
        assert_eq!(
            hek.as_slice(),
            [prefix.as_slice(), ek.as_slice()].concat().as_slice()
        );
        assert_eq!(earmark_key_from_holder_index(&hek), Some(ek));
        let (holder_earmark_lo, holder_earmark_hi) = holder_earmark_bounds(chain, HOLDER);
        assert!(holder_earmark_lo <= hek && hek <= holder_earmark_hi);
        assert_eq!(
            holder_earmark_lo.get(BINDING_PREFIX_LEN..),
            Some([0x00_u8; EARMARK_KEY_LEN].as_slice())
        );
        assert_eq!(
            holder_earmark_hi.get(BINDING_PREFIX_LEN..),
            Some([0xff_u8; EARMARK_KEY_LEN].as_slice())
        );

        let rek = reserved_earmark_key(run, &earmark);
        assert_eq!(
            rek.as_slice(),
            [run.0.as_slice(), ek.as_slice()].concat().as_slice()
        );
        assert_eq!(earmark_key_from_reserved_index(&rek), Some(ek));
        let (rek_lo, rek_hi) = reserved_earmark_bounds(run);
        assert!(rek_lo <= rek && rek <= rek_hi);
        assert_eq!(
            rek_lo.get(ID_KEY_LEN..),
            Some([0x00_u8; EARMARK_KEY_LEN].as_slice())
        );
        assert_eq!(
            rek_hi.get(ID_KEY_LEN..),
            Some([0xff_u8; EARMARK_KEY_LEN].as_slice())
        );
    }
}
