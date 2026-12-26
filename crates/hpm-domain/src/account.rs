//! Account layers of a schema 2.0.0 holder (design §4.1, ADR-029).
//!
//! An [`AccountStack`] says who holds the positions, who submits and pays for transactions, and
//! how one round of calls is enveloped. Everything but the declared addresses is observed at the
//! pinned block and committed in the approval: account code, and for a Safe its singleton,
//! owners with each owner's code, threshold, guard, modules, fallback handler and nonce.
//!
//! Deserialisation is strict: unknown fields and duplicate Safe owners or modules are rejected.
//! An EOA layer (the holder of an EOA stack, or a Safe's submitter) carries an [`EoaCode`], which
//! has no contract variant: observed contract code at such an address is refused when the layer is
//! built or deserialised ([`EoaAccount::observed`], `E1208`), so it never gets an EOA's caller
//! capabilities. Safe owners keep the full [`AccountCode`]. A [`SafeAccount`] is built only by
//! [`SafeAccount::new`] (deserialisation included), which refuses a submitter at the Safe proxy or
//! its singleton and a submitter that is also an owner observed with other code (`E1208`).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::canonical::CanonicalWriter;
use crate::diag::DiagCode;
use crate::policy::deserialize_unique_set;

/// Code at an account address, observed at the pinned block and at every gate.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EVM account-code classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountCode {
    /// No code.
    Empty,
    /// EIP-7702 delegation designator (`0xef0100 ‖ delegate`). Accepted only when the delegate
    /// is pinned in the contracts manifest (DD-37, `E7107`).
    Delegated7702(Address),
    /// Contract code, by its `keccak256` code hash.
    Contract(B256),
}

impl AccountCode {
    /// Writes a tag (`0` empty, `1` EIP-7702 delegation, `2` contract) and its payload.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        match *self {
            Self::Empty => {
                w.write_u8(0);
            }
            Self::Delegated7702(delegate) => {
                w.write_u8(1).write_address(delegate);
            }
            Self::Contract(code_hash) => {
                w.write_u8(2).write_b256(code_hash);
            }
        }
    }
}

/// Code an externally owned account may have: none, or an EIP-7702 delegation.
///
/// Contract code is not representable; it is refused by [`EoaCode::try_from`] and so by
/// deserialisation, which goes through [`AccountCode`] (same JSON, same canonical bytes).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed: the account-code classes that still sign and send transactions"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "AccountCode", into = "AccountCode")]
pub enum EoaCode {
    /// No code.
    Empty,
    /// EIP-7702 delegation designator (`0xef0100 ‖ delegate`). Accepted only when the delegate
    /// is pinned in the contracts manifest (DD-37, `E7107`).
    Delegated7702(Address),
}

impl EoaCode {
    /// Writes the same tag and payload as the matching [`AccountCode`].
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        AccountCode::from(*self).write_canonical(w);
    }
}

impl From<EoaCode> for AccountCode {
    fn from(code: EoaCode) -> Self {
        match code {
            EoaCode::Empty => Self::Empty,
            EoaCode::Delegated7702(delegate) => Self::Delegated7702(delegate),
        }
    }
}

impl TryFrom<AccountCode> for EoaCode {
    type Error = AccountError;

    /// Classifies observed code as an EOA's.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::ContractCode`] for [`AccountCode::Contract`].
    fn try_from(code: AccountCode) -> Result<Self, AccountError> {
        match code {
            AccountCode::Empty => Ok(Self::Empty),
            AccountCode::Delegated7702(delegate) => Ok(Self::Delegated7702(delegate)),
            AccountCode::Contract(code_hash) => Err(AccountError::ContractCode { code_hash }),
        }
    }
}

/// Invalid account layering found while building an [`AccountStack`] layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AccountError {
    /// Contract code where an EOA is required: the holder of an EOA stack, or a Safe's
    /// submitter.
    #[error(
        "observed contract code {code_hash} where an EOA is required (EOA holder or Safe submitter)"
    )]
    ContractCode {
        /// Code hash observed at the address.
        code_hash: B256,
    },
    /// A Safe's submitter is the Safe proxy or its singleton, which hold contract code.
    #[error("Safe submitter {submitter} is the Safe proxy or its singleton, not an EOA")]
    SubmitterIsSafeContract {
        /// Submitter address.
        submitter: Address,
    },
    /// A Safe's submitter is also an owner, and the two observations of its code differ.
    #[error(
        "Safe submitter {address} is also an owner, observed with code {owner_code:?} as an owner \
         and {submitter_code:?} as the submitter"
    )]
    SubmitterCodeMismatch {
        /// Address of the submitter and owner.
        address: Address,
        /// Code pinned for the owner.
        owner_code: AccountCode,
        /// Code pinned for the submitter.
        submitter_code: EoaCode,
    },
}

impl AccountError {
    /// Stable diagnostic code for this failure: `E1208` (invalid account layering).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ContractCode { .. }
            | Self::SubmitterIsSafeContract { .. }
            | Self::SubmitterCodeMismatch { .. } => DiagCode::E1208,
        }
    }
}

/// An externally owned account and the code observed at its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EoaAccount {
    /// Account address.
    pub address: Address,
    /// Observed code: none, or a delegation to a manifest-pinned delegate; never contract code.
    pub code: EoaCode,
}

impl EoaAccount {
    /// Builds an EOA layer from the code observed at `address`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::ContractCode`] (`E1208`) if the address holds contract code.
    pub fn observed(address: Address, code: AccountCode) -> Result<Self, AccountError> {
        Ok(Self {
            address,
            code: EoaCode::try_from(code)?,
        })
    }

    /// Writes the address, then the account code.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.address);
        self.code.write_canonical(w);
    }
}

/// Safe contract versions `hpm` can operate.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of supported Safe versions; a new version is a reviewed addition"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SafeVersion {
    /// Safe v1.4.1 (`SafeL2` singleton on Base, `Safe` on Ethereum).
    #[serde(rename = "1.4.1")]
    V1_4_1,
}

impl SafeVersion {
    /// Version string as the Safe's `VERSION()` returns it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_4_1 => "1.4.1",
        }
    }
}

/// Safe configuration observed at the pinned block and committed in the approval.
///
/// Owners (each mapped to its observed code, DD-37) and modules are ordered by address, so
/// equality, hashing and [`SafePin::write_canonical`] all ignore the order the chain returned them
/// in.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafePin {
    /// Safe proxy address (the holder).
    pub address: Address,
    /// Safe version.
    pub version: SafeVersion,
    /// Singleton the proxy delegates to: the manifest `SafeL2` (Base) or `Safe` (Ethereum).
    pub singleton: Address,
    /// Code hash of the singleton.
    pub singleton_codehash: B256,
    /// Code hash of the proxy.
    pub proxy_codehash: B256,
    /// Owners and the code observed at each owner's address (ascending and unique by
    /// construction). JSON carries them as a list of `[address, code]` pairs (design §4
    /// "JSON-safe maps"); a repeated owner is rejected.
    #[serde(
        serialize_with = "serialize_owner_pairs",
        deserialize_with = "deserialize_owner_pairs"
    )]
    pub owners: BTreeMap<Address, AccountCode>,
    /// Signature threshold.
    pub threshold: u16,
    /// Transaction guard; must be zero in this change (`E7106`).
    pub tx_guard: Address,
    /// Enabled modules; must be empty in this change (`E7106`).
    #[serde(deserialize_with = "deserialize_unique_set")]
    pub modules: BTreeSet<Address>,
    /// Fallback handler.
    pub fallback_handler: Address,
    /// Safe nonce: the only copy of it in the model.
    pub nonce: U256,
}

impl SafePin {
    /// Writes every field: address, version, singleton and its code hash, proxy code hash,
    /// owners ascending (address, code), threshold, guard, modules ascending, fallback handler
    /// and nonce.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.address)
            .write_str(self.version.as_str())
            .write_address(self.singleton)
            .write_b256(self.singleton_codehash)
            .write_b256(self.proxy_codehash);
        w.write_len(self.owners.len());
        for (&owner, code) in &self.owners {
            w.write_address(owner);
            code.write_canonical(w);
        }
        w.write_u16(self.threshold).write_address(self.tx_guard);
        write_addresses(w, &self.modules);
        w.write_address(self.fallback_handler)
            .write_u256(self.nonce);
    }
}

/// Writes a `u32` count, then the addresses in ascending order.
fn write_addresses(w: &mut CanonicalWriter, addresses: &BTreeSet<Address>) {
    w.write_len(addresses.len());
    for &address in addresses {
        w.write_address(address);
    }
}

/// Serialises Safe owners as a list of `[address, code]` pairs in ascending address order.
fn serialize_owner_pairs<S: Serializer>(
    owners: &BTreeMap<Address, AccountCode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(owners.iter())
}

/// Deserialises Safe owners from `[address, code]` pairs in any order, rejecting a repeated owner.
///
/// Streams pairs directly into the `BTreeMap` via a custom visitor, avoiding an intermediate
/// `Vec<(Address, AccountCode)>` allocation.
fn deserialize_owner_pairs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Address, AccountCode>, D::Error> {
    struct OwnerPairsVisitor;

    impl<'de> de::Visitor<'de> for OwnerPairsVisitor {
        type Value = BTreeMap<Address, AccountCode>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a sequence of [address, code] owner pairs")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut owners = BTreeMap::new();
            while let Some((owner, code)) = seq.next_element::<(Address, AccountCode)>()? {
                if owners.insert(owner, code).is_some() {
                    return Err(de::Error::custom(format_args!(
                        "duplicate Safe owner {owner}"
                    )));
                }
            }
            Ok(owners)
        }
    }

    deserializer.deserialize_seq(OwnerPairsVisitor)
}

/// A Safe holder and the EOA that submits its transactions.
///
/// Built only by [`SafeAccount::new`], which deserialisation also goes through (same JSON as a
/// struct of the two fields, unknown fields refused), so the submitter is never the Safe proxy or
/// its singleton, and a submitter that is also an owner has one code observation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "SafeAccountWire")]
pub struct SafeAccount {
    /// The Safe as observed at the pinned block.
    safe: SafePin,
    /// EOA that submits `execTransaction`; it holds no position and has no contract code.
    submitter: EoaAccount,
}

/// JSON form of a [`SafeAccount`] before [`SafeAccount::new`] checks it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafeAccountWire {
    safe: SafePin,
    submitter: EoaAccount,
}

impl TryFrom<SafeAccountWire> for SafeAccount {
    type Error = AccountError;

    fn try_from(wire: SafeAccountWire) -> Result<Self, AccountError> {
        Self::new(wire.safe, wire.submitter)
    }
}

impl SafeAccount {
    /// Pairs a Safe with the EOA that submits its transactions.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::SubmitterIsSafeContract`] (`E1208`) if the submitter is the Safe
    /// proxy or its singleton, and [`AccountError::SubmitterCodeMismatch`] (`E1208`) if the
    /// submitter is also an owner whose pinned code differs from the submitter's.
    pub fn new(safe: SafePin, submitter: EoaAccount) -> Result<Self, AccountError> {
        let address = submitter.address;
        if [safe.address, safe.singleton].contains(&address) {
            return Err(AccountError::SubmitterIsSafeContract { submitter: address });
        }
        if let Some(&owner_code) = safe.owners.get(&address)
            && owner_code != AccountCode::from(submitter.code)
        {
            return Err(AccountError::SubmitterCodeMismatch {
                address,
                owner_code,
                submitter_code: submitter.code,
            });
        }
        Ok(Self { safe, submitter })
    }

    /// The Safe as observed at the pinned block.
    #[must_use]
    pub const fn safe(&self) -> &SafePin {
        &self.safe
    }

    /// EOA that submits `execTransaction`.
    #[must_use]
    pub const fn submitter(&self) -> &EoaAccount {
        &self.submitter
    }

    /// The Safe and its submitter.
    #[must_use]
    pub fn into_parts(self) -> (SafePin, EoaAccount) {
        (self.safe, self.submitter)
    }

    /// Writes the Safe pin, then the submitter.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.safe.write_canonical(w);
        self.submitter.write_canonical(w);
    }
}

/// The account layers of the strategy's one holder (DD-41).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed holder layering; the Caliber variant is added in DS-2b"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountStack {
    /// An EOA that holds, operates and submits.
    Eoa(EoaAccount),
    /// A Safe holder: its owners operate it and the submitter sends and pays for its
    /// transactions (boxed: the large variant, design §4 "Lint-shaped types").
    Safe(Box<SafeAccount>),
}

impl AccountStack {
    /// Address that holds the positions.
    #[must_use]
    pub const fn holder(&self) -> Address {
        match self {
            Self::Eoa(eoa) => eoa.address,
            Self::Safe(account) => account.safe.address,
        }
    }

    /// Address that sends the transactions and pays their gas.
    #[must_use]
    pub const fn submitter(&self) -> Address {
        match self {
            Self::Eoa(eoa) => eoa.address,
            Self::Safe(account) => account.submitter.address,
        }
    }

    /// How one round of calls is enveloped.
    #[must_use]
    pub const fn envelope_kind(&self) -> EnvelopeKind {
        match self {
            Self::Eoa(_) => EnvelopeKind::SingleCall,
            Self::Safe(_) => EnvelopeKind::SafeMultiSend,
        }
    }

    /// Whether the calls of one round commit together.
    #[must_use]
    pub const fn atomicity(&self) -> Atomicity {
        match self {
            Self::Eoa(_) => Atomicity::Sequential,
            Self::Safe(_) => Atomicity::AtomicBatch,
        }
    }

    /// Writes a tag (`0` EOA, `1` Safe), then every layer including each account's code:
    /// the EOA, or the Safe pin followed by the submitter.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Eoa(eoa) => {
                w.write_u8(0);
                eoa.write_canonical(w);
            }
            Self::Safe(account) => {
                w.write_u8(1);
                account.write_canonical(w);
            }
        }
    }
}

/// Transaction envelope of one round.
#[expect(
    clippy::exhaustive_enums,
    reason = "one envelope kind per holder layer"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// One transaction per call, sent by the holder.
    SingleCall,
    /// One Safe `execTransaction` wrapping a `MultiSendCallOnly` batch.
    SafeMultiSend,
}

/// Whether the calls of one round commit together.
#[expect(
    clippy::exhaustive_enums,
    reason = "a round is either sequential or atomic"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Atomicity {
    /// Each call lands in its own transaction; a later call can fail after an earlier one landed.
    Sequential,
    /// All calls land in one transaction or none does.
    AtomicBatch,
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, b256};

    use super::*;

    const CONTEXT: &str = "hpm.dev/test/account-stack";
    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const SUBMITTER: Address = address!("0x2222222222222222222222222222222222222222");
    const SAFE: Address = address!("0x3333333333333333333333333333333333333333");
    const DELEGATE: Address = address!("0x4444444444444444444444444444444444444444");
    const OWNER_LOW: Address = address!("0x00000000000000000000000000000000000000a1");
    const OWNER_HIGH: Address = address!("0x00000000000000000000000000000000000000b2");

    fn eoa_stack(code: EoaCode) -> AccountStack {
        AccountStack::Eoa(EoaAccount {
            address: HOLDER,
            code,
        })
    }

    fn safe_pin() -> SafePin {
        SafePin {
            address: SAFE,
            version: SafeVersion::V1_4_1,
            singleton: address!("0x5555555555555555555555555555555555555555"),
            singleton_codehash: B256::repeat_byte(0x51),
            proxy_codehash: B256::repeat_byte(0x52),
            owners: BTreeMap::from([
                (OWNER_LOW, AccountCode::Empty),
                (OWNER_HIGH, AccountCode::Contract(B256::repeat_byte(0x0b))),
            ]),
            threshold: 2,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: address!("0x6666666666666666666666666666666666666666"),
            nonce: U256::from(7_u64),
        }
    }

    fn safe_stack(safe: SafePin, submitter_code: EoaCode) -> AccountStack {
        let submitter = EoaAccount {
            address: SUBMITTER,
            code: submitter_code,
        };
        AccountStack::Safe(Box::new(
            SafeAccount::new(safe, submitter).expect("valid Safe account"),
        ))
    }

    fn digest(stack: &AccountStack) -> B256 {
        let mut w = CanonicalWriter::new(CONTEXT);
        stack.write_canonical(&mut w);
        w.finalize()
    }

    #[test]
    fn account_layers_per_variant() {
        let eoa = eoa_stack(EoaCode::Empty);
        assert_eq!(eoa.holder(), HOLDER);
        assert_eq!(eoa.submitter(), HOLDER);
        assert_eq!(eoa.envelope_kind(), EnvelopeKind::SingleCall);
        assert_eq!(eoa.atomicity(), Atomicity::Sequential);

        let safe = safe_stack(safe_pin(), EoaCode::Empty);
        assert_eq!(safe.holder(), SAFE);
        assert_eq!(safe.submitter(), SUBMITTER);
        assert_eq!(safe.envelope_kind(), EnvelopeKind::SafeMultiSend);
        assert_eq!(safe.atomicity(), Atomicity::AtomicBatch);
    }

    #[test]
    fn account_canonical_write_follows_the_documented_layout() {
        let mut expected = CanonicalWriter::new(CONTEXT);
        expected
            .write_u8(0)
            .write_address(HOLDER)
            .write_u8(1)
            .write_address(DELEGATE);
        assert_eq!(
            digest(&eoa_stack(EoaCode::Delegated7702(DELEGATE))),
            expected.finalize()
        );

        let pin = safe_pin();
        let mut expected = CanonicalWriter::new(CONTEXT);
        expected
            .write_u8(1)
            .write_address(SAFE)
            .write_str("1.4.1")
            .write_address(pin.singleton)
            .write_b256(pin.singleton_codehash)
            .write_b256(pin.proxy_codehash)
            .write_u32(2)
            .write_address(OWNER_LOW)
            .write_u8(0)
            .write_address(OWNER_HIGH)
            .write_u8(2)
            .write_b256(B256::repeat_byte(0x0b))
            .write_u16(2)
            .write_address(Address::ZERO)
            .write_u32(0)
            .write_address(pin.fallback_handler)
            .write_u256(U256::from(7_u64))
            .write_address(SUBMITTER)
            .write_u8(1)
            .write_address(DELEGATE);
        assert_eq!(
            digest(&safe_stack(pin, EoaCode::Delegated7702(DELEGATE))),
            expected.finalize()
        );
    }

    #[test]
    fn account_canonical_write_goldens() {
        assert_eq!(
            digest(&eoa_stack(EoaCode::Empty)),
            b256!("0xa1d8debe77aedee0bf39c4e67738e04baae405839137e7460533ed0b4cb9a1ef"),
            "EOA golden"
        );
        assert_eq!(
            digest(&safe_stack(safe_pin(), EoaCode::Empty)),
            b256!("0xbe5c2c0e675595865f4b2615bbb979bcbc2becd3a61ab6628af41f8b54b42a8c"),
            "Safe golden"
        );
    }

    #[test]
    fn account_code_changes_the_canonical_bytes() {
        let eoa_codes = [
            EoaCode::Empty,
            EoaCode::Delegated7702(DELEGATE),
            EoaCode::Delegated7702(HOLDER),
        ];
        let codes = [
            AccountCode::Empty,
            AccountCode::Delegated7702(DELEGATE),
            AccountCode::Delegated7702(HOLDER),
            AccountCode::Contract(B256::ZERO),
            AccountCode::Contract(B256::repeat_byte(1)),
        ];
        let eoa: Vec<B256> = eoa_codes.iter().map(|&c| digest(&eoa_stack(c))).collect();
        let submitter: Vec<B256> = eoa_codes
            .iter()
            .map(|&c| digest(&safe_stack(safe_pin(), c)))
            .collect();
        let owner: Vec<B256> = codes
            .iter()
            .map(|&c| {
                let mut pin = safe_pin();
                pin.owners.insert(OWNER_LOW, c);
                digest(&safe_stack(pin, EoaCode::Empty))
            })
            .collect();
        for digests in [&eoa, &submitter, &owner] {
            for (i, a) in digests.iter().enumerate() {
                for b in digests.iter().skip(i.saturating_add(1)) {
                    assert_ne!(a, b, "two account codes share canonical bytes");
                }
            }
        }
    }

    #[test]
    fn account_safe_canonical_write_covers_every_field() {
        let base = digest(&safe_stack(safe_pin(), EoaCode::Empty));
        let edits: [fn(&mut SafePin); 11] = [
            |p| p.address = HOLDER,
            |p| p.singleton = HOLDER,
            |p| p.singleton_codehash = B256::ZERO,
            |p| p.proxy_codehash = B256::ZERO,
            |p| p.owners = BTreeMap::from([(OWNER_LOW, AccountCode::Empty)]),
            |p| {
                p.owners
                    .insert(OWNER_HIGH, AccountCode::Delegated7702(DELEGATE));
            },
            |p| p.threshold = 1,
            |p| p.tx_guard = DELEGATE,
            |p| p.modules = BTreeSet::from([DELEGATE]),
            |p| p.fallback_handler = Address::ZERO,
            |p| p.nonce = U256::from(8_u64),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut pin = safe_pin();
            edit(&mut pin);
            assert_ne!(digest(&safe_stack(pin, EoaCode::Empty)), base, "edit #{i}");
        }
        let other_submitter = AccountStack::Safe(Box::new(
            SafeAccount::new(
                safe_pin(),
                EoaAccount {
                    address: HOLDER,
                    code: EoaCode::Empty,
                },
            )
            .expect("valid Safe account"),
        ));
        assert_ne!(digest(&other_submitter), base, "submitter address");
        assert_ne!(
            digest(&eoa_stack(EoaCode::Empty)),
            digest(&AccountStack::Eoa(EoaAccount {
                address: SUBMITTER,
                code: EoaCode::Empty,
            })),
            "EOA address"
        );
    }

    /// The Safe stack as JSON with `edit` applied to its `safe` object.
    fn safe_json(edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) -> String {
        let mut json =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        if let Some(safe) = json
            .get_mut("safe")
            .and_then(serde_json::Value::as_object_mut)
        {
            edit(safe);
        }
        json.to_string()
    }

    #[test]
    fn account_safe_owner_and_module_order_is_canonical() {
        let high_code = AccountCode::Contract(B256::repeat_byte(0x0b));
        let reversed = safe_json(|safe| {
            safe.insert(
                "owners".to_owned(),
                serde_json::json!([[OWNER_HIGH, high_code], [OWNER_LOW, AccountCode::Empty]]),
            );
        });
        let parsed: AccountStack = serde_json::from_str(&reversed).expect("deserialises");
        let expected = safe_stack(safe_pin(), EoaCode::Empty);
        assert_eq!(parsed, expected, "owner order is not part of the value");
        assert_eq!(digest(&parsed), digest(&expected));

        let duplicates = [
            (
                "owners",
                serde_json::json!([
                    [OWNER_LOW, AccountCode::Empty],
                    [OWNER_LOW, AccountCode::Empty]
                ]),
            ),
            (
                "owners",
                serde_json::json!([[OWNER_LOW, AccountCode::Empty], [OWNER_LOW, high_code]]),
            ),
            ("modules", serde_json::json!([OWNER_LOW, OWNER_LOW])),
        ];
        for (field, value) in duplicates {
            let rejected = safe_json(|safe| {
                safe.insert(field.to_owned(), value.clone());
            });
            assert!(
                serde_json::from_str::<AccountStack>(&rejected).is_err(),
                "duplicate {field}: {value}"
            );
        }
        let without_code = safe_json(|safe| {
            safe.insert("owners".to_owned(), serde_json::json!([OWNER_LOW]));
        });
        assert!(
            serde_json::from_str::<AccountStack>(&without_code).is_err(),
            "an owner without its code"
        );
    }

    #[test]
    fn account_eoa_layers_refuse_contract_code() {
        let contract_code = serde_json::json!({ "contract": B256::repeat_byte(0xcc) });
        let mut holder = serde_json::to_value(eoa_stack(EoaCode::Empty)).expect("serialises");
        if let Some(code) = holder.get_mut("code") {
            *code = contract_code.clone();
        }
        assert!(
            serde_json::from_value::<AccountStack>(holder).is_err(),
            "an EOA holder with contract code"
        );
        let mut submitter =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        if let Some(code) = submitter
            .get_mut("submitter")
            .and_then(|submitter| submitter.get_mut("code"))
        {
            *code = contract_code.clone();
        }
        assert!(
            serde_json::from_value::<AccountStack>(submitter).is_err(),
            "a Safe submitter with contract code"
        );
        let contract_owner = safe_json(|safe| {
            safe.insert(
                "owners".to_owned(),
                serde_json::json!([[OWNER_LOW, contract_code]]),
            );
        });
        assert!(
            serde_json::from_str::<AccountStack>(&contract_owner).is_ok(),
            "a Safe owner keeps the full code classification"
        );

        let contract = AccountCode::Contract(B256::repeat_byte(0xcc));
        let refused = EoaAccount::observed(HOLDER, contract);
        assert_eq!(
            refused,
            Err(AccountError::ContractCode {
                code_hash: B256::repeat_byte(0xcc)
            }),
            "observed contract code"
        );
        assert_eq!(
            refused.map_err(|err| err.diag_code()),
            Err(DiagCode::E1208),
            "invalid account layering"
        );
        for code in [AccountCode::Empty, AccountCode::Delegated7702(DELEGATE)] {
            let eoa = EoaAccount::observed(HOLDER, code).map(|eoa| AccountCode::from(eoa.code));
            assert_eq!(eoa, Ok(code), "{code:?} is an EOA's code");
        }
    }

    /// The Safe stack as JSON with the submitter at `submitter` and the owners `owners`.
    fn safe_json_with(submitter: Address, owners: &serde_json::Value) -> serde_json::Value {
        let mut json =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        if let Some(address) = json
            .get_mut("submitter")
            .and_then(|submitter| submitter.get_mut("address"))
        {
            *address = serde_json::json!(submitter);
        }
        if let Some(pinned) = json.get_mut("safe").and_then(|safe| safe.get_mut("owners")) {
            pinned.clone_from(owners);
        }
        json
    }

    #[test]
    fn account_safe_submitter_is_an_eoa_beside_the_safe() {
        let owners = serde_json::json!([[OWNER_LOW, AccountCode::Empty]]);
        let singleton = safe_pin().singleton;
        for (why, submitter) in [("the Safe proxy", SAFE), ("the Safe singleton", singleton)] {
            assert!(
                serde_json::from_value::<AccountStack>(safe_json_with(submitter, &owners)).is_err(),
                "a submitter at {why}"
            );
        }
        let contract_owner =
            serde_json::json!([[OWNER_LOW, AccountCode::Contract(B256::repeat_byte(0x0b))]]);
        assert!(
            serde_json::from_value::<AccountStack>(safe_json_with(OWNER_LOW, &contract_owner))
                .is_err(),
            "a submitter that is an owner observed with contract code"
        );
        let delegated_owner =
            serde_json::json!([[OWNER_LOW, AccountCode::Delegated7702(DELEGATE)]]);
        assert!(
            serde_json::from_value::<AccountStack>(safe_json_with(OWNER_LOW, &delegated_owner))
                .is_err(),
            "a submitter that is an owner observed with other code"
        );
        let parsed = serde_json::from_value::<AccountStack>(safe_json_with(OWNER_LOW, &owners));
        assert_eq!(
            parsed.map(|stack| stack.submitter()).ok(),
            Some(OWNER_LOW),
            "an owner may submit when both observations agree"
        );

        let eoa = |address| EoaAccount {
            address,
            code: EoaCode::Empty,
        };
        for submitter in [SAFE, singleton] {
            let refused = SafeAccount::new(safe_pin(), eoa(submitter));
            assert_eq!(
                refused,
                Err(AccountError::SubmitterIsSafeContract { submitter }),
                "{submitter}"
            );
            assert_eq!(refused.map_err(|e| e.diag_code()), Err(DiagCode::E1208));
        }
        let owner_code = AccountCode::Contract(B256::repeat_byte(0x0b));
        let refused = SafeAccount::new(safe_pin(), eoa(OWNER_HIGH));
        assert_eq!(
            refused,
            Err(AccountError::SubmitterCodeMismatch {
                address: OWNER_HIGH,
                owner_code,
                submitter_code: EoaCode::Empty,
            }),
            "OWNER_HIGH is pinned as a contract"
        );
        assert_eq!(refused.map_err(|e| e.diag_code()), Err(DiagCode::E1208));
        let account = SafeAccount::new(safe_pin(), eoa(OWNER_LOW)).expect("an EOA owner submits");
        assert_eq!(account.submitter().address, OWNER_LOW);
        assert_eq!(account.safe(), &safe_pin());
        assert_eq!(account.into_parts(), (safe_pin(), eoa(OWNER_LOW)));
    }

    #[test]
    fn account_serde_json_rejects_unknown_fields() {
        let eoa = r#"{"kind":"eoa","address":"0x1111111111111111111111111111111111111111","code":"empty","nonce":5}"#;
        assert!(serde_json::from_str::<AccountStack>(eoa).is_err(), "eoa");
        let in_safe = safe_json(|safe| {
            safe.insert("guard".to_owned(), serde_json::json!(Address::ZERO));
        });
        assert!(
            serde_json::from_str::<AccountStack>(&in_safe).is_err(),
            "inside safe"
        );
        let mut on_stack =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        if let Some(stack) = on_stack.as_object_mut() {
            stack.insert("caliber".to_owned(), serde_json::json!(true));
        }
        assert!(
            serde_json::from_value::<AccountStack>(on_stack).is_err(),
            "on the stack"
        );
        let mut in_submitter =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        if let Some(submitter) = in_submitter
            .get_mut("submitter")
            .and_then(serde_json::Value::as_object_mut)
        {
            submitter.insert("nonce".to_owned(), serde_json::json!(1));
        }
        assert!(
            serde_json::from_value::<AccountStack>(in_submitter).is_err(),
            "inside submitter"
        );
    }

    #[test]
    fn account_serde_json_round_trip() {
        let stacks = [
            eoa_stack(EoaCode::Empty),
            eoa_stack(EoaCode::Delegated7702(DELEGATE)),
            safe_stack(safe_pin(), EoaCode::Delegated7702(DELEGATE)),
        ];
        for stack in stacks {
            let text = serde_json::to_string(&stack).expect("serialises");
            let back: AccountStack = serde_json::from_str(&text).expect("deserialises");
            assert_eq!(back, stack, "{text}");
        }
        let text = serde_json::to_string(&eoa_stack(EoaCode::Empty)).expect("serialises");
        assert_eq!(
            text,
            r#"{"kind":"eoa","address":"0x1111111111111111111111111111111111111111","code":"empty"}"#
        );
        let safe =
            serde_json::to_value(safe_stack(safe_pin(), EoaCode::Empty)).expect("serialises");
        assert_eq!(
            safe.get("safe").and_then(|s| s.get("version")),
            Some(&serde_json::json!("1.4.1"))
        );
        assert_eq!(
            safe.get("safe").and_then(|s| s.get("owners")),
            Some(&serde_json::json!([
                [OWNER_LOW, AccountCode::Empty],
                [OWNER_HIGH, AccountCode::Contract(B256::repeat_byte(0x0b))]
            ])),
            "owners are ascending [address, code] pairs"
        );
        assert_eq!(safe.get("kind"), Some(&serde_json::json!("safe")));
        assert!(safe.get("submitter").is_some(), "the boxed Safe stays flat");
        for value in [EnvelopeKind::SingleCall, EnvelopeKind::SafeMultiSend] {
            let text = serde_json::to_string(&value).expect("serialises");
            assert_eq!(
                serde_json::from_str::<EnvelopeKind>(&text).ok(),
                Some(value)
            );
        }
        for value in [Atomicity::Sequential, Atomicity::AtomicBatch] {
            let text = serde_json::to_string(&value).expect("serialises");
            assert_eq!(serde_json::from_str::<Atomicity>(&text).ok(), Some(value));
        }
    }

    #[test]
    fn account_safe_streaming_owner_pairs_error_and_order_parity() {
        // Duplicate owner reports exact diagnostic message with the offending address.
        let dup_json = safe_json(|safe| {
            safe.insert(
                "owners".to_owned(),
                serde_json::json!([
                    [OWNER_LOW, AccountCode::Empty],
                    [OWNER_HIGH, AccountCode::Empty],
                    [OWNER_LOW, AccountCode::Delegated7702(DELEGATE)]
                ]),
            );
        });
        let err = serde_json::from_str::<AccountStack>(&dup_json).expect_err("duplicate owner");
        assert!(
            err.to_string()
                .contains(&format!("duplicate Safe owner {OWNER_LOW}")),
            "expected exact duplicate Safe owner message, got: {err}"
        );

        // Non-sequence, malformed tuple arity, and bad types are rejected.
        for (why, bad) in [
            ("object instead of array", serde_json::json!({})),
            ("integer instead of array", serde_json::json!(42)),
            ("1-element pair", serde_json::json!([[OWNER_LOW]])),
            (
                "3-element pair",
                serde_json::json!([[OWNER_LOW, AccountCode::Empty, "extra"]]),
            ),
            (
                "invalid code variant",
                serde_json::json!([[OWNER_LOW, "not_a_code"]]),
            ),
        ] {
            let raw = safe_json(|safe| {
                safe.insert("owners".to_owned(), bad.clone());
            });
            assert!(
                serde_json::from_str::<AccountStack>(&raw).is_err(),
                "streaming visitor must reject {why}: {bad}"
            );
        }

        // Empty and large unsorted owner lists round-trip cleanly in canonical ascending order.
        let empty = safe_json(|safe| {
            safe.insert("owners".to_owned(), serde_json::json!([]));
        });
        let parsed_empty: AccountStack = serde_json::from_str(&empty).expect("empty owners");
        assert!(
            matches!(parsed_empty, AccountStack::Safe(ref s) if s.safe().owners.is_empty()),
            "empty owners list parses to empty map"
        );

        let mut expected_map = BTreeMap::new();
        let mut unsorted_pairs = Vec::new();
        for i in (0u32..64).rev() {
            let mut bytes = [0u8; 20];
            if let Some(first) = bytes.first_mut() {
                *first = 0x33;
            }
            if let Some(tail) = bytes.get_mut(16..20) {
                tail.copy_from_slice(&i.to_be_bytes());
            }
            let owner = Address::from(bytes);
            let code = if i.checked_rem(2) == Some(0) {
                AccountCode::Empty
            } else {
                AccountCode::Delegated7702(DELEGATE)
            };
            expected_map.insert(owner, code);
            unsorted_pairs.push(serde_json::json!([owner, code]));
        }
        let unsorted_json = safe_json(|safe| {
            safe.insert(
                "owners".to_owned(),
                serde_json::Value::Array(unsorted_pairs),
            );
        });
        let parsed_large: AccountStack =
            serde_json::from_str(&unsorted_json).expect("unsorted 64 owners");
        assert!(
            matches!(parsed_large, AccountStack::Safe(ref s) if s.safe().owners == expected_map),
            "streaming visitor must produce canonical ascending BTreeMap"
        );
    }
}
