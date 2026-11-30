//! Account layers of a schema 2.0.0 holder (design §4.1, ADR-029).
//!
//! An [`AccountStack`] says who holds the positions, who submits and pays for transactions, and
//! how one round of calls is enveloped. Everything but the declared addresses is observed at the
//! pinned block and committed in the approval: account code, and for a Safe its singleton,
//! owners, threshold, guard, modules, fallback handler and nonce.
//!
//! Deserialisation is strict: unknown fields and duplicate Safe owners or modules are rejected.

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalWriter;
use crate::policy::{deserialize_unique_set, write_len};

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

/// An externally owned account and the code observed at its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EoaAccount {
    /// Account address.
    pub address: Address,
    /// Observed code: [`AccountCode::Empty`], or a delegation to a manifest-pinned delegate.
    pub code: AccountCode,
}

impl EoaAccount {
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
/// Owners and modules are sets, so equality, hashing and [`SafePin::write_canonical`] all ignore
/// the order the chain returned them in.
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
    /// Owners (ascending and unique by construction).
    #[serde(deserialize_with = "deserialize_unique_set")]
    pub owners: BTreeSet<Address>,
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
    /// owners ascending, threshold, guard, modules ascending, fallback handler and nonce.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.address)
            .write_str(self.version.as_str())
            .write_address(self.singleton)
            .write_b256(self.singleton_codehash)
            .write_b256(self.proxy_codehash);
        write_addresses(w, &self.owners);
        w.write_u16(self.threshold).write_address(self.tx_guard);
        write_addresses(w, &self.modules);
        w.write_address(self.fallback_handler)
            .write_u256(self.nonce);
    }
}

/// Writes a `u32` count, then the addresses in ascending order.
fn write_addresses(w: &mut CanonicalWriter, addresses: &BTreeSet<Address>) {
    write_len(w, addresses.len());
    for &address in addresses {
        w.write_address(address);
    }
}

/// The account layers of the strategy's one holder (DD-41).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed holder layering; the Caliber variant is added in DS-2b"
)]
#[expect(
    clippy::large_enum_variant,
    reason = "one stack per plan; boxing the Safe pin buys nothing"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountStack {
    /// An EOA that holds, operates and submits.
    Eoa(EoaAccount),
    /// A Safe holder: its owners operate it and `submitter` sends and pays for its transactions.
    Safe {
        /// The Safe as observed at the pinned block.
        safe: SafePin,
        /// EOA that submits `execTransaction`; it holds no position.
        submitter: EoaAccount,
    },
}

impl AccountStack {
    /// Address that holds the positions.
    #[must_use]
    pub const fn holder(&self) -> Address {
        match self {
            Self::Eoa(eoa) => eoa.address,
            Self::Safe { safe, .. } => safe.address,
        }
    }

    /// Address that sends the transactions and pays their gas.
    #[must_use]
    pub const fn submitter(&self) -> Address {
        match self {
            Self::Eoa(eoa) => eoa.address,
            Self::Safe { submitter, .. } => submitter.address,
        }
    }

    /// How one round of calls is enveloped.
    #[must_use]
    pub const fn envelope_kind(&self) -> EnvelopeKind {
        match self {
            Self::Eoa(_) => EnvelopeKind::SingleCall,
            Self::Safe { .. } => EnvelopeKind::SafeMultiSend,
        }
    }

    /// Whether the calls of one round commit together.
    #[must_use]
    pub const fn atomicity(&self) -> Atomicity {
        match self {
            Self::Eoa(_) => Atomicity::Sequential,
            Self::Safe { .. } => Atomicity::AtomicBatch,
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
            Self::Safe { safe, submitter } => {
                w.write_u8(1);
                safe.write_canonical(w);
                submitter.write_canonical(w);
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

    fn eoa_stack(code: AccountCode) -> AccountStack {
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
            owners: BTreeSet::from([OWNER_LOW, OWNER_HIGH]),
            threshold: 2,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: address!("0x6666666666666666666666666666666666666666"),
            nonce: U256::from(7_u64),
        }
    }

    fn safe_stack(safe: SafePin, submitter_code: AccountCode) -> AccountStack {
        AccountStack::Safe {
            safe,
            submitter: EoaAccount {
                address: SUBMITTER,
                code: submitter_code,
            },
        }
    }

    fn digest(stack: &AccountStack) -> B256 {
        let mut w = CanonicalWriter::new(CONTEXT);
        stack.write_canonical(&mut w);
        w.finalize()
    }

    #[test]
    fn account_layers_per_variant() {
        let eoa = eoa_stack(AccountCode::Empty);
        assert_eq!(eoa.holder(), HOLDER);
        assert_eq!(eoa.submitter(), HOLDER);
        assert_eq!(eoa.envelope_kind(), EnvelopeKind::SingleCall);
        assert_eq!(eoa.atomicity(), Atomicity::Sequential);

        let safe = safe_stack(safe_pin(), AccountCode::Empty);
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
            digest(&eoa_stack(AccountCode::Delegated7702(DELEGATE))),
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
            .write_address(OWNER_HIGH)
            .write_u16(2)
            .write_address(Address::ZERO)
            .write_u32(0)
            .write_address(pin.fallback_handler)
            .write_u256(U256::from(7_u64))
            .write_address(SUBMITTER)
            .write_u8(2)
            .write_b256(B256::repeat_byte(0xcc));
        assert_eq!(
            digest(&safe_stack(
                pin,
                AccountCode::Contract(B256::repeat_byte(0xcc))
            )),
            expected.finalize()
        );
    }

    #[test]
    fn account_canonical_write_goldens() {
        assert_eq!(
            digest(&eoa_stack(AccountCode::Empty)),
            b256!("0xa1d8debe77aedee0bf39c4e67738e04baae405839137e7460533ed0b4cb9a1ef"),
            "EOA golden"
        );
        assert_eq!(
            digest(&safe_stack(safe_pin(), AccountCode::Empty)),
            b256!("0x26ee3046589e1dfde0b05d44622f384470c88b5353282d17f2c7a9ba5e8291f6"),
            "Safe golden"
        );
    }

    #[test]
    fn account_code_changes_the_canonical_bytes() {
        let codes = [
            AccountCode::Empty,
            AccountCode::Delegated7702(DELEGATE),
            AccountCode::Delegated7702(HOLDER),
            AccountCode::Contract(B256::ZERO),
            AccountCode::Contract(B256::repeat_byte(1)),
        ];
        let eoa: Vec<B256> = codes.iter().map(|&c| digest(&eoa_stack(c))).collect();
        let submitter: Vec<B256> = codes
            .iter()
            .map(|&c| digest(&safe_stack(safe_pin(), c)))
            .collect();
        for digests in [&eoa, &submitter] {
            for (i, a) in digests.iter().enumerate() {
                for b in digests.iter().skip(i.saturating_add(1)) {
                    assert_ne!(a, b, "two account codes share canonical bytes");
                }
            }
        }
    }

    #[test]
    fn account_safe_canonical_write_covers_every_field() {
        let base = digest(&safe_stack(safe_pin(), AccountCode::Empty));
        let edits: [fn(&mut SafePin); 10] = [
            |p| p.address = HOLDER,
            |p| p.singleton = HOLDER,
            |p| p.singleton_codehash = B256::ZERO,
            |p| p.proxy_codehash = B256::ZERO,
            |p| p.owners = BTreeSet::from([OWNER_LOW]),
            |p| p.threshold = 1,
            |p| p.tx_guard = DELEGATE,
            |p| p.modules = BTreeSet::from([DELEGATE]),
            |p| p.fallback_handler = Address::ZERO,
            |p| p.nonce = U256::from(8_u64),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut pin = safe_pin();
            edit(&mut pin);
            assert_ne!(
                digest(&safe_stack(pin, AccountCode::Empty)),
                base,
                "edit #{i}"
            );
        }
        let other_submitter = AccountStack::Safe {
            safe: safe_pin(),
            submitter: EoaAccount {
                address: HOLDER,
                code: AccountCode::Empty,
            },
        };
        assert_ne!(digest(&other_submitter), base, "submitter address");
        assert_ne!(
            digest(&eoa_stack(AccountCode::Empty)),
            digest(&AccountStack::Eoa(EoaAccount {
                address: SUBMITTER,
                code: AccountCode::Empty,
            })),
            "EOA address"
        );
    }

    /// The Safe stack as JSON with `edit` applied to its `safe` object.
    fn safe_json(edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) -> String {
        let mut json =
            serde_json::to_value(safe_stack(safe_pin(), AccountCode::Empty)).expect("serialises");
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
        let reversed = safe_json(|safe| {
            safe.insert(
                "owners".to_owned(),
                serde_json::json!([OWNER_HIGH, OWNER_LOW]),
            );
        });
        let parsed: AccountStack = serde_json::from_str(&reversed).expect("deserialises");
        let expected = safe_stack(safe_pin(), AccountCode::Empty);
        assert_eq!(parsed, expected, "owner order is not part of the value");
        assert_eq!(digest(&parsed), digest(&expected));

        for field in ["owners", "modules"] {
            let duplicated = safe_json(|safe| {
                safe.insert(field.to_owned(), serde_json::json!([OWNER_LOW, OWNER_LOW]));
            });
            assert!(
                serde_json::from_str::<AccountStack>(&duplicated).is_err(),
                "duplicate {field}"
            );
        }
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
            serde_json::to_value(safe_stack(safe_pin(), AccountCode::Empty)).expect("serialises");
        if let Some(stack) = on_stack.as_object_mut() {
            stack.insert("caliber".to_owned(), serde_json::json!(true));
        }
        assert!(
            serde_json::from_value::<AccountStack>(on_stack).is_err(),
            "on the stack"
        );
        let mut in_submitter =
            serde_json::to_value(safe_stack(safe_pin(), AccountCode::Empty)).expect("serialises");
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
            eoa_stack(AccountCode::Empty),
            eoa_stack(AccountCode::Delegated7702(DELEGATE)),
            safe_stack(safe_pin(), AccountCode::Contract(B256::repeat_byte(9))),
        ];
        for stack in stacks {
            let text = serde_json::to_string(&stack).expect("serialises");
            let back: AccountStack = serde_json::from_str(&text).expect("deserialises");
            assert_eq!(back, stack, "{text}");
        }
        let text = serde_json::to_string(&eoa_stack(AccountCode::Empty)).expect("serialises");
        assert_eq!(
            text,
            r#"{"kind":"eoa","address":"0x1111111111111111111111111111111111111111","code":"empty"}"#
        );
        let safe =
            serde_json::to_value(safe_stack(safe_pin(), AccountCode::Empty)).expect("serialises");
        assert_eq!(
            safe.get("safe").and_then(|s| s.get("version")),
            Some(&serde_json::json!("1.4.1"))
        );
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
}
