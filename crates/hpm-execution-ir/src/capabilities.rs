//! Backend capability bitset (`BackendCapFlags`) adhering strictly to `max-struct-bools = 2`
//! (zero boolean fields).
//!
//! [`backend_capabilities`] is the static matrix of the schema 1.x execution targets;
//! [`holder_capabilities`] gives the capabilities of a schema 2.0.0 holder account stack.

use hpm_domain::{AccountStack, ExecutionTarget, MakinaDialect};
use serde::{Deserialize, Serialize};

/// Typed capability bitset matching `SPEC-02 §3` (bit 4 renamed and bit 6 added by ADR-029).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackendCapFlags(u8);

impl BackendCapFlags {
    /// Bit 0: executes multiple onchain calls atomically in one transaction.
    pub const ATOMIC_MULTI_CALL: u8 = 1 << 0;
    /// Bit 1: supports `InTx` runtime return-value wiring across calls (Weiroll/Makina state slots).
    pub const RUNTIME_RETURN_WIRING: u8 = 1 << 1;
    /// Bit 2: supports native ETH `msg.value` forwarding.
    pub const SUPPORTS_NATIVE_VALUE: u8 = 1 << 2;
    /// Bit 3: supports allowlisted `DELEGATECALL` sub-calls.
    pub const SUPPORTS_DELEGATECALL: u8 = 1 << 3;
    /// Bit 4: targets see the account that owns the positions as `msg.sender` (EOA and Safe
    /// holders). In the schema 1.x matrix that account is the signing EOA, so only `RawCalldata`
    /// sets it.
    pub const HOLDER_IS_MSG_SENDER: u8 = 1 << 4;
    /// Bit 5: requires an onchain Merkle leaf proof against an active verifier root.
    pub const REQUIRES_MERKLE_PROOF: u8 = 1 << 5;
    /// Bit 6: targets see the account that owns the positions as `tx.origin` (EOA holders only,
    /// never a Safe).
    pub const HOLDER_IS_TX_ORIGIN: u8 = 1 << 6;

    /// Constructs a capability bitset from raw flags.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `flag` is enabled.
    #[must_use]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) == flag
    }
}

/// Static capability descriptor for an [`ExecutionTarget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// Supported execution capability flags.
    pub flags: BackendCapFlags,
    /// Maximum addressable runtime state slots (`127` for Weiroll/Makina, `0` for others).
    pub max_state_slots: u8,
}

/// Returns the static capability matrix entry (`SPEC-02 §3.1`) for `target`.
#[must_use]
pub const fn backend_capabilities(target: ExecutionTarget) -> BackendCapabilities {
    match target {
        ExecutionTarget::Weiroll => BackendCapabilities {
            flags: BackendCapFlags::new(
                BackendCapFlags::ATOMIC_MULTI_CALL
                    | BackendCapFlags::RUNTIME_RETURN_WIRING
                    | BackendCapFlags::SUPPORTS_NATIVE_VALUE
                    | BackendCapFlags::SUPPORTS_DELEGATECALL,
            ),
            max_state_slots: 127,
        },
        ExecutionTarget::Makina { dialect } => {
            let base = BackendCapFlags::ATOMIC_MULTI_CALL
                | BackendCapFlags::RUNTIME_RETURN_WIRING
                | BackendCapFlags::REQUIRES_MERKLE_PROOF;
            let extra = match dialect {
                MakinaDialect::MediciV1 => BackendCapFlags::SUPPORTS_DELEGATECALL,
                MakinaDialect::MakinaCoreV2 | MakinaDialect::MakinaX => {
                    BackendCapFlags::SUPPORTS_NATIVE_VALUE
                }
            };
            BackendCapabilities {
                flags: BackendCapFlags::new(base | extra),
                max_state_slots: 127,
            }
        }
        ExecutionTarget::Multicall3 => BackendCapabilities {
            flags: BackendCapFlags::new(
                BackendCapFlags::ATOMIC_MULTI_CALL | BackendCapFlags::SUPPORTS_NATIVE_VALUE,
            ),
            max_state_slots: 0,
        },
        ExecutionTarget::RawCalldata => BackendCapabilities {
            flags: BackendCapFlags::new(
                BackendCapFlags::SUPPORTS_NATIVE_VALUE
                    | BackendCapFlags::HOLDER_IS_MSG_SENDER
                    | BackendCapFlags::HOLDER_IS_TX_ORIGIN,
            ),
            max_state_slots: 0,
        },
    }
}

/// Returns the capabilities of a schema 2.0.0 holder (design §4.1).
///
/// - An EOA sends one transaction per call: targets see it as `msg.sender` and `tx.origin`, and
///   it can attach native value, but its calls do not commit together. An EOA layer cannot carry
///   contract code ([`hpm_domain::EoaCode`]; observed contract code is refused with `E1208` when
///   the layer is built), so these flags never reach a contract.
/// - A Safe sends one `MultiSendCallOnly` batch through its submitter: targets see the Safe as
///   `msg.sender` but the submitter as `tx.origin`; the batch is atomic, pays native value from
///   the Safe and allows no `DELEGATECALL` sub-call.
#[must_use]
pub const fn holder_capabilities(stack: &AccountStack) -> BackendCapFlags {
    match stack {
        AccountStack::Eoa(_) => BackendCapFlags::new(
            BackendCapFlags::SUPPORTS_NATIVE_VALUE
                | BackendCapFlags::HOLDER_IS_MSG_SENDER
                | BackendCapFlags::HOLDER_IS_TX_ORIGIN,
        ),
        AccountStack::Safe(_) => BackendCapFlags::new(
            BackendCapFlags::ATOMIC_MULTI_CALL
                | BackendCapFlags::SUPPORTS_NATIVE_VALUE
                | BackendCapFlags::HOLDER_IS_MSG_SENDER,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{AccountCode, EoaAccount, EoaCode, SafeAccount, SafePin, SafeVersion};

    use super::*;

    fn eoa() -> EoaAccount {
        EoaAccount {
            address: Address::repeat_byte(0x11),
            code: EoaCode::Empty,
        }
    }

    fn safe() -> AccountStack {
        AccountStack::Safe(Box::new(SafeAccount {
            safe: SafePin {
                address: Address::repeat_byte(0x33),
                version: SafeVersion::V1_4_1,
                singleton: Address::repeat_byte(0x55),
                singleton_codehash: B256::repeat_byte(0x51),
                proxy_codehash: B256::repeat_byte(0x52),
                owners: BTreeMap::from([(Address::repeat_byte(0xa1), AccountCode::Empty)]),
                threshold: 1,
                tx_guard: Address::ZERO,
                modules: BTreeSet::new(),
                fallback_handler: Address::ZERO,
                nonce: U256::ZERO,
            },
            submitter: eoa(),
        }))
    }

    #[test]
    fn holder_capabilities_of_an_eoa() {
        let flags = holder_capabilities(&AccountStack::Eoa(eoa()));
        assert!(flags.contains(BackendCapFlags::HOLDER_IS_MSG_SENDER));
        assert!(flags.contains(BackendCapFlags::HOLDER_IS_TX_ORIGIN));
        assert!(flags.contains(BackendCapFlags::SUPPORTS_NATIVE_VALUE));
        assert!(!flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
        assert!(!flags.contains(BackendCapFlags::SUPPORTS_DELEGATECALL));
        assert!(!flags.contains(BackendCapFlags::RUNTIME_RETURN_WIRING));
        assert!(!flags.contains(BackendCapFlags::REQUIRES_MERKLE_PROOF));
    }

    #[test]
    fn holder_capabilities_of_an_eoa_need_an_eoa_layer() {
        let address = Address::repeat_byte(0x11);
        let eoa_flags = holder_capabilities(&AccountStack::Eoa(eoa()));
        for code in [
            AccountCode::Empty,
            AccountCode::Delegated7702(Address::repeat_byte(0x44)),
        ] {
            let layer = EoaAccount::observed(address, code).map(AccountStack::Eoa);
            assert_eq!(
                layer.as_ref().map(holder_capabilities),
                Ok(eoa_flags),
                "{code:?} is an EOA"
            );
        }
        let contract = EoaAccount::observed(address, AccountCode::Contract(B256::repeat_byte(1)));
        assert_eq!(
            contract.map_err(|err| err.diag_code()),
            Err(hpm_domain::DiagCode::E1208),
            "contract code never becomes an EOA holder or submitter"
        );
    }

    #[test]
    fn holder_capabilities_of_a_safe() {
        let flags = holder_capabilities(&safe());
        assert!(flags.contains(BackendCapFlags::HOLDER_IS_MSG_SENDER));
        assert!(!flags.contains(BackendCapFlags::HOLDER_IS_TX_ORIGIN));
        assert!(flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
        assert!(flags.contains(BackendCapFlags::SUPPORTS_NATIVE_VALUE));
        assert!(!flags.contains(BackendCapFlags::SUPPORTS_DELEGATECALL));
        assert!(!flags.contains(BackendCapFlags::RUNTIME_RETURN_WIRING));
        assert!(!flags.contains(BackendCapFlags::REQUIRES_MERKLE_PROOF));
    }

    #[test]
    fn backend_matrix_keeps_its_v1_bits() {
        let bits = |target| backend_capabilities(target).flags.bits();
        assert_eq!(bits(ExecutionTarget::Weiroll), 0b0000_1111);
        assert_eq!(bits(ExecutionTarget::Multicall3), 0b0000_0101);
        assert_eq!(
            bits(ExecutionTarget::Makina {
                dialect: MakinaDialect::MediciV1
            }),
            0b0010_1011
        );
        assert_eq!(
            bits(ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2
            }),
            0b0010_0111
        );
        assert_eq!(
            bits(ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaX
            }),
            0b0010_0111
        );
        // Bit 4 keeps its v1 meaning for sequential EOA transactions; bit 6 is new.
        assert_eq!(bits(ExecutionTarget::RawCalldata), 0b0101_0100);
    }
}
