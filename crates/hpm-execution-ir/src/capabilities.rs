//! Backend capability bitset (`BackendCapFlags`) adhering strictly to `max-struct-bools = 2`
//! (zero boolean fields).

use hpm_domain::{ExecutionTarget, MakinaDialect};
use serde::{Deserialize, Serialize};

/// Typed capability bitset matching `SPEC-02 §3` verbatim.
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
    /// Bit 4: target contracts observe the originating EOA as `msg.sender`.
    pub const PRESERVES_ORIGIN_MSG_SENDER: u8 = 1 << 4;
    /// Bit 5: requires an onchain Merkle leaf proof against an active verifier root.
    pub const REQUIRES_MERKLE_PROOF: u8 = 1 << 5;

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
                    | BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER,
            ),
            max_state_slots: 0,
        },
    }
}
