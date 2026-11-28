//! Typed backend-agnostic lowering requests, call specifications, and security policy gates
//! (`SPEC-02 §3`, `FC-01`, `FC-03`).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    BlockRef, BoundaryId, Chain, ExecutionTarget, MakinaDialect, ProgramId, RawCalldataPolicy,
};
use serde::{Deserialize, Serialize};

/// Ethereum Mainnet USDT address flagged for zero-first approval reset verification.
pub const MAINNET_USDT_ADDRESS: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Concrete EVM call opcode type encoded in Weiroll `flags[0..=1]` and checked across backends.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-bit Weiroll/EVM call-type ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    /// `0x00` — `DELEGATECALL` (strictly gated by `LoweringPolicy::delegatecall_allowlist`).
    DelegateCall,
    /// `0x01` — standard `CALL`.
    #[default]
    Call,
    /// `0x02` — read-only `STATICCALL` (e.g., `HpmPostConditionGuard`).
    StaticCall,
    /// `0x03` — `CALL` forwarding native ETH value (`value` occupies input slot 0 in Weiroll).
    CallWithValue,
}

impl CallKind {
    /// Returns the exact 2-bit Weiroll calltype encoding (`0x00..=0x03`).
    #[must_use]
    pub const fn to_weiroll_bits(self) -> u8 {
        match self {
            Self::DelegateCall => 0x00,
            Self::Call => 0x01,
            Self::StaticCall => 0x02,
            Self::CallWithValue => 0x03,
        }
    }

    /// Decodes a 2-bit Weiroll calltype (`bits & 0x03`).
    #[must_use]
    pub const fn from_weiroll_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0x00 => Self::DelegateCall,
            0x01 => Self::Call,
            0x02 => Self::StaticCall,
            _ => Self::CallWithValue,
        }
    }
}

/// Shape of ABI data stored in a Weiroll state slot or returned by a call.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Weiroll fixed-32B vs dynamic-bytes slot shape"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnDataShape {
    /// Fixed 32-byte ABI word (`slot_descriptor & 0x80 == 0`).
    #[default]
    Fixed32,
    /// Dynamic ABI-encoded `bytes` payload (`slot_descriptor & 0x80 == 0x80`).
    DynamicBytes,
}

/// How a Weiroll command captures its return data into the state array.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Weiroll return-capture mode ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnCaptureMode {
    /// Discard return data (`out_slot = 0xFF`).
    #[default]
    Discard,
    /// Store single 32-byte fixed word into a newly allocated state slot.
    FixedWord,
    /// Store dynamic ABI-encoded `bytes` into a newly allocated state slot (`0x80 | slot`).
    DynamicBytes,
    /// Store raw tuple return bytes without ABI unwrapping (`flags |= 0x80`, `out = 0x80 | slot`).
    RawTuple,
}

/// Whether a state slot is cryptographically pinned in Makina's `uint128` MSB-first bitmap.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed slot commitment mutability policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgMutability {
    /// Cryptographically pinned in the Makina Merkle leaf (`bitmap` bit = 1).
    #[default]
    Pinned,
    /// Mutable runtime parameter (`bitmap` bit = 0) — permitted ONLY for bounded numeric/scratch
    /// roles, NEVER for recipients, spenders, targets, tokens, selectors, or raw calldata!
    MutableBounded,
}

/// Semantic security role of a call argument (`FC-03` checked-slot enforcement).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed security-role ontology enforcing FC-03 pinned-slot rules"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallArgRole {
    /// Fund/output recipient address (MUST be pinned!).
    Recipient,
    /// ERC-20 approved spender address (MUST be pinned!).
    Spender,
    /// External target/router/pool address (MUST be pinned!).
    TargetAddress,
    /// Token contract address (MUST be pinned!).
    TokenAddress,
    /// 4-byte selector argument (MUST be pinned!).
    Selector,
    /// Arbitrary nested calldata payload (MUST be pinned!).
    RawBytesPayload,
    /// Bounded numeric input/swap/deposit amount (may be `MutableBounded` with onchain limits).
    BoundedAmount,
    /// Minimum acceptable output / slippage bound (may be `MutableBounded`).
    MinOutput,
    /// CLMM tick, fee tier, or bounded protocol numeric parameter (may be `MutableBounded`).
    TickOrParam,
    /// Inclusion timestamp deadline (may be `MutableBounded`).
    Deadline,
    /// Scratch slot overwritten by an earlier command's return value (may be `MutableBounded`).
    RuntimeReturnScratch,
    /// Generic static 32-byte constant word (pinned by default).
    #[default]
    GenericStaticWord,
}

impl CallArgRole {
    /// Returns `true` iff `FC-03` forbids leaving this slot unchecked in a Makina Merkle bitmap.
    #[must_use]
    pub const fn must_be_pinned(self) -> bool {
        matches!(
            self,
            Self::Recipient
                | Self::Spender
                | Self::TargetAddress
                | Self::TokenAddress
                | Self::Selector
                | Self::RawBytesPayload
        )
    }
}

/// Single typed argument supplied to a [`LoweringCall`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lowering call-argument ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "arg_kind", rename_all = "snake_case")]
pub enum CallArg {
    /// Fixed 32-byte ABI-encoded word (e.g., `uint256`, left-padded `address`, `bytes32`, `bool`).
    StaticWord {
        /// Exact 32-byte big-endian ABI word.
        word: B256,
        /// Security role.
        role: CallArgRole,
        /// Pinning policy for Makina bitmap construction.
        mutability: ArgMutability,
    },
    /// Dynamic `bytes` payload (raw bytes before ABI length-prefixing).
    DynamicBytes {
        /// Raw dynamic byte payload.
        data: Bytes,
        /// Security role.
        role: CallArgRole,
        /// Pinning policy for Makina bitmap construction.
        mutability: ArgMutability,
    },
    /// Runtime `InTx` return value wired from an earlier call inside the same atomic bundle.
    RuntimeReturn {
        /// Zero-based index of the earlier call in `LoweringRequest::calls`.
        from_call_index: usize,
        /// Security role of the consumed value.
        role: CallArgRole,
        /// Fixed vs dynamic return shape.
        shape: ReturnDataShape,
    },
    /// Illegal `AfterReceipt` reference (rejected fail-closed with `E4007` inside atomic bundles).
    AfterReceiptRef {
        /// Unsettled receipt or cross-chain boundary ID.
        boundary_id: BoundaryId,
    },
}

impl CallArg {
    /// Convenience constructor for a pinned EVM `Address` argument (left-padded to 32 bytes).
    #[must_use]
    pub fn pinned_address(addr: Address, role: CallArgRole) -> Self {
        let mut word = [0u8; 32];
        word[12..32].copy_from_slice(addr.as_slice());
        Self::StaticWord {
            word: B256::from(word),
            role,
            mutability: ArgMutability::Pinned,
        }
    }

    /// Convenience constructor for a `U256` word argument with explicit role & mutability.
    #[must_use]
    pub fn u256(value: U256, role: CallArgRole, mutability: ArgMutability) -> Self {
        Self::StaticWord {
            word: B256::from(value.to_be_bytes::<32>()),
            role,
            mutability,
        }
    }
}

/// Whether a sub-call requires `msg.sender` to equal the originating EOA (`BackendCapFlags`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed caller-context requirement switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerContextRequirement {
    /// Target works regardless of intermediary executor `msg.sender`.
    #[default]
    ContextAgnostic,
    /// Target inspects `msg.sender == originating_eoa` (incompatible with `Multicall3`!).
    RequiresOriginMsgSender,
}

/// Whether a bundle requires strict single-transaction atomicity.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed bundle atomicity requirement switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AtomicityRequirement {
    /// All calls MUST commit or revert together in a single onchain transaction.
    #[default]
    AtomicSingleTx,
    /// Calls may execute sequentially across multiple EOA transactions (`RawCalldata`).
    SequentialAllowed,
}

/// Sub-call failure policy (enforcing `allowFailure = false` by default on `Multicall3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed sub-call failure handling mode"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallFailureMode {
    /// Mandatory call: revert entire atomic bundle on failure (`allowFailure = false`).
    #[default]
    MustSucceed,
    /// Explicitly optional non-economic reward claim (`allowFailure = true` if policy permits).
    OptionalClaimAllowFailure,
}

/// Policy controlling whether `Multicall3` may emit `allowFailure = true` for optional claims.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Multicall3 optional-claim allowFailure policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionalClaimPolicy {
    /// Default fail-closed: EVERY Multicall3 call MUST have `allowFailure = false`.
    #[default]
    RejectAllAllowFailure,
    /// Allow `allowFailure = true` ONLY on calls explicitly tagged `OptionalClaimAllowFailure`,
    /// emitting a structured warning on every such call.
    PermitExplicitOptionalClaims,
}

/// Policy controlling how direct ERC-20 `transfer`/`transferFrom`/`approve` sub-calls inside
/// Multicall3 handle silent non-reverting `false` returns.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Multicall3 ERC-20 return verification policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeErc20ReturnPolicy {
    /// Record every direct ERC-20 sub-call in warnings/manifest so post-call verification checks
    /// return bytes against `false`.
    #[default]
    RecordManifestForPostVerification,
    /// Reject direct unguarded ERC-20 `transfer`/`transferFrom`/`approve` inside `Multicall3`,
    /// requiring a `SafeERC20` wrapper or Weiroll/`RawCalldata` target.
    RequireWrapperOrExplicitCheck,
}

/// Single concrete onchain call inside a [`LoweringRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringCall {
    /// Target contract or recipient address.
    pub target: Address,
    /// Explicit pinned 4-byte function selector (`None` ONLY allowed on `RawCalldata` under policy).
    pub selector: Option<[u8; 4]>,
    /// Optional raw calldata override (STRICTLY FORBIDDEN on Weiroll/Makina per `FC-03`!).
    pub raw_calldata_override: Option<Bytes>,
    /// Call opcode type (`Call`, `StaticCall`, `CallWithValue`, or allowlisted `DelegateCall`).
    pub call_kind: CallKind,
    /// Native ETH forwarded in wei (`> 0` requires `CallWithValue` on Weiroll/Makina).
    pub native_value: U256,
    /// Ordered typed call arguments.
    pub args: Vec<CallArg>,
    /// Return capture mode for runtime wiring (`Weiroll` / `Makina`).
    pub return_mode: ReturnCaptureMode,
    /// Whether this call relies on `msg.sender == originating_eoa`.
    pub caller_context: CallerContextRequirement,
    /// Mandatory vs explicitly optional claim failure mode.
    pub failure_mode: CallFailureMode,
}

/// Dialect-specific Makina instruction metadata committed into the Merkle leaf.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Makina dialect instruction-metadata ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "dialect", rename_all = "snake_case")]
pub enum MakinaInstructionMetadata {
    /// Legacy Medici v1 (`keccak256(commandsHash || stateHash || abi.encode(uint128))`).
    MediciV1,
    /// `MakinaCore` v2 `Caliber.sol` (`ICaliber.Instruction` double-hashed `OpenZeppelin` leaf).
    MakinaCoreV2 {
        /// Caliber position identifier (`uint256`).
        position_id: U256,
        /// Whether this instruction manages a debt position (`bool`).
        is_debt: bool,
        /// Accounting group identifier (`uint256`).
        group_id: U256,
        /// Instruction type discriminant (`uint8`: e.g. `0 = Accounting`, `1 = Management`, `2 = Harvest`, `3 = FlashLoan`).
        instruction_type: u8,
        /// Tokens whose balances are affected (`address[]`).
        affected_tokens: Vec<Address>,
        /// Tokens belonging to the managed position (`address[]`).
        position_tokens: Vec<Address>,
    },
    /// `MakinaX` Safe-module executor (distinct double-hashed Safe-scoped leaf).
    MakinaX {
        /// Safe multisig account address.
        safe_account: Address,
        /// `MakinaX` Safe module address.
        module_address: Address,
        /// Safe operation code (`0 = Call`, `1 = DelegateCall`).
        operation: u8,
        /// Instruction type discriminant (`uint8`).
        instruction_type: u8,
    },
}

impl MakinaInstructionMetadata {
    /// Returns the matching [`MakinaDialect`] variant.
    #[must_use]
    pub const fn dialect(&self) -> MakinaDialect {
        match self {
            Self::MediciV1 => MakinaDialect::MediciV1,
            Self::MakinaCoreV2 { .. } => MakinaDialect::MakinaCoreV2,
            Self::MakinaX { .. } => MakinaDialect::MakinaX,
        }
    }
}

/// Merkle proof and onchain root verification context required when lowering to `ExecutionTarget::Makina`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaContext {
    /// Dialect-specific metadata committed into the Merkle leaf.
    pub metadata: MakinaInstructionMetadata,
    /// Sibling Merkle proof nodes verifying the computed leaf against `expected_root`.
    pub merkle_proof: Vec<B256>,
    /// Active onchain Merkle root fetched via eRPC at Stage 2 (`E5015` on mismatch).
    pub expected_root: B256,
}

/// Complete lowering request produced from a planned `AtomicBundle` BEFORE REVM simulation &
/// operator approval (`ADR-016`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringRequest {
    /// Bundle ID within the owning plan.
    pub bundle_id: u32,
    /// Originating compiled [`ProgramId`].
    pub program_id: ProgramId,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Target EVM chain.
    pub chain: Chain,
    /// Selected execution backend target.
    pub target: ExecutionTarget,
    /// Originating transaction sender EOA.
    pub sender: Address,
    /// Onchain executor / VM contract address (or EOA for `RawCalldata`).
    pub executor: Address,
    /// Primary transaction `to` address.
    pub target_address: Address,
    /// Top-level native ETH value forwarded in wei.
    pub native_value: U256,
    /// Bound sender transaction nonce.
    pub nonce: u64,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Pinned snapshot block reference.
    pub block_ref: BlockRef,
    /// Verified runtime codehashes of all touched contracts.
    pub verified_codehashes: BTreeMap<Address, B256>,
    /// Verified proxy implementation / Diamond facet codehashes.
    pub verified_impl_codehashes: BTreeMap<Address, B256>,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
    /// Approval expiration Unix timestamp in seconds.
    pub expires_at_unix_secs: u64,
    /// Single-tx atomicity requirement.
    pub atomicity: AtomicityRequirement,
    /// Ordered concrete calls to lower into executable bytes.
    pub calls: Vec<LoweringCall>,
    /// Required Makina Merkle proof & dialect metadata when `target` is `ExecutionTarget::Makina`.
    pub makina: Option<MakinaContext>,
}

/// Security policy enforced fail-closed during concrete lowering (`FC-03` & `RiskMandate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringPolicy {
    /// Raw calldata policy (`Disallowed` by default -> `E5005`).
    pub raw_calldata: RawCalldataPolicy,
    /// Explicit allowlist of immutable, stateless library addresses permitted for `DELEGATECALL`.
    pub delegatecall_allowlist: BTreeSet<Address>,
    /// Optional allowlist of permitted fund recipient addresses (`CallArgRole::Recipient`).
    pub allowed_recipients: Option<BTreeSet<Address>>,
    /// Optional allowlist of permitted ERC-20 spender addresses (`CallArgRole::Spender`).
    pub allowed_spenders: Option<BTreeSet<Address>>,
    /// Optional allowlist of permitted 4-byte function selectors.
    pub allowed_selectors: Option<BTreeSet<[u8; 4]>>,
    /// Policy for optional `Multicall3` `allowFailure = true` claims.
    pub optional_claim_policy: OptionalClaimPolicy,
    /// Policy for direct ERC-20 `transfer`/`transferFrom`/`approve` inside `Multicall3`.
    pub erc20_return_policy: SafeErc20ReturnPolicy,
    /// Non-standard tokens requiring zero-first `approve(spender, 0)` reset.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
}

impl Default for LoweringPolicy {
    fn default() -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            raw_calldata: RawCalldataPolicy::Disallowed,
            delegatecall_allowlist: BTreeSet::new(),
            allowed_recipients: None,
            allowed_spenders: None,
            allowed_selectors: None,
            optional_claim_policy: OptionalClaimPolicy::RejectAllAllowFailure,
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            zero_reset_tokens,
        }
    }
}
