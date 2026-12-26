//! Typed backend-agnostic lowering requests, call specifications, and security policy gates
//! (`SPEC-02 §3`, `FC-01`, `FC-03`, `FC-10`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    BlockRef, BoundaryId, Chain, DiagCode, ExecutionTarget, MakinaDialect, ProgramId,
    RawCalldataPolicy,
};
use hpm_execution_ir::{BackendCapFlags, SealedCodePin};
use serde::{Deserialize, Serialize};

use crate::error::LoweringError;

/// Ethereum Mainnet USDT address flagged for zero-first approval reset & void-return ERC-20 handling.
pub const MAINNET_USDT_ADDRESS: Address = address!("dAC17F958D2ee523a2206206994597C13D831ec7");

/// Concrete EVM call opcode type encoded in Weiroll `flags[0..=1]` and checked across backends.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-bit Weiroll/EVM call-type ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    /// `0x00` — `DELEGATECALL` (FORBIDDEN on pinned Enso VM; allowlist-gated on Makina VM).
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

/// Whether a state slot is cryptographically pinned in Makina's `uint128` MSB-first bitmap, or
/// mutable strictly within an enforceable numeric `[min, max]` interval (`FC-03`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed slot commitment mutability policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgMutability {
    /// Cryptographically pinned in the Makina Merkle leaf (`bitmap` bit = 1).
    #[default]
    Pinned,
    /// Mutable runtime numeric parameter (`bitmap` bit = 0) — permitted ONLY for bounded numeric
    /// or scratch roles with an explicit enforceable `[min, max]` interval (`min <= value <= max`),
    /// NEVER for recipients, spenders, targets, tokens, selectors, or raw calldata!
    MutableBounded {
        /// Inclusive lower numeric bound enforced during lowering (`min <= max`).
        min: U256,
        /// Inclusive upper numeric bound enforced during lowering (`value <= max`).
        max: U256,
    },
}

impl ArgMutability {
    /// Constructs a bounded-mutable numeric slot policy `[min, max]`.
    #[must_use]
    pub const fn bounded(min: U256, max: U256) -> Self {
        Self::MutableBounded { min, max }
    }

    /// Constructs a bounded-mutable numeric slot policy `[0, max]`.
    #[must_use]
    pub const fn bounded_up_to(max: U256) -> Self {
        Self::MutableBounded {
            min: U256::ZERO,
            max,
        }
    }
}

/// Semantic security role of a call argument (`FC-03` checked-slot enforcement).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed security-role ontology enforcing FC-03 pinned-slot rules"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallArgRole {
    /// Fund/output recipient address (MUST be pinned canonical address!).
    Recipient,
    /// ERC-20 approved spender address (MUST be pinned canonical address!).
    Spender,
    /// External target/router/pool address (MUST be pinned canonical address!).
    TargetAddress,
    /// Token contract address (MUST be pinned canonical address!).
    TokenAddress,
    /// 4-byte selector argument (MUST be pinned!).
    Selector,
    /// Arbitrary nested calldata payload (MUST be pinned!).
    RawBytesPayload,
    /// Bounded numeric input/swap/deposit amount (may be `MutableBounded` with `[min, max]`).
    BoundedAmount,
    /// Minimum acceptable output / slippage bound (may be `MutableBounded` with `[min, max]`).
    MinOutput,
    /// CLMM tick, fee tier, or bounded protocol numeric parameter (may be `MutableBounded`).
    TickOrParam,
    /// Inclusion timestamp deadline (may be `MutableBounded`).
    Deadline,
    /// Scratch slot overwritten by an earlier command's return value (may be `MutableBounded`).
    RuntimeReturnScratch,
    /// Generic static 32-byte constant word (pinned by default; never silently unchecked).
    #[default]
    GenericStaticWord,
}

impl CallArgRole {
    /// Returns `true` iff `FC-03` forbids leaving this slot unchecked or dynamically sourced.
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

    /// Returns `true` iff this role represents an EVM 20-byte address that must occupy a canonical
    /// left-zero-padded 32-byte `StaticWord`.
    #[must_use]
    pub const fn is_address_role(self) -> bool {
        matches!(
            self,
            Self::Recipient | Self::Spender | Self::TargetAddress | Self::TokenAddress
        )
    }

    /// Returns `true` iff this role may legally carry `ArgMutability::MutableBounded { min, max }`.
    #[must_use]
    pub const fn allows_bounded_numeric_mutability(self) -> bool {
        matches!(
            self,
            Self::BoundedAmount
                | Self::MinOutput
                | Self::TickOrParam
                | Self::Deadline
                | Self::RuntimeReturnScratch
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
        /// Caller-supplied security role (overridden by canonical ABI selector derivation when stricter).
        role: CallArgRole,
        /// Pinning policy for Makina bitmap & `FC-03` numeric bound enforcement.
        mutability: ArgMutability,
    },
    /// Dynamic `bytes` payload (raw bytes before ABI length-prefixing).
    DynamicBytes {
        /// Raw dynamic byte payload.
        data: Bytes,
        /// Security role.
        role: CallArgRole,
        /// Pinning policy for Makina bitmap construction (must be `Pinned`).
        mutability: ArgMutability,
    },
    /// Already-ABI-encoded dynamic tuple/array tail bytes (32-byte word aligned, excluding the
    /// outer head offset pointer) for typed Solidity structs/arrays such as `PostConditionBundle`.
    AbiEncodedDynamicTail {
        /// Canonical ABI-encoded dynamic tuple or array body (`len % 32 == 0`).
        data: Bytes,
        /// Security role.
        role: CallArgRole,
        /// Pinning policy (MUST be `ArgMutability::Pinned`).
        mutability: ArgMutability,
    },
    /// Runtime `InTx` return value wired from an earlier call inside the same atomic bundle.
    RuntimeReturn {
        /// Zero-based index of the earlier call in `LoweringRequest::calls`.
        from_call_index: usize,
        /// Security role of the consumed value (NEVER allowed for sensitive address positions!).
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

/// What a sub-call assumes about its caller, checked against the holder's or backend's
/// [`BackendCapFlags`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed caller-context requirement switch"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerContextRequirement {
    /// Target works whoever calls it.
    #[default]
    ContextAgnostic,
    /// Target requires `msg.sender == holder` (for example `transferFrom(msg.sender, …)`): met
    /// by EOA and Safe holders; refused by every schema 1.x batch executor (see
    /// [`hpm_execution_ir::backend_capabilities`]). Schema 1.x requests spelled it
    /// `requires_origin_msg_sender`, which still deserialises to this variant.
    #[serde(alias = "requires_origin_msg_sender")]
    RequiresHolderMsgSender,
    /// Target requires `tx.origin == holder`: met only by an EOA holder, refused on a Safe.
    RequiresTxOrigin,
}

impl CallerContextRequirement {
    /// Name of the capability `flags` lack for this requirement, or `None` when they meet it.
    #[must_use]
    pub const fn missing_capability(self, flags: BackendCapFlags) -> Option<&'static str> {
        let (flag, name) = match self {
            Self::ContextAgnostic => return None,
            Self::RequiresHolderMsgSender => (
                BackendCapFlags::HOLDER_IS_MSG_SENDER,
                "HOLDER_IS_MSG_SENDER",
            ),
            Self::RequiresTxOrigin => (BackendCapFlags::HOLDER_IS_TX_ORIGIN, "HOLDER_IS_TX_ORIGIN"),
        };
        if flags.contains(flag) {
            None
        } else {
            Some(name)
        }
    }
}

impl fmt::Display for CallerContextRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ContextAgnostic => "any caller",
            Self::RequiresHolderMsgSender => "msg.sender == holder",
            Self::RequiresTxOrigin => "tx.origin == holder",
        })
    }
}

/// Refuses call `idx` with `E4005` when `flags` lack the caller context it requires.
///
/// `executor` names whoever calls the targets under `target`, for the error text.
pub(crate) fn require_caller_context(
    idx: usize,
    call: &LoweringCall,
    target: ExecutionTarget,
    flags: BackendCapFlags,
    executor: impl fmt::Display,
) -> Result<(), LoweringError> {
    let requirement = call.caller_context;
    let Some(capability) = requirement.missing_capability(flags) else {
        return Ok(());
    };
    let to = call.target;
    let detail = match requirement {
        CallerContextRequirement::RequiresTxOrigin => format!(
            "call #{idx} to {to} requires {requirement}; only an EOA sending its own transaction (RawCalldata) provides it, so {executor} is refused (fail closed)"
        ),
        CallerContextRequirement::ContextAgnostic
        | CallerContextRequirement::RequiresHolderMsgSender => format!(
            "call #{idx} to {to} requires {requirement}, but {executor} calls it instead of the signing account; use RawCalldata"
        ),
    };
    Err(LoweringError::UnsupportedCapability {
        code: DiagCode::E4005,
        target,
        capability,
        detail,
    })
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
    /// Explicitly optional non-economic reward claim (`allowFailure = true` if policy permits;
    /// MUST have `native_value == 0` so ETH can never be stranded inside Multicall3).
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
    /// Allow `allowFailure = true` ONLY on zero-value calls explicitly tagged
    /// `OptionalClaimAllowFailure`, emitting a structured warning on every such call.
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
    /// Default fail-closed: reject direct unguarded ERC-20 `transfer`/`transferFrom`/`approve`
    /// inside `Multicall3`, requiring a reverting `SafeERC20` wrapper or Weiroll/`RawCalldata`.
    #[default]
    RequireWrapperOrExplicitCheck,
    /// Explicitly opt-in: record every direct ERC-20 sub-call in warnings/manifest so simulation
    /// and post-call verification strictly decode `Result[]` and reject `false`/unexpected-empty returns.
    RecordManifestForPostVerification,
}

/// Policy governing unpinned `MutableBounded` slots and numeric `RuntimeReturn` values (`M2` / `FC-03`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed policy controlling on-chain bound enforcement for mutable/runtime slots"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpinnedSlotPolicy {
    /// Default fail-closed (`M2`): unpinned `MutableBounded` slots and numeric `RuntimeReturn`
    /// arguments are ONLY permitted when the same atomic bundle seals a 100%-pinned terminal
    /// `HpmPostConditionGuard` enforcing at least one decoded economic bound (`balanceFloors`,
    /// `maxSpends`, `balanceDeltas`, `aaveHealthChecks`, `compoundLiquidityChecks`, or `debtTokenCaps`).
    #[default]
    RequirePinnedOnchainGuardBound,
    /// Strictest mode: reject ALL unpinned `MutableBounded` slots (every slot MUST be `Pinned` in
    /// the Makina Merkle bitmap!).
    PinAllSlotsInBitmap,
}

/// Policy governing mandatory terminal `HpmPostConditionGuard` inclusion (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed FC-10 terminal post-condition guard requirement policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostConditionGuardPolicy {
    /// Default fail-closed (`FC-10`): every state-changing bundle MUST seal a terminal `STATICCALL`
    /// to `HpmPostConditionGuard` in the SAME reverting transaction (rejecting `RawCalldata`).
    #[default]
    MandatoryForStateChanges,
    /// Read-only / explicitly unguarded sequential EOA transfers (e.g., plain native ETH transfer
    /// or offchain inspection where no atomic guard is possible and operator explicitly waived it).
    AllowUnguardedSequential,
}

/// Explicit on-chain `HpmPostConditionGuard` assertion target proving an unpinned
/// `MutableBounded` or numeric `RuntimeReturn` slot is bounded in the VM (`M2` / `FC-03`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed on-chain post-condition target binding taxonomy for mutable/runtime slots"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum GuardBoundTarget {
    /// Enforced by a non-vacuous `BalanceFloorCheck` (`minPostBal >= min_bound`, `> 0`) or
    /// `BalanceDeltaCheck` (`minIncrease >= min_bound`, `> 0`) on `(token, account)`.
    OutputFloorOrDelta {
        /// Token contract address (`Address::ZERO` for native ETH).
        token: Address,
        /// Beneficiary account address.
        account: Address,
        /// Minimum enforced post-execution balance or gain (`>= 1`).
        min_bound: U256,
    },
    /// Enforced by a non-vacuous `MaxSpendCheck` (`maxSpend <= max_bound`, `< U256::MAX`) or
    /// `BalanceDeltaCheck` (`maxDecrease <= max_bound`, `< U256::MAX`) on `(token, account)`.
    MaxSpend {
        /// Token contract address (`Address::ZERO` for native ETH).
        token: Address,
        /// Spending account address.
        account: Address,
        /// Maximum permitted spend (`< U256::MAX`).
        max_bound: U256,
    },
    /// Enforced by a non-vacuous `DebtTokenCapCheck` (`maxDebtBalance <= max_debt_bound`,
    /// `< U256::MAX`) on `(debt_token, account)`.
    DebtCap {
        /// Debt token contract address.
        debt_token: Address,
        /// Borrower account address.
        account: Address,
        /// Maximum permitted post-execution debt balance (`< U256::MAX`).
        max_debt_bound: U256,
    },
    /// Enforced by a non-vacuous `AaveHealthCheck` (`minHealthFactor >= min_health_or_liquidity`)
    /// or `CompoundLiquidityCheck` (`minLiquidity >= min_health_or_liquidity`) on `(market, account)`.
    HealthTarget {
        /// Lending pool (`Aave`) or comptroller (`Compound`/`Moonwell`) address.
        market: Address,
        /// Borrower account address.
        account: Address,
        /// Minimum enforced health factor (WAD) or liquidity floor (`>= 1`).
        min_health_or_liquidity: U256,
    },
}

/// Explicit per-slot binding matching `(call_index, arg_index)` of an unpinned `MutableBounded`
/// or numeric `RuntimeReturn` argument to a concrete on-chain `HpmPostConditionGuard` check (`M2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MutableSlotGuardBinding {
    /// Zero-based index of the call inside `LoweringRequest::calls`.
    pub call_index: usize,
    /// Zero-based index of the argument inside `call.args`.
    pub arg_index: usize,
    /// Concrete non-vacuous decoded guard check target required in the terminal guard calldata.
    pub target: GuardBoundTarget,
}

/// Mandatory terminal `HpmPostConditionGuard` call sealed into the same reverting transaction (`FC-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostConditionGuardSpec {
    /// Deployed immutable `HpmPostConditionGuard` contract address (must be non-zero).
    pub guard_address: Address,
    /// Terminal `STATICCALL` invoking `HpmPostConditionGuard.assertPostConditions(...)` (or a
    /// modular `assert*` view function) with `failure_mode = MustSucceed` and `native_value = 0`.
    pub guard_call: LoweringCall,
    /// Count of enforced minimum output/balance assertions committed by `guard_call`.
    #[serde(default)]
    pub min_output_check_count: u32,
    /// Count of enforced lending health-factor band assertions committed by `guard_call`.
    #[serde(default)]
    pub health_check_count: u32,
    /// Count of enforced inclusion-time codehash pin checks committed by `guard_call`.
    #[serde(default)]
    pub codehash_pin_count: u32,
    /// Explicit bindings matching unpinned `MutableBounded` or numeric `RuntimeReturn` slots to
    /// concrete non-vacuous checks encoded inside `guard_call` (`M2`).
    #[serde(default)]
    pub slot_bindings: Vec<MutableSlotGuardBinding>,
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
    /// What this call assumes about its caller (`msg.sender` or `tx.origin` is the holder).
    pub caller_context: CallerContextRequirement,
    /// Mandatory vs explicitly optional claim failure mode.
    pub failure_mode: CallFailureMode,
}

/// Closed Makina `ICaliber.InstructionType` / `IWeirollComponent.InstructionType` enum (`0..=3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed MakinaCore Caliber & MakinaX WeirollComponent InstructionType enum"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MakinaInstructionType {
    /// `0` — `MANAGEMENT` (`managePosition(mgmtInstruction, acctInstruction)`).
    Management,
    /// `1` — `ACCOUNTING` (`accountForPosition(instruction)`).
    Accounting,
    /// `2` — `HARVEST` (`harvest(instruction, swapOrders)`).
    Harvest,
    /// `3` — `FLASHLOAN_MANAGEMENT` (`manageFlashLoan(instruction, token, amount)`).
    FlashLoanManagement,
}

impl MakinaInstructionType {
    /// Returns the exact Solidity `uint8` enum discriminant matching `ICaliber.InstructionType`
    /// and `IWeirollComponent.InstructionType`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Management => 0,
            Self::Accounting => 1,
            Self::Harvest => 2,
            Self::FlashLoanManagement => 3,
        }
    }

    /// Parses a Solidity `uint8` discriminant into [`MakinaInstructionType`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Management),
            1 => Some(Self::Accounting),
            2 => Some(Self::Harvest),
            3 => Some(Self::FlashLoanManagement),
            _ => None,
        }
    }
}

/// Swap order struct matching `ISwapModule.SwapOrder` (`Caliber.json`) and
/// `ISwapComponent.SwapOrder` (`MakinaX`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaSwapOrderSpec {
    /// External swapper protocol identifier (`uint16`).
    pub swapper_id: u16,
    /// Encoded swapper calldata (`bytes`).
    pub data: Bytes,
    /// Input token address (`address`).
    pub input_token: Address,
    /// Output token address (`address`).
    pub output_token: Address,
    /// Exact input amount (`uint256`).
    pub input_amount: U256,
    /// Minimum acceptable output amount (`uint256`).
    pub min_output_amount: U256,
}

/// Paired accounting instruction supplied alongside `MANAGEMENT` in `managePosition(mgmt, acct)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakinaPairedAccounting {
    /// Accounting group identifier (`uint256`).
    pub group_id: U256,
    /// Tokens accounted for (`address[]`).
    pub affected_tokens: Vec<Address>,
    /// Position tokens tracked (`address[]`).
    pub position_tokens: Vec<Address>,
    /// Weiroll commands for the accounting instruction.
    pub commands: Vec<B256>,
    /// Weiroll initial state array for the accounting instruction.
    pub state: Vec<Bytes>,
    /// Exact MSB-first checked state bitmap (`uint128`).
    pub state_bitmap: u128,
    /// Merkle proof verifying the accounting leaf against the same `expected_root`.
    pub merkle_proof: Vec<B256>,
}

/// Entrypoint dispatch specification matching `Caliber.sol` and `MakinaXModule.sol` 1:1.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed MakinaCoreV2 & MakinaX external entrypoint dispatch ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entrypoint", rename_all = "snake_case")]
pub enum MakinaDispatchSpec {
    /// Dispatches to `managePosition(mgmtInstruction, acctInstruction)` (`InstructionType::Management`).
    ManagePosition {
        /// Optional paired accounting instruction (when `Some`, its leaf + proof are also verified
        /// against `expected_root`; when `None`, an empty `Instruction` struct is encoded).
        paired_accounting: Option<MakinaPairedAccounting>,
    },
    /// Dispatches to `accountForPosition(instruction)` (`InstructionType::Accounting`).
    AccountForPosition,
    /// Dispatches to `harvest(instruction, swapOrders)` (`InstructionType::Harvest`).
    Harvest {
        /// Swapper orders executed alongside the harvest instruction.
        swap_orders: Vec<MakinaSwapOrderSpec>,
    },
    /// Dispatches to `manageFlashLoan(instruction, token, amount)` (`InstructionType::FlashLoanManagement`).
    ManageFlashLoan {
        /// Flash-loaned ERC-20 token address.
        token: Address,
        /// Flash-loaned token amount.
        amount: U256,
    },
}

impl MakinaDispatchSpec {
    /// Returns the required [`MakinaInstructionType`] corresponding to this entrypoint.
    #[must_use]
    pub const fn expected_instruction_type(&self) -> MakinaInstructionType {
        match self {
            Self::ManagePosition { .. } => MakinaInstructionType::Management,
            Self::AccountForPosition => MakinaInstructionType::Accounting,
            Self::Harvest { .. } => MakinaInstructionType::Harvest,
            Self::ManageFlashLoan { .. } => MakinaInstructionType::FlashLoanManagement,
        }
    }
}

/// Dialect-specific Makina instruction metadata committed into the Merkle leaf and ABI dispatch.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Makina dialect instruction-metadata ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "dialect", rename_all = "snake_case")]
pub enum MakinaInstructionMetadata {
    /// Legacy Medici v1 (`keccak256(commandsHash || stateHash || abi.encode(uint128))`).
    MediciV1,
    /// `MakinaCore` v2 `Caliber.sol` (`ICaliber.Instruction` double-hashed `OpenZeppelin` leaf
    /// with per-slot hashed `_getStateHash` and packed token-array hashes).
    MakinaCoreV2 {
        /// Caliber position identifier (`uint256`).
        position_id: U256,
        /// Whether this instruction manages a debt position (`bool`).
        is_debt: bool,
        /// Accounting group identifier (`uint256`).
        group_id: U256,
        /// Instruction type discriminant (`0=Management, 1=Accounting, 2=Harvest, 3=FlashLoanManagement`).
        instruction_type: MakinaInstructionType,
        /// Tokens whose balances are affected (`address[]`).
        affected_tokens: Vec<Address>,
        /// Tokens belonging to the managed position (`address[]`).
        position_tokens: Vec<Address>,
        /// Target Caliber entrypoint dispatch (`managePosition` / `accountForPosition` / `harvest` / `manageFlashLoan`).
        dispatch: MakinaDispatchSpec,
    },
    /// `MakinaX` Safe-module executor (`WeirollComponent.sol` + `MakinaXModule.sol`) using the
    /// exact pinned `IWeirollComponent.Instruction` double-hashed leaf and module entrypoints.
    MakinaX {
        /// Safe multisig account address controlled by the module.
        safe_account: Address,
        /// Deployed `MakinaXModule` contract address.
        module_address: Address,
        /// Position identifier (`uint256`).
        position_id: U256,
        /// Whether this instruction manages a debt position (`bool`).
        is_debt: bool,
        /// Accounting group identifier (`uint256`).
        group_id: U256,
        /// Instruction type discriminant (`0=Management, 1=Accounting, 2=Harvest, 3=FlashLoanManagement`).
        instruction_type: MakinaInstructionType,
        /// Tokens whose balances are affected (`address[]`).
        affected_tokens: Vec<Address>,
        /// Tokens belonging to the managed position (`address[]`).
        position_tokens: Vec<Address>,
        /// Target `MakinaXModule` entrypoint dispatch.
        dispatch: MakinaDispatchSpec,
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
    /// Explicit upstream async boundary IDs required to settle before broadcasting (`FC-07`).
    pub required_boundaries: Vec<BoundaryId>,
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
    /// Complete sealed proxy mode, address, selector, runtime, implementation, and Diamond facet
    /// expectations committed into `LoweredBundle::sealed_code_pins` (`FC-02` / Blocker #3).
    #[serde(default)]
    pub sealed_code_pins: Vec<SealedCodePin>,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
    /// Approval expiration Unix timestamp in seconds.
    pub expires_at_unix_secs: u64,
    /// Single-tx atomicity requirement.
    pub atomicity: AtomicityRequirement,
    /// Ordered concrete calls to lower into executable bytes.
    pub calls: Vec<LoweringCall>,
    /// Mandatory terminal `HpmPostConditionGuard` check sealed into the same reverting tx (`FC-10`).
    pub post_condition_guard: Option<PostConditionGuardSpec>,
    /// Required Makina Merkle proof & dialect metadata when `target` is `ExecutionTarget::Makina`.
    pub makina: Option<MakinaContext>,
}

/// Security policy enforced fail-closed during concrete lowering (`FC-03`, `FC-10`, & `RiskMandate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringPolicy {
    /// Raw calldata policy (`Disallowed` by default -> `E5005`).
    pub raw_calldata: RawCalldataPolicy,
    /// Explicit allowlist of immutable, stateless library addresses permitted for `DELEGATECALL`
    /// on dialects whose VM supports `DELEGATECALL` (pinned Enso Weiroll ALWAYS forbids it!).
    pub delegatecall_allowlist: BTreeSet<Address>,
    /// Optional allowlist of permitted fund recipient addresses (`CallArgRole::Recipient`).
    pub allowed_recipients: Option<BTreeSet<Address>>,
    /// Optional allowlist of permitted ERC-20 spender addresses (`CallArgRole::Spender`).
    pub allowed_spenders: Option<BTreeSet<Address>>,
    /// Optional allowlist of permitted 4-byte function selectors.
    pub allowed_selectors: Option<BTreeSet<[u8; 4]>>,
    /// Verified target/selector canonical ABI argument role table used by `FC-03` to derive
    /// authoritative sensitive positions without trusting caller-supplied role labels.
    pub verified_selector_roles: BTreeMap<(Address, [u8; 4]), Vec<CallArgRole>>,
    /// Policy for optional `Multicall3` `allowFailure = true` claims.
    pub optional_claim_policy: OptionalClaimPolicy,
    /// Policy for direct ERC-20 `transfer`/`transferFrom`/`approve` inside `Multicall3`
    /// (defaults to `RequireWrapperOrExplicitCheck`, fail-closed).
    pub erc20_return_policy: SafeErc20ReturnPolicy,
    /// Policy requiring a terminal atomic `HpmPostConditionGuard` call on state-changing bundles.
    pub post_condition_guard_policy: PostConditionGuardPolicy,
    /// Policy governing unpinned `MutableBounded` slots and numeric `RuntimeReturn` enforcement (`M2`).
    pub unpinned_slot_policy: UnpinnedSlotPolicy,
    /// Non-standard tokens requiring zero-first `approve(spender, 0)` reset.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
    /// Known non-standard void-returning ERC-20 tokens (e.g. Mainnet USDT) for which empty
    /// return bytes `[]` indicate success in Multicall3 post-verification.
    pub void_return_erc20s: BTreeSet<(Chain, Address)>,
}

/// Zero-copy borrowed call sequence with an optional trailing terminal guard call.
///
/// Avoids cloning the entire `Vec<LoweringCall>` when appending the mandatory terminal
/// `HpmPostConditionGuard` call in [`crate::lower_bundle`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct CallList<'a> {
    head: &'a [LoweringCall],
    tail: Option<&'a LoweringCall>,
}

impl<'a> CallList<'a> {
    #[inline]
    pub(crate) const fn from_slice(head: &'a [LoweringCall]) -> Self {
        Self { head, tail: None }
    }

    #[inline]
    pub(crate) const fn with_tail(head: &'a [LoweringCall], tail: &'a LoweringCall) -> Self {
        Self {
            head,
            tail: Some(tail),
        }
    }

    #[inline]
    pub(crate) const fn len(self) -> usize {
        self.head
            .len()
            .saturating_add(if self.tail.is_some() { 1 } else { 0 })
    }

    #[inline]
    pub(crate) const fn is_empty(self) -> bool {
        self.head.is_empty() && self.tail.is_none()
    }

    #[inline]
    pub(crate) fn iter(self) -> impl Iterator<Item = &'a LoweringCall> + Clone {
        self.head.iter().chain(self.tail)
    }
}

static DEFAULT_POLICY: LazyLock<LoweringPolicy> = LazyLock::new(LoweringPolicy::default);

/// Returns a shared immutable reference to the default fail-closed [`LoweringPolicy`] without
/// allocating fresh `BTreeSet`s on every lowering or estimation call.
#[must_use]
pub(crate) fn default_policy() -> &'static LoweringPolicy {
    &DEFAULT_POLICY
}

impl Default for LoweringPolicy {
    fn default() -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        let mut void_return_erc20s = BTreeSet::new();
        void_return_erc20s.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            raw_calldata: RawCalldataPolicy::Disallowed,
            delegatecall_allowlist: BTreeSet::new(),
            allowed_recipients: None,
            allowed_spenders: None,
            allowed_selectors: None,
            verified_selector_roles: BTreeMap::new(),
            optional_claim_policy: OptionalClaimPolicy::RejectAllAllowFailure,
            erc20_return_policy: SafeErc20ReturnPolicy::RequireWrapperOrExplicitCheck,
            post_condition_guard_policy: PostConditionGuardPolicy::MandatoryForStateChanges,
            unpinned_slot_policy: UnpinnedSlotPolicy::RequirePinnedOnchainGuardBound,
            zero_reset_tokens,
            void_return_erc20s,
        }
    }
}
