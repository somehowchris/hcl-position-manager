//! Cross-Chain Bridge State Indexer, Reversible `BridgeStateSnapshot`, and Monotonic
//! `SPEC-07` Finality + TLA+ `receipt_res` CAS Tracking (`SPEC-15 §3.2`, `ADR-030`).
//!
//! Covers all 11 bridge families:
//! - Canonical OP Stack (`OptimismPortal`, `L1CrossDomainMessenger`, `L1StandardBridge`,
//!   `L2ToL1MessagePasser`, `L2CrossDomainMessenger`, `L2StandardBridge`)
//! - OP Superchain (`SuperchainTokenBridge`, `L2ToL2CrossDomainMessenger`)
//! - Canonical Arbitrum (`DelayedInbox`, `Outbox`, `ArbSys`)
//! - Across v3 (`SpokePool`, `HubPool`)
//! - Circle CCTP v2 (`TokenMessengerV2`, `MessageTransmitterV2`) — preserves irreversible burn
//!   honesty (`SPEC-07 §1.4`)
//! - Stargate v2 & `LayerZero` v2 (`StargatePool`, `EndpointV2`)
//! - Chainlink CCIP (`Router`, `OffRamp`, ARM)
//! - Everclear (`EverclearSpoke`)
//! - Relay (`RelayRouter`)
//! - Hyperlane (`Mailbox`, Warp Routes, `ISM`)
//! - Wormhole (`CoreBridge`, `NTT`)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256, Keccak256, U256, address};
use alloy_sol_types::{SolEvent, sol};
use hashbrown::HashMap;
use hpm_bridge::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, BridgeProtocol, CCIP_ROUTER_BASE,
    CCIP_ROUTER_ETH, CCTP_V2_BURN_MESSAGE_MIN_LEN, CCTP_V2_MESSAGE_TRANSMITTER,
    CCTP_V2_TOKEN_MESSENGER, ConfirmationPolicy, DecodedCctpMessageReceived,
    DecodedCctpMintAndWithdraw, DecodedCctpSourceMessage, EVERCLEAR_SPOKE,
    L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L1_STANDARD_BRIDGE_BASE_ETH,
    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L2_STANDARD_BRIDGE_PREDEPLOY,
    OP_STACK_SEVEN_DAY_CHALLENGE_SECS, RELAY_ROUTER, STARGATE_V2_USDC_BASE, STARGATE_V2_USDC_ETH,
    SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY, SourceBridgeCorrelationId, b256_to_address_strict,
    canonical_usdc, cctp_domain, compute_cctp_v2_body_correlation, decode_across_fill_log,
    decode_across_source_deposit, decode_ccip_execution_state, decode_cctp_message_received,
    decode_cctp_mint_and_withdraw, decode_cctp_source_message_sent, decode_everclear_event,
    decode_hyperlane_process_id, decode_op_relayed_message, decode_stargate_oft_received,
    decode_stargate_oft_sent, decode_superchain_relayed_message, hash_cctp_v2_immutable_burn_body,
};
use hpm_domain::Chain;
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, ProtocolRiskKind, ProtocolRiskSignal, RiskSeverity,
};
use hpm_pool_state::{AddressBytes, B256Bytes, U256Bytes};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::error::ExExIndexerError;
use crate::extract::{BlockExtractionResult, Channel1LogKind};

/// OP Stack L2 `L2ToL1MessagePasser` canonical predeploy (`0x4200...0016`).
pub const OP_L2_TO_L1_MESSAGE_PASSER_PREDEPLOY: Address =
    address!("4200000000000000000000000000000000000016");

/// Arbitrum One L2 `ArbSys` precompile (`0x0000...0064`).
pub const ARBITRUM_ARBSYS_PRECOMPILE: Address =
    address!("0000000000000000000000000000000000000064");

/// `LayerZero` v2 canonical `EndpointV2` across Ethereum, Base, Optimism, and Arbitrum.
pub const LAYERZERO_ENDPOINT_V2: Address = address!("1a44076050125825900e736c501f859c50fE728c");

/// Pause mask bit 0: deposits/initiations paused.
pub const BRIDGE_PAUSE_DEPOSITS: u8 = 1 << 0;

/// Pause mask bit 1: fills/finalizations paused.
pub const BRIDGE_PAUSE_FILLS: u8 = 1 << 1;

/// Pause mask bit 2: Chainlink CCIP ARM cursed or emergency anomaly.
pub const BRIDGE_PAUSE_ARM_CURSED: u8 = 1 << 2;

/// Pause mask bit 3: Hyperlane ISM address mutated unexpectedly.
pub const BRIDGE_PAUSE_ISM_CHANGED: u8 = 1 << 3;

/// Pause mask bit 4: Optimistic bridge root bundle disputed.
pub const BRIDGE_PAUSE_ROOT_DISPUTED: u8 = 1 << 4;

/// Bridge message lifecycle stage: observed on source chain.
pub const BRIDGE_STAGE_SOURCE_OBSERVED: u8 = 0;

/// Bridge message lifecycle stage: fill observed on destination chain (unfinalized — reversible!).
pub const BRIDGE_STAGE_DEST_UNFINALIZED: u8 = 1;

/// Bridge message lifecycle stage: finalized under `ConfirmationPolicy` and claimed via CAS.
pub const BRIDGE_STAGE_FINALIZED: u8 = 2;

/// Bridge message lifecycle stage: refunded on source chain (FORBIDDEN for CCTP v2!).
pub const BRIDGE_STAGE_REFUNDED: u8 = 3;

mod bridge_sol {
    use super::sol;

    sol! {
        event MessagePassed(
            uint256 indexed nonce,
            address indexed sender,
            address indexed target,
            uint256 value,
            uint256 gasLimit,
            bytes data,
            bytes32 withdrawalHash
        );
        event WithdrawalProven(bytes32 indexed withdrawalHash, address indexed from, address indexed to);
        event WithdrawalFinalized(bytes32 indexed withdrawalHash, bool success);
        event L2ToL1Tx(
            address caller,
            address indexed destination,
            uint256 indexed hash,
            uint256 indexed position,
            uint256 arbBlockNum,
            uint256 ethBlockNum,
            uint256 timestamp,
            uint256 callvalue,
            bytes data
        );
        event OutBoxTransactionExecuted(
            address indexed to,
            address indexed l2Sender,
            uint256 indexed zero,
            uint256 transactionIndex
        );
        event PausedDeposits(bool isPaused);
        event PausedFills(bool isPaused);
        event RootBundleDisputed(address indexed disputer, uint256 requestTime);
        event Paused(address account);
        event Unpaused(address account);
        event Cursed(bytes32 subject);
        event Uncursed(bytes32 subject);
        event IsmSet(address indexed ism);
        event PacketSent(bytes encodedPayload, bytes options, address sendLibrary);
        event PacketDelivered(uint32 srcEid, bytes32 sender, uint64 nonce, address receiver);
        event LogMessagePublished(
            address indexed sender,
            uint64 sequence,
            uint32 nonce,
            bytes payload,
            uint8 consistencyLevel
        );
        event InboundQueued(bytes32 digest);
        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );
    }
}

/// Compact 1-byte bridge protocol tag spanning all 9 `hpm-bridge` protocols plus canonical
/// Arbitrum and Wormhole (`SPEC-15 §3.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed eleven-protocol bridge ontology matching SPEC-15 §3.2"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BridgeProtocolTag {
    /// Across v3 (`SpokePool` / `HubPool`).
    AcrossV3 = 0,
    /// Circle CCTP v2 (`TokenMessengerV2` / `MessageTransmitterV2`).
    CctpV2 = 1,
    /// Stargate v2 / `LayerZero` v2 OFT.
    StargateV2 = 2,
    /// Chainlink CCIP (`Router` / `OffRamp` / ARM).
    ChainlinkCcip = 3,
    /// Everclear (`EverclearSpoke`).
    Everclear = 4,
    /// Relay (`RelayRouter`).
    Relay = 5,
    /// Hyperlane (`Mailbox` / Warp Routes / `ISM`).
    Hyperlane = 6,
    /// OP Superchain (`SuperchainTokenBridge` / `L2ToL2CrossDomainMessenger`).
    SuperchainErc20 = 7,
    /// Canonical OP Stack (`OptimismPortal` / `L1StandardBridge` / `L2ToL1MessagePasser`).
    NativeOpStack = 8,
    /// Canonical Arbitrum (`DelayedInbox` / `Outbox` / `ArbSys`).
    ArbitrumCanonical = 9,
    /// Wormhole (`CoreBridge` / `NTT`).
    WormholeExtended = 10,
}

impl BridgeProtocolTag {
    /// Compact `u8` discriminant without `as` casts.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::AcrossV3 => 0,
            Self::CctpV2 => 1,
            Self::StargateV2 => 2,
            Self::ChainlinkCcip => 3,
            Self::Everclear => 4,
            Self::Relay => 5,
            Self::Hyperlane => 6,
            Self::SuperchainErc20 => 7,
            Self::NativeOpStack => 8,
            Self::ArbitrumCanonical => 9,
            Self::WormholeExtended => 10,
        }
    }

    /// Converts a compact `u8` discriminant back into [`BridgeProtocolTag`].
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::AcrossV3),
            1 => Some(Self::CctpV2),
            2 => Some(Self::StargateV2),
            3 => Some(Self::ChainlinkCcip),
            4 => Some(Self::Everclear),
            5 => Some(Self::Relay),
            6 => Some(Self::Hyperlane),
            7 => Some(Self::SuperchainErc20),
            8 => Some(Self::NativeOpStack),
            9 => Some(Self::ArbitrumCanonical),
            10 => Some(Self::WormholeExtended),
            _ => None,
        }
    }

    /// Converts an `hpm_bridge::BridgeProtocol` into its [`BridgeProtocolTag`].
    #[must_use]
    pub const fn from_hpm_bridge(p: BridgeProtocol) -> Self {
        match p {
            BridgeProtocol::AcrossV3 => Self::AcrossV3,
            BridgeProtocol::CctpV2 => Self::CctpV2,
            BridgeProtocol::StargateV2 => Self::StargateV2,
            BridgeProtocol::ChainlinkCcip => Self::ChainlinkCcip,
            BridgeProtocol::Everclear => Self::Everclear,
            BridgeProtocol::Relay => Self::Relay,
            BridgeProtocol::Hyperlane => Self::Hyperlane,
            BridgeProtocol::SuperchainErc20 => Self::SuperchainErc20,
            BridgeProtocol::NativeOpStack => Self::NativeOpStack,
        }
    }
}

#[expect(
    missing_debug_implementations,
    reason = "rkyv Archive derive generates internal unit Resolver structs for POD mirrors"
)]
mod pod_rkyv {
    use core::marker::PhantomData;
    use core::mem::offset_of;

    use hpm_pool_state::{AddressBytes, B256Bytes, U256Bytes};
    use rkyv::rancor::Fallible;
    use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
    use rkyv::{Archive, Place, Serialize as RkyvSerialize};

    use super::{
        ArchivedBridgeCorridorState, ArchivedInFlightBridgeMessage, BridgeCorridorState,
        InFlightBridgeMessage,
    };

    /// Binary-tree `#[repr(C)]` POD building blocks (`align = 1`, zero array loops).
    ///
    /// `bytecheck`'s blanket `CheckBytes` for `[T; N]` loops `0..N`, overflowing LLVM's inline
    /// budget across `BridgeStateSnapshot`'s fixed-byte fields and leaving `O(N)` non-inlined
    /// byte loops on every archived slice. Nested 2-field `#[repr(C)]` tuples preserve bit-for-bit
    /// identical `rkyv` wire layout while folding every level bottom-up to `Ok(())`.
    macro_rules! def_pod_pair {
        ($name:ident, $inner:ty) => {
            #[repr(C)]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
            #[rkyv(derive(Clone, Copy, Debug, PartialEq, Eq))]
            pub struct $name($inner, $inner);
        };
    }

    def_pod_pair!(Bytes2, u8);
    def_pod_pair!(Bytes4, Bytes2);
    def_pod_pair!(Bytes8, Bytes4);
    def_pod_pair!(Bytes16, Bytes8);

    /// Wire-identical `#[repr(C)]` 20-byte (`align = 1`) POD archived representation for
    /// [`AddressBytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes20, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes20(Bytes16, Bytes4);

    /// Wire-identical `#[repr(C)]` 32-byte (`align = 1`) POD archived representation for
    /// [`B256Bytes`] and [`U256Bytes`].
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodBytes32, derive(Clone, Copy, Debug, PartialEq, Eq))]
    pub struct RawBytes32(Bytes16, Bytes16);

    /// Wire-identical `#[repr(C)]` 2-tuple POD wrapper matching `rkyv::tuple::ArchivedTuple2`.
    #[repr(C)]
    #[expect(
        dead_code,
        unreachable_pub,
        reason = "rkyv Archive schema carrier; only generated ArchivedPodPair is publicly exported"
    )]
    #[derive(Clone, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodPair)]
    pub struct RawPair<L, R>(pub L, pub R);

    /// Wire-identical archived POD mirror of [`BridgeCorridorState`] (zero `[u8; N]` array loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodCorridor)]
    pub struct PodCorridor {
        /// Encoded protocol tag discriminant.
        pub protocol_tag: u8,
        /// Source EVM chain ID.
        pub src_chain_id: u64,
        /// Destination EVM chain ID.
        pub dst_chain_id: u64,
        /// Primary bridge contract address.
        pub contract: RawBytes20,
        /// Bridged token address.
        pub token: RawBytes20,
        /// Available bridge liquidity.
        pub available_liquidity: RawBytes32,
        /// Remaining token-bucket rate-limit capacity.
        pub rate_limit_remaining: RawBytes32,
        /// Maximum token-bucket rate-limit capacity.
        pub rate_limit_capacity: RawBytes32,
        /// Current dynamic bridge fee in basis points.
        pub dynamic_fee_bps: u32,
        /// Operational pause/risk bitmask.
        pub pause_mask: u8,
        /// Withdrawal/dispute challenge window in seconds.
        pub challenge_window_secs: u64,
    }

    /// Wire-identical archived POD mirror of [`InFlightBridgeMessage`] (zero `[u8; N]` loops).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Archive)]
    #[rkyv(archived = ArchivedPodMessage)]
    pub struct PodMessage {
        /// Encoded protocol tag discriminant.
        pub protocol_tag: u8,
        /// Canonical correlation key.
        pub correlation_key: RawBytes32,
        /// Source EVM chain ID.
        pub src_chain_id: u64,
        /// Destination EVM chain ID.
        pub dst_chain_id: u64,
        /// Transferred token address.
        pub token: RawBytes20,
        /// Bridged amount in smallest token units.
        pub amount: RawBytes32,
        /// Destination recipient address.
        pub recipient: RawBytes20,
        /// Canonical block number of latest observation.
        pub observed_block: u64,
        /// Canonical block hash of latest observation.
        pub observed_block_hash: RawBytes32,
        /// Fill deadline or challenge-window expiry timestamp in seconds.
        pub deadline_or_challenge_unix_secs: u64,
        /// Lifecycle stage discriminant.
        pub stage: u8,
    }

    macro_rules! assert_pod_layout {
        ($pod:ty, $legacy:ty, $($field:ident),+ $(,)?) => {
            assert!(
                size_of::<$pod>() == size_of::<$legacy>(),
                "POD mirror archived size must match legacy archived size"
            );
            assert!(
                align_of::<$pod>() == align_of::<$legacy>(),
                "POD mirror archived alignment must match legacy archived alignment"
            );
            $(
                assert!(
                    offset_of!($pod, $field) == offset_of!($legacy, $field),
                    "POD mirror field offset must match legacy archived offset"
                );
            )+
        };
    }

    const _: () = {
        assert_pod_layout!(
            ArchivedPodCorridor,
            ArchivedBridgeCorridorState,
            protocol_tag,
            src_chain_id,
            dst_chain_id,
            contract,
            token,
            available_liquidity,
            rate_limit_remaining,
            rate_limit_capacity,
            dynamic_fee_bps,
            pause_mask,
            challenge_window_secs,
        );
        assert_pod_layout!(
            ArchivedPodMessage,
            ArchivedInFlightBridgeMessage,
            protocol_tag,
            correlation_key,
            src_chain_id,
            dst_chain_id,
            token,
            amount,
            recipient,
            observed_block,
            observed_block_hash,
            deadline_or_challenge_unix_secs,
            stage,
        );
    };

    #[inline]
    const fn unpack_a4(v: ArchivedBytes4) -> [u8; 4] {
        let ArchivedBytes4(ArchivedBytes2(b0, b1), ArchivedBytes2(b2, b3)) = v;
        [b0, b1, b2, b3]
    }

    #[inline]
    const fn unpack_a8(v: ArchivedBytes8) -> [u8; 8] {
        let [b0, b1, b2, b3] = unpack_a4(v.0);
        let [b4, b5, b6, b7] = unpack_a4(v.1);
        [b0, b1, b2, b3, b4, b5, b6, b7]
    }

    #[inline]
    const fn unpack_a16(v: ArchivedBytes16) -> [u8; 16] {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = unpack_a8(v.0);
        let [b8, b9, b10, b11, b12, b13, b14, b15] = unpack_a8(v.1);
        [
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
        ]
    }

    impl ArchivedPodBytes20 {
        /// Reads the archived 20-byte array in identical byte order without branches.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 20] {
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = unpack_a16(self.0);
            let [b16, b17, b18, b19] = unpack_a4(self.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19,
            ]
        }
    }

    impl ArchivedPodBytes32 {
        /// Reads the archived 32-byte array in identical byte order without branches.
        #[inline]
        #[must_use]
        pub const fn to_bytes(self) -> [u8; 32] {
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = unpack_a16(self.0);
            let [
                b16,
                b17,
                b18,
                b19,
                b20,
                b21,
                b22,
                b23,
                b24,
                b25,
                b26,
                b27,
                b28,
                b29,
                b30,
                b31,
            ] = unpack_a16(self.1);
            [
                b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
                b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
            ]
        }
    }

    /// Infallible element decoding trait for zero-`unsafe` wire-identical POD slice adapters.
    pub trait PodElem<O>: Archive + Sized {
        fn decode(archived: &Self::Archived) -> O;
    }

    impl PodElem<Self> for u8 {
        #[inline]
        fn decode(a: &Self::Archived) -> Self {
            *a
        }
    }

    impl PodElem<AddressBytes> for RawBytes20 {
        #[inline]
        fn decode(a: &Self::Archived) -> AddressBytes {
            AddressBytes(a.to_bytes())
        }
    }

    impl PodElem<B256Bytes> for RawBytes32 {
        #[inline]
        fn decode(a: &Self::Archived) -> B256Bytes {
            B256Bytes(a.to_bytes())
        }
    }

    impl PodElem<BridgeCorridorState> for PodCorridor {
        #[inline]
        fn decode(a: &Self::Archived) -> BridgeCorridorState {
            BridgeCorridorState {
                protocol_tag: a.protocol_tag,
                src_chain_id: a.src_chain_id.to_native(),
                dst_chain_id: a.dst_chain_id.to_native(),
                contract: AddressBytes(a.contract.to_bytes()),
                token: AddressBytes(a.token.to_bytes()),
                available_liquidity: U256Bytes(a.available_liquidity.to_bytes()),
                rate_limit_remaining: U256Bytes(a.rate_limit_remaining.to_bytes()),
                rate_limit_capacity: U256Bytes(a.rate_limit_capacity.to_bytes()),
                dynamic_fee_bps: a.dynamic_fee_bps.to_native(),
                pause_mask: a.pause_mask,
                challenge_window_secs: a.challenge_window_secs.to_native(),
            }
        }
    }

    impl PodElem<InFlightBridgeMessage> for PodMessage {
        #[inline]
        fn decode(a: &Self::Archived) -> InFlightBridgeMessage {
            InFlightBridgeMessage {
                protocol_tag: a.protocol_tag,
                correlation_key: B256Bytes(a.correlation_key.to_bytes()),
                src_chain_id: a.src_chain_id.to_native(),
                dst_chain_id: a.dst_chain_id.to_native(),
                token: AddressBytes(a.token.to_bytes()),
                amount: U256Bytes(a.amount.to_bytes()),
                recipient: AddressBytes(a.recipient.to_bytes()),
                observed_block: a.observed_block.to_native(),
                observed_block_hash: B256Bytes(a.observed_block_hash.to_bytes()),
                deadline_or_challenge_unix_secs: a.deadline_or_challenge_unix_secs.to_native(),
                stage: a.stage,
            }
        }
    }

    impl<P: PodElem<O>, O> PodElem<Option<O>> for Option<P> {
        #[inline]
        fn decode(a: &Self::Archived) -> Option<O> {
            a.as_ref().map(P::decode)
        }
    }

    /// Zero-`unsafe` element adapter used exclusively inside [`VecPodMap`].
    #[derive(Debug)]
    pub struct PodElemRkyv<P>(PhantomData<P>);

    impl<P: PodElem<O>, O> ArchiveWith<O> for PodElemRkyv<P> {
        type Archived = P::Archived;
        type Resolver = ();

        #[inline]
        fn resolve_with(_field: &O, (): Self::Resolver, _out: Place<Self::Archived>) {}
    }

    /// Zero-`unsafe` 2-tuple element adapter used exclusively inside [`VecPodMap`].
    #[derive(Debug)]
    pub struct PairPodRkyv<L, R>(PhantomData<(L, R)>);

    impl<L: PodElem<LO>, R: PodElem<RO>, LO, RO> ArchiveWith<(LO, RO)> for PairPodRkyv<L, R> {
        type Archived = ArchivedPodPair<L, R>;
        type Resolver = ();

        #[inline]
        fn resolve_with(_field: &(LO, RO), (): Self::Resolver, _out: Place<Self::Archived>) {}
    }

    /// Marker trait for adapters whose `Archived` wire layout is bit-for-bit identical to
    /// `<O as Archive>::Archived`, letting [`VecPodMap`] delegate serialization to
    /// `ArchivedVec::serialize_from_slice` with zero `unsafe`, zero serialization regression, and
    /// infallible `TrustedLen` slice decoding.
    pub trait WireIdenticalPod<O: Archive>: ArchiveWith<O> {
        const LAYOUT_ASSERT: () = {
            assert!(
                size_of::<Self::Archived>() == size_of::<O::Archived>(),
                "POD adapter archived size must match legacy archived size",
            );
            assert!(
                align_of::<Self::Archived>() == align_of::<O::Archived>(),
                "POD adapter archived alignment must match legacy archived alignment",
            );
        };

        fn decode_elem(archived: &Self::Archived) -> O;
    }

    impl<P: PodElem<O>, O: Archive> WireIdenticalPod<O> for PodElemRkyv<P> {
        #[inline]
        fn decode_elem(archived: &Self::Archived) -> O {
            P::decode(archived)
        }
    }

    impl<L: PodElem<LO>, R: PodElem<RO>, LO: Archive, RO: Archive> WireIdenticalPod<(LO, RO)>
        for PairPodRkyv<L, R>
    {
        #[inline]
        fn decode_elem(archived: &Self::Archived) -> (LO, RO) {
            (L::decode(&archived.0), R::decode(&archived.1))
        }
    }

    /// Zero-scratch, serialization-preserving `rkyv::with` adapter for `Vec<O>`.
    #[derive(Debug)]
    pub struct VecPodMap<A>(PhantomData<A>);

    impl<A: ArchiveWith<O>, O> ArchiveWith<Vec<O>> for VecPodMap<A> {
        type Archived = rkyv::vec::ArchivedVec<A::Archived>;
        type Resolver = rkyv::vec::VecResolver;

        #[inline]
        fn resolve_with(field: &Vec<O>, resolver: Self::Resolver, out: Place<Self::Archived>) {
            rkyv::vec::ArchivedVec::resolve_from_len(field.len(), resolver, out);
        }
    }

    impl<A, O, S> SerializeWith<Vec<O>, S> for VecPodMap<A>
    where
        O: RkyvSerialize<S>,
        A: WireIdenticalPod<O>,
        S: Fallible + rkyv::ser::Allocator + rkyv::ser::Writer + ?Sized,
    {
        #[inline]
        fn serialize_with(field: &Vec<O>, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
            let () = A::LAYOUT_ASSERT;
            rkyv::vec::ArchivedVec::serialize_from_slice(field.as_slice(), serializer)
        }
    }

    impl<A, O, D> DeserializeWith<rkyv::vec::ArchivedVec<A::Archived>, Vec<O>, D> for VecPodMap<A>
    where
        O: Archive,
        A: WireIdenticalPod<O>,
        D: Fallible + ?Sized,
    {
        #[inline]
        fn deserialize_with(
            field: &rkyv::vec::ArchivedVec<A::Archived>,
            _deserializer: &mut D,
        ) -> Result<Vec<O>, D::Error> {
            Ok(field.as_slice().iter().map(A::decode_elem).collect())
        }
    }
}

pub use pod_rkyv::{
    ArchivedPodBytes20, ArchivedPodBytes32, ArchivedPodCorridor, ArchivedPodMessage,
    ArchivedPodPair,
};
use pod_rkyv::{
    PairPodRkyv, PodCorridor, PodElemRkyv, PodMessage, RawBytes20, RawBytes32, VecPodMap,
};

/// Live liquidity, rate-limit, fee, pause, and challenge-window telemetry for one bridge corridor
/// (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeCorridorState {
    /// Encoded [`BridgeProtocolTag`] discriminant.
    pub protocol_tag: u8,
    /// Source EVM chain ID.
    pub src_chain_id: u64,
    /// Destination EVM chain ID (`0` when broadcast/multi-destination).
    pub dst_chain_id: u64,
    /// Primary bridge contract address on the indexed chain.
    pub contract: AddressBytes,
    /// Bridged asset address (`Address::ZERO` for native ETH or message-only corridors).
    pub token: AddressBytes,
    /// Live available bridge liquidity on this corridor.
    pub available_liquidity: U256Bytes,
    /// Remaining token-bucket rate-limit capacity (e.g. CCIP / Wormhole NTT).
    pub rate_limit_remaining: U256Bytes,
    /// Maximum token-bucket rate-limit capacity.
    pub rate_limit_capacity: U256Bytes,
    /// Current dynamic bridge fee in basis points.
    pub dynamic_fee_bps: u32,
    /// Operational pause/risk bitmask (`BRIDGE_PAUSE_*`).
    pub pause_mask: u8,
    /// Withdrawal/dispute challenge window duration in seconds (e.g. `604_800` for OP/Arb L2->L1).
    pub challenge_window_secs: u64,
}

/// In-flight cross-chain bridge transfer or message tracked across source and destination blocks
/// (`SPEC-15 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct InFlightBridgeMessage {
    /// Encoded [`BridgeProtocolTag`] discriminant.
    pub protocol_tag: u8,
    /// Canonical correlation key aligned 1:1 with `hpm_bridge::SourceBridgeCorrelationId`.
    pub correlation_key: B256Bytes,
    /// Source EVM chain ID.
    pub src_chain_id: u64,
    /// Destination EVM chain ID.
    pub dst_chain_id: u64,
    /// Transferred token address (`Address::ZERO` for native ETH or generic messages).
    pub token: AddressBytes,
    /// Bridged amount in smallest token units.
    pub amount: U256Bytes,
    /// Destination recipient address.
    pub recipient: AddressBytes,
    /// Canonical block number at which the latest lifecycle stage was observed.
    pub observed_block: u64,
    /// Canonical block hash at which the latest lifecycle stage was observed.
    pub observed_block_hash: B256Bytes,
    /// Fill deadline or L2->L1 challenge-window expiry Unix timestamp in seconds.
    pub deadline_or_challenge_unix_secs: u64,
    /// Lifecycle stage (`0 = SourceObserved`, `1 = DestObservedUnfinalized`, `2 = Finalized`,
    /// `3 = Refunded`).
    pub stage: u8,
}

/// Immutable, `rkyv`-archivable bridge state snapshot published alongside `PoolSnapshot` v8
/// (`SPEC-15 §5.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Indexed bridge corridor states.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodCorridor>>)]
    pub corridors: Vec<BridgeCorridorState>,
    /// Observed in-flight, unfinalized, and finalized bridge messages.
    #[rkyv(with = VecPodMap<PodElemRkyv<PodMessage>>)]
    pub in_flight_messages: Vec<InFlightBridgeMessage>,
}

impl BridgeStateSnapshot {
    /// Creates an empty [`BridgeStateSnapshot`] pinned to `(chain, block_number, block_hash)`.
    #[must_use]
    pub const fn empty(chain: Chain, block_number: u64, block_hash: B256Bytes) -> Self {
        Self {
            chain_id: chain.chain_id().0,
            block_number,
            block_hash,
            corridors: Vec::new(),
            in_flight_messages: Vec::new(),
        }
    }

    /// Serializes this snapshot into aligned `rkyv 0.8.18` bytes in a single pre-sized allocation.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExIndexerError> {
        let cap = self
            .corridors
            .len()
            .saturating_mul(size_of::<ArchivedPodCorridor>())
            .saturating_add(
                self.in_flight_messages
                    .len()
                    .saturating_mul(size_of::<ArchivedPodMessage>()),
            )
            .saturating_add(size_of::<ArchivedBridgeStateSnapshot>())
            .saturating_add(64);
        rkyv::api::high::to_bytes_in::<_, RkyvError>(self, AlignedVec::<16>::with_capacity(cap))
            .map_err(|e| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize bridge snapshot: {e}"))
            })
    }

    /// Validates (`bytecheck`) and borrows a zero-copy [`ArchivedBridgeStateSnapshot`] from
    /// 16-byte aligned `rkyv` bytes in `O(1)` time without per-element array loops.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `bytecheck` fails.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedBridgeStateSnapshot, ExExIndexerError> {
        rkyv::access::<ArchivedBridgeStateSnapshot, RkyvError>(bytes).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("bridge snapshot bytecheck: {e}"))
        })
    }

    /// Validates (`bytecheck`) and deserializes a [`BridgeStateSnapshot`] from raw `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `bytecheck` fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        let archived = Self::access_archived(bytes)?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("bridge snapshot deserialize: {e}"))
        })
    }

    /// Persists this snapshot crash-atomically (`tmp -> sync_all -> rename -> parent dir sync_all`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Io`] or [`ExExIndexerError::WalOrCheckpointCorrupt`] on failure.
    pub fn write_rkyv_file(&self, path: &Path) -> Result<(), ExExIndexerError> {
        let bytes = self.to_rkyv_bytes()?;
        write_bytes_crash_atomic(path, bytes.as_slice())
    }
}

/// Reversible per-block bridge undo record stored inside `exex_bridge_undo` (`SPEC-15 §4.3.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeBlockUndo {
    /// Block height being reversed.
    pub block_number: u64,
    /// Previous snapshot block number.
    pub prev_block_number: u64,
    /// Previous snapshot block hash.
    pub prev_block_hash: B256Bytes,
    /// Corridors overwritten or inserted during this block: `(corridor_key, prev_state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, Option<PodCorridor>>>)]
    pub corridor_diffs: Vec<(B256Bytes, Option<BridgeCorridorState>)>,
    /// In-flight messages overwritten or inserted during this block:
    /// `(correlation_key, prev_message)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, Option<PodMessage>>>)]
    pub message_diffs: Vec<(B256Bytes, Option<InFlightBridgeMessage>)>,
}

impl BridgeBlockUndo {
    /// Validates (`bytecheck`) and borrows a zero-copy [`ArchivedBridgeBlockUndo`] from 16-byte
    /// aligned `rkyv` bytes without per-element fixed-byte array loops.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `bytecheck` fails.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedBridgeBlockUndo, ExExIndexerError> {
        rkyv::access::<ArchivedBridgeBlockUndo, RkyvError>(bytes).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("bridge undo bytecheck: {e}"))
        })
    }
}

/// Outcome of enforcing `SPEC-07` [`ConfirmationPolicy`] + monotonic TLA+ `receipt_res` CAS.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-outcome finality and monotonic receipt_res CAS result"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeReceiptCasOutcome {
    /// Message met `ConfirmationPolicy` and this saga won the monotonic `receipt_res` CAS!
    Claimed,
    /// Message was already finalized and owned by the same `owner_saga_id` (idempotent).
    AlreadyOwned,
    /// Another saga already won the monotonic `receipt_res` CAS (prevents double credit!).
    AlreadyClaimedByOther {
        /// Owning saga ID that won the CAS.
        existing_owner: B256,
    },
    /// Message is not yet observed on destination or has not reached `ConfirmationPolicy` depth.
    AwaitingFinality,
}

/// Output of one block's bridge indexing pass.
#[derive(Clone, Debug, Default)]
pub struct BridgeBlockOutcome {
    /// High-priority `lane_id = 0` bridge risk signals (pauses, ARM curse, ISM drift, disputes).
    pub risk_signals: Vec<ProtocolRiskSignal>,
    /// Reversible undo record for `exex_bridge_undo`.
    pub undo: BridgeBlockUndo,
}

/// Complete serializable state snapshot of [`BridgeStateIndexer`] (`D1-05`).
///
/// Persisted atomically alongside the `redb` WAL checkpoint so registered contracts, corridor
/// states, in-flight messages, and monotonic `receipt_res` CAS reservations survive warm restarts
/// intact (`SPEC-15 §4.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BridgeIndexerStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Registered authentic bridge contracts `(address, protocol_tag)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes20, u8>>)]
    pub contract_protocols: Vec<(AddressBytes, u8)>,
    /// Keyed corridor states `(corridor_key, state)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, PodCorridor>>)]
    pub corridors: Vec<(B256Bytes, BridgeCorridorState)>,
    /// Keyed in-flight / unfinalized / finalized messages `(correlation_key, msg)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, PodMessage>>)]
    pub messages: Vec<(B256Bytes, InFlightBridgeMessage)>,
    /// Monotonic global `receipt_res` CAS ownership entries `(correlation_key, owner_saga_id)`.
    #[rkyv(with = VecPodMap<PairPodRkyv<RawBytes32, RawBytes32>>)]
    pub reserved_receipts: Vec<(B256Bytes, B256Bytes)>,
}

impl BridgeIndexerStateSnapshot {
    /// Serializes this full indexer state snapshot into aligned `rkyv 0.8.18` bytes in a single
    /// pre-sized allocation with zero `Arena` scratch and zero `Share` overhead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExIndexerError> {
        let cap = self
            .contract_protocols
            .len()
            .saturating_mul(size_of::<ArchivedPodPair<RawBytes20, u8>>())
            .saturating_add(
                self.corridors
                    .len()
                    .saturating_mul(size_of::<ArchivedPodPair<RawBytes32, PodCorridor>>()),
            )
            .saturating_add(
                self.messages
                    .len()
                    .saturating_mul(size_of::<ArchivedPodPair<RawBytes32, PodMessage>>()),
            )
            .saturating_add(
                self.reserved_receipts
                    .len()
                    .saturating_mul(size_of::<ArchivedPodPair<RawBytes32, RawBytes32>>()),
            )
            .saturating_add(size_of::<ArchivedBridgeIndexerStateSnapshot>())
            .saturating_add(128);
        rkyv::api::high::to_bytes_in::<_, RkyvError>(self, AlignedVec::<16>::with_capacity(cap))
            .map_err(|e| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "serialize bridge indexer state: {e}"
                ))
            })
    }

    /// Validates (`bytecheck`) and borrows a zero-copy [`ArchivedBridgeIndexerStateSnapshot`]
    /// from 16-byte aligned `rkyv` bytes in `O(1)` time without per-element array loops.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `bytecheck` fails.
    pub fn access_archived(
        bytes: &[u8],
    ) -> Result<&ArchivedBridgeIndexerStateSnapshot, ExExIndexerError> {
        rkyv::access::<ArchivedBridgeIndexerStateSnapshot, RkyvError>(bytes).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("bridge indexer state bytecheck: {e}"))
        })
    }
}

/// Live cross-chain bridge state indexer maintaining corridor liquidity/pauses/challenge windows,
/// deposit->fill correlation, `ConfirmationPolicy` finality gating, and monotonic `receipt_res`
/// CAS.
#[derive(Clone, Debug)]
pub struct BridgeStateIndexer {
    chain: Chain,
    block_number: u64,
    block_hash: B256Bytes,
    contract_protocols: BTreeMap<Address, BridgeProtocolTag>,
    corridors: BTreeMap<B256, BridgeCorridorState>,
    messages: BTreeMap<B256, InFlightBridgeMessage>,
    /// Monotonic global `receipt_res` CAS map (`correlation_key -> owner_saga_id`).
    /// Never decremented or overwritten once claimed for a finalized fill!
    reserved_receipts: BTreeMap<B256, B256>,
    state_epoch: u64,
}

impl BridgeStateIndexer {
    /// Creates a new [`BridgeStateIndexer`] pre-seeded with canonical verified bridge contracts
    /// for `chain`.
    #[must_use]
    pub fn for_chain(chain: Chain) -> Self {
        let mut contract_protocols = BTreeMap::new();
        contract_protocols.insert(CCTP_V2_TOKEN_MESSENGER, BridgeProtocolTag::CctpV2);
        contract_protocols.insert(CCTP_V2_MESSAGE_TRANSMITTER, BridgeProtocolTag::CctpV2);
        contract_protocols.insert(EVERCLEAR_SPOKE, BridgeProtocolTag::Everclear);
        contract_protocols.insert(RELAY_ROUTER, BridgeProtocolTag::Relay);
        contract_protocols.insert(LAYERZERO_ENDPOINT_V2, BridgeProtocolTag::StargateV2);

        match chain {
            Chain::EthereumMainnet => {
                contract_protocols.insert(ACROSS_V3_SPOKEPOOL_ETH, BridgeProtocolTag::AcrossV3);
                contract_protocols.insert(STARGATE_V2_USDC_ETH, BridgeProtocolTag::StargateV2);
                contract_protocols.insert(CCIP_ROUTER_ETH, BridgeProtocolTag::ChainlinkCcip);
                contract_protocols.insert(
                    OP_L1_STANDARD_BRIDGE_BASE_ETH,
                    BridgeProtocolTag::NativeOpStack,
                );
            }
            Chain::Base => {
                contract_protocols.insert(ACROSS_V3_SPOKEPOOL_BASE, BridgeProtocolTag::AcrossV3);
                contract_protocols.insert(STARGATE_V2_USDC_BASE, BridgeProtocolTag::StargateV2);
                contract_protocols.insert(CCIP_ROUTER_BASE, BridgeProtocolTag::ChainlinkCcip);
                contract_protocols.insert(
                    OP_L2_STANDARD_BRIDGE_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    OP_L2_TO_L1_MESSAGE_PASSER_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
                    BridgeProtocolTag::SuperchainErc20,
                );
                contract_protocols.insert(
                    L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
                    BridgeProtocolTag::SuperchainErc20,
                );
            }
            Chain::Optimism => {
                contract_protocols.insert(
                    OP_L2_STANDARD_BRIDGE_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    OP_L2_TO_L1_MESSAGE_PASSER_PREDEPLOY,
                    BridgeProtocolTag::NativeOpStack,
                );
                contract_protocols.insert(
                    SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
                    BridgeProtocolTag::SuperchainErc20,
                );
                contract_protocols.insert(
                    L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
                    BridgeProtocolTag::SuperchainErc20,
                );
            }
            Chain::ArbitrumOne => {
                contract_protocols.insert(
                    ARBITRUM_ARBSYS_PRECOMPILE,
                    BridgeProtocolTag::ArbitrumCanonical,
                );
            }
        }

        Self {
            chain,
            block_number: 0,
            block_hash: B256Bytes::default(),
            contract_protocols,
            corridors: BTreeMap::new(),
            messages: BTreeMap::new(),
            reserved_receipts: BTreeMap::new(),
            state_epoch: 0,
        }
    }

    /// Registers an additional bridge contract (e.g., L1 `OptimismPortal`, Arbitrum `Inbox`/
    /// `Outbox`, Hyperlane `Mailbox`, or Wormhole `NTT` manager) on this chain.
    pub fn register_bridge_contract(&mut self, address: Address, protocol: BridgeProtocolTag) {
        self.contract_protocols.insert(address, protocol);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Seeds or updates a corridor baseline entry.
    pub fn upsert_corridor(&mut self, corridor: BridgeCorridorState) {
        let key = corridor_key(
            corridor.protocol_tag,
            corridor.contract.to_address(),
            corridor.token.to_address(),
        );
        self.corridors.insert(key, corridor);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Monotonic state mutation counter used to persist dirty bridge state alongside WAL commits.
    #[must_use]
    pub const fn state_epoch(&self) -> u64 {
        self.state_epoch
    }

    /// Synchronizes the head `(block_number, block_hash)` after warm restart recovery.
    pub const fn set_head(&mut self, block_number: u64, block_hash: B256Bytes) {
        self.block_number = block_number;
        self.block_hash = block_hash;
    }

    /// Captures a complete serializable [`BridgeIndexerStateSnapshot`] including registered
    /// contracts, corridors, in-flight messages, and monotonic `receipt_res` CAS reservations.
    #[must_use]
    pub fn full_state_snapshot(&self) -> BridgeIndexerStateSnapshot {
        BridgeIndexerStateSnapshot {
            chain_id: self.chain.chain_id().0,
            block_number: self.block_number,
            block_hash: self.block_hash,
            contract_protocols: self
                .contract_protocols
                .iter()
                .map(|(&addr, &proto)| (AddressBytes::from(addr), proto.as_u8()))
                .collect(),
            corridors: self
                .corridors
                .iter()
                .map(|(&k, &v)| (B256Bytes::from(k), v))
                .collect(),
            messages: self
                .messages
                .iter()
                .map(|(&k, &v)| (B256Bytes::from(k), v))
                .collect(),
            reserved_receipts: self
                .reserved_receipts
                .iter()
                .map(|(&k, &v)| (B256Bytes::from(k), B256Bytes::from(v)))
                .collect(),
        }
    }

    /// Restores full persisted bridge indexer state from a [`BridgeIndexerStateSnapshot`].
    pub fn restore_from_full_state(&mut self, snap: BridgeIndexerStateSnapshot) {
        self.block_number = snap.block_number;
        self.block_hash = snap.block_hash;
        self.contract_protocols.clear();
        for (addr, tag) in snap.contract_protocols {
            if let Some(proto) = BridgeProtocolTag::from_u8(tag) {
                self.contract_protocols.insert(addr.to_address(), proto);
            }
        }
        self.corridors.clear();
        for (k, v) in snap.corridors {
            self.corridors.insert(k.to_b256(), v);
        }
        self.messages.clear();
        for (k, v) in snap.messages {
            self.messages.insert(k.to_b256(), v);
        }
        self.reserved_receipts.clear();
        for (k, v) in snap.reserved_receipts {
            self.reserved_receipts.insert(k.to_b256(), v.to_b256());
        }
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Returns all currently registered bridge contract addresses.
    pub fn watched_addresses(&self) -> impl Iterator<Item = Address> + '_ {
        self.contract_protocols.keys().copied()
    }

    /// Looks up an indexed [`InFlightBridgeMessage`] by its canonical correlation key.
    #[must_use]
    pub fn message(&self, correlation_key: B256) -> Option<&InFlightBridgeMessage> {
        self.messages.get(&correlation_key)
    }

    /// Builds an immutable [`BridgeStateSnapshot`] of the current indexed state.
    #[must_use]
    pub fn snapshot(&self) -> BridgeStateSnapshot {
        BridgeStateSnapshot {
            chain_id: self.chain.chain_id().0,
            block_number: self.block_number,
            block_hash: self.block_hash,
            corridors: self.corridors.values().copied().collect(),
            in_flight_messages: self.messages.values().copied().collect(),
        }
    }

    /// Enforces `SPEC-07` [`ConfirmationPolicy`] AND monotonic TLA+ `receipt_res` CAS before
    /// advancing a destination-observed fill to `BRIDGE_STAGE_FINALIZED`.
    ///
    /// Guarantees:
    /// 1. Unfinalized observations (`observed_block > finalized_head` or insufficient `safe_head`
    ///    confirmations) return [`BridgeReceiptCasOutcome::AwaitingFinality`] and NEVER credit.
    /// 2. Once claimed by `owner_saga_id`, no other saga can ever claim the same `correlation_key`.
    pub fn evaluate_finality_and_reserve_cas(
        &mut self,
        correlation_key: B256,
        owner_saga_id: B256,
        policy: ConfirmationPolicy,
        safe_head: u64,
        finalized_head: u64,
    ) -> BridgeReceiptCasOutcome {
        if let Some(&existing_owner) = self.reserved_receipts.get(&correlation_key) {
            return if existing_owner == owner_saga_id {
                BridgeReceiptCasOutcome::AlreadyOwned
            } else {
                BridgeReceiptCasOutcome::AlreadyClaimedByOther { existing_owner }
            };
        }

        let Some(msg) = self.messages.get_mut(&correlation_key) else {
            return BridgeReceiptCasOutcome::AwaitingFinality;
        };
        if msg.stage != BRIDGE_STAGE_DEST_UNFINALIZED && msg.stage != BRIDGE_STAGE_FINALIZED {
            return BridgeReceiptCasOutcome::AwaitingFinality;
        }

        let confirmed = match policy {
            ConfirmationPolicy::Finalized => msg.observed_block <= finalized_head,
            ConfirmationPolicy::SafeWithDepth { min_confirmations } => msg
                .observed_block
                .checked_add(min_confirmations)
                .is_some_and(|needed| needed <= safe_head),
        };
        if !confirmed {
            return BridgeReceiptCasOutcome::AwaitingFinality;
        }

        self.reserved_receipts
            .insert(correlation_key, owner_saga_id);
        msg.stage = BRIDGE_STAGE_FINALIZED;
        self.state_epoch = self.state_epoch.saturating_add(1);
        BridgeReceiptCasOutcome::Claimed
    }

    /// Processes all bridge events and risk transitions for one canonical block, producing a
    /// reversible [`BridgeBlockUndo`] and high-priority `lane_id = 0` risk signals.
    ///
    /// Strictly authenticates `log.address` against configured/registered bridge contracts AND
    /// matches the emitter's [`BridgeProtocolTag`] before recording any source deposit/burn,
    /// destination fill/receipt, or pause/risk alert (spoofed emitters are always rejected).
    #[expect(
        clippy::too_many_lines,
        reason = "closed multi-protocol authenticated bridge event decoder covering all 11 SPEC-15 §3.2 bridge families"
    )]
    pub fn process_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        extracted: &BlockExtractionResult,
    ) -> BridgeBlockOutcome {
        let prev_block_number = self.block_number;
        let prev_block_hash = self.block_hash;
        let block_number = frame.header.number;
        let block_hash = B256Bytes::from(frame.header.hash);
        let chain_id = self.chain.chain_id().0;

        self.block_number = block_number;
        self.block_hash = block_hash;

        let mut outcome = BridgeBlockOutcome {
            undo: BridgeBlockUndo {
                block_number,
                prev_block_number,
                prev_block_hash,
                corridor_diffs: Vec::new(),
                message_diffs: Vec::new(),
            },
            risk_signals: Vec::new(),
        };

        // Per-tx CCTP v2 correlation buffers so MessageSent + DepositForBurn (source) and
        // MessageReceived + MintAndWithdraw (destination) merge cleanly under ONE canonical
        // transfer identity regardless of log order within the transaction.
        let mut cctp_src_txs: HashMap<B256, CctpSourceTxAccum> = HashMap::new();
        let mut cctp_src_tx_order: Vec<B256> = Vec::new();
        let mut cctp_dst_txs: HashMap<B256, CctpDestTxAccum> = HashMap::new();
        let mut cctp_dst_tx_order: Vec<B256> = Vec::new();

        for sig in &extracted.ch1_signals {
            if sig.kind != Channel1LogKind::BridgeEvent
                && sig.kind != Channel1LogKind::GovernanceOrTimelock
            {
                continue;
            }
            let Some(log) = diff.receipt_logs.get(sig.receipt_log_idx) else {
                continue;
            };
            // CRITICAL SECURITY INVARIANT (D1-02): Authenticate emitter address before accepting
            // ANY bridge risk alert, source event, or destination receipt!
            let Some(emitter_protocol) = self.contract_protocols.get(&log.address).copied() else {
                continue;
            };

            // Generic Pausable pause/unpause for any authenticated bridge contract.
            if sig.topic0 == bridge_sol::Paused::SIGNATURE_HASH
                || sig.topic0 == bridge_sol::Unpaused::SIGNATURE_HASH
            {
                let op = PauseBitOp::from_paused(sig.topic0 == bridge_sol::Paused::SIGNATURE_HASH);
                self.update_corridor_pause_bit(
                    emitter_protocol,
                    log.address,
                    BRIDGE_PAUSE_DEPOSITS | BRIDGE_PAUSE_FILLS,
                    op,
                    None,
                    block_number,
                    block_hash,
                    log.tx_hash,
                    log.tx_index,
                    &mut outcome,
                );
                continue;
            }

            match emitter_protocol {
                BridgeProtocolTag::AcrossV3 => {
                    if sig.topic0 == bridge_sol::PausedDeposits::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::PausedDeposits::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::AcrossV3,
                            log.address,
                            BRIDGE_PAUSE_DEPOSITS,
                            PauseBitOp::from_paused(ev.isPaused),
                            None,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if sig.topic0 == bridge_sol::PausedFills::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::PausedFills::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::AcrossV3,
                            log.address,
                            BRIDGE_PAUSE_FILLS,
                            PauseBitOp::from_paused(ev.isPaused),
                            None,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if sig.topic0 == bridge_sol::RootBundleDisputed::SIGNATURE_HASH {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::AcrossV3,
                            log.address,
                            BRIDGE_PAUSE_ROOT_DISPUTED,
                            PauseBitOp::Set,
                            Some(log.tx_hash),
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if let Some(dep) =
                        decode_across_source_deposit(log.topics.as_slice(), log.data.as_ref())
                    {
                        let key = across_correlation_key(
                            chain_id,
                            dep.destination_chain_id,
                            dep.deposit_id,
                        );
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::AcrossV3.as_u8(),
                            correlation_key: B256Bytes::from(key),
                            src_chain_id: chain_id,
                            dst_chain_id: dep.destination_chain_id,
                            token: AddressBytes::from(dep.output_token),
                            amount: U256Bytes::from(dep.output_amount),
                            recipient: AddressBytes::from(dep.recipient),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(key, msg, &mut outcome.undo);
                        continue;
                    }
                    if let Ok(fill) =
                        decode_across_fill_log(log.topics.as_slice(), log.data.as_ref())
                    {
                        let key =
                            across_correlation_key(fill.origin_chain_id, chain_id, fill.deposit_id);
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::AcrossV3.as_u8(),
                            correlation_key: B256Bytes::from(key),
                            src_chain_id: fill.origin_chain_id,
                            dst_chain_id: chain_id,
                            token: AddressBytes::from(fill.output_token),
                            amount: U256Bytes::from(fill.delivered_amount),
                            recipient: AddressBytes::from(fill.recipient),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(key, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::CctpV2 => {
                    let is_message_transmitter = log.address != CCTP_V2_TOKEN_MESSENGER;
                    let is_token_messenger = log.address != CCTP_V2_MESSAGE_TRANSMITTER;

                    if is_message_transmitter
                        && let Some(sent) = decode_cctp_source_message_sent(
                            log.topics.as_slice(),
                            log.data.as_ref(),
                        )
                    {
                        let entry = cctp_src_txs.entry(log.tx_hash).or_insert_with(|| {
                            cctp_src_tx_order.push(log.tx_hash);
                            CctpSourceTxAccum::default()
                        });
                        entry.messages_sent.push(sent);
                        continue;
                    }
                    if is_token_messenger
                        && let Some(burn) = decode_cctp_burn_for_correlation(
                            cctp_domain(self.chain),
                            log.topics.as_slice(),
                            log.data.as_ref(),
                        )
                    {
                        let entry = cctp_src_txs.entry(log.tx_hash).or_insert_with(|| {
                            cctp_src_tx_order.push(log.tx_hash);
                            CctpSourceTxAccum::default()
                        });
                        entry.burns.push(burn);
                        continue;
                    }
                    if is_message_transmitter
                        && let Ok(recv) =
                            decode_cctp_message_received(log.topics.as_slice(), log.data.as_ref())
                    {
                        let entry = cctp_dst_txs.entry(log.tx_hash).or_insert_with(|| {
                            cctp_dst_tx_order.push(log.tx_hash);
                            CctpDestTxAccum::default()
                        });
                        entry.received.push(recv);
                        continue;
                    }
                    if is_token_messenger
                        && let Ok(mint) =
                            decode_cctp_mint_and_withdraw(log.topics.as_slice(), log.data.as_ref())
                    {
                        let entry = cctp_dst_txs.entry(log.tx_hash).or_insert_with(|| {
                            cctp_dst_tx_order.push(log.tx_hash);
                            CctpDestTxAccum::default()
                        });
                        entry.mints.push(mint);
                    }
                }

                BridgeProtocolTag::StargateV2 => {
                    if let Some((guid, dst_eid, amount_received_ld)) =
                        decode_stargate_oft_sent(log.topics.as_slice(), log.data.as_ref())
                    {
                        let dst_chain_id = layerzero_eid_to_chain_id(dst_eid).unwrap_or(0);
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::StargateV2.as_u8(),
                            correlation_key: B256Bytes::from(guid),
                            src_chain_id: chain_id,
                            dst_chain_id,
                            token: AddressBytes::from(log.address),
                            amount: U256Bytes::from(amount_received_ld),
                            recipient: AddressBytes::default(),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(guid, msg, &mut outcome.undo);
                        continue;
                    }
                    if let Ok(recv) =
                        decode_stargate_oft_received(log.topics.as_slice(), log.data.as_ref())
                    {
                        let src_chain_id = layerzero_eid_to_chain_id(recv.src_eid).unwrap_or(0);
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::StargateV2.as_u8(),
                            correlation_key: B256Bytes::from(recv.guid),
                            src_chain_id,
                            dst_chain_id: chain_id,
                            token: AddressBytes::from(log.address),
                            amount: U256Bytes::from(recv.amount_received_ld),
                            recipient: AddressBytes::from(recv.to_address),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(recv.guid, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::ChainlinkCcip => {
                    if sig.topic0 == bridge_sol::Cursed::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::Cursed::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::ChainlinkCcip,
                            log.address,
                            BRIDGE_PAUSE_ARM_CURSED,
                            PauseBitOp::Set,
                            Some(ev.subject),
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if sig.topic0 == bridge_sol::Uncursed::SIGNATURE_HASH {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::ChainlinkCcip,
                            log.address,
                            BRIDGE_PAUSE_ARM_CURSED,
                            PauseBitOp::Clear,
                            None,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if let Ok(exec) =
                        decode_ccip_execution_state(log.topics.as_slice(), log.data.as_ref())
                    {
                        let stage = if exec.state == 2 {
                            BRIDGE_STAGE_DEST_UNFINALIZED
                        } else {
                            BRIDGE_STAGE_SOURCE_OBSERVED
                        };
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::ChainlinkCcip.as_u8(),
                            correlation_key: B256Bytes::from(exec.message_id),
                            src_chain_id: 0,
                            dst_chain_id: chain_id,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::default(),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage,
                        };
                        self.record_message_reversible(exec.message_id, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::Everclear => {
                    if let Ok(ev) = decode_everclear_event(log.topics.as_slice(), log.data.as_ref())
                    {
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::Everclear.as_u8(),
                            correlation_key: B256Bytes::from(ev.intent_id),
                            src_chain_id: 0,
                            dst_chain_id: chain_id,
                            token: AddressBytes::from(ev.asset),
                            amount: U256Bytes::from(ev.amount),
                            recipient: AddressBytes::from(ev.recipient),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(ev.intent_id, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::Hyperlane => {
                    if sig.topic0 == bridge_sol::IsmSet::SIGNATURE_HASH {
                        self.update_corridor_pause_bit(
                            BridgeProtocolTag::Hyperlane,
                            log.address,
                            BRIDGE_PAUSE_ISM_CHANGED,
                            PauseBitOp::Set,
                            None,
                            block_number,
                            block_hash,
                            log.tx_hash,
                            log.tx_index,
                            &mut outcome,
                        );
                        continue;
                    }
                    if let Ok(msg_id) =
                        decode_hyperlane_process_id(log.topics.as_slice(), log.data.as_ref())
                    {
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::Hyperlane.as_u8(),
                            correlation_key: B256Bytes::from(msg_id),
                            src_chain_id: 0,
                            dst_chain_id: chain_id,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::default(),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(msg_id, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::NativeOpStack => {
                    if sig.topic0 == bridge_sol::MessagePassed::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::MessagePassed::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        let challenge_expiry = frame
                            .header
                            .timestamp
                            .saturating_add(OP_STACK_SEVEN_DAY_CHALLENGE_SECS);
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::NativeOpStack.as_u8(),
                            correlation_key: B256Bytes::from(ev.withdrawalHash),
                            src_chain_id: chain_id,
                            dst_chain_id: Chain::EthereumMainnet.chain_id().0,
                            token: AddressBytes::default(),
                            amount: U256Bytes::from(ev.value),
                            recipient: AddressBytes::from(ev.target),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: challenge_expiry,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(ev.withdrawalHash, msg, &mut outcome.undo);
                        continue;
                    }
                    if sig.topic0 == bridge_sol::WithdrawalProven::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::WithdrawalProven::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        let challenge_expiry = frame
                            .header
                            .timestamp
                            .saturating_add(OP_STACK_SEVEN_DAY_CHALLENGE_SECS);
                        let existing = self.messages.get(&ev.withdrawalHash).copied();
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::NativeOpStack.as_u8(),
                            correlation_key: B256Bytes::from(ev.withdrawalHash),
                            src_chain_id: existing.map_or(0, |m| m.src_chain_id),
                            dst_chain_id: chain_id,
                            token: existing.map_or_else(AddressBytes::default, |m| m.token),
                            amount: existing.map_or_else(U256Bytes::default, |m| m.amount),
                            recipient: AddressBytes::from(ev.to),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: challenge_expiry,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(ev.withdrawalHash, msg, &mut outcome.undo);
                        continue;
                    }
                    if sig.topic0 == bridge_sol::WithdrawalFinalized::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::WithdrawalFinalized::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                        && ev.success
                    {
                        let existing = self.messages.get(&ev.withdrawalHash).copied();
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::NativeOpStack.as_u8(),
                            correlation_key: B256Bytes::from(ev.withdrawalHash),
                            src_chain_id: existing.map_or(0, |m| m.src_chain_id),
                            dst_chain_id: chain_id,
                            token: existing.map_or_else(AddressBytes::default, |m| m.token),
                            amount: existing.map_or_else(U256Bytes::default, |m| m.amount),
                            recipient: existing.map_or_else(AddressBytes::default, |m| m.recipient),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(ev.withdrawalHash, msg, &mut outcome.undo);
                        continue;
                    }
                    if let Ok(msg_hash) = decode_op_relayed_message(
                        BridgeProtocol::NativeOpStack,
                        log.topics.as_slice(),
                        log.data.as_ref(),
                    ) {
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::NativeOpStack.as_u8(),
                            correlation_key: B256Bytes::from(msg_hash),
                            src_chain_id: 0,
                            dst_chain_id: chain_id,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::default(),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(msg_hash, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::SuperchainErc20 => {
                    if let Ok(relayed) =
                        decode_superchain_relayed_message(log.topics.as_slice(), log.data.as_ref())
                    {
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::SuperchainErc20.as_u8(),
                            correlation_key: B256Bytes::from(relayed.message_hash),
                            src_chain_id: relayed.source_chain_id,
                            dst_chain_id: chain_id,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::default(),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(
                            relayed.message_hash,
                            msg,
                            &mut outcome.undo,
                        );
                    }
                }

                BridgeProtocolTag::ArbitrumCanonical => {
                    if sig.topic0 == bridge_sol::L2ToL1Tx::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::L2ToL1Tx::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        let key = B256::from(ev.position.to_be_bytes::<32>());
                        let challenge_expiry = frame
                            .header
                            .timestamp
                            .saturating_add(OP_STACK_SEVEN_DAY_CHALLENGE_SECS);
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::ArbitrumCanonical.as_u8(),
                            correlation_key: B256Bytes::from(key),
                            src_chain_id: chain_id,
                            dst_chain_id: Chain::EthereumMainnet.chain_id().0,
                            token: AddressBytes::default(),
                            amount: U256Bytes::from(ev.callvalue),
                            recipient: AddressBytes::from(ev.destination),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: challenge_expiry,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(key, msg, &mut outcome.undo);
                        continue;
                    }
                    if sig.topic0 == bridge_sol::OutBoxTransactionExecuted::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::OutBoxTransactionExecuted::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        let key = B256::from(ev.transactionIndex.to_be_bytes::<32>());
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::ArbitrumCanonical.as_u8(),
                            correlation_key: B256Bytes::from(key),
                            src_chain_id: Chain::ArbitrumOne.chain_id().0,
                            dst_chain_id: chain_id,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::from(ev.to),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                        };
                        self.record_message_reversible(key, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::WormholeExtended => {
                    if sig.topic0 == bridge_sol::LogMessagePublished::SIGNATURE_HASH
                        && let Ok(ev) = bridge_sol::LogMessagePublished::decode_raw_log(
                            log.topics.iter().copied(),
                            log.data.as_ref(),
                        )
                    {
                        let mut hasher = Keccak256::new();
                        hasher.update(b"wormhole.v1");
                        hasher.update(ev.sender.as_slice());
                        hasher.update(ev.sequence.to_be_bytes());
                        hasher.update(ev.nonce.to_be_bytes());
                        let key = hasher.finalize();
                        let msg = InFlightBridgeMessage {
                            protocol_tag: BridgeProtocolTag::WormholeExtended.as_u8(),
                            correlation_key: B256Bytes::from(key),
                            src_chain_id: chain_id,
                            dst_chain_id: 0,
                            token: AddressBytes::default(),
                            amount: U256Bytes::default(),
                            recipient: AddressBytes::from(ev.sender),
                            observed_block: block_number,
                            observed_block_hash: block_hash,
                            deadline_or_challenge_unix_secs: 0,
                            stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                        };
                        self.record_message_reversible(key, msg, &mut outcome.undo);
                    }
                }

                BridgeProtocolTag::Relay => {}
            }
        }

        // Correlate accumulated CCTP v2 source burns (`MessageSent` + `DepositForBurn`) and
        // destination receipts (`MessageReceived` + `MintAndWithdraw`) under ONE canonical
        // transfer identity with mapped EVM chain IDs (`D1-16`).
        self.flush_cctp_source_txs(
            &cctp_src_tx_order,
            &cctp_src_txs,
            chain_id,
            block_number,
            block_hash,
            &mut outcome.undo,
        );
        self.flush_cctp_dest_txs(
            &cctp_dst_tx_order,
            &cctp_dst_txs,
            chain_id,
            block_number,
            block_hash,
            &mut outcome.undo,
        );

        if !outcome.undo.corridor_diffs.is_empty() || !outcome.undo.message_diffs.is_empty() {
            self.state_epoch = self.state_epoch.saturating_add(1);
        }

        outcome
    }

    fn flush_cctp_source_txs(
        &mut self,
        tx_order: &[B256],
        tx_map: &HashMap<B256, CctpSourceTxAccum>,
        chain_id: u64,
        block_number: u64,
        block_hash: B256Bytes,
        undo: &mut BridgeBlockUndo,
    ) {
        let default_usdc = canonical_usdc(self.chain).unwrap_or(Address::ZERO);
        for tx_hash in tx_order {
            let Some(acc) = tx_map.get(tx_hash) else {
                continue;
            };
            let mut matched_burns = vec![false; acc.burns.len()];
            let mut burn_index = (acc.messages_sent.len() > CCTP_INDEX_THRESHOLD
                && acc.burns.len() > CCTP_INDEX_THRESHOLD)
                .then(|| CctpSourceBurnIndex::build(&acc.burns));
            for sent in &acc.messages_sent {
                let Some(key) = cctp_v2_correlation_key(
                    sent.source_domain,
                    sent.destination_domain,
                    sent.message_body_hash,
                    sent.nonce,
                ) else {
                    continue;
                };
                // Pair with matching DepositForBurn in the same transaction when present.
                let burn_match: Option<&DecodedCctpBurn> = match burn_index.as_mut() {
                    Some(index) => index
                        .take_first_match(key, sent, &mut matched_burns)
                        .and_then(|idx| acc.burns.get(idx)),
                    None => find_cctp_source_burn_linear(key, sent, &acc.burns, &mut matched_burns),
                };
                let src_chain_id = cctp_domain_to_chain_id(sent.source_domain).unwrap_or(chain_id);
                let dst_chain_id = cctp_domain_to_chain_id(sent.destination_domain).unwrap_or(0);
                let token = burn_match.map_or(default_usdc, |b| b.burn_token);
                let amount = burn_match
                    .map(|b| b.amount)
                    .or(sent.burn_amount)
                    .unwrap_or(U256::ZERO);
                let recipient = burn_match
                    .map(|b| b.mint_recipient)
                    .or(sent.burn_mint_recipient)
                    .unwrap_or(Address::ZERO);
                let msg = InFlightBridgeMessage {
                    protocol_tag: BridgeProtocolTag::CctpV2.as_u8(),
                    correlation_key: B256Bytes::from(key),
                    src_chain_id,
                    dst_chain_id,
                    token: AddressBytes::from(token),
                    amount: U256Bytes::from(amount),
                    recipient: AddressBytes::from(recipient),
                    observed_block: block_number,
                    observed_block_hash: block_hash,
                    deadline_or_challenge_unix_secs: 0,
                    stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                };
                self.record_message_reversible(key, msg, undo);
            }

            // Handle any standalone DepositForBurn logs (without MessageSent in the same tx).
            for (idx, burn) in acc.burns.iter().enumerate() {
                if matched_burns.get(idx).copied().unwrap_or(true) {
                    continue;
                }
                let dst_chain_id = cctp_domain_to_chain_id(burn.destination_domain).unwrap_or(0);
                let msg = InFlightBridgeMessage {
                    protocol_tag: BridgeProtocolTag::CctpV2.as_u8(),
                    correlation_key: B256Bytes::from(burn.correlation_key),
                    src_chain_id: chain_id,
                    dst_chain_id,
                    token: AddressBytes::from(burn.burn_token),
                    amount: U256Bytes::from(burn.amount),
                    recipient: AddressBytes::from(burn.mint_recipient),
                    observed_block: block_number,
                    observed_block_hash: block_hash,
                    deadline_or_challenge_unix_secs: 0,
                    stage: BRIDGE_STAGE_SOURCE_OBSERVED,
                };
                self.record_message_reversible(burn.correlation_key, msg, undo);
            }
        }
    }

    fn flush_cctp_dest_txs(
        &mut self,
        tx_order: &[B256],
        tx_map: &HashMap<B256, CctpDestTxAccum>,
        chain_id: u64,
        block_number: u64,
        block_hash: B256Bytes,
        undo: &mut BridgeBlockUndo,
    ) {
        let local_domain = cctp_domain(self.chain);
        for tx_hash in tx_order {
            let Some(acc) = tx_map.get(tx_hash) else {
                continue;
            };
            let mut matched_mints = vec![false; acc.mints.len()];
            let mut mint_index = (acc.received.len() > CCTP_INDEX_THRESHOLD
                && acc.mints.len() > CCTP_INDEX_THRESHOLD)
                .then(|| CctpDestMintIndex::build(&acc.mints));
            for recv in &acc.received {
                let Some(key) = cctp_v2_correlation_key(
                    recv.source_domain,
                    local_domain,
                    recv.immutable_burn_body_hash,
                    recv.nonce,
                ) else {
                    continue;
                };
                // Prefer exact recipient match with a MintAndWithdraw in the same tx, then
                // fall back to first unclaimed MintAndWithdraw in the same tx.
                let mint_match: Option<&DecodedCctpMintAndWithdraw> = match mint_index.as_mut() {
                    Some(index) => index
                        .take_first_match(recv.burn_mint_recipient, &mut matched_mints)
                        .and_then(|idx| acc.mints.get(idx)),
                    None => find_cctp_dest_mint_linear(
                        recv.burn_mint_recipient,
                        &acc.mints,
                        &mut matched_mints,
                    ),
                };
                let src_chain_id = cctp_domain_to_chain_id(recv.source_domain).unwrap_or(0);
                let existing = self.messages.get(&key).copied();
                let token = mint_match
                    .map(|m| AddressBytes::from(m.mint_token))
                    .or_else(|| existing.map(|m| m.token))
                    .unwrap_or_default();
                let amount = mint_match
                    .map(|m| U256Bytes::from(m.amount))
                    .or_else(|| existing.map(|m| m.amount))
                    .unwrap_or_default();
                let recipient = mint_match
                    .map(|m| AddressBytes::from(m.mint_recipient))
                    .or_else(|| recv.burn_mint_recipient.map(AddressBytes::from))
                    .or_else(|| existing.map(|m| m.recipient))
                    .unwrap_or_default();

                let msg = InFlightBridgeMessage {
                    protocol_tag: BridgeProtocolTag::CctpV2.as_u8(),
                    correlation_key: B256Bytes::from(key),
                    src_chain_id,
                    dst_chain_id: chain_id,
                    token,
                    amount,
                    recipient,
                    observed_block: block_number,
                    observed_block_hash: block_hash,
                    deadline_or_challenge_unix_secs: 0,
                    stage: BRIDGE_STAGE_DEST_UNFINALIZED,
                };
                self.record_message_reversible(key, msg, undo);
            }
        }
    }

    /// Reverses one [`BridgeBlockUndo`] record bit-for-bit during `ChainReverted` / `ChainReorged`.
    pub fn apply_undo(&mut self, undo: &BridgeBlockUndo) {
        for (key, prev) in undo.corridor_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.corridors.insert(key.to_b256(), *old);
                }
                None => {
                    self.corridors.remove(&key.to_b256());
                }
            }
        }
        for (key, prev) in undo.message_diffs.iter().rev() {
            match prev {
                Some(old) => {
                    self.messages.insert(key.to_b256(), *old);
                }
                None => {
                    self.messages.remove(&key.to_b256());
                }
            }
        }
        self.block_number = undo.prev_block_number;
        self.block_hash = undo.prev_block_hash;
        if !undo.corridor_diffs.is_empty() || !undo.message_diffs.is_empty() {
            self.state_epoch = self.state_epoch.saturating_add(1);
        }
    }

    fn record_message_reversible(
        &mut self,
        key: B256,
        msg: InFlightBridgeMessage,
        undo: &mut BridgeBlockUndo,
    ) {
        let prev = self.messages.insert(key, msg);
        undo.message_diffs.push((B256Bytes::from(key), prev));
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper mutating corridor pause mask, recording undo diff, and emitting risk alert"
    )]
    fn update_corridor_pause_bit(
        &mut self,
        protocol: BridgeProtocolTag,
        contract: Address,
        mask_bits: u8,
        op: PauseBitOp,
        disputed_root: Option<B256>,
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        outcome: &mut BridgeBlockOutcome,
    ) {
        let c_key = corridor_key(protocol.as_u8(), contract, Address::ZERO);
        let prev = self.corridors.get(&c_key).copied();
        let mut next = prev.unwrap_or_else(|| BridgeCorridorState {
            protocol_tag: protocol.as_u8(),
            src_chain_id: self.chain.chain_id().0,
            dst_chain_id: 0,
            contract: AddressBytes::from(contract),
            token: AddressBytes::default(),
            available_liquidity: U256Bytes::default(),
            rate_limit_remaining: U256Bytes::default(),
            rate_limit_capacity: U256Bytes::default(),
            dynamic_fee_bps: 0,
            pause_mask: 0,
            challenge_window_secs: if matches!(
                protocol,
                BridgeProtocolTag::NativeOpStack | BridgeProtocolTag::ArbitrumCanonical
            ) {
                OP_STACK_SEVEN_DAY_CHALLENGE_SECS
            } else {
                0
            },
        });

        match op {
            PauseBitOp::Set => next.pause_mask |= mask_bits,
            PauseBitOp::Clear => next.pause_mask &= !mask_bits,
        }
        self.corridors.insert(c_key, next);
        outcome
            .undo
            .corridor_diffs
            .push((B256Bytes::from(c_key), prev));

        if matches!(op, PauseBitOp::Set) {
            let remaining_bps = rate_limit_remaining_bps(
                next.rate_limit_remaining.to_u256(),
                next.rate_limit_capacity.to_u256(),
            );
            outcome.risk_signals.push(ProtocolRiskSignal {
                chain_id: self.chain.chain_id().0,
                block_number,
                block_hash,
                tx_hash: B256Bytes::from(tx_hash),
                tx_index,
                severity: RiskSeverity::Critical,
                kind: ProtocolRiskKind::BridgeRiskStateChanged {
                    protocol_tag: protocol.as_u8(),
                    contract: AddressBytes::from(contract),
                    pause_mask: next.pause_mask,
                    rate_limit_remaining_bps: remaining_bps,
                    disputed_root: disputed_root.map(B256Bytes::from),
                },
            });
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PauseBitOp {
    Set,
    Clear,
}

impl PauseBitOp {
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "converts ABI bool field from decoded Solidity Paused* event into typed enum"
    )]
    const fn from_paused(is_paused: bool) -> Self {
        if is_paused { Self::Set } else { Self::Clear }
    }
}

#[derive(Debug, Default)]
struct CctpSourceTxAccum {
    messages_sent: Vec<DecodedCctpSourceMessage>,
    burns: Vec<DecodedCctpBurn>,
}

#[derive(Debug, Default)]
struct CctpDestTxAccum {
    received: Vec<DecodedCctpMessageReceived>,
    mints: Vec<DecodedCctpMintAndWithdraw>,
}

#[derive(Clone, Copy, Debug)]
struct DecodedCctpBurn {
    destination_domain: u32,
    burn_token: Address,
    mint_recipient: Address,
    amount: U256,
    correlation_key: B256,
}

/// Fast-path cutoff for per-transaction CCTP v2 event pairing: transactions with at most 8
/// messages or counterpart logs use a zero-overhead linear scan; larger batch aggregator
/// transactions build flat intrusive singly-linked index lists for `O(N)` pairing.
const CCTP_INDEX_THRESHOLD: usize = 8;

fn find_cctp_source_burn_linear<'a>(
    key: B256,
    sent: &DecodedCctpSourceMessage,
    burns: &'a [DecodedCctpBurn],
    matched_burns: &mut [bool],
) -> Option<&'a DecodedCctpBurn> {
    for (idx, burn) in burns.iter().enumerate() {
        if matched_burns.get(idx).copied().unwrap_or(true) {
            continue;
        }
        if burn.correlation_key == key
            || (burn.destination_domain == sent.destination_domain
                && sent.burn_mint_recipient == Some(burn.mint_recipient)
                && sent.burn_amount == Some(burn.amount))
        {
            if let Some(slot) = matched_burns.get_mut(idx) {
                *slot = true;
            }
            return Some(burn);
        }
    }
    None
}

fn find_cctp_dest_mint_linear<'a>(
    expected_recipient: Option<Address>,
    mints: &'a [DecodedCctpMintAndWithdraw],
    matched_mints: &mut [bool],
) -> Option<&'a DecodedCctpMintAndWithdraw> {
    if let Some(expected) = expected_recipient {
        for (idx, mint) in mints.iter().enumerate() {
            if !matched_mints.get(idx).copied().unwrap_or(true) && mint.mint_recipient == expected {
                if let Some(slot) = matched_mints.get_mut(idx) {
                    *slot = true;
                }
                return Some(mint);
            }
        }
    }
    for (idx, mint) in mints.iter().enumerate() {
        if !matched_mints.get(idx).copied().unwrap_or(true) {
            if let Some(slot) = matched_mints.get_mut(idx) {
                *slot = true;
            }
            return Some(mint);
        }
    }
    None
}

/// Advances the intrusive linked-list head for `key` past any already-matched indices and returns
/// the smallest still-unmatched index in that bucket, if any.
fn peek_unmatched_head<K: Eq + std::hash::Hash>(
    heads: &mut HashMap<K, usize>,
    next: &[usize],
    matched: &[bool],
    key: &K,
) -> Option<usize> {
    let head_slot = heads.get_mut(key)?;
    let mut cur = *head_slot;
    while cur != usize::MAX {
        if !matched.get(cur).copied().unwrap_or(true) {
            *head_slot = cur;
            return Some(cur);
        }
        cur = next.get(cur).copied().unwrap_or(usize::MAX);
    }
    *head_slot = usize::MAX;
    None
}

struct CctpSourceBurnIndex {
    key_heads: HashMap<B256, usize>,
    key_next: Vec<usize>,
    tuple_heads: HashMap<(u32, Address, U256), usize>,
    tuple_next: Vec<usize>,
}

impl CctpSourceBurnIndex {
    fn build(burns: &[DecodedCctpBurn]) -> Self {
        let len = burns.len();
        let mut key_heads: HashMap<B256, usize> = HashMap::with_capacity(len);
        let mut key_next = vec![usize::MAX; len];
        let mut tuple_heads: HashMap<(u32, Address, U256), usize> = HashMap::with_capacity(len);
        let mut tuple_next = vec![usize::MAX; len];

        // Populate in reverse so every intrusive bucket starts at its smallest index.
        for (idx, burn) in burns.iter().enumerate().rev() {
            if let Some(prev) = key_heads.insert(burn.correlation_key, idx)
                && let Some(slot) = key_next.get_mut(idx)
            {
                *slot = prev;
            }
            let tuple_key = (burn.destination_domain, burn.mint_recipient, burn.amount);
            if let Some(prev) = tuple_heads.insert(tuple_key, idx)
                && let Some(slot) = tuple_next.get_mut(idx)
            {
                *slot = prev;
            }
        }
        Self {
            key_heads,
            key_next,
            tuple_heads,
            tuple_next,
        }
    }

    fn take_first_match(
        &mut self,
        key: B256,
        sent: &DecodedCctpSourceMessage,
        matched_burns: &mut [bool],
    ) -> Option<usize> {
        let key_idx = peek_unmatched_head(&mut self.key_heads, &self.key_next, matched_burns, &key);
        let tuple_idx = match (sent.burn_mint_recipient, sent.burn_amount) {
            (Some(recipient), Some(amount)) => peek_unmatched_head(
                &mut self.tuple_heads,
                &self.tuple_next,
                matched_burns,
                &(sent.destination_domain, recipient, amount),
            ),
            _ => None,
        };
        let chosen = match (key_idx, tuple_idx) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(idx) = chosen
            && let Some(slot) = matched_burns.get_mut(idx)
        {
            *slot = true;
        }
        chosen
    }
}

struct CctpDestMintIndex {
    by_recipient_head: HashMap<Address, usize>,
    by_recipient_next: Vec<usize>,
    fallback_cursor: usize,
}

impl CctpDestMintIndex {
    fn build(mints: &[DecodedCctpMintAndWithdraw]) -> Self {
        let len = mints.len();
        let mut by_recipient_head: HashMap<Address, usize> = HashMap::with_capacity(len);
        let mut by_recipient_next = vec![usize::MAX; len];

        // Populate in reverse so each recipient bucket yields indices in strictly ascending order.
        for (idx, mint) in mints.iter().enumerate().rev() {
            if let Some(prev) = by_recipient_head.insert(mint.mint_recipient, idx)
                && let Some(slot) = by_recipient_next.get_mut(idx)
            {
                *slot = prev;
            }
        }
        Self {
            by_recipient_head,
            by_recipient_next,
            fallback_cursor: 0,
        }
    }

    fn take_first_match(
        &mut self,
        expected_recipient: Option<Address>,
        matched_mints: &mut [bool],
    ) -> Option<usize> {
        let chosen = expected_recipient
            .and_then(|recipient| {
                peek_unmatched_head(
                    &mut self.by_recipient_head,
                    &self.by_recipient_next,
                    matched_mints,
                    &recipient,
                )
            })
            .or_else(|| {
                while self.fallback_cursor < matched_mints.len() {
                    let idx = self.fallback_cursor;
                    self.fallback_cursor = self.fallback_cursor.saturating_add(1);
                    if !matched_mints.get(idx).copied().unwrap_or(true) {
                        return Some(idx);
                    }
                }
                None
            });
        if let Some(idx) = chosen
            && let Some(slot) = matched_mints.get_mut(idx)
        {
            *slot = true;
        }
        chosen
    }
}

fn decode_cctp_burn_for_correlation(
    source_domain: u32,
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedCctpBurn> {
    if topics.first() != Some(&bridge_sol::DepositForBurn::SIGNATURE_HASH) {
        return None;
    }
    let ev = bridge_sol::DepositForBurn::decode_raw_log(topics.iter().copied(), data).ok()?;
    let mint_recipient = b256_to_address_strict(ev.mintRecipient)?;
    // Reconstruct the immutable BurnMessageV2 payload fields so standalone DepositForBurn logs
    // produce the exact same correlation key as MessageSent and destination MessageReceived!
    let hook_bytes = ev.hookData.as_ref();
    let mut body = vec![0u8; CCTP_V2_BURN_MESSAGE_MIN_LEN.saturating_add(hook_bytes.len())];
    if let Some(s) = body.get_mut(0..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = body.get_mut(4..36) {
        s.copy_from_slice(ev.burnToken.into_word().as_slice());
    }
    if let Some(s) = body.get_mut(36..68) {
        s.copy_from_slice(ev.mintRecipient.as_slice());
    }
    if let Some(s) = body.get_mut(68..100) {
        s.copy_from_slice(&ev.amount.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(100..132) {
        s.copy_from_slice(ev.depositor.into_word().as_slice());
    }
    if let Some(s) = body.get_mut(132..164) {
        s.copy_from_slice(&ev.maxFee.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(CCTP_V2_BURN_MESSAGE_MIN_LEN..) {
        s.copy_from_slice(hook_bytes);
    }
    let immutable_hash = hash_cctp_v2_immutable_burn_body(body.as_slice())?;
    let correlation_key =
        compute_cctp_v2_body_correlation(source_domain, ev.destinationDomain, immutable_hash);
    Some(DecodedCctpBurn {
        destination_domain: ev.destinationDomain,
        burn_token: ev.burnToken,
        mint_recipient,
        amount: ev.amount,
        correlation_key,
    })
}

/// Maps a Circle CCTP v2 domain identifier to its canonical EVM chain ID
/// (`0` = Ethereum Mainnet `1`, `2` = Optimism `10`, `3` = Arbitrum One `42_161`, `6` = Base
/// `8_453`).
#[must_use]
pub const fn cctp_domain_to_chain_id(domain: u32) -> Option<u64> {
    match domain {
        0 => Some(Chain::EthereumMainnet.chain_id().0),
        2 => Some(Chain::Optimism.chain_id().0),
        3 => Some(Chain::ArbitrumOne.chain_id().0),
        6 => Some(Chain::Base.chain_id().0),
        _ => None,
    }
}

/// Maps a `LayerZero` v2 Endpoint ID (`eid`) to its canonical EVM chain ID when known.
#[must_use]
pub const fn layerzero_eid_to_chain_id(eid: u32) -> Option<u64> {
    match eid {
        30_101 => Some(Chain::EthereumMainnet.chain_id().0),
        30_110 => Some(Chain::ArbitrumOne.chain_id().0),
        30_111 => Some(Chain::Optimism.chain_id().0),
        30_184 => Some(Chain::Base.chain_id().0),
        _ => None,
    }
}

/// Computes the canonical 32-byte Circle CCTP v2 transfer correlation key matching source
/// `DepositForBurn`/`MessageSent` with destination `MessageReceived`/`MintAndWithdraw`.
#[must_use]
pub fn cctp_v2_correlation_key(
    source_domain: u32,
    destination_domain: u32,
    immutable_burn_body_hash: Option<B256>,
    nonce: B256,
) -> Option<B256> {
    if let Some(body_hash) = immutable_burn_body_hash {
        return Some(compute_cctp_v2_body_correlation(
            source_domain,
            destination_domain,
            body_hash,
        ));
    }
    if !nonce.is_zero() {
        return Some(nonce);
    }
    None
}

/// Computes the canonical 32-byte Across v3 correlation key aligned with
/// `hpm_bridge::SourceBridgeCorrelationId::AcrossDepositId` when both chains are known HPM chains.
#[must_use]
pub fn across_correlation_key(src_chain_id: u64, dst_chain_id: u64, deposit_id: U256) -> B256 {
    if let (Ok(src), Ok(dst)) = (
        Chain::from_chain_id(src_chain_id),
        Chain::from_chain_id(dst_chain_id),
    ) {
        return SourceBridgeCorrelationId::AcrossDepositId(deposit_id)
            .canonical_receipt_key(src, dst);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.exex.across.corr.v1");
    hasher.update(&src_chain_id.to_le_bytes());
    hasher.update(&dst_chain_id.to_le_bytes());
    hasher.update(&deposit_id.to_be_bytes::<32>());
    B256::new(*hasher.finalize().as_bytes())
}

fn corridor_key(protocol_tag: u8, contract: Address, token: Address) -> B256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.exex.bridge.corridor.v1");
    hasher.update(&[protocol_tag]);
    hasher.update(contract.as_slice());
    hasher.update(token.as_slice());
    B256::new(*hasher.finalize().as_bytes())
}

fn rate_limit_remaining_bps(remaining: U256, capacity: U256) -> u16 {
    if capacity.is_zero() {
        return 10_000;
    }
    let scaled = remaining
        .saturating_mul(U256::from(10_000u64))
        .checked_div(capacity)
        .unwrap_or(U256::ZERO);
    u16::try_from(scaled).unwrap_or(10_000).min(10_000)
}

/// Writes `bytes` to a sibling temp file, `fsync`s the file, and atomically renames it to `path`
/// without syncing the parent directory yet (callers batching multiple files in the same directory
/// follow up with a single [`sync_parent_dir`] call).
pub(crate) fn write_bytes_crash_atomic_deferred_dir_sync(
    path: &Path,
    bytes: &[u8],
) -> Result<(), ExExIndexerError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot.rkyv");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path: PathBuf = parent.join(format!(".{base_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ExExIndexerError::Io(err));
    }
    Ok(())
}

/// Flushes pending atomic renames and hard links inside `dir` with a single `fsync` barrier.
pub(crate) fn sync_parent_dir(dir: &Path) -> Result<(), ExExIndexerError> {
    let dir_handle = fs::File::open(dir)?;
    dir_handle.sync_all()?;
    Ok(())
}

pub(crate) fn write_bytes_crash_atomic(path: &Path, bytes: &[u8]) -> Result<(), ExExIndexerError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    write_bytes_crash_atomic_deferred_dir_sync(path, bytes)?;
    sync_parent_dir(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ExtractionWatchSets, ThreeChannelExtractor};
    use alloy_primitives::LogData;
    use hpm_domain::BlockRef;
    use hpm_exex_core::CommittedReceiptLog;

    mod test_across_sol {
        alloy_sol_types::sol! {
            struct V3RelayExecutionEventInfo {
                address updatedRecipient;
                bytes updatedMessage;
                uint256 updatedOutputAmount;
                uint8 fillType;
            }
            event V3FundsDeposited(
                address inputToken,
                address outputToken,
                uint256 inputAmount,
                uint256 outputAmount,
                uint256 indexed destinationChainId,
                uint32 indexed depositId,
                uint32 quoteTimestamp,
                uint32 fillDeadline,
                uint32 exclusivityDeadline,
                address indexed depositor,
                address recipient,
                address exclusiveRelayer,
                bytes message
            );
            event FilledV3Relay(
                address inputToken,
                address outputToken,
                uint256 inputAmount,
                uint256 outputAmount,
                uint256 repaymentChainId,
                uint256 indexed originChainId,
                uint32 indexed depositId,
                uint32 fillDeadline,
                uint32 exclusivityDeadline,
                address exclusiveRelayer,
                address indexed relayer,
                address depositor,
                address recipient,
                bytes message,
                V3RelayExecutionEventInfo relayExecutionInfo
            );
        }
    }

    fn make_frame(chain: Chain, block_number: u64) -> CanonicalBlockFrame {
        CanonicalBlockFrame {
            header: BlockRef {
                chain,
                number: block_number,
                hash: B256::from(U256::from(block_number).to_be_bytes::<32>()),
                parent_hash: B256::from(
                    U256::from(block_number.saturating_sub(1)).to_be_bytes::<32>(),
                ),
                state_root: B256::repeat_byte(0xAA),
                timestamp: 1_793_901_700u64.saturating_add(block_number),
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0xBB),
            timestamp_ms: None,
            transactions: Vec::new(),
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end bridge deposit -> fill correlation, pause alert, ConfirmationPolicy, CAS monotonicity, and reorg unwind test"
    )]
    fn across_deposit_to_fill_correlation_pause_alert_and_cas_monotonicity() {
        let usdc_eth = canonical_usdc(Chain::EthereumMainnet).expect("eth usdc");
        let usdc_base = canonical_usdc(Chain::Base).expect("base usdc");
        let recipient = Address::repeat_byte(0x55);
        let deposit_id = 42_007u32;

        // 1. Source chain (Ethereum) observes V3FundsDeposited -> Base
        let dep_ev = test_across_sol::V3FundsDeposited {
            inputToken: usdc_eth,
            outputToken: usdc_base,
            inputAmount: U256::from(1_000_000u64),
            outputAmount: U256::from(999_500u64),
            destinationChainId: U256::from(Chain::Base.chain_id().0),
            depositId: deposit_id,
            quoteTimestamp: 1_793_901_700,
            fillDeadline: 1_793_905_300,
            exclusivityDeadline: 0,
            depositor: Address::repeat_byte(0x44),
            recipient,
            exclusiveRelayer: Address::ZERO,
            message: alloy_primitives::Bytes::new(),
        };
        let dep_data: LogData = dep_ev.encode_log_data();
        let eth_frame = make_frame(Chain::EthereumMainnet, 500);
        let eth_diff = BundleDiffView {
            first_block: 500,
            receipt_logs: vec![CommittedReceiptLog {
                block_number: 500,
                tx_index: 0,
                tx_hash: B256::repeat_byte(0x11),
                log_index: 0,
                address: ACROSS_V3_SPOKEPOOL_ETH,
                topics: dep_data.topics().iter().copied().collect(),
                data: dep_data.data,
            }],
            ..BundleDiffView::default()
        };
        let mut eth_watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        eth_watch.watched_bridges.insert(ACROSS_V3_SPOKEPOOL_ETH);
        let eth_ext = ThreeChannelExtractor::new(Chain::EthereumMainnet)
            .extract_block(&eth_frame, &eth_diff, &eth_watch, None)
            .expect("eth extract");
        let mut eth_bridges = BridgeStateIndexer::for_chain(Chain::EthereumMainnet);
        let _ = eth_bridges.process_block(&eth_frame, &eth_diff, &eth_ext);

        let expected_key = across_correlation_key(
            Chain::EthereumMainnet.chain_id().0,
            Chain::Base.chain_id().0,
            U256::from(deposit_id),
        );
        let src_msg = eth_bridges.message(expected_key).expect("source observed");
        assert_eq!(src_msg.stage, BRIDGE_STAGE_SOURCE_OBSERVED);
        assert_eq!(src_msg.amount.to_u256(), U256::from(999_500u64));

        // 2. Destination chain (Base) observes FilledV3Relay + PausedDeposits(true)
        let fill_ev = test_across_sol::FilledV3Relay {
            inputToken: usdc_eth,
            outputToken: usdc_base,
            inputAmount: U256::from(1_000_000u64),
            outputAmount: U256::from(999_500u64),
            repaymentChainId: U256::from(Chain::EthereumMainnet.chain_id().0),
            originChainId: U256::from(Chain::EthereumMainnet.chain_id().0),
            depositId: deposit_id,
            fillDeadline: 1_793_905_300,
            exclusivityDeadline: 0,
            exclusiveRelayer: Address::ZERO,
            relayer: Address::repeat_byte(0x66),
            depositor: Address::repeat_byte(0x44),
            recipient,
            message: alloy_primitives::Bytes::new(),
            relayExecutionInfo: test_across_sol::V3RelayExecutionEventInfo {
                updatedRecipient: recipient,
                updatedMessage: alloy_primitives::Bytes::new(),
                updatedOutputAmount: U256::from(999_500u64),
                fillType: 0,
            },
        };
        let fill_data: LogData = fill_ev.encode_log_data();
        let pause_data: LogData = bridge_sol::PausedDeposits { isPaused: true }.encode_log_data();
        let base_frame = make_frame(Chain::Base, 900);
        let base_diff = BundleDiffView {
            first_block: 900,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 900,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x22),
                    log_index: 0,
                    address: ACROSS_V3_SPOKEPOOL_BASE,
                    topics: fill_data.topics().iter().copied().collect(),
                    data: fill_data.data,
                },
                CommittedReceiptLog {
                    block_number: 900,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0x23),
                    log_index: 1,
                    address: ACROSS_V3_SPOKEPOOL_BASE,
                    topics: pause_data.topics().iter().copied().collect(),
                    data: pause_data.data,
                },
            ],
            ..BundleDiffView::default()
        };
        let mut base_watch = ExtractionWatchSets::for_chain(Chain::Base);
        base_watch.watched_bridges.insert(ACROSS_V3_SPOKEPOOL_BASE);
        let base_ext = ThreeChannelExtractor::new(Chain::Base)
            .extract_block(&base_frame, &base_diff, &base_watch, None)
            .expect("base extract");
        let mut base_bridges = BridgeStateIndexer::for_chain(Chain::Base);
        let out = base_bridges.process_block(&base_frame, &base_diff, &base_ext);

        // Same exact correlation key across source and destination!
        let dst_msg = base_bridges.message(expected_key).expect("dest observed");
        assert_eq!(dst_msg.stage, BRIDGE_STAGE_DEST_UNFINALIZED);

        // Pause alert fired!
        assert_eq!(out.risk_signals.len(), 1);
        assert!(matches!(
            out.risk_signals.first().map(|s| &s.kind),
            Some(ProtocolRiskKind::BridgeRiskStateChanged { pause_mask, .. }) if (*pause_mask & BRIDGE_PAUSE_DEPOSITS) != 0
        ));

        // 3. Enforce SPEC-07 ConfirmationPolicy & TLA+ receipt_res CAS monotonicity!
        let saga_a = B256::repeat_byte(0xA1);
        let saga_b = B256::repeat_byte(0xB2);
        // SafeWithDepth(12) at safe_head 905 -> not yet confirmed!
        assert_eq!(
            base_bridges.evaluate_finality_and_reserve_cas(
                expected_key,
                saga_a,
                ConfirmationPolicy::SafeWithDepth {
                    min_confirmations: 12
                },
                905,
                880
            ),
            BridgeReceiptCasOutcome::AwaitingFinality
        );
        // Safe head advances to 912 -> Saga A wins CAS!
        assert_eq!(
            base_bridges.evaluate_finality_and_reserve_cas(
                expected_key,
                saga_a,
                ConfirmationPolicy::SafeWithDepth {
                    min_confirmations: 12
                },
                912,
                880
            ),
            BridgeReceiptCasOutcome::Claimed
        );
        // Saga B attempts to claim the same receipt -> refused monotonically!
        assert_eq!(
            base_bridges.evaluate_finality_and_reserve_cas(
                expected_key,
                saga_b,
                ConfirmationPolicy::SafeWithDepth {
                    min_confirmations: 12
                },
                920,
                910
            ),
            BridgeReceiptCasOutcome::AlreadyClaimedByOther {
                existing_owner: saga_a
            }
        );
    }

    mod test_cctp_sol {
        alloy_sol_types::sol! {
            event MessageSent(bytes message);
            event MessageReceived(
                address indexed caller,
                uint32 sourceDomain,
                bytes32 indexed nonce,
                bytes32 sender,
                uint32 indexed finalityThresholdExecuted,
                bytes messageBody
            );
            event MintAndWithdraw(
                address indexed mintRecipient,
                uint256 amount,
                address indexed mintToken,
                uint256 feeCollected
            );
            event OFTReceived(
                bytes32 indexed guid,
                uint32 srcEid,
                address indexed toAddress,
                uint256 amountReceivedLD
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises spoofed Across, CCTP, and Stargate emitters in one focused regression test"
    )]
    fn d1_02_spoofed_bridge_emitters_rejected_for_across_cctp_and_stargate() {
        let usdc_eth = canonical_usdc(Chain::EthereumMainnet).expect("eth usdc");
        let usdc_base = canonical_usdc(Chain::Base).expect("base usdc");
        let attacker = Address::repeat_byte(0xFE);
        let recipient = Address::repeat_byte(0x55);
        let deposit_id = 77_777u32;

        // Spoofed Across FilledV3Relay + spoofed PausedDeposits + spoofed Stargate OFTReceived
        // + cross-protocol spoof (CCTP MessageTransmitter emitting Across FilledV3Relay!)
        let spoof_fill: LogData = test_across_sol::FilledV3Relay {
            inputToken: usdc_eth,
            outputToken: usdc_base,
            inputAmount: U256::from(1_000_000u64),
            outputAmount: U256::from(999_500u64),
            repaymentChainId: U256::from(Chain::EthereumMainnet.chain_id().0),
            originChainId: U256::from(Chain::EthereumMainnet.chain_id().0),
            depositId: deposit_id,
            fillDeadline: 1_793_905_300,
            exclusivityDeadline: 0,
            exclusiveRelayer: Address::ZERO,
            relayer: Address::repeat_byte(0x66),
            depositor: Address::repeat_byte(0x44),
            recipient,
            message: alloy_primitives::Bytes::new(),
            relayExecutionInfo: test_across_sol::V3RelayExecutionEventInfo {
                updatedRecipient: recipient,
                updatedMessage: alloy_primitives::Bytes::new(),
                updatedOutputAmount: U256::from(999_500u64),
                fillType: 0,
            },
        }
        .encode_log_data();

        let spoof_pause: LogData = bridge_sol::PausedDeposits { isPaused: true }.encode_log_data();
        let spoof_oft_guid = B256::repeat_byte(0x99);
        let spoof_oft: LogData = test_cctp_sol::OFTReceived {
            guid: spoof_oft_guid,
            srcEid: 30_101,
            toAddress: recipient,
            amountReceivedLD: U256::from(5_000_000u64),
        }
        .encode_log_data();

        let base_frame = make_frame(Chain::Base, 950);
        let base_diff = BundleDiffView {
            first_block: 950,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 950,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x31),
                    log_index: 0,
                    address: attacker,
                    topics: spoof_fill.topics().iter().copied().collect(),
                    data: alloy_primitives::Bytes::clone(&spoof_fill.data),
                },
                CommittedReceiptLog {
                    block_number: 950,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0x32),
                    log_index: 1,
                    address: CCTP_V2_MESSAGE_TRANSMITTER, // Registered for CCTP, NOT Across!
                    topics: spoof_fill.topics().iter().copied().collect(),
                    data: spoof_fill.data,
                },
                CommittedReceiptLog {
                    block_number: 950,
                    tx_index: 2,
                    tx_hash: B256::repeat_byte(0x33),
                    log_index: 2,
                    address: attacker,
                    topics: spoof_pause.topics().iter().copied().collect(),
                    data: spoof_pause.data,
                },
                CommittedReceiptLog {
                    block_number: 950,
                    tx_index: 3,
                    tx_hash: B256::repeat_byte(0x34),
                    log_index: 3,
                    address: attacker,
                    topics: spoof_oft.topics().iter().copied().collect(),
                    data: spoof_oft.data,
                },
            ],
            ..BundleDiffView::default()
        };

        let watch = ExtractionWatchSets::for_chain(Chain::Base);
        let ext = ThreeChannelExtractor::new(Chain::Base)
            .extract_block(&base_frame, &base_diff, &watch, None)
            .expect("extract");
        let mut bridges = BridgeStateIndexer::for_chain(Chain::Base);
        let out = bridges.process_block(&base_frame, &base_diff, &ext);

        let across_key = across_correlation_key(
            Chain::EthereumMainnet.chain_id().0,
            Chain::Base.chain_id().0,
            U256::from(deposit_id),
        );
        assert!(
            bridges.message(across_key).is_none(),
            "spoofed or cross-protocol Across fill MUST NOT record DEST_UNFINALIZED"
        );
        assert!(
            bridges.message(spoof_oft_guid).is_none(),
            "spoofed Stargate OFTReceived MUST NOT record DEST_UNFINALIZED"
        );
        assert!(
            out.risk_signals.is_empty(),
            "spoofed PausedDeposits emitter MUST NOT emit BridgeRiskStateChanged"
        );
        assert_eq!(bridges.snapshot().in_flight_messages.len(), 0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end CCTP v2 MessageSent, DepositForBurn, MessageReceived, and MintAndWithdraw correlation test"
    )]
    fn d1_16_cctp_burn_receive_and_mint_correlate_under_one_key_with_evm_chain_ids() {
        let usdc_eth = canonical_usdc(Chain::EthereumMainnet).expect("eth usdc");
        let usdc_base = canonical_usdc(Chain::Base).expect("base usdc");
        let depositor = Address::repeat_byte(0x41);
        let recipient = Address::repeat_byte(0x52);
        let burned_amount = U256::from(2_500_000_000u64);
        let net_minted_amount = U256::from(2_499_500_000u64);
        let max_fee = U256::from(500_000u64);
        let fee_executed = U256::from(500_000u64);
        let hook_data = b"hpm-cctp-v2-hook";

        let build_burn_body = |fee_exec: U256, exp_blk: U256| -> Vec<u8> {
            let mut body = vec![0u8; CCTP_V2_BURN_MESSAGE_MIN_LEN.saturating_add(hook_data.len())];
            if let Some(s) = body.get_mut(0..4) {
                s.copy_from_slice(&1u32.to_be_bytes());
            }
            if let Some(s) = body.get_mut(4..36) {
                s.copy_from_slice(usdc_eth.into_word().as_slice());
            }
            if let Some(s) = body.get_mut(36..68) {
                s.copy_from_slice(recipient.into_word().as_slice());
            }
            if let Some(s) = body.get_mut(68..100) {
                s.copy_from_slice(&burned_amount.to_be_bytes::<32>());
            }
            if let Some(s) = body.get_mut(100..132) {
                s.copy_from_slice(depositor.into_word().as_slice());
            }
            if let Some(s) = body.get_mut(132..164) {
                s.copy_from_slice(&max_fee.to_be_bytes::<32>());
            }
            if let Some(s) = body.get_mut(164..196) {
                s.copy_from_slice(&fee_exec.to_be_bytes::<32>());
            }
            if let Some(s) = body.get_mut(196..228) {
                s.copy_from_slice(&exp_blk.to_be_bytes::<32>());
            }
            if let Some(s) = body.get_mut(CCTP_V2_BURN_MESSAGE_MIN_LEN..) {
                s.copy_from_slice(hook_data);
            }
            body
        };

        // 1. Source chain (Ethereum Mainnet, CCTP domain 0) -> Base (CCTP domain 6):
        //    emits BOTH MessageSent (with EMPTY_NONCE=0, feeExecuted=0) AND DepositForBurn!
        let src_body = build_burn_body(U256::ZERO, U256::ZERO);
        let mut src_msg_bytes = vec![0u8; 148usize.saturating_add(src_body.len())];
        if let Some(s) = src_msg_bytes.get_mut(4..8) {
            s.copy_from_slice(&0u32.to_be_bytes()); // domain 0 = Ethereum
        }
        if let Some(s) = src_msg_bytes.get_mut(8..12) {
            s.copy_from_slice(&6u32.to_be_bytes()); // domain 6 = Base
        }
        // bytes 12..44 remain ZERO (EMPTY_NONCE on live CCTP v2 source!)
        if let Some(s) = src_msg_bytes.get_mut(148..) {
            s.copy_from_slice(&src_body);
        }

        let src_sent_log: LogData = test_cctp_sol::MessageSent {
            message: alloy_primitives::Bytes::from(src_msg_bytes),
        }
        .encode_log_data();
        let src_burn_log: LogData = bridge_sol::DepositForBurn {
            burnToken: usdc_eth,
            amount: burned_amount,
            depositor,
            mintRecipient: recipient.into_word(),
            destinationDomain: 6, // Base CCTP domain
            destinationTokenMessenger: CCTP_V2_TOKEN_MESSENGER.into_word(),
            destinationCaller: B256::ZERO,
            maxFee: max_fee,
            minFinalityThreshold: 1000,
            hookData: alloy_primitives::Bytes::from_static(hook_data),
        }
        .encode_log_data();

        let src_tx = B256::repeat_byte(0xC1);
        let eth_frame = make_frame(Chain::EthereumMainnet, 600);
        let eth_diff = BundleDiffView {
            first_block: 600,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 600,
                    tx_index: 0,
                    tx_hash: src_tx,
                    log_index: 0,
                    address: CCTP_V2_MESSAGE_TRANSMITTER,
                    topics: src_sent_log.topics().iter().copied().collect(),
                    data: src_sent_log.data,
                },
                CommittedReceiptLog {
                    block_number: 600,
                    tx_index: 0,
                    tx_hash: src_tx,
                    log_index: 1,
                    address: CCTP_V2_TOKEN_MESSENGER,
                    topics: src_burn_log.topics().iter().copied().collect(),
                    data: src_burn_log.data,
                },
            ],
            ..BundleDiffView::default()
        };
        let eth_watch = ExtractionWatchSets::for_chain(Chain::EthereumMainnet);
        let eth_ext = ThreeChannelExtractor::new(Chain::EthereumMainnet)
            .extract_block(&eth_frame, &eth_diff, &eth_watch, None)
            .expect("eth extract");
        let mut eth_bridges = BridgeStateIndexer::for_chain(Chain::EthereumMainnet);
        let _ = eth_bridges.process_block(&eth_frame, &eth_diff, &eth_ext);

        let eth_snap = eth_bridges.snapshot();
        assert_eq!(
            eth_snap.in_flight_messages.len(),
            1,
            "MessageSent + DepositForBurn in same tx must correlate into ONE record"
        );
        let src_rec = eth_snap.in_flight_messages.first().expect("src rec");
        assert_eq!(src_rec.src_chain_id, Chain::EthereumMainnet.chain_id().0);
        assert_eq!(
            src_rec.dst_chain_id,
            Chain::Base.chain_id().0,
            "CCTP domain 6 MUST map to EVM chain ID 8453 (Base), never raw 6"
        );
        assert_eq!(src_rec.token, AddressBytes::from(usdc_eth));
        assert_eq!(src_rec.amount, U256Bytes::from(burned_amount));
        assert_eq!(src_rec.recipient, AddressBytes::from(recipient));
        assert_eq!(src_rec.stage, BRIDGE_STAGE_SOURCE_OBSERVED);

        // 2. Destination chain (Base, domain 6): Iris populates non-zero nonce, feeExecuted,
        //    and expirationBlock on MessageReceived, paired with MintAndWithdraw in the same tx!
        let dst_body = build_burn_body(fee_executed, U256::from(25_999_999u64));
        let iris_nonce = B256::repeat_byte(0x77);
        let dst_recv_log: LogData = test_cctp_sol::MessageReceived {
            caller: Address::repeat_byte(0x88),
            sourceDomain: 0, // Ethereum CCTP domain
            nonce: iris_nonce,
            sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
            finalityThresholdExecuted: 1000,
            messageBody: alloy_primitives::Bytes::from(dst_body),
        }
        .encode_log_data();
        let dst_mint_log: LogData = test_cctp_sol::MintAndWithdraw {
            mintRecipient: recipient,
            amount: net_minted_amount,
            mintToken: usdc_base,
            feeCollected: fee_executed,
        }
        .encode_log_data();

        let dst_tx = B256::repeat_byte(0xC2);
        let base_frame = make_frame(Chain::Base, 960);
        let base_diff = BundleDiffView {
            first_block: 960,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 960,
                    tx_index: 0,
                    tx_hash: dst_tx,
                    log_index: 0,
                    address: CCTP_V2_MESSAGE_TRANSMITTER,
                    topics: dst_recv_log.topics().iter().copied().collect(),
                    data: dst_recv_log.data,
                },
                CommittedReceiptLog {
                    block_number: 960,
                    tx_index: 0,
                    tx_hash: dst_tx,
                    log_index: 1,
                    address: CCTP_V2_TOKEN_MESSENGER,
                    topics: dst_mint_log.topics().iter().copied().collect(),
                    data: dst_mint_log.data,
                },
            ],
            ..BundleDiffView::default()
        };
        let base_watch = ExtractionWatchSets::for_chain(Chain::Base);
        let base_ext = ThreeChannelExtractor::new(Chain::Base)
            .extract_block(&base_frame, &base_diff, &base_watch, None)
            .expect("base extract");
        let mut base_bridges = BridgeStateIndexer::for_chain(Chain::Base);
        let _ = base_bridges.process_block(&base_frame, &base_diff, &base_ext);

        let base_snap = base_bridges.snapshot();
        assert_eq!(
            base_snap.in_flight_messages.len(),
            1,
            "MessageReceived + MintAndWithdraw MUST correlate into ONE canonical transfer record"
        );
        let dst_rec = base_snap.in_flight_messages.first().expect("dst rec");
        assert_eq!(
            dst_rec.correlation_key, src_rec.correlation_key,
            "Source burn and destination receive+mint MUST share the exact same correlation_key"
        );
        assert_eq!(
            dst_rec.src_chain_id,
            Chain::EthereumMainnet.chain_id().0,
            "CCTP domain 0 MUST map to EVM chain ID 1 (Ethereum), never raw 0"
        );
        assert_eq!(dst_rec.dst_chain_id, Chain::Base.chain_id().0);
        assert_eq!(dst_rec.token, AddressBytes::from(usdc_base));
        assert_eq!(dst_rec.amount, U256Bytes::from(net_minted_amount));
        assert_eq!(dst_rec.recipient, AddressBytes::from(recipient));
        assert_eq!(dst_rec.stage, BRIDGE_STAGE_DEST_UNFINALIZED);

        // Verify all 4 HPM CCTP domains map cleanly to EVM chain IDs.
        assert_eq!(cctp_domain_to_chain_id(0), Some(1));
        assert_eq!(cctp_domain_to_chain_id(2), Some(10));
        assert_eq!(cctp_domain_to_chain_id(3), Some(42_161));
        assert_eq!(cctp_domain_to_chain_id(6), Some(8_453));
    }

    fn test_addr(seed: u64) -> Address {
        let mut bytes = [0u8; 20];
        if let Some(slot) = bytes.get_mut(12..20) {
            slot.copy_from_slice(&seed.to_be_bytes());
        }
        Address::from(bytes)
    }

    fn test_b256(seed: u64) -> B256 {
        B256::from(U256::from(seed).to_be_bytes::<32>())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test covering boundary, tie-breaking, duplicates, out-of-order logs, and stress CCTP batch txs"
    )]
    fn cctp_source_and_dest_indexed_pairing_matches_linear_across_boundaries_duplicates_and_stress()
    {
        // Test sizes across fast-path (<= 8), exact boundary (8 vs 9), and large batch aggregator (256).
        for count in [0usize, 1, 2, 8, 9, 16, 64, 256] {
            // --- Source pairing parity (key match, tuple match, tie-break min(idx_key, idx_tuple),
            //     duplicates, reversed log order, unmatched sent, standalone burn) ---
            let mut burns = Vec::with_capacity(count.saturating_add(4));
            let mut sents = Vec::with_capacity(count.saturating_add(4));

            for i in 0..count {
                let id = u64::try_from(i).unwrap_or(0);
                let dst_domain = if i.is_multiple_of(3) { 6 } else { 2 };
                // Deliberately create duplicate recipients/amounts and duplicate correlation keys.
                let bucket = id / 3;
                let recipient = test_addr(bucket.saturating_add(1));
                let amount = U256::from(bucket.saturating_add(100));
                let body_hash = test_b256(bucket.saturating_add(10_000));
                let corr_key = compute_cctp_v2_body_correlation(0, dst_domain, body_hash);

                // Every 5th burn uses a distinct key so it can only match by tuple (testing min(idx_key, idx_tuple)).
                let burn_key = if i.is_multiple_of(5) {
                    test_b256(id.saturating_add(900_000))
                } else {
                    corr_key
                };
                burns.push(DecodedCctpBurn {
                    destination_domain: dst_domain,
                    burn_token: test_addr(id.saturating_add(50_000)),
                    mint_recipient: recipient,
                    amount,
                    correlation_key: burn_key,
                });
            }
            // Reverse burns to verify out-of-order log matching.
            burns.reverse();
            // Add a standalone unmatched burn.
            if count > 0 {
                burns.push(DecodedCctpBurn {
                    destination_domain: 3,
                    burn_token: test_addr(777_777),
                    mint_recipient: test_addr(777_778),
                    amount: U256::from(777_779u64),
                    correlation_key: test_b256(777_780),
                });
            }

            for i in 0..count {
                let id = u64::try_from(i).unwrap_or(0);
                let dst_domain = if i.is_multiple_of(3) { 6 } else { 2 };
                let bucket = id / 3;
                let recipient = test_addr(bucket.saturating_add(1));
                let amount = U256::from(bucket.saturating_add(100));
                let body_hash = test_b256(bucket.saturating_add(10_000));
                let is_key_only = i.is_multiple_of(7);
                sents.push(DecodedCctpSourceMessage {
                    source_domain: 0,
                    destination_domain: dst_domain,
                    nonce: B256::ZERO,
                    message_body_hash: Some(body_hash),
                    legacy_full_body_hash: None,
                    burn_mint_recipient: (!is_key_only).then_some(recipient),
                    burn_amount: (!is_key_only).then_some(amount),
                });
            }
            // Add an unmatched MessageSent (distinct key & tuple).
            if count > 0 {
                sents.push(DecodedCctpSourceMessage {
                    source_domain: 0,
                    destination_domain: 6,
                    nonce: test_b256(888_888),
                    message_body_hash: None,
                    legacy_full_body_hash: None,
                    burn_mint_recipient: Some(test_addr(888_889)),
                    burn_amount: Some(U256::from(888_890u64)),
                });
            }

            // Compare indexed matcher directly against linear matcher on identical inputs.
            let mut matched_lin = vec![false; burns.len()];
            let mut matched_idx = vec![false; burns.len()];
            let mut index = CctpSourceBurnIndex::build(&burns);
            let mut picks_lin = Vec::with_capacity(sents.len());
            let mut picks_idx = Vec::with_capacity(sents.len());

            for sent in &sents {
                let key = cctp_v2_correlation_key(
                    sent.source_domain,
                    sent.destination_domain,
                    sent.message_body_hash,
                    sent.nonce,
                )
                .expect("valid key");
                let lin = find_cctp_source_burn_linear(key, sent, &burns, &mut matched_lin)
                    .map(|b| (b.burn_token, b.correlation_key, b.amount));
                let idx = index
                    .take_first_match(key, sent, &mut matched_idx)
                    .and_then(|pos| burns.get(pos))
                    .map(|b| (b.burn_token, b.correlation_key, b.amount));
                picks_lin.push(lin);
                picks_idx.push(idx);
            }
            assert_eq!(
                picks_idx, picks_lin,
                "source CCTP burn pairing mismatch at count={count}"
            );
            assert_eq!(
                matched_idx, matched_lin,
                "source CCTP matched mask mismatch at count={count}"
            );

            // Also run through real `flush_cctp_source_txs` to exercise end-to-end threshold switch.
            let tx_hash = test_b256(u64::try_from(count).unwrap_or(0).saturating_add(1));
            let mut tx_map = HashMap::new();
            tx_map.insert(
                tx_hash,
                CctpSourceTxAccum {
                    messages_sent: sents,
                    burns,
                },
            );
            let mut indexer = BridgeStateIndexer::for_chain(Chain::EthereumMainnet);
            let mut undo = BridgeBlockUndo::default();
            indexer.flush_cctp_source_txs(
                &[tx_hash],
                &tx_map,
                Chain::EthereumMainnet.chain_id().0,
                100,
                B256Bytes([0xAA; 32]),
                &mut undo,
            );
            assert_eq!(
                undo.message_diffs.is_empty(),
                count == 0,
                "flush_cctp_source_txs recorded diffs for count={count}"
            );

            // --- Destination pairing parity (exact recipient, duplicate recipients, missing
            //     recipient fallback, None recipient fallback, interleaved exact + fallback) ---
            let mut mints = Vec::with_capacity(count);
            let mut received = Vec::with_capacity(count.saturating_add(2));
            for i in 0..count {
                let id = u64::try_from(i).unwrap_or(0);
                let recipient = test_addr((id / 3).saturating_add(1));
                mints.push(DecodedCctpMintAndWithdraw {
                    mint_recipient: recipient,
                    amount: U256::from(id.saturating_add(500)),
                    mint_token: test_addr(id.saturating_add(90_000)),
                    fee_collected: U256::ZERO,
                });
            }
            mints.reverse();

            for i in 0..count.saturating_add(2) {
                let id = u64::try_from(i).unwrap_or(0);
                let recipient = match i % 5 {
                    0 => None,                                          // forces fallback cursor
                    1 => Some(test_addr(id.saturating_add(1_000_000))), // missing recipient -> fallback
                    _ => Some(test_addr((id / 3).saturating_add(1))),   // duplicate/exact recipient
                };
                received.push(DecodedCctpMessageReceived {
                    source_domain: 0,
                    nonce: test_b256(id.saturating_add(1)),
                    finality_threshold_executed: 1000,
                    message_body_hash: test_b256(id.saturating_add(20_000)),
                    legacy_source_burn_body_hash: None,
                    immutable_burn_body_hash: Some(test_b256(id.saturating_add(30_000))),
                    burn_mint_recipient: recipient,
                });
            }

            let mut dst_matched_lin = vec![false; mints.len()];
            let mut dst_matched_idx = vec![false; mints.len()];
            let mut dst_index = CctpDestMintIndex::build(&mints);
            let mut dst_picks_lin = Vec::with_capacity(received.len());
            let mut dst_picks_idx = Vec::with_capacity(received.len());
            for recv in &received {
                let lin = find_cctp_dest_mint_linear(
                    recv.burn_mint_recipient,
                    &mints,
                    &mut dst_matched_lin,
                )
                .map(|m| (m.mint_token, m.mint_recipient, m.amount));
                let idx = dst_index
                    .take_first_match(recv.burn_mint_recipient, &mut dst_matched_idx)
                    .and_then(|pos| mints.get(pos))
                    .map(|m| (m.mint_token, m.mint_recipient, m.amount));
                dst_picks_lin.push(lin);
                dst_picks_idx.push(idx);
            }
            assert_eq!(
                dst_picks_idx, dst_picks_lin,
                "dest CCTP mint pairing mismatch at count={count}"
            );
            assert_eq!(
                dst_matched_idx, dst_matched_lin,
                "dest CCTP matched mask mismatch at count={count}"
            );

            // Also run through real `flush_cctp_dest_txs`.
            let mut dst_tx_map = HashMap::new();
            dst_tx_map.insert(tx_hash, CctpDestTxAccum { received, mints });
            let mut dst_indexer = BridgeStateIndexer::for_chain(Chain::Base);
            let mut dst_undo = BridgeBlockUndo::default();
            dst_indexer.flush_cctp_dest_txs(
                &[tx_hash],
                &dst_tx_map,
                Chain::Base.chain_id().0,
                200,
                B256Bytes([0xBB; 32]),
                &mut dst_undo,
            );
            assert_eq!(
                dst_undo.message_diffs.len(),
                count.saturating_add(2),
                "flush_cctp_dest_txs recorded all received messages for count={count}"
            );
        }
    }

    fn sample_corridor(i: u64) -> BridgeCorridorState {
        BridgeCorridorState {
            protocol_tag: u8::try_from(i % 11).unwrap_or(0),
            src_chain_id: 8453,
            dst_chain_id: 1,
            contract: AddressBytes::from(test_addr(i.saturating_add(1))),
            token: AddressBytes::from(test_addr(i.saturating_add(100))),
            available_liquidity: U256Bytes::from(U256::from(i.saturating_mul(1_000_000))),
            rate_limit_remaining: U256Bytes::from(U256::from(i.saturating_mul(500))),
            rate_limit_capacity: U256Bytes::from(U256::from(10_000_000u64)),
            dynamic_fee_bps: u32::try_from(i % 250).unwrap_or(0),
            pause_mask: u8::try_from(i % 32).unwrap_or(0),
            challenge_window_secs: OP_STACK_SEVEN_DAY_CHALLENGE_SECS,
        }
    }

    fn sample_message(i: u64) -> InFlightBridgeMessage {
        InFlightBridgeMessage {
            protocol_tag: u8::try_from(i % 11).unwrap_or(0),
            correlation_key: B256Bytes::from(test_b256(i.saturating_add(1))),
            src_chain_id: 8453,
            dst_chain_id: 1,
            token: AddressBytes::from(test_addr(i.saturating_add(200))),
            amount: U256Bytes::from(U256::from(i.saturating_mul(42_000))),
            recipient: AddressBytes::from(test_addr(i.saturating_add(300))),
            observed_block: 25_000_000u64.saturating_add(i),
            observed_block_hash: B256Bytes::from(test_b256(i.saturating_add(500))),
            deadline_or_challenge_unix_secs: 1_800_000_000u64.saturating_add(i),
            stage: u8::try_from(i % 4).unwrap_or(0),
        }
    }

    #[test]
    fn bridge_state_snapshot_pod_wire_parity() {
        #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyBridgeStateSnapshot {
            chain_id: u64,
            block_number: u64,
            block_hash: B256Bytes,
            corridors: Vec<BridgeCorridorState>,
            in_flight_messages: Vec<InFlightBridgeMessage>,
        }

        let corridors: Vec<_> = (0..17u64).map(sample_corridor).collect();
        let messages: Vec<_> = (0..19u64).map(sample_message).collect();

        for (c_vec, m_vec) in [
            (corridors.clone(), messages.clone()),
            (Vec::new(), Vec::new()),
            (corridors, Vec::new()),
            (Vec::new(), messages),
        ] {
            let snap = BridgeStateSnapshot {
                chain_id: 8453,
                block_number: 25_000_099,
                block_hash: B256Bytes([0x5Au8; 32]),
                corridors: c_vec.clone(),
                in_flight_messages: m_vec.clone(),
            };
            let legacy_snap = LegacyBridgeStateSnapshot {
                chain_id: snap.chain_id,
                block_number: snap.block_number,
                block_hash: snap.block_hash,
                corridors: c_vec,
                in_flight_messages: m_vec,
            };
            let opt_bytes = snap.to_rkyv_bytes().expect("opt snap encode");
            let legacy_bytes = rkyv::to_bytes::<RkyvError>(&legacy_snap).expect("legacy encode");
            assert_eq!(opt_bytes.as_slice(), legacy_bytes.as_slice());

            let dec_from_legacy = BridgeStateSnapshot::from_rkyv_bytes(legacy_bytes.as_slice())
                .expect("opt reads legacy");
            assert_eq!(dec_from_legacy, snap);

            let arch_leg =
                rkyv::access::<ArchivedLegacyBridgeStateSnapshot, RkyvError>(opt_bytes.as_slice())
                    .expect("legacy reads opt");
            let leg_dec: LegacyBridgeStateSnapshot =
                rkyv::deserialize::<_, RkyvError>(arch_leg).expect("legacy deser");
            assert_eq!(leg_dec, legacy_snap);

            let mut unaligned = Vec::with_capacity(opt_bytes.len().saturating_add(1));
            unaligned.push(0xFF);
            unaligned.extend_from_slice(opt_bytes.as_slice());
            assert_eq!(
                BridgeStateSnapshot::from_rkyv_bytes(unaligned.get(1..).expect("slice"))
                    .expect("unaligned"),
                snap
            );
            let truncated = opt_bytes
                .as_slice()
                .get(..opt_bytes.len().saturating_sub(8))
                .expect("truncate");
            assert!(BridgeStateSnapshot::access_archived(truncated).is_err());
        }
    }

    #[test]
    fn bridge_block_undo_pod_wire_parity() {
        #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyBridgeBlockUndo {
            block_number: u64,
            prev_block_number: u64,
            prev_block_hash: B256Bytes,
            corridor_diffs: Vec<(B256Bytes, Option<BridgeCorridorState>)>,
            message_diffs: Vec<(B256Bytes, Option<InFlightBridgeMessage>)>,
        }

        let corridor_diffs: Vec<_> = (0..13u64)
            .map(|i| {
                (
                    B256Bytes::from(test_b256(i.saturating_add(700))),
                    (i % 2 == 0).then(|| sample_corridor(i)),
                )
            })
            .collect();
        let message_diffs: Vec<_> = (0..15u64)
            .map(|i| {
                (
                    B256Bytes::from(test_b256(i.saturating_add(900))),
                    (i % 3 != 0).then(|| sample_message(i)),
                )
            })
            .collect();
        let undo = BridgeBlockUndo {
            block_number: 25_000_100,
            prev_block_number: 25_000_099,
            prev_block_hash: B256Bytes([0x3Cu8; 32]),
            corridor_diffs: corridor_diffs.clone(),
            message_diffs: message_diffs.clone(),
        };
        let legacy_undo = LegacyBridgeBlockUndo {
            block_number: undo.block_number,
            prev_block_number: undo.prev_block_number,
            prev_block_hash: undo.prev_block_hash,
            corridor_diffs,
            message_diffs,
        };
        let opt_bytes = rkyv::to_bytes::<RkyvError>(&undo).expect("opt undo encode");
        let legacy_bytes = rkyv::to_bytes::<RkyvError>(&legacy_undo).expect("legacy undo encode");
        assert_eq!(opt_bytes.as_slice(), legacy_bytes.as_slice());

        let opt_arch =
            BridgeBlockUndo::access_archived(legacy_bytes.as_slice()).expect("opt undo acc");
        let opt_dec: BridgeBlockUndo =
            rkyv::deserialize::<_, RkyvError>(opt_arch).expect("opt undo deser");
        assert_eq!(opt_dec, undo);
        let leg_arch =
            rkyv::access::<ArchivedLegacyBridgeBlockUndo, RkyvError>(opt_bytes.as_slice())
                .expect("legacy undo acc");
        let leg_dec: LegacyBridgeBlockUndo =
            rkyv::deserialize::<_, RkyvError>(leg_arch).expect("legacy undo deser");
        assert_eq!(leg_dec, legacy_undo);

        let mut corrupt = AlignedVec::<16>::new();
        corrupt.extend_from_slice(opt_bytes.as_slice());
        if let Some(tag) = corrupt.as_mut_slice().get_mut(32) {
            *tag = 2;
        }
        assert!(BridgeBlockUndo::access_archived(corrupt.as_slice()).is_err());
    }

    #[test]
    fn bridge_indexer_state_snapshot_pod_wire_parity() {
        #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
        struct LegacyBridgeIndexerStateSnapshot {
            chain_id: u64,
            block_number: u64,
            block_hash: B256Bytes,
            contract_protocols: Vec<(AddressBytes, u8)>,
            corridors: Vec<(B256Bytes, BridgeCorridorState)>,
            messages: Vec<(B256Bytes, InFlightBridgeMessage)>,
            reserved_receipts: Vec<(B256Bytes, B256Bytes)>,
        }

        let full = BridgeIndexerStateSnapshot {
            chain_id: 8453,
            block_number: 25_000_099,
            block_hash: B256Bytes([0x7Eu8; 32]),
            contract_protocols: (0..11u64)
                .map(|i| {
                    (
                        AddressBytes::from(test_addr(i.saturating_add(1))),
                        u8::try_from(i % 11).unwrap_or(0),
                    )
                })
                .collect(),
            corridors: (0..17u64)
                .map(|i| {
                    (
                        B256Bytes::from(test_b256(i.saturating_add(1))),
                        sample_corridor(i),
                    )
                })
                .collect(),
            messages: (0..19u64)
                .map(|i| {
                    (
                        B256Bytes::from(test_b256(i.saturating_add(50))),
                        sample_message(i),
                    )
                })
                .collect(),
            reserved_receipts: (0..9u64)
                .map(|i| {
                    (
                        B256Bytes::from(test_b256(i.saturating_add(400))),
                        B256Bytes::from(test_b256(i.saturating_add(800))),
                    )
                })
                .collect(),
        };
        let legacy_full = LegacyBridgeIndexerStateSnapshot {
            chain_id: full.chain_id,
            block_number: full.block_number,
            block_hash: full.block_hash,
            contract_protocols: full.contract_protocols.clone(),
            corridors: full.corridors.clone(),
            messages: full.messages.clone(),
            reserved_receipts: full.reserved_receipts.clone(),
        };
        let opt_bytes = full.to_rkyv_bytes().expect("opt full encode");
        let legacy_bytes = rkyv::to_bytes::<RkyvError>(&legacy_full).expect("legacy full encode");
        assert_eq!(opt_bytes.as_slice(), legacy_bytes.as_slice());

        let opt_arch = BridgeIndexerStateSnapshot::access_archived(legacy_bytes.as_slice())
            .expect("opt full acc");
        let opt_dec: BridgeIndexerStateSnapshot =
            rkyv::deserialize::<_, RkyvError>(opt_arch).expect("opt full deser");
        assert_eq!(opt_dec, full);
        let leg_arch = rkyv::access::<ArchivedLegacyBridgeIndexerStateSnapshot, RkyvError>(
            opt_bytes.as_slice(),
        )
        .expect("legacy full acc");
        let leg_dec: LegacyBridgeIndexerStateSnapshot =
            rkyv::deserialize::<_, RkyvError>(leg_arch).expect("legacy full deser");
        assert_eq!(leg_dec, legacy_full);
    }
}
