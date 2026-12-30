//! Closed-enum production cross-chain bridge adapters covering all 9 `SPEC-07` protocols
//! (zero `dyn`, zero external HTTP bridge APIs, exact `contracts/manifest.toml` bindings).

use std::borrow::Cow;
use std::fmt;

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{AssetId, AssetKind, CanonicalWriter, Chain, ProtocolId};
use hpm_kernel::{BPS_DENOMINATOR, NettingResult, net_opposing_flows};
use serde::{Deserialize, Serialize};

use crate::abi::{
    AcrossV3DepositParams, CcipSendParams, CctpV2BurnParams, EverclearIntentParams,
    StargateV2SendParams, encode_across_deposit_v3, encode_ccip_send,
    encode_cctp_v2_deposit_for_burn, encode_erc20_approve, encode_everclear_new_intent,
    encode_hyperlane_transfer_remote, encode_op_stack_bridge_erc20_to,
    encode_op_stack_bridge_eth_to, encode_relay_multicall, encode_stargate_v2_send,
    encode_superchain_send_erc20,
};
use crate::error::BridgeError;

// ============================================================================
// Live-Verified Canonical Bridge Contracts (contracts/manifest.toml)
// ============================================================================

/// Ethereum Mainnet Across v3 `SpokePool` (`contracts/manifest.toml: across_v3_spokepool_eth`).
pub const ACROSS_V3_SPOKEPOOL_ETH: Address = address!("5c7BCd6E7De5423a257D81B442095A1a6ced35C5");
/// Base Mainnet Across v3 `SpokePool` (`contracts/manifest.toml: across_v3_spokepool_base`).
pub const ACROSS_V3_SPOKEPOOL_BASE: Address = address!("09aea4b2242abC8bb4BB78D537A67a245A7bEC64");

/// Circle CCTP v2 `TokenMessengerV2` on Ethereum & Base (`contracts/manifest.toml`).
pub const CCTP_V2_TOKEN_MESSENGER: Address = address!("28b5a0e9C621a5BadaA536219b3a228C8168cf5d");
/// Circle CCTP v2 `MessageTransmitterV2` on Ethereum & Base (`contracts/manifest.toml`).
pub const CCTP_V2_MESSAGE_TRANSMITTER: Address =
    address!("81D40F21F12A8F0E3252Bccb954D722d4c464B64");

/// Ethereum Mainnet Stargate v2 USDC Pool (`contracts/manifest.toml: stargate_v2_usdc_eth`).
pub const STARGATE_V2_USDC_ETH: Address = address!("c026395860Db2d07ee33e05fE50ed7bD583189C7");
/// Base Mainnet Stargate v2 USDC Pool (`contracts/manifest.toml: stargate_v2_usdc_base`).
pub const STARGATE_V2_USDC_BASE: Address = address!("27a16dc786820B16E5c9028b75B99F6f604b5d26");

/// Ethereum Mainnet Chainlink CCIP v1.5 Router (`contracts/manifest.toml: ccip_router_eth`).
pub const CCIP_ROUTER_ETH: Address = address!("80226fc0Ee2b096224EeAc085Bb9a8cba1146f7D");
/// Base Mainnet Chainlink CCIP v1.5 Router (`contracts/manifest.toml: ccip_router_base`).
pub const CCIP_ROUTER_BASE: Address = address!("881e3A65B4d4a04dD529061dd0071cf975F58bCD");

/// Everclear v1 `EverclearSpoke` on Ethereum & Base (`contracts/manifest.toml`).
pub const EVERCLEAR_SPOKE: Address = address!("a05A3380889115bf313f1Db9d5f335157Be4D816");

/// Relay v2 `RelayRouter` on Ethereum & Base (`contracts/manifest.toml`).
pub const RELAY_ROUTER: Address = address!("F5042e6ffaC5a625D4E7848e0b01373D8eB9e222");

/// OP Stack `SuperchainTokenBridge` (ERC-7802) predeploy (`contracts/manifest.toml`).
pub const SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY: Address =
    address!("4200000000000000000000000000000000000028");
/// OP Stack `L2ToL2CrossDomainMessenger` predeploy.
pub const L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY: Address =
    address!("4200000000000000000000000000000000000023");

/// Ethereum Mainnet Base `L1StandardBridge` (`contracts/manifest.toml: l1_standard_bridge_base_eth`).
pub const OP_L1_STANDARD_BRIDGE_BASE_ETH: Address =
    address!("3154Cf16ccdb4C6d922629664174b904d80F2C35");
/// Base / OP Stack `L2StandardBridge` predeploy.
pub const OP_L2_STANDARD_BRIDGE_PREDEPLOY: Address =
    address!("4200000000000000000000000000000000000010");
/// Base / OP Stack `L2CrossDomainMessenger` predeploy.
pub const OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY: Address =
    address!("4200000000000000000000000000000000000007");

/// Canonical native USDC ERC-20 token address per supported EVM chain.
#[must_use]
pub const fn canonical_usdc(chain: Chain) -> Option<Address> {
    match chain {
        Chain::EthereumMainnet => Some(address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")),
        Chain::Base => Some(address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")),
        Chain::Optimism => Some(address!("0b2C639c533813f4Aa9D7837CAf62653d097Ff85")),
        Chain::ArbitrumOne => Some(address!("af88d065e77c8cC2239327C5EDb3A432268e5831")),
    }
}

/// Canonical 7-day OP Stack L2 -> L1 fault-proof challenge window in seconds.
pub const OP_STACK_SEVEN_DAY_CHALLENGE_SECS: u64 = 7 * 24 * 60 * 60;

/// CCTP v2 Fast Transfer `minFinalityThreshold`.
pub const CCTP_V2_FAST_FINALITY_THRESHOLD: u32 = 1_000;
/// CCTP v2 Standard Finalized `minFinalityThreshold`.
pub const CCTP_V2_STANDARD_FINALITY_THRESHOLD: u32 = 2_000;

/// Closed enum of all 9 production cross-chain bridge protocols (`SPEC-07 §3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-protocol cross-chain bridge ontology enforcing static dispatch (zero dyn)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeProtocol {
    /// Across v3 ERC-7683 intent fills + UMA optimistic settlement.
    AcrossV3,
    /// Circle CCTP v2 native USDC burn-and-mint (**irreversible burn; no automatic refund**).
    CctpV2,
    /// Stargate v2 `LayerZero` v2 OFT unified liquidity pools (Taxi / Bus).
    StargateV2,
    /// Chainlink CCIP v1.5 DON + ARM messaging & token bridge.
    ChainlinkCcip,
    /// Everclear institutional netting/clearing intent bridge.
    Everclear,
    /// Relay v2 solver-backed instant intent fills.
    Relay,
    /// Hyperlane permissionless Warp Routes with allowlisted ISM.
    Hyperlane,
    /// OP Stack `SuperchainERC20` (ERC-7802) native L2 <-> L2 burn/mint bridge.
    SuperchainErc20,
    /// Canonical OP Stack `L1StandardBridge` <-> `L2StandardBridge` (7-day L2 -> L1 challenge!).
    NativeOpStack,
}

impl BridgeProtocol {
    /// All 9 bridge protocols in canonical declaration order.
    pub const ALL: [Self; 9] = [
        Self::AcrossV3,
        Self::CctpV2,
        Self::StargateV2,
        Self::ChainlinkCcip,
        Self::Everclear,
        Self::Relay,
        Self::Hyperlane,
        Self::SuperchainErc20,
        Self::NativeOpStack,
    ];

    /// Bit index (`0..9`) used in [`BridgeMask`].
    #[must_use]
    pub const fn bit(self) -> u16 {
        match self {
            Self::AcrossV3 => 1 << 0,
            Self::CctpV2 => 1 << 1,
            Self::StargateV2 => 1 << 2,
            Self::ChainlinkCcip => 1 << 3,
            Self::Everclear => 1 << 4,
            Self::Relay => 1 << 5,
            Self::Hyperlane => 1 << 6,
            Self::SuperchainErc20 => 1 << 7,
            Self::NativeOpStack => 1 << 8,
        }
    }

    /// Stable canonical tag string.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::AcrossV3 => "across_v3",
            Self::CctpV2 => "cctp_v2",
            Self::StargateV2 => "stargate_v2",
            Self::ChainlinkCcip => "chainlink_ccip",
            Self::Everclear => "everclear",
            Self::Relay => "relay",
            Self::Hyperlane => "hyperlane",
            Self::SuperchainErc20 => "superchain_erc20",
            Self::NativeOpStack => "native_op_stack",
        }
    }

    /// Maps to canonical [`ProtocolId`].
    #[must_use]
    pub const fn protocol_id(self) -> ProtocolId {
        match self {
            Self::AcrossV3 => ProtocolId::AcrossV3,
            Self::CctpV2 => ProtocolId::CctpV2,
            Self::StargateV2 => ProtocolId::StargateV2,
            Self::ChainlinkCcip => ProtocolId::ChainlinkCcip,
            Self::Everclear => ProtocolId::Everclear,
            Self::Relay => ProtocolId::Relay,
            Self::Hyperlane => ProtocolId::Hyperlane,
            Self::SuperchainErc20 => ProtocolId::SuperchainErc20,
            Self::NativeOpStack => ProtocolId::OpStackNativeBridge,
        }
    }

    /// Returns `true` iff this protocol supports automatic onchain source refunds on timeout.
    ///
    /// **Attestation Honesty (`SPEC-07 §1.4`)**: `CctpV2` performs an irreversible USDC burn on
    /// source and ALWAYS returns `false`.
    #[must_use]
    pub const fn supports_automatic_source_refund(self) -> bool {
        matches!(self, Self::AcrossV3 | Self::Everclear | Self::Relay)
    }
}

impl fmt::Display for BridgeProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// Compact 16-bit bitmask specifying allowed [`BridgeProtocol`] candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BridgeMask(pub u16);

impl BridgeMask {
    /// Allows all 9 production bridge protocols.
    pub const ALL: Self = Self(0x01FF);
    /// Empty mask allowing zero bridges.
    pub const EMPTY: Self = Self(0);

    /// Creates a mask containing a single protocol.
    #[must_use]
    pub const fn single(protocol: BridgeProtocol) -> Self {
        Self(protocol.bit())
    }

    /// Inserts `protocol` into the mask.
    #[must_use]
    pub const fn with(self, protocol: BridgeProtocol) -> Self {
        Self(self.0 | protocol.bit())
    }

    /// Removes `protocol` from the mask.
    #[must_use]
    pub const fn without(self, protocol: BridgeProtocol) -> Self {
        Self(self.0 & !protocol.bit())
    }

    /// Returns `true` iff `protocol` is enabled in this mask.
    #[must_use]
    pub const fn contains(self, protocol: BridgeProtocol) -> bool {
        (self.0 & protocol.bit()) != 0
    }
}

/// Circle CCTP v2 relay transport boundary (`SPEC-07 §1.4`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed CCTP v2 transport honesty ontology separating RPC-only observation from opt-in self-relay"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CctpRelayMode {
    /// Default (100% RPC-only): burns on source with `maxFee` relayer incentive and observes
    /// destination `MessageReceived` + `MintAndWithdraw` + `usedNonces == 1` purely via `erpc`.
    #[default]
    RpcOnlyExternalRelayerObserver,
    /// Explicit opt-in self-relay mode: prepares `MessageTransmitterV2.receiveMessage` calldata
    /// from an externally obtained signed attestation for local REVM simulation + user approval.
    OptInSelfRelayWithIrisAttestation,
}

/// Latency classification governing bridge filtering and timeout policy (`SPEC-07 §3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed bridge latency classification ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeLatencyClass {
    /// `<= 60s` (Across v3, Relay, CCTP v2 Fast, `SuperchainERC20`).
    InstantIntent,
    /// `2-5 min` (Native OP Stack L1 -> L2, Stargate v2 Taxi, Hyperlane).
    RollupDeposit,
    /// `15-45 min` (CCTP v2 Standard, Chainlink CCIP, Everclear).
    FinalityBacked,
    /// `7 days` (Native OP Stack L2 -> L1 fault-proof challenge window).
    SevenDayChallenge,
}

/// Honest refund and stall recovery semantics per bridge (`SPEC-07 §2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed bridge refund and recovery semantics ontology enforcing CCTP v2 honesty"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefundSemantics {
    /// Unfilled intent automatically refunds on source chain after `deadline_ts` (Across v3,
    /// Everclear, Relay).
    AutomaticOnchainRefund {
        /// Fill/TTL expiration timestamp in Unix seconds.
        deadline_ts: u64,
    },
    /// **CCTP v2**: Source burn is permanent and irreversible. If relayer stalls past
    /// `sla_timeout_ts`, saga MUST transition to `NeedsManualRelay` (NEVER automatic refund!).
    IrreversibleBurnManualRelayOnly {
        /// Relayer SLA timeout timestamp in Unix seconds.
        sla_timeout_ts: u64,
    },
    /// Stuck cross-chain message recoverable via executor retry / manual destination execution
    /// (Stargate v2, Chainlink CCIP, Hyperlane).
    ManualRetryOrExecutorRecovery {
        /// Recovery alert timestamp in Unix seconds.
        sla_timeout_ts: u64,
    },
    /// Canonical rollup state transition enforced by rollup settlement layer (`SuperchainERC20`,
    /// Native OP Stack).
    CanonicalRollupFinality,
}

/// Manifest-verified contract reference pinned inside a [`BridgeQuote`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VerifiedBridgeContractRef {
    /// Chain where the contract is deployed.
    pub chain: Chain,
    /// Contract address.
    pub address: Address,
    /// Manifest contract ID label (`Cow::Borrowed` for zero-alloc static manifest constants).
    pub manifest_id: Cow<'static, str>,
}

/// Single lowered EVM call emitted inside a [`BridgeQuote`] for local REVM simulation BEFORE user
/// approval (`SPEC-07 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeCallSpec {
    /// Target contract address.
    pub target: Address,
    /// Native ETH value forwarded in wei.
    pub value: U256,
    /// Exact ABI-encoded calldata bytes.
    pub calldata: Bytes,
    /// Static human-readable step description.
    pub description: Cow<'static, str>,
}

/// Typed bridge quote request (`SPEC-07 §3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeQuoteRequest {
    /// Source EVM chain.
    pub src_chain: Chain,
    /// Destination EVM chain.
    pub dst_chain: Chain,
    /// Source asset identifier.
    pub src_asset: AssetId,
    /// Destination asset identifier.
    pub dst_asset: AssetId,
    /// Exact input amount in smallest units.
    pub amount_in: U256,
    /// Sender EOA on source chain.
    pub sender: Address,
    /// Recipient address on destination chain.
    pub recipient: Address,
    /// Maximum acceptable bridge fee in basis points (`<= 10_000`).
    pub max_fee_bps: u16,
    /// Maximum acceptable p95 settlement latency in seconds.
    pub max_latency_secs: u64,
    /// Allowed bridge protocol bitmask.
    pub allowed_bridges: BridgeMask,
    /// Circle CCTP v2 relay mode (defaults to 100% RPC-only external relayer observer).
    pub cctp_mode: CctpRelayMode,
}

impl BridgeQuoteRequest {
    /// Validates basic structural invariants on the quote request.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::InvalidQuoteRequest`] if chains match, assets disagree with chains,
    /// amount is zero, addresses are zero, or `max_fee_bps > 10_000`.
    pub fn validate(&self) -> Result<(), BridgeError> {
        if self.src_chain == self.dst_chain {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "src_chain and dst_chain must differ for cross-chain bridging",
            )));
        }
        if self.src_asset.chain != self.src_chain || self.dst_asset.chain != self.dst_chain {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "asset chain IDs must match src_chain and dst_chain",
            )));
        }
        if self.amount_in.is_zero() {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "amount_in must be > 0",
            )));
        }
        if self.sender.is_zero() || self.recipient.is_zero() {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "sender and recipient must be non-zero addresses",
            )));
        }
        if u32::from(self.max_fee_bps) > BPS_DENOMINATOR {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "max_fee_bps cannot exceed 10_000",
            )));
        }
        if self.max_latency_secs == 0 {
            return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
                "max_latency_secs must be > 0",
            )));
        }
        Ok(())
    }
}

/// Concrete onchain-quoted parameters supplied when constructing calldata for a [`BridgeAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeBuildParams {
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Expected output amount in destination token smallest units (quoted via RPC / onchain state).
    pub expected_amount_out: U256,
    /// Minimum acceptable output amount enforced onchain.
    pub min_amount_out: U256,
    /// Native cross-chain messaging fee in wei (from onchain `quoteSend` / `getFee` /
    /// `quoteGasPayment`).
    pub native_msg_fee_wei: U256,
    /// Fill deadline / TTL window in seconds from `now_unix_secs`.
    pub deadline_offset_secs: u64,
    /// Relayer SLA timeout offset in seconds (used for CCTP v2 `NeedsManualRelay` threshold).
    pub sla_timeout_offset_secs: u64,
    /// Optional CCTP fast transfer preference (`Fast` vs `Standard`).
    pub cctp_speed: CctpTransferSpeed,
    /// Optional Stargate mode (`Taxi` fast vs `Bus` batched).
    pub stargate_mode: StargateTransportMode,
    /// Optional Relay solver depository address on source chain.
    pub relay_depository: Option<Address>,
    /// Optional Hyperlane Warp Route source/destination contracts (must pass manifest allowlist!).
    pub hyperlane_routes: Option<HyperlaneCorridorContracts>,
    /// Optional OP Stack L2 gas limit parameter for `bridgeERC20To` / `bridgeETHTo`.
    pub op_stack_min_gas_limit: u32,
}

/// CCTP v2 transfer speed selection (zero `bool` fields).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed CCTP v2 transfer speed tier ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CctpTransferSpeed {
    /// Fast transfer (`minFinalityThreshold = 1000`, 10-30s).
    #[default]
    Fast,
    /// Standard finalized transfer (`minFinalityThreshold = 2000`, 13-19 min, 0 bps fee).
    Standard,
}

/// Stargate v2 transport mode selection (zero `bool` fields).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stargate v2 transport mode ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum StargateTransportMode {
    /// Taxi immediate delivery (`oftCmd = ""`, 30-90s).
    #[default]
    Taxi,
    /// Bus batched delivery (`oftCmd = 0x01`, 2-10 min).
    Bus,
}

/// Allowlisted Hyperlane Warp Route + ISM contract pair (`SPEC-07 §2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HyperlaneCorridorContracts {
    /// Verified source-chain Warp Route contract (`HypERC20Collateral` / `HypNative`).
    pub src_warp_route: Address,
    /// Verified destination-chain Warp Route contract.
    pub dst_warp_route: Address,
    /// Verified Interchain Security Module (ISM) contract address on destination chain.
    pub verified_ism: Address,
}

/// Complete bridge quote paired with lowered `execution_calls` for local REVM pre-simulation
/// (`SPEC-07 §3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeQuote {
    /// Selected bridge protocol.
    pub protocol: BridgeProtocol,
    /// Source chain.
    pub src_chain: Chain,
    /// Destination chain.
    pub dst_chain: Chain,
    /// Verified source contract reference.
    pub src_contract: VerifiedBridgeContractRef,
    /// Verified destination contract reference.
    pub dst_contract: VerifiedBridgeContractRef,
    /// Input amount in source asset smallest units.
    pub amount_in: U256,
    /// Expected output amount on destination chain.
    pub expected_amount_out: U256,
    /// Minimum output amount enforced onchain.
    pub min_amount_out: U256,
    /// Asset-denominated bridge fee (`amount_in - expected_amount_out`).
    pub protocol_fee_asset: U256,
    /// Native ETH messaging fee in wei.
    pub native_msg_fee_wei: U256,
    /// Estimated source transaction gas.
    pub src_gas_estimate: u64,
    /// Estimated destination claim gas (`0` when externally relayed).
    pub dst_claim_gas_estimate: u64,
    /// Latency classification.
    pub latency_class: BridgeLatencyClass,
    /// Median settlement latency in seconds.
    pub p50_secs: u64,
    /// p95 settlement latency in seconds.
    pub p95_secs: u64,
    /// Fill deadline Unix timestamp in seconds.
    pub fill_deadline_ts: u64,
    /// Honest refund/stall recovery semantics.
    pub refund_semantics: RefundSemantics,
    /// Ordered lowered calls ready for `hpm-sim` REVM simulation BEFORE operator approval.
    pub execution_calls: Vec<BridgeCallSpec>,
}

impl BridgeQuote {
    /// Validates every canonical fee, min-out, deadline, latency, refund-honesty, and call
    /// invariant against `req` at `now_unix_secs`.
    ///
    /// Uses exact integer cross-multiplication (zero floats) to enforce `max_fee_bps`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if ANY constraint is violated.
    pub fn validate(
        &self,
        req: &BridgeQuoteRequest,
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        req.validate()?;
        self.validate_against_validated_req(req, now_unix_secs)
    }

    fn validate_against_validated_req(
        &self,
        req: &BridgeQuoteRequest,
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        if !req.allowed_bridges.contains(self.protocol) {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("protocol is disabled in allowed_bridges mask"),
            });
        }
        if self.src_chain != req.src_chain || self.dst_chain != req.dst_chain {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("quote chains disagree with request"),
            });
        }
        if self.src_contract.address.is_zero() || self.dst_contract.address.is_zero() {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("bridge contract addresses must be non-zero"),
            });
        }
        if self.amount_in != req.amount_in || self.min_amount_out.is_zero() {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("invalid amount_in or zero min_amount_out"),
            });
        }
        if self.expected_amount_out < self.min_amount_out
            || self.expected_amount_out > self.amount_in
        {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed(
                    "quote must satisfy 0 < min_amount_out <= expected_amount_out <= amount_in",
                ),
            });
        }
        let expected_fee = self.amount_in.checked_sub(self.expected_amount_out).ok_or(
            BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("expected_amount_out exceeds amount_in"),
            },
        )?;
        if self.protocol_fee_asset != expected_fee {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("protocol_fee_asset != amount_in - expected_amount_out"),
            });
        }

        validate_fee_bps_bound(
            self.protocol,
            self.amount_in,
            self.min_amount_out,
            req.max_fee_bps,
        )?;

        if self.p95_secs > req.max_latency_secs {
            return Err(BridgeError::LatencyExceedsMax {
                protocol: self.protocol,
                p95_secs: self.p95_secs,
                max_latency_secs: req.max_latency_secs,
            });
        }
        if self.fill_deadline_ts <= now_unix_secs {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("fill_deadline_ts must be strictly in the future"),
            });
        }
        if self.execution_calls.is_empty() {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed("quote must include lowered execution_calls for REVM"),
            });
        }
        if self.protocol == BridgeProtocol::CctpV2
            && !matches!(
                self.refund_semantics,
                RefundSemantics::IrreversibleBurnManualRelayOnly { .. }
            )
        {
            return Err(BridgeError::QuoteConstraintViolated {
                protocol: self.protocol,
                detail: Cow::Borrowed(
                    "CCTP v2 MUST declare IrreversibleBurnManualRelayOnly refund semantics",
                ),
            });
        }
        Ok(())
    }

    #[inline]
    fn is_valid_for_selection(
        &self,
        req: &BridgeQuoteRequest,
        now_unix_secs: u64,
        min_required_out: Option<U256>,
    ) -> bool {
        if !req.allowed_bridges.contains(self.protocol)
            || self.p95_secs > req.max_latency_secs
            || self.fill_deadline_ts <= now_unix_secs
            || self.src_chain != req.src_chain
            || self.dst_chain != req.dst_chain
            || self.execution_calls.is_empty()
            || self.amount_in != req.amount_in
            || self.min_amount_out.is_zero()
            || self.expected_amount_out < self.min_amount_out
            || self.expected_amount_out > self.amount_in
            || self.src_contract.address.is_zero()
            || self.dst_contract.address.is_zero()
        {
            return false;
        }
        if self.protocol == BridgeProtocol::CctpV2
            && !matches!(
                self.refund_semantics,
                RefundSemantics::IrreversibleBurnManualRelayOnly { .. }
            )
        {
            return false;
        }
        if self.amount_in.checked_sub(self.expected_amount_out) != Some(self.protocol_fee_asset) {
            return false;
        }
        min_required_out.map_or_else(
            || {
                validate_fee_bps_bound(
                    self.protocol,
                    self.amount_in,
                    self.min_amount_out,
                    req.max_fee_bps,
                )
                .is_ok()
            },
            |floor| self.min_amount_out >= floor,
        )
    }
}

/// Precomputes the exact minimum `min_amount_out` satisfying
/// `(amount_in - min_amount_out) * BPS_DENOMINATOR <= amount_in * max_fee_bps` whenever
/// `amount_in * BPS_DENOMINATOR` does not overflow `U256`.
#[inline]
fn precompute_min_required_out(amount_in: U256, max_fee_bps: u16) -> Option<U256> {
    if amount_in.bit_len() <= 112
        && let Ok(amount_u128) = u128::try_from(amount_in)
    {
        let max_fee = amount_u128
            .checked_mul(u128::from(max_fee_bps))?
            .checked_div(u128::from(BPS_DENOMINATOR))?;
        return Some(U256::from(amount_u128.checked_sub(max_fee)?));
    }
    // Verify worst-case `(amount_in - min_out) * BPS_DENOMINATOR` cannot overflow `U256`.
    let _ = amount_in.checked_mul(U256::from(BPS_DENOMINATOR))?;
    let rhs = amount_in.checked_mul(U256::from(max_fee_bps))?;
    let max_fee = rhs.checked_div(U256::from(BPS_DENOMINATOR))?;
    amount_in.checked_sub(max_fee)
}

fn validate_fee_bps_bound(
    protocol: BridgeProtocol,
    amount_in: U256,
    min_amount_out: U256,
    max_fee_bps: u16,
) -> Result<(), BridgeError> {
    if amount_in.bit_len() <= 112
        && let (Ok(amount_u128), Ok(min_u128)) =
            (u128::try_from(amount_in), u128::try_from(min_amount_out))
    {
        let worst_fee =
            amount_u128
                .checked_sub(min_u128)
                .ok_or(BridgeError::QuoteConstraintViolated {
                    protocol,
                    detail: Cow::Borrowed("min_amount_out exceeds amount_in"),
                })?;
        let lhs = worst_fee.checked_mul(u128::from(BPS_DENOMINATOR)).ok_or(
            BridgeError::QuoteConstraintViolated {
                protocol,
                detail: Cow::Borrowed("fee numerator overflow"),
            },
        )?;
        let rhs = amount_u128.checked_mul(u128::from(max_fee_bps)).ok_or(
            BridgeError::QuoteConstraintViolated {
                protocol,
                detail: Cow::Borrowed("fee denominator overflow"),
            },
        )?;
        if lhs > rhs {
            let observed_u128 = lhs
                .checked_add(amount_u128.saturating_sub(1))
                .and_then(|n| n.checked_div(amount_u128))
                .unwrap_or_else(|| u128::from(u32::MAX));
            let observed_bps = u32::try_from(observed_u128).unwrap_or(u32::MAX);
            return Err(BridgeError::FeeExceedsMaxBps {
                protocol,
                observed_bps,
                max_fee_bps,
            });
        }
        return Ok(());
    }

    let worst_fee =
        amount_in
            .checked_sub(min_amount_out)
            .ok_or(BridgeError::QuoteConstraintViolated {
                protocol,
                detail: Cow::Borrowed("min_amount_out exceeds amount_in"),
            })?;
    let lhs = worst_fee.checked_mul(U256::from(BPS_DENOMINATOR)).ok_or(
        BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed("fee numerator overflow"),
        },
    )?;
    let rhs = amount_in.checked_mul(U256::from(max_fee_bps)).ok_or(
        BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed("fee denominator overflow"),
        },
    )?;
    if lhs > rhs {
        let observed_u256 = lhs
            .checked_add(amount_in.saturating_sub(U256::from(1u64)))
            .and_then(|n| n.checked_div(amount_in))
            .unwrap_or_else(|| U256::from(u32::MAX));
        let observed_bps = u32::try_from(observed_u256).unwrap_or(u32::MAX);
        return Err(BridgeError::FeeExceedsMaxBps {
            protocol,
            observed_bps,
            max_fee_bps,
        });
    }
    Ok(())
}

/// Closed static-dispatch bridge adapter enum covering all 9 production protocols (zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static-dispatch bridge adapter ontology (zero dyn)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BridgeAdapter {
    /// Across v3 `SpokePool` intent bridge.
    AcrossV3,
    /// Circle CCTP v2 native USDC burn-and-mint bridge.
    CctpV2,
    /// Stargate v2 `LayerZero` v2 OFT liquidity pool bridge.
    StargateV2,
    /// Chainlink CCIP v1.5 Router bridge.
    ChainlinkCcip,
    /// Everclear v1 Spoke clearing bridge.
    Everclear,
    /// Relay v2 solver multicall bridge.
    Relay,
    /// Hyperlane Warp Route bridge.
    Hyperlane,
    /// OP Stack `SuperchainERC20` (ERC-7802) bridge.
    SuperchainErc20,
    /// Canonical OP Stack `StandardBridge`.
    NativeOpStack,
}

impl BridgeAdapter {
    /// Constructs the closed [`BridgeAdapter`] for `protocol`.
    #[must_use]
    pub const fn from_protocol(protocol: BridgeProtocol) -> Self {
        match protocol {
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

    /// Returns the [`BridgeProtocol`] identity of this adapter.
    #[must_use]
    pub const fn protocol(self) -> BridgeProtocol {
        match self {
            Self::AcrossV3 => BridgeProtocol::AcrossV3,
            Self::CctpV2 => BridgeProtocol::CctpV2,
            Self::StargateV2 => BridgeProtocol::StargateV2,
            Self::ChainlinkCcip => BridgeProtocol::ChainlinkCcip,
            Self::Everclear => BridgeProtocol::Everclear,
            Self::Relay => BridgeProtocol::Relay,
            Self::Hyperlane => BridgeProtocol::Hyperlane,
            Self::SuperchainErc20 => BridgeProtocol::SuperchainErc20,
            Self::NativeOpStack => BridgeProtocol::NativeOpStack,
        }
    }

    /// Builds a validated [`BridgeQuote`] and exact lowered ABI calldata (`execution_calls`) for
    /// this bridge protocol.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the corridor/asset is unsupported or quote constraints fail.
    pub fn build_quote_and_calldata(
        self,
        req: &BridgeQuoteRequest,
        params: &BridgeBuildParams,
    ) -> Result<BridgeQuote, BridgeError> {
        req.validate()?;
        let protocol = self.protocol();
        if !req.allowed_bridges.contains(protocol) {
            return Err(BridgeError::UnsupportedCorridor {
                protocol,
                src_chain: req.src_chain,
                dst_chain: req.dst_chain,
                detail: "bridge disabled by allowed_bridges mask",
            });
        }
        let quote = match self {
            Self::AcrossV3 => build_across_v3_quote(req, params)?,
            Self::CctpV2 => build_cctp_v2_quote(req, params)?,
            Self::StargateV2 => build_stargate_v2_quote(req, params)?,
            Self::ChainlinkCcip => build_ccip_quote(req, params)?,
            Self::Everclear => build_everclear_quote(req, params)?,
            Self::Relay => build_relay_quote(req, params)?,
            Self::Hyperlane => build_hyperlane_quote(req, params)?,
            Self::SuperchainErc20 => build_superchain_erc20_quote(req, params)?,
            Self::NativeOpStack => build_native_op_stack_quote(req, params)?,
        };
        debug_assert!(
            quote
                .validate_against_validated_req(req, params.now_unix_secs)
                .is_ok(),
            "pre-encode validation must guarantee validate_against_validated_req succeeds"
        );
        Ok(quote)
    }
}

/// Returns Circle CCTP v2 canonical domain ID for `chain`.
#[must_use]
pub const fn cctp_domain(chain: Chain) -> u32 {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
        Chain::Base => 6,
    }
}

/// Returns `LayerZero` v2 canonical Endpoint ID (`eid`) for `chain`.
#[must_use]
pub const fn layerzero_eid(chain: Chain) -> u32 {
    match chain {
        Chain::EthereumMainnet => 30_101,
        Chain::ArbitrumOne => 30_110,
        Chain::Optimism => 30_111,
        Chain::Base => 30_184,
    }
}

/// Returns Chainlink CCIP v1.5 canonical chain selector for `chain`.
#[must_use]
pub const fn ccip_chain_selector(chain: Chain) -> u64 {
    match chain {
        Chain::EthereumMainnet => 5_009_297_550_715_157_269,
        Chain::Optimism => 3_734_403_246_176_062_136,
        Chain::ArbitrumOne => 4_949_039_107_694_359_620,
        Chain::Base => 15_971_525_489_660_198_786,
    }
}

/// Returns Hyperlane domain ID (equals EVM chain ID on supported EVM networks).
#[must_use]
pub const fn hyperlane_domain(chain: Chain) -> u32 {
    match chain {
        Chain::EthereumMainnet => 1,
        Chain::Optimism => 10,
        Chain::Base => 8_453,
        Chain::ArbitrumOne => 42_161,
    }
}

#[inline]
fn is_better_quote(candidate: &BridgeQuote, current: &BridgeQuote) -> bool {
    // Prefer highest min_amount_out, then lowest native_msg_fee_wei, then lowest p95_secs,
    // then canonical protocol order.
    match candidate.min_amount_out.cmp(&current.min_amount_out) {
        core::cmp::Ordering::Greater => true,
        core::cmp::Ordering::Less => false,
        core::cmp::Ordering::Equal => {
            match candidate
                .native_msg_fee_wei
                .cmp(&current.native_msg_fee_wei)
            {
                core::cmp::Ordering::Less => true,
                core::cmp::Ordering::Greater => false,
                core::cmp::Ordering::Equal => match candidate.p95_secs.cmp(&current.p95_secs) {
                    core::cmp::Ordering::Less => true,
                    core::cmp::Ordering::Greater => false,
                    core::cmp::Ordering::Equal => candidate.protocol < current.protocol,
                },
            }
        }
    }
}

/// Deterministically selects the best valid [`BridgeQuote`] from `candidates` obeying `req`'s
/// `max_fee_bps`, `max_latency_secs`, and `allowed_bridges`.
///
/// Automatically filters out any candidate exceeding latency or fee bounds (e.g., excluding
/// `NativeOpStack` 7-day L2 -> L1 withdrawals for fast rebalances, `B07-05`).
///
/// # Errors
///
/// Returns [`BridgeError::NoFeasibleCorridor`] (`E6020`) if zero candidates satisfy `req`.
pub fn select_best_bridge_quote<'a>(
    candidates: &'a [BridgeQuote],
    req: &BridgeQuoteRequest,
    now_unix_secs: u64,
) -> Result<&'a BridgeQuote, BridgeError> {
    req.validate()?;
    let min_required_out = precompute_min_required_out(req.amount_in, req.max_fee_bps);
    let mut best: Option<&'a BridgeQuote> = None;
    for candidate in candidates {
        // O(1) dominance pruning: a candidate that cannot beat the already-validated best can
        // never win, so skip full constraint validation completely.
        if let Some(current) = best
            && !is_better_quote(candidate, current)
        {
            continue;
        }
        if candidate.is_valid_for_selection(req, now_unix_secs, min_required_out) {
            best = Some(candidate);
        }
    }
    best.ok_or(BridgeError::NoFeasibleCorridor {
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        reason: Cow::Borrowed(
            "no candidate bridge met allowed_bridges, max_fee_bps, and max_latency_secs",
        ),
    })
}

/// Chain-local inventory netting helper (`SPEC-07 §6.1` / `B07-02`) delegating to Creusot-ready
/// `hpm_kernel::net_opposing_flows` to eliminate unnecessary cross-chain round trips.
///
/// Given opposing asset supply (`local_surplus`) and demand (`local_deficit`) on the SAME chain,
/// returns the exact netted residual (`remaining_supply`, `remaining_demand`) requiring external
/// bridging.
#[must_use]
pub const fn net_chain_local_bridge_demand(
    local_surplus: u128,
    local_deficit: u128,
) -> NettingResult {
    net_opposing_flows(local_surplus, local_deficit)
}

/// Computes a deterministic canonical BLAKE3 receipt key for cross-saga deduplication.
#[must_use]
pub fn compute_global_receipt_key(
    protocol: BridgeProtocol,
    src_chain: Chain,
    dst_chain: Chain,
    canonical_id_bytes: &[u8],
) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/bridge-global-receipt-key");
    w.write_str(protocol.tag())
        .write_u64(src_chain.chain_id().0)
        .write_u64(dst_chain.chain_id().0)
        .write_bytes(canonical_id_bytes);
    w.finalize()
}

// ============================================================================
// Per-Adapter Quote & Calldata Builders (All 9 Protocols)
// ============================================================================

fn compute_fee(
    protocol: BridgeProtocol,
    amount_in: U256,
    expected_out: U256,
) -> Result<U256, BridgeError> {
    amount_in
        .checked_sub(expected_out)
        .ok_or(BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed("expected_amount_out exceeds amount_in"),
        })
}

fn compute_deadline(now: u64, offset: u64) -> Result<u64, BridgeError> {
    now.checked_add(offset.max(1))
        .ok_or(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "fill deadline timestamp overflow",
        )))
}

/// Validates every quote bound (amounts, fee bps, latency, and future fill deadline) BEFORE
/// allocating `execution_calls`, ABI-encoding calldata, or computing Relay BLAKE3 intent tags.
///
/// Preserves exact error variants and precedence relative to `compute_fee` followed by
/// [`BridgeQuote::validate_against_validated_req`].
#[inline]
fn validate_quote_bounds_pre_encode(
    protocol: BridgeProtocol,
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
    p95_secs: u64,
    fill_deadline_ts: u64,
) -> Result<U256, BridgeError> {
    let protocol_fee_asset = compute_fee(protocol, req.amount_in, params.expected_amount_out)?;
    if params.min_amount_out.is_zero() {
        return Err(BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed("invalid amount_in or zero min_amount_out"),
        });
    }
    if params.expected_amount_out < params.min_amount_out {
        return Err(BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed(
                "quote must satisfy 0 < min_amount_out <= expected_amount_out <= amount_in",
            ),
        });
    }
    validate_fee_bps_bound(
        protocol,
        req.amount_in,
        params.min_amount_out,
        req.max_fee_bps,
    )?;
    if p95_secs > req.max_latency_secs {
        return Err(BridgeError::LatencyExceedsMax {
            protocol,
            p95_secs,
            max_latency_secs: req.max_latency_secs,
        });
    }
    if fill_deadline_ts <= params.now_unix_secs {
        return Err(BridgeError::QuoteConstraintViolated {
            protocol,
            detail: Cow::Borrowed("fill_deadline_ts must be strictly in the future"),
        });
    }
    Ok(protocol_fee_asset)
}

fn push_erc20_approve_if_needed(
    calls: &mut Vec<BridgeCallSpec>,
    asset: AssetId,
    spender: Address,
    amount: U256,
) -> Option<Address> {
    match asset.kind {
        AssetKind::Native => None,
        AssetKind::Erc20(token) => {
            calls.push(BridgeCallSpec {
                target: token,
                value: U256::ZERO,
                calldata: encode_erc20_approve(spender, amount),
                description: Cow::Borrowed("approve bridge contract for exact input amount"),
            });
            Some(token)
        }
    }
}

const fn across_spokepool(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: ACROSS_V3_SPOKEPOOL_ETH,
            manifest_id: Cow::Borrowed("across_v3_spokepool_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: ACROSS_V3_SPOKEPOOL_BASE,
            manifest_id: Cow::Borrowed("across_v3_spokepool_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::AcrossV3,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned Across v3 SpokePool for chain",
        }),
    }
}

fn build_across_v3_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let src_contract = across_spokepool(req.src_chain)?;
    let dst_contract = across_spokepool(req.dst_chain)?;
    let fill_deadline_ts = compute_deadline(params.now_unix_secs, params.deadline_offset_secs)?;
    let quote_ts = u32::try_from(params.now_unix_secs).map_err(|_| {
        BridgeError::InvalidQuoteRequest(Cow::Borrowed("quote_timestamp exceeds u32"))
    })?;
    let fill_deadline_u32 = u32::try_from(fill_deadline_ts).map_err(|_| {
        BridgeError::InvalidQuoteRequest(Cow::Borrowed("fill_deadline exceeds u32"))
    })?;

    let (input_token, native_val) = match req.src_asset.kind {
        AssetKind::Erc20(tok) => (tok, U256::ZERO),
        AssetKind::Native => {
            let weth = crate::verifier::canonical_wrapped_native(req.src_chain);
            if weth.is_zero() {
                return Err(BridgeError::UnsupportedCorridor {
                    protocol: BridgeProtocol::AcrossV3,
                    src_chain: req.src_chain,
                    dst_chain: req.dst_chain,
                    detail: "no canonical wrapped native token for Across v3 source chain",
                });
            }
            (weth, req.amount_in)
        }
    };
    let output_token = match req.dst_asset.kind {
        AssetKind::Erc20(tok) => tok,
        AssetKind::Native => {
            let weth = crate::verifier::canonical_wrapped_native(req.dst_chain);
            if weth.is_zero() {
                return Err(BridgeError::UnsupportedCorridor {
                    protocol: BridgeProtocol::AcrossV3,
                    src_chain: req.src_chain,
                    dst_chain: req.dst_chain,
                    detail: "no canonical wrapped native token for Across v3 destination chain",
                });
            }
            weth
        }
    };
    let p95_secs = 45;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::AcrossV3,
        req,
        params,
        p95_secs,
        fill_deadline_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        src_contract.address,
        req.amount_in,
    );

    let deposit_calldata = encode_across_deposit_v3(&AcrossV3DepositParams {
        depositor: req.sender,
        recipient: req.recipient,
        input_token,
        output_token,
        input_amount: req.amount_in,
        output_amount: params.min_amount_out,
        destination_chain_id: req.dst_chain.chain_id().0,
        exclusive_relayer: Address::ZERO,
        quote_timestamp: quote_ts,
        fill_deadline: fill_deadline_u32,
        exclusivity_parameter: 0,
        message: Bytes::new(),
    });
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: native_val,
        calldata: deposit_calldata,
        description: Cow::Borrowed("AcrossV3 SpokePool.depositV3"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::AcrossV3,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 145_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::InstantIntent,
        p50_secs: 10,
        p95_secs,
        fill_deadline_ts,
        refund_semantics: RefundSemantics::AutomaticOnchainRefund {
            deadline_ts: fill_deadline_ts,
        },
        execution_calls: calls,
    })
}

const fn cctp_messenger_ref(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: CCTP_V2_TOKEN_MESSENGER,
            manifest_id: Cow::Borrowed("cctp_v2_token_messenger_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: CCTP_V2_TOKEN_MESSENGER,
            manifest_id: Cow::Borrowed("cctp_v2_token_messenger_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::CctpV2,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned CCTP v2 TokenMessenger for chain",
        }),
    }
}

fn require_canonical_usdc_pair(
    protocol: BridgeProtocol,
    req: &BridgeQuoteRequest,
    non_erc20_detail: &'static str,
    non_usdc_detail: &'static str,
) -> Result<(Address, Address), BridgeError> {
    let (AssetKind::Erc20(src_tok), AssetKind::Erc20(dst_tok)) =
        (req.src_asset.kind, req.dst_asset.kind)
    else {
        return Err(BridgeError::UnsupportedCorridor {
            protocol,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: non_erc20_detail,
        });
    };
    if canonical_usdc(req.src_chain) != Some(src_tok)
        || canonical_usdc(req.dst_chain) != Some(dst_tok)
    {
        return Err(BridgeError::UnsupportedCorridor {
            protocol,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: non_usdc_detail,
        });
    }
    Ok((src_tok, dst_tok))
}

fn build_cctp_v2_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let src_contract = cctp_messenger_ref(req.src_chain)?;
    let dst_contract = cctp_messenger_ref(req.dst_chain)?;
    let (burn_token, _dst_token) = require_canonical_usdc_pair(
        BridgeProtocol::CctpV2,
        req,
        "CCTP v2 bridges native ERC-20 USDC only (not native ETH)",
        "CCTP v2 source and destination assets must be canonical chain-native USDC",
    )?;

    let max_fee = req.amount_in.checked_sub(params.min_amount_out).ok_or(
        BridgeError::QuoteConstraintViolated {
            protocol: BridgeProtocol::CctpV2,
            detail: Cow::Borrowed("min_amount_out exceeds amount_in"),
        },
    )?;
    let (min_finality_threshold, latency_class, p50_secs, p95_secs) = match params.cctp_speed {
        CctpTransferSpeed::Fast => (
            CCTP_V2_FAST_FINALITY_THRESHOLD,
            BridgeLatencyClass::InstantIntent,
            20,
            90,
        ),
        CctpTransferSpeed::Standard => (
            CCTP_V2_STANDARD_FINALITY_THRESHOLD,
            BridgeLatencyClass::FinalityBacked,
            900,
            1_200,
        ),
    };

    let sla_timeout_ts = compute_deadline(params.now_unix_secs, params.sla_timeout_offset_secs)?;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::CctpV2,
        req,
        params,
        p95_secs,
        sla_timeout_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        src_contract.address,
        req.amount_in,
    );
    let burn_calldata = encode_cctp_v2_deposit_for_burn(&CctpV2BurnParams {
        amount: req.amount_in,
        destination_domain: cctp_domain(req.dst_chain),
        mint_recipient: req.recipient,
        burn_token,
        destination_caller: Address::ZERO,
        max_fee,
        min_finality_threshold,
    });
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: U256::ZERO,
        calldata: burn_calldata,
        description: Cow::Borrowed("CCTP v2 TokenMessengerV2.depositForBurn"),
    });

    let dst_claim_gas = match req.cctp_mode {
        CctpRelayMode::RpcOnlyExternalRelayerObserver => 0,
        CctpRelayMode::OptInSelfRelayWithIrisAttestation => 180_000,
    };

    Ok(BridgeQuote {
        protocol: BridgeProtocol::CctpV2,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 135_000,
        dst_claim_gas_estimate: dst_claim_gas,
        latency_class,
        p50_secs,
        p95_secs,
        fill_deadline_ts: sla_timeout_ts,
        refund_semantics: RefundSemantics::IrreversibleBurnManualRelayOnly { sla_timeout_ts },
        execution_calls: calls,
    })
}

const fn stargate_pool_ref(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: STARGATE_V2_USDC_ETH,
            manifest_id: Cow::Borrowed("stargate_v2_usdc_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: STARGATE_V2_USDC_BASE,
            manifest_id: Cow::Borrowed("stargate_v2_usdc_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::StargateV2,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned Stargate v2 pool for chain",
        }),
    }
}

fn build_stargate_v2_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    // Only StargatePoolUSDC contracts are manifest-pinned; fail closed on native ETH or non-USDC!
    let _ = require_canonical_usdc_pair(
        BridgeProtocol::StargateV2,
        req,
        "manifest-pinned Stargate v2 pools support canonical ERC-20 USDC only (not native ETH)",
        "Stargate v2 USDC pool rejects non-USDC ERC-20 assets",
    )?;
    let src_contract = stargate_pool_ref(req.src_chain)?;
    let dst_contract = stargate_pool_ref(req.dst_chain)?;

    let (oft_cmd, latency_class, p50_secs, p95_secs) = match params.stargate_mode {
        StargateTransportMode::Taxi => (Bytes::new(), BridgeLatencyClass::RollupDeposit, 45, 180),
        StargateTransportMode::Bus => (
            Bytes::from_static(&[0x01]),
            BridgeLatencyClass::FinalityBacked,
            240,
            600,
        ),
    };
    let total_msg_value = match req.src_asset.kind {
        AssetKind::Native => req.amount_in.checked_add(params.native_msg_fee_wei).ok_or(
            BridgeError::QuoteConstraintViolated {
                protocol: BridgeProtocol::StargateV2,
                detail: Cow::Borrowed("native value + msg fee overflow"),
            },
        )?,
        AssetKind::Erc20(_) => params.native_msg_fee_wei,
    };
    let sla_timeout_ts = compute_deadline(params.now_unix_secs, params.sla_timeout_offset_secs)?;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::StargateV2,
        req,
        params,
        p95_secs,
        sla_timeout_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        src_contract.address,
        req.amount_in,
    );
    let send_calldata = encode_stargate_v2_send(&StargateV2SendParams {
        dst_eid: layerzero_eid(req.dst_chain),
        recipient: req.recipient,
        amount_ld: req.amount_in,
        min_amount_ld: params.min_amount_out,
        extra_options: Bytes::new(),
        compose_msg: Bytes::new(),
        oft_cmd,
        native_fee_wei: params.native_msg_fee_wei,
        refund_address: req.sender,
    });
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: total_msg_value,
        calldata: send_calldata,
        description: Cow::Borrowed("StargateV2Pool.send"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::StargateV2,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: params.native_msg_fee_wei,
        src_gas_estimate: 260_000,
        dst_claim_gas_estimate: 0,
        latency_class,
        p50_secs,
        p95_secs,
        fill_deadline_ts: sla_timeout_ts,
        refund_semantics: RefundSemantics::ManualRetryOrExecutorRecovery { sla_timeout_ts },
        execution_calls: calls,
    })
}

const fn ccip_router_ref(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: CCIP_ROUTER_ETH,
            manifest_id: Cow::Borrowed("ccip_router_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: CCIP_ROUTER_BASE,
            manifest_id: Cow::Borrowed("ccip_router_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::ChainlinkCcip,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned Chainlink CCIP Router for chain",
        }),
    }
}

fn build_ccip_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let src_contract = ccip_router_ref(req.src_chain)?;
    let dst_contract = ccip_router_ref(req.dst_chain)?;
    let AssetKind::Erc20(token) = req.src_asset.kind else {
        return Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::ChainlinkCcip,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: "Chainlink CCIP tokenAmounts requires wrapped ERC-20 token",
        });
    };

    let sla_timeout_ts = compute_deadline(params.now_unix_secs, params.sla_timeout_offset_secs)?;
    let p95_secs = 2_100;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::ChainlinkCcip,
        req,
        params,
        p95_secs,
        sla_timeout_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        src_contract.address,
        req.amount_in,
    );
    let ccip_calldata = encode_ccip_send(&CcipSendParams {
        destination_chain_selector: ccip_chain_selector(req.dst_chain),
        receiver: req.recipient,
        token,
        amount: req.amount_in,
        fee_token: Address::ZERO,
        extra_args: Bytes::new(),
    });
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: params.native_msg_fee_wei,
        calldata: ccip_calldata,
        description: Cow::Borrowed("CCIPRouter.ccipSend"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::ChainlinkCcip,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: params.native_msg_fee_wei,
        src_gas_estimate: 290_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::FinalityBacked,
        p50_secs: 1_080,
        p95_secs,
        fill_deadline_ts: sla_timeout_ts,
        refund_semantics: RefundSemantics::ManualRetryOrExecutorRecovery { sla_timeout_ts },
        execution_calls: calls,
    })
}

const fn everclear_spoke_ref(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: EVERCLEAR_SPOKE,
            manifest_id: Cow::Borrowed("everclear_spoke_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: EVERCLEAR_SPOKE,
            manifest_id: Cow::Borrowed("everclear_spoke_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::Everclear,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned EverclearSpoke for chain",
        }),
    }
}

fn build_everclear_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    const EVERCLEAR_MAX_TTL: u64 = (1u64 << 48) - 1;
    let src_contract = everclear_spoke_ref(req.src_chain)?;
    let dst_contract = everclear_spoke_ref(req.dst_chain)?;
    let AssetKind::Erc20(input_asset) = req.src_asset.kind else {
        return Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::Everclear,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: "EverclearSpoke.newIntent requires ERC-20 input_asset",
        });
    };
    let AssetKind::Erc20(output_asset) = req.dst_asset.kind else {
        return Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::Everclear,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: "EverclearSpoke.newIntent requires ERC-20 output_asset",
        });
    };
    let dst_domain = u32::try_from(req.dst_chain.chain_id().0).map_err(|_| {
        BridgeError::InvalidQuoteRequest(Cow::Borrowed("destination domain exceeds u32"))
    })?;
    if params.deadline_offset_secs > EVERCLEAR_MAX_TTL {
        return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "Everclear ttl exceeds uint48",
        )));
    }
    let fill_deadline_ts = compute_deadline(params.now_unix_secs, params.deadline_offset_secs)?;
    let p95_secs = 2_700;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::Everclear,
        req,
        params,
        p95_secs,
        fill_deadline_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        src_contract.address,
        req.amount_in,
    );
    let intent_calldata = encode_everclear_new_intent(&EverclearIntentParams {
        destinations: vec![dst_domain],
        receiver: req.recipient,
        input_asset,
        output_asset,
        amount: req.amount_in,
        amount_out_min: params.min_amount_out,
        ttl_secs: params.deadline_offset_secs,
        data: Bytes::new(),
    })?;
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: U256::ZERO,
        calldata: intent_calldata,
        description: Cow::Borrowed("EverclearSpoke.newIntent"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::Everclear,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 185_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::FinalityBacked,
        p50_secs: 900,
        p95_secs,
        fill_deadline_ts,
        refund_semantics: RefundSemantics::AutomaticOnchainRefund {
            deadline_ts: fill_deadline_ts,
        },
        execution_calls: calls,
    })
}

const fn relay_router_ref(chain: Chain) -> Result<VerifiedBridgeContractRef, BridgeError> {
    match chain {
        Chain::EthereumMainnet => Ok(VerifiedBridgeContractRef {
            chain,
            address: RELAY_ROUTER,
            manifest_id: Cow::Borrowed("relay_router_eth"),
        }),
        Chain::Base => Ok(VerifiedBridgeContractRef {
            chain,
            address: RELAY_ROUTER,
            manifest_id: Cow::Borrowed("relay_router_base"),
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::Relay,
            src_chain: chain,
            dst_chain: chain,
            detail: "no manifest-pinned RelayRouter for chain",
        }),
    }
}

fn build_relay_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let src_contract = relay_router_ref(req.src_chain)?;
    let dst_contract = relay_router_ref(req.dst_chain)?;
    let depository = params
        .relay_depository
        .filter(|addr| !addr.is_zero())
        .ok_or(BridgeError::QuoteConstraintViolated {
            protocol: BridgeProtocol::Relay,
            detail: Cow::Borrowed("Relay requires a verified non-zero solver depository address"),
        })?;

    let fill_deadline_ts = compute_deadline(params.now_unix_secs, params.deadline_offset_secs)?;
    let p95_secs = 45;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::Relay,
        req,
        params,
        p95_secs,
        fill_deadline_ts,
    )?;

    let mut intent_writer = CanonicalWriter::new("hpm.dev/v1/relay-intent-tag");
    intent_writer
        .write_u64(req.src_chain.chain_id().0)
        .write_u64(req.dst_chain.chain_id().0)
        .write_address(req.sender)
        .write_address(req.recipient)
        .write_u256(req.amount_in)
        .write_u256(params.min_amount_out)
        .write_u64(params.now_unix_secs);
    let intent_tag = intent_writer.finalize();

    let mut calls = Vec::with_capacity(2);
    let (src_token, native_val) = match req.src_asset.kind {
        AssetKind::Erc20(tok) => {
            calls.push(BridgeCallSpec {
                target: tok,
                value: U256::ZERO,
                calldata: encode_erc20_approve(src_contract.address, req.amount_in),
                description: Cow::Borrowed("approve RelayRouter for exact input amount"),
            });
            (Some(tok), U256::ZERO)
        }
        AssetKind::Native => (None, req.amount_in),
    };
    let multicall_data =
        encode_relay_multicall(depository, src_token, req.amount_in, req.sender, intent_tag);
    calls.push(BridgeCallSpec {
        target: src_contract.address,
        value: native_val,
        calldata: multicall_data,
        description: Cow::Borrowed("RelayRouter.multicall solver deposit"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::Relay,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract,
        dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 120_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::InstantIntent,
        p50_secs: 6,
        p95_secs,
        fill_deadline_ts,
        refund_semantics: RefundSemantics::AutomaticOnchainRefund {
            deadline_ts: fill_deadline_ts,
        },
        execution_calls: calls,
    })
}

fn build_hyperlane_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let Some(routes) = params.hyperlane_routes else {
        return Err(BridgeError::QuoteConstraintViolated {
            protocol: BridgeProtocol::Hyperlane,
            detail: Cow::Borrowed(
                "Hyperlane requires manifest-allowlisted Warp Route and ISM addresses",
            ),
        });
    };
    if routes.src_warp_route.is_zero()
        || routes.dst_warp_route.is_zero()
        || routes.verified_ism.is_zero()
    {
        return Err(BridgeError::QuoteConstraintViolated {
            protocol: BridgeProtocol::Hyperlane,
            detail: Cow::Borrowed(
                "Hyperlane Warp Route and ISM contract addresses must be non-zero",
            ),
        });
    }

    let msg_value = match req.src_asset.kind {
        AssetKind::Native => req.amount_in.checked_add(params.native_msg_fee_wei).ok_or(
            BridgeError::QuoteConstraintViolated {
                protocol: BridgeProtocol::Hyperlane,
                detail: Cow::Borrowed("Hyperlane native amount + IGP fee overflow"),
            },
        )?,
        AssetKind::Erc20(_) => params.native_msg_fee_wei,
    };
    let sla_timeout_ts = compute_deadline(params.now_unix_secs, params.sla_timeout_offset_secs)?;
    let p95_secs = 300;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::Hyperlane,
        req,
        params,
        p95_secs,
        sla_timeout_ts,
    )?;

    let mut calls = Vec::with_capacity(2);
    let _ = push_erc20_approve_if_needed(
        &mut calls,
        req.src_asset,
        routes.src_warp_route,
        req.amount_in,
    );
    let warp_calldata = encode_hyperlane_transfer_remote(
        hyperlane_domain(req.dst_chain),
        req.recipient,
        req.amount_in,
    );
    calls.push(BridgeCallSpec {
        target: routes.src_warp_route,
        value: msg_value,
        calldata: warp_calldata,
        description: Cow::Borrowed("Hyperlane WarpRoute.transferRemote"),
    });

    Ok(BridgeQuote {
        protocol: BridgeProtocol::Hyperlane,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract: VerifiedBridgeContractRef {
            chain: req.src_chain,
            address: routes.src_warp_route,
            manifest_id: Cow::Borrowed("hyperlane_warp_route_src"),
        },
        dst_contract: VerifiedBridgeContractRef {
            chain: req.dst_chain,
            address: routes.dst_warp_route,
            manifest_id: Cow::Borrowed("hyperlane_warp_route_dst"),
        },
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: params.native_msg_fee_wei,
        src_gas_estimate: 210_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::RollupDeposit,
        p50_secs: 60,
        p95_secs,
        fill_deadline_ts: sla_timeout_ts,
        refund_semantics: RefundSemantics::ManualRetryOrExecutorRecovery { sla_timeout_ts },
        execution_calls: calls,
    })
}

fn build_superchain_erc20_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let is_superchain_corridor = matches!(
        (req.src_chain, req.dst_chain),
        (Chain::Base, Chain::Optimism) | (Chain::Optimism, Chain::Base)
    );
    if !is_superchain_corridor {
        return Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::SuperchainErc20,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: "SuperchainERC20 (ERC-7802) supports OP Superchain L2 <-> L2 corridors only",
        });
    }
    let AssetKind::Erc20(token) = req.src_asset.kind else {
        return Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::SuperchainErc20,
            src_chain: req.src_chain,
            dst_chain: req.dst_chain,
            detail: "SuperchainTokenBridge.sendERC20 requires an ERC-7802 token address",
        });
    };

    let fill_deadline_ts = compute_deadline(params.now_unix_secs, params.deadline_offset_secs)?;
    let p95_secs = 10;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::SuperchainErc20,
        req,
        params,
        p95_secs,
        fill_deadline_ts,
    )?;

    let calldata = encode_superchain_send_erc20(
        token,
        req.recipient,
        req.amount_in,
        req.dst_chain.chain_id().0,
    );
    let calls = vec![BridgeCallSpec {
        target: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
        value: U256::ZERO,
        calldata,
        description: Cow::Borrowed("SuperchainTokenBridge.sendERC20"),
    }];

    Ok(BridgeQuote {
        protocol: BridgeProtocol::SuperchainErc20,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract: VerifiedBridgeContractRef {
            chain: req.src_chain,
            address: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            manifest_id: Cow::Borrowed(match req.src_chain {
                Chain::Optimism => "superchain_token_bridge_op",
                _ => "superchain_token_bridge_base",
            }),
        },
        dst_contract: VerifiedBridgeContractRef {
            chain: req.dst_chain,
            address: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            manifest_id: Cow::Borrowed(match req.dst_chain {
                Chain::Optimism => "superchain_token_bridge_op",
                _ => "superchain_token_bridge_base",
            }),
        },
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 110_000,
        dst_claim_gas_estimate: 0,
        latency_class: BridgeLatencyClass::InstantIntent,
        p50_secs: 4,
        p95_secs,
        fill_deadline_ts,
        refund_semantics: RefundSemantics::CanonicalRollupFinality,
        execution_calls: calls,
    })
}

struct NativeOpCorridor {
    src_contract: VerifiedBridgeContractRef,
    dst_contract: VerifiedBridgeContractRef,
    latency_class: BridgeLatencyClass,
    p50_secs: u64,
    p95_secs: u64,
    dst_claim_gas: u64,
}

const fn resolve_native_op_corridor(
    src_chain: Chain,
    dst_chain: Chain,
) -> Result<NativeOpCorridor, BridgeError> {
    match (src_chain, dst_chain) {
        (Chain::EthereumMainnet, Chain::Base) => Ok(NativeOpCorridor {
            src_contract: VerifiedBridgeContractRef {
                chain: Chain::EthereumMainnet,
                address: OP_L1_STANDARD_BRIDGE_BASE_ETH,
                manifest_id: Cow::Borrowed("l1_standard_bridge_base_eth"),
            },
            dst_contract: VerifiedBridgeContractRef {
                chain: Chain::Base,
                address: OP_L2_STANDARD_BRIDGE_PREDEPLOY,
                manifest_id: Cow::Borrowed("l2_standard_bridge_base"),
            },
            latency_class: BridgeLatencyClass::RollupDeposit,
            p50_secs: 150,
            p95_secs: 300,
            dst_claim_gas: 0,
        }),
        (Chain::Base, Chain::EthereumMainnet) => Ok(NativeOpCorridor {
            src_contract: VerifiedBridgeContractRef {
                chain: Chain::Base,
                address: OP_L2_STANDARD_BRIDGE_PREDEPLOY,
                manifest_id: Cow::Borrowed("l2_standard_bridge_base"),
            },
            dst_contract: VerifiedBridgeContractRef {
                chain: Chain::EthereumMainnet,
                address: OP_L1_STANDARD_BRIDGE_BASE_ETH,
                manifest_id: Cow::Borrowed("l1_standard_bridge_base_eth"),
            },
            latency_class: BridgeLatencyClass::SevenDayChallenge,
            p50_secs: OP_STACK_SEVEN_DAY_CHALLENGE_SECS,
            p95_secs: OP_STACK_SEVEN_DAY_CHALLENGE_SECS.saturating_add(7_200),
            dst_claim_gas: 320_000,
        }),
        _ => Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::NativeOpStack,
            src_chain,
            dst_chain,
            detail: "manifest-pinned NativeOpStack corridor is EthereumMainnet <-> Base",
        }),
    }
}

fn build_native_op_stack_quote(
    req: &BridgeQuoteRequest,
    params: &BridgeBuildParams,
) -> Result<BridgeQuote, BridgeError> {
    let corridor = resolve_native_op_corridor(req.src_chain, req.dst_chain)?;
    let asset_pair = match (req.src_asset.kind, req.dst_asset.kind) {
        (AssetKind::Native, AssetKind::Native) => None,
        (AssetKind::Erc20(local_token), AssetKind::Erc20(remote_token)) => {
            Some((local_token, remote_token))
        }
        _ => {
            return Err(BridgeError::UnsupportedCorridor {
                protocol: BridgeProtocol::NativeOpStack,
                src_chain: req.src_chain,
                dst_chain: req.dst_chain,
                detail: "NativeOpStack requires matching Native<->Native or ERC20<->ERC20 pair",
            });
        }
    };
    let fill_deadline_ts = compute_deadline(
        params.now_unix_secs,
        params.deadline_offset_secs.max(corridor.p95_secs),
    )?;
    let protocol_fee_asset = validate_quote_bounds_pre_encode(
        BridgeProtocol::NativeOpStack,
        req,
        params,
        corridor.p95_secs,
        fill_deadline_ts,
    )?;

    let min_gas_limit = params.op_stack_min_gas_limit.max(200_000);
    let mut calls = Vec::with_capacity(2);
    if let Some((local_token, remote_token)) = asset_pair {
        let _ = push_erc20_approve_if_needed(
            &mut calls,
            req.src_asset,
            corridor.src_contract.address,
            req.amount_in,
        );
        calls.push(BridgeCallSpec {
            target: corridor.src_contract.address,
            value: U256::ZERO,
            calldata: encode_op_stack_bridge_erc20_to(
                local_token,
                remote_token,
                req.recipient,
                req.amount_in,
                min_gas_limit,
                Bytes::new(),
            ),
            description: Cow::Borrowed("OP Stack StandardBridge.bridgeERC20To"),
        });
    } else {
        calls.push(BridgeCallSpec {
            target: corridor.src_contract.address,
            value: req.amount_in,
            calldata: encode_op_stack_bridge_eth_to(req.recipient, min_gas_limit, Bytes::new()),
            description: Cow::Borrowed("OP Stack StandardBridge.bridgeETHTo"),
        });
    }

    Ok(BridgeQuote {
        protocol: BridgeProtocol::NativeOpStack,
        src_chain: req.src_chain,
        dst_chain: req.dst_chain,
        src_contract: corridor.src_contract,
        dst_contract: corridor.dst_contract,
        amount_in: req.amount_in,
        expected_amount_out: params.expected_amount_out,
        min_amount_out: params.min_amount_out,
        protocol_fee_asset,
        native_msg_fee_wei: U256::ZERO,
        src_gas_estimate: 175_000,
        dst_claim_gas_estimate: corridor.dst_claim_gas,
        latency_class: corridor.latency_class,
        p50_secs: corridor.p50_secs,
        p95_secs: corridor.p95_secs,
        fill_deadline_ts,
        refund_semantics: RefundSemantics::CanonicalRollupFinality,
        execution_calls: calls,
    })
}

#[cfg(test)]
mod selection_parity_tests {
    use super::*;
    use alloy_primitives::address;
    use hpm_domain::AssetId;

    fn sample_quote(
        protocol: BridgeProtocol,
        amount_in: U256,
        min_amount_out: U256,
        native_msg_fee_wei: U256,
        p95_secs: u64,
        fill_deadline_ts: u64,
    ) -> BridgeQuote {
        let refund_semantics = if protocol == BridgeProtocol::CctpV2 {
            RefundSemantics::IrreversibleBurnManualRelayOnly {
                sla_timeout_ts: fill_deadline_ts.saturating_add(1800),
            }
        } else {
            RefundSemantics::CanonicalRollupFinality
        };
        BridgeQuote {
            protocol,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            src_contract: VerifiedBridgeContractRef {
                chain: Chain::EthereumMainnet,
                address: address!("1111111111111111111111111111111111111111"),
                manifest_id: Cow::Borrowed("test_src"),
            },
            dst_contract: VerifiedBridgeContractRef {
                chain: Chain::Base,
                address: address!("2222222222222222222222222222222222222222"),
                manifest_id: Cow::Borrowed("test_dst"),
            },
            amount_in,
            expected_amount_out: min_amount_out,
            min_amount_out,
            protocol_fee_asset: amount_in.saturating_sub(min_amount_out),
            native_msg_fee_wei,
            src_gas_estimate: 150_000,
            dst_claim_gas_estimate: 100_000,
            latency_class: BridgeLatencyClass::InstantIntent,
            p50_secs: p95_secs / 2,
            p95_secs,
            fill_deadline_ts,
            refund_semantics,
            execution_calls: vec![BridgeCallSpec {
                target: address!("1111111111111111111111111111111111111111"),
                value: U256::ZERO,
                calldata: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                description: Cow::Borrowed("test-call"),
            }],
        }
    }

    #[test]
    fn selection_matches_full_validate_across_bit_widths_and_boundaries() {
        let now = 1_700_000_000_u64;
        let amounts = [
            U256::from(10_000_u64),
            U256::from(999_999_999_999_u64),
            (U256::from(1_u64) << 112) - U256::from(1_u64),
            U256::from(1_u64) << 112,
            U256::from(1_u64) << 200,
            U256::MAX - U256::from(10_u64),
        ];
        for amount_in in amounts {
            for max_fee_bps in [0_u16, 1, 37, 250, 10_000] {
                let req = BridgeQuoteRequest {
                    src_chain: Chain::EthereumMainnet,
                    dst_chain: Chain::Base,
                    src_asset: AssetId::erc20(
                        Chain::EthereumMainnet,
                        address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                    ),
                    dst_asset: AssetId::erc20(
                        Chain::Base,
                        address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                    ),
                    amount_in,
                    sender: address!("3333333333333333333333333333333333333333"),
                    recipient: address!("4444444444444444444444444444444444444444"),
                    max_fee_bps,
                    max_latency_secs: 600,
                    allowed_bridges: BridgeMask::ALL,
                    cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
                };
                let floor = precompute_min_required_out(amount_in, max_fee_bps);
                let boundary = floor.unwrap_or(amount_in);
                let candidates = [
                    // Invalid dominant candidate (expired) must not shadow valid runner-up.
                    sample_quote(
                        BridgeProtocol::AcrossV3,
                        amount_in,
                        amount_in,
                        U256::ZERO,
                        10,
                        now,
                    ),
                    // Exact boundary candidate.
                    sample_quote(
                        BridgeProtocol::CctpV2,
                        amount_in,
                        boundary,
                        U256::from(5_u64),
                        120,
                        now + 600,
                    ),
                    // Just below boundary (rejected when floor > 1).
                    sample_quote(
                        BridgeProtocol::StargateV2,
                        amount_in,
                        boundary.saturating_sub(U256::from(1_u64)),
                        U256::ZERO,
                        60,
                        now + 600,
                    ),
                    // Same min_amount_out as boundary, better native fee & latency.
                    sample_quote(
                        BridgeProtocol::Hyperlane,
                        amount_in,
                        boundary,
                        U256::from(1_u64),
                        90,
                        now + 600,
                    ),
                ];

                for quote in &candidates {
                    assert_eq!(
                        quote.is_valid_for_selection(&req, now, floor),
                        quote.validate(&req, now).is_ok(),
                        "parity mismatch for amount_in={amount_in}, max_fee_bps={max_fee_bps}"
                    );
                }

                let selected = select_best_bridge_quote(&candidates, &req, now).ok();
                let reference = candidates
                    .iter()
                    .filter(|q| q.validate(&req, now).is_ok())
                    .min_by(|a, b| {
                        b.min_amount_out
                            .cmp(&a.min_amount_out)
                            .then_with(|| a.native_msg_fee_wei.cmp(&b.native_msg_fee_wei))
                            .then_with(|| a.p95_secs.cmp(&b.p95_secs))
                            .then_with(|| a.protocol.cmp(&b.protocol))
                    });
                assert_eq!(selected, reference);
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies all 14 single-constraint invalidation mutants plus fee error parity"
    )]
    fn adversarial_invalid_constraints_and_fee_error_parity_match_validate() {
        let now = 1_700_000_000_u64;
        let amount = U256::from(100_000_u64);
        let req = BridgeQuoteRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            src_asset: AssetId::erc20(
                Chain::EthereumMainnet,
                address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            ),
            dst_asset: AssetId::erc20(
                Chain::Base,
                address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            ),
            amount_in: amount,
            sender: address!("3333333333333333333333333333333333333333"),
            recipient: address!("4444444444444444444444444444444444444444"),
            max_fee_bps: 100,
            max_latency_secs: 600,
            allowed_bridges: BridgeMask(
                BridgeMask::single(BridgeProtocol::AcrossV3).0
                    | BridgeMask::single(BridgeProtocol::CctpV2).0,
            ),
            cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
        };
        let floor = precompute_min_required_out(req.amount_in, req.max_fee_bps);
        let base = sample_quote(
            BridgeProtocol::AcrossV3,
            amount,
            U256::from(99_500_u64),
            U256::from(10_u64),
            120,
            now + 600,
        );
        assert!(base.is_valid_for_selection(&req, now, floor));
        assert!(base.validate(&req, now).is_ok());

        let mut mutants = Vec::new();
        let mut m = base.clone();
        m.protocol = BridgeProtocol::StargateV2; // disallowed by mask
        mutants.push(m);

        let mut m = base.clone();
        m.src_chain = Chain::Optimism;
        mutants.push(m);

        let mut m = base.clone();
        m.dst_chain = Chain::ArbitrumOne;
        mutants.push(m);

        let mut m = base.clone();
        m.src_contract.address = Address::ZERO;
        mutants.push(m);

        let mut m = base.clone();
        m.dst_contract.address = Address::ZERO;
        mutants.push(m);

        let mut m = base.clone();
        m.amount_in = amount.saturating_add(U256::from(1_u64));
        mutants.push(m);

        let mut m = base.clone();
        m.min_amount_out = U256::ZERO;
        mutants.push(m);

        let mut m = base.clone();
        m.expected_amount_out = m.min_amount_out.saturating_sub(U256::from(1_u64));
        mutants.push(m);

        let mut m = base.clone();
        m.expected_amount_out = amount.saturating_add(U256::from(1_u64));
        mutants.push(m);

        let mut m = base.clone();
        m.protocol_fee_asset = m.protocol_fee_asset.saturating_add(U256::from(1_u64));
        mutants.push(m);

        let mut m = base.clone();
        m.p95_secs = 601;
        mutants.push(m);

        let mut m = base.clone();
        m.fill_deadline_ts = now;
        mutants.push(m);

        let mut m = base.clone();
        m.execution_calls.clear();
        mutants.push(m);

        let mut m = base;
        m.protocol = BridgeProtocol::CctpV2;
        m.refund_semantics = RefundSemantics::CanonicalRollupFinality;
        mutants.push(m);

        for (idx, bad) in mutants.iter().enumerate() {
            assert!(
                !bad.is_valid_for_selection(&req, now, floor),
                "mutant #{idx} must be rejected by is_valid_for_selection"
            );
            assert!(
                bad.validate(&req, now).is_err(),
                "mutant #{idx} must be rejected by validate"
            );
        }

        // Exact error parity between u128 fast path and U256 reference math on fee violations
        // (including min_amount_out > amount_in and > u128::MAX).
        let err_wide_min = validate_fee_bps_bound(
            BridgeProtocol::AcrossV3,
            U256::from(100_u64),
            U256::from(1_u64).wrapping_shl(130),
            50,
        );
        assert!(matches!(
            err_wide_min,
            Err(BridgeError::QuoteConstraintViolated { .. })
        ));
        let err_bps = validate_fee_bps_bound(
            BridgeProtocol::AcrossV3,
            U256::from(10_000_u64),
            U256::from(9_899_u64),
            100,
        );
        assert!(matches!(
            err_bps,
            Err(BridgeError::FeeExceedsMaxBps {
                protocol: BridgeProtocol::AcrossV3,
                observed_bps: 101,
                max_fee_bps: 100,
            })
        ));
    }

    #[test]
    fn pre_encode_validation_preserves_exact_error_precedence_across_all_nine_protocols() {
        let now = 1_800_000_000_u64;
        let usdc_eth = AssetId::erc20(
            Chain::EthereumMainnet,
            canonical_usdc(Chain::EthereumMainnet).expect("eth usdc"),
        );
        let usdc_base =
            AssetId::erc20(Chain::Base, canonical_usdc(Chain::Base).expect("base usdc"));
        let usdc_op = AssetId::erc20(
            Chain::Optimism,
            canonical_usdc(Chain::Optimism).expect("op usdc"),
        );

        let base_req = BridgeQuoteRequest {
            src_chain: Chain::Base,
            dst_chain: Chain::EthereumMainnet,
            src_asset: usdc_base,
            dst_asset: usdc_eth,
            amount_in: U256::from(10_000_000_u64),
            sender: address!("0x1111111111111111111111111111111111111111"),
            recipient: address!("0x2222222222222222222222222222222222222222"),
            max_fee_bps: 50,
            max_latency_secs: 60,
            allowed_bridges: BridgeMask::ALL,
            cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
        };
        let valid_params = BridgeBuildParams {
            expected_amount_out: U256::from(9_990_000_u64),
            min_amount_out: U256::from(9_980_000_u64),
            native_msg_fee_wei: U256::from(1_000_u64),
            now_unix_secs: now,
            deadline_offset_secs: 3_600,
            sla_timeout_offset_secs: 7_200,
            cctp_speed: CctpTransferSpeed::Fast,
            stargate_mode: StargateTransportMode::Taxi,
            relay_depository: Some(address!("0x3333333333333333333333333333333333333333")),
            hyperlane_routes: Some(HyperlaneCorridorContracts {
                src_warp_route: address!("0x4444444444444444444444444444444444444444"),
                dst_warp_route: address!("0x5555555555555555555555555555555555555555"),
                verified_ism: address!("0x6666666666666666666666666666666666666666"),
            }),
            op_stack_min_gas_limit: 200_000,
        };

        // Tight 60s latency rejects CCTP(90s), Stargate(180s), CCIP(2100s), Everclear(2700s),
        // Hyperlane(300s), and NativeOpStack(612000s) with exact LatencyExceedsMax before encode.
        for proto in [
            BridgeProtocol::CctpV2,
            BridgeProtocol::StargateV2,
            BridgeProtocol::ChainlinkCcip,
            BridgeProtocol::Everclear,
            BridgeProtocol::Hyperlane,
            BridgeProtocol::NativeOpStack,
        ] {
            let err = BridgeAdapter::from_protocol(proto)
                .build_quote_and_calldata(&base_req, &valid_params)
                .expect_err("must reject latency");
            assert!(
                matches!(err, BridgeError::LatencyExceedsMax { protocol, .. } if protocol == proto),
                "expected LatencyExceedsMax for {proto:?}, got {err:?}"
            );
        }

        // AcrossV3 & Relay (p95=45s <= 60s) succeed and pass full BridgeQuote::validate.
        for proto in [BridgeProtocol::AcrossV3, BridgeProtocol::Relay] {
            let quote = BridgeAdapter::from_protocol(proto)
                .build_quote_and_calldata(&base_req, &valid_params)
                .expect("fast intent bridge succeeds");
            quote
                .validate(&base_req, now)
                .expect("built quote must pass full validate");
        }

        // SuperchainERC20 on Base -> Optimism: fee breach rejected before encode.
        let mut sc_req = base_req.clone();
        sc_req.dst_chain = Chain::Optimism;
        sc_req.dst_asset = usdc_op;
        let mut bad_fee = valid_params.clone();
        bad_fee.min_amount_out = U256::from(9_000_000_u64);
        assert!(matches!(
            BridgeAdapter::SuperchainErc20.build_quote_and_calldata(&sc_req, &bad_fee),
            Err(BridgeError::FeeExceedsMaxBps {
                protocol: BridgeProtocol::SuperchainErc20,
                ..
            })
        ));

        // Everclear ttl > uint48 preserves InvalidQuoteRequest precedence over LatencyExceedsMax.
        let mut bad_ttl = valid_params;
        bad_ttl.deadline_offset_secs = 1u64 << 48;
        assert!(matches!(
            BridgeAdapter::Everclear.build_quote_and_calldata(&base_req, &bad_ttl),
            Err(BridgeError::InvalidQuoteRequest(_))
        ));
    }
}
