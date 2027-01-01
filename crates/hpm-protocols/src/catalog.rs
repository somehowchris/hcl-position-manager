//! Closed-enum Top-50 `DeFi` protocol catalog (`SPEC-05 §3, §5`), static `ProtocolAdapter`
//! dispatch, custody/receipt typing, yield attribution metadata, and `ContractRegistry` wiring.
//!
//! Strictly ZERO `dyn`, ZERO `Box`, ZERO heap string cloning on metadata lookups (`&'static str`
//! descriptors per `ADR-024`).

use hpm_domain::{
    AssetId, Chain, DiagCode, ProtocolArchetype, ProtocolId, ReceiptStandard, YieldComponentKind,
};
use hpm_pool_state::PoolKindTag;
use hpm_registry::{ContractRegistry, VerifiedContract};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::ProtocolError;

/// Closed taxonomy of HCL protocol action verbs (`SPEC-05 §5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HCL protocol verb ontology matching SPEC-01 and SPEC-05"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolVerb {
    /// Supply / mint / wrap / add liquidity.
    Deposit,
    /// Redeem / burn / unwrap / remove liquidity.
    Withdraw,
    /// Spot token-for-token exchange.
    Swap,
    /// Open or expand a lending debt position.
    Borrow,
    /// Repay lending debt.
    Repay,
    /// Harvest swap fees, YT yield, or protocol incentive emissions.
    Claim,
    /// Rebalance ticks, adjust collateral/eMode, or update vault parameters.
    Update,
    /// Cross-chain bridge transfer (`SPEC-07`).
    Bridge,
}

/// Compact 8-bit bitmask of supported [`ProtocolVerb`]s (zero heap allocations, zero struct bools).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProtocolVerbMask(u8);

impl ProtocolVerbMask {
    /// `deposit` verb bit.
    pub const DEPOSIT: u8 = 1 << 0;
    /// `withdraw` verb bit.
    pub const WITHDRAW: u8 = 1 << 1;
    /// `swap` verb bit.
    pub const SWAP: u8 = 1 << 2;
    /// `borrow` verb bit.
    pub const BORROW: u8 = 1 << 3;
    /// `repay` verb bit.
    pub const REPAY: u8 = 1 << 4;
    /// `claim` verb bit.
    pub const CLAIM: u8 = 1 << 5;
    /// `update` verb bit.
    pub const UPDATE: u8 = 1 << 6;
    /// `bridge` verb bit.
    pub const BRIDGE: u8 = 1 << 7;

    /// Constructs a verb mask from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns `true` iff `verb` is supported.
    #[must_use]
    pub const fn supports(self, verb: ProtocolVerb) -> bool {
        let bit = match verb {
            ProtocolVerb::Deposit => Self::DEPOSIT,
            ProtocolVerb::Withdraw => Self::WITHDRAW,
            ProtocolVerb::Swap => Self::SWAP,
            ProtocolVerb::Borrow => Self::BORROW,
            ProtocolVerb::Repay => Self::REPAY,
            ProtocolVerb::Claim => Self::CLAIM,
            ProtocolVerb::Update => Self::UPDATE,
            ProtocolVerb::Bridge => Self::BRIDGE,
        };
        (self.0 & bit) != 0
    }

    /// Raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Compact 8-bit bitmask of supported EVM [`Chain`] deployments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChainMask(u8);

impl ChainMask {
    /// Ethereum Mainnet (`1`).
    pub const ETHEREUM: u8 = 1 << 0;
    /// Base Mainnet (`8453`).
    pub const BASE: u8 = 1 << 1;
    /// Optimism Mainnet (`10`).
    pub const OPTIMISM: u8 = 1 << 2;
    /// Arbitrum One (`42161`).
    pub const ARBITRUM: u8 = 1 << 3;
    /// All four first-class chains.
    pub const ALL: Self = Self(Self::ETHEREUM | Self::BASE | Self::OPTIMISM | Self::ARBITRUM);

    /// Constructs a chain mask from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns `true` iff `chain` is supported.
    #[must_use]
    pub const fn supports(self, chain: Chain) -> bool {
        let bit = match chain {
            Chain::EthereumMainnet => Self::ETHEREUM,
            Chain::Base => Self::BASE,
            Chain::Optimism => Self::OPTIMISM,
            Chain::ArbitrumOne => Self::ARBITRUM,
        };
        (self.0 & bit) != 0
    }
}

/// Protocol integration tier (`SPEC-05 §5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-tier protocol priority classification from SPEC-05"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolTier {
    /// Tier 1 mandatory deep integration (`SPEC-05 §4`).
    Tier1Mandatory,
    /// Tier 2 production archetype-shared integration.
    Tier2Production,
    /// Tier 3 long-tail archetype-shared integration.
    Tier3LongTail,
}

/// Static composability classification for downstream fungible ERC-20 / Pendle SY slots (`E3023`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed receipt composability classification enforcing GPT-6.2 Failure Case #4"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyComposability {
    /// Receipt is a fungible ERC-20 / ERC-4626 token directly eligible for SY / vault composition.
    DirectlyComposableErc20,
    /// Receipt is non-fungible (e.g. ERC-721 CLMM NFT) and MUST be wrapped through a fungible
    /// wrapper (such as `ProtocolId::BeefyClm`) before entering a fungible ERC-20 / Pendle SY slot.
    RequiresWrapper(ProtocolId),
    /// Receipt cannot be wrapped as a fungible yield asset (e.g., debt liability or bridge intent).
    NonComposable,
}

/// Custody and receipt-standard metadata preventing ERC-721 / ERC-20 confusion (`E3023`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CustodyProfile {
    /// Canonical receipt standard issued on `deposit`.
    pub receipt_standard: ReceiptStandard,
    /// Whether the position can enter a fungible ERC-20 / Pendle SY slot directly or requires a wrapper.
    pub sy_composability: SyComposability,
    /// Optional secondary receipt standard (e.g., gauge receipt or debt token).
    pub secondary_receipt: Option<ReceiptStandard>,
}

/// Static exit-lockup / cooldown semantics for dual valuation (`ValuationOutcome::Locked`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed exit liquidity timing model for protocol valuation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitLiquidityKind {
    /// Atomically exitable within a single EVM transaction.
    InstantAtomic,
    /// Subject to an epoch queue or cooldown lockup (reports `ValuationOutcome::Locked` when queued).
    CooldownOrAsyncQueue,
    /// Fixed maturity date: AMM exit pre-maturity, 1:1 redemption post-maturity.
    MaturityBounded,
}

/// Static yield & fee attribution profile (`SPEC-04 §2.2` & `SPEC-05 §5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct YieldMetadata {
    /// Primary organic return bucket (or `Principal` for 1:1 wrappers/bridges).
    pub primary_yield: YieldComponentKind,
    /// Optional separate trading-fee bucket (e.g., unstaked CLMM swap fees).
    pub fee_component: Option<YieldComponentKind>,
    /// Optional separate incentive emission bucket (e.g., AERO, VELO, WELL, PENDLE, CRV).
    pub incentive_component: Option<YieldComponentKind>,
    /// Exit timing classification.
    pub exit_liquidity: ExitLiquidityKind,
    /// Static human-readable attribution note (`ADR-024`: zero heap allocation).
    pub attribution_note: &'static str,
}

/// Static metadata descriptor for every protocol in the Top-50 catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolDescriptor {
    /// Canonical closed protocol identifier.
    pub id: ProtocolId,
    /// Human-readable display name.
    pub display_name: &'static str,
    /// Priority tier (`1..3`).
    pub tier: ProtocolTier,
    /// Primary architectural archetype.
    pub primary_archetype: ProtocolArchetype,
    /// Optional secondary archetype for hybrid protocols (e.g., Aerodrome AMM + Ve33 Gauge).
    pub secondary_archetype: Option<ProtocolArchetype>,
    /// Supported EVM networks.
    pub chains: ChainMask,
    /// Supported HCL verbs.
    pub verbs: ProtocolVerbMask,
    /// Receipt standard and composability profile.
    pub custody: CustodyProfile,
    /// Yield/fee separation metadata.
    pub yield_meta: YieldMetadata,
    /// Protocol family slug inside `contracts/manifest.toml` (empty if factory-only / off-manifest).
    pub manifest_slug: &'static str,
}

/// All closed `DeFi` protocols (Top-50 + all 29 verified AMM/DEX protocols + bridges + infra)
/// in deterministic dense discriminant order (`0..ProtocolId::COUNT`).
pub const ALL_PROTOCOLS: &[ProtocolId] = &ProtocolId::ALL;

/// Closed static-dispatch protocol adapter enum (`SPEC-05 §3.2`, zero `dyn`, zero `Box`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static-dispatch protocol adapter enum replacing dynamic trait objects per Law 1"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolAdapter {
    // === Tier 1 Mandatory Protocols ===
    /// WETH9 exact 1:1 native ETH wrapper.
    Weth,
    /// Aerodrome v2 volatile/stable AMM + gauge (Base).
    AerodromeV2,
    /// Aerodrome Slipstream CLMM + ERC-721 NFT + gauge (Base).
    AerodromeSlipstream,
    /// Velodrome v2 volatile/stable AMM + gauge (Optimism).
    VelodromeV2,
    /// Velodrome Slipstream CLMM + ERC-721 NFT + gauge (Optimism).
    VelodromeSlipstream,
    /// Aave v2 lending pool (Mainnet).
    AaveV2,
    /// Aave v3 lending pools (Mainnet / Base / OP / Arb).
    AaveV3,
    /// Aave v4 Liquidity Hub + Spoke architecture (Mainnet).
    AaveV4,
    /// Moonwell core Compound-v2 Unitroller + mTokens (Base / OP).
    MoonwellCore,
    /// Moonwell curated `MetaMorpho` ERC-4626 vaults (Base).
    MoonwellMetaMorpho,
    /// Beefy Vault v7 auto-compounder (`getPricePerFullShare`).
    BeefyV7,
    /// Beefy Cowcentrated CLM fungible ERC-20 wrapper (`mooCow` shares -> composable with Pendle SY).
    BeefyClm,
    /// Pendle v3/v4 yield tokenization (`SY`/`PT`/`YT`/Market logit AMM + Router Diamond).
    PendleV4,
    /// Spectra v2 yield tokenization (ERC-4626 IBT -> PT/YT + Curve pool).
    SpectraV2,
    /// Makina Machine / Caliber / Depositor / Redeemer / `SecurityModule`.
    MakinaMachine,
    /// Uniswap v2 constant-product AMM (`x*y=k`).
    UniswapV2,
    /// Uniswap v3 CLMM (`sqrtPriceX96` + ERC-721 NFT).
    UniswapV3,
    /// Uniswap v4 singleton `PoolManager` + `HookPolicy` + native `Currency(0)`.
    UniswapV4,

    // === Tier 2 & 3 Archetype-Shared Production Adapters (Remaining Top-50 Coverage) ===
    /// Generic ERC-4626 tokenized vault (`MetaMorpho`, Sky `sUSDS`, Yearn v3, Usual, etc.).
    Erc4626Vault(ProtocolId),
    /// Curve StableSwap-NG & `CryptoSwap` AMMs.
    CurveStableSwapNg(ProtocolId),
    /// Balancer v2 / v3 weighted & stable / Gyro E-CLP singleton vaults.
    BalancerWeightedV3(ProtocolId),
    /// Isolated / vault lending (`MorphoBlue`, `EulerV2`, `CompoundV3`, `Spark`, `Fluid`, `Frax`,
    /// `Silo`, `Gearbox`, `Seamless`, `ExtraFinance`, `CurveLlamaLend`).
    LendingIsolated(ProtocolId),
    /// Liquid staking / restaking (`Lido` wstETH, `RocketPool` rETH, `CoinbaseWrapped` cbETH,
    /// `EtherFi` weETH, `Ethena` sUSDe, `Lombard` LBTC).
    LiquidStaking(ProtocolId),
    /// Staking gauge / booster wrappers (`Convex`, `Aura`).
    GaugeBooster(ProtocolId),
    /// Perpetual / moving-bin / spot-vault liquidity venues (`MaverickV2`, `PancakeSwapV3`, `SushiSwap`).
    PerpSpotVault(ProtocolId),
    /// Cross-chain bridge protocols (`AcrossV3`, `CctpV2`, `StargateV2`, `ChainlinkCcip`, etc.).
    CrossChainBridge(ProtocolId),
}

impl ProtocolAdapter {
    /// Resolves any Top-50 [`ProtocolId`] into its concrete static-dispatch [`ProtocolAdapter`].
    ///
    /// Returns `None` ONLY for infrastructure primitives (`Multicall3`, `Permit2`) that are not
    /// investment or liquidity protocols.
    #[must_use]
    pub const fn from_protocol_id(id: ProtocolId) -> Option<Self> {
        match id {
            ProtocolId::Weth => Some(Self::Weth),
            ProtocolId::AerodromeV2 => Some(Self::AerodromeV2),
            ProtocolId::AerodromeSlipstream => Some(Self::AerodromeSlipstream),
            ProtocolId::VelodromeV2 => Some(Self::VelodromeV2),
            ProtocolId::VelodromeSlipstream => Some(Self::VelodromeSlipstream),
            ProtocolId::AaveV2 => Some(Self::AaveV2),
            ProtocolId::AaveV3 => Some(Self::AaveV3),
            ProtocolId::AaveV4 => Some(Self::AaveV4),
            ProtocolId::MoonwellCore => Some(Self::MoonwellCore),
            ProtocolId::MoonwellMetaMorpho => Some(Self::MoonwellMetaMorpho),
            ProtocolId::BeefyV7 => Some(Self::BeefyV7),
            ProtocolId::BeefyClm => Some(Self::BeefyClm),
            ProtocolId::PendleV4 => Some(Self::PendleV4),
            ProtocolId::SpectraV2 => Some(Self::SpectraV2),
            ProtocolId::Makina => Some(Self::MakinaMachine),
            ProtocolId::UniswapV2 => Some(Self::UniswapV2),
            ProtocolId::UniswapV3 => Some(Self::UniswapV3),
            ProtocolId::UniswapV4 => Some(Self::UniswapV4),
            ProtocolId::MetaMorpho | ProtocolId::Sky | ProtocolId::Usual | ProtocolId::YearnV3 => {
                Some(Self::Erc4626Vault(id))
            }
            ProtocolId::CurveStableSwapNg
            | ProtocolId::CurveCryptoSwap
            | ProtocolId::CurveStableV1 => Some(Self::CurveStableSwapNg(id)),
            ProtocolId::BalancerV2
            | ProtocolId::BalancerV3
            | ProtocolId::Gyroscope
            | ProtocolId::CowAmm => Some(Self::BalancerWeightedV3(id)),
            ProtocolId::MorphoBlue
            | ProtocolId::Spark
            | ProtocolId::CompoundV3
            | ProtocolId::Fluid
            | ProtocolId::EulerV2
            | ProtocolId::Frax
            | ProtocolId::Silo
            | ProtocolId::Gearbox
            | ProtocolId::Seamless
            | ProtocolId::ExtraFinance
            | ProtocolId::CurveLlamaLend => Some(Self::LendingIsolated(id)),
            ProtocolId::Lido
            | ProtocolId::Ethena
            | ProtocolId::EtherFi
            | ProtocolId::RocketPool
            | ProtocolId::CoinbaseWrapped
            | ProtocolId::Lombard => Some(Self::LiquidStaking(id)),
            ProtocolId::Convex | ProtocolId::Aura => Some(Self::GaugeBooster(id)),
            ProtocolId::MaverickV1
            | ProtocolId::MaverickV2
            | ProtocolId::PancakeSwapV2
            | ProtocolId::PancakeSwapV3
            | ProtocolId::PancakeSwapStable
            | ProtocolId::PancakeSwapInfinity
            | ProtocolId::SushiSwap
            | ProtocolId::SushiSwapV2
            | ProtocolId::SushiSwapV3
            | ProtocolId::SushiTrident
            | ProtocolId::AeroMetaDex
            | ProtocolId::FluidDex
            | ProtocolId::TraderJoeLb
            | ProtocolId::KyberSwapClassic
            | ProtocolId::KyberSwapElastic
            | ProtocolId::Ambient
            | ProtocolId::CamelotV2
            | ProtocolId::CamelotV3
            | ProtocolId::RamsesV1
            | ProtocolId::RamsesCl
            | ProtocolId::AlienBaseV2
            | ProtocolId::AlienBaseV3
            | ProtocolId::BaseSwapV2
            | ProtocolId::BaseSwapV3
            | ProtocolId::SwapBasedV2
            | ProtocolId::SwapBasedV3
            | ProtocolId::Dodo
            | ProtocolId::Fraxswap
            | ProtocolId::BancorV3
            | ProtocolId::CarbonDefi
            | ProtocolId::WooFi
            | ProtocolId::Ekubo
            | ProtocolId::SmarDex
            | ProtocolId::Equalizer => Some(Self::PerpSpotVault(id)),
            ProtocolId::AcrossV3
            | ProtocolId::CctpV2
            | ProtocolId::StargateV2
            | ProtocolId::ChainlinkCcip
            | ProtocolId::Everclear
            | ProtocolId::Relay
            | ProtocolId::Hyperlane
            | ProtocolId::SuperchainErc20
            | ProtocolId::OpStackNativeBridge => Some(Self::CrossChainBridge(id)),
            ProtocolId::Multicall3 | ProtocolId::Permit2 => None,
        }
    }

    /// Maps an `hpm_pool_state::PoolKindTag` to its default swap [`ProtocolAdapter`] on `chain`.
    #[must_use]
    pub const fn from_pool_kind(tag: PoolKindTag, chain: Chain) -> Self {
        match tag {
            PoolKindTag::UniV2 => Self::UniswapV2,
            PoolKindTag::AeroV2 => match chain {
                Chain::Optimism => Self::VelodromeV2,
                Chain::Base | Chain::EthereumMainnet | Chain::ArbitrumOne => Self::AerodromeV2,
            },
            PoolKindTag::UniV3 => Self::UniswapV3,
            PoolKindTag::AeroCl => match chain {
                Chain::Optimism => Self::VelodromeSlipstream,
                Chain::Base | Chain::EthereumMainnet | Chain::ArbitrumOne => {
                    Self::AerodromeSlipstream
                }
            },
            PoolKindTag::UniV4 => Self::UniswapV4,
            PoolKindTag::CurveNg => Self::CurveStableSwapNg(ProtocolId::CurveStableSwapNg),
            PoolKindTag::Balancer => Self::BalancerWeightedV3(ProtocolId::BalancerV3),
            PoolKindTag::Pendle => Self::PendleV4,
            PoolKindTag::Erc4626 => Self::Erc4626Vault(ProtocolId::MetaMorpho),
            PoolKindTag::CurveCrypto => Self::CurveStableSwapNg(ProtocolId::CurveCryptoSwap),
            PoolKindTag::GyroElliptic => Self::BalancerWeightedV3(ProtocolId::Gyroscope),
            PoolKindTag::DiscreteBin => Self::PerpSpotVault(ProtocolId::TraderJoeLb),
            PoolKindTag::ProactivePmm => Self::PerpSpotVault(ProtocolId::Dodo),
            PoolKindTag::ShiftedCp => Self::PerpSpotVault(ProtocolId::FluidDex),
        }
    }

    /// Returns the underlying canonical [`ProtocolId`].
    #[must_use]
    pub const fn protocol_id(self) -> ProtocolId {
        match self {
            Self::Weth => ProtocolId::Weth,
            Self::AerodromeV2 => ProtocolId::AerodromeV2,
            Self::AerodromeSlipstream => ProtocolId::AerodromeSlipstream,
            Self::VelodromeV2 => ProtocolId::VelodromeV2,
            Self::VelodromeSlipstream => ProtocolId::VelodromeSlipstream,
            Self::AaveV2 => ProtocolId::AaveV2,
            Self::AaveV3 => ProtocolId::AaveV3,
            Self::AaveV4 => ProtocolId::AaveV4,
            Self::MoonwellCore => ProtocolId::MoonwellCore,
            Self::MoonwellMetaMorpho => ProtocolId::MoonwellMetaMorpho,
            Self::BeefyV7 => ProtocolId::BeefyV7,
            Self::BeefyClm => ProtocolId::BeefyClm,
            Self::PendleV4 => ProtocolId::PendleV4,
            Self::SpectraV2 => ProtocolId::SpectraV2,
            Self::MakinaMachine => ProtocolId::Makina,
            Self::UniswapV2 => ProtocolId::UniswapV2,
            Self::UniswapV3 => ProtocolId::UniswapV3,
            Self::UniswapV4 => ProtocolId::UniswapV4,
            Self::Erc4626Vault(id)
            | Self::CurveStableSwapNg(id)
            | Self::BalancerWeightedV3(id)
            | Self::LendingIsolated(id)
            | Self::LiquidStaking(id)
            | Self::GaugeBooster(id)
            | Self::PerpSpotVault(id)
            | Self::CrossChainBridge(id) => id,
        }
    }

    /// Returns the static [`ProtocolDescriptor`] for this adapter (zero allocation).
    #[must_use]
    pub const fn descriptor(self) -> ProtocolDescriptor {
        describe_protocol(self.protocol_id())
    }

    /// Returns the primary [`ProtocolArchetype`] for this adapter.
    #[must_use]
    pub const fn archetype(self) -> ProtocolArchetype {
        self.descriptor().primary_archetype
    }

    /// Returns the custody & receipt profile for this adapter.
    #[must_use]
    pub const fn custody_profile(self) -> CustodyProfile {
        self.descriptor().custody
    }

    /// Returns the yield & fee attribution metadata for this adapter.
    #[must_use]
    pub const fn yield_metadata(self) -> YieldMetadata {
        self.descriptor().yield_meta
    }

    /// Validates that `chain` and `verb` are supported by this adapter.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnsupportedChain`] or [`ProtocolError::UnsupportedVerb`].
    pub const fn ensure_supported(
        self,
        chain: Chain,
        verb: ProtocolVerb,
    ) -> Result<(), ProtocolError> {
        let desc = self.descriptor();
        if !desc.chains.supports(chain) {
            return Err(ProtocolError::UnsupportedChain {
                protocol: desc.id,
                chain,
            });
        }
        if !desc.verbs.supports(verb) {
            return Err(ProtocolError::UnsupportedVerb {
                protocol: desc.id,
                verb,
            });
        }
        Ok(())
    }
}

/// Validates static cross-protocol receipt composability (`GPT-6.2 Failure Case #4`: `E3020` & `E3023`).
///
/// Ensures a non-fungible Aerodrome/Velodrome Slipstream or Uniswap v3 ERC-721 NFT CANNOT be
/// wired directly into a fungible ERC-20 / Pendle SY slot without a fungible wrapper like
/// [`ProtocolAdapter::BeefyClm`].
///
/// # Errors
///
/// Returns [`ProtocolError::AssetMismatch`] (`E3020`) if `produced_asset != expected_asset`, or
/// [`ProtocolError::IncompatibleReceiptStandard`] (`E3023`) if the upstream receipt standard does
/// not satisfy `required_standard`.
pub fn validate_position_composition(
    producer: ProtocolAdapter,
    produced_asset: AssetId,
    expected_asset: AssetId,
    required_standard: ReceiptStandard,
) -> Result<(), ProtocolError> {
    if produced_asset != expected_asset {
        return Err(ProtocolError::AssetMismatch {
            code: DiagCode::E3020,
            expected: expected_asset,
            actual: produced_asset,
        });
    }
    let custody = producer.custody_profile();
    let compatible = match required_standard {
        ReceiptStandard::Erc20Fungible => {
            custody.sy_composability == SyComposability::DirectlyComposableErc20
                && matches!(
                    custody.receipt_standard,
                    ReceiptStandard::Erc20Fungible
                        | ReceiptStandard::Erc4626Share
                        | ReceiptStandard::RebasingToken
                )
        }
        ReceiptStandard::Erc4626Share => {
            custody.sy_composability == SyComposability::DirectlyComposableErc20
                && custody.receipt_standard == ReceiptStandard::Erc4626Share
        }
        other => custody.receipt_standard == other,
    };
    if !compatible {
        let detail = match custody.sy_composability {
            SyComposability::RequiresWrapper(ProtocolId::BeefyClm) => {
                "CLMM ERC-721 NFT cannot enter fungible ERC-20 / Pendle SY slot directly; wrap via Beefy CLM (mooCow ERC-20) or use fungible v2 LP"
            }
            SyComposability::RequiresWrapper(_) => {
                "position receipt requires a verified fungible ERC-20 wrapper before downstream composition"
            }
            SyComposability::NonComposable => {
                "receipt standard is non-composable with downstream fungible slot"
            }
            SyComposability::DirectlyComposableErc20 => "receipt standard mismatch",
        };
        return Err(ProtocolError::IncompatibleReceiptStandard {
            code: DiagCode::E3023,
            expected: required_standard,
            actual: custody.receipt_standard,
            detail,
        });
    }
    Ok(())
}

const SLUG_LUT_SIZE: usize = 64;
const SLUG_HASH_MULT: u32 = 0x1cfe_da3b;

const ARCH_BIT_NONE: u8 = 0;
const ARCH_BIT_CLMM_SOLIDLY: u8 = 1 << 0;
const ARCH_BIT_ERC4626: u8 = 1 << 1;
const ARCH_BIT_BEEFY_CLM: u8 = 1 << 2;
const ARCH_BIT_BALANCER_V2: u8 = 1 << 3;

#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct SlugRecord {
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    len: u8,
    arch_bit: u8,
    base_id: ProtocolId,
    alt_id: ProtocolId,
}

impl SlugRecord {
    const EMPTY: Self = Self {
        w0: 0,
        w1: 0,
        w2: 0,
        w3: 0,
        len: 0,
        arch_bit: ARCH_BIT_NONE,
        base_id: ProtocolId::Weth,
        alt_id: ProtocolId::Weth,
    };
}

#[inline]
const fn u8_to_usize(v: u8) -> usize {
    let mut b = [0u8; size_of::<usize>()];
    if cfg!(target_endian = "little") {
        if let Some(first) = b.first_mut() {
            *first = v;
        }
    } else if let Some(last) = b.last_mut() {
        *last = v;
    }
    usize::from_ne_bytes(b)
}

#[inline]
const fn read_u32_le_const(bytes: &[u8], offset: usize) -> u32 {
    let (_, tail) = bytes.split_at(offset);
    let Some((chunk, _)) = tail.split_first_chunk::<4>() else {
        return 0;
    };
    u32::from_le_bytes(*chunk)
}

#[inline]
fn read_u32_le_checked(bytes: &[u8], offset: usize) -> u32 {
    let Some(tail) = bytes.get(offset..) else {
        return 0;
    };
    let Some((chunk, _)) = tail.split_first_chunk::<4>() else {
        return 0;
    };
    u32::from_le_bytes(*chunk)
}

const fn make_slug_record(
    slug: &'static str,
    arch_bit: u8,
    base_id: ProtocolId,
    alt_id: ProtocolId,
) -> SlugRecord {
    let b = slug.as_bytes();
    let len = b.len();
    assert!(len >= 4 && len <= 14, "manifest slug length out of 4..=14");
    let max_off = len.saturating_sub(4);
    let o1 = if max_off < 4 { max_off } else { 4 };
    let o2 = if max_off < 8 { max_off } else { 8 };
    let mut len_u8 = 0u8;
    let mut i = 0usize;
    while i < len {
        i = i.saturating_add(1);
        len_u8 = len_u8.saturating_add(1);
    }
    SlugRecord {
        w0: read_u32_le_const(b, 0),
        w1: read_u32_le_const(b, o1),
        w2: read_u32_le_const(b, o2),
        w3: read_u32_le_const(b, max_off),
        len: len_u8,
        arch_bit,
        base_id,
        alt_id,
    }
}

const fn make_direct_slug(slug: &'static str, id: ProtocolId) -> SlugRecord {
    make_slug_record(slug, ARCH_BIT_NONE, id, id)
}

#[inline]
const fn slug_hash_slot(first4: u32, last4: u32) -> usize {
    let h = first4.wrapping_add(last4).wrapping_mul(SLUG_HASH_MULT) >> 26;
    let [lo, ..] = h.to_le_bytes();
    u8_to_usize(lo)
}

const fn write_const_slot<T: Copy, const N: usize>(arr: &mut [T; N], idx: usize, val: T) {
    if idx < N {
        let (_, tail) = arr.split_at_mut(idx);
        if let Some((first, _)) = tail.split_first_mut() {
            *first = val;
        }
    }
}

const fn read_const_slug(arr: &[SlugRecord; SLUG_LUT_SIZE], idx: usize) -> SlugRecord {
    if idx < SLUG_LUT_SIZE {
        let (_, tail) = arr.split_at(idx);
        if let Some((&val, _)) = tail.split_first() {
            return val;
        }
    }
    SlugRecord::EMPTY
}

const SLUG_TABLE: [SlugRecord; SLUG_LUT_SIZE] = {
    const ENTRIES: [SlugRecord; 29] = [
        make_direct_slug("weth", ProtocolId::Weth),
        make_direct_slug("aero", ProtocolId::AeroMetaDex),
        make_slug_record(
            "aerodrome",
            ARCH_BIT_CLMM_SOLIDLY,
            ProtocolId::AerodromeV2,
            ProtocolId::AerodromeSlipstream,
        ),
        make_slug_record(
            "velodrome",
            ARCH_BIT_CLMM_SOLIDLY,
            ProtocolId::VelodromeV2,
            ProtocolId::VelodromeSlipstream,
        ),
        make_direct_slug("aave-v2", ProtocolId::AaveV2),
        make_direct_slug("aave-v3", ProtocolId::AaveV3),
        make_direct_slug("aave-v4", ProtocolId::AaveV4),
        make_slug_record(
            "moonwell",
            ARCH_BIT_ERC4626,
            ProtocolId::MoonwellCore,
            ProtocolId::MoonwellMetaMorpho,
        ),
        make_slug_record(
            "beefy",
            ARCH_BIT_BEEFY_CLM,
            ProtocolId::BeefyV7,
            ProtocolId::BeefyClm,
        ),
        make_direct_slug("pendle", ProtocolId::PendleV4),
        make_direct_slug("spectra", ProtocolId::SpectraV2),
        make_direct_slug("makina", ProtocolId::Makina),
        make_direct_slug("uniswap-v2", ProtocolId::UniswapV2),
        make_direct_slug("uniswap-v3", ProtocolId::UniswapV3),
        make_direct_slug("uniswap-v4", ProtocolId::UniswapV4),
        make_direct_slug("morpho", ProtocolId::MorphoBlue),
        make_direct_slug("curve", ProtocolId::CurveStableSwapNg),
        make_slug_record(
            "balancer",
            ARCH_BIT_BALANCER_V2,
            ProtocolId::BalancerV3,
            ProtocolId::BalancerV2,
        ),
        make_direct_slug("lido", ProtocolId::Lido),
        make_direct_slug("across", ProtocolId::AcrossV3),
        make_direct_slug("cctp", ProtocolId::CctpV2),
        make_direct_slug("stargate", ProtocolId::StargateV2),
        make_direct_slug("chainlink-ccip", ProtocolId::ChainlinkCcip),
        make_direct_slug("everclear", ProtocolId::Everclear),
        make_direct_slug("relay", ProtocolId::Relay),
        make_direct_slug("superchain", ProtocolId::SuperchainErc20),
        make_direct_slug("op-stack", ProtocolId::OpStackNativeBridge),
        make_direct_slug("multicall3", ProtocolId::Multicall3),
        make_direct_slug("permit2", ProtocolId::Permit2),
    ];
    let mut table = [SlugRecord::EMPTY; SLUG_LUT_SIZE];
    let mut rest: &[SlugRecord] = &ENTRIES;
    while let Some((&rec, tail)) = rest.split_first() {
        let slot = slug_hash_slot(rec.w0, rec.w3);
        assert!(
            read_const_slug(&table, slot).len == 0,
            "manifest slug perfect-hash table collision"
        );
        write_const_slot(&mut table, slot, rec);
        rest = tail;
    }
    table
};

#[inline]
fn is_balancer_v2_version(version: &str) -> bool {
    let b = version.as_bytes();
    b.first() == Some(&b'2') || b.get(..2) == Some(b"v2")
}

#[inline]
const fn archetype_disambig_mask(archetype: ProtocolArchetype) -> u8 {
    match archetype {
        ProtocolArchetype::ClmmSolidly | ProtocolArchetype::ClmmSolidlyPool => {
            ARCH_BIT_CLMM_SOLIDLY
        }
        ProtocolArchetype::Erc4626Vault => ARCH_BIT_ERC4626,
        ProtocolArchetype::CowcentratedClmVault | ProtocolArchetype::CowcentratedClmStrategy => {
            ARCH_BIT_BEEFY_CLM
        }
        _ => ARCH_BIT_NONE,
    }
}

/// Resolves a manifest entry's `(protocol, version, archetype)` fields to its canonical
/// [`ProtocolId`] without heap allocations.
#[must_use]
pub fn protocol_from_manifest_fields(
    protocol_slug: &str,
    version: &str,
    archetype: ProtocolArchetype,
) -> Option<ProtocolId> {
    let bytes = protocol_slug.as_bytes();
    let len = bytes.len();
    if !(4..=14).contains(&len) {
        return None;
    }
    let (Some((f4_b, _)), Some((_, l4_b))) = (
        bytes.split_first_chunk::<4>(),
        bytes.split_last_chunk::<4>(),
    ) else {
        return None;
    };
    let w0 = u32::from_le_bytes(*f4_b);
    let w3 = u32::from_le_bytes(*l4_b);
    let [.., hi] = w0
        .wrapping_add(w3)
        .wrapping_mul(SLUG_HASH_MULT)
        .to_le_bytes();
    let rec = SLUG_TABLE.get(usize::from(hi >> 2))?;
    let max_off = len.saturating_sub(4);
    let w1 = read_u32_le_checked(bytes, max_off.min(4));
    let w2 = read_u32_le_checked(bytes, max_off.min(8));
    let len_u32 = u32::try_from(len).unwrap_or(0);
    let diff = (w0 ^ rec.w0)
        | (w1 ^ rec.w1)
        | (w2 ^ rec.w2)
        | (w3 ^ rec.w3)
        | (len_u32 ^ u32::from(rec.len));
    if diff != 0 {
        return None;
    }
    let use_alt = if rec.arch_bit == ARCH_BIT_BALANCER_V2 {
        is_balancer_v2_version(version)
    } else {
        (archetype_disambig_mask(archetype) & rec.arch_bit) != 0
    };
    Some(if use_alt { rec.alt_id } else { rec.base_id })
}

#[derive(Clone, Copy)]
enum ManifestContractFilter {
    Any,
    IsClmmSolidly,
    NotClmmSolidly,
    IsErc4626Vault,
    NotErc4626Vault,
    IsBeefyClm,
    NotBeefyClm,
    IsBalancerV2,
    NotBalancerV2,
}

impl ManifestContractFilter {
    #[inline]
    fn matches(self, version: &str, archetype: ProtocolArchetype) -> bool {
        match self {
            Self::Any => true,
            Self::IsClmmSolidly => matches!(
                archetype,
                ProtocolArchetype::ClmmSolidly | ProtocolArchetype::ClmmSolidlyPool
            ),
            Self::NotClmmSolidly => !matches!(
                archetype,
                ProtocolArchetype::ClmmSolidly | ProtocolArchetype::ClmmSolidlyPool
            ),
            Self::IsErc4626Vault => matches!(archetype, ProtocolArchetype::Erc4626Vault),
            Self::NotErc4626Vault => !matches!(archetype, ProtocolArchetype::Erc4626Vault),
            Self::IsBeefyClm => matches!(
                archetype,
                ProtocolArchetype::CowcentratedClmVault
                    | ProtocolArchetype::CowcentratedClmStrategy
            ),
            Self::NotBeefyClm => !matches!(
                archetype,
                ProtocolArchetype::CowcentratedClmVault
                    | ProtocolArchetype::CowcentratedClmStrategy
            ),
            Self::IsBalancerV2 => is_balancer_v2_version(version),
            Self::NotBalancerV2 => !is_balancer_v2_version(version),
        }
    }
}

#[inline]
const fn manifest_contract_matcher(
    protocol: ProtocolId,
) -> Option<(&'static str, ManifestContractFilter)> {
    match protocol {
        ProtocolId::Weth => Some(("weth", ManifestContractFilter::Any)),
        ProtocolId::AeroMetaDex => Some(("aero", ManifestContractFilter::Any)),
        ProtocolId::AerodromeSlipstream => {
            Some(("aerodrome", ManifestContractFilter::IsClmmSolidly))
        }
        ProtocolId::AerodromeV2 => Some(("aerodrome", ManifestContractFilter::NotClmmSolidly)),
        ProtocolId::VelodromeSlipstream => {
            Some(("velodrome", ManifestContractFilter::IsClmmSolidly))
        }
        ProtocolId::VelodromeV2 => Some(("velodrome", ManifestContractFilter::NotClmmSolidly)),
        ProtocolId::AaveV2 => Some(("aave-v2", ManifestContractFilter::Any)),
        ProtocolId::AaveV3 => Some(("aave-v3", ManifestContractFilter::Any)),
        ProtocolId::AaveV4 => Some(("aave-v4", ManifestContractFilter::Any)),
        ProtocolId::MoonwellMetaMorpho => {
            Some(("moonwell", ManifestContractFilter::IsErc4626Vault))
        }
        ProtocolId::MoonwellCore => Some(("moonwell", ManifestContractFilter::NotErc4626Vault)),
        ProtocolId::BeefyClm => Some(("beefy", ManifestContractFilter::IsBeefyClm)),
        ProtocolId::BeefyV7 => Some(("beefy", ManifestContractFilter::NotBeefyClm)),
        ProtocolId::PendleV4 => Some(("pendle", ManifestContractFilter::Any)),
        ProtocolId::SpectraV2 => Some(("spectra", ManifestContractFilter::Any)),
        ProtocolId::Makina => Some(("makina", ManifestContractFilter::Any)),
        ProtocolId::UniswapV2 => Some(("uniswap-v2", ManifestContractFilter::Any)),
        ProtocolId::UniswapV3 => Some(("uniswap-v3", ManifestContractFilter::Any)),
        ProtocolId::UniswapV4 => Some(("uniswap-v4", ManifestContractFilter::Any)),
        ProtocolId::MorphoBlue => Some(("morpho", ManifestContractFilter::Any)),
        ProtocolId::CurveStableSwapNg => Some(("curve", ManifestContractFilter::Any)),
        ProtocolId::BalancerV2 => Some(("balancer", ManifestContractFilter::IsBalancerV2)),
        ProtocolId::BalancerV3 => Some(("balancer", ManifestContractFilter::NotBalancerV2)),
        ProtocolId::Lido => Some(("lido", ManifestContractFilter::Any)),
        ProtocolId::AcrossV3 => Some(("across", ManifestContractFilter::Any)),
        ProtocolId::CctpV2 => Some(("cctp", ManifestContractFilter::Any)),
        ProtocolId::StargateV2 => Some(("stargate", ManifestContractFilter::Any)),
        ProtocolId::ChainlinkCcip => Some(("chainlink-ccip", ManifestContractFilter::Any)),
        ProtocolId::Everclear => Some(("everclear", ManifestContractFilter::Any)),
        ProtocolId::Relay => Some(("relay", ManifestContractFilter::Any)),
        ProtocolId::SuperchainErc20 => Some(("superchain", ManifestContractFilter::Any)),
        ProtocolId::OpStackNativeBridge => Some(("op-stack", ManifestContractFilter::Any)),
        ProtocolId::Multicall3 => Some(("multicall3", ManifestContractFilter::Any)),
        ProtocolId::Permit2 => Some(("permit2", ManifestContractFilter::Any)),
        _ => None,
    }
}

/// Borrows all manifest-verified contracts belonging to `(protocol, chain)` directly from
/// [`ContractRegistry`] without cloning any strings or ABIs (`ADR-024`).
#[must_use]
pub fn resolve_manifest_contracts(
    registry: &ContractRegistry,
    protocol: ProtocolId,
    chain: Chain,
) -> SmallVec<[&VerifiedContract; 8]> {
    let Some((expected_slug, filter)) = manifest_contract_matcher(protocol) else {
        return SmallVec::new();
    };
    let target_chain = chain.chain_id();
    let expected_bytes = expected_slug.as_bytes();
    let expected_len = expected_bytes.len();
    let mut out = SmallVec::new();
    for contract in registry.iter_contracts() {
        if !((contract.chain_id == target_chain) & (contract.protocol.len() == expected_len)) {
            continue;
        }
        if contract.protocol.as_bytes() == expected_bytes
            && filter.matches(&contract.version, contract.archetype)
        {
            out.push(contract);
        }
    }
    out
}

const PROTOCOL_DESCRIPTORS: [ProtocolDescriptor; ProtocolId::COUNT] = {
    let mut table = [build_protocol_descriptor(ProtocolId::Weth); ProtocolId::COUNT];
    let mut rest: &[ProtocolId] = &ProtocolId::ALL;
    let mut idx = 0usize;
    let mut expected_u8 = 0u8;
    while let Some((&id, tail)) = rest.split_first() {
        assert!(
            id.as_u8() == expected_u8,
            "ProtocolId::ALL must stay in dense 0..COUNT discriminant order"
        );
        write_const_slot(&mut table, idx, build_protocol_descriptor(id));
        idx = idx.saturating_add(1);
        expected_u8 = expected_u8.saturating_add(1);
        rest = tail;
    }
    table
};

/// Exhaustive compile-time metadata catalog covering EVERY Top-50 `DeFi` protocol (`SPEC-05 §5`).
#[inline]
#[must_use]
pub const fn describe_protocol(id: ProtocolId) -> ProtocolDescriptor {
    let idx = u8_to_usize(id.as_u8());
    if idx < PROTOCOL_DESCRIPTORS.len() {
        let (_, tail) = PROTOCOL_DESCRIPTORS.split_at(idx);
        if let Some((&desc, _)) = tail.split_first() {
            return desc;
        }
    }
    build_protocol_descriptor(ProtocolId::Weth)
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive static const lookup table over all 93 closed ProtocolId variants"
)]
const fn build_protocol_descriptor(id: ProtocolId) -> ProtocolDescriptor {
    const V_DW: ProtocolVerbMask =
        ProtocolVerbMask::new(ProtocolVerbMask::DEPOSIT | ProtocolVerbMask::WITHDRAW);
    const V_DWS: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT | ProtocolVerbMask::WITHDRAW | ProtocolVerbMask::SWAP,
    );
    const V_DWSC: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT
            | ProtocolVerbMask::WITHDRAW
            | ProtocolVerbMask::SWAP
            | ProtocolVerbMask::CLAIM,
    );
    const V_CLMM: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT
            | ProtocolVerbMask::UPDATE
            | ProtocolVerbMask::WITHDRAW
            | ProtocolVerbMask::SWAP
            | ProtocolVerbMask::CLAIM,
    );
    const V_LEND: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT
            | ProtocolVerbMask::WITHDRAW
            | ProtocolVerbMask::BORROW
            | ProtocolVerbMask::REPAY,
    );
    const V_LEND_CLAIM: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT
            | ProtocolVerbMask::WITHDRAW
            | ProtocolVerbMask::BORROW
            | ProtocolVerbMask::REPAY
            | ProtocolVerbMask::CLAIM,
    );
    const V_DWC: ProtocolVerbMask = ProtocolVerbMask::new(
        ProtocolVerbMask::DEPOSIT | ProtocolVerbMask::WITHDRAW | ProtocolVerbMask::CLAIM,
    );

    const C_ETH: ChainMask = ChainMask::new(ChainMask::ETHEREUM);
    const C_BASE: ChainMask = ChainMask::new(ChainMask::BASE);
    const C_OP: ChainMask = ChainMask::new(ChainMask::OPTIMISM);
    const C_ETH_BASE: ChainMask = ChainMask::new(ChainMask::ETHEREUM | ChainMask::BASE);
    const C_ETH_ARB: ChainMask = ChainMask::new(ChainMask::ETHEREUM | ChainMask::ARBITRUM);
    const C_BASE_OP: ChainMask = ChainMask::new(ChainMask::BASE | ChainMask::OPTIMISM);
    const C_ETH_BASE_ARB: ChainMask =
        ChainMask::new(ChainMask::ETHEREUM | ChainMask::BASE | ChainMask::ARBITRUM);
    const C_BASE_OP_ARB: ChainMask =
        ChainMask::new(ChainMask::BASE | ChainMask::OPTIMISM | ChainMask::ARBITRUM);

    match id {
        ProtocolId::Weth => ProtocolDescriptor {
            id,
            display_name: "WETH9",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::WrappedNative,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DW,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::Native),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::Principal,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "1:1 exact native ETH <-> WETH parity; zero slippage",
            },
            manifest_slug: "weth",
        },
        ProtocolId::AerodromeV2 => ProtocolDescriptor {
            id,
            display_name: "Aerodrome v2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::SolidlyAmm,
            secondary_archetype: Some(ProtocolArchetype::Ve33GaugeVoter),
            chains: C_BASE,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "LP swap fees (unstaked) vs AERO gauge emissions (staked)",
            },
            manifest_slug: "aerodrome",
        },
        ProtocolId::AerodromeSlipstream => ProtocolDescriptor {
            id,
            display_name: "Aerodrome Slipstream",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ClmmSolidly,
            secondary_archetype: Some(ProtocolArchetype::Ve33Gauge),
            chains: C_BASE,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Unstaked earns swap fees only; staked in CLGauge routes 100% fees to veAERO and pays AERO emissions; requires BeefyCLM wrapper for SY",
            },
            manifest_slug: "aerodrome",
        },
        ProtocolId::VelodromeV2 => ProtocolDescriptor {
            id,
            display_name: "Velodrome v2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::SolidlyAmm,
            secondary_archetype: Some(ProtocolArchetype::Ve33GaugeVoter),
            chains: C_OP,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "LP swap fees (unstaked) vs VELO gauge emissions (staked)",
            },
            manifest_slug: "velodrome",
        },
        ProtocolId::VelodromeSlipstream => ProtocolDescriptor {
            id,
            display_name: "Velodrome Slipstream",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ClmmSolidly,
            secondary_archetype: Some(ProtocolArchetype::Ve33Gauge),
            chains: C_OP,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Unstaked earns swap fees only; staked earns VELO emissions only; requires BeefyCLM wrapper for SY",
            },
            manifest_slug: "velodrome",
        },
        ProtocolId::AaveV2 => ProtocolDescriptor {
            id,
            display_name: "Aave v2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::LendingPool,
            secondary_archetype: None,
            chains: C_ETH,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::RebasingToken,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Scaled aToken liquidity index accrual vs variable borrow interest",
            },
            manifest_slug: "aave-v2",
        },
        ProtocolId::AaveV3 => ProtocolDescriptor {
            id,
            display_name: "Aave v3",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::LendingPool,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_LEND_CLAIM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::RebasingToken,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Scaled aToken supply index + eMode + RewardsController incentives",
            },
            manifest_slug: "aave-v3",
        },
        ProtocolId::AaveV4 => ProtocolDescriptor {
            id,
            display_name: "Aave v4",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::LendingLiquidityHub,
            secondary_archetype: Some(ProtocolArchetype::LendingSpoke),
            chains: C_ETH,
            verbs: ProtocolVerbMask::new(V_LEND.bits() | ProtocolVerbMask::UPDATE),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::NonComposable,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Hub/Spoke drawn shares, collateral-weighted dynamic risk premium, spoke draw caps",
            },
            manifest_slug: "aave-v4",
        },
        ProtocolId::MoonwellCore => ProtocolDescriptor {
            id,
            display_name: "Moonwell Core",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::CompoundV2Lending,
            secondary_archetype: Some(ProtocolArchetype::CompoundV2MToken),
            chains: C_BASE_OP,
            verbs: V_LEND_CLAIM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "mToken exchangeRateStored accrual + MultiRewardDistributor WELL/OP",
            },
            manifest_slug: "moonwell",
        },
        ProtocolId::MoonwellMetaMorpho => ProtocolDescriptor {
            id,
            display_name: "Moonwell MetaMorpho",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_BASE,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "ERC-4626 share price appreciation + Morpho/Merkl rewards",
            },
            manifest_slug: "moonwell",
        },
        ProtocolId::BeefyV7 => ProtocolDescriptor {
            id,
            display_name: "Beefy Vault v7",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::AutoCompounderVault,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DW,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::ProtocolFeesPaid),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Auto-compounded getPricePerFullShare minus strategy withdrawalFee",
            },
            manifest_slug: "beefy",
        },
        ProtocolId::BeefyClm => ProtocolDescriptor {
            id,
            display_name: "Beefy CLM",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::CowcentratedClmVault,
            secondary_archetype: Some(ProtocolArchetype::CowcentratedClmStrategy),
            chains: C_BASE_OP_ARB,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Fungible mooCow ERC-20 wrapper bridging non-fungible CLMM LP into composable ERC-20/Pendle SY shares",
            },
            manifest_slug: "beefy",
        },
        ProtocolId::PendleV4 => ProtocolDescriptor {
            id,
            display_name: "Pendle v4",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::YieldTokenizationRouter,
            secondary_archetype: Some(ProtocolArchetype::YieldTokenizationMarket),
            chains: C_ETH_BASE_ARB,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::MaturityBounded,
                attribution_note: "Implied fixed PT convergence, YT accrued interest, and PENDLE rewards separated cleanly",
            },
            manifest_slug: "pendle",
        },
        ProtocolId::SpectraV2 => ProtocolDescriptor {
            id,
            display_name: "Spectra v2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::YieldTokenizationRouter,
            secondary_archetype: Some(ProtocolArchetype::PrincipalToken),
            chains: C_ETH_BASE_ARB,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::MaturityBounded,
                attribution_note: "ERC-4626 IBT getIBTRate accrual, YT claimYield, Curve pool swap fees",
            },
            manifest_slug: "spectra",
        },
        ProtocolId::Makina => ProtocolDescriptor {
            id,
            display_name: "Makina Finance",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::MakinaMachineVault,
            secondary_archetype: Some(ProtocolArchetype::MakinaCaliberVM),
            chains: C_ETH_BASE,
            verbs: ProtocolVerbMask::new(V_DW.bits() | ProtocolVerbMask::UPDATE),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::Erc721Nft),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::ProtocolFeesPaid),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::CooldownOrAsyncQueue,
                attribution_note: "Machine AUM share price oracle + Redeemer epoch queue + SecurityModule cooldown NFT lockup",
            },
            manifest_slug: "makina",
        },
        ProtocolId::UniswapV2 => ProtocolDescriptor {
            id,
            display_name: "Uniswap v2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ConstantProductAmm,
            secondary_archetype: Some(ProtocolArchetype::ConstantProductAmmPool),
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "0.30% constant-product swap fee accrued directly in sqrt(k)",
            },
            manifest_slug: "uniswap-v2",
        },
        ProtocolId::UniswapV3 => ProtocolDescriptor {
            id,
            display_name: "Uniswap v3",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ClmmV3,
            secondary_archetype: Some(ProtocolArchetype::ClmmV3Pool),
            chains: ChainMask::ALL,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Uncollected tokensOwed0/1 concentrated-liquidity swap fees",
            },
            manifest_slug: "uniswap-v3",
        },
        ProtocolId::UniswapV4 => ProtocolDescriptor {
            id,
            display_name: "Uniswap v4",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::SingletonHookAmm,
            secondary_archetype: Some(ProtocolArchetype::UniversalRouter),
            chains: ChainMask::ALL,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: Some(ReceiptStandard::Erc6909),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Hook-policy classified PoolManager singleton fees + ERC-6909 claims",
            },
            manifest_slug: "uniswap-v4",
        },
        ProtocolId::MorphoBlue => ProtocolDescriptor {
            id,
            display_name: "Morpho Blue",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::SingletonLending,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::NonComposable,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Isolated LLTV market supply/borrow shares with zero cross-collateral",
            },
            manifest_slug: "morpho",
        },
        ProtocolId::MetaMorpho => ProtocolDescriptor {
            id,
            display_name: "MetaMorpho",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Multi-market curated ERC-4626 lending yield + MORPHO rewards",
            },
            manifest_slug: "",
        },
        ProtocolId::CurveStableSwapNg => ProtocolDescriptor {
            id,
            display_name: "Curve StableSwap-NG",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::StableSwapNg,
            secondary_archetype: Some(ProtocolArchetype::StableSwapNgPool),
            chains: ChainMask::ALL,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Virtual price swap fee appreciation + CRV gauge emissions",
            },
            manifest_slug: "curve",
        },
        ProtocolId::CurveCryptoSwap => ProtocolDescriptor {
            id,
            display_name: "Curve CryptoSwap",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::CryptoSwapAmm,
            secondary_archetype: None,
            chains: C_ETH_BASE_ARB,
            verbs: V_DWSC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Dynamic fee rebalance profit + CRV gauge emissions",
            },
            manifest_slug: "curve",
        },
        ProtocolId::BalancerV2 => ProtocolDescriptor {
            id,
            display_name: "Balancer v2",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::SingletonVaultAmm,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Weighted/stable BPT swap fees + rate-provider accrual",
            },
            manifest_slug: "balancer",
        },
        ProtocolId::BalancerV3 => ProtocolDescriptor {
            id,
            display_name: "Balancer v3",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::SingletonVaultAmm,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Singleton transient Vault + ERC-4626 buffered pools + hooks",
            },
            manifest_slug: "balancer",
        },
        ProtocolId::Lido => ProtocolDescriptor {
            id,
            display_name: "Lido wstETH",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LiquidStaking,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::RebasingToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Beacon staking yield via stEthPerToken exchange rate",
            },
            manifest_slug: "lido",
        },
        ProtocolId::Spark => ProtocolDescriptor {
            id,
            display_name: "Spark",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LendingPool,
            secondary_archetype: Some(ProtocolArchetype::Erc4626Vault),
            chains: C_ETH_BASE,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "SparkLend spToken + sUSDS/sDAI SSR/DSR continuous accrual",
            },
            manifest_slug: "",
        },
        ProtocolId::CompoundV3 => ProtocolDescriptor {
            id,
            display_name: "Compound v3 Comet",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::CompoundV3Comet,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_LEND_CLAIM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::RebasingToken,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Base supply/borrow rate index + COMP rewards",
            },
            manifest_slug: "",
        },
        ProtocolId::Fluid => ProtocolDescriptor {
            id,
            display_name: "Fluid",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: Some(ProtocolArchetype::LendingPool),
            chains: C_ETH_BASE_ARB,
            verbs: ProtocolVerbMask::new(V_LEND.bits() | ProtocolVerbMask::SWAP),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::Erc721Nft),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "fToken ERC-4626 lending + smart-collateral DEX fee offset",
            },
            manifest_slug: "",
        },
        ProtocolId::EulerV2 => ProtocolDescriptor {
            id,
            display_name: "Euler v2",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::VaultLending,
            secondary_archetype: Some(ProtocolArchetype::Erc4626Vault),
            chains: C_ETH_BASE,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "EVK ERC-4626 eVault supply yield with EVC deferred health checks",
            },
            manifest_slug: "",
        },
        ProtocolId::Sky => ProtocolDescriptor {
            id,
            display_name: "Sky sUSDS",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: V_DW,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Sky Savings Rate chi accumulator via ERC-4626 sUSDS",
            },
            manifest_slug: "",
        },
        ProtocolId::Ethena => ProtocolDescriptor {
            id,
            display_name: "Ethena sUSDe",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: V_DW,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::CooldownOrAsyncQueue,
                attribution_note: "sUSDe staking accrual; unstake cooldown reports ValuationOutcome::Locked",
            },
            manifest_slug: "",
        },
        ProtocolId::EtherFi => ProtocolDescriptor {
            id,
            display_name: "Ether.fi weETH",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LiquidStaking,
            secondary_archetype: None,
            chains: C_ETH_BASE_ARB,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Non-rebasing weETH ETH staking + EigenLayer restaking accrual",
            },
            manifest_slug: "",
        },
        ProtocolId::RocketPool => ProtocolDescriptor {
            id,
            display_name: "Rocket Pool rETH",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LiquidStaking,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Non-rebasing rETH getExchangeRate staking appreciation",
            },
            manifest_slug: "",
        },
        ProtocolId::CoinbaseWrapped => ProtocolDescriptor {
            id,
            display_name: "Coinbase cbETH / cbBTC",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LiquidStaking,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: ProtocolVerbMask::new(ProtocolVerbMask::SWAP),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "cbETH exchangeRate oracle vs spot AMM realizable spread",
            },
            manifest_slug: "",
        },
        ProtocolId::Usual => ProtocolDescriptor {
            id,
            display_name: "Usual USD0++",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_ETH,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::MaturityBounded,
                attribution_note: "T-Bill bond yield + USUAL emissions; floor vs secondary exit price",
            },
            manifest_slug: "",
        },
        ProtocolId::Lombard => ProtocolDescriptor {
            id,
            display_name: "Lombard LBTC",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::LiquidStaking,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: ProtocolVerbMask::new(ProtocolVerbMask::DEPOSIT | ProtocolVerbMask::SWAP),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Babylon BTC liquid staking ERC-20",
            },
            manifest_slug: "",
        },
        ProtocolId::Convex => ProtocolDescriptor {
            id,
            display_name: "Convex Finance",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Ve33GaugeVoter,
            secondary_archetype: None,
            chains: C_ETH_ARB,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::IncentiveEmissions,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Boosted CRV + CVX + extra reward tokens on staked Curve LP",
            },
            manifest_slug: "",
        },
        ProtocolId::Aura => ProtocolDescriptor {
            id,
            display_name: "Aura Finance",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Ve33GaugeVoter,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::IncentiveEmissions,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Boosted BAL + AURA emissions on staked BPT",
            },
            manifest_slug: "",
        },
        ProtocolId::YearnV3 => ProtocolDescriptor {
            id,
            display_name: "Yearn v3",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: None,
            chains: C_ETH_BASE_ARB,
            verbs: V_DW,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: Some(YieldComponentKind::ProtocolFeesPaid),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Multi-strategy ERC-4626 yVault PPS accrual",
            },
            manifest_slug: "",
        },
        ProtocolId::Frax => ProtocolDescriptor {
            id,
            display_name: "Frax",
            tier: ProtocolTier::Tier2Production,
            primary_archetype: ProtocolArchetype::Erc4626Vault,
            secondary_archetype: Some(ProtocolArchetype::VaultLending),
            chains: C_ETH_ARB,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "sfrxETH / sFRAX ERC-4626 vaults + isolated Fraxlend pairs",
            },
            manifest_slug: "",
        },
        ProtocolId::Silo => ProtocolDescriptor {
            id,
            display_name: "Silo Finance",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::VaultLending,
            secondary_archetype: None,
            chains: C_ETH_ARB,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Isolated risk-silo lending share accrual",
            },
            manifest_slug: "",
        },
        ProtocolId::Gearbox => ProtocolDescriptor {
            id,
            display_name: "Gearbox v3",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::VaultLending,
            secondary_archetype: None,
            chains: C_ETH_ARB,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Passive Diesel ERC-4626 pool yield + leveraged Credit Accounts",
            },
            manifest_slug: "",
        },
        ProtocolId::MaverickV2 => ProtocolDescriptor {
            id,
            display_name: "Maverick v2",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::ClmmV3,
            secondary_archetype: None,
            chains: C_ETH_BASE,
            verbs: ProtocolVerbMask::new(V_DWS.bits() | ProtocolVerbMask::UPDATE),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::NonComposable,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Directional moving-bin liquidity fees",
            },
            manifest_slug: "",
        },
        ProtocolId::PancakeSwapV3 => ProtocolDescriptor {
            id,
            display_name: "PancakeSwap v3",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::ClmmV3,
            secondary_archetype: None,
            chains: C_ETH_BASE_ARB,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "V3-compatible CLMM fees + MasterChef v3 CAKE emissions",
            },
            manifest_slug: "",
        },
        ProtocolId::SushiSwap => ProtocolDescriptor {
            id,
            display_name: "SushiSwap",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::ConstantProductAmm,
            secondary_archetype: Some(ProtocolArchetype::ClmmV3),
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::Erc721Nft),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "V2 LP & V3 CLMM trading fees",
            },
            manifest_slug: "",
        },
        ProtocolId::Seamless => ProtocolDescriptor {
            id,
            display_name: "Seamless Protocol",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::LendingPool,
            secondary_archetype: Some(ProtocolArchetype::Erc4626Vault),
            chains: C_BASE,
            verbs: V_LEND_CLAIM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::RebasingToken,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Aave v3 fork lending on Base + SEAM emissions + ILM vaults",
            },
            manifest_slug: "",
        },
        ProtocolId::ExtraFinance => ProtocolDescriptor {
            id,
            display_name: "Extra Finance",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::VaultLending,
            secondary_archetype: None,
            chains: C_BASE_OP,
            verbs: V_DWC,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Aerodrome/Velodrome leveraged yield lending reserves",
            },
            manifest_slug: "",
        },
        ProtocolId::CurveLlamaLend => ProtocolDescriptor {
            id,
            display_name: "Curve LlamaLend",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::VaultLending,
            secondary_archetype: None,
            chains: C_ETH_ARB,
            verbs: V_LEND,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc4626Share,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: Some(ReceiptStandard::DebtToken),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::NativeYield,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "LLAMMA soft-liquidation band conversion accounting + crvUSD",
            },
            manifest_slug: "",
        },
        ProtocolId::Gyroscope => ProtocolDescriptor {
            id,
            display_name: "Gyroscope E-CLP",
            tier: ProtocolTier::Tier3LongTail,
            primary_archetype: ProtocolArchetype::SingletonVaultAmm,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: V_DWS,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc20Fungible,
                sy_composability: SyComposability::DirectlyComposableErc20,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Asymmetric elliptic concentrated stable curve BPT",
            },
            manifest_slug: "",
        },
        ProtocolId::AcrossV3 => {
            bridge_descriptor(id, "Across v3", ProtocolArchetype::IntentBridge, "across")
        }
        ProtocolId::CctpV2 => bridge_descriptor(
            id,
            "Circle CCTP v2",
            ProtocolArchetype::BurnMintBridge,
            "cctp",
        ),
        ProtocolId::StargateV2 => bridge_descriptor(
            id,
            "Stargate v2",
            ProtocolArchetype::OftLiquidityBridge,
            "stargate",
        ),
        ProtocolId::ChainlinkCcip => bridge_descriptor(
            id,
            "Chainlink CCIP",
            ProtocolArchetype::MessagingBridge,
            "chainlink-ccip",
        ),
        ProtocolId::Everclear => bridge_descriptor(
            id,
            "Everclear",
            ProtocolArchetype::ClearingBridge,
            "everclear",
        ),
        ProtocolId::Relay => {
            bridge_descriptor(id, "Relay", ProtocolArchetype::SolverBridge, "relay")
        }
        ProtocolId::Hyperlane => {
            bridge_descriptor(id, "Hyperlane", ProtocolArchetype::MessagingBridge, "")
        }
        ProtocolId::SuperchainErc20 => bridge_descriptor(
            id,
            "SuperchainERC20",
            ProtocolArchetype::NativeRollupBridge,
            "superchain",
        ),
        ProtocolId::OpStackNativeBridge => bridge_descriptor(
            id,
            "OP Stack StandardBridge",
            ProtocolArchetype::NativeRollupBridge,
            "op-stack",
        ),
        ProtocolId::Multicall3 => ProtocolDescriptor {
            id,
            display_name: "Multicall3",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ExecutionBatcher,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: ProtocolVerbMask::new(0),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Native,
                sy_composability: SyComposability::NonComposable,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::Principal,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Canonical Multicall3 read/execution batcher",
            },
            manifest_slug: "multicall3",
        },
        ProtocolId::Permit2 => ProtocolDescriptor {
            id,
            display_name: "Permit2",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::AllowanceRouter,
            secondary_archetype: None,
            chains: ChainMask::ALL,
            verbs: ProtocolVerbMask::new(0),
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Native,
                sy_composability: SyComposability::NonComposable,
                secondary_receipt: None,
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::Principal,
                fee_component: None,
                incentive_component: None,
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Canonical Permit2 allowance router",
            },
            manifest_slug: "permit2",
        },
        ProtocolId::AeroMetaDex => ProtocolDescriptor {
            id,
            display_name: "Aero.xyz MetaDEX",
            tier: ProtocolTier::Tier1Mandatory,
            primary_archetype: ProtocolArchetype::ClmmSolidly,
            secondary_archetype: Some(ProtocolArchetype::SolidlyAmm),
            chains: C_BASE,
            verbs: V_CLMM,
            custody: CustodyProfile {
                receipt_standard: ReceiptStandard::Erc721Nft,
                sy_composability: SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
                secondary_receipt: Some(ReceiptStandard::Erc20Fungible),
            },
            yield_meta: YieldMetadata {
                primary_yield: YieldComponentKind::SwapFees,
                fee_component: Some(YieldComponentKind::SwapFees),
                incentive_component: Some(YieldComponentKind::IncentiveEmissions),
                exit_liquidity: ExitLiquidityKind::InstantAtomic,
                attribution_note: "Aero.xyz v1.1.0 unified MetaRouter + CL + V2 + DynamicSwapFeeHook",
            },
            manifest_slug: "aero",
        },
        ProtocolId::CurveStableV1 => amm_descriptor(
            id,
            "Curve StableSwap v1",
            ProtocolArchetype::StableSwapNg,
            ChainMask::ALL,
            ReceiptStandard::Erc20Fungible,
            "Curve v1 plain, lending, and MetaPool StableSwap",
        ),
        ProtocolId::CowAmm => amm_descriptor(
            id,
            "CoW AMM",
            ProtocolArchetype::SingletonVaultAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "MEV-capturing 0-fee weighted BCoWPool batch settlement AMM",
        ),
        ProtocolId::SushiSwapV2 => amm_descriptor(
            id,
            "SushiSwap v2",
            ProtocolArchetype::ConstantProductAmm,
            ChainMask::ALL,
            ReceiptStandard::Erc20Fungible,
            "Constant-product x*y=k AMM (30 bps swap fee)",
        ),
        ProtocolId::SushiSwapV3 => amm_descriptor(
            id,
            "SushiSwap v3",
            ProtocolArchetype::ClmmV3,
            ChainMask::ALL,
            ReceiptStandard::Erc721Nft,
            "Concentrated-liquidity Q64.96 tick AMM",
        ),
        ProtocolId::SushiTrident => amm_descriptor(
            id,
            "Sushi Trident",
            ProtocolArchetype::ConstantProductAmm,
            ChainMask::ALL,
            ReceiptStandard::Erc20Fungible,
            "Sushi Trident constant-product and stable pools",
        ),
        ProtocolId::PancakeSwapV2 => amm_descriptor(
            id,
            "PancakeSwap v2",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "Constant-product x*y=k AMM (25 bps swap fee)",
        ),
        ProtocolId::PancakeSwapStable => amm_descriptor(
            id,
            "PancakeSwap StableSwap",
            ProtocolArchetype::StableSwapNg,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "Amplified StableSwap pools on PancakeSwap",
        ),
        ProtocolId::PancakeSwapInfinity => amm_descriptor(
            id,
            "PancakeSwap Infinity",
            ProtocolArchetype::SingletonHookAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc6909,
            "Singleton CL and Bin PoolManager with hooks",
        ),
        ProtocolId::MaverickV1 => amm_descriptor(
            id,
            "Maverick v1",
            ProtocolArchetype::ClmmV3,
            C_ETH_BASE,
            ReceiptStandard::Erc20Fungible,
            "Directional moving-bin discrete-liquidity AMM v1",
        ),
        ProtocolId::FluidDex => amm_descriptor(
            id,
            "Fluid DEX",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "Smart-collateral / smart-debt shifted-range constant-product AMM",
        ),
        ProtocolId::TraderJoeLb => amm_descriptor(
            id,
            "Trader Joe / LFJ Liquidity Book",
            ProtocolArchetype::ClmmV3,
            C_ETH_ARB,
            ReceiptStandard::Erc20Fungible,
            "Discrete constant-sum Liquidity Book bins with dynamic volatility fee",
        ),
        ProtocolId::KyberSwapClassic => amm_descriptor(
            id,
            "KyberSwap Classic DMM",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH,
            ReceiptStandard::Erc20Fungible,
            "Amplified virtual-reserve DMM constant-product AMM",
        ),
        ProtocolId::KyberSwapElastic => amm_descriptor(
            id,
            "KyberSwap Elastic",
            ProtocolArchetype::ClmmV3,
            ChainMask::new(ChainMask::ETHEREUM | ChainMask::OPTIMISM | ChainMask::ARBITRUM),
            ReceiptStandard::Erc721Nft,
            "Concentrated-liquidity CLMM with reinvestment curve",
        ),
        ProtocolId::Ambient => amm_descriptor(
            id,
            "Ambient / CrocSwap",
            ProtocolArchetype::SingletonHookAmm,
            C_ETH,
            ReceiptStandard::Erc20Fungible,
            "Singleton CrocSwapDex combining ambient full-range and concentrated liquidity",
        ),
        ProtocolId::CamelotV2 => amm_descriptor(
            id,
            "Camelot v2",
            ProtocolArchetype::ConstantProductAmm,
            ChainMask::new(ChainMask::ARBITRUM),
            ReceiptStandard::Erc20Fungible,
            "Directional asymmetric-fee constant-product AMM on Arbitrum",
        ),
        ProtocolId::CamelotV3 => amm_descriptor(
            id,
            "Camelot v3 Algebra",
            ProtocolArchetype::ClmmV3,
            ChainMask::new(ChainMask::ARBITRUM),
            ReceiptStandard::Erc721Nft,
            "Algebra dynamic directional-fee CLMM on Arbitrum",
        ),
        ProtocolId::RamsesV1 => amm_descriptor(
            id,
            "Ramses v1",
            ProtocolArchetype::SolidlyAmm,
            ChainMask::new(ChainMask::ARBITRUM),
            ReceiptStandard::Erc20Fungible,
            "Solidly volatile & stable ve(3,3) AMM on Arbitrum",
        ),
        ProtocolId::RamsesCl => amm_descriptor(
            id,
            "Ramses CL",
            ProtocolArchetype::ClmmV3,
            ChainMask::new(ChainMask::ARBITRUM),
            ReceiptStandard::Erc721Nft,
            "Ramses v2/v3 concentrated-liquidity CLMM on Arbitrum",
        ),
        ProtocolId::AlienBaseV2 => amm_descriptor(
            id,
            "AlienBase v2",
            ProtocolArchetype::ConstantProductAmm,
            C_BASE,
            ReceiptStandard::Erc20Fungible,
            "Constant-product AMM on Base",
        ),
        ProtocolId::AlienBaseV3 => amm_descriptor(
            id,
            "AlienBase v3",
            ProtocolArchetype::ClmmV3,
            C_BASE,
            ReceiptStandard::Erc721Nft,
            "Concentrated-liquidity CLMM on Base",
        ),
        ProtocolId::BaseSwapV2 => amm_descriptor(
            id,
            "BaseSwap v2",
            ProtocolArchetype::ConstantProductAmm,
            C_BASE,
            ReceiptStandard::Erc20Fungible,
            "Constant-product AMM on Base",
        ),
        ProtocolId::BaseSwapV3 => amm_descriptor(
            id,
            "BaseSwap v3",
            ProtocolArchetype::ClmmV3,
            C_BASE,
            ReceiptStandard::Erc721Nft,
            "Concentrated-liquidity CLMM on Base",
        ),
        ProtocolId::SwapBasedV2 => amm_descriptor(
            id,
            "SwapBased v2",
            ProtocolArchetype::ConstantProductAmm,
            C_BASE,
            ReceiptStandard::Erc20Fungible,
            "Constant-product / Solidly AMM on Base",
        ),
        ProtocolId::SwapBasedV3 => amm_descriptor(
            id,
            "SwapBased v3 Algebra",
            ProtocolArchetype::ClmmV3,
            C_BASE,
            ReceiptStandard::Erc721Nft,
            "Algebra dynamic-fee CLMM on Base",
        ),
        ProtocolId::Dodo => amm_descriptor(
            id,
            "DODO v2 PMM",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "Proactive Market Maker (DVM/DSP) with oracle guide price and slippage k",
        ),
        ProtocolId::Fraxswap => amm_descriptor(
            id,
            "Fraxswap TWAMM",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_ARB,
            ReceiptStandard::Erc20Fungible,
            "Time-weighted average market maker constant-product AMM",
        ),
        ProtocolId::BancorV3 => amm_descriptor(
            id,
            "Bancor v3",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH,
            ReceiptStandard::Erc20Fungible,
            "Single-sided virtual-reserve BNT constant-product AMM",
        ),
        ProtocolId::CarbonDefi => amm_descriptor(
            id,
            "Carbon DeFi",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_BASE,
            ReceiptStandard::Erc20Fungible,
            "Asymmetric linked-order shifted constant-product range AMM",
        ),
        ProtocolId::WooFi => amm_descriptor(
            id,
            "WOOFi sPMM v2",
            ProtocolArchetype::ConstantProductAmm,
            C_BASE_OP_ARB,
            ReceiptStandard::Erc20Fungible,
            "Oracle-guided synthetic proactive market maker (sPMM)",
        ),
        ProtocolId::Ekubo => amm_descriptor(
            id,
            "Ekubo Core",
            ProtocolArchetype::SingletonHookAmm,
            C_ETH,
            ReceiptStandard::Erc721Nft,
            "Singleton Q128.128 (1.000001^tick) flash-accounting CLMM",
        ),
        ProtocolId::SmarDex => amm_descriptor(
            id,
            "SmarDex",
            ProtocolArchetype::ConstantProductAmm,
            C_ETH_BASE_ARB,
            ReceiptStandard::Erc20Fungible,
            "Fictitious-reserve shifted constant-product AMM",
        ),
        ProtocolId::Equalizer => amm_descriptor(
            id,
            "Equalizer",
            ProtocolArchetype::SolidlyAmm,
            C_BASE,
            ReceiptStandard::Erc20Fungible,
            "Solidly v2 volatile & stable ve(3,3) AMM",
        ),
    }
}

const fn amm_descriptor(
    id: ProtocolId,
    display_name: &'static str,
    archetype: ProtocolArchetype,
    chains: ChainMask,
    receipt_standard: ReceiptStandard,
    attribution_note: &'static str,
) -> ProtocolDescriptor {
    let sy_composability = match receipt_standard {
        ReceiptStandard::Erc721Nft => SyComposability::RequiresWrapper(ProtocolId::BeefyClm),
        ReceiptStandard::Erc20Fungible
        | ReceiptStandard::Erc4626Share
        | ReceiptStandard::RebasingToken => SyComposability::DirectlyComposableErc20,
        _ => SyComposability::NonComposable,
    };
    ProtocolDescriptor {
        id,
        display_name,
        tier: ProtocolTier::Tier2Production,
        primary_archetype: archetype,
        secondary_archetype: None,
        chains,
        verbs: ProtocolVerbMask::new(
            ProtocolVerbMask::DEPOSIT | ProtocolVerbMask::WITHDRAW | ProtocolVerbMask::SWAP,
        ),
        custody: CustodyProfile {
            receipt_standard,
            sy_composability,
            secondary_receipt: None,
        },
        yield_meta: YieldMetadata {
            primary_yield: YieldComponentKind::SwapFees,
            fee_component: Some(YieldComponentKind::SwapFees),
            incentive_component: None,
            exit_liquidity: ExitLiquidityKind::InstantAtomic,
            attribution_note,
        },
        manifest_slug: "",
    }
}

const fn bridge_descriptor(
    id: ProtocolId,
    display_name: &'static str,
    archetype: ProtocolArchetype,
    manifest_slug: &'static str,
) -> ProtocolDescriptor {
    ProtocolDescriptor {
        id,
        display_name,
        tier: ProtocolTier::Tier1Mandatory,
        primary_archetype: archetype,
        secondary_archetype: None,
        chains: ChainMask::ALL,
        verbs: ProtocolVerbMask::new(ProtocolVerbMask::BRIDGE),
        custody: CustodyProfile {
            receipt_standard: ReceiptStandard::BridgeIntent,
            sy_composability: SyComposability::NonComposable,
            secondary_receipt: None,
        },
        yield_meta: YieldMetadata {
            primary_yield: YieldComponentKind::Principal,
            fee_component: Some(YieldComponentKind::ProtocolFeesPaid),
            incentive_component: None,
            exit_liquidity: ExitLiquidityKind::CooldownOrAsyncQueue,
            attribution_note: "Source lock/burn -> async destination settlement saga (SPEC-07)",
        },
        manifest_slug,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;

    #[test]
    fn validate_position_composition_rejects_non_composable_ledger_shares_with_e3023() {
        let asset = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xAA));
        for producer in [
            ProtocolAdapter::AaveV4,
            ProtocolAdapter::LendingIsolated(ProtocolId::MorphoBlue),
        ] {
            for required in [
                ReceiptStandard::Erc20Fungible,
                ReceiptStandard::Erc4626Share,
            ] {
                let err = validate_position_composition(producer, asset, asset, required)
                    .expect_err("NonComposable internal ledger share MUST fail with E3023");
                assert!(
                    matches!(
                        err,
                        ProtocolError::IncompatibleReceiptStandard {
                            code: DiagCode::E3023,
                            ..
                        }
                    ),
                    "expected E3023 for {producer:?} -> {required:?}, got {err:?}"
                );
            }
        }
    }

    const MANIFEST_SLUG_CASES: [(&str, &str, ProtocolArchetype, ProtocolId); 34] = [
        (
            "weth",
            "v1",
            ProtocolArchetype::WrappedNative,
            ProtocolId::Weth,
        ),
        (
            "aero",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AeroMetaDex,
        ),
        (
            "aerodrome",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AerodromeV2,
        ),
        (
            "aerodrome",
            "cl",
            ProtocolArchetype::ClmmSolidly,
            ProtocolId::AerodromeSlipstream,
        ),
        (
            "velodrome",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::VelodromeV2,
        ),
        (
            "velodrome",
            "cl",
            ProtocolArchetype::ClmmSolidlyPool,
            ProtocolId::VelodromeSlipstream,
        ),
        (
            "aave-v2",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AaveV2,
        ),
        (
            "aave-v3",
            "v3",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AaveV3,
        ),
        (
            "aave-v4",
            "v4",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AaveV4,
        ),
        (
            "moonwell",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::MoonwellCore,
        ),
        (
            "moonwell",
            "v2",
            ProtocolArchetype::Erc4626Vault,
            ProtocolId::MoonwellMetaMorpho,
        ),
        (
            "beefy",
            "v7",
            ProtocolArchetype::Erc4626Vault,
            ProtocolId::BeefyV7,
        ),
        (
            "beefy",
            "clm",
            ProtocolArchetype::CowcentratedClmVault,
            ProtocolId::BeefyClm,
        ),
        (
            "pendle",
            "v4",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::PendleV4,
        ),
        (
            "spectra",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::SpectraV2,
        ),
        (
            "makina",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Makina,
        ),
        (
            "uniswap-v2",
            "v2",
            ProtocolArchetype::ConstantProductAmm,
            ProtocolId::UniswapV2,
        ),
        (
            "uniswap-v3",
            "v3",
            ProtocolArchetype::ClmmV3,
            ProtocolId::UniswapV3,
        ),
        (
            "uniswap-v4",
            "v4",
            ProtocolArchetype::SingletonHookAmm,
            ProtocolId::UniswapV4,
        ),
        (
            "morpho",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::MorphoBlue,
        ),
        (
            "curve",
            "ng",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::CurveStableSwapNg,
        ),
        (
            "balancer",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::BalancerV2,
        ),
        (
            "balancer",
            "v3",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::BalancerV3,
        ),
        (
            "lido",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Lido,
        ),
        (
            "across",
            "v3",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::AcrossV3,
        ),
        (
            "cctp",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::CctpV2,
        ),
        (
            "stargate",
            "v2",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::StargateV2,
        ),
        (
            "chainlink-ccip",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::ChainlinkCcip,
        ),
        (
            "everclear",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Everclear,
        ),
        (
            "relay",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Relay,
        ),
        (
            "superchain",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::SuperchainErc20,
        ),
        (
            "op-stack",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::OpStackNativeBridge,
        ),
        (
            "multicall3",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Multicall3,
        ),
        (
            "permit2",
            "v1",
            ProtocolArchetype::SolidlyAmm,
            ProtocolId::Permit2,
        ),
    ];

    #[test]
    fn protocol_from_manifest_fields_exhaustive_parity_and_single_byte_mutations() {
        for (slug, ver, arch, expected) in MANIFEST_SLUG_CASES {
            assert_eq!(
                protocol_from_manifest_fields(slug, ver, arch),
                Some(expected),
                "slug={slug} ver={ver}"
            );
            // Every single-byte mutation of every valid slug must either reject or hit another
            // distinct valid slug (only aave-v2/v3/v4 and uniswap-v2/v3/v4 are Hamming-1).
            for pos in 0..slug.len() {
                let mut mutated = slug.as_bytes().to_vec();
                if let Some(b) = mutated.get_mut(pos) {
                    *b = if *b == b'z' { b'x' } else { b'z' };
                }
                let s = std::str::from_utf8(&mutated).expect("ascii");
                assert_eq!(
                    protocol_from_manifest_fields(s, ver, arch),
                    None,
                    "mutated slug {s:?} from {slug:?} must return None"
                );
            }
        }
        assert_eq!(
            protocol_from_manifest_fields("balancer", "2.1", ProtocolArchetype::SolidlyAmm),
            Some(ProtocolId::BalancerV2)
        );
        assert_eq!(
            protocol_from_manifest_fields(
                "beefy",
                "clm",
                ProtocolArchetype::CowcentratedClmStrategy
            ),
            Some(ProtocolId::BeefyClm)
        );
        for unknown in [
            "",
            "a",
            "hpm",
            "safe",
            "merkl",
            "deterministic-deployment-proxy",
        ] {
            assert_eq!(
                protocol_from_manifest_fields(unknown, "v1", ProtocolArchetype::SolidlyAmm),
                None
            );
        }
    }

    #[test]
    fn resolve_manifest_contracts_and_describe_protocol_match_reference_over_all_protocols() {
        use std::path::PathBuf;

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let reg = ContractRegistry::load_from_dir(&root.join("contracts")).expect("load manifest");
        let chains = [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::Optimism,
            Chain::ArbitrumOne,
        ];

        for &pid in ALL_PROTOCOLS {
            let desc = describe_protocol(pid);
            assert_eq!(desc.id, pid);
            assert_ne!(desc.display_name, "");

            for chain in chains {
                let actual = resolve_manifest_contracts(&reg, pid, chain);
                let target_chain = chain.chain_id();
                let expected: Vec<_> = reg
                    .iter_contracts()
                    .filter(|c| {
                        c.chain_id == target_chain
                            && protocol_from_manifest_fields(&c.protocol, &c.version, c.archetype)
                                == Some(pid)
                    })
                    .collect();
                assert_eq!(
                    actual.len(),
                    expected.len(),
                    "count mismatch for {pid:?} on {chain:?}"
                );
                for (a, e) in actual.iter().zip(expected.iter()) {
                    assert_eq!(a.id, e.id);
                }
            }
        }
    }
}
