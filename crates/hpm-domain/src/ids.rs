//! Canonical identifiers, string interning, strict EIP-55 `AssetId`, and Top-50 `ProtocolId`.

use alloc_or_std::BTreeMap;
use core::fmt;
use std::collections as alloc_or_std;

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use smallvec::SmallVec;

use crate::chain::Chain;
use crate::error::DomainError;

/// Compact 4-byte handle into a [`StringPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sym(pub u32);

/// Single-buffer string interner with deterministic O(1) lookup and zero duplicate `String`
/// allocations.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StringPool {
    buf: String,
    spans: Vec<(u32, u32)>,
    index: BTreeMap<u64, SmallVec<[Sym; 2]>>,
}

impl StringPool {
    /// Creates an empty [`StringPool`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of unique interned strings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.spans.len()
    }

    /// Returns `true` if no strings have been interned yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Interns `s` and returns its compact [`Sym`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the buffer length or symbol count exceeds
    /// `u32::MAX`.
    pub fn intern(&mut self, s: &str) -> Result<Sym, DomainError> {
        let hash = fnv1a_64(s.as_bytes());
        if let Some(bucket) = self.index.get(&hash) {
            for &sym in bucket {
                if self.resolve(sym) == Some(s) {
                    return Ok(sym);
                }
            }
        }

        let start = u32::try_from(self.buf.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let len = u32::try_from(s.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let idx = u32::try_from(self.spans.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let _end_check = start
            .checked_add(len)
            .ok_or(DomainError::CapacityExceeded)?;

        self.buf.push_str(s);
        self.spans.push((start, len));
        let sym = Sym(idx);
        self.index.entry(hash).or_default().push(sym);
        Ok(sym)
    }

    /// Resolves a [`Sym`] handle back to its borrowed `&str` slice without allocation.
    #[must_use]
    pub fn resolve(&self, sym: Sym) -> Option<&str> {
        let sym_idx = usize::try_from(sym.0).ok()?;
        let &(start, len) = self.spans.get(sym_idx)?;
        let start_us = usize::try_from(start).ok()?;
        let len_us = usize::try_from(len).ok()?;
        let end_us = start_us.checked_add(len_us)?;
        self.buf.get(start_us..end_us)
    }
}

/// Deterministic 64-bit FNV-1a hash (zero randomness, zero arithmetic side effects).
#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut h = OFFSET_BASIS;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Content-addressed identifier for a pinned offchain state snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotId(pub B256);

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier for an atomic onchain execution batch (`Availability::InTx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BatchId(pub u32);

/// Identifier for a post-receipt / async cross-chain settlement boundary (`Availability::AfterReceipt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BoundaryId(pub u32);

/// Canonical compile-time program identity (distinct from [`ExecutionId`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProgramId(pub B256);

impl fmt::Display for ProgramId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Canonical lowered executable artifact & approval digest (distinct from [`ProgramId`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutionId(pub B256);

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Content-addressed execution plan identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanId(pub B256);

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Dense 4-byte node handle into an `ExecutionDag` flat arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GraphIdx(pub u32);

/// Validated non-empty logical position identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PositionId(String);

impl PositionId {
    /// Creates a validated [`PositionId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains whitespace.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DomainError::InvalidIdentifier {
                kind: "position_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PositionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for PositionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-empty contract registry identifier (e.g. `"weth_eth"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ContractId(String);

impl ContractId {
    /// Creates a validated [`ContractId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains whitespace.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DomainError::InvalidIdentifier {
                kind: "contract_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying contract ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ContractId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for ContractId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-empty ABI identifier (e.g. `"erc20"` or `"abis/weth/WETH9.json"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AbiId(String);

impl AbiId {
    /// Creates a validated [`AbiId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains `..`.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.contains("..") {
            return Err(DomainError::InvalidIdentifier {
                kind: "abi_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying ABI ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AbiId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for AbiId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strictly parses an EIP-55 checksummed EVM address (`0x` + 40 hex chars).
///
/// Rejects missing `0x`, wrong lengths, non-hex digits, and invalid EIP-55 casing (e.g., all-lower
/// or all-upper addresses whose checksum differs).
///
/// # Errors
///
/// Returns [`DomainError::InvalidAddress`] if `raw` is not a strictly valid EIP-55 address.
pub fn parse_eip55_address(raw: &str) -> Result<Address, DomainError> {
    if raw.len() != 42 || !raw.starts_with("0x") {
        return Err(DomainError::InvalidAddress(raw.to_owned()));
    }
    let addr = Address::parse_checksummed(raw, None)
        .map_err(|_| DomainError::InvalidAddress(raw.to_owned()))?;
    Ok(addr)
}

/// Distinguishes native chain gas currency from ERC-20 / receipt token contracts.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EVM asset kind ontology separating native ETH from contract tokens"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetKind {
    /// Native chain currency (e.g., ETH on Ethereum Mainnet or Base — distinct from WETH!).
    Native,
    /// Token contract identified by its 20-byte EVM address.
    Erc20(Address),
}

/// Canonical typed asset identifier: `<decimal_chain_id>:native` or
/// `<decimal_chain_id>:<EIP-55 checksummed 0xAddress>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId {
    /// Chain on which this asset exists.
    pub chain: Chain,
    /// Native gas currency or token contract address.
    pub kind: AssetKind,
}

impl AssetId {
    /// Constructs a native-currency [`AssetId`] for `chain`.
    #[must_use]
    pub const fn native(chain: Chain) -> Self {
        Self {
            chain,
            kind: AssetKind::Native,
        }
    }

    /// Constructs a contract-token [`AssetId`] for `(chain, address)`.
    #[must_use]
    pub const fn erc20(chain: Chain, address: Address) -> Self {
        Self {
            chain,
            kind: AssetKind::Erc20(address),
        }
    }

    /// Strictly parses `<decimal_chain_id>:native` or `<decimal_chain_id>:<EIP-55 address>`.
    ///
    /// Rejects chain names, leading zeroes on chain IDs, missing `0x`, and invalid EIP-55
    /// checksums.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidAssetId`], [`DomainError::UnsupportedChainId`], or
    /// [`DomainError::InvalidAddress`].
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let Some((chain_part, rest)) = raw.split_once(':') else {
            return Err(DomainError::InvalidAssetId(raw.to_owned()));
        };
        if chain_part.is_empty()
            || (chain_part.len() > 1 && chain_part.starts_with('0'))
            || !chain_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DomainError::InvalidAssetId(raw.to_owned()));
        }
        let chain_num = chain_part
            .parse::<u64>()
            .map_err(|_| DomainError::InvalidAssetId(raw.to_owned()))?;
        let chain = Chain::from_chain_id(chain_num)?;

        if rest == "native" {
            return Ok(Self::native(chain));
        }
        let addr = parse_eip55_address(rest)?;
        Ok(Self::erc20(chain, addr))
    }
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            AssetKind::Native => write!(f, "{}:native", self.chain.chain_id().0),
            AssetKind::Erc20(addr) => {
                write!(f, "{}:{}", self.chain.chain_id().0, addr.to_checksum(None))
            }
        }
    }
}

impl Serialize for AssetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AssetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Receipt standard distinguishing fungible ERC-20 shares from non-fungible CLMM ERC-721 NFTs
/// (enforcing `E3023` so raw Slipstream NFTs can never enter ERC-20 Pendle SY slots).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed onchain receipt standard ontology for static composability checks"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStandard {
    /// Native gas currency.
    Native,
    /// Fungible ERC-20 token or LP share.
    Erc20Fungible,
    /// Fungible ERC-4626 tokenized vault share.
    Erc4626Share,
    /// Non-fungible ERC-721 concentrated liquidity NFT (`UniV3` / Slipstream).
    Erc721Nft,
    /// Singleton ERC-6909 claim balance (Uniswap v4).
    Erc6909,
    /// Rebasing ERC-20 token (e.g., Aave aToken / Lido stETH).
    RebasingToken,
    /// Non-transferable lending liability debt unit.
    DebtToken,
    /// In-flight cross-chain bridge settlement intent.
    BridgeIntent,
}

/// Closed protocol identifier covering the Top-50 `DeFi` catalog (`SPEC-05`) and infrastructure
/// primitives in `contracts/manifest.toml`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Top-50 protocol registry ontology for static enum dispatch"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolId {
    /// Wrapped Ether (WETH9 / OP Stack predeploy).
    Weth,
    /// Aerodrome v2 volatile/stable AMM + gauges (Base).
    AerodromeV2,
    /// Aerodrome Slipstream concentrated liquidity (Base).
    AerodromeSlipstream,
    /// Velodrome v2 AMM + gauges (Optimism).
    VelodromeV2,
    /// Velodrome Slipstream concentrated liquidity (Optimism).
    VelodromeSlipstream,
    /// Aave v2 lending pool (Mainnet).
    AaveV2,
    /// Aave v3 lending pools.
    AaveV3,
    /// Aave v4 Liquidity Hub + Spoke architecture.
    AaveV4,
    /// Moonwell core Comptroller + mTokens (Base).
    MoonwellCore,
    /// Moonwell curated `MetaMorpho` vaults (Base).
    MoonwellMetaMorpho,
    /// Beefy Vault v7 auto-compounders.
    BeefyV7,
    /// Beefy Cowcentrated CLM ERC-20 wrappers.
    BeefyClm,
    /// Pendle v3/v4 yield tokenization (Router Diamond, Market, SY, PT, YT).
    PendleV4,
    /// Spectra v2 yield tokenization.
    SpectraV2,
    /// Makina Machine / Caliber / Depositor / Redeemer / `SecurityModule`.
    Makina,
    /// Uniswap v2.
    UniswapV2,
    /// Uniswap v3.
    UniswapV3,
    /// Uniswap v4 singleton `PoolManager` + hooks.
    UniswapV4,
    /// Morpho Blue isolated lending.
    MorphoBlue,
    /// `MetaMorpho` ERC-4626 lending vaults.
    MetaMorpho,
    /// Curve StableSwap-NG.
    CurveStableSwapNg,
    /// Curve `CryptoSwap` (Two/TriCrypto-NG).
    CurveCryptoSwap,
    /// Balancer v2 weighted/stable vaults.
    BalancerV2,
    /// Balancer v3 singleton vault.
    BalancerV3,
    /// Lido stETH / wstETH liquid staking.
    Lido,
    /// Spark (`SparkLend` / sUSDS / sDAI).
    Spark,
    /// Compound v3 Comet.
    CompoundV3,
    /// Fluid (Instadapp lending & DEX).
    Fluid,
    /// Euler v2 (EVK + EVC).
    EulerV2,
    /// Sky / Maker (USDS / sUSDS).
    Sky,
    /// Ethena (`USDe` / sUSDe).
    Ethena,
    /// Ether.fi (eETH / weETH).
    EtherFi,
    /// Rocket Pool (rETH).
    RocketPool,
    /// Coinbase Wrapped (cbETH / cbBTC).
    CoinbaseWrapped,
    /// Usual (USD0 / USD0++).
    Usual,
    /// Lombard (LBTC).
    Lombard,
    /// Convex Finance.
    Convex,
    /// Aura Finance.
    Aura,
    /// Yearn v3 vaults.
    YearnV3,
    /// Frax (sfrxETH / Fraxlend / sFRAX).
    Frax,
    /// Silo Finance isolated lending.
    Silo,
    /// Gearbox v3 credit accounts.
    Gearbox,
    /// Maverick v2 AMM.
    MaverickV2,
    /// `PancakeSwap` v3.
    PancakeSwapV3,
    /// `SushiSwap` v2/v3.
    SushiSwap,
    /// Seamless Protocol (Base).
    Seamless,
    /// Extra Finance.
    ExtraFinance,
    /// Curve `LlamaLend` (crvUSD).
    CurveLlamaLend,
    /// Gyroscope E-CLP.
    Gyroscope,
    /// Across v3 intent bridge.
    AcrossV3,
    /// Circle CCTP v2 burn/mint USDC bridge.
    CctpV2,
    /// Stargate v2 OFT bridge.
    StargateV2,
    /// Chainlink CCIP messaging/token bridge.
    ChainlinkCcip,
    /// Everclear clearing bridge.
    Everclear,
    /// Relay solver bridge.
    Relay,
    /// Hyperlane messaging bridge.
    Hyperlane,
    /// OP `SuperchainERC20` bridge.
    SuperchainErc20,
    /// Native OP Stack L1/L2 `StandardBridge`.
    OpStackNativeBridge,
    /// Canonical Multicall3 execution batcher.
    Multicall3,
    /// Canonical Permit2 allowance router.
    Permit2,
}

impl ProtocolId {
    /// Stable wire and canonical-hash tag independent of Rust enum declaration order.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Weth => "weth",
            Self::AerodromeV2 => "aerodrome_v2",
            Self::AerodromeSlipstream => "aerodrome_slipstream",
            Self::VelodromeV2 => "velodrome_v2",
            Self::VelodromeSlipstream => "velodrome_slipstream",
            Self::AaveV2 => "aave_v2",
            Self::AaveV3 => "aave_v3",
            Self::AaveV4 => "aave_v4",
            Self::MoonwellCore => "moonwell_core",
            Self::MoonwellMetaMorpho => "moonwell_metamorpho",
            Self::BeefyV7 => "beefy_v7",
            Self::BeefyClm => "beefy_clm",
            Self::PendleV4 => "pendle_v4",
            Self::SpectraV2 => "spectra_v2",
            Self::Makina => "makina",
            Self::UniswapV2 => "uniswap_v2",
            Self::UniswapV3 => "uniswap_v3",
            Self::UniswapV4 => "uniswap_v4",
            Self::MorphoBlue => "morpho_blue",
            Self::MetaMorpho => "metamorpho",
            Self::CurveStableSwapNg => "curve_stableswap_ng",
            Self::CurveCryptoSwap => "curve_cryptoswap",
            Self::BalancerV2 => "balancer_v2",
            Self::BalancerV3 => "balancer_v3",
            Self::Lido => "lido",
            Self::Spark => "spark",
            Self::CompoundV3 => "compound_v3",
            Self::Fluid => "fluid",
            Self::EulerV2 => "euler_v2",
            Self::Sky => "sky",
            Self::Ethena => "ethena",
            Self::EtherFi => "etherfi",
            Self::RocketPool => "rocket_pool",
            Self::CoinbaseWrapped => "coinbase_wrapped",
            Self::Usual => "usual",
            Self::Lombard => "lombard",
            Self::Convex => "convex",
            Self::Aura => "aura",
            Self::YearnV3 => "yearn_v3",
            Self::Frax => "frax",
            Self::Silo => "silo",
            Self::Gearbox => "gearbox",
            Self::MaverickV2 => "maverick_v2",
            Self::PancakeSwapV3 => "pancakeswap_v3",
            Self::SushiSwap => "sushiswap",
            Self::Seamless => "seamless",
            Self::ExtraFinance => "extra_finance",
            Self::CurveLlamaLend => "curve_llamalend",
            Self::Gyroscope => "gyroscope",
            Self::AcrossV3 => "across_v3",
            Self::CctpV2 => "cctp_v2",
            Self::StargateV2 => "stargate_v2",
            Self::ChainlinkCcip => "chainlink_ccip",
            Self::Everclear => "everclear",
            Self::Relay => "relay",
            Self::Hyperlane => "hyperlane",
            Self::SuperchainErc20 => "superchain_erc20",
            Self::OpStackNativeBridge => "op_stack_native_bridge",
            Self::Multicall3 => "multicall3",
            Self::Permit2 => "permit2",
        }
    }

    /// Parses a canonical [`ProtocolId`] tag string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnknownProtocol`] if `tag` is unrecognized.
    pub fn from_tag(tag: &str) -> Result<Self, DomainError> {
        match tag {
            "weth" => Ok(Self::Weth),
            "aerodrome_v2" => Ok(Self::AerodromeV2),
            "aerodrome_slipstream" => Ok(Self::AerodromeSlipstream),
            "velodrome_v2" => Ok(Self::VelodromeV2),
            "velodrome_slipstream" => Ok(Self::VelodromeSlipstream),
            "aave_v2" => Ok(Self::AaveV2),
            "aave_v3" => Ok(Self::AaveV3),
            "aave_v4" => Ok(Self::AaveV4),
            "moonwell_core" => Ok(Self::MoonwellCore),
            "moonwell_metamorpho" => Ok(Self::MoonwellMetaMorpho),
            "beefy_v7" => Ok(Self::BeefyV7),
            "beefy_clm" => Ok(Self::BeefyClm),
            "pendle_v4" => Ok(Self::PendleV4),
            "spectra_v2" => Ok(Self::SpectraV2),
            "makina" => Ok(Self::Makina),
            "uniswap_v2" => Ok(Self::UniswapV2),
            "uniswap_v3" => Ok(Self::UniswapV3),
            "uniswap_v4" => Ok(Self::UniswapV4),
            "morpho_blue" => Ok(Self::MorphoBlue),
            "metamorpho" => Ok(Self::MetaMorpho),
            "curve_stableswap_ng" => Ok(Self::CurveStableSwapNg),
            "curve_cryptoswap" => Ok(Self::CurveCryptoSwap),
            "balancer_v2" => Ok(Self::BalancerV2),
            "balancer_v3" => Ok(Self::BalancerV3),
            "lido" => Ok(Self::Lido),
            "spark" => Ok(Self::Spark),
            "compound_v3" => Ok(Self::CompoundV3),
            "fluid" => Ok(Self::Fluid),
            "euler_v2" => Ok(Self::EulerV2),
            "sky" => Ok(Self::Sky),
            "ethena" => Ok(Self::Ethena),
            "etherfi" => Ok(Self::EtherFi),
            "rocket_pool" => Ok(Self::RocketPool),
            "coinbase_wrapped" => Ok(Self::CoinbaseWrapped),
            "usual" => Ok(Self::Usual),
            "lombard" => Ok(Self::Lombard),
            "convex" => Ok(Self::Convex),
            "aura" => Ok(Self::Aura),
            "yearn_v3" => Ok(Self::YearnV3),
            "frax" => Ok(Self::Frax),
            "silo" => Ok(Self::Silo),
            "gearbox" => Ok(Self::Gearbox),
            "maverick_v2" => Ok(Self::MaverickV2),
            "pancakeswap_v3" => Ok(Self::PancakeSwapV3),
            "sushiswap" => Ok(Self::SushiSwap),
            "seamless" => Ok(Self::Seamless),
            "extra_finance" => Ok(Self::ExtraFinance),
            "curve_llamalend" => Ok(Self::CurveLlamaLend),
            "gyroscope" => Ok(Self::Gyroscope),
            "across_v3" => Ok(Self::AcrossV3),
            "cctp_v2" => Ok(Self::CctpV2),
            "stargate_v2" => Ok(Self::StargateV2),
            "chainlink_ccip" => Ok(Self::ChainlinkCcip),
            "everclear" => Ok(Self::Everclear),
            "relay" => Ok(Self::Relay),
            "hyperlane" => Ok(Self::Hyperlane),
            "superchain_erc20" => Ok(Self::SuperchainErc20),
            "op_stack_native_bridge" => Ok(Self::OpStackNativeBridge),
            "multicall3" => Ok(Self::Multicall3),
            "permit2" => Ok(Self::Permit2),
            other => Err(DomainError::UnknownProtocol(other.to_owned())),
        }
    }
}

impl fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl Serialize for ProtocolId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.tag())
    }
}

impl<'de> Deserialize<'de> for ProtocolId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_tag(&raw).map_err(de::Error::custom)
    }
}

/// Protocol and contract archetype taxonomy covering `SPEC-05` and every entry in
/// `contracts/manifest.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtocolArchetype {
    /// WETH9 / wrapped native token.
    WrappedNative,
    /// ERC-4626 tokenized vault.
    Erc4626Vault,
    /// Auto-compounding vault (Beefy v7).
    AutoCompounderVault,
    /// Dual-asset Cowcentrated CLM vault (Beefy CLM).
    CowcentratedClmVault,
    /// Cowcentrated CLM strategy beacon.
    CowcentratedClmStrategy,
    /// Constant-product AMM router/factory (Uniswap v2).
    ConstantProductAmm,
    /// Constant-product AMM pair instance.
    ConstantProductAmmPool,
    /// Solidly volatile/stable AMM router/factory (Aerodrome/Velodrome v2).
    SolidlyAmm,
    /// Solidly AMM pool instance.
    SolidlyAmmPool,
    /// Solidly factory registry.
    SolidlyFactoryRegistry,
    /// Uniswap v3 style CLMM manager/factory/router.
    ClmmV3,
    /// Uniswap v3 style CLMM pool instance.
    ClmmV3Pool,
    /// Solidly Slipstream CLMM manager/factory/router.
    ClmmSolidly,
    /// Solidly Slipstream CLMM pool instance.
    ClmmSolidlyPool,
    /// Uniswap v4 singleton `PoolManager` / hooks.
    SingletonHookAmm,
    /// Curve StableSwap-NG factory/router.
    StableSwapNg,
    /// Curve StableSwap-NG pool instance.
    StableSwapNgPool,
    /// Curve `CryptoSwap` AMM.
    CryptoSwapAmm,
    /// Balancer v2/v3 singleton vault AMM.
    SingletonVaultAmm,
    /// Universal Router multi-venue swap executor.
    UniversalRouter,
    /// Aave v2/v3 lending pool.
    LendingPool,
    /// Aave v4 Liquidity Hub.
    LendingLiquidityHub,
    /// Aave v4 Spoke.
    LendingSpoke,
    /// Lending addresses provider / registry.
    LendingRegistry,
    /// Lending data provider.
    LendingDataProvider,
    /// Compound v2 / Moonwell Comptroller.
    CompoundV2Lending,
    /// Compound v2 / Moonwell mToken market.
    CompoundV2MToken,
    /// Compound v3 Comet.
    CompoundV3Comet,
    /// Morpho Blue singleton lending.
    SingletonLending,
    /// Euler v2 / Silo / Gearbox vault lending.
    VaultLending,
    /// Yield tokenization router (Pendle / Spectra).
    YieldTokenizationRouter,
    /// Yield tokenization factory/registry.
    YieldTokenizationFactory,
    /// Yield tokenization AMM market.
    YieldTokenizationMarket,
    /// Standardized Yield (SY) wrapper.
    StandardizedYield,
    /// Principal Token (PT).
    PrincipalToken,
    /// Yield Token (YT).
    YieldToken,
    /// Liquid staking / restaking token (Lido wstETH, rETH, weETH).
    LiquidStaking,
    /// Makina Machine vault.
    MakinaMachineVault,
    /// Makina Caliber (`MakinaVM`) engine.
    MakinaCaliberVM,
    /// Makina Depositor / Redeemer periphery.
    MakinaPeriphery,
    /// Makina `HubPeripheryRegistry`.
    MakinaRegistry,
    /// Makina `SecurityModule`.
    MakinaSecurityModule,
    /// ve(3,3) gauge voter.
    Ve33GaugeVoter,
    /// ve(3,3) staking gauge.
    Ve33Gauge,
    /// Incentive reward distributor.
    IncentiveDistributor,
    /// Onchain price / TWAP oracle.
    PriceOracle,
    /// Canonical Multicall3 batcher.
    ExecutionBatcher,
    /// Canonical Permit2 allowance router.
    AllowanceRouter,
    /// Intent-based cross-chain bridge (Across v3).
    IntentBridge,
    /// Burn/mint stablecoin bridge (CCTP v2).
    BurnMintBridge,
    /// OFT liquidity bridge (Stargate v2).
    OftLiquidityBridge,
    /// General cross-chain messaging bridge (Chainlink CCIP).
    MessagingBridge,
    /// Clearing settlement bridge (Everclear).
    ClearingBridge,
    /// Solver-based cross-chain bridge (Relay).
    SolverBridge,
    /// Native rollup standard bridge (OP Stack / Superchain).
    NativeRollupBridge,
    /// `HpmPostConditionGuard`, the first-party inclusion-time post-condition guard (design §11.5).
    PostConditionGuard,
    /// Deterministic `CREATE2` deployment proxy (`0x4e59…956C`), the guard's factory.
    DeterministicDeployer,
    /// Vote-escrow staking: the ERC-721 collection whose tokens lock a governance token for
    /// voting power, and the token it locks.
    VoteEscrowStake,
    /// Command-byte batch router (one call runs an encoded command list), with the libraries it
    /// links and runs by `DELEGATECALL` and its route quoter: all part of a batch's code identity.
    CommandRouter,
    /// Smart-contract account code: the Safe singleton its proxies delegate to, and the modules a
    /// Safe runs (fallback handler, simulation accessor).
    SmartAccount,
    /// Factory that deploys smart-account proxies (Safe `SafeProxyFactory`).
    SmartAccountFactory,
    /// Batch library a smart account `DELEGATECALL`s to run a list of plain `CALL`s, refusing a
    /// nested `DELEGATECALL` (Safe `MultiSendCallOnly`).
    MultiSendCallOnly,
    /// Code an EIP-7702 delegated account may designate. Only a pinned delegate makes such an
    /// account acceptable (DD-37); no delegate is pinned yet.
    Eip7702Delegate,
    /// A Base predeploy or native precompile, pinned at a block: its code changes only with a
    /// network upgrade, so every Base observation compares it (design §5.9).
    BasePredeploy,
}

#[cfg(test)]
mod tests {
    use super::ProtocolArchetype;

    /// The manifest spells an archetype by its variant name (`archetype = "SmartAccount"`), and
    /// the registry parses it through serde: every pin kind of design §5.11 round-trips.
    #[test]
    fn pin_archetypes_round_trip_by_their_manifest_names() {
        let named = [
            (ProtocolArchetype::PostConditionGuard, "PostConditionGuard"),
            (
                ProtocolArchetype::DeterministicDeployer,
                "DeterministicDeployer",
            ),
            (ProtocolArchetype::VoteEscrowStake, "VoteEscrowStake"),
            (ProtocolArchetype::CommandRouter, "CommandRouter"),
            (ProtocolArchetype::SmartAccount, "SmartAccount"),
            (
                ProtocolArchetype::SmartAccountFactory,
                "SmartAccountFactory",
            ),
            (ProtocolArchetype::MultiSendCallOnly, "MultiSendCallOnly"),
            (ProtocolArchetype::Eip7702Delegate, "Eip7702Delegate"),
            (ProtocolArchetype::BasePredeploy, "BasePredeploy"),
        ];
        for (archetype, name) in named {
            let json = serde_json::to_string(&archetype).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let parsed: ProtocolArchetype = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, archetype);
        }
    }

    /// An archetype the taxonomy does not name is refused, so a typo in the manifest cannot load.
    #[test]
    fn an_unknown_archetype_name_is_refused() {
        assert!(serde_json::from_str::<ProtocolArchetype>("\"SafeSingleton\"").is_err());
        assert!(serde_json::from_str::<ProtocolArchetype>("\"smart_account\"").is_err());
    }
}
