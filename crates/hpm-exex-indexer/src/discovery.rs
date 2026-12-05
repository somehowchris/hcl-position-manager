//! Universal Exchange, Bridge & Protocol Discovery Engine with Anti-Honeypot Quarantine
//! (`SPEC-15 §3.1`, `ADR-030`).
//!
//! Covers all **29 HPM AMM wire ABIs (`14` `PoolKindTag` partitions)** plus dynamic child-factory
//! expansion (`FactoryRegistry.Approve`, Curve `AddressProviderNG.AddressModified`) and Tier-2
//! unknown `CREATE`/`CREATE2` bytecode fingerprinting (`SelectorFingerprint(u128)`).
//!
//! Enforces strict fail-closed safety invariants:
//! - **`E3033` (`SELFDESTRUCT` scan):** Every newly discovered contract AND its resolved
//!   proxy/clone implementation MUST pass [`scan_evm_bytecode_for_selfdestruct`].
//! - **`E3034` (EIP-7702 guard):** Rejects any 23-byte `0xef0100` EOA designator masquerading as
//!   a pool or vault contract.
//! - **`HOOK_SAFE` gating:** Uniswap v4 / `PancakeSwap` Infinity pools with unknown non-zero hooks
//!   receive [`HookPolicy::Denied`] (`SAFETY_FLAG_HOOK_SAFE` cleared, excluded from
//!   `PoolBitmaps::hook_safe_pools`).
//! - **Anti-Honeypot Quarantine (`W9250`):** Unknown Tier-2 heuristic discoveries enter
//!   [`DiscoveryTrustTier::UnverifiedHeuristic`] and are **NEVER** admitted to
//!   `PoolBitmaps::active_pools` without explicit pin/allowlist!

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, keccak256};
use alloy_sol_types::{SolCall, SolEvent, sol};
use hashbrown::HashMap;
use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, CanonicalStateReader, CommittedReceiptLog,
    DiscoveredEntityEvent, DiscoveredEntityKind, DiscoveryTrustTier, ProtocolRiskKind,
    ProtocolRiskSignal, RiskSeverity,
};
use hpm_indexer::ComposedDiscoveryVenue;
use hpm_pool_state::{
    AddressBytes, B256Bytes, HookPolicy, PoolFlags, PoolKindTag, PoolVenueMeta, UniV4PoolKey,
};
use hpm_protocols::abi::{
    pendle as pendle_abi, solidly_cl as solidly_cl_abi, solidly_v2 as solidly_v2_abi,
    tier2 as tier2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::amm_registry::{
    AMM_VENUES, AmmVenueDescriptor, SINGLETON_GROUP_NONE, gas_profile_for_wire_abi,
};
use hpm_protocols::math::univ4::{
    AllowlistedHookEntry, HookBytecodeStatus, classify_hook_policy, compute_pool_id,
};
use hpm_registry::{
    ContractRegistry, extract_eip1167_clone_target, extract_eip7702_delegate,
    scan_evm_bytecode_for_selfdestruct,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, SimStateRead, SimulationBlockMode,
};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;

use crate::error::{ExExIndexerError, ExExIndexerWarning};
use crate::extract::{
    BlockExtractionResult, Channel1LogKind, CreatedContractSignal, factory_registry_approve_topic,
};

/// Maximum number of unknown Tier-2 `CREATE`/`CREATE2` contracts probed per block (`SPEC-15 §3.1`).
pub const MAX_UNKNOWN_PROBES_PER_BLOCK: usize = 16;

/// Bounded gas limit for Tier-2 local-MDBX `STATICCALL` selector probes (`SPEC-15 §3.1`).
pub const TIER2_PROBE_GAS_LIMIT: u64 = 200_000;

/// Safety flag bit 0: contract and resolved implementation passed `E3033` `SELFDESTRUCT` scan.
pub const SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT: u8 = 1 << 0;

/// Safety flag bit 1: pool is hookless or uses an allowlisted deterministic hook (`HOOK_SAFE`).
pub const SAFETY_FLAG_HOOK_SAFE: u8 = 1 << 1;

/// Safety flag bit 2: contract bytecode is NOT an EIP-7702 delegated EOA (`E3034`).
pub const SAFETY_FLAG_NON_7702: u8 = 1 << 2;

/// Combined clean non-hook-restricted safety bitmask.
pub const SAFETY_FLAGS_ALL_CLEAN: u8 =
    SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT | SAFETY_FLAG_HOOK_SAFE | SAFETY_FLAG_NON_7702;

/// Domain separator for deterministic 32-byte discovered entity keys.
const ENTITY_KEY_DOMAIN: &[u8] = b"hpm.exex.entity_key.v1";

#[expect(
    clippy::struct_field_names,
    reason = "Solidity ABI event field names match canonical on-chain contract event signatures verbatim"
)]
mod disc_sol {
    use super::sol;

    sol! {
        // Dynamic child-factory approval (Solidly / Aero.xyz FactoryRegistry)
        event Approve(address indexed poolFactory, address indexed votingRewardsFactory, address indexed gaugeFactory);
        // Curve AddressProviderNG dynamic registry update
        event AddressModified(uint256 indexed id, address newAddress, uint256 version);
        // Algebra pool creation
        event Pool(address indexed token0, address indexed token1, address pool);
        // Balancer V2/V3 & CoW AMM pool creation
        event PoolRegistered(bytes32 indexed poolId, address indexed poolAddress, uint8 specialization);
        event PoolInitialized(address indexed pool);
        event LOG_NEW_POOL(address indexed caller, address indexed pool);
        // Trader Joe / LFJ Liquidity Book v2.1/v2.2
        event LBPairCreated(address indexed tokenX, address indexed tokenY, uint256 indexed binStep, address LBPair, uint256 pid);
        // Curve MetaPool
        event MetaPoolDeployed(address coin, address base_pool, uint256 A, uint256 fee, address deployer);

        // Tier-2 local-MDBX bounded STATICCALL view probes
        function token0() external view returns (address);
        function token1() external view returns (address);
        function asset() external view returns (address);
    }
}

/// Static bytecode function-selector bitmask extracted in a single opcode scan (`SPEC-15 §3.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SelectorFingerprint(pub u128);

impl SelectorFingerprint {
    // Constant-product pair selectors
    /// `getReserves()` (`0x0902f1ac`)
    pub const BIT_GET_RESERVES: u128 = 1 << 0;
    /// `token0()` (`0x0dfe1681`)
    pub const BIT_TOKEN0: u128 = 1 << 1;
    /// `token1()` (`0xd21220a7`)
    pub const BIT_TOKEN1: u128 = 1 << 2;
    /// `swap(uint256,uint256,address,bytes)` (`0x022c0d9f`)
    pub const BIT_V2_SWAP: u128 = 1 << 3;
    /// `stable()` (`0x22be3de1`)
    pub const BIT_SOLIDLY_STABLE: u128 = 1 << 4;

    // CLMM pool selectors
    /// `slot0()` (`0x3850c7bd`)
    pub const BIT_SLOT0: u128 = 1 << 5;
    /// `liquidity()` (`0x1a686502`)
    pub const BIT_LIQUIDITY: u128 = 1 << 6;
    /// `tickSpacing()` (`0xd0c93a7c`)
    pub const BIT_TICK_SPACING: u128 = 1 << 7;
    /// `ticks(int24)` (`0xf30dba93`)
    pub const BIT_TICKS: u128 = 1 << 8;
    /// `tickBitmap(int16)` (`0x5339c296`)
    pub const BIT_TICK_BITMAP: u128 = 1 << 9;

    // ERC-4626 vault selectors
    /// `asset()` (`0x38d52e0f`)
    pub const BIT_ASSET: u128 = 1 << 10;
    /// `totalAssets()` (`0x01e1d114`)
    pub const BIT_TOTAL_ASSETS: u128 = 1 << 11;
    /// `convertToAssets(uint256)` (`0x07a2d13a`)
    pub const BIT_CONVERT_TO_ASSETS: u128 = 1 << 12;
    /// `previewDeposit(uint256)` (`0xef8b30f7`)
    pub const BIT_PREVIEW_DEPOSIT: u128 = 1 << 13;
    /// `previewRedeem(uint256)` (`0x4cdad506`)
    pub const BIT_PREVIEW_REDEEM: u128 = 1 << 14;

    // Curve-compatible selectors
    /// `coins(uint256)` (`0xc6610657`)
    pub const BIT_CURVE_COINS: u128 = 1 << 15;
    /// `balances(uint256)` (`0x4903b0d1`)
    pub const BIT_CURVE_BALANCES: u128 = 1 << 16;
    /// `A()` (`0xf446c1d0`)
    pub const BIT_CURVE_A: u128 = 1 << 17;

    // Discrete-bin (Liquidity Book) selectors
    /// `getActiveId()` (`0x7b4c9b2e` / LB v2.1 `0x052882f9`)
    pub const BIT_LB_ACTIVE_ID: u128 = 1 << 18;
    /// `getBinStep()` (`0x3f4384e0`)
    pub const BIT_LB_BIN_STEP: u128 = 1 << 19;
    /// `getBin(uint24)` (`0x0b79d6c0`)
    pub const BIT_LB_GET_BIN: u128 = 1 << 20;

    /// Returns `true` iff every bit in `mask` is set in this fingerprint.
    #[must_use]
    pub const fn contains(self, mask: u128) -> bool {
        (self.0 & mask) == mask
    }

    /// Classifies an unknown contract's static selector fingerprint into its heuristic
    /// `(PoolKindTag, SwapWireAbi)` pair, or `None` if it does not match a known AMM/vault family.
    #[must_use]
    pub const fn classify_heuristic_pool_kind(self) -> Option<(PoolKindTag, SwapWireAbi)> {
        let clmm_mask: u128 = Self::BIT_SLOT0 | Self::BIT_LIQUIDITY | Self::BIT_TICK_SPACING;
        let v2_mask: u128 = Self::BIT_GET_RESERVES | Self::BIT_TOKEN0 | Self::BIT_TOKEN1;
        let erc4626_mask: u128 =
            Self::BIT_ASSET | Self::BIT_TOTAL_ASSETS | Self::BIT_CONVERT_TO_ASSETS;
        let curve_mask: u128 = Self::BIT_CURVE_COINS | Self::BIT_CURVE_BALANCES | Self::BIT_CURVE_A;
        let lb_mask: u128 = Self::BIT_LB_ACTIVE_ID | Self::BIT_LB_BIN_STEP | Self::BIT_LB_GET_BIN;

        if self.contains(clmm_mask) {
            return Some((PoolKindTag::UniV3, SwapWireAbi::UniV3Router02));
        }
        if self.contains(v2_mask) {
            if self.contains(Self::BIT_SOLIDLY_STABLE) {
                return Some((PoolKindTag::AeroV2, SwapWireAbi::SolidlyV2));
            }
            return Some((PoolKindTag::UniV2, SwapWireAbi::UniV2));
        }
        if self.contains(erc4626_mask) {
            return Some((PoolKindTag::Erc4626, SwapWireAbi::Erc4626Vault));
        }
        if self.contains(curve_mask) {
            return Some((PoolKindTag::CurveNg, SwapWireAbi::CurveNgReceiver));
        }
        if self.contains(lb_mask) {
            return Some((PoolKindTag::DiscreteBin, SwapWireAbi::LiquidityBook));
        }
        None
    }
}

/// Scans EVM runtime bytecode in a single linear pass (skipping `PUSH1..PUSH32` immediates) and
/// extracts known `PUSH4 <4-byte selector>` dispatch selectors into a [`SelectorFingerprint`].
#[must_use]
pub fn scan_bytecode_selectors(runtime_bytecode: &[u8]) -> SelectorFingerprint {
    let mut bits: u128 = 0;
    let mut pc: usize = 0;
    while let Some(&opcode) = runtime_bytecode.get(pc) {
        if opcode == 0x63 {
            // PUSH4: next 4 bytes are a 4-byte immediate (often a Solidity function selector).
            if let Some(sel_slice) =
                runtime_bytecode.get(pc.saturating_add(1)..pc.saturating_add(5))
                && let Ok(sel) = <[u8; 4]>::try_from(sel_slice)
            {
                bits |= selector_to_bit(sel);
            }
            pc = pc.saturating_add(5);
            continue;
        }
        let step: usize = if (0x60..=0x7F).contains(&opcode) {
            usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
        } else {
            1
        };
        pc = pc.saturating_add(step);
    }
    SelectorFingerprint(bits)
}

const fn selector_to_bit(sel: [u8; 4]) -> u128 {
    match sel {
        [0x09, 0x02, 0xf1, 0xac] => SelectorFingerprint::BIT_GET_RESERVES,
        [0x0d, 0xfe, 0x16, 0x81] => SelectorFingerprint::BIT_TOKEN0,
        [0xd2, 0x12, 0x20, 0xa7] => SelectorFingerprint::BIT_TOKEN1,
        [0x02, 0x2c, 0x0d, 0x9f] => SelectorFingerprint::BIT_V2_SWAP,
        [0x22, 0xbe, 0x3d, 0xe1] => SelectorFingerprint::BIT_SOLIDLY_STABLE,
        [0x38, 0x50, 0xc7, 0xbd] => SelectorFingerprint::BIT_SLOT0,
        [0x1a, 0x68, 0x65, 0x02] => SelectorFingerprint::BIT_LIQUIDITY,
        [0xd0, 0xc9, 0x3a, 0x7c] => SelectorFingerprint::BIT_TICK_SPACING,
        [0xf3, 0x0d, 0xba, 0x93] => SelectorFingerprint::BIT_TICKS,
        [0x53, 0x39, 0xc2, 0x96] => SelectorFingerprint::BIT_TICK_BITMAP,
        [0x38, 0xd5, 0x2e, 0x0f] => SelectorFingerprint::BIT_ASSET,
        [0x01, 0xe1, 0xd1, 0x14] => SelectorFingerprint::BIT_TOTAL_ASSETS,
        [0x07, 0xa2, 0xd1, 0x3a] => SelectorFingerprint::BIT_CONVERT_TO_ASSETS,
        [0xef, 0x8b, 0x30, 0xf7] => SelectorFingerprint::BIT_PREVIEW_DEPOSIT,
        [0x4c, 0xda, 0xd5, 0x06] => SelectorFingerprint::BIT_PREVIEW_REDEEM,
        [0xc6, 0x61, 0x06, 0x57] => SelectorFingerprint::BIT_CURVE_COINS,
        [0x49, 0x03, 0xb0, 0xd1] => SelectorFingerprint::BIT_CURVE_BALANCES,
        [0xf4, 0x46, 0xc1, 0xd0] => SelectorFingerprint::BIT_CURVE_A,
        [0x7b, 0x4c, 0x9b, 0x2e] | [0x05, 0x28, 0x82, 0xf9] => {
            SelectorFingerprint::BIT_LB_ACTIVE_ID
        }
        [0x3f, 0x43, 0x84, 0xe0] => SelectorFingerprint::BIT_LB_BIN_STEP,
        [0x0b, 0x79, 0xd6, 0xc0] => SelectorFingerprint::BIT_LB_GET_BIN,
        _ => 0,
    }
}

/// Durable provenance record stored for every discovered entity (`SPEC-15 §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityRecord {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the entity was discovered.
    pub block_number: u64,
    /// Block hash where the entity was discovered.
    pub block_hash: B256Bytes,
    /// Transaction hash that created or registered the entity.
    pub tx_hash: B256Bytes,
    /// Runtime bytecode keccak256 hash of the entity address.
    pub codehash: B256Bytes,
    /// Resolved proxy or EIP-1167 clone implementation address, if applicable.
    pub impl_address: Option<AddressBytes>,
    /// Resolved implementation runtime bytecode hash, if applicable.
    pub impl_codehash: Option<B256Bytes>,
    /// Bit 0: clean no `SELFDESTRUCT` (`E3033`), bit 1: `HOOK_SAFE`, bit 2: non-EIP-7702 (`E3034`).
    pub safety_flags: u8,
    /// Structured entity metadata.
    pub entity: DiscoveredEntityKind,
}

/// Initial liquidity observation used when computing [`PoolFlags`] for a newly discovered pool.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state initial liquidity flag avoiding bool function parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitialLiquidity {
    /// Pool currently has zero observed liquidity (`PoolFlags::ACTIVE` left unset).
    Empty,
    /// Pool has observed non-zero liquidity (`PoolFlags::ACTIVE` set iff trust & safety pass).
    NonZero,
}

impl DiscoveredEntityRecord {
    /// Returns `true` iff this entity is permitted to enter `PoolBitmaps::active_pools`
    /// (requires verified provenance, zero `SELFDESTRUCT`, and non-EIP-7702 code).
    #[must_use]
    pub const fn is_active_pool_eligible(&self) -> bool {
        let clean = (self.safety_flags & SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT) != 0
            && (self.safety_flags & SAFETY_FLAG_NON_7702) != 0;
        if !clean {
            return false;
        }
        match &self.entity {
            DiscoveredEntityKind::AmmPool { trust_tier, .. } => trust_tier.is_routing_eligible(),
            _ => false,
        }
    }

    /// Derives [`PoolFlags`] for inserting this discovered AMM pool into `PoolSnapshot` v8.
    ///
    /// Enforces:
    /// - `UnverifiedHeuristic` pools NEVER receive `PoolFlags::ACTIVE` or
    ///   `PoolFlags::VERIFIED_CODEHASH` (quarantined from `PoolBitmaps::active_pools`!).
    /// - Pools failing `HOOK_SAFE` (`HookPolicy::Denied` or unknown hook) NEVER receive
    ///   `PoolFlags::HOOK_SAFE` (excluded from `PoolBitmaps::hook_safe_pools`!).
    #[must_use]
    pub const fn to_pool_flags(&self, liquidity: InitialLiquidity) -> PoolFlags {
        let mut bits: u8 = 0;
        let eligible = self.is_active_pool_eligible();
        if eligible {
            bits |= PoolFlags::VERIFIED_CODEHASH;
            if matches!(liquidity, InitialLiquidity::NonZero) {
                bits |= PoolFlags::ACTIVE;
            }
        }
        if (self.safety_flags & SAFETY_FLAG_HOOK_SAFE) != 0 && eligible {
            bits |= PoolFlags::HOOK_SAFE;
        }
        PoolFlags::new(bits)
    }
}

/// Fail-closed rejected contract record (`E3033` `SELFDESTRUCT` or `E3034` EIP-7702).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct RejectedContractRecord {
    /// Rejected contract address.
    pub address: AddressBytes,
    /// Rejected runtime bytecode hash.
    pub codehash: B256Bytes,
    /// Numeric diagnostic code (`3033` or `3034`).
    pub diag_code_u16: u16,
    /// Human-readable rejection reason.
    pub reason: String,
}

/// Registered factory / singleton watch record powering Tier-1 discovery across all 29 wire ABIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct FactoryWatchRecord {
    /// Factory, registry, vault, or singleton manager address.
    pub address: AddressBytes,
    /// Target `PoolKindTag` discriminant.
    pub pool_kind_tag: u8,
    /// Target `SwapWireAbi` discriminant.
    pub wire_abi: u8,
    /// Originating `ProtocolId` discriminant.
    pub protocol_id: u8,
    /// Originating `ProtocolVersion` discriminant.
    pub version: u8,
    /// Singleton vault group (`0` = standalone).
    pub singleton_group: u16,
    /// Trust tier (`ManifestPinned` vs `RegistryVerified`).
    pub trust_tier: DiscoveryTrustTier,
}

impl FactoryWatchRecord {
    /// Converts a static [`AmmVenueDescriptor`] from `hpm-protocols` into a [`FactoryWatchRecord`].
    #[must_use]
    pub const fn from_amm_venue(venue: &AmmVenueDescriptor) -> Self {
        Self {
            address: AddressBytes(venue.factory_or_vault.0.0),
            pool_kind_tag: pool_kind_to_u8(venue.pool_kind),
            wire_abi: venue.wire_abi.as_u8(),
            protocol_id: venue.protocol_id.as_u8(),
            version: venue.version.as_u8(),
            singleton_group: venue.singleton_group,
            trust_tier: if venue.manifest_pinned {
                DiscoveryTrustTier::ManifestPinned
            } else {
                DiscoveryTrustTier::RegistryVerified
            },
        }
    }

    /// Converts a [`ComposedDiscoveryVenue`] from `hpm-indexer` into a [`FactoryWatchRecord`].
    #[must_use]
    pub const fn from_composed_venue(venue: &ComposedDiscoveryVenue) -> Self {
        Self {
            address: AddressBytes(venue.factory_or_vault.0.0),
            pool_kind_tag: pool_kind_to_u8(venue.pool_kind),
            wire_abi: venue.wire_abi.as_u8(),
            protocol_id: venue.protocol_id.as_u8(),
            version: venue.version.as_u8(),
            singleton_group: venue.singleton_group,
            trust_tier: if venue.manifest_pinned {
                DiscoveryTrustTier::ManifestPinned
            } else {
                DiscoveryTrustTier::RegistryVerified
            },
        }
    }

    /// Builds the compact 32-byte [`PoolVenueMeta`] row for pools emitted by this factory.
    #[must_use]
    pub const fn to_pool_venue_meta(&self) -> PoolVenueMeta {
        let protocol_id = match ProtocolId::from_u8(self.protocol_id) {
            Some(id) => id,
            None => ProtocolId::UniswapV2,
        };
        let version = match ProtocolVersion::from_u8(self.version) {
            Some(ver) => ver,
            None => ProtocolVersion::V2,
        };
        let wire_abi = match SwapWireAbi::from_u8(self.wire_abi) {
            Some(abi) => abi,
            None => SwapWireAbi::UniV2,
        };
        let gas = gas_profile_for_wire_abi(wire_abi);
        PoolVenueMeta {
            protocol_id,
            version,
            wire_abi,
            venue_anchor: self.address,
            base_gas_units: gas.base_gas_units,
            per_step_gas_units: gas.per_step_gas_units,
            singleton_group: self.singleton_group,
        }
    }
}

/// Reversible per-block discovery undo record committed atomically inside `exex_discovery_undo`
/// (`SPEC-15 §4.3.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveryBlockUndo {
    /// Block number this undo record reverses.
    pub block_number: u64,
    /// Entity keys newly inserted during this block (removed on unwind).
    pub inserted_entity_keys: Vec<B256Bytes>,
    /// Prior entity records overwritten during this block (`(entity_key, old_record)`).
    pub overwritten_entities: Vec<(B256Bytes, DiscoveredEntityRecord)>,
    /// Dynamic child factories newly registered during this block (removed on unwind).
    pub inserted_factories: Vec<AddressBytes>,
    /// Addresses newly inserted into `rejected_contracts` during this block (removed on unwind).
    pub inserted_rejections: Vec<AddressBytes>,
    /// Proxy implementation bindings overwritten during this block:
    /// `(proxy, prev_binding: Option<(impl_addr, impl_codehash)>)`.
    pub overwritten_proxy_bindings: Vec<(AddressBytes, Option<(AddressBytes, B256Bytes)>)>,
}

/// Output of one block's discovery pass.
#[derive(Clone, Debug, Default)]
pub struct DiscoveryBlockOutcome {
    /// Newly discovered entities to publish on IPC `lane_id = 1`.
    pub events: Vec<DiscoveredEntityEvent>,
    /// Newly discovered full provenance records (including AMM pools for `PoolSnapshot` admission).
    pub records: Vec<(B256, DiscoveredEntityRecord)>,
    /// High-priority `lane_id = 0` security signals (`E3033` `SELFDESTRUCT`, `E3034` EIP-7702).
    pub risk_signals: Vec<ProtocolRiskSignal>,
    /// Non-blocking discovery warnings (`W9250` heuristic quarantine).
    pub warnings: Vec<ExExIndexerWarning>,
    /// Exact undo record for `exex_discovery_undo`.
    pub undo: DiscoveryBlockUndo,
}

/// Bounded capacity of the `(has_selfdestruct, SelectorFingerprint)` memoization cache keyed by
/// effective bytecode keccak256 hash.
const CODE_ANALYSIS_CACHE_CAPACITY: usize = 16_384;

/// Universal 2-tier exchange, bridge, and protocol discovery engine with anti-honeypot quarantine.
#[derive(Clone, Debug)]
pub struct UniversalDiscoveryEngine {
    chain: Chain,
    factories: BTreeMap<Address, FactoryWatchRecord>,
    entities: BTreeMap<B256, DiscoveredEntityRecord>,
    rejected: BTreeMap<Address, RejectedContractRecord>,
    proxy_impl_bindings: BTreeMap<Address, (Address, B256)>,
    beacon_reverse_index: BTreeMap<Address, SmallVec<[Address; 8]>>,
    allowlisted_v4_hooks: Vec<AllowlistedHookEntry>,
    explicitly_allowlisted_pools: HashMap<Address, DiscoveryTrustTier>,
    verified_codehashes: HashMap<B256, u8>,
    code_analysis_cache: HashMap<B256, (bool, SelectorFingerprint)>,
}

impl UniversalDiscoveryEngine {
    /// Initializes the discovery engine for `chain`, loading all verified venues across all 29
    /// HPM AMM wire ABIs from [`AMM_VENUES`].
    #[must_use]
    pub fn for_chain(chain: Chain) -> Self {
        let mut factories = BTreeMap::new();
        for venue in AMM_VENUES {
            if venue.chain == chain {
                factories
                    .entry(venue.factory_or_vault)
                    .or_insert_with(|| FactoryWatchRecord::from_amm_venue(venue));
            }
        }
        Self {
            chain,
            factories,
            entities: BTreeMap::new(),
            rejected: BTreeMap::new(),
            proxy_impl_bindings: BTreeMap::new(),
            beacon_reverse_index: BTreeMap::new(),
            allowlisted_v4_hooks: Vec::new(),
            explicitly_allowlisted_pools: HashMap::new(),
            verified_codehashes: HashMap::new(),
            code_analysis_cache: HashMap::new(),
        }
    }

    /// Composes additional manifest-pinned venues from [`ContractRegistry`] via
    /// [`hpm_indexer::composed_venues_for_chain`].
    #[must_use]
    pub fn with_contract_registry(mut self, registry: &ContractRegistry) -> Self {
        for venue in hpm_indexer::composed_venues_for_chain(registry, self.chain) {
            self.factories
                .entry(venue.factory_or_vault)
                .or_insert_with(|| FactoryWatchRecord::from_composed_venue(&venue));
        }
        self
    }

    /// Configures explicitly allowlisted Uniswap v4 / `PancakeSwap` Infinity hooks (`HOOK_SAFE`).
    #[must_use]
    pub fn with_allowlisted_v4_hooks(mut self, hooks: Vec<AllowlistedHookEntry>) -> Self {
        self.allowlisted_v4_hooks = hooks;
        self
    }

    /// Explicitly pins/allowlists an address (promoting it out of `UnverifiedHeuristic` quarantine).
    pub fn allowlist_pool(&mut self, pool: Address, tier: DiscoveryTrustTier) {
        self.explicitly_allowlisted_pools.insert(pool, tier);
    }

    /// Registers a custom verified factory/singleton watch record (useful for tests & new deploys).
    pub fn register_factory(&mut self, record: FactoryWatchRecord) {
        self.factories.insert(record.address.to_address(), record);
    }

    /// Registers a Beacon -> child proxy relationship in the O(k) reverse beacon index.
    pub fn register_beacon_proxy(&mut self, beacon: Address, proxy: Address) {
        let children = self.beacon_reverse_index.entry(beacon).or_default();
        if !children.contains(&proxy) {
            children.push(proxy);
        }
    }

    /// Returns all currently watched factory/singleton addresses.
    #[must_use]
    pub const fn factories(&self) -> &BTreeMap<Address, FactoryWatchRecord> {
        &self.factories
    }

    /// Returns all currently discovered entities keyed by deterministic 32-byte entity key.
    #[must_use]
    pub const fn entities(&self) -> &BTreeMap<B256, DiscoveredEntityRecord> {
        &self.entities
    }

    /// Returns all fail-closed rejected contracts (`E3033` / `E3034`).
    #[must_use]
    pub const fn rejected_contracts(&self) -> &BTreeMap<Address, RejectedContractRecord> {
        &self.rejected
    }

    /// Returns the currently tracked proxy implementation binding for `proxy`, if any.
    #[must_use]
    pub fn proxy_impl_binding(&self, proxy: Address) -> Option<(Address, B256)> {
        self.proxy_impl_bindings.get(&proxy).copied()
    }

    /// Returns the dependent child proxies of `beacon`, if any.
    #[must_use]
    pub fn beacon_children(&self, beacon: Address) -> &[Address] {
        self.beacon_reverse_index
            .get(&beacon)
            .map_or(&[], SmallVec::as_slice)
    }

    /// Runs Tier-1 verified factory/singleton log discovery AND Tier-2 unknown `CREATE`/`CREATE2`
    /// bytecode fingerprinting for one canonical block, producing a reversible
    /// [`DiscoveryBlockUndo`] record.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::FactoryCreationLogCorrupt`] (`E9203`) if a known verified
    /// factory emits a structurally malformed pool-creation log payload.
    #[expect(
        clippy::too_many_lines,
        reason = "unified Tier-1 factory/singleton log decoder + Tier-2 CREATE/CREATE2 bytecode classifier + safety gate"
    )]
    pub fn process_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        extracted: &BlockExtractionResult,
        post_state: Option<&CanonicalStateReader>,
    ) -> Result<DiscoveryBlockOutcome, ExExIndexerError> {
        let chain_id = self.chain.chain_id().0;
        let block_number = frame.header.number;
        let block_hash = B256Bytes::from(frame.header.hash);

        let mut outcome = DiscoveryBlockOutcome {
            undo: DiscoveryBlockUndo {
                block_number,
                ..DiscoveryBlockUndo::default()
            },
            ..DiscoveryBlockOutcome::default()
        };

        // Update tracked proxy bindings from Channel-2 slot mutations (reversible).
        for mutation in &extracted.ch2.proxy_slot_mutations {
            let prev = self.proxy_impl_bindings.get(&mutation.address).copied();
            outcome.undo.overwritten_proxy_bindings.push((
                AddressBytes::from(mutation.address),
                prev.map(|(a, h)| (AddressBytes::from(a), B256Bytes::from(h))),
            ));
            let new_codehash = resolve_codehash_for_address(
                mutation.new_target,
                &extracted.ch2.deployed_code_by_hash,
                diff,
                post_state,
            );
            self.proxy_impl_bindings
                .insert(mutation.address, (mutation.new_target, new_codehash));
        }

        let mut claimed_addresses: HashMap<Address, ()> = HashMap::new();

        // === Tier 1: Verified Factory, Registry & Singleton Log Listeners ===
        for sig in &extracted.ch1_signals {
            if sig.kind != Channel1LogKind::FactoryPoolCreation {
                continue;
            }
            let Some(log) = diff.receipt_logs.get(sig.receipt_log_idx) else {
                continue;
            };

            // Dynamic child-factory expansion: FactoryRegistry.Approve & Curve AddressProviderNG
            if sig.topic0 == factory_registry_approve_topic() {
                if let Some(child_factory) = decode_topic_address(log.topics.get(1).copied())
                    && !child_factory.is_zero()
                    && !self.factories.contains_key(&child_factory)
                {
                    let parent_tier = self
                        .factories
                        .get(&log.address)
                        .map_or(DiscoveryTrustTier::RegistryVerified, |f| f.trust_tier);
                    let child_record = FactoryWatchRecord {
                        address: AddressBytes::from(child_factory),
                        pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroV2),
                        wire_abi: SwapWireAbi::SolidlyV2.as_u8(),
                        protocol_id: ProtocolId::AeroMetaDex.as_u8(),
                        version: ProtocolVersion::MetaDex.as_u8(),
                        singleton_group: SINGLETON_GROUP_NONE,
                        trust_tier: parent_tier,
                    };
                    self.factories.insert(child_factory, child_record);
                    outcome
                        .undo
                        .inserted_factories
                        .push(AddressBytes::from(child_factory));
                }
                continue;
            }
            if sig.topic0 == disc_sol::AddressModified::SIGNATURE_HASH {
                if let Ok(decoded) = disc_sol::AddressModified::decode_raw_log(
                    log.topics.iter().copied(),
                    log.data.as_ref(),
                ) && !decoded.newAddress.is_zero()
                    && !self.factories.contains_key(&decoded.newAddress)
                {
                    let child_record = FactoryWatchRecord {
                        address: AddressBytes::from(decoded.newAddress),
                        pool_kind_tag: pool_kind_to_u8(PoolKindTag::CurveNg),
                        wire_abi: SwapWireAbi::CurveNgReceiver.as_u8(),
                        protocol_id: ProtocolId::CurveStableSwapNg.as_u8(),
                        version: ProtocolVersion::Ng.as_u8(),
                        singleton_group: SINGLETON_GROUP_NONE,
                        trust_tier: DiscoveryTrustTier::RegistryVerified,
                    };
                    self.factories.insert(decoded.newAddress, child_record);
                    outcome
                        .undo
                        .inserted_factories
                        .push(AddressBytes::from(decoded.newAddress));
                }
                continue;
            }

            let Some(&factory_rec) = self.factories.get(&log.address) else {
                continue;
            };

            let parsed = decode_tier1_creation_log(log, factory_rec)?;
            if let Some(parsed_pool) = parsed {
                claimed_addresses.insert(parsed_pool.pool_address, ());
                let (codehash, impl_address, impl_codehash, safety_flags, reject_opt) = self
                    .verify_candidate_safety(
                        parsed_pool.pool_address,
                        parsed_pool.v4_pool_key.as_ref(),
                        &extracted.ch2.deployed_code_by_hash,
                        diff,
                        post_state,
                    );

                if let Some((diag_code_u16, reason, risk_kind)) = reject_opt {
                    self.record_rejection(
                        parsed_pool.pool_address,
                        codehash,
                        diag_code_u16,
                        reason,
                        &mut outcome,
                        block_number,
                        block_hash,
                        log.tx_hash,
                        log.tx_index,
                        risk_kind,
                    );
                    continue;
                }

                let trust_tier = self
                    .explicitly_allowlisted_pools
                    .get(&parsed_pool.pool_address)
                    .copied()
                    .unwrap_or(factory_rec.trust_tier);

                let entity = DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(parsed_pool.pool_address),
                    singleton_pool_id: parsed_pool.singleton_pool_id.map(B256Bytes::from),
                    pool_kind_tag: parsed_pool.pool_kind_tag,
                    wire_abi: factory_rec.wire_abi,
                    tokens: parsed_pool
                        .tokens
                        .iter()
                        .copied()
                        .map(AddressBytes::from)
                        .collect(),
                    trust_tier,
                };
                let entity_key = compute_entity_key(
                    self.chain,
                    parsed_pool.pool_address,
                    parsed_pool.singleton_pool_id,
                    entity.kind_tag(),
                );
                let record = DiscoveredEntityRecord {
                    chain_id,
                    block_number,
                    block_hash,
                    tx_hash: B256Bytes::from(log.tx_hash),
                    codehash: B256Bytes::from(codehash),
                    impl_address: impl_address.map(AddressBytes::from),
                    impl_codehash: impl_codehash.map(B256Bytes::from),
                    safety_flags,
                    entity,
                };
                self.insert_entity_reversible(entity_key, record, &mut outcome);
            }
        }

        // === Tier 2: Unknown CREATE / CREATE2 Bytecode Fingerprinting & Quarantine ===
        let mut probed_count: usize = 0;
        // Lazily initialized ONLY if a newly created unknown contract actually requires a Tier-2
        // STATICCALL view probe (avoids per-block Evm2ReplaySession + 32 KiB StackBacking churn!).
        let mut view_session_opt: Option<Evm2ReplaySession<'_, CanonicalStateReader>> = None;
        let mut view_session_init_attempted = false;

        for created in &extracted.ch2.created_contracts {
            if claimed_addresses.contains_key(&created.address) {
                continue;
            }
            if created.is_base_b20_precompile {
                continue;
            }
            if probed_count >= MAX_UNKNOWN_PROBES_PER_BLOCK {
                break;
            }

            // Fail-closed E3034 EIP-7702 check
            if let Some(delegate) = created.eip7702_delegate {
                self.record_rejection(
                    created.address,
                    created.codehash,
                    3034,
                    format!("EIP-7702 designator delegating to {delegate} rejected as pool/vault"),
                    &mut outcome,
                    block_number,
                    block_hash,
                    B256::ZERO,
                    0,
                    ProtocolRiskKind::UnexpectedEip7702Delegation {
                        account: AddressBytes::from(created.address),
                        delegate: AddressBytes::from(delegate),
                    },
                );
                continue;
            }

            // Resolve EIP-1167 clone target bytecode if applicable
            let (effective_code, impl_addr, impl_hash) = resolve_created_effective_code(
                created,
                &extracted.ch2.deployed_code_by_hash,
                post_state,
            );
            let effective_codehash = impl_hash.unwrap_or(created.codehash);

            // Memoize `(has_selfdestruct, SelectorFingerprint)` by `effective_codehash`.
            let (effective_has_sd, fp) =
                if let Some(&cached) = self.code_analysis_cache.get(&effective_codehash) {
                    cached
                } else {
                    let has_sd = scan_evm_bytecode_for_selfdestruct(effective_code.as_ref());
                    let scanned_fp = if has_sd {
                        SelectorFingerprint::default()
                    } else {
                        scan_bytecode_selectors(effective_code.as_ref())
                    };
                    if effective_codehash != KECCAK256_EMPTY && !effective_codehash.is_zero() {
                        if self.code_analysis_cache.len() >= CODE_ANALYSIS_CACHE_CAPACITY {
                            self.code_analysis_cache.clear();
                        }
                        self.code_analysis_cache
                            .insert(effective_codehash, (has_sd, scanned_fp));
                    }
                    (has_sd, scanned_fp)
                };

            // Fail-closed E3033 SELFDESTRUCT check on both proxy and resolved implementation
            if created.has_selfdestruct || effective_has_sd {
                self.record_rejection(
                    created.address,
                    effective_codehash,
                    3033,
                    "executable SELFDESTRUCT (0xFF) opcode detected in newly deployed bytecode"
                        .to_owned(),
                    &mut outcome,
                    block_number,
                    block_hash,
                    B256::ZERO,
                    0,
                    ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                        contract: AddressBytes::from(created.address),
                        codehash: B256Bytes::from(effective_codehash),
                    },
                );
                continue;
            }

            let Some((pool_kind, wire_abi)) = fp.classify_heuristic_pool_kind() else {
                continue;
            };
            probed_count = probed_count.saturating_add(1);

            // Lazily construct bounded local-MDBX STATICCALL view session ONLY on Tier-2 hit!
            if !view_session_init_attempted {
                view_session_init_attempted = true;
                view_session_opt = post_state.and_then(|reader| {
                    ChainSimulator::for_header(
                        frame.to_snapshot_header(),
                        SimulationBlockMode::HistoricalReplay,
                        Address::ZERO,
                        BaseL1FeeConfig::LoadFromPredeploy,
                    )
                    .ok()
                    .map(|sim| Evm2ReplaySession::new(sim, reader))
                });
            }

            // Optional bounded local-MDBX STATICCALL view probe (`gas_limit = 200_000`)
            let mut tokens: Vec<AddressBytes> = Vec::new();
            if let Some(session) = view_session_opt.as_mut() {
                if pool_kind == PoolKindTag::Erc4626 {
                    if let Some(asset) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::assetCall {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(asset));
                        tokens.push(AddressBytes::from(created.address));
                    }
                } else {
                    if let Some(t0) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::token0Call {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(t0));
                    }
                    if let Some(t1) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::token1Call {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(t1));
                    }
                }
            }

            // Anti-Honeypot Quarantine: unknown deployments default to UnverifiedHeuristic unless
            // explicitly allowlisted by operator policy!
            let trust_tier = self
                .explicitly_allowlisted_pools
                .get(&created.address)
                .copied()
                .unwrap_or(DiscoveryTrustTier::UnverifiedHeuristic);

            if trust_tier == DiscoveryTrustTier::UnverifiedHeuristic {
                outcome
                    .warnings
                    .push(ExExIndexerWarning::UnknownContractQuarantinedHeuristic {
                        address: created.address,
                        codehash: created.codehash,
                    });
            }

            let entity = if pool_kind == PoolKindTag::Erc4626 {
                let underlying = tokens.first().copied().unwrap_or_default();
                DiscoveredEntityKind::VaultContract {
                    address: AddressBytes::from(created.address),
                    underlying_asset: underlying,
                    share_token: AddressBytes::from(created.address),
                }
            } else {
                DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(created.address),
                    singleton_pool_id: None,
                    pool_kind_tag: pool_kind_to_u8(pool_kind),
                    wire_abi: wire_abi.as_u8(),
                    tokens,
                    trust_tier,
                }
            };

            let entity_key =
                compute_entity_key(self.chain, created.address, None, entity.kind_tag());
            let record = DiscoveredEntityRecord {
                chain_id,
                block_number,
                block_hash,
                tx_hash: B256Bytes::default(),
                codehash: B256Bytes::from(created.codehash),
                impl_address: impl_addr.map(AddressBytes::from),
                impl_codehash: impl_hash.map(B256Bytes::from),
                safety_flags: SAFETY_FLAGS_ALL_CLEAN,
                entity,
            };
            self.insert_entity_reversible(entity_key, record, &mut outcome);
        }

        Ok(outcome)
    }

    /// Reverses one [`DiscoveryBlockUndo`] record bit-for-bit during `ChainReverted` /
    /// `ChainReorged`, returning the affected entity keys for `IndexerIpcEvent::EntityReorged`.
    pub fn apply_undo(&mut self, undo: &DiscoveryBlockUndo) -> Vec<B256Bytes> {
        let mut affected_keys = Vec::with_capacity(
            undo.inserted_entity_keys
                .len()
                .saturating_add(undo.overwritten_entities.len()),
        );
        for key in &undo.inserted_entity_keys {
            self.entities.remove(&key.to_b256());
            affected_keys.push(*key);
        }
        for (key, old_record) in undo.overwritten_entities.iter().rev() {
            self.entities.insert(key.to_b256(), old_record.clone());
            affected_keys.push(*key);
        }
        for factory in &undo.inserted_factories {
            self.factories.remove(&factory.to_address());
        }
        for rejected_addr in &undo.inserted_rejections {
            self.rejected.remove(&rejected_addr.to_address());
        }
        for (proxy, prev_binding) in undo.overwritten_proxy_bindings.iter().rev() {
            let proxy_addr = proxy.to_address();
            match prev_binding {
                Some((old_impl, old_hash)) => {
                    self.proxy_impl_bindings
                        .insert(proxy_addr, (old_impl.to_address(), old_hash.to_b256()));
                }
                None => {
                    self.proxy_impl_bindings.remove(&proxy_addr);
                }
            }
        }
        affected_keys
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper recording fail-closed E3033/E3034 rejection and undo entry together"
    )]
    fn record_rejection(
        &mut self,
        address: Address,
        codehash: B256,
        diag_code_u16: u16,
        reason: String,
        outcome: &mut DiscoveryBlockOutcome,
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        risk_kind: ProtocolRiskKind,
    ) {
        let rec = RejectedContractRecord {
            address: AddressBytes::from(address),
            codehash: B256Bytes::from(codehash),
            diag_code_u16,
            reason,
        };
        if self.rejected.insert(address, rec).is_none() {
            outcome
                .undo
                .inserted_rejections
                .push(AddressBytes::from(address));
        }
        outcome.risk_signals.push(ProtocolRiskSignal {
            chain_id: self.chain.chain_id().0,
            block_number,
            block_hash,
            tx_hash: B256Bytes::from(tx_hash),
            tx_index,
            severity: RiskSeverity::Critical,
            kind: risk_kind,
        });
    }

    fn insert_entity_reversible(
        &mut self,
        entity_key: B256,
        record: DiscoveredEntityRecord,
        outcome: &mut DiscoveryBlockOutcome,
    ) {
        let trust_tier = match &record.entity {
            DiscoveredEntityKind::AmmPool { trust_tier, .. } => *trust_tier,
            _ => DiscoveryTrustTier::RegistryVerified,
        };
        let address = primary_entity_address(&record.entity);
        let event = DiscoveredEntityEvent {
            chain_id: record.chain_id,
            block_number: record.block_number,
            block_hash: record.block_hash,
            entity_key: B256Bytes::from(entity_key),
            address,
            kind_tag: record.entity.kind_tag(),
            trust_tier,
        };

        if let Some(prev) = self.entities.insert(entity_key, record.clone()) {
            outcome
                .undo
                .overwritten_entities
                .push((B256Bytes::from(entity_key), prev));
        } else {
            outcome
                .undo
                .inserted_entity_keys
                .push(B256Bytes::from(entity_key));
        }

        outcome.events.push(event);
        outcome.records.push((entity_key, record));
    }

    #[expect(
        clippy::type_complexity,
        clippy::too_many_lines,
        reason = "single-pass E3033 SELFDESTRUCT, E3034 EIP-7702, proxy impl resolution, and HOOK_SAFE verification"
    )]
    fn verify_candidate_safety(
        &mut self,
        address: Address,
        v4_key: Option<&UniV4PoolKey>,
        deployed_codes: &HashMap<B256, Bytes>,
        diff: &BundleDiffView,
        post_state: Option<&CanonicalStateReader>,
    ) -> (
        B256,
        Option<Address>,
        Option<B256>,
        u8,
        Option<(u16, String, ProtocolRiskKind)>,
    ) {
        let codehash = resolve_codehash_for_address(address, deployed_codes, diff, post_state);
        let bytecode_opt =
            resolve_bytecode_for_address(address, codehash, deployed_codes, post_state);

        let mut impl_address: Option<Address> = None;
        let mut impl_codehash: Option<B256> = None;
        let mut safety_flags: u8 = SAFETY_FLAG_NON_7702 | SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT;

        if let Some(ref code) = bytecode_opt {
            if let Some(delegate) = extract_eip7702_delegate(code.as_ref()) {
                return (
                    codehash,
                    Some(delegate),
                    None,
                    0,
                    Some((
                        3034,
                        format!("pool address {address} carries EIP-7702 designator -> {delegate}"),
                        ProtocolRiskKind::UnexpectedEip7702Delegation {
                            account: AddressBytes::from(address),
                            delegate: AddressBytes::from(delegate),
                        },
                    )),
                );
            }

            if let Some(clone_target) = extract_eip1167_clone_target(code.as_ref()) {
                impl_address = Some(clone_target);
                let clone_hash =
                    resolve_codehash_for_address(clone_target, deployed_codes, diff, post_state);
                impl_codehash = Some(clone_hash);
                if let Some(clone_code) = resolve_bytecode_for_address(
                    clone_target,
                    clone_hash,
                    deployed_codes,
                    post_state,
                ) && scan_evm_bytecode_for_selfdestruct(clone_code.as_ref())
                {
                    return (
                        codehash,
                        impl_address,
                        impl_codehash,
                        0,
                        Some((
                            3033,
                            format!(
                                "EIP-1167 clone target {clone_target} contains SELFDESTRUCT (0xFF)"
                            ),
                            ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                                contract: AddressBytes::from(clone_target),
                                codehash: B256Bytes::from(clone_hash),
                            },
                        )),
                    );
                }
            } else if !self.verified_codehashes.contains_key(&codehash) {
                if scan_evm_bytecode_for_selfdestruct(code.as_ref()) {
                    return (
                        codehash,
                        None,
                        None,
                        0,
                        Some((
                            3033,
                            format!("pool {address} runtime bytecode contains SELFDESTRUCT (0xFF)"),
                            ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                                contract: AddressBytes::from(address),
                                codehash: B256Bytes::from(codehash),
                            },
                        )),
                    );
                }
                if codehash != KECCAK256_EMPTY && !codehash.is_zero() {
                    self.verified_codehashes
                        .insert(codehash, SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT);
                }
            }
        }

        // Hook Policy classification for Uniswap v4 / PancakeSwap Infinity
        let hook_safe = if let Some(key) = v4_key {
            let hooks_addr = key.hooks.to_address();
            let hook_codehash = if hooks_addr.is_zero() {
                None
            } else {
                Some(resolve_codehash_for_address(
                    hooks_addr,
                    deployed_codes,
                    diff,
                    post_state,
                ))
            };
            let status = if hook_codehash.is_some_and(|h| !h.is_zero() && h != KECCAK256_EMPTY) {
                HookBytecodeStatus::Verified
            } else {
                HookBytecodeStatus::Unverified
            };
            let policy =
                classify_hook_policy(key, hook_codehash, status, &self.allowlisted_v4_hooks);
            matches!(
                policy,
                HookPolicy::Hookless | HookPolicy::AllowlistedDeterministic(_)
            )
        } else {
            true
        };

        if hook_safe {
            safety_flags |= SAFETY_FLAG_HOOK_SAFE;
        }

        (codehash, impl_address, impl_codehash, safety_flags, None)
    }
}

struct ParsedTier1Pool {
    pool_address: Address,
    singleton_pool_id: Option<B256>,
    pool_kind_tag: u8,
    tokens: Vec<Address>,
    v4_pool_key: Option<UniV4PoolKey>,
}

#[expect(
    clippy::too_many_lines,
    reason = "closed dispatch over all 29 HPM AMM factory creation event ABIs"
)]
fn decode_tier1_creation_log(
    log: &CommittedReceiptLog,
    factory: FactoryWatchRecord,
) -> Result<Option<ParsedTier1Pool>, ExExIndexerError> {
    let Some(&topic0) = log.topics.first() else {
        return Ok(None);
    };

    let map_corrupt = |label: &str, detail: String| ExExIndexerError::FactoryCreationLogCorrupt {
        address: log.address,
        tx_hash: log.tx_hash,
        detail: format!("{label}: {detail}"),
    };

    if topic0 == uni_v2_abi::PairCreated::SIGNATURE_HASH {
        let ev =
            uni_v2_abi::PairCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV2 PairCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pair,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV2),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
        }));
    }

    if topic0 == solidly_v2_abi::PoolCreated::SIGNATURE_HASH {
        let ev = solidly_v2_abi::PoolCreated::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("SolidlyV2 PoolCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroV2),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
        }));
    }

    if topic0 == uni_v3_abi::PoolCreated::SIGNATURE_HASH {
        let ev =
            uni_v3_abi::PoolCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV3 PoolCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV3),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
        }));
    }

    if topic0 == solidly_cl_abi::PoolCreated::SIGNATURE_HASH {
        let ev = solidly_cl_abi::PoolCreated::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Slipstream PoolCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroCl),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
        }));
    }

    if topic0 == uni_v4_abi::Initialize::SIGNATURE_HASH {
        let ev =
            uni_v4_abi::Initialize::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV4 Initialize", e.to_string()))?;
        let fee_u32 = u32::try_from(ev.fee)
            .map_err(|_| map_corrupt("UniV4 Initialize", "fee overflows u32".to_owned()))?;
        let ts_i32 = ev.tickSpacing.as_i32();
        let key = UniV4PoolKey {
            currency0: AddressBytes::from(ev.currency0),
            currency1: AddressBytes::from(ev.currency1),
            fee: fee_u32,
            tick_spacing: ts_i32,
            hooks: AddressBytes::from(ev.hooks),
        };
        let computed_id = compute_pool_id(&key).unwrap_or(ev.id);
        return Ok(Some(ParsedTier1Pool {
            pool_address: log.address,
            singleton_pool_id: Some(computed_id),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV4),
            tokens: vec![ev.currency0, ev.currency1],
            v4_pool_key: Some(key),
        }));
    }

    if topic0 == disc_sol::Pool::SIGNATURE_HASH {
        let ev = disc_sol::Pool::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
            .map_err(|e| map_corrupt("Algebra Pool", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV3),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
        }));
    }

    if topic0 == disc_sol::PoolRegistered::SIGNATURE_HASH {
        let ev =
            disc_sol::PoolRegistered::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("BalancerV2 PoolRegistered", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.poolAddress,
            singleton_pool_id: Some(ev.poolId),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
        }));
    }

    if topic0 == disc_sol::PoolInitialized::SIGNATURE_HASH {
        let ev = disc_sol::PoolInitialized::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("BalancerV3 PoolInitialized", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
        }));
    }

    if topic0 == disc_sol::LOG_NEW_POOL::SIGNATURE_HASH {
        let ev =
            disc_sol::LOG_NEW_POOL::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("CoW LOG_NEW_POOL", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
        }));
    }

    if topic0 == pendle_abi::CreateNewMarket::SIGNATURE_HASH {
        let ev = pendle_abi::CreateNewMarket::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Pendle CreateNewMarket", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.market,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Pendle),
            tokens: vec![ev.pt],
            v4_pool_key: None,
        }));
    }

    if topic0 == tier2_abi::PlainPoolDeployed::SIGNATURE_HASH {
        let ev = tier2_abi::PlainPoolDeployed::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Curve PlainPoolDeployed", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: log.address,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::CurveNg),
            tokens: ev.coins,
            v4_pool_key: None,
        }));
    }

    if topic0 == disc_sol::LBPairCreated::SIGNATURE_HASH {
        let ev =
            disc_sol::LBPairCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("LiquidityBook LBPairCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.LBPair,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::DiscreteBin),
            tokens: vec![ev.tokenX, ev.tokenY],
            v4_pool_key: None,
        }));
    }

    let _ = factory;
    Ok(None)
}

/// Computes the deterministic 32-byte unique key for a discovered entity.
#[must_use]
pub fn compute_entity_key(
    chain: Chain,
    address: Address,
    singleton_id: Option<B256>,
    kind_tag: u16,
) -> B256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENTITY_KEY_DOMAIN);
    hasher.update(&chain.chain_id().0.to_le_bytes());
    hasher.update(&kind_tag.to_le_bytes());
    hasher.update(address.as_slice());
    if let Some(id) = singleton_id {
        hasher.update(&[1u8]);
        hasher.update(id.as_slice());
    } else {
        hasher.update(&[0u8]);
    }
    B256::new(*hasher.finalize().as_bytes())
}

/// Converts [`PoolKindTag`] into its compact `u8` discriminant without `as` casts.
#[must_use]
pub const fn pool_kind_to_u8(tag: PoolKindTag) -> u8 {
    match tag {
        PoolKindTag::UniV2 => 0,
        PoolKindTag::AeroV2 => 1,
        PoolKindTag::UniV3 => 2,
        PoolKindTag::AeroCl => 3,
        PoolKindTag::UniV4 => 4,
        PoolKindTag::CurveNg => 5,
        PoolKindTag::Balancer => 6,
        PoolKindTag::Pendle => 7,
        PoolKindTag::Erc4626 => 8,
        PoolKindTag::CurveCrypto => 9,
        PoolKindTag::GyroElliptic => 10,
        PoolKindTag::DiscreteBin => 11,
        PoolKindTag::ProactivePmm => 12,
        PoolKindTag::ShiftedCp => 13,
    }
}

/// Converts a compact `u8` discriminant back into [`PoolKindTag`].
#[must_use]
pub const fn pool_kind_from_u8(val: u8) -> Option<PoolKindTag> {
    match val {
        0 => Some(PoolKindTag::UniV2),
        1 => Some(PoolKindTag::AeroV2),
        2 => Some(PoolKindTag::UniV3),
        3 => Some(PoolKindTag::AeroCl),
        4 => Some(PoolKindTag::UniV4),
        5 => Some(PoolKindTag::CurveNg),
        6 => Some(PoolKindTag::Balancer),
        7 => Some(PoolKindTag::Pendle),
        8 => Some(PoolKindTag::Erc4626),
        9 => Some(PoolKindTag::CurveCrypto),
        10 => Some(PoolKindTag::GyroElliptic),
        11 => Some(PoolKindTag::DiscreteBin),
        12 => Some(PoolKindTag::ProactivePmm),
        13 => Some(PoolKindTag::ShiftedCp),
        _ => None,
    }
}

const fn primary_entity_address(entity: &DiscoveredEntityKind) -> AddressBytes {
    match entity {
        DiscoveredEntityKind::AmmPool { address, .. }
        | DiscoveredEntityKind::BridgeContract { address, .. }
        | DiscoveredEntityKind::VaultContract { address, .. }
        | DiscoveredEntityKind::OracleFeed { address, .. }
        | DiscoveredEntityKind::GovernanceOrTimelock { address, .. } => *address,
        DiscoveredEntityKind::LendingMarket { market_address, .. } => *market_address,
    }
}

fn decode_topic_address(topic: Option<B256>) -> Option<Address> {
    let t = topic?;
    let tail = t.as_slice().get(12..32)?;
    Some(Address::from_slice(tail))
}

fn resolve_codehash_for_address(
    address: Address,
    deployed_codes: &HashMap<B256, Bytes>,
    diff: &BundleDiffView,
    post_state: Option<&CanonicalStateReader>,
) -> B256 {
    if let Some(acct) = diff.account_diffs.iter().find(|a| a.address == address)
        && !acct.next_codehash.is_zero()
    {
        return acct.next_codehash;
    }
    if let Some(reader) = post_state
        && let Ok(Some(info)) = reader.basic_account(address)
    {
        return info.normalized_code_hash();
    }
    let _ = deployed_codes;
    KECCAK256_EMPTY
}

fn resolve_bytecode_for_address(
    address: Address,
    codehash: B256,
    deployed_codes: &HashMap<B256, Bytes>,
    post_state: Option<&CanonicalStateReader>,
) -> Option<Bytes> {
    if let Some(code) = deployed_codes.get(&codehash) {
        return Some(Bytes::clone(code));
    }
    if codehash != KECCAK256_EMPTY
        && !codehash.is_zero()
        && let Some(reader) = post_state
        && let Ok(code) = reader.code_by_hash(codehash)
    {
        return Some(code.original_bytes());
    }
    let _ = address;
    None
}

fn resolve_created_effective_code(
    created: &CreatedContractSignal,
    deployed_codes: &HashMap<B256, Bytes>,
    post_state: Option<&CanonicalStateReader>,
) -> (Bytes, Option<Address>, Option<B256>) {
    if let Some(target) = created.eip1167_target {
        if let Some(reader) = post_state
            && let Ok(Some(info)) = reader.basic_account(target)
        {
            let h = info.normalized_code_hash();
            if let Some(code) = deployed_codes.get(&h) {
                return (Bytes::clone(code), Some(target), Some(h));
            }
            if let Ok(sim_code) = reader.code_by_hash(h) {
                return (sim_code.original_bytes(), Some(target), Some(h));
            }
        }
        return (Bytes::clone(&created.bytecode), Some(target), None);
    }
    (Bytes::clone(&created.bytecode), None, None)
}

fn probe_address_view(
    session: &mut Evm2ReplaySession<'_, CanonicalStateReader>,
    target: Address,
    calldata: Bytes,
) -> Option<Address> {
    let out = session
        .static_view_call_with_caller(
            hpm_sim::DEFAULT_VIEW_CALLER,
            target,
            calldata,
            TIER2_PROBE_GAS_LIMIT,
        )
        .ok()?;
    let bytes = out.output.as_ref();
    if bytes.len() < 32 {
        return None;
    }
    let addr_slice = bytes.get(12..32)?;
    let addr = Address::from_slice(addr_slice);
    if addr.is_zero() { None } else { Some(addr) }
}

/// Computes `keccak256` of `bytes` (re-exported convenience for bytecode pinning).
#[must_use]
pub fn bytecode_keccak256(bytes: &[u8]) -> B256 {
    keccak256(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ExtractionWatchSets, ThreeChannelExtractor};
    use alloy_primitives::LogData;
    use alloy_primitives::U256;
    use hpm_domain::BlockRef;
    use hpm_exex_core::{AccountDiff, AccountTransitionKind, DeployedCodeDiff};

    fn make_frame(chain: Chain, block_number: u64) -> CanonicalBlockFrame {
        CanonicalBlockFrame {
            header: BlockRef {
                chain,
                number: block_number,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0x99),
                state_root: B256::repeat_byte(0xBB),
                timestamp: 1_793_901_700,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0xCC),
            timestamp_ms: None,
            transactions: Vec::new(),
        }
    }

    #[test]
    fn unknown_heuristic_pool_is_quarantined_and_never_active_pool_eligible() {
        // Synthetic bytecode containing PUSH4 getReserves, PUSH4 token0, PUSH4 token1, STOP.
        let mut code = Vec::new();
        code.extend_from_slice(&[0x63, 0x09, 0x02, 0xf1, 0xac]); // getReserves()
        code.extend_from_slice(&[0x63, 0x0d, 0xfe, 0x16, 0x81]); // token0()
        code.extend_from_slice(&[0x63, 0xd2, 0x12, 0x20, 0xa7]); // token1()
        code.push(0x00); // STOP
        let bytes = Bytes::from(code);
        let codehash = keccak256(&bytes);
        let pool_addr = Address::repeat_byte(0x77);

        let fp = scan_bytecode_selectors(bytes.as_ref());
        assert_eq!(
            fp.classify_heuristic_pool_kind(),
            Some((PoolKindTag::UniV2, SwapWireAbi::UniV2))
        );

        let frame = make_frame(Chain::Base, 100);
        let diff = BundleDiffView {
            first_block: 100,
            account_diffs: vec![AccountDiff {
                address: pool_addr,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: codehash,
            }],
            storage_diffs: Vec::new(),
            deployed_codes: vec![DeployedCodeDiff {
                codehash,
                bytecode: Bytes::clone(&bytes),
            }],
            receipt_logs: Vec::new(),
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let extracted = extractor
            .extract_block(
                &frame,
                &diff,
                &ExtractionWatchSets::for_chain(Chain::Base),
                None,
            )
            .expect("extract");

        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("discover");

        assert_eq!(outcome.records.len(), 1);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.diag_code() == hpm_domain::DiagCode::W9250),
            "must emit W9250 quarantine warning"
        );
        let (_, rec) = outcome.records.first().expect("one heuristic record");
        assert!(
            !rec.is_active_pool_eligible(),
            "UnverifiedHeuristic MUST NEVER be admitted to PoolBitmaps::active_pools"
        );
        assert!(
            !rec.to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::ACTIVE)
        );
        assert!(
            !rec.to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::VERIFIED_CODEHASH)
        );
    }

    #[test]
    fn selfdestruct_and_eip7702_and_unknown_v4_hook_enforce_fail_closed_guards() {
        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let v4_manager = Address::repeat_byte(0x44);
        engine.register_factory(FactoryWatchRecord {
            address: AddressBytes::from(v4_manager),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV4),
            wire_abi: SwapWireAbi::UniV4Singleton.as_u8(),
            protocol_id: ProtocolId::UniswapV4.as_u8(),
            version: ProtocolVersion::V4.as_u8(),
            singleton_group: 1,
            trust_tier: DiscoveryTrustTier::ManifestPinned,
        });

        let c0 = Address::repeat_byte(0x01);
        let c1 = Address::repeat_byte(0x02);
        // Hook with BEFORE_SWAP_RETURNS_DELTA bit set (0x0008), not in allowlist -> Denied!
        let bad_hook = Address::new([
            0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x08,
        ]);
        let init_ev = uni_v4_abi::Initialize {
            id: B256::repeat_byte(0x55),
            currency0: c0,
            currency1: c1,
            fee: alloy_primitives::Uint::<24, 1>::from(3000u32),
            tickSpacing: alloy_primitives::Signed::<24, 1>::try_from(60i32).expect("i24"),
            hooks: bad_hook,
            sqrtPriceX96: alloy_primitives::Uint::<160, 3>::from(1u128 << 96),
            tick: alloy_primitives::Signed::<24, 1>::try_from(0i32).expect("i24"),
        };
        let log_data: LogData = init_ev.encode_log_data();
        let receipt_log = CommittedReceiptLog {
            block_number: 200,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0x91),
            log_index: 0,
            address: v4_manager,
            topics: log_data.topics().iter().copied().collect(),
            data: log_data.data,
        };

        let trap_pool = Address::repeat_byte(0x88);
        let trap_code = Bytes::from_static(&[0x63, 0x09, 0x02, 0xf1, 0xac, 0xff]); // SELFDESTRUCT
        let trap_hash = keccak256(&trap_code);

        let frame = make_frame(Chain::Base, 200);
        let diff = BundleDiffView {
            first_block: 200,
            account_diffs: vec![AccountDiff {
                address: trap_pool,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: trap_hash,
            }],
            storage_diffs: Vec::new(),
            deployed_codes: vec![DeployedCodeDiff {
                codehash: trap_hash,
                bytecode: Bytes::clone(&trap_code),
            }],
            receipt_logs: vec![receipt_log],
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.known_factories.insert(v4_manager);
        let extracted = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");

        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("discover");

        // Trap pool rejected with E3033
        assert!(engine.rejected_contracts().contains_key(&trap_pool));
        assert_eq!(engine.rejected_contracts()[&trap_pool].diag_code_u16, 3033);

        // UniV4 pool discovered with HOOK_SAFE cleared!
        assert_eq!(outcome.records.len(), 1);
        let (_, v4_rec) = outcome.records.first().expect("one v4 record");
        assert_eq!(v4_rec.safety_flags & SAFETY_FLAG_HOOK_SAFE, 0);
        assert!(
            !v4_rec
                .to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::HOOK_SAFE)
        );
    }
}
