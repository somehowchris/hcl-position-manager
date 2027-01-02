//! Ethereum Mainnet, OP Stack / Base, and Arbitrum One chain rules, hardfork resolution,
//! schedule certification (`SIM-01`), and fee accounting (`FC-08`, `SPEC-03 §2.2`).
//!
//! All public types in this module are engine-neutral (zero `revm`, `evm2`, `alloy-evm`, or
//! `base-common-evm` types leak into the public API). Crate-private helpers construct exact
//! `evm2 1.0.0` `BlockEnv` and `ExecutionConfig` values with `Version::memory_limit` and
//! chain-specific transaction gas caps enforced.

use core::fmt;
use std::sync::Arc;

#[cfg(test)]
use alloy_consensus::SignableTransaction;
use alloy_consensus::transaction::Recovered;
use alloy_consensus::{TxEip1559, TxLegacy};
#[cfg(test)]
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
#[cfg(test)]
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_eips::eip7840::BlobParams;
use alloy_hardforks::ethereum::mainnet::{
    MAINNET_BPO1_TIMESTAMP as ALLOY_MAINNET_BPO1_TIMESTAMP,
    MAINNET_BPO2_TIMESTAMP as ALLOY_MAINNET_BPO2_TIMESTAMP,
    MAINNET_CANCUN_TIMESTAMP as ALLOY_MAINNET_CANCUN_TIMESTAMP,
    MAINNET_OSAKA_TIMESTAMP as ALLOY_MAINNET_OSAKA_TIMESTAMP,
    MAINNET_PRAGUE_TIMESTAMP as ALLOY_MAINNET_PRAGUE_TIMESTAMP,
};
#[cfg(test)]
use alloy_primitives::Signature;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, b256};
use base_common_genesis::{BaseUpgrade, UpgradeConfig};
use base_common_l1_fees::L1FeeParams;
use evm2::env::{BlockEnv as Evm2BlockEnv, BlockEnvExt as Evm2BlockEnvExt};
use evm2::ethereum::TxEnvelope;
use evm2::{BaseEvmTypes, SpecId};
#[cfg(test)]
use evm2::{ExecutionConfig, Version};
use hpm_domain::Chain;
use hpm_rpc::{RollupDaModel, SnapshotHeader};

use crate::error::SimError;
use crate::op_base_evm::{OpBaseBlockEnvExt, OpBaseEvmTypes, OpBaseSpecId};

/// Default per-frame simulation memory cap enforced by `evm2::Version::memory_limit` (64 MiB).
pub const DEFAULT_SIM_MEMORY_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// Arbitrum One per-transaction and block gas limit cap (`32_000_000`).
pub const ARBITRUM_TX_GAS_LIMIT_CAP: u64 = 32_000_000;

/// Ethereum Mainnet Cancun activation timestamp (`2024-03-13T13:55:35Z`).
pub const MAINNET_CANCUN_TIMESTAMP: u64 = ALLOY_MAINNET_CANCUN_TIMESTAMP;
/// Ethereum Mainnet Prague activation timestamp (`2025-05-07T10:05:11Z`).
pub const MAINNET_PRAGUE_TIMESTAMP: u64 = ALLOY_MAINNET_PRAGUE_TIMESTAMP;
/// Ethereum Mainnet Osaka activation timestamp (`2025-12-03T21:49:11Z`).
pub const MAINNET_OSAKA_TIMESTAMP: u64 = ALLOY_MAINNET_OSAKA_TIMESTAMP;
/// Ethereum Mainnet BPO1 activation timestamp (`2025-12-09T14:21:11Z`).
pub const MAINNET_BPO1_TIMESTAMP: u64 = ALLOY_MAINNET_BPO1_TIMESTAMP;
/// Ethereum Mainnet BPO2 activation timestamp (`2026-01-07T01:01:11Z`).
pub const MAINNET_BPO2_TIMESTAMP: u64 = ALLOY_MAINNET_BPO2_TIMESTAMP;

/// Base Mainnet Fjord activation timestamp (`2024-07-10T16:00:01Z`), oldest supported Base fork.
pub const BASE_FJORD_TIMESTAMP: u64 = 1_720_627_201;
/// Base Mainnet Jovian activation timestamp (`2025-12-02T16:00:01Z`).
pub const BASE_JOVIAN_TIMESTAMP: u64 = 1_764_691_201;
/// Base Mainnet Azul activation timestamp (`2026-05-28T18:00:00Z`).
pub const BASE_AZUL_TIMESTAMP: u64 = 1_779_991_200;
/// Base Mainnet Beryl activation timestamp (`2026-06-25T18:00:00Z`).
pub const BASE_BERYL_TIMESTAMP: u64 = 1_782_410_400;
/// Base Mainnet Cobalt activation timestamp (`2026-09-30T18:00:00Z`).
pub const BASE_COBALT_TIMESTAMP: u64 = 1_790_791_200;
/// Base Mainnet Denim activation timestamp (`2026-11-05T18:00:00Z`): B20 asset, stablecoin and
/// policy logic move to their V3 versions; no precompile is added or removed.
pub const BASE_DENIM_TIMESTAMP: u64 = 1_793_901_600;

/// OP Stack / Base `L1Block` predeploy contract (`0x4200000000000000000000000000000000000015`).
pub const BASE_L1_BLOCK_PREDEPLOY: Address = address!("0x4200000000000000000000000000000000000015");
/// Base `BaseFeeVault` predeploy collecting L2 base fees (`0x4200000000000000000000000000000000000019`).
pub const BASE_FEE_VAULT: Address = address!("0x4200000000000000000000000000000000000019");
/// Base `L1FeeVault` predeploy collecting Fjord/Ecotone L1 DA fees (`0x420000000000000000000000000000000000001a`).
pub const BASE_L1_FEE_VAULT: Address = address!("0x420000000000000000000000000000000000001a");
/// Base `OperatorFeeVault` predeploy collecting Jovian operator fees (`0x420000000000000000000000000000000000001b`).
pub const BASE_OPERATOR_FEE_VAULT: Address = address!("0x420000000000000000000000000000000000001b");

/// Engine-neutral Ethereum hardfork specification identifier owned by `hpm-sim`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EvmSpecId {
    /// Frontier.
    Frontier,
    /// Homestead.
    Homestead,
    /// Tangerine Whistle.
    Tangerine,
    /// Spurious Dragon.
    SpuriousDragon,
    /// Byzantium.
    Byzantium,
    /// Petersburg / Constantinople.
    Petersburg,
    /// Istanbul.
    Istanbul,
    /// Berlin.
    Berlin,
    /// London.
    London,
    /// Paris / The Merge.
    Merge,
    /// Shanghai.
    Shanghai,
    /// Cancun (EIP-4844, EIP-1153, EIP-6780).
    Cancun,
    /// Prague / Pectra (EIP-7702, EIP-2537, EIP-7623).
    Prague,
    /// Osaka / Fusaka (EIP-7823, EIP-7825, EIP-7951).
    Osaka,
    /// Amsterdam / Glamsterdam.
    Amsterdam,
}

impl EvmSpecId {
    #[inline]
    const fn order(self) -> u8 {
        match self {
            Self::Frontier => 0,
            Self::Homestead => 1,
            Self::Tangerine => 2,
            Self::SpuriousDragon => 3,
            Self::Byzantium => 4,
            Self::Petersburg => 5,
            Self::Istanbul => 6,
            Self::Berlin => 7,
            Self::London => 8,
            Self::Merge => 9,
            Self::Shanghai => 10,
            Self::Cancun => 11,
            Self::Prague => 12,
            Self::Osaka => 13,
            Self::Amsterdam => 14,
        }
    }

    /// Returns `true` iff `other` is active at or before `self`.
    #[must_use]
    #[inline]
    pub const fn enables(self, other: Self) -> bool {
        self.order() >= other.order()
    }

    #[inline]
    pub(crate) const fn to_evm2(self) -> SpecId {
        match self {
            Self::Frontier => SpecId::FRONTIER,
            Self::Homestead => SpecId::HOMESTEAD,
            Self::Tangerine => SpecId::TANGERINE,
            Self::SpuriousDragon => SpecId::SPURIOUS_DRAGON,
            Self::Byzantium => SpecId::BYZANTIUM,
            Self::Petersburg => SpecId::PETERSBURG,
            Self::Istanbul => SpecId::ISTANBUL,
            Self::Berlin => SpecId::BERLIN,
            Self::London => SpecId::LONDON,
            Self::Merge => SpecId::MERGE,
            Self::Shanghai => SpecId::SHANGHAI,
            Self::Cancun => SpecId::CANCUN,
            Self::Prague => SpecId::PRAGUE,
            Self::Osaka => SpecId::OSAKA,
            Self::Amsterdam => SpecId::AMSTERDAM,
        }
    }
}

impl fmt::Display for EvmSpecId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Frontier => "Frontier",
            Self::Homestead => "Homestead",
            Self::Tangerine => "Tangerine",
            Self::SpuriousDragon => "SpuriousDragon",
            Self::Byzantium => "Byzantium",
            Self::Petersburg => "Petersburg",
            Self::Istanbul => "Istanbul",
            Self::Berlin => "Berlin",
            Self::London => "London",
            Self::Merge => "Merge",
            Self::Shanghai => "Shanghai",
            Self::Cancun => "Cancun",
            Self::Prague => "Prague",
            Self::Osaka => "Osaka",
            Self::Amsterdam => "Amsterdam",
        };
        f.write_str(name)
    }
}

/// Engine-neutral Base / OP Stack network upgrade identifier owned by `hpm-sim`.
///
/// Mirrors `base_common_genesis::BaseUpgrade` in chronological activation order without exposing
/// external execution-engine types in `hpm-sim`'s public API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum BaseUpgradeId {
    /// Bedrock (execution-only, genesis).
    Bedrock,
    /// Regolith.
    Regolith,
    /// Canyon.
    Canyon,
    /// Delta (contract-backed config upgrade, not on execution ladder).
    Delta,
    /// Ecotone.
    Ecotone,
    /// Fjord (`FastLZ` L1 DA pricing, RIP-7212 P256VERIFY).
    Fjord,
    /// Granite (BN254 pairing input cap 112,687 B).
    Granite,
    /// Holocene.
    Holocene,
    /// Pectra blob schedule (contract-backed config upgrade, not on execution ladder).
    PectraBlobSchedule,
    /// Isthmus (Prague + operator fee + BLS12-381 caps).
    Isthmus,
    /// Jovian (reduced BN254/BLS caps + Jovian operator fee + DA footprint scalar).
    Jovian,
    /// Azul (Osaka + EIP-7825 16.77M tx gas cap + Osaka MODEXP/P256VERIFY).
    Azul,
    /// Beryl (Base B20 factory, policy registry, activation registry, dynamic B20 tokens).
    Beryl,
    /// Cobalt (2D nonce manager + tx context precompiles).
    Cobalt,
    /// Denim (B20 asset, stablecoin, and policy V3 logic).
    Denim,
    /// Everest (future upgrade — refused fail-closed until pinned and explicitly allowed).
    Everest,
    /// Zenith (experimental future upgrade — refused fail-closed).
    Zenith,
}

impl BaseUpgradeId {
    /// All known Base upgrades in chronological order.
    pub const VARIANTS: [Self; 17] = [
        Self::Bedrock,
        Self::Regolith,
        Self::Canyon,
        Self::Delta,
        Self::Ecotone,
        Self::Fjord,
        Self::Granite,
        Self::Holocene,
        Self::PectraBlobSchedule,
        Self::Isthmus,
        Self::Jovian,
        Self::Azul,
        Self::Beryl,
        Self::Cobalt,
        Self::Denim,
        Self::Everest,
        Self::Zenith,
    ];

    /// Execution-ladder upgrades in chronological order (matching
    /// `base_common_genesis::BaseUpgrade::EXECUTION_VARIANTS`).
    pub const EXECUTION_VARIANTS: [Self; 14] = [
        Self::Bedrock,
        Self::Regolith,
        Self::Canyon,
        Self::Ecotone,
        Self::Fjord,
        Self::Granite,
        Self::Holocene,
        Self::Isthmus,
        Self::Jovian,
        Self::Azul,
        Self::Beryl,
        Self::Cobalt,
        Self::Denim,
        Self::Everest,
    ];

    /// Contract-backed upgrades in L1 `ProtocolVersions::getSchedule()` order (matching
    /// `base_common_genesis::BaseUpgrade::CONTRACT_VARIANTS`).
    pub const CONTRACT_VARIANTS: [Self; 15] = [
        Self::Regolith,
        Self::Canyon,
        Self::Delta,
        Self::Ecotone,
        Self::Fjord,
        Self::Granite,
        Self::Holocene,
        Self::PectraBlobSchedule,
        Self::Isthmus,
        Self::Jovian,
        Self::Azul,
        Self::Beryl,
        Self::Cobalt,
        Self::Denim,
        Self::Everest,
    ];

    /// Numeric chronological index (`0..17`).
    #[must_use]
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            Self::Bedrock => 0,
            Self::Regolith => 1,
            Self::Canyon => 2,
            Self::Delta => 3,
            Self::Ecotone => 4,
            Self::Fjord => 5,
            Self::Granite => 6,
            Self::Holocene => 7,
            Self::PectraBlobSchedule => 8,
            Self::Isthmus => 9,
            Self::Jovian => 10,
            Self::Azul => 11,
            Self::Beryl => 12,
            Self::Cobalt => 13,
            Self::Denim => 14,
            Self::Everest => 15,
            Self::Zenith => 16,
        }
    }

    /// Returns `true` iff `target` is active at or before `self`.
    #[must_use]
    #[inline]
    pub const fn is_enabled_in(self, target: Self) -> bool {
        self.index() >= target.index()
    }

    /// Returns `true` iff this upgrade changes EVM execution and sits on the execution fork ladder.
    #[must_use]
    #[inline]
    pub const fn is_execution(self) -> bool {
        !matches!(self, Self::Delta | Self::PectraBlobSchedule | Self::Zenith)
    }

    /// Returns `true` iff this upgrade has a slot in L1 `ProtocolVersions::getSchedule()`.
    #[must_use]
    #[inline]
    pub const fn is_contract_backed(self) -> bool {
        !matches!(self, Self::Bedrock | Self::Zenith)
    }

    /// Maps this Base upgrade to its underlying Ethereum [`EvmSpecId`].
    #[must_use]
    #[inline]
    pub const fn into_eth_spec(self) -> EvmSpecId {
        match self {
            Self::Bedrock | Self::Regolith => EvmSpecId::Merge,
            Self::Canyon | Self::Delta => EvmSpecId::Shanghai,
            Self::Ecotone
            | Self::Fjord
            | Self::Granite
            | Self::Holocene
            | Self::PectraBlobSchedule => EvmSpecId::Cancun,
            Self::Isthmus | Self::Jovian => EvmSpecId::Prague,
            Self::Azul
            | Self::Beryl
            | Self::Cobalt
            | Self::Denim
            | Self::Everest
            | Self::Zenith => EvmSpecId::Osaka,
        }
    }

    /// Canonical upgrade name.
    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bedrock => "Bedrock",
            Self::Regolith => "Regolith",
            Self::Canyon => "Canyon",
            Self::Delta => "Delta",
            Self::Ecotone => "Ecotone",
            Self::Fjord => "Fjord",
            Self::Granite => "Granite",
            Self::Holocene => "Holocene",
            Self::PectraBlobSchedule => "PectraBlobSchedule",
            Self::Isthmus => "Isthmus",
            Self::Jovian => "Jovian",
            Self::Azul => "Azul",
            Self::Beryl => "Beryl",
            Self::Cobalt => "Cobalt",
            Self::Denim => "Denim",
            Self::Everest => "Everest",
            Self::Zenith => "Zenith",
        }
    }

    #[inline]
    pub(crate) const fn to_base_upgrade(self) -> BaseUpgrade {
        match self {
            Self::Bedrock => BaseUpgrade::Bedrock,
            Self::Regolith => BaseUpgrade::Regolith,
            Self::Canyon => BaseUpgrade::Canyon,
            Self::Delta => BaseUpgrade::Delta,
            Self::Ecotone => BaseUpgrade::Ecotone,
            Self::Fjord => BaseUpgrade::Fjord,
            Self::Granite => BaseUpgrade::Granite,
            Self::Holocene => BaseUpgrade::Holocene,
            Self::PectraBlobSchedule => BaseUpgrade::PectraBlobSchedule,
            Self::Isthmus => BaseUpgrade::Isthmus,
            Self::Jovian => BaseUpgrade::Jovian,
            Self::Azul => BaseUpgrade::Azul,
            Self::Beryl => BaseUpgrade::Beryl,
            Self::Cobalt => BaseUpgrade::Cobalt,
            Self::Denim => BaseUpgrade::Denim,
            Self::Everest => BaseUpgrade::Everest,
            Self::Zenith => BaseUpgrade::Zenith,
        }
    }
}

impl fmt::Display for BaseUpgradeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Engine-neutral OP Stack / Base `L1Block` fee parameters owned by `hpm-sim`.
///
/// Mirrors the exact storage layout of the `L1Block` predeploy
/// (`0x4200000000000000000000000000000000000015`) and delegates all fee math to engine-neutral
/// `base_common_l1_fees::L1FeeParams`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseL1BlockInfo {
    /// L2 block number these parameters belong to (`None` if unpinned).
    pub l2_block: Option<u64>,
    /// L1 origin block base fee in wei (slot `1`).
    pub l1_base_fee: U256,
    /// Pre-Ecotone L1 fee overhead (`None` once Ecotone is active unless `empty_ecotone_scalars`).
    pub l1_fee_overhead: Option<U256>,
    /// L1 base fee scalar (slot `6` pre-Ecotone; slot `3` bytes `16..20` Ecotone+).
    pub l1_base_fee_scalar: U256,
    /// L1 blob base fee (slot `7`, Ecotone+).
    pub l1_blob_base_fee: Option<U256>,
    /// L1 blob base fee scalar (slot `3` bytes `20..24`, Ecotone+).
    pub l1_blob_base_fee_scalar: Option<U256>,
    /// Operator fee scalar (slot `8` bytes `20..24`, Isthmus+).
    pub operator_fee_scalar: Option<U256>,
    /// Operator fee constant (slot `8` bytes `24..32`, Isthmus+).
    pub operator_fee_constant: Option<U256>,
    /// Jovian DA-footprint gas scalar (slot `8` bytes `18..20`, Jovian+).
    pub da_footprint_gas_scalar: Option<u16>,
    /// `true` iff Ecotone is active but scalars have not yet been populated (falls back to Bedrock).
    pub empty_ecotone_scalars: bool,
}

impl BaseL1BlockInfo {
    /// Byte offset of 4-byte big-endian `baseFeeScalar` in slot [`Self::ECOTONE_L1_FEE_SCALARS_SLOT`].
    pub const BASE_FEE_SCALAR_OFFSET: usize = 16;
    /// Byte offset of 4-byte big-endian `blobBaseFeeScalar` in slot [`Self::ECOTONE_L1_FEE_SCALARS_SLOT`].
    pub const BLOB_BASE_FEE_SCALAR_OFFSET: usize = 20;
    /// Byte offset of 4-byte big-endian `operatorFeeScalar` in slot [`Self::OPERATOR_FEE_SCALARS_SLOT`].
    pub const OPERATOR_FEE_SCALAR_OFFSET: usize = 20;
    /// Byte offset of 8-byte big-endian `operatorFeeConstant` in slot [`Self::OPERATOR_FEE_SCALARS_SLOT`].
    pub const OPERATOR_FEE_CONSTANT_OFFSET: usize = 24;
    /// Byte offset of 2-byte big-endian `daFootprintGasScalar` in slot [`Self::DA_FOOTPRINT_GAS_SCALAR_SLOT`].
    pub const DA_FOOTPRINT_GAS_SCALAR_OFFSET: usize = 18;
    /// Fixed-point decimal scaling factor for Isthmus operator fee scalar (`1_000_000`).
    pub const OPERATOR_FEE_SCALAR_DECIMAL: u64 = base_common_l1_fees::OPERATOR_FEE_SCALAR_DECIMAL;
    /// Jovian multiplier applied to `gas * operatorFeeScalar` (`100`).
    pub const OPERATOR_FEE_JOVIAN_MULTIPLIER: u64 =
        base_common_l1_fees::OPERATOR_FEE_JOVIAN_MULTIPLIER;

    /// `L1Block` storage slot `1` (`basefee`).
    pub const L1_BASE_FEE_SLOT: U256 = U256::from_limbs([1, 0, 0, 0]);
    /// `L1Block` storage slot `3` (packed Ecotone `baseFeeScalar` and `blobBaseFeeScalar`).
    pub const ECOTONE_L1_FEE_SCALARS_SLOT: U256 = U256::from_limbs([3, 0, 0, 0]);
    /// `L1Block` storage slot `5` (pre-Ecotone `l1FeeOverhead`).
    pub const L1_OVERHEAD_SLOT: U256 = U256::from_limbs([5, 0, 0, 0]);
    /// `L1Block` storage slot `6` (pre-Ecotone `l1FeeScalar`).
    pub const L1_SCALAR_SLOT: U256 = U256::from_limbs([6, 0, 0, 0]);
    /// `L1Block` storage slot `7` (Ecotone `blobBaseFee`).
    pub const ECOTONE_L1_BLOB_BASE_FEE_SLOT: U256 = U256::from_limbs([7, 0, 0, 0]);
    /// `L1Block` storage slot `8` (packed Isthmus `operatorFeeScalar` & `operatorFeeConstant`).
    pub const OPERATOR_FEE_SCALARS_SLOT: U256 = U256::from_limbs([8, 0, 0, 0]);
    /// `L1Block` storage slot `8` (packed Jovian `daFootprintGasScalar`).
    pub const DA_FOOTPRINT_GAS_SCALAR_SLOT: U256 = U256::from_limbs([8, 0, 0, 0]);
    /// Empty 8-byte Ecotone scalar sentinel (`[0; 8]`).
    pub const EMPTY_SCALARS: [u8; 8] = [0u8; 8];

    /// Builds an all-zero [`BaseL1BlockInfo`] pinned to `block_number` (useful for zero-fee
    /// read-only parity proofs and offline tests).
    #[must_use]
    pub const fn zero(block_number: u64) -> Self {
        Self {
            l2_block: Some(block_number),
            l1_base_fee: U256::ZERO,
            l1_fee_overhead: None,
            l1_base_fee_scalar: U256::ZERO,
            l1_blob_base_fee: Some(U256::ZERO),
            l1_blob_base_fee_scalar: Some(U256::ZERO),
            operator_fee_scalar: Some(U256::ZERO),
            operator_fee_constant: Some(U256::ZERO),
            da_footprint_gas_scalar: Some(0),
            empty_ecotone_scalars: false,
        }
    }

    /// Calculates the OP Stack L1 data-availability fee in wei for `enveloped_tx` under `upgrade`.
    #[must_use]
    pub fn calculate_tx_l1_cost(&self, enveloped_tx: &[u8], upgrade: BaseUpgradeId) -> U256 {
        if upgrade.is_enabled_in(BaseUpgradeId::Fjord) {
            if enveloped_tx.is_empty() || enveloped_tx.first() == Some(&0x7E) {
                return U256::ZERO;
            }
            let calldata_cost = self
                .l1_base_fee
                .saturating_mul(U256::from(base_common_flz::NON_ZERO_BYTE_COST))
                .saturating_mul(self.l1_base_fee_scalar);
            let blob_cost = self
                .l1_blob_base_fee
                .unwrap_or_default()
                .saturating_mul(self.l1_blob_base_fee_scalar.unwrap_or_default());
            let l1_fee_scaled = calldata_cost.saturating_add(blob_cost);
            if l1_fee_scaled.is_zero() {
                return U256::ZERO;
            }
            let estimated = crate::op_base_evm::tx_estimated_size_fjord_fast(enveloped_tx);
            if let Ok(scaled_u64) = u64::try_from(l1_fee_scaled) {
                let prod = u128::from(estimated).saturating_mul(u128::from(scaled_u64));
                return U256::from(prod / 1_000_000_000_000u128);
            }
            return U256::from(estimated)
                .saturating_mul(l1_fee_scaled)
                .wrapping_div(U256::from(1_000_000_000_000u64));
        }
        self.to_l1_fee_params()
            .calculate_tx_l1_cost(enveloped_tx, upgrade.to_base_upgrade())
    }

    /// Calculates the Isthmus/Jovian operator fee in wei for `enveloped_tx` and `gas` under
    /// `upgrade` (returns `0` prior to Isthmus or for fee-exempt deposits).
    #[must_use]
    #[inline]
    pub fn operator_fee_charge(
        &self,
        enveloped_tx: &[u8],
        gas: u64,
        upgrade: BaseUpgradeId,
    ) -> U256 {
        if !upgrade.is_enabled_in(BaseUpgradeId::Isthmus)
            || enveloped_tx.is_empty()
            || enveloped_tx.first() == Some(&0x7E)
        {
            return U256::ZERO;
        }
        compute_base_operator_fee(self, gas, upgrade)
    }

    /// Calculates the Jovian DA-footprint gas for `enveloped_tx`.
    #[must_use]
    pub fn jovian_da_footprint(&self, enveloped_tx: &[u8]) -> u64 {
        let Some(scalar) = self.da_footprint_gas_scalar else {
            return 0;
        };
        let estimated = crate::op_base_evm::tx_estimated_size_fjord_fast(enveloped_tx);
        (estimated / 1_000_000).saturating_mul(u64::from(scalar))
    }

    pub(crate) fn to_l1_fee_params(&self) -> L1FeeParams {
        L1FeeParams {
            l1_base_fee: self.l1_base_fee,
            l1_fee_overhead: self.l1_fee_overhead,
            l1_base_fee_scalar: self.l1_base_fee_scalar,
            l1_blob_base_fee: self.l1_blob_base_fee,
            l1_blob_base_fee_scalar: self.l1_blob_base_fee_scalar,
            operator_fee_scalar: self.operator_fee_scalar,
            operator_fee_constant: self.operator_fee_constant,
            empty_ecotone_scalars: self.empty_ecotone_scalars,
            da_footprint_gas_scalar: self.da_footprint_gas_scalar.map(U256::from),
        }
    }
}

/// Explicitly distinguishes pre-submission hypothetical child-block simulation from historical
/// pre-transaction block replay (`SPEC-03 §3.1`, GPT-6.2-sol §4).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed simulation block-context mode ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SimulationBlockMode {
    /// Pre-submission simulation targeting the next hypothetical child block after `header`.
    HypotheticalChildBlock {
        /// Hypothetical child block height (`header.block_number + 1`).
        next_block_number: u64,
        /// Hypothetical child block Unix timestamp (`header.timestamp + block_time`).
        next_timestamp: u64,
        /// Optional child block base fee override (`None` keeps `header.base_fee_per_gas`).
        next_base_fee: Option<u64>,
    },
    /// Exact historical replay inside `header`'s block number and timestamp.
    HistoricalReplay,
}

impl SimulationBlockMode {
    /// Resolves effective `(block_number, timestamp, base_fee_per_gas)` from `header`.
    #[must_use]
    pub fn resolve_block_fields(self, header: &SnapshotHeader) -> (u64, u64, u64) {
        let header_base_fee = u64::try_from(header.base_fee_per_gas).unwrap_or(u64::MAX);
        match self {
            Self::HypotheticalChildBlock {
                next_block_number,
                next_timestamp,
                next_base_fee,
            } => (
                next_block_number,
                next_timestamp,
                next_base_fee.unwrap_or(header_base_fee),
            ),
            Self::HistoricalReplay => (header.block_number, header.timestamp, header_base_fee),
        }
    }
}

/// Optional explicit L1 DA & operator fee parameters for Base / Optimism offline witnesses.
///
/// Over live/forked state (`LoadFromPredeploy`), `OpBaseTxHooks` automatically loads
/// [`BaseL1BlockInfo`] from the `L1Block` predeploy (`0x4200000000000000000000000000000000000015`)
/// via untracked storage reads. Over offline witness DBs lacking `L1Block` predeploy storage,
/// supply [`BaseL1FeeConfig::Explicit`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Base L1 fee source ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseL1FeeConfig {
    /// Reload L1 block parameters directly from the `L1Block` predeploy storage slots in the DB.
    LoadFromPredeploy,
    /// Use explicit L1 DA & Jovian operator fee parameters (pinned to `l2_block = block_number`).
    Explicit(Arc<BaseL1BlockInfo>),
}

impl BaseL1FeeConfig {
    /// Cheap `O(1)` copy sharing any explicit [`BaseL1BlockInfo`] via `Arc::clone`.
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        match self {
            Self::LoadFromPredeploy => Self::LoadFromPredeploy,
            Self::Explicit(info) => Self::Explicit(Arc::clone(info)),
        }
    }

    /// Wraps an explicit [`BaseL1BlockInfo`] into [`Self::Explicit`].
    #[must_use]
    pub fn explicit(info: BaseL1BlockInfo) -> Self {
        Self::Explicit(Arc::new(info))
    }

    /// Builds an all-zero explicit [`BaseL1FeeConfig`] for zero-fee read-only parity runs.
    #[must_use]
    pub fn zero(block_number: u64) -> Self {
        Self::Explicit(Arc::new(BaseL1BlockInfo::zero(block_number)))
    }

    /// Builds a realistic Base post-Jovian explicit [`BaseL1BlockInfo`] for deterministic offline
    /// simulation tests and benchmarks.
    #[must_use]
    pub fn realistic_offline_post_jovian(block_number: u64) -> Self {
        Self::Explicit(Arc::new(BaseL1BlockInfo {
            l2_block: Some(block_number),
            l1_base_fee: U256::from(2_000_000_000u64),
            l1_fee_overhead: None,
            l1_base_fee_scalar: U256::from(2_269u64),
            l1_blob_base_fee: Some(U256::from(1_000_000u64)),
            l1_blob_base_fee_scalar: Some(U256::from(1_055_762u64)),
            operator_fee_scalar: Some(U256::from(2u64)),
            operator_fee_constant: Some(U256::from(1_000u64)),
            da_footprint_gas_scalar: Some(400u16),
            empty_ecotone_scalars: false,
        }))
    }
}

/// Derives exact Ethereum Mainnet [`EvmSpecId`] for `timestamp`, failing closed prior to Cancun.
///
/// # Errors
///
/// Returns [`SimError::UnsupportedFork`] if `timestamp < MAINNET_CANCUN_TIMESTAMP`.
pub const fn mainnet_spec_id_at(timestamp: u64) -> Result<EvmSpecId, SimError> {
    if timestamp >= MAINNET_OSAKA_TIMESTAMP {
        Ok(EvmSpecId::Osaka)
    } else if timestamp >= MAINNET_PRAGUE_TIMESTAMP {
        Ok(EvmSpecId::Prague)
    } else if timestamp >= MAINNET_CANCUN_TIMESTAMP {
        Ok(EvmSpecId::Cancun)
    } else {
        Err(SimError::UnsupportedFork {
            chain: Chain::EthereumMainnet,
            timestamp,
        })
    }
}

/// Derives exact Ethereum Mainnet EIP-7840 / BPO [`BlobParams`] for `timestamp`.
#[must_use]
pub const fn mainnet_blob_params_at(timestamp: u64) -> BlobParams {
    if timestamp >= MAINNET_BPO2_TIMESTAMP {
        BlobParams::bpo2()
    } else if timestamp >= MAINNET_BPO1_TIMESTAMP {
        BlobParams::bpo1()
    } else if timestamp >= MAINNET_PRAGUE_TIMESTAMP {
        BlobParams::prague()
    } else {
        BlobParams::cancun()
    }
}

/// Ethereum Mainnet execution context (`evm2 1.0.0`, `EvmSpecId::Osaka`/`Prague`/`Cancun`,
/// explicit timestamp-derived `BlobParams`, active `memory_limit_bytes`).
#[derive(Clone, Debug)]
pub struct MainnetSimContext {
    /// Pinned snapshot header.
    pub header: SnapshotHeader,
    /// Effective block number.
    pub block_number: u64,
    /// Effective block timestamp.
    pub timestamp: u64,
    /// Effective block base fee in wei.
    pub base_fee: u64,
    /// Block coinbase / beneficiary address.
    pub beneficiary: Address,
    /// Block `PREVRANDAO` (`mix_hash`) value — strictly separated from `header.block_hash` (`FC-08`).
    pub prevrandao: B256,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Resolved Ethereum [`EvmSpecId`].
    pub spec_id: EvmSpecId,
    /// Timestamp-derived EIP-7840 / BPO blob parameters.
    pub blob_params: BlobParams,
    /// Per-frame `evm2::Version::memory_limit` in bytes (default [`DEFAULT_SIM_MEMORY_LIMIT_BYTES`]).
    pub memory_limit_bytes: u64,
}

/// Exact 64-bit reciprocal supporting branchless single-multiply `u64 / d` (Granlund-Montgomery)
/// and division-free `u128 / d` (Möller-Granlund Algorithm 4, 2010).
#[derive(Clone, Copy, Debug)]
struct Recip64 {
    d: u64,
    d_norm: u64,
    mg_v: u64,
    gm_mul: u64,
    shift: u32,
    gm_shift: u32,
}

#[inline]
const fn u128_split(x: u128) -> (u64, u64) {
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
    ] = x.to_le_bytes();
    let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let hi = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    (hi, lo)
}

#[inline]
const fn u64_to_u128(v: u64) -> u128 {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = v.to_le_bytes();
    u128::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0])
}

#[inline]
const fn u128_to_u64_exact(v: u128) -> u64 {
    let (hi, lo) = u128_split(v);
    assert!(hi == 0, "expected u128 constant to fit in u64");
    lo
}

#[inline]
fn udiv_2by1(u1: u64, u0: u64, d_norm: u64, mg_v: u64) -> (u64, u64) {
    let wide_u = (u128::from(u1) << 64) | u128::from(u0);
    let q_prod = u128::from(u1)
        .wrapping_mul(u128::from(mg_v))
        .wrapping_add(wide_u);
    let (q_hi, q0) = u128_split(q_prod);
    let mut q1 = q_hi.wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d_norm));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d_norm);
    }
    if r >= d_norm {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d_norm);
    }
    (q1, r)
}

impl Recip64 {
    const fn new(d: u64) -> Self {
        if d <= 1 {
            return Self {
                d: 1,
                d_norm: 1u64 << 63,
                mg_v: u64::MAX,
                gm_mul: 0,
                shift: 63,
                gm_shift: 0,
            };
        }
        let shift = d.leading_zeros();
        let d_norm = d << shift;
        let (_, mg_v) = u128_split(u128::MAX / u64_to_u128(d_norm));
        let (gm_mul, gm_shift) = if shift == 0 {
            (0, 0)
        } else {
            let l = 64u32.saturating_sub(d.saturating_sub(1).leading_zeros());
            let numer = (1u128 << (64u32.saturating_add(l)))
                .wrapping_add(u64_to_u128(d))
                .wrapping_sub(1);
            let (_, m_lo) = u128_split(numer / u64_to_u128(d));
            (m_lo, l.saturating_sub(1))
        };
        Self {
            d,
            d_norm,
            mg_v,
            gm_mul,
            shift,
            gm_shift,
        }
    }

    #[inline]
    fn div_u64(self, x: u64) -> u64 {
        if self.d == 1 {
            return x;
        }
        if self.shift == 0 {
            return u64::from(x >= self.d);
        }
        let (t, _) = u128_split(u128::from(x).wrapping_mul(u128::from(self.gm_mul)));
        t.wrapping_add(x.wrapping_sub(t) >> 1) >> self.gm_shift
    }

    #[inline]
    fn div_u128(self, x: u128) -> u128 {
        if self.d == 1 {
            return x;
        }
        let (hi, lo) = u128_split(x);
        if hi == 0 {
            return u128::from(self.div_u64(lo));
        }
        let (u2, u1, u0) = if self.shift == 0 {
            (0, hi, lo)
        } else {
            let inv_shift = 64u32.saturating_sub(self.shift);
            (
                hi >> inv_shift,
                (hi << self.shift) | (lo >> inv_shift),
                lo << self.shift,
            )
        };
        if u2 == 0 && u1 < self.d_norm {
            let (q0, _) = udiv_2by1(u1, u0, self.d_norm, self.mg_v);
            return u128::from(q0);
        }
        let (q1, r1) = udiv_2by1(u2, u1, self.d_norm, self.mg_v);
        let (q0, _) = udiv_2by1(r1, u0, self.d_norm, self.mg_v);
        (u128::from(q1) << 64) | u128::from(q0)
    }
}

const CANCUN_UPDATE_FRACTION: u64 = u128_to_u64_exact(BlobParams::cancun().update_fraction);
const PRAGUE_UPDATE_FRACTION: u64 = u128_to_u64_exact(BlobParams::prague().update_fraction);
const BPO1_UPDATE_FRACTION: u64 = u128_to_u64_exact(BlobParams::bpo1().update_fraction);
const BPO2_UPDATE_FRACTION: u64 = u128_to_u64_exact(BlobParams::bpo2().update_fraction);

const RECIP_CANCUN: Recip64 = Recip64::new(CANCUN_UPDATE_FRACTION);
const RECIP_PRAGUE: Recip64 = Recip64::new(PRAGUE_UPDATE_FRACTION);
const RECIP_BPO1: Recip64 = Recip64::new(BPO1_UPDATE_FRACTION);
const RECIP_BPO2: Recip64 = Recip64::new(BPO2_UPDATE_FRACTION);

const RECIP_SMALL_LEN: usize = 256;

#[expect(
    clippy::indexing_slicing,
    reason = "const-evaluated table initialization bounded strictly by idx < RECIP_SMALL_LEN"
)]
const fn build_small_recips() -> [Recip64; RECIP_SMALL_LEN] {
    let mut table = [Recip64::new(1); RECIP_SMALL_LEN];
    let mut idx = 0usize;
    let mut d = 1u64;
    while idx < RECIP_SMALL_LEN {
        table[idx] = Recip64::new(d);
        idx = idx.wrapping_add(1);
        d = d.wrapping_add(1);
    }
    table
}

const RECIP_SMALL: [Recip64; RECIP_SMALL_LEN] = build_small_recips();

#[inline]
const fn recip_for_update_fraction(d: u64) -> Recip64 {
    match d {
        BPO2_UPDATE_FRACTION => RECIP_BPO2,
        BPO1_UPDATE_FRACTION => RECIP_BPO1,
        PRAGUE_UPDATE_FRACTION => RECIP_PRAGUE,
        CANCUN_UPDATE_FRACTION => RECIP_CANCUN,
        _ => Recip64::new(d),
    }
}

/// Compact 16-byte single-multiply Granlund-Montgomery reciprocal for `u64 / d` (`2 <= d < 2^63`).
#[derive(Clone, Copy, Debug)]
struct Gm64 {
    mul: u64,
    shift: u32,
}

impl Gm64 {
    const fn new(d: u64) -> Self {
        let l = 64u32.saturating_sub(d.saturating_sub(1).leading_zeros());
        let numer = (1u128 << (64u32.saturating_add(l)))
            .wrapping_add(u64_to_u128(d))
            .wrapping_sub(1);
        let (_, m_lo) = u128_split(numer / u64_to_u128(d));
        Self {
            mul: m_lo,
            shift: l.saturating_sub(1),
        }
    }

    #[inline]
    fn div(self, x: u64) -> u64 {
        let (t, _) = u128_split(u128::from(x).wrapping_mul(u128::from(self.mul)));
        t.wrapping_add(x.wrapping_sub(t) >> 1) >> self.shift
    }
}

const FORK_STEP_TABLE_LEN: usize = 32;

#[expect(
    clippy::indexing_slicing,
    reason = "const-evaluated table initialization bounded strictly by idx < FORK_STEP_TABLE_LEN"
)]
const fn build_fork_step_table(d: u64) -> [Gm64; FORK_STEP_TABLE_LEN] {
    let mut table = [Gm64::new(2); FORK_STEP_TABLE_LEN];
    let mut idx = 0usize;
    let mut i = 1u64;
    while idx < FORK_STEP_TABLE_LEN {
        table[idx] = Gm64::new(d.wrapping_mul(i));
        idx = idx.wrapping_add(1);
        i = i.wrapping_add(1);
    }
    table
}

const STEPS_CANCUN: [Gm64; FORK_STEP_TABLE_LEN] = build_fork_step_table(CANCUN_UPDATE_FRACTION);
const STEPS_PRAGUE: [Gm64; FORK_STEP_TABLE_LEN] = build_fork_step_table(PRAGUE_UPDATE_FRACTION);
const STEPS_BPO1: [Gm64; FORK_STEP_TABLE_LEN] = build_fork_step_table(BPO1_UPDATE_FRACTION);
const STEPS_BPO2: [Gm64; FORK_STEP_TABLE_LEN] = build_fork_step_table(BPO2_UPDATE_FRACTION);

#[inline]
const fn fork_step_table(d: u64) -> Option<&'static [Gm64; FORK_STEP_TABLE_LEN]> {
    match d {
        BPO2_UPDATE_FRACTION => Some(&STEPS_BPO2),
        BPO1_UPDATE_FRACTION => Some(&STEPS_BPO1),
        PRAGUE_UPDATE_FRACTION => Some(&STEPS_PRAGUE),
        CANCUN_UPDATE_FRACTION => Some(&STEPS_CANCUN),
        _ => None,
    }
}

/// Multiplies `a: u128` by `b: u64` producing exact 192-bit `(hi: u64, lo: u128)`.
#[inline]
fn mul_u128_u64(a: u128, b: u64) -> (u64, u128) {
    let (a_hi, a_lo) = u128_split(a);
    let b128 = u128::from(b);
    let lo_prod = u128::from(a_lo).wrapping_mul(b128);
    let (lo_carry, res_lo) = u128_split(lo_prod);
    let hi_prod = u128::from(a_hi)
        .wrapping_mul(b128)
        .wrapping_add(u128::from(lo_carry));
    let (res_hi, res_mid) = u128_split(hi_prod);
    (res_hi, (u128::from(res_mid) << 64) | u128::from(res_lo))
}

/// Adds `addend: u128` into 192-bit `(hi: u64, lo: u128)`, returning `None` on 192-bit overflow.
#[inline]
fn checked_add_u192_u128(hi: u64, lo: u128, addend: u128) -> Option<(u64, u128)> {
    let (next_lo, carry) = lo.overflowing_add(addend);
    let next_hi = hi.checked_add(u64::from(carry))?;
    Some((next_hi, next_lo))
}

/// Divides exact 192-bit `(hi64, lo128)` by `self.d`, returning `(q_hi: u64, q_lo: u128)`.
///
/// Exact for all `hi64: u64, lo128: u128` and `self.d >= 1` because normalizing by `self.shift`
/// yields `w3 = hi64 >> (64 - shift) < 2^shift <= 2^63 <= self.d_norm`, so `udiv_2by1(w3, w2)`
/// never overflows `u64`.
impl Recip64 {
    #[inline]
    fn div_u192(self, hi64: u64, lo128: u128) -> (u64, u128) {
        if hi64 == 0 {
            return (0, self.div_u128(lo128));
        }
        if self.d == 1 {
            return (hi64, lo128);
        }
        let (mid_word, lo_word) = u128_split(lo128);
        let (w3, w2, w1, w0) = if self.shift == 0 {
            (0, hi64, mid_word, lo_word)
        } else {
            let inv = 64u32.saturating_sub(self.shift);
            (
                hi64 >> inv,
                (hi64 << self.shift) | (mid_word >> inv),
                (mid_word << self.shift) | (lo_word >> inv),
                lo_word << self.shift,
            )
        };
        let (q2, r2) = if w3 == 0 && w2 < self.d_norm {
            (0, w2)
        } else {
            udiv_2by1(w3, w2, self.d_norm, self.mg_v)
        };
        let (q1, r1) = udiv_2by1(r2, w1, self.d_norm, self.mg_v);
        let (q0, _) = udiv_2by1(r1, w0, self.d_norm, self.mg_v);
        (q2, (u128::from(q1) << 64) | u128::from(q0))
    }

    #[inline]
    fn div_u192_checked_u128(self, hi64: u64, lo128: u128) -> Option<u128> {
        if hi64 >= self.d {
            return None;
        }
        let (q_hi, q_lo) = self.div_u192(hi64, lo128);
        if q_hi == 0 { Some(q_lo) } else { None }
    }
}

/// Divides `q1` by loop index `i >= 1` using precomputed small reciprocals.
#[inline]
fn div_by_iter_u64(q1: u64, i: usize) -> u64 {
    if i == 1 {
        return q1;
    }
    RECIP_SMALL.get(i.wrapping_sub(1)).map_or_else(
        || {
            u64::try_from(i)
                .ok()
                .and_then(|i_u64| q1.checked_div(i_u64))
                .unwrap_or(0)
        },
        |ir| ir.div_u64(q1),
    )
}

/// Divides `q1: u128` by loop index `i >= 1` using precomputed small reciprocals.
#[inline]
fn div_by_iter_u128(q1: u128, i: usize) -> u128 {
    if i == 1 {
        return q1;
    }
    RECIP_SMALL.get(i.wrapping_sub(1)).map_or_else(
        || {
            u128::try_from(i)
                .ok()
                .and_then(|i_u128| q1.checked_div(i_u128))
                .unwrap_or(0)
        },
        |ir| ir.div_u128(q1),
    )
}

/// Runs the fast 64-bit Taylor accumulation phase.
///
/// Returns `Ok(final_fee)` when the entire series converges inside `u64`, or
/// `Err((out_u64, acc_u64, next_i))` to hand off seamlessly into the 192-bit phase.
#[inline]
fn calc_blob_fee_u64_phase(
    d_recip: Recip64,
    step_table: Option<&'static [Gm64; FORK_STEP_TABLE_LEN]>,
    excess_blob_gas: u64,
    mut acc_u64: u64,
) -> Result<u128, (u64, u64, usize)> {
    let mut out_u64: u64 = 0;
    let mut i: usize = 1;
    if let Some(steps) = step_table {
        while acc_u64 > 0 {
            let Some(next_out) = out_u64.checked_add(acc_u64) else {
                return Err((out_u64, acc_u64, i));
            };
            let Some(prod) = acc_u64.checked_mul(excess_blob_gas) else {
                return Err((out_u64, acc_u64, i));
            };
            out_u64 = next_out;
            acc_u64 = steps.get(i.wrapping_sub(1)).map_or_else(
                || div_by_iter_u64(d_recip.div_u64(prod), i),
                |gm| gm.div(prod),
            );
            i = i.wrapping_add(1);
        }
    } else {
        while acc_u64 > 0 {
            let Some(next_out) = out_u64.checked_add(acc_u64) else {
                return Err((out_u64, acc_u64, i));
            };
            let Some(prod) = acc_u64.checked_mul(excess_blob_gas) else {
                return Err((out_u64, acc_u64, i));
            };
            out_u64 = next_out;
            acc_u64 = div_by_iter_u64(d_recip.div_u64(prod), i);
            i = i.wrapping_add(1);
        }
    }
    Ok(u128::from(d_recip.div_u64(out_u64)))
}

/// Divides 192-bit `(q_hi, q_lo)` by loop index `i >= 1`, returning `Some(q)` iff `q <= u128::MAX`.
#[inline]
fn div_by_iter_u192_checked(q_hi: u64, q_lo: u128, i: usize) -> Option<u128> {
    if q_hi == 0 {
        return Some(div_by_iter_u128(q_lo, i));
    }
    if i == 1 {
        return None;
    }
    if let Some(ir) = RECIP_SMALL.get(i.wrapping_sub(1)) {
        return ir.div_u192_checked_u128(q_hi, q_lo);
    }
    let i_u64 = u64::try_from(i).ok()?;
    Recip64::new(i_u64).div_u192_checked_u128(q_hi, q_lo)
}

/// Completes the Taylor accumulation in exact 192-bit arithmetic without `U512` division.
#[inline]
fn calc_blob_fee_u192_phase(
    blob_params: &BlobParams,
    d_u64: u64,
    d_recip: Recip64,
    excess_blob_gas: u64,
    mut out_lo: u128,
    mut acc_u128: u128,
    mut i: usize,
) -> u128 {
    let mut out_hi: u64 = 0;
    while acc_u128 > 0 {
        let Some((next_hi, next_lo)) = checked_add_u192_u128(out_hi, out_lo, acc_u128) else {
            return u128::MAX;
        };
        out_hi = next_hi;
        out_lo = next_lo;
        // Once output >= d * 2^128, output / d >= 2^128 > u128::MAX, so saturation is guaranteed.
        if out_hi >= d_u64 {
            return u128::MAX;
        }
        let (prod_hi, prod_lo) = mul_u128_u64(acc_u128, excess_blob_gas);
        let (q1_hi, q1_lo) = d_recip.div_u192(prod_hi, prod_lo);
        let Some(next_acc) = div_by_iter_u192_checked(q1_hi, q1_lo, i) else {
            return blob_params.calc_blob_fee(excess_blob_gas);
        };
        acc_u128 = next_acc;
        i = i.wrapping_add(1);
    }

    d_recip
        .div_u192_checked_u128(out_hi, out_lo)
        .unwrap_or(u128::MAX)
}

/// Computes `blob_params.calc_blob_fee(excess_blob_gas)` bit-for-bit identically without `U512`
/// divisions on the hot path, using single-multiply `(d · i)` tables on Ethereum hardforks,
/// exact floor-division factorization `⌊x / (d · i)⌋ = ⌊⌊x / d⌋ / i⌋`, 192-bit Möller-Granlund
/// wide division, and exact `u128::MAX` saturation (`excess >= 89 · d`).
#[inline]
fn calc_blob_fee_fast(blob_params: &BlobParams, excess_blob_gas: u64) -> u128 {
    let denom_u128 = blob_params.update_fraction;
    if denom_u128 == 0 {
        return blob_params.calc_blob_fee(excess_blob_gas);
    }
    let factor = blob_params.min_blob_fee;
    if factor == 0 {
        return 0;
    }
    if excess_blob_gas == 0 {
        return factor;
    }
    let Ok(d_u64) = u64::try_from(denom_u128) else {
        return blob_params.calc_blob_fee(excess_blob_gas);
    };
    // For any factor >= 1 and d >= 1, e^89 > 4.48e38 > u128::MAX (3.40e38), so the integer Taylor
    // sum is mathematically guaranteed to saturate to `u128::MAX` even under floor truncation.
    if d_u64
        .checked_mul(89)
        .is_some_and(|sat_bound| excess_blob_gas >= sat_bound)
    {
        return u128::MAX;
    }

    let d_recip = recip_for_update_fraction(d_u64);
    let step_table = fork_step_table(d_u64);

    let (out_lo, acc_u128, i) = if let Ok(factor_u64) = u64::try_from(factor)
        && let Some(init_u64) = factor_u64.checked_mul(d_u64)
    {
        match calc_blob_fee_u64_phase(d_recip, step_table, excess_blob_gas, init_u64) {
            Ok(fee) => return fee,
            Err((out_u64, acc_u64, next_i)) => (u128::from(out_u64), u128::from(acc_u64), next_i),
        }
    } else {
        let Some(init_acc) = factor.checked_mul(denom_u128) else {
            return blob_params.calc_blob_fee(excess_blob_gas);
        };
        (0u128, init_acc, 1usize)
    };

    calc_blob_fee_u192_phase(
        blob_params,
        d_u64,
        d_recip,
        excess_blob_gas,
        out_lo,
        acc_u128,
        i,
    )
}

impl MainnetSimContext {
    /// Constructs a validated [`MainnetSimContext`] from `header` and `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnsupportedFork`] if `header.chain != Chain::EthereumMainnet` or if the
    /// resolved block timestamp precedes the supported EIP-4844 Cancun hardfork ladder, or
    /// [`SimError::ContextMismatch`] if `HistoricalReplay` lacks `excess_blob_gas`.
    pub fn from_header(
        header: SnapshotHeader,
        mode: SimulationBlockMode,
        beneficiary: Address,
    ) -> Result<Self, SimError> {
        if header.chain != Chain::EthereumMainnet {
            return Err(SimError::UnsupportedFork {
                chain: header.chain,
                timestamp: header.timestamp,
            });
        }
        let (block_number, timestamp, base_fee) = mode.resolve_block_fields(&header);
        if mode == SimulationBlockMode::HistoricalReplay && header.excess_blob_gas.is_none() {
            return Err(SimError::ContextMismatch(
                "E5010-FC08-HEADER: Mainnet HistoricalReplay requires pinned SnapshotHeader.excess_blob_gas"
                    .to_owned(),
            ));
        }

        let spec_id = mainnet_spec_id_at(timestamp)?;
        let blob_params = mainnet_blob_params_at(timestamp);

        Ok(Self {
            header,
            block_number,
            timestamp,
            base_fee,
            beneficiary,
            prevrandao: B256::ZERO,
            block_gas_limit: 60_000_000,
            spec_id,
            blob_params,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
        })
    }

    /// Sets the explicit block `PREVRANDAO` (`mix_hash`) value (`FC-08`).
    #[must_use]
    pub const fn with_prevrandao(mut self, prevrandao: B256) -> Self {
        self.prevrandao = prevrandao;
        self
    }

    /// Overrides the per-frame `evm2::Version::memory_limit` in bytes.
    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// Calculates the active block's EIP-4844 blob base fee in wei using [`Self::blob_params`].
    #[must_use]
    pub fn blob_base_fee(&self) -> u128 {
        calc_blob_fee_fast(&self.blob_params, self.header.excess_blob_gas.unwrap_or(0))
    }

    /// Builds an `evm2` [`Evm2BlockEnv<BaseEvmTypes>`] preserving full 256-bit `PREVRANDAO` and
    /// gas-limit values (`TMPO19-16`, `TMPO19-20`).
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "pub(crate) builder synced with replay.rs; zero_basefee toggles static view mode"
    )]
    pub(crate) fn build_evm2_block_env(&self, zero_basefee: bool) -> Evm2BlockEnv<BaseEvmTypes> {
        Evm2BlockEnvExt {
            number: U256::from(self.block_number),
            beneficiary: self.beneficiary,
            timestamp: U256::from(self.timestamp),
            gas_limit: U256::from(self.block_gas_limit),
            basefee: if zero_basefee {
                U256::ZERO
            } else {
                U256::from(self.base_fee)
            },
            difficulty: U256::ZERO,
            prevrandao: U256::from_be_bytes(self.prevrandao.0),
            blob_basefee: U256::from(self.blob_base_fee()),
            slot_num: U256::ZERO,
            ..Evm2BlockEnvExt::default()
        }
    }

    /// Builds an `evm2` [`ExecutionConfig<BaseEvmTypes>`] with chain ID, active per-frame
    /// `memory_limit`, and Arbitrum 32M transaction gas limit cap when running Arbitrum L2.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn build_evm2_execution_config(&self) -> ExecutionConfig<BaseEvmTypes> {
        let evm2_spec = self.spec_id.to_evm2();
        let mut version = Version::new(evm2_spec);
        version.chain_id = self.header.chain.chain_id().0;
        version.memory_limit = self.memory_limit_bytes;
        if self.header.chain == Chain::ArbitrumOne {
            version.tx_gas_limit_cap = self.block_gas_limit;
        }
        ExecutionConfig::for_spec_and_version(evm2_spec, version)
    }
}

/// Shared OP Stack execution context for Base and Optimism, including L1 DA, operator
/// fees, fee vaults, and per-frame memory budgets.
#[derive(Clone, Debug)]
pub struct BaseSimContext {
    /// Pinned snapshot header.
    pub header: SnapshotHeader,
    /// Effective L2 block number.
    pub block_number: u64,
    /// Effective L2 block timestamp.
    pub timestamp: u64,
    /// Effective L2 base fee in wei.
    pub base_fee: u64,
    /// Sequencer / coinbase fee recipient address.
    pub beneficiary: Address,
    /// Block `PREVRANDAO` value — strictly separated from `header.block_hash` (`FC-08`).
    pub prevrandao: B256,
    /// L2 block gas limit.
    pub block_gas_limit: u64,
    /// Resolved Base / OP Stack hardfork [`BaseUpgradeId`].
    pub upgrade: BaseUpgradeId,
    /// L1 data availability & operator fee source.
    pub l1_fee_config: BaseL1FeeConfig,
    /// Per-frame `evm2::Version::memory_limit` in bytes (default [`DEFAULT_SIM_MEMORY_LIMIT_BYTES`]).
    pub memory_limit_bytes: u64,
}

impl BaseSimContext {
    /// Constructs a validated [`BaseSimContext`] from `header`, `mode`, and `l1_fee_config`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnsupportedFork`] if the header is from another chain or the
    /// active upgrade lies outside that chain's supported schedule.
    pub fn from_header(
        header: SnapshotHeader,
        mode: SimulationBlockMode,
        beneficiary: Address,
        l1_fee_config: BaseL1FeeConfig,
    ) -> Result<Self, SimError> {
        let (block_number, timestamp, base_fee) = mode.resolve_block_fields(&header);
        let upgrade = match header.chain {
            Chain::Base => resolve_base_upgrade(&BaseUpgradeSchedule::mainnet(), timestamp)?,
            Chain::Optimism => optimism_upgrade(timestamp)?,
            chain => return Err(SimError::UnsupportedFork { chain, timestamp }),
        };

        Ok(Self {
            header,
            block_number,
            timestamp,
            base_fee,
            beneficiary,
            prevrandao: B256::ZERO,
            block_gas_limit: 150_000_000,
            upgrade,
            l1_fee_config,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
        })
    }

    /// Sets the explicit block `PREVRANDAO` value (`FC-08`).
    #[must_use]
    pub const fn with_prevrandao(mut self, prevrandao: B256) -> Self {
        self.prevrandao = prevrandao;
        self
    }

    /// Overrides the per-frame `evm2::Version::memory_limit` in bytes.
    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// Returns `true` for Base Mainnet (`chain_id = 8453`), `false` for Optimism Mainnet.
    #[must_use]
    #[inline]
    pub const fn is_base_mainnet(&self) -> bool {
        matches!(self.header.chain, Chain::Base)
    }

    /// Computes the OP Stack L1 data fee and operator fee under the active upgrade
    /// given `l1_info`, `enveloped_tx`, and `tx_gas_used`.
    #[must_use]
    pub fn compute_l1_and_operator_fees(
        &self,
        l1_info: &BaseL1BlockInfo,
        enveloped_tx: &[u8],
        tx_gas_used: u64,
    ) -> (U256, U256) {
        let l1_fee = l1_info.calculate_tx_l1_cost(enveloped_tx, self.upgrade);
        let operator_fee = compute_base_operator_fee(l1_info, tx_gas_used, self.upgrade);
        (l1_fee, operator_fee)
    }

    #[must_use]
    #[inline]
    pub(crate) const fn op_base_spec_id(&self) -> OpBaseSpecId {
        OpBaseSpecId::new(self.upgrade)
    }

    /// Builds an `evm2` [`Evm2BlockEnv<OpBaseEvmTypes>`] carrying explicit L1 fee params (when
    /// configured) and preserving full 256-bit `PREVRANDAO` (`TMPO19-16`, `TMPO19-20`).
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "pub(crate) builder synced with replay.rs; zero_basefee toggles static view mode"
    )]
    pub(crate) fn build_op_base_block_env(
        &self,
        zero_basefee: bool,
    ) -> Evm2BlockEnv<OpBaseEvmTypes> {
        let explicit_l1_params = match &self.l1_fee_config {
            BaseL1FeeConfig::LoadFromPredeploy => None,
            BaseL1FeeConfig::Explicit(info) => Some(info.to_l1_fee_params()),
        };
        Evm2BlockEnvExt {
            number: U256::from(self.block_number),
            beneficiary: self.beneficiary,
            timestamp: U256::from(self.timestamp),
            gas_limit: U256::from(self.block_gas_limit),
            basefee: if zero_basefee {
                U256::ZERO
            } else {
                U256::from(self.base_fee)
            },
            difficulty: U256::ZERO,
            prevrandao: U256::from_be_bytes(self.prevrandao.0),
            blob_basefee: U256::ONE,
            slot_num: U256::ZERO,
            ext: OpBaseBlockEnvExt {
                explicit_l1_params,
                is_base_mainnet: self.is_base_mainnet(),
            },
            ..Evm2BlockEnvExt::default()
        }
    }

    /// Builds an `evm2` [`ExecutionConfig<OpBaseEvmTypes>`] with chain ID, active per-frame
    /// `memory_limit`, and Azul+ EIP-7825 transaction gas limit cap.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn build_op_base_execution_config(&self) -> ExecutionConfig<OpBaseEvmTypes> {
        let spec = self.op_base_spec_id();
        let mut version = Version::new(spec.into());
        version.chain_id = self.header.chain.chain_id().0;
        version.memory_limit = self.memory_limit_bytes;
        if self.upgrade.is_enabled_in(BaseUpgradeId::Azul) {
            version.tx_gas_limit_cap = MAX_TX_GAS_LIMIT_OSAKA;
        }
        ExecutionConfig::for_spec_and_version(spec, version)
    }
}

// OP Mainnet activation times from the Superchain Registry's mainnet/op.toml.
const fn optimism_upgrade(timestamp: u64) -> Result<BaseUpgradeId, SimError> {
    let upgrade = match timestamp {
        1_783_526_401.. => BaseUpgradeId::Azul, // Karst's Osaka execution and Jovian fee rules.
        1_764_691_201.. => BaseUpgradeId::Jovian,
        1_746_806_401.. => BaseUpgradeId::Isthmus,
        1_736_445_601.. => BaseUpgradeId::Holocene,
        1_726_070_401.. => BaseUpgradeId::Granite,
        1_720_627_201.. => BaseUpgradeId::Fjord,
        1_710_374_401.. => BaseUpgradeId::Ecotone,
        1_704_992_401.. => BaseUpgradeId::Canyon,
        1_686_068_903.. => BaseUpgradeId::Regolith,
        _ => {
            return Err(SimError::UnsupportedFork {
                chain: Chain::Optimism,
                timestamp,
            });
        }
    };
    Ok(upgrade)
}

/// Arbitrum One execution context with pinned Nitro posting prices and 32M tx gas cap.
#[derive(Clone, Debug)]
pub struct ArbitrumSimContext {
    pub(crate) l2: MainnetSimContext,
    pub(crate) da_model: Option<RollupDaModel>,
}

impl ArbitrumSimContext {
    fn from_header(
        header: SnapshotHeader,
        mode: SimulationBlockMode,
        beneficiary: Address,
    ) -> Self {
        let (block_number, timestamp, base_fee) = mode.resolve_block_fields(&header);
        // Arbitrum DAO activation times for Callisto and Dia.
        let spec_id = if timestamp >= 1_767_891_673 {
            EvmSpecId::Osaka
        } else if timestamp >= 1_750_200_983 {
            EvmSpecId::Prague
        } else {
            EvmSpecId::Cancun
        };
        Self {
            l2: MainnetSimContext {
                header,
                block_number,
                timestamp,
                base_fee,
                beneficiary,
                prevrandao: B256::ZERO,
                block_gas_limit: ARBITRUM_TX_GAS_LIMIT_CAP,
                spec_id,
                blob_params: BlobParams::cancun(),
                memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            },
            da_model: None,
        }
    }

    /// Overrides the per-frame `evm2::Version::memory_limit` in bytes.
    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.l2.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// Attaches a pinned [`RollupDaModel::ArbitrumNitro`] posting and tip model to this context.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ContextMismatch`] if `da_model` is not
    /// [`RollupDaModel::ArbitrumNitro`].
    pub fn with_da_model(mut self, da_model: RollupDaModel) -> Result<Self, SimError> {
        if !matches!(da_model, RollupDaModel::ArbitrumNitro { .. }) {
            return Err(SimError::ContextMismatch(
                "ArbitrumSimContext requires RollupDaModel::ArbitrumNitro".to_owned(),
            ));
        }
        self.da_model = Some(da_model);
        Ok(self)
    }

    /// Returns the pinned Arbitrum Nitro [`RollupDaModel`], if configured.
    #[must_use]
    pub const fn da_model(&self) -> Option<RollupDaModel> {
        self.da_model
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn build_evm2_execution_config(&self) -> ExecutionConfig<BaseEvmTypes> {
        self.l2.build_evm2_execution_config()
    }

    pub(crate) const fn collects_tips(&self) -> bool {
        matches!(
            self.da_model,
            Some(RollupDaModel::ArbitrumNitro {
                collects_tips: true,
                ..
            })
        )
    }

    pub(crate) fn effective_gas_price(&self, max_fee: u128, max_tip: u128) -> u128 {
        let base_fee = u128::from(self.l2.base_fee);
        if self.collects_tips() {
            max_fee.min(base_fee.saturating_add(max_tip))
        } else {
            base_fee
        }
    }

    pub(crate) fn posting_charge(
        &self,
        envelope: &[u8],
        gas_price: u128,
    ) -> Result<(u64, U256), SimError> {
        let Some(model @ RollupDaModel::ArbitrumNitro { .. }) = self.da_model else {
            return Err(SimError::ContextMismatch(
                "Arbitrum simulation requires a pinned Nitro gas quote".to_owned(),
            ));
        };
        // ArbOS converts the compressed envelope's charge to whole L2 gas units, then
        // debits that many units at the paid L2 gas price, including tips when enabled.
        let gas = model
            .estimate_l1_da_fee_wei(envelope)
            .checked_div(gas_price)
            .ok_or_else(|| SimError::InvalidTxEnv("Arbitrum L2 gas price is zero".to_owned()))?;
        let gas = u64::try_from(gas)
            .map_err(|_| SimError::InvalidTxEnv("Nitro posting gas overflows u64".to_owned()))?;
        Ok((gas, U256::from(gas).saturating_mul(U256::from(gas_price))))
    }
}

/// Closed enum dispatching chain-specific local `evm2` rules without trait objects (`FC-08`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed supported chain-rule execution ontology per SPEC-03 §2.1"
)]
#[derive(Clone, Debug)]
pub enum ChainSimulator {
    /// Ethereum Mainnet (`chain_id = 1`, `evm2` Osaka/BPO2).
    EthereumMainnet(MainnetSimContext),
    /// Base Mainnet (`chain_id = 8453`, `evm2` OP/Base + quarantined B20 fallback).
    BaseMainnet(BaseSimContext),
    /// Optimism Mainnet using the shared OP Stack `evm2` execution and fee engine.
    Optimism(BaseSimContext),
    /// Arbitrum One using the Nitro posting model alongside `evm2` L2 execution (32M gas cap).
    ArbitrumOne(ArbitrumSimContext),
}

impl ChainSimulator {
    /// Constructs the exact chain-specific simulator context, failing closed with
    /// [`SimError::UnsupportedFork`] for an unsupported hardfork timestamp (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnsupportedFork`] when `header.chain` or its timestamp is unsupported.
    pub fn for_header(
        header: SnapshotHeader,
        mode: SimulationBlockMode,
        beneficiary: Address,
        base_l1_fee_config: BaseL1FeeConfig,
    ) -> Result<Self, SimError> {
        match header.chain {
            Chain::EthereumMainnet => Ok(Self::EthereumMainnet(MainnetSimContext::from_header(
                header,
                mode,
                beneficiary,
            )?)),
            Chain::Base => Ok(Self::BaseMainnet(BaseSimContext::from_header(
                header,
                mode,
                beneficiary,
                base_l1_fee_config,
            )?)),
            Chain::Optimism => Ok(Self::Optimism(BaseSimContext::from_header(
                header,
                mode,
                beneficiary,
                base_l1_fee_config,
            )?)),
            Chain::ArbitrumOne => Ok(Self::ArbitrumOne(ArbitrumSimContext::from_header(
                header,
                mode,
                beneficiary,
            ))),
        }
    }

    /// Attaches an explicit `PREVRANDAO` value (distinct from `header.block_hash`, `FC-08`).
    #[must_use]
    pub fn with_prevrandao(self, prevrandao: B256) -> Self {
        match self {
            Self::EthereumMainnet(ctx) => Self::EthereumMainnet(ctx.with_prevrandao(prevrandao)),
            Self::BaseMainnet(ctx) => Self::BaseMainnet(ctx.with_prevrandao(prevrandao)),
            Self::Optimism(ctx) => Self::Optimism(ctx.with_prevrandao(prevrandao)),
            Self::ArbitrumOne(mut ctx) => {
                ctx.l2 = ctx.l2.with_prevrandao(prevrandao);
                Self::ArbitrumOne(ctx)
            }
        }
    }

    /// Overrides the per-frame `evm2::Version::memory_limit` in bytes for all chains.
    #[must_use]
    pub fn with_memory_limit_bytes(self, memory_limit_bytes: u64) -> Self {
        match self {
            Self::EthereumMainnet(ctx) => {
                Self::EthereumMainnet(ctx.with_memory_limit_bytes(memory_limit_bytes))
            }
            Self::BaseMainnet(ctx) => {
                Self::BaseMainnet(ctx.with_memory_limit_bytes(memory_limit_bytes))
            }
            Self::Optimism(ctx) => Self::Optimism(ctx.with_memory_limit_bytes(memory_limit_bytes)),
            Self::ArbitrumOne(ctx) => {
                Self::ArbitrumOne(ctx.with_memory_limit_bytes(memory_limit_bytes))
            }
        }
    }

    /// Attaches a pinned [`RollupDaModel::ArbitrumNitro`] posting and tip model when `self` is
    /// [`Self::ArbitrumOne`].
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ContextMismatch`] if `self` is not [`Self::ArbitrumOne`] or if
    /// `da_model` is not [`RollupDaModel::ArbitrumNitro`].
    pub fn with_arbitrum_da_model(self, da_model: RollupDaModel) -> Result<Self, SimError> {
        match self {
            Self::ArbitrumOne(ctx) => Ok(Self::ArbitrumOne(ctx.with_da_model(da_model)?)),
            other => Err(SimError::ContextMismatch(format!(
                "with_arbitrum_da_model requires ChainSimulator::ArbitrumOne, got {}",
                other.chain()
            ))),
        }
    }

    /// Returns the active per-frame memory limit in bytes.
    #[must_use]
    pub const fn memory_limit_bytes(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.memory_limit_bytes,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.memory_limit_bytes,
            Self::ArbitrumOne(ctx) => ctx.l2.memory_limit_bytes,
        }
    }

    /// Returns the active [`Chain`].
    #[must_use]
    pub const fn chain(&self) -> Chain {
        match self {
            Self::EthereumMainnet(_) => Chain::EthereumMainnet,
            Self::BaseMainnet(_) => Chain::Base,
            Self::Optimism(_) => Chain::Optimism,
            Self::ArbitrumOne(_) => Chain::ArbitrumOne,
        }
    }

    /// Returns the effective block base fee in wei.
    #[must_use]
    pub const fn base_fee(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.base_fee,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.base_fee,
            Self::ArbitrumOne(ctx) => ctx.l2.base_fee,
        }
    }

    /// Returns the effective block number.
    #[must_use]
    pub const fn block_number(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.block_number,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.block_number,
            Self::ArbitrumOne(ctx) => ctx.l2.block_number,
        }
    }

    /// Returns the effective block timestamp.
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.timestamp,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.timestamp,
            Self::ArbitrumOne(ctx) => ctx.l2.timestamp,
        }
    }

    /// Returns the effective block beneficiary (`COINBASE`).
    #[must_use]
    pub const fn beneficiary(&self) -> Address {
        match self {
            Self::EthereumMainnet(ctx) => ctx.beneficiary,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.beneficiary,
            Self::ArbitrumOne(ctx) => ctx.l2.beneficiary,
        }
    }

    /// Returns the effective block `PREVRANDAO` value.
    #[must_use]
    pub const fn prevrandao(&self) -> B256 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.prevrandao,
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => ctx.prevrandao,
            Self::ArbitrumOne(ctx) => ctx.l2.prevrandao,
        }
    }

    /// Returns the parent block hash of the effective simulated block (`header.block_hash` when
    /// simulating a child block above `header`, otherwise `header.parent_hash`).
    #[must_use]
    pub(crate) const fn effective_parent_hash(&self) -> B256 {
        match self {
            Self::EthereumMainnet(ctx) => {
                if ctx.block_number > ctx.header.block_number {
                    ctx.header.block_hash
                } else {
                    ctx.header.parent_hash
                }
            }
            Self::BaseMainnet(ctx) | Self::Optimism(ctx) => {
                if ctx.block_number > ctx.header.block_number {
                    ctx.header.block_hash
                } else {
                    ctx.header.parent_hash
                }
            }
            Self::ArbitrumOne(ctx) => {
                if ctx.l2.block_number > ctx.l2.header.block_number {
                    ctx.l2.header.block_hash
                } else {
                    ctx.l2.header.parent_hash
                }
            }
        }
    }

    /// Returns `true` iff `self` and `other` share the exact same engine family, chain ID, and
    /// EVM spec / Base upgrade so warm `evm2` pools, `TxRegistry`, and `Precompiles` can be
    /// reused without reconstructing `Evm`.
    #[must_use]
    pub(crate) fn same_engine_spec(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::EthereumMainnet(a), Self::EthereumMainnet(b)) => a.spec_id == b.spec_id,
            (Self::ArbitrumOne(a), Self::ArbitrumOne(b)) => a.l2.spec_id == b.l2.spec_id,
            (Self::BaseMainnet(a), Self::BaseMainnet(b))
            | (Self::Optimism(a), Self::Optimism(b)) => a.upgrade == b.upgrade,
            _ => false,
        }
    }

    /// Returns `true` iff `self` and `other` have identical execution context (chain, spec,
    /// effective block env, memory limit, L1 fee config, and Nitro DA model) so candidate replay
    /// needs only dirty-key overlay eviction without even updating block/execution configs.
    #[must_use]
    pub fn same_execution_env(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::EthereumMainnet(a), Self::EthereumMainnet(b)) => mainnet_ctx_eq(a, b),
            (Self::ArbitrumOne(a), Self::ArbitrumOne(b)) => {
                mainnet_ctx_eq(&a.l2, &b.l2) && a.da_model == b.da_model
            }
            (Self::BaseMainnet(a), Self::BaseMainnet(b))
            | (Self::Optimism(a), Self::Optimism(b)) => {
                a.header == b.header
                    && a.block_number == b.block_number
                    && a.timestamp == b.timestamp
                    && a.base_fee == b.base_fee
                    && a.beneficiary == b.beneficiary
                    && a.prevrandao == b.prevrandao
                    && a.block_gas_limit == b.block_gas_limit
                    && a.upgrade == b.upgrade
                    && a.l1_fee_config == b.l1_fee_config
                    && a.memory_limit_bytes == b.memory_limit_bytes
            }
            _ => false,
        }
    }

    /// Cheap copy avoiding counted `.clone()` on [`BaseL1FeeConfig::Explicit`].
    #[must_use]
    pub fn share(&self) -> Self {
        match self {
            Self::EthereumMainnet(ctx) => Self::EthereumMainnet(MainnetSimContext {
                header: ctx.header,
                block_number: ctx.block_number,
                timestamp: ctx.timestamp,
                base_fee: ctx.base_fee,
                beneficiary: ctx.beneficiary,
                prevrandao: ctx.prevrandao,
                block_gas_limit: ctx.block_gas_limit,
                spec_id: ctx.spec_id,
                blob_params: ctx.blob_params,
                memory_limit_bytes: ctx.memory_limit_bytes,
            }),
            Self::BaseMainnet(ctx) => Self::BaseMainnet(BaseSimContext {
                header: ctx.header,
                block_number: ctx.block_number,
                timestamp: ctx.timestamp,
                base_fee: ctx.base_fee,
                beneficiary: ctx.beneficiary,
                prevrandao: ctx.prevrandao,
                block_gas_limit: ctx.block_gas_limit,
                upgrade: ctx.upgrade,
                l1_fee_config: ctx.l1_fee_config.share(),
                memory_limit_bytes: ctx.memory_limit_bytes,
            }),
            Self::Optimism(ctx) => Self::Optimism(BaseSimContext {
                header: ctx.header,
                block_number: ctx.block_number,
                timestamp: ctx.timestamp,
                base_fee: ctx.base_fee,
                beneficiary: ctx.beneficiary,
                prevrandao: ctx.prevrandao,
                block_gas_limit: ctx.block_gas_limit,
                upgrade: ctx.upgrade,
                l1_fee_config: ctx.l1_fee_config.share(),
                memory_limit_bytes: ctx.memory_limit_bytes,
            }),
            Self::ArbitrumOne(ctx) => Self::ArbitrumOne(ArbitrumSimContext {
                l2: MainnetSimContext {
                    header: ctx.l2.header,
                    block_number: ctx.l2.block_number,
                    timestamp: ctx.l2.timestamp,
                    base_fee: ctx.l2.base_fee,
                    beneficiary: ctx.l2.beneficiary,
                    prevrandao: ctx.l2.prevrandao,
                    block_gas_limit: ctx.l2.block_gas_limit,
                    spec_id: ctx.l2.spec_id,
                    blob_params: ctx.l2.blob_params,
                    memory_limit_bytes: ctx.l2.memory_limit_bytes,
                },
                da_model: ctx.da_model,
            }),
        }
    }
}

fn mainnet_ctx_eq(a: &MainnetSimContext, b: &MainnetSimContext) -> bool {
    a.header == b.header
        && a.block_number == b.block_number
        && a.timestamp == b.timestamp
        && a.base_fee == b.base_fee
        && a.beneficiary == b.beneficiary
        && a.prevrandao == b.prevrandao
        && a.block_gas_limit == b.block_gas_limit
        && a.spec_id == b.spec_id
        && a.memory_limit_bytes == b.memory_limit_bytes
        && ((a.blob_params.min_blob_fee == b.blob_params.min_blob_fee
            && a.blob_params.update_fraction == b.blob_params.update_fraction)
            || a.blob_base_fee() == b.blob_base_fee())
}

/// Activation condition for a single upgrade inside [`BaseUpgradeSchedule`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed upgrade activation condition ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BaseActivationCondition {
    /// Upgrade is not scheduled.
    #[default]
    Never,
    /// Upgrade activates at Unix timestamp `at` (inclusive).
    Timestamp(u64),
    /// Block- or TTD-based activation that cannot be placed on the timestamp axis (counts as
    /// active from timestamp `0` for conservative certification horizons).
    NonTimestamp,
}

/// Engine-neutral Base network upgrade schedule derived from `base_common_genesis::UpgradeConfig`.
///
/// Unifies the execution fork ladder and the L1 `ProtocolVersions` contract schedule inside a
/// single value so they cannot drift apart (design §5.9 SIM-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseUpgradeSchedule {
    bedrock: BaseActivationCondition,
    regolith: BaseActivationCondition,
    canyon: BaseActivationCondition,
    delta: BaseActivationCondition,
    ecotone: BaseActivationCondition,
    fjord: BaseActivationCondition,
    granite: BaseActivationCondition,
    holocene: BaseActivationCondition,
    pectra_blob_schedule: BaseActivationCondition,
    isthmus: BaseActivationCondition,
    jovian: BaseActivationCondition,
    azul: BaseActivationCondition,
    beryl: BaseActivationCondition,
    cobalt: BaseActivationCondition,
    denim: BaseActivationCondition,
    everest: BaseActivationCondition,
    zenith: BaseActivationCondition,
}

impl BaseUpgradeSchedule {
    /// Returns the pinned Base Mainnet upgrade schedule from
    /// `base_common_genesis::UpgradeConfig::BASE_MAINNET`.
    #[must_use]
    pub const fn mainnet() -> Self {
        Self::from_upgrade_config(&UpgradeConfig::BASE_MAINNET)
    }

    /// Builds an empty schedule with only `Bedrock` active from genesis (`Timestamp(0)`).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bedrock: BaseActivationCondition::Timestamp(0),
            regolith: BaseActivationCondition::Never,
            canyon: BaseActivationCondition::Never,
            delta: BaseActivationCondition::Never,
            ecotone: BaseActivationCondition::Never,
            fjord: BaseActivationCondition::Never,
            granite: BaseActivationCondition::Never,
            holocene: BaseActivationCondition::Never,
            pectra_blob_schedule: BaseActivationCondition::Never,
            isthmus: BaseActivationCondition::Never,
            jovian: BaseActivationCondition::Never,
            azul: BaseActivationCondition::Never,
            beryl: BaseActivationCondition::Never,
            cobalt: BaseActivationCondition::Never,
            denim: BaseActivationCondition::Never,
            everest: BaseActivationCondition::Never,
            zenith: BaseActivationCondition::Never,
        }
    }

    const fn condition_from_option(ts: Option<u64>) -> BaseActivationCondition {
        match ts {
            Some(at) => BaseActivationCondition::Timestamp(at),
            None => BaseActivationCondition::Never,
        }
    }

    /// Builds a [`BaseUpgradeSchedule`] from a `base_common_genesis::UpgradeConfig`.
    const fn from_upgrade_config(config: &UpgradeConfig) -> Self {
        Self {
            bedrock: BaseActivationCondition::Timestamp(0),
            regolith: Self::condition_from_option(
                config.activation_timestamp(BaseUpgrade::Regolith),
            ),
            canyon: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Canyon)),
            delta: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Delta)),
            ecotone: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Ecotone)),
            fjord: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Fjord)),
            granite: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Granite)),
            holocene: Self::condition_from_option(
                config.activation_timestamp(BaseUpgrade::Holocene),
            ),
            pectra_blob_schedule: Self::condition_from_option(
                config.activation_timestamp(BaseUpgrade::PectraBlobSchedule),
            ),
            isthmus: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Isthmus)),
            jovian: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Jovian)),
            azul: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Azul)),
            beryl: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Beryl)),
            cobalt: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Cobalt)),
            denim: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Denim)),
            everest: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Everest)),
            zenith: Self::condition_from_option(config.activation_timestamp(BaseUpgrade::Zenith)),
        }
    }

    /// Returns the [`BaseActivationCondition`] configured for `upgrade`.
    #[must_use]
    #[inline]
    pub const fn activation(&self, upgrade: BaseUpgradeId) -> BaseActivationCondition {
        match upgrade {
            BaseUpgradeId::Bedrock => self.bedrock,
            BaseUpgradeId::Regolith => self.regolith,
            BaseUpgradeId::Canyon => self.canyon,
            BaseUpgradeId::Delta => self.delta,
            BaseUpgradeId::Ecotone => self.ecotone,
            BaseUpgradeId::Fjord => self.fjord,
            BaseUpgradeId::Granite => self.granite,
            BaseUpgradeId::Holocene => self.holocene,
            BaseUpgradeId::PectraBlobSchedule => self.pectra_blob_schedule,
            BaseUpgradeId::Isthmus => self.isthmus,
            BaseUpgradeId::Jovian => self.jovian,
            BaseUpgradeId::Azul => self.azul,
            BaseUpgradeId::Beryl => self.beryl,
            BaseUpgradeId::Cobalt => self.cobalt,
            BaseUpgradeId::Denim => self.denim,
            BaseUpgradeId::Everest => self.everest,
            BaseUpgradeId::Zenith => self.zenith,
        }
    }

    /// Returns the configured activation timestamp for `upgrade`, if timestamp-activated.
    #[must_use]
    #[inline]
    pub const fn activation_timestamp(&self, upgrade: BaseUpgradeId) -> Option<u64> {
        match self.activation(upgrade) {
            BaseActivationCondition::Timestamp(at) => Some(at),
            BaseActivationCondition::Never | BaseActivationCondition::NonTimestamp => None,
        }
    }

    /// Returns a copy of this schedule with `upgrade`'s activation timestamp updated.
    #[must_use]
    pub const fn with_activation_timestamp(
        self,
        upgrade: BaseUpgradeId,
        timestamp: Option<u64>,
    ) -> Self {
        self.with_activation_condition(upgrade, Self::condition_from_option(timestamp))
    }

    /// Returns a copy of this schedule with `upgrade` set to an explicit [`BaseActivationCondition`].
    #[must_use]
    pub const fn with_activation_condition(
        mut self,
        upgrade: BaseUpgradeId,
        condition: BaseActivationCondition,
    ) -> Self {
        match upgrade {
            BaseUpgradeId::Bedrock => self.bedrock = condition,
            BaseUpgradeId::Regolith => self.regolith = condition,
            BaseUpgradeId::Canyon => self.canyon = condition,
            BaseUpgradeId::Delta => self.delta = condition,
            BaseUpgradeId::Ecotone => self.ecotone = condition,
            BaseUpgradeId::Fjord => self.fjord = condition,
            BaseUpgradeId::Granite => self.granite = condition,
            BaseUpgradeId::Holocene => self.holocene = condition,
            BaseUpgradeId::PectraBlobSchedule => self.pectra_blob_schedule = condition,
            BaseUpgradeId::Isthmus => self.isthmus = condition,
            BaseUpgradeId::Jovian => self.jovian = condition,
            BaseUpgradeId::Azul => self.azul = condition,
            BaseUpgradeId::Beryl => self.beryl = condition,
            BaseUpgradeId::Cobalt => self.cobalt = condition,
            BaseUpgradeId::Denim => self.denim = condition,
            BaseUpgradeId::Everest => self.everest = condition,
            BaseUpgradeId::Zenith => self.zenith = condition,
        }
        self
    }

    #[inline]
    const fn cond_active_at(cond: BaseActivationCondition, timestamp: u64) -> bool {
        match cond {
            BaseActivationCondition::Timestamp(at) => timestamp >= at,
            BaseActivationCondition::NonTimestamp => true,
            BaseActivationCondition::Never => false,
        }
    }

    /// Resolves the newest upgrade active at `timestamp` across the execution fork ladder and
    /// experimental future upgrades (`Zenith`), ensuring above-ceiling upgrades fail closed.
    #[must_use]
    pub const fn active_execution_upgrade(&self, timestamp: u64) -> BaseUpgradeId {
        if Self::cond_active_at(self.zenith, timestamp) {
            BaseUpgradeId::Zenith
        } else if Self::cond_active_at(self.everest, timestamp) {
            BaseUpgradeId::Everest
        } else if Self::cond_active_at(self.denim, timestamp) {
            BaseUpgradeId::Denim
        } else if Self::cond_active_at(self.cobalt, timestamp) {
            BaseUpgradeId::Cobalt
        } else if Self::cond_active_at(self.beryl, timestamp) {
            BaseUpgradeId::Beryl
        } else if Self::cond_active_at(self.azul, timestamp) {
            BaseUpgradeId::Azul
        } else if Self::cond_active_at(self.jovian, timestamp) {
            BaseUpgradeId::Jovian
        } else if Self::cond_active_at(self.isthmus, timestamp) {
            BaseUpgradeId::Isthmus
        } else if Self::cond_active_at(self.holocene, timestamp) {
            BaseUpgradeId::Holocene
        } else if Self::cond_active_at(self.granite, timestamp) {
            BaseUpgradeId::Granite
        } else if Self::cond_active_at(self.fjord, timestamp) {
            BaseUpgradeId::Fjord
        } else if Self::cond_active_at(self.ecotone, timestamp) {
            BaseUpgradeId::Ecotone
        } else if Self::cond_active_at(self.canyon, timestamp) {
            BaseUpgradeId::Canyon
        } else if Self::cond_active_at(self.regolith, timestamp) {
            BaseUpgradeId::Regolith
        } else {
            BaseUpgradeId::Bedrock
        }
    }
}

/// Returns `true` iff `hpm-sim` simulates and certifies blocks executed under `upgrade`
/// (`FC-08`; design §5.9 SIM-01).
///
/// A closed allowlist ending at [`BaseUpgradeId::Denim`], the newest upgrade the pinned base commit
/// schedules on mainnet. Everest, Zenith and any upgrade a later base commit adds fail closed
/// until the pin moves and this list is extended on purpose: an upgrade the simulator does not
/// know must never be simulated under the rules of the one before it.
#[must_use]
pub const fn is_supported_base_upgrade(upgrade: BaseUpgradeId) -> bool {
    matches!(
        upgrade,
        BaseUpgradeId::Fjord
            | BaseUpgradeId::Granite
            | BaseUpgradeId::Holocene
            | BaseUpgradeId::Isthmus
            | BaseUpgradeId::Jovian
            | BaseUpgradeId::Azul
            | BaseUpgradeId::Beryl
            | BaseUpgradeId::Cobalt
            | BaseUpgradeId::Denim
    )
}

/// Resolves the Base upgrade active at `timestamp` under `schedule`, failing closed above the
/// supported ceiling ([`is_supported_base_upgrade`]).
///
/// [`BaseSimContext::from_header`] calls this with [`BaseUpgradeSchedule::mainnet`]; synthetic
/// schedules exist for tests and replay tooling.
///
/// # Errors
///
/// Returns [`SimError::UnsupportedFork`] when the upgrade active at `timestamp` is outside the
/// supported list (an upgrade before Fjord, or one after Denim).
pub const fn resolve_base_upgrade(
    schedule: &BaseUpgradeSchedule,
    timestamp: u64,
) -> Result<BaseUpgradeId, SimError> {
    let upgrade = schedule.active_execution_upgrade(timestamp);
    if is_supported_base_upgrade(upgrade) {
        Ok(upgrade)
    } else {
        Err(SimError::UnsupportedFork {
            chain: Chain::Base,
            timestamp,
        })
    }
}

// ------------------------------------------------------------------ schedule evidence (SIM-01)

/// Ethereum Mainnet `ProtocolVersions` proxy holding Base mainnet's upgrade schedule.
///
/// It answers `getSchedule() -> uint64[]` and `minimumProtocolVersion() -> uint256`. Documentary
/// in this crate: nothing here reads it; the attestation constants below record one read of it.
pub const BASE_PROTOCOL_VERSIONS_L1: Address =
    address!("0x7480Afc8D99a5c645c247dB5A1e4a4f440e6e095");

/// The assumed minimum notice, in seconds, between an activation's entry in
/// [`BASE_PROTOCOL_VERSIONS_L1`] and the activation itself (72 hours).
pub const BASE_SCHEDULE_NOTICE_FLOOR_SECS: u64 = 259_200;

/// The most schedule entries evidence may carry (Base's own reader bound).
pub const BASE_SCHEDULE_MAX_ENTRIES: usize = 256;

/// Ethereum Mainnet finalized block of the recorded schedule read.
pub const BASE_SCHEDULE_ATTESTED_L1_BLOCK: u64 = 26_529_230;
/// Hash of [`BASE_SCHEDULE_ATTESTED_L1_BLOCK`].
pub const BASE_SCHEDULE_ATTESTED_L1_HASH: B256 =
    b256!("0xb9e97c3310f40ed76e862c7647a7939d099b5bbe14019032d9d2957934f9aec6");
/// Timestamp of [`BASE_SCHEDULE_ATTESTED_L1_BLOCK`] (`2026-11-30T16:16:23Z`).
pub const BASE_SCHEDULE_ATTESTED_TIMESTAMP: u64 = 1_796_055_383;
/// `getSchedule()` of [`BASE_PROTOCOL_VERSIONS_L1`] at [`BASE_SCHEDULE_ATTESTED_L1_HASH`]:
/// Regolith to Denim, `0` for the unscheduled Pectra blob schedule; Everest is not registered.
pub const BASE_SCHEDULE_ATTESTED_ENTRIES: [u64; 14] = [
    1_686_789_347,
    1_704_992_401,
    1_708_560_000,
    1_710_374_401,
    1_720_627_201,
    1_726_070_401,
    1_736_445_601,
    0,
    1_746_806_401,
    1_764_691_201,
    1_779_991_200,
    1_782_410_400,
    1_790_791_200,
    1_793_901_600,
];
/// `minimumProtocolVersion()` at [`BASE_SCHEDULE_ATTESTED_L1_HASH`] (packed semver 1.5.1).
pub const BASE_SCHEDULE_ATTESTED_MIN_PROTOCOL_VERSION: B256 =
    b256!("0x0000000000000000000000000000000000000001000000050000000100000000");

/// Where Base schedule evidence came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BaseScheduleSource {
    /// A read recorded in this crate's attestation constants.
    Attested,
    /// A live read of [`BASE_PROTOCOL_VERSIONS_L1`] at a pinned finalized L1 block.
    L1Read,
}

/// One read of Base's upgrade schedule from [`BASE_PROTOCOL_VERSIONS_L1`] at a known L1 block.
///
/// Outside this crate the only evidence is [`BaseScheduleEvidence::attested`]; a caller cannot
/// make up a read:
///
/// ```compile_fail
/// use alloy_primitives::B256;
/// use hpm_sim::{BaseScheduleEvidence, BaseScheduleSource};
///
/// let forged = BaseScheduleEvidence::new(
///     BaseScheduleSource::L1Read,
///     1,
///     B256::repeat_byte(1),
///     u64::MAX,
///     Vec::new(),
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseScheduleEvidence {
    source: BaseScheduleSource,
    l1_block_number: u64,
    l1_block_hash: B256,
    l1_timestamp: u64,
    entries: Vec<u64>,
}

impl BaseScheduleEvidence {
    #[cfg(test)]
    pub(crate) fn new(
        source: BaseScheduleSource,
        l1_block_number: u64,
        l1_block_hash: B256,
        l1_timestamp: u64,
        entries: Vec<u64>,
    ) -> Result<Self, SimError> {
        if entries.len() > BASE_SCHEDULE_MAX_ENTRIES
            || l1_block_number == 0
            || l1_block_hash == B256::ZERO
            || l1_timestamp == 0
        {
            return Err(SimError::ScheduleUnverified {
                chain: Chain::Base,
                start: 0,
                end: 0,
                horizon: None,
            });
        }
        Ok(Self {
            source,
            l1_block_number,
            l1_block_hash,
            l1_timestamp,
            entries,
        })
    }

    /// The recorded read: [`BASE_SCHEDULE_ATTESTED_ENTRIES`] at
    /// [`BASE_SCHEDULE_ATTESTED_L1_BLOCK`].
    #[must_use]
    pub fn attested() -> Self {
        Self {
            source: BaseScheduleSource::Attested,
            l1_block_number: BASE_SCHEDULE_ATTESTED_L1_BLOCK,
            l1_block_hash: BASE_SCHEDULE_ATTESTED_L1_HASH,
            l1_timestamp: BASE_SCHEDULE_ATTESTED_TIMESTAMP,
            entries: BASE_SCHEDULE_ATTESTED_ENTRIES.to_vec(),
        }
    }

    /// Where the read came from.
    #[must_use]
    pub const fn source(&self) -> BaseScheduleSource {
        self.source
    }

    /// The L1 block number of the read.
    #[must_use]
    pub const fn l1_block_number(&self) -> u64 {
        self.l1_block_number
    }

    /// The L1 block hash of the read.
    #[must_use]
    pub const fn l1_block_hash(&self) -> B256 {
        self.l1_block_hash
    }

    /// The L1 block timestamp of the read (`τ`).
    #[must_use]
    pub const fn l1_timestamp(&self) -> u64 {
        self.l1_timestamp
    }

    /// The `getSchedule()` entries, in [`BaseUpgradeId::CONTRACT_VARIANTS`] order (`0`: not
    /// scheduled).
    #[must_use]
    pub fn entries(&self) -> &[u64] {
        &self.entries
    }
}

#[inline]
const fn condition_timestamp(cond: BaseActivationCondition) -> Option<u64> {
    match cond {
        BaseActivationCondition::Timestamp(at) => Some(at),
        BaseActivationCondition::Never | BaseActivationCondition::NonTimestamp => None,
    }
}

#[inline]
fn record_divergence(
    earliest: &mut u64,
    found: &mut bool,
    cond: BaseActivationCondition,
    raw: u64,
) {
    let equal = match cond {
        BaseActivationCondition::Timestamp(at) => at == raw && raw != 0,
        BaseActivationCondition::Never | BaseActivationCondition::NonTimestamp => raw == 0,
    };
    if !equal {
        let candidate = match (condition_timestamp(cond), (raw > 0).then_some(raw)) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return,
        };
        if !*found || candidate < *earliest {
            *earliest = candidate;
            *found = true;
        }
    }
}

/// Compares `schedule`'s contract-backed activation timestamps directly against `entries`
/// without allocating a `Vec` or staging a 240-byte enum array on the stack.
#[inline]
fn first_schedule_divergence_for_schedule(
    schedule: &BaseUpgradeSchedule,
    entries: &[u64],
) -> Option<u64> {
    let mut earliest = u64::MAX;
    let mut found = false;
    let e = |idx: usize| entries.get(idx).copied().unwrap_or(0);
    record_divergence(&mut earliest, &mut found, schedule.regolith, e(0));
    record_divergence(&mut earliest, &mut found, schedule.canyon, e(1));
    record_divergence(&mut earliest, &mut found, schedule.delta, e(2));
    record_divergence(&mut earliest, &mut found, schedule.ecotone, e(3));
    record_divergence(&mut earliest, &mut found, schedule.fjord, e(4));
    record_divergence(&mut earliest, &mut found, schedule.granite, e(5));
    record_divergence(&mut earliest, &mut found, schedule.holocene, e(6));
    record_divergence(
        &mut earliest,
        &mut found,
        schedule.pectra_blob_schedule,
        e(7),
    );
    record_divergence(&mut earliest, &mut found, schedule.isthmus, e(8));
    record_divergence(&mut earliest, &mut found, schedule.jovian, e(9));
    record_divergence(&mut earliest, &mut found, schedule.azul, e(10));
    record_divergence(&mut earliest, &mut found, schedule.beryl, e(11));
    record_divergence(&mut earliest, &mut found, schedule.cobalt, e(12));
    record_divergence(&mut earliest, &mut found, schedule.denim, e(13));
    record_divergence(&mut earliest, &mut found, schedule.everest, e(14));
    if let Some(entries_tail) = entries.get(BaseUpgradeId::CONTRACT_VARIANTS.len()..) {
        for &raw in entries_tail {
            if raw > 0 && (!found || raw < earliest) {
                earliest = raw;
                found = true;
            }
        }
    }
    found.then_some(earliest)
}

/// The pinned base commit's mainnet activation of each [`BaseUpgradeId::CONTRACT_VARIANTS`]
/// entry, in that order (`None`: unscheduled).
#[must_use]
pub fn pinned_contract_schedule() -> Vec<Option<u64>> {
    contract_schedule(&BaseUpgradeSchedule::mainnet())
}

/// `schedule`'s activation of each [`BaseUpgradeId::CONTRACT_VARIANTS`] entry, in that order
/// (`None`: unscheduled).
#[must_use]
pub fn contract_schedule(schedule: &BaseUpgradeSchedule) -> Vec<Option<u64>> {
    BaseUpgradeId::CONTRACT_VARIANTS
        .iter()
        .map(|upgrade| schedule.activation_timestamp(*upgrade))
        .collect()
}

/// The first L2 time at which the pin's set of active upgrades and the set `entries` (a
/// `getSchedule()` read) describe differ, or `None` when they never differ.
#[must_use]
pub fn first_schedule_divergence(pin: &[Option<u64>], entries: &[u64]) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    let common = pin.len().min(entries.len());
    if let (Some(pin_head), Some(entries_head)) = (pin.get(..common), entries.get(..common)) {
        for (&pinned, &raw) in pin_head.iter().zip(entries_head.iter()) {
            let read = (raw > 0).then_some(raw);
            if pinned != read {
                let candidate = match (pinned, read) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) | (None, Some(a)) => a,
                    (None, None) => continue,
                };
                earliest = Some(earliest.map_or(candidate, |cur| cur.min(candidate)));
            }
        }
    }
    if let Some(pin_tail) = pin.get(common..) {
        for pinned in pin_tail.iter().flatten() {
            earliest = Some(earliest.map_or(*pinned, |cur| cur.min(*pinned)));
        }
    }
    if let Some(entries_tail) = entries.get(common..) {
        for &raw in entries_tail {
            if raw > 0 {
                earliest = Some(earliest.map_or(raw, |cur| cur.min(raw)));
            }
        }
    }
    earliest
}

/// The earliest activation `schedule` defines for an upgrade above the supported ceiling
/// (after [`BaseUpgradeId::Denim`]), or `None`.
#[must_use]
#[inline]
pub fn first_activation_above_ceiling(schedule: &BaseUpgradeSchedule) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    for cond in [schedule.everest, schedule.zenith] {
        let candidate = match cond {
            BaseActivationCondition::Never => continue,
            BaseActivationCondition::Timestamp(at) => at,
            BaseActivationCondition::NonTimestamp => 0,
        };
        earliest = Some(earliest.map_or(candidate, |cur| cur.min(candidate)));
    }
    earliest
}

/// The certification horizon `H = min(D, A, τ + N)` of `evidence` against `schedule` (the pin:
/// [`BaseUpgradeSchedule::mainnet`]).
#[must_use]
pub fn base_certification_horizon(
    schedule: &BaseUpgradeSchedule,
    evidence: &BaseScheduleEvidence,
) -> u64 {
    let mut horizon = evidence
        .l1_timestamp
        .saturating_add(BASE_SCHEDULE_NOTICE_FLOOR_SECS);
    if let Some(div) = first_schedule_divergence_for_schedule(schedule, &evidence.entries) {
        horizon = horizon.min(div);
    }
    if let Some(above) = first_activation_above_ceiling(schedule) {
        horizon = horizon.min(above);
    }
    horizon
}

#[cfg(test)]
fn horizon_of(
    schedule: &BaseUpgradeSchedule,
    pin: &[Option<u64>],
    evidence: &BaseScheduleEvidence,
) -> u64 {
    let mut horizon = evidence
        .l1_timestamp
        .saturating_add(BASE_SCHEDULE_NOTICE_FLOOR_SECS);
    if let Some(div) = first_schedule_divergence(pin, &evidence.entries) {
        horizon = horizon.min(div);
    }
    if let Some(above) = first_activation_above_ceiling(schedule) {
        horizon = horizon.min(above);
    }
    horizon
}

#[cfg(test)]
fn certify_window(
    schedule: &BaseUpgradeSchedule,
    pin: &[Option<u64>],
    evidence: Option<&BaseScheduleEvidence>,
    start: u64,
    end: u64,
) -> Result<BaseUpgradeId, SimError> {
    let upgrade = resolve_base_upgrade(schedule, start)?;
    let unverified = |horizon| SimError::ScheduleUnverified {
        chain: Chain::Base,
        start,
        end,
        horizon,
    };
    let evidence = evidence.ok_or_else(|| unverified(None))?;
    let horizon = horizon_of(schedule, pin, evidence);
    if start.max(end) < horizon {
        Ok(upgrade)
    } else {
        Err(unverified(Some(horizon)))
    }
}

/// Certifies a Base execution window `[start, end]` against `schedule` and `evidence`.
///
/// Resolves the Base upgrade under `schedule` (the pin: [`BaseUpgradeSchedule::mainnet`]) for a
/// step executing at `start` whose approval runs to `end`, admitting certification only when
/// `evidence` covers the window.
///
/// # Errors
///
/// Returns [`SimError::UnsupportedFork`] when the allowlist refuses `start`, and
/// [`SimError::ScheduleUnverified`] when `evidence` is `None` or the window reaches the horizon.
pub fn certify_base_window(
    schedule: &BaseUpgradeSchedule,
    evidence: Option<&BaseScheduleEvidence>,
    start: u64,
    end: u64,
) -> Result<BaseUpgradeId, SimError> {
    let upgrade = resolve_base_upgrade(schedule, start)?;
    let unverified = |horizon| SimError::ScheduleUnverified {
        chain: Chain::Base,
        start,
        end,
        horizon,
    };
    let evidence = evidence.ok_or_else(|| unverified(None))?;
    let horizon = base_certification_horizon(schedule, evidence);
    if start.max(end) < horizon {
        Ok(upgrade)
    } else {
        Err(unverified(Some(horizon)))
    }
}

/// Fields required to encode a deterministic EIP-2718 EIP-1559 envelope for rollup L1 DA fee
/// estimation (placeholder 65-byte ECDSA signature — zero keys touched).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeFeeInput {
    /// Target chain ID.
    pub chain_id: u64,
    /// Sender transaction nonce.
    pub nonce: u64,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Destination address.
    pub to: Address,
    /// Native value in wei.
    pub value: U256,
    /// Calldata bytes.
    pub input: Bytes,
}

/// Fixed placeholder ECDSA `r` scalar used for deterministic EIP-2718 DA fee estimation.
const PLACEHOLDER_SIG_R: B256 =
    b256!("0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
/// Fixed placeholder ECDSA `s` scalar used for deterministic EIP-2718 DA fee estimation.
const PLACEHOLDER_SIG_S: B256 =
    b256!("0x2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
/// Fixed encoded byte length of empty `access_list` (`0xc0`), `y_parity = false` (`0x80`),
/// and the two 32-byte non-zero-leading placeholder `(r, s)` scalars (`0xa0 || r || 0xa0 || s`).
const PLACEHOLDER_EIP1559_TAIL_LEN: usize = 68;

#[inline]
fn rlp_u64_len(v: u64) -> usize {
    if v < 0x80 {
        1
    } else {
        let skip = usize::try_from(v.leading_zeros() >> 3).unwrap_or(0);
        9usize.saturating_sub(skip)
    }
}

/// Fixed stack scratch staging the EIP-1559 RLP prefix (type byte + list header + 7 scalar/address
/// fields + `input` RLP header <= 1 + 9 + 9 + 9 + 17 + 17 + 9 + 21 + 33 + 9 = 134 bytes) so the
/// output `Vec` receives at most 3 contiguous copies with zero per-field capacity checks.
struct RlpPrefixBuf {
    buf: [u8; 160],
    len: usize,
}

impl RlpPrefixBuf {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0u8; 160],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = byte;
            self.len = self.len.saturating_add(1);
        }
    }

    #[inline]
    fn extend(&mut self, bytes: &[u8]) {
        let end = self.len.saturating_add(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(bytes);
            self.len = end;
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

#[inline]
fn write_rlp_u64(out: &mut RlpPrefixBuf, v: u64) {
    if v == 0 {
        out.push(0x80);
    } else if v < 0x80 {
        if let Some(&low) = v.to_be_bytes().last() {
            out.push(low);
        }
    } else {
        let be = v.to_be_bytes();
        let skip = usize::try_from(v.leading_zeros() >> 3).unwrap_or(0);
        let n = 8usize.saturating_sub(skip);
        out.push(0x80u8.saturating_add(u8::try_from(n).unwrap_or(0)));
        if let Some(sig) = be.get(skip..) {
            out.extend(sig);
        }
    }
}

#[inline]
fn rlp_u128_len(v: u128) -> usize {
    if v < 0x80 {
        1
    } else {
        let skip = usize::try_from(v.leading_zeros() >> 3).unwrap_or(0);
        17usize.saturating_sub(skip)
    }
}

#[inline]
fn write_rlp_u128(out: &mut RlpPrefixBuf, v: u128) {
    if v == 0 {
        out.push(0x80);
    } else if v < 0x80 {
        if let Some(&low) = v.to_be_bytes().last() {
            out.push(low);
        }
    } else {
        let be = v.to_be_bytes();
        let skip = usize::try_from(v.leading_zeros() >> 3).unwrap_or(0);
        let n = 16usize.saturating_sub(skip);
        out.push(0x80u8.saturating_add(u8::try_from(n).unwrap_or(0)));
        if let Some(sig) = be.get(skip..) {
            out.extend(sig);
        }
    }
}

#[inline]
fn rlp_u256_len(v: U256) -> usize {
    if v.is_zero() {
        return 1;
    }
    let skip = v.leading_zeros() >> 3;
    if skip == 31 && v.byte(0) < 0x80 {
        1
    } else {
        33usize.saturating_sub(skip)
    }
}

#[inline]
fn write_rlp_u256(out: &mut RlpPrefixBuf, v: U256) {
    if v.is_zero() {
        out.push(0x80);
        return;
    }
    let skip = v.leading_zeros() >> 3;
    let low = v.byte(0);
    if skip == 31 && low < 0x80 {
        out.push(low);
        return;
    }
    let be = v.to_be_bytes::<32>();
    let n = 32usize.saturating_sub(skip);
    out.push(0x80u8.saturating_add(u8::try_from(n).unwrap_or(0)));
    if let Some(sig) = be.get(skip..) {
        out.extend(sig);
    }
}

#[inline]
fn rlp_header_len(len: usize) -> usize {
    if len < 56 {
        1
    } else {
        let skip = usize::try_from(len.leading_zeros() >> 3).unwrap_or(0);
        size_of::<usize>().saturating_sub(skip).saturating_add(1)
    }
}

#[inline]
fn write_rlp_header(out: &mut RlpPrefixBuf, short_base: u8, long_base: u8, len: usize) {
    if let Ok(short_len) = u8::try_from(len)
        && short_len < 56
    {
        out.push(short_base.saturating_add(short_len));
    } else {
        let be = len.to_be_bytes();
        let skip = usize::try_from(len.leading_zeros() >> 3).unwrap_or(0);
        let width = be.len().saturating_sub(skip);
        out.push(long_base.saturating_add(u8::try_from(width).unwrap_or(0)));
        if let Some(sig) = be.get(skip..) {
            out.extend(sig);
        }
    }
}

#[inline]
fn rlp_bytes_len(bytes: &[u8]) -> usize {
    match bytes {
        [] => 1,
        [single] if *single < 0x80 => 1,
        _ => rlp_header_len(bytes.len()).saturating_add(bytes.len()),
    }
}

/// Encodes a deterministic EIP-2718 EIP-1559 envelope for rollup L1 DA fee estimation.
///
/// Uses a fixed 65-byte placeholder ECDSA signature for unsigned simulation. A real signature
/// can change the exact compressed size when the transaction is posted.
#[must_use]
#[expect(
    clippy::needless_pass_by_value,
    reason = "public API signature preserves owned EnvelopeFeeInput across crate callers"
)]
pub fn encode_placeholder_eip1559_envelope(params: EnvelopeFeeInput) -> Bytes {
    let input = params.input.as_ref();
    let payload_len = rlp_u64_len(params.chain_id)
        .saturating_add(rlp_u64_len(params.nonce))
        .saturating_add(rlp_u128_len(params.max_priority_fee_per_gas))
        .saturating_add(rlp_u128_len(params.max_fee_per_gas))
        .saturating_add(rlp_u64_len(params.gas_limit))
        .saturating_add(21)
        .saturating_add(rlp_u256_len(params.value))
        .saturating_add(rlp_bytes_len(input))
        .saturating_add(PLACEHOLDER_EIP1559_TAIL_LEN);
    let total_len = 1usize
        .saturating_add(rlp_header_len(payload_len))
        .saturating_add(payload_len);

    let mut prefix = RlpPrefixBuf::new();
    prefix.push(0x02);
    write_rlp_header(&mut prefix, 0xc0, 0xf7, payload_len);
    write_rlp_u64(&mut prefix, params.chain_id);
    write_rlp_u64(&mut prefix, params.nonce);
    write_rlp_u128(&mut prefix, params.max_priority_fee_per_gas);
    write_rlp_u128(&mut prefix, params.max_fee_per_gas);
    write_rlp_u64(&mut prefix, params.gas_limit);
    prefix.push(0x94);
    prefix.extend(params.to.as_slice());
    write_rlp_u256(&mut prefix, params.value);

    let copy_input = match input {
        [] => {
            prefix.push(0x80);
            false
        }
        [single] if *single < 0x80 => {
            prefix.push(*single);
            false
        }
        _ => {
            write_rlp_header(&mut prefix, 0x80, 0xb7, input.len());
            true
        }
    };

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(prefix.as_slice());
    if copy_input {
        out.extend_from_slice(input);
    }
    out.extend_from_slice(&[0xc0, 0x80, 0xa0]);
    out.extend_from_slice(PLACEHOLDER_SIG_R.as_slice());
    out.push(0xa0);
    out.extend_from_slice(PLACEHOLDER_SIG_S.as_slice());
    Bytes::from(out)
}

/// Builds an `evm2` recovered EIP-1559 transaction envelope (obeying `TMPO19-08`: preserves
/// exact `max_priority_fee_per_gas` without silently zeroing it).
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "explicit EIP-1559 transaction envelope fields"
)]
pub(crate) const fn build_evm2_eip1559_tx(
    caller: Address,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    kind: TxKind,
    value: U256,
    input: Bytes,
    access_list: AccessList,
) -> Recovered<TxEnvelope> {
    let tx = TxEnvelope::Eip1559(TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: kind,
        value,
        access_list,
        input,
    });
    Recovered::new_unchecked(tx, caller)
}

/// Builds an `evm2` recovered legacy transaction envelope (obeying `TMPO19-08` for flat
/// `gas_price` replay).
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "explicit legacy transaction envelope fields"
)]
pub(crate) const fn build_evm2_legacy_tx(
    caller: Address,
    chain_id: Option<u64>,
    nonce: u64,
    gas_limit: u64,
    gas_price: u128,
    kind: TxKind,
    value: U256,
    input: Bytes,
) -> Recovered<TxEnvelope> {
    let tx = TxEnvelope::Legacy(TxLegacy {
        chain_id,
        nonce,
        gas_price,
        gas_limit,
        to: kind,
        value,
        input,
    });
    Recovered::new_unchecked(tx, caller)
}

/// Builds an `evm2` recovered zero-fee static view transaction for Ethereum Mainnet / Arbitrum
/// `Evm::call_tx`.
#[must_use]
pub(crate) fn build_evm2_view_tx(
    caller: Address,
    to: Address,
    calldata: Bytes,
    chain_id: u64,
    gas_limit: u64,
) -> Recovered<TxEnvelope> {
    build_evm2_eip1559_tx(
        caller,
        chain_id,
        0,
        gas_limit,
        0,
        0,
        TxKind::Call(to),
        U256::ZERO,
        calldata,
        AccessList::default(),
    )
}

/// Computes the exact Base operator fee for `tx_gas_used` under `upgrade`.
///
/// - Jovian and later: `tx_gas_used * operator_fee_scalar * 100 + operator_fee_constant`
/// - Isthmus: `(tx_gas_used * operator_fee_scalar) / 1_000_000 + operator_fee_constant`
/// - Pre-Isthmus: `0`
#[must_use]
#[inline]
pub fn compute_base_operator_fee(
    l1_info: &BaseL1BlockInfo,
    tx_gas_used: u64,
    upgrade: BaseUpgradeId,
) -> U256 {
    const ZERO_LIMBS: [u64; 4] = [0; 4];
    if !upgrade.is_enabled_in(BaseUpgradeId::Isthmus) {
        return U256::ZERO;
    }
    let [s0, s1, s2, s3] = l1_info
        .operator_fee_scalar
        .as_ref()
        .map_or(&ZERO_LIMBS, U256::as_limbs);
    let [c0, c1, c2, c3] = l1_info
        .operator_fee_constant
        .as_ref()
        .map_or(&ZERO_LIMBS, U256::as_limbs);
    if (*s0 | *s1 | *s2 | *s3 | *c0 | *c1 | *c2 | *c3) == 0 {
        return U256::ZERO;
    }
    // Single-limb fast path: covers all realistic OP Stack/Base fee scalars and constants with
    // hardware 64-bit multiply/magic-reciprocal division instead of 128/256-bit software division.
    if (*s1 | *s2 | *s3 | *c2 | *c3) == 0 {
        if upgrade.is_enabled_in(BaseUpgradeId::Jovian) {
            if *c1 == 0
                && let Some(total_u64) = tx_gas_used
                    .checked_mul(*s0)
                    .and_then(|p| p.checked_mul(BaseL1BlockInfo::OPERATOR_FEE_JOVIAN_MULTIPLIER))
                    .and_then(|p| p.checked_add(*c0))
            {
                return U256::from_limbs([total_u64, 0, 0, 0]);
            }
            let constant_u128 = u128::from(*c0) | (u128::from(*c1) << 64);
            if let Some(total) = u128::from(tx_gas_used)
                .checked_mul(u128::from(*s0))
                .and_then(|p| {
                    p.checked_mul(u128::from(BaseL1BlockInfo::OPERATOR_FEE_JOVIAN_MULTIPLIER))
                })
                .and_then(|p| p.checked_add(constant_u128))
            {
                return U256::from(total);
            }
        } else if let Some(prod_u64) = tx_gas_used.checked_mul(*s0) {
            let quot = prod_u64 / BaseL1BlockInfo::OPERATOR_FEE_SCALAR_DECIMAL;
            if *c1 == 0
                && let Some(total_u64) = quot.checked_add(*c0)
            {
                return U256::from_limbs([total_u64, 0, 0, 0]);
            }
            let constant_u128 = u128::from(*c0) | (u128::from(*c1) << 64);
            if let Some(total) = u128::from(quot).checked_add(constant_u128) {
                return U256::from(total);
            }
        } else {
            let constant_u128 = u128::from(*c0) | (u128::from(*c1) << 64);
            // `u64::MAX * u64::MAX < u128::MAX`, so the product is always exact in `u128`.
            let prod = u128::from(tx_gas_used).saturating_mul(u128::from(*s0));
            let quot = prod / u128::from(BaseL1BlockInfo::OPERATOR_FEE_SCALAR_DECIMAL);
            if let Some(total) = quot.checked_add(constant_u128) {
                return U256::from(total);
            }
        }
    }
    compute_base_operator_fee_wide(
        l1_info.operator_fee_scalar.unwrap_or(U256::ZERO),
        l1_info.operator_fee_constant.unwrap_or(U256::ZERO),
        tx_gas_used,
        upgrade,
    )
}

#[cold]
#[inline(never)]
fn compute_base_operator_fee_wide(
    scalar: U256,
    constant: U256,
    tx_gas_used: u64,
    upgrade: BaseUpgradeId,
) -> U256 {
    let gas = U256::from(tx_gas_used);
    if upgrade.is_enabled_in(BaseUpgradeId::Jovian) {
        gas.saturating_mul(scalar)
            .saturating_mul(U256::from(BaseL1BlockInfo::OPERATOR_FEE_JOVIAN_MULTIPLIER))
            .saturating_add(constant)
    } else {
        gas.saturating_mul(scalar)
            .checked_div(U256::from(BaseL1BlockInfo::OPERATOR_FEE_SCALAR_DECIMAL))
            .unwrap_or(U256::ZERO)
            .saturating_add(constant)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hpm_domain::DiagCode;
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::{Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

    use super::*;

    #[test]
    fn nitro_rpc_routing_and_simulation_agree_on_posting_fee_units() {
        use hpm_routing::RoutingDaModel;

        let header = SnapshotHeader {
            chain: Chain::ArbitrumOne,
            block_number: 300_000_000,
            timestamp: 1_755_000_000,
            block_hash: B256::repeat_byte(1),
            parent_hash: B256::repeat_byte(2),
            state_root: B256::repeat_byte(3),
            base_fee_per_gas: 5_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let model = RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 9_000_000,
            per_l1_calldata_byte_wei: 144_000_000,
            l2_base_fee_wei: header.base_fee_per_gas,
            brotli_level: 1,
            collects_tips: true,
        };
        let routing = RoutingDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 9_000_000,
            per_l1_calldata_byte_wei: 144_000_000,
            l2_base_fee_wei: header.base_fee_per_gas,
        };
        let mut ctx = ArbitrumSimContext::from_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
        );
        ctx.da_model = Some(model);
        let cfg = ctx.build_evm2_execution_config();
        assert_eq!(cfg.version().tx_gas_limit_cap, ARBITRUM_TX_GAS_LIMIT_CAP);
        assert_eq!(cfg.version().memory_limit, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
            chain_id: header.chain.chain_id().0,
            nonce: 4,
            gas_limit: 200_000,
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: Address::repeat_byte(0x20),
            value: U256::from(1_000),
            input: Bytes::from_static(&[0; 1024]),
        });
        assert_eq!(envelope.len(), 1139);
        // Brotli reference encoder, generic mode, quality 1 and window 22.
        let quoted = 144 * 144_000_000_u128;
        assert_eq!(model.estimate_l1_da_fee_wei(&envelope), quoted);
        assert_eq!(routing.l1_fee(144), U256::from(quoted));
        assert_eq!(
            routing.estimate_l1_fee_for_calldata(1024),
            U256::from(model.estimate_l1_da_fee_for_bytes(1024 + 140))
        );
        let gas_price = ctx.effective_gas_price(10_000_000, 1_000_000);
        assert_eq!(gas_price, 6_000_000);
        let (posting_gas, posting_fee) = ctx.posting_charge(&envelope, gas_price).unwrap();
        assert_eq!(posting_gas, 3_456);
        assert_eq!(posting_fee, U256::from(quoted));
    }

    #[test]
    fn with_arbitrum_da_model_sets_nitro_model_and_rejects_mismatches() {
        let arb_header = SnapshotHeader {
            chain: Chain::ArbitrumOne,
            block_number: 300_000_001,
            timestamp: 1_768_000_000,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            base_fee_per_gas: 5_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let nitro_model = RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 9_000_000,
            per_l1_calldata_byte_wei: 144_000_000,
            l2_base_fee_wei: arb_header.base_fee_per_gas,
            brotli_level: 1,
            collects_tips: true,
        };

        let arb_sim = ChainSimulator::for_header(
            arb_header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .unwrap()
        .with_arbitrum_da_model(nitro_model)
        .unwrap();
        let ctx = match &arb_sim {
            ChainSimulator::ArbitrumOne(ctx) => Some(ctx),
            _ => None,
        }
        .unwrap();
        assert_eq!(ctx.da_model(), Some(nitro_model));
        assert!(ctx.collects_tips());

        // Non-Nitro DA model on ArbitrumOne must fail closed.
        let bad_model_err = ChainSimulator::for_header(
            arb_header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .unwrap()
        .with_arbitrum_da_model(RollupDaModel::None)
        .unwrap_err();
        assert!(matches!(bad_model_err, SimError::ContextMismatch(_)));

        // Calling with_arbitrum_da_model on a non-Arbitrum simulator must fail closed.
        let mainnet_header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            block_hash: B256::repeat_byte(0x21),
            parent_hash: B256::repeat_byte(0x20),
            state_root: B256::repeat_byte(0x22),
            base_fee_per_gas: 10_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: None,
        };
        let wrong_chain_err = ChainSimulator::for_header(
            mainnet_header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .unwrap()
        .with_arbitrum_da_model(nitro_model)
        .unwrap_err();
        assert!(matches!(wrong_chain_err, SimError::ContextMismatch(_)));
    }

    #[test]
    fn memory_limit_propagates_to_evm2_execution_config() {
        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            base_fee_per_gas: 10_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0xDD)),
        };
        let sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("mainnet header resolves")
        .with_memory_limit_bytes(16 * 1024 * 1024);
        assert_eq!(sim.memory_limit_bytes(), 16 * 1024 * 1024);
        assert!(
            matches!(sim, ChainSimulator::EthereumMainnet(_)),
            "expected EthereumMainnet simulator"
        );
        if let ChainSimulator::EthereumMainnet(ctx) = sim {
            let cfg = ctx.build_evm2_execution_config();
            assert_eq!(cfg.version().memory_limit, 16 * 1024 * 1024);
            assert_eq!(cfg.version().chain_id, 1);
            assert_eq!(ctx.spec_id, EvmSpecId::Osaka);
        }

        let base_header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 45_000_000,
            timestamp: BASE_DENIM_TIMESTAMP + 60,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            base_fee_per_gas: 10_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0xDD)),
        };
        let base_sim = ChainSimulator::for_header(
            base_header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("base header resolves")
        .with_memory_limit_bytes(16 * 1024 * 1024);
        assert!(
            matches!(base_sim, ChainSimulator::BaseMainnet(_)),
            "expected BaseMainnet simulator"
        );
        if let ChainSimulator::BaseMainnet(ctx) = base_sim {
            let cfg = ctx.build_op_base_execution_config();
            assert_eq!(cfg.version().memory_limit, 16 * 1024 * 1024);
            assert_eq!(cfg.version().chain_id, 8453);
            assert_eq!(cfg.version().tx_gas_limit_cap, MAX_TX_GAS_LIMIT_OSAKA);
            assert_eq!(ctx.upgrade, BaseUpgradeId::Denim);
        }
    }

    /// The exact supported ladder, oldest first.
    const SUPPORTED: [BaseUpgradeId; 9] = [
        BaseUpgradeId::Fjord,
        BaseUpgradeId::Granite,
        BaseUpgradeId::Holocene,
        BaseUpgradeId::Isthmus,
        BaseUpgradeId::Jovian,
        BaseUpgradeId::Azul,
        BaseUpgradeId::Beryl,
        BaseUpgradeId::Cobalt,
        BaseUpgradeId::Denim,
    ];

    #[test]
    fn supported_upgrades_are_a_closed_list_ending_at_denim() {
        let supported: Vec<BaseUpgradeId> = BaseUpgradeId::VARIANTS
            .iter()
            .copied()
            .filter(|upgrade| is_supported_base_upgrade(*upgrade))
            .collect();
        assert_eq!(
            supported, SUPPORTED,
            "the allowlist is exactly Fjord to Denim"
        );
    }

    #[test]
    fn timestamp_constants_match_the_pinned_mainnet_schedule() {
        let schedule = BaseUpgradeSchedule::mainnet();
        for (upgrade, timestamp) in [
            (BaseUpgradeId::Fjord, BASE_FJORD_TIMESTAMP),
            (BaseUpgradeId::Jovian, BASE_JOVIAN_TIMESTAMP),
            (BaseUpgradeId::Azul, BASE_AZUL_TIMESTAMP),
            (BaseUpgradeId::Beryl, BASE_BERYL_TIMESTAMP),
            (BaseUpgradeId::Cobalt, BASE_COBALT_TIMESTAMP),
            (BaseUpgradeId::Denim, BASE_DENIM_TIMESTAMP),
        ] {
            assert_eq!(
                schedule.activation(upgrade),
                BaseActivationCondition::Timestamp(timestamp),
                "{upgrade:?} timestamp drifted from the pinned base commit"
            );
        }
        // A re-pin that schedules Everest must also extend the allowlist on purpose.
        assert_eq!(
            schedule.activation(BaseUpgradeId::Everest),
            BaseActivationCondition::Never,
            "the pinned base commit schedules nothing after Denim"
        );
    }

    #[test]
    fn denim_activates_exactly_at_its_timestamp() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        let before = resolve_base_upgrade(&mainnet, BASE_DENIM_TIMESTAMP - 1);
        let at = resolve_base_upgrade(&mainnet, BASE_DENIM_TIMESTAMP);
        assert_eq!(before.ok(), Some(BaseUpgradeId::Cobalt));
        assert_eq!(at.ok(), Some(BaseUpgradeId::Denim));
    }

    // -------------------------------------------------------------- schedule evidence (SIM-01)

    /// The horizon of the attested read against the pin: `τ + N`, as the read agrees with it.
    const ATTESTED_HORIZON: u64 =
        BASE_SCHEDULE_ATTESTED_TIMESTAMP + BASE_SCHEDULE_NOTICE_FLOOR_SECS;

    /// Evidence read at L1 time `tau` with `entries`.
    fn evidence(tau: u64, entries: &[u64]) -> BaseScheduleEvidence {
        BaseScheduleEvidence::new(
            BaseScheduleSource::L1Read,
            1,
            B256::repeat_byte(0x11),
            tau,
            entries.to_vec(),
        )
        .expect("well-formed evidence")
    }

    /// A ladder with Fjord to Denim at `fjord_to_denim` and Everest at `everest`.
    fn ladder(fjord_to_denim: [u64; 9], everest: Option<u64>) -> BaseUpgradeSchedule {
        let mut schedule = BaseUpgradeSchedule::empty();
        for (upgrade, at) in SUPPORTED.iter().copied().zip(fjord_to_denim) {
            schedule = schedule.with_activation_timestamp(upgrade, Some(at));
        }
        if let Some(at) = everest {
            schedule = schedule.with_activation_timestamp(BaseUpgradeId::Everest, Some(at));
        }
        schedule
    }

    /// Brute-force oracle for [`first_schedule_divergence`]: the earliest of every mentioned
    /// time (and its neighbours) at which the two active sets differ.
    fn earliest_disagreement(pin: &[Option<u64>], entries: &[u64]) -> Option<u64> {
        let active_pin = |x: u64| -> BTreeSet<usize> {
            pin.iter()
                .enumerate()
                .filter(|(_, at)| at.is_some_and(|at| at <= x))
                .map(|(i, _)| i)
                .collect()
        };
        let active_read = |x: u64| -> BTreeSet<usize> {
            entries
                .iter()
                .enumerate()
                .filter(|(_, at)| **at > 0 && **at <= x)
                .map(|(i, _)| i)
                .collect()
        };
        let mentioned = pin.iter().flatten().chain(entries.iter()).copied();
        let candidates: BTreeSet<u64> = mentioned
            .flat_map(|at| [at.saturating_sub(1), at, at.saturating_add(1)])
            .chain([0, u64::MAX])
            .collect();
        candidates
            .into_iter()
            .find(|x| active_pin(*x) != active_read(*x))
    }

    /// How [`certify_base_window`] answered.
    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Certified,
        Unverified { horizon: Option<u64> },
        Other,
    }

    fn verdict(result: &Result<BaseUpgradeId, SimError>) -> Verdict {
        match result {
            Ok(_) => Verdict::Certified,
            Err(SimError::ScheduleUnverified {
                chain: Chain::Base,
                horizon,
                ..
            }) => Verdict::Unverified { horizon: *horizon },
            Err(_) => Verdict::Other,
        }
    }

    const _: () = assert!(
        ATTESTED_HORIZON > BASE_DENIM_TIMESTAMP,
        "the attestation covers Denim's activation"
    );

    #[test]
    fn divergence_is_none_when_evidence_equals_pin() {
        let pin = [Some(10), Some(20), None];
        assert_eq!(first_schedule_divergence(&pin, &[10, 20, 0]), None);
        assert_eq!(
            first_schedule_divergence(&pin, &[10, 20]),
            None,
            "a short read agrees when the rest of the pin is unscheduled"
        );
        assert_eq!(first_schedule_divergence(&[], &[]), None);
    }

    #[test]
    fn unknown_upgrade_past_the_ladder_bounds_the_horizon() {
        let pin = [Some(10), Some(20), None];
        let mut entries = vec![10, 20, 0];
        entries.resize(15, 0);
        entries.push(500);
        assert_eq!(first_schedule_divergence(&pin, &entries), Some(500));
        let horizon = horizon_of(
            &BaseUpgradeSchedule::mainnet(),
            &pin,
            &evidence(1_000, &entries),
        );
        assert_eq!(horizon, 500);
    }

    #[test]
    fn l1_only_everest_bounds_the_horizon() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        let pin = pinned_contract_schedule();
        assert_eq!(
            pin.get(14),
            Some(&None),
            "the pin leaves Everest unscheduled"
        );
        let everest = BASE_DENIM_TIMESTAMP + 7 * 86_400;
        let mut entries = BASE_SCHEDULE_ATTESTED_ENTRIES.to_vec();
        entries.push(everest);
        assert_eq!(first_schedule_divergence(&pin, &entries), Some(everest));
        let read = evidence(everest - 86_400, &entries);
        let horizon = base_certification_horizon(&mainnet, &read);
        assert_eq!(horizon, everest, "certification stops where Everest starts");
        let refused = certify_base_window(&mainnet, Some(&read), everest, everest);
        assert_eq!(
            verdict(&refused),
            Verdict::Unverified {
                horizon: Some(everest)
            }
        );
    }

    #[test]
    fn rescheduled_or_cancelled_known_upgrade_diverges_at_the_earlier_time() {
        assert_eq!(first_schedule_divergence(&[Some(300)], &[400]), Some(300));
        assert_eq!(first_schedule_divergence(&[Some(400)], &[300]), Some(300));
        assert_eq!(first_schedule_divergence(&[Some(300)], &[0]), Some(300));
        assert_eq!(first_schedule_divergence(&[None], &[0]), None);
        assert_eq!(
            first_schedule_divergence(&[Some(0)], &[0]),
            Some(0),
            "a legacy genesis activation cannot be written on L1, so it never certifies"
        );
    }

    #[test]
    fn missing_entry_for_a_pinned_activation_diverges() {
        let pin = [Some(10), Some(20), Some(30)];
        assert_eq!(first_schedule_divergence(&pin, &[10, 20]), Some(30));
        assert_eq!(first_schedule_divergence(&pin, &[]), Some(10));
    }

    #[test]
    fn horizon_is_capped_by_evidence_age() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        let tau = BASE_DENIM_TIMESTAMP + 86_400;
        let read = evidence(tau, &BASE_SCHEDULE_ATTESTED_ENTRIES);
        assert_eq!(
            base_certification_horizon(&mainnet, &read),
            tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS
        );
        let late = evidence(u64::MAX - 1, &BASE_SCHEDULE_ATTESTED_ENTRIES);
        assert_eq!(
            base_certification_horizon(&mainnet, &late),
            u64::MAX,
            "the age cap saturates"
        );
    }

    #[test]
    fn horizon_is_capped_by_a_pinned_activation_above_the_ceiling() {
        let synthetic = ladder([10, 20, 30, 40, 50, 60, 70, 80, 90], Some(900));
        assert_eq!(first_activation_above_ceiling(&synthetic), Some(900));
        let read = evidence(10_000, &[]);
        assert_eq!(horizon_of(&synthetic, &[], &read), 900);

        let mainnet = BaseUpgradeSchedule::mainnet();
        assert_eq!(first_activation_above_ceiling(&mainnet), None);
        let zenith = mainnet.with_activation_timestamp(BaseUpgradeId::Zenith, Some(5_000));
        assert_eq!(first_activation_above_ceiling(&zenith), Some(5_000));

        let early = BaseUpgradeSchedule::empty()
            .with_activation_timestamp(BaseUpgradeId::Regolith, Some(1))
            .with_activation_timestamp(BaseUpgradeId::Fjord, Some(2))
            .with_activation_timestamp(BaseUpgradeId::Denim, Some(3));
        assert_eq!(
            first_activation_above_ceiling(&early),
            None,
            "activations up to Denim do not count"
        );
        let by_block = BaseUpgradeSchedule::empty().with_activation_condition(
            BaseUpgradeId::Everest,
            BaseActivationCondition::NonTimestamp,
        );
        assert_eq!(
            first_activation_above_ceiling(&by_block),
            Some(0),
            "an activation that cannot be placed in time counts from 0"
        );
    }

    #[test]
    fn no_evidence_never_certifies() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        let t = BASE_DENIM_TIMESTAMP + 3_600;
        let refused = certify_base_window(&mainnet, None, t, t);
        assert_eq!(verdict(&refused), Verdict::Unverified { horizon: None });
        assert_eq!(refused_diag(None, t, t), Some(DiagCode::E7001));
    }

    fn refused_diag(
        evidence: Option<&BaseScheduleEvidence>,
        start: u64,
        end: u64,
    ) -> Option<DiagCode> {
        certify_base_window(&BaseUpgradeSchedule::mainnet(), evidence, start, end)
            .err()
            .map(|err| err.diag_code())
    }

    #[test]
    fn window_boundary() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        let attested = BaseScheduleEvidence::attested();
        let certify = |start, end| certify_base_window(&mainnet, Some(&attested), start, end);
        let last = ATTESTED_HORIZON - 1;
        assert_eq!(certify(last, last).ok(), Some(BaseUpgradeId::Denim));
        assert_eq!(
            certify(BASE_DENIM_TIMESTAMP, last).ok(),
            Some(BaseUpgradeId::Denim)
        );
        for (start, end) in [
            (ATTESTED_HORIZON, ATTESTED_HORIZON),
            (last, ATTESTED_HORIZON),
            (BASE_DENIM_TIMESTAMP, ATTESTED_HORIZON + 600),
            (ATTESTED_HORIZON, last),
        ] {
            assert_eq!(
                verdict(&certify(start, end)),
                Verdict::Unverified {
                    horizon: Some(ATTESTED_HORIZON)
                },
                "[{start}, {end}] reaches the horizon"
            );
        }
        assert!(
            matches!(
                certify(BASE_FJORD_TIMESTAMP - 1, BASE_FJORD_TIMESTAMP - 1),
                Err(SimError::UnsupportedFork { .. })
            ),
            "the allowlist still refuses first"
        );
        assert_eq!(verdict(&certify(last, last)), Verdict::Certified);
        assert_eq!(
            verdict(&certify(BASE_FJORD_TIMESTAMP - 1, BASE_FJORD_TIMESTAMP - 1)),
            Verdict::Other
        );
        assert_eq!(
            refused_diag(Some(&attested), ATTESTED_HORIZON, ATTESTED_HORIZON),
            Some(DiagCode::E7001)
        );
    }

    #[test]
    fn malformed_evidence_is_rejected() {
        let hash = B256::repeat_byte(0x11);
        let new = |block, hash, tau, len| {
            BaseScheduleEvidence::new(BaseScheduleSource::L1Read, block, hash, tau, vec![1; len])
        };
        assert!(new(1, hash, 1, BASE_SCHEDULE_MAX_ENTRIES).is_ok());
        for (block, hash, tau, len) in [
            (1, hash, 1, BASE_SCHEDULE_MAX_ENTRIES + 1),
            (1, hash, 0, 14),
            (0, hash, 1, 14),
            (1, B256::ZERO, 1, 14),
        ] {
            assert_eq!(
                new(block, hash, tau, len).err(),
                Some(SimError::ScheduleUnverified {
                    chain: Chain::Base,
                    start: 0,
                    end: 0,
                    horizon: None,
                }),
                "block {block}, hash {hash}, tau {tau}, {len} entries"
            );
        }
    }

    #[test]
    fn forged_evidence_cannot_reach_an_unbounded_horizon() {
        let forged = BaseScheduleEvidence::new(
            BaseScheduleSource::L1Read,
            0,
            B256::ZERO,
            u64::MAX,
            BASE_SCHEDULE_ATTESTED_ENTRIES.to_vec(),
        );
        assert_eq!(
            forged.err().map(|err| err.diag_code()),
            Some(DiagCode::E7001)
        );
    }

    #[test]
    fn pin_and_ladder_come_from_one_config() {
        let tau = BASE_SCHEDULE_ATTESTED_TIMESTAMP;
        let everest = tau + 7_200;
        let schedule = BaseUpgradeSchedule::mainnet()
            .with_activation_timestamp(BaseUpgradeId::Everest, Some(everest));
        assert_eq!(contract_schedule(&schedule).get(14), Some(&Some(everest)));
        let mut entries = BASE_SCHEDULE_ATTESTED_ENTRIES.to_vec();
        entries.push(everest);
        let read = evidence(tau, &entries);
        assert_eq!(base_certification_horizon(&schedule, &read), everest);
        assert!(
            matches!(
                certify_base_window(&schedule, Some(&read), tau + 10_800, tau + 10_800),
                Err(SimError::UnsupportedFork { .. })
            ),
            "Everest is active at τ + 3 h under that config, and it is past the ceiling"
        );
        assert_eq!(
            verdict(&certify_base_window(
                &schedule,
                Some(&read),
                tau + 3_600,
                tau + 10_800
            )),
            Verdict::Unverified {
                horizon: Some(everest)
            },
            "a window reaching Everest is refused"
        );
        assert_eq!(
            verdict(&certify_base_window(
                &schedule,
                Some(&read),
                tau + 3_600,
                tau + 3_600
            )),
            Verdict::Certified
        );
    }

    #[test]
    fn pinned_contract_schedule_matches_contract_variants() {
        let pin = pinned_contract_schedule();
        assert_eq!(pin.len(), BaseUpgradeId::CONTRACT_VARIANTS.len());
        assert_eq!(pin.len(), 15);
        assert_eq!(pin.get(13), Some(&Some(BASE_DENIM_TIMESTAMP)));
        assert_eq!(pin.get(14), Some(&None));
        let mainnet = BaseUpgradeSchedule::mainnet();
        for (upgrade, pinned) in BaseUpgradeId::CONTRACT_VARIANTS.iter().zip(&pin) {
            if upgrade.is_execution() {
                assert_eq!(
                    mainnet.activation(*upgrade),
                    pinned.map_or(
                        BaseActivationCondition::Never,
                        BaseActivationCondition::Timestamp
                    ),
                    "{upgrade:?}: the contract schedule and the execution ladder disagree"
                );
            }
        }
    }

    #[test]
    fn attestation_agrees_with_the_pin() {
        let mainnet = BaseUpgradeSchedule::mainnet();
        assert_eq!(
            first_schedule_divergence(&pinned_contract_schedule(), &BASE_SCHEDULE_ATTESTED_ENTRIES),
            None,
            "a re-pin that changes the schedule must re-attest"
        );
        let version = BASE_SCHEDULE_ATTESTED_MIN_PROTOCOL_VERSION.0;
        let word = |at: usize| {
            version
                .get(at..at + 4)
                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                .map(u32::from_be_bytes)
        };
        assert_eq!(
            (word(16), word(20), word(24), word(28)),
            (Some(1), Some(5), Some(1), Some(0)),
            "minimumProtocolVersion is 1.5.1"
        );
        let attested = BaseScheduleEvidence::attested();
        assert_eq!(attested.source(), BaseScheduleSource::Attested);
        assert_eq!(attested.l1_block_number(), BASE_SCHEDULE_ATTESTED_L1_BLOCK);
        assert_eq!(attested.l1_block_hash(), BASE_SCHEDULE_ATTESTED_L1_HASH);
        assert_eq!(attested.l1_timestamp(), BASE_SCHEDULE_ATTESTED_TIMESTAMP);
        assert_eq!(attested.entries(), BASE_SCHEDULE_ATTESTED_ENTRIES);
        assert_eq!(
            base_certification_horizon(&mainnet, &attested),
            ATTESTED_HORIZON
        );
    }

    fn entry_choice() -> impl Strategy<Value = (u8, u64)> {
        (0_u8..3, 0_u64..2_000_000)
    }

    fn read_from(pin: &[Option<u64>], choices: &[(u8, u64)]) -> Vec<u64> {
        choices
            .iter()
            .enumerate()
            .map(|(i, (kind, value))| match kind {
                0 => pin.get(i).copied().flatten().unwrap_or(0),
                1 => 0,
                _ => *value,
            })
            .collect()
    }

    proptest! {
        #[test]
        fn every_mainnet_timestamp_from_fjord_simulates_inside_the_ceiling(
            timestamp in BASE_FJORD_TIMESTAMP..=u64::MAX,
        ) {
            let resolved = resolve_base_upgrade(&BaseUpgradeSchedule::mainnet(), timestamp);
            prop_assert!(resolved.is_ok(), "mainnet schedule resolved outside the ceiling");
            prop_assert_eq!(
                resolved.ok() == Some(BaseUpgradeId::Denim),
                timestamp >= BASE_DENIM_TIMESTAMP
            );
        }

        #[test]
        fn timestamps_before_fjord_never_resolve(timestamp in 0..BASE_FJORD_TIMESTAMP) {
            prop_assert!(resolve_base_upgrade(&BaseUpgradeSchedule::mainnet(), timestamp).is_err());
        }

        #[test]
        fn no_mainnet_timestamp_beyond_the_attested_horizon_certifies(
            timestamp in prop_oneof![
                BASE_FJORD_TIMESTAMP..=u64::MAX,
                (ATTESTED_HORIZON - 10_000)..=(ATTESTED_HORIZON + 10_000),
                BASE_DENIM_TIMESTAMP..ATTESTED_HORIZON,
            ],
        ) {
            let certified = certify_base_window(
                &BaseUpgradeSchedule::mainnet(),
                Some(&BaseScheduleEvidence::attested()),
                timestamp,
                timestamp,
            );
            prop_assert_eq!(certified.is_ok(), timestamp < ATTESTED_HORIZON);
        }

        #[test]
        fn no_window_reaching_the_horizon_certifies(
            start in 1_u64..1_000_000,
            gaps in vec(1_u64..100_000, 9),
            everest_gap in option::of(1_u64..1_000_000),
            choices in vec(entry_choice(), 0..20),
            tau in 1_u64..3_000_000,
            t in 0_u64..3_000_000,
            window in 0_u64..1_000_000,
        ) {
            let mut at = start;
            let mut fjord_to_denim = [0_u64; 9];
            for (slot, gap) in fjord_to_denim.iter_mut().zip(&gaps) {
                *slot = at;
                at += gap;
            }
            let everest = everest_gap.map(|gap| at + gap);
            let schedule = ladder(fjord_to_denim, everest);
            let pin = contract_schedule(&schedule);
            let entries = read_from(&pin, &choices);
            let read = evidence(tau, &entries);
            let e = t + window;

            let oracle_horizon = earliest_disagreement(&pin, &entries)
                .into_iter()
                .chain(everest)
                .fold(tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS, u64::min);
            let expected = resolve_base_upgrade(&schedule, t).is_ok() && e < oracle_horizon;
            let certified = certify_window(&schedule, &pin, Some(&read), t, e);
            prop_assert_eq!(certified.is_ok(), expected);
            prop_assert!(certified.is_err() || e < tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS);
            prop_assert!(certify_window(&schedule, &pin, None, t, e).is_err());
        }

        #[test]
        fn divergence_is_the_earliest_disagreement(
            pin in vec(option::of(0_u64..50), 0..20),
            entries in vec(0_u64..50, 0..20),
        ) {
            prop_assert_eq!(
                first_schedule_divergence(&pin, &entries),
                earliest_disagreement(&pin, &entries)
            );
        }
    }

    #[test]
    fn fast_fjord_l1_cost_and_jovian_footprint_match_upstream_across_boundaries() {
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0x7E, 0x01, 0x02, 0x03],
            vec![0x02],
            vec![0x02; 16],
            vec![0x02; 164],
            vec![0x02; 165],
            (0..200u8).collect(),
            (0..4097usize)
                .map(|i| u8::try_from((i * 37) & 0xff).unwrap_or(0))
                .collect(),
            (0..32_768usize)
                .map(|i| {
                    if i % 32 < 12 {
                        0
                    } else {
                        u8::try_from((i * 13) & 0xff).unwrap_or(0)
                    }
                })
                .collect(),
        ];

        let fee_configs = [
            // Zero fees
            BaseL1BlockInfo::zero(40_000_000),
            // Realistic Base post-Jovian (`u64` scaling fast path)
            BaseL1BlockInfo {
                l2_block: Some(40_000_000),
                l1_base_fee: U256::from(2_000_000_000u64),
                l1_fee_overhead: None,
                l1_base_fee_scalar: U256::from(2_269u64),
                l1_blob_base_fee: Some(U256::from(1_000_000u64)),
                l1_blob_base_fee_scalar: Some(U256::from(1_055_762u64)),
                operator_fee_scalar: Some(U256::from(2u64)),
                operator_fee_constant: Some(U256::from(1_000u64)),
                da_footprint_gas_scalar: Some(400u16),
                empty_ecotone_scalars: false,
            },
            // Exact `u64::MAX` boundary for `l1_fee_scaled` (`u128` path max)
            BaseL1BlockInfo {
                l2_block: Some(40_000_000),
                l1_base_fee: U256::ZERO,
                l1_fee_overhead: None,
                l1_base_fee_scalar: U256::ZERO,
                l1_blob_base_fee: Some(U256::from(u64::MAX)),
                l1_blob_base_fee_scalar: Some(U256::from(1u64)),
                operator_fee_scalar: None,
                operator_fee_constant: None,
                da_footprint_gas_scalar: Some(u16::MAX),
                empty_ecotone_scalars: false,
            },
            // Just above `u64::MAX` (`U256` fallback path)
            BaseL1BlockInfo {
                l2_block: Some(40_000_000),
                l1_base_fee: U256::from(u64::MAX),
                l1_fee_overhead: None,
                l1_base_fee_scalar: U256::from(1u64),
                l1_blob_base_fee: Some(U256::from(u64::MAX)),
                l1_blob_base_fee_scalar: Some(U256::from(u64::MAX)),
                operator_fee_scalar: None,
                operator_fee_constant: None,
                da_footprint_gas_scalar: Some(0u16),
                empty_ecotone_scalars: false,
            },
            // Saturating `U256::MAX` extreme boundary
            BaseL1BlockInfo {
                l2_block: Some(40_000_000),
                l1_base_fee: U256::MAX,
                l1_fee_overhead: None,
                l1_base_fee_scalar: U256::MAX,
                l1_blob_base_fee: Some(U256::MAX),
                l1_blob_base_fee_scalar: Some(U256::MAX),
                operator_fee_scalar: None,
                operator_fee_constant: None,
                da_footprint_gas_scalar: None,
                empty_ecotone_scalars: false,
            },
        ];

        for info in &fee_configs {
            let upstream = info.to_l1_fee_params();
            for tx in &payloads {
                for upgrade in [
                    BaseUpgradeId::Ecotone,
                    BaseUpgradeId::Fjord,
                    BaseUpgradeId::Jovian,
                    BaseUpgradeId::Denim,
                ] {
                    assert_eq!(
                        info.calculate_tx_l1_cost(tx, upgrade),
                        upstream.calculate_tx_l1_cost(tx, upgrade.to_base_upgrade()),
                        "l1 cost mismatch for len={} upgrade={upgrade:?}",
                        tx.len()
                    );
                }
                assert_eq!(
                    info.jovian_da_footprint(tx),
                    upstream.jovian_da_footprint(tx),
                    "jovian da footprint mismatch for len={}",
                    tx.len()
                );
            }
        }
    }

    fn reference_encode_placeholder_eip1559_envelope(params: EnvelopeFeeInput) -> Bytes {
        let tx = TxEip1559 {
            chain_id: params.chain_id,
            nonce: params.nonce,
            gas_limit: params.gas_limit,
            max_fee_per_gas: params.max_fee_per_gas,
            max_priority_fee_per_gas: params.max_priority_fee_per_gas,
            to: TxKind::Call(params.to),
            value: params.value,
            access_list: AccessList::default(),
            input: params.input,
        };
        let sig = Signature::new(
            U256::from_be_bytes(PLACEHOLDER_SIG_R.0),
            U256::from_be_bytes(PLACEHOLDER_SIG_S.0),
            false,
        );
        Bytes::from(tx.into_signed(sig).encoded_2718())
    }

    #[test]
    fn direct_eip1559_placeholder_envelope_matches_reference_across_rlp_boundaries() {
        let boundary_inputs: Vec<Bytes> = vec![
            Bytes::new(),
            Bytes::from_static(&[0x00]),
            Bytes::from_static(&[0x7f]),
            Bytes::from_static(&[0x80]),
            Bytes::from_static(&[0xff]),
            Bytes::from(vec![0xab; 55]),
            Bytes::from(vec![0xcd; 56]),
            Bytes::from(vec![0xef; 255]),
            Bytes::from(vec![0x11; 256]),
            Bytes::from(vec![0x22; 65_535]),
            Bytes::from(vec![0x33; 65_536]),
        ];
        let scalar_u64s = [0u64, 1, 0x7f, 0x80, 0xff, 0x0100, 8453, u64::MAX];
        let scalar_u128s = [0u128, 1, 0x7f, 0x80, 0xffff, 1_000_000_000, u128::MAX];
        let scalar_u256s = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(0x7fu64),
            U256::from(0x80u64),
            U256::from(0x0100u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::MAX,
        ];
        let mc3 = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
        let addrs = [Address::ZERO, mc3, Address::repeat_byte(0xff)];

        for input in &boundary_inputs {
            for &val in &scalar_u256s {
                let p = EnvelopeFeeInput {
                    chain_id: 8453,
                    nonce: 42,
                    gas_limit: 500_000,
                    max_fee_per_gas: 2_500_000_000,
                    max_priority_fee_per_gas: 100_000_000,
                    to: mc3,
                    value: val,
                    input: input.clone(),
                };
                assert_eq!(
                    encode_placeholder_eip1559_envelope(p.clone()),
                    reference_encode_placeholder_eip1559_envelope(p),
                    "RLP envelope mismatch for input_len={} value={val}",
                    input.len()
                );
            }
        }
        for &u64_v in &scalar_u64s {
            for &u128_v in &scalar_u128s {
                for &to in &addrs {
                    let p = EnvelopeFeeInput {
                        chain_id: u64_v,
                        nonce: u64_v.wrapping_mul(3),
                        gas_limit: u64_v.wrapping_add(21_000),
                        max_fee_per_gas: u128_v,
                        max_priority_fee_per_gas: u128_v >> 1,
                        to,
                        value: U256::from(u128_v),
                        input: Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb]),
                    };
                    assert_eq!(
                        encode_placeholder_eip1559_envelope(p.clone()),
                        reference_encode_placeholder_eip1559_envelope(p),
                        "RLP scalar mismatch for u64={u64_v} u128={u128_v} to={to}"
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        fn proptest_direct_eip1559_placeholder_envelope_matches_reference(
            chain_id in proptest::prelude::any::<u64>(),
            nonce in proptest::prelude::any::<u64>(),
            gas_limit in proptest::prelude::any::<u64>(),
            max_fee_per_gas in proptest::prelude::any::<u128>(),
            max_priority_fee_per_gas in proptest::prelude::any::<u128>(),
            to_bytes in proptest::prelude::any::<[u8; 20]>(),
            value_bytes in proptest::prelude::any::<[u8; 32]>(),
            input in vec(proptest::prelude::any::<u8>(), 0..512),
        ) {
            let p = EnvelopeFeeInput {
                chain_id,
                nonce,
                gas_limit,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                to: Address::from(to_bytes),
                value: U256::from_be_bytes(value_bytes),
                input: Bytes::from(input),
            };
            prop_assert_eq!(
                encode_placeholder_eip1559_envelope(p.clone()),
                reference_encode_placeholder_eip1559_envelope(p)
            );
        }
    }

    #[test]
    fn operator_fee_fast_path_matches_upstream_across_overflow_boundaries() {
        let cases = [
            (U256::ZERO, U256::ZERO),
            (U256::from(2u64), U256::from(1_000u64)),
            (U256::from(u64::MAX), U256::from(u128::MAX)),
            (
                U256::from(u64::MAX) + U256::from(1u64),
                U256::from(1_000u64),
            ),
            (U256::from(u128::MAX), U256::from(u128::MAX)),
            (U256::MAX, U256::MAX),
        ];
        for (scalar, constant) in cases {
            let info = BaseL1BlockInfo {
                l2_block: Some(40_000_000),
                operator_fee_scalar: Some(scalar),
                operator_fee_constant: Some(constant),
                ..BaseL1BlockInfo::zero(40_000_000)
            };
            let upstream = info.to_l1_fee_params();
            for tx in [&[][..], &[0x7E, 0x01][..], &[0x02, 0xf8, 0x01][..]] {
                for gas in [0u64, 1, 21_000, 1_000_000, u64::MAX / 100, u64::MAX] {
                    for upgrade in [
                        BaseUpgradeId::Fjord,
                        BaseUpgradeId::Isthmus,
                        BaseUpgradeId::Jovian,
                        BaseUpgradeId::Denim,
                    ] {
                        let expected = if upgrade.is_enabled_in(BaseUpgradeId::Isthmus) {
                            upstream.operator_fee_charge(
                                tx,
                                U256::from(gas),
                                upgrade.to_base_upgrade(),
                            )
                        } else {
                            U256::ZERO
                        };
                        assert_eq!(
                            info.operator_fee_charge(tx, gas, upgrade),
                            expected,
                            "operator fee mismatch for scalar={scalar} constant={constant} gas={gas} upgrade={upgrade:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn calc_blob_fee_fast_matches_alloy_across_all_forks_and_regimes() {
        let forks = [
            BlobParams::cancun(),
            BlobParams::prague(),
            BlobParams::bpo1(),
            BlobParams::bpo2(),
            BlobParams {
                min_blob_fee: 0,
                ..BlobParams::bpo2()
            },
            BlobParams {
                min_blob_fee: 7,
                update_fraction: 1,
                ..BlobParams::bpo2()
            },
            BlobParams {
                min_blob_fee: 1_000_000_000,
                update_fraction: u128::from(u64::MAX),
                ..BlobParams::bpo2()
            },
            BlobParams {
                min_blob_fee: 1_000_000_000,
                update_fraction: u128::from(u64::MAX).saturating_add(17),
                ..BlobParams::bpo2()
            },
            BlobParams {
                min_blob_fee: u128::from(u64::MAX).saturating_add(5),
                update_fraction: 5_007_716,
                ..BlobParams::prague()
            },
        ];
        let excesses = [
            0u64,
            1,
            131_072,
            1_000_000,
            10_000_000,
            50_000_000,
            120_000_000,
            250_000_000,
            500_000_000,
            1_000_000_000,
            5_000_000_000,
            u64::MAX,
        ];
        for params in forks {
            for excess in excesses {
                let expected = params.calc_blob_fee(excess);
                let actual = calc_blob_fee_fast(&params, excess);
                assert_eq!(
                    actual, expected,
                    "blob fee mismatch for min={} denom={} excess={excess}",
                    params.min_blob_fee, params.update_fraction
                );
            }
        }
    }

    #[test]
    fn mainnet_ctx_eq_short_circuit_preserves_custom_blob_params_parity() {
        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_800_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xA9),
            state_root: B256::repeat_byte(0xAB),
            timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(50_000_000),
            prevrandao: Some(B256::repeat_byte(0x77)),
        };
        let a = MainnetSimContext::from_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
        )
        .expect("mainnet ctx a");
        let mut b = a.clone();
        assert!(mainnet_ctx_eq(&a, &b));

        b.blob_params = BlobParams::cancun();
        assert!(!mainnet_ctx_eq(&a, &b));

        let mut c = a;
        c.header.excess_blob_gas = Some(0);
        let mut d = c.clone();
        d.blob_params = BlobParams::cancun();
        assert!(mainnet_ctx_eq(&c, &d));
    }

    proptest! {
        #[test]
        fn proptest_calc_blob_fee_fast_matches_alloy(
            fork_idx in 0u8..6u8,
            excess in prop_oneof![
                0u64..1_000_000_000u64,
                proptest::prelude::any::<u64>(),
            ],
            custom_denom in 1u64..u64::MAX,
            custom_min in prop_oneof![
                proptest::strategy::Just(1u128),
                0u128..1_000_000u128,
                proptest::prelude::any::<u128>()
            ],
        ) {
            let params = match fork_idx {
                0 => BlobParams::cancun(),
                1 => BlobParams::prague(),
                2 => BlobParams::bpo1(),
                3 => BlobParams::bpo2(),
                4 => BlobParams {
                    update_fraction: u128::from(custom_denom),
                    min_blob_fee: 1,
                    ..BlobParams::bpo2()
                },
                _ => BlobParams {
                    update_fraction: u128::from(custom_denom),
                    min_blob_fee: custom_min,
                    ..BlobParams::bpo2()
                },
            };
            prop_assert_eq!(
                calc_blob_fee_fast(&params, excess),
                params.calc_blob_fee(excess)
            );
        }
    }
}
